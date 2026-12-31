"""Document bookmarks (core.bookmarks.KIND_DOCUMENT): adding, opening,
editing and finding the bookmarked file for the main window.

Nothing here touches a file on the GUI thread: whether it is there and what
it is is asked on a worker (ui.background_task), and nothing at all is
asked to draw a list. A document is opened in the viewer a double-click in a
pane opens it in (core.open_dispatch) - never run.
"""

from __future__ import annotations

import dataclasses
import logging
import os
import stat
import tempfile

from PyQt6.QtWidgets import QFileDialog, QInputDialog, QLineEdit, QMessageBox

from core.bookmarks import KIND_DOCUMENT, Bookmark, is_vm_connection
from core.i18n import tr, tr_n
from core.local_fs import LocalFS
from models.file_item import FileItem
from ui.plain_text import as_written

log = logging.getLogger(__name__)

#: How long the look at a bookmarked file may take before it is given up.
LOOK_TIMEOUT_S = 30.0


def is_private_copy(path: str) -> bool:
    """Whether *path* lies in a temporary copy axross made (an archive member
    extracted to look at it, a fetched remote file): gone soon, never to be
    bookmarked. By the names alone."""
    from core import read_spool

    parts = os.path.normpath(path).split(os.sep)
    if any(p.startswith(read_spool.SPOOL_PREFIX) for p in parts):
        return True
    temp = os.path.normpath(tempfile.gettempdir()).split(os.sep)
    return (parts[: len(temp)] == temp and len(parts) > len(temp)
            and parts[len(temp)].startswith(("axross-", ".axross-")))


def _basename(backend, path: str) -> str:
    if hasattr(backend, "basename"):
        return backend.basename(path) or path
    return path.rstrip("/").rsplit("/", 1)[-1] or path


def _is_disk(backend) -> bool:
    return type(backend) is LocalFS


def vm_refusal(name: str) -> str:
    """Why nothing on the virtual machine *name* is bookmarked."""
    return tr("Not bookmarked: {name} is a virtual machine on a temporary connection. A bookmark "
              "could later open another machine.").format(name=name)


class DocumentBookmarks:
    """The document bookmarks of one main window."""

    def __init__(self, window) -> None:
        self._w = window

    @property
    def _manager(self):
        return self._w._bookmark_manager

    def _say(self, text: str) -> None:
        self._w.statusBar().showMessage(text, 8000)

    def _run(self, work, then, text: str, failed) -> None:
        from ui import background_task

        background_task.start(self._w, work, then, text=text, title=tr("Bookmark"),
                              failed=failed, timeout=LOOK_TIMEOUT_S)

    # -- adding -------------------------------------------------------------
    def add(self, backend, paths: list[str], *, group=None, index: int | None = None,
            pane=None) -> None:
        """Bookmark the files *paths* of *backend* (no dialog; Edit changes
        name, icon and group later). A file bookmarked already is pointed to,
        not added again; folders and anything that is no regular file are
        left out."""
        paths = [p for p in dict.fromkeys(paths) if isinstance(p, str) and p]
        if not paths:
            return
        if pane is None:
            pane = next((p for p in self._w._panes if p.backend is backend), None)
        profile = self._w._pane_profiles.get(pane) if pane is not None else None
        if profile is None:
            # An editor's or viewer's file whose pane is gone or shows
            # something else: the connection still says whose it is.
            profile = getattr(backend, "_axross_profile", None)
        profile_name = profile.name if profile is not None else ""
        backend_name = backend.name
        if is_vm_connection(backend, profile):
            self._say(vm_refusal(backend_name))
            return
        disk = _is_disk(backend)
        if backend_name != "Local" and not profile_name:
            self._say(tr("Not bookmarked: {name} has no saved connection, so the file "
                         "could not be opened again.").format(name=backend_name))
            return
        if disk:
            copies = [p for p in paths if is_private_copy(p)]
            paths = [p for p in paths if p not in copies]
            if not paths:
                self._say(tr("Not bookmarked: this is a temporary copy, not the file itself."))
                return

        def look():
            if not disk:
                return paths, []  # (the listing said: not folders)
            files, other = [], []
            for path in paths:
                try:
                    regular = stat.S_ISREG(os.stat(path).st_mode)
                except (OSError, ValueError):
                    regular = False
                (files if regular else other).append(path)
            return files, other

        def done(result) -> None:
            files, other = result
            self._add_checked(backend, backend_name, profile_name, files, len(other),
                              group, index)

        if not disk:
            done(look())
            return
        self._run(look, done, tr("Adding bookmarks…"),
                  lambda exc: self._say(tr("Could not add the bookmark: {error}").format(
                      error=exc)))

    def _add_checked(self, backend, backend_name: str, profile_name: str,
                     files: list[str], refused: int, group, index) -> None:
        manager = self._manager
        if group is not None:
            try:
                manager.parent_of(group)
            except KeyError:  # the group was deleted meanwhile
                group, index = None, None
        added, there = manager.add_many(
            [Bookmark(name=_basename(backend, path), path=path, backend_name=backend_name,
                      profile_name=profile_name, icon_name="file", kind=KIND_DOCUMENT)
             for path in files], group=group, index=index)
        self._w._rebuild_bookmarks_menu()
        if there:
            self._w._bookmark_sidebar.select_node(there[0])
        parts = []
        if len(added) == 1:
            parts.append(tr("Bookmarked '{name}'.").format(name=added[0].name))
        elif added:
            parts.append(tr_n(len(added), "Bookmarked {n} document.",
                              "Bookmarked {n} documents."))
        if len(there) == 1:
            parts.append(tr("Already bookmarked as '{name}'.").format(name=there[0].name))
        elif there:
            parts.append(tr_n(len(there), "{n} file is bookmarked already.",
                              "{n} files are bookmarked already."))
        if refused:
            parts.append(tr_n(refused, "{n} entry is no file and was left out.",
                              "{n} entries are no files and were left out."))
        if parts:
            self._say(" ".join(parts))

    # -- reaching the file --------------------------------------------------
    def action(self, name: str, mark: Bookmark) -> None:
        """``"open"``, ``"edit"`` or ``"folder"`` on the document *mark*."""
        if name == "folder":
            self._with_pane(mark, lambda pane: self._reveal(pane, mark))
        else:
            self._with_pane(mark, lambda pane: self._look(pane, mark, name))

    def _with_pane(self, mark: Bookmark, then) -> None:
        """*then(pane)* for a pane on the bookmark's filesystem, connecting
        through its profile as a folder bookmark does when there is none."""
        w = self._w
        pane = w._pane_for_bookmark(mark, w._active_pane)
        if pane is None and mark.backend_name == "Local":
            pane = w._add_pane_to_splitter(w._root_splitter, LocalFS())
        if pane is not None:
            then(pane)
            return
        if not mark.profile_name:
            QMessageBox.warning(w, tr("Bookmark"), as_written(tr(
                "Bookmark '{name}' has no associated connection profile. The profile "
                "reference was lost or never set – re-bookmark this location from the "
                "matching remote pane after connecting.").format(name=mark.name)))
            return
        if w._profile_manager.peek(mark.profile_name) is None:
            QMessageBox.warning(w, tr("Bookmark"), as_written(
                tr("Profile '{name}' for this bookmark was not found.").format(
                    name=mark.profile_name)))
            return

        def connected(new_pane) -> None:
            if new_pane.backend.name != mark.backend_name:
                self._say(tr("The connection for '{name}' opened {actual}, not {expected}; "
                             "nothing was opened.").format(
                    name=mark.name, actual=new_pane.backend.name, expected=mark.backend_name))
                return
            then(new_pane)

        w._profile_off_gui(mark.profile_name, lambda profile: w._quick_connect_profile(
            profile, post_connect=connected))

    def _reveal(self, pane, mark: Bookmark) -> None:
        self._w._set_active_pane(pane)
        pane.reveal_path(mark.path)

    def _look(self, pane, mark: Bookmark, intent: str, replace: str = "") -> None:
        """What is at the bookmarked path, asked on a worker; then open it.
        With *replace* that path is looked at instead, and the bookmark is
        changed to it only when it is a file that can be read."""
        backend, path = pane.backend, replace or mark.path
        name = _basename(backend, path)
        abilities = pane._abilities(name)
        disk = _is_disk(backend)

        def work():
            from core import open_dispatch as OD
            from ui.file_pane import _link_is_dir, _read_header

            if disk:
                st = os.stat(path)
                if not stat.S_ISREG(st.st_mode):
                    return None, b""
                # (no permission: said here, with the choices, not by a viewer;
                # O_NONBLOCK: a FIFO put there meanwhile does not block)
                os.close(os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)))
                item = FileItem(name=name, size=st.st_size, permissions=st.st_mode & 0o7777)
            else:
                item = backend.stat(path)
                # (is_dir of a link is False: its target tells)
                if item.is_dir or (item.is_link
                                   and _link_is_dir(backend, backend.parent(path), path)):
                    return None, b""
                item = dataclasses.replace(item, name=name)
            need = intent == "edit" or OD.needs_header(name, abilities)
            return item, (_read_header(backend, path) if need else b"")

        def problem(why: str, answered: bool) -> None:
            if replace:
                why += "\n" + tr("Chosen: {path}").format(path=replace)
            self._unreachable(pane, mark, why, answered)

        def found(result) -> None:
            item, header = result
            if item is None:
                problem(tr("This is no file (a folder or a device)."), True)
                return
            target = mark
            if replace:
                target = self._replace(mark, replace)
                if target is None:
                    return
            self._open(pane, target, item, header, abilities, intent)

        def failed(exc: BaseException) -> None:
            log.info("Bookmarked document %s: %s", path, exc)
            if isinstance(exc, (FileNotFoundError, NotADirectoryError, ValueError)):
                why = tr("The file is missing or was moved.")
            else:
                why = tr("The file cannot be read: {error}").format(error=exc)
            # Whether the filesystem answered at all (a hung or dead mount
            # did not): a file dialog may then start in that folder.
            answered = not isinstance(exc, OSError) or isinstance(
                exc, (FileNotFoundError, NotADirectoryError, PermissionError))
            problem(why, answered)

        self._run(work, found, tr("Opening {name}…").format(name=name), failed)

    def _open(self, pane, mark: Bookmark, item, header: bytes, abilities, intent: str) -> None:
        from core import open_dispatch as OD
        from ui.file_pane import max_open_bytes

        if pane not in self._w._panes:
            return  # closed meanwhile
        path = mark.path
        if intent == "edit":
            binary = OD.binary_by_name(item.name)
            if binary if binary is not None else OD.header_is_binary(header):
                pane._open_hex_editor(path)
            else:
                pane._open_editor(path)
            return
        opener = OD.choose(item.name, abilities, header, size=item.size,
                           limit=max_open_bytes(), intent="open")
        # The pane's media and image viewers work on the folder it shows; the
        # bookmarked file lies anywhere.
        if opener in (OD.PDF, OD.VIDEO):
            self._open_media(pane, path, item, opener)
        elif opener == OD.IMAGE:
            self._open_image(pane, path, item)
        else:
            pane._run_opener(opener, item, path, "open")

    def _open_media(self, pane, path: str, item, opener: str) -> None:
        from core import media_collect as MC
        from core import open_dispatch as OD
        from ui import media_viewer as MV
        from ui.remote_fetch import fetch_then, is_local

        kind = MC.PDF if opener == OD.PDF else MC.VIDEO
        options = MV.MediaViewOptions(kinds=frozenset({kind}), start_mode=MV.START_BROWSE)
        backend = pane.backend

        def show(prefetched=None) -> None:
            dialog = MV.MediaViewerDialog(
                backend, backend.parent(path), options, only_names={item.name},
                include_hidden=True, parent=self._w, source_pane=pane,
                prefetched=prefetched)
            dialog.show()
            dialog.start()

        if kind == MC.VIDEO and not is_local(backend):
            fetch_then(pane, backend, path, item.name, item.size,
                       lambda _local, copy: show({path: copy}))
        else:
            show()

    def _open_image(self, pane, path: str, item) -> None:
        from core import previews
        from ui.remote_fetch import fetch_then, is_local

        if is_local(pane.backend):
            pane._show_image_viewer(path, [path], None)
            return
        fetch_then(pane, pane.backend, path, item.name, item.size,
                   lambda _local, copy: pane._show_image_viewer(path, [path], {path: copy}),
                   limit=previews.MAX_INPUT_SIZE)

    # -- a file that is not there -------------------------------------------
    def _unreachable(self, pane, mark: Bookmark, why: str, answered: bool = True) -> None:
        box = QMessageBox(QMessageBox.Icon.Warning, tr("Bookmark"), as_written(
            why + "\n\n" + tr("Bookmark: {name}\nFile: {path}").format(
                name=mark.name, path=mark.path)), QMessageBox.StandardButton.NoButton, self._w)
        folder = box.addButton(tr("Show Folder"), QMessageBox.ButtonRole.ActionRole)
        again = box.addButton(tr("Choose File Again…"), QMessageBox.ButtonRole.ActionRole)
        delete = box.addButton(tr("Delete Bookmark"), QMessageBox.ButtonRole.DestructiveRole)
        box.setEscapeButton(box.addButton(QMessageBox.StandardButton.Cancel))
        try:
            box.exec()
            clicked = box.clickedButton()
        finally:
            box.deleteLater()
        if clicked is folder:
            self._reveal(pane, mark)
        elif clicked is again:
            self._choose_again(pane, mark, answered)
        elif clicked is delete:
            self._delete(mark)

    def _exists_still(self, mark: Bookmark) -> bool:
        return any(b is mark for b in self._manager.all())

    def _delete(self, mark: Bookmark) -> None:
        """Delete the bookmark (the button said so): never the file."""
        if self._exists_still(mark):
            self._manager.remove_node(mark)
            self._w._rebuild_bookmarks_menu()

    def _choose_again(self, pane, mark: Bookmark, answered: bool = True) -> None:
        """Another file for the bookmark: looked at first, saved only when
        it is one (:meth:`_look`)."""
        backend = pane.backend
        if _is_disk(backend):
            # Not inside a folder that gave no answer: the dialog would ask
            # it again, on the GUI thread.
            start = os.path.dirname(mark.path) if answered else os.path.expanduser("~")
            path, _filter = QFileDialog.getOpenFileName(self._w, tr("Choose File"), start)
        else:
            path, ok = QInputDialog.getText(
                self._w, tr("Choose File"), tr("Path of the file:"),
                QLineEdit.EchoMode.Normal, mark.path)
            path = path if ok else ""
        if not path or not self._exists_still(mark):
            return
        if self._taken(mark, path):
            return
        if _is_disk(backend) and is_private_copy(path):
            self._say(tr("Not bookmarked: this is a temporary copy, not the file itself."))
            return
        self._look(pane, mark, "open", replace=path)

    def _taken(self, mark: Bookmark, path: str) -> bool:
        """Whether another document bookmark has *path* already (then said)."""
        other = self._manager.find(path, mark.backend_name, KIND_DOCUMENT)
        if other is None or other is mark:
            return False
        QMessageBox.information(self._w, tr("Bookmark"), as_written(
            tr("Already bookmarked as '{name}'.").format(name=other.name)))
        return True

    def _replace(self, mark: Bookmark, path: str) -> Bookmark | None:
        """The bookmark changed to *path*; ``None`` when it was deleted
        meanwhile or another one has that file."""
        if not self._exists_still(mark) or self._taken(mark, path):
            return None
        fresh = dataclasses.replace(mark, path=path)
        self._manager.update_bookmark(mark, fresh)
        self._w._rebuild_bookmarks_menu()
        return fresh
