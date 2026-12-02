"""File / directory properties sheet.

Everything shown here already lived on :class:`models.file_item.FileItem`
— owner, group, mode, sizes, the three timestamps, the symlink target.
The app simply never had a window for it: ``Alt+Enter`` opened the chmod
editor alone, so "properties" looked missing. That binding now opens
this dialog, and the chmod editor is its second tab.

Two rules drive the layout:

**Absent metadata is information.** A field the backend cannot supply
renders as an em dash instead of vanishing. Which attributes a protocol
carries is exactly what a user comparing S3 against SFTP wants to see;
a row that disappears reads as "this file has no owner" rather than
"this protocol has no concept of one".

**A dialog must never hang on a network walk.** Directory sizes need a
recursive listing, which is one round trip per directory. Backends that
advertise a cheap walk (``has_cheap_recursive_walk``, set by LocalFS)
compute it automatically on a worker thread; everything else opens
instantly with a Calculate button. The default is the safe direction:
an unmarked backend is treated as expensive.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import TYPE_CHECKING

from PyQt6.QtCore import QObject, QThread, pyqtSignal
from PyQt6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.i18n import tr, tr_n
from ui.format_utils import format_size, human_bytes
from ui.permissions_dialog import PermissionsWidget
from ui.thread_lifetime import detach_running_thread

if TYPE_CHECKING:
    from core.backend import FileBackend
    from models.file_item import FileItem

from ui.close_corner import add_close_corner
from ui.elided_label import WrapAnywhereLabel
from ui.icon_provider import set_window_icon
from ui.plain_text import defused, plain_tooltip

log = logging.getLogger(__name__)

#: Rendered for every value the backend could not supply.
DASH = "—"


def _format_time(value: datetime | None) -> str:
    return DASH if value is None else value.strftime("%Y-%m-%d %H:%M:%S")


class _SizeWorker(QObject):
    """Recursive size walk, off the GUI thread. ``done`` carries
    ``(total, complete)``: *complete* is False when a subfolder could not
    be listed (or the walk was cut off), so the total is a floor."""

    #: object, not int: a Qt int is 32 bits, and a 3 GiB folder would
    #: arrive as -1 GiB.
    done = pyqtSignal(object)

    def __init__(self, backend: FileBackend, path: str) -> None:
        super().__init__()
        self._backend = backend
        self._path = path
        self._cancelled = False
        #: False once a part of the tree was not counted.
        self.complete = True

    def cancel(self) -> None:
        """Ask the walk to stop at the next directory boundary.

        ``QThread.quit()`` only ends an event loop; it cannot interrupt
        a slot that is already running. Without this the dialog could
        only wait for a remote walk it no longer needs.
        """
        self._cancelled = True

    def run(self) -> None:
        total = self._walk(self._path)
        self.done.emit((total, self.complete and not self._cancelled))

    def _walk(self, path: str, depth: int = 0) -> int:
        if self._cancelled:
            return 0
        # Depth cap mirrors the pane's own recursive walk: a symlink
        # loop on a backend that does not report is_link must not
        # recurse until the stack dies.
        if depth > 64:
            self.complete = False
            return 0
        total = 0
        try:
            entries = self._backend.list_dir(path)
        except OSError as exc:
            # An unreadable subtree is normal (permissions, vanished
            # directory). Report what we could read rather than nothing -
            # as a floor: it was shown as the exact size.
            log.debug("properties: skipping %s: %s", path, exc)
            self.complete = False
            return 0
        for item in entries:
            child = self._backend.join(path, item.name)
            if item.is_dir and not item.is_link:
                total += self._walk(child, depth + 1)
            else:
                if getattr(item, "stat_error", ""):
                    self.complete = False  # listed, size unknown: a floor
                total += item.size
        return total


class _SummaryWorker(QObject):
    """Totals a multi-entry selection, off the GUI thread."""

    done = pyqtSignal(object)

    def __init__(self, backend: FileBackend, parent_path: str, items: list) -> None:
        super().__init__()
        self._backend = backend
        self._parent_path = parent_path
        self._items = items
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        from core.fs_summary import summarize_selection

        self.done.emit(
            summarize_selection(
                self._backend,
                self._parent_path,
                self._items,
                should_continue=lambda: not self._cancelled,
            )
        )


class PropertiesDialog(QDialog):
    """Tabbed properties sheet for one file or directory."""

    def __init__(
        self,
        backend: FileBackend,
        file_path: str,
        item: FileItem | list,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        set_window_icon(self, "metadata")
        self._backend = backend
        self._file_path = file_path

        # A selection of several entries gets ONE summary. The dialog
        # used to take item[0] and describe whichever entry happened to
        # be first, silently ignoring the rest — which is not an answer
        # to "how big is all of this?".
        if isinstance(item, (list, tuple)):
            self._items = list(item)
            self._multi = len(self._items) > 1
            self._item = self._items[0] if self._items else FileItem(name="")
        else:
            self._items = [item]
            self._multi = False
            self._item = item

        self._size_override: int | None = None
        self._size_complete = True
        self._summary = None
        self._thread: QThread | None = None
        self._worker = None

        if self._multi:
            self.setWindowTitle(tr_n(len(self._items), "Properties: {n} item", "Properties: {n} items"))
        else:
            self.setWindowTitle(tr("Properties: {name}").format(name=defused(self._item.name)))
        self.setMinimumWidth(420)
        self._build()

        cheap = getattr(backend, "has_cheap_recursive_walk", False)
        if cheap and (self._multi or self._item.is_dir):
            self._start_size_walk()

    # -- construction ----------------------------------------------------

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        add_close_corner(self)
        # F1: the handbook (its contents) - the main window's F1 does not reach this window.
        from ui.handbook import install_help_key

        install_help_key(self)
        self._tabs = QTabWidget(self)
        layout.addWidget(self._tabs)

        self._tabs.addTab(self._build_general(), tr("General"))

        # No chmod tab for a multi-selection: chmod applies to one file,
        # and offering the editor for a mixed selection invites applying
        # one mode to all of them.
        self._permissions = None
        if not self._multi:
            self._permissions = PermissionsWidget(
                self._backend, self._file_path, self._item, self
            )
            self._tabs.addTab(self._permissions, tr("Permissions"))

        flags = QDialogButtonBox.StandardButton.Close
        if not self._multi:
            flags = (
                QDialogButtonBox.StandardButton.Ok
                | QDialogButtonBox.StandardButton.Cancel
            )
        buttons = QDialogButtonBox(flags)
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        if self._permissions is not None:
            # An octal field that holds no mode must not be "applied".
            ok = buttons.button(QDialogButtonBox.StandardButton.Ok)
            self._permissions.validity_changed.connect(ok.setEnabled)
        layout.addWidget(buttons)

    def _build_general(self) -> QWidget:
        page = QWidget(self)
        form = QFormLayout(page)
        self._value_labels: dict[str, WrapAnywhereLabel] = {}

        for key in self._field_order():
            # A path, link target, owner or group is the server's text:
            # plain (a target "<img width=4000 ...>" was drawn), shown as
            # the pane shows a name (a bidi override is U+FFFD), and inside
            # the window - a path has no blank to wrap at and made the
            # dialog 1,964 px wide; the whole value is the tooltip.
            # Wrapped anywhere a word is wider than the window: a QLabel
            # wraps at blanks only and cut a long name off at the edge.
            label = WrapAnywhereLabel("", page)
            form.addRow(tr(key) + ":", label)
            self._value_labels[key] = label
            self._set_value(key, self._compute_field(key))

        # Only meaningful for directories on an expensive backend; for
        # anything else it stays hidden so the row does not suggest an
        # action that would do nothing.
        self._calc_btn = QPushButton(tr("Calculate"), page)
        self._calc_btn.setToolTip(tr("Walk the folder and total up its contents"))
        self._calc_btn.clicked.connect(self._start_size_walk)
        cheap = getattr(self._backend, "has_cheap_recursive_walk", False)
        self._calc_btn.setVisible((self._multi or self._item.is_dir) and not cheap)
        form.addRow("", self._calc_btn)
        return page

    def _set_value(self, key: str, text: str) -> None:
        label = self._value_labels[key]
        shown = defused(text)
        label.setText(shown)
        label.setToolTip(plain_tooltip(shown) if len(shown) > 60 else "")

    def _field_order(self) -> list[str]:
        if self._multi:
            return ["Selection", "Size", "Path", "Backend"]
        keys = ["Path", "Type"]
        if self._item.is_link:
            keys.append("Link target")
        keys += ["Size", "Owner", "Group", "Permissions", "Modified", "Accessed", "Created"]
        keys.append("Backend")
        return keys

    # -- field values ----------------------------------------------------

    def _compute_field(self, key: str) -> str:
        item = self._item
        if self._multi:
            if key == "Selection":
                return self._selection_text()
            if key == "Size":
                return self._summary_size_text()
        if key == "Path":
            return self._file_path
        if key == "Type":
            if item.is_link:
                return tr("Symlink")
            return tr("Folder") if item.is_dir else tr("File")
        if key == "Link target":
            return item.link_target or DASH
        if key == "Size":
            if self._size_override is not None:
                return self._override_size_text()
            if item.is_dir:
                # Not known until something walks the tree.
                return DASH
            return format_size(item.size)
        if key == "Owner":
            return item.owner or DASH
        if key == "Group":
            return item.group or DASH
        if key == "Permissions":
            # A mode of 0 means the protocol reported none, not "no
            # rights for anyone" — rendering --------- would be a lie.
            if not item.permissions:
                return DASH
            # As Permissions shows it: type, rwx with s/S/t/T, four digits.
            return f"{item.mode_str}  ({item.permissions & 0o7777:04o})"
        if key == "Modified":
            return _format_time(item.modified)
        if key == "Accessed":
            return _format_time(item.accessed)
        if key == "Created":
            return _format_time(item.created)
        if key == "Backend":
            from ui.format_utils import backend_label

            # "Backend: Local" in German (UX review round 9).
            name = getattr(self._backend, "name", None)
            return backend_label(name) if name else DASH
        return DASH

    def _selection_text(self) -> str:
        from core.fs_summary import describe

        if self._summary is None:
            return tr_n(len(self._items), "{n} item – not counted yet", "{n} items – not counted yet")
        return tr_n(len(self._items), "{n} item selected: {what}", "{n} items selected: {what}",
                    what=describe(self._summary))

    def _summary_size_text(self) -> str:
        if self._summary is None:
            return DASH
        total = format_size(self._summary.total_bytes)
        if self._summary.complete:
            return total
        # An incomplete walk must not present its total as a fact: it is
        # a floor, and it is wrong in the direction that matters —
        # somebody checking whether a copy fits is told yes.
        return tr("at least {size}").format(size=total)

    def general_fields(self) -> dict[str, str]:
        """The General tab as a mapping, in display order."""
        return {key: self._compute_field(key) for key in self._field_order()}

    # -- directory size --------------------------------------------------

    def _start_size_walk(self) -> None:
        if self._thread is not None:  # already running
            return
        self._calc_btn.setEnabled(False)
        self._set_value("Size", tr("calculating…"))

        self._thread = QThread(self)
        if self._multi:
            self._worker = _SummaryWorker(self._backend, self._file_path, self._items)
        else:
            self._worker = _SizeWorker(self._backend, self._file_path)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        if self._multi:
            self._worker.done.connect(self._on_summary_ready)
        else:
            self._worker.done.connect(self._on_size_ready)
        self._thread.start()

    def _on_summary_ready(self, summary: object) -> None:
        self._summary = summary
        self._set_value("Size", self._summary_size_text())
        self._set_value("Selection", self._selection_text())
        self._calc_btn.setEnabled(True)
        self._stop_thread(done=True)

    def _override_size_text(self) -> str:
        text = format_size(self._size_override)
        # Unreadable subfolders counted as zero: a floor, not the size (the
        # multi-selection summary said so; one folder did not).
        return text if self._size_complete else tr("at least {size}").format(size=text)

    def _on_size_ready(self, result) -> None:
        total, complete = result if isinstance(result, tuple) else (result, True)
        self._size_override = total
        self._size_complete = bool(complete)
        self._set_value("Size", self._override_size_text())
        self._calc_btn.setEnabled(True)
        self._stop_thread(done=True)

    def _stop_thread(self, *, done: bool = False) -> None:
        """Wind the worker down, and only forget it once it is really gone.

        Clearing ``self._thread`` while the walk is still running drops
        the last reference to a live QThread, which Qt punishes with
        "QThread: Destroyed while thread is still running" and an abort.
        On a large remote tree that is a realistic close-the-window
        crash, so the reference is kept and the thread is left to finish
        against a cancelled worker.
        """
        if self._thread is None:
            return
        if self._worker is not None:
            self._worker.cancel()
        self._thread.quit()
        if done:
            # The worker's run() has returned (its result is here): the
            # thread only leaves its event loop, at once.
            self._thread.wait(1000)
        # Handed over at once rather than waited for: wait(5000) froze the
        # window for 5 s when Close / Esc came during a slow walk. This
        # dialog is a child of the pane / the window, and destroying it
        # with the thread still running aborts the process; detached (a
        # no-op for a thread that is done) it ends on its own against a
        # cancelled worker, and a late `done` reaches nobody.
        if detach_running_thread(
            self._thread,
            *((self._worker.done,) if self._worker is not None else ()),
            keep=(self._worker,),
        ):
            log.warning(
                "properties: size walk for %s still running; leaving it to "
                "finish against a cancelled worker",
                self._file_path,
            )
            self._thread = None
            self._worker = None
            return
        self._thread = None
        self._worker = None

    def wait_for_size(self, timeout_ms: int = 5000) -> None:
        """Block until a running size walk has finished. For tests and
        for callers that need the total synchronously."""
        from PyQt6.QtCore import QCoreApplication, QDeadlineTimer, QEventLoop

        deadline = QDeadlineTimer(timeout_ms)
        while self._thread is not None and not deadline.hasExpired():
            # WaitForMoreEvents blocks until something actually happens
            # instead of spinning. A bare processEvents() loop pegs a
            # core for the whole wait, which on a slow remote walk is
            # seconds of a busy CPU doing nothing.
            QCoreApplication.processEvents(
                QEventLoop.ProcessEventsFlag.WaitForMoreEvents, 50
            )

    # -- lifecycle -------------------------------------------------------

    def _on_accept(self) -> None:
        if self._permissions is None:
            self.accept()
            return
        def applied(error) -> None:
            if error is None:
                self.accept()
                return
            QMessageBox.critical(self, tr("Permission Error"), tr(
                "Failed to change permissions:\n{error}").format(error=error))

        self._permissions.apply(applied)  # (in the background: a chmod is a round trip)

    def reject(self) -> None:  # noqa: D102 - Qt override
        self._stop_thread()
        super().reject()

    def accept(self) -> None:  # noqa: D102 - Qt override
        self._stop_thread()
        super().accept()


__all__ = ["PropertiesDialog", "format_size", "human_bytes", "DASH"]
