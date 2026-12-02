"""Delete and drag-out for the image and the media viewer.

A viewer shows files of the pane it was opened from. Delete removes the
shown file after a question; a drag carries the pane transfer payload of
that pane (``FilePaneWidget._encode_transfer_payload``), so a drop on any
pane runs the same move / copy as a drag that started in the pane: Ctrl
copies, anything else moves, the destination is checked for conflicts,
and a move removes the source only after the copy arrived.

The drag's MoveAction only says the drop was accepted: the destination
check, a conflict question and the transfer run afterwards and may be
cancelled or fail. :class:`MoveWatch` therefore takes a moved file out of
a viewer only once the source pane's next listing shows it is gone.

A viewer without a pane (opened on its own) offers no drag: the drop
side resolves the source by its pane and would refuse it anyway. A pane
that was closed while the viewer stayed open counts as no pane
(:func:`live_pane`).
"""

from __future__ import annotations

import logging
from collections.abc import Callable

from PyQt6 import sip
from PyQt6.QtCore import QEvent, QObject, QPoint, Qt
from PyQt6.QtGui import QDrag
from PyQt6.QtWidgets import QApplication, QMessageBox, QWidget
from core.i18n import tr

log = logging.getLogger("ui.viewer_file_actions")

#: A delete or move to the trash from a viewer, at most (s).
DELETE_TIMEOUT_S = 120.0


def owning_pane(widget: QWidget | None):
    """The FilePaneWidget *widget* is (or lies) inside, else None."""
    from ui.file_pane import FilePaneWidget

    while widget is not None:
        if isinstance(widget, FilePaneWidget):
            return widget
        widget = widget.parentWidget()
    return None


def live_pane(pane):
    """*pane*, or None when there is none or it was closed (deleted) while
    the viewer stayed open: its payload would name a pane the drop side
    cannot find, and a refresh of it raises RuntimeError."""
    if pane is None or sip.isdeleted(pane):
        return None
    return pane


def _name(backend, path: str) -> str:
    try:
        return backend.basename(path) if hasattr(backend, "basename") else path.rsplit("/", 1)[-1]
    except Exception:  # noqa: BLE001 - a name for a label only
        return path.rsplit("/", 1)[-1]


def start_file_drag(source: QWidget, backend, path: str, pane) -> Qt.DropAction:
    """Drag *path* out of a viewer as if from *pane*. Returns what the
    drop did: MoveAction, CopyAction, or IgnoreAction (refused / no pane)."""
    pane = live_pane(pane)
    if pane is None:
        return Qt.DropAction.IgnoreAction
    from ui.file_pane import TRANSFER_MIME_TYPE, drag_pixmap
    from ui.remote_drag import drag_mime

    # A remote file reaches another program as its local copy, fetched in
    # the background once it asks (ui.remote_drag).
    item = next((i for i in pane._model_items() if pane._safe_item_path(i, warn=False) == path),
                None)  # noqa: SLF001
    size = item.size if item is not None else 0
    mtime = item.modified if item is not None else None
    mime = drag_mime(backend, [(path, _name(backend, path), size, mtime)],
                     say=getattr(pane, "status_message", None), parent=source)
    mime.setData(TRANSFER_MIME_TYPE, pane._encode_transfer_payload([path]))  # noqa: SLF001
    drag = QDrag(source)
    drag.setMimeData(mime)
    drag.setPixmap(drag_pixmap([_name(backend, path)], dirs=0))
    drag.setHotSpot(QPoint(0, 0))
    result = drag.exec(
        Qt.DropAction.CopyAction | Qt.DropAction.MoveAction, Qt.DropAction.MoveAction
    )
    log.debug("Viewer drag of %s finished with %s", path, result)
    return result


def delete_file(parent: QWidget, backend, path: str, pane, *, permanent: bool = False,
                then=None) -> bool | None:
    """Ask, then move *path* to the trash - as Del in the pane does - or,
    with *permanent* (Shift+Del) or where the connection has no trash,
    delete it for good after a question that says so - in the background.
    False when it was not asked for (a No); else None, and *then(gone)*
    once it has ended (the pane is refreshed)."""
    from core import trash as T
    from ui.file_pane import _shown_name
    from ui.plain_text import as_written

    to_trash = not permanent and T.supports_trash(backend)
    name = _name(backend, path)
    shown, shown_path = _shown_name(name), _shown_name(path)
    shared = T.shared_trash_folder(backend) if to_trash else None
    if shared is not None:
        # A share's trash keeps its own permissions, not the folder's the
        # file was in: said as in the pane, with Delete Permanently as the
        # other way (after its own question).
        from ui import shared_trash as ST

        title = tr("Move to Trash")
        answer = ST.ask_move_to_shared_trash(
            parent, title, tr("Move {name} to the trash?\n{path}").format(name=shown, path=shown_path),
            shared)
        if answer is None or (parent is not None and sip.isdeleted(parent)):
            return False
        if answer == ST.DELETE:
            return delete_file(parent, backend, path, pane, permanent=True, then=then)
    else:
        if to_trash:
            title = tr("Move to Trash")
            text = tr("Move {name} to the trash?\n{path}").format(name=shown, path=shown_path)
            default = QMessageBox.StandardButton.Yes
        else:
            title = tr("Delete Permanently")
            text = tr("Delete {name} permanently? This cannot be undone.\n{path}").format(
                name=shown, path=shown_path)
            default = QMessageBox.StandardButton.No
        reply = QMessageBox.question(
            parent,
            title,
            as_written(text),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            default,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return False
    from ui.production_gate import confirm_production

    # The pane's Delete asks a production connection's countdown; the
    # viewer's Delete removes the same file and asks it too.
    what = (tr("move {path} to the trash") if to_trash else tr("delete {path}")).format(path=path)
    if not confirm_production(parent, backend, what):
        return False
    # A server round trip: in the background (a wait held every key and
    # click while the server answered, release review 0.15.186, N5-H1);
    # *then(True)* once it is gone. A delete under way cannot be taken back:
    # the note's Cancel only hides it, and how it ended is said either way.
    from ui import background_task

    def removed(_result) -> None:
        log.info("%s: %s", "Trashed" if to_trash else "Deleted", path)
        live = live_pane(pane)
        if live is not None:
            live.refresh_after_change()
        if then is not None:
            then(True)

    def failed(exc: BaseException) -> None:
        log.error("%s failed for %s: %s", "Trash" if to_trash else "Delete", path, exc)
        text = (tr("Could not move {name} to the trash:\n{error}") if to_trash
                else tr("Could not delete {name}:\n{error}"))
        QMessageBox.warning(
            None if parent is None or sip.isdeleted(parent) else parent, title,
            as_written(text.format(name=shown, error=str(exc))),
        )
        if then is not None:
            then(False)

    work = (lambda: T.trash(backend, path)) if to_trash else (lambda: backend.remove(path))
    task = background_task.start(
        parent, work, removed, failed=failed, write=True, timeout=DELETE_TIMEOUT_S,
        text=(tr("Moving {name} to the trash…") if to_trash else tr("Deleting {name}…")).format(
            name=shown), title=title)
    if task is None and then is not None:
        then(False)
    return None


class MoveWatch(QObject):
    """Tells a viewer when a file it saw dragged off as a move is gone.

    *gone(path)* is called once the backend no longer has *path*, checked
    whenever the source pane shows a listing - the main window refreshes
    it when the move has finished. A file that is still there (the
    conflict prompt was cancelled, the transfer failed) stays in the
    viewer. A child of the viewer: the watch ends with it.
    """

    def __init__(self, owner: QObject, backend, pane, gone: Callable[[str], None]) -> None:
        super().__init__(owner)
        self._backend = backend
        self._gone = gone
        self._pending: list[str] = []
        self._job = None
        self._again = False
        pane = live_pane(pane)
        if pane is not None:
            pane.path_changed.connect(self._check)

    def watch(self, path: str) -> None:
        if path not in self._pending:
            self._pending.append(path)

    def _check(self, *_args, again: bool = False) -> None:
        """Ask the backend about the watched files - on a worker: an
        exists() per file at every listing of the source pane held the
        window for the round trips (ScanJob); gone() follows here."""
        if not self._pending:
            return
        from ui.scan_job import ScanJob

        if self._job is None:
            self._job = ScanJob(self)
            self._job.finished.connect(self._checked)
        elif self._job.running and not again:
            self._again = True  # once this check is done
            return
        backend, paths = self._backend, list(self._pending)

        def look(_cancelled, _report) -> list[str]:
            gone = []
            for path in paths:
                try:
                    if backend.exists(path) is False:
                        gone.append(path)
                except Exception as exc:  # noqa: BLE001 - unknown: keep showing it
                    log.debug("Viewer: cannot check the moved %s: %s", path, exc)
            return gone

        self._job.start(look, replace=True)

    def _checked(self, kind: str, gone, cancelled: bool) -> None:
        if kind == "done" and not cancelled:
            for path in gone:
                if path in self._pending:
                    self._pending.remove(path)
                    self._gone(path)
        if self._again:
            # Its result is in: replacing the job (its thread may not have
            # ended yet, so running is still True) loses nothing.
            self._again = False
            self._check(again=True)


class DragOut(QObject):
    """Starts a file drag when the left button moves past the drag
    distance on *widget*. *path_at(pos)* names the file under the press
    (None: no drag there), *allowed()* can veto (a zoomed image pans),
    *done(path, action)* hears how the drop went."""

    def __init__(
        self,
        widget: QWidget,
        backend,
        pane,
        path_at: Callable[[QPoint], str | None],
        done: Callable[[str, Qt.DropAction], None],
        allowed: Callable[[], bool] = lambda: True,
    ) -> None:
        super().__init__(widget)
        self._widget = widget
        self._backend = backend
        self._pane = pane
        self._path_at = path_at
        self._done = done
        self._allowed = allowed
        self._press: QPoint | None = None
        widget.installEventFilter(self)

    def eventFilter(self, watched, event) -> bool:
        kind = event.type()
        if kind == QEvent.Type.MouseButtonPress and event.button() == Qt.MouseButton.LeftButton:
            self._press = event.position().toPoint()
        elif kind == QEvent.Type.MouseButtonRelease:
            self._press = None
        elif kind == QEvent.Type.MouseMove and self._press is not None:
            if not event.buttons() & Qt.MouseButton.LeftButton:
                self._press = None
                return False
            moved = (event.position().toPoint() - self._press).manhattanLength()
            if moved < QApplication.startDragDistance():
                return False
            press, self._press = self._press, None
            if live_pane(self._pane) is None or not self._allowed():
                return False
            path = self._path_at(press)
            if not path:
                return False
            action = start_file_drag(self._widget, self._backend, path, self._pane)
            self._done(path, action)
            return True
        return False


__all__ = [
    "DragOut",
    "MoveWatch",
    "delete_file",
    "live_pane",
    "owning_pane",
    "start_file_drag",
]
