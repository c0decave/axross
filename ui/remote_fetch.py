"""Fetch a file of another backend for a viewer, without holding the window.

:func:`fetch_then` is how the pane (and the image viewer's Prev / Next)
gets a local file for a viewer that needs one (core.open_dispatch's
NEEDS_LOCAL_COPY): a local file is handed over at once, where it is; a
file of any other backend is copied (core.remote_open.fetch) on a worker
thread while a progress window says how far it is and offers Cancel. A
file past the viewer's cap (the image decoder's, else
core.remote_open.FETCH_LIMIT) is refused before a byte is read; one past
:data:`core.remote_open.CONFIRM_BYTES` only after a question - also when
the listing gave no size (Find Files on a remote archive): the server is
asked for it first, and a copy is never let past CONFIRM_BYTES without the
yes (the question comes when it gets there). A second open of the same
file while its copy is on the way joins that one. The GUI thread only polls
a few numbers: a server that stalls holds nothing but the progress bar.

*then(local_path, copy)* is called on the GUI thread with the copy
(core.remote_open.PrivateCopy, None for a local file); it owns the copy
from then on and removes it (``copy.cleanup()``) when its viewer is done.
"""

from __future__ import annotations

import logging
import threading

from PyQt6 import sip
from PyQt6.QtCore import QObject, Qt, QTimer
from PyQt6.QtWidgets import QMessageBox, QProgressDialog

from core import remote_open as RO
from core.i18n import tr
from core.remote_name import sanitize_for_display
from ui.plain_text import as_written

log = logging.getLogger(__name__)

#: Every fetch running now (kept alive here; tests wait for them).
RUNNING: list["RemoteFetch"] = []
#: How often the GUI thread looks at the worker's numbers.
POLL_MS = 100


def is_local(backend) -> bool:
    """Whether *backend*'s paths are paths of the local disk (LocalFS and
    the mounts the registry flags local): opened where they are, never
    copied. The same test as the image decoder's gate (core.previews,
    which asks core.remote_open too - imported here without that module's
    image decoder, for a menu on the GUI thread)."""
    from core.remote_open import is_local_backend

    return is_local_backend(backend)


def _size_text(n: int) -> str:
    from core.system_info import human_bytes

    return human_bytes(n)


class RemoteFetch(QObject):
    """One copy on its way (see the module). :meth:`cancel` stops it; the
    worker removes what it wrote."""

    def __init__(self, parent, backend, path: str, name: str, size: int | None, then, *,
                 limit: int, failed=None, confirmed: bool = False) -> None:
        super().__init__(parent)
        self.backend, self.path, self.name, self.size = backend, path, name, size
        self.then, self.failed, self.limit = then, failed, limit
        #: The user said yes to a copy past CONFIRM_BYTES (or none is asked).
        self.confirmed = confirmed or limit <= RO.CONFIRM_BYTES
        self.key = _job_key(backend, path, then)
        self.state: dict = {"done": 0, "result": None}
        self.cancelled = threading.Event()
        self.finished = False
        shown = sanitize_for_display(name)
        self.dialog = QProgressDialog(
            as_written(tr("Fetching {name} for the viewer…").format(name=shown)),
            tr("Cancel"), 0, 1000, parent)
        self.dialog.setWindowTitle(tr("Opening {name}").format(name=shown))
        self.dialog.setWindowModality(Qt.WindowModality.NonModal)
        self.dialog.setMinimumDuration(400)
        self.dialog.setAutoClose(False)
        self.dialog.setAutoReset(False)
        self.dialog.setValue(0)  # starts the minimum-duration clock
        self.dialog.canceled.connect(self.cancel)
        self.timer = QTimer(self)
        self.timer.setInterval(POLL_MS)
        self.timer.timeout.connect(self._poll)

    def start(self) -> bool:
        """Start the copy; False (said, nothing running) when no thread can
        be started."""
        state, cancelled = self.state, self.cancelled
        backend, path, name, size, limit = self.backend, self.path, self.name, self.size, self.limit
        confirmed = self.confirmed
        job = self

        def stop() -> bool:
            # The owner gone (a viewer closed, a pane removed) takes this
            # object with it: the worker stops and removes what it fetched.
            # (Not a slot on destroyed: a Python slot run while Qt deletes
            # the object - in a garbage collection - crashed the process.)
            if sip.isdeleted(job):
                cancelled.set()
            return cancelled.is_set()

        def report(done: int, _total: int) -> None:
            state["done"] = done

        def run() -> None:
            known = size
            if known is None and not confirmed:
                # A size the listing did not give (Find Files on a remote
                # archive, an open with no item): asked of the server first,
                # so a large file gets the question a double-click gets.
                known = _stat_size(backend, path)
                if known is not None and known > RO.CONFIRM_BYTES:
                    state["result"] = ("ask", known)
                    return
            # Not confirmed: copied up to CONFIRM_BYTES only, whatever the
            # size said (unknown, or a listing that is out of date); past
            # them the question comes.
            cap = limit if confirmed else min(limit, RO.CONFIRM_BYTES)
            try:
                copy = RO.fetch(backend, path, name, limit=cap, size=known,
                                cancelled=stop, progress=report)
            except RO.CopyTooLarge as exc:
                state["result"] = (("ask", None) if cap < limit else ("error", exc))
                return
            except BaseException as exc:  # noqa: BLE001 - handed to the GUI thread
                state["result"] = ("error", exc)
                return
            if stop():  # given up meanwhile: nobody takes it
                copy.cleanup()
                state["result"] = ("error", RO.CopyStopped())
                return
            state["result"] = ("done", copy)

        try:
            threading.Thread(target=run, name="remote-fetch", daemon=True).start()
        except RuntimeError as exc:  # can't start new thread: said, not raised into Qt
            log.warning("Fetching %s could not start: %s", self.name, exc)
            self.finished = True
            if not sip.isdeleted(self.dialog):
                self.dialog.canceled.disconnect(self.cancel)
                self.dialog.close()
                self.dialog.deleteLater()
            self._say_failed(OSError(tr("no thread could be started for it (too many "
                                        "running?) – try again in a moment")))
            return False
        RUNNING.append(self)
        self.timer.start()
        return True

    def cancel(self) -> None:
        """Stop: the window closes now, the worker cleans up when its read
        returns."""
        self.cancelled.set()
        self._finish()

    def _poll(self) -> None:
        if self.finished:
            return
        result = self.state["result"]
        if result is None:
            if self.size and not sip.isdeleted(self.dialog):
                self.dialog.setValue(min(1000, self.state["done"] * 1000 // max(1, self.size)))
                self.dialog.setLabelText(as_written(tr(
                    "Fetching {name} for the viewer… {done} of {total}").format(
                        name=sanitize_for_display(self.name),
                        done=_size_text(self.state["done"]), total=_size_text(self.size))))
            return
        self._finish()
        kind, value = result
        if kind == "ask":
            self._ask_then_fetch(value)
            return
        if kind == "done":
            try:
                self.then(value.path, value)
            except Exception:
                value.cleanup()
                raise
            return
        if isinstance(value, RO.CopyStopped):
            log.info("Fetching %s was cancelled", self.name)
            return
        self._say_failed(value)

    def _ask_then_fetch(self, size: int | None) -> None:
        """The copy is past CONFIRM_BYTES (*size*, None: not known how far):
        asked, as for a file whose size the listing gave; on a yes fetched
        anew, the whole of it (up to the limit)."""
        parent = self.parent()
        parent = parent if isinstance(parent, QObject) and not sip.isdeleted(parent) else None
        if size is not None and size > self.limit:
            self._say_failed(RO.CopyTooLarge(size, self.limit))
            return
        if not _confirm(parent, self.name, size):
            return
        job = RemoteFetch(parent, self.backend, self.path, self.name, size, self.then,
                          limit=self.limit, failed=self.failed, confirmed=True)
        job.start()

    def _say_failed(self, exc: BaseException) -> None:
        if self.failed is not None:
            self.failed(exc)
            return
        parent = self.parent()
        if isinstance(exc, RO.CopyTooLarge):
            text = too_large_text(self.name, exc.size, self.limit)
        else:
            text = tr("{name} could not be fetched:\n{error}").format(
                name=sanitize_for_display(self.name), error=exc)
        log.warning("Fetching %s failed: %s", self.name, exc)
        QMessageBox.warning(parent if isinstance(parent, QObject) else None,
                            tr("Cannot Open"), as_written(text))

    def _finish(self) -> None:
        if self.finished:
            return
        self.finished = True
        self.timer.stop()
        if not sip.isdeleted(self.dialog):
            self.dialog.canceled.disconnect(self.cancel)
            self.dialog.close()
            self.dialog.deleteLater()
        if self in RUNNING:
            RUNNING.remove(self)


def too_large_text(name: str, size: int, limit: int) -> str:
    return tr("{name} is {size}; a copy for the viewer may have {limit} at most.").format(
        name=sanitize_for_display(name), size=_size_text(size), limit=_size_text(limit))


def fetch_then(parent, backend, path: str, name: str, size: int | None, then, *,
               limit: int | None = None, failed=None) -> RemoteFetch | None:
    """*then(local_path, copy)* once *path* of *backend* is a local file
    (see the module): at once for a local backend (copy None); else after
    a private copy was fetched. *limit* is the viewer's own cap (the image
    decoder's); without one :data:`core.remote_open.FETCH_LIMIT`.
    Returns the running fetch, or None when nothing runs (local, refused,
    the user said no)."""
    if is_local(backend):
        then(path, None)
        return None
    limit = RO.FETCH_LIMIT if limit is None else limit
    if size is not None and size > limit:
        text = too_large_text(name, size, limit)
        if failed is not None:
            failed(RO.CopyTooLarge(size, limit))
        else:
            QMessageBox.information(parent, tr("File Too Large"), as_written(text))
        return None
    key = _job_key(backend, path, then)
    for running in RUNNING:
        if running.key == key and not running.finished:
            # A second double-click while the first fetch runs: that one
            # goes on (and comes to the front), no second copy starts.
            if not sip.isdeleted(running.dialog) and running.dialog.isVisible():
                running.dialog.raise_()
            return running
    if size is not None and size > RO.CONFIRM_BYTES and not _confirm(parent, name, size):
        return None
    job = RemoteFetch(parent, backend, path, name, size, then, limit=limit, failed=failed,
                      confirmed=size is not None and size > RO.CONFIRM_BYTES)
    return job if job.start() else None


def _job_key(backend, path: str, then) -> tuple:
    """What makes two fetches the same: the backend, the path and what is
    done with the copy (the opener's function - not its closure)."""
    return (id(backend), path, getattr(then, "__qualname__", repr(type(then))))


def _stat_size(backend, path: str) -> int | None:
    """The size of *path* as the backend says (None: it cannot say). On
    the fetch's worker."""
    try:
        size = getattr(backend.stat(path), "size", None)
    except Exception:  # noqa: BLE001 - the copy finds out what is wrong
        return None
    return size if isinstance(size, int) and size >= 0 else None


def _confirm(parent, name: str, size: int | None) -> bool:
    shown = sanitize_for_display(name)
    if size is None:
        text = tr("{name} is larger than {size}. To show it, a copy is fetched to this "
                  "computer first. Fetch all of it?").format(
                      name=shown, size=_size_text(RO.CONFIRM_BYTES))
    else:
        text = tr("{name} is {size}. To show it, a copy is fetched to this computer "
                  "first. Fetch it?").format(name=shown, size=_size_text(size))
    answer = QMessageBox.question(
        parent, tr("Fetch a Large File?"), as_written(text),
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No)
    return answer == QMessageBox.StandardButton.Yes
