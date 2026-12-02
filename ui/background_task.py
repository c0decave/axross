"""Work the window must not wait for: run it on a worker, say so with a
busy note that has Cancel, and go on from its result.

Every long or remote call runs here - a file's read, a save's conflict
check and write, a rename batch, Deploy Key, a delete, a FUSE mount -
never in a wait that holds the window (ui.off_gui keeps only short local
ones, under Qt's own modality): a wait held every key and click for as
long as a stuck server took (release reviews N-H2, N-H3, N5-H1).

:func:`start` runs *work* on a daemon thread and returns at once. After
:data:`BUSY_AFTER_MS` a small non-modal window says what is going on and
offers Cancel; *then(result)* - or *failed(exc)* - runs on the GUI thread
when the work is done. A cancelled task drops its result (a late answer is
never applied); its thread, which may be stuck in a read, is left to end by
itself. *timeout* ends the wait for it (failed() is told a TimeoutError).
A *write* cannot be taken back: its Cancel only hides the note, and how it
ended is said either way. Where a cancel is not safe (*cancellable*
False), the note's Cancel says so and the work goes on. The caller keeps
the widget it works for disabled until then() / failed() ran.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable

from PyQt6 import sip
from PyQt6.QtCore import QObject, Qt, QTimer
from PyQt6.QtWidgets import QProgressDialog

from core.i18n import tr
from ui.plain_text import as_written

log = logging.getLogger(__name__)

#: After this long the busy note with Cancel shows.
BUSY_AFTER_MS = 400
#: How often the GUI thread looks for the result.
POLL_MS = 30
#: A note due while a question (a modal box) is up waits this long, again
#: and again, until it is gone.
MODAL_RETRY_MS = 150
#: The tasks running now (kept alive here; tests wait for them).
RUNNING: list["BackgroundTask"] = []


class BackgroundTask(QObject):
    """One piece of work on its way (see the module)."""

    def __init__(self, parent, work: Callable[[], object], then: Callable[[object], None], *,
                 text: str, title: str = "", failed: Callable[[BaseException], None] | None = None,
                 on_cancel: Callable[[], None] | None = None, serial: bool = False,
                 write: bool = False, timeout: float | None = None,
                 cancellable: bool = True) -> None:
        # (no Qt parent: a task whose owner goes must still be polled to end
        # - it is cancelled then, its data dropped; kept alive by RUNNING)
        super().__init__(None)
        self.work, self.then, self.failed, self.on_cancel = work, then, failed, on_cancel
        self.text, self.title = text, title
        #: Run on the one keyring worker, in order (see :func:`keyring_task`).
        self.serial = serial
        #: A write: Cancel only stops showing the note - the write goes on
        #: and its result is still reported (never lost without a word).
        self.write = write
        self.detached = False
        #: Seconds after which the task fails with a TimeoutError (its late
        #: result is dropped - a write's is still said when it comes).
        self.timeout = timeout
        #: False: Cancel only says it cannot be cancelled now.
        self.cancellable = cancellable
        self.started_at = 0.0
        self.timed_out = False
        self.state: dict = {"result": None}
        self.cancelled = False
        self.finished = False
        self.dialog: QProgressDialog | None = None
        self._owner = parent if isinstance(parent, QObject) else None
        self.timer = QTimer(self)
        self.timer.setInterval(POLL_MS)
        self.timer.timeout.connect(self._poll)
        self.busy_timer = QTimer(self)
        self.busy_timer.setSingleShot(True)
        self.busy_timer.timeout.connect(self._show_busy)

    def start(self, wait_ms: int = 0) -> bool:
        """Start the work. *wait_ms*: wait that long for it here first - a
        quick answer (a keyring already unlocked) is then handled at once,
        with no busy note and no event-loop pass in between; a slow one goes
        on in the background as usual."""
        state, work = self.state, self.work

        def run() -> None:
            try:
                state["result"] = ("done", work())
            except BaseException as exc:  # noqa: BLE001 - handed to the GUI thread
                state["result"] = ("error", exc)

        thread = None if self.serial else threading.Thread(
            target=run, name="background-task", daemon=True)
        try:
            if thread is not None:
                thread.start()
            else:
                done = _KEYRING.submit(run)
        except RuntimeError as exc:  # can't start new thread
            log.warning("%s could not start: %s", self.text, exc)
            self.finished = True
            self._fail(OSError(tr("no thread could be started for it (too many running?) – "
                                  "try again in a moment")))
            return False
        RUNNING.append(self)
        import time as _time

        self.started_at = _time.monotonic()
        if wait_ms > 0:
            if thread is not None:
                thread.join(wait_ms / 1000)
            else:
                done.wait(wait_ms / 1000)
            if state["result"] is not None:
                self._poll()  # (done already: then() runs now)
                return True
        self.timer.start()
        self.busy_timer.start(BUSY_AFTER_MS)
        return True

    def _show_busy(self) -> None:
        if self.finished or self.detached:
            return
        if self.dialog is not None and not sip.isdeleted(self.dialog):
            return  # (shown already: by a timeout before the busy delay)
        from PyQt6.QtWidgets import QApplication

        owner = self._owner if self._owner is not None and not sip.isdeleted(self._owner) else None
        if owner is not None and not owner.isWidgetType():
            owner = None
        modal = QApplication.activeModalWidget()
        if modal is not None and (owner is None or owner.window() is not modal):
            # A question is up (Delete during a decode): the note waits for
            # it - it lay over the box, and the clicks on its buttons were
            # lost (release review 0.15.186, N7-L4). (A modal dialog's own
            # task - Deploy Key - shows its note: that dialog is its window.)
            self.busy_timer.start(MODAL_RETRY_MS)
            return
        dialog = QProgressDialog(as_written(self.text + getattr(self, "_late", "")), tr("Cancel"),
                                 0, 0, owner)
        dialog.setWindowTitle(self.title or tr("Please Wait"))
        dialog.setWindowModality(Qt.WindowModality.NonModal)
        dialog.setAutoClose(False)
        dialog.setAutoReset(False)
        dialog.setMinimumDuration(0)
        dialog.canceled.connect(self.cancel)
        # (shown without taking the focus: a key typed after a double-click
        # - Space, Enter - must not land on its Cancel)
        dialog.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        dialog.show()
        self.dialog = dialog

    def cancel(self) -> None:
        """Stop waiting: the result, when it comes, is dropped. A write is
        not stopped (it cannot be): its note goes, its result is still
        reported when it comes."""
        if self.finished:
            return
        if not self.cancellable and not (self._owner is not None and sip.isdeleted(self._owner)):
            if self.dialog is not None and not sip.isdeleted(self.dialog):
                dialog = self.dialog
                dialog.blockSignals(True)
                dialog.reset()
                dialog.setRange(0, 0)
                dialog.blockSignals(False)
                # (one text through the markup guard: twice, its own markup showed)
                dialog.setLabelText(as_written(self.text + "\n\n" + tr(
                    "This cannot be cancelled now: it has to finish first.")))
                dialog.show()
            return
        if self.write and not (self._owner is not None and sip.isdeleted(self._owner)):
            self.detached = True
            self.busy_timer.stop()
            if self.dialog is not None and not sip.isdeleted(self.dialog):
                self.dialog.canceled.disconnect(self.cancel)
                self.dialog.close()
                self.dialog.deleteLater()
            self.dialog = None
            log.info("%s: goes on in the background", self.text)
            return
        self.cancelled = True
        self._finish()
        log.info("%s: cancelled", self.text)
        if self.on_cancel is not None:
            self.on_cancel()

    def _poll(self) -> None:
        if self.finished:
            return
        if self._owner is not None and sip.isdeleted(self._owner):
            if self.write:
                # A write whose window went: it still ends, and a failure is
                # still said - in a box of its own (never silently lost).
                self._owner, self.orphan = None, True
            else:
                self.cancel()  # its owner is gone: nobody takes the result
                return
        if self.dialog is not None and not sip.isdeleted(self.dialog) and self.dialog.wasCanceled():
            self.cancel()  # (QProgressDialog.cancel() from code does not emit canceled)
            if not self.write:
                return
        result = self.state["result"]
        if result is None:
            if self.timeout is not None and not self.timed_out:
                import time as _time

                if _time.monotonic() - self.started_at > self.timeout:
                    self._time_out()
            return
        self._finish()
        kind, value = result
        if getattr(self, "orphan", False):
            if kind == "done":
                log.info("%s: done (its window had closed)", self.text)
                return
            log.error("%s failed (its window had closed): %s", self.text, value)
            from PyQt6.QtWidgets import QMessageBox

            QMessageBox.warning(None, self.title or tr("Please Wait"), as_written(
                tr("{what} failed: {error}").format(what=self.text, error=value)))
            return
        if kind == "done":
            self.then(value)
        else:
            self._fail(value)

    def _time_out(self) -> None:
        """Past its timeout. A read: failed() is told a TimeoutError, and
        the late result is dropped. A write cannot be stopped: it is not
        given up - its note says that it takes long and goes on, its caller
        stays busy (no second run of it), and then() / failed() still run
        when it ends (a late success went unsaid and the widget took a
        second run meanwhile, N6-L4)."""
        self.timed_out = True
        if self.write:
            log.warning("%s: still running after %s s", self.text, self.timeout)
            # (a note the user hid - "goes on in the background" - stays hidden:
            # it came back at the timeout, N7-L6; how it ends is said either way)
            self._late = "\n\n" + tr(
                "It has taken more than {seconds} s; it goes on, and how it ends is "
                "said.").format(seconds=f"{self.timeout:g}")
            if not self.detached:
                self.busy_timer.stop()
                if self.dialog is None or sip.isdeleted(self.dialog):
                    self._show_busy()
            if self.dialog is not None and not sip.isdeleted(self.dialog):
                # (one text through the markup guard: twice, its own markup showed)
                self.dialog.setLabelText(as_written(self.text + self._late))
            return
        error = TimeoutError(tr("no answer within {seconds} s").format(
            seconds=f"{self.timeout:g}"))
        log.warning("%s: %s", self.text, error)
        self._finish()
        self._fail(error)

    def _fail(self, exc: BaseException) -> None:
        if self.failed is not None:
            self.failed(exc)
        else:
            log.warning("%s failed: %s", self.text, exc)

    def _finish(self) -> None:
        self.finished = True
        self.state = {"result": None}  # (the result - a font's bytes - not kept)
        self.timer.stop()
        self.busy_timer.stop()
        if self.dialog is not None and not sip.isdeleted(self.dialog):
            self.dialog.canceled.disconnect(self.cancel)
            self.dialog.close()
            self.dialog.deleteLater()
        self.dialog = None
        if self in RUNNING:
            RUNNING.remove(self)


def start(parent, work: Callable[[], object], then: Callable[[object], None], *, text: str,
          title: str = "", failed: Callable[[BaseException], None] | None = None,
          on_cancel: Callable[[], None] | None = None, wait_ms: int = 0, serial: bool = False,
          write: bool = False, timeout: float | None = None,
          cancellable: bool = True) -> BackgroundTask | None:
    """Run *work()* on a worker; *then(result)* / *failed(exc)* on the GUI
    thread (see the module). *wait_ms*: a quick answer within that long is
    handled at once (BackgroundTask.start). Returns the task (``cancel()``
    stops waiting), or None when no thread could be started (*failed* was
    told)."""
    task = BackgroundTask(parent, work, then, text=text, title=title, failed=failed,
                          on_cancel=on_cancel, serial=serial, write=write, timeout=timeout,
                          cancellable=cancellable)
    return task if task.start(wait_ms) else None


def keyring_task(parent, work: Callable[[], object], then: Callable[[object], None] | None = None,
                 *, text: str, title: str = "", failed: Callable[[BaseException], None] | None = None,
                 on_cancel: Callable[[], None] | None = None,
                 write: bool = False) -> BackgroundTask | None:
    """*work()* that reads or writes the keyring: never on the GUI thread.
    On the one keyring worker, in order (a write before a read sees it);
    waited for KEYRING_WAIT_MS in place - an unlocked keyring answers
    sooner, and then() runs at once - else in the background with a busy
    note. A read's Cancel drops its result; a *write* cannot be stopped:
    its Cancel only hides the note, and then() / failed() still tell how it
    ended."""
    return start(parent, work, then or (lambda _result: None), text=text, title=title,
                 failed=failed, on_cancel=on_cancel, wait_ms=KEYRING_WAIT_MS, serial=True,
                 write=write)


class _SerialWorker:
    """One daemon thread that runs the keyring's work in the order it is
    handed in: a write (a profile saved with its password) and the read of
    a connect right after it never cross - the connect reads the new
    secret. (A keyring that does not answer holds this queue, and only it.)"""

    def __init__(self) -> None:
        import queue

        self._jobs: "queue.Queue" = queue.Queue()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def submit(self, fn) -> threading.Event:
        done = threading.Event()
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="keyring", daemon=True)
                self._thread.start()
            self._jobs.put((fn, done))
        return done

    def _run(self) -> None:
        while True:
            fn, done = self._jobs.get()
            try:
                fn()
            finally:
                done.set()


_KEYRING = _SerialWorker()


class FocusKeeper:
    """The keyboard focus kept across disabling a part of a window: Qt moves
    the focus out of a widget that is disabled - to the next one in the
    focus chain (the other pane's list) or nowhere - and enabling it again
    does not give it back; every key after an editor's Ctrl+S was lost, and
    the arrows and Delete after New Symlink went to the other pane (release
    review 0.15.186, N6-H1).

    ``keeper = FocusKeeper(part)`` before ``part.setEnabled(False)``,
    ``keeper.disabled()`` right after it, ``keeper.restore()`` after
    enabling it again: the focus goes back to the widget that had it - if
    it is still there and the focus is where Qt put it then, or nowhere (a
    focus the user moved meanwhile is left alone)."""

    def __init__(self, part, fallback=None) -> None:
        from PyQt6.QtWidgets import QApplication

        focus = QApplication.focusWidget()
        inside = focus is not None and (focus is part or part.isAncestorOf(focus))
        self._focus = focus if inside else None
        #: Where the focus goes when the widget that had it cannot take it
        #: back (a Save button disabled after the save: it went on to Close,
        #: and Return closed the dialog, N7-L2).
        self._fallback = fallback
        self._moved_to = None

    def disabled(self) -> None:
        from PyQt6.QtWidgets import QApplication

        self._moved_to = QApplication.focusWidget()

    def restore(self) -> None:
        from PyQt6.QtWidgets import QApplication

        focus = self._focus
        if focus is None or sip.isdeleted(focus):
            return
        now = QApplication.focusWidget()
        if now is not None and now is not self._moved_to and now is not focus:
            return  # (the user moved it meanwhile)
        for widget in (focus, self._fallback):
            if widget is not None and not sip.isdeleted(widget) and widget.isVisible() \
                    and widget.isEnabled():
                widget.setFocus(Qt.FocusReason.OtherFocusReason)
                return


def close_while_saving(parent, what: str, more: str = "") -> bool:
    """A close (or Quit) while *what* is still being saved: asked - "Close
    Anyway" (True: the file stays as it was unless the write ends before
    axross does) or "Keep Waiting". A save to a server that never answers
    left no way out for its whole time limit (release review 0.15.186,
    N6-L3). *more*: said after it (what is asked next)."""
    from PyQt6.QtWidgets import QMessageBox

    from ui.plain_text import plain_message

    text = tr(
        "{what} is still being saved. Close anyway? The file stays as it was unless the "
        "write ends before axross does.").format(what=what)
    box = plain_message(parent, QMessageBox.Icon.Warning, tr("Still Saving"),
                        text + ("\n\n" + more if more else ""), QMessageBox.StandardButton.NoButton)
    anyway = box.addButton(tr("Close &Anyway"), QMessageBox.ButtonRole.DestructiveRole)
    keep = box.addButton(tr("&Keep Waiting"), QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(keep)
    box.exec()
    return box.clickedButton() is anyway


def keyring_call(fn: Callable[[], object], timeout: float | None = None) -> object:
    """*fn()* on the one keyring worker, waited for here - for a worker
    thread of its own (the voice input's recognition, a model listing, an
    MCP test, a terminal's connect) that reads the keyring: in order with
    the queued writes, so it never reads an old secret a save is about to
    replace (N4-L11). Never on the GUI thread. Raises what *fn* raised, or
    TimeoutError past *timeout*."""
    if threading.current_thread() is threading.main_thread():
        raise RuntimeError("keyring_call() waits: not on the GUI thread (keyring_task())")
    if threading.current_thread() is _KEYRING._thread:  # noqa: SLF001
        return fn()  # (already in order: on the keyring worker)
    out: dict = {}

    def run() -> None:
        try:
            out["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - raised in the caller
            out["error"] = exc

    if not _KEYRING.submit(run).wait(timeout):
        raise TimeoutError("the keyring did not answer")
    if "error" in out:
        raise out["error"]
    return out.get("value")


def pending_writes() -> list["BackgroundTask"]:
    """The keyring writes not done yet (a cancelled note's too: they go on)."""
    return [task for task in RUNNING if task.write and task.serial and not task.finished]


#: How long a keyring read is waited for in place before it goes on in the
#: background with a busy note: an unlocked keyring answers far sooner, so
#: the usual open stays as it was; a locked or hung one never holds more.
KEYRING_WAIT_MS = 150


__all__ = ["BUSY_AFTER_MS", "BackgroundTask", "KEYRING_WAIT_MS", "RUNNING", "keyring_call",
           "FocusKeeper", "keyring_task", "pending_writes",
           "start"]
