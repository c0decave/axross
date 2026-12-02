"""Wait for a short call without freezing the window - with Qt's own
modality, never by eating events.

Some short actions must finish before their caller goes on (a search
through the text, a local decode, a small export): :func:`run_off_gui`
runs the call on a worker thread and returns its result, or raises its
exception, here.

* At once - before any event is processed - a window-modal note says what
  is being waited for and offers Cancel. (Shown later, it dropped the keys
  typed before it: Qt discards input that reaches a window a modal note
  blocks by then, N6-M1. With the note up, a key goes to the note: refused
  where it is seen, never lost without a sign.) It runs the wait's own
  event loop: the windows paint, the
  window manager is answered, the note and dialogs opened meanwhile (a
  host-key question, a passphrase) take input, and Qt's modality - not a
  filter of ours - keeps the caller's window from taking any until the
  wait is over. Other windows stay usable.
* *timeout* ends every wait: :class:`GaveUp` (a TimeoutError) - also one
  whose application quits meanwhile (its event loop answers no more).
* Cancel ends it with :class:`Cancelled` - which is no OSError, so no
  caller takes it for an I/O error and goes on as if nothing had been
  asked (the editor skipped its conflict check, N5-M1). Each caller says
  what a cancel means; where it cannot be cancelled safely
  (*cancellable* False) the note's Cancel says so and the wait goes on.

The call left behind by a cancel or a timeout ends by itself; its result
is dropped.

Long or remote calls never wait here: they run in the background with a
completion callback (ui.background_task), their action refused while
they are pending (release review 0.15.186, N5-H1, N5-H2, N6-H1): an event filter
that held input for every wait dropped the real keys and clicks at the
window, the note's Cancel among them, and killed every dialog opened
during a wait.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import TypeVar

from PyQt6 import sip
from PyQt6.QtCore import QCoreApplication, QEventLoop, QObject, Qt, QTimer, pyqtSignal

log = logging.getLogger(__name__)

T = TypeVar("T")

#: How long the GUI thread waits for the call before the modal note shows
#: (ms): not at all - any wait before it lost the keys typed in it (N6-M1).
MODAL_AFTER_MS = 0
#: Kept for callers that ask how soon a wait is shown.
BUSY_CURSOR_AFTER_MS = MODAL_AFTER_MS
#: The longest wait when its caller names none (s).
DEFAULT_TIMEOUT = 120.0


class GaveUp(TimeoutError):
    """The wait's *timeout* passed before the call came back: it was left
    to end by itself and its result is dropped."""


class Cancelled(Exception):
    """The user cancelled the wait (the note's Cancel). Deliberately no
    OSError: every caller says what a cancel means for it."""


class _Done(QObject):
    """Emitted from the worker; delivered (queued) in the waiting thread."""

    done = pyqtSignal()


def _owner_window(parent):
    from PyQt6.QtWidgets import QApplication, QWidget

    if isinstance(parent, QWidget) and not sip.isdeleted(parent) and parent.window().isVisible():
        return parent.window()
    # (a hidden owner - a pane detached to be closed - blocks nothing: the
    # note is modal to the window the user sees, N6-L2)
    return QApplication.activeWindow()


def _note(parent, text: str, cancellable: bool, cancel_refused: str, on_cancel):
    """The window-modal note with Cancel (a QProgressDialog: its own label
    and button, nothing filtered)."""
    from PyQt6.QtWidgets import QProgressDialog

    from core.i18n import tr

    from PyQt6.QtWidgets import QPushButton

    owner = _owner_window(parent)
    dialog = QProgressDialog(text or tr("Waiting for the answer…"), tr("Cancel"), 0, 0, owner)
    # (a click or Esc cancels - a key typed for the window before the note
    # came up never does: the button takes no focus and is no default)
    cancel_button = QPushButton(tr("Cancel"))
    cancel_button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
    cancel_button.setAutoDefault(False)
    dialog.setCancelButton(cancel_button)
    dialog.setWindowTitle(tr("Please Wait"))
    dialog.setWindowModality(Qt.WindowModality.WindowModal if owner is not None
                             else Qt.WindowModality.ApplicationModal)
    dialog.setAutoClose(False)
    dialog.setAutoReset(False)
    dialog.setMinimumDuration(0)

    def cancel() -> None:
        if cancellable:
            on_cancel()
            return
        # (it cannot be stopped safely now: said, and the wait goes on)
        dialog.setLabelText((text + "\n\n" if text else "") + (cancel_refused or tr(
            "This cannot be cancelled now: it has to finish first.")))
        dialog.blockSignals(True)
        dialog.reset()  # (wasCanceled() cleared)
        dialog.setRange(0, 0)
        dialog.blockSignals(False)
        dialog.show()

    dialog.canceled.connect(cancel)
    return dialog


def run_off_gui(fn: Callable[[], T], *, status: Callable[[str], None] | None = None,
                text: str = "", timeout: float | None = DEFAULT_TIMEOUT, parent=None,
                cancellable: bool = True, cancel_refused: str = "") -> T:
    """``fn()`` run on a worker thread; its result, or its exception raised
    here (see the module). Anywhere but the GUI thread it simply runs
    ``fn()``. *status(text)* is told *text* while the note shows and ""
    afterwards. *parent*: the widget whose window the note is modal to
    (else the active window). Raises :class:`Cancelled` on Cancel (unless
    *cancellable* is False: then the note says *cancel_refused*) and
    :class:`GaveUp` once *timeout* seconds passed."""
    app = QCoreApplication.instance()
    if app is None or threading.current_thread() is not threading.main_thread():
        return fn()
    outcome: dict = {}
    signal = _Done()
    loop = QEventLoop()
    signal.done.connect(loop.quit, Qt.ConnectionType.QueuedConnection)

    def work() -> None:
        try:
            outcome["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - raised in the caller
            outcome["error"] = exc
        finally:
            try:
                signal.done.emit()
            except RuntimeError:  # pragma: no cover - the waiting side is gone
                pass

    def finished() -> bool:
        return "value" in outcome or "error" in outcome

    worker = threading.Thread(target=work, name="off-gui", daemon=True)
    started = time.monotonic()
    try:
        # In here: a thread that cannot start ("can't start new thread")
        worker.start()
    except RuntimeError as exc:
        raise OSError(f"no thread could be started for it: {exc}") from exc
    # The note shows at once - before any event is processed: a key queued
    # while the call ran unnoted reached its window only once the note had
    # blocked it, and Qt dropped it (5 of 5 keys typed in the first 250 ms,
    # release review 0.15.186, N6-M1). With the note up, a key goes to it -
    # visibly refused - and none is lost without a sign.
    ended: list[str] = []
    dialog = None
    limit = None
    if not finished():
        from PyQt6.QtWidgets import QApplication

        def stop(why: str) -> None:
            if not finished() and not ended:
                ended.append(why)
                loop.quit()

        if timeout is not None:
            remaining = max(0.0, timeout - (time.monotonic() - started))
            limit = QTimer()
            limit.setSingleShot(True)
            limit.timeout.connect(lambda: stop("timeout"))
            limit.start(int(remaining * 1000))
        if isinstance(app, QApplication):
            dialog = _note(parent, text, cancellable, cancel_refused, lambda: stop("cancel"))
            dialog.show()
        if status is not None and text:
            status(text)
        try:
            while not finished() and not ended:
                if loop.exec() != 0 or QCoreApplication.closingDown():
                    # The application quits (exec() answers -1 at once from
                    # then on): no event loop any more - the rest of the
                    # timeout waited for here, then given up (it spun the
                    # GUI thread and never timed out, N6-L1).
                    rest = None if timeout is None else max(
                        0.0, timeout - (time.monotonic() - started))
                    worker.join(rest)
                    if not finished():
                        ended.append("timeout")
                    break
        finally:
            if limit is not None:
                limit.stop()
            if dialog is not None and not sip.isdeleted(dialog):
                dialog.canceled.disconnect()
                dialog.close()
                dialog.deleteLater()
            if status is not None and text:
                status("")
    log.debug("off the GUI thread for %.0f ms", (time.monotonic() - started) * 1000)
    if not finished():
        from core.i18n import tr

        if ended and ended[0] == "cancel":
            log.info("%s: cancelled", text or "a wait")
            raise Cancelled(tr("cancelled"))
        raise GaveUp(tr("no answer within {seconds} s").format(seconds=f"{timeout:g}"))
    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("value")


__all__ = ["BUSY_CURSOR_AFTER_MS", "Cancelled", "DEFAULT_TIMEOUT", "GaveUp", "MODAL_AFTER_MS",
           "run_off_gui"]
