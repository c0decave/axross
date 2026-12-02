"""Waiting in tests for work that runs in the background (ui.background_task).

A save, a check, a rename, a delete run on a worker with a completion
callback since release review 0.15.186 (N5-H1): the call returns at once,
and the result comes on the GUI thread later. A test waits for it here -
inside its patches (a QMessageBox mock, a fake backend), as the callback
reports through them.
"""

from __future__ import annotations

import time


def wait_background(seconds: float = 10.0) -> bool:
    """Pump the event loop until no background task runs; True when none
    is left within *seconds*."""
    from PyQt6.QtWidgets import QApplication

    from ui import background_task as BT

    end = time.monotonic() + seconds
    while time.monotonic() < end:
        QApplication.processEvents()
        if not BT.RUNNING:
            QApplication.processEvents()
            return True
        time.sleep(0.005)
    return not BT.RUNNING


def finished(call, *args, seconds: float = 10.0, **kwargs):
    """The answer of *call(..., done=...)* (EditorWindow.save_tab, save_as):
    at once when it is known at once, else what *done* is told once the
    background work has ended."""
    from PyQt6.QtWidgets import QApplication

    box: list = []
    result = call(*args, done=box.append, **kwargs)
    if result is not None:
        return result
    end = time.monotonic() + seconds
    while not box and time.monotonic() < end:
        QApplication.processEvents()
        time.sleep(0.005)
    assert box, f"{getattr(call, '__name__', call)} did not end within {seconds} s"
    return box[0]


def saved(dialog, seconds: float = 10.0) -> None:
    """A TextEditorDialog's / HexEditorDialog's Save, waited for (its
    conflict check and its write run in the background)."""
    from PyQt6.QtWidgets import QApplication

    dialog._save_file()
    end = time.monotonic() + seconds
    while getattr(dialog, "_saving", False) and time.monotonic() < end:
        QApplication.processEvents()
        time.sleep(0.005)
    QApplication.processEvents()


__all__ = ["decoded", "finished", "saved", "searched", "wait_background"]


def searched(bar, result, seconds: float = 30.0):
    """The answer of the editor's find bar (find_next, replace_one,
    replace_all): at once when it is known at once, else what it ended with
    once its search in the background is over (release review 0.15.186,
    N7-M3: a search never waits under a note)."""
    from PyQt6.QtWidgets import QApplication

    if result is not None:
        return result
    end = time.monotonic() + seconds
    while (bar.searching or bar._queue) and time.monotonic() < end:  # noqa: SLF001
        QApplication.processEvents()
        time.sleep(0.005)
    QApplication.processEvents()
    assert not bar.searching, f"the search did not end within {seconds} s"
    return bar.last_result


def decoded(viewer, seconds: float = 10.0) -> bool:
    """An ImageViewerDialog's picture decoded (in the background since
    release review 0.15.186, N6-M1): True once no decode is under way."""
    from PyQt6 import sip
    from PyQt6.QtWidgets import QApplication

    end = time.monotonic() + seconds
    while time.monotonic() < end:
        QApplication.processEvents()
        if sip.isdeleted(viewer) or not getattr(viewer, "_loading", False):
            QApplication.processEvents()
            return True
        time.sleep(0.005)
    return False
