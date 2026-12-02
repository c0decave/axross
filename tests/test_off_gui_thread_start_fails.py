"""A run_off_gui whose thread cannot start leaves nothing behind.

Before: the wait installed an application event filter (the close hold)
before it started its worker; a thread that could not start ("can't start
new thread") left the filter in place, and every window refused its close
for the rest of the session. The wait has no filter at all now (release
review 0.15.186, N5-H1): a thread that cannot start is said as an OSError
the callers already handle, at once, and every window closes as before.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication, QWidget  # noqa: E402

from ui import off_gui  # noqa: E402

APP = QApplication.instance() or QApplication([])


@pytest.fixture
def no_thread(monkeypatch):
    real = threading.Thread.start

    def start(self):
        if self.name == "off-gui":
            raise RuntimeError("can't start new thread")
        return real(self)

    monkeypatch.setattr(threading.Thread, "start", start)


@pytest.fixture
def window():
    w = QWidget()
    w.show()
    APP.processEvents()
    yield w
    w.close()
    w.deleteLater()


def test_happy_the_error_is_raised_and_the_window_closes_afterwards(no_thread, window):
    with pytest.raises(OSError, match="can't start new thread"):
        off_gui.run_off_gui(lambda: 1, parent=window)
    assert QApplication.activeModalWidget() is None  # (no note left behind)
    assert window.close() is True
    assert not window.isVisible()


def test_sad_a_later_wait_that_works_also_leaves_the_windows_free(window, monkeypatch):
    real = threading.Thread.start
    failures = [RuntimeError("can't start new thread")]   # only the first one

    def start(self):
        if self.name == "off-gui" and failures:
            raise failures.pop()
        return real(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    with pytest.raises(OSError):
        off_gui.run_off_gui(lambda: 1)
    assert off_gui.run_off_gui(lambda: 2) == 2
    assert window.close() is True


def test_edge_the_status_is_not_left_behind(no_thread, window):
    told: list[str] = []
    with pytest.raises(OSError):
        off_gui.run_off_gui(lambda: 1, status=told.append, text="Saving…")
    for _ in range(5):
        APP.processEvents()
    assert QApplication.overrideCursor() is None
    assert told in ([], ["Saving…", ""])
    assert window.close() is True
