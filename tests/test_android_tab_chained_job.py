"""A tab of the Android Device window (ui.android_device._Tab) whose call's
result starts the next call keeps its busy strip - the bar and Stop - for
that next call.

The strip hid itself on the job's ``finished`` after the tab's own handler
had already started the next call from it: the second call ran with no
bar and no Stop button.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtWidgets import QApplication  # noqa: E402

from tests.test_adb_device import FakeShell  # noqa: E402
from tests.test_android_device_window import AdbSession, rules  # noqa: E402
from ui import android_device as D  # noqa: E402

APP = QApplication.instance() or QApplication([])


def until(check, seconds: float = 10.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        APP.processEvents()
        if check():
            return
        time.sleep(0.01)
    raise AssertionError("never happened")


def test_a_call_started_from_a_result_shows_the_busy_strip():
    win = D.AndroidDeviceWindow(AdbSession(FakeShell(rules())))
    try:
        win.show()
        tab = win.info_tab
        until(lambda: not tab.job.running)
        second = []

        def slow(_tools):
            second.append("running")
            time.sleep(1.0)
            return "second"

        tab.run(lambda _tools: "first", lambda _value: tab.run(slow, second.append))
        until(lambda: second == ["running"])
        APP.processEvents()
        assert tab.job.running
        assert tab.strip.cancel_button.isVisibleTo(tab) and tab.strip.bar.isVisibleTo(tab)
        until(lambda: second == ["running", "second"])
        assert not tab.strip.cancel_button.isVisibleTo(tab)
    finally:
        win.close()
        APP.processEvents()
