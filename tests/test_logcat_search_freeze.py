"""The Logcat search never holds the window (release review 0.15.186, H3).

A regular expression that backtracks catastrophically on the phone's own
lines - ``(\\w+\\s?)+:$`` on a run of word characters blocked the GUI for
9.9 s, and every Follow tick again - runs off the GUI thread in a
killable child with a time budget (ui.logcat_search) and is reported as
too complex; plain text is matched once per render with str.find; typing
is debounced; the marks are laid out around the visible lines only. A
wall-clock heartbeat (a 20 ms timer) holds the window to it with 1990
lines, the hostile ones among them.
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
from PyQt6.QtCore import QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from tests.test_adb_device import FakeShell  # noqa: E402
from tests.test_android_device_window import AdbSession, rules  # noqa: E402
from ui import android_device as D  # noqa: E402

APP = QApplication.instance() or QApplication([])
HOSTILE = "11-22 10:00:00.000  4321  4321 I Notes   : " + "a" * 22 + " ok"
EVIL = r"(\w+\s?)+:$"


def log_lines(count: int = 1990) -> list[str]:
    lines = [f"11-22 10:00:{n % 60:02d}.000  1622 21544 D installd: Purging /data/data/x{n}/cache"
             for n in range(count)]
    for at in (5, count // 2, count - 3):
        lines[at] = HOSTILE
    return lines


class Heartbeat:
    def __init__(self) -> None:
        self.ticks: list[float] = []
        self.timer = QTimer()
        self.timer.timeout.connect(lambda: self.ticks.append(time.monotonic()))

    def __enter__(self):
        self.ticks = [time.monotonic()]
        self.timer.start(20)
        return self

    def __exit__(self, *_exc) -> None:
        self.timer.stop()
        self.ticks.append(time.monotonic())

    @property
    def longest(self) -> float:
        return max(b - a for a, b in zip(self.ticks, self.ticks[1:]))


def spin(seconds: float, until=None) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until is not None and until():
            return
        time.sleep(0.005)


@pytest.fixture()
def tab():
    win = D.AndroidDeviceWindow(AdbSession(FakeShell(rules())))
    win.show()
    win.tabs.setCurrentWidget(win.logcat_tab)
    spin(0.3)
    yield win.logcat_tab
    win.close()
    APP.processEvents()


def searching(tab) -> bool:
    return getattr(tab, "searching", lambda: False)()


def feed(tab, lines) -> None:
    tab._show({"lines": lines, "count": len(lines)})


def test_a_catastrophic_regex_on_the_phones_lines_never_holds_the_window(tab):
    feed(tab, log_lines())
    spin(0.2)
    with Heartbeat() as beat:
        tab.regex.setChecked(True)
        tab.search_mode.setCurrentIndex(tab.search_mode.findData("only"))
        tab.search.setText(EVIL)
        spin(10.0, until=lambda: "too long" in tab.hits.text())
        assert "too long" in tab.hits.text()
        # Follow reads new lines: the search runs again, the window still answers.
        feed(tab, log_lines() + [HOSTILE])
        spin(10.0, until=lambda: not searching(tab))
    assert beat.longest < 0.3, beat.longest
    assert "too long" in tab.hits.text()
    assert len(tab.view.toPlainText().splitlines()) == 1991  # nothing hidden by a non-answer


def test_a_regex_that_answers_in_time_filters_off_the_gui_thread(tab):
    feed(tab, log_lines())
    with Heartbeat() as beat:
        tab.regex.setChecked(True)
        tab.search_mode.setCurrentIndex(tab.search_mode.findData("only"))
        tab.search.setText(r"Notes\s+: a+ ok$")
        spin(10.0, until=lambda: not searching(tab) and tab.hits.text().startswith("3"))
    assert tab.hits.text() == "3 matching lines"
    assert tab.view.toPlainText().splitlines() == [HOSTILE] * 3
    assert beat.longest < 0.3, beat.longest


def test_typing_a_plain_search_over_2400_lines_keeps_the_window_answering(tab):
    feed(tab, log_lines())
    spin(0.2)
    with Heartbeat() as beat:
        for typed in ("P", "Pu", "Pur", "Purg", "Purgi", "Purgin", "Purging"):
            tab.search.setText(typed)
            spin(0.05)
        spin(2.0, until=lambda: not searching(tab))
        # Follow ticks in "Mark the hits" with ~2400 hits.
        for n in range(3):
            last = log_lines()[n + 1:] + [f"11-22 10:01:0{n}.000  1 1 D x: Purging"]
            feed(tab, last)
            spin(0.05)
    expected = sum(1 for line in last if "Purging" in line)
    assert tab.hits.text() == f"{expected:,} matching lines"  # (grouped: format_count)
    assert beat.longest < 0.3, beat.longest


def test_a_follow_tick_keeps_the_cursor_on_its_hit(tab):
    """F3 four times, then a Follow tick: the cursor stays on that line
    (setPlainText sent it back to the first hit - review L2)."""
    lines = log_lines(200)
    feed(tab, lines)
    tab.search.setText("x40/")
    spin(1.0, until=lambda: not searching(tab))
    assert tab.find_next(backward=False)
    number = tab.view.textCursor().blockNumber()
    assert tab.view.document().findBlockByNumber(number).text() == lines[40]
    feed(tab, lines[1:] + ["11-22 10:01:00.000  1 1 D x: new"])
    spin(0.5, until=lambda: not searching(tab))
    assert tab.view.textCursor().block().text() == lines[40]


def test_one_matching_line_is_said_in_the_singular(tab):
    feed(tab, log_lines(50))
    tab.search.setText("x7/")
    spin(1.0, until=lambda: not searching(tab))
    assert tab.hits.text() == "1 matching line"
