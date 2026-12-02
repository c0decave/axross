"""The second release review of 0.15.186's Android features: each finding
held by a test (review-0.15.186-android-2.md).

* N1 - a regular expression's second Logcat search works (the matcher's
  child was killed when the thread that started it ended);
* N3 - quitting axross while a change writes to a phone asks, Keep
  Waiting the default, and on a yes the change finishes on its own (the
  program keeps SIGPIPE ignored and is never ended mid-write);
* M-1 - an identical phone on another USB port during the question is
  refused, and a question whose phone was read again meanwhile says so;
* M-3 - while a regular expression runs, Only / Hide keep their last lines;
* M-4 - a full log of 1000-character lines with many hits never holds the
  window (a wall-clock heartbeat);
* L-1, L-2, L-3, L-4, L-8.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtCore import QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import fastboot as F  # noqa: E402
from tests import fake_platform_tools as FP  # noqa: E402
from tests.test_adb_device import FakeShell  # noqa: E402
from tests.test_android_device_window import AdbSession, rules  # noqa: E402
from tests.test_fastboot_window import (  # noqa: E402,F401 - the fixtures
    SERIAL,
    _pick,
    asked,
    hub,
    panel_of,
    questions,
    ran,
    select_partition,
    tools,
    unlock,
    until,
    wait,
)
from ui import android_device as D  # noqa: E402
from ui import android_hub as H  # noqa: E402
from ui import fastboot_panel as P  # noqa: E402

APP = QApplication.instance() or QApplication([])
posix_only = pytest.mark.skipif(os.name != "posix", reason="the fake tools are sh scripts")


def spin(seconds: float, until_=None) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until_ is not None and until_():
            return
        time.sleep(0.005)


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


@pytest.fixture()
def logcat():
    win = D.AndroidDeviceWindow(AdbSession(FakeShell(rules())))
    win.show()
    win.tabs.setCurrentWidget(win.logcat_tab)
    spin(0.3)
    yield win.logcat_tab
    win.close()
    APP.processEvents()


def feed(tab, lines) -> None:
    tab._show({"lines": lines, "count": len(lines)})


def idle(tab, seconds: float = 10.0) -> None:
    # Until the answer is taken in too: searching() ends in the worker a
    # moment before the GUI thread has the answer (review 3's flake).
    spin(seconds, lambda: not tab.searching() and tab.search_result(start=False) != "pending")


def log(count: int, start: int = 0) -> list[str]:
    return [f"11-22 10:00:{n % 60:02d}.000  1622 21544 {'E' if n % 10 == 0 else 'D'} tag: "
            f"line {n}" for n in range(start, start + count)]


# -- N1 -------------------------------------------------------------------------------------------

def test_core_a_matcher_outlives_the_thread_that_made_it():
    from core import regex_worker as RW

    made = {}

    def make():
        made["m"] = RW.RegexMatcher(r"b+", seconds_per_text=5)

    thread = threading.Thread(target=make)
    thread.start()
    thread.join()
    time.sleep(0.3)  # the child was killed as that thread ended
    try:
        assert made["m"].matching_lines("a\nbb\nc\nb", 10) == [2, 4]
        assert made["m"].matching_lines("bbb", 10) == [1]
    finally:
        made["m"].close()


def test_follow_with_a_regex_answers_every_tick(logcat):
    tab = logcat
    tab.regex.setChecked(True)
    tab.search_mode.setCurrentIndex(tab.search_mode.findData("only"))
    tab.search.setText(r" E tag")
    answers = []
    for tick in range(4):  # one pattern, new lines each time (Follow)
        feed(tab, log(300, start=tick))
        idle(tab)
        spin(0.2)
        answers.append(tab.hits.text())
    assert all(a == "30 matching lines" for a in answers), answers
    assert all(" E tag" in line for line in tab.view.toPlainText().splitlines())


# -- N3 -------------------------------------------------------------------------------------------

@pytest.fixture()
def main(tmp_path, tools):
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    win.show()
    win._active_pane.navigate(str(tmp_path))
    spin(0.2)
    yield win
    win._quit_with_transfers = True
    try:
        win.close()
        win.deleteLater()
    except RuntimeError:
        pass
    spin(0.3)


@posix_only
def test_quitting_during_a_flash_asks_and_lets_it_finish(main, tools, asked, tmp_path,
                                                          monkeypatch):
    unlock(tools)
    devices = H.open_hub(main)
    until(lambda: devices.scans >= 1)
    panel = panel_of(devices)
    img = tmp_path / "boot.img"
    img.write_bytes(b"ANDROID!" + b"\0" * 8192)
    _pick(monkeypatch, img)
    tools.update(delay={"flash": 3})
    select_partition(panel, "boot")
    panel.flash()
    until(lambda: ran(tools, "flash"))
    asked_quit = []
    monkeypatch.setattr(P, "confirm_quit", lambda parent, *_: asked_quit.append(parent) or False)
    main.close()
    spin(0.1)
    assert asked_quit == [main] and main.isVisible() and panel.busy()  # Keep Waiting
    monkeypatch.setattr(P, "confirm_quit", lambda parent, *_: asked_quit.append(parent) or True)
    main._quit_with_transfers = True
    main.close()
    spin(0.2)
    assert len(asked_quit) == 2 and not main.isVisible()
    # The program was not ended: it finishes the flash on its own.
    until(lambda: tools.load()["flashed"] == {"boot_a": 8200}, 15.0)
    assert tools.sigpipe_ignored() and all(tools.sigpipe_ignored())


def test_quitting_without_a_change_running_asks_nothing(main, questions, monkeypatch):
    asked_quit = []
    monkeypatch.setattr(P, "confirm_quit", lambda parent: asked_quit.append(parent) or False)
    assert H.may_quit(main) is True and asked_quit == []


# -- M-1, L-2, L-3 --------------------------------------------------------------------------------

@posix_only
def test_an_identical_phone_on_another_port_during_the_question_is_refused(hub, tools,
                                                                            monkeypatch):
    unlock(tools)
    panel = panel_of(hub)
    hub.timer.stop()

    def confirm(*_a, **_k):
        # A unplugged, an identical B plugged in on another port.
        FP.replug(tools, SERIAL, usb="usb:1-7", vars={"unlocked": "yes"})
        return True

    monkeypatch.setattr(P, "confirm_danger", confirm)
    select_partition(panel, "misc")
    panel.wipe("erase")
    until(lambda: "no longer what the question named" in panel.note.text())
    assert tools.load()["erased"] == []


@posix_only
def test_a_question_whose_phone_was_read_again_meanwhile_says_so(hub, tools, monkeypatch):
    unlock(tools)
    panel = panel_of(hub)

    def confirm(*_a, **_k):
        panel.invalidate()  # the hub noticed a replug while the question was open
        return True

    monkeypatch.setattr(P, "confirm_danger", confirm)
    select_partition(panel, "misc")
    panel.wipe("erase")
    until(lambda: panel.loaded and "while the question was open" in panel.note.text())
    assert tools.load()["erased"] == [] and not ran(tools, "erase")


@posix_only
def test_a_twin_arriving_during_the_identity_reads_is_seen(hub, tools, asked):
    """The list of phones is looked at last, right before the change."""
    unlock(tools)
    panel = panel_of(hub)
    hub.timer.stop()
    tools.update(delay={"getvar": 0.4})

    def twin():
        time.sleep(0.6)
        state = tools.load()
        state["devices"]["twin"] = {"mode": "fastboot", "serial": SERIAL, "usb": "usb:1-9",
                                    "vars": dict(FP.PIXEL_VARS)}
        tools.save(state)

    select_partition(panel, "misc")
    threading.Thread(target=twin).start()
    panel.wipe("erase")
    until(lambda: "two phones answer" in panel.note.text(), 15.0)
    assert tools.load()["erased"] == []


@posix_only
def test_a_variable_getvar_all_leaves_out_is_not_compared(tools):
    phone = F.Fastboot(str(tools.folder / "fastboot"), SERIAL)
    shown = phone.getvar_all()
    del shown["unlocked"]  # this bootloader's getvar all does not name it
    phone.ensure_identity(shown)  # no "was -, is no" refusal for ever
    shown["product"] = "sake"
    with pytest.raises(F.ToolError):
        phone.ensure_identity(shown)


# -- L-1 ------------------------------------------------------------------------------------------

@posix_only
def test_stop_anyway_after_the_flash_ended_stops_nothing(hub, tools, asked, tmp_path, monkeypatch):
    unlock(tools)
    panel = panel_of(hub)
    img = tmp_path / "boot.img"
    img.write_bytes(b"ANDROID!" + b"\0" * 8192)
    _pick(monkeypatch, img)
    tools.update(delay={"flash": 0.5})
    select_partition(panel, "boot")
    panel.flash()
    until(lambda: ran(tools, "flash"))

    def answer_late(_parent):
        spin(5.0, lambda: bool(tools.load()["flashed"]) and not panel.writing)
        return True  # Stop Anyway, after the flash had ended

    monkeypatch.setattr(P, "confirm_stop", answer_late)
    assert panel.stop() is False
    assert "already finished" in panel.note.text() or "is flashed" in panel.note.text()
    wait(panel)
    assert "Stopped" not in panel.note.text()


# -- M-3 ------------------------------------------------------------------------------------------

def test_while_a_regex_runs_only_matching_lines_keeps_its_lines(logcat, monkeypatch):
    tab = logcat
    feed(tab, log(300))
    tab.regex.setChecked(True)
    tab.search_mode.setCurrentIndex(tab.search_mode.findData("only"))
    tab.search.setText(r" E tag")
    idle(tab)
    assert tab.hits.text() == "30 matching lines"
    from ui import logcat_search as LS

    slow_match = LS.RegexSearch._match

    def slow(self, *a, **k):
        time.sleep(0.8)
        return slow_match(self, *a, **k)

    monkeypatch.setattr(LS.RegexSearch, "_match", slow)
    feed(tab, log(300, start=1))  # a Follow tick: the search runs again
    seen = []
    spin(1.5, lambda: seen.append(len(tab.view.toPlainText().splitlines())) or not tab.searching())
    assert max(seen) <= 30, max(seen)  # never every line meanwhile
    assert tab.hits.text() == "30 matching lines"


def test_the_same_lines_again_search_nothing_again(logcat, monkeypatch):
    tab = logcat
    feed(tab, log(100))
    tab.regex.setChecked(True)
    tab.search.setText(r" E tag")
    idle(tab)
    started = []
    monkeypatch.setattr(tab._regex_search, "start", lambda *a: started.append(a))
    feed(tab, log(100))  # a Follow tick that read nothing new
    assert started == []


def test_a_too_slow_regex_is_not_retried_every_tick(logcat, monkeypatch):
    tab = logcat
    tab._regex_search._too_slow.add((r"(\w+\s?)+:$", False))
    started = []
    monkeypatch.setattr(tab._regex_search, "start", lambda *a: started.append(a))
    tab.regex.setChecked(True)
    tab.search.setText(r"(\w+\s?)+:$")
    idle(tab)
    feed(tab, log(50, start=3))
    assert started == [] and "too long" in tab.hits.text()


# -- M-4 ------------------------------------------------------------------------------------------

def test_a_full_log_of_long_lines_with_many_hits_never_holds_the_window(logcat):
    tab = logcat
    base = "11-22 10:00:00.000  1000  1000 I Chatty  : "
    lines = [base + ("ab " * 400)[: 1000 - len(base) - 20] + f" end {n}" for n in range(2000)]
    with Heartbeat() as beat:
        feed(tab, lines)
        idle(tab)
        for mode in ("find", "only", "hide"):
            tab.search_mode.setCurrentIndex(tab.search_mode.findData(mode))
            tab.search.setText("ab")
            idle(tab)
            for n in range(3):  # Follow ticks: one line on, one new
                feed(tab, lines[n + 1:] + [base + f"ab new {n}"])
                spin(0.05)
            idle(tab)
            bar = tab.view.verticalScrollBar()
            bar.setValue(bar.maximum() // 2)  # scrolled: marks laid out again
            spin(0.2)
            tab.search.clear()
            idle(tab)
    assert beat.longest < 0.4, beat.longest


# -- L-4, L-8 -------------------------------------------------------------------------------------

def test_the_pane_header_tooltip_has_the_full_serial():
    from ui import adb_pane_switch as S

    class AdbSession:  # noqa: D401 - what is_android looks for
        _usb, _usb_serial = True, "35161FDH2100AB"

        def exec(self, *a, **k):
            raise OSError

    assert "35161FDH2100AB" in S.header_tooltip(AdbSession())


@pytest.mark.parametrize("pattern, line, hit", [
    ("zzz)|(.", "anything", None),  # refused, not "matches everything"
    ("(?m)^b", "a\nB", True),
    ("(?x) a  b", "AB", True),
    ("abc", "xABCx", True),
])
def test_match_case_off_keeps_the_patterns_meaning(pattern, line, hit):
    import re

    from ui.logcat_search import ignoring_case

    if hit is None:
        with pytest.raises(re.error):
            re.compile(ignoring_case(pattern))
        return
    assert bool(re.compile(ignoring_case(pattern)).search(line)) is hit

