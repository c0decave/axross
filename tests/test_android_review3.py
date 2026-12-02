"""The third release review of 0.15.186's Android features: each finding
held by a test (review-0.15.186-android-3.md).

* R3-M1 - a read while the view still takes a long log in part by part
  loses no line: the view always becomes exactly the lines shown, F3 and
  the marks go by that list, Save writes all of it;
* R3-L1 - "Quit, Let It Finish": the change's result is kept and told at
  the next start, the detached program has a hard time limit, and a change
  still in its checks is not started (and the question says so);
* R3-L2 - a regex child is ended when stop() comes as a search answers;
* R3-L3 - Next / Previous work while a Follow tick's regex runs;
* R3-L4 - the regex children come from axross's process launcher.
"""

from __future__ import annotations

import json
import os
import sys
import threading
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
BASE = "11-22 10:00:00.000  1000  1000 I Chatty  : "


def spin(seconds: float, until_=None) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until_ is not None and until_():
            return True
        time.sleep(0.005)
    return False


def settled(tab, seconds: float = 15.0) -> None:
    """The search answered and the view holds every line."""
    assert spin(seconds, lambda: not tab.searching()
                and tab.search_result(start=False) != "pending"), "never settled"
    spin(0.05)


def line(n: int, width: int = 1000) -> str:
    return BASE + ("ab " * 400)[: width - len(BASE) - 12] + f" end {n:05d}"


@pytest.fixture()
def tab():
    win = D.AndroidDeviceWindow(AdbSession(FakeShell(rules())))
    win.show()
    win.tabs.setCurrentWidget(win.logcat_tab)
    spin(0.3)
    yield win.logcat_tab
    win.close()
    APP.processEvents()


def feed(tab, lines) -> None:
    tab._show({"lines": lines, "count": len(lines)})


def view_lines(tab) -> list[str]:
    return tab.view.toPlainText().split("\n")


# -- R3-M1 ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("turns", [1, 3, 10, 25])
def test_a_follow_read_during_a_long_load_loses_no_line(tab, turns):
    lines = [line(n) for n in range(2000)]
    feed(tab, lines)  # 2 MB: taken in part by part
    for _ in range(turns):
        APP.processEvents()
    new = lines[5:] + [line(2000 + k) for k in range(5)]
    feed(tab, new)  # the Follow tick, before the load ended
    settled(tab)
    assert view_lines(tab) == tab._shown == new


def test_a_mode_switch_during_the_load_and_a_tick_after(tab):
    lines = [line(n) for n in range(2000)]
    feed(tab, lines)
    settled(tab)
    tab.search.setText("end 01")
    tab.search_mode.setCurrentIndex(tab.search_mode.findData("only"))
    settled(tab)
    tab.search_mode.setCurrentIndex(tab.search_mode.findData("find"))  # all lines again
    tab._render(keep_end=False)  # (the debounce, at once)
    APP.processEvents()
    feed(tab, lines[3:] + [line(2000 + k) for k in range(3)])
    settled(tab)
    assert view_lines(tab) == tab._shown and len(tab._shown) == 2000


def test_f3_and_save_go_by_the_lines_shown(tab, tmp_path, monkeypatch):
    lines = [line(n) for n in range(2000)]
    feed(tab, lines)
    APP.processEvents()
    feed(tab, lines[1:] + [line(2000)])
    tab.search.setText("end 01999")
    settled(tab)
    assert tab.find_next(backward=False)
    assert tab.view.textCursor().block().text().endswith("end 01999")
    target = tmp_path / "log.txt"
    monkeypatch.setattr(D.QFileDialog, "getSaveFileName",
                        staticmethod(lambda *a, **k: (str(target), "")))
    feed(tab, lines[2:] + [line(2000), line(2001)])
    tab.save()  # while the view may still take the lines in
    assert target.read_text().split("\n")[:-1] == tab._shown


# -- R3-L3 ----------------------------------------------------------------------------------------

def test_next_works_while_a_follow_ticks_regex_runs(tab, monkeypatch):
    lines = [f"11-22 10:00:00.000  1 1 {'E' if n % 10 == 0 else 'D'} x: line {n}"
             for n in range(200)]
    feed(tab, lines)
    tab.regex.setChecked(True)
    tab.search.setText(r" E x")
    settled(tab)
    assert tab.find_next(backward=False)
    from ui import logcat_search as LS

    slow_match = LS.RegexSearch._match

    def slow(self, *a, **k):
        time.sleep(1.0)
        return slow_match(self, *a, **k)

    monkeypatch.setattr(LS.RegexSearch, "_match", slow)
    feed(tab, lines[1:] + ["11-22 10:00:01.000  1 1 E x: new"])  # the tick's re-search runs
    APP.processEvents()
    assert tab.search_result(start=False) == "pending"
    before = tab.view.textCursor().blockNumber()
    assert tab.find_next(backward=False)
    assert tab.view.textCursor().blockNumber() != before
    assert " E x" in tab.view.textCursor().block().text()
    settled(tab)


# -- R3-L2, R3-L4 ---------------------------------------------------------------------------------

def test_stop_while_a_search_answers_ends_the_child(monkeypatch):
    from ui import logcat_search as LS

    search = LS.RegexSearch()
    started = threading.Event()
    release = threading.Event()
    real = LS.RegexSearch._match

    def held(self, *a, **k):
        result = real(self, *a, **k)  # the child answered ...
        started.set()
        release.wait(5)  # ... and stop() comes now, before _run ends
        return result

    monkeypatch.setattr(LS.RegexSearch, "_match", held)
    search.start(["a", "b"], "a", True, ("a", True, True), 1)
    assert started.wait(10)
    matcher = search._matcher
    assert matcher is not None
    search.stop()
    release.set()
    assert spin(5, lambda: not search.running)
    assert search._matcher is None
    assert spin(5, lambda: matcher._proc.poll() is not None)


def test_the_regex_children_come_from_the_process_launcher(monkeypatch):
    from core import process_launcher, regex_worker as RW

    calls = []
    real = process_launcher.popen
    monkeypatch.setattr(process_launcher, "popen", lambda *a, **k: calls.append(a) or real(*a, **k))
    matcher = RW.RegexMatcher("x", seconds_per_text=5)
    try:
        assert calls and matcher.matching_lines("x\ny", 5) == [1]
    finally:
        matcher.close()


# -- R3-L1 ----------------------------------------------------------------------------------------

from core import fastboot as F  # noqa: E402
from tests import fake_platform_tools as FP  # noqa: E402,F401
from tests.test_fastboot_window import (  # noqa: E402,F401 - the fixtures
    _pick,
    asked,
    panel_of,
    questions,
    ran,
    select_partition,
    tools,
    unlock,
    until,
)
from ui import android_hub as H  # noqa: E402
from ui import fastboot_panel as P  # noqa: E402

posix_only = pytest.mark.skipif(os.name != "posix", reason="the fake tools are sh scripts")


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


def _flash_running(main, tools, tmp_path, monkeypatch, *, delay: dict):
    unlock(tools)
    devices = H.open_hub(main)
    until(lambda: devices.scans >= 1)
    panel = panel_of(devices)
    img = tmp_path / "boot.img"
    img.write_bytes(b"ANDROID!" + b"\0" * 8192)
    _pick(monkeypatch, img)
    tools.update(delay=delay)
    select_partition(panel, "boot")
    panel.flash()
    return panel


@posix_only
def test_a_change_left_to_finish_is_reported_at_the_next_start(main, tools, asked, tmp_path,
                                                               monkeypatch):
    _flash_running(main, tools, tmp_path, monkeypatch, delay={"flash": 2})
    until(lambda: ran(tools, "flash"))
    monkeypatch.setattr(P, "confirm_quit", lambda parent, *_: True)
    main._quit_with_transfers = True
    main.close()
    spin(0.2)
    until(lambda: tools.load()["flashed"] == {"boot_a": 8200}, 15.0)
    # The next start (another process: the axross that wrote the journal is
    # gone - here it is this test's own process, so that is said for it).
    monkeypatch.setattr(F, "_writer_alive", lambda info: False)
    # The journal holds its end once the program is done.
    until(lambda: any(c.status is not None for c in F.left_changes()), 10.0)
    [left] = F.left_changes()
    assert left.ok and "flash" in left.command and "1A2B3C4D" in left.serial
    said = H.report_left_changes(None)
    assert [c.ok for c in said] == [True]
    assert F.left_changes() == []  # said once
    boxes = [w for w in APP.topLevelWidgets() if w.windowTitle() == "Changes Left to Finish"
             and "flash" in getattr(w, "text", lambda: "")()]  # (not a start's own box)
    assert any("finished" in w.text() for w in boxes)
    for widget in boxes:
        widget.close()


@posix_only
def test_a_change_still_in_its_checks_is_not_started_and_the_question_says_so(
        main, tools, asked, tmp_path, monkeypatch):
    panel = _flash_running(main, tools, tmp_path, monkeypatch, delay={"getvar": 1.5})
    until(lambda: panel.busy() and panel.writing and ran(tools, "getvar", "product"), 15.0)
    told = []
    monkeypatch.setattr(P, "confirm_quit", lambda parent, *waiting: told.append(waiting) or True)
    main._quit_with_transfers = True
    main.close()
    spin(0.2)
    assert told == [(1,)]  # "1 change is still checking the phone: it does not start"
    spin(5.0)
    assert not ran(tools, "flash") and tools.load()["flashed"] == {}
    assert F.left_changes() == []


@posix_only
def test_a_detached_change_has_a_hard_time_limit(tmp_path):
    """The change's own watchdog ends a program that never ends - also when
    axross is gone (it is not axross that waits)."""
    import subprocess

    stuck = tmp_path / "stuck"
    stuck.write_text("#!/bin/sh\necho started\nexec sleep 600\n")
    stuck.chmod(0o755)
    log = tmp_path / "change.log"
    started = time.monotonic()
    with open(log, "ab") as out:
        proc = subprocess.Popen(["/bin/sh", "-c", F._CHANGE_SHELL, "axross-change", "1",
                                 str(log), str(F.JOURNAL_CAP), "t", str(stuck)],
                                stdout=out, stderr=subprocess.STDOUT,
                                start_new_session=True)
    assert proc.wait(timeout=20) != 0
    assert time.monotonic() - started < 15
    text = log.read_text()
    assert "no end after 1 s" in text and F.EXIT_MARK in text


def test_a_failed_change_is_reported_with_its_reason(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    folder = Path(F.journal_dir())
    folder.mkdir(parents=True)
    (folder / "change-1-ab.json").write_text(json.dumps({
        "serial": "1A2B3C4D", "phone": "oriole – serial 1A2B3C4D",
        "command": "fastboot erase misc", "started": "2026-11-26T10:00:00+00:00"}))
    (folder / "change-1-ab.log").write_text("Erasing 'misc'\nFAILED (remote: 'locked')\n"
                                            "\nAXROSS-EXIT 1\n")
    said = H.report_left_changes(None)
    assert len(said) == 1 and not said[0].ok and "locked" in said[0].last
    assert F.left_changes() == []
    for widget in APP.topLevelWidgets():
        if widget.windowTitle() == "Changes Left to Finish":
            assert "failed" in widget.text() and "erase misc" in widget.text()
            widget.close()
