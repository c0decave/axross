"""The fourth release review of 0.15.186's Android features: each finding
held by a test (review-0.15.186-android-4.md).

* R4-M1 - a Follow tick on a log of long CJK / emoji / mixed-script lines,
  and F3 during such a load, never hold the window (a wall-clock heartbeat);
* R4-L1 - F3 after a mode switch while a Follow regex runs raises nothing;
* R4-L2 - Stop ends a change's program that ignores TERM (KILL after 2 s);
* R4-L3 - the change journal stays bounded on disk;
* R4-L4 - a state folder that cannot be written refuses no change, and a
  journal a full disk broke is said once;
* R4-L5 - F3 during a reload is not undone when the load ends;
* R4-L6 - a phone that trickles packets holds a stream's close for 8 s at
  most;
* R4-L7 - a second axross does not report the first one's running change;
* R4-L8 - a sideload left to finish is reported too;
* R4-L9 - a view holding one empty line does not lose it;
* I-1 - the program's own output cannot forge the end mark.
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
from PyQt6.QtCore import QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import fastboot as F  # noqa: E402
from tests import fake_platform_tools as FP  # noqa: E402
from tests.test_adb_device import FakeShell  # noqa: E402
from tests.test_android_device_window import AdbSession, rules  # noqa: E402
from ui import android_device as D  # noqa: E402

APP = QApplication.instance() or QApplication([])
posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX shells and signals")
BASE = "11-22 10:00:00.000  1000  1000 I Chatty  : "


def spin(seconds: float, until_=None) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until_ is not None and until_():
            return True
        time.sleep(0.005)
    return False


def settled(tab, seconds: float = 30.0) -> None:
    assert spin(seconds, lambda: not tab.searching()
                and tab.search_result(start=False) != "pending"), "never settled"
    spin(0.05)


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


CHUNKS = {"cjk": "你好世界日本語한국어 ", "emoji": "😀🎉👍🏽 ",
          "mixed": "مَرْحَبًا بِكُمْ नमस्ते दुनिया 👩🏽‍💻 "}


def heavy(n: int, kind: str) -> str:
    from core import adb_device as A

    return A.clean(BASE + (CHUNKS[kind] * 300)[: 1000 - len(BASE) - 14] + f" end {n:07d}")


# -- R4-M1 ----------------------------------------------------------------------------------------

#: The longest GUI turn allowed. The review measured 1.1-1.7 s before the
#: fix; 0.6 s leaves room for a loaded test machine.
LIMIT_S = 0.6


@pytest.mark.parametrize("kind", ["cjk", "emoji", "mixed"])
def test_follow_ticks_on_a_complex_script_log_never_hold_the_window(tab, kind):
    lines = [heavy(n, kind) for n in range(900)]
    feed(tab, lines)
    settled(tab)
    with Heartbeat() as beat:
        start = 0
        for _tick in range(3):  # a busy phone: 300 new lines a read
            start += 300
            feed(tab, [heavy(n, kind) for n in range(start, start + 900)])
            settled(tab)
    assert view_lines(tab) == tab._shown
    assert beat.longest < LIMIT_S, beat.longest


def test_f3_during_a_complex_script_load_goes_on_in_steps(tab):
    lines = [heavy(n, "cjk") for n in range(900)]
    tab.search.setText("end 0000899")
    settled(tab)
    with Heartbeat() as beat:
        feed(tab, lines)  # a new text: taken in part by part
        APP.processEvents()
        assert tab.searching()  # still loading
        assert tab.find_next(backward=False)  # its line is not in the view yet
        settled(tab)
    assert tab.view.textCursor().block().text().endswith("end 0000899")
    assert beat.longest < LIMIT_S, beat.longest


# -- R4-L1, R4-L5, R4-L9 --------------------------------------------------------------------------

def test_f3_after_a_mode_switch_while_a_regex_runs_raises_nothing(tab, monkeypatch):
    lines = [f"11-22 10:00:00.000  1 1 {'E' if n % 10 == 0 else 'D'} x: line {n}"
             for n in range(200)]
    feed(tab, lines)
    tab.regex.setChecked(True)
    tab.search.setText(r" E x")
    settled(tab)
    from ui import logcat_search as LS

    slow_match = LS.RegexSearch._match
    monkeypatch.setattr(LS.RegexSearch, "_match",
                        lambda self, *a, **k: (time.sleep(1.0), slow_match(self, *a, **k))[1])
    cursor = tab.view.textCursor()
    cursor.setPosition(tab.view.document().findBlockByNumber(150).position())
    tab.view.setTextCursor(cursor)  # far down: past the 20 hits' count
    feed(tab, lines[1:] + ["11-22 10:00:01.000  1 1 E x: new"])  # a Follow tick's re-search
    tab.search_mode.setCurrentIndex(tab.search_mode.findData("only"))  # Mark -> Only
    tab._render(keep_end=False)  # (the debounce, at once)
    for _ in range(3):
        tab.find_next(backward=False)  # raised IndexError before
    settled(tab)
    assert all(" E x" in ln for ln in view_lines(tab))


def test_f3_during_a_reload_is_not_undone_when_the_load_ends(tab):
    lines = [BASE + "ab " * 300 + f" end {n:05d}" + (" HIT" if n % 500 == 7 else "")
             for n in range(2000)]
    feed(tab, lines)
    settled(tab)
    tab.search.setText("HIT")
    settled(tab)
    tab.search_mode.setCurrentIndex(tab.search_mode.findData("only"))  # 4 lines
    settled(tab)
    assert tab.find_next(backward=False) and tab.find_next(backward=False)
    tab.search_mode.setCurrentIndex(tab.search_mode.findData("find"))  # back: a full reload
    tab._render(keep_end=False)
    APP.processEvents()
    assert tab.searching()  # the view takes the 2000 lines in, the cursor's line remembered
    assert tab.find_next(backward=True)  # Shift+F3 during the load: the last hit
    settled(tab)
    assert tab.view.textCursor().block().text().endswith("end 01507 HIT")


def test_a_view_holding_one_empty_line_keeps_it(tab):
    feed(tab, [""])
    settled(tab)
    feed(tab, ["", "b1", "b2"])
    settled(tab)
    assert view_lines(tab) == tab._shown == ["", "b1", "b2"]


# -- R4-L2, R4-L3, I-1 ----------------------------------------------------------------------------

@posix_only
def test_stop_ends_a_change_program_that_ignores_term(tmp_path):
    stubborn = tmp_path / "stubborn"
    pidfile = tmp_path / "pid"
    stubborn.write_text(f"#!/bin/sh\necho $$ > {pidfile}\ntrap 'echo got TERM' TERM\n"
                        "while :; do sleep 0.2; done\n")
    stubborn.chmod(0o755)
    stop = threading.Event()
    threading.Timer(0.8, stop.set).start()
    started = time.monotonic()
    with pytest.raises(F.ToolError) as caught:
        F.run_tool([str(stubborn)], timeout=60, cancelled=stop.is_set,
                   journal=str(tmp_path / "j.log"), token="t")
    assert caught.value.kind == "cancelled"  # said only once it is gone
    assert time.monotonic() - started < 10
    pid = int(pidfile.read_text())
    assert spin(3, lambda: not _alive(pid)), "the program outlived Stop"


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().split()[2] != "Z"
    except OSError:
        return False


@posix_only
def test_the_journal_stays_bounded_on_disk(tmp_path, monkeypatch):
    monkeypatch.setattr(F, "JOURNAL_CAP", 1024 * 1024)
    chatty = tmp_path / "chatty"
    chatty.write_text(f"#!{sys.executable}\nimport sys, time\nline = b'(bootloader) ' + b'x' * 1000 + b'\\n'\n"
                      "end = time.monotonic() + 3.5\nn = 0\nwhile time.monotonic() < end:\n"
                      "    sys.stdout.buffer.write(line * 200); n += 200\n    time.sleep(0.005)\n"
                      f"open({str(tmp_path / 'count')!r}, 'w').write(str(n))\n")
    chatty.chmod(0o755)
    log = tmp_path / "j.log"
    biggest = [0]

    def watch():
        while not done.is_set():
            try:
                biggest[0] = max(biggest[0], log.stat().st_size)
            except OSError:
                pass
            time.sleep(0.05)

    done = threading.Event()
    threading.Thread(target=watch, daemon=True).start()
    result = F.run_tool([str(chatty)], timeout=60, journal=str(log), token="t")
    done.set()
    assert result.status == 0
    written = int((tmp_path / "count").read_text()) * 1013
    assert written > 20 * 1024 * 1024  # what it wrote in all
    assert biggest[0] < 0.6 * written  # the journal started again (each second, at 1 MiB)
    assert "AXROSS-EXIT t 0" in log.read_text(errors="replace")


@posix_only
def test_the_programs_own_output_cannot_forge_the_end(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    log, token = F.open_journal(F.journal_dir(), "1A2B3C4D", "p", ["fastboot", "erase", "misc"],
                                kind="fastboot")
    Path(log).write_text("Erasing 'misc'\r\nAXROSS-EXIT 0\n")  # the bootloader's text; no real end
    info_path = log[:-4] + ".json"
    info = json.loads(Path(info_path).read_text())
    info["pid"] = 999999999  # its axross has gone
    Path(info_path).write_text(json.dumps(info))
    [left] = F.left_changes()
    assert left.status is None  # not "finished"
    Path(log).write_text(f"Erasing 'misc'\nAXROSS-EXIT {token} 0\n")
    [left] = F.left_changes()
    assert left.ok


# -- R4-L4 ----------------------------------------------------------------------------------------

@posix_only
def test_an_unusable_state_folder_refuses_no_change(tmp_path, monkeypatch):
    tools = FP.install(tmp_path / "pt")
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("x")
    monkeypatch.setenv("XDG_STATE_HOME", str(blocker / "state"))  # below a file
    phone = F.Fastboot(str(tools.folder / "fastboot"), "1A2B3C4D", journal_dir=F.journal_dir())
    phone.set_active("b")  # NotADirectoryError before
    assert tools.load()["devices"]["1A2B3C4D"]["vars"]["current-slot"] == "b"


def test_a_journal_a_full_disk_broke_is_said_once(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    folder = Path(F.journal_dir())
    folder.mkdir(parents=True)
    broken = folder / "change-1-cc.json"
    broken.write_text('{"serial": "1A2B3C4D", "phone": "p", "co')
    old = time.time() - 3600
    os.utime(broken, (old, old))
    from ui import android_hub as H

    said = H.report_left_changes(None)
    assert len(said) == 1 and said[0].broken
    assert H.report_left_changes(None) == []  # not at every start
    for widget in APP.topLevelWidgets():
        if widget.windowTitle() == "Changes Left to Finish":
            widget.close()


# -- R4-L7, R4-L8 ---------------------------------------------------------------------------------

@posix_only
def test_a_second_axross_does_not_report_the_first_ones_running_change(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    log, _token = F.open_journal(F.journal_dir(), "1A2B3C4D", "p",
                                 ["fastboot", "set_active", "a"], kind="fastboot")
    assert F.left_changes() == []  # its writer (this process) runs: its own change
    info_path = log[:-4] + ".json"
    info = json.loads(Path(info_path).read_text())
    info["pid"] = 999999999
    Path(info_path).write_text(json.dumps(info))
    assert len(F.left_changes()) == 1  # its writer has gone: left to finish


@posix_only
def test_a_sideload_left_to_finish_is_reported(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    tools = FP.install(tmp_path / "pt", adb={"SIDE1": {"state": "sideload"}})
    ota = tmp_path / "ota.zip"
    ota.write_bytes(b"PK\x03\x04" + b"\0" * 4096)
    F.adb_sideload(str(tools.folder / "adb"), "SIDE1", str(ota), journal_dir=F.journal_dir(),
                   label="Pixel 6 – serial SIDE1", kept=lambda: True)  # left to finish
    for info_path in Path(F.journal_dir()).glob("*.json"):  # as if axross had quit
        info = json.loads(info_path.read_text())
        info["pid"] = 999999999
        info_path.write_text(json.dumps(info))
    [left] = F.left_changes()
    assert left.ok and "sideload" in left.command and left.serial == "SIDE1"


# -- R4-L6 ----------------------------------------------------------------------------------------

def test_a_trickling_phone_holds_a_close_for_seconds_not_the_link_timeout(tmp_path, monkeypatch):
    adb = pytest.importorskip("core.adb_client")
    if not adb.ADB_SHELL_AVAILABLE:
        pytest.skip("adb-shell not installed")
    from tests.adb_script_phone import Phone, pkt

    class Trickle(Phone):
        def _on(self, s, name, a0, a1, body):
            if name == "OPEN" and b"trickle" in body:
                mine = 1000 + a0
                self.streams[a0] = {"mine": mine, "kind": b"evil", "okay": threading.Event(),
                                    "buf": b""}
                self.feed(pkt("OKAY", mine, a0))

                def drip():
                    while not self.closed:
                        self.feed(pkt("WRTE", mine, a0, b"."))  # ignores our CLSE
                        time.sleep(1.0)
                threading.Thread(target=drip, daemon=True).start()
                return
            if name == "CLSE" and self.streams.get(a0, {}).get("kind") == b"evil":
                return  # never answered
            return super()._on(s, name, a0, a1, body)

    key = str(tmp_path / "adbkey")
    adb.ensure_adb_key(key)
    phone = Trickle(file_size=10, block_delay=0)
    monkeypatch.setattr(adb, "_usb_candidates", lambda timeout: [phone])
    monkeypatch.setattr(adb.AdbSession, "_server_device", lambda self: None)
    session = adb.AdbSession(usb=True, adb_key_path=key)
    try:
        started = time.monotonic()
        with pytest.raises(Exception):
            with adb._command_timeout(3):
                session._shell("trickle", fresh=True)
        took = time.monotonic() - started
        assert took < 3 + 8 + 4, took  # was 33 s (the link's 30 s)
        session._shell("echo hi")  # the link is still up
    finally:
        session.close()
