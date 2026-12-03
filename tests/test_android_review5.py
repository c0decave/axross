"""The fifth release review of 0.15.186's Android features: its lows held
by tests (review-0.15.186-android-5.md).

* R5-L1 - the Logcat view is painted while it takes a log in (at least
  every quarter second), never blank or stale for seconds;
* R5-L2 - a line crafted to switch writing direction all the time is shown
  cut (the search and Save keep it whole), so it cannot stall the view;
* R5-L3 - an F3 waiting for its line survives a Follow tick that drops more
  lines than the view holds, and is dropped by a switch to Hide;
* R5-L4 - a process group whose members are all zombies counts as ended
  (axross as PID 1 reaps nobody's orphans);
* R5-L5 - Stop's wait for the group does not spin;
* R5-L6 - after the journal starts again past its cap, the live log still
  gets the program's last line.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtCore import QEvent, QObject, QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import fastboot as F  # noqa: E402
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


def settled(tab, seconds: float = 40.0) -> None:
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
    win.resize(900, 600)
    win.show()
    win.tabs.setCurrentWidget(win.logcat_tab)
    spin(0.3)
    yield win.logcat_tab
    win.close()
    APP.processEvents()


def feed(tab, lines) -> None:
    tab._show({"lines": lines, "count": len(lines)})


def cjk(n: int) -> str:
    return BASE + f"#{n:07d} " + ("你好世界日本語한국어 " * 120)[:940]


class Paints(QObject):
    """When the widget was painted; with *busy*, also whether the view
    still had lines to take in at each paint."""

    def __init__(self, widget, busy=None) -> None:
        super().__init__()
        self.at: list[float] = []
        self.busy_at: list[bool] = []
        self._busy = busy
        widget.installEventFilter(self)

    def eventFilter(self, _obj, event):  # noqa: N802 - Qt override
        if event.type() == QEvent.Type.Paint:
            self.at.append(time.monotonic())
            self.busy_at.append(bool(self._busy and self._busy()))
        return False


# -- R5-L1 ----------------------------------------------------------------------------------------

def test_the_view_is_painted_while_it_takes_a_long_log_in(tab):
    paints = Paints(tab.view.viewport(),
                    busy=lambda: len(tab._in_view) < len(tab._shown or []))
    fed: list[float] = []
    first = 0
    for tick in range(4):  # a busy phone under Follow: 700 new lines a read
        fed.append(time.monotonic())
        feed(tab, [cjk(n) for n in range(first, first + 769)])
        first += 700
        spin(2.0)
    settled(tab)
    # A gap counts from a read or from a paint while the view still had lines
    # to take in, to the next paint: once it holds them all, nothing is stale
    # until the next read (a fast machine takes each read in well within the
    # 2 s between them, and that idle time is no blank view).
    marks = sorted([(at, True) for at in fed] + list(zip(paints.at, paints.busy_at))
                   + [(time.monotonic(), False)])
    gaps = [b[0] - a[0] for a, b in zip(marks, marks[1:]) if a[1]]
    assert len(paints.at) >= 8
    assert max(gaps) < 1.2, max(gaps)  # was 2-24 s blank or stale


# -- R5-L2 ----------------------------------------------------------------------------------------

def test_a_line_crafted_to_switch_direction_is_shown_cut(tab):
    crafted = BASE + ("aب" * 500)[:900]
    arabic = BASE + ("مرحبا بكم في العالم hello world " * 40)[:900]
    feed(tab, [crafted, arabic, "plain"])
    settled(tab)
    shown = tab.view.toPlainText().split("\n")
    assert len(shown[0]) < 300 and "more characters" in shown[0]
    assert shown[1] == arabic and shown[2] == "plain"  # ordinary text untouched
    assert tab._shown[0] == crafted  # the search and Save keep the whole line
    tab.search.setText("ب" * 1)
    settled(tab)
    assert tab.hits.text().startswith("2")


def test_follow_on_crafted_lines_never_holds_the_window(tab):
    def crafted(n: int) -> str:
        return BASE + ("aب" * 500)[:900] + f" end {n:07d}"

    feed(tab, [crafted(n) for n in range(900)])
    settled(tab)
    with Heartbeat() as beat:
        first = 0
        for _tick in range(3):
            first += 300
            feed(tab, [crafted(n) for n in range(first, first + 900)])
            settled(tab)
    assert beat.longest < 0.5, beat.longest  # one screen of them took 0.4 s to paint


# -- R5-L3 ----------------------------------------------------------------------------------------

def _hit_lines(count: int) -> list[str]:
    return [cjk(n) + (" HIT" if n % 50 == 0 and n else "") for n in range(count)]


def test_a_waiting_f3_survives_a_tick_that_drops_more_than_the_view_holds(tab):
    lines = _hit_lines(700)
    tab.search.setText("HIT")
    settled(tab)
    feed(tab, lines)
    APP.processEvents()
    cursor = tab.view.textCursor()
    cursor.setPosition(tab.view.document().findBlockByNumber(0).position())
    tab.view.setTextCursor(cursor)
    for _ in range(13):  # F3 to line 650, not in the view yet
        tab.find_next(backward=False)
    assert tab._goto is not None and tab._goto[0] == 650
    assert len(tab._in_view) < 100
    feed(tab, lines[100:] + [cjk(700 + k) for k in range(100)])  # drops 100 lines
    settled(tab)
    assert "#0000650" in tab.view.textCursor().block().text()  # it went there


def test_a_switch_to_hide_drops_a_waiting_f3(tab):
    lines = _hit_lines(700)
    tab.search.setText("HIT")
    settled(tab)
    feed(tab, lines)
    APP.processEvents()
    for _ in range(13):
        tab.find_next(backward=False)
    assert tab._goto is not None
    tab.search_mode.setCurrentIndex(tab.search_mode.findData("hide"))
    tab._render(keep_end=False)
    settled(tab)
    assert tab._goto is None
    # Not sent to a line of the Mark mode's numbering (#00651, no hit, in
    # the Hide view): the cursor stays where it was.
    assert tab.view.textCursor().blockNumber() < 5


# -- R5-L4, R5-L5, R5-L6 --------------------------------------------------------------------------

@posix_only
def test_a_group_of_zombies_counts_as_ended():
    proc = subprocess.Popen(["/bin/sh", "-c", "exit 0"], start_new_session=True)
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:  # dead, not yet reaped: a zombie
            with open(f"/proc/{proc.pid}/stat") as fh:
                if fh.read().rsplit(")", 1)[1].split()[0] == "Z":
                    break
            time.sleep(0.02)
        assert F._group_alive(proc.pid) is False  # was True for as long as nobody reaped it
    finally:
        proc.wait()


@posix_only
def test_stops_wait_for_the_group_does_not_spin(tmp_path, monkeypatch):
    stubborn = tmp_path / "stubborn"
    stubborn.write_text("#!/bin/sh\ntrap 'echo got TERM' TERM\nwhile :; do sleep 0.2; done\n")
    stubborn.chmod(0o755)
    probes = []
    real = os.killpg

    def counting(pgid, sig):
        probes.append(sig)
        return real(pgid, sig)

    monkeypatch.setattr(F.os, "killpg", counting)
    proc = subprocess.Popen(["/bin/sh", "-c", F._CHANGE_SHELL, "c", "60", str(tmp_path / "j"),
                             str(F.JOURNAL_CAP), "t", str(stubborn)],
                            stdout=open(tmp_path / "j", "ab"), stderr=subprocess.STDOUT,
                            start_new_session=True, restore_signals=False)
    time.sleep(0.5)
    assert F._kill(proc)
    assert len([p for p in probes if p == 0]) < 300, len(probes)  # was ~450 000


@posix_only
def test_the_live_log_gets_the_last_line_after_a_journal_restart(tmp_path):
    """About 3 MB/s for 3 s against the 1 MiB cap, then a last line: the
    watchdog started the journal again right after it 1 time in 4 before."""
    chatty = tmp_path / "chatty"
    chatty.write_text(f"#!{sys.executable}\nimport sys, time\nn = 0\nt0 = time.time()\n"
                      "per = int(3e6 / 64 / 50)\n"
                      "while time.time() - t0 < 3:\n"
                      "    for _ in range(per):\n"
                      "        sys.stderr.write(f'(bootloader) line {n:09d} ' + 'x' * 34 + '\\n'); n += 1\n"
                      "    sys.stderr.flush(); time.sleep(0.02)\n"
                      "sys.stderr.write(f'LAST LINE after {n} lines\\n'); sys.stderr.flush()\n")
    chatty.chmod(0o755)
    missed, written = [], 0
    for trial in range(10):
        seen = []
        log = tmp_path / f"c{trial}.log"
        F.run_tool([str(chatty)], timeout=60, journal=str(log), token="tk", on_line=seen.append)
        # (A restart in the very moment of the last write can still cut it from
        # the journal itself on a loaded machine; what the journal holds, the
        # live log must have.)
        if b"LAST LINE" in log.read_bytes()[-8192:]:
            written += 1
            if not any(line.startswith("LAST LINE") for line in seen):
                missed.append((trial, seen[-2:]))
    assert written >= 5 and missed == []
