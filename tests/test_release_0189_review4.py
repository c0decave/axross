"""Review 4 of the 0.15.189 release candidate: the findings fixed before the
release, each the reviewer's repro.

* H1: the "one channel more after a minute" trial never fails a job: a job
  never gives up waiting for a channel while another worker of the session
  holds one - files of 300 s at the real 120 s / 60 s, with time sped up;
* M1: once the Telnet key gate dropped part of a line, the rest of it goes
  too, up to its Enter, while typing goes on (a password typed again across
  the prompt); a stray key, a pause and a code typed at its prompt still go;
  a notice ending in ":" or ")" must stand still longer;
* M2: Cancel All stops Retry Failed's slices;
* M3: the watchdog tells a sleep from a stall by what its timer wrote, for
  every platform's pair of clocks; a sleep never counts nor stops it;
* Lows: no per-file INFO line for a copy, one line per failure; the
  watchdog stops with one line after its last dump; the headless server has
  a crash file of its own; a program asking for bracketed paste after its
  mouse keeps the wheel.
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import paramiko  # noqa: E402
import pytest  # noqa: E402

from tests.test_hang_0188 import pump, pump_until  # noqa: E402
from tests.test_release_0189_review1 import term  # noqa: E402,F401 - the fixture
from tests.test_remote_terminals import until  # noqa: E402
from tests.test_sftp_channel_limit import APP, _open_channels  # noqa: E402


# -- H1: long jobs on a server at its channel limit ------------------------------------------------


class _SlowStats(dict):
    def get(self, key, default=None):
        if key == "fail_reads_at":
            time.sleep(0.25)
        return super().get(key, default)


@pytest.fixture
def capped_slow(tmp_path, monkeypatch):
    from unittest import mock

    from core.profiles import ConnectionProfile
    from core.ssh_client import SSHSession
    from tests import sftp_testkit as K

    cap = 3

    class Capped(K._Auth):
        t = None

        def check_channel_request(self, kind, chanid):
            if self.t is not None and _open_channels(self.t) >= cap:
                return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
            return super().check_channel_request(kind, chanid)

    class CappedServer(K.SftpServer):
        def _serve(self):
            while True:
                try:
                    conn, _ = self._sock.accept()
                except OSError:
                    return
                t = paramiko.Transport(conn)
                t.add_server_key(K._host_key())
                t.set_subsystem_handler("sftp", K._BytesPathSftpServer, K._Sftp, root=self.root,
                                        stats=self.stats, resolve_links=False)
                auth = Capped(self)
                auth.t = t
                t.start_server(server=auth)
                self._transports.append(t)

    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "ops.jsonl"))
    server = CappedServer("/")
    server.stats = _SlowStats()
    with mock.patch("pathlib.Path.home", return_value=home):
        s = SSHSession(ConnectionProfile(name="cap", protocol="sftp", host="127.0.0.1",
                                         port=server.port, username="u"))
        s.connect(password="x", on_unknown_host=lambda _e: True)
    yield s
    s.disconnect(); server.close()


#: Seconds of the channel limit's clock per real second: a job of ~8 s real
#: is one of ~320 s at the real CHANNEL_WAIT_S (120) and CHANNEL_RECOVER_S (60).
SPEED = 40.0


def test_h1_files_longer_than_the_wait_on_a_capped_server_lose_no_job(capped_slow, tmp_path,
                                                                      monkeypatch):
    import core.ssh_client as SC
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus

    assert (SC.CHANNEL_WAIT_S, SC.CHANNEL_RECOVER_S) == (120.0, 60.0)  # (the real defaults)
    real = time.monotonic
    started_at = real()
    monkeypatch.setattr(SC, "_clock", lambda: started_at + (real() - started_at) * SPEED)
    s = capped_slow
    s.list_dir(str(tmp_path))  # (the browsing channel: 1 of 3)
    src = tmp_path / "src"; src.mkdir()
    for i in range(8):
        (src / f"f{i}.bin").write_bytes(os.urandom(1024 * 1024))
    dst = tmp_path / "dst"; dst.mkdir()
    mgr = TransferManager(max_parallel=4)
    done = {}
    try:
        mgr.transfer_files_in_background(s, LocalFS(), [str(src)], str(dst),
                                         TransferDirection.DOWNLOAD,
                                         on_done=lambda jobs: done.setdefault("j", jobs))
        assert until(lambda: (APP.processEvents(), "j" in done)[1], 10)
        started = real()
        while real() < started + 240 and mgr.unfinished():
            APP.processEvents()
            time.sleep(0.01)
        jobs = done["j"]
        bad = [(Path(j.source_path).name, (j.error_message or "")[:80]) for j in jobs
               if j.status is not TransferStatus.DONE]
        assert not bad, bad  # (0 lost - not even the first refusal's)
    finally:
        mgr.shutdown()


# -- M1: the Telnet key gate, line by line ------------------------------------------------------------


def _run(body, typing, wait_for="alice@box:~$", settle=1.5):
    from tests.test_release_0189_review2 import _telnet
    from tests.test_remote_terminals_review1 import PASSWORD
    from tests.test_remote_terminals_review5 import _rec

    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        body(conn)
        _rec(conn, log, 10)

    s, screen, _ = _telnet(script)
    try:
        assert screen.wait("Password: ", 10)
        typing(s, PASSWORD.encode())
        assert screen.wait(wait_for, 15), screen.text
        time.sleep(settle)
        return PASSWORD.encode(), b"".join(c for _, c in log).replace(b"\x00", b""), s, log
    finally:
        screen.stop(); s.close()


@pytest.mark.parametrize("pace", [0.05, 0.12, 0.15])
def test_m1_a_password_typed_again_across_the_prompt_sends_no_tail(pace):
    def body(conn):
        conn.sendall(b"\r\n")
        time.sleep(1.6)
        conn.sendall(b"Last login: today\r\nalice@box:~$ ")

    def typing(s, pw):
        time.sleep(0.6 + (1.6 - len(pw) * pace if pace < 0.08 else 0))  # (across the prompt)
        for ch in pw + b"\r":
            s.write(bytes([ch]))
            time.sleep(pace)

    pw, sent, _s, _log = _run(body, typing, settle=2.0)
    leaked = [pw[i:] for i in range(len(pw) - 2) if pw[i:] in sent]
    assert not leaked, f"password tail reached the shell: {leaked[0]!r} in {sent!r}"


@pytest.mark.parametrize("early", [b"1", b" "])
def test_m1_a_stray_key_a_pause_then_the_code_at_its_prompt_goes(early):
    from tests.test_release_0189_review2 import _telnet
    from tests.test_remote_terminals_review5 import _rec

    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\n")
        time.sleep(2.0)
        conn.sendall(b"Verification code: ")
        _rec(conn, log, 8)

    s, screen, _ = _telnet(script)
    try:
        time.sleep(1.0)
        s.write(early)  # (while the server checks: dropped)
        assert screen.wait("Verification code:", 10), screen.text
        time.sleep(0.8)
        for ch in b"123456\r":  # (typed at 0.1 s a key)
            s.write(bytes([ch]))
            time.sleep(0.1)
        assert until(lambda: b"123456" in b"".join(c for _, c in log), 6), screen.text
        sent = b"".join(c for _, c in log).replace(b"\x00", b"")
        assert sent == b"123456\r", sent
    finally:
        screen.stop(); s.close()


@pytest.mark.parametrize("notice, pause", [
    (b"\r\nVerifying account with directory server:", 2.5),
    (b"\r\nWelcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-49-generic x86_64)", 2.0),
])
def test_m1_a_notice_ending_like_a_question_lets_no_password_through(notice, pause):
    def body(conn):
        conn.sendall(notice)
        time.sleep(pause)
        conn.sendall(b" ok\r\nalice@box:~$ ")

    def typing(s, pw):
        time.sleep(1.4)  # (more than half a second after the notice stood still)
        s.write(pw + b"\r")

    pw, sent, _s, _log = _run(body, typing)
    assert pw not in sent, sent


# -- M2: Cancel All during Retry Failed's slices ---------------------------------------------------------


def test_m2_cancel_all_during_the_slices_queues_nothing_more(monkeypatch):
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferJob, TransferStatus
    from ui.transfer_dock import TransferDock

    mgr = TransferManager(max_parallel=1)
    queued = []
    monkeypatch.setattr(mgr._worker, "enqueue", queued.append)
    monkeypatch.setattr(mgr._worker, "enqueue_many", queued.extend)
    dock = TransferDock(mgr)
    try:
        fs = LocalFS()
        for i in range(34_000):
            job = TransferJob(source_path=f"/s/{i}", dest_path=f"/d/{i}", filename=str(i),
                              source_backend=fs, dest_backend=fs)
            job.status = TransferStatus.ERROR
            mgr._jobs[job.job_id] = job
        pump(0.1)
        dock._retry_failed()
        pump(0.15)
        at_cancel = len(queued)
        assert 0 < at_cancel < 34_000, at_cancel  # (still slicing)
        mgr.cancel_all()
        assert pump_until(lambda: mgr._committing == 0, 60)
        pump(0.3)
        assert len(queued) == at_cancel, f"{len(queued) - at_cancel} queued after Cancel All"
    finally:
        dock.deleteLater()
        mgr.shutdown()


# -- M3: a sleep is told from a stall by what the timer wrote ---------------------------------------------


@pytest.fixture
def dog(tmp_path, monkeypatch):
    import faulthandler

    from core import gui_watchdog as GW

    monkeypatch.setattr(faulthandler, "dump_traceback_later", lambda *a, **k: None)
    monkeypatch.setattr(faulthandler, "cancel_dump_traceback_later", lambda: None)
    clock = {"mono": 100.0, "wall": 1000.0}
    handle = open(tmp_path / "crash.log", "a", encoding="utf-8")
    watch = GW.GuiStallWatchdog(handle, 10.0, clock=lambda: clock["mono"],
                                wall=lambda: clock["wall"])
    watch._last = (clock["mono"], clock["wall"])
    watch._arm()
    watch.clock = clock

    def timer_fires():  # (what faulthandler's C timer writes)
        with open(tmp_path / "crash.log", "a", encoding="utf-8") as raw:
            raw.write("Timeout (0:00:10)!\nThread 0x1 (most recent call first):\n")

    watch.timer_fires = timer_fires
    yield watch
    handle.close()


def test_m3_windows_a_night_asleep_is_no_stall_and_never_uses_up_the_dumps(dog, tmp_path):
    """Windows: the monotonic clock counts the sleep, the timer's wait does
    not (no dump)."""
    for _night in range(4):
        dog.clock["mono"] += 8 * 3600
        dog.clock["wall"] += 8 * 3600
        dog.beat()
    assert dog.dumps == 0 and all(asleep for _g, asleep in dog.stalls)
    assert "GUI stalled" not in (tmp_path / "crash.log").read_text()
    dog.clock["mono"] += 12
    dog.timer_fires()  # (then a real stall: still written)
    dog.beat()
    assert dog.dumps == 1 and dog._armed


def test_m3_linux_a_sleep_leaves_nothing(dog, tmp_path):
    """Linux: CLOCK_MONOTONIC and the timer both stop in the sleep."""
    dog.clock["mono"] += 1.0
    dog.clock["wall"] += 8 * 3600
    dog.beat()
    assert dog.dumps == 0 and dog.stalls == []
    assert (tmp_path / "crash.log").read_text() == ""


def test_m3_macos_the_timers_dump_of_a_sleep_is_said_as_such(dog, tmp_path):
    """macOS (Python 3.11/3.12): mach_absolute_time stops in the sleep, the
    timed wait (on the wall clock) does not - its dump is written."""
    dog.clock["mono"] += 1.0
    dog.clock["wall"] += 8 * 3600
    dog.timer_fires()
    dog.beat()
    assert dog.dumps == 0 and dog.stalls and dog.stalls[0][1]
    text = (tmp_path / "crash.log").read_text()
    assert "the dump above was the machine sleeping" in text and "GUI stalled" not in text


def test_m3_a_real_stall_on_any_platform_counts(dog, tmp_path):
    dog.clock["mono"] += 15.0
    dog.clock["wall"] += 15.0
    dog.timer_fires()
    dog.beat()
    assert dog.dumps == 1 and dog.stalls == [(15.0, False)]
    assert "GUI stalled >= 10 s: 15.0 s" in (tmp_path / "crash.log").read_text()


def test_m3_a_kill_usr1_dump_is_no_stall(dog, tmp_path):
    with open(tmp_path / "crash.log", "a", encoding="utf-8") as raw:
        raw.write("Current thread 0x1 (most recent call first):\n")
    dog.clock["mono"] += 1.0
    dog.beat()
    assert dog.dumps == 0 and dog.stalls == []


# -- Lows ---------------------------------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX timing")
def test_low_the_watchdog_stops_with_one_line_after_its_last_dump(tmp_path):
    code = textwrap.dedent(f"""
        import os, sys, time
        sys.path.insert(0, {str(ROOT)!r})
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from pathlib import Path
        from PyQt6.QtCore import QTimer
        from PyQt6.QtWidgets import QApplication
        from core.crash_log import open_crash_log
        from core import gui_watchdog as GW
        app = QApplication([])
        path, handle = open_crash_log(Path({str(tmp_path)!r}), "axross", "test")
        GW.MAX_DUMPS = 1
        dog = GW.GuiStallWatchdog(handle, 0.5)
        dog.start(app)
        def stall():
            end = time.monotonic() + 1.0
            while time.monotonic() < end:
                pass
        for at in (200, 2000, 3800):
            QTimer.singleShot(at, stall)
        QTimer.singleShot(5500, app.quit)
        app.exec()
        dog.stop()
        print("dumps", dog.dumps)
        """)
    env = {k: v for k, v in os.environ.items() if k != "AXROSS_GUI_WATCHDOG_SECONDS"}
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                       env={**env, "HOME": str(tmp_path)})
    assert r.returncode == 0 and "dumps 1" in r.stdout, r.stderr
    log = (tmp_path / "crash.log").read_text(encoding="utf-8")
    assert log.count("Timeout (") == 1 and log.count("GUI stalled") == 1
    stop = "the GUI-stall watchdog stopped after 1 dumps; no more this run ---"
    assert log.rstrip().endswith(stop), log[-400:]


def test_low_the_headless_server_never_rotates_axross_crash_log(tmp_path):
    from core.crash_log import open_crash_log
    from core.mcp_cli import MCP_CRASH_FILE

    (tmp_path / "crash.log").write_text("x" * (1024 * 1024 + 1))
    _p, gui = open_crash_log(tmp_path, "axross", "0.15.189")
    for _start in range(2):
        with open(tmp_path / MCP_CRASH_FILE, "a") as grow:
            grow.write("y" * (1024 * 1024 + 1))
        _p, mcp = open_crash_log(tmp_path, "axross-headless-mcp", "0.15.189",
                                 file_name=MCP_CRASH_FILE)
        mcp.close()
    gui.write("GUI DUMP MARKER\n")
    gui.flush()
    assert "GUI DUMP MARKER" in (tmp_path / "crash.log").read_text()
    gui.close()


def test_low_the_headless_server_writes_its_own_crash_file(tmp_path):
    code = textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(ROOT)!r})
        from core import mcp_cli
        mcp_cli.boot()
        print("booted")
        """)
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                       env={**os.environ, "HOME": str(tmp_path)})
    assert r.returncode == 0, r.stderr
    logs = tmp_path / ".local" / "state" / "axross" / "logs"
    assert "--- axross-headless-mcp " in (logs / "crash-mcp.log").read_text()
    assert not (logs / "crash.log").exists()


def test_low_a_program_asking_for_bracketed_paste_after_its_mouse_keeps_the_wheel(term):  # noqa: F811
    from tests.test_shell_scroll import feed, wheel

    feed(term, b"\x1b[?2004huser@box:~$ ")
    feed(term, b"\x1b[?2004l\r\n")
    feed(term, b"\x1b[?1049h\x1b[?2004h\x1b[1;1H;; *scratch* buffer")
    feed(term, b"\x1b[?1000h\x1b[?1006h\x1b[?2004h")  # (the mouse in a later write)
    wheel(term, +1)
    assert term.sent and term.sent[0].startswith(b"\x1b[<64;")


def test_low_hostile_modes_and_a_prompt_in_one_read_still_give_no_wheel(term):  # noqa: F811
    from tests.test_shell_scroll import feed, wheel

    feed(term, b"\x1b[?2004huser@box:~$ \x1b[?2004l\r\n")
    feed(term, b"\x1b[?1049h\x1b[?1000h\x1b[?1006h\x1b[?2004huser@box:~$ ")
    wheel(term, +1)
    assert term.sent == []


def test_low_a_copy_logs_no_per_file_info_and_one_line_per_failure(tmp_path, caplog, monkeypatch):
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus

    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "ops.jsonl"))
    (tmp_path / "src").mkdir()
    (tmp_path / "dst").mkdir()
    for i in range(5):
        (tmp_path / "src" / f"f{i}").write_bytes(b"x" * 10)
    mgr = TransferManager(max_parallel=1)
    try:
        caplog.set_level(logging.DEBUG)
        fs = LocalFS()
        jobs = [mgr.transfer_file(fs, fs, str(tmp_path / "src" / f"f{i}"),
                                  str(tmp_path / "dst" / f"f{i}"), TransferDirection.UPLOAD,
                                  size=10) for i in range(5)]
        jobs.append(mgr.transfer_file(fs, fs, str(tmp_path / "src" / "gone"),
                                      str(tmp_path / "dst" / "gone"), TransferDirection.UPLOAD,
                                      size=10))
        assert pump_until(lambda: all(j.status in (TransferStatus.DONE, TransferStatus.ERROR)
                                      for j in jobs), 20)
        pump(0.2)
    finally:
        mgr.shutdown()
    loud = [r for r in caplog.records if r.levelno >= logging.INFO]
    per_file = [r.getMessage() for r in loud
                if any(w in r.getMessage() for w in ("Integrity OK", "Not resuming",
                                                    "Transfer complete"))]
    assert not per_file, per_file
    about_gone = [r.getMessage()[:120] for r in loud if "gone" in r.getMessage()]
    assert len(about_gone) == 1, about_gone
