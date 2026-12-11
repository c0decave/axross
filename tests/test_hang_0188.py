"""axross 0.15.188 froze for over 12 hours after a copy of 100,000 files with
mass failures and Retry Failed pressed twice (the investigation:
docs of the release, the harness in its scratchpad). Each cause, under a
time budget:

1. the Log dock laid out a long run without break opportunities in
   quadratic time (1 MiB: 47 s, 2 MiB: 193 s) - records are cut for the
   view, every write has a budget, the view wraps anywhere;
2. a log line could be many MB - EscapingFormatter caps every message;
3. every finished retry scanned every job for partials in use (44-65 ms per
   file at 90,000 jobs, event-loop turns of up to 350 s) - by destination;
4. Retry Failed queued 34,000 jobs in one go (a 20-29 s freeze) - in slices;
5. the Log dock wrote once per event-loop turn - at most every 75 ms;
6. a copied file was an INFO line, a failure three lines - DEBUG / one line;
7. a GUI thread that stalls is written down by a watchdog (core.gui_watchdog);
8. the standalone programs and the headless server have axross's crash.log
   (core.crash_log) and a log file of their own.
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QTimer, Qt  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMainWindow  # noqa: E402

APP = QApplication.instance() or QApplication([])


class _Stalls:
    """The longest gap between the turns of a 10 ms heartbeat (s)."""

    def __init__(self) -> None:
        self.longest = 0.0
        self._last = time.monotonic()
        self._timer = QTimer()
        self._timer.setInterval(10)
        self._timer.timeout.connect(self._beat)
        self._timer.start()

    def _beat(self) -> None:
        now = time.monotonic()
        self.longest = max(self.longest, now - self._last)
        self._last = now

    def stop(self) -> float:
        self._timer.stop()
        self._beat()
        return self.longest


def pump(seconds: float) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.002)


def pump_until(cond, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if cond():
            return True
        time.sleep(0.002)
    return cond()


@pytest.fixture
def dock():
    from ui.log_dock import LogDock

    win = QMainWindow()
    d = LogDock(win)
    win.addDockWidget(Qt.DockWidgetArea.BottomDockWidgetArea, d)
    win.resize(900, 600)
    win.show()
    pump(0.1)
    d._clear()
    yield d
    d.shutdown()
    win.close()
    win.deleteLater()


# -- 1. the Log dock ------------------------------------------------------------------------------

#: What 0.15.188 made of 512 KiB of binary data in a message: one line of
#: ``\x00`` escapes, 2 MiB without a break opportunity (minutes to lay out).
UNBREAKABLE = "\\x00" * (512 * 1024 // 4 * 4)


def test_1_one_huge_unbreakable_record_reaches_the_view_at_once(dock):
    stalls = _Stalls()
    started = time.monotonic()
    dock._on_log_record("12:00:00 [ERROR  ] x: " + UNBREAKABLE, logging.ERROR)
    assert pump_until(lambda: not dock._pending, 10)
    pump(0.1)
    took, longest = time.monotonic() - started, stalls.stop()
    assert longest < 1.0 and took < 2.0, (longest, took)
    text = dock._log_view.toPlainText()
    assert "bytes cut, the log file has them" in text
    assert len(text) < 16 * 1024


def test_1_resize_and_filter_changes_after_it_are_bounded(dock):
    dock._on_log_record("12:00:00 [ERROR  ] x: " + UNBREAKABLE, logging.ERROR)
    assert pump_until(lambda: not dock._pending, 10)
    stalls = _Stalls()
    for width in (300, 1200, 500):
        dock.window().resize(width, 600)
        pump(0.05)
    dock._on_level_changed("ERROR")
    dock._on_level_changed("DEBUG")
    dock.set_area_filter({"protocols"})
    dock.set_area_filter(None)
    pump(0.2)
    assert stalls.stop() < 1.0


def test_1_a_write_takes_its_budget_the_rest_follows(dock):
    from ui import log_dock as LD

    record = "y" * LD.RECORD_DISPLAY_CHARS
    for _ in range(200):  # (1.6 MiB in all)
        dock._on_log_record(record, logging.INFO)
    dock._write_timer.stop()
    dock._write_pending()
    written = dock._log_view.document().characterCount()
    assert written <= LD.WRITE_BUDGET_CHARS + 2 * LD.RECORD_DISPLAY_CHARS
    assert dock._pending  # (the rest waits for the next write)
    assert pump_until(lambda: not dock._pending, 10)
    assert dock._log_view.document().blockCount() >= 200


def test_1_display_text_cuts_with_a_note():
    from ui.log_dock import display_text

    assert display_text("short") == "short"
    shown = display_text("ä" * 10_000, limit=100)
    assert shown.startswith("ä" * 100)
    assert shown.endswith(f"({chr(0x2026)} {9_900 * 2} bytes cut, the log file has them)")


# -- 2. EscapingFormatter --------------------------------------------------------------------------


@pytest.mark.parametrize("payload", ["\x00" * (8 * 1024 * 1024), "a" * (5 * 1024 * 1024)])
def test_2_no_log_line_is_multi_megabyte(payload, tmp_path):
    from core.log_config import MESSAGE_MAX_CHARS, EscapingFormatter

    record = logging.LogRecord("core.x", logging.ERROR, __file__, 1, "%s", (payload,), None)
    started = time.monotonic()
    line = EscapingFormatter("%(message)s").format(record)
    assert time.monotonic() - started < 1.0
    assert len(line) < MESSAGE_MAX_CHARS + 200
    assert f"cut: the message had {len(payload)} characters" in line


def test_2_the_file_log_gets_the_capped_line(tmp_path):
    from core import log_config

    handler = log_config._make_file_handler(tmp_path / "x.log", log_config.LogSettings())
    try:
        record = logging.LogRecord("core.x", logging.ERROR, __file__, 1, "%s",
                                   ("\x01" * (4 * 1024 * 1024),), None)
        handler.emit(record)
        handler.flush()
    finally:
        handler.close()
    assert (tmp_path / "x.log").stat().st_size < 128 * 1024


# -- 3. partials in use: by destination -------------------------------------------------------------


def test_3_a_finished_retry_costs_no_scan_of_every_job(monkeypatch):
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferJob, TransferStatus

    mgr = TransferManager(max_parallel=1)
    try:
        monkeypatch.setattr(mgr, "_remove_partials", lambda pairs: None)
        fs = LocalFS()
        failed = []
        for i in range(60_000):  # (the list of a big copy with failures)
            job = TransferJob(source_path=f"/s/{i}", dest_path=f"/d/{i}", use_temp_file=True,
                              temp_path=f"/d/.{i}.part-x", source_backend=fs, dest_backend=fs)
            job.status = TransferStatus.ERROR
            mgr._jobs[job.job_id] = job
            mgr._index_temp_job(job)
            failed.append(job)
        retries = []
        for job in failed[:300]:
            retry = TransferJob(source_path=job.source_path, dest_path=job.dest_path,
                                use_temp_file=True, temp_path=job.dest_path + ".part-y",
                                source_backend=fs, dest_backend=fs)
            retry.status = TransferStatus.DONE
            mgr._jobs[retry.job_id] = retry
            mgr._index_temp_job(retry)
            retries.append(retry)
        started = time.monotonic()
        for retry in retries:
            mgr._remove_superseded_partials(retry)
        took = time.monotonic() - started
        assert took < 0.3, f"{took / len(retries) * 1000:.2f} ms per finished retry"
    finally:
        mgr.shutdown()


def test_3_a_partial_in_use_by_a_queued_retry_is_kept(monkeypatch):
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferJob, TransferStatus

    mgr = TransferManager(max_parallel=1)
    try:
        removed = []
        monkeypatch.setattr(mgr, "_remove_partials", removed.extend)
        fs = LocalFS()

        def job(status, temp):
            j = TransferJob(source_path="/s/a", dest_path="/d/a", use_temp_file=True,
                            temp_path=temp, source_backend=fs, dest_backend=fs)
            j.status = status
            mgr._jobs[j.job_id] = j
            mgr._index_temp_job(j)
            return j

        job(TransferStatus.ERROR, "/d/.a.part-1")
        job(TransferStatus.ERROR, "/d/.a.part-2")
        job(TransferStatus.PENDING, "/d/.a.part-2")  # (a queued retry continues part-2)
        done = job(TransferStatus.DONE, "/d/.a.part-3")
        mgr._remove_superseded_partials(done)
        assert [p for _b, p in removed] == ["/d/.a.part-1"]
    finally:
        mgr.shutdown()


# -- 4. Retry Failed in slices ----------------------------------------------------------------------


def test_4_retry_failed_of_34000_jobs_never_stalls_the_window(monkeypatch):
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
            job.error_message = "Permission denied"
            mgr._jobs[job.job_id] = job
        pump(0.1)
        stalls = _Stalls()
        dock._retry_failed()
        assert pump_until(lambda: len(queued) == 34_000, 120)
        pump(0.1)
        longest = stalls.stop()
        assert longest < 0.25, f"the window stood still for {longest:.2f} s"
        # (pressed again: the jobs retried already are not queued twice)
        dock._retry_failed()
        pump(0.3)
        assert len(queued) == 34_000
    finally:
        dock.deleteLater()
        mgr.shutdown()


# -- 5. the Log dock writes at most every WRITE_INTERVAL_MS -------------------------------------------


def test_5_a_steady_trickle_is_written_in_few_writes(dock, monkeypatch):
    from ui import log_dock as LD

    writes = []
    real = dock._write_pending

    def counted():
        writes.append(time.monotonic())
        real()

    monkeypatch.setattr(dock, "_write_pending", counted)
    dock._write_timer.timeout.disconnect()
    dock._write_timer.timeout.connect(counted)
    started = time.monotonic()
    for i in range(300):  # (one record a turn of the event loop)
        dock._on_log_record(f"record {i}", logging.INFO)
        APP.processEvents()
        time.sleep(0.002)
    assert pump_until(lambda: not dock._pending, 5)
    took = time.monotonic() - started
    assert len(writes) <= took * 1000 / LD.WRITE_INTERVAL_MS + 3, (len(writes), took)
    assert dock._log_view.document().blockCount() >= 300


# -- 6. log levels -------------------------------------------------------------------------------------


def test_6_a_copy_logs_no_line_per_file_and_one_per_failure(tmp_path, caplog):
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus

    (tmp_path / "src").mkdir()
    (tmp_path / "dst").mkdir()
    for i in range(5):
        (tmp_path / "src" / f"f{i}").write_bytes(b"x" * 10)
    mgr = TransferManager(max_parallel=1)
    try:
        caplog.set_level(logging.INFO)
        fs = LocalFS()
        jobs = [mgr.transfer_file(fs, fs, str(tmp_path / "src" / f"f{i}"),
                                  str(tmp_path / "dst" / f"f{i}"), TransferDirection.UPLOAD,
                                  size=10) for i in range(5)]
        jobs.append(mgr.transfer_file(fs, fs, str(tmp_path / "src" / "missing"),
                                      str(tmp_path / "dst" / "missing"),
                                      TransferDirection.UPLOAD, size=10))
        assert pump_until(lambda: all(j.status in (TransferStatus.DONE, TransferStatus.ERROR)
                                      for j in jobs), 20)
        pump(0.2)
    finally:
        mgr.shutdown()
    info = [r for r in caplog.records if r.levelno >= logging.INFO]
    assert not [r for r in info if "Transfer complete" in r.getMessage()]
    about_missing = [r for r in info if "missing" in r.getMessage()
                     and r.levelno >= logging.WARNING]
    assert len(about_missing) == 1, [r.getMessage() for r in about_missing]


# -- 7. the GUI-stall watchdog ---------------------------------------------------------------------------


def _child(tmp_path, body: str, seconds: float = 60) -> subprocess.CompletedProcess:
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
        """) + textwrap.dedent(body)
    env = {**os.environ, "HOME": str(tmp_path)}
    env.pop("AXROSS_GUI_WATCHDOG_SECONDS", None)
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          timeout=seconds, env=env)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX timing")
def test_7_a_stall_is_written_once_and_the_process_lives_on(tmp_path):
    r = _child(tmp_path, """
        dog = GW.GuiStallWatchdog(handle, 1.0)
        dog.start(app)
        def stuck_in_a_layout():
            end = time.monotonic() + 2.5
            while time.monotonic() < end:  # (holds the GIL, as a Qt call does)
                pass
        QTimer.singleShot(200, stuck_in_a_layout)
        QTimer.singleShot(4000, app.quit)
        app.exec()
        dog.stop()
        print("alive", dog.dumps, len(dog.stalls))
        """)
    assert r.returncode == 0, r.stderr
    assert "alive 1 1" in r.stdout
    log = (tmp_path / "crash.log").read_text(encoding="utf-8")
    assert log.count("Timeout (0:00:01)!") == 1
    assert "stuck_in_a_layout" in log
    assert "GUI stalled >= 1 s" in log


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX timing")
def test_7_a_modal_dialog_is_no_stall(tmp_path):
    r = _child(tmp_path, """
        from PyQt6.QtWidgets import QDialog
        dog = GW.GuiStallWatchdog(handle, 1.0)
        dog.start(app)
        def ask():
            box = QDialog()
            QTimer.singleShot(2500, box.accept)
            box.exec()  # (an event loop of its own: the heartbeat goes on)
            app.quit()
        QTimer.singleShot(100, ask)
        app.exec()
        dog.stop()
        print("dumps", dog.dumps)
        """)
    assert r.returncode == 0, r.stderr
    assert "dumps 0" in r.stdout
    assert "Timeout" not in (tmp_path / "crash.log").read_text(encoding="utf-8")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX timing")
def test_7_no_more_than_max_dumps(tmp_path):
    r = _child(tmp_path, """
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
        print("dumps", dog.dumps, "stalls", len(dog.stalls))
        """)
    assert r.returncode == 0, r.stderr
    assert "dumps 1 stalls 1" in r.stdout  # (one written, then it stopped: review 4, L2)
    log = (tmp_path / "crash.log").read_text(encoding="utf-8")
    assert log.count("Timeout (") == 1 and "stopped after 1 dumps; no more this run" in log


def test_7_a_sleep_of_the_machine_is_said_as_such(tmp_path, monkeypatch):
    """(Told by what the timer wrote since review 4 - every platform's clock
    pair: tests/test_release_0189_review4.py M3.) A long gap without a dump
    is a sleep; one with the timer's dump a stall."""
    import faulthandler

    from core import gui_watchdog as GW

    monkeypatch.setattr(faulthandler, "dump_traceback_later", lambda *a, **k: None)
    monkeypatch.setattr(faulthandler, "cancel_dump_traceback_later", lambda: None)
    clock = {"mono": 100.0, "wall": 1000.0}
    out = tmp_path / "crash.log"
    with open(out, "a", encoding="utf-8") as handle:
        dog = GW.GuiStallWatchdog(handle, 10.0, clock=lambda: clock["mono"],
                                  wall=lambda: clock["wall"])
        dog._last = (clock["mono"], clock["wall"])
        dog._arm()
        clock["mono"] += 3600.0  # (a monotonic clock that counts the sleep; no dump)
        clock["wall"] += 3600.0
        dog.beat()
        clock["mono"] += 12.0  # (a real stall: the timer wrote its dump)
        clock["wall"] += 12.0
        with open(out, "a", encoding="utf-8") as raw:
            raw.write("Timeout (0:00:10)!\n")
        dog.beat()
        dog.stop()
    assert [asleep for _gap, asleep in dog.stalls] == [True, False]
    assert "GUI stalled >= 10 s" in out.read_text(encoding="utf-8")


def test_7_off_in_tests_and_by_its_variable(monkeypatch):
    from core import gui_watchdog as GW

    assert os.environ.get(GW.ENV) == "0"  # (tests/conftest.py)
    assert GW.start_for(object()) is None
    for raw, want in (("0", 0.0), ("15", 15.0), ("x", GW.STALL_SECONDS), ("-1", GW.STALL_SECONDS)):
        assert GW.stall_seconds({GW.ENV: raw}) == want


# -- 8. the standalone programs' diagnostics -----------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="SIGUSR1")
def test_8_axross_markdown_has_its_log_and_crash_log(tmp_path):
    code = textwrap.dedent(f"""
        import os, signal, sys, threading, time, logging
        sys.path.insert(0, {str(ROOT)!r})
        from ui.standalone_app import diagnostics
        handle = diagnostics("axross-markdown", "0.17.6")
        logging.getLogger("ui.markdown_app").warning("a line in its own log")
        def waiting_for_a_page():
            time.sleep(30)
        threading.Thread(target=waiting_for_a_page, daemon=True).start()
        time.sleep(0.2)
        os.kill(os.getpid(), signal.SIGUSR1)
        time.sleep(0.2)
        print("alive")
        """)
    env = {**os.environ, "HOME": str(tmp_path), "XDG_STATE_HOME": str(tmp_path / "x")}
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                       env=env)
    assert r.returncode == 0 and "alive" in r.stdout, r.stderr
    logs = tmp_path / ".local" / "state" / "axross-markdown" / "logs"
    crash = (logs / "crash.log").read_text(encoding="utf-8")
    assert "--- axross-markdown 0.17.6, pid" in crash
    assert "(hanging? kill -USR1" in crash and "waiting_for_a_page" in crash
    assert "a line in its own log" in (logs / "axross-markdown.log").read_text(encoding="utf-8")
    assert oct((logs / "crash.log").stat().st_mode & 0o777) == "0o600"


def test_8_the_headless_server_has_a_crash_log(tmp_path):
    code = textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(ROOT)!r})
        from core import mcp_cli
        mcp_cli.boot()
        print("booted")
        """)
    env = {**os.environ, "HOME": str(tmp_path)}
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                       env=env)
    assert r.returncode == 0 and "booted" in r.stdout, r.stderr
    crash = (tmp_path / ".local" / "state" / "axross" / "logs" / "crash-mcp.log").read_text(
        encoding="utf-8")  # (its own file since review 4: never the window's crash.log)
    assert "--- axross-headless-mcp " in crash and "kill -USR1" in crash


def test_8_crash_log_paths_say_the_home_as_a_tilde():
    from core.crash_log import tilde

    assert tilde(Path.home() / ".local" / "state") == "~/.local/state"
    assert tilde("/etc/x") == "/etc/x"
