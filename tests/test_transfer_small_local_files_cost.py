"""Many small local files cost no more on four workers than on one.

Measured (scripts/pane_bench.py transfer_many: 2,000 small local files
through the queue and its dock): with transfers scheduled per endpoint and
the global cap at 4, the copy took 45 % longer and the GUI thread 70 % more
CPU than on the single worker before; the longest pause rose from 45 to
60-67 ms. Two causes, neither a hot spot of its own:

* four Python copy loops between local files side by side: no network
  round trip to hide, only turns on the GIL - for the workers and for the
  GUI thread's signals. A job between two in-process backends (LocalFS,
  RAM workspace) now holds core.transfer_pool.IN_PROCESS_COPY, one at a
  time; jobs with a network leg still run beside it;
* every job's end woke every idle worker (notify_all), each looked at the
  queue and found nothing: three wake-ups and GIL hand-overs per file. Now
  a job's end wakes one worker - none when the worker that ended it takes
  the next itself - and a worker that starts a job wakes the next only when
  another job can start.

And on the GUI thread, per job: the dock looked the job's row up on every
end signal, and the manager checked the job id against two sets in a
function call. Both are now one dictionary test. A local path's queue key
takes the path as it is when abspath would not change it.

The guards count work instead of timing it (the numbers move with the
host's load): wake-ups that find nothing, jobs between local files at
once, row look-ups per signal. pane_bench gives the times.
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

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import open_limits as OL  # noqa: E402
from core import transfer_pool as TP  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402
from core.transfer_worker import TransferDirection, TransferJob, TransferStatus  # noqa: E402

APP = QApplication.instance() or QApplication([])
FINAL = (TransferStatus.DONE, TransferStatus.ERROR, TransferStatus.CANCELLED)


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "config" / "settings.json")
    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "operations.jsonl"))


def pump_until(predicate, timeout: float = 30.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        APP.processEvents()
        if predicate():
            return True
        time.sleep(0.003)
    APP.processEvents()
    return predicate()


class Remote:
    """A session with a network leg (not in-process), two jobs at once."""

    transfer_concurrency = 2


def job(src, dst, source, dest) -> TransferJob:
    j = TransferJob(source_path=source, dest_path=dest)
    j.source_backend, j.dest_backend = src, dst
    return j


def take_now(sched, index=0):
    out = []
    stop = threading.Event()
    t = threading.Thread(target=lambda: out.append(sched.take(index, stop.is_set)))
    t.start()
    t.join(0.2)
    if t.is_alive():
        stop.set()
        sched.wake()
        t.join(2)
        return None
    return out[0]


def test_happy_copies_between_local_files_run_one_at_a_time_beside_remote_ones() -> None:
    sched = TP.JobScheduler(4)
    left, right, ram, remote = LocalFS(), LocalFS(), RamFsSession(), Remote()
    a = job(left, right, "/a/1", "/b/1")
    b = job(ram, left, "/r/2", "/b/2")  # another pair, also in-process
    c = job(remote, left, "/x/3", "/b/3")  # a download: it waits for the network
    for j in (a, b, c):
        sched.put(j)
    assert take_now(sched, 0)[0] is a
    assert take_now(sched, 1)[0] is c  # b waits for the in-process copy
    assert take_now(sched, 2) is None
    sched.done(a)
    assert take_now(sched, 2)[0] is b


def test_edge_a_subclass_of_local_files_is_not_taken_for_in_process() -> None:
    """MTP is a LocalFS subclass whose reads cross USB; only exact classes
    count."""
    from core.mtp_client import MtpSession

    assert TP._in_process(LocalFS()) and TP._in_process(RamFsSession())
    assert not TP._in_process(object.__new__(MtpSession))
    assert not TP._in_process(None)


def test_happy_a_jobs_end_wakes_no_idle_worker_when_its_own_takes_the_next() -> None:
    sched = TP.JobScheduler(4)
    local = LocalFS()
    jobs = [job(local, local, f"/a/{i}", f"/b/{i}") for i in range(3)]
    for j in jobs:
        sched.put(j)
    first = sched.take(0, lambda: False)[0]
    woke = []
    real_wait = sched._cond.wait

    def counting_wait(*args):
        result = real_wait(*args)
        woke.append(threading.current_thread().name)
        return result

    sched._cond.wait = counting_wait
    stop = threading.Event()
    idle = threading.Thread(target=lambda: sched.take(1, stop.is_set), name="idle")
    idle.start()
    time.sleep(0.1)  # waiting in take()
    sched.done(first, taking_next=True)
    assert sched.take(0, lambda: False)[0] is jobs[1]
    time.sleep(0.1)
    assert woke == []  # the idle worker slept on
    sched.done(jobs[1])  # not taking the next: the idle worker must
    idle.join(2)
    assert not idle.is_alive() and woke == ["idle"]


def test_edge_a_worker_above_a_lowered_limit_hands_the_wake_up_on() -> None:
    sched = TP.JobScheduler(2)
    remote = Remote()
    jobs = [job(remote, LocalFS(), f"/a/{i}", f"/b/{i}") for i in range(3)]
    for j in jobs:
        sched.put(j)
    a = sched.take(0, lambda: False)[0]
    b = sched.take(1, lambda: False)[0]
    got = []
    stop = threading.Event()
    waiting = threading.Thread(target=lambda: got.append(sched.take(0, stop.is_set)))
    sched.done(a, taking_next=True)  # worker 0 waits in take() again below
    sched.set_limit(1)
    waiting.start()
    time.sleep(0.1)
    assert not got  # worker 1 still runs b: one at a time
    parked = threading.Thread(target=lambda: sched.take(1, stop.is_set))
    sched.done(b, taking_next=True)  # worker 1 is above the limit now ...
    parked.start()
    waiting.join(2)
    assert got and got[0][0] is jobs[2]  # ... and passed the wake-up to worker 0
    stop.set()
    sched.wake()
    parked.join(2)


def test_e2e_many_small_local_files_on_four_workers_cost_few_wake_ups(
        tmp_path, monkeypatch) -> None:
    from core.transfer_manager import TransferManager
    from models.transfer_model import TransferModel
    from ui.transfer_dock import TransferDock

    src = tmp_path / "src"
    src.mkdir()
    paths = []
    for i in range(300):
        p = src / f"f{i}.bin"
        p.write_bytes(b"x" * 64)
        paths.append(str(p))
    out = tmp_path / "out"
    out.mkdir()

    picks, lookups = [0], [0]
    real_pick, real_get = TP.JobScheduler._pick, TransferModel.get_job

    def counting_pick(self):
        picks[0] += 1
        return real_pick(self)

    def counting_get(self, row):
        lookups[0] += 1
        return real_get(self, row)

    monkeypatch.setattr(TP.JobScheduler, "_pick", counting_pick)
    monkeypatch.setattr(TransferModel, "get_job", counting_get)
    inflight, most = [0], [0]
    lock = threading.Lock()
    real_open = LocalFS.open_read

    def tracking_open(self, path):
        with lock:
            inflight[0] += 1
            most[0] = max(most[0], inflight[0])
        try:
            return real_open(self, path)
        finally:
            with lock:
                inflight[0] -= 1

    monkeypatch.setattr(LocalFS, "open_read", tracking_open)
    mgr = TransferManager(max_parallel=4)
    dock = TransferDock(mgr)
    try:
        got = []
        mgr.transfer_files_in_background(LocalFS(), LocalFS(), paths, str(out),
                                         TransferDirection.UPLOAD, on_done=got.append)
        assert pump_until(lambda: bool(got))
        assert pump_until(lambda: all(j.status in FINAL for j in got[0])
                          and mgr.unfinished() == 0)
        dock._update_overall()
        assert all(j.status == TransferStatus.DONE for j in got[0])
        assert most[0] == 1  # one copy between local files at a time
        # A look at the queue per job, and a few for the workers' start -
        # every job's end woke all four workers: about 4 per job.
        assert picks[0] <= len(paths) + 20, picks[0]
        # No row look-up per end signal (the summary reads the rows once).
        assert lookups[0] <= 20, lookups[0]
        assert dock._overall_progress.format().startswith("Done – 300 copied")
    finally:
        mgr.shutdown()
        dock.deleteLater()


@pytest.mark.parametrize("path", ["/a/b", "/a/./b", "/a//b", "/a/b/", "/a/../b", "/a/.hidden",
                                  "/", "/a/b.", "/A/B", "relative/x", "", "/a/b/.."])
def test_edge_a_local_path_key_skips_abspath_only_where_it_changes_nothing(path) -> None:
    """The key of a local path is its abspath, casefolded; an absolute path
    without "." components, doubled or trailing slashes is its own abspath,
    and is taken as it is (abspath per path was half the cost of a queue
    entry)."""
    assert TP._path_key(LocalFS(), path) == ("local", os.path.abspath(path).casefold())
