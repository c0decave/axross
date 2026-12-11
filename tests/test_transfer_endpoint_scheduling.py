"""Transfers are scheduled by endpoint, not one global slot.

The user's report: copies between different systems ran one after the
other, never side by side - even when the next copy involved another
system or the other direction. Every job waited for one global slot
(core.transfer_pool DEFAULT_PARALLEL was 1). Now each job holds its two
endpoints (the source and the destination connection; this machine's disk
is one endpoint), jobs that share none run side by side, an endpoint
carries as many jobs as its backend can (endpoint_limit), the global cap
(the Parallel transfers setting, default 4) still bounds the total, and:

* jobs of one source / destination pair start in queue order;
* a job never overtakes an earlier queued job it depends on (a move after
  a copy of the same file, two writes to one target path);
* two jobs never write one destination path at once.

The scheduler is driven alone (deterministic), then the manager with real
worker threads over fake endpoints whose reads take a controlled time.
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
def _isolated_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "config" / "settings.json")
    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "operations.jsonl"))


# ---------------------------------------------------------------------------
# Scheduler helpers
# ---------------------------------------------------------------------------


class One:
    """An endpoint that carries one job at a time (FTP after a refused
    login, MTP, SCP, ...)."""

    transfer_concurrency = 1


class Two:
    transfer_concurrency = 2


class Many:
    transfer_concurrency = 8


def job(src, dst, source="/s", dest="/d", move=False) -> TransferJob:
    j = TransferJob(source_path=source, dest_path=dest, move=move)
    j.source_backend = src
    j.dest_backend = dst
    return j


def _never() -> bool:
    return False


def take_now(sched, index=0):
    """take() without blocking: None when nothing may start right now."""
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


def took(sched, index=0):
    """The job a worker gets now (claimed); fails instead of blocking."""
    got = take_now(sched, index)
    assert got is not None, "no job could start"
    taken, claimed = got
    assert claimed
    return taken


def put(sched, *jobs):
    for j in jobs:
        sched.put(j)
    return jobs


# ---------------------------------------------------------------------------
# The scheduler alone
# ---------------------------------------------------------------------------


def test_happy_two_pairs_that_share_no_endpoint_run_at_once() -> None:
    """A -> B and C -> D: every endpoint carries one job, yet they overlap."""
    sched = TP.JobScheduler(4)
    a, b, c, d = One(), One(), One(), One()
    ab1, ab2, cd1, cd2 = put(sched, job(a, b, "/1", "/b1"), job(a, b, "/2", "/b2"),
                             job(c, d, "/3", "/d3"), job(c, d, "/4", "/d4"))
    assert took(sched, 0) is ab1
    assert took(sched, 1) is cd1  # not behind A -> B
    assert take_now(sched, 2) is None  # ab2 and cd2 wait for their endpoints
    sched.done(cd1)
    assert took(sched, 2) is cd2
    sched.done(ab1)
    assert took(sched, 3) is ab2


def test_edge_a_shared_source_is_bounded_by_its_own_limit() -> None:
    """A -> B and A -> C: A carries two at once, the third waits for A."""
    sched = TP.JobScheduler(8)
    a, b, c, d = Two(), Many(), Many(), Many()
    first, second, third = put(sched, job(a, b, "/1", "/x1"), job(a, c, "/2", "/x2"),
                               job(a, d, "/3", "/x3"))
    other = put(sched, job(b, c, "/4", "/x4"))[0]
    assert took(sched, 0) is first
    assert took(sched, 1) is second
    assert took(sched, 2) is other  # A is full; B -> C does not use A
    assert take_now(sched, 3) is None
    assert sched.endpoint_load()[id(a)] == 2
    sched.done(second)
    assert took(sched, 3) is third


def test_edge_both_directions_follow_both_limits() -> None:
    """A -> B and B -> A share both endpoints: each follows both limits."""
    sched = TP.JobScheduler(8)
    a, b, c = One(), Two(), Many()
    there, back, onward = put(sched, job(a, b, "/a", "/b/a"), job(b, a, "/b/x", "/x"),
                              job(b, c, "/b/y", "/c/y"))
    assert took(sched, 0) is there
    assert took(sched, 1) is onward  # B has room for a second job, A has none
    assert take_now(sched, 2) is None  # B -> A waits for A (and now B is full)
    sched.done(onward)
    assert take_now(sched, 2) is None  # B has room again, A still has none
    sched.done(there)
    assert took(sched, 2) is back


def test_edge_a_job_with_the_same_endpoint_on_both_ends_holds_it_once() -> None:
    sched = TP.JobScheduler(4)
    a = Two()
    first, second = put(sched, job(a, a, "/1", "/c1"), job(a, a, "/2", "/c2"))
    assert took(sched, 0) is first
    assert took(sched, 1) is second  # one slot of A each, not two


def test_happy_jobs_of_one_pair_start_in_queue_order_even_when_the_head_waits() -> None:
    """The head of a pair waits for its target path: nothing of that pair
    overtakes it, another pair goes on."""
    sched = TP.JobScheduler(8)
    a, b, c = Many(), Many(), Many()
    writer = put(sched, job(c, b, "/c/x", "/b/x"))[0]
    assert took(sched, 0) is writer  # writes /b/x
    head, behind = put(sched, job(a, b, "/a/x", "/b/x"), job(a, b, "/a/y", "/b/y"))
    elsewhere = put(sched, job(c, b, "/c/z", "/b/z"))[0]
    assert took(sched, 1) is elsewhere
    assert take_now(sched, 2) is None  # behind does not overtake head
    sched.done(writer)
    assert took(sched, 2) is head
    assert took(sched, 3) is behind


def test_edge_a_move_never_overtakes_an_earlier_copy_of_the_same_file() -> None:
    """Copy X to B (waiting for B), then move X to C (C idle): the move
    waits - run first it would delete X before the copy read it."""
    sched = TP.JobScheduler(8)
    a, b, c = Many(), One(), Many()
    busy_b = put(sched, job(c, b, "/c/other", "/b/other"))[0]
    assert took(sched, 0) is busy_b
    copy, move = put(sched, job(a, b, "/a/X", "/b/X"), job(a, c, "/a/X", "/c/X", move=True))
    unrelated = put(sched, job(a, Many(), "/a/Y", "/e/Y"))[0]
    assert took(sched, 1) is unrelated  # free endpoints, no shared path
    sched.done(unrelated)
    assert take_now(sched, 1) is None  # copy waits for B, the move for the copy
    sched.done(busy_b)
    assert took(sched, 1) is copy
    assert take_now(sched, 2) is None  # the copy reads X: the move still waits
    sched.done(copy)
    assert took(sched, 2) is move


def test_edge_writes_to_one_target_from_two_pairs_keep_their_order() -> None:
    sched = TP.JobScheduler(8)
    a, c, t = One(), Many(), Many()
    busy_a = put(sched, job(a, Many(), "/a/busy", "/elsewhere"))[0]
    assert took(sched, 0) is busy_a
    first, second = put(sched, job(a, t, "/a/x", "/t/x"), job(c, t, "/c/x", "/t/X"))
    third = put(sched, job(c, Many(), "/c/y", "/u/y"))[0]
    assert took(sched, 1) is third  # another pair, no shared path
    assert take_now(sched, 2) is None  # second waits for first (one target, case-folded)
    sched.done(busy_a)
    assert took(sched, 2) is first
    assert take_now(sched, 3) is None  # never two writers of /t/x at once
    sched.done(first)
    assert took(sched, 3) is second


def test_edge_the_global_cap_holds_whatever_the_endpoints() -> None:
    sched = TP.JobScheduler(3)
    jobs = put(sched, *(job(Many(), Many(), f"/{i}", f"/d{i}") for i in range(6)))
    assert [took(sched, i) for i in range(3)] == list(jobs[:3])
    assert sched.running() == 3
    assert take_now(sched, 0) is None
    assert take_now(sched, 3) is None  # a worker above the cap gets nothing
    sched.done(jobs[1])
    assert took(sched, 1) is jobs[3]


def test_edge_a_job_cancelled_deep_in_its_pair_leaves_at_once() -> None:
    """Cancelled behind others of its pair, a job is reported at once and
    stops holding up a job that depends on it."""
    sched = TP.JobScheduler(4)
    a, b, c = One(), Many(), Many()
    running, waiting, doomed = put(sched, job(a, b, "/1", "/b1"), job(a, b, "/2", "/b2"),
                                   job(a, b, "/X", "/b3"))
    dependent = put(sched, job(c, a, "/c/X", "/X"))[0]  # writes what doomed reads; uses A
    assert took(sched, 0) is running
    doomed.cancel_event.set()
    sched.cancelled(doomed)
    assert take_now(sched, 1) == (doomed, False)  # unclaimed: touches no backend
    sched.done(doomed)
    sched.done(running)
    assert took(sched, 1) is waiting  # queue order on A: waiting was first
    sched.done(waiting)
    assert took(sched, 2) is dependent
    assert sched.pending() == 0


def test_edge_a_batch_rides_on_its_workers_slot_and_keeps_the_pair_order() -> None:
    sched = TP.JobScheduler(2)
    a, b = One(), Many()
    lead, r1, r2, r3 = put(sched, *(job(a, b, f"/{i}", f"/b{i}") for i in range(4)))
    assert took(sched, 0) is lead
    assert sched.take_these([r2, r1]) == []  # r2 is not the head of its pair
    assert sched.take_these([r1, r2]) == [r1, r2]
    assert sched.running() == 1  # the riders hold no slot ...
    assert sched.endpoint_load()[id(a)] == 1  # ... and no part of A
    dup = put(sched, job(Many(), b, "/z", "/b1"))[0]
    assert take_now(sched, 1) is None  # ... but their target paths
    for j in (lead, r1, r2):
        sched.done(j)
    assert sched.running() == 0
    assert took(sched, 1) in (r3, dup)


def test_edge_rekey_after_a_reconnect_keeps_the_dependency() -> None:
    sched = TP.JobScheduler(4)
    old, new, b, c = Many(), Many(), One(), Many()
    busy_b = put(sched, job(c, b, "/c", "/b/c"))[0]
    assert took(sched, 0) is busy_b
    copy = put(sched, job(old, b, "/X", "/b/X"))[0]
    move = put(sched, job(new, c, "/X", "/c/X", move=True))[0]
    assert took(sched, 1) is move  # different sessions: different files
    sched.done(move)
    # Put back the scenario: the copy's session dropped and was replaced.
    move2 = put(sched, job(new, c, "/X", "/c/X2", move=True))[0]
    copy.source_backend = new
    sched.rekey([copy])
    assert take_now(sched, 1) is None  # the copy now reads new:/X first
    sched.done(busy_b)
    assert took(sched, 1) is copy
    sched.done(copy)
    assert took(sched, 2) is move2


# ---------------------------------------------------------------------------
# Per-backend limits
# ---------------------------------------------------------------------------


def test_happy_each_backend_declares_its_own_limit() -> None:
    from core.ftp_client import FtpSession
    from core.mtp_client import MtpSession
    from core.scp_client import SCPSession
    from core.smb_client import SmbSession
    from core.ssh_client import SSHSession
    from core.webdav_client import WebDavSession

    assert TP.endpoint_limit(LocalFS()) == TP.MAX_PARALLEL
    assert TP.endpoint_limit(RamFsSession()) == TP.MAX_PARALLEL
    assert TP.endpoint_limit(object.__new__(SSHSession)) == 3
    assert TP.endpoint_limit(object.__new__(SmbSession)) == 4
    assert TP.endpoint_limit(object.__new__(WebDavSession)) == 4
    s3 = pytest.importorskip("core.s3_client")
    assert TP.endpoint_limit(object.__new__(s3.S3Session)) == 4
    for cls in (SCPSession, MtpSession):
        assert TP.endpoint_limit(object.__new__(cls)) == 1, cls
    ftp = object.__new__(FtpSession)
    assert TP.endpoint_limit(ftp) == 1  # no login parameters: no second connection
    ftp._separate_transfers = True
    assert TP.endpoint_limit(ftp) == 2
    ftp._separate_transfers = False  # the server refused a second login
    assert TP.endpoint_limit(ftp) == 1


def test_happy_adb_carries_two_only_on_a_multiplexed_connection() -> None:
    from core.adb_client import AdbSession

    class Wire:
        multiplexed = True

    adb = object.__new__(AdbSession)
    adb._closed = False
    adb.__dict__["_device"] = Wire()
    assert TP.endpoint_limit(adb) == 2
    Wire.multiplexed = False
    assert TP.endpoint_limit(adb) == 1
    adb.__dict__["_device"] = None
    assert TP.endpoint_limit(adb) == 1


def test_sad_cloud_apis_not_proven_thread_safe_carry_one_job() -> None:
    gdrive = pytest.importorskip("core.gdrive_client")
    dropbox = pytest.importorskip("core.dropbox_client")
    assert TP.endpoint_limit(object.__new__(gdrive.GDriveSession)) == 1
    assert TP.endpoint_limit(object.__new__(dropbox.DropboxSession)) == 1
    assert TP.endpoint_limit(object()) == 1


class _Counting:
    def __init__(self, value) -> None:
        self.value = value

    @property
    def transfer_concurrency(self):
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


@pytest.mark.parametrize("value, limit", [
    (3, 3), (1, 1), (99, TP.MAX_PARALLEL), (0, 1), (-2, 1), (True, 1), ("4", 1),
    (2.0, 1), (None, 1), (RuntimeError("cannot tell"), 1),
])
def test_edge_a_declared_limit_is_checked(value, limit) -> None:
    assert TP.endpoint_limit(_Counting(value)) == limit


def test_edge_a_declared_limit_is_not_inherited_and_is_asked_again() -> None:
    class Child(Two):
        pass

    assert TP.endpoint_limit(Two()) == 2
    assert TP.endpoint_limit(Child()) == 1
    session = _Counting(3)
    sched = TP.JobScheduler(8)
    jobs = put(sched, *(job(session, Many(), f"/{i}", f"/d{i}") for i in range(4)))
    assert [took(sched, i) for i in range(3)] == list(jobs[:3])
    assert take_now(sched, 3) is None
    session.value = 4  # the session can carry more now
    assert took(sched, 3) is jobs[3]


def test_edge_this_machines_disk_is_one_endpoint_for_every_pane() -> None:
    assert TP.endpoint_key(LocalFS()) == TP.endpoint_key(LocalFS()) == "local"
    sub = type("Confined", (LocalFS,), {})()
    assert TP.endpoint_key(sub) == id(sub)  # a subclass may map its paths (MTP)
    assert TP.endpoint_key(None) is None


# ---------------------------------------------------------------------------
# The manager with real worker threads over fake endpoints
# ---------------------------------------------------------------------------


class Clock:
    """When each job read from which endpoint: [(endpoint, start, end)]."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.spans: list[tuple[str, float, float]] = []
        self.inflight = 0
        self.max_inflight = 0

    def overlap(self, a: str, b: str) -> bool:
        spans_a = [s for s in self.spans if s[0] == a]
        spans_b = [s for s in self.spans if s[0] == b]
        return any(x[1] < y[2] and y[1] < x[2] for x in spans_a for y in spans_b)

    def most_at_once(self, name: str) -> int:
        events = sorted([(s[1], 1) for s in self.spans if s[0] == name]
                        + [(s[2], -1) for s in self.spans if s[0] == name])
        now = best = 0
        for _t, step in events:
            now += step
            best = max(best, now)
        return best


class _Read:
    def __init__(self, owner: Endpoint, fh, start: float) -> None:
        self._owner, self._fh = owner, fh
        self._start = start
        self._closed = False

    def read(self, n: int = -1) -> bytes:
        if self._owner.read_delay:
            time.sleep(self._owner.read_delay)
        return self._fh.read(n)

    def seek(self, *args):
        return self._fh.seek(*args)

    def tell(self):
        return self._fh.tell()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._fh.close()
        clock = self._owner.clock
        with clock.lock:
            clock.inflight -= 1
            clock.spans.append((self._owner.label, self._start, time.monotonic()))

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class Endpoint(LocalFS):
    """A connection of its own (by object) over real local storage, whose
    every source open takes *delay* seconds (the latency of the link)."""

    transfer_concurrency = 1

    def __init__(self, label: str, clock: Clock, delay: float = 0.15,
                 read_delay: float = 0.0) -> None:
        super().__init__()
        self.label = label
        self.clock = clock
        self.delay = delay
        self.read_delay = read_delay

    def open_read(self, path: str):
        start = time.monotonic()  # the job holds the link from here on
        with self.clock.lock:
            self.clock.inflight += 1
            self.clock.max_inflight = max(self.clock.max_inflight, self.clock.inflight)
        time.sleep(self.delay)
        try:
            return _Read(self, super().open_read(path), start)
        except BaseException:
            with self.clock.lock:
                self.clock.inflight -= 1
            raise


class EndpointOfTwo(Endpoint):
    transfer_concurrency = 2


class EndpointOfMany(Endpoint):
    transfer_concurrency = 8


def pump_until(predicate, timeout: float = 20.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        APP.processEvents()
        if predicate():
            return True
        time.sleep(0.005)
    APP.processEvents()
    return predicate()


def files(folder: Path, count: int, prefix: str, size: int = 4096) -> list[str]:
    folder.mkdir(parents=True, exist_ok=True)
    out = []
    for i in range(count):
        p = folder / f"{prefix}{i}.bin"
        p.write_bytes(f"{prefix}{i}".encode() * (size // 4))
        out.append(str(p))
    return out


def folder(path: Path) -> str:
    path.mkdir(parents=True, exist_ok=True)
    return str(path)


@pytest.fixture
def mgr_factory():
    made = []

    def make(n: int):
        from core.transfer_manager import TransferManager

        m = TransferManager(max_parallel=n)
        made.append(m)
        return m

    yield make
    for m in made:
        m.shutdown()


def wait_all(mgr, jobs, timeout: float = 30.0) -> None:
    assert pump_until(lambda: all(j.status in FINAL for j in jobs), timeout), [
        (j.filename, j.status) for j in jobs]
    pump_until(lambda: mgr.unfinished() == 0, 5)


def test_e2e_copies_between_different_systems_run_side_by_side(tmp_path, mgr_factory) -> None:
    """The report: A -> B and C -> D, each endpoint able to carry one job
    only, used to run one after the other. Now they overlap in time."""
    clock = Clock()
    a, b = Endpoint("A", clock), Endpoint("B", clock)
    c, d = Endpoint("C", clock), Endpoint("D", clock)
    mgr = mgr_factory(TP.DEFAULT_PARALLEL)
    started = time.monotonic()
    jobs = mgr.transfer_files(a, b, files(tmp_path / "a", 3, "a"), folder(tmp_path / "b"),
                              TransferDirection.DOWNLOAD)
    jobs += mgr.transfer_files(c, d, files(tmp_path / "c", 3, "c"), folder(tmp_path / "d"),
                               TransferDirection.DOWNLOAD)
    wait_all(mgr, jobs)
    elapsed = time.monotonic() - started
    assert [j.status for j in jobs] == [TransferStatus.DONE] * 6
    assert clock.overlap("A", "C")
    assert clock.most_at_once("A") == 1 and clock.most_at_once("C") == 1
    assert elapsed < 6 * 0.15  # one after the other takes 0.9 s of latency alone
    for name in ("a0", "a2", "c1"):
        src = tmp_path / name[0] / f"{name}.bin"
        dst = tmp_path / ("b" if name[0] == "a" else "d") / f"{name}.bin"
        assert dst.read_bytes() == src.read_bytes()


def test_e2e_the_other_direction_runs_beside_the_first(tmp_path, mgr_factory) -> None:
    """A -> B and B -> A share both endpoints: where both can carry two
    jobs (SFTP, SMB, ...), the two directions run side by side."""
    clock = Clock()
    a, b = EndpointOfTwo("A", clock), EndpointOfTwo("B", clock)
    mgr = mgr_factory(4)
    jobs = mgr.transfer_files(a, b, files(tmp_path / "a", 1, "a"), folder(tmp_path / "b_in"),
                              TransferDirection.UPLOAD)
    jobs += mgr.transfer_files(b, a, files(tmp_path / "b", 1, "b"), folder(tmp_path / "a_in"),
                               TransferDirection.DOWNLOAD)
    wait_all(mgr, jobs)
    assert all(j.status == TransferStatus.DONE for j in jobs)
    assert clock.overlap("A", "B")


def test_e2e_both_directions_wait_for_an_endpoint_of_one(tmp_path, mgr_factory) -> None:
    clock = Clock()
    a, b = Endpoint("A", clock, delay=0.1), EndpointOfMany("B", clock, delay=0.1)
    mgr = mgr_factory(4)
    jobs = mgr.transfer_files(a, b, files(tmp_path / "a", 2, "a"), folder(tmp_path / "b_in"))
    jobs += mgr.transfer_files(b, a, files(tmp_path / "b", 2, "b"), folder(tmp_path / "a_in"))
    wait_all(mgr, jobs)
    assert all(j.status == TransferStatus.DONE for j in jobs)
    assert not clock.overlap("A", "B")  # every job holds A, which carries one


def test_e2e_two_targets_from_one_source_follow_the_sources_limit(tmp_path, mgr_factory) -> None:
    clock = Clock()
    a = EndpointOfTwo("A", clock, delay=0.1)
    b, c = EndpointOfMany("B", clock), EndpointOfMany("C", clock)
    mgr = mgr_factory(8)
    jobs = mgr.transfer_files(a, b, files(tmp_path / "a", 4, "x"), folder(tmp_path / "b"),
                              TransferDirection.DOWNLOAD)
    jobs += mgr.transfer_files(a, c, files(tmp_path / "a2", 4, "y"), folder(tmp_path / "c"),
                               TransferDirection.DOWNLOAD)
    wait_all(mgr, jobs)
    assert all(j.status == TransferStatus.DONE for j in jobs)
    assert clock.most_at_once("A") == 2  # its limit, reached and never passed


def test_e2e_the_global_cap_holds_with_many_free_endpoints(tmp_path, mgr_factory) -> None:
    clock = Clock()
    mgr = mgr_factory(2)
    jobs = []
    for i in range(5):
        src = Endpoint(f"S{i}", clock, delay=0.08)
        jobs += mgr.transfer_files(src, Endpoint(f"T{i}", clock),
                                   files(tmp_path / f"s{i}", 2, f"s{i}_"),
                                   folder(tmp_path / f"t{i}"), TransferDirection.DOWNLOAD)
    wait_all(mgr, jobs)
    assert all(j.status == TransferStatus.DONE for j in jobs)
    assert clock.max_inflight == 2


def test_e2e_jobs_of_one_pair_start_in_queue_order(tmp_path, mgr_factory, monkeypatch) -> None:
    taken = []
    real_take = TP.JobScheduler.take

    def recording_take(self, index, stopped, *rest):
        result = real_take(self, index, stopped, *rest)
        if result is not None:
            taken.append(result[0])
        return result

    monkeypatch.setattr(TP.JobScheduler, "take", recording_take)
    clock = Clock()
    a, b = EndpointOfMany("A", clock, delay=0.03), EndpointOfMany("B", clock)
    c = EndpointOfMany("C", clock, delay=0.03)
    mgr = mgr_factory(4)
    pair1 = mgr.transfer_files(a, b, files(tmp_path / "a", 6, "a"), folder(tmp_path / "b"),
                               TransferDirection.DOWNLOAD)
    pair2 = mgr.transfer_files(c, b, files(tmp_path / "c", 6, "c"), folder(tmp_path / "b2"),
                               TransferDirection.DOWNLOAD)
    wait_all(mgr, pair1 + pair2)
    assert [j for j in taken if j in pair1] == pair1
    assert [j for j in taken if j in pair2] == pair2
    assert clock.most_at_once("A") >= 2  # in order, still side by side


def test_e2e_two_jobs_to_one_target_path_run_one_after_the_other(tmp_path, mgr_factory) -> None:
    clock = Clock()
    a, c = Endpoint("A", clock, delay=0.2), Endpoint("C", clock, delay=0.2)
    t = EndpointOfMany("T", clock)
    (tmp_path / "a").mkdir()
    (tmp_path / "c").mkdir()
    (tmp_path / "a" / "same.txt").write_bytes(b"first")
    (tmp_path / "c" / "same.txt").write_bytes(b"second")
    out = folder(tmp_path / "t")
    mgr = mgr_factory(4)
    jobs = mgr.transfer_files(a, t, [str(tmp_path / "a" / "same.txt")], out)
    jobs += mgr.transfer_files(c, t, [str(tmp_path / "c" / "same.txt")], out)
    wait_all(mgr, jobs)
    assert all(j.status == TransferStatus.DONE for j in jobs)
    assert not clock.overlap("A", "C")
    assert (tmp_path / "t" / "same.txt").read_bytes() == b"second"  # queue order


def test_e2e_cancel_one_job_the_other_systems_copy_goes_on(tmp_path, mgr_factory) -> None:
    clock = Clock()
    from core.transfer_worker import CHUNK_SIZE

    a, b = Endpoint("A", clock, delay=0.1, read_delay=0.3), Endpoint("B", clock)
    c, d = Endpoint("C", clock, delay=0.3), Endpoint("D", clock)
    mgr = mgr_factory(4)
    slow = mgr.transfer_files(a, b, files(tmp_path / "a", 3, "a", size=6 * CHUNK_SIZE),
                              folder(tmp_path / "b"))
    other = mgr.transfer_files(c, d, files(tmp_path / "c", 2, "c"), folder(tmp_path / "d"))
    assert pump_until(lambda: slow[0].status == TransferStatus.ACTIVE
                      and other[0].status == TransferStatus.ACTIVE, 5)
    mgr.cancel_job(slow[2].job_id)  # deep in A's queue, behind slow[1]
    assert pump_until(lambda: slow[2].status == TransferStatus.CANCELLED, 2)
    assert slow[0].status == TransferStatus.ACTIVE  # reported without waiting for A
    assert slow[1].status == TransferStatus.PENDING
    mgr.cancel_job(slow[1].job_id)
    assert pump_until(lambda: slow[1].status == TransferStatus.CANCELLED, 2)
    mgr.cancel_job(slow[0].job_id)
    wait_all(mgr, slow + other)
    assert slow[0].status == TransferStatus.CANCELLED
    assert [j.status for j in other] == [TransferStatus.DONE] * 2
    assert not (tmp_path / "b" / "a1.bin").exists()
    assert not (tmp_path / "b" / "a2.bin").exists()


def test_e2e_cancel_all_stops_every_parallel_job(tmp_path, mgr_factory) -> None:
    clock = Clock()
    mgr = mgr_factory(4)
    jobs = []
    from core.transfer_worker import CHUNK_SIZE

    for i in range(3):
        jobs += mgr.transfer_files(Endpoint(f"S{i}", clock, delay=0.05, read_delay=0.2),
                                   Endpoint(f"T{i}", clock),
                                   files(tmp_path / f"s{i}", 3, f"s{i}_", size=6 * CHUNK_SIZE),
                                   folder(tmp_path / f"t{i}"))
    assert pump_until(lambda: clock.inflight == 3, 5)  # one per pair, side by side
    assert sum(j.status == TransferStatus.ACTIVE for j in jobs) == 3
    mgr.cancel_all()
    wait_all(mgr, jobs, 10)
    assert all(j.status == TransferStatus.CANCELLED for j in jobs)
    assert mgr.unfinished() == 0
    assert mgr._scheduler.running() == 0 and mgr._scheduler.pending() == 0


def test_e2e_the_dock_shows_running_jobs_against_the_cap(tmp_path, mgr_factory) -> None:
    from ui.transfer_dock import TransferDock

    clock = Clock()
    mgr = mgr_factory(3)
    dock = TransferDock(mgr)
    try:
        assert dock.idle
        jobs = mgr.transfer_files(Endpoint("A", clock, delay=0.5), Endpoint("B", clock),
                                  files(tmp_path / "a", 1, "a"), folder(tmp_path / "b"))
        jobs += mgr.transfer_files(Endpoint("C", clock, delay=0.5), Endpoint("D", clock),
                                   files(tmp_path / "c", 1, "c"), folder(tmp_path / "d"))
        assert pump_until(lambda: dock.slots_text() == "2 of 3 at once", 5), dock.slots_text()
        assert "3" in dock._slots_label.toolTip()
        assert not dock._slots_label.isHidden()
        wait_all(mgr, jobs)
        assert pump_until(lambda: dock.slots_text() == "0 of 3 at once", 5)
    finally:
        dock.deleteLater()


def test_edge_a_copy_never_overtakes_an_earlier_write_of_its_source() -> None:
    """C -> A writes A:/X (waiting for C), then A -> B reads A:/X: the copy
    waits, or it would copy the old file (or none)."""
    sched = TP.JobScheduler(8)
    a, b, c = Many(), Many(), One()
    busy_c = put(sched, job(c, Many(), "/c/busy", "/e/busy"))[0]
    assert took(sched, 0) is busy_c
    write, copy = put(sched, job(c, a, "/c/X", "/X"), job(a, b, "/X", "/b/X"))
    other = put(sched, job(a, b, "/Y", "/b/Y"))[0]
    assert take_now(sched, 1) is None  # write waits for C, copy for write
    sched.done(busy_c)
    assert took(sched, 1) is write
    assert take_now(sched, 2) is None  # copy reads what write writes; other is behind it
    sched.done(write)
    assert took(sched, 2) is copy
    assert took(sched, 3) is other


def test_edge_a_job_prepared_off_the_gui_thread_is_keyed_as_it_is_when_queued() -> None:
    """A walk works out a job's queue entry early (prepare); a job whose
    session was replaced before it was queued is keyed by the new one."""
    sched = TP.JobScheduler(8)
    old, new, b, c = Many(), Many(), One(), Many()
    busy_b = put(sched, job(c, b, "/c", "/b/c"))[0]
    assert took(sched, 0) is busy_b
    copy = job(old, b, "/X", "/b/X")
    TP.prepare(copy)
    copy.source_backend = new  # rebound before it reached the queue
    put(sched, copy)
    assert not hasattr(copy, "_schedule_entry")  # nothing kept on the job
    move = put(sched, job(new, c, "/X", "/c/X", move=True))[0]
    assert take_now(sched, 1) is None  # new:/X is read by the earlier copy
    sched.done(busy_b)
    assert took(sched, 1) is copy
    sched.done(copy)
    assert took(sched, 2) is move


def test_happy_a_reconnect_rekeys_the_waiting_jobs(mgr_factory, monkeypatch) -> None:
    mgr = mgr_factory(1)
    rekeyed = []
    monkeypatch.setattr(mgr._scheduler, "rekey", lambda jobs: rekeyed.extend(jobs))
    old, new, other = Many(), Many(), Many()
    waiting = job(old, other, "/X", "/d/X")
    untouched = job(other, Many(), "/Y", "/d/Y")
    for j in (waiting, untouched):
        mgr._jobs[j.job_id] = j  # registered, not started
    assert mgr.rebind_backend(old, new) == 1
    assert waiting.source_backend is new
    assert rekeyed == [waiting]


def test_edge_a_walk_works_out_its_queue_entries_off_the_gui_thread(
        tmp_path, mgr_factory, monkeypatch) -> None:
    """The GUI thread queues a walk's thousands of jobs at once: their
    paths and endpoints were worked out on the walk thread before."""
    built_on = []
    real_init = TP._Entry.__init__

    def recording_init(self, job_):
        built_on.append(threading.current_thread() is threading.main_thread())
        real_init(self, job_)

    monkeypatch.setattr(TP._Entry, "__init__", recording_init)
    clock = Clock()
    mgr = mgr_factory(2)
    src = tmp_path / "tree"
    files(src / "sub", 5, "f")
    done = []
    mgr.transfer_files_in_background(Endpoint("A", clock, delay=0.0), Endpoint("B", clock),
                                     [str(src)], folder(tmp_path / "out"),
                                     on_done=done.append)
    assert pump_until(lambda: bool(done), 10)
    jobs = done[0]
    wait_all(mgr, jobs)
    assert len(jobs) == 5 and all(j.status == TransferStatus.DONE for j in jobs)
    assert built_on and not any(built_on)
