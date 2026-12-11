"""A copy of many files where some fail always ends, and says how.

The report: copying more than 100,000 files of which some could not be
copied "never really finished" - the Transfers panel said "x of x" and the
bar stood still. What was found:

* a job's id is 32 random bits; among 100,000 jobs two drew the same id
  0 to 3 times per run (measured). The manager keeps its jobs by id: the
  second replaced the first and got its signals, the first never ended
  for the list or the panel - the "x of x" with the copy still going;
* the batch's "x of y files" was rebuilt each pass from the rows left in
  the list and a count of the dropped ones (MAX_DONE_KEPT);
* when the batch ended with failures the bar fell back to 0 % and said
  only "3,869 failed": no copied count, an empty bar after a full copy;
* an exception that escaped a job's own handling ended the worker's loop:
  the job stayed "running" for good, the jobs a batch of small files had
  taken along held their paths (and, before the scheduler by endpoint,
  their slots), and with one worker - the old default - nothing ran again;
* the bar's pass over every job ran four times a second however long it
  took: 100,000 queued jobs cost the GUI thread a tenth of a second each.

Now every job queued gets an id no other job of the run has, each job's
end is counted once by its signal, the batch ends on a full
bar with "96,131 copied, 3,869 failed, 0 skipped", the failed ones open in
a list to copy or save, the worker gives every job it took a final state,
and the bar's pass waits five times as long as it took.
"""

from __future__ import annotations

import errno
import os
import sys
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication, QMainWindow  # noqa: E402

from core import open_limits as OL  # noqa: E402
from core import transfer_manager as TM  # noqa: E402
from core import transfer_pool as TP  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from core.transfer_worker import TransferDirection, TransferStatus, TransferWorker  # noqa: E402

APP = QApplication.instance() or QApplication([])
FINAL = (TransferStatus.DONE, TransferStatus.ERROR, TransferStatus.CANCELLED)


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "config" / "settings.json")
    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "operations.jsonl"))


#: Every n-th file fails with this error (n: index in the name).
FAULTS = {29: (errno.EACCES, PermissionError), 31: (errno.ENOENT, FileNotFoundError),
          37: (errno.EIO, OSError), 41: (errno.ENAMETOOLONG, OSError)}


def index_of(path: str) -> int:
    return int(os.path.basename(path)[1:].split(".")[0])


def fails(i: int, faults=FAULTS) -> bool:
    return any(i % every == 0 for every in faults)


class Faulty(LocalFS):
    """Local files; reading file number i fails as FAULTS says (permission
    denied, vanished, I/O error, name too long), or every one in *always*."""

    transfer_concurrency = 2

    def __init__(self, faults=FAULTS, always=frozenset()) -> None:
        super().__init__()
        self.faults = faults
        self.always = always

    def open_read(self, path):
        i = index_of(path)
        if i in self.always:
            raise OSError(errno.EIO, "Input/output error", path)
        for every, (code, cls) in self.faults.items():
            if i % every == 0:
                raise cls(code, os.strerror(code), path)
        return super().open_read(path)


def make_tree(root: Path, count: int, folders: int = 10) -> Path:
    src = root / "src"
    for d in range(folders):
        (src / f"d{d}").mkdir(parents=True)
    for i in range(count):
        (src / f"d{i % folders}" / f"f{i}.txt").write_bytes(b"x" * 16)
    return src


def pump_until(predicate, timeout: float = 30.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        APP.processEvents()
        if predicate():
            return True
        time.sleep(0.005)
    APP.processEvents()
    return predicate()


class Run:
    """A manager with a Transfers dock; the jobs' end signals counted."""

    def __init__(self, parallel: int = 4) -> None:
        from ui.transfer_dock import TransferDock

        self.mgr = TM.TransferManager(max_parallel=parallel)
        self.dock = TransferDock(self.mgr)
        self.ended = {"done": 0, "error": 0}
        self.all_finished = 0
        self.mgr.job_finished.connect(lambda _i: self._count("done"))
        self.mgr.job_error.connect(lambda _i, _e: self._count("error"))
        self.mgr.all_finished.connect(self._finished)
        self.jobs: list = []
        self.texts: list[str] = []

    def _count(self, kind: str) -> None:
        self.ended[kind] += 1

    def _finished(self) -> None:
        self.all_finished += 1

    def walk(self, source, dest, paths, dest_dir, timeout: float = 60.0) -> None:
        got = []
        self.mgr.transfer_files_in_background(source, dest, paths, dest_dir,
                                              TransferDirection.DOWNLOAD, on_done=got.append)
        assert pump_until(lambda: bool(got), timeout), "the walk did not end"
        self.jobs += got[0]

    def wait(self, timeout: float = 60.0) -> float:
        start = time.monotonic()

        def ended() -> bool:
            self.texts.append(self.bar.format())
            return (sum(self.ended.values()) >= len(self.jobs)
                    and self.mgr.unfinished() == 0)

        assert pump_until(ended, timeout), (self.ended, len(self.jobs), self.mgr.unfinished())
        self.dock._update_overall()  # the last pass, not a timer tick later
        return time.monotonic() - start

    @property
    def bar(self):
        return self.dock._overall_progress

    def close(self) -> None:
        self.mgr.shutdown()
        self.dock.deleteLater()


@pytest.fixture
def run():
    made = []

    def make(parallel: int = 4) -> Run:
        r = Run(parallel)
        made.append(r)
        return r

    yield make
    for r in made:
        r.close()


def summary(copied: int, failed: int, skipped: int = 0, cancelled: int = 0) -> str:
    text = f"{copied:,} copied, {failed:,} failed, {skipped:,} skipped"
    if cancelled:
        text += f", {cancelled:,} cancelled"
    return text


def check_never_all_through_while_running(texts: list[str], total: int) -> None:
    """While jobs ran, "x of y files" never said x = y (the stalled "x of
    x" of the report); y is all files once all are registered (a text from
    before is still up until the bar's next pass)."""
    import re

    for text in texts:
        m = re.search(r"– ([\d,]+) of ([\d,]+) files", text)
        if m:
            done, of = (int(g.replace(",", "")) for g in m.groups())
            assert of <= total, text
            assert done < of, text


# ---------------------------------------------------------------------------
# A big copy with mixed failures
# ---------------------------------------------------------------------------


def _big_copy(tmp_path, run, count: int, monkeypatch, timeout: float) -> Run:
    # Few finished rows kept: the list is trimmed all through the copy, as
    # with 100,000 files (MAX_DONE_KEPT 2,000).
    monkeypatch.setattr(TM, "MAX_DONE_KEPT", 40)
    monkeypatch.setattr(TM, "TRIM_SLACK", 7)
    src = make_tree(tmp_path, count)
    out = tmp_path / "out"
    out.mkdir()
    r = run(4)
    r.walk(Faulty(), LocalFS(), [str(src)], str(out), timeout=timeout)
    assert len(r.jobs) == count
    r.wait(timeout)
    failed = sum(1 for i in range(count) if fails(i))
    copied = count - failed
    assert r.ended == {"done": copied, "error": failed}
    assert r.bar.format() == summary(copied, failed)
    assert r.bar.value() == 100  # a full bar: every file is through
    assert r.bar.property("endedBadly")
    assert r.all_finished >= 1
    assert r.mgr._scheduler.running() == r.mgr._scheduler.pending() == 0
    assert all(j.status in FINAL for j in r.mgr.all_jobs())
    check_never_all_through_while_running(r.texts, count)
    copied_files = sum(len(files) for _r, _d, files in os.walk(out))
    assert copied_files == copied
    return r


def test_e2e_a_large_copy_with_mixed_failures_ends_done_with_errors(
        tmp_path, run, monkeypatch) -> None:
    r = _big_copy(tmp_path, run, 3000, monkeypatch, timeout=90)
    dialog = r.dock.show_errors()
    try:
        failed = sum(1 for i in range(3000) if fails(i))
        assert dialog.model.rowCount() == failed
        text = dialog.text()
        assert text.splitlines()[0] == "File\tSource\tDestination\tError"
        assert "Permission denied" in text and "File name too long" in text
        assert len(text.splitlines()) == failed + 1
    finally:
        dialog.close()


@pytest.mark.skipif(not os.environ.get("AXROSS_SLOW"),
                    reason="100,000 files, minutes: AXROSS_SLOW=1")
def test_e2e_slow_100k_files_with_mixed_failures_end(tmp_path, run, monkeypatch) -> None:
    monkeypatch.setattr(TM, "MAX_DONE_KEPT", 2000)
    _big_copy(tmp_path, run, 100_000, monkeypatch, timeout=1200)


def _copy(tmp_path, run, count: int, source) -> Run:
    src = make_tree(tmp_path, count, folders=1)
    out = tmp_path / "out"
    out.mkdir()
    r = run(4)
    r.walk(source, LocalFS(), [str(src)], str(out))
    r.wait()
    return r


class LastFails(LocalFS):
    """The last of *count* files read fails (one worker: the last job)."""

    def __init__(self, count: int) -> None:
        super().__init__()
        self.count, self.opened = count, 0

    def open_read(self, path):
        self.opened += 1
        if self.opened == self.count:
            raise OSError(errno.EIO, "Input/output error", path)
        return super().open_read(path)


def test_sad_the_last_file_failing_still_ends_the_batch(tmp_path, run) -> None:
    src = make_tree(tmp_path, 20, folders=1)
    out = tmp_path / "out"
    out.mkdir()
    r = run(1)
    r.walk(LastFails(20), LocalFS(), [str(src)], str(out))
    r.wait()
    last = r.jobs[-1]
    assert last.status == TransferStatus.ERROR
    assert all(j.status == TransferStatus.DONE for j in r.jobs[:-1])
    assert r.bar.format() == summary(19, 1)
    assert r.bar.value() == 100
    assert r.mgr.unfinished() == 0


def test_sad_every_file_failing_ends_the_batch(tmp_path, run) -> None:
    r = _copy(tmp_path, run, 25, Faulty(faults={1: (errno.EACCES, PermissionError)}))
    assert r.ended == {"done": 0, "error": 25}
    assert r.bar.format() == summary(0, 25)
    assert r.bar.value() == 100
    assert r.all_finished >= 1


def test_edge_skipped_failed_and_copied_are_all_in_the_summary(tmp_path, run) -> None:
    from core.transfer_conflicts import IF_EXISTS_NEWER

    src = tmp_path / "s"
    out = tmp_path / "o"
    src.mkdir()
    out.mkdir()
    for i in range(3):
        (src / f"f{i}.txt").write_text(f"new {i}")
    (out / "f1.txt").write_text("kept")  # newer than the source: skipped
    old = time.time() - 3600
    os.utime(src / "f1.txt", (old, old))
    r = run(2)
    faulty = Faulty(faults={}, always={2})
    for i in range(3):
        r.jobs.append(r.mgr.transfer_file(faulty, LocalFS(), str(src / f"f{i}.txt"),
                                          str(out / f"f{i}.txt"), if_exists=IF_EXISTS_NEWER))
    r.wait()
    assert r.bar.format() == summary(1, 1, skipped=1)
    assert (out / "f1.txt").read_text() == "kept"


def test_edge_parallel_pairs_where_one_hits_errors_both_end(tmp_path, run) -> None:
    src_a = make_tree(tmp_path / "a", 200)
    src_b = make_tree(tmp_path / "b", 200)
    out_a, out_b = tmp_path / "oa", tmp_path / "ob"
    out_a.mkdir()
    out_b.mkdir()
    r = run(4)
    r.walk(Faulty(), LocalFS(), [str(src_a)], str(out_a))
    r.walk(Faulty(faults={}), LocalFS(), [str(src_b)], str(out_b))
    r.wait()
    failed = sum(1 for i in range(200) if fails(i))
    assert r.ended == {"done": 400 - failed, "error": failed}
    assert r.bar.format() == summary(400 - failed, failed)
    assert r.mgr._scheduler.endpoint_load() == {}
    assert r.mgr._scheduler.running() == 0


# ---------------------------------------------------------------------------
# A job whose failure escapes its own handling
# ---------------------------------------------------------------------------


class _Unprintable(OSError):
    def __str__(self) -> str:  # an exception that cannot say itself
        raise RuntimeError("no text")


class _Breaks(LocalFS):
    """Reading file 3 raises an exception whose str() raises too: the job's
    own error handling fails on it."""

    def open_read(self, path):
        if index_of(path) == 3:
            raise _Unprintable(errno.EIO, "x")
        return super().open_read(path)


@pytest.mark.parametrize("parallel", [1, 3])
def test_sad_a_failure_that_escapes_the_job_ends_it_and_the_rest_go_on(
        tmp_path, run, parallel) -> None:
    """One worker (the old default): the escaped exception ended the
    worker's loop, the job stayed running, nothing ran after it."""
    src = make_tree(tmp_path, 12, folders=1)
    out = tmp_path / "out"
    out.mkdir()
    r = run(parallel)
    r.walk(_Breaks(), LocalFS(), [str(src)], str(out))
    r.wait(30)
    broken = [j for j in r.jobs if index_of(j.source_path) == 3]
    assert broken[0].status == TransferStatus.ERROR
    assert "internal error" in broken[0].error_message
    assert r.ended == {"done": 11, "error": 1}
    assert r.bar.format() == summary(11, 1)
    assert r.mgr._scheduler.running() == 0
    # The worker is still there for the next copy.
    more = r.mgr.transfer_files(LocalFS(), LocalFS(), [str(src / "d0" / "f0.txt")],
                                str(tmp_path))
    assert pump_until(lambda: more[0].status == TransferStatus.DONE, 10)


class _Batching(LocalFS):
    """A destination that uploads small files in batches (as SFTP does)."""

    batch_uploads_atomic = True
    transfer_concurrency = 1

    def upload_small_files(self, items):
        raise AssertionError("replaced by the test")


def test_sad_a_batch_of_small_files_that_breaks_ends_every_job_and_frees_its_paths(
        tmp_path, run, monkeypatch) -> None:
    def broken_batch(self, batch, alone):
        assert len(batch) > 1  # the jobs after the first were taken along
        batch[0].status = TransferStatus.ACTIVE  # the others never started
        self.job_started.emit(batch[0].job_id)
        raise RuntimeError("the batch broke half way")

    monkeypatch.setattr(TransferWorker, "_upload_batch", broken_batch)
    src = make_tree(tmp_path, 6, folders=1)
    out = tmp_path / "out"
    out.mkdir()
    r = run(1)
    r.walk(LocalFS(), _Batching(), [str(src)], str(out))
    r.wait(30)
    assert all(j.status == TransferStatus.ERROR for j in r.jobs)
    assert r.ended["error"] == 6
    sched = r.mgr._scheduler
    assert (sched.running(), sched.pending(), sched._writes, sched._reads) == (0, 0, {}, {})


# ---------------------------------------------------------------------------
# The status bar item
# ---------------------------------------------------------------------------


def test_e2e_the_status_bar_item_goes_once_every_job_ended(tmp_path, run) -> None:
    from ui.transfer_progress import TransferProgress

    window = QMainWindow()
    r = run(1)
    progress = TransferProgress(window, r.mgr, lambda: None)
    src = make_tree(tmp_path, 40, folders=2)
    out = tmp_path / "out"
    out.mkdir()
    op = progress.begin(None, False)
    got = []
    r.mgr.transfer_files_in_background(_Breaks(), LocalFS(), [str(src)], str(out),
                                       on_done=lambda jobs: (progress.walked(op, jobs),
                                                             got.append(jobs)))
    assert pump_until(lambda: bool(got), 30)
    r.jobs = got[0]
    r.wait(30)
    assert pump_until(lambda: not progress.running(), 5), progress.text()
    assert progress.button.isHidden()
    window.deleteLater()


# ---------------------------------------------------------------------------
# The GUI while errors pile up
# ---------------------------------------------------------------------------


def test_edge_the_bars_pass_waits_five_times_as_long_as_it_took(run, monkeypatch) -> None:
    import ui.transfer_dock as TD

    r = run(1)
    clock = iter([10.0, 10.3])  # a pass of 300 ms (100,000 jobs)
    monkeypatch.setattr(TD.time, "perf_counter", lambda: next(clock))
    r.dock._update_overall()
    assert r.dock._overall_timer.interval() == 1500
    clock2 = iter([0.0, 0.001])
    monkeypatch.setattr(TD.time, "perf_counter", lambda: next(clock2))
    r.dock._update_overall()
    assert r.dock._overall_timer.interval() == TD.OVERALL_INTERVAL_MS
    clock3 = iter([0.0, 5.0])
    monkeypatch.setattr(TD.time, "perf_counter", lambda: next(clock3))
    r.dock._update_overall()
    assert r.dock._overall_timer.interval() == TD.OVERALL_MAX_INTERVAL_MS


def test_e2e_the_gui_keeps_turning_while_errors_pile_up(tmp_path, run) -> None:
    """2,000 files, a quarter failing, on four workers: the event loop is
    never held for long (offscreen, under a loaded test run: a generous
    bound - the point is no pass per error and no freeze)."""
    from PyQt6.QtCore import QTimer

    src = make_tree(tmp_path, 2000)
    out = tmp_path / "out"
    out.mkdir()
    r = run(4)
    gaps, last = [], [time.monotonic()]

    def tick():
        now = time.monotonic()
        gaps.append(now - last[0])
        last[0] = now

    ticker = QTimer()
    ticker.setInterval(10)
    ticker.timeout.connect(tick)
    ticker.start()
    faults = {2: (errno.EIO, OSError), 3: (errno.EACCES, PermissionError)}
    r.walk(Faulty(faults=faults), LocalFS(), [str(src)], str(out))
    r.wait(90)
    ticker.stop()
    assert r.ended["error"] == sum(1 for i in range(2000) if fails(i, faults))
    assert max(gaps) < 1.0, sorted(gaps)[-5:]


# ---------------------------------------------------------------------------
# The list of failed transfers
# ---------------------------------------------------------------------------


def test_happy_the_errors_list_copies_and_saves_off_the_gui_thread(tmp_path, run) -> None:
    from ui.transfer_errors_dialog import TransferErrorsDialog

    r = _copy(tmp_path, run, 30, Faulty(faults={3: (errno.EACCES, PermissionError)}))
    failed = [j for j in r.mgr.all_jobs() if j.status == TransferStatus.ERROR]
    assert len(failed) == 10
    dialog = TransferErrorsDialog(failed)
    try:
        dialog.copy_all()
        assert QApplication.clipboard().text() == dialog.text()
        target = tmp_path / "errors.tsv"
        main = threading.get_ident()
        writers = []
        real_open = open

        def spying_open(*args, **kwargs):
            if str(args[0]) == str(target):
                writers.append(threading.get_ident())
            return real_open(*args, **kwargs)

        with mock.patch("builtins.open", spying_open):
            dialog.save(str(target)).join(5)
        assert pump_until(lambda: "Saved" in dialog.status.text(), 5)
        assert writers and main not in writers
        lines = target.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 11 and "Permission denied" in lines[1]
        dialog.save(str(tmp_path / "no" / "such" / "dir.tsv")).join(5)
        assert pump_until(lambda: "Not saved" in dialog.status.text(), 5)
    finally:
        dialog.deleteLater()


def test_happy_a_click_on_the_ended_bar_opens_the_failed_ones(tmp_path, run) -> None:
    r = _copy(tmp_path, run, 10, Faulty(faults={5: (errno.EIO, OSError)}))
    with mock.patch.object(type(r.dock), "show_errors") as show:
        r.dock._overall_progress.clicked.emit()
    assert show.called
    menu = r.dock.build_job_menu(None)
    errors = [a for a in menu.actions() if a.objectName() == "axTransferJobErrors"]
    assert errors and errors[0].isEnabled()


# ---------------------------------------------------------------------------
# A conflict prompt and errors in one window
# ---------------------------------------------------------------------------


def test_e2e_a_conflict_prompt_and_failing_files_end_with_nothing_left_open(tmp_path) -> None:
    from core.transfer_conflicts import ConflictAction
    from tests.test_transfer_parallel_window import _idle, _prompt, _pump, _Window

    w = _Window(tmp_path)
    try:
        w.win._transfer_manager.set_max_parallel(4)
        (w.a / "clash.txt").write_text("new")
        (w.b / "clash.txt").write_text("old")
        for i in range(6):
            (w.a / f"f{i}.txt").write_text(str(i))
        real = LocalFS.open_read

        def open_read(self, path):
            if os.path.basename(path) in ("f2.txt", "f4.txt"):
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real(self, path)

        record = {"open": 0, "most": 0, "asked": []}
        answers = [(ConflictAction.SKIP, False)]
        with mock.patch.object(LocalFS, "open_read", open_read), \
                mock.patch.object(w.MW.MainWindow, "_ask_transfer_conflict",
                                  _prompt(answers, record), create=True):
            w.win._transfer_from_pane(w.left, [str(w.a / "clash.txt")]
                                      + [str(w.a / f"f{i}.txt") for i in range(6)])
            assert _pump(lambda: record["asked"] and _idle(w), 30)
        assert record["asked"] == ["clash.txt"] and record["most"] == 1
        assert not w.win._conflict_waiting and not w.win._conflict_prompting
        assert (w.b / "clash.txt").read_text() == "old"
        bar = w.win._transfer_dock._overall_progress
        assert _pump(lambda: bar.format() == summary(4, 2), 5), bar.format()
        message = w.win.statusBar().currentMessage()
        assert "2 failed" in message and "1 skipped" in message, message
        assert w.win._transfer_manager.unfinished() == 0
    finally:
        w.close()


def test_edge_a_failed_file_counts_as_through_while_others_run() -> None:
    from PyQt6.QtCore import QObject, pyqtSignal

    from core.transfer_worker import TransferJob
    from ui.transfer_dock import TransferDock

    class FakeManager(QObject):
        job_added = pyqtSignal(object)
        job_updated = pyqtSignal(str)
        job_finished = pyqtSignal(str)
        job_error = pyqtSignal(str, str)

        def __init__(self) -> None:
            super().__init__()
            self.jobs = {}

        def all_jobs(self):
            return list(self.jobs.values())

    mgr = FakeManager()
    dock = TransferDock(mgr)
    try:
        jobs = []
        for _ in range(3):
            job = TransferJob(total_bytes=100)
            job.status = TransferStatus.ACTIVE
            mgr.jobs[job.job_id] = job
            mgr.job_added.emit(job)
            jobs.append(job)
        jobs[0].status = TransferStatus.ERROR
        mgr.job_error.emit(jobs[0].job_id, "Permission denied")
        dock._update_overall()
        assert "1 of 3 files" in dock._overall_progress.format()
        jobs[1].status = TransferStatus.DONE
        jobs[1].transferred_bytes = 100
        mgr.job_finished.emit(jobs[1].job_id)
        dock._update_overall()
        assert "2 of 3 files" in dock._overall_progress.format()
    finally:
        dock.deleteLater()


# ---------------------------------------------------------------------------
# Job ids: 32 random bits, drawn twice in a run of 100,000 jobs
# ---------------------------------------------------------------------------


def test_sad_two_jobs_with_one_id_both_end_and_are_both_counted(tmp_path, run,
                                                                 monkeypatch) -> None:
    """The root of "x of x" at 100,000 files: two jobs drew the same id;
    the second replaced the first in the manager's list and got its
    signals. Every job queued now has an id of its own."""
    import core.transfer_worker as TW

    src = make_tree(tmp_path, 8, folders=1)
    out = tmp_path / "out"
    out.mkdir()
    ids = iter(["deadbeef"] * 8 + [f"{n:08x}" for n in range(1, 100)])
    monkeypatch.setattr(TW, "_random_hex", lambda _n: next(ids))
    r = run(2)
    r.walk(Faulty(faults={}), LocalFS(), [str(src)], str(out))
    assert len({j.job_id for j in r.jobs}) == 8
    r.wait(30)
    assert all(j.status == TransferStatus.DONE for j in r.jobs)
    assert r.bar.format() == "Done – " + summary(8, 0)
    assert len(os.listdir(out / "src" / "d0")) == 8


def test_edge_a_new_job_does_not_take_the_id_of_a_trimmed_one_while_the_run_lasts(
        run, monkeypatch) -> None:
    from core.transfer_worker import TransferJob

    r = run(1)
    r.mgr._retired_ids.add("0badc0de")
    job = TransferJob(job_id="0badc0de")
    r.mgr._unique_id(job)
    assert job.job_id != "0badc0de" and len(job.job_id) == 8
    r.mgr._queue_empty()  # the run is over
    again = TransferJob(job_id="0badc0de")
    r.mgr._unique_id(again)
    assert again.job_id == "0badc0de"
