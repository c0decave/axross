"""core.sqlite_worker: one thread owns the database's connection.

Requests run one after the other on that thread, are answered through the
window's deliver call, and can be stopped: before their turn, while a
statement runs (interrupt and the progress handler), by a time limit, or by
giving way (a background count) to what the user asks for. Closing rolls
back and closes the connection on the worker, never on the caller.
"""

from __future__ import annotations

import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import sqlite_browser as SB  # noqa: E402
from core.sqlite_worker import Request, SqliteWorker  # noqa: E402

ENDLESS = ("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
           "SELECT count(*) FROM c")


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "w.db"
    conn = sqlite3.connect(path)
    conn.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT); "
                       "INSERT INTO t(name) VALUES ('a'), ('b');")
    conn.commit()
    conn.close()
    return str(path)


class Box:
    """Collects what a request answered, and waits for it."""

    def __init__(self) -> None:
        self.values, self.errors = [], []
        self.event = threading.Event()

    def done(self, value) -> None:
        self.values.append(value)
        self.event.set()

    def failed(self, exc) -> None:
        self.errors.append(exc)
        self.event.set()

    def wait(self, seconds: float = 10.0) -> "Box":
        assert self.event.wait(seconds), "the worker did not answer"
        return self


@pytest.fixture
def worker(db):
    w = SqliteWorker(lambda: SB.open_session(db, read_only=False))
    yield w
    assert w.close(wait=10)


def test_happy_requests_run_in_order_on_the_one_thread_that_opened_the_database(worker):
    threads, box = [], Box()
    for index in range(5):
        worker.submit(lambda s, r, i=index: (threads.append(threading.get_ident()), i)[1],
                      box.values.append)
    worker.submit(lambda s, r: s.count_rows("t"), box.done)
    box.wait()
    assert box.values == [0, 1, 2, 3, 4, 2]
    assert len(set(threads)) == 1 and threads[0] != threading.get_ident()


def test_happy_the_connection_cannot_be_used_from_another_thread(worker):
    box = Box()
    worker.submit(lambda s, r: s, box.done)
    session = box.wait().values[0]
    with pytest.raises(sqlite3.ProgrammingError):
        session.conn.execute("SELECT 1")


def test_happy_a_running_statement_is_stopped(worker):
    box = Box()
    request = worker.submit(lambda s, r: s._all(ENDLESS), box.done, box.failed, label="endless")
    time.sleep(0.2)
    assert request.state == "running" and worker.busy and worker.foreground_busy
    began = time.monotonic()
    worker.cancel(request)
    box.wait()
    assert time.monotonic() - began < 2.0
    assert isinstance(box.errors[0], SB.Cancelled) and request.state == "cancelled"
    after = Box()
    worker.submit(lambda s, r: s.count_rows("t"), after.done)   # the connection is fine
    assert after.wait().values == [2]


def test_happy_a_time_limit_stops_a_statement_and_says_so(worker):
    box = Box()
    worker.submit(lambda s, r: s._all(ENDLESS), box.done, box.failed, timeout=0.2)
    box.wait()
    assert isinstance(box.errors[0], SB.Cancelled) and "time limit" in str(box.errors[0])


def test_happy_a_background_count_gives_way_to_what_the_user_asks_for(worker):
    slow, quick = Box(), Box()
    background = worker.submit(lambda s, r: s._all(ENDLESS), slow.done, slow.failed,
                               background=True)
    time.sleep(0.2)
    assert not worker.foreground_busy
    began = time.monotonic()
    worker.submit(lambda s, r: s.count_rows("t"), quick.done)
    assert quick.wait().values == [2] and time.monotonic() - began < 2.0
    assert isinstance(slow.wait().errors[0], SB.Cancelled) and background.cancelled


def test_sad_a_request_cancelled_before_its_turn_never_runs(worker):
    gate, first, second = threading.Event(), Box(), Box()
    ran = []
    worker.submit(lambda s, r: gate.wait(10), first.done)
    waiting = worker.submit(lambda s, r: ran.append(1), second.done, second.failed)
    worker.cancel(waiting)
    gate.set()
    second.wait()
    assert ran == [] and isinstance(second.errors[0], SB.Cancelled)
    assert waiting.state == "cancelled"
    worker.cancel(None)   # nothing to stop: no error


def test_sad_an_error_goes_to_failed_and_the_worker_goes_on(worker):
    box, after = Box(), Box()
    worker.submit(lambda s, r: s.describe("nothing"), box.done, box.failed)
    worker.submit(lambda s, r: 1 / 0, box.done, box.failed)
    worker.submit(lambda s, r: "still here", after.done)
    assert after.wait().values == ["still here"]
    assert isinstance(box.errors[0], SB.BrowserError)
    assert isinstance(box.errors[1], ZeroDivisionError)


def test_sad_a_file_that_cannot_be_opened_fails_every_request(tmp_path):
    worker = SqliteWorker(lambda: SB.open_session(str(tmp_path / "missing.db")))
    box = Box()
    worker.submit(lambda s, r: s.count_rows("t"), box.done, box.failed)
    assert isinstance(box.wait().errors[0], SB.BrowserError)
    assert worker.close(wait=10)


def test_happy_work_in_steps_sees_cancel_and_reports_headway(worker):
    box, started = Box(), threading.Event()

    def steps(session, request: Request):
        for index in range(10_000):
            request.report(index, 10_000, "step")
            started.set()
            request.check()
            time.sleep(0.001)

    request = worker.submit(steps, box.done, box.failed)
    assert started.wait(5)
    assert worker.current is request and request.progress[1] == 10_000
    worker.cancel_all()
    assert isinstance(box.wait().errors[0], SB.Cancelled) and request.is_cancelled()


def test_happy_results_come_through_the_deliver_call(db):
    calls = []
    lock = threading.Event()

    def deliver(call) -> None:
        calls.append(threading.get_ident())
        call()

    worker = SqliteWorker(lambda: SB.open_session(db), deliver)
    worker.submit(lambda s, r: 5, lambda value: (calls.append(value), lock.set()))
    assert lock.wait(10) and calls[1] == 5
    assert worker.close(wait=10)


def test_edge_closing_stops_what_runs_drops_what_waits_and_rolls_back(db):
    worker = SqliteWorker(lambda: SB.open_session(db, read_only=False))
    box, told = Box(), []
    worker.submit(lambda s, r: s.update_cell(s.describe("t"), (1,), "name", "pending"), box.done)
    box.wait()
    worker.submit(lambda s, r: s._all(ENDLESS), told.append, told.append)
    worker.submit(lambda s, r: told.append("ran"), told.append, told.append)
    time.sleep(0.2)
    began = time.monotonic()
    assert worker.close(wait=10) and time.monotonic() - began < 3.0
    assert told == [] and not worker.alive       # nobody is told once the window is going
    late = worker.submit(lambda s, r: told.append("late"))
    assert late.state == "cancelled" and told == []
    conn = sqlite3.connect(db)
    assert conn.execute("SELECT name FROM t WHERE id = 1").fetchone() == ("a",)
    conn.execute("BEGIN IMMEDIATE")      # nothing holds the file any more
    conn.close()


def test_edge_closing_twice_and_closing_an_idle_worker_never_opened(db):
    opened = []
    worker = SqliteWorker(lambda: opened.append(1) or SB.open_session(db))
    assert worker.close(wait=10) and worker.close(wait=1)
    assert opened == [] and not worker.busy
