"""The thread that owns a SQLite browser's connection.

A ``sqlite3`` connection belongs to the thread that made it, and nothing a
database is asked may run on the GUI thread: a count over a hundred million
rows, an integrity check, a page of a view someone wrote to be slow. So one
:class:`SqliteWorker` thread opens the database (core.sqlite_browser), keeps
the :class:`~core.sqlite_browser.Session` to itself and runs requests one
after the other; the window only queues work and gets told the result.

* :meth:`SqliteWorker.submit` queues ``fn(session, request)`` and returns
  the :class:`Request`. Its result goes to ``done(value)``, an error to
  ``failed(exception)`` - both called through *deliver*, which the window
  makes a call into the GUI thread (core.thread_relay.GuiCall). A request
  cancelled before its turn is dropped and ``failed`` gets
  :class:`~core.sqlite_browser.Cancelled`.
* :meth:`Request.cancel` stops it: before its turn it never runs; while it
  runs, the statement is interrupted (``Connection.interrupt`` and the
  progress handler both look at the request). *timeout* is a time limit of
  its own.
* A *background* request (a row count for the tree) gives way: it is
  interrupted as soon as something else is queued, and comes back as
  cancelled.
* :meth:`SqliteWorker.close` ends the thread: the running statement is
  interrupted, what waits is dropped, the pending transaction rolled back
  and the connection closed - on the worker, never on the caller's thread,
  which does not wait.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from collections.abc import Callable

from core import sqlite_browser as SB

log = logging.getLogger(__name__)


class Request:
    """One piece of work for the worker; see the module."""

    __slots__ = ("fn", "done", "failed", "background", "timeout", "label", "_cancel",
                 "state", "progress", "started", "seconds", "writes")

    def __init__(self, fn, done=None, failed=None, *, background: bool = False,
                 timeout: float | None = None, label: str = "") -> None:
        self.fn, self.done, self.failed = fn, done, failed
        self.background, self.timeout, self.label = background, timeout, label
        self._cancel = threading.Event()
        #: queued, running, done, failed, cancelled
        self.state = "queued"
        #: What a long request says about its headway: (done, total, text).
        self.progress: tuple = (0, 0, "")
        self.started = 0.0
        self.seconds = 0.0
        #: It changes the database: stopping it mid-statement makes SQLite
        #: roll back the whole pending transaction (set by the window).
        self.writes = False

    def cancel(self) -> None:
        self._cancel.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def is_cancelled(self) -> bool:
        """For the work itself: true once it should stop."""
        return self._cancel.is_set()

    def report(self, done: int, total: int = 0, text: str = "") -> None:
        self.progress = (done, total, text)

    def check(self) -> None:
        """Raise Cancelled when the request was cancelled (between two steps
        of work that is not one SQL statement)."""
        if self._cancel.is_set():
            from core.i18n import tr

            raise SB.Cancelled(tr("Stopped."))


class SqliteWorker:
    """One thread, one database; see the module."""

    def __init__(self, opener: Callable[[], SB.Session],
                 deliver: Callable[[Callable[[], None]], None] | None = None,
                 name: str = "sqlite-browser") -> None:
        self._opener = opener
        self._deliver = deliver or (lambda call: call())
        self._queue: deque[Request] = deque()
        self._lock = threading.Lock()
        self._wake = threading.Condition(self._lock)
        self._current: Request | None = None
        self._session: SB.Session | None = None
        self._closing = False
        self._closed = threading.Event()
        self._thread = threading.Thread(target=self._loop, name=name, daemon=True)
        self._thread.start()

    # -- from the window's thread -------------------------------------------

    def submit(self, fn, done=None, failed=None, *, background: bool = False,
               timeout: float | None = None, label: str = "") -> Request:
        request = Request(fn, done, failed, background=background, timeout=timeout, label=label)
        with self._wake:
            if self._closing:
                request.state = "cancelled"
                request.cancel()
                return request
            self._queue.append(request)
            current = self._current
            if not background and current is not None and current.background:
                # a count for the tree gives way to what the user asked for
                current.cancel()
                self._interrupt_locked()
            self._wake.notify()
        return request

    def cancel(self, request: Request | None) -> None:
        """Stop *request* (None: nothing)."""
        if request is None:
            return
        request.cancel()
        with self._lock:
            if self._current is request:
                self._interrupt_locked()

    def cancel_all(self) -> None:
        """Stop what runs and drop what waits."""
        with self._lock:
            for request in self._queue:
                request.cancel()
            if self._current is not None:
                self._current.cancel()
                self._interrupt_locked()

    def _interrupt_locked(self) -> None:
        """Stop the running statement at once (the progress handler alone was
        slow on a view whose every row costs seconds - review 7, M6).

        The Stop itself is the request's flag (:meth:`Request.cancel`): the
        progress handler and the session look at it before every statement
        (Session._run), so a Stop that lands between two statements of a
        request is kept - SQLite clears its own interrupt flag as a statement
        starts while none runs (review 8, A5). That clearing, and the lock
        around the running request, also keep an interrupt from reaching the
        next request."""
        session = self._session
        if session is not None:
            session.interrupt()

    @property
    def current(self) -> Request | None:
        return self._current

    @property
    def busy(self) -> bool:
        with self._lock:
            return self._current is not None or bool(self._queue)

    @property
    def foreground_busy(self) -> bool:
        """Whether something the user asked for runs or waits."""
        with self._lock:
            current = self._current
            return (current is not None and not current.background) or any(
                not r.background for r in self._queue)

    @property
    def alive(self) -> bool:
        return self._thread.is_alive()

    def close(self, wait: float | None = None) -> bool:
        """End the thread (see the module). With *wait*, up to that many
        seconds for it to have ended - for tests and the end of the
        program; the window does not wait. True once it has ended."""
        with self._wake:
            self._closing = True
            for request in self._queue:
                request.cancel()
            if self._current is not None:
                self._current.cancel()
                self._interrupt_locked()
            self._wake.notify()
        if wait is not None:
            self._closed.wait(wait)
        return self._closed.is_set()

    # -- the worker thread ----------------------------------------------------

    def _loop(self) -> None:
        try:
            while True:
                with self._wake:
                    while not self._queue and not self._closing:
                        self._wake.wait()
                    if self._closing:
                        dropped = list(self._queue)
                        self._queue.clear()
                        break
                    request = self._queue.popleft()
                    if not request.cancelled:
                        self._current = request
                if request.cancelled:
                    self._finish(request, None, self._stopped())
                    continue
                self._run(request)
            for request in dropped:
                self._finish(request, None, self._stopped())
        finally:
            with self._lock:      # no interrupt from another thread reaches a closing connection
                session, self._session = self._session, None
            if session is not None:
                session.close()
            self._closed.set()

    @staticmethod
    def _stopped() -> SB.Cancelled:
        from core.i18n import tr

        return SB.Cancelled(tr("Stopped."))

    def _check_fresh(self) -> None:
        """A session that no longer reads the file as it is (opened immutable,
        and another program wrote it since: Session.check_fresh) is closed;
        the next request opens the file anew. FileChanged goes to the caller."""
        check = getattr(self._session, "check_fresh", None)
        if check is None:
            return
        try:
            check()
        except SB.FileChanged:
            with self._lock:
                session, self._session = self._session, None
            session.close()
            raise

    def _run(self, request: Request) -> None:
        request.state = "running"
        request.started = time.monotonic()
        value = error = None
        try:
            if self._session is None:
                session = self._opener()
                with self._lock:
                    self._session = session
            else:
                self._check_fresh()
            # a FIFO made beside the database after the open: never waited on (N12-L2)
            regular = getattr(self._session, "sidecars_regular", None)
            if regular is not None:
                regular()
            guard = self._session.guard
            guard.cancelled = request.is_cancelled
            guard.report = request.report
            guard.deadline = (None if request.timeout is None
                              else request.started + request.timeout)
            guard.stopped_by = ""
            try:
                self._session.probe()     # the first request reads the schema, stoppable
                value = request.fn(self._session, request)
            finally:
                guard.cancelled = None
                guard.report = None
                guard.deadline = None
                # whatever the request made of its errors: changes SQLite dropped on the
                # way are never left listed (review 8, A1)
                settle = getattr(self._session, "settle", None)
                if settle is not None:
                    settle()
        except BaseException as exc:  # noqa: BLE001 - handed to the window
            error = exc
            if not isinstance(exc, SB.BrowserError):
                log.warning("SQLite request %s failed: %s", request.label or "?", exc,
                            exc_info=not isinstance(exc, (OSError, ValueError)))
        request.seconds = time.monotonic() - request.started
        with self._lock:
            self._current = None
        self._finish(request, value, error)

    def _finish(self, request: Request, value, error) -> None:
        if error is None:
            request.state = "done"
            if request.done is not None:
                self._hand(request.done, value)
            return
        request.state = "cancelled" if isinstance(error, SB.Cancelled) else "failed"
        if request.failed is not None:
            self._hand(request.failed, error)

    def _hand(self, callback, value) -> None:
        if self._closing:
            return  # the window is going: nobody is told
        try:
            self._deliver(lambda: callback(value))
        except Exception as exc:  # noqa: BLE001 - a result nobody could take
            log.debug("a SQLite result could not be delivered: %s", exc)


__all__ = ["Request", "SqliteWorker"]
