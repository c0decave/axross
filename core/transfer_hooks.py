"""Cancel and progress of one transfer, for the network I/O a backend does
outside the transfer engine's copy loop.

The copy loop (core.transfer_worker) checks Cancel and counts bytes per
chunk it moves from ``open_read()`` to ``open_write()``. Many backends do
their real network transfer elsewhere:

* a spooling writer (OneDrive, Google Drive, Dropbox, S3, Azure, WebDAV,
  FTP, SCP, Telnet, IMAP) only buffers in ``write()`` and uploads in
  ``close()``;
* a downloading reader (OneDrive, Google Drive, Dropbox, S3, Azure,
  WebDAV, SCP) fetches the whole file inside ``open_read()``.

Without help the bar reached 100 % at disk speed, then the real upload ran
to its end whatever Cancel said. While a job runs, the engine makes a
:class:`TransferHooks` current (:func:`active`); a writer takes it when it
is made (:func:`current`) and keeps it for its ``close()``, a reader uses
it while ``open_read()`` downloads. Between chunks they call
:meth:`TransferHooks.check` (raises :class:`InterruptedError` once Cancel
was pressed) and report the network bytes with :meth:`TransferHooks.sent`
/ :meth:`TransferHooks.received`.

Nothing changes for code that does not know this module: without a
current hooks object every helper here does nothing, so the FileBackend
API, scripts and backends that ignore it work as before.

A writer whose ``close()`` was cancelled before it committed anything
raises :class:`UploadCancelled`: the destination is as it was (an upload
session that was never finished, an aborted multipart upload, uncommitted
Azure blocks). A writer that may have left part of the file behind (FTP
STOR, SCP, WebDAV PUT, Azure Files ranges) raises a plain
InterruptedError, and the engine rolls the destination back as after any
failed direct write.
"""

from __future__ import annotations

import contextlib
import contextvars
import threading
import time
from collections.abc import Callable, Iterator

#: The text of the InterruptedError a cancelled transfer raises (the
#: engine's own copy loop uses the same).
CANCELLED = "Transfer cancelled"


class ChannelsExhausted(OSError):
    """A server allows no more channels (core.ssh_client.ChannelRefused,
    OpenSSH's MaxSessions) - here so that callers recognise it without
    importing the backend's module."""


class RequeueJob(OSError):
    """A backend could not start the job now and nothing is wrong with it
    (core.ssh_client.ChannelWaitRequeue: no channel came free): the
    transfer worker gives it back to the queue. Here, not in the backend's
    module, so the worker catches it without importing one."""


class UploadCancelled(InterruptedError):
    """``close()`` of a writer was cancelled before anything was
    committed: the destination is untouched."""


class TransferHooks:
    """Cancel and progress of one running transfer.

    *cancel_event*: a ``threading.Event`` set by Cancel. *progress*:
    ``progress(kind, done, total)`` with kind "upload" or "download",
    *done* the bytes moved over the network in this phase so far and
    *total* the bytes the phase will move (None when unknown); it may
    raise InterruptedError itself.
    """

    def __init__(
        self,
        cancel_event: threading.Event | None = None,
        progress: Callable[[str, int, int | None], None] | None = None,
    ) -> None:
        self.cancel_event = cancel_event
        self._progress = progress
        #: Set by a writer that will upload in close() (expect_upload):
        #: the engine counts that upload as a phase of the job.
        self.upload_expected = False
        #: Set once a reader reported a download of its own.
        self.downloaded = False
        #: The folder of the transfer's local destination, when it has one:
        #: a download spooled there needs no room in /tmp (a tmpfs) and
        #: lands on the file system that must hold the file anyway
        #: (core.read_spool.spool_dir).
        self.spool_dir: str | None = None

    def cancelled(self) -> bool:
        event = self.cancel_event
        return event is not None and event.is_set()

    def check(self) -> None:
        """InterruptedError when Cancel was pressed."""
        if self.cancelled():
            raise InterruptedError(CANCELLED)

    def wait(self, seconds: float) -> None:
        """Sleep *seconds*, waking at once on Cancel (InterruptedError)."""
        event = self.cancel_event
        if event is None:
            time.sleep(max(seconds, 0.0))
            return
        if event.wait(max(seconds, 0.0)):
            raise InterruptedError(CANCELLED)

    def expect_upload(self) -> None:
        """Called by a writer that uploads in ``close()``."""
        self.upload_expected = True

    def sent(self, done: int, total: int | None = None, *, check: bool = True) -> None:
        """*done* bytes of the upload are on the server; checks Cancel
        first unless *check* is False (the report after the commit: a
        Cancel then comes too late to undo anything)."""
        if check:
            self.check()
        if self._progress is not None:
            self._progress("upload", done, total)

    def received(self, done: int, total: int | None = None) -> None:
        """*done* bytes of the download arrived; checks Cancel."""
        self.check()
        self.downloaded = True
        if self._progress is not None:
            self._progress("download", done, total)


_WORKER = threading.local()


def mark_worker_thread() -> None:
    """The calling thread is a transfer worker (core.transfer_worker): a
    backend may make it wait for a resource the server has run out of for
    now (an SFTP channel over OpenSSH's MaxSessions) - never the GUI thread
    or a caller that expects an answer at once."""
    _WORKER.on = True


def set_job_wait_state(state: dict | None) -> None:
    """The running job's own record of how long it has waited for a
    resource (core.ssh_client: since when it waits for an SFTP channel) -
    kept on the job, so it lasts while the job goes back to the queue and
    starts afresh for a new job; None between jobs."""
    _WORKER.wait_state = state


def job_wait_state() -> dict | None:
    """The record :func:`set_job_wait_state` set on this thread, or None."""
    return getattr(_WORKER, "wait_state", None)


@contextlib.contextmanager
def may_wait() -> Iterator[None]:
    """This thread may wait for a resource the server ran out of, as a
    transfer worker does (bounded: core.ssh_client's channel wait) - a copy's
    folder walk asking whether a path on a full server is a folder."""
    was = getattr(_WORKER, "on", False)
    _WORKER.on = True
    try:
        yield
    finally:
        _WORKER.on = was


def on_worker_thread() -> bool:
    """Whether :func:`mark_worker_thread` was called on this thread."""
    return getattr(_WORKER, "on", False)


_CURRENT: contextvars.ContextVar[TransferHooks | None] = contextvars.ContextVar(
    "axross_transfer_hooks", default=None
)


def current() -> TransferHooks | None:
    """The hooks of the transfer running in this thread, or None."""
    return _CURRENT.get()


@contextlib.contextmanager
def active(hooks: TransferHooks | None) -> Iterator[TransferHooks | None]:
    """Make *hooks* current for the ``with`` body (None: no hooks - a
    rollback after Cancel must not be cancelled itself)."""
    token = _CURRENT.set(hooks)
    try:
        yield hooks
    finally:
        _CURRENT.reset(token)


@contextlib.contextmanager
def bound(hooks: TransferHooks | None) -> Iterator[TransferHooks | None]:
    """*hooks* current for the body when given; else whatever is current
    stays (a writer's close() re-enters the hooks it was made under, so
    the retry pauses of its upload wake on Cancel too)."""
    if hooks is None:
        yield current()
        return
    with active(hooks) as h:
        yield h


def check(hooks: TransferHooks | None = None) -> None:
    """InterruptedError when the transfer of *hooks* (default: the current
    one) was cancelled; nothing without one."""
    hooks = hooks if hooks is not None else current()
    if hooks is not None:
        hooks.check()


def wait(seconds: float) -> None:
    """Sleep *seconds*; with a current transfer, wake on its Cancel
    (InterruptedError)."""
    hooks = current()
    if hooks is None:
        time.sleep(max(seconds, 0.0))
    else:
        hooks.wait(seconds)


class ReadProgress:
    """A binary file read by an upload (requests, ftplib, an SSH channel):
    every ``read()`` checks Cancel first and reports the bytes handed out
    as sent. ``seek``/``tell`` pass through, so a library that sizes the
    body (requests' ``super_len``) or rewinds it for a retry still can.
    """

    def __init__(self, raw, hooks: TransferHooks | None, total: int | None = None) -> None:
        self._raw = raw
        self._hooks = hooks
        self._total = total
        self._sent = 0

    def read(self, n: int = -1) -> bytes:
        if self._hooks is not None:
            self._hooks.check()
        data = self._raw.read(n)
        if self._hooks is not None and data:
            position = self._raw.tell()
            self._sent = max(self._sent, position)
            self._hooks.sent(self._sent, self._total)
        return data

    def seek(self, pos: int, whence: int = 0) -> int:
        return self._raw.seek(pos, whence)

    def tell(self) -> int:
        return self._raw.tell()

    def __len__(self) -> int:
        """The bytes left to read (what requests sends as Content-Length)."""
        here = self._raw.tell()
        end = self._raw.seek(0, 2)
        self._raw.seek(here)
        return end - here

    def __iter__(self):
        """Pieces of 64 KiB (requests streams an iterable body chunked)."""
        return iter(lambda: self.read(64 * 1024), b"")


class WriteProgress:
    """A spool a download writes into: every ``write()`` checks Cancel and
    reports the bytes received so far."""

    def __init__(self, raw, hooks: TransferHooks | None, total: int | None = None) -> None:
        self._raw = raw
        self._hooks = hooks
        self._total = total
        self._received = 0

    def write(self, data: bytes) -> int:
        if self._hooks is not None:
            self._hooks.check()
        written = self._raw.write(data)
        self._received += len(data)
        if self._hooks is not None:
            self._hooks.received(self._received, self._total)
        return written


class CancelWatch:
    """Calls *close* from a watcher thread once *event* (a transfer's
    Cancel) is set, until :meth:`stop`.

    For network I/O that blocks inside a library call - an SFTP read
    waiting for its answer, an SSH channel ``sendall`` waiting for window
    space - Cancel between two chunks comes only when the call returns,
    which on a silent network loss is never (or after the I/O time-out).
    Closing the channel from here wakes the call at once; :attr:`fired`
    then tells the caller to raise InterruptedError, not a "connection
    failed".

    *escalate* (optional) is called when the I/O has still not returned
    :attr:`GRACE` seconds after *close*: a write stuck in the kernel's
    send buffer of a dead link does not notice a closed channel, only a
    closed connection."""

    #: How often the watcher looks whether it was stopped.
    POLL = 0.2
    #: Seconds after *close* before *escalate*.
    GRACE = 10.0

    def __init__(
        self,
        event: threading.Event,
        close: Callable[[], object],
        escalate: Callable[[], object] | None = None,
    ) -> None:
        self.fired = False
        self._event = event
        self._close = close
        self._escalate = escalate
        self._stopped = threading.Event()
        threading.Thread(target=self._run, name="axross-cancel-watch", daemon=True).start()

    def _run(self) -> None:
        while not self._stopped.is_set():
            if self._event.wait(self.POLL):
                if self._stopped.is_set():
                    return
                self.fired = True
                # In a thread of its own: closing a channel sends a message,
                # which waits behind a write stuck on a dead link.
                threading.Thread(target=self._call, args=(self._close,), daemon=True).start()
                if self._escalate is not None and not self._stopped.wait(self.GRACE):
                    self._call(self._escalate)
                return

    @staticmethod
    def _call(step: Callable[[], object]) -> None:
        try:
            step()
        except Exception:  # noqa: BLE001 - closing a dead channel may fail
            pass

    def stop(self) -> None:
        self._stopped.set()


def watch_cancel(
    close: Callable[[], object],
    hooks: TransferHooks | None = None,
    escalate: Callable[[], object] | None = None,
) -> CancelWatch | None:
    """A :class:`CancelWatch` that calls *close* (and later *escalate*) on
    Cancel of *hooks* (default: the current transfer); None outside a
    transfer; InterruptedError when Cancel was pressed already."""
    hooks = hooks if hooks is not None else current()
    event = getattr(hooks, "cancel_event", None)
    if event is None:
        return None
    if event.is_set():
        raise InterruptedError(CANCELLED)
    return CancelWatch(event, close, escalate)
