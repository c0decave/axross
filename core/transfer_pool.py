"""Several transfer jobs at once: the queue the transfer workers share.

The transfer manager used to run one job after the other on a single
worker, and later every job waited for one global slot (the "Parallel
transfers" setting, default 1): a download from server A and an upload to
server B queued behind each other although they share nothing.
:class:`JobScheduler` is the queue every worker of a
:class:`core.transfer_manager.TransferManager` takes its jobs from, and it
schedules by resource:

* every job uses two *endpoints*: the connection it reads from and the one
  it writes to (:func:`endpoint_key`; this machine's disk is one endpoint
  for every pane). Jobs that share no endpoint run side by side;
* jobs that share an endpoint are bounded by that endpoint's own
  concurrency (:func:`endpoint_limit`, per backend: SFTP 3 channels on one
  transport, SMB / WebDAV / S3 4, FTP 2 while it may log in again, ADB 2 on
  a multiplexed connection, MTP / SCP / cloud APIs and every backend not
  proven thread safe 1). A -> B and B -> A use both endpoints and follow
  both limits;
* a job between two in-process backends (local files, RAM workspaces)
  holds :data:`IN_PROCESS_COPY`: one such copy at a time, beside any
  number of jobs with a network leg;
* at most ``limit`` jobs run at a time overall (the "Parallel transfers"
  setting, :func:`parallel_transfers`, default 4): a safety cap;
* jobs of one source / destination pair start in queue order (FIFO): a
  later job never starts before an earlier one of the same pair;
* a job never starts before an earlier queued job it depends on - one that
  reads a path it writes, or writes a path it reads or writes (a move after
  a copy of the same file, two copies to one target);
* two jobs never write the same destination path at once, and nothing
  reads a path another job writes (a conflict answer such as "do not
  replace" is checked right before the write, and a second job writing
  the same name in between would slip past it).

With the limit at 1 the first eligible job is always the oldest one, so
the order and the work are the same as with the single worker before.
"""

from __future__ import annotations

import bisect
import heapq
import itertools
import logging
import os
import threading
from collections import deque
from collections.abc import Callable
from typing import TYPE_CHECKING

from core import open_limits as OL

if TYPE_CHECKING:
    from core.transfer_worker import TransferJob

log = logging.getLogger(__name__)

PARALLEL_SETTING = "parallel_transfers"
#: The global cap. Each endpoint has its own, lower limit
#: (:func:`endpoint_limit`); this one only keeps the total of worker
#: threads, open files and connections sane when many endpoints are busy.
DEFAULT_PARALLEL = 4
MAX_PARALLEL = 8


def valid_parallel(value: object) -> bool:
    """A whole number from 1 to MAX_PARALLEL (``True`` is no number here)."""
    return type(value) is int and 1 <= value <= MAX_PARALLEL


def parallel_transfers() -> int:
    """Transfer jobs that may run at the same time (settings.json, default 4)."""
    value = OL.read_setting(PARALLEL_SETTING, DEFAULT_PARALLEL)
    return value if valid_parallel(value) else DEFAULT_PARALLEL


def set_parallel_transfers(value: int) -> None:
    if not valid_parallel(value):
        raise ValueError(
            f"parallel transfers must be a whole number from 1 to {MAX_PARALLEL}, not {value!r}"
        )
    OL.write_setting(PARALLEL_SETTING, value)


#: Jobs one session of these backend classes may carry at the same time,
#: by (module, class name). Exact classes only: a subclass can change how
#: the I/O works (core.mtp_client.MtpSession is a LocalFS). Every class
#: not here carries one job at a time - SCP, MTP, the cloud APIs (their
#: client libraries are not proven thread safe: httplib2 under the Google
#: API client is not), and every extension that does not say otherwise.
#:
#: * LocalFS, RamFsSession: MAX_PARALLEL - only the global cap. Every
#:   LocalFS call is its own system call, every open its own file object;
#:   a RAM workspace holds its RLock per operation (core/ram_fs.py). The
#:   disk is not the narrow end next to a network link.
#: * SSHSession (SFTP): 3. paramiko's SFTPClient is NOT safe for two
#:   threads, but SSHSession gives every thread an SFTP channel of its own
#:   (core/ssh_client.py _get_sftp_client) on the one transport. All
#:   channels share one TCP connection, so more than a few add little
#:   speed, each holds two 8 MiB read-ahead windows, and OpenSSH allows 10
#:   channels per connection (MaxSessions) that panes and terminals on the
#:   host also use: once the server refused one, the session carries as
#:   many jobs as the workers held channels (its ``transfer_concurrency``),
#:   the refused worker waits for one to be let go, and an idle worker
#:   lets go of its channel.
#: * SmbSession: 4. Every open is its own SMB handle; smbprotocol's
#:   Connection is built for threads (sequence_lock, _sock_lock, one
#:   receiver thread matching answers by message id) and the server grants
#:   credits for several requests in flight.
#: * WebDavSession: 4. Every thread has a requests Session - an HTTP
#:   connection - of its own (core/webdav_client.py); servers and browsers
#:   take 4-6 connections per host without complaint.
#: * S3Session: 4. The boto3 low-level client is thread safe and built
#:   from a boto3 Session of its own; one large upload is already
#:   multipart in up to ten threads (botocore's pool is ten connections),
#:   so a few jobs side by side are what still helps (many small files).
#: * FtpSession: 2, while it may open a control connection of its own for
#:   every transfer (its ``parallel_transfers_safe`` property,
#:   core/ftp_client.py): each is a second login, and servers commonly cap
#:   the logins per user or address at 2-5, the browsing connection
#:   included. One job at a time once the server refused one.
#: * AdbSession: 2, while every transfer is a stream of its own
#:   (core.adb_wire's multiplexed connection or the adb server, its
#:   ``parallel_transfers_safe`` property): one USB link to one phone, so
#:   two streams keep it busy; one at a time on any other connection.
_CONCURRENCY = {
    ("core.local_fs", "LocalFS"): MAX_PARALLEL,
    ("core.ram_fs", "RamFsSession"): MAX_PARALLEL,
    ("core.ssh_client", "SSHSession"): 3,
    ("core.smb_client", "SmbSession"): 4,
    ("core.webdav_client", "WebDavSession"): 4,
    ("core.s3_client", "S3Session"): 4,
    ("core.ftp_client", "FtpSession"): 2,
    ("core.adb_client", "AdbSession"): 2,
}

#: A class can say how many jobs one of its sessions carries in its own
#: body (not inherited), for backends outside the table (tests,
#: extensions): ``transfer_concurrency = 3`` - or a property, asked again
#: before every job. The older yes / no form ``parallel_transfers_safe``
#: (a bool or a property) still counts: False is 1, True the table's
#: number for the class, else only the global cap.
CONCURRENCY_ATTRIBUTE = "transfer_concurrency"
SAFE_ATTRIBUTE = "parallel_transfers_safe"


def _declared(backend: object, name: str = SAFE_ATTRIBUTE):
    return type(backend).__dict__.get(name)


def _instance_answer(backend: object, name: str):
    try:
        return getattr(backend, name)
    except Exception:  # noqa: BLE001 - an answer that fails is the safe one
        log.debug("%s could not say its %s", type(backend).__name__, name)
        return None


def endpoint_limit(backend: object) -> int:
    """Transfer jobs *backend*'s session may carry at the same time right
    now (1..MAX_PARALLEL); see :data:`_CONCURRENCY`. None (no backend):
    MAX_PARALLEL."""
    if backend is None:
        return MAX_PARALLEL
    cls = type(backend)
    own = cls.__dict__.get(CONCURRENCY_ATTRIBUTE)
    if own is not None:
        if isinstance(own, property):
            own = _instance_answer(backend, CONCURRENCY_ATTRIBUTE)
        return min(own, MAX_PARALLEL) if type(own) is int and own >= 1 else 1
    known = _CONCURRENCY.get((cls.__module__, cls.__qualname__))
    declared = cls.__dict__.get(SAFE_ATTRIBUTE)
    if isinstance(declared, property):
        declared = _instance_answer(backend, SAFE_ATTRIBUTE) is True
    if declared is None:
        return known or 1
    if declared is not True:
        return 1
    return known or MAX_PARALLEL


#: Backend classes whose every byte is in this process or on this
#: machine's disk (exact classes, as _CONCURRENCY): a job between two of
#: them waits for no network, only for the CPU and the disk.
_IN_PROCESS_CLASSES = frozenset({("core.local_fs", "LocalFS"), ("core.ram_fs", "RamFsSession")})

#: The resource every job between two such backends holds, one at a time.
#: Such a copy is the Python copy loop under the GIL: two side by side have
#: no round trip to hide, they only take turns on the interpreter lock and
#: on the GUI thread's signals - 2,000 small local files took 45 % longer
#: and 70 % more GUI time on four workers than on one (scripts/pane_bench.py
#: transfer_many). Jobs with a network leg still run beside it.
IN_PROCESS_COPY = "in-process copy"


def _in_process(backend: object) -> bool:
    if backend is None:
        return False
    cls = type(backend)
    return (cls.__module__, cls.__qualname__) in _IN_PROCESS_CLASSES


def parallel_safe(backend: object) -> bool:
    """True when *backend*'s session may carry two jobs at once right now."""
    return endpoint_limit(backend) > 1


_LOCAL_FS: type | None = None


def _local_fs() -> type:
    global _LOCAL_FS
    if _LOCAL_FS is None:
        from core.local_fs import LocalFS

        _LOCAL_FS = LocalFS
    return _LOCAL_FS


def endpoint_key(backend: object):
    """What a job holds of *backend*: its connection (the session object -
    a profile opened twice is two connections, two panes on one shared
    session are one), or ``"local"`` for this machine's disk, whichever
    pane's LocalFS it goes through. None for no backend."""
    if backend is None:
        return None
    if type(backend) is _local_fs():
        return "local"
    return id(backend)


_POSIX = os.sep == "/" and os.altsep is None

#: backend class -> whether its paths are this machine's (see _path_key).
_LOCAL_PATHS: dict[type, bool] = {}


def _path_key(backend: object, path: str) -> tuple:
    # casefold: on a case-insensitive destination two spellings are one
    # file; serializing two that differ costs only time.
    # Every pane has its own LocalFS: by the object, a job writing /x
    # through one ran beside a move of /x through another. This
    # machine's files are one namespace (absolute path, no lookups).
    cls = type(backend)
    local = _LOCAL_PATHS.get(cls)
    if local is None:
        local = _LOCAL_PATHS[cls] = (isinstance(backend, _local_fs())
                                     and not hasattr(cls, "create_new"))
    if local:
        if (_POSIX and path[:1] == "/" and "/." not in path and "//" not in path
                and path[-1:] != "/"):
            return "local", path.casefold()  # abspath would give it back as it is
        return "local", os.path.abspath(path or "").casefold()
    return _server_of(backend), (path or "").casefold()


def _server_of(backend: object):
    """Which server *backend*'s remote paths are on - for "never two writers
    on one path" (not for its concurrency, endpoint_key: that stays per
    connection). Two connections to one server - two profiles for one
    host, SFTP and SCP to one NAS - are one namespace: by the address the
    connection reached (its socket's peer, no lookup), else by the host
    name, case-insensitively. Erring this way only makes two jobs wait for
    each other (two servers behind one proxy). A backend that says neither
    is its own (the session object)."""
    for owner, name in (("_transport", None), ("_ftp", "sock"), (None, "_sock")):
        try:
            holder = getattr(backend, owner) if owner else backend
            if name:
                holder = getattr(holder, name)
            peer = holder.getpeername() if holder is not None else None
        except Exception:  # noqa: BLE001 - not connected, not a socket
            continue
        if isinstance(peer, tuple) and peer and isinstance(peer[0], str) and peer[0]:
            return "server", peer[0].lower()
    profile = getattr(backend, "_profile", None)
    for host in (getattr(profile, "host", None), getattr(backend, "_host", None)):
        if isinstance(host, str) and host.strip():
            return "server", host.strip().lower()
    return id(backend)


def _path_keys(job: TransferJob) -> tuple[tuple, tuple]:
    """(paths *job* writes, paths it reads), as :func:`_path_key`."""
    src, dst = job.source_backend, job.dest_backend
    if job.move:  # a move deletes its source
        return (_path_key(dst, job.dest_path), _path_key(src, job.source_path)), ()
    return (_path_key(dst, job.dest_path),), (_path_key(src, job.source_path),)


class _Entry:
    """A waiting job: its place in the queue, its pair, its paths."""

    __slots__ = ("seq", "job", "pair", "writes", "reads", "basis")

    def __init__(self, job: TransferJob) -> None:
        self.seq = -1
        self.job = job
        self.pair = (endpoint_key(job.source_backend), endpoint_key(job.dest_backend))
        self.writes, self.reads = _path_keys(job)
        # What the keys were worked out from (see prepare).
        self.basis = (job.source_backend, job.dest_backend, job.source_path, job.dest_path,
                      job.move)

    def current(self) -> bool:
        job = self.job
        src, dst, source_path, dest_path, move = self.basis
        return (job.source_backend is src and job.dest_backend is dst
                and job.source_path == source_path and job.dest_path == dest_path
                and job.move == move)


#: The attribute prepare() leaves on a job.
_PREPARED = "_schedule_entry"


def prepare(job: TransferJob) -> None:
    """Work out *job*'s queue entry now - on the thread that builds the job
    (a folder walk), not on the GUI thread that queues thousands of them at
    once: :meth:`JobScheduler.put_many` then only files it. An entry whose
    job changed since (another backend after a reconnect) is worked out
    again there."""
    setattr(job, _PREPARED, _Entry(job))


def _entry_of(job: TransferJob) -> _Entry:
    entry = job.__dict__.pop(_PREPARED, None) if hasattr(job, "__dict__") else None
    if entry is not None and entry.job is job and entry.current():
        return entry
    return _Entry(job)


class _Claim:
    """What a running job holds: endpoints, paths it writes, paths it reads.
    *slot*: it counts against the global cap and its endpoints (a job a
    worker took along in a batch of small files rides on the slot of the
    job that started the batch)."""

    __slots__ = ("endpoints", "writes", "reads", "slot")

    def __init__(self, endpoints: tuple, writes: tuple, reads: tuple, slot: bool = True) -> None:
        self.endpoints = endpoints
        self.writes = writes
        self.reads = reads
        self.slot = slot


#: What a cancelled job handed out without touching a backend holds.
def _unclaimed() -> _Claim:
    return _Claim((), (), ())


class JobScheduler:
    """The queue the transfer workers share (see the module docstring).

    Thread safe. Waiting jobs sit in one FIFO queue per (source endpoint,
    destination endpoint) pair; only the head of a pair may start. A worker
    takes the oldest head whose endpoints have room, whose paths are free
    and that no earlier waiting job conflicts with, so a job that waits for
    its endpoint neither holds up other pairs nor holds a worker. Each
    path a waiting job writes or reads is indexed (the queue numbers of the
    jobs that use it), so the dependency check costs no walk of the queue.
    """

    def __init__(self, limit: int = DEFAULT_PARALLEL) -> None:
        if not valid_parallel(limit):
            raise ValueError(f"limit must be 1..{MAX_PARALLEL}, not {limit!r}")
        self._cond = threading.Condition()
        # Workers above the limit wait here, on the same lock: a job's end
        # wakes one worker of _cond (see take), never one that may not run.
        self._parked = threading.Condition(self._cond._lock)
        self._limit = limit
        self._seq = itertools.count()
        self._pairs: dict[tuple, deque[_Entry]] = {}
        # id(job) -> its entry, while it waits in a pair queue.
        self._entries: dict[int, _Entry] = {}
        # Cancelled while waiting (cancelled()): out of their queues, handed
        # out first, unclaimed.
        self._cancelled: deque[_Entry] = deque()
        # path key -> queue numbers (ascending) of waiting jobs using it.
        self._waiting_writes: dict[tuple, list[int]] = {}
        self._waiting_reads: dict[tuple, list[int]] = {}
        self._running = 0
        self._endpoints_busy: dict[object, int] = {}
        self._writes: dict[tuple, int] = {}
        self._reads: dict[tuple, int] = {}
        self._claims: dict[int, _Claim] = {}
        # id(job) -> its queue number when taken: requeue() puts it back there.
        self._taken_seq: dict[int, int] = {}

    # -- configuration --------------------------------------------------------

    @property
    def limit(self) -> int:
        return self._limit

    def set_limit(self, limit: int) -> None:
        """Jobs that start from now on obey *limit*; running ones go on."""
        if not valid_parallel(limit):
            raise ValueError(f"limit must be 1..{MAX_PARALLEL}, not {limit!r}")
        with self._cond:
            self._limit = limit
            self._cond.notify_all()
            self._parked.notify_all()

    # -- the queue ------------------------------------------------------------

    def put(self, job: TransferJob) -> None:
        entry = _entry_of(job)
        with self._cond:
            self._add(entry)
            self._cond.notify_all()

    def put_many(self, jobs) -> None:
        """:meth:`put` of every job in order, under one lock and one wake-up
        (a walk's thousands of jobs: one put each woke the workers that many
        times while the GUI thread queued them)."""
        entries = [_entry_of(job) for job in jobs]
        if not entries:
            return
        with self._cond:
            # _add, inlined: a walk of 100,000 files is queued here at once,
            # on the GUI thread.
            seq, pairs, by_job = self._seq, self._pairs, self._entries
            waiting_writes, waiting_reads = self._waiting_writes, self._waiting_reads
            for entry in entries:
                entry.seq = number = next(seq)
                queue = pairs.get(entry.pair)
                if queue is None:
                    queue = pairs[entry.pair] = deque()
                queue.append(entry)
                by_job[id(entry.job)] = entry
                for table, keys in ((waiting_writes, entry.writes),
                                    (waiting_reads, entry.reads)):
                    for key in keys:
                        numbers = table.get(key)
                        if numbers is None:
                            table[key] = [number]
                        else:
                            numbers.append(number)  # the largest number yet
            self._cond.notify_all()

    def cancelled(self, job: TransferJob) -> None:
        """*job* was cancelled while it may still wait: it leaves its queue
        at once and is handed out next (unclaimed), not after the jobs
        queued before it on its pair - and no longer holds up a job that
        depends on it."""
        with self._cond:
            entry = self._entries.pop(id(job), None)
            if entry is not None:
                queue = self._pairs.get(entry.pair)
                if queue is not None:
                    queue.remove(entry)
                    if not queue:
                        del self._pairs[entry.pair]
                self._unindex(entry)
                self._cancelled.append(entry)
            self._cond.notify_all()

    def rekey(self, jobs) -> None:
        """The backends of the waiting *jobs* changed (a reconnect, see
        TransferManager.rebind_backend): index their paths anew. Their place
        in the queue stays."""
        fresh = [(job, _path_keys(job)) for job in jobs]
        with self._cond:
            for job, (writes, reads) in fresh:
                entry = self._entries.get(id(job))
                if entry is None:
                    continue
                self._unindex(entry)
                entry.writes, entry.reads = writes, reads
                self._index(entry)
            self._cond.notify_all()

    def upcoming(self, limit: int, where: Callable[[TransferJob], bool], *,
                 contiguous: bool = False) -> list[TransferJob]:
        """Up to *limit* waiting jobs for which *where* is true, in queue
        order - not taken, only looked at (a worker reads their small
        sources ahead). Each pair queue is looked into for at most 4 x
        *limit* jobs, so a long queue costs no more than a short one;
        *contiguous*: only the jobs at the head of the queue, up to the first
        one *where* refuses (they may then run before nothing that was
        queued earlier)."""
        found: list[tuple[int, TransferJob]] = []
        with self._cond:
            if contiguous:
                heads = heapq.nsmallest(
                    limit, (entry for queue in self._pairs.values()
                            for entry in itertools.islice(queue, limit)),
                    key=lambda entry: entry.seq)
                for entry in heads:
                    if not where(entry.job):
                        break
                    found.append((entry.seq, entry.job))
                return [job for _seq, job in found]
            for queue in self._pairs.values():
                taken = 0
                for looked, entry in enumerate(queue):
                    if looked >= 4 * limit or taken >= limit:
                        break
                    if not self._paths_free(entry) or self._earlier_conflict(entry):
                        # (an earlier or running job writes its paths: what
                        # is read now may not be what it would copy)
                        continue
                    if where(entry.job):
                        found.append((entry.seq, entry.job))
                        taken += 1
        found.sort(key=lambda pair: pair[0])
        return [job for _seq, job in found[:limit]]

    def take_these(self, jobs: list[TransferJob]) -> list[TransferJob]:
        """Take the waiting *jobs* for the calling worker, in order, as far
        as each is the head of its pair, its paths are free and no earlier
        job conflicts with it (the first that is not stops it). They run in
        the batch of the worker's current job, on its slot: they count
        neither against the global cap nor against their endpoints, but
        hold their paths until :meth:`done`. Returns those taken."""
        taken: list[TransferJob] = []
        with self._cond:
            for job in jobs:
                entry = self._entries.get(id(job))
                if entry is None or job.cancel_event.is_set():
                    break
                queue = self._pairs.get(entry.pair)
                if not queue or queue[0] is not entry:
                    break
                if not self._paths_free(entry) or self._earlier_conflict(entry):
                    break
                self._take_head(entry)
                self._hold(job, _Claim((), entry.writes, entry.reads, slot=False))
                taken.append(job)
        return taken

    def pending(self) -> int:
        with self._cond:
            return sum(len(queue) for queue in self._pairs.values()) + len(self._cancelled)

    def running(self) -> int:
        """Jobs holding a slot (the global cap counts these)."""
        with self._cond:
            return self._running

    def endpoint_load(self) -> dict:
        """endpoint key -> jobs running on it now (a snapshot)."""
        with self._cond:
            return dict(self._endpoints_busy)

    def wake(self) -> None:
        """Let waiting workers look again (a job was cancelled, a worker stops)."""
        with self._cond:
            self._cond.notify_all()
            self._parked.notify_all()

    def take(
        self, index: int, stopped: Callable[[], bool],
        idle: Callable[[], None] | None = None,
    ) -> tuple[TransferJob, bool] | None:
        """Block until worker *index* may run a job; ``(job, claimed)``, or
        None once *stopped()* is true. ``claimed`` is False for a cancelled
        job handed out while its endpoint or path is busy: the worker must
        not touch its backends, only report it cancelled. *idle()*, when
        given, is called once (without the lock) before the worker first
        waits: it lets go of what it holds on the servers (an SFTP channel)."""
        with self._cond:
            while True:
                if stopped():
                    return None
                if idle is not None and (index >= self._limit or not self._startable()):
                    # (about to wait: called once, then looked at again)
                    self._cond.release()
                    try:
                        idle()
                    except Exception:  # noqa: BLE001 - a backend's release must not stop the worker
                        log.debug("Transfer worker: letting go when idle failed", exc_info=True)
                    finally:
                        self._cond.acquire()
                    idle = None
                    continue
                if index >= self._limit:
                    # Above a lowered limit: this worker runs nothing, so a
                    # job it made startable (done(taking_next=True)) goes
                    # to a worker that may run it.
                    if self._startable():
                        self._cond.notify()
                    self._parked.wait()
                    continue
                picked = self._pick()
                if picked is not None:
                    entry, claim = picked
                    self._hold(entry.job, claim or _unclaimed())
                    self._taken_seq[id(entry.job)] = entry.seq
                    if self._startable():
                        # Another job can start: the next idle worker takes
                        # it (one by one - all of them woke for every job's
                        # end and took turns on the GIL for nothing).
                        self._cond.notify()
                    return entry.job, claim is not None
                self._cond.wait()

    def done(self, job: TransferJob, *, taking_next: bool = False) -> None:
        """The worker is through with *job*: free what it held.
        *taking_next*: the caller calls :meth:`take` right after - it looks
        itself, and wakes another worker there when more can start; waking
        one here as well only had it find nothing (2,000 small local files:
        a wake-up and a turn on the GIL per file)."""
        with self._cond:
            self._taken_seq.pop(id(job), None)
            claim = self._claims.pop(id(job), None)
            if claim is not None:
                if claim.slot:
                    self._running = max(0, self._running - 1)
                self._release(claim)
            # One worker looks; if it starts a job and more could start, it
            # wakes the next (take).
            if not taking_next and self._startable():
                self._cond.notify()

    def requeue(self, job: TransferJob) -> None:
        """*job* was taken but could not start (no channel came free): free
        what it held and put it back in its old place - before every job
        queued after it, so none of them overtakes it on a shared path."""
        with self._cond:
            seq = self._taken_seq.pop(id(job), None)
            claim = self._claims.pop(id(job), None)
            if claim is not None:
                if claim.slot:
                    self._running = max(0, self._running - 1)
                self._release(claim)
            entry = _Entry(job)
            if seq is None:
                self._add(entry)
            else:
                entry.seq = seq
                queue = self._pairs.setdefault(entry.pair, deque())
                at = 0
                while at < len(queue) and queue[at].seq < seq:
                    at += 1
                queue.insert(at, entry)
                self._entries[id(job)] = entry
                self._index(entry)
            self._cond.notify_all()

    # -- internals (called with the condition held) ----------------------------

    def _add(self, entry: _Entry) -> None:
        entry.seq = next(self._seq)
        self._pairs.setdefault(entry.pair, deque()).append(entry)
        self._entries[id(entry.job)] = entry
        self._index(entry)

    def _index(self, entry: _Entry) -> None:
        seq = entry.seq
        for table, keys in ((self._waiting_writes, entry.writes),
                            (self._waiting_reads, entry.reads)):
            for key in keys:
                seqs = table.get(key)
                if seqs is None:
                    table[key] = [seq]
                elif seqs[-1] < seq:
                    seqs.append(seq)
                else:  # a job indexed again (rekey)
                    bisect.insort(seqs, seq)

    def _unindex(self, entry: _Entry) -> None:
        for table, keys in ((self._waiting_writes, entry.writes),
                            (self._waiting_reads, entry.reads)):
            for key in keys:
                seqs = table.get(key)
                if not seqs:
                    continue
                at = bisect.bisect_left(seqs, entry.seq)
                if at < len(seqs) and seqs[at] == entry.seq:
                    del seqs[at]
                if not seqs:
                    del table[key]

    def _take_head(self, entry: _Entry) -> None:
        queue = self._pairs[entry.pair]
        queue.popleft()
        if not queue:
            del self._pairs[entry.pair]
        self._entries.pop(id(entry.job), None)
        self._unindex(entry)

    def _pick(self) -> tuple[_Entry, _Claim | None] | None:
        if self._cancelled:
            return self._cancelled.popleft(), None
        room = self._running < self._limit
        for entry in sorted((queue[0] for queue in self._pairs.values()),
                            key=lambda entry: entry.seq):
            if entry.job.cancel_event.is_set():
                # Waiting for an endpoint or a path: cancelled now, it needs
                # neither - it is reported without touching a backend.
                self._take_head(entry)
                return entry, None
            if not room:
                continue
            claim = self._claim(entry)
            if claim is not None:
                self._take_head(entry)
                return entry, claim
        return None

    def _startable(self) -> bool:
        """A waiting job could be handed out now (what _pick would find,
        without taking it)."""
        if self._cancelled:
            return True
        room = self._running < self._limit
        for queue in self._pairs.values():
            entry = queue[0]
            if entry.job.cancel_event.is_set() or (room and self._claim(entry) is not None):
                return True
        return False

    def _claim(self, entry: _Entry) -> _Claim | None:
        """What *entry*'s job would hold, or None while it has to wait."""
        job = entry.job
        endpoints: dict[object, object] = {}
        for backend in (job.source_backend, job.dest_backend):
            key = endpoint_key(backend)
            if key is not None and key not in endpoints:
                endpoints[key] = backend
        for key, backend in endpoints.items():
            # Asked again every time: an instance answer (FTP after a
            # refused login) can change in the middle of a run.
            if self._endpoints_busy.get(key, 0) >= endpoint_limit(backend):
                return None
        held = tuple(endpoints)
        if _in_process(job.source_backend) and _in_process(job.dest_backend):
            # Nothing to wait for on a network: see IN_PROCESS_COPY.
            if self._endpoints_busy.get(IN_PROCESS_COPY, 0) >= 1:
                return None
            held += (IN_PROCESS_COPY,)
        if not self._paths_free(entry) or self._earlier_conflict(entry):
            return None
        return _Claim(held, entry.writes, entry.reads)

    def _paths_free(self, entry: _Entry) -> bool:
        for key in entry.writes:
            if key in self._writes or key in self._reads:
                return False
        return all(key not in self._writes for key in entry.reads)

    def _earlier_conflict(self, entry: _Entry) -> bool:
        """A job queued before *entry* and still waiting uses one of its
        paths in a way that conflicts: it must go first."""
        seq = entry.seq
        for key in entry.writes:
            for table in (self._waiting_writes, self._waiting_reads):
                seqs = table.get(key)
                if seqs and seqs[0] < seq:
                    return True
        for key in entry.reads:
            seqs = self._waiting_writes.get(key)
            if seqs and seqs[0] < seq:
                return True
        return False

    def _hold(self, job: TransferJob, claim: _Claim) -> None:
        if claim.slot:
            self._running += 1
        self._claims[id(job)] = claim
        for key in claim.endpoints:
            self._endpoints_busy[key] = self._endpoints_busy.get(key, 0) + 1
        for key in claim.writes:
            self._writes[key] = self._writes.get(key, 0) + 1
        for key in claim.reads:
            self._reads[key] = self._reads.get(key, 0) + 1

    def _release(self, claim: _Claim) -> None:
        for table, keys in (
            (self._endpoints_busy, claim.endpoints),
            (self._writes, claim.writes),
            (self._reads, claim.reads),
        ):
            for key in keys:
                count = table.get(key, 0) - 1
                if count > 0:
                    table[key] = count
                else:
                    table.pop(key, None)


__all__ = [
    "CONCURRENCY_ATTRIBUTE",
    "DEFAULT_PARALLEL",
    "JobScheduler",
    "MAX_PARALLEL",
    "PARALLEL_SETTING",
    "SAFE_ATTRIBUTE",
    "endpoint_key",
    "endpoint_limit",
    "parallel_safe",
    "parallel_transfers",
    "prepare",
    "set_parallel_transfers",
    "valid_parallel",
]
