"""Messages: the outbox - every send the user committed to, kept until its
end is known, across reconnects and restarts of axross.

One send is one identity for its whole life: its ``client_ref``, made when
the user presses Send, before anything goes to the phone. Every retry of it
- after a lost answer, a reconnect, a restart of axross - goes under that
ref, so the companion (which refuses a ref twice) never sends it twice;
only an explicit "send as a new message" makes a new ref. A send whose end
is unclear stays "may have been sent" until the phone answers for that ref.

**On disk.** A phone's outbox is a folder (mode 0700) in axross's settings
folder (``messages-outbox/<key>/``) with **one file per send**
(``<client_ref>.json``, mode 0600). It holds what a send needs to be shown
and asked about again: the recipients, the text, the SIM, the time, the
companion's store of sends it went to, the phone it is for, and each
recipient's state. The text is there because a send that may not have gone
must not be lost. A send's file goes as soon as every recipient's end is
known (sent, delivered, failed, not sent) or the user forgets it; **a send
whose end is not known is never dropped by itself** - not by a clock, not by
a count (N3-M5): the window shows it until the phone tells or the user
forgets it. Nothing of it is ever logged.

**Two processes.** Every write takes ``.lock`` (flock) and touches only that
send's file; when it is there already, the newer state wins (``updated``).
So two axross processes never overwrite each other's sends (N3-M5). The lock
is waited for at most :data:`LOCK_WAIT_S` (:class:`OutboxBusy` then: another
axross holds it - stopped, hung); reading the folder takes no lock at all
(every file is replaced whole), only its clean-up does (N4-M2).

**What cannot be read** - a torn file, garbage - is moved aside as
``<name>.corrupt`` and named in :attr:`Outbox.problems` (the window says
so); it is never read as empty and replaced. Half-written ``.part`` files
of a crash are removed when the outbox is opened (N3-L1).

**Which folder:** :attr:`Transport.outbox_key` - the companion's store id
(the phone's: made there, kept across its runs), or the Bluetooth address.
A send also names the window's phone (:attr:`Sent.phone`): a send left
under another key of that phone (the companion updated, its data cleared)
is taken over by :meth:`Outbox.adopt` instead of staying there for ever.

**Writing** is never the GUI thread's (N4-M2): every write goes to the
outbox's own writer thread, in order. :meth:`Outbox.write_async` writes one
send and gives a :class:`concurrent.futures.Future` (the window's send waits
for it on its worker before the send goes - a send not on disk does not go,
N3-M2); :meth:`Outbox.save_soon` writes the changed sends at most every
:data:`SAVE_GAP_S`; :meth:`Outbox.close` writes what changed now. The writer
is no daemon: what changed is on disk before axross ends (N4-M1).
:meth:`Outbox.write` and :meth:`Outbox.flush` are the blocking forms (the
writer's, a worker's, a test's).
"""

from __future__ import annotations

import collections
import contextlib
import hashlib
import json
import logging
import os
import re
import threading
import time
from concurrent.futures import Future
from dataclasses import asdict, dataclass, field
from pathlib import Path

from core import messages_model as M
from core import open_limits as OL

log = logging.getLogger("core.messages_outbox")

#: Kept for the docs and the window: a send older than this (relative to the
#: newest one, never to the wall clock) can no longer be asked about.
KEEP_DAYS = 7
#: More open sends than this and the window says so (none is dropped).
MANY = 2000
#: A send's file is not read beyond this.
MAX_FILE = 1024 * 1024
#: ``.part`` files older than this are a crash's leftovers.
PART_AGE_S = 60.0
#: Changed sends are written at most this often (save_soon).
SAVE_GAP_S = 0.5
#: The folder's lock is waited for at most this long (OutboxBusy then).
LOCK_WAIT_S = 5.0
#: Once the lock was found held, it is waited for this long until had again.
LOCK_RECHECK_S = 0.2
#: A worker reading the outbox lets go of the GIL after this many files.
YIELD_EVERY = 8
#: A failed background write is tried this often before the next change.
FLUSH_TRIES = 3
#: The writer thread ends after this long with nothing to do.
WRITER_IDLE_S = 2.0
FORMAT = "axross-messages-send"

#: A recipient's states. ``pending``: handed to the phone, its report not in;
#: ``unknown``: may have been sent (asked about); ``unsent``: did not go.
STATES = ("pending", "sent", "delivered", "failed", "unknown", "unsent")
FINAL = frozenset({"sent", "delivered", "failed", "unsent"})
_REF = re.compile(r"[A-Za-z0-9_-]{1,64}")


class OutboxBusy(OSError):
    """Another axross holds the phone's outbox (its lock) past LOCK_WAIT_S."""


def folder() -> Path:
    return Path(OL.SETTINGS_PATH).parent / "messages-outbox"


def _key_dir(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


@dataclass
class Sent:
    """One send the user committed to (see the module)."""

    ref: str
    numbers: tuple[str, ...]
    text: str
    sim: int | None = None
    created_ms: int = 0
    #: the conversation it was sent in ("" for a new message)
    thread_id: str = ""
    #: the transport kind it went by (adb, bluetooth): only that one is asked
    via: str = ""
    #: the companion's store of sends at the send ("" when unknown)
    store: str = ""
    #: per recipient, in the order of *numbers*: one of STATES
    states: list = field(default_factory=list)
    reasons: list = field(default_factory=list)
    #: how often the phone said in a row that it never got it
    not_found: int = 0
    #: the phone can no longer tell (its store changed, an older companion, Bluetooth)
    forgotten: bool = False
    #: the companion's next send id when it went (revision 2; 0 unknown)
    floor: int = 0
    #: the window's phone (PhoneTarget.key): a send under an old key is adopted
    phone: str = ""
    #: when it was last changed (ns since the epoch): the newer state wins
    updated: int = 0
    #: kept on disk though it ended: a recipient is "not sent" and the user
    #: has not dealt with it yet (Send Again, Forget) - shown until then (N4-M3)
    keep: bool = False
    #: the phone's own device id (a hash; PhoneTarget.device): only a send
    #: of this very phone is adopted under another key (N4-L2)
    device: str = ""
    #: per recipient: the user dealt with its "not sent" (sent it again as a
    #: new message, forgot it) - its bubble is not shown again
    dealt: list = field(default_factory=list)

    def __post_init__(self) -> None:
        self.numbers = tuple(self.numbers)
        n = max(1, len(self.numbers))
        if len(self.states) != n:
            self.states = (list(self.states) + ["unknown"] * n)[:n]
        if len(self.reasons) != n:
            self.reasons = (list(self.reasons) + [""] * n)[:n]
        if len(self.dealt) != n:
            self.dealt = (list(self.dealt) + [False] * n)[:n]

    @property
    def not_sent(self) -> int:
        """How many recipients are "not sent" and not dealt with (N4-M3)."""
        return sum(1 for s, d in zip(self.states, self.dealt) if s == "unsent" and not d)

    @property
    def ended(self) -> bool:
        return all(s in FINAL for s in self.states)

    @property
    def open(self) -> bool:
        return not self.ended

    def to_json(self) -> dict:
        out = asdict(self)
        out["numbers"] = list(self.numbers)
        out["format"] = FORMAT
        return out

    @classmethod
    def from_json(cls, raw) -> "Sent | None":
        if not isinstance(raw, dict):
            return None
        try:
            ref, text = raw["ref"], raw["text"]
            numbers = raw["numbers"]
            if not (isinstance(ref, str) and _REF.fullmatch(ref) and isinstance(text, str)
                    and isinstance(numbers, list) and numbers
                    and all(isinstance(n, str) for n in numbers)):
                return None
            sim = raw.get("sim")

            def number(name):
                value = raw.get(name)
                return value if type(value) is int else 0

            states = [s if s in STATES else "unknown" for s in raw.get("states") or []]
            return cls(ref, tuple(M.clean(n, M.NUMBER_CAP) for n in numbers[:50]), text[:20000],
                       sim if type(sim) is int else None, number("created_ms"),
                       str(raw.get("thread_id") or "")[:200], str(raw.get("via") or "")[:20],
                       str(raw.get("store") or "")[:64], states,
                       [str(r or "")[:200] for r in raw.get("reasons") or []],
                       number("not_found"), raw.get("forgotten") is True, number("floor"),
                       str(raw.get("phone") or "")[:300], number("updated"),
                       raw.get("keep") is True, str(raw.get("device") or "")[:64],
                       [d is True for d in raw.get("dealt") or []
                        ] if isinstance(raw.get("dealt"), list) else [])
        except (KeyError, TypeError):
            return None


@contextlib.contextmanager
def _folder_lock(path: Path, wait: float, *, make: bool = True):
    import fcntl

    if make:
        root = folder() if path.parent == folder() else path.parent
        os.makedirs(root, mode=0o700, exist_ok=True)
        os.makedirs(path, mode=0o700, exist_ok=True)
    fd = os.open(path / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + max(0.0, wait)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise OutboxBusy(
                        "another axross is using this phone's outbox (its lock is held)") from None
                time.sleep(0.02)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


class Outbox:
    """The open sends of one phone (*key*: Transport.outbox_key). Made
    cheaply (nothing read); :meth:`load` reads the folder - on a worker."""

    def __init__(self, key: str, *, path: Path | None = None) -> None:
        self.key = key
        self.dir = Path(path) if path is not None else folder() / _key_dir(key)
        self._lock = threading.Lock()
        self._entries: dict[str, Sent] = {}
        self._dirty: set[str] = set()
        #: names of files that could not be read (moved aside as .corrupt)
        self.problems: list[str] = []
        # the writer thread: its jobs, in order, and when the dirty are due
        self._cv = threading.Condition()
        self._tasks: collections.deque = collections.deque()
        self._flush_at: float | None = None
        self._writer: threading.Thread | None = None
        self._fails = 0
        self._ending = False
        #: the folder's lock was last found held by another axross
        self._busy = False
        #: ref -> the descriptor of its lease (a send this process will send)
        self._leases: dict[str, int] = {}

    # -- the folder ----------------------------------------------------------

    @contextlib.contextmanager
    def _locked(self, wait: float | None = None):
        """The folder's lock - also against another axross process; waited
        for at most *wait* (LOCK_WAIT_S), then OutboxBusy (N4-M2). Once it was
        found held, the next waits are short (LOCK_RECHECK_S) until it is had
        again: one stalled holder costs a batch of writes one wait, not one
        each (N5-L4)."""
        if wait is None:
            wait = LOCK_RECHECK_S if self._busy else LOCK_WAIT_S
        with contextlib.ExitStack() as stack:
            try:
                stack.enter_context(_folder_lock(self.dir, wait))
            except OutboxBusy:
                self._busy = True
                raise
            self._busy = False
            yield

    def _path(self, ref: str) -> Path:
        return self.dir / f"{ref}.json"

    def _tomb(self, ref: str) -> Path:
        """An ended send's mark (its stamp only, no text, number or name):
        an older state of it from another process never comes back."""
        return self.dir / f"{ref}.ended"

    def _ended_at(self, ref: str) -> int:
        try:
            return int(self._tomb(ref).read_text(encoding="ascii").strip() or 0)
        except (OSError, ValueError):
            return 0

    @staticmethod
    def _parse(path: Path) -> tuple[Sent | None, bool]:
        """(the send of *path*, whether the file is unreadable) - nothing moved."""
        try:
            if path.stat().st_size > MAX_FILE:
                raise ValueError("too large")
            sent = Sent.from_json(json.loads(path.read_text(encoding="utf-8")))
            if sent is None or f"{sent.ref}.json" != path.name:
                raise ValueError("no send")
            return sent, False
        except FileNotFoundError:
            return None, False
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            return None, True

    def _read_file(self, path: Path) -> Sent | None:
        """A send's file - or None, the file kept aside as .corrupt (under
        the folder's lock: a file another process just replaced is not)."""
        sent, bad = self._parse(path)
        if not bad:
            return sent
        log.warning("Messages: an outbox file could not be read; kept aside")
        try:
            os.replace(path, path.with_name(path.name + ".corrupt"))
        except OSError:
            pass
        if path.name not in self.problems:
            self.problems.append(path.name)
        return None

    def _sweep(self) -> None:
        now = time.time()
        for path in self.dir.glob(".axross-messages-*.part"):
            try:
                if now - path.stat().st_mtime > PART_AGE_S:
                    path.unlink()
            except OSError:
                pass
        for path in self.dir.glob("*.lease"):   # (a killed process's: no flock on it)
            if path.stem not in self._leases:
                self._drop_stale_lease(path)
        for path in self.dir.glob("*.ended"):
            try:   # (marks hold no data; a week is long enough to outlive any copy)
                if abs(now - path.stat().st_mtime) > KEEP_DAYS * 86_400:
                    path.unlink()
            except OSError:
                pass

    def _migrate(self) -> None:
        """A whole-outbox file of a build before this one: its sends taken."""
        old = self.dir.with_suffix(".json")
        if not old.is_file():
            return
        try:
            raw = json.loads(old.read_text(encoding="utf-8"))
            for item in raw.get("sends") or [] if isinstance(raw, dict) else []:
                sent = Sent.from_json(item)
                if sent is not None and (sent.open or sent.keep) and \
                        not self._path(sent.ref).exists():
                    self._write_file(sent)
            old.unlink()
        except (OSError, ValueError, AttributeError, RecursionError) as exc:
            log.warning("Messages: an old outbox file could not be read (%s); kept aside",
                        type(exc).__name__)
            with contextlib.suppress(OSError):
                os.replace(old, old.with_name(old.name + ".corrupt"))
            self.problems.append(old.name)

    # -- reading -------------------------------------------------------------

    def load(self) -> None:
        """Every send of the folder (blocking: a worker's call). Read without
        the lock - every file is replaced whole; only the clean-up (ended
        sends, torn files, a crash's leftovers, an old outbox file) takes it,
        and looks at each file again there (N4-M2). A busy lock skips the
        clean-up, never the sends."""
        entries: dict[str, Sent] = {}
        later: list[Path] = []
        try:
            if self.dir.with_suffix(".json").is_file():
                with self._locked():
                    self._migrate()
            paths = sorted(self.dir.glob("*.json")) if self.dir.is_dir() else []
            # (kept aside before and not dismissed: said again - N4-L4)
            for path in sorted(self.dir.glob("*.json.corrupt")) if self.dir.is_dir() else []:
                name = path.name[:-len(".corrupt")]
                if name not in self.problems:
                    self.problems.append(name)
        except OSError as exc:
            log.warning("Messages: the outbox could not be read (%s)", type(exc).__name__)
            paths = []
        for n, path in enumerate(paths):
            if n % YIELD_EVERY == YIELD_EVERY - 1:
                time.sleep(0)   # (the GIL let go: the GUI thread never waits a switch interval)
            sent, bad = self._parse(path)
            if bad or (sent is not None and (
                    (sent.ended and not sent.keep) or self._ended_at(sent.ref) > sent.updated)):
                later.append(path)
            elif sent is not None:
                entries[sent.ref] = sent
        if paths or later:
            try:
                with self._locked():
                    self._sweep()
                    for path in later:
                        sent = self._read_file(path)
                        if sent is None:
                            continue
                        if (sent.ended and not sent.keep) or \
                                self._ended_at(sent.ref) > sent.updated:
                            with contextlib.suppress(OSError):
                                path.unlink()
                            continue
                        entries[sent.ref] = sent   # (another process made it whole meanwhile)
            except OSError as exc:
                log.warning("Messages: the outbox could not be tidied (%s)", type(exc).__name__)
        with self._lock:
            for ref, sent in entries.items():
                mine = self._entries.get(ref)
                if mine is None or sent.updated > mine.updated:
                    self._entries[ref] = sent

    def adopt(self, phone: str, device: str = "") -> int:
        """Sends of *phone* - this very phone: the same *device* id (N4-L2;
        none when it is unknown) -
        left under another key of it (an older companion, its data cleared)
        moved here. Another folder is never loaded: of its files only the
        phone and device are read, nothing there is moved aside, and a file
        moves under that folder's lock; a folder is removed only under its
        lock, and only when it holds nothing but its lock and ended marks
        (N4-L1). How many moved (blocking)."""
        moved = 0
        root = folder()
        if not phone or not device or self.dir.parent != root or not root.is_dir():
            return 0   # (a phone that does not tell its device id adopts nothing: N4-L2)
        for other in root.iterdir():
            if other == self.dir or not other.is_dir():
                continue

            def ours(path):
                sent, _bad = self._parse(path)
                return sent if sent is not None and sent.phone == phone and \
                    sent.device == device else None

            try:
                found = [p for p in other.glob("*.json") if ours(p) is not None]
                if found:
                    with _folder_lock(other, LOCK_WAIT_S, make=False):
                        for path in found:
                            sent = ours(path)   # (looked at again under the lock)
                            if sent is None or (sent.ended and not sent.keep):
                                continue
                            self.put(sent, touch=False)
                            self.write(sent.ref)       # (here first: a crash loses nothing)
                            with M.private_file(str(other / f"{sent.ref}.ended")) as handle:
                                handle.write(str(time.time_ns()))
                            path.unlink(missing_ok=True)
                            moved += 1
                with _folder_lock(other, 0.2, make=False):
                    names = [p.name for p in other.iterdir()]
                    if all(n == ".lock" or n.endswith(".ended") for n in names):
                        for name in names:
                            (other / name).unlink(missing_ok=True)
                        other.rmdir()
            except OSError as exc:
                log.info("Messages: another outbox folder was left as it is (%s)",
                         type(exc).__name__)
        return moved

    def entries(self) -> list[Sent]:
        with self._lock:
            return sorted(self._entries.values(), key=lambda s: s.created_ms)

    def get(self, ref: str) -> Sent | None:
        with self._lock:
            return self._entries.get(ref)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def stale(self, sent: Sent) -> bool:
        """Older than KEEP_DAYS before the newest send - by the sends' own
        times, never by the wall clock: the phone can no longer tell."""
        with self._lock:
            newest = max((s.created_ms for s in self._entries.values()), default=0)
        return newest - sent.created_ms > KEEP_DAYS * 86_400_000

    # -- changing ------------------------------------------------------------

    def put(self, sent: Sent, *, touch: bool = True) -> None:
        """*sent* added or changed (not written: write, save_soon)."""
        if touch:
            sent.updated = max(time.time_ns(), sent.updated + 1)
        with self._lock:
            self._entries[sent.ref] = sent
            self._dirty.add(sent.ref)

    def dismiss_problems(self) -> Future:
        """The user saw the files that could not be read: they stay, as
        ``.corrupt.seen``, and are not said again (on the writer thread)."""
        names, self.problems = list(self.problems), []

        def seen():
            for name in names:
                with contextlib.suppress(OSError):
                    os.replace(self.dir / f"{name}.corrupt", self.dir / f"{name}.corrupt.seen")

        return self._submit(seen)

    def unput(self, ref: str) -> None:
        """*ref* taken back before it was ever written (memory only)."""
        with self._lock:
            self._entries.pop(ref, None)
            self._dirty.discard(ref)

    def forget(self, ref: str) -> Future:
        """The send *ref* leaves the outbox - on the writer thread."""
        with self._lock:
            self._entries.pop(ref, None)
            self._dirty.discard(ref)

        def gone():
            try:
                with self._locked():
                    with M.private_file(str(self._tomb(ref))) as handle:
                        handle.write(str(time.time_ns()))
                    self._path(ref).unlink(missing_ok=True)
            finally:
                # (after a note that leased it - this runs after it, on the
                # writer thread: a forgotten send keeps no lease - N6-L1)
                self.release(ref)

        return self._submit(gone)

    drop = forget

    def _write_file(self, sent: Sent) -> None:
        with M.private_file(str(self._path(sent.ref))) as handle:
            json.dump(sent.to_json(), handle, ensure_ascii=False, separators=(",", ":"))

    def write(self, ref: str) -> None:
        """The send *ref* written now (blocking - one small file): ended, its
        file goes; else the newer of it and what is on disk stays. OSError
        (OutboxBusy) when it cannot be written - it stays to be written."""
        with self._lock:
            sent = self._entries.get(ref)
            self._dirty.discard(ref)
        if sent is None:
            return
        try:
            with self._locked():
                self._write_locked(ref, sent)
        except OSError:
            with self._lock:
                if self._entries.get(ref) is sent:
                    self._dirty.add(ref)
            raise

    def _write_locked(self, ref: str, sent: Sent) -> None:
        path = self._path(ref)
        there = self._read_file(path) if path.exists() else None
        if self._ended_at(ref) > sent.updated:
            # (another process saw it end later than this state)
            with self._lock:
                if self._entries.get(ref) is sent:
                    del self._entries[ref]
            path.unlink(missing_ok=True)
            return
        if there is not None and there.updated > sent.updated:
            # (another process changed it later: its state stands)
            with self._lock:
                if self._entries.get(ref) is sent:
                    self._entries[ref] = there
            return
        if sent.ended and not sent.keep:
            with M.private_file(str(self._tomb(ref))) as handle:
                handle.write(str(sent.updated))
            path.unlink(missing_ok=True)
            with self._lock:
                if self._entries.get(ref) is sent:
                    del self._entries[ref]
            return
        self._write_file(sent)

    def flush(self) -> None:
        """Every changed send written now (blocking); OSError when one cannot be."""
        with self._lock:
            dirty = sorted(self._dirty)
        failed = None
        for ref in dirty:
            try:
                self.write(ref)
            except OutboxBusy:
                raise   # (the rest stays to be written: one wait a batch - N5-L4)
            except OSError as exc:
                failed = exc
        if failed is not None:
            raise failed

    # -- the writer thread ---------------------------------------------------

    # -- leases: a send this process will send (N5-L5) ------------------------

    def _lease_path(self, ref: str) -> Path:
        return self.dir / f"{ref}.lease"

    def lease(self, ref: str) -> None:
        """*ref* is this process's to send: a flock on ``<ref>.lease`` until
        :meth:`release` (or the process ends - a kill drops it). Another
        process never takes the phone's "never got it" for such a send."""
        import fcntl

        if ref in self._leases:
            return
        path = self._lease_path(ref)
        for _ in range(8):
            fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)   # (a sweep holds it a moment while it removes it)
                time.sleep(0.01)
                continue
            except OSError:
                os.close(fd)
                return
            # (locked first, then looked at: a sweep may have unlinked the
            # file between the open and the lock - then the lock is on a
            # file nobody can see, and it is taken again - N6-L4)
            try:
                same = os.fstat(fd).st_ino == os.stat(path).st_ino
            except OSError:
                same = False
            if same:
                self._leases[ref] = fd
                return
            os.close(fd)

    def release(self, ref: str) -> None:
        """The lease of *ref* let go (its work ended; any thread)."""
        fd = self._leases.pop(ref, None)
        if fd is None:
            return
        with contextlib.suppress(OSError):
            self._lease_path(ref).unlink()
        os.close(fd)

    def release_soon(self, ref: str) -> Future:
        """The lease of *ref* let go on the writer thread - after its note."""
        return self._submit(lambda: self.release(ref))

    @staticmethod
    def _drop_stale_lease(path: Path) -> None:
        """A lease file nobody holds removed - unlinked while this holds its
        flock, so a taker that locks it after sees it gone (N6-L4)."""
        import fcntl

        try:
            fd = os.open(path, os.O_RDWR)
        except OSError:
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return
        try:
            if os.fstat(fd).st_ino == os.stat(path).st_ino:
                path.unlink()
        except OSError:
            pass
        finally:
            os.close(fd)

    def leased_elsewhere(self, ref: str) -> bool:
        """Whether another live process holds *ref*'s lease (it will send it)."""
        import fcntl

        if ref in self._leases:
            return False
        try:
            fd = os.open(self._lease_path(ref), os.O_RDWR)
        except OSError:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        except OSError:
            return False
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False
        finally:
            os.close(fd)

    def note(self, ref: str) -> Future:
        """The send *ref* written and leased on the writer thread: the Future
        ends when it stands (OSError - OutboxBusy - when it cannot be)."""
        def noted():
            self.write(ref)
            self.lease(ref)

        return self._submit(noted)

    def write_async(self, ref: str) -> Future:
        """The send *ref* written on the writer thread; the Future ends when
        it is on disk (OSError - OutboxBusy - when it cannot be)."""
        return self._submit(lambda: self.write(ref))

    def save_soon(self) -> None:
        """The changed sends written on the writer thread, at most every
        SAVE_GAP_S - never on the caller's."""
        with self._cv:
            if self._flush_at is None:
                self._flush_at = time.monotonic() + SAVE_GAP_S
            self._wake()

    def close(self) -> Future:
        """What changed written now, on the writer thread - which is no
        daemon: it is on disk before axross ends (N4-M1); then the writer
        ends at once (axross is not kept waiting for its idle time)."""
        with self._cv:
            self._ending = True
            self._flush_at = None    # (this flush writes what was due)
        return self._submit(self.flush)

    def _submit(self, fn) -> Future:
        future: Future = Future()
        with self._cv:
            self._tasks.append((fn, future))
            self._wake()
        return future

    def _wake(self) -> None:   # (under self._cv)
        if self._writer is None:
            self._writer = threading.Thread(target=self._writer_loop, name="messages-outbox",
                                            daemon=False)
            self._writer.start()
        self._cv.notify()

    def _writer_loop(self) -> None:
        idle_since = time.monotonic()
        while True:
            with self._cv:
                while True:
                    now = time.monotonic()
                    if self._tasks:
                        fn, future = self._tasks.popleft()
                        break
                    if self._flush_at is not None and now >= self._flush_at:
                        self._flush_at = None
                        fn, future = self._flush_logged, None
                        break
                    if self._flush_at is None and (self._ending or
                                                   now - idle_since >= WRITER_IDLE_S):
                        self._writer = None
                        return
                    wait = (self._flush_at - now if self._flush_at is not None
                            else WRITER_IDLE_S - (now - idle_since))
                    self._cv.wait(max(0.01, wait))
            try:
                result = fn()
            except BaseException as exc:  # noqa: BLE001 - handed to its Future
                if future is not None:
                    future.set_exception(exc)
                else:
                    log.warning("Messages: an outbox write failed (%s)", type(exc).__name__)
            else:
                if future is not None:
                    future.set_result(result)
            idle_since = time.monotonic()

    def _flush_logged(self) -> None:
        try:
            self.flush()
            self._fails = 0
        except OSError as exc:
            self._fails += 1
            log.warning("Messages: the outbox could not be written (%s)", type(exc).__name__)
            with self._cv:   # (a few more tries, each bounded; then at the next change)
                if self._flush_at is None and self._fails < FLUSH_TRIES and not self._ending:
                    self._flush_at = time.monotonic() + 4 * SAVE_GAP_S


__all__ = ["FINAL", "KEEP_DAYS", "LOCK_WAIT_S", "MANY", "Outbox", "OutboxBusy", "STATES", "Sent",
           "folder"]
