"""The undo journal: what axross changed on a host or in a VM, written down BEFORE it is changed.

A file of its own under the state folder (``$XDG_STATE_HOME/axross/vm-access/journal.json``, the
folder 0700, the file 0600, replaced atomically and flushed to disk). Each change - a port
forward, a shared folder, a service started in the guest, a private staging folder - is an
entry with what is needed to take it back. Disconnect takes the session's entries back one by
one and forgets them; if axross crashed, the next start finds the entries of a process that is
no longer there (:func:`stale`) and takes them back (core.vm.access.recover).

No secret is ever written here: an entry names the VM and the thing changed, never a
password.
"""

from __future__ import annotations

import contextlib
import ctypes
import json
import logging
import os
import tempfile
import threading
import time
import uuid
from pathlib import Path

from core.i18n import tr

log = logging.getLogger(__name__)

MAX_ENTRIES = 500
MAX_BYTES = 1 << 20
#: A leftover entry that could not be undone this many starts in a row is dropped, with a notice.
MAX_ATTEMPTS = 5
#: This run of axross: recover() runs before every opening, an entry is tried once per run.
RUN_ID = uuid.uuid4().hex

try:  # POSIX only
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None
try:  # Windows only
    import msvcrt
except ImportError:
    msvcrt = None

_IS_WINDOWS = os.name == "nt"


def journal_path() -> Path:
    from core.xdg_dirs import base_dir

    return base_dir("XDG_STATE_HOME") / "axross" / "vm-access" / "journal.json"


def _kernel32():
    return ctypes.WinDLL("kernel32", use_last_error=True)


def _windows_process(pid: int) -> tuple[bool, str]:
    """(whether *pid* runs, its creation time). "Unknown" counts as running: nothing of a live
    axross is ever taken back."""
    kernel = _kernel32()
    with contextlib.suppress(AttributeError, TypeError):    # (a HANDLE is as wide as a pointer)
        kernel.OpenProcess.restype = ctypes.c_void_p
        for function in (kernel.GetExitCodeProcess, kernel.GetProcessTimes, kernel.CloseHandle):
            function.argtypes = None
    handle = kernel.OpenProcess(0x1000, False, pid)         # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        error = getattr(ctypes, "get_last_error", kernel.GetLastError)() or kernel.GetLastError()
        return error != 87, ""                              # ERROR_INVALID_PARAMETER: no such process
    handle = ctypes.c_void_p(handle)
    try:
        code = ctypes.c_ulong()
        if kernel.GetExitCodeProcess(handle, ctypes.byref(code)) and code.value != 259:   # STILL_ACTIVE
            return False, ""
        created, other = ctypes.c_ulonglong(), ctypes.c_ulonglong()
        if not kernel.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(other),
                                      ctypes.byref(other), ctypes.byref(other)):
            return True, ""
        return True, str(created.value)
    finally:
        kernel.CloseHandle(handle)


def _process_token(pid: int) -> str:
    """Something that tells a process from a later one with the same pid (its start time)."""
    if _IS_WINDOWS:
        return _windows_process(pid)[1]
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            data = handle.read().decode("utf-8", "replace")
        return data.rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return ""


def process_alive(pid: int, token: str = "") -> bool:
    if pid <= 0:
        return False
    if _IS_WINDOWS:
        alive, now = _windows_process(pid)
        if not alive:
            return False
    else:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            pass
        except OSError:
            pass
        now = _process_token(pid)
    return not (token and now and token != now)


class Journal:
    """The journal file. Safe to share between threads, and between axross processes."""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path is not None else journal_path()
        self._lock = threading.RLock()
        self._pid = os.getpid()
        self._token = _process_token(self._pid)

    # -- file ----------------------------------------------------------------------------
    @contextlib.contextmanager
    def _locked(self):
        with self._lock:
            folder = self.path.parent
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(folder, 0o700)
            lockfile = None
            if fcntl is not None or msvcrt is not None:
                lockfile = os.open(self.path.with_suffix(".lock"), os.O_RDWR | os.O_CREAT, 0o600)
                if fcntl is not None:
                    fcntl.flock(lockfile, fcntl.LOCK_EX)
                else:       # (gives up after about ten seconds with an OSError: nothing is changed then)
                    msvcrt.locking(lockfile, msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                if lockfile is not None:
                    with contextlib.suppress(OSError):
                        if fcntl is not None:
                            fcntl.flock(lockfile, fcntl.LOCK_UN)
                        else:
                            msvcrt.locking(lockfile, msvcrt.LK_UNLCK, 1)
                    os.close(lockfile)

    def _read(self) -> list[dict]:
        try:
            if self.path.stat().st_size > MAX_BYTES:
                log.warning("VM access journal is larger than %d bytes: ignored", MAX_BYTES)
                return []
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            return []
        entries = data.get("entries") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            return []
        kept = [e for e in entries if isinstance(e, dict) and e.get("id") and e.get("kind")]
        for entry in kept:
            if not isinstance(entry.get("args"), dict):
                entry["args"] = {}
        return kept

    def _write(self, entries: list[dict]) -> None:
        payload = json.dumps({"version": 1, "entries": entries}, indent=1).encode("utf-8")
        fd, tmp = tempfile.mkstemp(prefix=".journal-", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600) if hasattr(os, "fchmod") else None
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        with contextlib.suppress(OSError):
            os.chmod(self.path, 0o600)
        self._sync_folder()

    def _sync_folder(self) -> None:
        if os.name != "posix":
            return
        with contextlib.suppress(OSError):
            fd = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    # -- API -----------------------------------------------------------------------------
    def record(self, kind: str, *, session: str, host: dict, vm: str, args: dict | None = None,
               label: str = "") -> str:
        """Write down a change that is about to be made; returns the entry id. Raises OSError when it
        cannot be written - the change must then not be made."""
        entry = {"id": uuid.uuid4().hex, "kind": kind, "session": session, "host": dict(host), "vm": vm,
                 "args": dict(args or {}), "label": label[:200], "pid": self._pid, "token": self._token,
                 "time": time.time(), "attempts": 0}
        with self._locked():
            entries = self._read()
            if len(entries) >= MAX_ENTRIES:
                raise OSError(tr("the list of VM changes is full: restart axross to clean it up"))
            entries.append(entry)
            self._write(entries)
        return entry["id"]

    def forget(self, entry_id: str) -> None:
        with self._locked():
            entries = [e for e in self._read() if e["id"] != entry_id]
            self._write(entries)

    def update(self, entry_id: str, **args) -> None:
        """Merge *args* into the arguments of an entry (what a change turned out to be)."""
        with self._locked():
            entries = self._read()
            for entry in entries:
                if entry["id"] == entry_id:
                    entry["args"].update(args)
            self._write(entries)

    def bump(self, entry_id: str) -> int:
        """Count one failed attempt to undo *entry_id*; returns the count."""
        with self._locked():
            entries = self._read()
            count = 0
            for entry in entries:
                if entry["id"] == entry_id:
                    entry["attempts"] = int(entry.get("attempts", 0)) + 1
                    entry["tried"] = RUN_ID
                    count = entry["attempts"]
            self._write(entries)
        return count

    def leave(self, entry_id: str, *, kind: str, vm: str) -> bool:
        """Mark *entry_id* as no longer using the thing of *kind* on *vm*; True when another live
        user (of this or another axross) still does, so it must not be taken back yet."""
        with self._locked():
            entries = self._read()
            for entry in entries:
                if entry["id"] == entry_id:
                    entry["args"]["leaving"] = True
            self._write(entries)
        return any(e["id"] != entry_id for e in self._users(entries, kind, vm))

    def used(self, *, kind: str, vm: str) -> bool:
        """Whether a live axross uses the thing of *kind* on *vm*."""
        return bool(self._users(self.entries(), kind, vm))

    @staticmethod
    def _users(entries: list[dict], kind: str, vm: str) -> list[dict]:
        return [e for e in entries if e.get("kind") == kind and e.get("vm") == vm and not e["args"].get("leaving")
                and process_alive(int(e.get("pid", 0) or 0), str(e.get("token", "")))]

    def entries(self, session: str | None = None) -> list[dict]:
        with self._locked():
            found = self._read()
        return [e for e in found if session is None or e.get("session") == session]

    def stale(self) -> list[dict]:
        """The entries of a process that no longer exists (a crash), newest first."""
        found = [e for e in self.entries()
                 if not (e.get("pid") == self._pid and e.get("token", "") == self._token)
                 and not process_alive(int(e.get("pid", 0) or 0), str(e.get("token", "")))]
        return sorted(found, key=lambda e: -float(e.get("time", 0)))
