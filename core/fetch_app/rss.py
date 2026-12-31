"""The anonymous (private) memory of a child process, for the parent's watchdog.

Only memory the process allocated counts, never the pages of files it maps: the
verifier maps the whole APK and its pages become resident as it hashes them, so a
resident-set number would stop a big, harmless APK. Linux: ``RssAnon`` of
``/proc/PID/status`` (``Anonymous`` of ``smaps_rollup``, then resident minus shared,
as fallbacks); macOS: the physical footprint of ``proc_pid_rusage``; Windows: the
private commit (``PagefileUsage``), not the working set.

``RLIMIT_AS`` bounds the child on Linux; macOS ignores it and Windows has no
such limit, so the parent also reads the child's memory while it runs and
kills it above its budget (:mod:`core.fetch_app.worker`). Per platform, no
extra dependency: ``/proc`` on Linux, ``proc_pidinfo`` of libproc on macOS,
``GetProcessMemoryInfo`` of psapi on Windows (ctypes). :func:`group_bytes`
returns None when the platform gives no answer; the caller then says so.
"""

from __future__ import annotations

import os
import sys


def _anon_of(pid) -> int | None:
    """The anonymous resident bytes of process *pid* (never file-backed pages)."""
    try:
        with open(f"/proc/{pid}/status", "rb") as handle:
            for line in handle:
                if line.startswith(b"RssAnon:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        with open(f"/proc/{pid}/smaps_rollup", "rb") as handle:
            for line in handle:
                if line.startswith(b"Anonymous:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    try:                                    # (old kernels: resident minus shared = private)
        with open(f"/proc/{pid}/statm", "rb") as handle:
            fields = handle.read().split()
        return max(0, int(fields[1]) - int(fields[2])) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return None


def _linux_rss(pid: int) -> int | None:
    return _anon_of(pid)


def _linux_group(pgid: int) -> int | None:
    """The resident memory of every process of the process group *pgid*
    (the child and anything it started, a bubblewrap wrapper included)."""
    total = 0
    found = False
    try:
        names = os.listdir("/proc")
    except OSError:
        return None
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as handle:
                stat = handle.read()
            # pid (comm) state ppid pgrp ... : comm may hold spaces and parentheses
            rest = stat[stat.rindex(b")") + 2:].split()
            if int(rest[2]) != pgid:
                continue
            mine = _anon_of(name)
            if mine is None:
                continue
            total += mine
            found = True
        except (OSError, ValueError, IndexError):
            continue
    return total if found else None


def _mac_rss(pid: int) -> int | None:
    """The physical footprint (``ri_phys_footprint``: dirty / compressed private memory,
    not clean file-backed pages) from ``proc_pid_rusage``."""
    import ctypes
    import ctypes.util

    path = ctypes.util.find_library("proc")
    if not path:
        return None
    try:
        lib = ctypes.CDLL(path, use_errno=True)
        buf = ctypes.create_string_buffer(512)          # rusage_info_v2 is 160 bytes
        if lib.proc_pid_rusage(ctypes.c_int(pid), ctypes.c_int(2), buf) != 0:
            return None
    except (OSError, AttributeError):
        return None
    import struct

    # uuid[16] then u64: user, system, pkg_idle, interrupt, pageins, wired, resident, footprint
    return int(struct.unpack_from("<Q", buf.raw, 16 + 7 * 8)[0])


def _windows_rss(pid: int) -> int | None:
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

    try:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)    # type: ignore[attr-defined]
        kernel.OpenProcess.restype = wintypes.HANDLE
        handle = kernel.OpenProcess(0x1000, False, pid)      # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            counters = Counters()
            counters.cb = ctypes.sizeof(counters)
            if not kernel.K32GetProcessMemoryInfo(handle, ctypes.byref(counters),
                                                  counters.cb):
                return None
            return int(counters.PagefileUsage)        # private commit; mapped files are not in it
        finally:
            kernel.CloseHandle(handle)
    except (OSError, AttributeError):
        return None


def group_bytes(pid: int) -> int | None:
    """The resident memory of the child *pid* (Linux: of its whole process
    group, which the parent made with a new session); None when unknown."""
    if sys.platform.startswith("linux"):
        return _linux_group(pid) if os.path.isdir("/proc/self") else None
    if sys.platform == "darwin":
        return _mac_rss(pid)
    if os.name == "nt":
        return _windows_rss(pid)
    return None


def available() -> bool:
    """Whether :func:`group_bytes` can read this process's own memory."""
    if sys.platform.startswith("linux"):
        return _linux_rss(os.getpid()) is not None
    if sys.platform == "darwin":
        return _mac_rss(os.getpid()) is not None
    if os.name == "nt":
        return _windows_rss(os.getpid()) is not None
    return False
