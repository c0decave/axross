"""The info card a file pane shows for the entry the mouse rests on.

Two values in settings.json: ``hover_info`` (a bool, default true) and
``hover_info_delay`` - how long the pointer rests on an entry before the
card opens, in seconds: 0.5, 1, 2, 3 or 5 (default 2). Edit > Settings… >
General sets both; the right-click menu's More ▸ Info Card on Hover
switches the card on and off. Anything else in the hand-editable file
reads as the default.

The card shows what the listing already has. What it lacks - the birth
time of a local file on Linux (``statx``), which ``os.stat`` does not give
there - is read off the GUI thread (ui.hover_info); :func:`birth_time` is
that read.
"""

from __future__ import annotations

import os
import struct
import sys
import time
from datetime import datetime

from core import open_limits as OL

SETTING = "hover_info"
DELAY_SETTING = "hover_info_delay"
DEFAULT = True
DELAYS = (0.5, 1, 2, 3, 5)
DEFAULT_DELAY = 2


def _valid_delay(value) -> bool:
    # Whole seconds as int, the half second as float - as core.pane_activation:
    # True (a bool) and 2.0 are no choices the page writes.
    if type(value) is float:
        return value == 0.5
    return type(value) is int and value in DELAYS


def enabled() -> bool:
    value = OL.read_setting(SETTING, DEFAULT)
    return value if isinstance(value, bool) else DEFAULT


def set_enabled(on: bool) -> None:
    if not isinstance(on, bool):
        raise TypeError(f"{SETTING} must be true or false, not {on!r}")
    OL.write_setting(SETTING, on)
    forget_cached()


def delay() -> float | int:
    """The rest before the card opens, in seconds."""
    value = OL.read_setting(DELAY_SETTING, DEFAULT_DELAY)
    return value if _valid_delay(value) else DEFAULT_DELAY


def delay_ms() -> int:
    return int(delay() * 1000)


def set_delay(value) -> None:
    if not _valid_delay(value):
        raise ValueError(f"{DELAY_SETTING} must be one of {DELAYS}, not {value!r}")
    OL.write_setting(DELAY_SETTING, value)
    forget_cached()


#: How long :func:`cached` answers without reading settings.json again (s):
#: the pointer crosses many entries a second, and each would read the file.
CACHE_SECONDS = 1.0
_cache: tuple | None = None  # (settings path, read at, enabled, delay in ms)


def cached() -> tuple[bool, int]:
    """``(enabled, delay in ms)``, read at most once a second - for the
    pointer moving over a list. A change made on the Settings page or in
    the menu is seen at once (:func:`forget_cached`)."""
    global _cache
    now = time.monotonic()
    path = OL.SETTINGS_PATH
    held = _cache
    if held is not None and held[0] == path and now - held[1] < CACHE_SECONDS:
        return held[2], held[3]
    answer = (enabled(), delay_ms())
    _cache = (path, now, *answer)
    return answer


def forget_cached() -> None:
    global _cache
    _cache = None


# -- what the card shows ------------------------------------------------------


def octal(mode: int) -> str:
    """``0755`` of *mode*'s permission bits (setuid, setgid and sticky
    included: ``4755``)."""
    return f"{mode & 0o7777:04o}"


def middle_elide(text: str, limit: int = 80) -> str:
    """*text* with its middle replaced by "…" when it is longer than
    *limit* characters: the start and the end of a long name - its
    extension - stay in sight."""
    if limit < 3 or len(text) <= limit:
        return text
    keep = limit - 1
    head = (keep + 1) // 2
    tail = keep - head
    return f"{text[:head]}…{text[len(text) - tail:]}"


# -- the birth time of a local file --------------------------------------------

_AT_FDCWD = -100
_AT_SYMLINK_NOFOLLOW = 0x100
#: An automount point (autofs, systemd's x-systemd.automount) is read as the
#: folder it is, as os.stat reads it: without this flag statx mounts what it
#: stands for - a file server's share, for the mouse resting on its folder.
_AT_NO_AUTOMOUNT = 0x800
_STATX_BTIME = 0x800
#: struct statx: stx_mask at 0, stx_btime (tv_sec s64, tv_nsec u32) at 80.
_STATX_SIZE = 256
_BTIME_OFFSET = 80
_statx = None  # libc's statx, False when there is none


def _libc_statx():
    global _statx
    if _statx is None:
        _statx = False
        if sys.platform.startswith("linux"):
            try:
                import ctypes

                libc = ctypes.CDLL(None, use_errno=True)
                func = libc.statx  # glibc 2.28+, musl 1.2.5+
                func.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                                 ctypes.c_uint, ctypes.c_void_p]
                func.restype = ctypes.c_int
                _statx = func
            except (OSError, AttributeError):
                _statx = False
    return _statx


def birth_time(path: str) -> datetime | None:
    """When the local file *path* (a link itself, not what it points to)
    was created - where the system and the file system record it - as
    local wall clock time; None where they do not. Reads the disk: call it
    off the GUI thread."""
    try:
        st = os.stat(path, follow_symlinks=False)
    except (OSError, ValueError):
        return None
    birth = getattr(st, "st_birthtime", None)  # macOS, the BSDs, Windows
    if birth:
        return _local(birth)
    func = _libc_statx()
    if not func:
        return None
    import ctypes

    buf = ctypes.create_string_buffer(_STATX_SIZE)
    try:
        encoded = os.fsencode(path)
    except (TypeError, ValueError):
        return None
    if b"\0" in encoded:
        return None
    if func(_AT_FDCWD, encoded, _AT_SYMLINK_NOFOLLOW | _AT_NO_AUTOMOUNT, _STATX_BTIME, buf) != 0:
        return None
    (mask,) = struct.unpack_from("=I", buf.raw, 0)
    if not mask & _STATX_BTIME:
        return None  # (the file system keeps no birth time: ext3, NFS, …)
    seconds, nanos = struct.unpack_from("=qI", buf.raw, _BTIME_OFFSET)
    if seconds == 0 and nanos == 0:
        return None
    return _local(seconds + nanos / 1e9)


def _local(seconds: float) -> datetime | None:
    try:
        return datetime.fromtimestamp(seconds)
    except (ValueError, OverflowError, OSError):
        return None


__all__ = [
    "DEFAULT",
    "DEFAULT_DELAY",
    "DELAYS",
    "DELAY_SETTING",
    "SETTING",
    "birth_time",
    "cached",
    "delay",
    "delay_ms",
    "enabled",
    "forget_cached",
    "middle_elide",
    "octal",
    "set_delay",
    "set_enabled",
]
