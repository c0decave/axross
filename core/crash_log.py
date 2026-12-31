"""crash.log: every thread's Python stack at a fatal signal, on ``kill -USR1``
and when the GUI thread stalls (core.gui_watchdog).

axross (main.enable_crash_traces), the standalone programs - axross-markdown
and the other windows of ui.standalone_app - and the headless MCP server open
it the same way: in their log folder, private (0600), appended to, one header
line per start naming the program, its version, the pid and the platform, and
the ``kill -USR1`` hint. Several processes may write one file (two axross
windows, an MCP server per conversation): each holds a shared lock on it for
its life (POSIX ``flock``), and a start moves it to ``crash.log.1`` past
:data:`MAX_BYTES` only when it gets the lock alone - never under a running
writer, whose next dump would go to a file no longer there. (Windows: a file
another process has open cannot be moved; the start goes on without.)
What it holds are stacks - module paths and function names, never a file's
contents.

Qt-free: the headless server and main.py use it before Qt is imported.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

FILE_NAME = "crash.log"
#: The crash log this process opened last (core.fetch_app.privacy scrubs it at exit).
LAST_PATH: str | None = None
MAX_BYTES = 1024 * 1024


def tilde(path) -> str:
    """*path* with the home folder shown as ``~`` (what axross says of its
    own folders: no user name in a message someone may paste)."""
    text = str(path)
    home = str(Path.home())
    if home and home != os.sep and (text == home or text.startswith(home + os.sep)):
        return "~" + text[len(home):]
    return text


def open_crash_log(log_dir: Path, program: str, version: str, file_name: str = FILE_NAME):
    """Open ``<log_dir>/crash.log`` for this start: the header line, the
    ``kill -USR1`` hint (POSIX), faulthandler on it for fatal signals and
    SIGUSR1. ``(path, handle)`` - the handle stays open for the life of the
    process (faulthandler writes to its descriptor) - or ``(None, None)``
    when it cannot be opened: a start never fails over its crash log.
    *file_name*: a program that shares the folder with another one's
    (axross-headless-mcp beside axross) has a file of its own - each
    rotates only its own, never one a running program still writes to."""
    import faulthandler
    import platform
    import signal
    import time

    path = Path(log_dir) / file_name
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        fd = _open_shared(path)
        os.chmod(path, 0o600)
        handle = os.fdopen(fd, "a", encoding="utf-8")
        global LAST_PATH
        LAST_PATH = str(path)
        handle.crash_path = str(path)  # (core.gui_watchdog reads back what its timer wrote)
        handle.write(
            f"--- {program} {version}, pid {os.getpid()}, started "
            f"{time.strftime('%Y-%m-%d %H:%M:%S %z')}, {sys.platform} "
            f"({platform.platform()}), Python {platform.python_version()} ---\n"
        )
        if hasattr(signal, "SIGUSR1"):
            handle.write(f"(hanging? kill -USR1 {os.getpid()} writes every thread's stack here)\n")
        handle.flush()
        faulthandler.enable(file=handle, all_threads=True)
        if hasattr(signal, "SIGUSR1"):
            faulthandler.register(signal.SIGUSR1, file=handle, all_threads=True)
    except OSError:
        return None, None
    return path, handle


def _flock(fd: int, how: str) -> bool:
    """flock *fd* (``ex``: alone, not waiting; ``sh``: shared, waiting); True
    where there is no flock (Windows)."""
    try:
        import fcntl
    except ImportError:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB if how == "ex" else fcntl.LOCK_SH)
    except OSError:
        return False
    return True


def _same_file(fd: int, path: Path) -> bool:
    try:
        mine, now = os.fstat(fd), os.stat(path)
    except OSError:
        return False
    return (mine.st_dev, mine.st_ino) == (now.st_dev, now.st_ino)


def _open_shared(path: Path) -> int:
    """*path* opened to append, with a shared lock held for the process's
    life - moved to ``<name>.1`` first when past MAX_BYTES and no other
    process holds it."""
    moved = False
    for _ in range(5):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            if (not moved and _flock(fd, "ex") and os.fstat(fd).st_size > MAX_BYTES
                    and _same_file(fd, path)):
                # Alone on it - no running writer: moved aside, the lock held
                # meanwhile (POSIX; Windows moves no open file - closed first
                # there, and one another process has open is not moved: it
                # grows on).
                moved = True
                if os.name == "nt":
                    os.close(fd)
                try:
                    os.replace(path, path.with_name(path.name + ".1"))
                except OSError:
                    pass
                if os.name != "nt":
                    os.close(fd)
                continue
            if not _flock(fd, "sh") or not _same_file(fd, path):
                # (moved by another start between open and lock: the new one)
                os.close(fd)
                continue
            return fd
        except BaseException:
            os.close(fd)
            raise
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
