"""Start axross-notepad, our editor, a program of its own.

axross does not ship it: :func:`find_notepad` looks for an installed one -
the path set in Settings ▸ Files, the PATH, the usual per-user install
places - and :func:`launch` starts it with local paths (a folder means
"start here"). Nothing is downloaded or installed.

The lookup stats folders that may sit on a mount that does not answer:
call these from a worker, never from the GUI thread. The answer is kept and
looked up again only when the setting or the PATH changed, or the program
is gone.

On Windows only a program (.exe, .com) is started: a batch file runs through
cmd.exe, which reads part of a file name as a command (``a&calc.txt``).

A program in the current directory is never started, whatever the PATH
says (a relative or empty PATH entry is skipped, and so is the current
directory itself; on Windows ``shutil.which`` would search it first, so it
is not used). The browsed folder plays no part in the lookup.

No Qt here.
"""

from __future__ import annotations

import logging
import os
import stat
import subprocess
import sys
import threading
from collections.abc import Callable, Mapping, Sequence

from core import process_launcher
from core.subprocess_env import clean_child_env

log = logging.getLogger(__name__)

#: What Windows starts without a command interpreter.
_WINDOWS_PROGRAMS = (".exe", ".com")

#: The program's name (``.exe`` on Windows).
PROGRAM = "axross-notepad"
#: Where to get it (there is no release yet: the project page, no download).
PROJECT_URL = "https://github.com/c0decave/axross-notepad"
#: settings.json key of the path set by the user ("" = look for it).
PATH_SETTING = "notepad_path"

_lock = threading.Lock()
_found: tuple[tuple, str] | None = None


class NotepadMissing(OSError):
    """No axross-notepad to start. ``configured``: the path set in the
    settings that cannot be started ("" when none is set); ``batch``: it is
    refused as a batch file or script (Windows)."""

    def __init__(self, configured: str = "", *, batch: bool = False) -> None:
        super().__init__(configured or PROGRAM)
        self.configured = configured
        self.batch = batch


def unquoted(path: str) -> str:
    """*path* without the blanks and the pair of quotes around it (Windows
    Explorer's "Copy as path" puts them there)."""
    path = path.strip()
    if len(path) > 1 and path[0] == path[-1] == '"':
        path = path[1:-1].strip()
    return path


def refused_on_windows(path: str, platform: str | None = None) -> bool:
    """Whether *path* must not be started: on Windows anything but a program
    (by its name: "x.bat.", which Windows reads as x.bat, is refused too)."""
    platform = sys.platform if platform is None else platform
    path = unquoted(path)
    return bool(path) and platform.startswith("win") \
        and os.path.splitext(path)[1].lower() not in _WINDOWS_PROGRAMS


def is_own_disk(backend) -> bool:
    """Whether *backend* is the plain local file system, the one the pane and
    the editor hand to notepad. A LocalFS subclass is not: a phone's mount
    (MTP) goes when its pane closes."""
    from core.local_fs import LocalFS

    return type(backend) is LocalFS


def configured_path() -> str:
    from core import open_limits as OL

    value = OL.read_setting(PATH_SETTING, "")
    return unquoted(value) if isinstance(value, str) else ""


def set_configured_path(path: str) -> None:
    from core import open_limits as OL

    OL.write_setting(PATH_SETTING, unquoted(path))


def _runnable(path: str) -> bool:
    return os.path.isfile(path) and os.access(path, os.X_OK)


def _anyones(folder: str, platform: str) -> bool:
    """Whether every user may put a program into *folder*."""
    if platform.startswith("win"):
        return False
    try:
        return bool(os.stat(folder).st_mode & stat.S_IWOTH)
    except OSError:
        return False


def install_folders(environ: Mapping[str, str], home: str, platform: str) -> list[str]:
    """The usual places a program installed for one user (or by a package
    manager a desktop's PATH misses) is in."""
    folders = []
    if environ.get("CARGO_HOME"):
        folders.append(os.path.join(environ["CARGO_HOME"], "bin"))
    if home:
        folders.append(os.path.join(home, ".cargo", "bin"))
        folders.append(os.path.join(home, ".local", "bin"))
    if platform.startswith("win"):
        local = environ.get("LOCALAPPDATA")
        if local:
            folders.append(os.path.join(local, "Programs", PROGRAM))
        if home:
            folders.append(os.path.join(home, "scoop", "shims"))
    elif platform == "darwin":
        folders += ["/opt/homebrew/bin", "/usr/local/bin"]
    return folders


def _search(environ: Mapping[str, str], home: str, platform: str) -> str | None:
    name = PROGRAM + ".exe" if platform.startswith("win") else PROGRAM
    try:
        current = os.path.realpath(os.getcwd())
    except OSError:  # (the current directory was removed)
        current = None
    entries = (environ.get("PATH") or os.defpath).split(os.pathsep)
    for folder in entries + install_folders(environ, home, platform):
        folder = folder.strip('"') if platform.startswith("win") else folder
        if not folder or not os.path.isabs(folder) or os.path.realpath(folder) == current:
            continue
        candidate = os.path.join(folder, name)
        if _runnable(candidate):
            if _anyones(folder, platform):
                log.warning("Not started, every user can write to its folder: %s", candidate)
                continue
            return candidate
    return None


def find_notepad(environ: Mapping[str, str] | None = None, *, home: str | None = None,
                 platform: str | None = None) -> str:
    """The program's absolute path; :class:`NotepadMissing` when there is none."""
    global _found
    env = os.environ if environ is None else environ
    home = os.path.expanduser("~") if home is None else home
    platform = sys.platform if platform is None else platform
    wanted = configured_path()
    key = (wanted, env.get("PATH"), env.get("CARGO_HOME"), home, platform)
    with _lock:
        if _found is not None and _found[0] == key and _runnable(_found[1]):
            return _found[1]
        if wanted:
            path = os.path.expanduser(wanted)
            if refused_on_windows(path, platform):
                raise NotepadMissing(wanted, batch=True)
            if not os.path.isabs(path) or not _runnable(path):
                raise NotepadMissing(wanted)
        else:
            path = _search(env, home, platform)
            if path is None:
                raise NotepadMissing()
        _found = (key, path)
        return path


def forget() -> None:
    """Drop the kept answer (tests)."""
    global _found
    with _lock:
        _found = None


def command(program: str, paths: Sequence[str],
            position: tuple[int, int] | None = None) -> list[str]:
    """The argument list: every path after ``--``, so that a name starting
    with "-" is a file, never an option. *position*: (line, column), from 1,
    of the caret in the first file, as ``+LINE:COLUMN`` before ``--``."""
    if not paths or not all(os.path.isabs(p) for p in paths):
        raise ValueError("axross-notepad is started with absolute local paths")
    at = [] if position is None else [f"+{max(1, int(position[0]))}:{max(1, int(position[1]))}"]
    return [program, *at, "--", *paths]


def as_folder(path: str) -> str:
    """*path* written as a folder (a separator at its end): notepad then says
    "cannot start in this folder" when it is gone by the time it looks."""
    return os.path.join(path, "")


def _reap(proc) -> None:
    status = proc.wait()
    if status:
        log.warning("axross-notepad ended with status %s", status)


def launch(paths: Sequence[str], *, position: tuple[int, int] | None = None,
           cancelled: Callable[[], bool] | None = None) -> list[str] | None:
    """Start notepad with *paths* (absolute, local), detached from axross;
    returns the argument list, None when *cancelled()* said so after the
    search. A running notepad takes them over itself.
    :class:`NotepadMissing` when there is none, OSError when it cannot be
    started."""
    argv = command(find_notepad(), paths, position)
    if cancelled is not None and cancelled():
        return None  # (given up while it was looked for: nothing is started)
    options: dict = {}
    if sys.platform.startswith("win"):
        options["creationflags"] = (getattr(subprocess, "DETACHED_PROCESS", 0)
                                    | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    else:
        options["start_new_session"] = True
    home = os.path.expanduser("~")
    proc = process_launcher.popen(
        argv,
        # (not the browsed folder, nor wherever axross was started from)
        cwd=home if os.path.isabs(home) and os.path.isdir(home) else os.path.abspath(os.sep),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        env=clean_child_env(),
        **options,
    )
    threading.Thread(target=_reap, args=(proc,), name="notepad-reaper", daemon=True).start()
    return argv


__all__ = ["PATH_SETTING", "PROGRAM", "PROJECT_URL", "NotepadMissing", "as_folder", "command",
           "configured_path", "find_notepad", "forget", "install_folders", "is_own_disk", "launch",
           "refused_on_windows",
           "set_configured_path"]
