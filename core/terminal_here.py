"""Open Terminal Here: which panes have a shell, and how to start one.

Two ways to get a terminal in the folder a pane shows:

* **Embedded** - the terminal dock (``ui.terminal_widget.TerminalDock``)
  opens a local shell in a local folder, or a shell on the pane's own SSH
  transport (SFTP / SCP sessions) followed by a ``cd`` line built by
  :func:`remote_cd_command`. Every other protocol has no shell.
* **External** - :func:`launch_external_terminal` starts the user's
  terminal emulator in a local folder: ``$TERMINAL`` first, then the
  common emulators in :data:`KNOWN_TERMINALS`. Argument list, no shell,
  ``cwd`` set, new session, stdio detached; a daemon thread reaps the
  child so it never lingers as a zombie.

Where *Open Terminal Here* opens its shell is a setting (:func:`open_in`):
a **Terminal Pane** among the file panes (the default since 0.15.186 - a
pane each, several side by side) or the **Terminal Panel** at the bottom
of the window, as before.

No Qt here: the pane decides what to show, the main window routes the
request to a terminal pane or the dock.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import threading
from collections.abc import Mapping

#: Tried in this order when ``$TERMINAL`` names nothing runnable.
KNOWN_TERMINALS: tuple[str, ...] = (
    "x-terminal-emulator",
    "gnome-terminal",
    "konsole",
    "xfce4-terminal",
    "alacritty",
    "kitty",
    "foot",
    "wezterm",
    "xterm",
)

LOCAL = "local"
SSH = "ssh"
NONE = ""


class TerminalLaunchError(OSError):
    """No terminal could be started; the message is meant for the user."""


# ---------------------------------------------------------------------------
# Which panes have a shell
# ---------------------------------------------------------------------------


def ssh_transport(backend):
    """The backend's live SSH transport, or None.

    SSHSession and the SCP session expose paramiko's ``Transport`` as
    ``transport``; a shell channel is opened on it with ``open_session``.
    """
    transport = getattr(backend, "transport", None)
    if transport is None or not callable(getattr(transport, "open_session", None)):
        return None
    try:
        return transport if transport.is_active() else None
    except Exception:  # noqa: BLE001 - a broken transport has no shell
        return None


#: Connection profiles whose session carries an SSH transport a shell can
#: be opened on (the terminal pane and terminal bookmarks use it).
SHELL_PROTOCOLS: tuple[str, ...] = ("sftp", "scp")


def profile_has_shell(profile) -> bool:
    """Whether a saved connection *profile* can open a terminal."""
    return getattr(profile, "protocol", "") in SHELL_PROTOCOLS


def ssh_session_like(backend) -> bool:
    """Whether *backend* is an SSH session (SFTP / SCP) - one with a shell
    once it is connected - also while its connection is down. A session
    that lost its link may hand out no transport at all; its class still
    says what it is (looked up only when loaded: no paramiko import here)."""
    import sys

    for module, name in (("core.ssh_client", "SSHSession"), ("core.scp_client", "SCPSession")):
        cls = getattr(sys.modules.get(module), name, None)
        if isinstance(cls, type) and isinstance(backend, cls):
            return True
    transport = getattr(backend, "transport", None)
    return transport is not None and callable(getattr(transport, "open_session", None))


def shell_kind(backend) -> str:
    """:data:`LOCAL`, :data:`SSH` or :data:`NONE` for a pane's backend."""
    from core.local_fs import LocalFS

    if isinstance(backend, LocalFS):
        return LOCAL
    if ssh_transport(backend) is not None:
        return SSH
    return NONE


def no_shell_reason(backend) -> str:
    """Why *backend*'s pane has no shell (a disabled *Open Terminal Here*
    entry's tooltip, a message, the status bar) - in the user's language."""
    from core.i18n import tr

    if ssh_session_like(backend):  # (it has a shell, so its link is down)
        return tr("The SSH connection of this pane is not active; reconnect first.")
    return tr("{kind} has no shell: a terminal opens in local folders and on SSH connections "
              "(SFTP / SCP) only.").format(kind=type(backend).__name__)


# ---------------------------------------------------------------------------
# Where Open Terminal Here opens its shell
# ---------------------------------------------------------------------------

#: A Terminal Pane among the file panes (the default).
OPEN_IN_PANE = "pane"
#: The Terminal Panel (the dock at the bottom of the window).
OPEN_IN_PANEL = "panel"
OPEN_IN_CHOICES: tuple[str, ...] = (OPEN_IN_PANE, OPEN_IN_PANEL)
#: settings.json key of the choice.
OPEN_IN_SETTING = "terminal_open_in"


def open_in() -> str:
    """Where Open Terminal Here opens its shell: :data:`OPEN_IN_PANE` or
    :data:`OPEN_IN_PANEL`. Anything else stored (the file is hand-editable)
    reads as the default, a pane."""
    from core import open_limits as OL

    value = OL.read_setting(OPEN_IN_SETTING, OPEN_IN_PANE)
    return value if value in OPEN_IN_CHOICES else OPEN_IN_PANE


def set_open_in(where: str) -> None:
    """Store where Open Terminal Here opens its shell (Settings > Terminal)."""
    if where not in OPEN_IN_CHOICES:
        raise ValueError(f"terminals open in one of {', '.join(OPEN_IN_CHOICES)}, not {where!r}")
    from core import open_limits as OL

    OL.write_setting(OPEN_IN_SETTING, where)


# ---------------------------------------------------------------------------
# Remote cd line
# ---------------------------------------------------------------------------


#: A folder of a Windows SSH server ("/C:/Users/..." over SFTP, "C:\\..." typed).
_WINDOWS_DRIVE_PATH = re.compile(r"^/?[A-Za-z]:[\\/]")
#: What cmd.exe reads as an operator or a variable even inside single quotes,
#: and what PowerShell (OpenSSH's other usual default shell on Windows) ends
#: or escapes a quoted string with: ' and the typographic single quotes
#: ‘ ’ ‚ ‛, its double ones and the backtick.
_CMD_OPERATORS = frozenset('&|<>^%!"' + "'`\u2018\u2019\u201a\u201b\u201c\u201d\u201e")


#: What a Windows SSH server names itself in its banner (OpenSSH for
#: Windows, Bitvise WinSSHD / FlowSsh, ...): its shell is cmd.exe or
#: PowerShell whatever its paths look like.
_WINDOWS_BANNER = re.compile(r"windows|winsshd|flowssh|bitvise|freesshd|vandyke|solarwinds",
                             re.IGNORECASE)


def windows_server(transport) -> bool:
    """Whether the SSH server behind *transport* says it runs on Windows
    (paramiko's ``remote_version``, the server's banner)."""
    banner = getattr(transport, "remote_version", "")
    return isinstance(banner, str) and bool(_WINDOWS_BANNER.search(banner))


def remote_cd_command(path: str, *, windows: bool = False) -> bytes:
    """The line that moves a fresh remote shell into *path*.

    ``shlex.quote`` keeps spaces, quotes and ``$``/``;`` literal, and ``--``
    keeps a leading dash from reading as an option. The leading space keeps
    it out of the history of shells that honour ``ignorespace``. Control
    characters are refused: they would reach the remote tty's line
    discipline (``^C``, ``^U``, a newline ending the line early) before any
    quoting applies. So are a Windows server's folders with a cmd.exe
    operator (cmd.exe has no single quotes) or a quote PowerShell ends its
    string at (it takes ‘ ’ ‚ ‛ for ') and a backslash before a quote
    or at the end (fish reads ``\\'`` in single quotes as an escape): the
    shell then stays in its login folder (ValueError; the terminal says so).
    *windows*: the server says it runs on Windows (:func:`windows_server`) -
    its folders count as Windows ones also without a drive letter (Bitvise
    and the like show virtual paths, and log in to cmd.exe).

    ``~`` and ``~/...`` (a terminal bookmark's folder is typed by hand) name
    the remote home folder: the tilde stays unquoted so the remote shell
    expands it, the rest is quoted. Every other path - all a pane sends are
    absolute - is quoted whole.
    """
    if not path:
        raise ValueError("remote folder is empty")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise ValueError(f"remote folder contains a control character: {path!r}")
    if (windows or _WINDOWS_DRIVE_PATH.match(path)) and any(c in _CMD_OPERATORS for c in path):
        # A Windows server (OpenSSH's SFTP names its folders /C:/...) logs
        # in to cmd.exe by default, which knows no single quotes: in
        # "cd -- '/C:/x & calc & rem'" the & ran calc. Such a folder name
        # is the server's, so the cd is not sent at all. PowerShell, the
        # other usual login shell there, ends '...' at ‘ ’ ‚ ‛ too:
        # "cd -- '/C:/x‘;calc;‘'" ran calc.
        raise ValueError(f"a Windows folder with a cmd.exe or PowerShell operator or quote "
                         f"in its name: {path!r}")
    if "\\'" in path or path.endswith("\\"):
        # fish reads \' inside single quotes as an escaped quote: the
        # quoting would end somewhere else than shlex meant it to.
        raise ValueError(f"a backslash before a quote or at the end: {path!r}")
    if path == "~" or path.startswith("~/"):
        rest = path[2:]
        return (f" cd -- ~/{shlex.quote(rest)}\n" if rest else " cd -- ~\n").encode()
    return f" cd -- {shlex.quote(path)}\n".encode()


# ---------------------------------------------------------------------------
# External terminal emulator
# ---------------------------------------------------------------------------


def find_terminal(environ: Mapping[str, str] | None = None) -> list[str] | None:
    """The terminal to start as an argv prefix, or None when none is found.

    ``$TERMINAL`` may carry arguments (split like a shell would, never run
    by one); its program must resolve on ``PATH``. Otherwise the first of
    :data:`KNOWN_TERMINALS` that exists wins.
    """
    env = os.environ if environ is None else environ
    wanted = (env.get("TERMINAL") or "").strip()
    if wanted:
        try:
            parts = shlex.split(wanted)
        except ValueError:
            parts = []
        if parts:
            program = shutil.which(parts[0])
            if program:
                return [program, *parts[1:]]
    for name in KNOWN_TERMINALS:
        program = shutil.which(name)
        if program:
            return [program]
    return None


# How each emulator is told its working directory. The process cwd is set
# as well, which is all that emulators without a flag (xterm, the Debian
# alternative) need; gnome-terminal hands the window to a server process,
# so it needs the flag.
_WORKDIR_ARGS: dict[str, tuple[str, ...]] = {
    "gnome-terminal": ("--working-directory={dir}",),
    "konsole": ("--workdir", "{dir}"),
    "xfce4-terminal": ("--working-directory={dir}",),
    "alacritty": ("--working-directory", "{dir}"),
    "kitty": ("--directory", "{dir}"),
    "foot": ("--working-directory={dir}",),
    "wezterm": ("start", "--cwd", "{dir}"),
}


def terminal_command(prefix: list[str], directory: str) -> list[str]:
    """*prefix* (from :func:`find_terminal`) plus the working-directory flag."""
    name = os.path.basename(prefix[0])
    extra = [arg.replace("{dir}", directory) for arg in _WORKDIR_ARGS.get(name, ())]
    return [*prefix, *extra]


#: How long the GUI thread waits for a local folder to say whether it is
#: one (s): a healthy disk answers in microseconds, a hung network mount
#: (NFS, sshfs) never does.
FOLDER_PROBE_S = 0.1


def local_folder_state(path: str, timeout: float = FOLDER_PROBE_S) -> bool | None:
    """Whether local *path* is a folder: True, False (gone, a file, not
    readable), or None when the filesystem did not answer within *timeout*
    (a hung mount). Asked on a daemon thread, so the caller - the GUI
    thread - never waits longer than *timeout*; a probe that hangs is left
    to end by itself (release review P2-M2)."""
    answer: list[bool] = []
    done = threading.Event()

    def probe() -> None:
        try:
            answer.append(os.path.isdir(path))
        except Exception:  # noqa: BLE001 - an odd path is no folder
            answer.append(False)
        finally:
            done.set()

    threading.Thread(target=probe, name="folder-probe", daemon=True).start()
    if not done.wait(timeout):
        return None
    return answer[0]


def _reap(proc) -> None:
    try:
        proc.wait()
    except Exception:  # noqa: BLE001 - nothing to report to anyone
        pass


def launch_external_terminal(
    directory: str, *, environ: Mapping[str, str] | None = None
) -> list[str]:
    """Start a terminal emulator in local *directory*; returns the argv used.

    *environ* is where ``$TERMINAL`` is looked up (default ``os.environ``);
    the emulator itself always inherits the real environment. A file path
    opens its folder. Raises :class:`TerminalLaunchError` when the folder
    is gone (deleted, unmounted), when no emulator is installed or when it
    fails to start.
    """
    from core.subprocess_env import clean_child_env

    folder = os.path.abspath(directory)
    if os.path.isfile(folder):
        folder = os.path.dirname(folder)
    if not os.path.isdir(folder):
        raise TerminalLaunchError(f"{folder} is no longer a folder (deleted or unmounted?)")
    prefix = find_terminal(environ)
    if prefix is None:
        raise TerminalLaunchError(
            "No terminal emulator found. Set $TERMINAL or install one of: "
            + ", ".join(KNOWN_TERMINALS)
            + "."
        )
    argv = terminal_command(prefix, folder)
    try:
        proc = subprocess.Popen(
            argv,
            cwd=folder,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
            # The real environment (DISPLAY, WAYLAND_DISPLAY, ...), minus a
            # frozen bundle's loader paths; *environ* only picks the program.
            env=clean_child_env(),
        )
    except OSError as exc:
        raise TerminalLaunchError(f"{argv[0]} could not be started: {exc}") from exc
    threading.Thread(target=_reap, args=(proc,), name="terminal-reaper", daemon=True).start()
    return argv


__all__ = [
    "FOLDER_PROBE_S",
    "KNOWN_TERMINALS",
    "LOCAL",
    "NONE",
    "OPEN_IN_CHOICES",
    "OPEN_IN_PANE",
    "OPEN_IN_PANEL",
    "OPEN_IN_SETTING",
    "SSH",
    "TerminalLaunchError",
    "find_terminal",
    "launch_external_terminal",
    "local_folder_state",
    "no_shell_reason",
    "open_in",
    "remote_cd_command",
    "windows_server",
    "set_open_in",
    "shell_kind",
    "ssh_session_like",
    "ssh_transport",
    "terminal_command",
]
