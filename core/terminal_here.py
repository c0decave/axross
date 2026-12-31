"""Open Terminal Here: which panes have a shell, and how to start one.

Two ways to get a terminal in the folder a pane shows:

* **Embedded** - a terminal pane or the terminal dock
  (``ui.terminal_widget.TerminalDock``) opens a local shell in a local
  folder, a shell on the pane's own SSH transport (SFTP / SCP sessions)
  followed by a ``cd`` line built by :func:`remote_cd_command`, or a shell
  over Telnet (also Cisco IOS), rlogin (an rsh pane), ADB or WinRM
  (a line-mode PowerShell): core.remote_shell. WMI runs no commands, and
  every other protocol has no shell (:func:`no_shell_reason`).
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
#: The other remote shells (core.remote_shell.KINDS).
TELNET = "telnet"
RLOGIN = "rlogin"
ADB = "adb"
WINRM = "winrm"
VM = "vm"
REMOTE_KINDS: tuple[str, ...] = (TELNET, RLOGIN, ADB, WINRM, VM)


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


#: Connection profiles whose session gives a shell (the terminal pane, a
#: restored layout and terminal bookmarks use it): SSH's, and those of
#: core.remote_shell - rsh only where the system rlogin program is.
SHELL_PROTOCOLS: tuple[str, ...] = ("sftp", "scp", "telnet", "cisco-telnet", "adb", "winrm",
                                    "rsh")
#: The SSH ones: a shell on the session's transport.
SSH_SHELL_PROTOCOLS: tuple[str, ...] = ("sftp", "scp")


def profile_has_shell(profile) -> bool:
    """Whether a saved connection *profile* can open a terminal."""
    protocol = getattr(profile, "protocol", "")
    if protocol == "rsh":
        from core.remote_shell import rlogin_program

        return rlogin_program() is not None
    return protocol in SHELL_PROTOCOLS


def shell_transport(backend):
    """What a terminal opens its shells on for *backend*: its live SSH
    transport, or the live core.remote_shell.ShellOpener of a Telnet,
    rsh (rlogin), ADB or WinRM session; None for none."""
    transport = ssh_transport(backend)
    if transport is not None:
        return transport
    from core.remote_shell import live_opener

    return live_opener(backend)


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
    """:data:`LOCAL`, :data:`SSH`, one of :data:`REMOTE_KINDS` or
    :data:`NONE` for a pane's backend. Attributes only: no network."""
    from core.local_fs import LocalFS

    if isinstance(backend, LocalFS):
        return LOCAL
    if ssh_transport(backend) is not None:
        return SSH
    from core.remote_shell import live_opener

    opener = live_opener(backend)
    return opener.kind if opener is not None else NONE


def _protocol_of(backend) -> str:
    return _CLASS_PROTOCOLS.get(type(backend).__name__, "")


def no_shell_reason(backend, protocol: str = "") -> str:
    """Why *backend*'s pane has no shell (a disabled *Open Terminal Here*
    entry's tooltip, a message, the status bar) - in the user's language,
    by protocol (*protocol*: the pane's profile's, else the backend's),
    never a class name."""
    from core import remote_shell as RS
    from core.i18n import tr

    if ssh_session_like(backend):  # (it has a shell, so its link is down)
        return tr("The SSH connection of this pane is not active; reconnect first.")
    like = RS.shell_like(backend)
    if like == RS.RLOGIN and not getattr(backend, "_closed", False):
        status, _program = RS.rlogin_status()
        if status == RS.RLOGIN_PENDING:
            return tr("rlogin: axross is still looking for the system rlogin program; "
                      "open the menu again in a moment.")
        if status == RS.RLOGIN_SSH:
            return tr("rsh runs single commands only; its terminal is rlogin, and the rlogin "
                      "of this system is OpenSSH's (an alternative for rlogin), not rlogin. "
                      "Install rsh-client for the real one.")
        if status == RS.RLOGIN_MISSING:
            return tr("rsh runs single commands only; its terminal is rlogin, and the system "
                      "rlogin program is not installed (Debian: rsh-client). It must be the "
                      "system's: rlogin connects from a privileged port.")
    protocol = protocol or _protocol_of(backend)
    if like:
        return tr("The {protocol} connection of this pane is closed; reconnect first.").format(
            protocol=protocol_display_name(protocol or like))
    if protocol == "wmi":
        return tr("WMI reads file information only: it runs no commands, so it has no "
                  "shell. A WinRM connection to the host gives a PowerShell.")
    return tr("{protocol} has no shell: a terminal opens in local folders and on SSH "
              "(SFTP / SCP), Telnet, rlogin (rsh), ADB and WinRM connections.").format(
                  protocol=protocol_display_name(protocol) if protocol else tr("This connection"))


# ---------------------------------------------------------------------------
# New Shell ▾: the hosts open anywhere in this axross
# ---------------------------------------------------------------------------

#: The SSH protocols: one host + user + port, one family (an SFTP and an
#: SCP pane on one account are one entry when no profile tells them apart).
_SSH_FAMILY = frozenset({"sftp", "scp", "ssh"})
#: Backend classes whose protocol a pane without a saved profile has.
_CLASS_PROTOCOLS = {"SSHSession": "sftp", "SCPSession": "scp", "TelnetSession": "telnet",
                    "CiscoTelnetSession": "cisco-telnet", "RshSession": "rsh",
                    "AdbSession": "adb", "WinRMSession": "winrm", "WMISession": "wmi"}


def describe_backend(backend, profile=None) -> tuple[str, str, str, int] | None:
    """(protocol, user, host, port) of a pane's *backend* - from its saved
    *profile* when there is one, else from what the backend says about
    itself - or None for a backend that is no host (a local folder, a RAM
    disk, an archive). Attributes only: nothing here goes on the network."""
    source = profile if profile is not None else getattr(backend, "_profile", None)
    host = getattr(source, "host", "") if source is not None else ""
    if host:
        protocol = getattr(source, "protocol", "") or ""
        user = getattr(source, "username", "") or ""
        port = getattr(source, "port", 0)
    else:
        host = getattr(backend, "host", None) or getattr(backend, "_host", None) or ""
        protocol = ""
        user = getattr(backend, "username", None) or getattr(backend, "_username", None) or ""
        port = getattr(backend, "port", None) or getattr(backend, "_port", None) or 0
    if (not isinstance(host, str) or not host) and _protocol_of(backend) == "adb":
        # A phone on USB has no host: its serial names it.
        host = getattr(backend, "_usb_serial", "") or "USB"
        protocol = protocol or "adb"
    if not isinstance(host, str) or not host:
        return None
    if not protocol:
        protocol = _CLASS_PROTOCOLS.get(type(backend).__name__, type(backend).__name__.lower())
    try:
        port = int(port or 0)
    except (TypeError, ValueError):
        port = 0
    return protocol, str(user), host, port


def host_target(protocol: str, user: str, host: str, port: int) -> str:
    """``user@host``, with ``:port`` when it is not the protocol's own."""
    from core.profiles import default_port

    text = f"{user}@{host}" if user else host
    if ":" in host and not host.startswith("["):
        text = f"{user}@[{host}]" if user else f"[{host}]"  # (an IPv6 address)
    default = 22 if protocol in _SSH_FAMILY else default_port(protocol)
    if port and port != default:
        text = f"{text}:{port}"
    return text


def protocol_display_name(protocol: str) -> str:
    """*protocol* as people write it (the backend registry's name: SFTP,
    WebDAV, Telnet ...); the protocol id itself when the registry has none."""
    try:
        from core.backend_registry import get as get_backend

        info = get_backend(protocol)
    except Exception:  # noqa: BLE001 - a name is all this is for
        info = None
    name = getattr(info, "display_name", "") or ""
    return name if isinstance(name, str) and name else protocol


def host_no_shell_reason(backend, protocol: str) -> str:
    """Why an open connection gives no shell in New Shell ▾, by protocol:
    a session of a protocol with a shell whose link is down (or rsh
    without the rlogin program) says so (:func:`no_shell_reason`), WMI
    that it runs no commands, every other protocol that it has no
    terminal in axross - never a class name."""
    from core.i18n import tr
    from core.remote_shell import shell_like

    if ssh_session_like(backend) or shell_like(backend) or protocol == "wmi":
        return no_shell_reason(backend, protocol)
    return tr("{protocol}: axross has no terminal for this protocol. A shell opens locally "
              "and on SSH (SFTP / SCP), Telnet, rlogin (rsh), ADB and WinRM "
              "connections.").format(protocol=protocol_display_name(protocol))


def _weak_or_strong(obj):
    import weakref

    if obj is None:
        return None
    try:
        return weakref.ref(obj)
    except TypeError:  # (no weak reference possible: held as it is)
        return lambda: obj


class ShellSource:
    """One place a host is open - a file pane, a terminal pane: what the
    menu says about it, and *ref*, what the caller opens the shell from
    (opaque here). *transport*: its live SSH transport, None when it has
    no shell (*reason* says why) - held weakly: a menu kept until it is
    opened again keeps no closed connection alive."""

    __slots__ = ("ref", "protocol", "user", "host", "port", "profile_name", "_transport",
                 "reason", "place", "target_text", "order")

    def __init__(self, ref, *, protocol: str, user: str, host: str, port: int = 0,
                 profile_name: str = "", transport=None, reason: str = "", place: str = "",
                 target_text: str = "", order: int = 0) -> None:
        self.ref = ref
        self.protocol = protocol
        self.user = user
        self.host = host
        self.port = port
        self.profile_name = profile_name
        self._transport = _weak_or_strong(transport)
        self.reason = "" if transport is not None else (reason or "-")
        self.place = place
        #: A shown target of its own (a terminal without a profile: its label).
        self.target_text = target_text
        #: When the place was opened, relative to the others (the caller's
        #: count): numbers entries that read alike the same way every time.
        self.order = order

    @property
    def transport(self):
        """The SSH transport this place had when the menu was built (None:
        none, or it is gone since)."""
        return self._transport() if self._transport is not None else None

    @property
    def has_shell(self) -> bool:
        return self._transport is not None

    def place_key(self) -> tuple:
        """The machine as the menu names it: ``user@host:port``, or the label."""
        if self.target_text:
            return ("label", self.target_text)
        return (self.user, self.host.lower(), self.port)

    def key(self) -> tuple:
        """One key per profile, else per protocol family + user + host +
        port: what ties a place *without* a shell to an entry. Places with
        a shell are grouped by their transport alone (group_shell_hosts)."""
        if self.profile_name:
            return ("profile", self.profile_name)
        family = "ssh" if self.protocol in _SSH_FAMILY else self.protocol
        if self.target_text:
            return (family, "label", self.target_text)
        return (family, self.user, self.host.lower(), self.port)


class ShellHost:
    """An entry of New Shell ▾: one SSH transport (the places that share
    it, :attr:`lead` first), or one host without a shell."""

    def __init__(self, first: ShellSource) -> None:
        self.sources: list[ShellSource] = [first]
        #: The places shown in its label (those without a shell tied to a
        #: live entry by their key are shown, never opened from).
        self.disambiguate = ""

    @property
    def lead(self) -> ShellSource:
        return self.sources[0]

    @property
    def has_shell(self) -> bool:
        return self.lead.has_shell

    @property
    def protocol(self) -> str:
        return self.lead.protocol

    @property
    def reason(self) -> str:
        return "" if self.has_shell else self.lead.reason

    @property
    def places(self) -> list[str]:
        return [s.place for s in self.sources if s.place]

    def openers(self) -> list[ShellSource]:
        """The places a shell may open from: those on the lead's own
        transport, never another one (that would be another machine, or
        another connection to it, than the entry named)."""
        transport = self.lead.transport
        if transport is None:
            return []
        return [s for s in self.sources if s.transport is transport]

    def target(self) -> str:
        lead = self.lead
        if lead.target_text:
            text = lead.target_text
        else:
            text = host_target(lead.protocol, lead.user, lead.host, lead.port)
        if self.disambiguate:
            text = f"{text} [{self.disambiguate}]"
        return text

    def label(self) -> str:
        """``sftp · alice@nas · file pane /srv``, ``+1`` for each further place."""
        from core.i18n import tr

        places = self.places
        where = places[0] if places else ""
        if len(places) > 1:
            where = tr("{place} (+{count} more)").format(place=where, count=len(places) - 1)
        return " \u00b7 ".join(p for p in (self.protocol, self.target(), where) if p)


def group_shell_hosts(sources) -> list[ShellHost]:
    """The entries of New Shell ▾ from every place a host is open, those
    with a shell first, each group in the order found (the caller lists
    the workspace on screen first).

    A place with a shell belongs to the entry of its SSH transport - by
    identity, nothing else: one profile repointed to another server, or
    two profile-less shells to one ``root@192.168.1.1`` behind two jump
    hosts, are two transports and two entries, never one whose click
    could land on the other machine. A place without a shell (a pane
    whose link is down, a Telnet or FTP pane) joins an entry only with
    the same key (:meth:`ShellSource.key`) *and* the same ``user@host:port``
    as its lead - shown there, never opened from - else it is listed on
    its own, with its own reason. Entries that would read alike carry
    their profile name, else a number in the order of :attr:`ShellSource.order`
    (when the places were opened: the same whichever workspace is shown)."""
    sources = list(sources)
    hosts: list[ShellHost] = []
    by_transport: dict[int, ShellHost] = {}
    by_key: dict[tuple, ShellHost] = {}
    for source in (s for s in sources if s.has_shell):
        transport = source.transport
        host = by_transport.get(id(transport)) if transport is not None else None
        if host is None:
            host = ShellHost(source)
            hosts.append(host)
            if transport is not None:
                by_transport[id(transport)] = host
            by_key.setdefault((source.key(), source.place_key()), host)
        else:
            host.sources.append(source)
    for source in (s for s in sources if not s.has_shell):
        joined = (source.key(), source.place_key())
        host = by_key.get(joined)
        if host is None:
            host = ShellHost(source)
            hosts.append(host)
            by_key[joined] = host
        else:
            host.sources.append(source)
    alike: dict[str, list[ShellHost]] = {}
    for host in hosts:
        alike.setdefault(f"{host.protocol} {host.target()}", []).append(host)
    for group in alike.values():
        if len(group) < 2:
            continue
        names = [h.lead.profile_name for h in group]
        unique = all(names) and len(set(names)) == len(names)
        ordered = sorted(group, key=lambda h: min(s.order for s in h.sources))
        for number, host in enumerate(ordered, 1):
            host.disambiguate = host.lead.profile_name if unique else str(number)
    return [h for h in hosts if h.has_shell] + [h for h in hosts if not h.has_shell]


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
    "ADB",
    "FOLDER_PROBE_S",
    "KNOWN_TERMINALS",
    "LOCAL",
    "NONE",
    "OPEN_IN_CHOICES",
    "OPEN_IN_PANE",
    "OPEN_IN_PANEL",
    "OPEN_IN_SETTING",
    "REMOTE_KINDS",
    "VM",
    "RLOGIN",
    "SSH",
    "SSH_SHELL_PROTOCOLS",
    "TELNET",
    "WINRM",
    "ShellHost",
    "ShellSource",
    "TerminalLaunchError",
    "describe_backend",
    "group_shell_hosts",
    "host_no_shell_reason",
    "protocol_display_name",
    "host_target",
    "find_terminal",
    "launch_external_terminal",
    "local_folder_state",
    "no_shell_reason",
    "open_in",
    "remote_cd_command",
    "windows_server",
    "set_open_in",
    "shell_kind",
    "shell_transport",
    "ssh_session_like",
    "ssh_transport",
    "terminal_command",
]
