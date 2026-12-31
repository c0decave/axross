"""Terminal shells over Telnet, rlogin, ADB and WinRM - the remote
protocols besides SSH that can give one (the user: "für alle remote
protokolle die wir können terminal support einbauen und shell öffnen").

Which backend gives which shell (:func:`opener_for`):

* **Telnet** (core.telnet_client.TelnetSession) and **Cisco IOS over
  Telnet** (core.telnet_cisco.CiscoTelnetSession): a TCP connection of the
  terminal's own - the file pane's one session runs the pane's commands -
  with the option negotiation a terminal needs (ECHO and SGA from the
  server; SGA, BINARY, NAWS with the real window size and TTYPE
  ``xterm-256color`` from here), through the profile's proxy and IP
  version, and a login with the user name and password the file session
  holds: nothing is asked again, nothing is copied anywhere (the password
  goes from the session object to the server inside the login, as when the
  file session logs in again). Cisco: just a terminal (``enable`` is the
  user's). Cleartext, as the file pane.
* **rlogin** (core.rsh_client.RshSession): the system ``rlogin`` program
  in a local pseudo-terminal, as the rsh backend runs the system ``rsh``:
  rlogin, like rsh, must connect from a privileged source port, which the
  program's setuid wrapper does and an unprivileged axross cannot.
  Host-based trust (.rhosts) as for rsh; a server that asks for a password
  asks in the terminal. The window size goes through rlogin's own window
  messages (the pty's size). Port 513, the profile's port is rsh's (514).
* **ADB** (core.adb_client.AdbSession): ``shell,v2,TERM=xterm-256color,pty:``
  on the session's phone through core.adb_stream - the adb server, a
  connection of its own to adbd, or one more stream on the libusb one -
  with the shell protocol's window-size packets; a phone without shell v2
  gets the old ``shell:`` (a pty, no window size). The file pane's own
  connection is never touched.
* **WinRM** (core.winrm_client.WinRMSession): an interactive PowerShell
  over WinRM's shell / command / send / receive, on a pywinrm session the
  WinRMSession builds with exactly its own endpoint, authentication,
  certificate check and proxy (:meth:`WinRMSession.terminal_protocol`).
  WinRM has no pty, so it is a line-mode console: what is typed is edited
  and echoed here and goes out a line at a time, PowerShell runs each
  complete statement and prints a ``PS folder>`` prompt. Programs that
  want a console (vim, a pager) do not work, Ctrl+C clears the line but
  cannot stop a running command (closing the terminal does).

WMI (core.wmi_client) runs no commands at all - it reads metadata - and
gets no terminal; every other protocol has none either
(core.terminal_here.no_shell_reason says why).

:class:`RemoteTerminalSession` is what a terminal pane or the Terminal
Panel drives - the interface of ui.terminal_widget.SSHTerminalSession:
``start`` returns at once (the connect and login run on a thread of the
session), ``read_ready`` / ``write`` / ``resize`` never wait, ``close``
never waits (the goodbye to the server goes on a thread). Output waits in
a bounded buffer (OUTPUT_CAP): a flood holds the reader, and with it the
server (TCP, ADB flow control), while the window shows what is there.
"""

from __future__ import annotations

import base64
import codecs
import errno
import logging
import os
import re
import shutil
import threading
import time
import weakref
from collections import deque

from core.i18n import tr

log = logging.getLogger(__name__)

TELNET = "telnet"
RLOGIN = "rlogin"
ADB = "adb"
WINRM = "winrm"
VM = "vm"
#: The kinds of remote shell besides SSH (core.terminal_here.shell_kind).
KINDS: tuple[str, ...] = (TELNET, RLOGIN, ADB, WINRM, VM)

#: The terminal type every remote shell is told.
TERM = "xterm-256color"

#: Output read and not shown yet, at most (bytes): past it the reader waits
#: for the window - and the server for the reader.
OUTPUT_CAP = 4 * 1024 * 1024
#: Typed or pasted input the connection has not taken yet, at most (bytes).
INPUT_CAP = 16 * 1024 * 1024
#: How long one wait for output lasts on the session's reader thread (s).
RECV_SLICE = 0.2
#: The whole login of a Telnet terminal, at most (s).
LOGIN_TIMEOUT = 20.0
#: The server quiet this long at a dialogue the login does not know (an
#: OTP, a question): the terminal is the user's (s).
LOGIN_HAND_OVER_S = 2.5
#: How long the answer to the password may take - PAM's session modules
#: (update-motd, a home folder mounted, sssd) run before the prompt (s).
LOGIN_VERDICT_S = 45.0
#: After the login the output is still redacted this long / this much (a
#: late echo, a password the user types again), then the password is
#: forgotten.
REDACT_TAIL_S = 3.0
#: The server quiet this long after the password (still checking it): the
#: terminal shows "(password sent automatically)" (s).
PASSWORD_NOTE_S = 0.5
#: After the password the login sent itself, typed keys are dropped until
#: the login ends at a shell prompt, or a question known for sure (its word:
#: password, code, token, OTP, verification, PIN - or [y/n]) has stood still
#: this long (TelnetChannel.gate_filter): a spinner, a notice in pieces or a
#: split TCP segment never counts as asked (s).
ANSWER_QUIET_S = 0.5
#: ... and in any case this long after the password: a server that shows no
#: prompt of any known shape still gets its keys (s).
KEY_GATE_MAX_S = 30.0
#: For this long after the password the login sent itself, a typed line that
#: is the password, or a tail of it of PASSWORD_TAIL_MIN characters or more,
#: is not sent (the password typed again, at the shell): see
#: TelnetChannel.gate_filter (s).
PASSWORD_BELT_S = 60.0
PASSWORD_TAIL_MIN = 4
#: ... and a line within PASSWORD_TYPOS edits (Levenshtein) of the password
#: or a tail of it PASSWORD_TYPO_MIN characters or longer: a typo left in.
PASSWORD_TYPOS = 2
PASSWORD_TYPO_MIN = 8
#: A dropped key's notice is said again after this long (s).
KEY_GATE_NOTICE_S = 5.0
REDACT_TAIL_BYTES = 64 * 1024
#: The start line's marker must be back in the output this soon (s), else it
#: went to something else than the shell, and the terminal says so.
START_CONFIRM_S = 5.0
#: What ends a typed line for Apply now (Enter, Ctrl+C, Ctrl+U).
_LINE_ENDS = (b"\r", b"\n", b"\x03", b"\x15")
#: The start of every start line: a blank (kept out of the history by
#: ignorespace) and an expansion csh/tcsh refuses to parse - it then runs
#: nothing of the line.
_START_GUARD = b' : "${HISTFILE-}"; '
#: Seconds a send may make no progress before the connection counts as lost.
SEND_TIMEOUT = 30.0

_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][A-Za-z0-9]|\x1b[=>]")


class ShellEnded(ConnectionResetError):
    """The shell's connection went away (said in the terminal)."""


def _visible_keep_cr(text: str) -> str:
    """*text* for the login's prompt check: ANSI sequences out, CR kept (a
    line redrawn after a CR is what the terminal shows last)."""
    return _ANSI.sub("", text)


def _visible(text: str) -> str:
    """*text* as a prompt check reads it: no ANSI sequences, no CR."""
    return _ANSI.sub("", text).replace("\r", "")


def _enter(lines: bytes) -> bytes:
    """Start lines as typed: each line ends with Enter (CR), as a key press."""
    return lines.replace(b"\r\n", b"\n").replace(b"\n", b"\r")


# ---------------------------------------------------------------------------
# What opens the shells of one backend
# ---------------------------------------------------------------------------


class ShellOpener:
    """The shells of one live backend - what a terminal pane holds in place
    of an SSH transport (``transport`` there): :meth:`is_active` and the
    session it makes. One per backend (:func:`opener_for`), so the places a
    backend is open on group into one New Shell entry. Holds the backend
    weakly: a closed file pane's session is not kept alive by a menu."""

    kind = ""
    #: core.backend_registry's protocol id of the backend.
    protocol = ""
    #: Cleartext whatever the profile says (Telnet, rlogin).
    always_cleartext = False
    #: Edited here, sent a line at a time (WinRM: no pty).
    line_mode = False
    #: The history mode the shell has whatever was chosen (None: the choice).
    fixed_history: str | None = None
    #: Whether the shell can start in a folder.
    takes_folder = True
    #: Not yet tried against a real server (said in the terminal's tooltip).
    preview = False

    def __init__(self, backend) -> None:
        self._ref = weakref.ref(backend)

    @property
    def backend(self):
        return self._ref()

    def is_active(self) -> bool:
        """Whether the backend is still open (attributes only, no network)."""
        backend = self.backend
        if backend is None:
            return False
        try:
            return bool(self._backend_open(backend))
        except Exception:  # noqa: BLE001 - a broken backend has no shell
            return False

    def _backend_open(self, backend) -> bool:  # pragma: no cover - per kind
        return True

    def title(self) -> str:
        """What the shell is called in a terminal's title ("Telnet")."""
        return self.kind

    def short_tip(self) -> str:
        """One line for a menu entry's tooltip: how the shell is opened."""
        return ""

    def security(self):
        """How the shell's connection is protected (core.conn_security)."""
        from core import conn_security as CS

        backend = self.backend
        info = CS.of_backend(backend) if backend is not None else CS.UNKNOWN
        if self.always_cleartext and info.level != CS.LEVEL_CLEARTEXT:
            info = CS.SecurityInfo(CS.LEVEL_CLEARTEXT, tr(
                "{shell} – cleartext – anyone on the network can read it").format(
                    shell=self.title()))
        return info

    def unencrypted(self) -> bool:
        from core import conn_security as CS

        return self.security().level == CS.LEVEL_CLEARTEXT

    def folder_problem(self, folder: str) -> str:
        """Why the shell cannot be sent to *folder* ("" when it can)."""
        if not self.takes_folder:
            return ""
        from core.terminal_here import remote_cd_command

        try:
            remote_cd_command(folder)
        except ValueError as exc:
            return str(exc)
        return ""

    def start_lines(self, history_mode: str | None, folder: str | None) -> tuple[bytes, bytes]:
        """(what to type into the fresh shell - the history mode's script and
        a ``cd`` - and a line for the terminal when the folder cannot be
        sent). A POSIX shell by default."""
        from core import shell_history as SH
        from core.terminal_here import remote_cd_command

        lines = SH.script(history_mode) if SH.valid(history_mode) else b""
        notice = b""
        if folder and self.takes_folder:
            try:
                lines += remote_cd_command(folder)
            except ValueError as exc:
                log.warning("%s terminal: not changing folder: %s", self.kind, exc)
                notice = _notice(tr("The shell stays in the login folder: the folder's name "
                                    "cannot be sent to it safely."))
        return _enter(lines), notice

    def channel(self, rows: int, cols: int, folder: str | None) -> "ShellChannel":
        raise NotImplementedError

    def session(self, *, rows: int = 24, cols: int = 80, initial_dir: str | None = None,
                history: str | None = None) -> "RemoteTerminalSession":
        """A new terminal session (not started)."""
        return RemoteTerminalSession(self, rows=rows, cols=cols, initial_dir=initial_dir,
                                     history=history)


#: Shown (dim) right after the password prompt the login answered.
_PASSWORD_SENT_NOTE = b"\x1b[2m%s\x1b[22m"


def _notice(text: str) -> bytes:
    return ("\r\n--- " + text + " ---\r\n").encode("utf-8", "replace")


class ShellChannel:
    """One shell's connection, driven from the session's threads: open()
    and recv() on its reader, send() / resize() on its writer, close()
    from anywhere (it ends a waiting recv)."""

    #: Whether the shell's prompt was seen at the end of open() (True), is
    #: to be watched for in the output (None) or will not be (False).
    prompt_seen: bool | None = True
    #: Output of the login, shown first (open() fills it).
    login_output: bytes = b""
    #: Where a channel puts its login's output as it arrives (the session
    #: sets it; a channel that does not use it fills login_output).
    stream = None
    #: When the user typed first, or None (the session sets it): an
    #: automatic login or prompt wait gives the keyboard back soon after.
    first_key = None
    #: When the user typed last, or None (the session sets it).
    last_key = None
    #: The automatic part ended at the prompt of a POSIX shell ($ # %): the
    #: start lines may go there (ADB: its sh, always).
    posix_prompt = True
    #: Keys typed during the automatic part must not go out: they would
    #: answer a password prompt (set by open()).
    drop_typed = False
    #: Keys typed at the password prompt the login answered itself must not
    #: go out: most likely the password (set by open()).
    drop_line = False

    def open(self) -> None:
        raise NotImplementedError

    def recv(self, timeout: float) -> bytes | None:
        """Output (b"" for none yet); None once the shell has ended."""
        raise NotImplementedError

    def send(self, data: bytes) -> None:
        raise NotImplementedError

    def end_input(self) -> None:
        """No more input (Ctrl+D on an empty line, line mode)."""

    def resize(self, rows: int, cols: int) -> None:
        pass

    def close(self) -> None:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# The session a terminal drives
# ---------------------------------------------------------------------------


class RemoteTerminalSession:
    """A shell over one of :data:`KINDS` - the interface of
    ui.terminal_widget.SSHTerminalSession (see the module)."""

    def __init__(self, opener: ShellOpener, *, rows: int = 24, cols: int = 80,
                 initial_dir: str | None = None, history: str | None = None) -> None:
        from core import shell_history as SH

        self._opener = opener
        self.kind = opener.kind
        self._size = (max(1, int(rows)), max(1, int(cols)))
        self._initial_dir = initial_dir
        #: What the shell keeps of its history (core.shell_history); the
        #: opener's own where the shell decides (WinRM, IOS).
        self.history_mode = opener.fixed_history or (history if SH.valid(history) else None)
        self._lock = threading.Condition()
        self._out: deque[bytes] = deque()
        self._out_size = 0
        self._pending = bytearray()
        self._resize_due = False
        self._end_input = False
        self._channel: ShellChannel | None = None
        #: True while the connection and login run (the pane counts the
        #: session as active meanwhile; input waits).
        self._starting = False
        self._start_error: BaseException | None = None
        self._running = False
        self._closed = False
        #: The history mode and start folder could not be applied (no shell
        #: prompt recognised): the terminal's title and status bar say so,
        #: and Apply now (apply_start_lines) sends them when the user asks.
        self.start_lines_dropped = False
        self._dropped_lines = b""
        #: When the user typed first (the automatic login waits for no key
        #: longer than core.telnet_client.KEYS_WAIT_S).
        self._first_key_at: float | None = None
        self._last_key_at: float | None = None
        #: The user has typed into a line not ended since (see write()).
        self._line_open = False
        #: When the key gate's notice was said last (_keys_dropped).
        self._gate_said_at = float("-inf")
        #: The start line's marker, the time it must be back by, the output
        #: looked at for it, and the lines for Apply now when it is not.
        self._marker = b""
        self._confirm_until: float | None = None
        self._confirm_seen = b""
        self._last_lines = b""
        self._send_lock = threading.Lock()
        # Line mode (WinRM): the line being typed, and the decoder of the keys.
        self._line: list[str] = []
        self._keys = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._escape = ""

    # -- the interface ---------------------------------------------------
    @property
    def is_active(self) -> bool:
        if self._closed:
            return False
        if self._starting or self._start_error is not None:
            return True
        with self._lock:
            return self._running or bool(self._out)

    @property
    def opener(self) -> ShellOpener:
        return self._opener

    def start(self) -> None:
        """Connect and log in on a thread of the session's own; return at once."""
        from core import shell_history as SH

        if self.history_mode is None:
            self.history_mode = SH.default_mode(remote=True)
        if self._starting or self._running:
            return
        self._starting = True
        self._start_error = None
        _LIVE.add(self)
        try:
            threading.Thread(target=self._run, name=f"{self.kind}-shell", daemon=True).start()
        except RuntimeError as exc:
            self._starting = False
            self._start_error = exc

    def wait_started(self, seconds: float = 10.0) -> bool:
        """Wait (here) until the shell runs or failed - tests, scripts."""
        end = time.monotonic() + seconds
        while self._starting and time.monotonic() < end:
            time.sleep(0.01)
        return self._running

    def read(self, size: int = 4096) -> bytes:
        return self.read_ready(size)

    def read_ready(self, size: int = 64 * 1024) -> bytes:
        """What the shell printed, up to *size* bytes, without waiting."""
        if self._closed:
            return b""
        if not self._starting and self._start_error is not None:
            error, self._start_error = self._start_error, None
            return _notice(tr("The shell could not be opened: {error}").format(
                error=_describe(error)))
        with self._lock:
            if not self._out:
                return b""
            parts: list[bytes] = []
            taken = 0
            while self._out and taken < size:
                head = self._out.popleft()
                if taken + len(head) > size:
                    cut = size - taken
                    self._out.appendleft(head[cut:])
                    head = head[:cut]
                parts.append(head)
                taken += len(head)
            self._out_size -= taken
            self._lock.notify_all()
        return b"".join(parts)

    def write(self, data: bytes) -> None:
        """Typed or pasted input; never waits (a bounded queue)."""
        if self._closed or not data:
            return
        if not self._starting and not self._running:
            return
        gate = getattr(self._channel, "gate_filter", None)
        if callable(gate):
            # (Telnet, after the password the login sent: keys dropped until
            # the server asks for input, and a line that is the password
            # typed again never goes - not counted as typing either)
            data, dropped, password_line = gate(data)
            if dropped:
                self._keys_dropped(dropped)
            if password_line:
                self._password_line_dropped()
            if not data:
                return
        self._accept_typed(data)

    def _accept_typed(self, data: bytes) -> None:
        """Typed input the key gate let through (any thread)."""
        if self._closed or not data:
            return
        self._last_key_at = time.monotonic()
        if self._first_key_at is None:
            self._first_key_at = self._last_key_at
        if self._opener.line_mode:
            self._edit_line(data)
            return
        with self._lock:
            # A line typed and not ended (Enter, Ctrl+C, Ctrl+U): Apply now
            # must not add to it - the shell would run the user's half line.
            self._line_open = not data.endswith(_LINE_ENDS)
            self._queue(data)

    def _keys_dropped(self, count: int) -> None:
        """Keys the key gate dropped: said (once, again after a while)."""
        now = time.monotonic()
        if now - self._gate_said_at < KEY_GATE_NOTICE_S:
            return
        self._gate_said_at = now
        log.info("%s terminal: %d typed bytes dropped (the server has not asked for input "
                 "since the password)", self.kind, count)
        self._put(_notice(tr(
            "Not sent: axross sent the password itself, and the server has not asked for "
            "input since – typed again, the password would run as a command and stay in the "
            "server's history. A line begun now is dropped up to its Enter.")))

    def _password_line_dropped(self) -> None:
        """The belt dropped a typed line: said each time."""
        log.info("%s terminal: a typed line that was the password was not sent", self.kind)
        self._put(_notice(tr(
            "Not sent: that line was the password (or its end), which axross sent itself – "
            "at the shell it would run as a command and stay in the server's history.")))

    def answer(self, data: bytes) -> None:
        """The terminal's own answer to the host (a cursor report): sent as
        typed input is, but it is not the user typing - an automatic login
        goes on. A line-mode shell (WinRM) has no terminal to answer for."""
        if self._closed or not data or (not self._starting and not self._running):
            return
        if self._opener.line_mode:
            return
        self._queue(data)

    def pending_input(self) -> int:
        with self._lock:
            return len(self._pending)

    def resize(self, rows: int, cols: int) -> None:
        size = (max(1, int(rows)), max(1, int(cols)))
        with self._lock:
            if size == self._size:
                return
            self._size = size
            self._resize_due = True
            self._lock.notify_all()

    def close(self) -> None:
        """End the shell; nothing here waits (the channel is closed on a thread)."""
        if self._closed:
            return
        self._closed = True
        with self._lock:
            self._running = False
            self._out.clear()
            self._out_size = 0
            self._pending.clear()
            channel = self._channel
            self._lock.notify_all()
        if channel is not None:
            _close_later(channel)
        log.info("%s terminal session closed", self.kind)

    # -- the threads -----------------------------------------------------
    def _run(self) -> None:
        rows, cols = self._size
        try:
            channel = self._opener.channel(rows, cols, self._initial_dir)
            with self._lock:
                self._channel = channel
            if self._closed:
                # Closed while the channel was made: close() found none to
                # close (rlogin's self-pipe leaked two descriptors a time).
                _close_later(channel)
                self._starting = False
                return
            # The login's output as it arrives (a dialogue it does not know
            # is the user's to see at once - Telnet), bounded as the rest.
            channel.stream = self._put_bounded
            channel.first_key = lambda: self._first_key_at
            channel.last_key = lambda: self._last_key_at
            if hasattr(channel, "line_open"):
                channel.line_open = lambda: self._line_open
                channel.on_keys = self._accept_typed
                channel.on_dropped = self._keys_dropped
                channel.on_belt = self._password_line_dropped
            channel.open()
        except BaseException as exc:  # noqa: BLE001 - said in the terminal
            log.error("%s terminal: the shell could not be opened: %s", self.kind,
                      _describe(exc))
            with self._lock:
                self._pending.clear()
                channel = self._channel
            if channel is not None:
                _close_later(channel)
            # Kept until the terminal reads it - without its frames: their
            # locals held the login's password (Telnet).
            _drop_frames(exc)
            if not self._closed:
                self._start_error = exc
            del exc
            self._starting = False
            return
        if self._closed:
            channel.close()
            self._starting = False
            return
        if channel.drop_typed:
            with self._lock:
                dropped = len(self._pending)
                self._pending.clear()
                self._line_open = False
            if dropped:
                log.info("%s terminal: %d typed bytes dropped at a password prompt", self.kind,
                         dropped)
                self._put(_notice(tr(
                    "What you typed during the login was not sent: the server is asking for "
                    "the password, and it would have been taken as one. Type it again.")))
        elif channel.drop_line:
            # Typed at the password prompt the login answered itself: the
            # password, most likely (what came after it the key gate took).
            with self._lock:
                typed = bytes(self._pending)
                self._pending.clear()
                self._line_open = False
            if typed:
                log.info("%s terminal: %d bytes typed at the password prompt dropped",
                         self.kind, len(typed))
                self._put(_notice(tr(
                    "What you typed while the server checked the password was not sent: "
                    "axross had sent the password already – typed again, it would run as a "
                    "command and stay in the server's history.")))
        lines, notice = self._opener.start_lines(self.history_mode, self._initial_dir)
        with self._lock:
            self._running = True
            if channel.login_output:
                self._put_locked(channel.login_output)
            if notice:
                self._put_locked(notice)
        self._starting = False
        log.info("%s terminal session started", self.kind)
        # One step before the user has the keyboard: the start lines (one
        # line) when the automatic login itself ended at the prompt of a
        # POSIX shell - before any key the user typed meanwhile, which waits
        # in the queue and has reached nothing yet. Else never typed (the
        # user may be anywhere by then: a heredoc, a REPL, sudo -s, a menu);
        # the title and the status bar say so and offer Apply now. A line
        # the shell did not run (a .profile question read it) is found out
        # by its marker not coming back (START_CONFIRM_S).
        self._last_lines = lines
        line = self._start_line(lines)
        if line and channel.prompt_seen is True and channel.posix_prompt:
            self._send_start(channel, line)
        elif line:
            self._dropped_lines = lines
            self._drop_start_lines()
        threading.Thread(target=self._write_loop, args=(channel,), name=f"{self.kind}-input",
                         daemon=True).start()
        self._read_loop(channel)

    def _start_line(self, lines: bytes) -> bytes:
        """*lines* (the history script, the cd) as what is typed: the
        history script as one line, then the cd and a marker the shell
        prints once the history mode is in force (HISTFILE=/dev/null) - an
        OSC string, drawn by no terminal - as a second: read after HISTFILE
        is gone, so no shell that writes each line as it reads it (zsh
        INC_APPEND_HISTORY / SHARE_HISTORY) keeps the folder or the marker.
        Without a history script (Full) just the cd, and no marker: such a
        line would stay in the history. Each line begins with a blank
        (ignorespace) and a parameter expansion csh/tcsh refuses to parse, so
        a csh runs none of it (no marker: the terminal says so). Empty when
        there is nothing to send."""
        parts = [p.strip() for p in lines.replace(b"\n", b"\r").split(b"\r") if p.strip()]
        self._marker = b""
        if not parts:
            return b""
        history = [p for p in parts if not p.startswith(b"cd ")]
        tail = [p for p in parts if p.startswith(b"cd ")]
        out = b""
        if history:
            import secrets

            token = f"axross-ok-{secrets.token_hex(6)}"
            self._marker = f"\x1b]9999;{token}\x07".encode("ascii")
            out += _START_GUARD + b"; ".join(history) + b"\r"
            tail.append(f'[ "${{HISTFILE-}}" = /dev/null ] && '
                        f"printf '\\033]9999;%s\\007' {token}".encode("ascii"))
        if tail:
            out += _START_GUARD + b"; ".join(tail) + b"\r"
        return out

    def apply_start_lines(self, cursor_line: str, after_cursor: str = "") -> str:
        """Apply now: the history mode's script and the start folder that
        could not be sent at the start - typed when the user asks, and only
        at an empty prompt of a POSIX shell: *cursor_line* (the cursor's row
        up to the cursor) ends in $, # or %, nothing but blanks follows the
        cursor (*after_cursor*), no key typed into a line not ended since
        (write()) and none waiting - never into the user's half line, a
        password prompt, a menu or a program. "" when sent, else why not."""
        from core.telnet_client import posix_prompt

        lines = self._dropped_lines
        if not lines or self._closed or not self._running:
            return tr("Nothing to apply: the shell has ended or has it already.")
        if self._line_open or self.pending_input() or after_cursor.strip():
            return tr("Apply now types only at an empty prompt: finish or clear the line you "
                      "typed first (Enter or Ctrl+U).")
        if not posix_prompt(cursor_line):
            return tr("Apply now types only at a shell's prompt ($, # or %): go to the prompt "
                      "first.")
        line = self._start_line(lines)
        self._dropped_lines = b""
        self.start_lines_dropped = False
        if self._marker:
            self._confirm_seen = b""
            self._confirm_until = time.monotonic() + START_CONFIRM_S
        self._queue(line)
        log.info("%s terminal: start lines applied by the user", self.kind)
        return ""

    def _check_confirmed(self, data: bytes) -> None:
        """The start line's marker back in the output: it ran. Not back
        within START_CONFIRM_S: something else read it (a .profile
        question) - said, and Apply now offered."""
        until = self._confirm_until
        if until is None:
            return
        seen = self._confirm_seen + data
        if self._marker and self._marker in seen:
            self._confirm_until = None
            self._confirm_seen = b""
            return
        self._confirm_seen = seen[-len(self._marker):] if self._marker else b""
        if time.monotonic() > until:
            self._confirm_until = None
            self._confirm_seen = b""
            if self._last_lines:
                self._dropped_lines = self._last_lines
                self._drop_start_lines(unconfirmed=True)

    def _drop_start_lines(self, unconfirmed: bool = False) -> None:
        """The start lines (history mode, folder) could not be sent - or,
        *unconfirmed*, were sent but not run by the shell: said in the
        terminal, and :attr:`start_lines_dropped` for the title and the
        status bar - with history Off, what is typed may land in the
        server's history."""
        from core import shell_history as SH

        self.start_lines_dropped = True
        mode = tr(SH.LABELS.get(self.history_mode or "", self.history_mode or ""))
        if unconfirmed:
            text = tr("The shell did not confirm its start line (something else may have read "
                      "it, such as a question at the login): its history mode ({mode}) and "
                      "start folder may not be applied – what you type may be kept in the "
                      "server's history.")
        else:
            text = tr("The shell's prompt was not recognised: its history mode ({mode}) and "
                      "start folder were not applied – what you type may be kept in the "
                      "server's history.")
        self._put(_notice(text.format(mode=mode)))
        log.info("%s terminal: start lines %s", self.kind,
                 "not confirmed" if unconfirmed else "not sent (no shell prompt recognised)")

    def _send_start(self, channel: ShellChannel, lines: bytes) -> None:
        if not lines:
            return
        if self._marker:
            self._confirm_seen = b""
            self._confirm_until = time.monotonic() + START_CONFIRM_S
        try:
            with self._send_lock:
                channel.send(lines)
        except Exception as exc:  # noqa: BLE001 - the read loop sees the end
            log.debug("%s terminal: start lines not sent: %s", self.kind, exc)

    def _read_loop(self, channel: ShellChannel) -> None:
        try:
            while not self._closed:
                with self._lock:
                    while self._out_size > OUTPUT_CAP and not self._closed:
                        self._lock.wait(0.5)
                if self._closed:
                    return
                data = channel.recv(RECV_SLICE)
                if data is None:
                    break
                if data:
                    self._put(data)
                tick = getattr(channel, "gate_tick", None)
                if callable(tick):
                    tick()
                self._check_confirmed(data)
        except Exception as exc:  # noqa: BLE001 - a dropped connection
            if not self._closed:
                log.info("%s terminal: connection lost: %s", self.kind, exc)
                self._put(_notice(tr("Connection lost: {error}").format(error=_describe(exc))))
        finally:
            with self._lock:
                self._running = False
                self._lock.notify_all()
            if not self._closed:
                _close_later(channel)

    def _write_loop(self, channel: ShellChannel) -> None:
        opened = self._size
        while True:
            with self._lock:
                while not (self._pending or self._resize_due or self._end_input) and \
                        self._running and not self._closed:
                    self._lock.wait(0.5)
                if self._closed or not self._running:
                    return
                data = bytes(self._pending[:64 * 1024])
                del self._pending[:len(data)]
                resize = self._resize_due or self._size != opened
                self._resize_due = False
                size = self._size
                end = self._end_input
                self._end_input = False
                self._lock.notify_all()
            try:
                if resize:
                    opened = size
                    channel.resize(*size)
                if data:
                    with self._send_lock:
                        channel.send(data)
                if end:
                    channel.end_input()
            except Exception as exc:  # noqa: BLE001 - the reader says it
                log.debug("%s terminal: input not sent: %s", self.kind, exc)
                _close_later(channel)
                return

    def _put(self, data: bytes) -> None:
        with self._lock:
            self._put_locked(data)

    def _put_bounded(self, data: bytes) -> None:
        """:meth:`_put`, waiting while OUTPUT_CAP is full (the reader's
        thread: the server waits with it) - the login's output too."""
        with self._lock:
            while self._out_size > OUTPUT_CAP and not self._closed:
                self._lock.wait(0.5)
            self._put_locked(data)

    def _put_locked(self, data: bytes) -> None:
        if self._closed or not data:
            return
        self._out.append(bytes(data))
        self._out_size += len(data)

    def _queue(self, data: bytes) -> None:
        with self._lock:
            room = max(0, INPUT_CAP - len(self._pending))
            if len(data) > room:
                log.warning("%s terminal: the remote is not reading; %d bytes of input dropped",
                            self.kind, len(data) - room)
                data = data[:room]
            self._pending += data
            self._lock.notify_all()

    # -- line mode (no pty: WinRM) ----------------------------------------
    def _edit_line(self, data: bytes) -> None:
        """Keys of a line-mode shell: edited and echoed here, a whole line
        sent on Enter. Backspace, Ctrl+U (the line), Ctrl+C (the line, said
        as ^C), Ctrl+D on an empty line (the end); escape sequences (arrow
        keys, a paste's brackets) are dropped, other control keys too."""
        echo: list[str] = []
        for char in self._keys.decode(data):
            if self._escape:
                self._escape += char
                if len(self._escape) == 2 and char not in "[O":
                    self._escape = ""
                elif len(self._escape) > 2 and "@" <= char <= "~":
                    self._escape = ""
                elif len(self._escape) > 32:
                    self._escape = ""
                continue
            if char == "\x1b":
                self._escape = char
            elif char in "\r\n":
                line = "".join(self._line)
                self._line.clear()
                echo.append("\r\n")
                self._queue((line + "\n").encode("utf-8"))
            elif char in "\x7f\x08":
                if self._line:
                    self._line.pop()
                    echo.append("\b \b")
            elif char == "\x15":
                echo.append("\b \b" * len(self._line))
                self._line.clear()
            elif char == "\x03":
                self._line.clear()
                echo.append("^C\r\n")
            elif char == "\x04":
                if not self._line:
                    with self._lock:
                        self._end_input = True
                        self._lock.notify_all()
            elif char == "\t" or ord(char) >= 0x20:
                self._line.append(char)
                echo.append(char)
        if echo:
            self._put("".join(echo).encode("utf-8"))


def _drop_frames(exc: BaseException) -> None:
    """Clear the frames of *exc* and its causes, and detach them."""
    import traceback

    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if current.__traceback__ is not None:
            traceback.clear_frames(current.__traceback__)
            current.__traceback__ = None
        current = current.__cause__ or current.__context__


def _describe(exc: BaseException) -> str:
    try:
        from core.user_errors import describe

        return describe(exc)
    except Exception:  # noqa: BLE001 - the raw text then
        return str(exc) or type(exc).__name__


#: The goodbyes under way (_close_later), and the sessions that are open.
_CLOSING: list[threading.Thread] = []
_CLOSING_LOCK = threading.Lock()
_LIVE: "weakref.WeakSet[RemoteTerminalSession]" = weakref.WeakSet()


def _close_later(channel: ShellChannel) -> threading.Thread:
    """Close *channel* on a thread: a goodbye to the server may wait."""

    def close() -> None:
        try:
            channel.close()
        except Exception:  # noqa: BLE001 - only a clean-up
            log.debug("closing a terminal channel failed", exc_info=True)

    thread = threading.Thread(target=close, name="shell-close", daemon=True)
    with _CLOSING_LOCK:
        _CLOSING[:] = [t for t in _CLOSING if t.is_alive()]
        _CLOSING.append(thread)
    thread.start()
    return thread


def close_all(timeout: float = 2.0) -> int:
    """At the end of axross: close every remote shell still open and wait -
    at most *timeout* seconds in all - for the goodbyes under way (a WinRM
    shell's Delete; otherwise the server keeps the shell until its idle
    time-out). Returns how many did not finish in time."""
    for session in list(_LIVE):
        try:
            session.close()
        except Exception:  # noqa: BLE001 - only a clean-up
            log.debug("closing a terminal session failed", exc_info=True)
    deadline = time.monotonic() + max(0.0, timeout)
    with _CLOSING_LOCK:
        threads = list(_CLOSING)
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    left = sum(1 for t in threads if t.is_alive())
    if left:
        log.info("%d remote shell(s) still saying goodbye at the end", left)
    return left


# ---------------------------------------------------------------------------
# Telnet
# ---------------------------------------------------------------------------

OPT_BINARY = 0


def _telnet_transport_class():
    """A terminal's Telnet connection: core.telnet_client's transport (its
    connect: host check, proxy, IP version) with a terminal's negotiation
    and the bytes as they come."""
    from core import telnet_client as TC

    class TerminalTelnet(TC._TelnetTransport):
        #: Options this end does when asked, and those it asks the server to.
        OURS = frozenset({TC.OPT_SGA, TC.OPT_TTYPE, TC.OPT_NAWS, OPT_BINARY})
        THEIRS = frozenset({TC.OPT_ECHO, TC.OPT_SGA, OPT_BINARY})

        def __init__(self, host, port, *, rows, cols, proxy, address_family):
            self._rows, self._cols = int(rows), int(cols)
            self._us: set[int] = set()
            self._him: set[int] = set()
            self._refused: set[tuple[int, int]] = set()
            self._send_lock = threading.Lock()
            #: Negotiation answers not sent yet (see _answer): the reader
            #: thread never waits for the socket or for a sender.
            self._answers = bytearray()
            self._answers_lock = threading.Lock()
            #: The last typed piece ended in CR (sent as CR NUL).
            self._cr_sent = False
            super().__init__(host, port, proxy=proxy, naws_width=cols, naws_height=rows,
                             address_family=address_family)

        # -- negotiation (RFC 854 / 855 / 1073 / 1091) -----------------------
        def _handle_option(self, cmd: int, opt: int) -> None:
            if cmd == TC.DO:
                if opt in self.OURS:
                    if opt not in self._us:
                        self._us.add(opt)
                        self._answer(bytes([TC.IAC, TC.WILL, opt]))
                    if opt == TC.OPT_NAWS:
                        self._send_naws()
                else:
                    self._refuse(TC.WONT, opt)
            elif cmd == TC.DONT:
                if opt in self._us:
                    self._us.discard(opt)
                    self._answer(bytes([TC.IAC, TC.WONT, opt]))
            elif cmd == TC.WILL:
                if opt in self.THEIRS:
                    if opt not in self._him:
                        self._him.add(opt)
                        self._answer(bytes([TC.IAC, TC.DO, opt]))
                else:
                    self._refuse(TC.DONT, opt)
            elif cmd == TC.WONT:
                if opt in self._him:
                    self._him.discard(opt)
                    self._answer(bytes([TC.IAC, TC.DONT, opt]))

        def _refuse(self, answer: int, opt: int) -> None:
            # Once per option: a server that asks again and again gets no loop.
            if (answer, opt) not in self._refused:
                self._refused.add((answer, opt))
                self._answer(bytes([TC.IAC, answer, opt]))

        def _handle_subneg(self, data: bytes) -> None:
            if len(data) >= 2 and data[0] == TC.OPT_TTYPE and data[1] == 1:  # SEND
                self._answer(bytes([TC.IAC, TC.SB, TC.OPT_TTYPE, 0]) + TERM.encode("ascii")
                              + bytes([TC.IAC, TC.SE]))

        def _send_naws(self) -> None:
            cols, rows = min(self._cols, 0xFFFF), min(self._rows, 0xFFFF)
            payload = bytes([cols >> 8, cols & 0xFF, rows >> 8, rows & 0xFF])
            payload = payload.replace(b"\xff", b"\xff\xff")  # (IAC doubled inside SB)
            self._answer(bytes([TC.IAC, TC.SB, TC.OPT_NAWS]) + payload
                          + bytes([TC.IAC, TC.SE]))

        def set_size(self, rows: int, cols: int) -> None:
            self._rows, self._cols = int(rows), int(cols)
            if TC.OPT_NAWS in self._us:
                self._send_naws()

        @property
        def naws(self) -> bool:
            return TC.OPT_NAWS in self._us

        # -- the bytes -------------------------------------------------------
        def _answer(self, data: bytes) -> None:
            """A negotiation answer (or a window size): queued, then sent as
            far as the socket takes it now - never waited for. The reader
            thread answers; a sender waiting for room under the send lock (a
            big paste) held it there up to SEND_TIMEOUT, nothing was read
            meanwhile, and a server waiting to write its output then never
            read the paste either: "Connection lost" after 30 s. What does
            not go now goes before the next typed input (_send_all), or on
            the reader's next round (recv_data)."""
            with self._answers_lock:
                self._answers += data
            self._flush_answers()

        def _flush_answers(self) -> None:
            """Send queued answers without waiting: only when no one sends
            (never inside typed input), only what the socket takes now."""
            if not self._answers or not self._send_lock.acquire(blocking=False):
                return
            try:
                self._send_answers_locked(wait=False)
            except OSError:
                pass  # (the reader sees the end)
            finally:
                self._send_lock.release()

        def _send_answers_locked(self, *, wait: bool, timeout: float = SEND_TIMEOUT) -> None:
            """The queued answers onto the socket (the send lock held): all of
            them, waiting for room (*wait*), or as far as it takes them now -
            a part sent leaves its rest first in line."""
            with self._answers_lock:
                pending = bytes(self._answers)
                self._answers.clear()
            if not pending:
                return
            view = memoryview(pending)
            try:
                if wait:
                    self._send_view_locked(view, timeout)
                    view = view[len(view):]
                else:
                    try:
                        sent = self._sock.send(view)
                    except BlockingIOError:
                        sent = 0
                    view = view[sent:]
            finally:
                if view:
                    with self._answers_lock:
                        self._answers[:0] = view

        def _send_all(self, data: bytes, timeout: float = SEND_TIMEOUT) -> None:
            """Send on the non-blocking socket, waiting for room (never
            reading: the reader thread reads); one sender at a time, so a
            negotiation answer never lands inside typed input (queued
            answers go first)."""
            with self._send_lock:
                try:
                    self._send_answers_locked(wait=True, timeout=timeout)
                except (OSError, ValueError) as exc:
                    self._closed = True
                    raise OSError(f"Send failed: {exc}") from exc
                self._send_view_locked(memoryview(data), timeout)
                try:
                    # (an answer queued while this waited for room: now)
                    self._send_answers_locked(wait=False)
                except OSError:
                    pass  # (the reader sees the end)

        def _send_view_locked(self, view, timeout: float) -> None:
            from core.posix_compat import wait_io

            deadline = time.monotonic() + timeout
            try:
                while view:
                    if self._closed:
                        raise OSError("Transport closed")
                    try:
                        sent = self._sock.send(view)
                    except BlockingIOError:
                        sent = 0
                    if sent:
                        view = view[sent:]
                        deadline = time.monotonic() + timeout
                        continue
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError(f"Telnet send: no progress for {timeout:.0f} s")
                    wait_io((), [self._sock], timeout=min(remaining, 0.5))
            except (OSError, ValueError) as exc:
                self._closed = True
                raise OSError(f"Send failed: {exc}") from exc

        def send_input(self, data: bytes) -> None:
            """Typed input: IAC doubled; a CR not followed by LF is CR NUL
            outside BINARY (RFC 854)."""
            if not data:
                return
            data = data.replace(b"\xff", b"\xff\xff")
            if OPT_BINARY not in self._us:
                if self._cr_sent and data.startswith(b"\n"):
                    # The LF of a CR LF split between two pieces: its CR
                    # went out as CR NUL - a line end already.
                    data = data[1:]
                self._cr_sent = data.endswith(b"\r")
                data = re.sub(rb"\r(?!\n)", b"\r\x00", data)
            if data:
                self.send_raw(data)

        def recv_data(self, timeout: float) -> bytes | None:
            """What the server sent (negotiation handled), b"" for nothing
            yet, None once it closed the connection."""
            from core.posix_compat import wait_io

            self._flush_answers()  # (what an earlier round could not send)
            if self._early:
                raw, self._early = self._early, b""
            else:
                if self._closed:
                    return None
                try:
                    ready, _ = wait_io([self._sock], timeout=max(0.0, timeout))
                except (ValueError, OSError):
                    self._closed = True
                    return None
                if not ready:
                    return b""
                try:
                    raw = self._sock.recv(65536)
                except BlockingIOError:
                    return b""
                except OSError as exc:
                    self._closed = True
                    raise ShellEnded(f"Telnet: {exc}") from exc
                if not raw:
                    self._closed = True
                    return None
            data, self._buffer = self._negotiate(self._buffer + raw)
            self._flush_answers()
            return data

        def shut(self) -> None:
            import socket

            self._closed = True
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._sock.close()
            except OSError:
                pass

    return TerminalTelnet


def _peer_address(backend) -> str:
    """The IP address the file session's Telnet connection reached ("" when
    it has none open)."""
    transport = getattr(backend, "_transport", None)
    sock = getattr(transport, "_sock", None)
    if sock is None or getattr(transport, "closed", True):
        return ""
    try:
        peer = sock.getpeername()
    except (OSError, TypeError):
        return ""
    return peer_host(peer)


def peer_host(peer) -> str:
    """The host of a socket address, as a connect takes it again: an IPv6
    link-local address with its zone (``fe80::1%eth0``) - getpeername()
    hands the zone out apart, in the scope id."""
    try:
        host = str(peer[0])
    except (IndexError, TypeError):
        return ""
    scope = peer[3] if isinstance(peer, tuple) and len(peer) >= 4 else 0
    if scope and "%" not in host:
        import socket

        try:
            host = f"{host}%{socket.if_indextoname(scope)}"
        except OSError:
            host = f"{host}%{scope}"
    return host


from core.vt_screen import BACKSPACE as _BACKSPACE  # noqa: E402 - beside its user
from core.vt_screen import DRAWN as _DRAWN  # noqa: E402
from core.vt_screen import INVISIBLE as _INVISIBLE  # noqa: E402
from core.vt_screen import VTTokenizer  # noqa: E402

#: What a password is shown as: eight stars, then the rest of the line
#: erased (CSI K) - a partial echo it was drawn over goes too, and the
#: password's length shows nowhere.
REDACTED = b"********\x1b[K"
_REDACTED_TEXT = REDACTED.decode("ascii")
#: Held characters of a possible password at most: the password's length
#: times this plus REDACT_HOLD_SLACK (what a server puts between them).
REDACT_HOLD_FACTOR = 4
REDACT_HOLD_SLACK = 4096


def _failure(secret: str) -> list[int]:
    """KMP's failure function of *secret* (computed once per password)."""
    fail = [0] * len(secret)
    k = 0
    for i in range(1, len(secret)):
        while k and secret[i] != secret[k]:
            k = fail[k - 1]
        if secret[i] == secret[k]:
            k += 1
        fail[i] = k
    return fail


class Redactor:
    """The password blanked in a stream of terminal output, wherever and in
    whatever pieces it arrives - decided by the terminal's own parser
    (core.vt_screen.VTTokenizer, kept in step with the screen by a test),
    in time linear in the output (KMP over the drawn characters, a deque
    of held ones):

    * matched on what the terminal draws: escape sequences and strings,
      controls that draw nothing, C1, combining marks are skipped;
    * a backspace takes back the last character of a match under way, or
      a wrong one typed over it (an overwrite, a redraw);
    * replaced in the output as it came, so what was inside the match goes
      with it; the blank erases the rest of the line (a partial echo drawn
      before a CR goes too);
    * what could still become the password is held until more output shows
      it is not - never let out by a clock; a held run of at least half the
      password that is broken off is shown blanked; every occurrence, also
      the user name when it is the password.

    Not covered: an echo in other letters or case, a partly masked one, one
    redrawn by cursor moves, or held past the cap a hostile server can
    exceed (REDACT_HOLD_FACTOR).
    """

    def __init__(self, secret: bytes) -> None:
        self._secret = bytes(secret).decode("utf-8", "replace")
        self._fail = _failure(self._secret) if self._secret else []
        self._half = max(1, (len(self._secret) + 1) // 2)
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._tok = VTTokenizer()
        self._out: list[str] = []
        self._held: deque[str] = deque()   # from the first matched character on
        self._starts: deque[int] = deque()  # stream positions of its matched characters
        self._base = 0                     # stream position of _held[0]
        self._pos = 0                      # stream position of the next character
        self._pend: str | None = None      # a drawn character off the match, judged next
        self._pend_pos = 0

    # -- the interface ---------------------------------------------------
    def feed(self, data: bytes) -> bytes:
        """What of the output so far can be shown now (redacted)."""
        text = self._decoder.decode(data)
        if not self._secret:
            return text.encode("utf-8")
        if not self._starts and self._tok.ground and \
                self._secret[0] not in text and "\x1b" not in text and "\x08" not in text:
            self._out.append(text)  # (nothing in it could start it, or change state)
            self._pos += len(text)
            return self._ready()
        for ch in text:
            self._take(ch)
        self._cap()
        return self._ready()

    def flush(self) -> bytes:
        """Everything left: a held run that is at least half the password is
        shown blanked, a shorter one (a prompt that happens to begin like it)
        as it is."""
        tail = self._decoder.decode(b"", final=True)
        if not self._secret:
            return tail.encode("utf-8")
        for ch in tail:
            self._take(ch)
        if self._pend is not None:
            self._resolve()
        if self._starts:
            self._release(blank=len(self._starts) >= self._half)
        return self._ready()

    def drop(self) -> None:
        self._secret = ""
        self._fail = []
        self._held.clear()
        self._starts.clear()

    # -- one character -----------------------------------------------------
    def _take(self, ch: str) -> None:
        kind = self._tok.kind(ch)
        pos = self._pos
        self._pos += 1
        if self._pend is not None:
            if kind == _BACKSPACE:  # the wrong character is taken back
                self._pend = None
                self._held.append(ch)
                return
            if kind == _INVISIBLE:
                self._held.append(ch)
                return
            self._resolve()
        if kind == _DRAWN:
            state = len(self._starts)
            if state and self._secret[state] != ch:
                # Off the password: one character of patience - a backspace
                # next takes it back.
                self._pend = ch
                self._pend_pos = pos
                self._held.append(ch)
                return
            self._advance(ch, pos)
        elif kind == _BACKSPACE:
            self._sink(ch)
            if self._starts:
                self._starts.pop()
                if not self._starts:
                    self._release(blank=False)
        else:
            # Drawn nothing, or a move (CR, LF, TAB, ESC 8 ...): no break - a
            # password drawn on both sides of one is blanked whole, the safe
            # side. (A move after a wrong character ends its patience: a
            # backspace then no longer takes it back on the screen.)
            self._sink(ch)

    def _sink(self, ch: str) -> None:
        (self._held if self._starts else self._out).append(ch)

    def _resolve(self) -> None:
        """A drawn character off the match, not taken back: the match breaks
        there (KMP goes on with what still can be the password)."""
        ch, pos = self._pend, self._pend_pos
        self._pend = None
        self._mismatch(ch, pos)

    def _mismatch(self, ch: str, pos: int) -> None:
        """*ch* (already held, at stream position *pos*) breaks the match:
        what can no longer be the password is let out - blanked when it is
        half the password or more - and the match goes on with the longest
        part that still can."""
        secret = self._secret
        state = len(self._starts)
        kept = state
        while kept and secret[kept] != ch:
            kept = self._fail[kept - 1]
        dropped = state - kept
        cut = self._starts[dropped] if kept else pos
        released = [self._held.popleft() for _ in range(cut - self._base)]
        self._out.append(_REDACTED_TEXT if dropped >= self._half else "".join(released))
        self._base = cut
        for _ in range(dropped):
            self._starts.popleft()
        if kept:
            self._extend(pos)
        elif secret[0] == ch:
            self._starts.append(pos)
            self._base = pos
            if len(secret) == 1:
                self._complete()
        else:
            self._release(blank=False)

    def _advance(self, ch: str, pos: int) -> None:
        if self._secret[len(self._starts)] == ch:
            if not self._starts:
                self._base = pos
            self._held.append(ch)
            self._extend(pos)
        else:
            self._out.append(ch)

    def _extend(self, pos: int) -> None:
        self._starts.append(pos)
        if len(self._starts) == len(self._secret):
            self._complete()

    def _complete(self) -> None:
        self._held.clear()
        self._starts.clear()
        self._out.append(_REDACTED_TEXT)

    def _release(self, *, blank: bool) -> None:
        if blank:
            self._out.append(_REDACTED_TEXT)
        else:
            self._out.append("".join(self._held))
        self._held.clear()
        self._starts.clear()
        self._pend = None

    def _cap(self) -> None:
        """A held run kept open by filler (NULs between its characters):
        bounded - past the limit shown, blanked when it is half the password
        or more."""
        if self._starts and len(self._held) > \
                REDACT_HOLD_FACTOR * len(self._secret) + REDACT_HOLD_SLACK:
            self._release(blank=len(self._starts) >= self._half)

    def _ready(self) -> bytes:
        out = "".join(self._out).encode("utf-8")
        self._out.clear()
        return out


def _edits_within(a: bytes, b: bytes, most: int) -> bool:
    """Whether *a* becomes *b* with at most *most* single-character edits
    (Levenshtein; banded - a password is short)."""
    if abs(len(a) - len(b)) > most:
        return False
    previous = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        current = [i] + [0] * len(b)
        low = max(1, i - most)
        high = min(len(b), i + most)
        for j in range(1, len(b) + 1):
            if j < low or j > high:
                current[j] = most + 1
                continue
            current[j] = min(previous[j] + 1, current[j - 1] + 1,
                             previous[j - 1] + (x != b[j - 1]))
        if min(current) > most:
            return False
        previous = current
    return previous[-1] <= most


def _near_substring(typed: bytes, pw: bytes, most: int) -> bool:
    """Whether *typed* is within *most* edits of some stretch of *pw*
    (Sellers' approximate matching: a match may start anywhere)."""
    previous = [0] * (len(pw) + 1)
    for i, x in enumerate(typed, 1):
        current = [i] + [0] * len(pw)
        for j in range(1, len(pw) + 1):
            current[j] = min(previous[j] + 1, current[j - 1] + 1,
                             previous[j - 1] + (x != pw[j - 1]))
        previous = current
    return min(previous) <= most


def _may_become_password(line: bytes, pw: bytes) -> bool:
    """The belt holds a line's keys while this is true: the line is a
    stretch of the password - or, PASSWORD_TAIL_MIN characters on, one
    within PASSWORD_TYPOS edits of one (a typo, it may still become the
    password with a typo left in: _password_like)."""
    if line in pw:
        return True
    return (len(pw) >= PASSWORD_TYPO_MIN and len(line) >= PASSWORD_TAIL_MIN
            and _near_substring(line, pw, PASSWORD_TYPOS))


def _password_like(typed: bytes, pw: bytes) -> bool:
    """The belt's test (TelnetChannel._belt_hit), without the prompt."""
    if not typed or not pw:
        return False
    if typed == pw or (len(typed) >= PASSWORD_TAIL_MIN and pw.endswith(typed)):
        return True
    if len(pw) < PASSWORD_TYPO_MIN or len(typed) < PASSWORD_TYPO_MIN - PASSWORD_TYPOS:
        return False
    # (the password or a tail of it, a typo or two left in)
    return any(_edits_within(typed, pw[start:], PASSWORD_TYPOS)
               for start in range(len(pw) - PASSWORD_TYPO_MIN + 1))


class TelnetChannel(ShellChannel):
    """A Telnet terminal: its own connection, logged in with the file
    session's credentials (read from it in :meth:`open`, never kept)."""

    def __init__(self, opener: "TelnetOpener", rows: int, cols: int) -> None:
        self._opener = opener
        self._rows, self._cols = rows, cols
        self._t = None
        self.prompt_seen = None
        self.login_output = b""
        #: Where the login's output goes as it arrives (the session's screen;
        #: None: kept in login_output for the end of open()).
        self.stream = None
        self._closed = False
        #: Blanks the password in what is shown, for the login and a tail
        #: after it (None afterwards): the only other place it is kept.
        self._redactor: Redactor | None = None
        self._tail_until = (0.0, 0)
        # The key gate (gate_filter): when the password went out (None: not
        # yet - no gate), whether it is open, whether the rest of a line
        # typed while it was shut is still being dropped (up to its Enter),
        # and the server's output since (its tail, when it last came).
        self._gate_lock = threading.Lock()
        self._gate_from: float | None = None
        self._gate_open = True
        self._dropping_line = False
        self._out_at = 0.0
        self._out_tail = ""
        self._gate_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        #: Whether a line the session holds was being typed when the
        #: password went out (set by the session).
        self.line_open = None
        #: Keys typed at a question that has not stood still yet (gate_tick),
        #: and where gate_tick hands them (the session sets these).
        self._held = bytearray()
        self.on_keys = None
        self.on_dropped = None
        self.on_belt = None
        # The belt (PASSWORD_BELT_S): the password the login sent, until
        # then; the line typed so far while it may still become a tail of
        # it (held, not sent), or None while it cannot; the line as the
        # shell has it once its keys went (None: not known).
        self._belt: bytearray | None = None
        self._belt_until = 0.0
        self._belt_line: bytearray | None = bytearray()
        self._belt_sent: bytearray | None = bytearray()

    def gate_filter(self, data: bytes) -> tuple[bytes, int, bool]:
        """Typed *data* through the key gate and the belt: (what goes out
        now, how many bytes were dropped, whether a line that was the
        password or a tail of it was dropped).

        The gate: after the password the login sent itself, every typed key
        is dropped - and the rest of its line, up to and including Enter -
        until the login ends at a shell prompt (_open_gate_now), or a
        question known for sure (core.telnet_client.asks_question: a line
        ending in a prompt's mark, with a question's word or a [y/n] on it)
        stands at the end of the output and has stood still ANSWER_QUIET_S
        (keys typed after it go out, its answer), or KEY_GATE_MAX_S
        after the password. Typed before that, it is the password typed
        again, most likely (a slow PAM check, a notice or spinner in
        pieces): sent, the shell ran it and kept it in its history.

        The belt, for all of PASSWORD_BELT_S after the password: a typed (or
        pasted, one line) line that is the password or a tail of it
        (_password_like: also with a typo or two left in) never runs - its
        keys are held while the line may still become one and dropped at
        its Enter; one whose keys went already has its Enter sent as Ctrl+U
        - unless the server asks for a password at that moment (sudo)."""
        with self._gate_lock:
            dropped = 0
            if not self._gate_open:
                self._gate_check()
            if not self._gate_open:
                if self._question_waiting():
                    # Typed after a question showed, before it stood still:
                    # held, and sent whole once it does (gate_tick) - the
                    # start of a code typed at once is never lost.
                    self._held += data
                    return b"", 0, False
                # (the line typed last is open unless the data ends one)
                self._dropping_line = not data.endswith(_LINE_ENDS)
                return b"", len(data), False
            if self._held:
                data, self._held = bytes(self._held) + data, bytearray()
            if self._dropping_line:
                ends = [i for i in (data.find(e) for e in _LINE_ENDS) if i >= 0]
                if not ends:
                    return b"", len(data), False
                dropped = min(ends) + 1
                data = data[dropped:]
                self._dropping_line = False
            out, belt_dropped = self._belt_filter(data)
            return out, dropped, belt_dropped

    def _question_waiting(self) -> bool:
        """(locked) A question known for sure ends the output and has not
        stood still ANSWER_QUIET_S yet: keys typed now are its answer."""
        from core.telnet_client import asks_question

        return asks_question(self._out_tail)

    def gate_tick(self) -> None:
        """Keys held at a question: sent once it stood still - or, should
        the output go on so that it asks nothing any more (a notice that
        only looked like one), dropped as other keys before an answer are.
        Called by the reader loops; the keys go to on_keys, a drop to
        on_dropped, a line the belt dropped to on_belt."""
        if not self._held:
            return
        out, gone, belt = b"", 0, False
        with self._gate_lock:
            if not self._held:
                return
            if not self._gate_open:
                self._gate_check()
            if self._gate_open:
                held, self._held = bytes(self._held), bytearray()
                if self._dropping_line:
                    ends = [i for i in (held.find(e) for e in _LINE_ENDS) if i >= 0]
                    if not ends:
                        gone, held = len(held), b""
                    else:
                        gone, held = min(ends) + 1, held[min(ends) + 1:]
                        self._dropping_line = False
                out, belt = self._belt_filter(held) if held else (b"", False)
            elif not self._question_waiting():
                held, self._held = bytes(self._held), bytearray()
                gone = len(held)
                self._dropping_line = not held.endswith(_LINE_ENDS)
        if gone and callable(self.on_dropped):
            self.on_dropped(gone)
        if belt and callable(self.on_belt):
            self.on_belt()
        if out and callable(self.on_keys):
            self.on_keys(out)

    def _gate_check(self) -> None:
        """(locked) Open the gate on a settled known question or the cap."""
        from core.telnet_client import SHELL, asks_question, prompt_kind

        now = time.monotonic()
        tail = self._out_tail
        if now - self._out_at >= ANSWER_QUIET_S and (asks_question(tail)
                                                     or prompt_kind(tail) == SHELL):
            self._open_locked()
        elif now - (self._gate_from or now) >= KEY_GATE_MAX_S:
            self._gate_open = True

    def _open_locked(self) -> None:
        """(locked) Open the gate. At a question (a code, [y/n], a password
        prompt again) the line being dropped was no answer - keys typed now
        are; at a shell's prompt (or a line not known) it goes on being
        dropped up to its Enter: the password typed again, across it."""
        from core.telnet_client import asks_question

        self._gate_open = True
        if asks_question(self._out_tail):
            self._dropping_line = False

    def _belt_filter(self, data: bytes) -> tuple[bytes, bool]:
        """(locked) The belt over keys the gate let through. A line's keys
        are held while it may still become the password or a tail of it
        (_belt_line); once it cannot, they go, and the line as the shell
        has it is kept in mind (_belt_sent; None once a key moved its
        cursor): should it become one after all (a typo, then Backspace),
        its Enter goes as Ctrl+U - the shell clears the line, runs nothing,
        keeps nothing in its history."""
        pw = self._belt
        if pw is None:
            return data, False
        if time.monotonic() >= self._belt_until:
            line = bytes(self._belt_line or b"")  # (held: it goes now, as typed)
            self._end_belt()
            return line + data, False
        out = bytearray()
        gone = False
        if (data.startswith(b"\x1b[200~") and data.endswith(b"\x1b[201~")
                and (b"\r" in data or b"\n" in data)):
            # (a paste of several lines - or of one with its line end: each
            # line is checked; one that is the password drops the paste)
            lines = re.split(rb"\r\n|\r|\n", data[6:-6])
            lines[0] = bytes(self._belt_line or b"") + lines[0]
            if not self._belt_off() and any(_password_like(line, pw) for line in lines):
                self._belt_reset_line()
                return b"", True
        if b"\x1b[200~" in data and b"\r" not in data and b"\n" not in data:
            # (a paste of one line: its bracketed-paste marks are no keys that
            # move the cursor - the line is checked like typed text)
            data = data.replace(b"\x1b[200~", b"").replace(b"\x1b[201~", b"")
        for byte in data:
            ch = bytes((byte,))
            held, sent = self._belt_line, self._belt_sent
            if ch in (b"\r", b"\n"):
                if held is not None and held and self._belt_hit(held):
                    gone = True
                elif held is None and sent is not None and sent and self._belt_hit(sent):
                    gone = True
                    out += b"\x15"
                else:
                    out += (held or b"") + ch
                self._belt_reset_line()
                continue
            if ch in (b"\x03", b"\x15"):
                # (Ctrl+C / Ctrl+U: the shell drops the line - so here)
                out += ch
                self._belt_reset_line()
                continue
            if held is not None:
                if ch in (b"\x7f", b"\x08") and held:
                    held.pop()
                    continue
                if (byte >= 0x20 and byte != 0x7F and _may_become_password(bytes(held + ch), pw)
                        and not self._belt_off()):
                    held += ch
                    continue
                # (a key that edits the line, a line that is no part of the
                # password, or no shell's line: what is held goes, as typed)
                out += held
                sent = self._belt_sent = bytearray(held)
                held[:] = b"\0" * len(held)
                self._belt_line = None
            out += ch
            if sent is None:
                continue
            if ch in (b"\x7f", b"\x08"):
                if sent:
                    sent.pop()
            elif byte < 0x20:
                sent[:] = b"\0" * len(sent)
                self._belt_sent = None  # (the cursor may have moved: not known)
            else:
                sent += ch
        return bytes(out), gone

    def _belt_reset_line(self) -> None:
        for line in (self._belt_line, self._belt_sent):
            if line:
                line[:] = b"\0" * len(line)
        self._belt_line, self._belt_sent = bytearray(), bytearray()

    def _belt_hit(self, line: bytearray) -> bool:
        """*line* is the password or a tail of it - exactly, a tail of
        PASSWORD_TAIL_MIN characters or more, or within PASSWORD_TYPOS edits
        of the password or a tail of PASSWORD_TYPO_MIN or more (a typo left
        in) - and no password prompt asks for it."""
        pw = bytes(self._belt or b"")
        typed = bytes(line)
        return _password_like(typed, pw) and not self._belt_off()

    def _belt_off(self) -> bool:
        """Only a password prompt itself (sudo's) lets the password go: a
        notice with a question's word on it ("Checking password (pam_sss)")
        is no reason to, and a code or a [y/n] answer is never its tail."""
        from core.telnet_client import PASSWORD, prompt_kind

        return prompt_kind(self._out_tail) == PASSWORD

    def _end_belt(self) -> None:
        if self._belt is not None:
            self._belt[:] = b"\0" * len(self._belt)
        self._belt = None
        self._belt_reset_line()

    def _open_gate_now(self) -> None:
        """The login ended - at a shell's prompt, or handed over at a line
        it does not know (oh-my-zsh's ``➜  ~``, a question) that stood
        still: keys go out (_open_locked), held ones first."""
        with self._gate_lock:
            if not self._gate_open:
                self._open_locked()
        self.gate_tick()

    def _close_gate(self, password: str) -> None:
        line_open = self.line_open
        with self._gate_lock:
            self._gate_from = self._out_at = time.monotonic()
            self._out_tail = ""
            self._gate_open = False
            self._held = bytearray()
            self._dropping_line = bool(line_open()) if callable(line_open) else False
            self._end_belt()
            self._belt = bytearray(password.encode("utf-8"))
            self._belt_until = self._gate_from + PASSWORD_BELT_S
            self._belt_reset_line()

    def _gate_saw(self, data: bytes) -> None:
        """Server output while the gate is shut or the belt on: its time
        and its tail."""
        if not data or (self._gate_open and self._belt is None):
            return
        text = _visible_keep_cr(self._gate_decoder.decode(data))
        if text:
            self._out_tail = (self._out_tail + text)[-512:]
            self._out_at = time.monotonic()

    def open(self) -> None:
        backend = self._opener.backend
        if backend is None:
            raise OSError(errno.ENOTCONN, tr("The connection was closed."))
        name = getattr(backend, "_host", "")
        port = int(getattr(backend, "_port", 23) or 23)
        proxy = getattr(backend, "_proxy", None)
        host = name
        if proxy is None or not getattr(proxy, "enabled", False):
            # The address the file session reached, never a new DNS answer:
            # Telnet has no server identity, and the held password must go
            # to that machine only (a name pointing elsewhere since). No
            # address known (its link is down): no terminal - reconnect first.
            host = _peer_address(backend)
            if not host:
                raise OSError(errno.ENOTCONN, tr(
                    "The Telnet connection of this pane is down: reconnect it first – the "
                    "terminal logs in only at the address that connection reached."))
        self._t = _telnet_transport_class()(
            host, port, rows=self._rows, cols=self._cols, proxy=proxy,
            address_family=getattr(backend, "_address_family", "auto") or "auto")
        if self._closed:
            self._t.shut()
            raise OSError(errno.ECANCELED, "closed while connecting")
        log.info("Telnet terminal: connected to %s:%d", host, port)
        # The session's credentials, in this frame only: sent to the server
        # by the login below and dropped with it.
        user = str(getattr(backend, "_username", "") or "")
        password = str(getattr(backend, "_password", "") or "")
        del backend
        try:
            # The start lines go only when the login itself ended at a shell
            # prompt; a dialogue handed over is the user's - nothing is
            # typed for them, later neither (the terminal offers Apply now).
            self.prompt_seen = self._login(user, password)
        finally:
            del password

    def _login(self, user: str, password: str) -> bool:
        """Answer the login dialogue by core.telnet_client's rules
        (:func:`~core.telnet_client.login_dialogue`, the file session's):
        True once a shell prompt shows; False when the answer is not one it
        knows - a question waited at for LOGIN_HAND_OVER_S; the user goes
        on by hand, and nothing more is typed for them; LoginFailure for a
        refusal. What the server shows goes to the terminal as it arrives
        (:attr:`stream`), through a :class:`Redactor` that blanks the
        password wherever it shows - for the login and REDACT_TAIL_S after."""
        from core.telnet_client import login_dialogue

        t = self._t
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._redactor = Redactor(password.encode("utf-8"))
        stream = self.stream or (lambda data: None)

        def put(data: bytes) -> None:
            if data:
                stream(data)

        seen = [""]
        state: dict = {}
        from core.telnet_client import input_prompt_shown

        # The password sent: when, the text since, and whether that was said.
        sent = {"at": None, "last": 0.0, "after": "", "said": False}

        def say_sent() -> None:
            # The server quiet PASSWORD_NOTE_S after the password and asking
            # for nothing (still checking it - PAM, LDAP; a notice or not):
            # the screen says it went out, so it is not typed again.
            if sent["at"] is None or sent["said"] or input_prompt_shown(sent["after"]):
                return
            if time.monotonic() - sent["last"] >= PASSWORD_NOTE_S:
                sent["said"] = True
                put(_PASSWORD_SENT_NOTE % tr("(password sent automatically)").encode("utf-8"))

        def password_sent() -> None:
            sent["at"] = sent["last"] = time.monotonic()
            self._close_gate(password)

        def read(wait: float) -> str:
            data = t.recv_data(wait)
            if data is None:
                raise ShellEnded(tr("The server closed the connection during the login."))
            if not data:
                say_sent()
                self.gate_tick()
                return ""
            put(self._redactor.feed(data))
            self._gate_saw(data)
            self.gate_tick()
            text = _visible_keep_cr(decoder.decode(data))
            seen[0] = (seen[0] + text)[-4096:]
            if sent["at"] is not None:
                sent["after"] = (sent["after"] + text)[-256:]
                sent["last"] = time.monotonic()
            return text

        try:
            done = login_dialogue(read, t.send, user, password, timeout=LOGIN_TIMEOUT,
                                  shell_after_user=False, hand_over_after=LOGIN_HAND_OVER_S,
                                  verdict_timeout=LOGIN_VERDICT_S, first_key=self.first_key,
                                  state=state, password_sent=password_sent,
                                  last_key=self.last_key)
            from core.telnet_client import PASSWORD, posix_prompt

            self.posix_prompt = done and posix_prompt(seen[0])
            # Handed over between the user name and the password, or at a
            # password prompt not answered: keys typed meanwhile would be
            # taken as the password (a failed login, counted) - dropped.
            self.drop_typed = not done and (
                state.get("stage") == "user"
                or (state.get("stage") == "start" and state.get("prompt") == PASSWORD))
            # Typed before the password went out or while the server still
            # checked it: the password typed again, most likely - never for
            # the shell (it would run it and keep it in its history).
            self.drop_line = bool(state.get("typed_at_password"))
            # The login ended - at a shell's prompt, or handed over at a line
            # that stood still: the server asks for input - the key gate
            # opens (the rest of a line it was dropping still goes, up to
            # its Enter; the belt stays on).
            self._open_gate_now()
            return done
        finally:
            # (the password lives in this frame and the closures above only,
            # and in the redactor until REDACT_TAIL_S after the login: gone
            # then, cleared from a failure's traceback by _drop_frames)
            self._tail_until = (time.monotonic() + REDACT_TAIL_S, REDACT_TAIL_BYTES)

    def recv(self, timeout: float) -> bytes | None:
        t = self._t
        if t is None:
            return None
        data = t.recv_data(timeout)
        if data:
            self._gate_saw(data)
        redactor = self._redactor
        if redactor is None:
            return data
        # The tail after the login: still redacted (a late echo, the user's
        # own retry); then the held rest is let out and the password dropped.
        until, budget = self._tail_until
        if data is None:
            rest = redactor.flush()
            self._end_redaction()
            return rest or None
        out = redactor.feed(data)
        self._tail_until = (until, budget - len(data))
        if time.monotonic() >= until or budget - len(data) <= 0:
            out += redactor.flush()
            self._end_redaction()
        return out

    def _end_redaction(self) -> None:
        if self._redactor is not None:
            self._redactor.drop()
        self._redactor = None

    def send(self, data: bytes) -> None:
        self._t.send_input(data)

    def resize(self, rows: int, cols: int) -> None:
        if self._t is not None:
            self._t.set_size(rows, cols)

    def close(self) -> None:
        self._closed = True
        self._end_redaction()
        with self._gate_lock:
            self._end_belt()
        if self._t is not None:
            self._t.shut()


class TelnetOpener(ShellOpener):
    kind = TELNET
    protocol = "telnet"
    always_cleartext = True

    def __init__(self, backend, *, cisco: bool = False) -> None:
        super().__init__(backend)
        self.cisco = cisco
        if cisco:
            from core import shell_history as SH

            self.protocol = "cisco-telnet"
            # IOS keeps the line's commands in memory, writes no file; it
            # is not a POSIX shell: no script, no cd (its folders are axross').
            self.fixed_history = SH.SESSION
            self.takes_folder = False

    def _backend_open(self, backend) -> bool:
        # Its link up: the terminal logs in at the address that link reached
        # (TelnetChannel.open), never at a new DNS answer.
        if getattr(backend, "_closed_by_user", False):
            return False
        transport = getattr(backend, "_transport", None)
        return transport is not None and not transport.closed

    def title(self) -> str:
        return tr("Cisco (Telnet)") if self.cisco else tr("Telnet")

    def short_tip(self) -> str:
        return tr("A new Telnet login with this connection's user name and password (nothing "
                  "is asked), in a new terminal pane.")

    def start_lines(self, history_mode, folder):
        if self.cisco:
            return b"", b""
        return super().start_lines(history_mode, folder)

    def channel(self, rows, cols, folder):
        return TelnetChannel(self, rows, cols)


# ---------------------------------------------------------------------------
# rlogin: the system program in a local pty
# ---------------------------------------------------------------------------

#: Grace for an ended rlogin before SIGTERM, then SIGKILL (s).
RLOGIN_HANGUP_GRACE_S = 2.0
#: How long a lookup of the rlogin program is taken as it is (s).
RLOGIN_LOOKUP_S = 60.0

RLOGIN_FOUND, RLOGIN_MISSING, RLOGIN_SSH, RLOGIN_PENDING = "found", "missing", "ssh", "pending"


class RloginProgram:
    """The system's rlogin: *path* as found on PATH, the program it really
    is (*real*, after symlinks and Debian's alternatives) and its *flavor*:
    "netkit" (rsh-client), "inetutils", "redone" (rsh-redone-client), "bsd"
    (any other rlogin), or "ssh" - OpenSSH registers itself as rlogin
    (slogin) on some systems, and an SSH session is not the rlogin the
    entry names."""

    def __init__(self, path: str, real: str) -> None:
        self.path = path
        self.real = real
        name = os.path.basename(real).lower()
        if name in ("ssh", "slogin") or name.startswith("ssh"):
            self.flavor = "ssh"
        elif "inetutils" in name:
            self.flavor = "inetutils"
        elif "redone" in name:
            self.flavor = "redone"
        elif "netkit" in name:
            self.flavor = "netkit"
        else:
            self.flavor = "bsd"

    def flags(self, family_flag: str = "") -> list[str]:
        """The options a terminal needs: 8 bits through (-8: without it the
        BSD-derived rlogins strip the 8th bit - every umlaut), no escape
        character (-E: ``~.`` dropped the line and ``~^Z`` stopped rlogin, a
        child of axross without job control - the pane hung), and the
        profile's IP version where the program takes one (-4 / -6)."""
        if self.flavor == "redone":  # (8-bit clean, no escape character)
            return [family_flag] if family_flag else []
        flags = ["-8", "-E"]
        if self.flavor == "inetutils" and family_flag:
            flags.append(family_flag)
        return flags


def find_rlogin() -> RloginProgram | None:
    """The system ``rlogin`` (Debian: rsh-client), looked up now - on the
    filesystem: never on the GUI thread (:func:`rlogin_program`)."""
    if os.name != "posix":
        return None
    path = shutil.which("rlogin")
    if not path:
        return None
    try:
        real = os.path.realpath(path)
    except OSError:
        real = path
    return RloginProgram(path, real)


class _RloginLookup:
    """What :func:`find_rlogin` said, per PATH; looked up again on a thread
    of its own when PATH changed or RLOGIN_LOOKUP_S went by (a PATH entry on
    a dead network mount never holds the menu)."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.path_env: str | None = None
        self.when = 0.0
        self.answer: RloginProgram | None = None
        self.running: threading.Thread | None = None

    def refresh(self, path_env: str) -> None:
        answer = find_rlogin()
        with self.lock:
            self.path_env, self.when, self.answer = path_env, time.monotonic(), answer
            self.running = None

    def get(self) -> tuple[str, RloginProgram | None]:
        if os.name != "posix":
            return RLOGIN_MISSING, None
        path_env = os.environ.get("PATH", "")
        with self.lock:
            known = self.path_env == path_env
            fresh = known and time.monotonic() - self.when < RLOGIN_LOOKUP_S
            answer = self.answer
            if not fresh and self.running is None:
                self.running = threading.Thread(target=self.refresh, args=(path_env,),
                                                name="rlogin-lookup", daemon=True)
                self.running.start()
        if not known:
            return RLOGIN_PENDING, None
        if answer is None:
            return RLOGIN_MISSING, None
        return (RLOGIN_SSH if answer.flavor == "ssh" else RLOGIN_FOUND), answer


_RLOGIN = _RloginLookup()


def rlogin_status() -> tuple[str, RloginProgram | None]:
    """(:data:`RLOGIN_FOUND` / ``MISSING`` / ``SSH`` / ``PENDING``, the
    program) - from the last lookup, never waiting (a GUI thread asks)."""
    return _RLOGIN.get()


def refresh_rlogin() -> RloginProgram | None:
    """Look the program up now, here (a worker; tests after changing PATH)."""
    _RLOGIN.refresh(os.environ.get("PATH", ""))
    return _RLOGIN.answer


def rlogin_program() -> str | None:
    """The usable system ``rlogin``'s path from the last lookup, or None
    (none, an ssh in its place, or not looked up yet)."""
    status, program = rlogin_status()
    return program.path if status == RLOGIN_FOUND and program is not None else None


#: How long an rlogin's output may take to show its shell prompt before the
#: terminal is the user's without the start lines (s).
RLOGIN_PROMPT_WAIT_S = 15.0


class RloginChannel(ShellChannel):
    """rlogin in a local pty. The pty's descriptor belongs to whoever uses
    it: close() only signals (a self-pipe) and the last thread out of a
    read or write closes it - a number closed under a waiting reader went
    to the next socket or file axross opened, and the reader read that
    (review M2)."""

    prompt_seen = False  # (set by open(): True once a shell prompt showed)

    def __init__(self, program: str, user: str, host: str, rows: int, cols: int,
                 flags: list[str] | None = None) -> None:
        self._program = program
        self._user = user
        self._host = host
        self._flags = list(flags or [])
        self._rows, self._cols = rows, cols
        self._fd: int | None = None
        self._pid: int | None = None
        self._closed = False
        self._fd_lock = threading.Lock()
        self._users = 0
        self._wake_r, self._wake_w = os.pipe()
        for end in (self._wake_r, self._wake_w):
            os.set_blocking(end, False)
            os.set_inheritable(end, False)

    def argv(self) -> list[str]:
        argv = [self._program, *self._flags]
        if self._user:
            argv += ["-l", self._user]
        return argv + [self._host]

    def open(self) -> None:
        import fcntl
        import pty
        import struct
        import termios

        from core.subprocess_env import clean_child_env

        argv = self.argv()
        env = clean_child_env()
        env["TERM"] = TERM
        winsize = struct.pack("HHHH", self._rows, self._cols, 0, 0)
        try:
            max_fd = min(int(os.sysconf("SC_OPEN_MAX")), 65536)
        except (ValueError, OSError):
            max_fd = 4096
        program = self._program
        pid, fd = pty.fork()
        if pid == 0:  # the child: rlogin on the pty, nothing of axross
            try:
                os.closerange(3, max_fd)
                fcntl.ioctl(0, termios.TIOCSWINSZ, winsize)
                os.execve(program, argv, env)
            except BaseException:  # noqa: BLE001 - never back into axross
                pass
            os._exit(127)
        os.set_inheritable(fd, False)
        os.set_blocking(fd, False)
        with self._fd_lock:
            self._pid, self._fd = pid, fd
            closed = self._closed
        log.info("rlogin terminal: started %s (PID %d)", os.path.basename(program), pid)
        if closed:
            self._closed = False
            self.close()
            return
        self.prompt_seen = self._await_prompt()

    def _await_prompt(self) -> bool:
        """The automatic part of an rlogin: True once its output is quiet at
        a shell prompt (.rhosts let it in) - the start lines go then, one
        step before the user's keys. False - nothing will be typed for the
        user, ever - at anything else waited at (a password prompt: the
        server's own login), KEYS_WAIT_S after the user's first key (at a
        shell prompt by then: True, the start lines go before the keys), or
        after RLOGIN_PROMPT_WAIT_S. The output goes to the terminal as it
        comes."""
        from core.telnet_client import (
            KEYS_WAIT_S,
            LOGIN_QUIET_S,
            PASSWORD,
            SHELL,
            posix_prompt,
            prompt_kind,
        )

        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        stream = self.stream or (lambda data: None)
        text = ""
        last = time.monotonic()
        deadline = last + RLOGIN_PROMPT_WAIT_S
        while time.monotonic() < deadline:
            data = self.recv(0.1)
            if data is None:
                return False
            if data:
                stream(data)
                text = (text + _visible_keep_cr(decoder.decode(data)))[-4096:]
                last = time.monotonic()
            key_at = self.first_key() if self.first_key is not None else None
            if key_at is not None:
                if prompt_kind(text) == SHELL:
                    self.posix_prompt = posix_prompt(text)
                    return True
                if time.monotonic() - key_at >= KEYS_WAIT_S:
                    # (keys typed ahead must not answer the server's own
                    # password prompt: a failed login)
                    self.drop_typed = prompt_kind(text) == PASSWORD
                    return False
            if data or not text.strip() or time.monotonic() - last < LOGIN_QUIET_S:
                continue
            if prompt_kind(text) == SHELL:
                self.posix_prompt = posix_prompt(text)
                return True
            if time.monotonic() - last >= LOGIN_QUIET_S * 3:
                # (a password prompt, a question: the user's - keys typed
                # ahead of a password prompt must not answer it)
                self.drop_typed = key_at is not None and prompt_kind(text) == PASSWORD
                return False
        return False

    # -- the descriptor, used by one thread at a time to read or write ---
    def _enter(self) -> int | None:
        with self._fd_lock:
            if self._closed or self._fd is None:
                return None
            self._users += 1
            return self._fd

    def _leave(self) -> None:
        with self._fd_lock:
            self._users -= 1
            if self._closed and self._users == 0:
                self._release_locked()

    def _release_locked(self) -> None:
        """Close the pty (the hang-up ends rlogin) and the self-pipe - when
        no thread is in a read or write any more."""
        fd, self._fd = self._fd, None
        for end in (fd, self._wake_r, self._wake_w):
            if end is None:
                continue
            try:
                os.close(end)
            except OSError:
                pass
        self._wake_r = self._wake_w = None

    def recv(self, timeout: float) -> bytes | None:
        from core.posix_compat import wait_io

        fd = self._enter()
        if fd is None:
            return None
        try:
            ready, _ = wait_io([fd, self._wake_r], timeout=max(0.0, timeout))
            if self._closed:
                return None
            if fd not in ready:
                return b""
            try:
                data = os.read(fd, 65536)
            except BlockingIOError:
                return b""
            except OSError:  # EIO: the program ended, its pty hung up
                return None
            return data or None
        finally:
            self._leave()

    def send(self, data: bytes) -> None:
        from core.posix_compat import wait_io

        view = memoryview(data)
        deadline = time.monotonic() + SEND_TIMEOUT
        while view:
            fd = self._enter()
            if fd is None:
                raise ShellEnded("rlogin ended")
            try:
                try:
                    written = os.write(fd, view)
                except BlockingIOError:
                    written = 0
                if written:
                    view = view[written:]
                    deadline = time.monotonic() + SEND_TIMEOUT
                    continue
                if time.monotonic() > deadline:
                    raise TimeoutError("rlogin does not read its input")
                wait_io([self._wake_r], [fd], timeout=0.5)
            finally:
                self._leave()

    def resize(self, rows: int, cols: int) -> None:
        import fcntl
        import struct
        import termios

        fd = self._enter()
        if fd is None:
            return
        try:
            fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        except OSError as exc:
            log.debug("rlogin terminal: resize failed: %s", exc)
        finally:
            self._leave()

    def close(self) -> None:
        with self._fd_lock:
            if self._closed:
                return
            self._closed = True
            if self._users == 0:
                self._release_locked()
            elif self._wake_w is not None:
                try:
                    os.write(self._wake_w, b"x")  # (the last one out closes it)
                except OSError:
                    pass
            pid, self._pid = self._pid, None
        if pid is not None:
            _reap(pid)


def _reap(pid: int) -> None:
    """Wait for an ended rlogin (here: callers run on a thread), SIGTERM and
    SIGKILL one that stays; never a zombie."""
    import signal

    for grace, sig in ((RLOGIN_HANGUP_GRACE_S, signal.SIGTERM), (1.0, signal.SIGKILL), (5.0, None)):
        end = time.monotonic() + grace
        while time.monotonic() < end:
            try:
                done, _status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                return
            if done:
                return
            time.sleep(0.05)
        if sig is None:
            return
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            return


class RloginOpener(ShellOpener):
    kind = RLOGIN
    protocol = "rsh"
    always_cleartext = True

    def _backend_open(self, backend) -> bool:
        return not getattr(backend, "_closed", False) and rlogin_program() is not None

    def title(self) -> str:
        return tr("rlogin")

    def short_tip(self) -> str:
        return tr("A new rlogin session (the system rlogin program, host-based trust as rsh), "
                  "in a new terminal pane.")

    def channel(self, rows, cols, folder):
        backend = self.backend
        # (looked up again here, on the session's thread: the program it
        # starts is the one there is now)
        program = refresh_rlogin()
        if program is not None and program.flavor == "ssh":
            raise OSError(errno.ENOENT, tr("The rlogin of this system is OpenSSH's (an "
                                           "alternative for rlogin), not rlogin."))
        if backend is None or program is None:
            raise OSError(errno.ENOENT, tr("rlogin needs the system rlogin program (Debian: "
                                           "rsh-client)."))
        host = str(getattr(backend, "_host", "") or "")
        user = str(getattr(backend, "_username", "") or "")
        # As core.rsh_client: rlogin reads options with getopt.
        if not host or host.startswith("-") or any(ch.isspace() for ch in host):
            raise OSError(errno.EINVAL, f"rlogin: not a host name: {host!r}")
        if user.startswith("-") or any(ch.isspace() for ch in user):
            raise OSError(errno.EINVAL, f"rlogin: not a user name: {user!r}")
        family = str(getattr(backend, "_family_flag", "") or "")
        return RloginChannel(program.path, user, host, rows, cols,
                             flags=program.flags(family if family in ("-4", "-6") else ""))


# ---------------------------------------------------------------------------
# ADB: shell v2 with a pty
# ---------------------------------------------------------------------------

#: The shell protocol's packet ids (adb's shell_protocol.h).
_V2_STDIN, _V2_STDOUT, _V2_STDERR, _V2_EXIT, _V2_CLOSE_STDIN, _V2_WINDOW = 0, 1, 2, 3, 4, 5
#: Data per stdin packet (fits the smallest adbd buffer: 4 KiB less the header).
_V2_CHUNK = 4096 - 5
#: The longest shell packet taken (adbd's own are at most MAX_PAYLOAD, 1 MiB):
#: a longer length is a broken or hostile phone, never buffered.
V2_PACKET_CAP = 1024 * 1024


class AdbChannel(ShellChannel):
    def __init__(self, opener: "AdbOpener", rows: int, cols: int) -> None:
        self._opener = opener
        self._rows, self._cols = rows, cols
        self._stream = None
        self._v2 = False
        self._inbuf = bytearray()
        self._exited = False
        self._closed = False

    def open(self) -> None:
        from core import adb_stream

        session = self._opener.backend
        if session is None:
            raise OSError(errno.ENOTCONN, tr("The connection was closed."))
        try:
            self._stream = adb_stream.open_shell(session, term=TERM, v2=True)
            self._v2 = True
        except ConnectionRefusedError:
            # adbd before Android 7: no shell protocol - the old shell (a pty
            # still, without window sizes).
            log.info("ADB terminal: no shell v2 on the phone; the old shell")
            self._stream = adb_stream.open_shell(session, term=TERM, v2=False)
        if self._closed:
            self._stream.close()
            raise OSError(errno.ECANCELED, "closed while connecting")
        if self._v2:
            self.resize(self._rows, self._cols)
        log.info("ADB terminal: shell open (%s)", "shell v2" if self._v2 else "legacy shell")

    @staticmethod
    def _packet(kind: int, data: bytes) -> bytes:
        return bytes([kind]) + len(data).to_bytes(4, "little") + data

    def recv(self, timeout: float) -> bytes | None:
        if self._exited and not self._inbuf:
            return None
        try:
            data = self._stream.read(64 * 1024, timeout)
        except TimeoutError:
            return b""
        if not data:
            if self._v2 and self._inbuf:
                self._inbuf.clear()
            return None
        if not self._v2:
            return data
        self._inbuf += data
        out = bytearray()
        while len(self._inbuf) >= 5:
            kind = self._inbuf[0]
            length = int.from_bytes(self._inbuf[1:5], "little")
            if length > V2_PACKET_CAP:
                self._inbuf.clear()
                raise ShellEnded(tr("The phone sent a shell packet of {size} bytes, more than "
                                    "the shell protocol allows; the shell was closed.").format(
                                        size=length))
            if len(self._inbuf) < 5 + length:
                break
            payload = bytes(self._inbuf[5:5 + length])
            del self._inbuf[:5 + length]
            if kind in (_V2_STDOUT, _V2_STDERR):
                out += payload
            elif kind == _V2_EXIT:
                self._exited = True
        if self._exited and not out:
            return None
        return bytes(out)

    def send(self, data: bytes) -> None:
        if not self._v2:
            self._stream.write(data)
            return
        for start in range(0, len(data), _V2_CHUNK):
            self._stream.write(self._packet(_V2_STDIN, data[start:start + _V2_CHUNK]))

    def resize(self, rows: int, cols: int) -> None:
        if self._v2 and self._stream is not None:
            self._stream.write(self._packet(_V2_WINDOW, f"{rows}x{cols},0x0\0".encode("ascii")))

    def close(self) -> None:
        self._closed = True
        stream = self._stream
        if stream is not None:
            try:
                stream.close()
            except Exception:  # noqa: BLE001 - only a clean-up
                log.debug("closing an ADB shell stream failed", exc_info=True)


class AdbOpener(ShellOpener):
    kind = ADB
    protocol = "adb"

    def security(self):
        """USB (also through the adb server): a cable; TCP: cleartext - from
        the session itself, also when no profile is attached to it."""
        from core import conn_security as CS

        backend = self.backend
        if backend is None:
            return CS.UNKNOWN
        if getattr(backend, "_usb", False):
            return CS.SecurityInfo(CS.LEVEL_LOCAL, "ADB over USB - a cable, no network")
        return CS.SecurityInfo(CS.LEVEL_CLEARTEXT,
                               "ADB over TCP - cleartext - anyone on the network can read it "
                               "(the RSA key only authenticates)")

    def _backend_open(self, backend) -> bool:
        return not getattr(backend, "_closed", False)

    def title(self) -> str:
        return tr("ADB shell")

    def short_tip(self) -> str:
        return tr("A new shell on this phone over its ADB connection (no new pairing), in a "
                  "new terminal pane.")

    def channel(self, rows, cols, folder):
        return AdbChannel(self, rows, cols)


# ---------------------------------------------------------------------------
# WinRM: a line-mode PowerShell
# ---------------------------------------------------------------------------

#: The operation time-out of a WinRM terminal's receive (s): an idle shell
#: answers after it, and a typed line waits at most that long to go out.
WINRM_RECEIVE_S = 2
#: The pywinrm shell's code page: UTF-8.
WINRM_CODEPAGE = 65001
#: rsp:IdleTimeOut of a terminal's shell: an open one is polled every
#: WINRM_RECEIVE_S, so only an abandoned one reaches it.
WINRM_IDLE = "PT600S"

_WINRM_REPL = r"""
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$__axU8 = New-Object System.Text.UTF8Encoding $false
try { [Console]::OutputEncoding = $__axU8 } catch { }
try { [Console]::InputEncoding = $__axU8 } catch { }
$OutputEncoding = $__axU8
$__axIn = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), $__axU8)
$__axOut = New-Object System.IO.StreamWriter([Console]::OpenStandardOutput(), $__axU8)
$__axOut.AutoFlush = $true
$__axOut.NewLine = "`n"
@CD@
$__axBuf = ''
while ($true) {
  if ($__axBuf) { $__axOut.Write('>> ') } else { $__axOut.Write('PS ' + (Get-Location).Path + '> ') }
  $__axLine = $__axIn.ReadLine()
  if ($null -eq $__axLine) { break }
  if ($__axBuf) { $__axBuf = $__axBuf + "`n" + $__axLine } else { $__axBuf = $__axLine }
  if (-not $__axBuf.Trim()) { $__axBuf = ''; continue }
  if ($__axBuf.Trim() -eq 'exit') { break }
  $__axErr = $null
  $null = [System.Management.Automation.Language.Parser]::ParseInput($__axBuf, [ref]$null, [ref]$__axErr)
  if ($__axErr | Where-Object { $_.IncompleteInput }) { continue }
  $__axCode = $__axBuf
  $__axBuf = ''
  try {
    . ([ScriptBlock]::Create($__axCode)) *>&1 | ForEach-Object {
      if ($_ -is [System.Management.Automation.WarningRecord]) { 'WARNING: ' + $_.Message }
      elseif ($_ -is [System.Management.Automation.VerboseRecord]) { 'VERBOSE: ' + $_.Message }
      elseif ($_ -is [System.Management.Automation.DebugRecord]) { 'DEBUG: ' + $_.Message }
      elseif ($_ -is [System.Management.Automation.InformationRecord]) { [string]$_.MessageData }
      elseif ($_ -is [System.Management.Automation.ProgressRecord]) { }
      else { $_ }
    } | Out-String -Stream -Width @WIDTH@ | ForEach-Object { $__axOut.WriteLine($_) }
  } catch {
    $__axOut.WriteLine(($_ | Out-String -Width @WIDTH@).TrimEnd())
  }
}
"""

_WINRM_CD = (
    "try { Set-Location -LiteralPath ([Text.Encoding]::UTF8.GetString("
    "[Convert]::FromBase64String('@B64@'))) } "
    "catch { $__axOut.WriteLine('axross: ' + $_.Exception.Message) }"
)


def winrm_repl_script(cols: int, folder: str | None) -> str:
    """The PowerShell a WinRM terminal runs: UTF-8 both ways, *folder* first
    (base64 inside the script: no name breaks out of its quotes), then a
    loop that prompts, reads a line, waits for more while a statement is
    incomplete, and runs it in its own scope - so variables stay. Every
    stream is merged into the output as text (``*>&1``): warnings, verbose,
    debug and information records as their messages, progress silenced -
    on stderr powershell.exe would serialise them as CLIXML."""
    cd = ""
    if folder:
        cd = _WINRM_CD.replace("@B64@", base64.b64encode(folder.encode("utf-8")).decode("ascii"))
    width = max(40, min(int(cols), 1000))
    return _WINRM_REPL.replace("@CD@", cd).replace("@WIDTH@", str(width))


#: The longest command line WinRM's cmd shell takes (core.winrm_client).
WINRM_COMMAND_LIMIT = 8190
_WINRM_ARGS = ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand"]


def winrm_encoded(script: str) -> str:
    return base64.b64encode(script.encode("utf_16_le")).decode("ascii")


def winrm_command_length(script: str) -> int:
    """The length of the command line that starts *script*."""
    return len(" ".join(["powershell", *_WINRM_ARGS, winrm_encoded(script)]))


def winrm_folder(backend, path: str) -> str:
    """The Windows folder of a WinRM pane's *path* (``/C:/Users`` is
    ``C:\\Users``) - the backend's own translation."""
    target = getattr(backend, "_target", None)
    if callable(target):
        try:
            return str(target(path))
        except Exception:  # noqa: BLE001 - the path as it is then
            pass
    return path


_CLIXML_MARK = "#< CLIXML"
_CLIXML_STRING = re.compile(r'<S S="(\w+)">(.*?)</S>', re.DOTALL)
_CLIXML_ESCAPE = re.compile(r"_x([0-9A-Fa-f]{4})_")
#: A CLIXML document longer than this is shown as it is (not waited for).
_CLIXML_CAP = 4 * 1024 * 1024


def clixml_text(doc: str) -> str:
    """The text of a PowerShell CLIXML stream document (what powershell.exe
    writes to a redirected stderr): its error, warning, verbose, debug and
    information strings, progress left out."""
    import html

    out: list[str] = []
    for stream, value in _CLIXML_STRING.findall(doc):
        text = html.unescape(_CLIXML_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), value))
        label = {"warning": "WARNING: ", "verbose": "VERBOSE: ", "debug": "DEBUG: "}.get(
            stream.lower(), "")
        if label and out and not out[-1].endswith("\n"):
            out.append("\n")
        out.append(label + text if label and text.strip() else text)
    return "".join(out)


class _StderrText:
    """stderr as text: CLIXML documents decoded (:func:`clixml_text`), the
    rest as it comes; a document cut between two receives is waited for."""

    def __init__(self) -> None:
        self._buf = ""

    def feed(self, text: str) -> str:
        self._buf += text
        out: list[str] = []
        while self._buf:
            if self._buf.startswith(_CLIXML_MARK):
                end = self._buf.find("</Objs>")
                if end < 0:
                    if len(self._buf) > _CLIXML_CAP:
                        out.append(self._buf)
                        self._buf = ""
                    break
                out.append(clixml_text(self._buf[len(_CLIXML_MARK):end + 7]))
                self._buf = self._buf[end + 7:].lstrip("\r\n")
                continue
            if _CLIXML_MARK.startswith(self._buf):
                break  # (maybe the start of a document)
            cut = self._buf.find(_CLIXML_MARK, 1)
            cut = len(self._buf) if cut < 0 else cut
            out.append(self._buf[:cut])
            self._buf = self._buf[cut:]
        return "".join(out)


class WinRMChannel(ShellChannel):
    """PowerShell under WinRM's cmd shell: one pywinrm protocol of the
    terminal's own, used by one thread at a time (pywinrm is not safe for
    two); a receive lasts at most WINRM_RECEIVE_S, so input waits no longer."""

    def __init__(self, opener: "WinRMOpener", rows: int, cols: int, folder: str | None) -> None:
        self._opener = opener
        self._cols = cols
        self._folder = folder
        self._protocol = None
        self._shell_id = None
        self._command_id = None
        self._lock = threading.Lock()
        self._want_send = threading.Event()
        self._done = False
        self._closed = False
        self._stdout = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._stderr = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._stderr_text = _StderrText()

    def open(self) -> None:
        backend = self._opener.backend
        if backend is None:
            raise OSError(errno.ENOTCONN, tr("The connection was closed."))
        folder = winrm_folder(backend, self._folder) if self._folder else None
        protocol = backend.terminal_protocol(WINRM_RECEIVE_S)
        del backend
        script = winrm_repl_script(self._cols, folder)
        if folder and winrm_command_length(script) > WINRM_COMMAND_LIMIT:
            log.warning("WinRM terminal: the folder's name is too long to send")
            script = winrm_repl_script(self._cols, None)
        with self._lock:
            self._protocol = protocol
            # A shell nobody reads (axross ended before its Delete went out)
            # is closed by the server after WINRM_IDLE - the default is 2 h.
            self._shell_id = protocol.open_shell(codepage=WINRM_CODEPAGE,
                                                 idle_timeout=WINRM_IDLE)
            try:
                self._command_id = protocol.run_command(
                    self._shell_id, "powershell", [*_WINRM_ARGS, winrm_encoded(script)])
            except BaseException:
                self._close_locked()
                raise
        log.info("WinRM terminal: PowerShell started")
        if self._closed:
            self.close()

    @staticmethod
    def _crlf(text: str) -> bytes:
        return text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")

    def recv(self, timeout: float) -> bytes | None:
        if self._done:
            return None
        if self._want_send.is_set():
            time.sleep(0.01)  # (the writer goes first)
            return b""
        try:
            from winrm.exceptions import WinRMOperationTimeoutError  # type: ignore
        except ImportError:  # pragma: no cover - pywinrm is there when this runs
            WinRMOperationTimeoutError = TimeoutError  # noqa: N806
        with self._lock:
            if self._closed or self._protocol is None:
                return None
            try:
                stdout, stderr, _code, done = self._protocol.get_command_output_raw(
                    self._shell_id, self._command_id)
            except WinRMOperationTimeoutError:
                return b""
        if done:
            self._done = True
        out = self._crlf(self._stdout.decode(stdout or b"")) + \
            self._crlf(self._stderr_text.feed(self._stderr.decode(stderr or b"")))
        if not out and done:
            return None
        return out

    def send(self, data: bytes) -> None:
        self._want_send.set()
        try:
            with self._lock:
                if self._closed or self._protocol is None:
                    raise ShellEnded("WinRM shell closed")
                self._protocol.send_command_input(self._shell_id, self._command_id, data)
        finally:
            self._want_send.clear()

    def end_input(self) -> None:
        self._want_send.set()
        try:
            with self._lock:
                if not self._closed and self._protocol is not None:
                    self._protocol.send_command_input(self._shell_id, self._command_id, b"",
                                                      end=True)
        finally:
            self._want_send.clear()

    def close(self) -> None:
        self._closed = True
        self._want_send.set()
        with self._lock:
            self._close_locked()

    def _close_locked(self) -> None:
        protocol, self._protocol = self._protocol, None
        if protocol is None:
            return
        if self._command_id is not None:
            try:
                protocol.cleanup_command(self._shell_id, self._command_id)  # (stops it)
            except Exception as exc:  # noqa: BLE001 - the shell goes anyway
                log.debug("WinRM terminal: cleanup_command failed: %s", exc)
        if self._shell_id is not None:
            try:
                protocol.close_shell(self._shell_id)
            except Exception as exc:  # noqa: BLE001
                log.debug("WinRM terminal: close_shell failed: %s", exc)


class WinRMOpener(ShellOpener):
    kind = WINRM
    protocol = "winrm"
    line_mode = True

    def __init__(self, backend) -> None:
        super().__init__(backend)
        from core import shell_history as SH

        # The console keeps no history at all (no PSReadLine without a console).
        self.fixed_history = SH.OFF

    #: The REPL ran against stand-ins only, never a real Windows host.
    preview = True

    def _backend_open(self, backend) -> bool:
        return callable(getattr(backend, "terminal_protocol", None)) and \
            not getattr(backend, "_closed", False)

    def title(self) -> str:
        return tr("PowerShell (WinRM, line mode)")

    def short_tip(self) -> str:
        return tr("A new PowerShell over this connection's WinRM endpoint, with its sign-in "
                  "and certificate check (nothing is asked) – line mode: WinRM has no "
                  "terminal, a line goes out on Enter.")

    def folder_problem(self, folder: str) -> str:
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in folder):
            return f"remote folder contains a control character: {folder!r}"
        if winrm_command_length(winrm_repl_script(1000, folder)) > WINRM_COMMAND_LIMIT:
            return f"remote folder name too long to send: {folder[:80]!r}"
        return ""

    def start_lines(self, history_mode, folder):
        return b"", b""  # (the folder is in the script itself)

    def channel(self, rows, cols, folder):
        return WinRMChannel(self, rows, cols, folder)



# ---------------------------------------------------------------------------
# A VM's guest channel: a line-mode shell (command in, output out)
# ---------------------------------------------------------------------------


class VmChannel(ShellChannel):
    """The line-mode shell of a VM reached through its hypervisor (core.vm.backend): each line the
    user types runs as one command in the guest, in the folder the last one ended in; its output
    comes back when it is done. No terminal: programs that need one do not work, Ctrl+C clears the
    line but cannot stop a running command."""

    prompt_seen = False
    posix_prompt = False

    def __init__(self, opener: "VmOpener", rows: int, cols: int, folder: str | None) -> None:
        import queue

        self._opener = opener
        self._cwd = folder or ""
        self._commands: "queue.Queue[str | None]" = queue.Queue()
        self._output: "queue.Queue[bytes | None]" = queue.Queue()
        self._typed = b""
        self._closed = False
        self._thread: threading.Thread | None = None

    def _prompt(self) -> bytes:
        backend = self._opener.backend
        mark = ">" if getattr(backend, "windows", False) else "$"
        return f"{self._cwd}{mark} ".encode("utf-8", "replace")

    def open(self) -> None:
        backend = self._opener.backend
        if backend is None:
            raise OSError(errno.ENOTCONN, tr("The connection was closed."))
        if not self._cwd:
            self._cwd = backend.home()
        self.login_output = _notice(tr(
            "Line mode: each line runs as a command in the VM, through the hypervisor. There is "
            "no terminal: programs that need one do not work, and a running command cannot be "
            "stopped.")) + self._prompt()
        self._thread = threading.Thread(target=self._work, name="vm-shell", daemon=True)
        self._thread.start()

    def _work(self) -> None:
        while True:
            command = self._commands.get()
            if command is None or self._closed:
                break
            backend = self._opener.backend
            if backend is None:
                self._output.put(_notice(tr("The connection was closed.")))
                break
            text = command.strip()
            if text in ("exit", "logout"):
                break
            if text:
                try:
                    data, _rc, cwd = backend.run_command(command, self._cwd)
                    if cwd:
                        self._cwd = cwd
                    shown = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
                    if shown and not shown.endswith(b"\n"):
                        shown += b"\r\n"
                    self._output.put(shown)
                except Exception as exc:  # noqa: BLE001 - said in the terminal
                    self._output.put(_notice(_describe(exc)))
            self._output.put(self._prompt())
        self._closed = True
        self._output.put(None)

    def recv(self, timeout: float) -> bytes | None:
        import queue

        try:
            item = self._output.get(timeout=max(0.01, timeout))
        except queue.Empty:
            return b"" if not self._closed else None
        if item is None:
            return None
        return item

    def send(self, data: bytes) -> None:
        self._typed += data
        while b"\n" in self._typed:
            line, self._typed = self._typed.split(b"\n", 1)
            self._commands.put(line.rstrip(b"\r").decode("utf-8", "replace"))

    def end_input(self) -> None:
        self._commands.put(None)

    def close(self) -> None:
        self._closed = True
        self._commands.put(None)


class VmOpener(ShellOpener):
    kind = VM
    protocol = "vm"
    line_mode = True

    def __init__(self, backend) -> None:
        super().__init__(backend)
        from core import shell_history as SH

        self.fixed_history = SH.OFF

    def _backend_open(self, backend) -> bool:
        return not getattr(backend, "_closed", False) and getattr(backend, "connected", True)

    def title(self) -> str:
        return tr("VM guest channel (line mode)")

    def short_tip(self) -> str:
        return tr("A line-mode shell in this VM through its hypervisor: each line runs as one "
                  "command, there is no terminal.")

    def security(self):
        from core import conn_security as CS

        return CS.SecurityInfo(CS.LEVEL_LOCAL, tr("through the hypervisor – no network"))

    def folder_problem(self, folder: str) -> str:
        return ""

    def start_lines(self, history_mode, folder):
        return b"", b""

    def channel(self, rows, cols, folder):
        return VmChannel(self, rows, cols, folder)


# ---------------------------------------------------------------------------
# Which backend has which shell
# ---------------------------------------------------------------------------

#: (module, class name, opener factory): looked up only when loaded - no
#: client library is imported to ask.
_BACKENDS = (
    ("core.telnet_cisco", "CiscoTelnetSession", lambda b: TelnetOpener(b, cisco=True)),
    ("core.telnet_client", "TelnetSession", TelnetOpener),
    ("core.rsh_client", "RshSession", RloginOpener),
    ("core.adb_client", "AdbSession", AdbOpener),
    ("core.winrm_client", "WinRMSession", WinRMOpener),
    ("core.vm.backend", "VmGuestChannelBackend", VmOpener),
)

_OPENERS: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()
_OPENERS_LOCK = threading.Lock()


def _factory(backend):
    import sys

    for module, name, factory in _BACKENDS:
        cls = getattr(sys.modules.get(module), name, None)
        if isinstance(cls, type) and isinstance(backend, cls):
            return factory
    return None


def shell_like(backend) -> str:
    """The kind of shell *backend*'s protocol gives (one of :data:`KINDS`),
    also while it is closed or the rlogin program is missing; "" for none."""
    factory = _factory(backend)
    if factory is None:
        return ""
    try:
        return opener_for(backend).kind
    except TypeError:
        return ""


def opener_for(backend) -> ShellOpener | None:
    """The :class:`ShellOpener` of *backend* - the same object every time for
    one backend - or None for a backend without one of these shells."""
    if backend is None:
        return None
    factory = _factory(backend)
    if factory is None:
        return None
    with _OPENERS_LOCK:
        try:
            opener = _OPENERS.get(backend)
        except TypeError:  # (no weak reference possible: a new one each time)
            return factory(backend)
        if opener is None:
            opener = factory(backend)
            _OPENERS[backend] = opener
        return opener


def live_opener(backend) -> ShellOpener | None:
    """:func:`opener_for`, when its backend is still open."""
    opener = opener_for(backend)
    return opener if opener is not None and opener.is_active() else None


def is_opener(transport) -> bool:
    return isinstance(transport, ShellOpener)


__all__ = [
    "ADB",
    "KINDS",
    "OUTPUT_CAP",
    "RLOGIN",
    "TELNET",
    "TERM",
    "VM",
    "WINRM",
    "AdbOpener",
    "RemoteTerminalSession",
    "RloginOpener",
    "ShellChannel",
    "ShellOpener",
    "TelnetOpener",
    "VmOpener",
    "WinRMOpener",
    "is_opener",
    "live_opener",
    "opener_for",
    "rlogin_program",
    "shell_like",
    "winrm_folder",
    "winrm_repl_script",
]
