"""Terminals over Telnet, rlogin, ADB and WinRM (core.remote_shell) - the
user: "für alle remote protokolle die wir können terminal support einbauen
und shell öffnen" (a terminal and a shell for every remote protocol axross
has that can give one).

Against servers in this process, each with a real ``/bin/sh -i`` on a pty
where the protocol has one:

* Telnet (tests.telnet_pty_server with option negotiation): the login with
  the file session's user and password - nothing asked, the password
  never shown -, ECHO / SGA / NAWS / TTYPE xterm-256color, a resize as a
  new NAWS, typing and output, the start folder, a refused login, a drop,
  a close, a flood that waits in a bounded buffer.
* rlogin: the system program (a stand-in on PATH that starts a shell) in a
  local pty - its arguments, TERM, the window size, the start folder once
  the prompt shows; the reason when the program is missing.
* ADB (tests.fake_adbd): ``shell,v2,TERM=xterm-256color,pty:`` with window
  sizes, the fallback to the old ``shell:``; the file session's own
  connection keeps working.
* WinRM: a pywinrm Protocol built with the session's own endpoint, sign-in
  and certificate check; the line-mode PowerShell (a stand-in protocol):
  editing and echo here, a line out on Enter, Set-Location in the script.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import stat
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import remote_shell as RS  # noqa: E402
from core import shell_history as SH  # noqa: E402
from core import terminal_here as TH  # noqa: E402

posix_only = pytest.mark.skipif(os.name != "posix" or not shutil.which("sh"),
                                reason="needs a POSIX pty and sh")


# -- helpers ---------------------------------------------------------------------------------------


class Screen:
    """Drains a session as the terminal pane's poll does (read_ready, never
    waiting) on a thread; keeps everything shown."""

    def __init__(self, session) -> None:
        self.session = session
        self.data = bytearray()
        self.max_buffered = 0
        self._stop = threading.Event()
        self.paused = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        while not self._stop.is_set():
            if self.paused.is_set():
                self.max_buffered = max(self.max_buffered, self.session._out_size)
                time.sleep(0.01)
                continue
            data = self.session.read_ready(64 * 1024)
            if data:
                self.data += data
            else:
                time.sleep(0.01)

    @property
    def text(self) -> str:
        return bytes(self.data).decode("utf-8", "replace")

    def wait(self, needle, seconds: float = 10.0) -> bool:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if (needle(self.text) if callable(needle) else needle in self.text):
                return True
            time.sleep(0.02)
        return False

    def stop(self) -> None:
        self._stop.set()


def until(predicate, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.02)
    return bool(predicate())


def keys_go(session, seconds: float = 10.0) -> bool:
    """A Telnet terminal after the password its login sent: typed keys go
    out only once the login ended (at the shell's prompt, LOGIN_QUIET_S
    after it shows) or the server asked a question - wait for that (review
    5 of 0.15.189: no keys held, dropped before)."""
    return until(lambda: getattr(getattr(session, "_channel", None), "_gate_open", True),
                 seconds)


class Link:
    """A file session's Telnet link as the terminal reads it: open, and the
    address it reached (the terminal connects there, not by name)."""

    closed = False

    def __init__(self, port: int, host: str = "127.0.0.1") -> None:
        self._sock = type("Sock", (), {"getpeername": lambda _self: (host, port)})()


def started(session, *, rows=30, cols=100, folder=None, history=SH.FULL):
    s = RS.opener_for(session).session(rows=rows, cols=cols, initial_dir=folder, history=history)
    s.start()
    return s, Screen(s)


# -- Telnet ----------------------------------------------------------------------------------------


@pytest.fixture
def telnet(tmp_path):
    from tests.telnet_pty_server import PtyTelnetServer

    from core.telnet_client import TelnetSession

    server = PtyTelnetServer(username="alice", password="s3cret-pw", negotiate=True,
                             cwd=str(tmp_path), motd="Welcome to the lab\n")
    session = TelnetSession(server.host, server.port, username="alice", password="s3cret-pw")
    yield server, session
    session.close()
    server.close()


@posix_only
def test_happy_telnet_logs_in_with_the_sessions_credentials_and_negotiates(telnet, tmp_path):
    server, session = telnet
    assert TH.shell_kind(session) == TH.TELNET
    s, screen = started(session, rows=33, cols=111)
    try:
        assert screen.wait("$ "), screen.text
        assert server.connections == 2  # (the file session's and the terminal's own)
        assert server.failed_logins == 0
        # (the file session said "xterm" 80x24 first: core.telnet_client's own)
        assert server.terminal_types[-1] == "xterm-256color"
        assert server.window_sizes[-1] == (111, 33)
        assert {("WILL", 24), ("WILL", 31), ("DO", 1), ("DO", 3)} <= set(server.answers)
        assert "Welcome to the lab" in screen.text
        # The password went to the server, never to the screen or the log.
        assert "s3cret-pw" not in screen.text
        assert not hasattr(s, "_password") and "s3cret-pw" not in repr(vars(s))
        assert keys_go(s)
        s.write(b"echo TE''RM=$TERM\r")
        assert screen.wait("TERM=xterm-256color"), screen.text
    finally:
        screen.stop()
        s.close()


@posix_only
def test_happy_telnet_resize_sends_naws_and_the_shell_sees_it(telnet):
    server, session = telnet
    s, screen = started(session, rows=24, cols=80)
    try:
        assert screen.wait("$ ")
        s.resize(41, 133)
        assert until(lambda: server.window_sizes[-1:] == [(133, 41)]), server.window_sizes
        s.write(b"stty size\r")
        assert screen.wait("41 133"), screen.text
    finally:
        screen.stop()
        s.close()


@posix_only
def test_happy_telnet_starts_in_the_folder_with_the_history_mode(telnet, tmp_path):
    server, session = telnet
    folder = tmp_path / "it's a dir"
    folder.mkdir()
    s, screen = started(session, folder=str(folder), history=SH.OFF)
    try:
        # The start lines went first; typed once their prompt is back.
        assert screen.wait(lambda t: "cd -- " in t and t.endswith("$ ") and t.count("$ ") >= 2,
                           15), screen.text
        s.write(b"pwd\r")
        assert screen.wait("\n" + str(folder) + "\r\n"), screen.text
        assert b"unset HISTFILE" in server.typed
        # Enter as a terminal sends it: CR NUL (RFC 854), never a bare LF.
        assert b"\r\x00" in server.typed
    finally:
        screen.stop()
        s.close()


@posix_only
def test_sad_telnet_refused_login_says_so_and_ends(telnet):
    server, session = telnet
    session._password = "wrong"  # (as if the server's password changed since)
    s, screen = started(session)
    try:
        assert screen.wait("could not be opened"), screen.text
        assert "refused" in screen.text.lower()
        assert until(lambda: not s.is_active)
        assert "wrong" not in screen.text
    finally:
        screen.stop()
        s.close()


@posix_only
def test_sad_telnet_server_drop_ends_the_session(telnet):
    server, session = telnet
    s, screen = started(session)
    try:
        assert screen.wait("$ ")
        server.drop_all()
        assert until(lambda: not s.is_active), "the session did not end"
    finally:
        screen.stop()
        s.close()


@posix_only
def test_happy_telnet_close_ends_its_connection_and_threads(telnet):
    server, session = telnet
    before = {t.name for t in threading.enumerate()}
    s, screen = started(session)
    assert screen.wait("$ ")
    screen.stop()
    t0 = time.monotonic()
    s.close()
    assert time.monotonic() - t0 < 0.2  # (never waits)
    assert not s.is_active and s.read_ready() == b""
    assert until(lambda: not any(t.name.startswith("telnet-") for t in threading.enumerate()
                                 if t.name not in before), 5)
    # The file session is untouched.
    assert session.list_dir(".") is not None


@posix_only
def test_edge_telnet_close_while_connecting_opens_nothing(monkeypatch):
    import socket

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)  # accepts, never says a word: a slow server
    from core.telnet_client import TelnetSession

    session = TelnetSession.__new__(TelnetSession)
    session._host, session._port = "127.0.0.1", listener.getsockname()[1]
    session._username, session._password = "u", "p"
    session._proxy, session._address_family = None, "auto"
    session._transport = Link(listener.getsockname()[1])
    s = RS.TelnetOpener(session).session()
    s.start()
    assert s.is_active and s._starting
    s.close()
    assert until(lambda: not s._starting, 5)
    assert not s.is_active and s.read_ready() == b""
    listener.close()


@posix_only
def test_edge_a_flood_waits_in_a_bounded_buffer_and_all_of_it_arrives(telnet, monkeypatch):
    monkeypatch.setattr(RS, "OUTPUT_CAP", 256 * 1024)
    server, session = telnet
    s, screen = started(session)
    try:
        assert screen.wait("$ ")
        assert keys_go(s)
        screen.paused.set()
        s.write(b"head -c 3000000 /dev/zero | tr '\\0' x; echo; echo END-OF''-FLOOD\r")
        time.sleep(1.5)
        # The reader stopped at the cap: the server waits, memory does not grow.
        assert screen.max_buffered <= RS.OUTPUT_CAP + 128 * 1024
        screen.paused.clear()
        assert screen.wait("\nEND-OF-FLOOD\r\n", 30)
        assert screen.text.count("x") >= 3_000_000
    finally:
        screen.stop()
        s.close()


def test_security_a_server_that_echoes_the_password_shows_it_blanked():
    """login(1) turns the echo off; a broken or hostile server may not: the
    password it sends back is blanked before anything is shown."""
    import socket

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    password = "hunter2-very-secret"

    def serve() -> None:
        conn, _ = listener.accept()
        conn.settimeout(10)

        def line() -> bytes:
            data = b""
            while not data.endswith(b"\n"):
                data += conn.recv(1)
            return data

        conn.sendall(b"login: ")
        conn.sendall(line())          # (echoes the user name, as a tty does)
        conn.sendall(b"Password: ")
        conn.sendall(line())          # ... and the password - it should not
        conn.sendall(b"Last login: today\r\nbox$ ")
        time.sleep(2)
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    from core.telnet_client import TelnetSession

    session = TelnetSession.__new__(TelnetSession)
    session._host, session._port = "127.0.0.1", listener.getsockname()[1]
    session._username, session._password = "alice", password
    session._proxy, session._address_family = None, "auto"
    session._closed_by_user = False
    session._transport = Link(listener.getsockname()[1])
    s, screen = started(session)
    try:
        assert screen.wait("box$ "), screen.text
        assert password not in screen.text and "********" in screen.text
        assert "alice" in screen.text
    finally:
        screen.stop()
        s.close()
        listener.close()


def test_happy_telnet_negotiation_answers_once_and_escapes(monkeypatch):
    TT = RS._telnet_transport_class()
    t = TT.__new__(TT)
    t._rows, t._cols = 255, 300
    t._us, t._him, t._refused, t._cr_sent = set(), set(), set(), False
    sent: list[bytes] = []
    t.send_raw = sent.append
    t._answer = sent.append  # (negotiation answers are queued, never waited for)
    for _ in range(2):  # (asked twice: answered once - no loop)
        t._handle_option(0xFD, 31)   # DO NAWS
        t._handle_option(0xFB, 1)    # WILL ECHO
        t._handle_option(0xFD, 39)   # DO NEW-ENVIRON: refused
    assert sent.count(bytes([255, 251, 31])) == 1
    assert sent.count(bytes([255, 253, 1])) == 1
    assert sent.count(bytes([255, 252, 39])) == 1
    naws = [p for p in sent if p.startswith(bytes([255, 250, 31]))]
    # 300 = 0x012C, 255 rows: the 0xFF inside SB is doubled (RFC 855).
    assert naws[0] == bytes([255, 250, 31, 1, 44, 0, 255, 255, 255, 240])
    t._handle_subneg(bytes([24, 1]))
    assert sent[-1] == bytes([255, 250, 24, 0]) + b"xterm-256color" + bytes([255, 240])
    sent.clear()
    t.send_input(b"a\rb\r\n\xff")
    assert sent == [b"a\r\x00b\r\n\xff\xff"]


# -- Cisco IOS over Telnet -------------------------------------------------------------------------


def test_happy_cisco_terminal_is_just_a_terminal():
    from core.telnet_cisco import CiscoTelnetSession

    backend = CiscoTelnetSession.__new__(CiscoTelnetSession)

    class _T:
        closed = False

    backend._transport = _T()
    opener = RS.opener_for(backend)
    assert opener.kind == TH.TELNET and opener.protocol == "cisco-telnet"
    assert opener.start_lines(SH.OFF, "/show") == (b"", b"")  # no script, no cd for IOS
    assert opener.fixed_history == SH.SESSION and not opener.takes_folder
    assert TH.shell_kind(backend) == TH.TELNET
    backend._transport.closed = True
    assert TH.shell_kind(backend) == TH.NONE
    assert "closed; reconnect" in TH.no_shell_reason(backend)


# -- rlogin ----------------------------------------------------------------------------------------


def _fake_rlogin(tmp_path: Path) -> Path:
    """An ``rlogin`` on PATH: says its arguments, then a shell on its pty."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    script = bindir / "rlogin"
    script.write_text(textwrap.dedent(f"""\
        #!/bin/sh
        echo "ARGS:$*"
        echo "TERM:$TERM"
        cd {str(tmp_path)!r}
        PS1='$ ' exec /bin/sh -i
        """))
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return bindir


def _rsh(host="oldbox", user="root"):
    from core.rsh_client import RshSession

    backend = RshSession.__new__(RshSession)
    backend._host, backend._username, backend._port = host, user, 514
    return backend


@posix_only
def test_happy_rlogin_runs_the_system_program_with_size_term_and_folder(tmp_path, monkeypatch):
    bindir = _fake_rlogin(tmp_path)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    RS.refresh_rlogin()
    folder = tmp_path / "work dir"
    folder.mkdir()
    backend = _rsh()
    assert TH.shell_kind(backend) == TH.RLOGIN
    s, screen = started(backend, rows=27, cols=91, folder=str(folder), history=SH.OFF)
    try:
        assert screen.wait("ARGS:-8 -E -l root oldbox"), screen.text
        assert "TERM:xterm-256color" in screen.text
        # The start lines go once the prompt has been quiet: typed after them.
        assert screen.wait(lambda t: "cd -- " in t and t.rstrip().endswith("$"), 15), \
            screen.text
        s.write(b"stty size; pwd\r")
        assert screen.wait("27 91"), screen.text
        assert screen.wait(str(folder)), screen.text
        s.resize(30, 120)
        s.write(b"stty size\r")
        assert screen.wait("30 120"), screen.text
    finally:
        screen.stop()
        s.close()


@posix_only
def test_sad_rlogin_without_the_program_is_disabled_with_why(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    RS.refresh_rlogin()
    backend = _rsh()
    assert TH.shell_kind(backend) == TH.NONE
    reason = TH.no_shell_reason(backend)
    assert "rlogin program is not installed" in reason and "privileged port" in reason
    assert not TH.profile_has_shell(type("P", (), {"protocol": "rsh"})())


def test_sad_rlogin_refuses_an_option_for_a_host_or_user(monkeypatch):
    monkeypatch.setattr(RS, "refresh_rlogin",
                        lambda: RS.RloginProgram("/usr/bin/rlogin", "/usr/bin/netkit-rlogin"))
    for host, user in (("-oProxyCommand=x", "root"), ("box", "-froot"), ("a b", "root")):
        backend = _rsh(host=host, user=user)  # (held: the opener holds it weakly)
        with pytest.raises(OSError, match="not a"):
            RS.RloginOpener(backend).channel(24, 80, None)
    backend = _rsh()
    assert RS.RloginOpener(backend).channel(24, 80, None).argv() == [
        "/usr/bin/rlogin", "-8", "-E", "-l", "root", "oldbox"]


@posix_only
def test_sad_rlogin_that_ends_ends_the_session(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    script = bindir / "rlogin"
    script.write_text("#!/bin/sh\necho 'rlogin: connection refused'\nexit 1\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    backend = _rsh()  # (held: openers hold their backend weakly)
    s, screen = started(backend)
    try:
        assert screen.wait("connection refused")
        assert until(lambda: not s.is_active)
    finally:
        screen.stop()
        s.close()


# -- ADB -------------------------------------------------------------------------------------------


@pytest.fixture
def phone(tmp_path):
    pytest.importorskip("adb_shell")
    from tests.fake_adbd import FakeAdbd, PtyShell, make_device_tree

    from core import adb_client as adb

    root = str(tmp_path / "device")
    make_device_tree(root)
    device = FakeAdbd(root)
    shell = PtyShell(v2=True, cwd=root)
    device.services[b"shell,v2,TERM=xterm-256color,pty:"] = shell
    session = adb.AdbSession("127.0.0.1", device.port, adb_key_path=str(tmp_path / "key"))
    yield device, shell, session
    session.close()
    device.stop()


@posix_only
def test_happy_adb_shell_v2_with_pty_window_size_and_folder(phone, tmp_path):
    device, shell, session = phone
    assert TH.shell_kind(session) == TH.ADB
    folder = tmp_path / "device"
    s, screen = started(session, rows=35, cols=97, folder=str(folder))
    try:
        assert screen.wait("$ "), screen.text
        assert shell.terms == ["xterm-256color"] and shell.sizes[0] == (35, 97)
        s.write(b"stty size; pwd\r")
        assert screen.wait("35 97") and screen.wait(str(folder)), screen.text
        s.resize(50, 140)
        assert until(lambda: shell.sizes[-1] == (50, 140))
        # The file pane's own connection works on, beside the shell.
        assert "Download" in [i.name for i in session.list_dir("/sdcard")]
        s.write(b"exit\r")
        assert until(lambda: not s.is_active), "the shell's exit did not end the session"
    finally:
        screen.stop()
        s.close()
    assert session.connected


@posix_only
def test_edge_adb_without_shell_v2_gets_the_old_shell(phone):
    from tests.fake_adbd import PtyShell

    device, _shell, session = phone
    device.services.clear()
    old = PtyShell(v2=False)
    device.services[b"shell:"] = old
    s, screen = started(session)
    try:
        assert screen.wait("$ "), screen.text
        s.write(b"echo old-''shell\r")
        assert screen.wait("old-shell")
        assert device.opened[-2:] == [b"shell,v2,TERM=xterm-256color,pty:", b"shell:"]
    finally:
        screen.stop()
        s.close()


@posix_only
def test_sad_adb_phone_gone_ends_with_a_message(phone):
    device, _shell, session = phone
    s, screen = started(session)
    try:
        assert screen.wait("$ ")
        device.drop_connections()
        assert until(lambda: not s.is_active, 15)
    finally:
        screen.stop()
        s.close()


def test_sad_adb_shell_service_takes_only_a_plain_terminal_type():
    from core import adb_stream

    with pytest.raises(ValueError):
        adb_stream.open_shell(object(), term="xterm,raw:reboot")


# -- WinRM -----------------------------------------------------------------------------------------


class FakeWinRMProtocol:
    """pywinrm's Protocol as far as a shell uses it; runs "echo X" lines."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.out: list[bytes] = [b"PS C:\\Users\\u> "]
        self.lock = threading.Lock()
        self.concurrent = 0
        self.busy = False
        self.ended = False

    def _enter(self):
        if self.busy:
            self.concurrent += 1
        self.busy = True

    def open_shell(self, codepage=437, **_kw):
        self.calls.append(("open_shell", codepage))
        return "SHELL"

    def run_command(self, shell_id, command, arguments=()):
        self.calls.append(("run_command", command, list(arguments)))
        return "CMD"

    def send_command_input(self, shell_id, command_id, data, end=False):
        self._enter()
        try:
            self.calls.append(("send", bytes(data), end))
            if end:
                self.ended = True
            for line in bytes(data).decode().splitlines():
                if line.startswith("echo "):
                    self.out.append(line[5:].encode() + b"\n")
                self.out.append(b"PS C:\\Users\\u> ")
        finally:
            self.busy = False

    def get_command_output_raw(self, shell_id, command_id):
        from winrm.exceptions import WinRMOperationTimeoutError

        self._enter()
        try:
            if self.out:
                return self.out.pop(0), b"", 0, False
            if self.ended:
                return b"", b"", 0, True
            time.sleep(0.05)
            raise WinRMOperationTimeoutError()
        finally:
            self.busy = False

    def cleanup_command(self, shell_id, command_id):
        self.calls.append(("cleanup",))

    def close_shell(self, shell_id):
        self.calls.append(("close_shell",))


@pytest.fixture
def winrm_session():
    pytest.importorskip("winrm")
    from core.winrm_client import WinRMSession

    return WinRMSession("winbox.example", "corp\\u", "pw-not-shown", port=5986, use_https=True,
                        transport="ntlm", verify_ssl=True)


def test_happy_winrm_terminal_protocol_has_the_sessions_endpoint_auth_and_tls(winrm_session):
    file_protocol = winrm_session._session.protocol
    terminal = winrm_session.terminal_protocol(2)
    assert terminal is not file_protocol
    assert terminal.transport.endpoint == file_protocol.transport.endpoint \
        == "https://winbox.example:5986/wsman"
    assert terminal.transport.auth_method == file_protocol.transport.auth_method == "ntlm"
    assert terminal.transport.server_cert_validation == "validate"
    assert terminal.transport.username == "corp\\u"
    assert terminal.operation_timeout_sec == 2 < terminal.read_timeout_sec


def test_happy_winrm_terminal_never_weakens_certificate_checks():
    pytest.importorskip("winrm")
    from core.winrm_client import WinRMSession

    loose = WinRMSession("h", "u", "p", port=5986, verify_ssl=False)
    assert loose.terminal_protocol(2).transport.server_cert_validation == "ignore"
    strict = WinRMSession("h", "u", "p", port=5986, verify_ssl=True)
    assert strict.terminal_protocol(2).transport.server_cert_validation == "validate"


def test_happy_winrm_line_mode_powershell(winrm_session):
    fake = FakeWinRMProtocol()
    winrm_session.terminal_protocol = lambda timeout: fake
    assert TH.shell_kind(winrm_session) == TH.WINRM
    folder = "C:\\Users\\u\\it's ‘odd’ $(calc)"
    s, screen = started(winrm_session, cols=132, folder=folder)
    try:
        assert screen.wait("PS C:\\Users\\u> "), screen.text
        assert fake.calls[0] == ("open_shell", 65001)
        name, command, args = fake.calls[1]
        assert command == "powershell" and args[:4] == ["-NoLogo", "-NoProfile",
                                                       "-NonInteractive", "-EncodedCommand"]
        script = base64.b64decode(args[4]).decode("utf_16_le")
        b64 = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", script).group(1)
        assert base64.b64decode(b64).decode("utf-8") == folder  # (no quote to break out of)
        assert "Set-Location -LiteralPath" in script and "-Width 132" in script
        # Typed here: echoed here, nothing sent before Enter; Backspace edits.
        s.write(b"echo hellp\x7fo")
        assert screen.wait("echo hellp\b \bo")
        assert not [c for c in fake.calls if c[0] == "send"]
        s.write(b"\r")
        assert until(lambda: ("send", b"echo hello\n", False) in fake.calls)
        assert screen.wait("hello\r\n"), screen.text  # (LF as CR LF: no pty there)
        # Arrow keys and a paste's brackets never reach the server as garbage.
        s.write(b"\x1b[Aecho \x1b[200~y\x1b[201~\x1bOB\r")
        assert until(lambda: ("send", b"echo y\n", False) in fake.calls), fake.calls
        # Ctrl+C clears the line (said as ^C), Ctrl+U too.
        s.write(b"junk\x03echo x\r")
        assert until(lambda: ("send", b"echo x\n", False) in fake.calls)
        assert "^C" in screen.text
        s.write(b"more junk\x15echo z\r")
        assert until(lambda: ("send", b"echo z\n", False) in fake.calls), fake.calls
        assert fake.concurrent == 0  # (one call at a time on the protocol)
        s.write(b"\x04")  # Ctrl+D on an empty line: the end
        assert until(lambda: not s.is_active)
    finally:
        screen.stop()
        s.close()
    assert until(lambda: ("close_shell",) in fake.calls)
    assert s.history_mode == SH.OFF  # (no PSReadLine: nothing is kept)


def test_sad_winrm_connect_failure_is_said(winrm_session):
    def refuse(_timeout):
        raise OSError("WinRM: 401 Unauthorized")

    winrm_session.terminal_protocol = refuse
    s, screen = started(winrm_session)
    try:
        assert screen.wait("could not be opened"), screen.text
        assert until(lambda: not s.is_active)
    finally:
        screen.stop()
        s.close()


def test_edge_winrm_repl_script_fits_the_command_line():
    script = RS.winrm_repl_script(500, "C:\\" + "x" * 200)
    assert RS.winrm_command_length(script) < RS.WINRM_COMMAND_LIMIT
    opener = RS.WinRMOpener.__new__(RS.WinRMOpener)
    assert "too long" in opener.folder_problem("C:\\" + "y" * 4000)
    assert "control character" in opener.folder_problem("C:\\a\nb")
    assert opener.folder_problem("C:\\Users\\it's") == ""


# -- (b) and (c): no shell, and why ------------------------------------------------------------------


def test_sad_wmi_runs_no_commands_and_says_so():
    pytest.importorskip("impacket")
    from core.wmi_client import WMISession

    backend = WMISession.__new__(WMISession)
    assert TH.shell_kind(backend) == TH.NONE
    assert not callable(getattr(backend, "exec", None))  # (no Win32_Process.Create either)
    reason = TH.no_shell_reason(backend)
    assert reason.startswith("WMI reads file information only: it runs no commands")


def test_sad_every_other_protocol_names_itself_and_the_shells_there_are():
    from core.ram_fs import RamFsSession

    reason = TH.host_no_shell_reason(RamFsSession(), "ftp")
    assert reason.startswith("FTP: axross has no terminal for this protocol.")
    assert "Telnet, rlogin (rsh), ADB and WinRM" in reason and "RamFs" not in reason
    assert "RamFs" not in TH.no_shell_reason(RamFsSession())


def test_happy_profiles_with_a_shell():
    def p(protocol):
        return type("P", (), {"protocol": protocol})()

    for protocol in ("sftp", "scp", "telnet", "cisco-telnet", "adb", "winrm"):
        assert TH.profile_has_shell(p(protocol)), protocol
    for protocol in ("ftp", "smb", "s3", "wmi", "webdav", "postgres"):
        assert not TH.profile_has_shell(p(protocol)), protocol


def test_happy_one_opener_per_backend_and_none_for_others():
    from core.ram_fs import RamFsSession

    backend = _rsh()
    assert RS.opener_for(backend) is RS.opener_for(backend)
    assert RS.opener_for(RamFsSession()) is None
    assert TH.shell_transport(RamFsSession()) is None
