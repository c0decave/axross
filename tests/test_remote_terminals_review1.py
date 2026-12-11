"""Review 1 of the remote terminals (core.remote_shell) - a regression test
per finding, the reviewer's repros among them:

* H1 / M1: the Telnet login dialogue (core.telnet_client.login_dialogue,
  shared by the file session, the Cisco session and the terminal): a prompt
  counts only at the end of the last line once the server is quiet - a
  banner that mentions "password:" or "login:", a "####" banner segment, a
  user name ending in "$" never makes axross type the password at a user
  prompt or the start lines into the login;
* M2: rlogin's pty descriptor is closed only by the last thread out of a
  read or write - never under a waiting reader;
* M3: an ADB shell packet longer than 1 MiB ends the shell, never buffered;
* M4: rlogin with -8 -E (and the IP version where it takes one); an ssh
  registered as rlogin (or rsh) is refused; the lookup is off the GUI thread;
* M5: the WinRM console merges every PowerShell stream as text and decodes
  CLIXML on stderr; it is marked a preview;
* the Lows: the WinRM shell's idle time-out and goodbye at the end, the file
  session's address for the Telnet terminal, the ADB marker without a
  profile, no password in a kept start error, a short password's echo, a
  CR LF split between two writes;
* the mutation survivors: input cap, closed Telnet / ADB / WinRM backends,
  rlogin's child (descriptors, environment, SIGKILL, reaping), ADB stderr
  and exit packets, WinRM's cleanup_command, the start lines held at a
  password prompt and given up after a while, folder refusals, a closed
  remote pane opening no local shell, the reference given back before a
  reconnect.
"""

from __future__ import annotations

import base64
import os
import shutil
import signal
import socket
import stat
import sys
import textwrap
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core import remote_shell as RS  # noqa: E402
from core import shell_history as SH  # noqa: E402
from core import telnet_client as TC  # noqa: E402
from core import terminal_here as TH  # noqa: E402
from tests.test_remote_terminals import FakeWinRMProtocol, Screen, _rsh, until  # noqa: E402

posix_only = pytest.mark.skipif(os.name != "posix" or not shutil.which("sh"),
                                reason="needs a POSIX pty and sh")
PASSWORD = "hunter2-very-secret"


# -- a scripted Telnet server ------------------------------------------------------------------------


def rest(conn, got, idle=2.5) -> None:
    """Everything the client sends until it is quiet for *idle* seconds
    (generous: a loaded runner takes its time for the next line)."""
    conn.settimeout(idle)
    data = b""
    try:
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    got.append(data)


#: port -> set once the server's script is done (run_terminal waits for it).
_DONE: dict[int, threading.Event] = {}


def serve(script):
    """A one-connection server running *script(conn, line, got)*; *got*
    collects every line the client sent."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    got: list[bytes] = []
    done = threading.Event()
    _DONE[listener.getsockname()[1]] = done

    def run() -> None:
        conn, _ = listener.accept()
        conn.settimeout(20)

        def line() -> bytes:
            data = b""
            while not data.endswith(b"\n"):
                try:
                    c = conn.recv(1)
                except OSError:
                    break
                if not c:
                    break
                data += c
            got.append(data)
            return data

        try:
            script(conn, line, got)
        except OSError:
            pass
        done.set()
        time.sleep(1.0)
        conn.close()

    threading.Thread(target=run, daemon=True).start()
    return listener, got


class _Link:
    """The file session's Telnet link as the terminal reads it: open, and
    the address it reached."""

    closed = False

    def __init__(self, port: int) -> None:
        self._sock = type("Sock", (), {"getpeername": lambda _self: ("127.0.0.1", port)})()


def telnet_backend(port, password=PASSWORD, user="alice"):
    from core.telnet_client import TelnetSession

    s = TelnetSession.__new__(TelnetSession)
    s._host, s._port = "127.0.0.1", port
    s._username, s._password = user, password
    s._proxy, s._address_family = None, "auto"
    s._closed_by_user = False
    s._transport = _Link(port)
    return s


def run_terminal(backend, seconds=None, **kw):
    """The terminal against a scripted server, until the script is done
    (event-driven: no fixed sleep decides the outcome; *seconds* is unused,
    kept for the callers that said how long they expected)."""
    session = RS.opener_for(backend).session(**kw)
    session.start()
    screen = Screen(session)
    done = _DONE.get(backend._port)
    if done is not None:
        assert done.wait(30), "the scripted server never finished"
    assert until(lambda: not session._starting, 30), "the login never ended"
    time.sleep(0.3)
    screen.stop()
    session.close()
    return screen.text


# -- H1: a prompt only at the end of the last line ------------------------------------------------------


def test_repro_h1_a_banner_mentioning_password_gets_the_user_name_at_login():
    def script(conn, line, got):
        conn.sendall(b"NOTICE: forgot your password: call 555-0100\r\n\r\nlogin: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"box$ ")

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]), history=SH.OFF)
    assert got and got[0] == b"alice\r\n", got
    assert got[1] == PASSWORD.encode() + b"\r\n"
    assert PASSWORD not in shown


def test_security_a_banner_segment_ending_in_password_colon_gets_nothing(monkeypatch):
    """The banner's "password:" ends a segment of its own - the rest, and
    the real prompt, come a moment later: nothing is answered to it. (The
    quiet window is widened to 1 s: the server's 0.15 s pause stays far
    below it on a loaded runner.)"""
    monkeypatch.setattr(TC, "LOGIN_QUIET_S", 1.0)

    def script(conn, line, got):
        conn.sendall(b"Forgot your password:")
        time.sleep(0.15)
        conn.sendall(b" call x1234\r\n\r\nlogin: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"box$ ")

    listener, got = serve(script)
    run_terminal(telnet_backend(listener.getsockname()[1]))
    assert got[:2] == [b"alice\r\n", PASSWORD.encode() + b"\r\n"], got


def test_happy_a_banner_with_login_colon_in_it_is_no_login_prompt():
    def script(conn, line, got):
        conn.sendall(b"To login: use your directory account.\r\nLast login: never\r\n")
        time.sleep(0.5)
        conn.sendall(b"box login: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"box$ ")

    listener, got = serve(script)
    run_terminal(telnet_backend(listener.getsockname()[1]))
    assert got[:2] == [b"alice\r\n", PASSWORD.encode() + b"\r\n"], got


def test_happy_prompts_split_across_segments(monkeypatch):
    monkeypatch.setattr(TC, "LOGIN_QUIET_S", 1.0)  # (the 0.12 s pauses stay far below it)

    def script(conn, line, got):
        for piece in (b"box lo", b"gin", b": "):
            conn.sendall(piece)
            time.sleep(0.12)
        line()
        for piece in (b"Pass", b"word", b":", b" "):
            conn.sendall(piece)
            time.sleep(0.12)
        line()
        conn.sendall(b"box")
        time.sleep(0.12)
        conn.sendall(b"$ ")
        rest(conn, got)

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]), seconds=4.0,
                         history=SH.OFF)
    assert got[:2] == [b"alice\r\n", PASSWORD.encode() + b"\r\n"], got
    # Logged in: the start lines went to the shell, after the password.
    assert len(got) >= 3 and b"unset HISTFILE" in got[2], got
    assert "box$" in shown


def test_happy_a_device_with_a_line_password_gets_only_the_password():
    def script(conn, line, got):
        conn.sendall(b"\r\nUser Access Verification\r\n\r\nPassword: ")
        line()
        conn.sendall(b"\r\nrouter>")

    listener, got = serve(script)
    run_terminal(telnet_backend(listener.getsockname()[1]))
    assert got[0] == PASSWORD.encode() + b"\r\n", got


def test_happy_cisco_username_prompt():
    def script(conn, line, got):
        conn.sendall(b"\r\nUser Access Verification\r\n\r\nUsername: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"\r\nrouter#")

    listener, got = serve(script)
    run_terminal(telnet_backend(listener.getsockname()[1]))
    assert got[:2] == [b"alice\r\n", PASSWORD.encode() + b"\r\n"], got


def test_repro_m1_a_hash_banner_segment_is_no_shell_prompt():
    def script(conn, line, got):
        conn.sendall(b"################################\r\n# Authorized access only       #\r\n"
                     b"################################\r\n")
        time.sleep(0.5)  # (getty writes the issue, then the prompt)
        conn.sendall(b"box login: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"box$ ")
        rest(conn, got)

    listener, got = serve(script)
    run_terminal(telnet_backend(listener.getsockname()[1]), seconds=4.5, history=SH.SESSION,
                 initial_dir="/srv")
    assert got[:2] == [b"alice\r\n", PASSWORD.encode() + b"\r\n"], got
    assert b"unset HISTFILE" in got[2]


def test_sad_a_user_name_ending_in_dollar_is_no_shell_prompt():
    """A machine account (HOST$) echoed at the user prompt: the terminal
    waits for the password prompt - and if none comes, types nothing."""
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"HOST$")  # (echo, no password prompt)
        rest(conn, got, idle=2.5)

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1], user="HOST$"),
                         seconds=3.5, history=SH.OFF, initial_dir="/srv")
    # The password and the start lines never went out.
    assert got == [b"HOST$\r\n", b""], got
    assert "HOST$" in shown


def test_sad_a_refused_user_name_is_a_refusal():
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"\r\nlogin: ")
        time.sleep(1)

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]))
    assert "could not be opened" in shown and "refused" in shown.lower()
    assert got == [b"alice\r\n"]


def test_sad_a_refusal_in_words_without_a_new_prompt_is_a_refusal():
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"\r\n% Authentication failed\r\n")
        time.sleep(3)

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]), seconds=2.0)
    assert "could not be opened" in shown and "refused" in shown.lower(), shown


def test_sad_a_new_login_prompt_after_the_password_is_a_refusal():
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"\r\n\r\nbox login: ")  # (no word of why)
        time.sleep(3)

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]), seconds=2.0)
    assert "could not be opened" in shown and "refused" in shown.lower(), shown


def test_sad_a_user_prompt_with_no_user_name_set_types_nothing(monkeypatch):
    def script(conn, line, got):
        conn.sendall(b"login: ")
        rest(conn, got, idle=2.0)

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1], user=""), seconds=2.5,
                         history=SH.OFF)
    assert got == [b""], got
    assert "login:" in shown


def test_sad_an_unknown_dialogue_is_handed_to_the_user(monkeypatch):
    """No prompt this knows: nothing is typed for the user (not the password,
    not the start lines) - the terminal is theirs."""
    monkeypatch.setattr(RS, "LOGIN_TIMEOUT", 1.5)

    def script(conn, line, got):
        conn.sendall(b"Enter the code from your token card ")
        rest(conn, got, idle=6.0)

    listener, got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    session = RS.opener_for(backend).session(history=SH.OFF, initial_dir="/srv")
    session.start()
    screen = Screen(session)
    try:
        assert screen.wait("prompt was not recognised", 15), screen.text
        assert "token card" in screen.text and session.start_lines_dropped
    finally:
        screen.stop()
        session.close()
    assert until(lambda: got == [b""], 10), got  # nothing was typed for the user


@pytest.mark.parametrize("text, kind", [
    ("box login: ", TC.USER),
    ("Username:", TC.USER),
    ("Password: ", TC.PASSWORD),
    ("forgot your password: call x\r\n", ""),
    ("forgot your password: call x\r\nlogin: ", TC.USER),
    ("user@box:~$ ", TC.SHELL),
    ("# ", TC.SHELL),
    ("router>", TC.SHELL),
    ("\x1b[01;32muser@box\x1b[0m:~$ ", TC.SHELL),
    ("################################\r\n", ""),
    ("################################", ""),
    ("# Authorized access only #", ""),
    ("$ ls\r\nfoo", ""),
    ("################\r\nbox$ ", TC.SHELL),
    ("Password:\r\nbox$ ", TC.SHELL),
])
def test_happy_prompt_kind_reads_only_the_last_line(text, kind):
    assert TC.prompt_kind(text) == kind


def test_happy_the_file_session_logs_in_by_the_same_rules():
    """core.telnet_client's own login: the banner that made the terminal
    type the password at "login:" gets the user name there."""
    def script(conn, line, got):
        conn.sendall(b"Forgot your password: call x1234\r\n\r\nlogin: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"box$ ")
        time.sleep(0.5)

    listener, got = serve(script)
    transport = TC._TelnetTransport("127.0.0.1", listener.getsockname()[1])
    shell = TC._ShellSession.__new__(TC._ShellSession)
    shell._transport, shell._username, shell._password = transport, "alice", PASSWORD
    try:
        shell._login(5.0)
    finally:
        transport.close()
    assert got[:2] == [b"alice\r\n", PASSWORD.encode() + b"\r\n"]


def test_happy_the_cisco_session_logs_in_by_the_same_rules():
    from core.telnet_cisco import CiscoTelnetSession

    def script(conn, line, got):
        conn.sendall(b"\r\nPlease login: with your TACACS account\r\n\r\nUsername: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"\r\nrouter>")
        line()  # terminal length 0
        conn.sendall(b"terminal length 0\r\nrouter>")
        time.sleep(0.5)

    listener, got = serve(script)
    session = CiscoTelnetSession("127.0.0.1", listener.getsockname()[1], username="alice",
                                 password=PASSWORD, timeout=5)
    try:
        assert session._prompt_re.pattern.endswith("router(?:\\([\\w\\-]+\\))?[>#] *$")
    finally:
        session.close()
    assert got[:2] == [b"alice\r\n", PASSWORD.encode() + b"\r\n"]


# -- L5 / L6 / L7 / L2: Telnet details -----------------------------------------------------------------


def test_security_a_short_password_echoed_is_blanked():
    def script(conn, line, got):
        conn.sendall(b"login: ")
        conn.sendall(line())
        conn.sendall(b"Password: ")
        conn.sendall(line())  # echoed back
        conn.sendall(b"box$ ")

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1], password="q7"))
    assert "Password: ********" in shown, shown
    assert "q7" not in shown


def test_security_a_later_echo_of_a_long_password_is_blanked_too():
    """Not right after the password (a bell, a colour code before it): the
    password anywhere in the login's output is blanked."""
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        pw = line().rstrip(b"\r\n")
        conn.sendall(b"\x07\x1b[1m" + pw + b"\x1b[0m\r\nbox$ ")

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]))
    assert PASSWORD not in shown and "********" in shown, shown


def test_security_a_failed_start_keeps_no_frames_with_the_password():
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"\r\nLogin incorrect\r\nlogin: ")
        time.sleep(1)

    listener, got = serve(script)
    session = RS.opener_for(telnet_backend(listener.getsockname()[1])).session()
    session.start()
    assert until(lambda: not session._starting, 10)
    error = session._start_error
    assert error is not None and error.__traceback__ is None
    cause = error.__cause__ or error.__context__
    assert cause is None or cause.__traceback__ is None
    session.close()


def test_edge_a_cr_lf_split_between_two_writes_is_one_line_end():
    TT = RS._telnet_transport_class()
    t = TT.__new__(TT)
    t._us, t._cr_sent = set(), False
    sent: list[bytes] = []
    t.send_raw = sent.append
    t.send_input(b"ls\r")
    t.send_input(b"\npwd\r")
    t.send_input(b"x")
    assert sent == [b"ls\r\x00", b"pwd\r\x00", b"x"]


@posix_only
def test_security_the_telnet_terminal_reaches_the_file_sessions_address(tmp_path):
    """Not a new DNS answer: the address the file session reached."""
    from tests.telnet_pty_server import PtyTelnetServer

    from core.telnet_client import TelnetSession

    server = PtyTelnetServer(username="alice", password=PASSWORD, cwd=str(tmp_path))
    session = TelnetSession(server.host, server.port, username="alice", password=PASSWORD)
    try:
        session._host = "name-that-no-longer-resolves.invalid"
        s = RS.opener_for(session).session()
        s.start()
        screen = Screen(s)
        assert screen.wait("$ "), screen.text
        screen.stop()
        s.close()
    finally:
        session.close()
        server.close()
    assert RS._peer_address(type("B", (), {"_transport": None})()) == ""


def test_happy_the_telnet_closed_backend_has_no_shell():
    backend = telnet_backend(1)
    assert TH.shell_kind(backend) == TH.TELNET
    backend._closed_by_user = True
    assert TH.shell_kind(backend) == TH.NONE
    assert "closed; reconnect" in TH.no_shell_reason(backend)


# -- M2: rlogin's descriptor -----------------------------------------------------------------------------


@posix_only
def test_repro_m2_close_under_a_waiting_reader_never_frees_its_number(monkeypatch):
    from core import posix_compat

    ch = RS.RloginChannel("/bin/true", "", "h", 24, 80)
    r, w = os.pipe()  # stands in for the pty master
    ch._fd = r
    entered, go = threading.Event(), threading.Event()
    real = posix_compat.wait_io

    def slow_wait(read=(), write=(), timeout=0.0):
        entered.set()
        go.wait(5)  # recv is inside its wait
        return real(read, write, timeout)

    monkeypatch.setattr(posix_compat, "wait_io", slow_wait)
    got = {}
    reader = threading.Thread(target=lambda: got.setdefault("data", ch.recv(0.2)))
    reader.start()
    assert entered.wait(5)
    ch.close()  # (the real one: from another thread)
    os.fstat(r)  # still open: the reader is in its wait
    r2, w2 = os.pipe()  # the next socket or file axross opens
    try:
        assert r not in (r2, w2), "the reader's descriptor number was freed under it"
        os.write(w2, b"SECRET-OF-ANOTHER-CONNECTION")
        go.set()
        reader.join(5)
        assert got.get("data") is None, got
        # The reader closed it on its way out.
        with pytest.raises(OSError):
            os.fstat(r)
        assert os.read(r2, 100) == b"SECRET-OF-ANOTHER-CONNECTION"
    finally:
        for fd in (w, r2, w2):
            os.close(fd)


@posix_only
def test_happy_a_close_with_nobody_reading_closes_at_once():
    ch = RS.RloginChannel("/bin/true", "", "h", 24, 80)
    r, w = os.pipe()
    ch._fd = r
    ch.close()
    with pytest.raises(OSError):
        os.fstat(r)
    os.close(w)
    assert ch.recv(0.1) is None
    with pytest.raises(RS.ShellEnded):
        ch.send(b"x")


# -- M4: rlogin's program and flags -------------------------------------------------------------------------


@pytest.mark.parametrize("real, family, flags", [
    ("/usr/bin/netkit-rlogin", "-6", ["-8", "-E"]),
    ("/usr/bin/inetutils-rlogin", "-6", ["-8", "-E", "-6"]),
    ("/usr/bin/rsh-redone-rlogin", "-4", ["-4"]),
    ("/usr/bin/rlogin", "", ["-8", "-E"]),
])
def test_happy_rlogin_flags_per_program(real, family, flags):
    assert RS.RloginProgram("/usr/bin/rlogin", real).flags(family) == flags


def _bin(tmp_path: Path, name: str, body: str, *, link_as: str | None = None) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    real = bindir / name
    real.write_text(body)
    real.chmod(real.stat().st_mode | stat.S_IXUSR)
    if link_as:
        (bindir / link_as).symlink_to(real)
    return bindir


@posix_only
def test_sad_an_ssh_registered_as_rlogin_is_no_rlogin(tmp_path, monkeypatch):
    bindir = _bin(tmp_path, "ssh", "#!/bin/sh\nexit 0\n", link_as="rlogin")
    monkeypatch.setenv("PATH", str(bindir))
    RS.refresh_rlogin()
    backend = _rsh()
    assert RS.rlogin_status()[0] == RS.RLOGIN_SSH and RS.rlogin_program() is None
    assert TH.shell_kind(backend) == TH.NONE
    assert "OpenSSH" in TH.no_shell_reason(backend)


@posix_only
def test_sad_an_ssh_registered_as_rsh_is_refused(tmp_path, monkeypatch):
    from core import rsh_client

    bindir = _bin(tmp_path, "ssh", "#!/bin/sh\nexit 0\n", link_as="rsh")
    monkeypatch.setenv("PATH", str(bindir))
    with pytest.raises(ImportError, match="OpenSSH"):
        rsh_client._ensure_rsh_available()


def test_happy_the_rlogin_lookup_never_runs_on_the_asking_thread(monkeypatch):
    calls = []
    real = shutil.which

    def which(name, *a, **kw):
        calls.append(threading.current_thread() is threading.main_thread())
        return real(name, *a, **kw)

    monkeypatch.setattr(shutil, "which", which)
    monkeypatch.setenv("PATH", os.environ.get("PATH", "") + os.pathsep + "/a-new-entry")
    assert RS.rlogin_status()[0] == RS.RLOGIN_PENDING  # (answered at once)
    assert until(lambda: RS.rlogin_status()[0] != RS.RLOGIN_PENDING, 5)
    assert calls and not any(calls)


@posix_only
def test_happy_rlogins_child_gets_no_descriptor_and_no_loader_path(tmp_path, monkeypatch):
    bindir = _bin(tmp_path, "rlogin", textwrap.dedent("""\
        #!/bin/sh
        echo "FDS:$(ls /proc/$$/fd | tr '\\n' ' ')"
        echo "LD:${LD_LIBRARY_PATH-unset}"
        exec sleep 30
        """))
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("LD_LIBRARY_PATH", "/opt/frozen-bundle/lib")
    import fcntl

    opened = os.open(os.devnull, os.O_RDONLY)  # a descriptor of axross's own,
    # inheritable, at a free number from 77 up (no shell uses those; dup2 onto
    # a fixed 77 raced another thread of the worker taking it: EBUSY)
    keep = fcntl.fcntl(opened, fcntl.F_DUPFD, 77)
    os.set_inheritable(keep, True)
    os.close(opened)
    try:
        backend = _rsh()  # (held: openers hold their backend weakly)
        s = RS.RloginOpener(backend).session()
        s.start()
        screen = Screen(s)
        assert screen.wait("LD:"), screen.text
        fds = screen.text.split("FDS:")[1].split("\n")[0].split()
        assert {"0", "1", "2"} <= set(fds) and str(keep) not in fds, fds
        assert "LD:unset" in screen.text
        screen.stop()
        s.close()
    finally:
        os.close(keep)


@posix_only
def test_happy_an_rlogin_that_ignores_the_hangup_is_killed_and_reaped(tmp_path, monkeypatch):
    bindir = _bin(tmp_path, "rlogin", textwrap.dedent("""\
        #!/bin/sh
        trap '' HUP TERM
        echo "PID:$$"
        while :; do sleep 1; done
        """))
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(RS, "RLOGIN_HANGUP_GRACE_S", 0.3)
    backend = _rsh()  # (held: openers hold their backend weakly)
    s = RS.RloginOpener(backend).session()
    s.start()
    screen = Screen(s)
    assert screen.wait("PID:"), screen.text
    pid = int(screen.text.split("PID:")[1].split()[0])
    screen.stop()
    s.close()

    def gone() -> bool:
        try:
            with open(f"/proc/{pid}/stat") as fh:
                return fh.read().split(")")[1].split()[0] == "Z" and False
        except OSError:
            return True  # (reaped: no zombie left)

    assert until(gone, 10), f"rlogin {pid} still there"


@posix_only
def test_happy_nothing_is_typed_after_a_password_prompt_until_apply_now(tmp_path,
                                                                       monkeypatch):
    """rlogin asks for a password (no .rhosts trust): the terminal is the
    user's at once and nothing is ever typed for them - not at the password
    prompt, not at the shell prompt after it (review 4: a late start line
    went into a heredoc). Apply now sends history and folder when asked."""
    bindir = _bin(tmp_path, "rlogin", textwrap.dedent(f"""\
        #!/bin/sh
        printf 'Password: '
        read pw
        echo "GOT:$pw"
        cd {str(tmp_path)!r}
        PS1='$ ' exec /bin/sh -i
        """))
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    folder = tmp_path / "start here"
    folder.mkdir()
    backend = _rsh()  # (held: openers hold their backend weakly)
    s = RS.RloginOpener(backend).session(initial_dir=str(folder), history=SH.OFF)
    s.start()
    screen = Screen(s)
    try:
        assert screen.wait("Password: ")
        time.sleep(1.5)
        assert "GOT:" not in screen.text  # nothing typed at the password prompt
        assert s.start_lines_dropped
        s.write(b"typed-by-the-user\r")
        assert screen.wait("GOT:typed-by-the-user")
        assert screen.wait(lambda t: t.rstrip().endswith("$"), 10)
        time.sleep(1.0)
        assert "cd --" not in screen.text and "HISTFILE" not in screen.text
        assert s.apply_start_lines("Password: ")  # (refused: not at a shell's prompt)
        assert s.apply_start_lines("$ ") == ""  # (the user's click, at the prompt)
        assert screen.wait("cd -- ")
        assert screen.wait(lambda t: t.count("$ ") >= 2 and t.rstrip().endswith("$"), 10)
        s.write(b"pwd\r")
        assert screen.wait("\n" + str(folder) + "\r\n"), screen.text
        assert s.apply_start_lines("$ ")  # (once: refused now)
    finally:
        screen.stop()
        s.close()


@posix_only
def test_sad_start_lines_are_given_up_without_a_prompt(tmp_path, monkeypatch):
    bindir = _bin(tmp_path, "rlogin", "#!/bin/sh\necho 'a menu, no prompt'\nexec cat\n")
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(RS, "RLOGIN_PROMPT_WAIT_S", 2.0)
    backend = _rsh()  # (held: openers hold their backend weakly)
    s = RS.RloginOpener(backend).session(initial_dir="/srv", history=SH.OFF)
    s.start()
    screen = Screen(s)
    try:
        assert screen.wait("prompt was not recognised", 6), screen.text
        assert "cd --" not in screen.text and "HISTFILE" not in screen.text
    finally:
        screen.stop()
        s.close()


# -- M3 and the ADB packets ----------------------------------------------------------------------------------


class _Packets:
    """A shell v2 stream from a list of reads."""

    def __init__(self, reads):
        self.reads = list(reads)

    def read(self, n, timeout):
        if not self.reads:
            raise TimeoutError("nothing arrived in time")  # (open, quiet)
        return self.reads.pop(0)

    def write(self, data):
        pass

    def close(self):
        pass


def _adb_channel(reads):
    ch = RS.AdbChannel.__new__(RS.AdbChannel)
    ch._stream, ch._v2, ch._inbuf = _Packets(reads), True, bytearray()
    ch._exited, ch._closed = False, False
    return ch


def test_repro_m3_a_huge_shell_packet_ends_the_shell_unbuffered():
    header = bytes([1]) + (0xFFFFFFF0).to_bytes(4, "little")
    ch = _adb_channel([header] + [b"A" * 65536] * 50)
    with pytest.raises(RS.ShellEnded, match="more than the shell protocol allows"):
        for _ in range(60):
            ch.recv(0.1)
    assert len(ch._inbuf) == 0


def test_happy_adb_stderr_is_shown_and_the_exit_packet_ends_it():
    def packet(kind, data):
        return bytes([kind]) + len(data).to_bytes(4, "little") + data

    ch = _adb_channel([packet(1, b"out "), packet(2, b"err\r\n") + packet(3, b"\x00")])
    assert ch.recv(0.1) == b"out "
    assert ch.recv(0.1) == b"err\r\n"
    assert ch.recv(0.1) is None  # (exited - although the stream is still open)


def test_happy_the_adb_marker_comes_from_the_session_itself():
    pytest.importorskip("adb_shell")
    from core.adb_client import AdbSession

    tcp = AdbSession.__new__(AdbSession)
    tcp._usb = False
    usb = AdbSession.__new__(AdbSession)
    usb._usb = True
    assert RS.opener_for(tcp).unencrypted()
    assert not RS.opener_for(usb).unencrypted()
    tcp._closed = True
    assert TH.shell_kind(tcp) == TH.NONE


# -- M5 and WinRM -----------------------------------------------------------------------------------------


def test_happy_the_repl_merges_every_stream_as_text():
    script = RS.winrm_repl_script(100, None)
    assert "$ProgressPreference = 'SilentlyContinue'" in script
    assert "*>&1" in script and "WarningRecord" in script and "InformationRecord" in script


def test_happy_clixml_on_stderr_is_shown_as_text_also_when_cut():
    doc = ('#< CLIXML\r\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell'
           '/2004/04"><Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation'
           '.PSCustomObject</T></TN><MS><I64 N="SourceId">1</I64></MS></Obj>'
           '<S S="Error">Get-Item : not there_x000D__x000A_</S>'
           '<S S="Warning">disk &amp; tape low</S></Objs>')
    decoder = RS._StderrText()
    out = decoder.feed(doc[:50]) + decoder.feed(doc[50:]) + decoder.feed("plain\n")
    assert out == "Get-Item : not there\r\n\nWARNING: disk & tape low" + "plain\n" or \
        out == "Get-Item : not there\r\nWARNING: disk & tape lowplain\n", repr(out)
    assert "CLIXML" not in out and "<Objs" not in out


def test_happy_winrm_close_cleans_up_the_command_and_shell_with_an_idle_limit():
    pytest.importorskip("winrm")
    from core.winrm_client import WinRMSession

    backend = WinRMSession("winbox", "u", "pw", port=5986)
    fake = FakeWinRMProtocol()
    shells = []
    real_open = fake.open_shell

    def open_shell(codepage=437, **kw):
        shells.append(kw)
        return real_open(codepage=codepage)

    fake.open_shell = open_shell
    backend.terminal_protocol = lambda _t: fake
    s = RS.opener_for(backend).session()
    s.start()
    screen = Screen(s)
    assert screen.wait("PS C:")
    screen.stop()
    assert RS.close_all(timeout=3.0) == 0
    assert ("cleanup",) in fake.calls and ("close_shell",) in fake.calls
    assert fake.calls.index(("cleanup",)) < fake.calls.index(("close_shell",))
    assert shells == [{"idle_timeout": RS.WINRM_IDLE}]
    backend.close()
    assert TH.shell_kind(backend) == TH.NONE


@pytest.mark.skipif(not (shutil.which("pwsh") and os.environ.get("AXROSS_PWSH_TESTS")),
                    reason="needs pwsh and AXROSS_PWSH_TESTS=1 (no pwsh is installed here)")
def test_e2e_the_repl_under_a_real_powershell(tmp_path):
    """The console under pwsh itself, stdin piped as WinRM pipes it: a
    prompt, an incomplete block waiting with >>, a warning as text, an
    error, a non-ASCII folder, exit."""
    import subprocess

    folder = tmp_path / "Ordner äöü"
    folder.mkdir()
    script = RS.winrm_repl_script(120, str(folder))
    encoded = base64.b64encode(script.encode("utf_16_le")).decode("ascii")
    lines = "if ($true) {\n'in-block'\n}\nWrite-Warning 'careful'\nGet-Item nope\n(Get-Location).Path\nexit\n"
    out = subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive",
                          "-EncodedCommand", encoded], input=lines.encode("utf-8"),
                         capture_output=True, timeout=120)
    text = out.stdout.decode("utf-8")
    assert "PS " in text and ">> " in text and "in-block" in text
    assert "WARNING: careful" in text and "nope" in text and "Ordner äöü" in text
    assert "CLIXML" not in text and "CLIXML" not in out.stderr.decode("utf-8", "replace")


# -- the rest of the survivors -------------------------------------------------------------------------------


def test_edge_input_beyond_the_cap_is_dropped(monkeypatch):
    monkeypatch.setattr(RS, "INPUT_CAP", 10)
    s = RS.RemoteTerminalSession(RS.TelnetOpener(telnet_backend(1)))
    s._running = True
    s.write(b"0123456789abcdef")
    assert s.pending_input() == 10
    s.write(b"more")
    assert s.pending_input() == 10


def test_happy_the_cleartext_summary_is_translatable():
    import json

    german = json.loads((Path(__file__).resolve().parent.parent / "resources" / "i18n"
                         / "de.json").read_text(encoding="utf-8"))
    assert "{shell}" in german["{shell} – cleartext – anyone on the network can read it"]
    assert "Preview: this terminal has not been tried against a real server yet." in german


def test_happy_the_cleartext_summary_is_said_in_german():
    from core import i18n as I18N

    backend = _rsh()
    I18N.install("de")
    try:
        summary = RS.RloginOpener(backend).security().summary
    finally:
        I18N.install("en")
    assert summary.startswith("rlogin – Klartext"), summary
