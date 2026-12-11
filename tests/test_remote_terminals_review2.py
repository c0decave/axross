"""Review 2 of the remote terminals - a regression test per finding, the
reviewer's repros among them:

* R2-H1: real prompts are prompts - bash's own ``-bash-5.2$``, BusyBox's
  ``~ #`` / ``~ $``, zsh's ``%``, Cisco's ``>`` / ``#``, root's ``#``,
  ``_svc@box$``, PowerShell's ``PS C:\\>`` - for the Telnet FILE session
  (a released feature: it logged in on main) and for the terminal; banner
  rules (``####``, ``# … #``, ``====``, ``***``) are not;
* R2-M1: the terminal shows the login dialogue as it arrives, hands an
  unknown one over within seconds, knows German / Spanish prompts - and
  still never shows the password;
* R2-L1 … L6: a silent hang-up after the password is a refused login;
  rlogin's self-pipe never leaks when a start is closed; no DNS fallback;
  the Terminal Panel's marker, reference and separate keys; the four
  mutation survivors.
"""

from __future__ import annotations

import os
import shutil
import socket
import sys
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
from tests.test_remote_terminals import Link, Screen, _rsh, until  # noqa: E402
from tests.test_remote_terminals_review1 import (  # noqa: E402
    PASSWORD,
    run_terminal,
    serve,
    telnet_backend,
)

posix_only = pytest.mark.skipif(os.name != "posix" or not shutil.which("sh"),
                                reason="needs a POSIX pty and sh")

#: Prompts of real systems - each must be a shell prompt.
REAL_PROMPTS = [
    "alice@box:~$ ",      # bash, Debian's default
    "-bash-5.2$ ",        # bash's own default of a login shell (no rc file)
    "-bash-4.2# ",
    "~ # ",               # BusyBox ash, root in its home folder
    "~ $ ",
    "/ # ",               # BusyBox in /
    "box% ",              # zsh
    "router>",            # Cisco user mode
    "router#",            # Cisco privileged
    "# ",                 # root, sh
    "_svc@box$ ",         # a user name starting with "_"
    "PS C:\\> ",          # PowerShell
]
#: Banner lines ending in a prompt character - none may count.
BANNERS = [
    "################################",
    "# Authorized access only       #",
    "================================#",
    "*** Authorized access only ***",
    "=== Welcome ===",
    "# # #",
]


# -- R2-H1: the prompt tables ----------------------------------------------------------------------


@pytest.mark.parametrize("prompt", REAL_PROMPTS)
def test_happy_real_prompts_are_shell_prompts(prompt):
    assert TC.prompt_kind(prompt) == TC.SHELL
    assert TC.prompt_kind("Last login: today\r\n" + prompt) == TC.SHELL


@pytest.mark.parametrize("text", [
    "# Authorized access only #\r\n~ # ",
    "Welcome " + "x" * 300 + "\r\nbox$ ",
    "################\r\n-bash-5.2$ ",
])
def test_happy_only_the_last_line_decides(text):
    assert TC.prompt_kind(text) == TC.SHELL


def test_security_a_banner_pause_shorter_than_the_quiet_window_gets_no_answer():
    """login_dialogue itself, with its own quiet window (no server thread,
    no load): "Forgot your password:" ends a segment, the rest follows a
    moment later - the password never goes out at it."""
    pieces = ["Forgot your password:", "", " call x1234\r\nlogin: ", None]
    sent: list[str] = []

    def read(wait: float) -> str:
        if pieces and pieces[0] is not None:
            piece = pieces.pop(0)
            if not piece:
                time.sleep(0.05)  # (the pause: far below LOGIN_QUIET_S)
            return piece
        time.sleep(wait)
        return ""

    def send(line: str) -> None:
        sent.append(line)
        if pieces and pieces[0] is None:
            pieces[:] = ["Password: ", None] if line == "alice" else ["box$ "]

    assert TC.LOGIN_QUIET_S >= 0.2
    assert TC.login_dialogue(read, send, "alice", PASSWORD, timeout=10,
                             shell_after_user=False) is True
    assert sent == ["alice", PASSWORD]


@pytest.mark.parametrize("banner", BANNERS)
def test_sad_banner_rules_are_no_prompts(banner):
    assert TC.prompt_kind(banner) == ""
    assert TC.prompt_kind(banner + "\r\n") == ""


def _pty_server(tmp_path, **kw):
    from tests.telnet_pty_server import PtyTelnetServer

    return PtyTelnetServer(username="alice", password=PASSWORD, cwd=str(tmp_path), **kw)


@posix_only
@pytest.mark.parametrize("prompt", REAL_PROMPTS)
def test_happy_the_file_session_logs_in_at_each_real_prompt(prompt, tmp_path):
    """The released feature: main logged in at all of these within seconds."""
    with _pty_server(tmp_path, env={"PS1": prompt}) as server:
        started = time.monotonic()
        session = TC.TelnetSession(server.host, server.port, username="alice",
                                   password=PASSWORD)
        try:
            assert time.monotonic() - started < 15
            assert session.list_dir(str(tmp_path)) is not None
        finally:
            session.close()


@posix_only
@pytest.mark.parametrize("prompt", REAL_PROMPTS)
def test_happy_the_terminal_logs_in_at_each_real_prompt(prompt, tmp_path):
    with _pty_server(tmp_path, env={"PS1": prompt}) as server:
        backend = telnet_backend(server.port)
        session = RS.opener_for(backend).session(history=SH.OFF, initial_dir=str(tmp_path))
        session.start()
        screen = Screen(session)
        try:
            if prompt.rstrip().endswith(">"):
                # Logged in, but not a POSIX shell's prompt (review 4, N4: a
                # menu, a network CLI, cmd.exe, fish): no start lines, said.
                assert until(lambda: session.start_lines_dropped, 20), screen.text
                assert b"HISTFILE" not in server.typed
            else:
                # Logged in and the prompt known: the start lines went to the shell.
                assert until(lambda: b"unset HISTFILE" in server.typed, 20), screen.text
            assert server.failed_logins == 0
        finally:
            screen.stop()
            session.close()


@posix_only
@pytest.mark.parametrize("banner", BANNERS)
def test_sad_a_banner_before_the_login_and_after_it_is_no_prompt(banner, tmp_path):
    """The banner as /etc/issue and as the message of the day: the file
    session and the terminal answer the real prompts only."""
    with _pty_server(tmp_path, issue=banner + "\n", motd=banner + "\n") as server:
        session = TC.TelnetSession(server.host, server.port, username="alice",
                                   password=PASSWORD)
        session.close()
        backend = telnet_backend(server.port)
        term = RS.opener_for(backend).session(history=SH.OFF)
        term.start()
        screen = Screen(term)
        try:
            assert until(lambda: b"unset HISTFILE" in server.typed, 20), screen.text
            assert server.failed_logins == 0
        finally:
            screen.stop()
            term.close()


# -- R2-M1: the login as it happens, localized prompts -------------------------------------------------


@pytest.mark.parametrize("text, kind", [
    ("Benutzername: ", TC.USER),
    ("Passwort: ", TC.PASSWORD),
    ("Kennwort:", TC.PASSWORD),
    ("contraseña: ", TC.PASSWORD),
    ("Password for alice: ", TC.PASSWORD),
    ("Passwort vergessen? Rufen Sie an: 1234\r\n", ""),
])
def test_happy_localized_prompts_only_at_the_end(text, kind):
    assert TC.prompt_kind(text) == kind


def test_happy_a_german_login_dialogue():
    def script(conn, line, got):
        conn.sendall(b"Willkommen\r\nBenutzername: ")
        line()
        conn.sendall(b"Passwort: ")
        line()
        conn.sendall(b"box$ ")

    listener, got = serve(script)
    run_terminal(telnet_backend(listener.getsockname()[1]))
    assert got[:2] == [b"alice\r\n", PASSWORD.encode() + b"\r\n"], got


def test_happy_an_unknown_dialogue_shows_at_once_and_is_handed_over():
    """The server asks something the login does not know: it is on the
    screen as it arrives - not after the login gave up - and the terminal
    is the user's within seconds; nothing was typed for them."""
    proceed = threading.Event()

    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"Verification code: ")
        proceed.wait(20)
        got.append(conn.recv(100))

    listener, got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    session = RS.opener_for(backend).session(history=SH.OFF, initial_dir="/srv")
    started = time.monotonic()
    session.start()
    screen = Screen(session)
    try:
        assert screen.wait("Verification code: ", 15)
        # Shown while the login still runs - not after it gave up.
        assert session._starting
        assert time.monotonic() - started < RS.LOGIN_TIMEOUT - 5  # (not the whole time-out)
        assert until(lambda: not session._starting, 15)  # handed over
        assert PASSWORD not in screen.text
        session.write(b"123456\r")
        proceed.set()
        assert until(lambda: len(got) >= 3, 10)
        assert got[2].startswith(b"123456"), got  # what the user typed, nothing else
    finally:
        screen.stop()
        session.close()


def test_security_the_password_never_shows_while_streaming(monkeypatch):
    """The output after the password is held until its echo is judged - also
    when the echo comes in pieces."""
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        pw = line().rstrip(b"\r\n")
        for i in range(0, len(pw), 3):
            conn.sendall(pw[i:i + 3])
            time.sleep(0.05)
        conn.sendall(b"\r\nbox$ ")

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]))
    assert PASSWORD not in shown and "********" in shown and "box$" in shown, shown


# -- R2-L1: a silent hang-up after the password ---------------------------------------------------------


def _hang_up_after_the_password(conn, line, got):
    conn.sendall(b"login: ")
    line()
    conn.sendall(b"Password: ")
    line()
    conn.shutdown(socket.SHUT_RDWR)


def test_sad_a_silent_hang_up_after_the_password_is_a_refused_login_file_session():
    listener, _got = serve(_hang_up_after_the_password)
    with pytest.raises(TC.LoginFailure, match="refused"):
        TC.TelnetSession("127.0.0.1", listener.getsockname()[1], username="alice",
                         password="wrong")


def test_sad_a_silent_hang_up_after_the_password_is_a_refused_login_terminal():
    listener, _got = serve(_hang_up_after_the_password)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]))
    assert "could not be opened" in shown and "refused" in shown.lower(), shown


# -- R2-L2: rlogin's self-pipe when a start is closed ---------------------------------------------------


@posix_only
def test_sad_closing_a_start_while_its_channel_is_made_leaks_no_descriptor():
    if not Path("/proc/self/fd").is_dir():
        pytest.skip("needs /proc")

    def fds() -> int:
        return len(os.listdir("/proc/self/fd"))

    backend = _rsh()
    opener = RS.RloginOpener(backend)
    sessions = []

    def channel(rows, cols, folder):
        made = RS.RloginChannel("/bin/true", "u", "h", rows, cols)
        sessions[-1].close()  # the pane closes meanwhile
        return made

    opener.channel = channel
    before = fds()
    for _ in range(20):
        session = opener.session()
        sessions.append(session)
        session.start()
        assert until(lambda s=session: not s._starting, 5)
    assert until(lambda: fds() <= before + 2, 5), f"{fds() - before} descriptors leaked"


# -- R2-L3: no DNS fallback -------------------------------------------------------------------------


def test_security_no_terminal_by_name_when_the_file_sessions_link_is_down():
    backend = telnet_backend(1)
    backend._transport = None  # (the link is down)
    assert TH.shell_kind(backend) == TH.NONE
    assert "closed; reconnect" in TH.no_shell_reason(backend)
    # Asked anyway (a menu built before): refused, never a lookup of the name.
    channel = RS.TelnetChannel(RS.TelnetOpener(backend), 24, 80)
    with mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS")):
        with pytest.raises(OSError, match="reconnect"):
            channel.open()


# -- R2-L4: the Terminal Panel -----------------------------------------------------------------------------


@posix_only
def test_happy_the_panel_marks_holds_and_keeps_apart(tmp_path):
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QApplication

    from ui.terminal_widget import TerminalDock

    app = QApplication.instance() or QApplication([])  # noqa: F841 - kept for the test
    manager = mock.Mock()
    manager.acquire.return_value = True
    profile = object()
    with _pty_server(tmp_path) as server:
        backend = telnet_backend(server.port)
        dock = TerminalDock()
        try:
            label = dock.open_remote_shell_at("alice@nas", RS.opener_for(backend), str(tmp_path),
                                              profile=profile, manager=manager)
            assert label.endswith("[unencrypted]")
            index = dock._session_combo.findText(label)
            tip = dock._session_combo.itemData(index, Qt.ItemDataRole.ToolTipRole)
            assert "Cleartext" in tip
            manager.acquire.assert_called_once_with(profile)
            # An unrelated SSH pane to the same user@host goes away: the
            # Telnet shell runs on.
            dock.add_ssh_session("alice@nas", Link(22))
            dock.remove_ssh_session("alice@nas")
            assert dock._tabs[label].session is not None
            assert dock._session_combo.findText(label) >= 0
            # Stopped: the reference goes back.
            dock._session_combo.setCurrentText(label)
            dock._stop_session()
            assert until(lambda: manager.release.called, 5)
            manager.release.assert_called_once_with(profile)
        finally:
            dock.shutdown()
            dock.deleteLater()


# -- R2-L6: the four mutation survivors ------------------------------------------------------------------


def test_security_an_ssh_that_became_rlogin_after_the_menu_is_refused_at_the_start(monkeypatch):
    """The menu said rlogin; by the start the program is OpenSSH's: the
    channel looks again and refuses."""
    backend = _rsh()
    monkeypatch.setattr(RS, "refresh_rlogin",
                        lambda: RS.RloginProgram("/usr/bin/rlogin", "/usr/bin/ssh"))
    with pytest.raises(OSError, match="OpenSSH"):
        RS.RloginOpener(backend).channel(24, 80, None)


def test_security_a_telnet_shell_without_a_profile_is_marked_unencrypted():
    from core import conn_security as CS

    backend = telnet_backend(1)  # (no _axross_profile: not via the ConnectionManager)
    assert CS.of_backend(backend).level == CS.LEVEL_UNKNOWN
    assert RS.opener_for(backend).security().level == CS.LEVEL_CLEARTEXT
    assert RS.opener_for(backend).unencrypted()
    assert RS.RloginOpener(_rsh()).security().level == CS.LEVEL_CLEARTEXT


def test_happy_a_closed_rsh_session_has_no_rlogin_entry(tmp_path, monkeypatch):
    from core import rsh_client

    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name in ("rsh", "rlogin"):
        path = bindir / name
        path.write_text("#!/bin/sh\necho axross-rsh-probe; printf '\\n%s %d\\n' x 0\n")
        path.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir))
    RS.refresh_rlogin()
    backend = rsh_client.RshSession.__new__(rsh_client.RshSession)
    backend._host, backend._username = "oldbox", "root"
    assert RS.live_opener(backend) is not None
    backend.close()
    assert RS.live_opener(backend) is None


def test_security_new_shell_never_opens_on_a_transport_its_entry_did_not_name(monkeypatch):
    """Defence in depth: the entry was built for transport T1; by the click
    the same pane's session carries T2 (a reconnect to wherever the profile
    points now) while T1 still runs. The pane and its backend are the same
    - only the transport re-check at the click (ui.shell_hosts.open_on_host)
    keeps the shell off T2."""
    pytest.importorskip("PyQt6.QtWidgets")
    from tests.test_terminal_new_shell_menu import (
        _ssh_pane,
        action,
        local_terminal,
        open_menu,
        profile,
    )
    from tests.test_terminal_panes_open_here import FakeTransport, _make_window, _destroy, pump

    home = Path(os.environ.get("TMPDIR", "/tmp")) / f"axross-r2-{os.getpid()}"
    home.mkdir(exist_ok=True)
    from ui import main_window as MW

    monkeypatch.setattr(MW.MainWindow, "_SESSION_FILE", home / "session.json")
    with mock.patch("pathlib.Path.home", return_value=home):
        window = _make_window(home)
        try:
            t1, t2 = FakeTransport(), FakeTransport()
            pane = _ssh_pane(window, t1, "/srv", profile("nas"))
            menu = open_menu(local_terminal(window))
            entry = action(menu, "alice@nas")
            pane.backend._fake_transport = t2  # (same pane, same backend, other transport)
            before = list(window._terminal_panes)
            with mock.patch("ui.shell_hosts.QMessageBox.information") as told:
                entry.trigger()
                pump(0.1)
            assert t2.channels == [] and t1.channels == []
            assert told.called and window._terminal_panes == before
        finally:
            _destroy(window)
            shutil.rmtree(home, ignore_errors=True)
