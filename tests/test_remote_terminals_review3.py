"""The confirmation review of the review-2 fixes - a regression test per
finding, the reviewer's repros among them:

* R3-M1: the password never reaches the screen, however its echo arrives -
  whole, late, in pieces across any boundary, one character at a time,
  behind colour codes or with them between its characters, after noise, or
  as the user name (user == password); a password with regex and shell
  characters; :class:`core.remote_shell.Redactor` on its own;
* R3-M2: a bare line break after the password (PAM's session modules,
  update-motd) is no question: the login waits for the prompt and the start
  lines go out; a terminal whose start lines could not be applied says so
  in its title and the status bar;
* R3-L1 … L5: "access denied" in a message of the day is no refusal (as on
  main); prompts with several trailing blanks or a long last line are
  prompts (as on main); the output cap holds during the login; an IPv6
  zone survives; the survivors (a close before any prompt, the Panel's
  releases and its history mode, the prompt anchors).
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
from tests.test_remote_terminals import Screen, until  # noqa: E402
from tests.test_remote_terminals_review1 import (  # noqa: E402
    PASSWORD,
    rest,
    run_terminal,
    serve,
    telnet_backend,
)

posix_only = pytest.mark.skipif(os.name != "posix" or not shutil.which("sh"),
                                reason="needs a POSIX pty and sh")


def leaked(shown: str, secret: str) -> bool:
    """The password, or any 6 characters of it in a row, on the screen."""
    size = min(6, len(secret))
    return any(secret[i:i + size] in shown for i in range(len(secret) - size + 1))


# -- R3-M1: the echo, however it comes -------------------------------------------------------------

ECHOES = {
    "whole, at once": lambda pw: [(0.0, pw)],
    "whole, 1.4 s late": lambda pw: [(1.4, pw)],
    "split in 3, all within 0.3 s": lambda pw: [(0.05, pw[i:i + 3]) for i in range(0, len(pw), 3)],
    "split straddling the old 1 s hold": lambda pw: [(0.8, pw[:6]), (0.5, pw[6:])],
    "split, 1.3 s late": lambda pw: [(1.3, pw[:6]), (0.2, pw[6:])],
    "colour prefix, at once": lambda pw: [(0.0, b"\x1b[0m" + pw)],
    "colour prefix, split late": lambda pw: [(1.2, b"\x1b[0m" + pw[:5]), (0.2, pw[5:])],
    "per-character echo, 0.1 s each": lambda pw: [(0.1, pw[i:i + 1]) for i in range(len(pw))],
    "echo after 70 bytes of noise": lambda pw: [(0.0, b"x" * 70), (0.2, pw)],
    "colour codes between every character": lambda pw: [
        (0.02, b"\x1b[3%dm" % (i % 8) + pw[i:i + 1]) for i in range(len(pw))],
    "split, 2.5 s apart": lambda pw: [(0.3, pw[:4]), (2.5, pw[4:])],
}


def _echo_script(plan, tail=b"\r\nLast login: x\r\nbox$ "):
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        pw = line().rstrip(b"\r\n")
        for delay, piece in plan(pw):
            time.sleep(delay)
            conn.sendall(piece)
        conn.sendall(tail)
    return script


@pytest.mark.parametrize("name", list(ECHOES))
def test_security_the_echoed_password_never_shows(name):
    listener, _got = serve(_echo_script(ECHOES[name]))
    shown = run_terminal(telnet_backend(listener.getsockname()[1]))
    assert not leaked(shown, PASSWORD), (name, shown)
    assert "********" in shown and "box$" in shown, (name, shown)


def test_security_an_echo_right_after_the_prompt_is_still_blanked():
    """The prompt first, the echo of the password a moment later (a server
    that answers out of order; the user's own retry): the tail after the
    login is redacted too."""
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        pw = line().rstrip(b"\r\n")
        conn.sendall(b"\r\nbox$ ")
        time.sleep(0.8)
        conn.sendall(pw[:7])
        time.sleep(0.4)
        conn.sendall(pw[7:] + b"\r\nbox$ ")

    listener, _got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]))
    assert not leaked(shown, PASSWORD), shown
    assert "********" in shown


def test_security_a_user_name_that_is_the_password_never_shows_it():
    """admin/admin-style devices: the name echoed, the password echoed in two
    pieces - both blanked (the name too: safer)."""
    secret = "admin-pass-1"

    def script(conn, line, got):
        conn.sendall(b"login: ")
        conn.sendall(line())  # the name echoed
        time.sleep(0.4)
        conn.sendall(b"Password: ")
        pw = line().rstrip(b"\r\n")
        time.sleep(0.5)
        conn.sendall(pw[:5])
        time.sleep(0.3)
        conn.sendall(pw[5:])
        conn.sendall(b"\r\nbox$ ")

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1], password=secret, user=secret))
    assert not leaked(shown, secret), shown
    assert got[:2] == [secret.encode() + b"\r\n"] * 2
    assert "box$" in shown


@pytest.mark.parametrize("secret", ["a.b*c$(x)[y]+?", "it's \"q\" \\ \x7e{1}", "pass word 9"])
def test_security_a_password_with_special_characters_never_shows(secret):
    listener, _got = serve(_echo_script(lambda pw: [(0.6, pw[:3]), (0.6, pw[3:])]))
    shown = run_terminal(telnet_backend(listener.getsockname()[1], password=secret))
    assert not leaked(shown, secret), shown


def test_happy_redactor_blanks_across_pieces_and_escapes():
    secret = b"hunter2-very-secret"
    r = RS.Redactor(secret)
    pieces = [b"Password: \x1b[0m", b"hunt", b"er2-\x1b[1m", b"very-se", b"\x00cret\r\nbox$ "]
    out = b"".join(r.feed(p) for p in pieces) + r.flush()
    assert secret not in out and out.count(RS.REDACTED) == 1
    assert out.startswith(b"Password: ") and out.endswith(b"\r\nbox$ ")


def test_happy_redactor_holds_only_what_could_still_be_the_password():
    r = RS.Redactor(b"hunter2")
    assert r.feed(b"box$ hun") == b"box$ "  # ("hun" could be its start)
    assert r.feed(b"ger games") == b"hunger games"  # disproved: let out
    assert r.feed(b"\r\n") == b"\r\n"
    # A held tail let out at the end: most of the password is blanked.
    assert r.feed(b"hunte") == b""
    assert r.flush() == RS.REDACTED
    # A short one (a prompt that happens to begin like it) is not.
    r2 = RS.Redactor(b"hunter2")
    assert r2.feed(b"$ h") == b"$ "
    assert r2.flush() == b"h"


def test_happy_redactor_holds_an_open_escape_that_splits_the_password():
    r = RS.Redactor(b"pw!pw")
    out = r.feed(b"x pw!\x1b[") + r.feed(b"31mpw y") + r.flush()
    assert out == b"x " + RS.REDACTED + b" y", out


def test_happy_redactor_blanks_every_occurrence_in_one_piece():
    r = RS.Redactor(b"s3cr3t")
    out = r.feed(b"user s3cr3t, pass s3cr3t\r\n") + r.flush()
    assert out == b"user " + RS.REDACTED + b", pass " + RS.REDACTED + b"\r\n"


def test_happy_redactor_every_occurrence_and_open_escapes():
    r = RS.Redactor(b"pw!pw")
    out = r.feed(b"a pw!pw b pw!") + r.feed(b"pw c \x1b[")
    out += r.feed(b"31m d") + r.flush()
    assert out == b"a " + RS.REDACTED + b" b " + RS.REDACTED + b" c \x1b[31m d"


def test_security_the_password_is_forgotten_after_the_tail(monkeypatch):
    monkeypatch.setattr(RS, "REDACT_TAIL_S", 0.5)

    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"box$ ")
        rest(conn, got, idle=10.0)  # (the connection stays: no end of it ends the redaction)

    listener, _got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    session = RS.opener_for(backend).session()
    session.start()
    screen = Screen(session)
    try:
        assert screen.wait("box$ ", 10)
        assert until(lambda: session._channel._redactor is None, 4)
    finally:
        screen.stop()
        session.close()


def test_security_the_shorter_wait_for_a_colon_space_prompt_still_waits():
    """A prompt ending in ": " needs only half the quiet window (speed) -
    still a wait: a banner segment that ends in "password: " and goes on a
    moment later gets nothing."""
    pieces = ["Forgot your password: ", "", "call x1234\r\nlogin: ", None]
    sent: list[str] = []

    def read(wait: float) -> str:
        if pieces and pieces[0] is not None:
            piece = pieces.pop(0)
            if not piece:
                time.sleep(0.03)
            return piece
        time.sleep(wait)
        return ""

    def send(line: str) -> None:
        sent.append(line)
        if pieces and pieces[0] is None:
            pieces[:] = ["Password: ", None] if line == "alice" else ["box$ "]

    assert TC.login_dialogue(read, send, "alice", PASSWORD, timeout=10,
                             shell_after_user=False) is True
    assert sent == ["alice", PASSWORD]


# -- R3-M2: a slow PAM session, a hand-over that says so --------------------------------------------


@pytest.mark.parametrize("pause", [3.0, 6.0])
def test_happy_a_slow_pam_session_still_gets_the_start_lines(pause):
    """A bare line break after the password, then seconds of PAM's session
    modules: no question - the login waits, and history Off goes out."""
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"\r\n")
        time.sleep(pause)
        conn.sendall(b"Welcome to Ubuntu 24.04\r\n\r\nalice@box:~$ ")
        rest(conn, got, idle=3.0)

    listener, got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    session = RS.opener_for(backend).session(history=SH.OFF, initial_dir="/srv")
    session.start()
    screen = Screen(session)
    try:
        assert until(lambda: len(got) >= 3, pause + 15), (got, screen.text)
        assert b"unset HISTFILE" in got[2] and b" cd -- /srv" in got[2]
        assert not session.start_lines_dropped
        assert session._channel.prompt_seen is True  # (the login waited: no hand-over)
    finally:
        screen.stop()
        session.close()


def test_happy_a_slow_password_prompt_after_a_line_break_is_waited_for():
    """The user name answered with a line break, then seconds of a slow user
    lookup (sssd) before "Password:" - no hand-over at the empty line."""
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"\r\n")
        time.sleep(4.0)
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"box$ ")

    listener, got = serve(script)
    run_terminal(telnet_backend(listener.getsockname()[1]))
    assert got[:2] == [b"alice\r\n", PASSWORD.encode() + b"\r\n"], got


def test_happy_any_line_waited_at_after_the_password_is_the_users_at_once():
    """After the password a line stays there - an unknown prompt, a message
    line: the keyboard is the user's within seconds (review 4: an oh-my-zsh
    prompt held every key for 45 s), and nothing is typed for them later -
    the terminal says so and offers Apply now."""
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"\r\nMounting your home folder")
        time.sleep(4.0)
        conn.sendall(b" done.\r\nalice@box:~$ ")
        rest(conn, got, idle=3.0)

    listener, got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    session = RS.opener_for(backend).session(history=SH.OFF)
    started = time.monotonic()
    session.start()
    screen = Screen(session)
    try:
        assert until(lambda: not session._starting, 10)
        assert time.monotonic() - started < 3.5  # (the 4 s pause is not waited out)
        assert session.start_lines_dropped
        assert until(lambda: len(got) >= 3, 20), (got, screen.text)
        assert got[2] == b"", got  # nothing typed at the prompt that followed
    finally:
        screen.stop()
        session.close()


def test_happy_a_handed_over_login_types_nothing_until_apply_now():
    """An OTP after the password: handed over; the user answers, the shell's
    prompt shows - nothing is typed for them (it could be a heredoc, a REPL,
    sudo -s by then). Apply now sends history Off and the folder."""
    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"Verification code: ")
        answer = b""
        while not answer.endswith((b"\r", b"\r\x00", b"\n")):
            answer += conn.recv(1)
        got.append(answer)  # (the user's, typed as a terminal sends Enter)
        conn.sendall(b"\r\nalice@box:~$ ")
        rest(conn, got, idle=3.0)
        rest(conn, got, idle=6.0)

    listener, got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    session = RS.opener_for(backend).session(history=SH.OFF, initial_dir="/srv")
    session.start()
    screen = Screen(session)
    try:
        assert until(lambda: not session._starting, 15)
        assert session.start_lines_dropped
        session.write(b"424242\r")
        assert until(lambda: len(got) >= 4, 15), got
        assert got[2] == b"424242\r" and got[3] in (b"", b"\x00"), got  # (CR NUL's NUL)
        assert session.apply_start_lines("alice@box:~$ ") == ""
        assert until(lambda: len(got) >= 5, 15), got
        assert b"unset HISTFILE" in got[4] and b"; cd -- /srv;" in got[4]
    finally:
        screen.stop()
        session.close()


def test_sad_start_lines_that_could_not_be_applied_are_said_in_title_and_status_bar(
        monkeypatch):
    pytest.importorskip("PyQt6.QtWidgets")
    from tests.test_terminal_panes_open_here import _destroy, _make_window
    from tests.test_terminal_panes_open_here import until as until_qt

    monkeypatch.setattr(RS, "LOGIN_HAND_OVER_S", 0.5)

    def script(conn, line, got):
        conn.sendall(b"Enter the code from your token card: ")
        rest(conn, got, idle=8.0)

    listener, _got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    home = Path(os.environ.get("TMPDIR", "/tmp")) / f"axross-r3-{os.getpid()}"
    home.mkdir(exist_ok=True)
    from ui import main_window as MW

    monkeypatch.setattr(MW.MainWindow, "_SESSION_FILE", home / "session.json")
    with mock.patch("pathlib.Path.home", return_value=home):
        window = _make_window(home)
        try:
            pane = type("P", (), {"backend": backend})()
            with mock.patch.object(SH, "mode_for", return_value=SH.OFF):
                term = window._open_terminal_pane_at(pane, "/srv", beside=window._active_pane)
            assert until_qt(lambda: term.start_warning != "", 15)
            assert "history not applied" in term.title_text()
            assert term._btn_apply.isVisibleTo(term)
            assert "not applied" in window.statusBar().currentMessage()
        finally:
            _destroy(window)
            shutil.rmtree(home, ignore_errors=True)


# -- R3-L1: a message of the day may say "access denied" ------------------------------------------------


MOTDS = [
    "WARNING: unauthorised use - access denied to all others\n",
    "Last: 2 authentication failures since your last login\n",
    "Passwort vergessen? Rufen Sie an: 1234\nIhr Passwort: läuft bald ab\n",
    "Angemeldete Benutzer:\n",
]


def _pty(tmp_path, **kw):
    from tests.telnet_pty_server import PtyTelnetServer

    return PtyTelnetServer(username="alice", password=PASSWORD, cwd=str(tmp_path), **kw)


@posix_only
@pytest.mark.parametrize("motd", MOTDS)
def test_happy_refusal_words_in_the_motd_are_no_refusal(motd, tmp_path):
    with _pty(tmp_path, motd=motd) as server:
        session = TC.TelnetSession(server.host, server.port, username="alice",
                                   password=PASSWORD)
        session.close()
        backend = telnet_backend(server.port)
        term = RS.opener_for(backend).session(history=SH.OFF)
        term.start()
        screen = Screen(term)
        try:
            assert until(lambda: b"unset HISTFILE" in server.typed, 20), screen.text
        finally:
            screen.stop()
            term.close()


def test_sad_refusal_words_with_no_prompt_after_them_are_a_refusal(monkeypatch):
    monkeypatch.setattr(RS, "LOGIN_VERDICT_S", 2.0)

    def script(conn, line, got):
        conn.sendall(b"login: ")
        line()
        conn.sendall(b"Password: ")
        line()
        conn.sendall(b"\r\nLogin incorrect\r\n")
        time.sleep(4)

    listener, _got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]))
    assert "could not be opened" in shown and "refused" in shown.lower(), shown


# -- R3-L2: prompts as main took them --------------------------------------------------------------------


@pytest.mark.parametrize("text", [
    "box$  ",
    "box#   \t",
    "/srv/" + "very-long-folder/" * 30 + " $ ",
    " " * 250 + "\r" + "user@box:~$ ",   # zsh's PROMPT_SP filler, a wide terminal
    "#" * 40 + "\r" + "~ # ",             # a progress bar redrawn by the prompt
])
def test_happy_prompts_main_took_are_prompts(text):
    assert TC.prompt_kind(text) == TC.SHELL


@posix_only
@pytest.mark.parametrize("ps1", ["box$  ", "/srv/" + "deep-folder/" * 25 + " $ "])
def test_happy_the_file_session_logs_in_at_them(ps1, tmp_path):
    with _pty(tmp_path, env={"PS1": ps1}) as server:
        started = time.monotonic()
        session = TC.TelnetSession(server.host, server.port, username="alice",
                                   password=PASSWORD)
        try:
            assert time.monotonic() - started < 15
        finally:
            session.close()


# -- R3-L3: the cap during the login -------------------------------------------------------------------


def test_edge_a_flood_during_the_login_stays_within_the_cap(monkeypatch):
    monkeypatch.setattr(RS, "OUTPUT_CAP", 256 * 1024)
    stop = threading.Event()

    def script(conn, line, got):
        block = b"A" * 65536
        sent = 0
        conn.settimeout(1.0)
        while not stop.is_set() and sent < 64 * 1024 * 1024:
            try:
                conn.sendall(block)
            except OSError:
                break
            sent += len(block)
        got.append(str(sent).encode())

    listener, got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    session = RS.opener_for(backend).session()
    session.start()  # (nobody reads its screen: a pane in a hidden tab)
    try:
        peak = 0
        end = time.monotonic() + 4.0
        while time.monotonic() < end:
            peak = max(peak, session._out_size)
            time.sleep(0.05)
        assert peak <= RS.OUTPUT_CAP + 128 * 1024, peak
    finally:
        stop.set()
        session.close()


def test_edge_a_login_that_only_floods_ends_after_its_byte_budget():
    """Read as it comes (a pane on screen): after LOGIN_MAX_BYTES without a
    prompt the login is over - not after the whole LOGIN_TIMEOUT."""
    stop = threading.Event()

    def script(conn, line, got):
        conn.settimeout(1.0)
        while not stop.is_set():
            try:
                conn.sendall(b"B" * 65536)
            except OSError:
                break

    listener, _got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    session = RS.opener_for(backend).session()
    session.start()
    screen = Screen(session)
    try:
        assert until(lambda: not session._starting, RS.LOGIN_TIMEOUT / 2)
    finally:
        stop.set()
        screen.stop()
        session.close()


# -- R3-L4: an IPv6 zone ---------------------------------------------------------------------------------


def test_happy_an_ipv6_link_local_peer_keeps_its_zone():
    try:
        name = socket.if_indextoname(1)
    except OSError:
        pytest.skip("no interface 1")
    assert RS.peer_host(("fe80::1", 23, 0, 1)) == f"fe80::1%{name}"
    assert RS.peer_host(("2001:db8::1", 23, 0, 0)) == "2001:db8::1"
    assert RS.peer_host(("192.0.2.1", 23)) == "192.0.2.1"


# -- R3-L5: the survivors --------------------------------------------------------------------------------


def _close_at_once(conn, line, got):
    conn.shutdown(socket.SHUT_RDWR)


def test_sad_a_close_before_any_prompt_is_no_login_refusal():
    listener, _got = serve(_close_at_once)
    with pytest.raises(OSError) as raised:
        TC.TelnetSession("127.0.0.1", listener.getsockname()[1], username="alice",
                         password=PASSWORD)
    assert not isinstance(raised.value, TC.LoginFailure)
    listener, _got = serve(_close_at_once)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]))
    assert "could not be opened" in shown and "refused" not in shown.lower(), shown


@pytest.mark.parametrize("line_text", [
    b"Password: expires in 3 days",
    b"login: disabled for maintenance",
])
def test_sad_a_prompt_word_followed_by_more_text_gets_no_answer(line_text, monkeypatch):
    monkeypatch.setattr(RS, "LOGIN_HAND_OVER_S", 1.0)

    def script(conn, line, got):
        conn.sendall(b"\r\n" + line_text)
        rest(conn, got, idle=3.0)

    listener, got = serve(script)
    run_terminal(telnet_backend(listener.getsockname()[1]))
    assert got == [b""], got


@posix_only
def test_happy_the_panel_releases_when_its_shell_ends_and_at_shutdown(tmp_path):
    from PyQt6.QtWidgets import QApplication

    from ui.terminal_widget import TerminalDock

    app = QApplication.instance() or QApplication([])  # noqa: F841 - kept for the test
    with _pty(tmp_path) as server:
        manager = mock.Mock()
        manager.acquire.return_value = True
        profile = type("Prof", (), {"shell_history": SH.OFF})()
        dock = TerminalDock()
        backends = [telnet_backend(server.port), telnet_backend(server.port)]  # (held)
        try:
            label = dock.open_remote_shell_at("ended", RS.opener_for(backends[0]),
                                              None, profile=profile, manager=manager)
            session = dock._tabs[label].session
            # The Panel takes the profile's history mode: Off goes out.
            assert until(lambda: b"unset HISTFILE" in server.typed, 20)
            session.write(b"exit\r")

            def polled() -> bool:
                dock._poll_output()
                return manager.release.called

            assert until(polled, 15)  # (the shell ended by itself: given back)
            manager.release.reset_mock()
            other = dock.open_remote_shell_at("running", RS.opener_for(backends[1]),
                                              None, profile=profile, manager=manager)
            assert dock._tabs[other].held
        finally:
            dock.shutdown()
            dock.deleteLater()
        assert until(lambda: manager.release.called, 5)  # (at the shutdown)
