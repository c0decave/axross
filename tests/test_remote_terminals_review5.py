"""The fourth confirmation (review 5 of the remote terminals): the
reviewer's repros - each failed on the code that review read - and the
tests for the mutation survivors it found.

* N1: keys typed during the login, and the terminal's own answer to a
  cursor report, do not drop the history mode and the start folder: the
  start line goes first, then the keys;
* N2: the keyboard is never held - at most KEYS_WAIT_S before the password
  is out, never behind a spinner or a silent server;
* N3/N4: Apply now types one line, only at a POSIX shell's prompt ($ # %) -
  never at a password prompt, a menu, a network CLI or fish (``>``);
* N5: a start line a .profile question read is found out (its marker does
  not come back) and said;
* N6/N8: the redactor reads the output with the emulator's own parser, in
  bounded time for any password;
* the survivors Q7, Q11, Q12, Q14, Q15 (review 4's file), Q21, Q26, Q28,
  Q32, Q33, Q36.
"""
import os
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest  # noqa: E402

from core import remote_shell as RS  # noqa: E402
from core import shell_history as SH  # noqa: E402
from tests.test_remote_terminals import Screen, until  # noqa: E402
from tests.test_remote_terminals_review1 import PASSWORD, serve, telnet_backend  # noqa: E402

PW = PASSWORD.encode()


def _rec(conn, log, seconds):
    conn.settimeout(0.1)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            c = conn.recv(4096)
        except socket.timeout:
            continue
        except OSError:
            return
        if not c:
            return
        log.append((time.monotonic(), c))


def _session(script):
    listener, got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    s = RS.opener_for(backend).session(history=SH.OFF, initial_dir="/srv")
    s.start()
    return s, Screen(s), got


# N1: keys typed during the login (still queued, never sent) drop the history mode
def test_n1_typing_during_the_login_still_applies_history_off_first():
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        time.sleep(1.0)
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nalice@box:~$ ")
        _rec(conn, log, 5)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("login: ", 10)
        time.sleep(0.4)
        s.write(b"ls\r")
        assert until(lambda: any(b"ls\r" in c for _, c in log), 10)
        sent = b"".join(c for _, c in log)
        assert b"HISTFILE" in sent and sent.index(b"HISTFILE") < sent.index(b"ls\r"), sent
    finally:
        screen.stop(); s.close()


# N1: the terminal's own answer to a cursor report request counts as typing
def test_n1_a_cursor_report_answer_is_not_the_user_typing():
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nLast login: x\r\n\x1b[6n")
        time.sleep(0.3)
        conn.sendall(b"alice@box:~$ ")
        _rec(conn, log, 5)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("Last login", 10)
        s.answer(b"\x1b[3;1R")  # (what TerminalEmulator answers, on answer_ready)
        assert until(lambda: not s._starting, 10)
        time.sleep(1.0)
        assert not s.start_lines_dropped
    finally:
        screen.stop(); s.close()


# N2: a server that shows nothing until Enter holds the keyboard LOGIN_TIMEOUT (20 s)
def test_n2_enter_reaches_a_silent_server_within_seconds():
    t = {}

    def script(conn, line, got):
        t["start"] = time.monotonic()
        conn.settimeout(30)
        data = b""
        while b"\r" not in data:
            c = conn.recv(1)
            if not c:
                return
            data += c
        t["enter"] = time.monotonic()
        conn.sendall(b"\r\nUsername: ")
        time.sleep(1)

    s, screen, _ = _session(script)
    try:
        time.sleep(0.5)
        s.write(b"\r")
        assert until(lambda: "enter" in t, 25)
        assert t["enter"] - t["start"] < 5, t["enter"] - t["start"]
    finally:
        screen.stop(); s.close()


# N2: a steady trickle after the password (a spinner) held typed keys until it stopped.
# Since release review 3 of 0.15.189 (M2): keys typed after the password the
# login sent itself go out only once the server asks for input again - a
# spinner never asks: they are dropped and said; at the prompt they go out.
def test_n2_keys_typed_during_a_spinner_are_dropped_and_the_prompt_takes_them():
    log, t = [], {}

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nLoading profile ")
        t["pw"] = time.monotonic()
        conn.settimeout(0.05)
        end = time.monotonic() + 3
        i = 0
        while time.monotonic() < end:
            conn.sendall(b"|/-\\"[i % 4:i % 4 + 1] + b"\x08")
            i += 1
            try:
                c = conn.recv(4096)
                if c:
                    log.append((time.monotonic(), c))
            except socket.timeout:
                pass
        conn.sendall(b"\r\nalice@box:~$ ")
        _rec(conn, log, 5)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("Loading", 10)
        time.sleep(0.5)
        s.write(b"ls\r")
        assert screen.wait("Not sent", 5), screen.text
        assert screen.wait("alice@box:~$", 10), screen.text
        time.sleep(0.8)
        s.write(b"pwd\r")
        assert until(lambda: any(b"pwd" in c for _, c in log), 5), screen.text
        assert not any(b"ls" in c for _, c in log)
    finally:
        screen.stop(); s.close()


# N3: Apply now types two lines into whatever has the keyboard - a sudo prompt here
def test_n3_apply_now_types_nothing_at_a_password_prompt():
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\n\xe2\x9e\x9c  ~ ")
        conn.settimeout(10)
        buf = b""
        while b"\r" not in buf:
            buf += conn.recv(1)
        conn.sendall(b"\r\n[sudo] password for alice: ")
        _rec(conn, log, 3)

    s, screen, _ = _session(script)
    try:
        assert until(lambda: not s._starting, 10)
        s.write(b"sudo -i\r")
        assert screen.wait("[sudo] password", 10)
        refused = s.apply_start_lines(screen.text.rsplit("\n", 1)[-1])
        assert "only at a shell's prompt" in refused
        time.sleep(1.5)
        assert b"HISTFILE" not in b"".join(c for _, c in log)
    finally:
        screen.stop(); s.close()


# N4: a login menu ending in "> " gets the history script and the cd
def test_n4_no_start_lines_into_a_menu_prompt():
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\n  1) Status\r\n  0) Factory reset\r\nChoice> ")
        _rec(conn, log, 3)

    s, screen, _ = _session(script)
    try:
        assert until(lambda: not s._starting, 10)
        time.sleep(1.5)
        assert b"HISTFILE" not in b"".join(c for _, c in log)
    finally:
        screen.stop(); s.close()


# N5: an MOTD piece ending in "$ " then a .profile question: the history script
# is read as its answer, history Off is not in force, and nothing says so
@pytest.mark.skipif(os.name != "posix", reason="pty")
def test_n5_start_lines_eaten_by_a_profile_question_are_reported():
    from tests.telnet_pty_server import PtyTelnetServer

    d = tempfile.mkdtemp()
    sh = os.path.join(d, "loginsh")
    with open(sh, "w") as f:
        f.write("#!/bin/sh\nprintf 'Your balance: 5 $ '\nsleep 0.4\nprintf '\\nProject? '\n"
                "read p\necho \"project=[$p]\"\nPS1='box$ ' exec /bin/sh -i\n")
    os.chmod(sh, 0o755)
    with PtyTelnetServer(username="alice", password=PASSWORD, shell=sh) as srv:
        backend = telnet_backend(srv.port)  # (held: openers hold their backend weakly)
        s = RS.opener_for(backend).session(history=SH.OFF, initial_dir="/tmp")
        s.start()
        screen = Screen(s)
        try:
            assert screen.wait("project=[", 15)
            eaten = "project=[" in screen.text and "HISTFILE" in screen.text.split("project=[")[1]
            # (said once the marker is START_CONFIRM_S late)
            until(lambda: s.start_lines_dropped, RS.START_CONFIRM_S + 3)
            assert not eaten or s.start_lines_dropped, "history script eaten, no warning"
            assert not eaten or screen.wait("did not confirm its start line", 5)
        finally:
            screen.stop(); s.close()


# N6 (R4-L4 rest): what the emulator draws nothing for, the redactor counts as drawn
@pytest.mark.parametrize("between", [
    "\u009b".encode(), "́".encode(), b"\x1b[\x1b[m", b"\x1bPx\x18", b"\x1b]x\x1a",
    b"\x1b]x\x1b[m", b"\x1b#8", b"\x1b F", b"\x1b((B", "\x1b[1é".encode(),
])
def test_n6_the_emulator_and_the_redactor_agree_on_what_is_drawn(between):
    import codecs

    from core.vt_screen import VTScreen

    r = RS.Redactor(PW)
    out = r.feed(b"Password: \r\n" + PW[:5] + between + PW[5:] + b"\r\nbox$ ") + r.flush()
    screen = VTScreen(120, 10)
    screen.feed(codecs.decode(out, "utf-8", "replace"))
    assert PASSWORD not in "".join(screen.screen_lines())


# N8: cost grows with the password's self-overlap (KMP's held offsets rebuilt per byte)
def test_n8_cost_does_not_grow_with_a_periodic_password():
    r = RS.Redactor(b"a" * 1023 + b"b")
    t0 = time.process_time()
    for _ in range(64):
        r.feed(b"a" * 4096)
    assert time.process_time() - t0 < 1.0, time.process_time() - t0


# -- more of N1-N5 -------------------------------------------------------------------------------


def _shown(out: bytes) -> str:
    import codecs

    from core.vt_screen import VTScreen

    screen = VTScreen(120, 10)
    screen.feed(codecs.decode(out, "utf-8", "replace"))
    return "\n".join(screen.screen_lines())


def test_n1_the_emulator_answers_apart_from_typing():
    pytest.importorskip("PyQt6.QtWidgets")
    from PyQt6.QtWidgets import QApplication

    from ui.terminal_widget import TerminalEmulator, _answer

    app = QApplication.instance() or QApplication([])  # noqa: F841 - kept for the test
    term = TerminalEmulator()
    typed, answered = [], []
    term.data_ready.connect(typed.append)
    term.answer_ready.connect(answered.append)
    term.answers_apart = True
    term.append_output("\x1b[6n")
    assert answered and not typed  # (a cursor report is not the user typing)
    term.answers_apart = False
    term.append_output("\x1b[6n")
    assert typed  # (a terminal that does not tell them apart: as before)

    class Remote:
        def __init__(self):
            self.answers, self.writes = [], []

        def answer(self, data):
            self.answers.append(data)

        def write(self, data):
            self.writes.append(data)

    remote = Remote()
    _answer(remote, b"\x1b[3;1R")
    assert remote.answers == [b"\x1b[3;1R"] and not remote.writes
    local = type("Local", (), {"write": remote.writes.append})()
    _answer(local, b"x")
    assert remote.writes == [b"x"]


def test_n1_an_answer_does_not_count_as_a_key():
    s = RS.RemoteTerminalSession.__new__(RS.RemoteTerminalSession)
    RS.RemoteTerminalSession.__init__(s, RS.ShellOpener.__new__(RS.ShellOpener))
    s._starting = True
    s.answer(b"\x1b[1;1R")
    assert s._first_key_at is None
    s.write(b"x")
    assert s._first_key_at is not None


def test_n2_keys_before_the_password_wait_at_most_keys_wait():
    """A login prompt that never goes on: the login is handed over
    KEYS_WAIT_S after the first key, not LOGIN_TIMEOUT later - and as the
    user name has gone out, the keys typed meanwhile would answer the
    password prompt: dropped and said (review 5, R6-L1); typed later, they
    go out."""
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()  # (then no password prompt)
        _rec(conn, log, 8)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("login: ", 10)
        time.sleep(0.4)
        typed = time.monotonic()
        s.write(b"x")
        assert until(lambda: not s._starting, 10)
        assert time.monotonic() - typed < RS_KEYS_WAIT + 1.0
        assert s.start_lines_dropped
        assert screen.wait("was not sent", 5)
        s.write(b"y")
        assert until(lambda: any(b"y" in c for _, c in log), 5)
        assert not any(b"x" in c for _, c in log)
    finally:
        screen.stop(); s.close()


RS_KEYS_WAIT = __import__("core.telnet_client", fromlist=["KEYS_WAIT_S"]).KEYS_WAIT_S


@pytest.mark.parametrize("line,posix", [
    ("alice@box:~$ ", True), ("root@box:/# ", True), ("box% ", True), ("$", True),
    ("Router> ", False), ("PS C:\\> ", False), ("C:\\Users\\alice>", False),
    ("alice@box ~> ", False), ("Choice> ", False), ("Password: ", False),
    ("[sudo] password for alice: ", False), ("➜  ~ ", False), ("", False),
    ("alice@box:~$ ls", False),
])
def test_n3_n4_what_counts_as_a_posix_shells_prompt(line, posix):
    from core.telnet_client import posix_prompt

    assert posix_prompt(line) is posix


@pytest.mark.parametrize("prompt", [b"alice@box ~> ", b"Router> ", b"C:\\Users\\alice>"])
def test_n4_no_start_lines_at_a_fish_or_cli_prompt_and_apply_refuses(prompt):
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\n" + prompt)
        _rec(conn, log, 4)

    s, screen, _ = _session(script)
    try:
        assert until(lambda: not s._starting, 10)
        assert until(lambda: s.start_lines_dropped, 5)
        assert "only at a shell's prompt" in s.apply_start_lines(prompt.decode())
        time.sleep(1.0)
        assert b"HISTFILE" not in b"".join(c for _, c in log)
    finally:
        screen.stop(); s.close()


def test_n3_apply_now_waits_for_nothing_typed_and_sends_the_lines():
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\n" + "➜  ~ ".encode())
        conn.settimeout(10)
        buf = b""
        while b"\r" not in buf:
            buf += conn.recv(1)
        conn.sendall(b"\r\nalice@box:~$ ")
        _rec(conn, log, 4)

    s, screen, _ = _session(script)
    try:
        assert until(lambda: s.start_lines_dropped, 10)
        s.write(b"\r")
        assert screen.wait("alice@box:~$ ", 10)
        assert s.apply_start_lines("alice@box:~$ ") == ""
        assert until(lambda: any(b"\r" in c for _, c in log), 5)
        assert until(lambda: b"axross-ok-" in b"".join(c for _, c in log), 5)
        sent = b"".join(c for _, c in log)
        assert sent.count(b"\r") == 2, sent  # (the history line, then cd and marker)
        first, second = sent.split(b"\r")[:2]
        assert b"HISTFILE=/dev/null" in first and b"cd" not in first
        assert b"cd -- /srv;" in second and b"axross-ok-" in second
        assert s.apply_start_lines("alice@box:~$ ")  # (once)
    finally:
        screen.stop(); s.close()


def test_n5_the_marker_back_confirms_the_start_line():
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nalice@box:~$ ")
        conn.settimeout(10)
        buf = b""
        while b"axross-ok-" not in buf or not buf.endswith(b"\r"):
            buf += conn.recv(1)
        log.append((time.monotonic(), buf))
        token = buf.split(b"axross-ok-")[1].split(b"\r")[0]
        conn.sendall(b"\r\n\x1b]9999;axross-ok-" + token + b"\x07alice@box:/srv$ ")
        _rec(conn, log, RS.START_CONFIRM_S + 3)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("/srv$ ", 10)
        time.sleep(RS.START_CONFIRM_S + 1)
        assert not s.start_lines_dropped
    finally:
        screen.stop(); s.close()


def test_n5_a_start_line_not_run_is_said_after_start_confirm():
    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nalice@box:~$ ")
        conn.settimeout(10)
        while b"\r" not in conn.recv(1):
            pass
        conn.sendall(b"\r\nproject=[something]\r\nalice@box:~$ ")  # (no marker)
        time.sleep(RS.START_CONFIRM_S + 3)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("project=[", 10)
        assert not s.start_lines_dropped  # (not yet)
        assert until(lambda: s.start_lines_dropped, RS.START_CONFIRM_S + 2)
        assert screen.wait("did not confirm its start line", 5)
        assert s.apply_start_lines("alice@box:~$ ") == ""  # (offered again)
    finally:
        screen.stop(); s.close()


# -- the survivors ---------------------------------------------------------------------------------


def test_q7_apply_now_on_a_closed_shell_is_refused():
    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\n" + "➜  ~ ".encode())
        time.sleep(3)

    s, screen, _ = _session(script)
    try:
        assert until(lambda: s.start_lines_dropped, 10)
    finally:
        screen.stop(); s.close()
    assert s.apply_start_lines("alice@box:~$ ")
    assert not s.pending_input()


@pytest.mark.skipif(os.name != "posix", reason="pty")
def test_q11_rlogin_output_that_never_goes_quiet_is_handed_over(tmp_path, monkeypatch):
    import stat

    from tests.test_remote_terminals import _rsh

    monkeypatch.setattr(RS, "RLOGIN_PROMPT_WAIT_S", 2.0)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    program = bindir / "rlogin"
    program.write_text("#!/bin/sh\nwhile :; do printf .; sleep 0.05; done\n")
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    backend = _rsh()  # (held: openers hold their backend weakly)
    s = RS.RloginOpener(backend).session(history=SH.OFF, initial_dir=str(tmp_path))
    started = time.monotonic()
    s.start()
    screen = Screen(s)
    try:
        assert until(lambda: not s._starting, 10)
        assert time.monotonic() - started < 2.0 + 2.5
        assert s.start_lines_dropped
    finally:
        screen.stop(); s.close()


def _dock_server(prompt):
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\n" + prompt)
        _rec(conn, log, 12)

    listener, _got = serve(script)
    return telnet_backend(listener.getsockname()[1]), log


def test_q12_the_panels_apply_now_follows_the_selected_shell():
    pytest.importorskip("PyQt6.QtWidgets")
    from PyQt6.QtWidgets import QApplication

    from ui.terminal_widget import TerminalDock

    app = QApplication.instance() or QApplication([])  # noqa: F841 - kept for the test
    warned_backend, _ = _dock_server("➜  ~ ".encode())
    fine_backend, _ = _dock_server(b"alice@box:~$ ")
    dock = TerminalDock()
    try:
        profile = type("Prof", (), {"shell_history": SH.OFF})()
        bad = dock.open_remote_shell_at("omz", RS.opener_for(warned_backend), "/srv",
                                        profile=profile)
        good = dock.open_remote_shell_at("plain", RS.opener_for(fine_backend), "/srv",
                                         profile=profile)

        def settled():
            dock._poll_output()
            return dock._tabs[bad].warned and not dock._tabs[good].session._starting

        assert until(settled, 15)
        combo = dock._session_combo
        combo.setCurrentIndex(combo.findText(good))
        assert dock._btn_apply.isHidden()
        combo.setCurrentIndex(combo.findText(bad))
        assert dock._btn_apply.isVisibleTo(dock)
        combo.setCurrentIndex(combo.findText(good))
        assert dock._btn_apply.isHidden()
    finally:
        dock.shutdown()
        dock.deleteLater()


def test_q14_the_panes_warning_goes_with_apply_now(monkeypatch):
    pytest.importorskip("PyQt6.QtWidgets")
    import shutil
    from pathlib import Path
    from unittest import mock

    from tests.test_terminal_panes_open_here import _destroy, _make_window
    from tests.test_terminal_panes_open_here import until as until_qt

    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\n" + "➜  ~ ".encode())
        conn.settimeout(15)
        while b"\r" not in conn.recv(1):
            pass
        conn.sendall(b"\r\nalice@box:~$ ")
        _rec(conn, log, 10)

    listener, _got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    home = Path(os.environ.get("TMPDIR", "/tmp")) / f"axross-r5-{os.getpid()}"
    home.mkdir(exist_ok=True)
    from ui import main_window as MW
    from ui.terminal_widget import cursor_line

    monkeypatch.setattr(MW.MainWindow, "_SESSION_FILE", home / "session.json")
    with mock.patch("pathlib.Path.home", return_value=home):
        window = _make_window(home)
        try:
            pane = type("P", (), {"backend": backend})()
            with mock.patch.object(SH, "mode_for", return_value=SH.OFF):
                term = window._open_terminal_pane_at(pane, "/srv", beside=window._active_pane)
            assert until_qt(lambda: term.start_warning != "", 15)
            term._btn_apply.click()  # (at oh-my-zsh's prompt: refused, kept)
            assert term.start_warning and term._btn_apply.isVisibleTo(term)
            term._on_input(b"\r")
            assert until_qt(lambda: cursor_line(term._terminal).endswith("$ "), 10)
            term._btn_apply.click()
            assert until_qt(lambda: any(b"HISTFILE" in c for _, c in log), 10)
            assert term.start_warning == ""
            assert "history not applied" not in term.title_text()
            assert term._btn_apply.isHidden()
        finally:
            _destroy(window)
            shutil.rmtree(home, ignore_errors=True)


def test_q21_what_the_redactor_holds_is_bounded():
    r = RS.Redactor(PW)
    r.feed(PW[:12])
    cap = RS.REDACT_HOLD_FACTOR * len(PW) + RS.REDACT_HOLD_SLACK
    for _ in range(64):
        r.feed(b"\x00" * 4096)
        assert len(r._held) <= cap + 4096
    assert len(r._held) <= cap


def test_q26_a_backspace_inside_the_match_then_its_redraw_is_blanked():
    # "hunt", BS, "t" again (a redraw of the last character), the rest
    for between in (b"\x08", b"\x08\x1b[K", b"\x08\x00"):
        r = RS.Redactor(PW)
        out = r.feed(b"Password: " + PW[:4] + between + PW[3:] + b"\r\nbox$ ") + r.flush()
        assert PASSWORD not in _shown(out), (between, out)
        assert PW[4:14] not in out, out


@pytest.mark.parametrize("cut,blanked", [(len(PASSWORD) // 2 + len(PASSWORD) % 2, True),
                                         (len(PASSWORD) // 2 + len(PASSWORD) % 2 - 1, False)])
def test_q28_a_broken_off_echo_of_exactly_half_is_blanked(cut, blanked):
    r = RS.Redactor(PW)
    out = r.feed(b"Password: " + PW[:cut] + b"#\r\nbox$ ") + r.flush()
    assert (PW[:cut] not in out) is blanked, out
    assert (RS.REDACTED in out) is blanked


@pytest.mark.parametrize("between", [b"\x1b(B", b"\x1b)0", b"\x1b(0\x1b(B"])
def test_q32_a_charset_switch_between_the_characters(between):
    r = RS.Redactor(PW)
    out = r.feed(b"Password: " + PW[:7] + between + PW[7:] + b"\r\nbox$ ") + r.flush()
    assert PASSWORD not in _shown(out), out


@pytest.mark.parametrize("title", [b"x" * 15, b"a long window title " * 20, b"t" * 5000])
def test_q33_a_long_title_between_the_characters(title):
    r = RS.Redactor(PW)
    out = r.feed(b"Password: " + PW[:6] + b"\x1b]0;" + title + b"\x07" + PW[6:] +
                 b"\r\nbox$ ") + r.flush()
    assert PASSWORD not in _shown(out), out


def test_q36_an_escape_open_at_the_end_is_not_lost():
    r = RS.Redactor(PW)
    out = r.feed(b"box$ \x1b[1") + r.flush()
    assert out == b"box$ \x1b[1"
    r = RS.Redactor(PW)
    out = r.feed(b"box$ " + PW[:3] + b"\x1b]0;tit") + r.flush()
    assert out.endswith(b"\x1b]0;tit") and out.startswith(b"box$ ")


def test_n1_an_answer_never_reaches_a_line_mode_shell():
    """WinRM has no terminal: a cursor report the emulator answers is not
    sent as (or into) a PowerShell line."""
    pytest.importorskip("winrm")
    from core.winrm_client import WinRMSession
    from tests.test_remote_terminals import FakeWinRMProtocol, started

    session = WinRMSession("winbox.example", "corp\\u", "pw-not-shown", port=5986,
                           use_https=True, transport="ntlm", verify_ssl=True)
    fake = FakeWinRMProtocol()
    session.terminal_protocol = lambda timeout: fake
    s, screen = started(session)
    try:
        assert screen.wait("PS C:\\Users\\u> "), screen.text
        s.answer(b"\x1b[3;1R")
        s.write(b"echo y\r")
        assert until(lambda: [c for c in fake.calls if c[0] == "send"])
        assert [c for c in fake.calls if c[0] == "send"] == [("send", b"echo y\n", False)]
    finally:
        screen.stop()
        s.close()


def test_n5_the_panel_warns_again_when_an_applied_line_is_not_confirmed_either():
    pytest.importorskip("PyQt6.QtWidgets")
    from PyQt6.QtWidgets import QApplication

    from ui.terminal_widget import TerminalDock

    app = QApplication.instance() or QApplication([])  # noqa: F841 - kept for the test
    lines = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nalice@box:~$ ")
        conn.settimeout(0.2)
        end = time.monotonic() + 2 * RS.START_CONFIRM_S + 10
        while time.monotonic() < end:
            try:
                c = conn.recv(4096)
            except socket.timeout:
                continue
            if not c:
                return
            if b"\r" in c:  # (read by something else: no marker, the prompt again)
                lines.append(c)
                conn.sendall(b"\r\nalice@box:~$ ")

    listener, _got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    dock = TerminalDock()
    try:
        profile = type("Prof", (), {"shell_history": SH.OFF})()
        label = dock.open_remote_shell_at("box", RS.opener_for(backend), "/srv", profile=profile)

        def warned():
            dock._poll_output()
            return dock._tabs[label].warned

        assert until(warned, RS.START_CONFIRM_S + 10)
        assert len(lines) == 1 and b"HISTFILE" in lines[0]
        # (the notice ended the prompt's line: Apply now wants a prompt first)
        dock._btn_apply.click()
        assert "go to the prompt first" in dock._status_label.text()
        dock._on_input(b"\r")

        def at_prompt():
            dock._poll_output()
            return dock._terminal.screen.cursor_text().endswith("$ ")

        assert until(at_prompt, 5)
        dock._btn_apply.click()
        assert until(lambda: sum(b"HISTFILE" in c for c in lines) == 2, 5)
        assert not dock._tabs[label].warned and dock._btn_apply.isHidden()
        assert until(warned, RS.START_CONFIRM_S + 5)
        assert dock._btn_apply.isVisibleTo(dock)
    finally:
        dock.shutdown()
        dock.deleteLater()


def _bare_session():
    """A session object with no threads: what Apply now decides on alone."""
    opener = RS.ShellOpener.__new__(RS.ShellOpener)
    s = RS.RemoteTerminalSession(opener, history=SH.OFF)
    s._running = True
    s._starting = False
    s._dropped_lines = b"unset HISTFILE; true\n"
    s.start_lines_dropped = True
    return s


def test_n3_apply_now_waits_while_typed_keys_are_not_out_yet():
    s = _bare_session()
    s._queue(b"vim notes\r")  # (typed, not sent yet: the prompt may be gone by then)
    assert "empty prompt" in s.apply_start_lines("alice@box:~$ ")
    assert s._pending == b"vim notes\r" and s.start_lines_dropped
    s._pending.clear()
    assert s.apply_start_lines("alice@box:~$ ") == ""
    assert b"unset HISTFILE" in s._pending and not s.start_lines_dropped


# -- the survivors of this round's own mutation pass ------------------------------------------------


@pytest.mark.parametrize("between", [b"X\x08", b"X\x1b[0m\x08", b"X\x00\x08"])
def test_m_a_wrong_character_taken_back_inside_the_match_is_blanked(between):
    # (a typo in the echo, a backspace - with colour or filler in between)
    r = RS.Redactor(PW)
    out = r.feed(b"Password: " + PW[:4] + between + PW[4:] + b"\r\nbox$ ") + r.flush()
    assert PASSWORD not in _shown(out), (between, out)


def test_m_the_held_run_cut_off_by_the_cap_is_blanked():
    r = RS.Redactor(PW)
    out = r.feed(PW[:12])
    for _ in range(4):
        out += r.feed(b"\x00" * 4096)
    out += r.feed(PW[12:] + b"\r\n") + r.flush()
    assert RS.REDACTED in out and PW[:12] not in out


def test_m_the_blank_erases_a_partial_echo_before_it_on_the_line():
    # Below half and broken off: shown; then a CR and the whole password -
    # the blank wipes what is left of the partial one.
    r = RS.Redactor(PW)
    out = r.feed(PW[:9] + b"#\r" + PW + b"\r\nbox$ ") + r.flush()
    assert "v#" not in _shown(out) and PASSWORD[:9] not in _shown(out), _shown(out)


@pytest.mark.parametrize("chunks", [
    [b"\x1b]0;h", b"\x07", PW + b"\r\n"],  # (the end of a title in a chunk of its own)
    [b"\x1b]0;x", b"\x07" + PW + b"\r\n"],
    [b"\x1b[", b"1", b"m" + PW + b"\r\n"],
])
def test_m_the_redactor_keeps_the_screens_parser_state_across_chunks(chunks):
    import codecs

    from core.vt_screen import VTScreen

    r = RS.Redactor(PW)
    screen = VTScreen(120, 10)
    out = b""
    for chunk in chunks:
        out += r.feed(chunk)
        screen.feed(codecs.decode(chunk, "utf-8", "replace"))
        assert r._tok.state == screen._state, chunk
    out += r.flush()
    assert PASSWORD not in _shown(out), out
