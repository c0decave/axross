"""The third confirmation (review 4): the reviewer's repros - each failed on
the code that review read - and the tests for the gaps it found.

* R4-M1: nothing is typed for the user after a hand-over - not into a
  heredoc, a REPL or a root shell; Apply now when they ask;
* R4-M2: the keyboard is never held - an unknown prompt after the password
  is the user's within seconds, typing ends the automatic part at once;
* R4-L1: a banner line ending in "password: " keeps the full quiet window;
* R4-L2: the redactor's cost is linear;
* R4-L3: the file pane logs in after a message of the day over 1 MiB;
* R4-L4: what the terminal draws nothing for does not unblank the password;
* the gaps: an OSC title between its characters, the tail's byte limit, a
  held rest when the connection ends, close drops the password, the long
  wait at an empty line, the Panel's warning and Apply now.
"""
import os, socket, sys, threading, time
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest
from core import remote_shell as RS
from core import shell_history as SH
from core import telnet_client as TC
from tests.test_remote_terminals import Screen, until
from tests.test_remote_terminals_review1 import PASSWORD, serve, telnet_backend

OMZ = "➜  ~ ".encode()  # oh-my-zsh's default theme (robbyrussell)


def _session(script, **kw):
    listener, got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    s = RS.opener_for(backend).session(history=SH.OFF, initial_dir="/srv", **kw)
    s.start()
    return s, Screen(s), got


def _typed(conn, log, until_s):
    conn.settimeout(0.2)
    end = time.monotonic() + until_s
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


# R4-M2: an unrecognised shell prompt after the password holds every key for 45 s
def test_r4_m2_keys_reach_an_unrecognised_prompt_within_seconds():
    log, t = [], {}

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nLast login: x\r\n" + OMZ)
        t["prompt"] = time.monotonic()
        _typed(conn, log, 12)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("Last login", 10)
        # (review 5: dropped until the login hands the unknown prompt over)
        from tests.test_remote_terminals import keys_go
        assert keys_go(s, 10)
        s.write(b"ls\r")
        assert until(lambda: any(b"ls" in c for _, c in log), 10), \
            "the typed 'ls' did not reach the server within 10 s"
    finally:
        screen.stop(); s.close()


# R4-M1: late start lines typed into something that is not the login shell
@pytest.mark.parametrize("command, answer", [
    (b"cat <<EOF >> .ssh/authorized_keys\r", b"cat <<EOF >> .ssh/authorized_keys\r\n> "),
    (b"python3\r", b"python3\r\nPython 3.12.3\r\n>>> "),
    (b"sudo -s\r", b"sudo -s\r\nroot@box:~# "),
])
def test_r4_m1_late_start_lines_never_go_into_what_the_user_started(command, answer):
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nVerification code: ")
        th = threading.Thread(target=_typed, args=(conn, log, 14)); th.start()
        until(lambda: any(b"123456" in c for _, c in log), 10)
        conn.sendall(b"\r\n" + OMZ)
        until(lambda: any(command[:6] in c for _, c in log), 10)
        conn.sendall(answer)
        th.join()

    s, screen, _ = _session(script)
    try:
        assert screen.wait("Verification code", 10)
        assert until(lambda: not s._starting, 10)
        s.write(b"123456\r")
        assert screen.wait(OMZ.decode(), 10)
        time.sleep(1.0)  # the user reads the prompt, then types
        s.write(command)
        time.sleep(3.0)
        sent = b"".join(c for _, c in log)
        assert b"HISTFILE" not in sent, sent
    finally:
        screen.stop(); s.close()


# R4-L1: speed change - a banner line ending in "password: " and a 0.25 s pause
def test_r4_l1_a_banner_password_line_with_a_short_pause_gets_no_password():
    def trial(pause):
        plan = [(0.0, "NOTICE: forgot your password: "), (pause, "call 555\n\nlogin: ")]
        t0 = time.monotonic(); sent = []

        def read(wait):
            now = time.monotonic() - t0
            if plan and now >= plan[0][0]:
                return plan.pop(0)[1]
            nxt = plan[0][0] if plan else 1e9
            time.sleep(max(0, min(wait, nxt - now)))
            if plan and time.monotonic() - t0 >= plan[0][0]:
                return plan.pop(0)[1]
            return ""

        def send(line):
            sent.append(line)
            if line == "alice":
                plan.append((time.monotonic() - t0 + 0.05, "\nPassword: "))
            elif line == "SECRET":
                plan.append((time.monotonic() - t0 + 0.05, "\nbox$ "))
        try:
            TC.login_dialogue(read, send, "alice", "SECRET", timeout=3, shell_after_user=False)
        except Exception:
            pass
        return sent[:1]

    assert trial(0.25) == ["alice"]


# R4-L2: the redactor is quadratic on a held prefix kept open by filler
def test_r4_l2_redactor_cost_is_linear():
    r = RS.Redactor(PASSWORD.encode())
    t0 = time.process_time()
    r.feed(PASSWORD.encode()[:1])
    for _ in range(256):
        r.feed(b"\x00" * 1024)
    assert time.process_time() - t0 < 0.5, time.process_time() - t0


# R4-L3: the file session (as main) logs in after a message of the day over LOGIN_MAX_BYTES
@pytest.mark.skipif(os.name != "posix", reason="pty")
def test_r4_l3_a_large_motd_still_logs_in(tmp_path):
    from tests.telnet_pty_server import PtyTelnetServer
    with PtyTelnetServer(motd=("x" * 79 + "\n") * 15000, env={"PS1": "box$ "}) as srv:
        s = TC.TelnetSession(srv.host, srv.port, username="u", password="pw")
        s.close()


# R4-I1: the redactor's idea of "invisible" is narrower than the terminal's
@pytest.mark.parametrize("between", [b"\x1bPq\x1b\\", b"\x1b_x\x1b\\", b"\x0e\x0f", b"\x7f"])
def test_r4_i1_invisible_bytes_between_characters_do_not_unblank(between):
    from core.vt_screen import VTScreen
    s = PASSWORD.encode()
    r = RS.Redactor(s)
    out = r.feed(b"Password: \r\n" + s[:5] + between + s[5:] + b"\r\nbox$ ") + r.flush()
    screen = VTScreen(120, 10)
    screen.feed(out.decode("utf-8", "replace"))
    assert PASSWORD not in "".join(screen.screen_lines())


# -- the gaps the review lists ---------------------------------------------------------------------


@pytest.mark.parametrize("title", [b"\x1b]0;title\x07", b"\x1b]2;a title\x1b\\"])
def test_gap_an_osc_title_between_the_characters_does_not_unblank(title):
    s = PASSWORD.encode()
    r = RS.Redactor(s)
    out = r.feed(s[:4] + title + s[4:9]) + r.feed(title + s[9:] + b"\r\n") + r.flush()
    assert s not in out and out.count(RS.REDACTED) == 1, out


@pytest.mark.parametrize("between", [b"\x1bX sos \x1b\\", b"\x1b^pm\x07", b"\x05",
                                     b"\x1b[3\x18", b"\x1b7\x1b8"])
def test_gap_more_invisible_bytes_between_the_characters(between):
    s = PASSWORD.encode()
    r = RS.Redactor(s)
    out = r.feed(s[:6] + between + s[6:]) + r.flush()
    assert s not in out and RS.REDACTED in out, out


def test_gap_a_partial_echo_overwritten_after_a_cr_is_blanked():
    """Half the password and more, then CR and the whole: both blanked."""
    s = PASSWORD.encode()
    r = RS.Redactor(s)
    out = r.feed(b"Password: " + s[:12] + b"\r" + s + b"\r\nbox$ ") + r.flush()
    assert s[:12] not in out and out.count(RS.REDACTED) == 2, out


def test_gap_a_backspace_takes_back_a_character_of_the_match():
    s = PASSWORD.encode()
    r = RS.Redactor(s)
    out = r.feed(s[:8] + b"x\x08" + s[8:] + b"\r\n") + r.flush()
    assert s[8:] not in out, out


def test_gap_a_large_output_with_the_first_character_everywhere_stays_linear():
    s = b"zzzzzzzzzq"
    r = RS.Redactor(s)
    started = time.process_time()
    out = b"".join(r.feed(b"z" * 4096) for _ in range(256)) + r.flush()
    assert time.process_time() - started < 3.0  # (1 MiB; ~1 µs a character)
    # Everything shown as it came, but the end: 9 of the password's 10
    # characters, held at the flush - most of it, so blanked.
    assert out == b"z" * (256 * 4096 - 9) + RS.REDACTED


def test_gap_the_tail_ends_after_its_byte_limit(monkeypatch):
    monkeypatch.setattr(RS, "REDACT_TAIL_S", 60.0)
    monkeypatch.setattr(RS, "REDACT_TAIL_BYTES", 1000)

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"box$ ")
        time.sleep(0.5)
        conn.sendall(b"x" * 2000)
        time.sleep(3)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("x" * 2000, 10)
        assert until(lambda: s._channel._redactor is None, 5)
    finally:
        screen.stop(); s.close()


def test_gap_a_held_rest_is_shown_when_the_connection_ends():
    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"box$ ")
        time.sleep(0.6)
        conn.sendall(PASSWORD.encode()[:3])  # (could be the password's start)
        time.sleep(0.3)
        conn.shutdown(socket.SHUT_RDWR)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("box$ " + PASSWORD[:3], 10), screen.text
    finally:
        screen.stop(); s.close()


def test_gap_close_drops_the_password():
    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"box$ ")
        time.sleep(5)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("box$ ", 10)
        channel = s._channel
        assert channel._redactor is not None  # (within its tail)
        s.close()
        assert until(lambda: channel._redactor is None, 5)
    finally:
        screen.stop(); s.close()


class _Clock:
    """time for telnet_client.login_dialogue: advanced by each read's wait."""

    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


@pytest.mark.parametrize("last, logged_in", [(b"\r\n", True), (OMZ, False)])
def test_gap_the_long_wait_is_only_at_an_empty_last_line(monkeypatch, last, logged_in):
    """After the password: an empty last line (PAM still busy) is waited at
    - here 40 s on a fake clock, within LOGIN_VERDICT_S - and the prompt
    then logs in; a line that stays (an unknown prompt) is handed over
    within HAND_OVER_AFTER_PASSWORD_S."""
    clock = _Clock()
    monkeypatch.setattr(TC, "time", clock)
    script = [(0.0, "login: ")]
    sent = []

    def read(wait):
        clock.now += wait
        if script and clock.now >= script[0][0]:
            return script.pop(0)[1]
        return ""

    password_at = []

    def send(line):
        sent.append(line)
        if line == "alice":
            script.append((clock.now + 0.05, "Password: "))
        else:
            password_at.append(clock.now)
            script.append((clock.now + 0.05, last.decode()))
            script.append((clock.now + 40.0, "\r\nalice@box:~$ "))

    result = TC.login_dialogue(read, send, "alice", "pw", timeout=20, shell_after_user=False,
                               hand_over_after=RS.LOGIN_HAND_OVER_S,
                               verdict_timeout=RS.LOGIN_VERDICT_S)
    assert result is logged_in
    took = clock.now - password_at[0]
    # (an unknown prompt: within the short hand-over after the password,
    # not LOGIN_HAND_OVER_S of the stages before it)
    assert (took > 40) if logged_in else (took < 1.5), took


def test_gap_typing_after_the_password_ends_the_long_wait():
    clock_start = time.monotonic()
    script = [(0.0, "login: ")]
    typed = {"now": False}

    def read(wait):
        time.sleep(min(wait, 0.02))
        if script and time.monotonic() - clock_start >= script[0][0]:
            return script.pop(0)[1]
        return ""

    def send(line):
        if line == "alice":
            script.append((time.monotonic() - clock_start, "Password: "))
        else:
            script.append((time.monotonic() - clock_start, "\r\n"))  # (then nothing)
            threading.Timer(0.5, lambda: typed.__setitem__("now", time.monotonic())).start()

    started = time.monotonic()
    assert TC.login_dialogue(read, send, "alice", "pw", timeout=20, shell_after_user=False,
                             hand_over_after=2.5, verdict_timeout=45,
                             first_key=lambda: typed["now"] or None) is False
    assert time.monotonic() - started < 5


@pytest.mark.skipif(os.name != "posix", reason="pty")
def test_gap_the_panel_says_not_applied_and_applies_on_request(tmp_path):
    from PyQt6.QtWidgets import QApplication

    from ui.terminal_widget import TerminalDock

    app = QApplication.instance() or QApplication([])  # noqa: F841 - kept for the test
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\n" + OMZ)
        conn.settimeout(15)
        while b"\r" not in conn.recv(1):
            pass
        conn.sendall(b"\r\nalice@box:~$ ")
        _typed(conn, log, 12)

    listener, _got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    dock = TerminalDock()
    try:
        profile = type("Prof", (), {"shell_history": SH.OFF})()
        label = dock.open_remote_shell_at("omz", RS.opener_for(backend), "/srv", profile=profile)

        def warned():
            dock._poll_output()
            return dock._tabs[label].warned

        assert until(warned, 15)
        assert "not applied" in dock._status_label.text()
        assert dock._btn_apply.isVisibleTo(dock)
        assert not any(b"HISTFILE" in c for _, c in log)
        # At oh-my-zsh's prompt (no $, # or %) Apply now refuses, and says why
        # (review 4, N3/N4: one line, only at a POSIX shell's prompt).
        dock._btn_apply.click()
        assert "only at a shell's prompt" in dock._status_label.text()
        assert dock._btn_apply.isVisibleTo(dock)
        dock._on_input(b"\r")

        def at_prompt():
            dock._poll_output()
            return dock._terminal.screen.cursor_text().endswith("$ ")

        assert until(at_prompt, 10)
        dock._btn_apply.click()
        assert until(lambda: any(b"HISTFILE" in c for _, c in log), 10)
        assert dock._btn_apply.isHidden()
    finally:
        dock.shutdown()
        dock.deleteLater()


def test_m1_typing_during_the_login_still_puts_the_start_lines_first():
    """The user typed while the login ran (before its password went out):
    the keys wait (at most KEYS_WAIT_S) - the password came in time, the
    shell's prompt showed: the start line goes first, then what they typed
    (review 4, N1)."""
    log = []
    asked = threading.Event()

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        asked.wait(5)
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nalice@box:~$ ")
        _typed(conn, log, 6)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("login: ", 10)
        s.write(b"ls\r")  # (queued: the login has the line until its password is out)
        asked.set()
        assert until(lambda: not s._starting, 10)
        assert until(lambda: any(b"ls\r" in c for _, c in log), 10)
        sent = b"".join(c for _, c in log)
        assert sent.index(b"HISTFILE") < sent.index(b"ls\r"), sent
        assert not s.start_lines_dropped
    finally:
        screen.stop(); s.close()


@pytest.mark.skipif(os.name != "posix", reason="pty")
def test_m1_typing_ends_rlogins_wait_for_its_prompt(tmp_path, monkeypatch):
    """rlogin is slow to show anything: the user types - the wait for its
    prompt ends there (the keyboard is theirs), and nothing is typed for
    them when the prompt does come."""
    import stat
    import textwrap

    from tests.test_remote_terminals import _rsh

    bindir = tmp_path / "bin"
    bindir.mkdir()
    program = bindir / "rlogin"
    program.write_text(textwrap.dedent("""\
        #!/bin/sh
        sleep 3
        PS1='$ ' exec /bin/sh -i
        """))
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    backend = _rsh()  # (held: openers hold their backend weakly)
    s = RS.RloginOpener(backend).session(history=SH.OFF, initial_dir=str(tmp_path))
    started = time.monotonic()
    s.start()
    screen = Screen(s)
    try:
        time.sleep(0.5)
        s.write(b"echo typed\r")
        assert until(lambda: not s._starting, 5)
        assert time.monotonic() - started < 2.5  # (not the 3 s until the prompt)
        assert s.start_lines_dropped
        assert screen.wait("typed", 10)
        time.sleep(1.0)
        assert "HISTFILE" not in screen.text and "cd --" not in screen.text
    finally:
        screen.stop(); s.close()
