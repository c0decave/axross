"""Review 1 of the 0.15.189 release candidate: the findings fixed before the
release.

* M1: keys typed while a Telnet login's password is being checked (a slow
  PAM, LDAP, sssd) - most likely the password typed again - never reach the
  remote shell (it would run them and keep them in its history): dropped up
  to the line's end, said in the terminal; "(password sent automatically)"
  follows the answered prompt;
* M2: Clone of a profile with a reserved name (``:secret:``, an
  ``llm-profile:`` prefix) ends at once - the GUI never freezes.

The Lows follow further down (L8, the quit consent, is in
tests/test_editor_window_quit.py; the mutation survivors' tests are in the
files of their areas).
"""
import os
import sys
import time

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest  # noqa: E402

_APPS: list = []  # (the QApplication made here, kept for the run)

from core import shell_history as SH  # noqa: E402
from core import telnet_client as TC  # noqa: E402
from tests.test_remote_terminals import until  # noqa: E402
from tests.test_remote_terminals_review1 import PASSWORD  # noqa: E402
from tests.test_remote_terminals_review5 import _rec  # noqa: E402
from tests.test_remote_terminals_review6 import _session, _timed_read  # noqa: E402


# -- M1: the password typed again while the server checks it ---------------------------------------


def _slow_pam(log, check_s=2.5):
    """login, Password, then *check_s* of nothing (the server checking the
    password), then a shell prompt; everything after the password logged."""
    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        time.sleep(check_s)
        conn.sendall(b"\r\nalice@box:~$ ")
        _rec(conn, log, 6)
    return script


def test_m1_the_password_typed_again_during_a_slow_check_never_reaches_the_shell():
    log = []
    s, screen, got = _session(_slow_pam(log), history=SH.FULL, folder=None)
    try:
        assert screen.wait("(password sent automatically)", 10), screen.text
        time.sleep(0.5)
        s.write(PASSWORD.encode() + b"\r")
        assert screen.wait("alice@box:~$", 10), screen.text
        assert "Not sent" in screen.text, screen.text  # (the key gate's notice: review 3)
        time.sleep(1.5)
        assert b"".join(c for _, c in log) == b"", log
        assert not any(PASSWORD.encode() in c for _, c in log)
        # (afterwards the keyboard is the user's as always)
        s.write(b"ls\r")
        assert until(lambda: any(b"ls" in c for _, c in log), 5)
    finally:
        screen.stop(); s.close()


def test_m1_a_password_typed_key_by_key_is_dropped_up_to_its_enter():
    """Typed slowly, the hand-over comes in the middle of the line: the rest
    of it up to Enter is dropped too, and the next line goes out."""
    log = []
    s, screen, _ = _session(_slow_pam(log), history=SH.FULL, folder=None)
    try:
        assert screen.wait("(password sent automatically)", 10), screen.text
        for ch in PASSWORD:
            s.write(ch.encode())
            time.sleep(0.08)
        s.write(b"\r")
        assert screen.wait("Not sent", 10), screen.text  # (the key gate: review 3)
        assert screen.wait("alice@box:~$", 10), screen.text
        from tests.test_remote_terminals import keys_go
        assert keys_go(s)  # (review 5: keys go once the login ended)
        s.write(b"pwd\r")
        assert until(lambda: any(b"pwd" in c for _, c in log), 5)
        sent = b"".join(c for _, c in log)
        assert sent == b"pwd\r\x00" or sent.startswith(b"pwd"), sent
        assert not any(part.encode() in sent for part in (PASSWORD[:3], PASSWORD[-3:])), sent
    finally:
        screen.stop(); s.close()


def test_m1_keys_typed_after_the_prompt_go_out():
    """Typed once the server asks for input again after the password (its
    prompt, after a message of the day): the user's own - not dropped.
    (Keys typed during the message, before any prompt: dropped - review 2,
    L2, tests/test_release_0189_review2.py.)"""
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nLast login: yesterday\r\n")
        time.sleep(1.0)
        conn.sendall("\u279c  ~ ".encode())  # (a prompt of no known shape)
        _rec(conn, log, 5)

    s, screen, _ = _session(script, history=SH.FULL, folder=None)
    try:
        assert screen.wait("\u279c", 10)
        from tests.test_remote_terminals import keys_go
        assert keys_go(s)  # (review 5: once the login hands the prompt over)
        s.write(b"ls\r")
        assert until(lambda: any(b"ls" in c for _, c in log), 8)
        assert "was not sent" not in screen.text
    finally:
        screen.stop(); s.close()


def test_m1_the_dialogue_reports_keys_at_the_answered_password_prompt():
    start = time.monotonic()
    script = [(0.0, "login: ")]
    key = {}
    sent_note = []

    def send(line):
        now = time.monotonic() - start
        if line == "alice":
            script.append((now + 0.05, "Password: "))
        else:
            script.append((now + 0.05, "\r\n"))
            key["at"] = time.monotonic() + 0.3  # (typed while it is checked)
            script.append((now + 2.0, "alice@box:~$ "))

    state = {}
    TC.login_dialogue(_timed_read(script, start), send, "alice", "pw", timeout=20,
                      shell_after_user=False, hand_over_after=2.5, verdict_timeout=10,
                      first_key=lambda: key["at"] if key.get("at", 1e18) <= time.monotonic()
                      else None, state=state, password_sent=lambda: sent_note.append(1))
    assert state["stage"] == "verdict" and state["typed_at_password"] is True, state
    assert sent_note == [1]


def test_m1_a_quick_answer_shows_no_password_note():
    """The note is for a server still checking: a prompt right after the
    password shows none (and an echoed password is blanked as before)."""
    from tests.test_remote_terminals_review1 import run_terminal, serve, telnet_backend

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nbox$ ")

    listener, got = serve(script)
    shown = run_terminal(telnet_backend(listener.getsockname()[1]))
    assert "box$" in shown and "password sent automatically" not in shown, shown


def test_m1_a_key_typed_just_before_the_prompt_arrives_is_still_dropped():
    """Typed while nothing but the answered prompt showed, read in the same
    round as the shell prompt: decided by the times, not by the round."""
    start = time.monotonic()
    script = [(0.0, "login: ")]
    key = {}
    sent = []

    def read(wait):
        if len(sent) == 2 and "at" not in key:
            key["at"] = time.monotonic()  # (the user types ...)
            time.sleep(0.01)
            return "\r\nalice@box:~$ "  # (... and the prompt is read at once)
        return _timed_read(script, start)(wait)

    def send(line):
        sent.append(line)
        if line == "alice":
            script.append((time.monotonic() - start + 0.05, "Password: "))

    state = {}
    assert TC.login_dialogue(read, send, "alice", "pw", timeout=20, shell_after_user=False,
                             hand_over_after=2.5, verdict_timeout=10,
                             first_key=lambda: key.get("at"), state=state) is True
    assert state["typed_at_password"] is True, state


def test_m1_a_key_typed_after_the_servers_prompt_is_kept():
    start = time.monotonic()
    script = [(0.0, "login: ")]
    key = {}

    def send(line):
        now = time.monotonic() - start
        if line == "alice":
            script.append((now + 0.05, "Password: "))
        else:
            script.append((now + 0.05, "\r\nLast login: x\r\n\u279c  ~ "))
            key["at"] = time.monotonic() + 0.3  # (typed once that shows)

    state = {}
    TC.login_dialogue(_timed_read(script, start), send, "alice", "pw", timeout=20,
                      shell_after_user=False, hand_over_after=2.5, verdict_timeout=10,
                      first_key=lambda: key["at"] if key.get("at", 1e18) <= time.monotonic()
                      else None, state=state)
    assert state["typed_at_password"] is False, state


def test_m1_no_keys_no_drop():
    start = time.monotonic()
    script = [(0.0, "login: ")]

    def send(line):
        now = time.monotonic() - start
        script.append((now + 0.05, "Password: " if line == "alice" else "\r\nalice@box:~$ "))

    state = {}
    assert TC.login_dialogue(_timed_read(script, start), send, "alice", "pw", timeout=20,
                             shell_after_user=False, hand_over_after=2.5, verdict_timeout=10,
                             first_key=lambda: None, state=state) is True
    assert state["typed_at_password"] is False


def _typed_at(prompt_line):
    """A login where a key is typed as *prompt_line* shows: the state."""
    start = time.monotonic()
    script = [(0.0, "login: ")]
    key = {}

    def read(wait):
        text = _timed_read(script, start)(wait)
        if text == prompt_line and "at" not in key:
            key["at"] = time.monotonic() + 0.05  # (typed just after it shows)
        return text

    def send(line):
        now = time.monotonic() - start
        script.append((now + 0.05, "Password: " if line == "alice" else "\r\nalice@box:~$ "))

    if prompt_line == "login: ":
        key["at"] = time.monotonic() - 0.01
    state = {}
    assert TC.login_dialogue(read, send, "alice", "pw", timeout=20, shell_after_user=False,
                             hand_over_after=2.5, verdict_timeout=10,
                             first_key=lambda: key["at"] if key.get("at", 1e18) <= time.monotonic()
                             else None, state=state) is True
    return state


def test_m1_keys_typed_at_the_password_prompt_it_answered_are_dropped():
    """Typed at the password prompt the login then answered itself: still
    waiting when the shell prompt comes - never for it."""
    assert _typed_at("Password: ")["typed_at_password"] is True


def test_m1_keys_typed_at_the_user_prompt_still_go_to_the_shell():
    """(review 4, N1: typed during the login before the password prompt -
    the start lines first, then the keys)"""
    assert _typed_at("login: ")["typed_at_password"] is False


# -- M2: Clone of a profile with a reserved name -----------------------------------------------------

#: Clone runs on the GUI thread: a name must be found well within this (s).
CLONE_BUDGET_S = 2.0
_ROOT = str(__import__("pathlib").Path(__file__).resolve().parent.parent)


def _clone_name_in_child(name, taken=()):
    """clone_name(*name*, *taken*) in a child process killed after 20 s (a
    hang never takes the test run with it): (seconds, result)."""
    import json
    import subprocess

    code = ("import json, sys, time; sys.path.insert(0, sys.argv[1]);"
            "from core.profiles import clone_name;"
            "t = time.monotonic(); r = clone_name(sys.argv[2], json.loads(sys.argv[3]));"
            "print(json.dumps([time.monotonic() - t, r]))")
    try:
        out = subprocess.run([sys.executable, "-c", code, _ROOT, name, json.dumps(list(taken))],
                             capture_output=True, text=True, timeout=20, check=True).stdout
    except subprocess.TimeoutExpired:
        pytest.fail(f"clone_name({name!r}) hangs (the GUI would freeze)")
    took, result = json.loads(out.strip().splitlines()[-1])
    return took, result


@pytest.mark.parametrize("name", [
    "a:secret:b", "llm-profile:old", "llm-profile:x:secret:y", ":secret:secret:",
    "llm-profile:", ":secret:", "llm-profile:llm-profile:z",
])
def test_m2_clone_of_a_reserved_name_ends_at_once_with_a_usable_name(name):
    from core.credentials import profile_name_problem

    took, result = _clone_name_in_child(name, [name])
    assert took < CLONE_BUDGET_S, took
    assert result and not profile_name_problem(result) and result != name, result


def test_m2_the_reserved_part_is_left_out_of_the_copy():
    assert _clone_name_in_child("a:secret:b", ["a:secret:b"])[1] == "a-secret-b (copy)"
    assert _clone_name_in_child("llm-profile:old", ["llm-profile:old"])[1] == "old (copy)"
    assert _clone_name_in_child("llm-profile:old", ["old (copy)"])[1] == "old (copy 2)"


def test_m2_every_numbered_name_taken_falls_back_to_a_neutral_name():
    from core import profiles as P

    taken = ["web (copy)"] + [f"web (copy {n})" for n in range(2, P.CLONE_NAME_TRIES + 2)]
    started = time.monotonic()
    result = P.clone_name("web", taken)
    assert time.monotonic() - started < CLONE_BUDGET_S
    assert result == "copy 1", result
    assert P.clone_name("web", taken + ["copy 1"]) == "copy 2"


def test_m2_a_loaded_reserved_profile_clones_in_the_dialog_without_freezing(tmp_path, monkeypatch):
    """The GUI path: a profile file from before the name check, loaded,
    then Clone Config… - the form opens with a usable name."""
    import json

    from PyQt6.QtWidgets import QApplication

    from core import profiles as P
    from core.credentials import profile_name_problem

    app = QApplication.instance() or QApplication([])  # noqa: F841
    store = tmp_path / "profiles.json"
    store.write_text(json.dumps({"llm-profile:old": {"name": "llm-profile:old",
                                                     "protocol": "sftp", "host": "h"}}))
    monkeypatch.setattr(P, "PROFILES_FILE", store)
    pm = P.ProfileManager()
    pm.load()
    assert "llm-profile:old" in pm.list_names()
    from ui.connection_dialog import ConnectionDialog

    started = time.monotonic()
    dialog = ConnectionDialog(pm, clone_of=pm.peek("llm-profile:old"))
    try:
        assert time.monotonic() - started < 10
        name = dialog._profile_name.text()
        assert name == "old (copy)" and not profile_name_problem(name), name
    finally:
        dialog.deleteLater()


# -- L1: hostile output never turns the wheel into keys typed at the prompt ------------------------


@pytest.fixture
def term():
    pytest.importorskip("PyQt6.QtWidgets")
    from tests.test_shell_scroll import APP

    from ui.terminal_widget import TerminalEmulator

    widget = TerminalEmulator()
    widget.resize(640, 360)
    widget.show()
    APP.processEvents()
    sent: list[bytes] = []
    widget.data_ready.connect(sent.append)
    widget.sent = sent
    yield widget
    widget.close()
    widget.deleteLater()


def test_l1_mouse_reporting_on_the_normal_screen_leaves_the_wheel_scrolling(term):
    from tests.test_shell_scroll import APP, bar, feed, lines, wheel

    lines(term, 200)
    feed(term, b"$ cat evil.txt\r\n\x1b[?1000h\x1b[?1006huser@box:~$ ")
    before = bar(term).value()
    wheel(term, +1)
    assert term.sent == []
    assert bar(term).value() == before - APP.wheelScrollLines()


@pytest.mark.parametrize("modes", [b"\x1b[?1049h", b"\x1b[?1049h\x1b[?1000h",
                                   b"\x1b[?1049h\x1b[?1000h\x1b[?1006h"])
def test_l1_a_shell_prompt_on_the_alternate_screen_gets_no_wheel_keys(term, modes):
    """``cat`` printed ?1049h (and the mouse): the shell's prompt is drawn
    on the alternate screen - the wheel types nothing at it."""
    from tests.test_shell_scroll import feed, wheel

    feed(term, modes + b"user@box:~$ ")
    wheel(term, +1)
    wheel(term, -1)
    assert term.sent == []


def test_l1_a_program_on_the_alternate_screen_still_gets_the_wheel(term):
    from tests.test_shell_scroll import feed, wheel

    feed(term, b"\x1b[?1049h\x1b[24;1H:")  # (less --mouse)
    feed(term, b"\x1b[?1000h\x1b[?1006h")  # (in a later write)
    wheel(term, +1)
    assert term.sent and term.sent[0].startswith(b"\x1b[<64;")


def test_l1_leaving_the_alternate_screen_drops_the_mouse():
    from core.vt_screen import VTScreen

    screen = VTScreen(80, 24)
    screen.feed("\x1b[?1049h\x1b[?1000h\x1b[?1006h")
    assert screen.mouse_tracking and screen.mouse_sgr
    screen.feed("\x1b[?1049l")
    assert screen.mouse_tracking == 0 and not screen.mouse_sgr


# -- L3: reset_modes also drops the scroll region, ?7l and the attributes --------------------------


def test_l3_reset_modes_drops_scroll_region_autowrap_and_sgr():
    from core.vt_screen import VTScreen

    screen = VTScreen(80, 24)
    screen.feed("\x1b[5;10r\x1b[?7l\x1b[1;31m")
    assert screen.attr != 0
    screen.reset_modes()
    assert screen.attr == 0
    assert (screen._top, screen._bottom, screen._autowrap, screen._wrap_pending) == \
        (0, screen.rows - 1, True, False)
    # (the next shell is not confined: a line feed at the last row scrolls the whole screen)
    screen.feed("\x1b[1;1Hfirst\x1b[24;1H\n")
    assert screen.screen_lines()[0].rstrip() != "first"


# -- L2: the Terminal Panel resets a dead shell's modes ----------------------------------------------


class _FakeShell:
    def __init__(self, output=b""):
        self.is_active = True
        self.buf = [output] if output else []
        self.written = []

    def read_ready(self, n=65536):
        return self.buf.pop(0) if self.buf else b""

    read = read_ready

    def write(self, d):
        self.written.append(d)

    def close(self):
        pass

    def resize(self, *a):
        pass


def _dock():
    from PyQt6.QtWidgets import QApplication

    _APPS.append(QApplication.instance() or QApplication([]))  # (kept: a dropped one aborts)
    from ui.terminal_widget import TerminalDock

    return TerminalDock()


def test_l2_the_panel_resets_the_modes_when_the_shell_ends():
    dock = _dock()
    try:
        key = dock._current_key()
        tab = dock._get_or_create_tab(key)
        tab.session = _FakeShell(b"\x1b[?1049h\x1b[?1000h\x1b[?2004h\x1b[?1h\x1b[5;10r")
        dock._terminal.attach_screen(tab.screen)
        dock._poll_output()
        s = tab.screen
        assert s.alternate and s.mouse_tracking and s.bracketed_paste
        tab.session.is_active = False
        dock._poll_output()
        assert not s.alternate and not s.mouse_tracking and not s.bracketed_paste
        assert not s.application_cursor_keys and (s._top, s._bottom) == (0, s.rows - 1)
    finally:
        dock.deleteLater()


def test_l2_the_panel_resets_the_modes_before_a_new_shell(monkeypatch):
    """Modes still on in the tab's screen (a shell that ended unseen): the
    next start begins without them."""
    dock = _dock()
    try:
        key = dock._current_key()
        tab = dock._get_or_create_tab(key)
        tab.screen.feed("\x1b[?2004h\x1b[?1000h")
        assert tab.screen.bracketed_paste
        import ui.terminal_widget as TW

        monkeypatch.setattr(TW, "LocalTerminalSession", lambda *a, **k: _FakeShell(),
                            raising=False)
        try:
            dock._start_session()
        except Exception:  # noqa: BLE001 - the session itself is not what is tested
            pass
        assert not tab.screen.bracketed_paste and not tab.screen.mouse_tracking
    finally:
        dock.deleteLater()


# -- L10: the Telnet reader never waits behind a sender stuck on a full socket ---------------------


def test_l10_negotiation_during_a_stuck_paste_never_blocks_the_reader():
    """A big paste fills the socket (the server is busy writing, not
    reading); the server asks an option meanwhile. The answer is queued -
    the reader goes on reading (before: it waited for the send lock up to
    SEND_TIMEOUT, then "Connection lost") - and it goes out after the
    paste, never inside it."""
    import socket
    import threading

    from core import remote_shell as RS
    from core import telnet_client as TC

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    t = RS._telnet_transport_class()("127.0.0.1", listener.getsockname()[1], rows=24, cols=80,
                                       proxy=None, address_family="auto")
    conn, _ = listener.accept()
    paste = b"p" * (4 * 1024 * 1024)
    writer = threading.Thread(target=lambda: _quietly(t.send_input, paste), daemon=True)
    writer.start()
    try:
        time.sleep(0.5)  # (the socket is full: the sender waits for room)
        assert writer.is_alive()
        conn.sendall(bytes([TC.IAC, TC.WILL, TC.OPT_ECHO]) + b"output while pasting")
        got = {}
        reader = threading.Thread(target=lambda: got.setdefault("data", t.recv_data(2.0)),
                                  daemon=True)
        reader.start()
        reader.join(3.0)
        assert not reader.is_alive(), "the reader waits behind the stuck paste"
        assert got["data"] == b"output while pasting"
        # (the server reads again: the paste whole, then the answer)
        conn.settimeout(10)
        received = bytearray()
        end = time.monotonic() + 15
        answer = bytes([TC.IAC, TC.DO, TC.OPT_ECHO])
        while time.monotonic() < end and not (len(received) >= len(paste) + 3):
            chunk = conn.recv(1 << 20)
            if not chunk:
                break
            received += chunk
            if len(received) >= len(paste) and answer not in received:
                t.recv_data(0.05)  # (the reader's next round sends what is queued)
        writer.join(5)
        assert bytes(received).replace(answer, b"", 1) == paste
        assert answer in received
        at = bytes(received).index(answer)
        assert at in (0, len(paste)), at  # (before or after the paste, never inside it)
    finally:
        t.shut()
        conn.close()
        listener.close()


def _quietly(fn, *args):
    try:
        fn(*args)
    except OSError:
        pass


# -- L4: job ids are unique within the process ----------------------------------------------------


def test_l4_job_ids_never_repeat_even_when_the_random_draw_does(monkeypatch):
    """32 random bits per job drew the same id again (Clear Finished freed
    the old one while the panel still counted it); now a random start and a
    counter - a draw that repeats changes nothing."""
    import core.operation_journal as OJ
    from core import transfer_worker as TW

    monkeypatch.setattr(OJ, "random_hex", lambda n: "00" * n)
    ids = [TW.TransferJob().job_id for _ in range(20000)]
    assert len(set(ids)) == len(ids)
    assert all(len(i) == TW.JOB_ID_LEN and int(i, 16) >= 0 for i in ids)


def test_l4_job_ids_wrap_in_eight_hex_digits(monkeypatch):
    import itertools

    from core import transfer_worker as TW

    monkeypatch.setattr(TW, "_job_numbers", itertools.count(0xFFFFFFFF))
    assert [TW.new_job_id() for _ in range(2)] == ["ffffffff", "00000000"]


# -- L5: a banner line that looks like a prompt gets no start lines ------------------------------


def test_l5_a_prompt_like_banner_before_the_login_waits_for_the_login():
    start = time.monotonic()
    script = [(0.0, "Welcome\r\nuser@box:~$ "), (1.0, "\r\nPassword: ")]
    sent = []

    def send(line):
        sent.append(line)
        script.append((time.monotonic() - start + 0.05, "\r\nalice@box:~$ "))

    state = {}
    assert TC.login_dialogue(_timed_read(script, start), send, "alice", "pw", timeout=20,
                             shell_after_user=False, hand_over_after=2.5, verdict_timeout=10,
                             state=state) is True
    assert sent == ["pw"] and state["stage"] == "verdict", (sent, state)


def test_l5_a_shell_without_a_login_still_starts_after_the_hand_over_wait():
    start = time.monotonic()
    script = [(0.0, "Welcome\r\nuser@box:~$ ")]
    took = time.monotonic()
    assert TC.login_dialogue(_timed_read(script, start), lambda line: None, "alice", "pw",
                             timeout=20, shell_after_user=False, hand_over_after=1.0,
                             verdict_timeout=10) is True
    assert 1.0 <= time.monotonic() - took < 3.0


def test_l5_the_file_session_keeps_its_quick_shell_answer():
    """(no hand_over_after: the file session checks its shell itself)"""
    start = time.monotonic()
    script = [(0.0, "user@box:~$ ")]
    took = time.monotonic()
    assert TC.login_dialogue(_timed_read(script, start), lambda line: None, "alice", "pw",
                             timeout=20, shell_after_user=True) is True
    assert time.monotonic() - took < 1.0


# -- L6: no CR/LF in a Telnet user name or password -----------------------------------------------


@pytest.mark.parametrize("user, password", [("alice\r\nX", "pw"), ("alice", "pw\nrm -rf ~"),
                                            ("alice", "pw\r")])
def test_l6_a_line_break_in_the_credentials_is_refused_before_anything_is_sent(user, password):
    sent = []
    with pytest.raises(OSError, match="line break"):
        TC.login_dialogue(lambda wait: "login: ", sent.append, user, password, timeout=5,
                          shell_after_user=False)
    assert sent == []


# -- L7: the Failed Transfers text holds no spreadsheet formulas -----------------------------------


@pytest.mark.parametrize("name", ["=HYPERLINK(\"http://x\")", "+1+1", "-2+3", "@SUM(A1)",
                                  "\tTAB", "\rCR"])
def test_l7_a_field_starting_like_a_formula_gets_a_quote(name):
    import csv
    import io

    from ui.transfer_errors_dialog import errors_text

    text = errors_text([(name, "/dest/" + name, "Permission denied")])
    if "\r" in name:  # (csv quotes a bare CR only on a newer Python: the text itself)
        assert text.split("\n")[1].lstrip('"').startswith("'" + name), text
        return
    rows = list(csv.reader(io.StringIO(text, newline=""), delimiter="\t"))
    assert rows[1][0] == "'" + name
    assert rows[1][1] == "/dest/" + name and rows[1][2] == "Permission denied"


# -- L9: read-ahead data is never kept on a job that has ended -------------------------------------


def test_l9_a_job_ended_by_another_worker_during_the_batch_keeps_no_data():
    from core import transfer_worker as TW

    class Source:
        def read_small_files(self, wanted):
            # (meanwhile another worker took the second job and ended it)
            other.status = TW.TransferStatus.DONE
            other.prefetched = None
            return {path: b"x" * size for path, size in wanted}

    source = Source()

    def small(path):
        return TW.TransferJob(source_path=path, dest_path="/d" + path, total_bytes=10,
                              source_backend=source, source_mtime=1.0)

    job, other = small("/a"), small("/b")

    class Scheduler:
        def upcoming(self, count, wanted):
            return [o for o in (other,) if wanted(o)]

    worker = TW.TransferWorker.__new__(TW.TransferWorker)
    worker._scheduler = Scheduler()
    worker._prefetch_small_files(job)
    assert job.prefetched == b"x" * 10
    assert other.prefetched is None
