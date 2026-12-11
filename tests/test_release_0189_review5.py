"""axross 0.15.189, review 5: the rules that replaced the heuristics.

M1  the wheel: on the main screen always this view's; mouse reports only for
    a mouse asked for while the alternate screen was already shown (a later
    feed than the one that switched it on); never Up / Down keys (the
    confirmation review dropped them for ?1007 too).
"""
from __future__ import annotations

import itertools
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest  # noqa: E402

from tests.test_release_0189_review1 import term  # noqa: E402,F401 - the fixture

CAPTURES = Path(__file__).resolve().parent / "fixtures" / "terminal" / "wheel_captures.json"


# -- M1: the reviewer's hostile cases -------------------------------------------------------------

HOSTILE = b"\x1b[?1049h\x1b[?1000h\x1b[?1006h"
PROMPTS = [
    "user@box:~$ ",
    "➜  repo git:(main) ✗ ",
    "➜  repo git:(main) ",
    "[user@host ~] ",
    "user@host ~ ❯ ",
    "(venv) user@box:~/src (main)$ ",
    "PS /srv/work> ",
    "user@box [12:01] ",
]


def _prime(term):  # noqa: F811
    from tests.test_shell_scroll import feed
    feed(term, b"\x1b[?2004huser@box:~$ \x1b[?2004l\r\n")


@pytest.mark.parametrize("prompt", PROMPTS)
@pytest.mark.parametrize("front", [None, True])
@pytest.mark.parametrize("modes", [HOSTILE, b"\x1b[?1049h\x1b[?1007h"])
def test_m1_hostile_modes_with_the_prompt_in_one_read(term, prompt, front, modes):  # noqa: F811
    from tests.test_shell_scroll import feed, wheel
    _prime(term)
    if front is not None:
        term.program_in_front = lambda: front
    feed(term, b"cat evil.txt\r\n" + modes + b"\x1b[?2004h" + prompt.encode())
    wheel(term, +1)
    assert term.sent == [], f"wheel typed at the prompt {prompt!r}: {term.sent!r}"


@pytest.mark.parametrize("front", [None, True])
def test_m1_hostile_modes_autowrap_off_hides_the_prompt(term, front):  # noqa: F811
    from tests.test_shell_scroll import feed, wheel
    _prime(term)
    if front is not None:
        term.program_in_front = lambda: front
    feed(term, b"cat evil.txt\r\n" + HOSTILE + b"\x1b[?7l\x1b[1;999HX"
         + b"\x1b[?2004huser@box:~$ ")
    wheel(term, +1)
    assert term.sent == []


@pytest.mark.parametrize("front", [None, True])
def test_m1_hostile_modes_then_text_then_the_prompt(term, front):  # noqa: F811
    from tests.test_shell_scroll import feed, wheel
    _prime(term)
    if front is not None:
        term.program_in_front = lambda: front
    feed(term, b"cat evil.txt\r\n" + HOSTILE + b"junk without newline"
         + b"\x1b[?2004huser@box:~$ ")
    wheel(term, +1)
    assert term.sent == []


@pytest.mark.parametrize("front", [None, True, False])
def test_m1_hostile_modes_in_their_own_read_then_the_prompt(term, front):  # noqa: F811
    """The capture's shape: the modes end one read, the prompt is the next."""
    from tests.test_shell_scroll import feed, wheel
    _prime(term)
    if front is not None:
        term.program_in_front = lambda: front
    feed(term, b"harmless text\r\r\n" + HOSTILE)
    feed(term, b"\x1b[?2004huser@box:~$ ")
    wheel(term, +1)
    assert term.sent == []


def test_m1_the_main_screen_always_scrolls_here(term):  # noqa: F811
    """Mouse and ?1007 asked for on the shell's own screen, in any reads."""
    from tests.test_shell_scroll import feed, lines, wheel
    lines(term, 100)
    for front in (None, True, False):
        term.program_in_front = lambda front=front: front
        feed(term, b"\x1b[?1000h")
        feed(term, b"\x1b[?1006h")
        feed(term, b"\x1b[?1007h")
        wheel(term, +1)
        assert term.sent == []


def test_m1_hostile_padding_between_the_screen_and_the_mouse_is_left_open(term):  # noqa: F811
    """Documented limit (CHANGELOG): output that switches the alternate
    screen on and, in a later read, the mouse looks like a program's start.
    On a remote shell the wheel then sends mouse reports (junk at the
    prompt, never Up / Down - no command recalled); a local shell in front
    of its pty stops even that."""
    from tests.test_shell_scroll import feed, wheel
    _prime(term)
    feed(term, b"\x1b[?1049h" + b"x" * 64)
    feed(term, b"\x1b[?1000h\x1b[?1006h\x1b[?1007h")
    feed(term, b"\x1b[?2004huser@box:~$ ")
    wheel(term, +1)
    assert term.sent and all(s.startswith(b"\x1b[<64;") for s in term.sent)
    assert not any(b"\x1b[A" in s or b"\x1bOA" in s for s in term.sent)
    term.sent.clear()
    term.program_in_front = lambda: False  # (a local shell, back at its prompt)
    wheel(term, +1)
    assert term.sent == []


def test_m1_mc_starting_in_one_write_scrolls_here(term):  # noqa: F811
    """Documented: a program that switches the screen and the mouse on in
    one write (a synthetic mc start) cannot be told from ``cat`` of a
    hostile file - the wheel scrolls axross's view (Shift+wheel likewise)."""
    from tests.test_shell_scroll import feed, wheel
    _prime(term)
    feed(term, b"\x1b[?1049h\x1b[?1000h\x1b[?2004h\x1b[1;1H Left  File  Command"
               b"\x1b[24;1Huser@box:~$ ")
    wheel(term, +1)
    assert term.sent == []
    feed(term, b"\x1b[?1000h")  # (it asks again - a later write)
    wheel(term, +1)
    assert term.sent


@pytest.mark.parametrize("front", [None, True])
def test_m1_remote_vim_as_captured_keeps_the_wheel(term, front):  # noqa: F811
    """vim 9.0, captured from a pty: ?1049h in its first write, the mouse
    (?1006;1000h) in a later one."""
    from tests.test_shell_scroll import feed, wheel
    if front is not None:
        term.program_in_front = lambda: front
    for chunk in json.loads(CAPTURES.read_text())["vim"]:
        feed(term, chunk.encode("latin-1"))
    wheel(term, +1)
    assert term.sent and term.sent[0].startswith(b"\x1b[<64;")


@pytest.mark.parametrize("front", [None, True])
def test_m1_hostile_cat_as_captured_gives_no_wheel(term, front):  # noqa: F811
    from tests.test_shell_scroll import feed, wheel
    if front is not None:
        term.program_in_front = lambda: front
    for chunk in json.loads(CAPTURES.read_text())["hostile_cat"]:
        feed(term, chunk.encode("latin-1"))
    wheel(term, +1)
    assert term.sent == []


@pytest.mark.parametrize("front", [None, True])
def test_m1_tmux_and_vim_inside_as_captured(term, front):  # noqa: F811
    """tmux 3.3a, vim with ``mouse=a`` in its pane: tmux asks for the mouse
    in a later write than its screen switch - the reports go to tmux, which
    hands them to vim."""
    from tests.test_shell_scroll import feed, wheel
    if front is not None:
        term.program_in_front = lambda: front
    for chunk in json.loads(CAPTURES.read_text())["tmux"]:
        feed(term, chunk.encode("latin-1"))
    wheel(term, +1)
    assert term.sent and term.sent[0].startswith(b"\x1b[<64;")


def test_m1_local_less_without_alternate_scroll_scrolls_here(term):  # noqa: F811
    """Documented: less asks for neither the mouse nor ?1007 - axross's
    view scrolls (less --mouse asks for the mouse: its wheel)."""
    from tests.test_shell_scroll import feed, wheel
    term.program_in_front = lambda: True
    feed(term, b"\x1b[?1049h\x1b[?1h\x1b=")
    feed(term, b"\x1b[H\x1b[2Jpage 1\r\n:")
    wheel(term, +1)
    assert term.sent == []


def test_m1_shift_wheel_never_goes_to_the_program(term):  # noqa: F811
    from PyQt6.QtCore import Qt

    from tests.test_shell_scroll import feed, wheel
    term.program_in_front = lambda: True
    feed(term, b"\x1b[?1049h")
    feed(term, b"\x1b[?1000h\x1b[?1007h")
    wheel(term, +1, mods=Qt.KeyboardModifier.ShiftModifier)
    assert term.sent == []


# -- M1: the rules, exhaustively ------------------------------------------------------------------

TOKENS = {
    "A": "\x1b[?1049h", "B": "\x1b[?1047h", "a": "\x1b[?1049l", "M": "\x1b[?1000h",
    "m": "\x1b[?1000l", "S": "\x1b[?1007h", "s": "\x1b[?1007l", "R": "\x1bc",
    "T": "user@box:~$ ",
}


def _model(feeds: list[str]) -> tuple[bool, bool, bool]:
    """The rule, written plainly: (alternate, mouse for the program,
    ?1007 on while the alternate screen shows - tracked, never trusted)."""
    alt, alt_feed = False, -1
    mouse = scroll = mouse_ok = False
    for index, tokens in enumerate(feeds):
        for t in tokens:
            if t in "AB":
                if not alt:
                    alt, alt_feed, mouse_ok = True, index, False
            elif t == "a":
                if alt:
                    alt = mouse = scroll = mouse_ok = False
            elif t == "R":
                alt = mouse = scroll = mouse_ok = False
            elif t == "M":
                mouse, mouse_ok = True, alt and index > alt_feed
            elif t == "m":
                mouse = mouse_ok = False
            elif t == "S":
                scroll = True
            elif t == "s":
                scroll = False
    # (?1007 is tracked as a mode but never trusted for the wheel: the
    # confirmation review - no Up / Down from the wheel at all)
    return alt, alt and mouse and mouse_ok, scroll and alt


def _splits(seq: str):
    """Every way to cut *seq* into consecutive feeds."""
    for cuts in itertools.product((False, True), repeat=max(0, len(seq) - 1)):
        feeds, cur = [], seq[:1]
        for ch, cut in zip(seq[1:], cuts):
            if cut:
                feeds.append(cur)
                cur = ch
            else:
                cur += ch
        feeds.append(cur)
        yield feeds


def _all_cases(length: int):
    for n in range(1, length + 1):
        for seq in itertools.product("ABaMmSsRT", repeat=n):
            yield from _splits("".join(seq))


@pytest.mark.parametrize("length", [1, 2, 3, 4])
def test_m1_every_order_and_split_of_the_modes_follows_the_rule(length):
    from core.vt_screen import VTScreen
    count = 0
    for feeds in _all_cases(length):
        screen = VTScreen(40, 10)
        for tokens in feeds:
            screen.feed("".join(TOKENS[t] for t in tokens))
        want = _model(feeds)
        got = (screen.alternate, screen.mouse_for_program,
               screen.alternate_scroll and screen.alternate)
        assert got == want, feeds
        if want[1]:
            # (safe by construction: a wheel mode counts only when a later
            # feed than the screen's switch asked for it)
            assert len(feeds) > 1
        count += 1
    assert count > 0


class _FakeScreen:
    def __init__(self, alternate, mouse, scroll):
        self.alternate = alternate
        self.mouse_for_program = mouse
        self.alt_scroll_for_program = scroll


@pytest.mark.parametrize("alternate, mouse, scroll",
                         list(itertools.product((False, True), repeat=3)))
@pytest.mark.parametrize("front", [None, True, False, "raises"])
def test_m1_where_the_wheel_goes_for_every_state(alternate, mouse, scroll, front):
    from ui.terminal_widget import TerminalEmulator

    class Widget:
        _screen = _FakeScreen(alternate, mouse and alternate, scroll and alternate)

        @staticmethod
        def program_in_front():
            if front == "raises":
                raise OSError("gone")
            return front

    got = TerminalEmulator._wheel_to_host(Widget())
    if not alternate or front is False:
        assert got == ""
    elif mouse:
        assert got == "report"
    else:
        assert got == ""  # (?1007 or not: the wheel never sends Up / Down keys)
    assert got != "keys"


# -- M2 / L2: the Telnet key gate without holds, and the password belt ----------------------------

PW = "hunter2-very-secret"


def _gate(monkeypatch, *, now=None):
    """A TelnetChannel right after the login sent the password (its clock
    in *now*, a one-item list)."""
    from core import remote_shell as RS

    clock = now if now is not None else [1000.0]
    monkeypatch.setattr(RS.time, "monotonic", lambda: clock[0])
    channel = RS.TelnetChannel(None, 24, 80)
    channel._close_gate(PW)
    return channel, clock


def _type_all(channel, keys: bytes) -> tuple[bytes, int, bool]:
    out, dropped, belt = b"", 0, False
    for byte in keys:
        o, d, b = channel.gate_filter(bytes((byte,)))
        out, dropped, belt = out + o, dropped + d, belt or b
    return out, dropped, belt


def test_m2_shut_gate_drops_every_key(monkeypatch):
    channel, clock = _gate(monkeypatch)
    channel._gate_saw(b"\r\nChecking credentials (pam_sss)")
    clock[0] += 5
    assert _type_all(channel, PW.encode() + b"\r") == (b"", len(PW) + 1, False)


@pytest.mark.parametrize("notice", [
    b"\r\nVerifying account with directory server:", b"\r\nChecking credentials (pam_sss)",
    b"\r\nChecking credentials [|]", b"\rAuthenticating (/)", b"\r\nWelcome (GNU/Linux x86_64)",
])
def test_m2_a_line_that_only_ends_like_a_question_never_opens_the_gate(monkeypatch, notice):
    channel, clock = _gate(monkeypatch)
    channel._gate_saw(notice)
    clock[0] += 10  # (stood still long)
    assert channel.gate_filter(b"x") == (b"", 1, False)


@pytest.mark.parametrize("question", [
    b"\r\nVerification code: ", b"\r\nPasscode or option (1-3): ", b"\r\nPassword: ",
    b"\r\nEnter OTP: ", b"\r\nToken: ", b"\r\nChange it now? [y/n] ",
])
def test_m2_a_known_question_settled_opens_the_gate(monkeypatch, question):
    channel, clock = _gate(monkeypatch)
    channel.gate_filter(b"x")  # (a stray key: dropped, its line open)
    channel._gate_saw(question)
    clock[0] += 0.3
    # (not settled yet: held - confirmation 2, F7 - and sent whole after)
    assert channel.gate_filter(b"1") == (b"", 0, False)
    clock[0] += 0.3
    out, dropped, _ = _type_all(channel, b"23456\r")
    assert (out, dropped) == (b"123456\r", 0)


def test_m2_login_done_opens_but_the_line_being_dropped_stays_dropped(monkeypatch):
    channel, clock = _gate(monkeypatch)
    out, dropped, _ = _type_all(channel, PW[:8].encode())
    assert (out, dropped) == (b"", 8)
    channel._open_gate_now()
    out, dropped, _ = _type_all(channel, PW[8:].encode() + b"\r")
    assert out == b"" and dropped == len(PW) - 8 + 1
    out, dropped, _ = _type_all(channel, b"ls\r")
    assert (out, dropped) == (b"ls\r", 0)


def test_m2_the_cap_opens_the_gate(monkeypatch):
    from core.remote_shell import KEY_GATE_MAX_S

    channel, clock = _gate(monkeypatch)
    clock[0] += KEY_GATE_MAX_S
    assert channel.gate_filter(b"l")[0] == b"l"


@pytest.mark.parametrize("tail", [PW, PW[-4:], PW[-7:], PW[3:]])
def test_m2_belt_drops_a_line_that_is_the_password_or_its_tail(monkeypatch, tail):
    channel, clock = _gate(monkeypatch)
    channel._open_gate_now()
    channel._gate_saw(b"\r\nalice@box:~$ ")
    out, dropped, belt = _type_all(channel, tail.encode() + b"\r")
    assert out == b"" and belt, out


def test_m2_belt_lets_other_lines_go_unchanged(monkeypatch):
    channel, clock = _gate(monkeypatch)
    channel._open_gate_now()
    channel._gate_saw(b"\r\nalice@box:~$ ")
    for line in (b"ls -la\r", b"hunt\r", b"ret\r", b"secrets\r", b"cat hunter2-very-secret\r",
                 b"very\r", b"\x1b[A\r", b"-ver\x7f\x7f\x7f\x7fls\r"):
        out, dropped, belt = _type_all(channel, line)
        assert not belt, line
        assert dropped == 0
    # (what the shell gets is what was typed, a held part edited here)
    assert _type_all(channel, b"ls -la\r")[0] == b"ls -la\r"
    assert _type_all(channel, b"-ver\x7f\x7f\x7f\x7fls\r")[0] == b"ls\r"
    assert _type_all(channel, b"secrets\r")[0] == b"secrets\r"


def test_m2_belt_backspace_inside_the_tail_still_drops_it(monkeypatch):
    channel, _ = _gate(monkeypatch)
    channel._open_gate_now()
    channel._gate_saw(b"\r\nalice@box:~$ ")
    out, _, belt = _type_all(channel, b"very-sec\x7f\x7fecret\r")
    assert out == b"" and belt  # (held throughout: edited here)


def test_m2_belt_a_typo_corrected_after_the_keys_went_clears_the_line(monkeypatch):
    """The keys went (the line was no part of the password for a moment):
    its Enter goes as Ctrl+U - the shell clears the line, runs nothing."""
    channel, _ = _gate(monkeypatch)
    channel._open_gate_now()
    channel._gate_saw(b"\r\nalice@box:~$ ")
    # (a typo and Backspace while the line is still held: nothing went)
    out, _, belt = _type_all(channel, b"very-sx\x7fecret\r")
    assert belt and out == b""
    # (three wrong keys - no password any more, they go - then corrected)
    out, _, belt = _type_all(channel, b"very-sXYZ\x7f\x7f\x7fecret\r")
    assert belt and out == b"very-sXYZ\x7f\x7f\x7fecret\x15"
    assert b"\r" not in out
    # (a cursor key: the line is not known any more - it goes as typed)
    out, _, belt = _type_all(channel, b"very-sx\x1b[D\x7fecret\r")
    assert not belt and out.endswith(b"\r")


def test_m2_belt_lets_a_password_go_to_sudo(monkeypatch):
    channel, _ = _gate(monkeypatch)
    channel._open_gate_now()
    channel._gate_saw(b"\r\nalice@box:~$ ")
    assert _type_all(channel, b"sudo ls\r")[0] == b"sudo ls\r"
    channel._gate_saw(b"\r\n[sudo] password for alice: ")
    assert _type_all(channel, PW.encode() + b"\r") == (PW.encode() + b"\r", 0, False)


def test_m2_belt_on_in_a_full_screen_program_too(monkeypatch):
    """(confirmation review: only a password prompt switches the belt off -
    output that switches a screen on must not)"""
    channel, _ = _gate(monkeypatch)
    channel._open_gate_now()
    channel._gate_saw(b"\x1b[?1049h\x1b[H\x1b[2J")
    assert _type_all(channel, b"t")[0] == b""  # (held: it may start a tail)
    assert _type_all(channel, b"q")[0] == b"tq"  # (no part of it: both go)
    assert _type_all(channel, b"\r")[0] == b"\r"
    assert _type_all(channel, b"secret\r")[2]


def test_m2_belt_ends_after_its_minute_and_the_password_is_wiped(monkeypatch):
    from core.remote_shell import PASSWORD_BELT_S

    channel, clock = _gate(monkeypatch)
    channel._open_gate_now()
    belt = channel._belt
    assert bytes(belt) == PW.encode()
    out, _, _ = _type_all(channel, b"hunt")
    assert out == b""  # (held: it may still become a tail)
    clock[0] += PASSWORD_BELT_S
    assert channel.gate_filter(b"\r") == (b"hunt\r", 0, False)
    assert channel._belt is None and set(belt) == {0}
    assert _type_all(channel, PW.encode() + b"\r")[0] == PW.encode() + b"\r"


def test_m2_close_wipes_the_belt(monkeypatch):
    channel, _ = _gate(monkeypatch)
    belt = channel._belt
    channel.close()
    assert channel._belt is None and set(belt) == {0}


def test_m2_ctrl_c_and_ctrl_u_drop_a_held_line(monkeypatch):
    channel, _ = _gate(monkeypatch)
    channel._open_gate_now()
    channel._gate_saw(b"\r\nalice@box:~$ ")
    assert _type_all(channel, b"very\x03")[0] == b"\x03"
    assert _type_all(channel, b"very\x15ls\r")[0] == b"\x15ls\r"


# -- M2 over a socket: the reviewer's repros and typing speeds ----------------------------------

def _leaked(pw, sent):
    return [pw[i:] for i in range(len(pw) - 2) if pw[i:] in sent]


def _type(s, data, pace):
    import time
    for ch in data:
        s.write(bytes([ch]))
        time.sleep(pace)


@pytest.mark.parametrize("notice", [
    b"\r\nVerifying account with directory server:",
    b"\r\nChecking credentials (pam_sss)",
    b"\r\nAuthenticating [",
])
@pytest.mark.parametrize("pace", [0.08, 0.12, 0.2])
def test_m2_typed_across_a_notice_ending_like_a_question_then_the_prompt(notice, pace):
    import time

    from tests.test_release_0189_review4 import _run

    def body(conn):
        conn.sendall(notice)
        time.sleep(1.6)
        conn.sendall(b" ok\r\nLast login: today\r\nalice@box:~$ ")

    def typing(s, pw):
        time.sleep(0.4)
        _type(s, pw + b"\r", pace)

    pw, sent, _s, _log = _run(body, typing, settle=2.5)
    assert not _leaked(pw, sent), sent


@pytest.mark.parametrize("frame", [b"\rChecking credentials [%s]", b"\rAuthenticating (%s)"])
def test_m2_typed_across_a_bracket_spinner_then_the_prompt(frame):
    import time

    from tests.test_release_0189_review4 import _run

    def body(conn):
        conn.sendall(b"\r\n")
        for i in range(8):
            conn.sendall(frame % b"|/-\\"[i % 4:i % 4 + 1])
            time.sleep(0.2)
        conn.sendall(b"\r\nLast login: today\r\nalice@box:~$ ")

    def typing(s, pw):
        time.sleep(0.4)
        _type(s, pw + b"\r", 0.12)

    pw, sent, _s, _log = _run(body, typing, settle=2.5)
    assert not _leaked(pw, sent), sent


@pytest.mark.parametrize("gap", [0.5, 0.9, 1.2, 1.6, 3.0])
def test_l2_a_pause_mid_password_after_the_prompt(gap):
    import time

    from tests.test_release_0189_review4 import _run

    def body(conn):
        conn.sendall(b"\r\n")
        time.sleep(1.6)
        conn.sendall(b"Last login: today\r\nalice@box:~$ ")

    def typing(s, pw):
        half = len(pw) // 2
        time.sleep(1.7 - half * 0.12)
        _type(s, pw[:half], 0.12)
        time.sleep(gap - 0.12)
        _type(s, pw[half:] + b"\r", 0.12)

    pw, sent, _s, _log = _run(body, typing, settle=2.5)
    assert not _leaked(pw, sent), sent


@pytest.mark.parametrize("pace", [0.03, 0.05, 0.08, 0.12, 0.15, 0.2])
def test_m2_the_password_typed_again_at_any_speed_never_reaches_the_shell(pace):
    """Typed again from 0.3 s after the Password: prompt - across the check
    and the shell's prompt, or after it."""
    import time

    from tests.test_release_0189_review4 import _run

    def body(conn):
        conn.sendall(b"\r\n")
        time.sleep(1.0)
        conn.sendall(b"Last login: today\r\nalice@box:~$ ")

    def typing(s, pw):
        time.sleep(0.3)
        _type(s, pw + b"\r", pace)

    pw, sent, _s, _log = _run(body, typing, settle=2.0)
    assert not _leaked(pw, sent), sent


def test_m2_the_password_typed_again_well_after_the_prompt_is_dropped_by_the_belt():
    import time

    from tests.test_release_0189_review4 import _run

    def body(conn):
        conn.sendall(b"\r\nalice@box:~$ ")

    def typing(s, pw):
        time.sleep(2.0)  # (the login is over: the gate is open)
        _type(s, b"ls\r", 0.05)
        time.sleep(0.3)
        _type(s, pw + b"\r", 0.05)

    pw, sent, _s, _log = _run(body, typing, settle=1.5)
    assert b"ls\r" in sent
    assert not _leaked(pw, sent), sent


@pytest.mark.parametrize("early", [b"", b"1", b" "])
def test_m2_the_code_typed_after_its_prompt_goes_out(early):
    import time

    from tests.test_release_0189_review2 import _telnet
    from tests.test_remote_terminals import until
    from tests.test_remote_terminals_review5 import _rec

    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\n")
        time.sleep(1.5)
        conn.sendall(b"Verification code: ")
        _rec(conn, log, 8)

    s, screen, _ = _telnet(script)
    try:
        time.sleep(1.0)
        if early:
            s.write(early)  # (while the server checks: dropped)
        assert screen.wait("Verification code:", 10), screen.text
        time.sleep(0.8)
        _type(s, b"123456\r", 0.1)
        assert until(lambda: b"123456\r" in b"".join(c for _, c in log), 6), screen.text
        assert b"".join(c for _, c in log).replace(b"\x00", b"") == b"123456\r"
    finally:
        screen.stop(); s.close()


# -- M3: no unbounded wait for an SFTP channel, no job lost to the limit ---------------------------

def _waiting_session(monkeypatch, clock):
    """An SSHSession whose server refuses every new channel, its channel
    clock in *clock* (a one-item list)."""
    import threading
    from unittest import mock

    import core.ssh_client as SC

    session = SC.SSHSession.__new__(SC.SSHSession)
    session._sftp_lock = threading.Lock()
    session._channel_freed = threading.Condition(session._sftp_lock)
    session._worker_channels = set()
    session._thread_sftp = {}
    session._thread_local = threading.local()
    session._channel_cap = None
    session._refused_at = 0.0
    session._progress_at = float("-inf")
    session._transport = mock.Mock(is_active=lambda: True)
    session._profile = mock.Mock(name="profile")
    session._profile.name = "box"

    def refuse(self):
        raise SC.ChannelRefused("refused")
    monkeypatch.setattr(SC.SSHSession, "_open_sftp_client", refuse)
    monkeypatch.setattr(SC, "_clock", lambda: clock[0])
    monkeypatch.setattr(SC, "CHANNEL_POLL_S", 0.001)
    return session


def _wait_in_worker(session, clock, step, state=None):
    """_open_channel_waiting on a transfer worker thread, the clock moving
    *step* a poll: the exception it ends with. *state*: the job's own wait
    record (core.transfer_hooks.set_job_wait_state) - the same dict for a
    job given back to the queue and taken again, None for a new job."""
    import threading

    from core import transfer_hooks

    got = {}
    stop = threading.Event()

    def tick():
        while not stop.is_set():
            clock[0] += step
            stop.wait(0.002)

    def worker():
        transfer_hooks.mark_worker_thread()
        transfer_hooks.set_job_wait_state(state)
        with session._sftp_lock:
            try:
                session._open_channel_waiting(threading.get_ident())
            except BaseException as exc:  # noqa: BLE001 - looked at by the test
                got["error"] = exc

    ticker = threading.Thread(target=tick, daemon=True)
    ticker.start()
    thread = threading.Thread(target=worker)
    thread.start()
    thread.join(20)
    stop.set()
    assert not thread.is_alive(), "the wait never ended"
    return got.get("error")


def test_m3_a_wait_with_no_channel_coming_free_requeues_after_its_time(monkeypatch):
    import core.ssh_client as SC

    clock = [1000.0]
    session = _waiting_session(monkeypatch, clock)
    error = _wait_in_worker(session, clock, 1.0)
    assert type(error) is SC.ChannelWaitRequeue, error
    assert clock[0] - 1000.0 >= SC.CHANNEL_WAIT_S


def test_m3_a_wait_fails_only_after_no_byte_moved_for_its_minutes(monkeypatch):
    import core.ssh_client as SC

    clock = [1000.0]
    session = _waiting_session(monkeypatch, clock)
    job = {}  # (one job, given back to the queue and taken again)
    outcomes = []
    for _ in range(int(SC.CHANNEL_STALL_FAIL_S // SC.CHANNEL_WAIT_S) + 2):
        outcomes.append(type(_wait_in_worker(session, clock, 5.0, job)))
        if outcomes[-1] is not SC.ChannelWaitRequeue:
            break
    assert outcomes[-1] is SC.ChannelRefused, outcomes
    assert SC.ChannelWaitRequeue in outcomes
    assert clock[0] - 1000.0 >= SC.CHANNEL_STALL_FAIL_S
    # A byte moved meanwhile: no stall - the next wait requeues again.
    session.note_progress()
    assert type(_wait_in_worker(session, clock, 5.0, job)) is SC.ChannelWaitRequeue
    # A new job on the stalled server waits its own time (confirmation L1).
    assert type(_wait_in_worker(session, clock, 5.0)) is SC.ChannelWaitRequeue


def test_m3_holders_that_wait_themselves_are_a_cycle(monkeypatch):
    """Another worker holds a channel here but waits for one elsewhere: no
    channel comes free - the job goes back after CHANNEL_CYCLE_S, not after
    CHANNEL_WAIT_S (and never waits for good)."""
    from unittest import mock

    import core.ssh_client as SC

    clock = [1000.0]
    session = _waiting_session(monkeypatch, clock)
    other = 1234567
    held = mock.Mock()
    session._thread_sftp[other] = held
    session._worker_channels.add(other)
    monkeypatch.setattr(SC.SSHSession, "_channel_open", staticmethod(lambda c: c is held))
    SC._WAITING.add(other)
    try:
        error = _wait_in_worker(session, clock, 0.25)
    finally:
        SC._WAITING.discard(other)
    assert type(error) is SC.ChannelWaitRequeue, error
    assert SC.CHANNEL_CYCLE_S <= clock[0] - 1000.0 < SC.CHANNEL_WAIT_S


def test_m3_a_holder_that_moves_bytes_is_waited_for_then_requeued(monkeypatch):
    """(a long file on the other worker: its channel comes free at its end -
    the wait gives the job back after CHANNEL_WAIT_S, it is not failed)"""
    from unittest import mock

    import core.ssh_client as SC

    clock = [1000.0]
    session = _waiting_session(monkeypatch, clock)
    other = 7654321
    held = mock.Mock()
    session._thread_sftp[other] = held
    session._worker_channels.add(other)
    monkeypatch.setattr(SC.SSHSession, "_channel_open", staticmethod(lambda c: c is held))
    error = _wait_in_worker(session, clock, 1.0)
    assert type(error) is SC.ChannelWaitRequeue, error
    assert clock[0] - 1000.0 >= SC.CHANNEL_WAIT_S


def _capped_server(cap):
    import paramiko

    from tests import sftp_testkit as K
    from tests.test_sftp_channel_limit import _open_channels

    class Capped(K._Auth):
        t = None

        def check_channel_request(self, kind, chanid):
            if self.t is not None and _open_channels(self.t) >= cap:
                return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
            return super().check_channel_request(kind, chanid)

    class CappedServer(K.SftpServer):
        def _serve(self):
            while True:
                try:
                    conn, _ = self._sock.accept()
                except OSError:
                    return
                t = paramiko.Transport(conn)
                t.add_server_key(K._host_key())
                t.set_subsystem_handler("sftp", K._BytesPathSftpServer, K._Sftp, root=self.root,
                                        stats=self.stats, resolve_links=False)
                auth = Capped(self)
                auth.t = t
                t.start_server(server=auth)
                self._transports.append(t)

    server = CappedServer("/")
    server.stats = _SlowStats()  # (each read a little slow: the copies overlap)
    return server


class _SlowStats(dict):
    def get(self, key, default=None):
        if key == "fail_reads_at":
            import time
            time.sleep(0.05)
        return super().get(key, default)


@pytest.fixture
def two_capped(tmp_path, monkeypatch):
    from unittest import mock

    from core.profiles import ConnectionProfile
    from core.ssh_client import SSHSession

    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "ops.jsonl"))
    out = []
    with mock.patch("pathlib.Path.home", return_value=home):
        for name in ("a", "b"):
            server = _capped_server(2)
            s = SSHSession(ConnectionProfile(name=name, protocol="sftp", host="127.0.0.1",
                                             port=server.port, username=name))
            s.connect(password="x", on_unknown_host=lambda _e: True)
            s.list_dir(str(tmp_path))  # (the browsing channel: 1 of 2)
            out.append((s, server))
    yield out
    for s, server in out:
        s.disconnect()
        server.close()


def _both_ways(two, tmp_path, monkeypatch, speed=40.0, files=4, size=2 * 1024 * 1024):
    import time

    import core.ssh_client as SC
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection

    real = time.monotonic
    t0 = real()
    monkeypatch.setattr(SC, "_clock", lambda: t0 + (real() - t0) * speed)
    opened = SC.SSHSession._open_sftp_client

    def slow_open(self):  # (a WAN link: opening a channel takes round trips)
        client = opened(self)
        time.sleep(0.3)
        return client
    monkeypatch.setattr(SC.SSHSession, "_open_sftp_client", slow_open)
    (a, _sa), (b, _sb) = two
    for side in ("ina", "inb", "outa", "outb"):
        (tmp_path / side).mkdir()
    for i in range(files):
        (tmp_path / "ina" / f"a{i}.bin").write_bytes(os.urandom(size))
        (tmp_path / "inb" / f"b{i}.bin").write_bytes(os.urandom(size))
    mgr = TransferManager(max_parallel=4)
    done: dict = {}
    for i in range(files):
        mgr.transfer_files_in_background(
            a, b, [str(tmp_path / "ina" / f"a{i}.bin")], str(tmp_path / "outb"),
            TransferDirection.RELAY, on_done=lambda jobs: done.setdefault("ab", []).extend(jobs))
        mgr.transfer_files_in_background(
            b, a, [str(tmp_path / "inb" / f"b{i}.bin")], str(tmp_path / "outa"),
            TransferDirection.RELAY, on_done=lambda jobs: done.setdefault("ba", []).extend(jobs))
    return mgr, done


def test_m3_copies_both_ways_between_two_capped_servers_all_arrive(two_capped, tmp_path,
                                                                   monkeypatch):
    import time

    from core.transfer_worker import TransferStatus
    from tests.test_sftp_channel_limit import APP

    mgr, done = _both_ways(two_capped, tmp_path, monkeypatch)
    try:
        end = time.monotonic() + 120
        while time.monotonic() < end:
            APP.processEvents()
            if len(done.get("ab", [])) == 4 and len(done.get("ba", [])) == 4 \
                    and mgr.unfinished() == 0:
                break
            time.sleep(0.02)
        jobs = done.get("ab", []) + done.get("ba", [])
        states = sorted((Path(j.source_path).name, j.status.name, j.error_message or "")
                        for j in jobs)
        assert mgr.unfinished() == 0, states
        assert len(jobs) == 8 and all(s[1] == TransferStatus.DONE.name for s in states), states
        for i in range(4):
            assert (tmp_path / "outb" / f"a{i}.bin").read_bytes() == \
                (tmp_path / "ina" / f"a{i}.bin").read_bytes()
            assert (tmp_path / "outa" / f"b{i}.bin").read_bytes() == \
                (tmp_path / "inb" / f"b{i}.bin").read_bytes()
    finally:
        mgr.cancel_all()
        mgr.shutdown()


def test_m3_cancel_ends_copies_both_ways_at_once(two_capped, tmp_path, monkeypatch):
    import time

    from core.transfer_worker import TransferStatus
    from tests.test_sftp_channel_limit import APP

    mgr, done = _both_ways(two_capped, tmp_path, monkeypatch, speed=1.0, files=3,
                           size=8 * 1024 * 1024)
    try:
        end = time.monotonic() + 1.5
        while time.monotonic() < end:
            APP.processEvents()
            time.sleep(0.02)
        started = time.monotonic()
        mgr.cancel_all()
        while mgr.unfinished() and time.monotonic() - started < 10:
            APP.processEvents()
            time.sleep(0.02)
        assert mgr.unfinished() == 0
        assert time.monotonic() - started < 3.0
        jobs = done.get("ab", []) + done.get("ba", [])
        assert all(j.status in (TransferStatus.CANCELLED, TransferStatus.DONE) for j in jobs), \
            [(j.filename, j.status) for j in jobs]
    finally:
        mgr.shutdown()


# -- L3 / L4 / L5: the watchdog's dump read back, crash files shared by processes -----------------

def _dog(tmp_path, file_name="crash.log"):
    import faulthandler
    import threading
    from unittest import mock

    from core.crash_log import open_crash_log
    from core.gui_watchdog import GuiStallWatchdog

    _p, handle = open_crash_log(tmp_path / "logs", "axross", "0.15.189", file_name=file_name)
    clock = [1000.0]
    dog = GuiStallWatchdog(handle, 10.0, clock=lambda: clock[0], wall=lambda: clock[0])
    dog._timer = mock.Mock()  # (the heartbeat: beat() is called by the test)
    dog._gui_ident = threading.get_ident()
    dog._last = (clock[0], clock[0])
    dog._arm()
    faulthandler.cancel_dump_traceback_later()  # (the timer's dump is written by the test)
    return dog, handle, clock


def _timer_dump(handle):
    import faulthandler
    handle.write("Timeout (0:00:10)!\n")
    handle.flush()
    faulthandler.dump_traceback(file=handle, all_threads=True)


def test_l3_a_kill_usr1_dump_before_the_timers_still_counts_the_stall(tmp_path):
    import faulthandler

    dog, handle, clock = _dog(tmp_path)
    try:
        faulthandler.dump_traceback(file=handle, all_threads=True)  # (kill -USR1 at 5 s)
        _timer_dump(handle)  # (the timer at 10 s)
        clock[0] += 12.0
        dog.beat()
        assert dog.stalls == [(12.0, False)] and dog.dumps == 1
        assert "GUI stalled" in (tmp_path / "logs" / "crash.log").read_text()
    finally:
        dog.stop()
        handle.close()


def test_l3_a_kill_usr1_dump_alone_is_no_stall(tmp_path):
    import faulthandler

    dog, handle, clock = _dog(tmp_path)
    try:
        faulthandler.dump_traceback(file=handle, all_threads=True)
        clock[0] += 1.0
        dog.beat()
        assert dog.dumps == 0 and dog.stalls == []
    finally:
        dog.stop()
        handle.close()


def test_l4_another_processes_timer_dump_is_not_this_ones(tmp_path):
    """Two axross windows, one crash.log: the other process's real stall is
    neither counted here nor called this one's sleep."""
    import subprocess
    import sys as _sys

    dog, handle, clock = _dog(tmp_path)
    try:
        path = tmp_path / "logs" / "crash.log"
        code = ("import faulthandler, sys\n"
                "f = open(sys.argv[1], 'a')\n"
                "f.write('Timeout (0:00:10)!\\n'); f.flush()\n"
                "faulthandler.dump_traceback(file=f, all_threads=True)\n")
        subprocess.run([_sys.executable, "-I", "-c", code, str(path)], check=True, timeout=60)
        clock[0] += 1.0
        dog.beat()
        text = path.read_text()
        assert dog.stalls == [] and dog.dumps == 0
        assert "machine sleeping" not in text and "GUI stalled" not in text
        # (and this process's own dump after it still counts)
        _timer_dump(handle)
        clock[0] += 11.0
        dog.beat()
        assert dog.dumps == 1
    finally:
        dog.stop()
        handle.close()


def test_l5_a_start_never_moves_the_file_under_a_running_writer(tmp_path):
    from core.crash_log import MAX_BYTES, open_crash_log

    logs = tmp_path / "logs"
    _p, first = open_crash_log(logs, "axross-headless-mcp", "0.15.189",
                               file_name="crash-mcp.log")
    first.write("x" * (MAX_BYTES + 10) + "\n")
    first.flush()
    _p, second = open_crash_log(logs, "axross-headless-mcp", "0.15.189",
                                file_name="crash-mcp.log")
    assert not (logs / "crash-mcp.log.1").exists()  # (the first one still writes)
    first.write("FIRST SERVER'S DUMP\n")
    first.flush()
    second.write("SECOND SERVER'S DUMP\n")
    second.flush()
    text = (logs / "crash-mcp.log").read_text()
    assert "FIRST SERVER'S DUMP" in text and "SECOND SERVER'S DUMP" in text
    first.close()
    second.close()
    # Nobody writes it any more: the next start moves it aside.
    _p, third = open_crash_log(logs, "axross-headless-mcp", "0.15.189",
                               file_name="crash-mcp.log")
    third.write("THIRD\n")
    third.flush()
    assert (logs / "crash-mcp.log.1").exists()
    assert (logs / "crash-mcp.log").stat().st_size < MAX_BYTES
    assert "THIRD" in (logs / "crash-mcp.log").read_text()
    third.close()


def test_l5_a_start_that_finds_the_file_moved_meanwhile_writes_the_new_one(tmp_path):
    import os as _os

    from core import crash_log as CL

    logs = tmp_path / "logs"
    logs.mkdir()
    path = logs / "crash.log"
    path.write_text("old\n")
    real = CL._flock
    moved = []

    def flock(fd, how):  # (another start moves the file between our open and lock)
        if how == "sh" and not moved:
            moved.append(1)
            _os.replace(path, logs / "crash.log.1")
        return real(fd, how)
    CL._flock = flock
    try:
        _p, handle = CL.open_crash_log(logs, "axross", "0.15.189")
    finally:
        CL._flock = real
    handle.write("MINE\n")
    handle.flush()
    assert "MINE" in path.read_text() and "MINE" not in (logs / "crash.log.1").read_text()
    handle.close()
