"""core.vt_screen.VTTokenizer - what the password redactor
(core.remote_shell.Redactor) reads the output with - is in the same parser
state as VTScreen after every character, and calls drawn exactly what the
screen draws a cell for (review 4, N6: the redactor and the emulator must
agree on what is drawn, else a password split by something invisible to
one of them is shown)."""
import random

from core.vt_screen import BACKSPACE, DRAWN, INVISIBLE, MOVES, VTScreen, VTTokenizer

# Pieces that matter to a parser: every C0 control, ESC with its finals and
# intermediates, CSI/OSC/DCS/APC/PM/SOS with their terminators, CAN/SUB,
# C1 (8-bit CSI is printed nothing), combining and wide characters, DEL.
_PIECES = [chr(c) for c in range(0x20)] + [
    "a", "Z", "~", " ", "\x7f", "\x9b", "\x9d", "́", "中", "\U0001f600", "é",
    "\x1b", "\x1b[", "\x1b]", "\x1bP", "\x1b_", "\x1b^", "\x1bX", "\x1b(", "\x1b#",
    "\x1b ", "\x1b\\", "\x1b7", "\x1b8", "\x1bD", "\x1bE", "\x1bM", "\x1bc", "\x1b=",
    "[", "]", ";", "1", "?", "m", "H", "K", "\x07", "\x18", "\x1a", "B", "0",
]


def _stream(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(_PIECES) for _ in range(n))


def test_the_tokenizer_is_in_the_screens_state_after_every_character():
    rng = random.Random(4711)
    for _ in range(400):
        text = _stream(rng, rng.randint(1, 60))
        screen, tok = VTScreen(40, 6), VTTokenizer()
        for i, ch in enumerate(text):
            screen.feed(ch)
            tok.kind(ch)
            assert tok.state == screen._state, (text[:i + 1], tok.state, screen._state)


def test_drawn_is_exactly_what_puts_a_character_on_the_screen():
    # In the ground state a character the tokenizer calls drawn takes a
    # cell (the screen changes or the cursor moves on); a control it calls
    # invisible changes neither.
    rng = random.Random(815)
    checked = 0
    for _ in range(300):
        screen, tok = VTScreen(40, 6), VTTokenizer()
        for ch in "".join(rng.choice(_PIECES) for _ in range(30)):
            was_ground = tok.ground
            before, cursor = screen.screen_lines(), screen.cursor
            kind = tok.kind(ch)
            screen.feed(ch)
            if not (was_ground and tok.ground):
                continue
            checked += 1
            if kind == DRAWN:
                assert screen.screen_lines() != before or screen.cursor != cursor, repr(ch)
            elif kind == INVISIBLE and (ord(ch) < 0x20 or 0x80 <= ord(ch) < 0xA0):
                assert (screen.screen_lines(), screen.cursor) == (before, cursor), repr(ch)
    assert checked > 1000


def test_the_kinds_of_the_characters_a_password_meets():
    tok = VTTokenizer()
    assert [tok.kind(c) for c in "a\b\r\n\t"] == [DRAWN, BACKSPACE, MOVES, MOVES, MOVES]
    assert tok.kind("́") == INVISIBLE  # (a combining accent: no cell of its own)
    assert tok.kind("\x9b") == INVISIBLE  # (8-bit CSI: shown as nothing)
    for c in "\x1b[1;31m":
        assert tok.kind(c) == INVISIBLE
    assert tok.ground
    for c in "\x1b]0;a title\x07":
        assert tok.kind(c) == INVISIBLE
    assert tok.ground
    tok.kind("\x1b")
    assert tok.kind("8") == MOVES  # (restore cursor: the next character lands elsewhere)
