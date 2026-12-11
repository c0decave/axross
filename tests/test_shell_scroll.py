"""Scrolling in a shell: the wheel, Shift+PageUp/Down/Home/End, output while
scrolled back, the alternate screen, mouse reporting, resize, clear, the
scrollback limit and speed.

Reported (German, 2026-12-09): "kann es sein, dass in den shell scroll up
und down nicht sauber funktioniert?" - scrolling up and down in the shells
does not work cleanly. What was wrong (TerminalEmulator, core.vt_screen):

* every drawing of new output put the view back on the cursor
  (ensureCursorVisible): a shell that prints (a build, ``tail -f``) could
  not be read scrolled back - it jumped to the bottom with each line;
* Shift+PageUp / PageDown / Home / End went to the shell as keys, the
  scrollback did not move;
* on the alternate screen (less, man, vim, htop) the wheel scrolled a
  scrollback that is not there: nothing happened - xterm's alternateScroll
  sends the arrow keys;
* a program that asks for the mouse (?1000 / ?1002 / ?1003, SGR ?1006) got
  no wheel: it went to the view.

Now: the view stays where the user scrolled it while output comes (on the
same lines, also when the scrollback is full and its oldest lines go), a
key typed for the shell brings it to the bottom; Shift+PageUp / PageDown /
Home / End scroll the scrollback; on the alternate screen the wheel sends
Up / Down (in application cursor mode ESC O A / B), three per notch; with
mouse reporting it sends wheel events (SGR or the X10 form) - Shift+wheel
still scrolls the view. Remote shells (Telnet, rlogin, ADB, WinRM) use the
same widget.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QPoint, QPointF, Qt  # noqa: E402
from PyQt6.QtGui import QWheelEvent  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

APP = QApplication.instance() or QApplication([])
NOTCH = 120


@pytest.fixture
def term():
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


def feed(widget, data: bytes) -> None:
    widget.feed_bytes(data)
    widget.flush_render()
    APP.processEvents()


def lines(widget, count: int, start: int = 0) -> None:
    feed(widget, b"".join(b"line %05d\r\n" % n for n in range(start, start + count)))


def wheel(widget, notches: float = 1.0, *, pixels: int = 0, mods=Qt.KeyboardModifier.NoModifier,
          pos: QPoint | None = None) -> None:
    """A real wheel event on the viewport: + up, - down."""
    view = widget.viewport()
    where = QPointF(pos if pos is not None else QPoint(view.width() // 2, view.height() // 2))
    event = QWheelEvent(where, QPointF(view.mapToGlobal(where.toPoint())),
                        QPoint(0, pixels), QPoint(0, int(notches * NOTCH)),
                        Qt.MouseButton.NoButton, mods, Qt.ScrollPhase.NoScrollPhase, False)
    APP.sendEvent(view, event)
    APP.processEvents()


def top_line(widget) -> str:
    return widget.firstVisibleBlock().text()


def bar(widget):
    return widget.verticalScrollBar()


def at_bottom(widget) -> bool:
    return bar(widget).value() == bar(widget).maximum()


# -- the normal screen: the wheel --------------------------------------------------------------


def test_happy_the_wheel_scrolls_three_lines_a_notch(term):
    lines(term, 200)
    assert at_bottom(term)
    before = bar(term).value()
    wheel(term, +1)
    assert bar(term).value() == before - APP.wheelScrollLines()
    wheel(term, -1)
    assert bar(term).value() == before


def test_happy_a_touchpad_scrolls_in_small_steps_that_add_up(term):
    lines(term, 200)
    before = bar(term).value()
    for _ in range(8):  # eight eighths of a notch, as a touchpad sends them
        wheel(term, 1 / 8, pixels=4)
    assert bar(term).value() == before - APP.wheelScrollLines()


def test_happy_the_scrollbar_follows_the_view(term):
    lines(term, 200)
    wheel(term, +3)
    assert bar(term).value() == term.firstVisibleBlock().blockNumber()


# -- Shift+PageUp / PageDown / Home / End -------------------------------------------------------


def test_sad_shift_page_up_and_down_scroll_the_scrollback_not_the_shell(term):
    lines(term, 200)
    end = bar(term).value()
    rows = term.screen.rows
    QTest.keyClick(term, Qt.Key.Key_PageUp, Qt.KeyboardModifier.ShiftModifier)
    assert bar(term).value() == end - (rows - 1)
    QTest.keyClick(term, Qt.Key.Key_PageDown, Qt.KeyboardModifier.ShiftModifier)
    assert bar(term).value() == end
    QTest.keyClick(term, Qt.Key.Key_Home, Qt.KeyboardModifier.ShiftModifier)
    assert bar(term).value() == 0
    QTest.keyClick(term, Qt.Key.Key_End, Qt.KeyboardModifier.ShiftModifier)
    assert at_bottom(term)
    assert term.sent == []  # nothing of it went to the shell


def test_happy_page_up_alone_still_goes_to_the_shell(term):
    lines(term, 50)
    QTest.keyClick(term, Qt.Key.Key_PageUp)
    assert term.sent == [b"\x1b[5~"]


# -- output while scrolled back; typing ---------------------------------------------------------


def test_sad_output_while_scrolled_back_leaves_the_view_where_it_is(term):
    lines(term, 200)
    wheel(term, +10)
    shown = top_line(term)
    assert not at_bottom(term)
    for n in range(5):
        lines(term, 3, start=1000 + 3 * n)  # a shell printing on
    assert top_line(term) == shown


def test_happy_output_at_the_bottom_follows_it(term):
    lines(term, 200)
    lines(term, 30, start=500)
    assert at_bottom(term)
    assert term.screen.cursor[0] == term.screen.rows - 1 or "line 00529" in term.toPlainText()


def test_happy_a_key_typed_brings_the_view_back_to_the_bottom(term):
    lines(term, 200)
    wheel(term, +10)
    assert not at_bottom(term)
    QTest.keyClick(term, Qt.Key.Key_A)
    assert term.sent == [b"a"]
    assert at_bottom(term)


def test_edge_scrolled_back_while_the_scrollback_is_full_keeps_the_same_lines(term):
    from core.vt_screen import DEFAULT_SCROLLBACK

    lines(term, DEFAULT_SCROLLBACK + 100)
    wheel(term, +40)
    shown = top_line(term)
    lines(term, 20, start=900000)  # the oldest lines go
    assert top_line(term) == shown


# -- resize, clear -------------------------------------------------------------------------------


def test_edge_a_resize_while_scrolled_back_keeps_the_lines_in_view(term):
    lines(term, 300)
    wheel(term, +20)
    shown = top_line(term)
    term.resize(700, 420)
    APP.processEvents()
    term.flush_render()
    assert top_line(term) == shown


def test_edge_clear_with_the_scrollback_shows_the_screen_not_a_blank(term):
    lines(term, 300)
    wheel(term, +20)
    feed(term, b"\x1b[H\x1b[2J\x1b[3Jprompt$ ")  # clear(1)
    assert "prompt$" in term.toPlainText()
    view_text = "\n".join(term.document().findBlockByNumber(i).text()
                          for i in range(term.firstVisibleBlock().blockNumber(),
                                         term.document().blockCount()))
    assert "prompt$" in view_text


# -- the alternate screen ------------------------------------------------------------------------


def test_sad_the_wheel_never_sends_up_and_down_for_alternate_scroll(term):
    """(0.15.189's confirmation review: ?1007's Up / Down are gone - output
    split across reads recalled a command at a prompt behind ssh or su)"""
    term.program_in_front = lambda: True  # (a local program in front)
    lines(term, 100)
    feed(term, b"\x1b[?1049h")
    feed(term, b"\x1b[?1007h")  # (asked for in a later write)
    wheel(term, +1)
    wheel(term, -2)
    assert term.sent == []


def test_edge_in_application_cursor_mode_the_wheel_sends_no_ss3_arrows(term):
    term.program_in_front = lambda: True  # (a local program in front)
    feed(term, b"\x1b[?1049h\x1b[?1h")
    feed(term, b"\x1b[?1007h")
    wheel(term, +1)
    assert term.sent == []


def test_edge_back_from_the_alternate_screen_the_wheel_scrolls_again(term):
    lines(term, 200)
    feed(term, b"\x1b[?1049h")
    feed(term, b"\x1b[?1049l")
    term.sent.clear()
    before = bar(term).value()
    wheel(term, +1)
    assert term.sent == []
    assert bar(term).value() == before - APP.wheelScrollLines()


# -- mouse reporting -----------------------------------------------------------------------------


def test_sad_an_app_with_sgr_mouse_reporting_gets_wheel_events(term):
    feed(term, b"\x1b[?1049h")
    feed(term, b"\x1b[?1000h\x1b[?1006h")  # (a later write: the program's own)
    wheel(term, +1, pos=QPoint(2, 2))
    assert term.sent == [b"\x1b[<64;1;1M"]
    term.sent.clear()
    wheel(term, -1, pos=QPoint(2, 2))
    assert term.sent == [b"\x1b[<65;1;1M"]


def test_edge_without_sgr_the_wheel_is_sent_in_the_x10_form(term):
    feed(term, b"\x1b[?1049h")
    feed(term, b"\x1b[?1002h")
    wheel(term, +1, pos=QPoint(2, 2))
    assert term.sent == [b"\x1b[M" + bytes([32 + 64, 33, 33])]


def test_happy_shift_wheel_still_scrolls_the_view_with_reporting_on(term):
    lines(term, 200)
    feed(term, b"\x1b[?1000h\x1b[?1006h")
    before = bar(term).value()
    wheel(term, +1, mods=Qt.KeyboardModifier.ShiftModifier)
    assert term.sent == []
    assert bar(term).value() < before


def test_edge_reporting_off_again_the_wheel_scrolls(term):
    lines(term, 200)
    feed(term, b"\x1b[?1000h\x1b[?1006h\x1b[?1000l")
    before = bar(term).value()
    wheel(term, +1)
    assert term.sent == []
    assert bar(term).value() == before - APP.wheelScrollLines()


def test_edge_a_reset_turns_reporting_off(term):
    feed(term, b"\x1b[?1000h\x1bc")
    assert not term.screen.mouse_tracking


# -- speed ---------------------------------------------------------------------------------------


def test_edge_wheel_scrolling_a_full_scrollback_stays_fast(term):
    """10,000 lines of coloured scrollback; 200 notches up and down: GUI
    thread CPU time per notch (thread_time: the host's load does not count)."""
    feed(term, b"".join(b"\x1b[3%dmline %05d\x1b[0m\r\n" % (n % 7 + 1, n) for n in range(10000)))
    start = time.thread_time()
    for _ in range(100):
        wheel(term, +1)
    for _ in range(100):
        wheel(term, -1)
    per_notch = (time.thread_time() - start) / 200
    assert per_notch < 0.02, f"{per_notch * 1000:.1f} ms per notch"
