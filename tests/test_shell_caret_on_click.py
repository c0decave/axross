"""A click into a shell draws the caret on the shell's cursor.

Reported: "when you click into the shell in axross the cursor is somewhere
else, not where it belongs; once you type it is in the right place". The
terminal is a QPlainTextEdit: a click moved Qt's text cursor - the caret it
draws - to the point clicked, and only the next output after a key put it
back on the shell's cursor (TerminalEmulator._render). Now a click without
a drag, and the focus coming in, put it on the cursor at once; a drag still
selects.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QEvent, QPoint, Qt  # noqa: E402
from PyQt6.QtGui import QFocusEvent  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

APP = QApplication.instance() or QApplication([])


@pytest.fixture
def term():
    from ui.terminal_widget import TerminalEmulator

    widget = TerminalEmulator()
    widget.resize(640, 360)
    widget.show()
    APP.processEvents()
    widget.feed_bytes(b"first line\r\nsecond line\r\nuser@host:~$ ")
    widget.flush_render()
    APP.processEvents()
    yield widget
    widget.close()
    widget.deleteLater()


def shell_cursor_cell(widget) -> tuple[int, int]:
    """(row, column) of the caret in screen cells: the block's place among
    the screen's rows and the characters left of it."""
    doc = widget.document()
    caret = widget.textCursor()
    rows = widget.screen.rows
    row = caret.block().blockNumber() - (doc.blockCount() - rows)
    return row, caret.positionInBlock()


def test_happy_the_caret_starts_on_the_cursor(term):
    assert shell_cursor_cell(term) == term.screen.cursor


def test_sad_a_click_elsewhere_leaves_the_caret_on_the_cursor(term):
    assert term.screen.cursor == (2, 13)
    QTest.mouseClick(term.viewport(), Qt.MouseButton.LeftButton,
                     Qt.KeyboardModifier.NoModifier, QPoint(6, 6))  # on "first"
    APP.processEvents()
    assert shell_cursor_cell(term) == term.screen.cursor
    # and drawn there: the caret's rectangle is on the cursor's row
    assert term.cursorRect().top() > term.fontMetrics().lineSpacing()


def test_sad_the_focus_coming_in_puts_the_caret_on_the_cursor(term):
    from PyQt6.QtGui import QTextCursor

    moved = QTextCursor(term.document())
    moved.setPosition(0)
    term.setTextCursor(moved)  # (where a click left it, before the fix)
    APP.sendEvent(term, QFocusEvent(QEvent.Type.FocusIn, Qt.FocusReason.MouseFocusReason))
    APP.processEvents()
    assert shell_cursor_cell(term) == term.screen.cursor


def test_edge_a_drag_still_selects(term):
    view = term.viewport()
    QTest.mousePress(view, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                     QPoint(4, 6))
    QTest.mouseMove(view, QPoint(60, 6))
    QTest.mouseRelease(view, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                       QPoint(60, 6))
    APP.processEvents()
    assert term.textCursor().hasSelection()
    assert term.textCursor().selectedText().startswith("first")
