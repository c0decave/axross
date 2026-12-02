"""Release review 0.15.186, round 7: the mediums, without a display server (the real-input
versions are tests/test_review7_real_input.py).

* N7-M1: Close Anyway on a hung save gives up that tab only - the other tab's changes are asked
  about (Cancel keeps the window and them), and the box says so.
* N7-M2: an edit during a save, then undo past the save point: the tab stays modified, and the
  close asks.
* N7-M3: keys typed while a big text is read for a save are typed after it, not dropped; a Find
  Next pressed while a search runs follows it.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtGui import QTextCursor  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from core.local_fs import LocalFS  # noqa: E402
from tests.test_review7_lows import FirstWriteHeld, pump  # noqa: E402

APP = QApplication.instance() or QApplication([])


@pytest.fixture
def window():
    from ui.editor_window import EditorWindow

    win = EditorWindow()
    win.show()
    yield win
    for tab in win._tabs():
        tab.editor.document().setModified(False)
        tab.written = None
    win._busy.clear()
    win._close_after_saves = False
    win.close()
    win.deleteLater()
    pump(0.05)


def _open(window, backend, path: Path):
    tab = window.open_file(backend, str(path))
    assert pump(5, lambda: not tab.loading and not tab.editor.busy)
    tab.editor.moveCursor(QTextCursor.MoveOperation.End)
    return tab


# -- N7-M1 ---------------------------------------------------------------------------------------


def test_sad_close_anyway_asks_about_the_other_tabs_changes(window, tmp_path):
    from ui import background_task as BT

    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text("ay\n")
    b.write_text("bee\n")
    held = FirstWriteHeld()
    tab_a = _open(window, held, a)
    tab_b = _open(window, LocalFS(), b)
    tab_a.editor.textCursor().insertText("x")
    assert window.save_tab(tab_a) is None  # (its write hangs)
    pump(0.2)
    tab_b.editor.textCursor().insertText("bbb")
    assert tab_b.is_modified()
    assert window.close() is False  # first: it waits for the save
    said: list[tuple[str, str]] = []
    asked: list[str] = []

    def anyway(_parent, what, more=""):
        said.append((what, more))
        return True

    try:
        with mock.patch.object(BT, "close_while_saving", side_effect=anyway), \
                mock.patch("ui.editor_window.QMessageBox.question", side_effect=lambda *a, **k: (
                    asked.append(a[2]), QMessageBox.StandardButton.Cancel)[1]):
            assert window.close() is False  # Close Anyway - then b.txt is asked about: Cancel
        assert said and said[0][0] == "a.txt" and "b.txt" in said[0][1]
        assert len(asked) == 1 and "b.txt" in asked[0]
        assert window.isVisible() and tab_b.is_modified()
        assert tab_b.editor.toPlainText().endswith("bbb")
        assert window.tabs.indexOf(tab_a) < 0  # (the hung one was given up, as the box said)
        with mock.patch("ui.editor_window.QMessageBox.question",
                        return_value=QMessageBox.StandardButton.Discard):
            assert window.close() is True
        assert b.read_text() == "bee\n" and a.read_text() == "ay\n"
    finally:
        held.gate.set()


# -- N7-M2 ---------------------------------------------------------------------------------------


def test_sad_an_undo_past_a_save_that_took_an_edit_meanwhile_leaves_the_tab_modified(window,
                                                                                     tmp_path):
    path = tmp_path / "a.txt"
    path.write_text("hello\n")
    held = FirstWriteHeld()
    tab = _open(window, held, path)
    tab.editor.moveCursor(QTextCursor.MoveOperation.Start)
    tab.editor.moveCursor(QTextCursor.MoveOperation.EndOfLine)
    QTest.keyClick(tab.editor, Qt.Key.Key_X)
    done: list[bool] = []
    window.save_tab(tab, done=done.append)
    pump(0.2)
    QTest.keyClick(tab.editor, Qt.Key.Key_Y)  # typed during the save
    held.gate.set()
    assert pump(5, lambda: bool(done)) and done == [True]
    assert path.read_text() == "hellox\n" and tab.is_modified()
    tab.editor.undo()
    tab.editor.undo()
    pump(0.1)
    assert tab.editor.toPlainText() == "hello\n"
    assert tab.is_modified()  # (the file holds "hellox": the text is not what was written)
    asked: list[str] = []
    with mock.patch("ui.editor_window.QMessageBox.question", side_effect=lambda *a, **k: (
            asked.append(a[2]), QMessageBox.StandardButton.Cancel)[1]):
        assert window.close() is False
    assert len(asked) == 1 and "a.txt" in asked[0]
    # Saved again: the file holds the text, and the tab is clean.
    assert window.save_tab(tab) is None
    assert pump(5, lambda: not window._busy)
    assert path.read_text() == "hello\n" and not tab.is_modified()


# -- N7-M3 ---------------------------------------------------------------------------------------


def test_sad_keys_typed_while_a_big_text_is_read_for_its_save_follow_it(window, tmp_path,
                                                                       monkeypatch):
    from ui import editor_text

    path = tmp_path / "big.txt"
    line = "the quick brown fox jumps over the lazy dog 0123456789\n"
    text = line * int(3.2e6 / len(line))
    path.write_text(text)
    tab = _open(window, LocalFS(), path)
    assert tab.editor.big
    # (a slice a turn: the read lasts past the keys)
    monkeypatch.setattr(editor_text, "READ_CHARS", 5_000)
    monkeypatch.setattr(editor_text, "TURN_SECONDS", 0.0)
    QTest.keyClick(tab.editor, Qt.Key.Key_X)
    done: list[bool] = []
    window.save_tab(tab, done=done.append)
    assert getattr(tab.editor, "holding_keys", False)  # (the text is being read: keys kept)
    for key in (Qt.Key.Key_A, Qt.Key.Key_B, Qt.Key.Key_C):
        QTest.keyClick(tab.editor, key)
    assert not tab.editor.toPlainText().endswith("xabc")  # (not yet: kept)
    assert pump(20, lambda: bool(done)) and done == [True]
    assert tab.editor.toPlainText().endswith("xabc")  # every key, in order, after the read
    assert path.read_text().endswith(line + "x")  # the file: the text of the Ctrl+S
    assert tab.is_modified()


def test_sad_find_next_pressed_while_a_search_runs_follows_it(window, tmp_path, monkeypatch):
    from ui import editor_window as EW

    path = tmp_path / "f.txt"
    path.write_text("needle 1\n" + "hay\n" * 20 + "needle 2\n" + "hay\n" * 20 + "needle 3\n")
    tab = _open(window, LocalFS(), path)
    tab.editor.moveCursor(QTextCursor.MoveOperation.Start)
    monkeypatch.setattr(EW, "INLINE_SEARCH_CHARS", 0)  # (every search in the background)
    window.show_find()
    bar = window.find_bar
    bar.find_edit.setText("needle")
    starts: list[int] = []
    for _ in range(3):
        bar.find_next()  # pressed three times while the first still runs
    end = time.monotonic() + 10
    while (getattr(bar, "searching", False) or getattr(bar, "_queue", None)) \
            and time.monotonic() < end:
        APP.processEvents()
        cursor = tab.editor.textCursor()
        if cursor.hasSelection() and (not starts or starts[-1] != cursor.selectionStart()):
            starts.append(cursor.selectionStart())
        time.sleep(0.005)
    whole = tab.editor.toPlainText()
    assert starts == [whole.index("needle 1"), whole.index("needle 2"), whole.index("needle 3")]
