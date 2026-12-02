"""Final release review, round 1: the editor's find bar (U8-M1).

Find Next / Previous, Replace and Replace All run in the background, and a
press while one runs follows it (N7-M3). The presses kept that way went on
after the user turned away: after Esc, after the busy note's Cancel and
after a tab switch they moved the selection under the typing (a typed key
then replaced a match), a kept Replace All still replaced, and a tab switch
moved the kept presses to the other tab. Now Esc, Cancel and a tab switch
drop them; a press kept is run only in the tab it was pressed in. The search
running at the Esc ends as it would have (a Replace All asked for is done -
see FindBar.close_bar); the note's Cancel stops it.

U8-L1: an input method's commit (or a dead key's, where it comes as one)
while the text is read for a save is held with the keys and typed in its
place among them - it went in at once, before the keys typed ahead of it.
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

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtGui import QInputMethodEvent, QTextCursor  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core.local_fs import LocalFS  # noqa: E402

APP = QApplication.instance() or QApplication([])

#: How long each search is held (on its worker): the presses come meanwhile.
HELD = 0.3
TEXT = "".join(f"needle {i}\n" + "hay\n" * 20 for i in range(8))


def pump(seconds: float, until=None) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until is not None and until():
            return True
        time.sleep(0.005)
    return bool(until()) if until is not None else True


@pytest.fixture
def window():
    from ui.editor_window import EditorWindow

    win = EditorWindow()
    win.show()
    yield win
    for tab in win._tabs():
        tab.editor.document().setModified(False)
        tab.written = None
    win.close()
    win.deleteLater()
    pump(0.05)


@pytest.fixture
def slow(monkeypatch):
    """Every search in the background, each held HELD s."""
    from core import text_search
    from ui import editor_window as EW

    monkeypatch.setattr(EW, "INLINE_SEARCH_CHARS", 0)
    for name in ("find_next", "replacements"):
        real = getattr(text_search, name)

        def held(*args, _real=real, **kwargs):
            time.sleep(HELD)
            return _real(*args, **kwargs)

        monkeypatch.setattr(text_search, name, held)


def _open(window, path: Path, text: str = TEXT):
    path.write_text(text)
    tab = window.open_file(LocalFS(), str(path))
    assert pump(5, lambda: not tab.loading and not tab.editor.busy)
    tab.editor.moveCursor(QTextCursor.MoveOperation.Start)
    return tab


def _jumps(editor, seconds: float) -> list[int]:
    """The selection's starts as they change during *seconds*."""
    starts: list[int] = []
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        cursor = editor.textCursor()
        if cursor.hasSelection() and (not starts or starts[-1] != cursor.selectionStart()):
            starts.append(cursor.selectionStart())
        time.sleep(0.005)
    return starts


def _settled(bar, seconds: float = 10.0) -> bool:
    return pump(seconds, lambda: not bar.searching and not bar._queue)  # noqa: SLF001


def test_sad_esc_drops_the_find_presses_kept_during_a_search(window, tmp_path, slow):
    tab = _open(window, tmp_path / "f.txt")
    window.show_find()
    bar = window.find_bar
    bar.find_edit.setText("needle")
    for _ in range(6):
        bar.find_next()  # F3 six times while the first one runs
    assert bar.searching
    QTest.keyClick(bar.find_edit, Qt.Key.Key_Escape)  # changed my mind: back to the text
    assert not bar.isVisible()
    # The search running at the Esc may still select its match; none of the kept presses runs.
    jumps = _jumps(tab.editor, HELD * 6)
    assert len(jumps) <= 1, jumps
    assert _settled(bar) and not bar._queue  # noqa: SLF001
    # A key typed now is typed, never replacing a match a kept press selected.
    tab.editor.moveCursor(QTextCursor.MoveOperation.End)
    QTest.keyClicks(tab.editor, "Z")
    pump(HELD * 2)
    assert tab.editor.toPlainText() == TEXT + "Z"


def test_sad_cancel_on_the_note_drops_the_presses_kept_behind_it(window, tmp_path, slow):
    from ui import background_task as BT

    tab = _open(window, tmp_path / "f.txt")
    window.show_find()
    bar = window.find_bar
    bar.find_edit.setText("needle")
    for _ in range(5):
        bar.find_next()
    tasks = [task for task in BT.RUNNING if task._owner is bar]  # noqa: SLF001
    assert len(tasks) == 1
    tasks[0].cancel()  # the busy note's Cancel
    assert bar.message.text() == "The search was cancelled."
    assert not bar.searching and not bar._queue  # noqa: SLF001
    assert _jumps(tab.editor, HELD * 4) == []  # nothing searched after the Cancel
    assert not bar.searching
    assert bar.message.text() == "The search was cancelled."


def test_sad_a_tab_switch_drops_the_presses_kept_for_the_tab_left(window, tmp_path, slow):
    first = _open(window, tmp_path / "a.txt")
    second = _open(window, tmp_path / "b.txt")
    window.tabs.setCurrentWidget(first)
    window.show_find()
    bar = window.find_bar
    bar.find_edit.setText("needle")
    for _ in range(5):
        bar.find_next()
    window.tabs.setCurrentWidget(second)  # pressed in a.txt, now in b.txt
    assert not bar._queue  # noqa: SLF001
    assert _jumps(second.editor, HELD * 5) == []  # b.txt: never searched by a.txt's presses
    assert _settled(bar)
    assert not second.editor.textCursor().hasSelection()
    first_text = first.editor.toPlainText()
    # a.txt: at most the search running at the switch selected its first match.
    cursor = first.editor.textCursor()
    assert not cursor.hasSelection() or cursor.selectionStart() == first_text.index("needle 0")


def test_sad_a_kept_press_runs_only_in_the_tab_it_was_pressed_in(window, tmp_path, slow):
    first = _open(window, tmp_path / "a.txt")
    second = _open(window, tmp_path / "b.txt")
    window.tabs.setCurrentWidget(first)
    window.show_find()
    bar = window.find_bar
    bar.find_edit.setText("needle")
    for _ in range(4):
        bar.find_next()
    # (the tab changed without its signal - the kept presses know their own tab)
    window.tabs.blockSignals(True)
    try:
        window.tabs.setCurrentWidget(second)
    finally:
        window.tabs.blockSignals(False)
    assert _jumps(second.editor, HELD * 4) == []
    assert _settled(bar)
    assert not second.editor.textCursor().hasSelection()


def test_sad_replace_all_pressed_twice_then_esc_replaces_once(window, tmp_path, slow):
    tab = _open(window, tmp_path / "r.txt", "a b a\n")
    window.show_find(True)
    bar = window.find_bar
    bar.find_edit.setText("a")
    bar.replace_edit.setText("aa")
    bar.replace_all()
    bar.replace_all()  # a double click
    QTest.keyClick(bar.find_edit, Qt.Key.Key_Escape)
    assert _settled(bar)
    pump(HELD * 2)
    # The Replace All asked for is done (Esc closes the bar, it is no Cancel); the second press is not.
    assert tab.editor.toPlainText() == "aa b aa\n"
    assert bar.message.text() == "2 replaced"


def test_happy_presses_while_one_runs_still_follow_it_in_order(window, tmp_path, slow):
    tab = _open(window, tmp_path / "f.txt")
    window.show_find()
    bar = window.find_bar
    bar.find_edit.setText("needle")
    for _ in range(3):
        bar.find_next()
    starts: list[int] = []
    end = time.monotonic() + 10
    while (bar.searching or bar._queue) and time.monotonic() < end:  # noqa: SLF001
        APP.processEvents()
        cursor = tab.editor.textCursor()
        if cursor.hasSelection() and (not starts or starts[-1] != cursor.selectionStart()):
            starts.append(cursor.selectionStart())
        time.sleep(0.005)
    whole = tab.editor.toPlainText()
    assert starts == [whole.index(f"needle {i}") for i in range(3)]


# -- U8-L1 ---------------------------------------------------------------------------------------


def test_sad_an_input_method_commit_during_a_held_read_is_typed_in_its_place(window, tmp_path,
                                                                           monkeypatch):
    from ui import editor_text

    line = "the quick brown fox jumps over the lazy dog 0123456789\n"
    path = tmp_path / "big.txt"
    tab = _open(window, path, line * int(3.2e6 / len(line)))
    assert tab.editor.big
    tab.editor.moveCursor(QTextCursor.MoveOperation.End)
    # (a slice a turn: the read lasts past the keys)
    monkeypatch.setattr(editor_text, "READ_CHARS", 5_000)
    monkeypatch.setattr(editor_text, "TURN_SECONDS", 0.0)
    QTest.keyClick(tab.editor, Qt.Key.Key_X)
    done: list[bool] = []
    window.save_tab(tab, done=done.append)
    assert tab.editor.holding_keys
    QTest.keyClicks(tab.editor, "ab")
    commit = QInputMethodEvent("", [])
    commit.setCommitString("\u00e9")  # an input method's (or a dead key's) é
    APP.sendEvent(tab.editor, commit)
    QTest.keyClicks(tab.editor, "cd")
    assert tab.editor.toPlainText().endswith(line + "x")  # (not yet: all of it kept)
    assert pump(30, lambda: bool(done)) and done == [True]
    pump(0.1)
    assert tab.editor.toPlainText().endswith("xab\u00e9cd")  # in the order typed, after the read
    assert path.read_text().endswith(line + "x")  # the file: the text of the Ctrl+S
