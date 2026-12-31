"""Open in Notepad from axross's editor, and the file pane's first-level entry.

The program is never started here except as a recording stand-in for
core.notepad.launch (tests/test_notepad_launch.py runs a fake program).
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QEvent, QItemSelectionModel, Qt  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import notepad as NP  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from ui import editor_window as EW  # noqa: E402
from ui import notepad_editor  # noqa: E402,F401 - adds the entries

APP = QApplication.instance() or QApplication([])
Box = EW.QMessageBox


def _until(predicate, timeout: float = 10.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        APP.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    return bool(predicate())


@pytest.fixture
def launched():
    class Calls(list):
        positions: list

    calls = Calls()
    calls.positions = []

    def launch(paths, *, position=None, cancelled=None):
        calls.positions.append(position)
        calls.append(list(paths))
        return ["fake"]

    with mock.patch.object(NP, "launch", launch):
        yield calls


@pytest.fixture
def answers(monkeypatch):
    """What the next questions are answered with (a button's text), and the
    questions asked. A question with no answer is Cancel."""

    class Answers(list):
        asked: list[tuple[str, list[str]]] = []

    said = Answers()
    said.asked = []

    def run(box):
        texts = [b.text().replace("&", "") for b in box.buttons()]
        said.asked.append((box.text(), texts))
        want = said.pop(0) if said else "Cancel"
        box._chosen = next((b for b in box.buttons() if b.text().replace("&", "") == want), None)
        assert box._chosen is not None, (want, texts)
        return 0

    monkeypatch.setattr(Box, "exec", run)
    monkeypatch.setattr(Box, "clickedButton", lambda box: box._chosen)
    return said


@pytest.fixture
def editor():
    window = EW.EditorWindow()
    window.show()
    yield window
    for tab in window._tabs():
        tab.editor.document().setModified(False)
        tab.written = None
    window.close()
    window.deleteLater()
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def _open(editor, path: Path, **kw):
    tab = editor.open_file(LocalFS(), str(path), **kw)
    assert tab is not None
    return tab


def _type(tab, text: str) -> None:
    tab.editor.insertPlainText(text)
    assert tab.is_modified()


def _not_started(launched) -> None:
    _until(lambda: False, 0.2)
    assert launched == []


def _text_menu_action(editor, tab):
    menu = tab.editor.createStandardContextMenu()
    assert tab.editor.context_extras is not None
    tab.editor.context_extras(menu)
    found = [a for a in menu.actions() if a.objectName() == "axEditorNotepadAction"]
    assert len(found) == 1
    return menu, found[0]


def test_the_file_menu_and_the_text_menu_have_the_entry_with_the_icon(
        editor, tmp_path, launched):
    path = tmp_path / "a b ü.txt"
    path.write_text("one\n")
    tab = _open(editor, path)
    file_menu = editor.menuBar().actions()[0].menu()
    assert editor.notepad.action in file_menu.actions()
    assert editor.notepad.action.text().replace("&", "") == "Open in Notepad"
    assert not editor.notepad.action.icon().isNull()
    menu, action = _text_menu_action(editor, tab)
    assert action.isEnabled() and not action.icon().isNull()
    action.trigger()
    assert _until(lambda: launched)
    assert launched == [[str(path)]]
    assert editor.tabs.count() == 1  # the tab stays
    editor.notepad.action.trigger()
    assert _until(lambda: len(launched) == 2)


def test_a_right_click_shows_the_entry(editor, tmp_path):
    from PyQt6.QtCore import QPoint
    from PyQt6.QtGui import QContextMenuEvent
    from PyQt6.QtWidgets import QMenu

    path = tmp_path / "a.txt"
    path.write_text("x")
    tab = _open(editor, path)
    shown = []
    with mock.patch.object(QMenu, "popup", lambda menu, *_a: shown.append(
            [a.objectName() for a in menu.actions()])):
        tab.editor.contextMenuEvent(QContextMenuEvent(
            QContextMenuEvent.Reason.Mouse, QPoint(1, 1), QPoint(1, 1)))
    assert "axEditorNotepadAction" in shown[0]


@pytest.mark.parametrize("answer, content, starts", [
    ("Save and Open", "new old", True), ("Open Saved Version", "old", True),
    ("Cancel", "old", False)])
def test_unsaved_changes_are_asked_about(
        editor, tmp_path, launched, answers, answer, content, starts):
    path = tmp_path / "a.txt"
    path.write_text("old")
    tab = _open(editor, path)
    _type(tab, "new ")
    answers.append(answer)
    editor.notepad.open(editor.current_tab())
    if starts:
        assert _until(lambda: launched)
        assert launched == [[str(path)]]
    else:
        _not_started(launched)
    assert len(answers.asked) == 1 and "unsaved changes" in answers.asked[0][0]
    assert path.read_text() == content
    assert tab.is_modified() == (answer != "Save and Open")
    assert editor.tabs.count() == 1


def test_an_untitled_text_is_saved_first_or_not_opened(
        editor, tmp_path, launched, answers, monkeypatch):
    tab = editor.new_tab()
    tab.editor.insertPlainText("text")
    editor.notepad.open(editor.current_tab())
    _not_started(launched)
    assert "no file yet" in answers.asked[0][0]
    target = tmp_path / "saved.txt"
    monkeypatch.setattr(EW.QFileDialog, "getSaveFileName", lambda *a, **k: ("", ""))
    answers.append("Save As…")
    editor.notepad.open(editor.current_tab())
    _not_started(launched)
    monkeypatch.setattr(EW.QFileDialog, "getSaveFileName", lambda *a, **k: (str(target), ""))
    answers.append("Save As…")
    editor.notepad.open(editor.current_tab())
    assert _until(lambda: launched)
    assert launched == [[str(target)]] and target.read_text() == "text"


class _Elsewhere(LocalFS):
    """A backend that is not the local disk (as a server's session is not)."""


@pytest.mark.parametrize("case", ["remote", "temporary"])
def test_a_copy_that_would_not_reach_the_original_is_refused_with_a_reason(
        editor, tmp_path, launched, monkeypatch, case):
    if case == "temporary":
        monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
        folder = tmp_path / "axross-archive-x1"
        folder.mkdir()
        path, backend = folder / "a.txt", LocalFS()
    else:
        path, backend = tmp_path / "a.txt", _Elsewhere()
    path.write_text("x")
    tab = editor.open_file(backend, str(path))
    menu, action = _text_menu_action(editor, tab)
    assert not action.isEnabled()
    assert ("server" if case == "remote" else "temporary") in action.toolTip()
    editor.notepad.sync()
    assert not editor.notepad.action.isEnabled()
    editor.notepad.open(tab)
    _not_started(launched)


def test_read_only_and_other_encodings_leave_the_file_as_it_is(
        editor, tmp_path, launched, answers):
    path = tmp_path / "latin.txt"
    data = b"caf\xe9\r\nx\r\n"
    path.write_bytes(data)
    tab = _open(editor, path, read_only=True)
    editor.notepad.open(editor.current_tab())
    assert _until(lambda: launched)
    assert path.read_bytes() == data and tab.read_only and not answers.asked
    # (a read-only tab whose format was changed offers no save)
    tab.mark_modified()
    editor.notepad.open(editor.current_tab())
    assert "Save and Open" not in answers.asked[0][1]
    assert path.read_bytes() == data


def test_a_save_in_notepad_is_asked_about_before_axross_overwrites_it(
        editor, tmp_path, launched):
    path = tmp_path / "a.txt"
    path.write_text("old")
    tab = _open(editor, path)
    editor.notepad.open(editor.current_tab())
    assert _until(lambda: launched)
    path.write_text("saved by notepad")
    _type(tab, "mine ")
    with mock.patch.object(Box, "question", return_value=Box.StandardButton.No) as asked:
        editor.save_current()
        assert _until(lambda: asked.call_count)
        _until(lambda: False, 0.3)
    assert "changed since it was opened" in asked.call_args.args[2]
    assert path.read_text() == "saved by notepad" and tab.is_modified()


def test_another_program_of_the_family_gets_no_entry(monkeypatch):
    monkeypatch.setattr(EW, "program_name", lambda: "axross-markdown")
    window = EW.EditorWindow()
    try:
        tab = window.new_tab()
        assert not hasattr(window, "notepad") and tab.editor.context_extras is None
    finally:
        window.close()
        window.deleteLater()


# --- the menus ask the file system nothing -----------------------------------------------------


def test_opening_the_menus_asks_the_file_system_nothing(editor, tmp_path, monkeypatch):
    path = tmp_path / "a.txt"
    path.write_text("x")
    tab = _open(editor, path)
    asked = []

    def watch(module, name):
        real = getattr(module, name)

        def call(target, *args, **kwargs):
            asked.append((name, target))
            return real(target, *args, **kwargs)

        monkeypatch.setattr(module, name, call)

    watch(os.path, "realpath")
    watch(os, "stat")
    watch(os, "lstat")
    editor.file_menu.aboutToShow.emit()
    assert editor.notepad.action.isEnabled()
    _text_menu_action(editor, tab)
    editor.tab_menu(tab)
    monkeypatch.undo()
    assert asked == []


def test_a_link_into_a_temporary_folder_is_refused_by_the_worker(
        editor, tmp_path, launched, monkeypatch):
    temp = tmp_path / "temp"
    (temp / "axross-archive-x1").mkdir(parents=True)
    (temp / "axross-archive-x1" / "a.txt").write_text("x")
    monkeypatch.setattr("tempfile.tempdir", str(temp))
    link = tmp_path / "link"
    link.symlink_to(temp / "axross-archive-x1")
    tab = _open(editor, link / "a.txt")
    editor.notepad.sync()
    assert editor.notepad.action.isEnabled()  # (by its name alone nothing shows)
    with mock.patch.object(Box, "information") as said:
        editor.notepad.open(tab)
        assert _until(lambda: said.call_count)
    assert "temporary copy" in said.call_args.args[2] and launched == []


@pytest.mark.parametrize("case", ["security", "loading", "busy", "phone"])
def test_refused_while_it_cannot_be(editor, tmp_path, launched, monkeypatch, case):
    path = tmp_path / "a.txt"
    path.write_text("x")
    tab = _open(editor, path)
    if case == "security":
        monkeypatch.setattr("ui.notepad_launch.allowed", lambda: False)
    elif case == "loading":
        monkeypatch.setattr(tab, "loading", True)
    elif case == "busy":
        monkeypatch.setattr(editor, "_is_busy", lambda _tab: True)
    else:
        from core.mtp_client import MtpSession

        tab.backend = object.__new__(MtpSession)
    editor.notepad.open(tab)
    _not_started(launched)
    editor.notepad.sync()
    assert editor.notepad.action.isEnabled() == (case == "busy")
    monkeypatch.undo()


def test_a_save_as_to_a_temporary_place_is_not_opened(
        editor, tmp_path, launched, answers, monkeypatch):
    temp = tmp_path / "temp"
    (temp / "axross-archive-x1").mkdir(parents=True)
    monkeypatch.setattr("tempfile.tempdir", str(temp))
    target = temp / "axross-archive-x1" / "a.txt"
    tab = editor.new_tab()
    tab.editor.insertPlainText("text")
    monkeypatch.setattr(EW.QFileDialog, "getSaveFileName", lambda *a, **k: (str(target), ""))
    answers.append("Save As…")
    with mock.patch.object(Box, "information") as late:
        editor.notepad.open(tab)
        assert _until(lambda: target.exists() and not tab.untitled)
        _not_started(launched)
    # (said in the status bar at once, not by the worker's box)
    late.assert_not_called()
    assert "temporary copy" in editor.statusBar().currentMessage()


# --- the line and column -----------------------------------------------------------------------


def test_the_caret_goes_along_counted_in_characters(editor, tmp_path, launched):
    path = tmp_path / "a.txt"
    path.write_text("one\nx\U0001F600yz\n", encoding="utf-8")
    tab = _open(editor, path)
    cursor = tab.editor.textCursor()
    # (after "x", the face and "y": two UTF-16 units for the face)
    cursor.setPosition(tab.editor.document().findBlockByNumber(1).position() + 4)
    tab.editor.setTextCursor(cursor)
    editor.notepad.open(tab)
    assert _until(lambda: launched)
    assert launched.positions == [(2, 4)]


# --- the tab's right-click menu ----------------------------------------------------------------


def _named(menu) -> dict:
    return {a.objectName(): a for a in menu.actions() if a.objectName()}


def test_a_right_click_on_a_tab_has_close_copy_path_and_notepad(editor, tmp_path, launched):
    from PyQt6.QtCore import QPoint
    from PyQt6.QtWidgets import QMenu

    path = tmp_path / "a.txt"
    path.write_text("x")
    first = _open(editor, path)
    second = editor.new_tab()
    bar = editor.tabs.tabBar()
    assert bar.contextMenuPolicy() == Qt.ContextMenuPolicy.CustomContextMenu
    shown = []
    with mock.patch.object(QMenu, "popup", lambda menu, *_a: shown.append(menu)):
        bar.customContextMenuRequested.emit(bar.tabRect(0).center())
        bar.customContextMenuRequested.emit(QPoint(bar.width() + 500, 0))
    assert len(shown) == 1
    entries = _named(shown[0])
    assert list(entries) == ["axEditorTabCloseAction", "axEditorTabCopyPathAction",
                             "axEditorNotepadAction"]
    APP.clipboard().clear()
    entries["axEditorTabCopyPathAction"].trigger()
    assert APP.clipboard().text() == str(path)
    entries["axEditorNotepadAction"].trigger()  # (the tab clicked, not the current one)
    assert _until(lambda: launched)
    assert launched == [[str(path)]] and editor.current_tab() is second
    assert not _named(editor.tab_menu(second))["axEditorTabCopyPathAction"].isEnabled()
    entries["axEditorTabCloseAction"].trigger()
    assert first not in editor._tabs() and second in editor._tabs()


# --- the single-file editor --------------------------------------------------------------------


@pytest.fixture
def dialog(tmp_path):
    from ui.text_editor import TextEditorDialog

    path = tmp_path / "d.txt"
    path.write_text("old\nsecond\n")
    made = TextEditorDialog(LocalFS(), str(path))
    made.show()
    yield made, path
    made._modified = False
    made.close()
    made.deleteLater()


def test_the_single_file_editor_has_the_button_and_the_menu_entry(dialog, launched):
    made, path = dialog
    assert made.notepad.button.isVisible() and not made.notepad.button.icon().isNull()
    assert _named(made.notepad.menu())["axEditorNotepadAction"].isEnabled()
    cursor = made._editor.textCursor()
    cursor.setPosition(6)
    made._editor.setTextCursor(cursor)
    made.notepad.button.click()
    assert _until(lambda: launched)
    assert launched == [[str(path)]] and launched.positions == [(2, 3)]


@pytest.mark.parametrize("answer, content, starts", [
    ("Save and Open", "new old\nsecond\n", True), ("Open Saved Version", "old\nsecond\n", True),
    ("Cancel", "old\nsecond\n", False)])
def test_the_single_file_editor_asks_about_unsaved_changes(
        dialog, launched, answers, answer, content, starts):
    made, path = dialog
    made._editor.insertPlainText("new ")
    answers.append(answer)
    made.notepad.open()
    if starts:
        assert _until(lambda: launched)
    else:
        _not_started(launched)
    assert "unsaved changes" in answers.asked[0][0] and path.read_text() == content


def test_the_single_file_editor_does_not_open_after_a_failed_save(
        dialog, launched, answers):
    made, path = dialog
    made._editor.insertPlainText("new ")
    answers.append("Save and Open")
    with mock.patch.object(made, "_save_atomic", side_effect=OSError("full")), \
            mock.patch.object(Box, "critical") as said:
        made.notepad.open()
        assert _until(lambda: said.call_count)
    _not_started(launched)
    # a later Save of the user's own opens nothing
    made._save_file()
    assert _until(lambda: path.read_text().startswith("new "))
    _not_started(launched)


def test_the_single_file_editor_of_another_program_has_none(tmp_path, monkeypatch):
    from ui.text_editor import TextEditorDialog

    monkeypatch.setattr(EW, "program_name", lambda: "axross-markdown")
    path = tmp_path / "d.txt"
    path.write_text("x")
    made = TextEditorDialog(LocalFS(), str(path))
    assert not hasattr(made, "notepad")
    made.deleteLater()


# --- mnemonics in the four languages -----------------------------------------------------------


def _clashes(menu) -> list[str]:
    seen: dict[str, str] = {}
    out = []
    for action in menu.actions():
        text = action.text().replace("&&", "")
        at = text.find("&")
        if at < 0 or at + 1 >= len(text):
            continue
        key = text[at + 1].casefold()
        if key in seen:
            out.append(f"{key}: {seen[key]!r} and {action.text()!r}")
        seen[key] = action.text()
    return out


@pytest.mark.parametrize("language", ["en", "de", "es", "pl"])
def test_no_two_entries_of_the_editors_menus_share_a_letter(tmp_path, language):
    from core import i18n

    before = i18n.active().language
    i18n.install(language)
    window = None
    try:
        window = EW.EditorWindow()
        path = tmp_path / "a.txt"
        path.write_text("x")
        tab = window.open_file(LocalFS(), str(path))
        assert window.notepad.action.text() != "Open in Notepa&d" or language == "en"
        assert _clashes(window.file_menu) == []
        assert _clashes(window.tab_menu(tab)) == []
    finally:
        if window is not None:
            window.close()
            window.deleteLater()
        i18n.install(before)


# --- the file pane ---------------------------------------------------------------------------


@pytest.mark.parametrize("names, first_level", [
    (("notes.txt",), True), (("notes.txt", "README.md"), True), (("photo.png",), False),
    (("notes.txt", "photo.png"), False), (("notes.txt", "sub"), False)])
def test_the_pane_menu_has_it_on_the_first_level_for_text_files(tmp_path, names, first_level):
    from ui.main_window import MainWindow

    folder = tmp_path / "data"
    (folder / "sub").mkdir(parents=True)
    for name in ("notes.txt", "README.md", "photo.png"):
        (folder / name).write_text("x")
    window = MainWindow()
    window._reconnect_timer.stop()
    window.show()
    try:
        pane = window._active_pane
        pane.navigate(str(folder))
        proxy = pane._table.model()
        assert _until(lambda: proxy.rowCount() >= 4)
        selection = pane._table.selectionModel()
        for row in range(proxy.rowCount()):
            if proxy.index(row, 0).data() in names:
                selection.select(proxy.index(row, 0), QItemSelectionModel.SelectionFlag.Select
                                 | QItemSelectionModel.SelectionFlag.Rows)
        menu = pane._build_context_menu()
        top = [a.property("axCommand") for a in menu.actions()]
        assert top.count("edit-notepad") == (1 if first_level else 0), top
        assert "open-notepad" not in top  # (that one is in Open With)
        if first_level:
            action = next(a for a in menu.actions() if a.property("axCommand") == "edit-notepad")
            assert action.text().replace("&", "").startswith("Open in Notepad")
            assert not action.icon().isNull()
    finally:
        window.close()
        window.deleteLater()
        APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)


@pytest.mark.parametrize("case", ["remote", "temporary"])
def test_the_single_file_editor_refuses_what_notepad_cannot_save(
        dialog, launched, monkeypatch, case):
    made, path = dialog
    if case == "remote":
        monkeypatch.setattr(NP, "is_own_disk", lambda backend: False)
    else:
        temp = path.parent / "temp"
        (temp / "axross-archive-x1").mkdir(parents=True)
        monkeypatch.setattr("tempfile.tempdir", str(temp))
        made._file_path = str(temp / "axross-archive-x1" / "a.txt")
    assert not _named(made.notepad.menu())["axEditorNotepadAction"].isEnabled()
    made.notepad.open()
    _not_started(launched)
    assert made._status_label.text() == made.notepad.refusal() != ""


def test_the_single_file_editor_refuses_a_link_into_a_temporary_folder(
        dialog, launched, monkeypatch):
    made, path = dialog
    temp = path.parent / "temp"
    (temp / "axross-archive-x1").mkdir(parents=True)
    (temp / "axross-archive-x1" / "a.txt").write_text("x")
    monkeypatch.setattr("tempfile.tempdir", str(temp))
    (path.parent / "link").symlink_to(temp / "axross-archive-x1")
    made._file_path = str(path.parent / "link" / "a.txt")
    with mock.patch.object(Box, "information") as said:
        made.notepad.open()
        assert _until(lambda: said.call_count)
    assert "temporary copy" in said.call_args.args[2] and launched == []
