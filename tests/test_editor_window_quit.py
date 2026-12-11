"""File > Close Window and File > Quit in the editor window.

Operator: *"haben alle tools fuer lnx exit/beenden buttons erreichbar oder
in einem menue? falls nicht bitte einbauen"*. The editor window - the one
window axross-markdown edits in - had New ... Close Tab in its File menu and
no way to close the window or to end the program but the [x] of its title
row. Now:

* *Close Window* (Ctrl+Shift+W) is the window's close(): unsaved tabs ask.
* *Quit* (Ctrl+Q) on its own (axross-markdown) closes every editor window -
  each asking as its close does, a Cancel keeps every window - then every
  other window, and the program ends (ui.editor_window.quit_windows).
* Inside axross (a main window owns the editor) Quit is axross's own Quit:
  the main window's close with all its questions (running transfers, the
  editor's unsaved tabs ...) - never a quiet end of axross.
"""

from __future__ import annotations

import contextlib
import os
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

# A quit that waits for a question nobody answers fails, not hangs (F4).
# (the thread method: a test stuck in a modal's event loop is ended too -
# Python's signal handler never runs inside Qt's loop)
pytestmark = pytest.mark.timeout(60, method="thread")


@pytest.fixture(autouse=True)
def _watchdog():
    """A C watchdog under the timeout: pytest-timeout's thread is Python and
    needs the GIL - a deadlock that holds it (a Qt loop nested in a wait)
    hung a run past the 60 s (review of quit-menu, N8). faulthandler's own
    thread dumps every stack and ends the process without the GIL."""
    import faulthandler

    faulthandler.dump_traceback_later(90, exit=True)
    yield
    faulthandler.cancel_dump_traceback_later()

from PyQt6 import sip  # noqa: E402
from PyQt6.QtCore import QEventLoop, Qt, QTimer  # noqa: E402
from PyQt6.QtGui import QKeySequence  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QDialog, QMainWindow, QMessageBox, QWidget  # noqa: E402

from core.local_fs import LocalFS  # noqa: E402

APP = QApplication.instance() or QApplication([])
FS = LocalFS()
ASK = "ui.editor_window.QMessageBox.question"
SAVE, DISCARD, CANCEL = (QMessageBox.StandardButton.Save, QMessageBox.StandardButton.Discard,
                         QMessageBox.StandardButton.Cancel)


def _pump(until, timeout: float = 5.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        APP.processEvents()
        if until():
            return True
        time.sleep(0.01)
    return until()


def _file(tmp_path, name="a.txt", text="x\n"):
    path = tmp_path / name
    path.write_text(text)
    return str(path)


def _file_actions(win) -> dict[str, object]:
    menu = next(a.menu() for a in win.menuBar().actions() if a.menu() is not None)
    return {a.text(): a for a in menu.actions() if not a.isSeparator()}


class _Viewer(QWidget):
    """A viewer stand-in; *refuse*: its close is refused (a window that asks
    something of its own and was told Cancel)."""

    def __init__(self) -> None:
        super().__init__(None, Qt.WindowType.Window)
        self.refuse = False

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt
        if self.refuse:
            event.ignore()
        else:
            event.accept()


def modal_answer(answers, think: float = 0.35):
    """A QMessageBox.question stand-in that holds a real modal dialog open
    *think* seconds - a nested event loop, timers tick meanwhile, as while
    the user reads the question - and then gives the next of *answers*."""
    answers = list(answers)

    def ask(parent, *_args, **_kwargs):
        dialog = QDialog(parent)
        dialog.setModal(True)
        dialog.show()
        loop = QEventLoop()
        QTimer.singleShot(int(think * 1000), loop.quit)
        loop.exec()
        dialog.hide()
        dialog.deleteLater()
        return answers.pop(0)

    return ask


@contextlib.contextmanager
def no_questions():
    """Every question a close can ask answered at once (Discard, Close
    Anyway, OK): a teardown after a failed test ends instead of waiting on
    a modal nobody answers (review of quit-menu, F4)."""
    with mock.patch(ASK, return_value=DISCARD), \
            mock.patch("ui.background_task.close_while_saving", return_value=True), \
            mock.patch("ui.editor_window.QMessageBox.critical", return_value=QMessageBox.StandardButton.Ok), \
            mock.patch("ui.editor_window.QMessageBox.warning", return_value=QMessageBox.StandardButton.Ok):
        yield


def _forget_quit() -> None:
    """The module's quit under way (a test that failed in the middle) ends here."""
    from ui import editor_window as EW

    wait = EW._QUIT["wait"]
    if wait is not None and not sip.isdeleted(wait):
        wait.stop()
    EW._QUIT.update(asking=False, wait=None, editor=None)


def slow_saves(seconds: float = 0.6):
    """TextDocument.save takes *seconds* (a slow server): the save runs in
    the background long enough for a second Quit meanwhile."""
    from core.text_document import TextDocument

    real = TextDocument.save

    def save(self, *args, **kwargs):
        time.sleep(seconds)
        return real(self, *args, **kwargs)

    return mock.patch.object(TextDocument, "save", save)


@pytest.fixture
def program():
    """The windows of a program of its own (axross-markdown): two editor
    windows and a viewer stand-in, none owned by a main window. The quit's
    "every other window" and its end of the program are held to these (the
    test process has windows of other tests, and no event loop to end)."""
    from ui.editor_window import EditorWindow

    _forget_quit()
    first, second = EditorWindow(), EditorWindow()
    viewer = _Viewer()
    windows = [first, second, viewer]
    for win in windows:
        win.show()
    APP.processEvents()

    def close_all() -> None:
        for win in windows:
            if win.isVisible() and not win.close():
                return

    with mock.patch.object(QApplication, "topLevelWidgets", return_value=windows), \
            mock.patch.object(QApplication, "closeAllWindows", side_effect=close_all), \
            mock.patch.object(QApplication, "exit") as quit_:  # (the quit's end: exit(0))
        yield first, second, viewer, quit_
    _forget_quit()
    viewer.refuse = False
    with no_questions():
        for win in windows:
            win.close()
        _pump(lambda: not any(w._busy for w in (first, second)), 3.0)
        for win in windows:
            win.close()
    for win in windows:
        win.deleteLater()
    APP.processEvents()


# -- the menu ------------------------------------------------------------------------------


def test_happy_file_menu_has_close_window_and_quit_with_their_keys():
    from ui.editor_window import EditorWindow

    win = EditorWindow()
    try:
        actions = _file_actions(win)
        names = list(actions)
        assert names[names.index("&Close Tab") + 1:] == ["Close &Window", "&Quit"]
        assert actions["Close &Window"].shortcut() == QKeySequence("Ctrl+Shift+W")
        assert actions["&Quit"].shortcut() == QKeySequence("Ctrl+Q")
        assert win.quit_action is actions["&Quit"]
        assert win.close_window_action is actions["Close &Window"]
    finally:
        win.deleteLater()


def test_happy_e2e_ctrl_shift_w_closes_the_window_and_asks_for_unsaved_tabs(tmp_path):
    from ui.editor_window import EditorWindow

    win = EditorWindow()
    win.show()
    try:
        tab = win.open_file(FS, _file(tmp_path))
        tab.editor.insertPlainText("edited")
        tab.editor.setFocus()
        APP.processEvents()
        with mock.patch(ASK, return_value=CANCEL) as asked:
            QTest.keyClick(tab.editor, Qt.Key.Key_W,
                           Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier)
            APP.processEvents()
        assert asked.call_count == 1 and win.isVisible() and win.tabs.count() == 1
        with mock.patch(ASK, return_value=DISCARD):
            win.close_window_action.trigger()
            APP.processEvents()
        assert not win.isVisible()
    finally:
        win.deleteLater()
        APP.processEvents()


# -- on its own (axross-markdown) ------------------------------------------------------------


def test_sad_quit_with_an_unsaved_tab_asks_and_cancel_keeps_everything(program, tmp_path):
    first, second, viewer, quit_ = program
    path = _file(tmp_path)
    tab = second.open_file(FS, path)
    tab.editor.insertPlainText("edited")
    with mock.patch(ASK, return_value=CANCEL) as asked:
        assert first.quit_program() is False
        APP.processEvents()
    assert asked.call_count == 1
    assert second.isVisible() and second.tabs.count() == 1 and tab.is_modified()
    assert viewer.isVisible()  # the other windows stay as well
    quit_.assert_not_called()
    assert Path(path).read_text() == "x\n"


def test_happy_e2e_ctrl_q_with_everything_saved_closes_every_window_and_quits(program, tmp_path):
    first, second, viewer, quit_ = program
    first.open_file(FS, _file(tmp_path, "a.txt"))
    tab = second.open_file(FS, _file(tmp_path, "b.txt"))
    second.activateWindow()  # (a window's keys reach the active window)
    tab.editor.setFocus()
    assert _pump(lambda: APP.activeWindow() is second)
    with mock.patch(ASK) as asked:
        QTest.keyClick(tab.editor, Qt.Key.Key_Q, Qt.KeyboardModifier.ControlModifier)
        APP.processEvents()
    asked.assert_not_called()  # nothing unsaved: nothing asked
    assert not first.isVisible() and not second.isVisible() and not viewer.isVisible()
    quit_.assert_called_once()


def test_happy_quit_discard_closes_all_without_writing(program, tmp_path):
    first, second, viewer, quit_ = program
    path = _file(tmp_path)
    second.open_file(FS, path).editor.insertPlainText("edited")
    with mock.patch(ASK, return_value=DISCARD) as asked:
        assert first.quit_program() is True
    assert asked.call_count == 1  # asked once: the editor's own question, no second copy
    assert not any(w.isVisible() for w in (first, second, viewer))
    quit_.assert_called_once()
    assert Path(path).read_text() == "x\n"


def test_happy_quit_save_writes_in_the_background_then_quits(program, tmp_path):
    first, second, viewer, quit_ = program
    path = _file(tmp_path)
    tab = first.open_file(FS, path)
    tab.editor.selectAll()
    tab.editor.insertPlainText("saved by quit\n")
    with mock.patch(ASK, return_value=SAVE):
        result = first.quit_program()
        assert result is None or result is True  # None: the save runs in the background
        assert _pump(lambda: quit_.called), "the quit did not go on after the save"
    assert Path(path).read_text() == "saved by quit\n"
    assert not any(w.isVisible() for w in (first, second, viewer))


def test_edge_quit_save_then_cancel_at_the_next_tab_ends_the_quit(program, tmp_path):
    """Two unsaved tabs: Save for the first (in the background), Cancel at
    the second's question - the window and the program stay, and the quit
    is over: its wait gives up, so the next Quit is a quit of its own (a
    wait that never ended ignored every later Quit - F2's guard)."""
    from ui import editor_window as EW

    first, second, viewer, quit_ = program
    a = first.open_file(FS, _file(tmp_path, "a.txt"))
    b = first.open_file(FS, _file(tmp_path, "b.txt"))
    a.editor.insertPlainText("A")
    b.editor.insertPlainText("B")
    with mock.patch(ASK, side_effect=[SAVE, CANCEL]) as asked:
        first.quit_program()
        assert _pump(lambda: asked.call_count == 2)
        _pump(lambda: False, timeout=0.5)
    assert first.isVisible() and viewer.isVisible() and second.isVisible()
    quit_.assert_not_called()
    assert _pump(lambda: not EW._quit_under_way(), 2.0), "the quit's wait never ended"
    with mock.patch(ASK, return_value=DISCARD) as asked:
        assert first.quit_program() is True
    assert asked.call_count == 1  # tab b, asked again
    quit_.assert_called_once()


# -- inside axross --------------------------------------------------------------------------


def test_happy_inside_a_main_window_quit_is_the_owners_close_not_a_quit_of_its_own(tmp_path):
    from ui.editor_window import EditorWindow

    owner = QMainWindow()
    editor = EditorWindow(owner)
    editor.setWindowFlag(Qt.WindowType.Window, True)
    try:
        with mock.patch.object(owner, "close", return_value=False) as owner_close, \
                mock.patch("ui.editor_window.quit_windows") as on_its_own:
            assert editor.quit_program() is False
        owner_close.assert_called_once()
        on_its_own.assert_not_called()
    finally:
        owner.deleteLater()
        APP.processEvents()


@pytest.fixture
def main_window(tmp_path):
    from ui import main_window as MW

    with mock.patch.object(MW.MainWindow, "_SESSION_FILE", tmp_path / "s.json"), \
            mock.patch.object(MW.MainWindow, "_RECENTS_FILE", tmp_path / "r.json"), \
            mock.patch("pathlib.Path.home", return_value=tmp_path):
        win = MW.MainWindow()
        win._reconnect_timer.stop()
        win.show()
        APP.processEvents()
        yield win
        wait = getattr(win, "_editor_quit_wait", None)
        if wait is not None and not sip.isdeleted(wait):
            wait.stop()
        editor = getattr(win, "_editor_window", None)
        with no_questions():
            if editor is not None and not sip.isdeleted(editor):
                editor.close()
                _pump(lambda: not editor._busy, 3.0)
                editor.close()
    win.deleteLater()
    APP.processEvents()


def test_sad_e2e_ctrl_q_in_the_editor_asks_for_its_tabs_and_cancel_keeps_axross(main_window, tmp_path):
    path = _file(tmp_path)
    main_window.open_in_editor(FS, path)
    editor = main_window._editor_window
    assert _pump(lambda: editor.tabs.count() == 1)
    tab = editor.current_tab()
    tab.editor.insertPlainText("edited")
    tab.editor.setFocus()
    APP.processEvents()
    with mock.patch(ASK, return_value=CANCEL) as asked:
        QTest.keyClick(tab.editor, Qt.Key.Key_Q, Qt.KeyboardModifier.ControlModifier)
        APP.processEvents()
    assert asked.call_count == 1
    assert main_window.isVisible() and editor.isVisible() and tab.is_modified()
    assert Path(path).read_text() == "x\n"


def test_sad_quit_in_the_editor_asks_about_running_transfers_first(main_window, tmp_path):
    """axross's Quit asks about running transfers before the editor's tabs;
    No keeps axross, the editor and its unsaved tab, nothing else asked."""
    main_window.open_in_editor(FS, _file(tmp_path))
    editor = main_window._editor_window
    assert _pump(lambda: editor.tabs.count() == 1)
    editor.current_tab().editor.insertPlainText("edited")
    box = mock.Mock()
    box.exec.return_value = QMessageBox.StandardButton.No
    with mock.patch.object(main_window._transfer_manager, "unfinished", return_value=2), \
            mock.patch("ui.plain_text.plain_message", return_value=box) as transfers, \
            mock.patch(ASK) as asked:
        assert editor.quit_program() is False
        APP.processEvents()
    transfers.assert_called_once()
    asked.assert_not_called()
    assert main_window.isVisible() and editor.isVisible() and editor.tabs.count() == 1


def test_happy_axross_markdown_viewer_ctrl_q_is_the_same_quit():
    """A viewer of axross-markdown has no menu bar: Ctrl+Q there quits the
    program the same way (its [x] and Esc close the one window)."""
    from PyQt6.QtGui import QShortcut

    from ui.markdown_app import MarkdownApp

    viewer = QWidget(None, Qt.WindowType.Window)
    try:
        program = MarkdownApp()  # (kept: the program is, with the application)
        program._quit_key(viewer)
        keys = [s for s in viewer.findChildren(QShortcut) if s.key() == QKeySequence("Ctrl+Q")]
        assert len(keys) == 1
        with mock.patch("ui.editor_window.quit_windows", return_value=False) as quit_windows:
            keys[0].activated.emit()
        quit_windows.assert_called_once()
    finally:
        viewer.deleteLater()
        APP.processEvents()


# -- the question held open across a background save (review of quit-menu, F1) -----------------


def test_happy_quit_save_and_save_over_two_tabs_quits_after_both(program, tmp_path):
    """Save at the first tab (written in the background), the second tab's
    question open for a while, Save there too: the quit goes on once both
    are written. A wait that looked only for a save under way gave up while
    that question was open - two files written, the program never ended."""
    first, second, viewer, quit_ = program
    a, b = _file(tmp_path, "a.txt"), _file(tmp_path, "b.txt")
    first.open_file(FS, a).editor.insertPlainText("A")
    first.open_file(FS, b).editor.insertPlainText("B")
    with mock.patch(ASK, side_effect=modal_answer([SAVE, SAVE])) as asked:
        first.quit_program()
        assert _pump(lambda: quit_.called, 10.0), "the quit did not go on after the second Save"
    assert asked.call_count == 2
    assert Path(a).read_text() == "Ax\n" and Path(b).read_text() == "Bx\n"
    assert not any(w.isVisible() for w in (first, second, viewer))


def test_sad_a_window_that_refuses_its_close_stops_the_quit(program):
    first, second, viewer, quit_ = program
    viewer.refuse = True
    assert first.quit_program() is False
    assert viewer.isVisible()
    quit_.assert_not_called()


def test_sad_a_second_quit_while_a_save_runs_starts_no_second_wait(program, tmp_path):
    """Quit, Save (a slow file), Quit again: the second Quit offers Close
    Anyway / Keep Waiting (the editor's close: a save that hangs has a way
    out) and starts no second wait. Keep Waiting: once the file is written
    the second editor asks; while it asks the viewer stays, and Cancel keeps
    it all - two waits ran the quit twice and closed the viewer during that
    question (F2)."""
    from ui import editor_window as EW

    first, second, viewer, quit_ = program
    path = _file(tmp_path, "slow.txt")
    first.open_file(FS, path).editor.insertPlainText("S")
    tab = second.open_file(FS, _file(tmp_path, "b.txt"))
    tab.editor.insertPlainText("B")
    with slow_saves(0.8), \
            mock.patch("ui.background_task.close_while_saving", return_value=False) as still_saving, \
            mock.patch(ASK, side_effect=modal_answer([SAVE, CANCEL])) as asked:
        assert first.quit_program() is None  # Save: written in the background
        wait = EW._QUIT["wait"]
        assert wait is not None and wait.isActive()
        assert first.quit_program() is None  # the second Quit: Keep Waiting
        assert still_saving.call_count == 1
        assert EW._QUIT["wait"] is wait and wait.isActive()
        assert asked.call_count == 1 and viewer.isVisible()
        assert _pump(lambda: asked.call_count == 2, 10.0)  # the second editor, after the save
        _pump(lambda: False, 0.5)
    assert Path(path).read_text() == "Sx\n"
    assert not first.isVisible()
    assert second.isVisible() and tab.is_modified() and viewer.isVisible()
    quit_.assert_not_called()


def test_happy_close_anyway_at_a_second_quit_goes_on_with_the_quit(program, tmp_path):
    """A save that hangs: the second Quit's Close Anyway gives that tab up,
    and the quit goes on - the next editor asks, Discard, the program ends
    (review of quit-menu, N3: the second Quit only said the wait again)."""
    first, second, viewer, quit_ = program
    first.open_file(FS, _file(tmp_path, "hung.txt")).editor.insertPlainText("H")
    second.open_file(FS, _file(tmp_path, "b.txt")).editor.insertPlainText("B")
    with slow_saves(1.5), \
            mock.patch("ui.background_task.close_while_saving", return_value=True) as still_saving, \
            mock.patch(ASK, side_effect=[SAVE, DISCARD]) as asked:
        assert first.quit_program() is None
        assert first.quit_program() is None  # Close Anyway
        assert still_saving.call_count == 1
        assert _pump(lambda: quit_.called, 10.0), "the quit did not go on after Close Anyway"
    assert asked.call_count == 2
    assert not any(w.isVisible() for w in (first, second, viewer))


def test_sad_a_quit_while_the_quit_asks_is_that_one(program, tmp_path):
    """A Quit that comes while the quit's own question is open (a timer, a
    platform Quit run at once) asks nothing and closes nothing: Cancel then
    keeps the viewer (the "asking" guard; without it the second call found
    the editor closing, went on and closed the viewer)."""
    from ui import editor_window as EW

    first, second, viewer, quit_ = program
    first.open_file(FS, _file(tmp_path)).editor.insertPlainText("E")
    inner = []
    answer = modal_answer([CANCEL], think=0.2)

    def ask(*args, **kwargs):
        QTimer.singleShot(50, lambda: inner.append(EW.quit_windows()))
        return answer(*args, **kwargs)

    with mock.patch(ASK, side_effect=ask) as asked:
        assert first.quit_program() is False
    assert inner == [None] and asked.call_count == 1
    assert first.isVisible() and second.isVisible() and viewer.isVisible()
    quit_.assert_not_called()


# -- the viewer's Ctrl+Q, installed by the program ------------------------------------------------


def test_happy_e2e_ctrl_q_in_a_viewer_the_program_opened_quits(tmp_path):
    from ui.markdown_app import MarkdownApp

    doc = tmp_path / "doc.md"
    doc.write_text("# Title\n\ntext\n")
    program = MarkdownApp()
    [viewer] = program.open_paths([str(doc)])
    try:
        viewer.activateWindow()
        assert _pump(lambda: APP.activeWindow() is viewer)
        with mock.patch("ui.editor_window.quit_windows", return_value=False) as quit_windows:
            QTest.keyClick(viewer.focusWidget() or viewer, Qt.Key.Key_Q, Qt.KeyboardModifier.ControlModifier)
            APP.processEvents()
        quit_windows.assert_called_once()
    finally:
        viewer.close()
        viewer.deleteLater()
        APP.processEvents()


# -- inside axross: the quit goes on after the editor's save ---------------------------------


def test_happy_axross_quit_from_the_editor_save_and_save_then_axross_closes(main_window, tmp_path):
    a, b = _file(tmp_path, "a.txt"), _file(tmp_path, "b.txt")
    main_window.open_in_editor(FS, a)
    main_window.open_in_editor(FS, b)
    editor = main_window._editor_window
    assert _pump(lambda: editor.tabs.count() == 2)
    for index, text in ((0, "A"), (1, "B")):
        editor.tabs.widget(index).editor.insertPlainText(text)
    with mock.patch(ASK, side_effect=modal_answer([SAVE, SAVE])) as asked:
        assert editor.quit_program() is False  # (its saves run: axross closes after them)
        assert _pump(lambda: not main_window.isVisible(), 15.0), "axross did not quit after the saves"
    assert asked.call_count == 2
    assert {Path(a).read_text(), Path(b).read_text()} == {"Ax\n", "Bx\n"}
    assert not editor.isVisible()


def test_sad_transfers_yes_is_asked_once_across_the_editors_save(main_window, tmp_path):
    """Transfers running, Quit anyway: Yes; the editor's tab: Save. Once it
    is written axross closes - without asking about the transfers again."""
    path = _file(tmp_path)
    main_window.open_in_editor(FS, path)
    editor = main_window._editor_window
    assert _pump(lambda: editor.tabs.count() == 1)
    editor.current_tab().editor.insertPlainText("E")
    box = mock.Mock()
    box.exec.return_value = QMessageBox.StandardButton.Yes
    with mock.patch.object(main_window._transfer_manager, "unfinished", return_value=1), \
            mock.patch("ui.plain_text.plain_message", return_value=box) as transfers, \
            mock.patch(ASK, return_value=SAVE):
        editor.quit_program()
        assert _pump(lambda: not main_window.isVisible(), 15.0)
    assert transfers.call_count == 1
    assert Path(path).read_text() == "Ex\n"


def test_edge_transfers_yes_is_forgotten_when_the_quit_is_cancelled(main_window, tmp_path):
    """Yes to the transfers, then Cancel at the editor: the quit is over, so
    the next Quit asks about the transfers again."""
    main_window.open_in_editor(FS, _file(tmp_path))
    editor = main_window._editor_window
    assert _pump(lambda: editor.tabs.count() == 1)
    editor.current_tab().editor.insertPlainText("E")
    box = mock.Mock()
    box.exec.return_value = QMessageBox.StandardButton.Yes
    with mock.patch.object(main_window._transfer_manager, "unfinished", return_value=1), \
            mock.patch("ui.plain_text.plain_message", return_value=box) as transfers, \
            mock.patch(ASK, return_value=CANCEL):
        assert editor.quit_program() is False
        assert editor.quit_program() is False
    assert transfers.call_count == 2
    assert not main_window._quit_with_transfers
    assert main_window.isVisible() and editor.isVisible()


def test_sad_a_second_axross_quit_during_the_save_starts_no_second_wait(main_window, tmp_path):
    main_window.open_in_editor(FS, _file(tmp_path))
    editor = main_window._editor_window
    assert _pump(lambda: editor.tabs.count() == 1)
    editor.current_tab().editor.insertPlainText("E")
    with slow_saves(0.8), \
            mock.patch("ui.background_task.close_while_saving", return_value=False), \
            mock.patch(ASK, return_value=SAVE):
        editor.quit_program()
        wait = main_window._editor_quit_wait
        assert wait.isActive()
        editor.quit_program()  # Keep Waiting
        assert main_window._editor_quit_wait is wait
        assert _pump(lambda: not main_window.isVisible(), 15.0)


def test_sad_transfers_yes_is_forgotten_when_the_editors_save_fails(main_window, tmp_path):
    """Yes to the transfers, Save fails (the disk is full), Cancel when the
    editor asks again: the quit is over (its wait gave up) - the next Quit
    asks about the transfers again."""
    import errno

    from core.text_document import TextDocument

    main_window.open_in_editor(FS, _file(tmp_path))
    editor = main_window._editor_window
    assert _pump(lambda: editor.tabs.count() == 1)
    editor.current_tab().editor.insertPlainText("E")
    box = mock.Mock()
    box.exec.return_value = QMessageBox.StandardButton.Yes

    def full(self, *args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    with mock.patch.object(main_window._transfer_manager, "unfinished", return_value=1), \
            mock.patch("ui.plain_text.plain_message", return_value=box) as transfers, \
            mock.patch.object(TextDocument, "save", full), \
            mock.patch("ui.editor_window.QMessageBox.critical", return_value=QMessageBox.StandardButton.Ok), \
            mock.patch("ui.editor_window.QMessageBox.warning", return_value=QMessageBox.StandardButton.Ok), \
            mock.patch(ASK, side_effect=[SAVE, CANCEL]):
        editor.quit_program()
        assert _pump(lambda: not main_window._quit_with_transfers, 10.0), "the Yes outlived the quit"
        assert main_window.isVisible() and editor.isVisible()
        box.exec.return_value = QMessageBox.StandardButton.No
        editor.quit_program()
    assert transfers.call_count == 2


def test_sad_transfers_started_during_the_save_are_asked_about(main_window, tmp_path):
    """Yes to 1 transfer, Save; 4 more start while it is written: the close
    after the save asks again (the Yes named 1) - No keeps axross."""
    path = _file(tmp_path)
    main_window.open_in_editor(FS, path)
    editor = main_window._editor_window
    assert _pump(lambda: editor.tabs.count() == 1)
    editor.current_tab().editor.insertPlainText("E")
    running = [1]
    box = mock.Mock()
    box.exec.side_effect = [QMessageBox.StandardButton.Yes, QMessageBox.StandardButton.No]
    with slow_saves(0.6), \
            mock.patch.object(main_window._transfer_manager, "unfinished", side_effect=lambda: running[0]), \
            mock.patch("ui.plain_text.plain_message", return_value=box) as transfers, \
            mock.patch(ASK, return_value=SAVE):
        editor.quit_program()
        running[0] = 5
        assert _pump(lambda: transfers.call_count == 2, 10.0), "the new transfers were not asked about"
        _pump(lambda: False, 0.3)
    assert Path(path).read_text() == "Ex\n"
    assert main_window.isVisible()
    assert not main_window._quit_with_transfers  # (No: the quit is over)


def test_sad_as_many_other_transfers_started_during_the_save_are_asked_about(main_window,
                                                                             tmp_path):
    """Release review L8: Yes to 5 transfers, Save; while it is written
    those 5 end and 5 others start - the same count, other transfers: the
    close after the save asks again (the Yes named those 5 by id)."""
    path = _file(tmp_path)
    main_window.open_in_editor(FS, path)
    editor = main_window._editor_window
    assert _pump(lambda: editor.tabs.count() == 1)
    editor.current_tab().editor.insertPlainText("E")
    running = [frozenset("abcde")]
    box = mock.Mock()
    box.exec.side_effect = [QMessageBox.StandardButton.Yes, QMessageBox.StandardButton.No]
    manager = main_window._transfer_manager
    with slow_saves(0.6), \
            mock.patch.object(manager, "unfinished", side_effect=lambda: len(running[0])), \
            mock.patch.object(manager, "unfinished_keys", side_effect=lambda: running[0]), \
            mock.patch("ui.plain_text.plain_message", return_value=box) as transfers, \
            mock.patch(ASK, return_value=SAVE):
        editor.quit_program()
        running[0] = frozenset("fghij")
        assert _pump(lambda: transfers.call_count == 2, 10.0), "the new transfers were not asked about"
        _pump(lambda: False, 0.3)
    assert main_window.isVisible()
    assert not main_window._quit_with_transfers


def test_happy_the_same_transfers_are_not_asked_about_twice(main_window, tmp_path):
    """Yes to 5 transfers, Save; 2 of them end meanwhile: no second question."""
    path = _file(tmp_path)
    main_window.open_in_editor(FS, path)
    editor = main_window._editor_window
    assert _pump(lambda: editor.tabs.count() == 1)
    editor.current_tab().editor.insertPlainText("E")
    running = [frozenset("abcde")]
    box = mock.Mock()
    box.exec.return_value = QMessageBox.StandardButton.Yes
    manager = main_window._transfer_manager
    with slow_saves(0.6), \
            mock.patch.object(manager, "unfinished", side_effect=lambda: len(running[0])), \
            mock.patch.object(manager, "unfinished_keys", side_effect=lambda: running[0]), \
            mock.patch("ui.plain_text.plain_message", return_value=box) as transfers, \
            mock.patch(ASK, return_value=SAVE):
        editor.quit_program()
        running[0] = frozenset("cde")
        assert _pump(lambda: not main_window.isVisible(), 15.0)
    assert transfers.call_count == 1


# -- the platform's Quit (macOS: the app menu's Quit in front of a viewer, Dock > Quit; F5, N1, N2) ------

_ROUTED = r"""
import json, sys
from unittest import mock
from PyQt6.QtCore import QEvent, QEventLoop, QTimer
from PyQt6.QtWidgets import QApplication, QDialog, QMessageBox, QWidget

B = QMessageBox.StandardButton
mode, doc = sys.argv[1], sys.argv[2]
out = {"calls": 0, "seen": []}


def platform_quit():   # what macOS's applicationShouldTerminate sends: QEvent.Quit
    event = QEvent(QEvent.Type.Quit)
    QApplication.sendEvent(QApplication.instance(), event)
    out.setdefault("accepted", []).append(event.isAccepted())


if mode == "run":      # run() with and without a quit handler: which class, routed or not
    from ui.standalone_app import run

    def handler():
        out["calls"] += 1
        QApplication.instance().exit(0)

    def build(app, args):
        out["seen"].append(type(app).__name__)
        out["plain"] = type(app) is QApplication
        return None

    routed = sys.argv[3] == "routed"
    out["exit"] = run("axross-test", "Test", "edit", build, ["axross-test"], smoke_ms=50,
                      quit_handler=handler if routed else None)
    print("RESULT " + json.dumps(out))
    sys.exit(0)

from core.local_fs import LocalFS
from ui.editor_window import EditorWindow
from ui.markdown_app import quit_program
from ui.standalone_app import routed_quit_application


def handler():
    out["calls"] += 1
    if mode == "raises":
        raise RuntimeError("a broken Quit")
    return quit_program()


app = routed_quit_application(handler)(["axross-markdown"])
app.setApplicationName("axross-markdown")
editor = EditorWindow()
editor.open_file(LocalFS(), doc).editor.insertPlainText("edited ")
editor.show()
viewer = QWidget(None)
viewer.show()


def modal(answers, think):
    def ask(*_a, **_k):
        dialog = QDialog(editor)
        dialog.setModal(True)
        dialog.show()
        loop = QEventLoop()
        QTimer.singleShot(int(think * 1000), loop.quit)
        loop.exec()
        dialog.hide()
        out["seen"].append(["asked", viewer.isVisible()])
        return answers.pop(0)
    return ask


def record():
    out["after_first"] = [editor.isVisible(), editor.tabs.count()]
    out["calls_first"] = out["calls"]


def look():
    record()
    app.quit()         # QCoreApplication.quit() (as the build's start test): routed too


if mode == "routed":
    # A second platform Quit while the first one's question is open: that one.
    answers = [B.Cancel, B.Discard]
    QTimer.singleShot(100, platform_quit)
    QTimer.singleShot(250, platform_quit)
    QTimer.singleShot(800, look)
elif mode == "raises":
    # The handler raises at the first Quit: Qt's own quit asks (Cancel); the
    # second Quit is Qt's own from the start (Discard) - the handler not again.
    answers = [B.Cancel, B.Discard]
    QTimer.singleShot(100, platform_quit)
    QTimer.singleShot(600, record)
    QTimer.singleShot(700, platform_quit)
elif mode == "own_close":
    # The editor's own close asks (held 0.6 s); a platform Quit comes meanwhile:
    # it waits for the answer (Cancel), then the program's Quit asks (Discard).
    answers = [B.Cancel, B.Discard]
    QTimer.singleShot(100, editor.close)
    QTimer.singleShot(300, platform_quit)
    QTimer.singleShot(400, lambda: out.setdefault("during", [viewer.isVisible(), out["calls"]]))
with mock.patch("ui.editor_window.QMessageBox.question", side_effect=modal(answers, 0.3 if mode != "own_close" else 0.6)) as asked:
    QTimer.singleShot(15000, lambda: (out.setdefault("timed_out", True), app.exit(3)))
    out["exit"] = app.exec()
out["asked_total"] = asked.call_count
out["closed"] = [editor.isVisible(), viewer.isVisible()]
print("RESULT " + json.dumps(out))
"""


def _routed(tmp_path, mode: str, *more: str) -> dict:
    """_ROUTED in a process of its own: a real event loop, an application of
    the routing class (the test process has a plain QApplication)."""
    import json
    import subprocess

    script = tmp_path / "routed.py"
    script.write_text(_ROUTED)
    doc = tmp_path / "doc.md"
    if not doc.exists():
        doc.write_text("# x\n")
    root = Path(__file__).resolve().parent.parent
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen", PYTHONPATH=str(root))
    done = subprocess.run([sys.executable, str(script), mode, str(doc), *more], cwd=str(root), env=env,
                          capture_output=True, text=True, timeout=50)
    lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT ")]
    assert lines, done.stdout[-2000:] + done.stderr[-2000:]
    out = json.loads(lines[-1][len("RESULT "):])
    out["stderr"] = done.stderr
    return out


def test_happy_the_platforms_quit_goes_through_the_programs_quit(tmp_path):
    """QEvent.Quit - macOS's application-menu Quit in front of a viewer,
    Dock > Quit, and QCoreApplication.quit() - goes to the program's Quit:
    the event is refused (the termination cancelled), the handler runs once
    per Quit, the editor asks, Cancel keeps the editor and the viewer; the
    next Quit with Discard ends the program."""
    out = _routed(tmp_path, "routed")
    assert out["accepted"] == [False, False]  # the platform's termination: cancelled
    assert out["calls_first"] == 1 and out["calls"] == 2  # (Qt's own quit never calls it)
    assert out["after_first"] == [True, 1] and out["seen"][0] == ["asked", True]
    assert out.get("timed_out") is None and out["exit"] == 0
    assert out["asked_total"] == 2 and out["closed"] == [False, False]
    assert (tmp_path / "doc.md").read_text() == "# x\n"  # Discard: nothing written


def test_sad_a_quit_handler_that_raises_falls_back_to_qts_quit_once(tmp_path):
    """The handler raises: logged, Qt's own quit runs instead - the editor's
    close still asks (Cancel keeps it) - and from then on every Quit is Qt's
    own: the handler is never called again, the program can still be quit
    (Discard, exit 0). Before, every Quit called the broken handler again
    and the program could not be quit (review of quit-menu, N1)."""
    out = _routed(tmp_path, "raises")
    assert out["calls"] == 1
    assert out["after_first"] == [True, 1]  # Qt's own quit: Cancel kept the editor and its tab
    assert out.get("timed_out") is None and out["exit"] == 0
    assert out["asked_total"] == 2 and out["closed"] == [False, False]
    assert "Qt's own quit instead" in out["stderr"] and "a broken Quit" in out["stderr"]


def test_sad_a_platform_quit_waits_for_the_editors_own_question(tmp_path):
    """The editor's [x] asks about its tab; a platform Quit meanwhile
    (Dock > Quit) waits until it is answered - the viewer stays while the
    user can still say Cancel - and then the program's Quit asks (N2)."""
    out = _routed(tmp_path, "own_close")
    assert out["during"] == [True, 0]       # the question open: nothing ran, the viewer stays
    assert out["seen"][0] == ["asked", True]  # the editor's own question answered: the viewer was there
    assert out["calls"] == 1 and out["asked_total"] == 2
    assert out.get("timed_out") is None and out["exit"] == 0 and out["closed"] == [False, False]


@pytest.mark.parametrize("routed", [True, False])
def test_happy_run_makes_the_routing_application_only_with_a_quit_handler(tmp_path, routed):
    """run(quit_handler=...) makes the application of the routing class (its
    start test's quit() goes to the handler); without one a plain
    QApplication, as the other programs of their own have."""
    out = _routed(tmp_path, "run", "routed" if routed else "plain")
    assert out["exit"] == 0
    assert out["plain"] is (not routed)
    assert out["calls"] == (1 if routed else 0)


def test_happy_axross_markdown_starts_with_its_quit_routed(tmp_path):
    """main() hands the program's Quit to run(): every QEvent.Quit is routed."""
    from ui import markdown_app as MA

    with mock.patch.object(MA, "run", return_value=0) as run:
        assert MA.main(["axross-markdown", str(tmp_path / "a.md")]) == 0
    assert run.call_args.kwargs["quit_handler"] is MA.quit_program
