"""Closing a pane never switches the workspace while the one in view still
has panes.

Reported: "closing a shell jumps to workspace 1, though the workspace still
has panes." Pane > Close Pane - Ctrl+W and the toolbar's ✕ "Close active
pane" - closed the active FILE pane whatever had the keyboard: in a shell of
a workspace of shells that was a file pane of workspace 1, and the window
went there; in a workspace with a file pane and a shell the file pane closed,
not the shell. And a closed source was replaced by the first file pane of
all - with none left in the workspace one of workspace 1, which came to the
front with it.

When the last pane of a workspace closes, the workspace closes (as before):
the window shows the tab Qt shows in its place - the one after it, or the
one before when it was the last tab; a detached workspace's window closes and
the main window stays on its tab.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6 import sip  # noqa: E402
from PyQt6.QtCore import QCoreApplication, QEvent, Qt  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

APP = QApplication.instance() or QApplication([])


def pump(seconds: float = 0.15) -> None:
    end = time.time() + seconds
    while time.time() < end:
        APP.processEvents()
        time.sleep(0.01)
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
    APP.processEvents()


@pytest.fixture
def home(monkeypatch):
    path = Path(tempfile.mkdtemp())
    monkeypatch.setenv("HOME", str(path))
    from ui import main_window as MW

    monkeypatch.setattr(MW.MainWindow, "_SESSION_FILE", path / "session.json")
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def window(home):
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    win.resize(1400, 700)
    win.show()
    win.activateWindow()
    win._add_local_pane()  # workspace 1: two file panes
    pump()
    yield win
    if not sip.isdeleted(win):
        win._close_detached_windows()
        win.close()
        win.deleteLater()
    pump(0.1)


def shells_only(win, *, focus=True):
    """Workspace 2 with two local shells and no file pane; the source is a
    file pane of workspace 1."""
    ws2 = win.new_workspace(start="terminal")
    second = win.add_terminal_pane(ws2)
    pump()
    if focus:
        second.focus_terminal()
        pump()
    return ws2, second


def files_and_shell(win, home):
    """Workspace 2 with a file pane (the source) and a shell beside it."""
    ws2 = win.new_workspace()
    pump()
    pane = win._widgets_of(ws2)[0][0]
    term = win._open_terminal_pane_at(pane, str(home))
    pump()
    term.focus_terminal()
    pump()
    return ws2, pane, term


def shown(win):
    return win.current_workspace(), win._tab_workspace()


def need_focus(term) -> None:
    if not term.isAncestorOf(QApplication.focusWidget()) and QApplication.focusWidget() \
            is not term:
        pytest.skip("this platform plugin gives no window the focus")


# -- the close button ---------------------------------------------------------------------------


@pytest.mark.parametrize("focus", [True, False])
def test_happy_the_close_button_of_a_shell_stays_on_its_workspace(window, focus):
    ws2, term = shells_only(window, focus=focus)
    term.close_requested.emit()
    pump(0.3)
    assert term not in window._terminal_panes
    assert shown(window) == (ws2, ws2)


def test_happy_a_pinned_shell_closed_stays_on_its_workspace(window):
    ws2, term = shells_only(window)
    term._toggle_pin(True)
    pump()
    term.close_requested.emit()
    pump(0.3)
    assert shown(window) == (ws2, ws2)


def test_happy_a_shell_of_a_detached_window_closed_stays_there(window):
    ws2, term = shells_only(window)
    ws1 = window._tab_workspace() if window._tab_workspace() is not ws2 else None
    window.detach_workspace(ws2)
    pump(0.2)
    tab = window._tab_workspace()
    term.focus_terminal()
    pump()
    term.close_requested.emit()
    pump(0.3)
    assert ws2.window is not None and ws2 in window.workspaces()
    assert window.current_workspace() is ws2
    assert window._tab_workspace() is tab
    assert ws1 is None or tab is ws1


def test_happy_a_shell_that_ended_leaves_the_workspace_alone(window):
    """exit in the shell, the remote side closing: the pane stays and says
    'Session ended'."""
    ws2, term = shells_only(window)
    if term._session is not None:
        term._session.close()
    pump(0.5)
    assert term in window._terminal_panes
    assert shown(window) == (ws2, ws2)


# -- Pane > Close Pane (Ctrl+W, the toolbar's ✕) -------------------------------------------------


def test_sad_close_pane_in_a_shell_of_a_shells_workspace_closes_that_shell(window):
    ws1 = window.current_workspace()
    files_before = list(window._panes)
    ws2, term = shells_only(window)
    need_focus(term)
    window._close_active_pane()
    pump(0.3)
    assert term not in window._terminal_panes  # the shell, not workspace 1's file pane
    assert window._panes == files_before
    assert shown(window) == (ws2, ws2)
    assert window.workspace_of(window._active_pane) is ws1


def test_sad_close_pane_in_a_shell_beside_a_file_pane_closes_the_shell(window, home):
    ws2, pane, term = files_and_shell(window, home)
    need_focus(term)
    window._close_active_pane()
    pump(0.3)
    assert term not in window._terminal_panes
    assert pane in window._panes
    assert shown(window) == (ws2, ws2)


def test_edge_close_pane_never_closes_a_file_pane_of_another_workspace(window):
    ws2, term = shells_only(window, focus=False)
    window.setFocus()  # the keyboard in no pane
    pump()
    before = list(window._panes)
    window._close_active_pane()
    pump(0.3)
    assert window._panes == before
    assert shown(window) == (ws2, ws2)
    assert "no file pane to close" in window.statusBar().currentMessage()


def test_happy_close_pane_on_a_file_pane_still_closes_it(window):
    a, b = window._panes
    window._set_active_pane(b)
    window._close_active_pane()
    pump(0.2)
    assert window._panes == [a]


# -- the last file pane of a workspace that keeps its shells ------------------------------------


def test_sad_the_last_file_pane_closed_beside_a_shell_stays_on_the_workspace(window, home):
    """Its ✕: the new source is one of another workspace, which stays where
    it is."""
    ws2, pane, term = files_and_shell(window, home)
    pane.close_requested.emit()
    pump(0.3)
    assert pane not in window._panes
    assert shown(window) == (ws2, ws2)
    assert window._active_pane is not None  # a source for F5 still


# -- the last pane of a workspace: it closes, as before ----------------------------------------


def test_edge_the_last_shell_of_a_workspace_closes_it_and_the_next_tab_shows(window):
    ws1 = window.current_workspace()
    ws2 = window.new_workspace(start="terminal")
    ws3 = window.new_workspace()
    window.switch_workspace(ws2)
    pump()
    term = window._widgets_of(ws2)[1][0]
    term.close_requested.emit()
    pump(0.3)
    assert ws2 not in window.workspaces()
    assert window.current_workspace() is ws3  # the tab Qt shows in its place
    assert ws1 in window.workspaces()


# -- the keyboard IN the file pane that closes (confirmation review N1) -----------------------


def _actions(win, text: str):
    """Pane ▸ Close Pane (menu) and the toolbar's Close Pane button."""
    from PyQt6.QtWidgets import QToolBar

    menu_action = toolbar_action = None
    stack = list(win.menuBar().actions())
    while stack:
        action = stack.pop()
        if action.menu() is not None:
            stack += action.menu().actions()
        elif action.text().replace("&", "") == text:
            menu_action = action
    for bar in win.findChildren(QToolBar):
        for action in bar.actions():
            if action.text().replace("&", "") == text:
                toolbar_action = (bar, action)
    return menu_action, toolbar_action


def _keyboard_in(pane) -> None:
    from PyQt6.QtCore import QPoint
    from PyQt6.QtTest import QTest

    view = pane._table.viewport()
    QTest.mouseClick(view, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                     QPoint(5, view.height() - 5))  # a click into its list, below the rows
    pump()
    focus = QApplication.focusWidget()
    if focus is None or not pane.isAncestorOf(focus):
        pane._table.setFocus()
        pump()
    if not pane.isAncestorOf(QApplication.focusWidget()):
        pytest.skip("this platform plugin gives no window the focus")


def _close_with(win, pane, how: str) -> None:
    from PyQt6.QtTest import QTest

    if how == "ctrl+w":
        QTest.keyClick(QApplication.focusWidget(), Qt.Key.Key_W,
                       Qt.KeyboardModifier.ControlModifier)
    elif how == "own ✕":
        QTest.mouseClick(pane._btn_close, Qt.MouseButton.LeftButton)
    elif how == "toolbar ✕":
        bar, action = _actions(win, "Close Pane")[1]
        QTest.mouseClick(bar.widgetForAction(action), Qt.MouseButton.LeftButton)
    else:  # Pane ▸ Close Pane
        _actions(win, "Close Pane")[0].trigger()
    pump(0.3)


HOWS = ["ctrl+w", "own ✕", "toolbar ✕", "pane menu"]


@pytest.mark.parametrize("how", HOWS)
def test_sad_closing_the_last_file_pane_with_the_keyboard_in_it_stays_on_the_workspace(
        window, home, how):
    ws2, pane, term = files_and_shell(window, home)
    _keyboard_in(pane)
    _close_with(window, pane, how)
    assert pane not in window._panes, how
    assert term in window._terminal_panes
    assert shown(window) == (ws2, ws2), how
    focus = QApplication.focusWidget()
    assert focus is not None and (focus is term or term.isAncestorOf(focus)), focus


@pytest.mark.parametrize("how", ["ctrl+w", "own ✕"])
def test_edge_a_workspace_of_one_file_pane_closed_shows_the_tab_qt_shows(window, how):
    """ws3 holds only P (the keyboard in it), ws2 shells: P closes, ws3 goes,
    and the window shows the tab Qt shows in its place - ws2, not ws1."""
    ws2 = window.new_workspace(start="terminal")
    ws3 = window.new_workspace()
    pump()
    pane = window._widgets_of(ws3)[0][0]
    _keyboard_in(pane)
    _close_with(window, pane, how)
    assert ws3 not in window.workspaces()
    assert shown(window) == (ws2, ws2)


def test_happy_close_pane_closes_the_file_pane_with_the_keyboard_not_the_source(window):
    """The keyboard in B, the source A (the pointer rested on A): Close Pane
    closes B - the pane the user is typing in (review N4)."""
    a, b = window._panes
    _keyboard_in(b)
    window._set_active_pane(a)
    window._close_active_pane()
    pump(0.2)
    assert window._panes == [a]


def test_sad_a_workspace_closed_from_its_tab_never_jumps_past_a_tab_of_shells(window):
    """ws1 files, ws2 shells, ws3 the source: closing ws3 shows ws2 (the
    tab Qt shows), not ws1 (review N2)."""
    ws1 = window.current_workspace()
    ws2 = window.new_workspace(start="terminal")
    ws3 = window.new_workspace()
    pump()
    window._set_active_pane(window._widgets_of(ws3)[0][0])
    window.close_workspace(ws3, ask=False)
    pump(0.3)
    assert shown(window) == (ws2, ws2)
    assert window.workspace_of(window._active_pane) is ws1  # a source for F5 still


def test_edge_close_pane_never_closes_the_keyboards_pane_of_another_workspace(window):
    """The keyboard still in a detached workspace's pane while the main
    window's workspace is the current one: that pane is not closed."""
    ws1 = window.current_workspace()
    ws2 = window.new_workspace()
    window._add_local_pane()
    pump()
    d = window._widgets_of(ws2)[0][0]
    window.detach_workspace(ws2)
    pump(0.2)
    d._table.setFocus()
    pump()
    if QApplication.focusWidget() is not d._table:
        pytest.skip("this platform plugin gives no window the focus")
    window.switch_workspace(ws1)  # (as the main window's activation does)
    window._close_active_pane()
    pump(0.2)
    assert d in window._panes


# -- final confirmation: P1 (palette), P2 (gaps), P3 -----------------------------------------


def _palette_close_pane(owner_window, palette_window) -> None:
    from PyQt6.QtTest import QTest

    from ui.command_palette import open_palette

    palette = open_palette(palette_window, "")
    pump()
    QTest.keyClicks(palette.search, "Close Pane")
    pump()
    entry = palette.current_entry()
    assert entry is not None and "Close Pane" in entry.label, entry
    QTest.keyClick(palette.search, Qt.Key.Key_Return)
    pump(0.4)


def test_sad_palette_close_pane_closes_the_shell_the_keyboard_was_in(window, home):
    """The palette hides before the command runs: no window is active, and
    Close Pane fell back to the source - the file pane beside the shell."""
    ws2, pane, term = files_and_shell(window, home)
    need_focus(term)
    _palette_close_pane(window, window)
    assert term not in window._terminal_panes
    assert pane in window._panes
    assert shown(window) == (ws2, ws2)


def test_sad_palette_close_pane_closes_the_file_pane_with_the_keyboard(window):
    a, b = window._panes
    _keyboard_in(b)
    window._set_active_pane(a)
    _palette_close_pane(window, window)
    assert window._panes == [a]


def test_happy_the_palette_over_a_detached_window_offers_close_pane(window, home):
    ws2, pane, term = files_and_shell(window, home)
    window.detach_workspace(ws2)
    pump(0.2)
    _keyboard_in(pane)
    _palette_close_pane(window, ws2.window)
    assert pane not in window._panes
    assert term in window._terminal_panes
    assert window.current_workspace() is ws2 and ws2.window is not None


def test_happy_ctrl_k_in_a_detached_window_opens_the_palette_there(window, home):
    ws2, pane, term = files_and_shell(window, home)
    window.open_command_palette().hide()  # the main window's own palette exists
    pump()
    window.detach_workspace(ws2)
    pump(0.2)
    ws2.window.activateWindow()
    pump(0.1)
    if QApplication.activeWindow() is not ws2.window:
        pytest.skip("this platform plugin does not switch the active window")
    palette = window.open_command_palette()
    pump()
    assert palette.parentWidget() is ws2.window
    palette.hide()


def shell_then_files(win):
    """ws2 with a shell made first, then a file pane beside it: Qt's own
    focus walk from the closed pane does not land in the shell."""
    from core.local_fs import LocalFS

    ws2 = win.new_workspace(start="terminal")
    pump()
    term = win._widgets_of(ws2)[1][0]
    pane = win._add_pane_to_splitter(ws2.root, LocalFS())
    pump()
    return ws2, pane, term


@pytest.mark.parametrize("how", ["ctrl+w", "own ✕"])
def test_sad_the_closed_panes_keyboard_goes_to_the_shell_of_its_workspace(window, how):
    ws2, pane, term = shell_then_files(window)
    _keyboard_in(pane)
    _close_with(window, pane, how)
    assert shown(window) == (ws2, ws2)
    focus = QApplication.focusWidget()
    assert focus is not None and (focus is term or term.isAncestorOf(focus)), focus


def test_sad_a_detached_windows_last_file_pane_hands_the_keyboard_to_its_shell(window):
    ws2, pane, term = shell_then_files(window)
    window.detach_workspace(ws2)
    pump(0.2)
    _keyboard_in(pane)
    _close_with(window, pane, "ctrl+w")
    assert pane not in window._panes
    assert window.current_workspace() is ws2
    focus = QApplication.focusWidget()
    assert focus is not None and (focus is term or term.isAncestorOf(focus)), focus


def test_happy_the_keyboard_in_a_shell_stays_there_when_a_file_pane_closes(
        window, home):
    ws2 = window.new_workspace()
    window._add_local_pane()
    pump()
    p, q = window._widgets_of(ws2)[0]
    term = window._open_terminal_pane_at(q, str(home))
    pump()
    term.focus_terminal()
    pump()
    need_focus(term)
    # (its ✕ without taking the keyboard - as buttons are clicked on macOS;
    # where a click focuses the button, the keyboard is in the closed pane)
    p.close_requested.emit()
    pump(0.3)
    assert p not in window._panes
    focus = QApplication.focusWidget()
    assert focus is not None and (focus is term or term.isAncestorOf(focus)), focus


def test_sad_the_last_shell_of_a_middle_workspace_leaves_the_keyboard_in_a_pane(window):
    """ws2 holds one shell between ws1 and ws3: it closes, ws2 goes, ws3
    shows - and the keyboard was left on the tab bar."""
    ws2 = window.new_workspace(start="terminal")
    ws3 = window.new_workspace()
    window.switch_workspace(ws2)
    pump()
    term = window._widgets_of(ws2)[1][0]
    term.focus_terminal()
    pump()
    need_focus(term)
    from PyQt6.QtTest import QTest

    QTest.mouseClick(_close_button_of(term), Qt.MouseButton.LeftButton)
    pump(0.3)
    assert ws2 not in window.workspaces()
    assert shown(window) == (ws3, ws3)
    focus = QApplication.focusWidget()
    here = window._widgets_of(ws3)[0]
    assert focus is not None and any(p.isAncestorOf(focus) for p in here), focus


def _close_button_of(term):
    from PyQt6.QtWidgets import QAbstractButton

    for button in term.findChildren(QAbstractButton):
        if button.text() == "\u2715" or button.toolTip().lower().startswith("close"):
            return button
    raise AssertionError("no close button")
