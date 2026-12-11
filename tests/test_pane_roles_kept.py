"""The source and target pane change only by the user's hand.

Reported: "after a while of not using axross the source / target is reset -
suddenly other panes are source and target than before." The paths that
changed them without the user (ui.pane_roles, MainWindow):

* the window getting the focus back (another program, a dialog, a menu, a
  locked screen) handed the keyboard to the widget that had it, in a pane
  that was not the source - it became the source, the source the target;
* Qt moving the keyboard on from a hidden widget (a pane or terminal sent
  to another workspace, a terminal closed) did the same;
* the pointer "entering" a pane without moving (the screen unlocked, a
  window above gone) made it the source after the hover delay - also in a
  window the user was not working in;
* a pane of a detached workspace activated left the main window's
  remembered target stale: the main window, active again, came back with
  another target;
* a remote pane of a restored session that connected late (a keyring
  unlocked later) took the source from the pane the user had picked.

A pane recreated in place (auto-reconnect) keeps its role; closing the
source or target picks a replacement and says so.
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
from PyQt6.QtCore import QCoreApplication, QEvent, QPointF, Qt  # noqa: E402
from PyQt6.QtGui import QEnterEvent, QFocusEvent  # noqa: E402
from PyQt6.QtWidgets import QApplication, QWidget  # noqa: E402

from core import open_limits as OL  # noqa: E402
from core import pane_activation as PA  # noqa: E402
from ui import pane_roles as PR  # noqa: E402

APP = QApplication.instance() or QApplication([])
R = Qt.FocusReason


def pump(seconds: float = 0.05) -> None:
    end = time.time() + seconds
    while time.time() < end:
        APP.processEvents()
        time.sleep(0.01)
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)


@pytest.fixture
def home(monkeypatch, tmp_path):
    path = Path(tempfile.mkdtemp())
    monkeypatch.setenv("HOME", str(path))
    from ui import main_window as MW

    monkeypatch.setattr(MW.MainWindow, "_SESSION_FILE", path / "session.json")
    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def window(home):
    """A window with three local panes A, B, C: A the source, C the target
    (◎ in its header - not the pane the source was before)."""
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    win.resize(1400, 700)
    win.show()
    win.activateWindow()
    win._add_local_pane()
    win._add_local_pane()
    pump()
    a, b, c = win._panes
    win._set_active_pane(b)
    win._set_active_pane(a)
    win._set_target_pane(c)
    assert (win._active_pane, win._target_pane) == (a, c)
    yield win
    if not sip.isdeleted(win):
        win.close()
        win.deleteLater()
    pump(0.1)


def roles(win):
    return win._active_pane, win._target_pane


def focus_in(widget, reason) -> None:
    APP.sendEvent(widget, QFocusEvent(QEvent.Type.FocusIn, reason))


# -- the window getting the focus back -------------------------------------------------------


@pytest.mark.parametrize("reason", [R.ActiveWindowFocusReason, R.PopupFocusReason,
                                    R.MenuBarFocusReason])
def test_sad_the_keyboard_handed_back_to_another_pane_keeps_the_roles(window, reason):
    """The window active again (after another program, a dialog, the lock
    screen) or a menu closed: the widget that had the keyboard - here in B,
    a path field hover activation did not take it from - gets it back."""
    a, b, c = window._panes
    before = roles(window)
    focus_in(b._path_edit, reason)
    focus_in(b._table, reason)
    assert roles(window) == before


def test_happy_a_click_or_a_focus_by_the_user_still_picks_the_source(window):
    a, b, c = window._panes
    focus_in(b._table, R.MouseFocusReason)
    assert roles(window) == (b, a)
    focus_in(c._path_edit, R.ShortcutFocusReason)
    assert window._active_pane is c


def test_e2e_another_window_and_back_keeps_the_roles(window):
    """The real round trip: the keyboard in B's path field while A is the
    source; another window takes the focus and gives it back."""
    a, b, c = window._panes
    window.activateWindow()
    pump()
    b._path_edit.setFocus(R.OtherFocusReason)
    pump()
    window._set_active_pane(a)  # the pointer rested on A: A the source, the keyboard stays
    window._set_target_pane(c)
    if QApplication.focusWidget() is not b._path_edit:
        pytest.skip("this platform plugin gives no window the focus")
    other = QWidget()
    other.resize(200, 200)
    other.show()
    other.activateWindow()
    pump(0.1)
    window.activateWindow()
    pump(0.1)
    other.deleteLater()
    if not window.isActiveWindow():
        pytest.skip("this platform plugin does not switch the active window")
    assert roles(window) == (a, c)


# -- Qt moving the keyboard on ---------------------------------------------------------------


def test_sad_a_tab_focus_without_a_tab_key_keeps_the_roles(window):
    """Qt hands the keyboard on with a Tab reason when the focused widget
    is hidden (a pane or terminal sent away, a terminal closed)."""
    a, b, c = window._panes
    PR.clock().note_key(Qt.Key.Key_W)  # Ctrl+W, say
    focus_in(b._table, R.TabFocusReason)
    focus_in(b, R.BacktabFocusReason)
    assert roles(window) == (a, c)


def test_happy_the_tab_key_still_moves_the_source(window):
    a, b, c = window._panes
    PR.clock().note_key(Qt.Key.Key_Tab)
    focus_in(b._table, R.TabFocusReason)
    assert window._active_pane is b


def test_e2e_a_focused_terminal_sent_to_another_workspace_keeps_the_roles(window, home):
    a, b, c = window._panes
    term = window._open_terminal_pane_at(a, str(home))
    pump(0.1)
    window._set_active_pane(a)
    window._set_target_pane(c)
    term.focus_terminal()
    pump()
    if QApplication.focusWidget() is None:
        pytest.skip("this platform plugin gives no window the focus")
    PR.clock().note_key(Qt.Key.Key_Return)  # the menu entry picked by the keyboard
    window.move_active_pane_to_new_workspace(term)
    pump(0.1)
    assert roles(window) == (a, c)


def test_e2e_closing_a_focused_terminal_gives_the_keyboard_to_the_source(window, home):
    a, b, c = window._panes
    term = window._open_terminal_pane_at(c, str(home))  # beside C: B is the pane before it
    pump(0.1)
    window._set_active_pane(a)
    window._set_target_pane(c)
    term.focus_terminal()
    pump()
    if QApplication.focusWidget() is None:
        pytest.skip("this platform plugin gives no window the focus")
    window._close_terminal_pane(term)
    pump(0.1)
    assert roles(window) == (a, c)


# -- hover: only a pointer moved into the pane, in the active window ----------------------------


@pytest.fixture
def hover(monkeypatch):
    monkeypatch.setattr(PA, "activation_delay_ms", lambda: 40)


def enter(pane) -> None:
    p = QPointF(10, 10)
    APP.sendEvent(pane, QEnterEvent(p, p, p))


def test_happy_the_pointer_moved_into_a_pane_activates_it(window, hover):
    a, b, c = window._panes
    PR.clock().note_motion()
    enter(b)
    pump(0.2)
    assert window._active_pane is b


def test_sad_an_enter_without_a_move_after_an_idle_time_activates_nothing(window, hover,
                                                                         monkeypatch):
    """The screen unlocked: the desktop reports an enter for the pane under
    the resting pointer; the user wiggles the mouse to wake the screen."""
    a, b, c = window._panes
    clock = PR.clock()
    monkeypatch.setattr(clock, "last_input", time.monotonic() - 600)
    monkeypatch.setattr(clock, "last_motion", time.monotonic() - 600)
    enter(b)
    b.setAttribute(Qt.WidgetAttribute.WA_UnderMouse, True)
    clock.note_motion()  # the wiggle
    pump(0.2)
    assert roles(window) == (a, c)


def test_happy_an_enter_while_at_work_starts_at_the_first_move(window, hover, monkeypatch):
    """The pointer came back from the title bar a moment after a click in
    axross: the enter has no move of its own, the next move counts."""
    a, b, c = window._panes
    clock = PR.clock()
    monkeypatch.setattr(clock, "last_motion", time.monotonic() - 2)
    clock.note_press()
    monkeypatch.setattr(clock, "last_motion", time.monotonic() - 2)
    enter(b)
    pump(0.1)
    assert window._active_pane is a  # no move yet
    b.setAttribute(Qt.WidgetAttribute.WA_UnderMouse, True)
    clock.note_motion()
    pump(0.2)
    assert window._active_pane is b


def test_sad_hovering_a_window_the_user_does_not_work_in_activates_nothing(window, hover,
                                                                         monkeypatch):
    a, b, c = window._panes
    monkeypatch.setattr(PR, "window_active", lambda _w: False)
    PR.clock().note_motion()
    enter(b)  # the pointer crossing a window behind another program's
    monkeypatch.setattr(PR, "window_active", lambda _w: True)  # clicked over later
    pump(0.2)
    assert roles(window) == (a, c)


def test_sad_the_window_deactivated_during_the_delay_activates_nothing(window, hover,
                                                                     monkeypatch):
    a, b, c = window._panes
    monkeypatch.setattr(PA, "activation_delay_ms", lambda: 80)
    PR.clock().note_motion()
    enter(b)
    monkeypatch.setattr(PR, "window_active", lambda _w: False)
    pump(0.25)
    assert roles(window) == (a, c)


# -- a pane recreated in place, a refresh, a workspace round trip ------------------------------


def test_happy_an_auto_reconnect_keeps_the_roles(window, monkeypatch):
    """The SSH link dropped and came back: the same pane gets the new session."""
    from types import SimpleNamespace

    from core import connect_worker
    from core.local_fs import LocalFS

    a, b, c = window._panes
    profile = SimpleNamespace(name="srv", host="srv")
    window._pane_profiles[c] = profile
    dropped = c.backend
    monkeypatch.setattr(window._connection_manager, "release", lambda _p: None)
    monkeypatch.setattr(connect_worker, "run_connect",
                        lambda _m, _p, on_success, **_k: on_success(LocalFS()) or None)
    window._start_auto_reconnect(c, profile, dropped)
    pump(0.1)
    assert c.backend is not dropped  # recreated in place
    assert roles(window) == (a, c)
    window._pane_profiles.pop(c, None)


def test_happy_a_refresh_keeps_the_roles(window):
    a, b, c = window._panes
    for pane in (a, b, c):
        pane.refresh_after_change()
    pump(0.2)
    assert roles(window) == (a, c)


def test_happy_another_workspace_and_back_keeps_the_pair(window):
    a, b, c = window._panes
    ws1 = window.current_workspace()
    ws2 = window.new_workspace()
    pump()
    window.switch_workspace(ws1)
    pump()
    assert roles(window) == (a, c)
    window.switch_workspace(ws2)
    window.switch_workspace(ws1)
    assert roles(window) == (a, c)


def test_sad_a_pane_of_a_detached_workspace_used_keeps_the_main_windows_target(window):
    """A pane clicked (or hovered) in a detached window, then the main window
    active again: it came back with the target the main window had when it
    was left last (C), not the one picked since (B)."""
    a, b, c = window._panes
    ws1 = window.current_workspace()
    ws2 = window.new_workspace()  # ws1 remembers A and C here
    window._add_pane_to_splitter(ws2.root, window._panes[0].backend.__class__())
    d, e = window._widgets_of(ws2)[0]
    window.detach_workspace(ws2, activate=False)
    window.switch_workspace(ws1)
    window._set_active_pane(a)
    window._set_target_pane(b)  # the user's target now
    window._set_active_pane(d)  # a click into the detached window
    assert window.current_workspace() is ws2
    window.switch_workspace(ws1)  # what the main window's activation does
    assert roles(window) == (a, b)


# -- a restored remote pane connecting late ------------------------------------------------------


def _late_pane(window, *, source: bool, target: bool = False):
    from types import SimpleNamespace

    from core.local_fs import LocalFS

    placeholder = SimpleNamespace(restore_active=source, restore_target=target)
    pane = window._add_pane_to_splitter(window._root_splitter, LocalFS())
    return placeholder, pane


def test_happy_a_late_remote_source_takes_its_role_while_nobody_picked(window):
    a, b, c = window._panes
    window._restored_roles = window._role_refs()
    window._restored_target = c
    placeholder, pane = _late_pane(window, source=True)
    window._restore_roles_of(placeholder, pane)
    assert roles(window) == (pane, c)


def test_sad_a_late_remote_source_leaves_the_panes_the_user_picked(window):
    a, b, c = window._panes
    window._restored_roles = window._role_refs()
    window._restored_target = c
    window._set_active_pane(b)  # the user worked on meanwhile
    picked = roles(window)
    placeholder, pane = _late_pane(window, source=True)
    window._restore_roles_of(placeholder, pane)
    assert roles(window) == picked


def test_happy_a_late_remote_target_takes_its_role(window):
    a, b, c = window._panes
    window._restored_roles = window._role_refs()
    window._restored_target = c
    placeholder, pane = _late_pane(window, source=False, target=True)
    window._restore_roles_of(placeholder, pane)
    assert roles(window) == (a, pane)


# -- closing the source or the target ------------------------------------------------------------


def test_happy_closing_the_source_keeps_the_target_and_says_who_took_over(window):
    a, b, c = window._panes
    window._close_pane(a)
    assert roles(window) == (b, c)
    text = window.statusBar().currentMessage()
    assert "source pane was closed" in text and b.backend.name in text


def test_happy_closing_the_target_finds_one_in_the_workspace_and_says_so(window):
    a, b, c = window._panes
    window._close_pane(c)
    assert roles(window) == (a, b)
    assert "target pane was closed" in window.statusBar().currentMessage()


def test_edge_closing_the_target_never_picks_a_pane_of_another_workspace(window):
    a, b, c = window._panes
    ws1 = window.current_workspace()
    window.new_workspace()  # its pane comes first in no list that matters
    window.switch_workspace(ws1)
    window._close_pane(b)
    window._set_target_pane(c)
    window._close_pane(c)
    assert window._active_pane is a
    assert window._target_pane is None
    assert "No other pane" in window.statusBar().currentMessage()


def test_edge_a_teardown_says_nothing(window):
    a, b, c = window._panes
    window.statusBar().clearMessage()
    window._close_pane(a, equalize=False)
    assert window.statusBar().currentMessage() == ""


def test_sad_closing_the_source_never_makes_the_target_the_source(window):
    """The first pane of the workspace was the target: closing the source
    made it the source, and the target moved on."""
    a, b, c = window._panes
    window._set_active_pane(b)
    window._set_target_pane(a)
    window._close_pane(b)
    assert roles(window) == (c, a)


def test_edge_settling_after_a_closed_workspace_takes_no_target_from_another(window):
    a, b, c = window._panes
    ws1 = window.current_workspace()
    ws2 = window.new_workspace()
    window._add_local_pane()
    window.switch_workspace(ws1)
    window.move_pane_to_workspace(b, ws2)
    window.move_pane_to_workspace(c, ws2)
    window.switch_workspace(ws1)
    window._set_active_pane(a)
    window._target_pane = None
    window._settle_source_and_target()
    assert window._active_pane is a
    assert window._target_pane is None  # ws1 holds no other pane


# -- the real input path: QTest through the window (review F3, F2, F7) --------------------------


def centre_of(win, pane):
    from PyQt6.QtCore import QPoint

    return pane.mapTo(win, QPoint(pane.width() // 2, pane.height() // 2))


def move_through(win, start, end, steps: int = 8) -> None:
    """Real pointer moves (QWindowSystemInterface, spontaneous) from *start*
    to *end* in *win*'s window, as a hand on the mouse makes them."""
    from PyQt6.QtCore import QPoint
    from PyQt6.QtTest import QTest

    handle = win.windowHandle()
    for i in range(steps + 1):
        x = start.x() + (end.x() - start.x()) * i // steps
        y = start.y() + (end.y() - start.y()) * i // steps
        QTest.mouseMove(handle, QPoint(x, y))
        APP.processEvents()


def test_e2e_a_real_pointer_move_from_one_pane_into_another_activates_it(window, hover):
    a, b, c = window._panes
    window.activateWindow()
    pump()
    if not window.isActiveWindow():
        pytest.skip("this platform plugin gives no window the focus")
    move_through(window, centre_of(window, a), centre_of(window, b))
    pump(0.3)
    assert window._active_pane is b


def test_e2e_a_pointer_in_a_pane_before_its_window_is_active_activates_it_on_moving(
        window, hover):
    """Focus follows the mouse, a window raised on hover, the pointer from a
    detached axross window: the pane is entered while another window is the
    active one; the window becomes active; the pointer moves on in it."""
    from PyQt6.QtCore import QPoint

    a, b, c = window._panes
    other = QWidget()
    other.resize(100, 100)
    other.show()
    other.activateWindow()
    pump(0.1)
    if window.isActiveWindow():
        other.deleteLater()
        pytest.skip("this platform plugin does not switch the active window")
    move_through(window, centre_of(window, a), centre_of(window, b))
    pump(0.2)
    assert window._active_pane is a  # not in a window the user does not work in
    window.activateWindow()
    pump(0.1)
    end = centre_of(window, b)
    move_through(window, end, end + QPoint(12, 6), steps=3)
    pump(0.3)
    other.deleteLater()
    assert window._active_pane is b


def test_e2e_tab_pressed_into_another_pane_moves_the_source(window):
    """A real Tab key (through the window) from the widget before pane B in
    Tab order into B: Qt's Tab focus, counted because the Tab key came."""
    from PyQt6.QtTest import QTest

    a, b, c = window._panes
    window.activateWindow()
    pump()
    before_b = None
    w = window
    for _ in range(5000):
        w = w.nextInFocusChain()
        if w is None or w is window:
            break
        if window._tab_focusable(w) is None:
            continue
        if b.isAncestorOf(w) or w is b:
            break
        before_b = w
    assert before_b is not None and not any(p.isAncestorOf(before_b) for p in (a, b, c))
    before_b.setFocus(R.ShortcutFocusReason)
    pump()
    if QApplication.focusWidget() is not before_b:
        pytest.skip("this platform plugin gives no window the focus")
    window._set_active_pane(a)
    window._set_target_pane(c)
    PR.clock().note_key(Qt.Key.Key_W)  # (no Tab before)
    QTest.keyClick(window.windowHandle(), Qt.Key.Key_Tab)
    pump()
    focus = QApplication.focusWidget()
    assert focus is not None and b.isAncestorOf(focus), focus
    assert window._active_pane is b


def test_e2e_a_shortcut_key_counts_as_being_at_work(window, monkeypatch):
    """F5, Ctrl+... never come as a KeyPress (the shortcut map takes them):
    a keyboard-only user was idle after five seconds."""
    from PyQt6.QtTest import QTest

    window.activateWindow()
    pump()
    if not window.isActiveWindow():
        pytest.skip("this platform plugin gives no window the focus")
    PR.watch(window._panes[0])
    clock = PR.clock()
    monkeypatch.setattr(clock, "last_input", time.monotonic() - 600)
    # F5 (Copy to Target; nothing is selected): a shortcut without a
    # modifier, whose key Qt's shortcut map takes - no KeyPress comes.
    QTest.keyClick(window.windowHandle(), Qt.Key.Key_F5)
    APP.processEvents()
    assert time.monotonic() - clock.last_input < 2


# -- closing the source of a pair (review F6) ---------------------------------------------------


def test_sad_closing_the_source_of_the_last_pair_says_the_target_is_gone(window):
    a, b, c = window._panes
    window._close_pane(b)  # A source, C target, nothing else here
    window.statusBar().clearMessage()
    window._close_pane(a)
    assert roles(window) == (c, None)
    text = window.statusBar().currentMessage()
    assert "source pane was closed" in text and "No other pane" in text


def test_happy_the_status_bar_names_a_pane_by_its_folder(window, home):
    a, b, c = window._panes
    folder = home / "Downloads"
    folder.mkdir()
    b.navigate(str(folder))
    pump(0.3)
    window._set_active_pane(a)
    window._set_target_pane(c)
    window._close_pane(a)
    assert "~/Downloads" in window.statusBar().currentMessage()


def test_edge_the_role_log_names_no_folder_or_host(window, home, caplog):
    import logging

    a, b, c = window._panes
    folder = home / "secret-project"
    folder.mkdir()
    b.navigate(str(folder))
    pump(0.2)
    with caplog.at_level(logging.DEBUG, logger="ui.main_window"):
        window._set_active_pane(b)
        window._set_target_pane(a)
    assert caplog.records
    assert not any("secret-project" in r.getMessage() for r in caplog.records)


# -- restored roles compare panes, not addresses (review F9) ------------------------------------


def test_edge_a_pane_gone_since_the_restore_is_not_taken_for_a_new_one(window):
    import weakref

    a, b, c = window._panes

    class Gone:
        pass

    gone = Gone()
    window._restored_roles = (weakref.ref(a), weakref.ref(gone))
    del gone
    window._target_pane = None
    assert not window._roles_are(window._restored_roles)
    window._target_pane = c
    window._restored_roles = window._role_refs()
    assert window._roles_are(window._restored_roles)
    window._target_pane = b  # another pane than the one restored
    assert not window._roles_are(window._restored_roles)
