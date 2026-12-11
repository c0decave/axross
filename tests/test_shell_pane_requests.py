"""The shell pane: hover activation, Display ▸, Open Shell, shell bookmarks.

The user's requests (German, 2026-12-09):

* "auch prüfen ob bei maus in shell pane bewegen die shell auch aktiviert
  wird" - a pointer moved into a shell pane gives it the keyboard, as a
  file pane is activated: the window the user works in, a real move, the
  idle rule (ui.pane_roles). The keyboard follows from another pane's list
  or another shell, never out of a text field - and a file pane hovered
  takes it back from a shell.
* "bei rechter maustaste auch shell font/size/... settings supporten" -
  Display ▸ in the screen's right-click menu: font, bigger / smaller /
  reset (Ctrl+= / Ctrl+- / Ctrl+0), colour scheme; per shell, and Use for
  New Shells (ui.terminal_display).
* "bei rechter maustaste neue option: open shell" - another shell on the
  same host and connection, as New Shell ▾ opens one.
* "man soll auch shells bookmarken koennen ... eigenen Shell-Area" - a shell
  bookmark keeps its connection, folder, history mode and (when chosen)
  font and colours, never a password; the panel and the Bookmarks menu show
  the shell bookmarks in a section of their own, Shells; an old bookmark
  file loads as it is.
"""

from __future__ import annotations

import json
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
from PyQt6.QtCore import QCoreApplication, QEvent, QPoint, QPointF, Qt  # noqa: E402
from PyQt6.QtGui import QEnterEvent  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QDialog, QTreeWidgetItemIterator, QWidget  # noqa: E402

import core.bookmarks as BM  # noqa: E402
from core import open_limits as OL  # noqa: E402
from core import pane_activation as PA  # noqa: E402
from core.bookmarks import KIND_TERMINAL, Bookmark  # noqa: E402
from ui import pane_roles as PR  # noqa: E402

APP = QApplication.instance() or QApplication([])


def pump(seconds: float = 0.1) -> None:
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
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    win.resize(1300, 700)
    win.show()
    win.activateWindow()
    pump()
    yield win
    if not sip.isdeleted(win):
        for term in list(win._terminal_panes):
            win._close_terminal_pane(term)
        win.close()
        win.deleteLater()
    pump(0.1)


def shell_beside(win, home):
    pane = win._panes[0]
    term = win._open_terminal_pane_at(pane, str(home))
    pump(0.3)
    return pane, term


def in_terminal(term) -> bool:
    focus = QApplication.focusWidget()
    return focus is not None and (focus is term._terminal or term.isAncestorOf(focus))


# -- 2. hover activation of a shell ---------------------------------------------------------


def centre_of(win, widget):
    return widget.mapTo(win, QPoint(widget.width() // 2, widget.height() // 2))


def move_through(win, start, end, steps: int = 10) -> None:
    handle = win.windowHandle()
    for i in range(steps + 1):
        QTest.mouseMove(handle, QPoint(start.x() + (end.x() - start.x()) * i // steps,
                                       start.y() + (end.y() - start.y()) * i // steps))
        APP.processEvents()


@pytest.fixture
def hover(monkeypatch):
    monkeypatch.setattr(PA, "activation_delay_ms", lambda: 60)


def test_e2e_a_pointer_moved_into_a_shell_gives_it_the_keyboard(window, home, hover):
    pane, term = shell_beside(window, home)
    pane._table.setFocus()
    pump()
    if not window.isActiveWindow() or not pane._table.hasFocus():
        pytest.skip("this platform plugin gives no window the focus")
    move_through(window, centre_of(window, pane), centre_of(window, term))
    pump(0.4)
    assert in_terminal(term), QApplication.focusWidget()


def test_e2e_a_file_pane_hovered_takes_the_keyboard_back_from_a_shell(window, home, hover):
    pane, term = shell_beside(window, home)
    term.focus_terminal()
    pump()
    if not in_terminal(term):
        pytest.skip("this platform plugin gives no window the focus")
    move_through(window, centre_of(window, term), centre_of(window, pane))
    pump(0.4)
    assert window._active_pane is pane
    assert QApplication.focusWidget() is pane._table


def test_sad_a_shell_hovered_never_takes_the_keyboard_from_a_text_field(window, home, hover):
    pane, term = shell_beside(window, home)
    pane._path_edit.setFocus()
    pump()
    if QApplication.focusWidget() is not pane._path_edit:
        pytest.skip("this platform plugin gives no window the focus")
    move_through(window, centre_of(window, pane), centre_of(window, term))
    pump(0.4)
    assert QApplication.focusWidget() is pane._path_edit


def test_sad_a_shell_in_a_window_not_worked_in_is_not_activated(window, home, hover,
                                                                monkeypatch):
    pane, term = shell_beside(window, home)
    pane._table.setFocus()
    pump()
    monkeypatch.setattr(PR, "window_active", lambda _w: False)
    PR.clock().note_motion()
    p = QPointF(10, 10)
    APP.sendEvent(term, QEnterEvent(p, p, p))
    pump(0.3)
    assert not in_terminal(term)


def test_sad_a_window_left_during_the_delay_activates_no_shell(window, home, monkeypatch):
    monkeypatch.setattr(PA, "activation_delay_ms", lambda: 120)
    pane, term = shell_beside(window, home)
    pane._table.setFocus()
    pump()
    PR.clock().note_motion()
    p = QPointF(10, 10)
    APP.sendEvent(term, QEnterEvent(p, p, p))  # moved in, the timer runs
    monkeypatch.setattr(PR, "window_active", lambda _w: False)  # another program
    pump(0.4)
    assert not in_terminal(term)


def test_sad_an_enter_without_a_move_after_an_idle_time_activates_no_shell(window, home, hover,
                                                                         monkeypatch):
    pane, term = shell_beside(window, home)
    pane._table.setFocus()
    pump()
    clock = PR.clock()
    monkeypatch.setattr(clock, "last_input", time.monotonic() - 600)
    monkeypatch.setattr(clock, "last_motion", time.monotonic() - 600)
    p = QPointF(10, 10)
    APP.sendEvent(term, QEnterEvent(p, p, p))  # (the screen unlocked over it)
    term.setAttribute(Qt.WidgetAttribute.WA_UnderMouse, True)
    clock.note_motion()
    pump(0.3)
    assert not in_terminal(term)


def test_edge_on_click_mode_a_hovered_shell_stays_as_it_is(window, home, monkeypatch):
    monkeypatch.setattr(PA, "activation_delay_ms", lambda: None)
    pane, term = shell_beside(window, home)
    pane._table.setFocus()
    pump()
    move_through(window, centre_of(window, pane), centre_of(window, term))
    pump(0.3)
    assert not in_terminal(term)


# -- 3. Display ▸ ----------------------------------------------------------------------------


def _menu_action(menu, *path):
    for text in path:
        found = next((a for a in menu.actions()
                      if a.text().replace("&", "").split("\t")[0] == text), None)
        assert found is not None, (text, [a.text() for a in menu.actions()])
        if found.menu() is not None and text != path[-1]:
            menu = found.menu()
            menu.aboutToShow.emit()  # (Font ▸ is filled as it opens)
        else:
            return found
    return found


def test_happy_display_offers_font_size_and_colour_scheme(window, home):
    _pane, term = shell_beside(window, home)
    screen = term._terminal
    menu = screen._context_menu()
    display = _menu_action(menu, "Display").menu()
    texts = [a.text().replace("&", "").split("\t")[0] for a in display.actions()]
    assert texts[:3] == ["Font", "Bigger", "Smaller"] or "Font" in texts
    assert {"Bigger", "Smaller", "Reset Size", "Colour Scheme", "Use for New Shells",
            "Apply to All Open Shells"} <= set(texts)
    size = screen.font().pointSize()
    _menu_action(menu, "Display", "Bigger").trigger()
    assert screen.font().pointSize() == size + 1
    _menu_action(menu, "Display", "Colour Scheme", "Amber").trigger()
    assert screen.theme_name == "Amber"
    _menu_action(menu, "Display", "Reset Size").trigger()
    assert screen.font().pointSize() == size
    menu.deleteLater()


def test_happy_a_font_picked_is_this_shells_only(window, home, monkeypatch):
    from ui import terminal_display as TD

    monkeypatch.setattr(TD, "_families", ["Fixed Test Mono", "Other Mono"])
    _pane, term = shell_beside(window, home)
    other = window._open_terminal_pane_at(window._panes[0], str(home))
    pump(0.2)
    menu = term._terminal._context_menu()
    _menu_action(menu, "Display", "Font", "Other Mono").trigger()
    assert term._terminal.font().family() == "Other Mono"
    assert other._terminal.font().family() != "Other Mono"  # per pane
    menu.deleteLater()


def test_happy_use_for_new_shells_is_the_default_of_the_next_shell(window, home):
    _pane, term = shell_beside(window, home)
    screen = term._terminal
    screen.zoom_font(+3)
    screen.set_theme("Hacker")
    menu = screen._context_menu()
    _menu_action(menu, "Display", "Use for New Shells").trigger()
    menu.deleteLater()
    stored = json.loads(OL.SETTINGS_PATH.read_text(encoding="utf-8"))
    assert stored["terminal_theme_default"] == "Hacker"
    new = window._open_terminal_pane_at(None, str(home))
    pump(0.2)
    assert new._terminal.font().pointSize() == screen.font().pointSize()
    assert new._terminal.theme_name == "Hacker"


def test_sad_a_damaged_default_display_is_ignored(window, home):
    from ui import terminal_display as TD

    OL.write_setting(TD.SETTING_SIZE, 999)
    OL.write_setting(TD.SETTING_FAMILY, "bad\nname")
    OL.write_setting(TD.SETTING_THEME, "NoSuchScheme")
    assert TD.default_display() == {}
    new = window._open_terminal_pane_at(None, str(home))
    pump(0.2)
    assert 6 <= new._terminal.font().pointSize() <= 28


def test_edge_the_font_list_stays_within_its_time_budget(monkeypatch):
    """A system with thousands of font families, each slow to ask: the list
    is cut at its budget - the GUI thread never waits on the font database."""
    from PyQt6.QtGui import QFontDatabase

    from ui import terminal_display as TD

    monkeypatch.setattr(TD, "_families", None)
    monkeypatch.setattr(QFontDatabase, "families",
                        staticmethod(lambda *a: [f"Font {n}" for n in range(5000)]))

    def slow(_family):
        time.sleep(0.002)
        return False

    monkeypatch.setattr(QFontDatabase, "isFixedPitch", staticmethod(slow))
    start = time.thread_time()
    wall = time.monotonic()
    TD.monospace_families()
    assert time.monotonic() - wall < TD.SCAN_BUDGET_S + 0.5
    assert time.thread_time() - start < TD.SCAN_BUDGET_S + 0.5


# -- 4. Open Shell ------------------------------------------------------------------------------


def test_happy_open_shell_opens_another_local_shell_in_the_same_folder(window, home):
    folder = home / "work"
    folder.mkdir()
    pane = window._panes[0]
    term = window._open_terminal_pane_at(pane, str(folder))
    pump(0.3)
    term._terminal.set_theme("Amber")
    before = list(window._terminal_panes)
    menu = term._terminal._context_menu()
    _menu_action(menu, "Open Shell").trigger()
    menu.deleteLater()
    pump(0.3)
    new = [t for t in window._terminal_panes if t not in before]
    assert len(new) == 1 and new[0].is_local
    assert os.path.realpath(new[0]._cwd) == os.path.realpath(
        term.working_directory() or str(folder))
    assert new[0]._terminal.theme_name == "Amber"  # shown as this one


def test_happy_open_shell_on_a_remote_shell_uses_the_same_connection(window, home,
                                                                     monkeypatch):
    from ui import main_window as MW
    from ui import shell_hosts

    _pane, term = shell_beside(window, home)
    transport = object()
    term._transport = transport  # (a remote shell's: the SSH transport / opener)
    monkeypatch.setattr(shell_hosts, "_transport_live", lambda t: t is transport)
    made = []
    real = MW.TerminalPaneWidget

    class Recorder(real):
        def __init__(self, *args, **kwargs):
            made.append(dict(kwargs))
            kwargs.pop("transport", None)
            kwargs.pop("profile", None)
            kwargs.pop("connection_manager", None)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(MW, "TerminalPaneWidget", Recorder)
    window._open_shell_like(term)
    pump(0.2)
    assert made and made[0]["transport"] is transport  # no new login
    term._transport = None


def test_sad_open_shell_on_a_connection_that_is_down_opens_nothing(window, home, monkeypatch):
    from ui import shell_hosts

    _pane, term = shell_beside(window, home)
    term._transport = object()
    monkeypatch.setattr(shell_hosts, "_transport_live", lambda t: False)
    before = list(window._terminal_panes)
    assert window._open_shell_like(term) is None
    assert window._terminal_panes == before
    assert "not open" in window.statusBar().currentMessage()
    term._transport = None


# -- 5. shell bookmarks ----------------------------------------------------------------------


def _stored() -> list:
    return json.loads(BM._bookmarks_file().read_text(encoding="utf-8"))


def _tree_texts(win) -> list[tuple[int, str]]:
    out = []
    it = QTreeWidgetItemIterator(win._bookmark_sidebar._tree)
    while it.value():
        item = it.value()
        depth, parent = 0, item.parent()
        while parent is not None:
            depth, parent = depth + 1, parent.parent()
        out.append((depth, item.text(0)))
        it += 1
    return out


def test_happy_a_shell_bookmark_keeps_history_and_display_never_a_password(window, home,
                                                                         monkeypatch):
    from ui.bookmark_edit_dialog import BookmarkEditDialog

    pane, term = shell_beside(window, home)
    term._terminal.zoom_font(+2)
    term._terminal.set_theme("Solarized-Dark")
    seen = {}

    def accept(dialog):
        seen["display"] = dialog._display_check.isChecked()
        dialog._history_combo.setCurrentIndex(dialog._history_combo.findData("session"))
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(BookmarkEditDialog, "exec", accept)
    term._btn_bookmark.click()
    pump()
    (entry,) = _stored()
    assert entry["kind"] == "terminal"
    assert entry["history"] == "session"
    assert entry["display"]["theme"] == "Solarized-Dark"
    assert entry["display"]["size"] == term._terminal.font().pointSize()
    assert seen["display"] is True
    assert "password" not in json.dumps(entry).lower()


def test_happy_a_shell_bookmark_opens_with_its_history_and_display(window, home):
    mark = Bookmark("Box", str(home), profile_name="local", kind=KIND_TERMINAL,
                    history="off", display={"size": 14, "theme": "Amber"})
    assert window._bookmark_manager.add(mark)
    term = window._open_terminal_bookmark(window._bookmark_manager.all()[0])
    pump(0.3)
    assert term._history == "off" and term.history_mode == "off"
    assert term._terminal.font().pointSize() == 14
    assert term._terminal.theme_name == "Amber"


def test_happy_shell_bookmarks_are_shown_in_a_section_of_their_own(window, home):
    manager = window._bookmark_manager
    group = manager.add_group("Work") if hasattr(manager, "add_group") else None
    assert manager.add(Bookmark("Docs", str(home)), group=group)
    assert manager.add(Bookmark("Prod shell", "/srv", profile_name="local",
                                kind=KIND_TERMINAL), group=group)
    assert manager.add(Bookmark("Top shell", "", profile_name="local", kind=KIND_TERMINAL))
    window._rebuild_bookmarks_menu()
    pump()
    texts = _tree_texts(window)
    shells = texts.index((0, "Shells"))
    # the folder section: Work with Docs only; Shells: Work with Prod shell, Top shell
    assert (1, "Docs") in texts[:shells]
    assert (1, "Prod shell") not in texts[:shells]
    assert (0, "Top shell") not in texts[:shells]
    after = texts[shells:]
    assert (1, "Work") in after and (2, "Prod shell") in after and (1, "Top shell") in after
    assert (2, "Docs") not in after
    # the Bookmarks menu: the same sections
    menu = window._bookmarks_menu
    shell_menu = next(a.menu() for a in menu.actions() if a.menu() is not None
                      and a.text().replace("&", "") == "Shells")
    names = [a.text() for a in shell_menu.actions()]
    assert any(t.startswith("Top shell") for t in names)
    folder_names = [a.text() for a in menu.actions() if a.menu() is None]
    assert not any(t.startswith("Top shell") for t in folder_names)


def test_happy_a_shell_bookmark_opens_from_the_command_palette(window, home):
    from ui.command_palette import collect

    assert window._bookmark_manager.add(
        Bookmark("Palette shell", str(home), profile_name="local", kind=KIND_TERMINAL))
    window._rebuild_bookmarks_menu()
    entries = [e for e in collect(window) if "Palette shell" in e.label]
    assert entries, "the palette lists the shell bookmark"
    before = list(window._terminal_panes)
    entries[0].run()
    pump(0.3)
    assert len(window._terminal_panes) == len(before) + 1


def test_happy_an_old_bookmark_file_loads_as_it_is(home):
    """A file of an older axross: folder and terminal bookmarks mixed in a
    group - every entry comes back with every field, and a save writes no
    new field into any of them."""
    from core.bookmarks import BookmarkManager

    old = [
        {"type": "group", "name": "Work", "icon_name": "folder", "color": "",
         "expanded": True, "children": [
             {"name": "Docs", "path": "/home/u/docs", "backend_name": "Local",
              "profile_name": "", "icon_name": "bookmark", "color": "", "search": {},
              "created": 1.0, "kind": "folder"},
             {"name": "Box", "path": "/srv", "backend_name": "alpha",
              "profile_name": "alpha", "icon_name": "terminal", "color": "", "search": {},
              "created": 2.0, "kind": "terminal"},
         ]},
        {"name": "Here", "path": "", "backend_name": "Local", "profile_name": "local",
         "icon_name": "terminal", "color": "", "search": {}, "created": 3.0,
         "kind": "terminal", "future_field": {"kept": True}},
    ]
    path = BM._bookmarks_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(old), encoding="utf-8")
    manager = BookmarkManager()
    assert [b.name for b in manager.all()] == ["Docs", "Box", "Here"]
    assert BookmarkManager._dump_nodes(manager.tree()) == old
    manager.save()
    assert _stored() == old


def test_sad_damaged_shell_fields_are_dropped_the_bookmark_stays(home):
    from core.bookmarks import BookmarkManager

    path = BM._bookmarks_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([
        {"name": "Odd", "path": "", "backend_name": "Local", "profile_name": "local",
         "kind": "terminal", "history": "forever",
         "display": {"font": "x\ny", "size": 900, "theme": "<b>"}},
        {"name": "Folder", "path": "/tmp", "history": "off", "display": {"size": 12}},
    ]), encoding="utf-8")
    shell, folder = BookmarkManager().all()
    assert (shell.history, shell.display) == ("", {})
    assert (folder.history, folder.display) == ("", {})
    assert folder.kind == "folder"


def test_edge_a_folder_bookmark_is_stored_without_shell_fields(home):
    from core.bookmarks import BookmarkManager

    manager = BookmarkManager()
    assert manager.add(Bookmark("dir", str(home)))
    (entry,) = _stored()
    assert "history" not in entry and "display" not in entry


def test_edge_the_shells_heading_takes_no_drag_and_is_no_bookmark(window, home):
    from ui.bookmark_sidebar import _SECTION_ROLE

    assert window._bookmark_manager.add(
        Bookmark("Sh", "", profile_name="local", kind=KIND_TERMINAL))
    window._rebuild_bookmarks_menu()
    tree = window._bookmark_sidebar._tree
    heading = next(tree.topLevelItem(i) for i in range(tree.topLevelItemCount())
                   if tree.topLevelItem(i).data(0, _SECTION_ROLE))
    assert not heading.flags() & Qt.ItemFlag.ItemIsDragEnabled
    heading.setSelected(True)
    assert all(node is not None for node in tree.selected_nodes())
    assert QWidget  # (imported for the module's other tests)
