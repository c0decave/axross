"""The shell pane after its review (H1, M1-M4, L1-L8).

* H1: a click, the focus coming in and hover activation drew the caret on
  the shell's cursor with setTextCursor - which scrolls to it: a shell
  scrolled back to read jumped to the bottom. The view stays now.
* M1: Restart and a reconnect kept the old program's alternate screen and
  mouse / cursor modes - the wheel wrote mouse reports or Up keys into the
  new shell's prompt. A restart resets the screen (RIS), a reconnect and a
  shell that ended drop the modes.
* M2: the row height came from the first line of the scrollback - a line
  in another script, laid out in another font, gave another height. It is
  the font's now (ceil of its line spacing).
* M3: Open Shell, New Shell and the session lost a shell's history mode
  and display: "off" became the default ("full"). They are kept now, never
  less private than the shell they come from.
* M4: Move Up / Down / to Top in Shells moved past folders hidden there:
  they act on the order shown.
* L1-L8: every monospace font (More Fonts…), a cut font scan not kept, a
  bookmark pins a history mode only when one was chosen, a newer version's
  shell fields kept, hover never takes the keyboard from a shell being
  typed in, Ctrl / Alt in wheel reports, Reset Size to the default size,
  Shift+click from the last click, one rule for a display's values; the
  223-column limit of the old report form, an empty group under Shells.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QEvent, QPoint, QPointF, Qt  # noqa: E402
from PyQt6.QtGui import QFocusEvent, QWheelEvent  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

import core.bookmarks as BM  # noqa: E402
from core import open_limits as OL  # noqa: E402
from core import pane_activation as PA  # noqa: E402
from core.bookmarks import KIND_TERMINAL, Bookmark, BookmarkGroup  # noqa: E402
from tests.test_shell_pane_requests import (  # noqa: E402,F401 - fixtures
    centre_of,
    home,
    in_terminal,
    move_through,
    pump,
    shell_beside,
    window,
)
from ui import pane_roles as PR  # noqa: E402

APP = QApplication.instance() or QApplication([])


def _emulator(width=640, height=360):
    from ui.terminal_widget import TerminalEmulator

    widget = TerminalEmulator()
    widget.resize(width, height)
    widget.show()
    APP.processEvents()
    widget.sent = []
    widget.data_ready.connect(widget.sent.append)
    return widget


def _feed(widget, data: bytes) -> None:
    widget.feed_bytes(data)
    widget.flush_render()
    APP.processEvents()


def _caret_cell(widget) -> tuple[int, int]:
    doc = widget.document()
    caret = widget.textCursor()
    return (caret.block().blockNumber() - (doc.blockCount() - widget.screen.rows),
            caret.positionInBlock())


def _wheel(widget, notches=1, mods=Qt.KeyboardModifier.NoModifier, pos=QPoint(2, 2)):
    view = widget.viewport()
    event = QWheelEvent(QPointF(pos), QPointF(view.mapToGlobal(pos)), QPoint(),
                        QPoint(0, 120 * notches), Qt.MouseButton.NoButton, mods,
                        Qt.ScrollPhase.NoScrollPhase, False)
    APP.sendEvent(view, event)
    APP.processEvents()


# -- H1: the view stays where the user scrolled ------------------------------------------------


@pytest.fixture
def scrolled_back():
    widget = _emulator()
    _feed(widget, b"".join(b"line %05d\r\n" % n for n in range(450)) + b"user@host:~$ ")
    bar = widget.verticalScrollBar()
    bar.setValue(bar.maximum() - 400)  # 400 lines up
    APP.processEvents()
    yield widget
    widget.close()
    widget.deleteLater()


def test_sad_a_click_into_a_scrolled_back_shell_keeps_the_view(scrolled_back):
    widget = scrolled_back
    value = widget.verticalScrollBar().value()
    QTest.mouseClick(widget.viewport(), Qt.MouseButton.LeftButton,
                     Qt.KeyboardModifier.NoModifier, QPoint(8, 8))
    APP.processEvents()
    assert widget.verticalScrollBar().value() == value
    assert _caret_cell(widget) == widget.screen.cursor


def test_sad_the_focus_coming_back_keeps_a_scrolled_back_view(scrolled_back):
    widget = scrolled_back
    value = widget.verticalScrollBar().value()
    APP.sendEvent(widget, QFocusEvent(QEvent.Type.FocusIn,
                                      Qt.FocusReason.ActiveWindowFocusReason))
    APP.processEvents()
    assert widget.verticalScrollBar().value() == value
    assert _caret_cell(widget) == widget.screen.cursor


def test_sad_hover_activation_keeps_a_scrolled_back_view(window, home, monkeypatch):
    monkeypatch.setattr(PA, "activation_delay_ms", lambda: 60)
    pane, term = shell_beside(window, home)
    screen = term._terminal
    screen.feed_bytes(b"".join(b"line %05d\r\n" % n for n in range(450)))
    screen.flush_render()
    bar = screen.verticalScrollBar()
    bar.setValue(bar.maximum() - 400)
    pump()
    value = bar.value()
    pane._table.setFocus()
    pump()
    if not window.isActiveWindow() or not pane._table.hasFocus():
        pytest.skip("this platform plugin gives no window the focus")
    move_through(window, centre_of(window, pane), centre_of(window, term))
    pump(0.4)
    assert in_terminal(term)  # it took the keyboard...
    assert bar.value() == value  # ...and the view stayed
    assert _caret_cell(screen)[0] == screen.screen.cursor[0]


# -- M1: Restart, reconnect, a shell that ended ----------------------------------------------


MODES = b"\x1b[?1049h\x1b[?1000h\x1b[?1006h\x1b[?1h\x1b[?2004h"


def _modes(screen) -> tuple:
    return (screen.alternate, screen.mouse_tracking, screen.mouse_sgr,
            screen.application_cursor_keys, screen.bracketed_paste)


def test_sad_restart_starts_the_new_shell_on_a_reset_screen(window, home):
    _pane, term = shell_beside(window, home)
    term._terminal.feed_bytes(MODES)
    assert _modes(term._terminal.screen) == (True, 1000, True, True, True)
    term._restart_session()
    # (at once: the new shell may switch bracketed paste on itself, bash does)
    assert _modes(term._terminal.screen) == (False, 0, False, False, False)
    pump(0.2)
    assert _modes(term._terminal.screen)[:4] == (False, 0, False, False)


def test_sad_a_shell_that_ended_leaves_no_mode_for_the_wheel(window, home):
    _pane, term = shell_beside(window, home)
    term._terminal.feed_bytes(MODES)
    term._session.close()
    end = time.time() + 3
    while term._session is not None and time.time() < end:
        pump(0.05)
    assert _modes(term._terminal.screen) == (False, 0, False, False, False)
    term._terminal.sent = []
    term._terminal.data_ready.connect(term._terminal.sent.append)
    _wheel(term._terminal, +1)
    assert term._terminal.sent == []


def test_happy_reset_modes_keeps_the_text():
    from core.vt_screen import VTScreen

    screen = VTScreen(40, 5)
    screen.feed("kept\r\n" + MODES.decode())
    screen.reset_modes()
    assert screen.screen_lines()[0].startswith("kept")
    assert _modes(screen) == (False, 0, False, False, False)


# -- M2: the row height is the font's -----------------------------------------------------------


@pytest.mark.parametrize("first", ["हिंदी देवनागरी", "😀 emoji 🎉", "plain"])
def test_sad_a_first_line_in_another_script_changes_no_row(first):
    widget = _emulator()
    widget._update_grid()  # (its first grid: the widget's size)
    rows_before = widget.grid_size()[0]
    resized = []
    widget.grid_resized.connect(lambda r, c: resized.append(r))
    _feed(widget, first.encode() + b"\r\n" + b"".join(b"x %d\r\n" % n for n in range(60)))
    widget._update_grid()
    assert widget.grid_size()[0] == rows_before
    # (the scrollbar coming takes columns; the rows never follow the text)
    assert all(rows == rows_before for rows in resized), resized
    widget.deleteLater()


def test_happy_the_rows_fit_whole_at_every_size():
    import math

    from PyQt6.QtGui import QFontMetricsF

    widget = _emulator()
    for size in (6, 8, 10, 14, 20, 28):
        font = widget.font()
        font.setPointSize(size)
        widget.setFont(font)
        rows, _cols = widget.grid_size()
        line = math.ceil(QFontMetricsF(font).lineSpacing())
        assert rows * line <= widget.viewport().height(), size
    widget.deleteLater()


# -- M3: history mode and display kept ---------------------------------------------------------


def test_sad_open_shell_never_turns_a_history_off_shell_into_a_full_one(window, home):
    mark = Bookmark("Quiet", str(home), profile_name="local", kind=KIND_TERMINAL,
                    history="off", display={"theme": "Amber"})
    assert window._bookmark_manager.add(mark)
    term = window._open_terminal_bookmark(window._bookmark_manager.all()[0])
    pump(0.3)
    assert term.history_mode == "off"
    new = window._open_shell_like(term)
    pump(0.3)
    assert new.history_mode == "off"
    assert new._terminal.theme_name == "Amber"


def test_sad_new_shell_from_a_shell_keeps_its_history_mode(window, home):
    from core import shell_history as SH

    SH.set_kind_defaults("full", None)
    _pane, term = shell_beside(window, home)
    term._history = "session"
    term._restart_session()
    pump(0.2)
    assert term.history_mode == "session"
    new = window._reopen_terminal_pane(term)  # (New Shell ▾ on this host)
    pump(0.3)
    assert new.history_mode == "session"


def test_happy_the_stricter_mode_wins():
    from core import shell_history as SH

    assert SH.stricter("full", "off") == "off"
    assert SH.stricter("session", "full") == "session"
    assert SH.stricter("bogus", "full") == "full"


def test_sad_the_session_keeps_a_shells_history_mode_and_display(window, home):
    mark = Bookmark("Quiet", str(home), profile_name="local", kind=KIND_TERMINAL,
                    history="off", display={"theme": "Amber", "size": 13})
    assert window._bookmark_manager.add(mark)
    window._open_terminal_bookmark(window._bookmark_manager.all()[0])
    pump(0.3)
    data = {"workspaces": window._serialize_workspaces(), "window": {}}
    text = json.dumps(data)
    assert '"history": "off"' in text and '"theme": "Amber"' in text
    window._apply_session(data, connect_remote=False)
    pump(0.3)
    restored = [t for t in window._terminal_panes if t.history_mode == "off"]
    assert restored, [t.history_mode for t in window._terminal_panes]
    assert restored[0]._terminal.theme_name == "Amber"
    assert restored[0]._terminal.font().pointSize() == 13


def test_sad_a_hand_edited_session_history_or_display_is_ignored(window, home, monkeypatch):
    asked = []
    real = window._preset_make_terminal_pane
    monkeypatch.setattr(window, "_preset_make_terminal_pane",
                        lambda *a, **k: asked.append(k) or real(*a, **k))
    entry = {"type": "terminal", "local": True, "cwd": str(home),
             "history": "always; rm -rf ~", "display": {"font": "x\ny", "size": 99}}
    data = {"workspaces": [{"name": "W", "splitter": {"orientation": "horizontal",
                                                     "children": [entry]}}], "window": {}}
    window._apply_session(data, connect_remote=False)
    pump(0.3)
    term = window._terminal_panes[-1]
    assert asked and "history" not in asked[-1] and "display" not in asked[-1]
    assert term.requested_history is None
    assert 6 <= term._terminal.font().pointSize() <= 28


def test_happy_a_terminal_placeholder_keeps_history_and_display(window, home):
    entry = {"type": "terminal", "profile": "nowhere", "history": "off",
             "display": {"theme": "Hacker"}}
    data = {"workspaces": [{"name": "W", "splitter": {"orientation": "horizontal",
                                                     "children": [entry]}}], "window": {}}
    window._apply_session(data, connect_remote=False)
    pump(0.2)
    holder = window._pane_placeholders[-1]
    assert holder.serialize()["history"] == "off"
    assert holder.serialize()["display"] == {"theme": "Hacker"}


# -- M4: Move Up / Down / to Top in Shells ------------------------------------------------------


def _tree_item(win, name, section_shells: bool):
    from PyQt6.QtWidgets import QTreeWidgetItemIterator

    from ui.bookmark_sidebar import _SECTION_ROLE

    it = QTreeWidgetItemIterator(win._bookmark_sidebar._tree)
    while it.value():
        item = it.value()
        parent, shells = item.parent(), False
        while parent is not None:
            shells = shells or bool(parent.data(0, _SECTION_ROLE))
            parent = parent.parent()
        if item.text(0) == name and shells == section_shells:
            return item
        it += 1
    raise AssertionError(name)


def _shell_names(win) -> list[str]:
    from core.bookmarks import SECTION_SHELLS, section_nodes

    return [n.name for n in section_nodes(win._bookmark_manager.tree(), SECTION_SHELLS)]


def _mixed(win):
    manager = win._bookmark_manager
    for mark in (Bookmark("FolderA", "/a"),
                 Bookmark("Shell1", "/s1", profile_name="local", kind=KIND_TERMINAL),
                 Bookmark("FolderB", "/b"),
                 Bookmark("Shell2", "/s2", profile_name="local", kind=KIND_TERMINAL)):
        assert manager.add(mark)
    win._rebuild_bookmarks_menu()
    pump()


def _menu_entry(menu, text):
    return next(a for a in menu.actions() if a.text().replace("&", "") == text)


def test_sad_move_up_in_shells_passes_the_shell_above_not_a_hidden_folder(window, home):
    _mixed(window)
    sidebar = window._bookmark_sidebar
    item = _tree_item(window, "Shell2", True)
    sidebar._tree.setCurrentItem(item)
    node = item.data(0, Qt.ItemDataRole.UserRole)
    menu = sidebar._build_menu(node)
    _menu_entry(menu, "Move Up").trigger()
    assert _shell_names(window) == ["Shell2", "Shell1"]
    assert [n.name for n in window._bookmark_manager.tree()
            if not n.is_terminal] == ["FolderA", "FolderB"]


def test_sad_move_up_and_to_top_are_off_on_the_first_shell(window, home):
    _mixed(window)
    sidebar = window._bookmark_sidebar
    item = _tree_item(window, "Shell1", True)
    sidebar._tree.setCurrentItem(item)
    menu = sidebar._build_menu(item.data(0, Qt.ItemDataRole.UserRole))
    assert not _menu_entry(menu, "Move Up").isEnabled()
    assert not _menu_entry(menu, "Move to Top").isEnabled()
    assert _menu_entry(menu, "Move Down").isEnabled()


def test_happy_move_down_and_to_top_in_shells(window, home):
    _mixed(window)
    manager = window._bookmark_manager
    from core.bookmarks import SECTION_SHELLS

    shell1 = next(b for b in manager.all() if b.name == "Shell1")
    shell2 = next(b for b in manager.all() if b.name == "Shell2")
    assert manager.move_by(shell1, +1, SECTION_SHELLS)
    assert _shell_names(window) == ["Shell2", "Shell1"]
    assert manager.move_to_top(shell1, SECTION_SHELLS)
    assert _shell_names(window) == ["Shell1", "Shell2"]
    assert not manager.move_to_top(shell1, SECTION_SHELLS)
    assert shell2 in manager.all()


# -- L1: every monospace font -------------------------------------------------------------------


def _open_font_menu(term):
    menu = term._terminal._context_menu()
    display = next(a.menu() for a in menu.actions()
                   if a.menu() is not None and a.text().replace("&", "") == "Display")
    fonts = next(a.menu() for a in display.actions()
                 if a.menu() is not None and a.text().replace("&", "") == "Font")
    fonts.aboutToShow.emit()
    return menu, fonts


def test_happy_more_fonts_offers_every_monospace_font(window, home, monkeypatch):
    from PyQt6.QtGui import QFont
    from PyQt6.QtWidgets import QFontDialog

    _pane, term = shell_beside(window, home)
    seen = {}

    def pick(font, parent, title, options):
        seen["options"] = options
        return QFont("Picked Mono", 15), True

    monkeypatch.setattr(QFontDialog, "getFont", staticmethod(pick))
    menu, fonts = _open_font_menu(term)
    next(a for a in fonts.actions() if a.text().replace("&", "") == "More Fonts…").trigger()
    assert seen["options"] & QFontDialog.FontDialogOption.MonospacedFonts
    assert term._terminal.font().family() == "Picked Mono"
    assert term._terminal.font().pointSize() == 15
    menu.deleteLater()


def test_happy_the_stored_default_font_is_listed_first(window, home, monkeypatch):
    from ui import terminal_display as TD

    monkeypatch.setattr(TD, "_families", [f"Mono {n:03d}" for n in range(300)])
    _pane, term = shell_beside(window, home)
    TD.store_default({"font": "Mono 299"})  # (after: this shell keeps its own font)
    assert term._terminal.font().family() != "Mono 299"
    menu, fonts = _open_font_menu(term)
    names = [a.text().replace("&&", "&") for a in fonts.actions() if not a.isSeparator()]
    assert "Mono 299" in names[:2]
    assert len(names) <= TD.MAX_FAMILIES + 1  # (+ More Fonts…)
    menu.deleteLater()


def test_sad_a_font_scan_cut_by_its_budget_is_done_again(monkeypatch):
    from PyQt6.QtGui import QFontDatabase

    from ui import terminal_display as TD

    monkeypatch.setattr(TD, "_families", None)
    clock = {"t": 0.0}
    monkeypatch.setattr(TD.time, "monotonic", lambda: clock.__setitem__("t", clock["t"] + 0.2)
                        or clock["t"])
    monkeypatch.setattr(QFontDatabase, "families", staticmethod(lambda *a: ["A", "B", "C"]))
    monkeypatch.setattr(QFontDatabase, "isFixedPitch", staticmethod(lambda f: True))
    TD.monospace_families()
    assert TD._families is None  # cut: not kept
    monkeypatch.setattr(TD.time, "monotonic", lambda: 0.0)
    assert TD.monospace_families() == ["A", "B", "C"]
    assert TD._families == ["A", "B", "C"]  # whole: kept


def test_edge_the_font_menu_is_filled_only_as_it_opens(window, home, monkeypatch):
    from ui import terminal_display as TD

    calls = []
    monkeypatch.setattr(TD, "monospace_families", lambda: calls.append(1) or ["X Mono"])
    _pane, term = shell_beside(window, home)
    menu = term._terminal._context_menu()
    assert calls == []
    menu.deleteLater()


# -- L2: a bookmark pins a history mode only when one was chosen --------------------------------


def test_sad_a_plain_shells_bookmark_pins_no_history_mode(window, home, monkeypatch):
    from PyQt6.QtWidgets import QDialog

    from ui.bookmark_edit_dialog import BookmarkEditDialog

    _pane, term = shell_beside(window, home)
    monkeypatch.setattr(BookmarkEditDialog, "exec", lambda d: QDialog.DialogCode.Accepted)
    term._btn_bookmark.click()
    pump()
    (entry,) = json.loads(BM._bookmarks_file().read_text(encoding="utf-8"))
    assert "history" not in entry


# -- L3: a newer version's shell fields are kept -------------------------------------------------


def test_happy_a_newer_versions_history_mode_and_display_keys_survive_a_save(home):
    from core.bookmarks import BookmarkManager

    entry = {"name": "New", "path": "", "backend_name": "Local", "profile_name": "local",
             "icon_name": "terminal", "color": "", "search": {}, "created": 1.0,
             "kind": "terminal", "history": "smart",
             "display": {"size": 12, "cursor": "block", "line_height": 1.2}}
    path = BM._bookmarks_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([entry]), encoding="utf-8")
    manager = BookmarkManager()
    (mark,) = manager.all()
    assert mark.history == "" and mark.display == {"size": 12}  # what this version uses
    manager.save()
    (saved,) = json.loads(path.read_text(encoding="utf-8"))
    assert saved["history"] == "smart"
    assert saved["display"] == entry["display"]


def _newer_entry():
    return {"name": "New", "path": "", "backend_name": "Local", "profile_name": "local",
            "icon_name": "terminal", "color": "", "search": {}, "created": 1.0,
            "kind": "terminal", "history": "smart",
            "display": {"cursor": "block", "line_height": 1.2}}


def _edited(home, choose):
    """A newer version's terminal bookmark through the edit dialog: *choose*
    (dialog) sets it; what is saved."""
    from core.bookmarks import BookmarkManager
    from ui.bookmark_edit_dialog import BookmarkEditDialog

    path = BM._bookmarks_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([_newer_entry()]), encoding="utf-8")
    manager = BookmarkManager()
    (mark,) = manager.all()
    dialog = BookmarkEditDialog(mark)
    try:
        choose(dialog)
        manager.update(0, dialog.result_bookmark())
    finally:
        dialog.deleteLater()
    (saved,) = json.loads(path.read_text(encoding="utf-8"))
    return saved


def test_edge_a_newer_versions_history_and_display_can_be_reset_here(home):
    """Release review 2 of 0.15.189 (Info): "As set for new shells" and an
    unticked display reset a newer version's values - they came back from
    the kept raw fields before."""
    def reset(dialog):
        dialog._history_combo.setCurrentIndex(dialog._history_combo.findData(""))
        dialog._display_check.setChecked(False)

    saved = _edited(home, reset)
    assert "history" not in saved and "display" not in saved, saved


def test_happy_an_untouched_edit_keeps_a_newer_versions_values(home):
    saved = _edited(home, lambda dialog: None)
    assert saved["history"] == "smart"
    assert saved["display"] == _newer_entry()["display"]


# -- L4: hovering a file pane while typing in a shell ---------------------------------------------


def test_sad_hover_never_takes_the_keyboard_from_a_shell_being_typed_in(window, home,
                                                                     monkeypatch):
    monkeypatch.setattr(PA, "activation_delay_ms", lambda: 60)
    pane, term = shell_beside(window, home)
    term.focus_terminal()
    pump()
    if not in_terminal(term):
        pytest.skip("this platform plugin gives no window the focus")
    PR.clock().note_key(Qt.Key.Key_L)  # typing a command
    move_through(window, centre_of(window, term), centre_of(window, pane))
    pump(0.25)
    PR.clock().note_key(Qt.Key.Key_S)
    assert in_terminal(term)


def test_sad_hover_never_takes_the_keyboard_from_a_file_list_being_typed_in(window, home,
                                                                          monkeypatch):
    """Release review 2 of 0.15.189, M1 - the mirror of L4: typing in a file
    list (type-ahead, Up, Enter), the pointer comes to rest on a shell: the
    list keeps the keyboard - the next Up + Enter never run the shell's last
    command."""
    monkeypatch.setattr(PA, "activation_delay_ms", lambda: 60)
    pane, term = shell_beside(window, home)
    pane._table.setFocus()
    pump()
    if not window.isActiveWindow() or not pane._table.hasFocus():
        pytest.skip("this platform plugin gives no window the focus")
    PR.clock().note_key(Qt.Key.Key_R)  # typing ahead in the list
    move_through(window, centre_of(window, pane), centre_of(window, term))
    pump(0.25)
    PR.clock().note_key(Qt.Key.Key_E)  # still typing
    assert not in_terminal(term)
    assert pane._table.hasFocus()


# -- L5: Ctrl / Alt in wheel reports; the 223-column limit ---------------------------------------


def test_happy_ctrl_and_alt_wheel_reach_the_program_with_their_bits():
    widget = _emulator()
    _feed(widget, b"\x1b[?1049h")
    _feed(widget, b"\x1b[?1000h\x1b[?1006h")  # (a later write: the program's own)
    _wheel(widget, +1, Qt.KeyboardModifier.ControlModifier)
    _wheel(widget, -1, Qt.KeyboardModifier.AltModifier)
    assert widget.sent == [b"\x1b[<80;1;1M", b"\x1b[<73;1;1M"]
    widget.deleteLater()


def test_edge_the_old_report_form_stops_at_column_223():
    widget = _emulator(2600, 200)
    font = widget.font()
    font.setPointSize(6)
    widget.setFont(font)
    widget._update_grid()
    if widget.screen.cols < 240:
        widget.deleteLater()
        pytest.skip("no room for 240 columns here")
    _feed(widget, b"\x1b[?1049h")
    _feed(widget, b"\x1b[?1000h")  # (a later write: the program's own)
    view = widget.viewport()
    _wheel(widget, +1, pos=QPoint(view.width() - 8, 4))
    (report,) = widget.sent
    assert report[:3] == b"\x1b[M" and report[4] == 32 + 223
    widget.deleteLater()


# -- L6: Reset Size goes to the size new shells start with ----------------------------------------


def test_sad_reset_size_goes_to_the_stored_default(window, home):
    from ui import terminal_display as TD

    TD.store_default({"size": 14})
    _pane, term = shell_beside(window, home)
    term._terminal.zoom_font(+4)
    menu = term._terminal._context_menu()
    display = next(a.menu() for a in menu.actions()
                   if a.menu() is not None and a.text().replace("&", "") == "Display")
    next(a for a in display.actions() if a.text().replace("&", "") == "Reset Size").trigger()
    assert term._terminal.font().pointSize() == 14
    menu.deleteLater()


# -- L7: Shift+click extends from the last click ---------------------------------------------------


def test_happy_shift_click_selects_from_the_last_click():
    widget = _emulator()
    _feed(widget, b"alpha beta gamma\r\nsecond row\r\n$ ")
    view = widget.viewport()
    QTest.mouseClick(view, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                     QPoint(6, 6))
    QTest.mouseClick(view, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.ShiftModifier,
                     QPoint(60, 6))
    APP.processEvents()
    selected = widget.textCursor().selectedText()
    assert selected.startswith("alph") or selected.startswith("lpha"), selected
    widget.deleteLater()


# -- L8: one rule for a display's values ----------------------------------------------------------


def test_edge_one_rule_for_a_display():
    from ui import terminal_display as TD
    from ui.terminal_widget import FONT_MAX_PT, FONT_MIN_PT

    for value in ({"font": "A\x7fB"}, {"size": FONT_MIN_PT - 1}, {"size": FONT_MAX_PT + 1},
                  {"size": FONT_MIN_PT, "font": "Mono", "theme": "Amber"}):
        assert TD.clean_display(value) == BM.clean_display(value)


# -- an empty group belongs to the folders, not to Shells --------------------------------------


def test_edge_an_empty_group_is_shown_among_the_folders_not_under_shells(window, home):
    from core.bookmarks import SECTION_FOLDERS, SECTION_SHELLS, in_section

    group = BookmarkGroup("Empty")
    assert not in_section(group, SECTION_SHELLS)
    assert in_section(group, SECTION_FOLDERS)
    manager = window._bookmark_manager
    manager.add_group("Empty")
    assert manager.add(Bookmark("Sh", "", profile_name="local", kind=KIND_TERMINAL))
    window._rebuild_bookmarks_menu()
    _tree_item(window, "Empty", False)
    with pytest.raises(AssertionError):
        _tree_item(window, "Empty", True)
    assert OL  # (the settings file of the fixture)
