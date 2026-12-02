"""The SQLite browser's fourth independent review: the window's findings for
axross 0.15.186 (local databases read and written, remote ones read-only).

Each test reproduces one finding (H3, M4-M10, L3, L4, L5, L7, L8, L10-L14)
through the real window offscreen, and failed before its fix. The
heartbeats of H4 (19 lines of 99,999 characters; twenty pastes building one
line) are in tests/test_sqlite_browser_heartbeat.py.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QMimeData, Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QFileDialog, QMessageBox, QToolButton  # noqa: E402

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_remote as SR  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, make_db, on_disk, open_window, pump, settle, wait_for)
from ui import sqlite_browser as UB  # noqa: E402

APP = app()


@pytest.fixture(autouse=True)
def settings(tmp_path, monkeypatch):
    from core import open_limits as OL

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "config" / "settings.json")
    monkeypatch.setattr(SR, "intent_dir", lambda: tmp_path / "intents", raising=False)


@pytest.fixture
def boxes(monkeypatch):
    return Boxes(monkeypatch)


@pytest.fixture
def windows():
    made = []
    yield made
    for window in made:
        close_window(window)


@pytest.fixture
def db(tmp_path):
    return make_db(tmp_path / "shop.db", customers=300)


@pytest.fixture
def window(db, windows, boxes):
    w = open_window(LocalFS(), db)
    windows.append(w)
    w._write_ok = True
    return w


def col(window, name: str) -> int:
    return window.grid.model.columns.index(name)


def remote(tmp_path, profile=None):
    server = RamFsSession()
    server.mkdir("/data")
    with server.open_write("/data/shop.db") as fh:
        fh.write(Path(make_db(tmp_path / "s.db", customers=5)).read_bytes())
    if profile is not None:
        server._axross_profile = profile
    return server


def paste(editor, text: str) -> None:
    mime = QMimeData()
    mime.setText(text)
    editor.insertFromMimeData(mime)


# -- H3: closing always closes ----------------------------------------------------------------


def test_sad_the_x_closes_while_the_sql_editor_has_the_focus(window):
    window.tabs.setCurrentWidget(window.sql_tab)
    window.activateWindow()
    window.sql_tab.editor.setFocus()
    pump(0.1)
    corner = window.findChild(QToolButton, "axCloseCorner")
    QTest.mouseClick(corner, Qt.MouseButton.LeftButton)
    pump(0.2)
    assert not window.isVisible() and window.link is None


def test_sad_the_window_managers_close_closes_or_keeps_a_whole_window(window, boxes):
    window.grid.set_cell(0, col(window, "name"), "mine")
    settle(window)
    window.tabs.setCurrentWidget(window.sql_tab)
    window.sql_tab.editor.setFocus()
    boxes.answers["Pending Changes"] = "Cancel"
    window.close()
    pump(0.1)
    # asked, kept - and still whole: its worker runs (no window left without it)
    assert window.isVisible() and window.link is not None and window.pending == 1
    window.sql_tab.editor.setFocus()
    boxes.answers["Pending Changes"] = "Discard Them"
    window.close()
    pump(0.1)
    assert not window.isVisible() and window.link is None


# -- L11: Escape -----------------------------------------------------------------------------


def test_sad_escape_empties_any_field_with_text_and_else_closes(window):
    window.activateWindow()
    for field in (window.tree_filter, window.goto_edit):
        field.setFocus()
        field.setText("cust")
        QTest.keyClick(field, Qt.Key.Key_Escape)
        pump(0.05)
        assert field.text() == "" and window.isVisible()
    window.tree_filter.setFocus()
    QTest.keyClick(window.tree_filter, Qt.Key.Key_Escape)
    pump(0.1)
    assert not window.isVisible()


# -- M6, L14: typed SQL is never lost -----------------------------------------------------------


def test_sad_a_long_paste_keeps_the_typed_script_and_close_asks(window, boxes):
    tab = window.sql_tab
    window.tabs.setCurrentWidget(tab)
    tab.editor.setPlainText("SELECT 1;\n")
    tab.editor.moveCursor(tab.editor.textCursor().MoveOperation.End)
    paste(tab.editor, "SELECT '" + "x" * 150_000 + "';")
    assert tab.aside is not None and tab.aside.startswith("SELECT 1;\nSELECT 'xxx")
    assert tab.has_unrun_script()
    boxes.answers["SQL Script Not Run"] = QMessageBox.StandardButton.No
    window.reject()
    assert window.isVisible()
    assert "150,0" in tab.aside_note.text() or "150.0" in tab.aside_note.text()
    assert "characters" in tab.aside_note.text()
    QTest.keyClick(tab.editor, "a")                     # into the preview: said (L14)
    assert "only shown here" in tab.summary.text()
    tab.discard_aside()
    assert tab.editor.toPlainText() == "SELECT 1;\n" and not tab.editor.isReadOnly()


def test_sad_a_history_pick_is_undoable_and_a_selection_run_keeps_the_rest_asked(window,
                                                                                 boxes):
    tab = window.sql_tab
    window.tabs.setCurrentWidget(tab)
    tab.history.entries = ["SELECT 2;"]
    tab._fill_history()
    tab.editor.setPlainText("SELECT 1; -- typed")
    tab._history_chosen(1)
    assert tab.editor.toPlainText() == "SELECT 2;"
    tab.editor.undo()
    assert tab.editor.toPlainText() == "SELECT 1; -- typed"
    tab.editor.clear()
    tab.editor.insertPlainText("SELECT 1;\nSELECT 3;")          # typed
    cursor = tab.editor.textCursor()
    cursor.setPosition(0)
    cursor.setPosition(9, cursor.MoveMode.KeepAnchor)
    tab.editor.setTextCursor(cursor)
    tab.run()
    wait_for(lambda: tab._running is None and not tab._collecting, 20, "the run")
    settle(window)
    assert tab.has_unrun_script()          # only the selection ran: the rest still counts


# -- M7, L12: the folded schema list --------------------------------------------------------------


def test_sad_the_folded_list_is_hidden_from_the_keys_and_ctrl_f_brings_it(window):
    window.resize(600, 500)
    pump(0.2)
    assert not window.schema_pane.isVisible() and not window.tree_filter.isVisible()
    chain, widget = [], window.mode_button
    for _ in range(400):
        widget = widget.nextInFocusChain()
        if widget is window.mode_button:
            break
        chain.append(widget)
    reachable = [w for w in chain if w.isVisible() and w.isEnabled()
                 and w.focusPolicy() & Qt.FocusPolicy.TabFocus]
    assert window.tree_filter not in reachable and window.tree not in reachable
    window._focus_filter()                                     # Ctrl+F
    pump(0.1)
    assert window.schema_pane.isVisible() and window.tree_filter.hasFocus() or \
        QApplication.focusWidget() is window.tree_filter


def test_sad_folding_by_width_keeps_the_users_choice(window):
    window.resize(1100, 600)
    pump(0.1)
    window.show_schema_list(False, chosen=True)               # the user folded it away
    window.resize(600, 600)
    pump(0.1)
    window.resize(1100, 600)
    pump(0.1)
    assert not window.schema_pane.isVisible()
    window.show_schema_list(True, chosen=True)
    window.resize(600, 600)
    pump(0.1)
    window.resize(1100, 600)
    pump(0.1)
    assert window.schema_pane.isVisible()
    assert window.splitter.handle(1).toolTip()


# -- M8, M9: a low window ---------------------------------------------------------------------


def test_sad_at_480_by_360_no_part_is_drawn_over_another(window, tmp_path, windows):
    window.resize(480, 360)
    window.tabs.setCurrentWidget(window.schema_page)
    settle(window)
    pump(0.2)
    views = (window.columns_view, window.keys_view, window.sql_view)
    for view in views:
        assert view.height() >= view.minimumHeight()
    rects = [v.geometry() for v in views]
    for first, second in zip(rects, rects[1:]):
        assert first.bottom() < second.top()
    window.tabs.setCurrentWidget(window.data_page)
    pump(0.2)
    assert window.grid.view.height() >= window.grid.view.minimumHeight() > 60


def test_sad_the_state_strip_is_two_lines_at_most_with_its_details(tmp_path, windows):
    window = open_window(remote(tmp_path), "/data/shop.db")
    windows.append(window)
    window.resize(480, 360)
    pump(0.2)
    strip = window.state_strip
    shown = strip.label.text()
    assert shown.count("\n") <= 1 and strip.details.isVisible()
    assert strip.label.height() >= strip.label.sizeHint().height()
    assert "Remote database" in strip.text()


# -- M10: one tab order ---------------------------------------------------------------------------


def test_sad_the_tab_order_reads_as_the_window_and_the_corners_come_last(window):
    chain, widget = [window.mode_button], window.mode_button
    for _ in range(600):
        widget = widget.nextInFocusChain()
        if widget is window.mode_button:
            break
        chain.append(widget)
    index = {id(w): i for i, w in enumerate(chain)}
    order = [window.tree_filter, window.tree, window.tabs, window.add_button, window.grid.view,
             window.sql_tab.editor, window.sql_tab.grid.view, window.stop_button]
    positions = [index[id(w)] for w in order]
    assert positions == sorted(positions)
    corners = [window.findChild(QToolButton, n) for n in
               ("axDockCorner", "axMaximizeCorner", "axCloseCorner")]
    assert all(index[id(c)] > index[id(window.stop_button)] for c in corners)


# -- M4, M5: mounts, and no file system call on the GUI thread ----------------------------------


def test_sad_a_database_on_an_mtp_mount_folder_opens_read_only_with_the_reason(tmp_path,
                                                                                windows):
    folder = tmp_path / "axross-mtp-a1b2c3d4" / "DCIM"
    folder.mkdir(parents=True)
    path = make_db(folder / "app.db", customers=5)
    window = open_window(LocalFS(), path)
    windows.append(window)
    assert window.read_only and window.locked
    assert "MTP" in window.state_strip.text() and "read-only" in window.state_strip.text()
    assert not window.mode_button.isVisible()


def test_sad_opening_makes_no_file_system_call_on_the_gui_thread(db, windows, monkeypatch):
    main = threading.main_thread()
    seen = []
    real_access = os.access

    def access(path, mode, *args, **kwargs):
        if threading.current_thread() is main:
            seen.append(path)
        return real_access(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "access", access)
    window = open_window(LocalFS(), db)
    windows.append(window)
    assert window._opened and not window.read_only
    assert seen == []


# -- L3: a file that cannot be written ------------------------------------------------------------


def test_sad_a_file_that_cannot_be_written_says_why_in_the_strip_and_on_an_edit(
        db, windows, boxes, monkeypatch):
    monkeypatch.setattr(SR, "local_writable", lambda path: False)
    window = open_window(LocalFS(), db)
    windows.append(window)
    assert window.read_only and "cannot be written" in window.state_strip.text()
    window.write(lambda session, _r: None)
    text = boxes.text_of("SQLite Browser")
    assert "cannot be written" in text and "Make Writable" not in text


# -- L4: the lock box once --------------------------------------------------------------------------


def test_sad_cancel_on_a_locked_database_is_the_end_of_it(window, boxes, db):
    other = sqlite3.connect(db, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    try:
        boxes.answers["Database Is Locked"] = QMessageBox.StandardButton.Cancel
        window.grid.set_cell(0, col(window, "name"), "blocked")
        settle(window)
    finally:
        other.execute("ROLLBACK")
        other.close()
    assert boxes.titles().count("Database Is Locked") == 1
    assert "SQLite Browser" not in boxes.titles()


# -- L5: a commit SQLite rolled back -----------------------------------------------------------------


def test_sad_changes_sqlite_drops_at_commit_come_back_as_a_script(window, boxes, monkeypatch):
    window.grid.set_cell(0, col(window, "name"), "mine")
    settle(window)

    def full(session):
        session.changes = []
        raise SB.TransactionLost("The statement failed (database or disk is full)")

    monkeypatch.setattr(SB.Session, "commit", full)
    window.commit()
    settle(window)
    tab = window.sql_tab
    assert "Changes Kept as a Script" in boxes.titles()
    assert "UPDATE" in tab.editor.toPlainText() and "'mine'" in tab.editor.toPlainText()


# -- L7, Save a Copy: never onto the open database -----------------------------------------------


def test_sad_an_export_onto_the_open_database_is_refused(window, boxes, db):
    window.tree.setCurrentIndex(window.tree_model.find("table", "customers"))
    settle(window)
    before = Path(db).read_bytes()
    window.export_to(db, {"scope": "dump", "format": "sql"}, None, None)
    settle(window)
    assert "open in this window" in boxes.text_of("SQLite Browser")
    assert Path(db).read_bytes() == before


def test_happy_save_a_copy_holds_the_pending_changes(window, tmp_path, monkeypatch):
    window.grid.set_cell(0, col(window, "name"), "mine")
    settle(window)
    dest = tmp_path / "copy.sqlite"
    monkeypatch.setattr(QFileDialog, "getSaveFileName",
                        staticmethod(lambda *a, **k: (str(dest), "")))
    window.save_copy()
    settle(window)
    assert on_disk(dest, "SELECT name FROM customers WHERE id = 1") == [("mine",)]
    assert window.pending == 1 and "Saved a copy" in window.status.text()


# -- L8: a production remote database ----------------------------------------------------------------


def test_sad_a_production_remote_window_names_the_right_way_out(tmp_path, windows):
    class Profile:
        production, name, host, protocol = True, "prod", "db1", "sftp"

    window = open_window(remote(tmp_path, Profile()), "/data/shop.db")
    windows.append(window)
    text = window.state_strip.text()
    assert "Production" in text and "Remote database" in text
    assert "production flag off" not in text


# -- L10: one writable window per file -----------------------------------------------------------------


def test_sad_a_file_is_written_by_one_window_at_a_time(db, windows, boxes):
    writer = UB.open_sqlite_browser(LocalFS(), db)
    windows.append(writer)
    settle(writer)
    look = UB.open_sqlite_browser(LocalFS(), db, read_only=True)
    windows.append(look)
    settle(look)
    assert look is not writer and look.read_only
    look.toggle_read_only()                                    # Make Writable
    settle(look)
    assert look.read_only and "another window" in boxes.text_of("SQLite Browser")
    again = UB.open_sqlite_browser(LocalFS(), db)
    assert again is writer


# -- L13: the small flaws -------------------------------------------------------------------------------


def test_sad_go_to_leaves_with_its_label_and_dead_buttons_are_not_shown(window, tmp_path,
                                                                       windows):
    for width in (1100, 900, 760, 600, 480):
        window.resize(width, 600)
        pump(0.1)
        assert window.goto_label.isVisible() == window.goto_edit.isVisible()
    names = {bar.more.accessibleName() for bar in (window.top_bar, window.data_bar,
                                                   window.schema_bar, window.changes_bar,
                                                   window.database_bar)}
    assert len(names) == 5
    locked = open_window(remote(tmp_path), "/data/shop.db")
    windows.append(locked)
    locked.resize(1100, 600)
    pump(0.1)
    for button in (locked.add_button, locked.delete_button, locked.undo_button,
                   locked.commit_button2, locked.rename_table_button):
        assert not button.isVisibleTo(locked)


# -- M1: no false "File Replaced" ------------------------------------------------------------------


def test_sad_touch_chmod_and_a_hard_link_are_no_replaced_file(window, boxes, db, tmp_path):
    window.grid.set_cell(0, col(window, "name"), "mine")
    settle(window)
    os.utime(db)
    os.chmod(db, os.stat(db).st_mode)
    os.link(db, tmp_path / "hard.db")
    pump(3.6)                        # (the old look came every 3 s)
    settle(window)
    assert "File Replaced" not in boxes.titles() and window.pending == 1
    window.commit()
    settle(window)
    assert window.pending == 0 and "File Replaced" not in boxes.titles()
    assert on_disk(db, "SELECT name FROM customers WHERE id = 1") == [("mine",)]
