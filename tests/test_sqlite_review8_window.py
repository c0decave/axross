"""The SQLite browser's eighth independent review: the window's findings
for axross 0.15.186.

Each test reproduces one finding (U1-U9, A1, A3, A8, S1) through the real
window offscreen, and failed before its fix. The principle behind U1-U3:
an action takes its rows when it is asked for - by key and what was read -
and finds them again when it runs, after any question, menu or reload; and
what was typed is never lost.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QItemSelectionModel  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMenu, QMessageBox  # noqa: E402

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_remote as SR  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, make_db, open_window, pump, settle, wait_for)

APP = app()
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def settings(tmp_path, monkeypatch):
    from core import open_limits as OL
    from core import sqlite_settings as SS

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "config" / "settings.json")
    monkeypatch.setattr(SR, "intent_dir", lambda: tmp_path / "intents", raising=False)
    monkeypatch.setattr(SS, "backup_before_write", lambda: False)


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
    return make_db(tmp_path / "shop.db", customers=30)


def opened(windows, path, table: str):
    w = open_window(LocalFS(), path)
    windows.append(w)
    w._write_ok = True
    w.tree.setCurrentIndex(w.tree_model.find("table", table))
    settle(w)
    return w


@pytest.fixture
def window(db, windows, boxes):
    return opened(windows, db, "customers")


def col(window, name: str) -> int:
    return window.grid.model.columns.index(name)


def in_session(window, sql):
    out = []
    window.submit(lambda s, _r: s._all(sql), out.append)
    settle(window)
    return out[0]


def sorted_with_a_reload_queued(window):
    """The grid sorted by name, and a Duplicate queued behind a slow read:
    when it lands, the grid is read again and row 5 is another row."""
    grid = window.grid
    grid._header_clicked(col(window, "name"))
    settle(window)
    window.submit(lambda s, r: time.sleep(0.8), label="busy")
    grid.view.setCurrentIndex(grid.model.index(1, 0))
    grid.duplicate_row()
    return grid


# -- U1: Delete Rows across its question ------------------------------------------------------


def test_sad_delete_rows_deletes_the_row_selected_when_asked(window, monkeypatch):
    grid = sorted_with_a_reload_queued(window)
    grid.view.clearSelection()
    grid.view.selectionModel().select(grid.model.index(5, 0),
                                      QItemSelectionModel.SelectionFlag.Select
                                      | QItemSelectionModel.SelectionFlag.Rows)
    meant = grid.model.keys[5]

    def confirm(_title, _question):
        pump(1.5)                       # the question is read; the Duplicate lands meanwhile
        return True

    monkeypatch.setattr(window, "confirm", confirm)
    grid.delete_rows()
    settle(window)
    assert grid.model.keys[5] != meant                   # the grid was read again
    gone = in_session(window, f"SELECT count(*) FROM customers WHERE id = {meant[0]}")
    assert gone == [(0,)]
    assert in_session(window, "SELECT count(*) FROM customers") == [(30,)]  # 30 + 1 - 1


# -- U3: the mouse context menu across a reload -----------------------------------------------


@pytest.mark.parametrize("action", ["Open Cell…", "Filter by This Value"])
def test_sad_the_context_menu_acts_on_the_row_it_was_opened_on(window, monkeypatch, action):
    grid = sorted_with_a_reload_queued(window)
    name = col(window, "name")
    meant = grid.model.value(5, name)

    def exec_(menu, *_args):
        pump(1.5)                        # the menu is open; the Duplicate lands
        for item in menu.actions():
            if item.text() == action:
                item.trigger()

    monkeypatch.setattr(QMenu, "exec", exec_)
    opened_on = []
    grid.cell_opened.disconnect()
    grid.cell_opened.connect(lambda index: opened_on.append(
        grid.model.value(index.row(), name)))
    grid.view.setCurrentIndex(grid.model.index(5, name))
    grid._context_menu(grid.view.visualRect(grid.model.index(5, name)).center())
    settle(window)
    if action == "Open Cell…":
        assert grid.model.value(5, name) != meant       # another row is there now
        assert opened_on == [meant]
    else:
        assert grid.filters.texts[name] == f"='{meant}'"


# -- U2: the cell window after an earlier edit of its row ------------------------------------


def stamped(tmp_path, windows) -> object:
    path = str(tmp_path / "stamp.db")
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT UNIQUE, v TEXT, stamp INT DEFAULT 0);"
        + "".join(f"INSERT INTO t(id, a, v) VALUES ({i}, 'a{i}', 'v{i}');" for i in range(1, 6))
        + "CREATE TRIGGER s AFTER UPDATE OF a ON t BEGIN "
          "UPDATE t SET stamp = stamp + 1 WHERE id = new.id; END;")
    conn.commit()
    conn.close()
    return opened(windows, path, "t")


def open_cells():
    from ui.sqlite_dialogs import CellDialog

    return [w for w in QApplication.topLevelWidgets()
            if isinstance(w, CellDialog) and w.isVisible()]


def test_sad_the_cell_window_stores_after_an_earlier_edit_and_its_trigger_landed(
        tmp_path, windows, boxes):
    from ui.sqlite_dialogs import CellDialog

    window = stamped(tmp_path, windows)
    grid = window.grid
    window.submit(lambda s, r: time.sleep(0.6), label="busy")
    grid.set_cell(0, col(window, "a"), "A-EDIT")         # on its way; its trigger stamps
    dialog = CellDialog(grid, 0, col(window, "v"), window)
    settle(window)                                       # it landed: the grid has the stamp
    dialog.text.setPlainText("TYPED")
    dialog.apply()
    settle(window)
    assert in_session(window, "SELECT a, v, stamp FROM t WHERE id = 1") == [
        ("A-EDIT", "TYPED", 1)]
    assert not any("another program changed" in text for _t, text in boxes.shown)


def test_sad_the_typed_text_comes_back_when_the_row_changed_under_the_window(
        tmp_path, windows, boxes):
    from ui.sqlite_dialogs import CellDialog

    window = stamped(tmp_path, windows)
    grid = window.grid
    window.submit(lambda s, r: time.sleep(0.6), label="busy")
    grid.set_cell(0, col(window, "a"), "A-EDIT")         # its trigger stamps the row
    dialog = CellDialog(grid, 0, col(window, "v"), window)
    dialog.text.setPlainText("TYPED")
    dialog.apply()                                       # before the edit was answered
    settle(window)
    again = open_cells()
    assert again, "the typed text was lost"
    assert again[-1].text.toPlainText() == "TYPED"
    assert "stamp" in again[-1].note.text()              # what differs is said
    again[-1].apply()
    settle(window)
    assert in_session(window, "SELECT v FROM t WHERE id = 1") == [("TYPED",)]
    for d in open_cells():
        d.close()


def test_sad_a_failed_earlier_edit_does_not_refuse_the_cell_window(tmp_path, windows, boxes):
    from ui.sqlite_dialogs import CellDialog

    window = stamped(tmp_path, windows)
    grid = window.grid
    window.submit(lambda s, r: time.sleep(0.6), label="busy")
    grid.set_cell(3, col(window, "a"), "a1")             # will fail: UNIQUE
    dialog = CellDialog(grid, 3, col(window, "v"), window)
    settle(window)
    dialog.text.setPlainText("STORED")
    dialog.apply()
    settle(window)
    assert in_session(window, "SELECT v FROM t WHERE id = 4") == [("STORED",)]


# -- U4, U5, A8: what the cell window keeps and takes -------------------------------------------


def text_table(tmp_path, windows, value: str):
    path = str(tmp_path / "chars.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT)")
    conn.execute("INSERT INTO t(a) VALUES (?)", (value,))
    conn.commit()
    conn.close()
    return opened(windows, path, "t")


@pytest.mark.parametrize("char", ["\ufdd0", "\ufdd1"])
def test_sad_text_the_editor_cannot_keep_is_told_by_a_round_trip(tmp_path, windows, boxes,
                                                                  char):
    from ui.sqlite_dialogs import CellDialog

    window = text_table(tmp_path, windows, f"a{char}b")
    dialog = CellDialog(window.grid, 0, col(window, "a"), window)
    assert dialog.text.isReadOnly() and not dialog.apply_button.isEnabled()
    dialog.apply()
    settle(window)
    assert in_session(window, "SELECT a FROM t") == [(f"a{char}b",)]
    dialog.deleteLater()


def test_sad_such_a_text_can_still_be_set_to_null_and_the_note_says_how(tmp_path, windows,
                                                                       boxes):
    from ui.sqlite_dialogs import CellDialog

    window = text_table(tmp_path, windows, "a\r\nb")
    dialog = CellDialog(window.grid, 0, col(window, "a"), window)
    assert "from a file" not in dialog.note.text() and "SQL editor" in dialog.note.text()
    dialog.store_combo.setCurrentIndex(dialog.store_combo.findData("null"))
    assert dialog.apply_button.isEnabled()
    dialog.apply()
    settle(window)
    assert in_session(window, "SELECT a FROM t") == [(None,)]


@pytest.mark.parametrize("text", ["1e999", "-1e999", "9" * 400])
def test_sad_a_real_too_large_for_sqlite_is_refused(window, text):
    from ui.sqlite_dialogs import CellDialog

    dialog = CellDialog(window.grid, 0, col(window, "balance"), window)
    dialog.store_combo.setCurrentIndex(dialog.store_combo.findData("real"))
    dialog.text.setPlainText(text)
    with pytest.raises(SB.BrowserError):
        dialog.typed_value()
    dialog.deleteLater()


# -- U6: a view's row is found again without a long turn -----------------------------------------


def test_sad_finding_a_views_row_again_takes_no_long_turn():
    from tests.markdown_heartbeat import machine_factor
    from ui.sqlite_grid import DataGrid

    class Host:
        read_only = False

        def __getattr__(self, _name):
            return lambda *a, **k: None

    grid = DataGrid(Host())
    model = grid.model
    columns = 1000
    model.columns = [f"c{i}" for i in range(columns)]
    model.decls = [""] * columns
    model.rows = [[f"v{r}-{i}" for i in range(columns)] for r in range(10_000)]
    model.keys = [None] * 10_000
    model.extras = [[] for _ in range(10_000)]
    try:
        old = (grid._generation - 1, model.layout)        # taken before a reload
        missing = (None, (list(model.columns), ["x"] * columns), old, grid._place())
        began = time.perf_counter()
        assert grid.find_anchor(missing, 5) is None
        spent = time.perf_counter() - began
        far = (None, model.original(9_000), old, grid._place())
        assert grid.find_anchor(far, 5) == 9_000
    finally:
        grid.deleteLater()
    assert spent < 0.2 * machine_factor(), f"{spent * 1000:.0f} ms on the GUI thread"


# -- A1 in the window: changes SQLite dropped during a read ----------------------------------------


def test_sad_changes_lost_in_a_read_are_said_and_offered_as_a_script(window, boxes):
    window.grid.set_cell(0, col(window, "city"), "LOST-EDIT")
    settle(window)
    assert window.pending == 1

    def read_that_loses_them(session, _request):
        with SB.trusted(session.guard):
            session.conn.execute("ROLLBACK")      # as SQLite does on "out of memory"
        return 1

    window.submit(read_that_loses_them, lambda _v: None)
    settle(window)
    assert window.pending == 0
    assert "Changes Kept as a Script" in boxes.titles()
    kept = window.sql_tab.aside or window.sql_tab.editor.toPlainText()
    assert "LOST-EDIT" in kept


# -- A3 in the window: a WAL database only looked at --------------------------------------------


def test_sad_a_wal_database_only_looked_at_is_not_opened_immutable(tmp_path, windows, boxes):
    path = str(tmp_path / "w.db")
    conn = sqlite3.connect(path)
    conn.executescript("PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v);"
                       "INSERT INTO t(v) VALUES (1), (2);")
    conn.commit()
    conn.close()
    window = open_window(LocalFS(), path, read_only=True)
    windows.append(window)
    window.tree.setCurrentIndex(window.tree_model.find("table", "t"))
    settle(window)
    assert not window.immutable
    other = sqlite3.connect(path)
    other.execute("INSERT INTO t(v) VALUES (3)")
    other.commit()
    other.close()
    window.grid.reload()
    settle(window)
    assert window.grid.model.rowCount() == 3                # another program's row: seen
    close_window(windows.pop())


def test_happy_a_window_that_only_looked_at_a_wal_database_leaves_no_logs(tmp_path, windows,
                                                                       boxes):
    path = str(tmp_path / "w.db")
    conn = sqlite3.connect(path)
    conn.executescript("PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v);"
                       "INSERT INTO t(v) VALUES (1), (2);")
    conn.commit()
    conn.close()
    window = open_window(LocalFS(), path, read_only=True)
    windows.append(window)
    window.tree.setCurrentIndex(window.tree_model.find("table", "t"))
    settle(window)
    assert window.grid.model.rowCount() == 2
    close_window(windows.pop())
    wait_for(lambda: not os.path.exists(path + "-shm"), 10, "the logs it made")
    assert not os.path.exists(path + "-wal")


# -- U8: words and counters ---------------------------------------------------------------------


def test_sad_ctrl_s_with_only_a_failing_queued_change_never_says_0_committed(window, boxes):
    window.submit(lambda s, r: time.sleep(0.6), label="busy")
    window.grid.set_cell(1, col(window, "id"), 1)        # will fail: the key is taken
    window.commit()
    settle(window)
    assert "0 changes committed" not in window.status.text()


def test_sad_the_close_question_and_the_switch_name_a_change_on_its_way(window, boxes):
    window.submit(lambda s, r: time.sleep(1.0), label="slow")
    pump(0.05)
    window.grid.set_cell(0, col(window, "name"), "EDITED")
    pump(0.05)
    boxes.answers["Pending Changes"] = "Cancel"
    window.reject()
    pump(0.1)
    said = boxes.text_of("Pending Changes")
    assert "still being made" in said and "either" not in said    # nothing before it
    window.toggle_read_only()
    assert "still being made" in boxes.text_of("SQLite Browser")
    settle(window)


# -- S1: a change across the "No Backup" question ------------------------------------------------


def test_sad_a_change_waiting_behind_the_no_backup_question_is_counted(window, boxes,
                                                                      monkeypatch):
    from PyQt6.QtCore import QTimer

    seen = []

    def confirm(_title, _question):
        # the answer "go on without a backup" - and the worker busy meanwhile: what is
        # counted while skip_backup is on its way, before the change is queued again
        window.submit(lambda s, r: time.sleep(0.5), label="busy")
        QTimer.singleShot(0, lambda: seen.append(window.changes_waiting))
        return True

    monkeypatch.setattr(window, "confirm", confirm)
    tries = []

    def fn(session, _request):
        if not tries:
            tries.append(1)
            raise SB.BackupFailed("no room for the backup")
        return session.update_cell(session.describe("customers"), (1,), "name", "NOBACKUP")

    window.write(fn, label="a change")
    wait_for(lambda: seen, 10, "the question")
    assert seen == [1]                       # a Close now asks (review 8, S1)
    settle(window)
    assert window.pending == 1


# -- U7, U9: German words and the handbook ------------------------------------------------------


def test_sad_the_new_words_have_german_ones():
    german = json.loads((ROOT / "resources" / "i18n" / "de.json").read_text("utf-8"))
    assert SB._out_of_memory() in german                 # (review 8, U7: it had none)
    for text in ("This read needed more memory than SQLite may hold here ({limit}): it was "
                 "stopped. Nothing was changed by it.",
                 "Nothing was committed: {error}", "Not stored: {reason}",
                 "Apply stores the typed text now.", "The row now: {changes}",
                 "Nothing was committed: no change was pending."):
        assert text in german, text
    assert any(key.startswith("Another program wrote the database since it was opened")
               for key in german)


def test_sad_the_handbook_names_what_the_window_offers():
    usage = (ROOT / "docs" / "USAGE.md").read_text("utf-8")
    for words in ("Undo Last", "Sort by This Column", "empty file"):
        assert words in usage, words
