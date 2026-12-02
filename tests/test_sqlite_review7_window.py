"""The SQLite browser's seventh independent review: the window's findings
for axross 0.15.186.

Each test reproduces one finding (H1, M1, M2, M5, M7, M8, L5, L9-L12)
through the real window offscreen, and failed before its fix.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtGui import QContextMenuEvent  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMenu, QMessageBox  # noqa: E402

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_remote as SR  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, make_db, on_disk, open_window, pump, settle)
from ui import sqlite_browser as UB  # noqa: E402

APP = app()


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


@pytest.fixture
def window(db, windows, boxes):
    w = open_window(LocalFS(), db)
    windows.append(w)
    w._write_ok = True
    w.tree.setCurrentIndex(w.tree_model.find("table", "customers"))
    settle(w)
    return w


def col(window, name: str) -> int:
    return window.grid.model.columns.index(name)


def in_session(window, sql):
    out = []
    window.submit(lambda s, _r: s._all(sql), out.append)
    settle(window)
    return out[0]


# -- H1: the cell window writes the row it was opened on -----------------------------------------


def test_sad_the_cell_window_writes_its_own_row_after_the_grid_was_read_again(window):
    from ui.sqlite_dialogs import CellDialog

    grid = window.grid
    grid._header_clicked(col(window, "name"))           # sorted by name
    settle(window)
    target = grid.model.keys[5]
    window.submit(lambda s, r: time.sleep(0.8), label="busy")
    grid.view.setCurrentIndex(grid.model.index(1, 0))
    grid.duplicate_row()                                 # queued; the grid is read again after
    dialog = CellDialog(grid, 5, col(window, "city"), window)
    settle(window)
    assert grid.model.keys[5] != target                  # row 5 is another row now
    dialog.text.setPlainText("WRITTEN-HERE")
    dialog.apply()
    settle(window)
    assert in_session(window, "SELECT id FROM customers WHERE city = 'WRITTEN-HERE'") == [
        target]


def test_sad_the_cell_window_refuses_a_row_that_is_gone(window, boxes):
    from ui.sqlite_dialogs import CellDialog

    grid = window.grid
    dialog = CellDialog(grid, 3, col(window, "city"), window)
    grid.view.selectRow(3)
    boxes.answers["Delete Rows"] = QMessageBox.StandardButton.Yes
    grid.delete_rows()
    settle(window)
    dialog.text.setPlainText("NOWHERE")
    dialog.apply()
    settle(window)
    assert "no longer shown" in boxes.text_of("SQLite Browser")
    assert in_session(window, "SELECT count(*) FROM customers WHERE city = 'NOWHERE'") == [(0,)]


# -- M7: untouched text is kept ------------------------------------------------------------------------


def test_sad_the_cell_window_never_rewrites_text_it_did_not_change(tmp_path, windows, boxes):
    path = str(tmp_path / "t.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT, b TEXT)")
    conn.execute("INSERT INTO t(a, b) VALUES (?, ?)", ("a\r\nb\xa0c d", "plain"))
    conn.commit()
    conn.close()
    window = open_window(LocalFS(), path)
    windows.append(window)
    window._write_ok = True
    window.tree.setCurrentIndex(window.tree_model.find("table", "t"))
    settle(window)
    from ui.sqlite_dialogs import CellDialog

    odd = CellDialog(window.grid, 0, col(window, "a"), window)
    assert odd.text.isReadOnly() and not odd.apply_button.isEnabled()
    plain = CellDialog(window.grid, 0, col(window, "b"), window)
    plain.apply()                                        # untouched
    settle(window)
    assert window.pending == 0
    for dialog in (odd, plain):
        dialog.deleteLater()


def test_sad_numbers_typed_into_the_cell_window_are_numbers_as_sqlite_writes_them(window):
    from ui.sqlite_dialogs import CellDialog

    dialog = CellDialog(window.grid, 0, col(window, "balance"), window)
    for kind, text in (("real", "nan"), ("real", "inf"), ("integer", "1_000"),
                       ("integer", "١٢")):
        dialog.store_combo.setCurrentIndex(dialog.store_combo.findData(kind))
        dialog.text.setPlainText(text)
        with pytest.raises(SB.BrowserError):
            dialog.typed_value()
    dialog.deleteLater()


# -- M1: a change on its way counts -------------------------------------------------------------------


def test_sad_close_and_commit_count_a_change_still_on_its_way(window, boxes, db):
    window.submit(lambda s, r: time.sleep(1.0), label="slow")
    pump(0.05)
    window.grid.set_cell(0, col(window, "name"), "EDITED")      # queued behind it
    pump(0.05)
    boxes.answers["Pending Changes"] = "Cancel"
    window.reject()
    pump(0.1)
    assert "Pending Changes" in boxes.titles() and window.isVisible()
    window.commit()                                              # Ctrl+S
    settle(window)
    assert on_disk(db, "SELECT name FROM customers WHERE id = 1") == [("EDITED",)]


# -- M2: the switch of a read-write window -----------------------------------------------------------


def test_sad_a_read_write_window_offers_make_read_only(window):
    assert not window.read_only and window.top_bar._wanted(window.mode_button)
    assert window.mode_button.text() == "Make Read-only"


# -- M5: a CREATE of many lines -------------------------------------------------------------------------


def test_sad_a_create_statement_of_many_lines_is_cut(window):
    window._set_sql("CREATE VIEW v AS SELECT 1 /*" + "\n" * 200_000 + "*/")
    assert window.sql_view.document().blockCount() <= UB.SQL_LINES + 2


# -- M8: a context menu from the keyboard ------------------------------------------------------------


def test_sad_the_keyboard_context_menu_acts_on_the_current_cell(window, monkeypatch):
    grid = window.grid
    seen = []

    def fake_exec(menu, *_a, **_k):
        for action in menu.actions():
            seen.append(action.text())
            if action.text() == "Filter by This Value":
                action.trigger()

    monkeypatch.setattr(QMenu, "exec", fake_exec)
    target = grid.model.index(2, col(window, "name"))
    wanted = grid.model.value(2, col(window, "name"))
    grid.view.setCurrentIndex(target)
    rect = grid.view.visualRect(target)
    pos = rect.center()
    QApplication.sendEvent(grid.view, QContextMenuEvent(QContextMenuEvent.Reason.Keyboard, pos,
                                                        grid.view.mapToGlobal(pos)))
    pump(0.1)
    assert any(wanted in text for text in grid.filters.texts.values()), grid.filters.texts
    assert "Sort by This Column" in seen                          # sorting from the keys (L12)


# -- L5, L9: nothing written by a look ----------------------------------------------------------------


def test_sad_a_wal_database_only_looked_at_gets_no_log_files(tmp_path, windows):
    path = make_db(tmp_path / "w.db", customers=5)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.close()
    before = sorted(os.listdir(tmp_path))
    window = open_window(LocalFS(), path, read_only=True)
    windows.append(window)
    close_window(window)
    pump(0.3)
    assert sorted(os.listdir(tmp_path)) == before


def test_sad_an_empty_file_is_no_database_until_asked(tmp_path, windows, boxes):
    path = tmp_path / "empty.db"
    path.write_bytes(b"")
    window = open_window(LocalFS(), str(path))
    windows.append(window)
    assert window.read_only and "empty" in window.state_strip.text()
    assert path.stat().st_size == 0


# -- L10: a refused Add Row keeps what was typed --------------------------------------------------------


def test_sad_a_refused_new_row_comes_back_with_what_was_typed(window, boxes, monkeypatch):
    from ui import sqlite_dialogs as D

    opened = []

    class Recorder:
        def __init__(self, info, parent=None, values=None):
            opened.append(dict(values or {}))
            self._values = {"id": 1, "name": "dup"} if len(opened) == 1 else {}

        def exec(self):
            return 1 if len(opened) == 1 else 0

        def values(self):
            return self._values

        def deleteLater(self):
            pass

    monkeypatch.setattr(D, "RowDialog", Recorder)
    window.add_row()
    settle(window)
    assert len(opened) == 2 and opened[1] == {"id": 1, "name": "dup"}


# -- L12: NULL is said apart from 'NULL' ---------------------------------------------------------------


def test_happy_null_is_spoken_apart_from_the_text_null(window):
    model = window.grid.model
    index = model.index(0, col(window, "notes"))
    model.rows[0][index.column()] = None
    assert model.data(index, Qt.ItemDataRole.AccessibleTextRole) == "NULL, no value"
    model.rows[0][index.column()] = "NULL"
    assert model.data(index, Qt.ItemDataRole.AccessibleTextRole) != "NULL, no value"
    assert window.tabs.accessibleName()
