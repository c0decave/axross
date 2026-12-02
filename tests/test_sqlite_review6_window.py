"""The SQLite browser's sixth independent review: the window's findings for
axross 0.15.186.

Each test reproduces one finding (H1, M1, L1, L4, L7, N1-N4, N6, N7)
through the real window offscreen, and failed before its fix.
"""

from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_remote as SR  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, make_db, on_disk, open_window, settle, wait_for)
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


# -- H1: schema values are cut before anything looks at them -----------------------------------


def test_sad_a_huge_default_is_cut_before_it_reaches_a_list(window):
    model = UB.RowsModel(["a"])
    model.set_rows([["x" * 25_000_000]])
    assert len(model.rows[0][0]) <= UB.LIST_VALUE + 1
    window._set_sql("CREATE TABLE t(a DEFAULT '" + "y" * 1_000_000 + "')")
    lines = window.sql_view.toPlainText().split("\n")
    assert max(len(line) for line in lines) <= UB.SQL_LINE + 2 and "shortened" in lines[-1]


# -- M1: a change larger than the memory kept for it is said ----------------------------------------


def test_sad_a_change_that_spilled_is_said_in_the_state_strip(window, boxes, monkeypatch):
    monkeypatch.setattr(SB, "SPILL_BYTES", 64 * 1024)
    boxes.answers["Run Script"] = QMessageBox.StandardButton.Yes
    tab = window.sql_tab
    window.tabs.setCurrentWidget(tab)
    tab.editor.setPlainText("UPDATE customers SET notes = hex(randomblob(3000));")
    tab.run()
    wait_for(lambda: window.pending == 1, 30, "the change")
    settle(window)
    assert "larger than the memory" in window.state_strip.text()
    boxes.answers["Revert"] = QMessageBox.StandardButton.Yes
    window.revert()
    settle(window)
    assert "larger than the memory" not in window.state_strip.text()


# -- L1: an export onto another window's database --------------------------------------------------


def test_sad_an_export_onto_another_windows_database_is_refused(window, windows, boxes,
                                                                tmp_path):
    other = make_db(tmp_path / "other.db", customers=9)
    second = open_window(LocalFS(), other)
    windows.append(second)
    window.tree.setCurrentIndex(window.tree_model.find("table", "customers"))
    settle(window)
    window.export_to(other, {"scope": "table", "format": "csv", "delimiter": ",",
                             "header": True}, window.grid, window.info)
    settle(window)
    assert "another window" in boxes.text_of("SQLite Browser")
    assert on_disk(other, "SELECT count(*) FROM customers") == [(9,)]


# -- L4: Refresh fetches a working copy again ---------------------------------------------------------


def test_sad_refresh_of_a_working_copy_reads_the_file_there_anew(tmp_path, windows, boxes):
    server = RamFsSession()
    server.mkdir("/data")
    with server.open_write("/data/shop.db") as fh:
        fh.write(Path(make_db(tmp_path / "s.db", customers=5)).read_bytes())
    window = open_window(server, "/data/shop.db")
    windows.append(window)
    newer = make_db(tmp_path / "newer.db", customers=8)
    with server.open_write("/data/shop.db") as fh:
        fh.write(Path(newer).read_bytes())
    window.refresh()
    wait_for(lambda: window._opened, 30, "the copy fetched again")
    settle(window)
    window.tree.setCurrentIndex(window.tree_model.find("table", "customers"))
    settle(window)
    assert window.grid.total == 8


# -- L7: a stale "locked" ---------------------------------------------------------------------------


def test_sad_the_locked_note_goes_with_the_next_outcome(window, boxes, db):
    other = sqlite3.connect(db, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    boxes.answers["Database Is Locked"] = QMessageBox.StandardButton.Cancel
    window.grid.set_cell(0, col(window, "name"), "blocked")
    settle(window)
    other.execute("ROLLBACK")
    other.execute("UPDATE customers SET name = 'theirs' WHERE id = 2")
    other.close()
    assert window.status.text() == "Not changed: the database is locked."
    window.grid.set_cell(1, col(window, "name"), "mine")       # refused: the row changed
    settle(window)
    assert window.status.text() != "Not changed: the database is locked."


# -- N1-N4, N6, N7 ---------------------------------------------------------------------------------------


def test_sad_keys_focus_and_tick_boxes(window):
    from ui.sqlite_dialogs import CellDialog, ColumnsDialog

    chain, widget = [window.mode_button], window.mode_button
    for _ in range(600):
        widget = widget.nextInFocusChain()
        if widget is window.mode_button:
            break
        chain.append(widget)
    index = {id(w): i for i, w in enumerate(chain)}
    assert index[id(window.info_scroll)] < index[id(window.integrity_button)]     # N1
    assert ":focus" in window.styleSheet()                                         # N2
    columns = ColumnsDialog(["a", "b"], ["a"], window)
    assert "indicator" in columns.list.styleSheet()                                # N3
    window.tree.setCurrentIndex(window.tree_model.find("table", "customers"))
    settle(window)
    cell = CellDialog(window.grid, 0, col(window, "name"), window)
    assert cell.text.tabChangesFocus()                                             # N4
    for dialog in (columns, cell):
        dialog.deleteLater()


def test_sad_opening_shows_no_edit_button(db, windows, boxes):
    window = UB.SqliteBrowserWindow(LocalFS(), db, None)
    windows.append(window)
    window.show()
    assert not window._mode_known
    assert not window.add_button.isVisible() and not window.undo_button.isVisibleTo(window)
    window.start()
    settle(window)
    assert window.add_button.isVisibleTo(window)


def test_happy_qt_words_follow_the_language_where_qt_has_them(monkeypatch):
    from PyQt6.QtCore import QLibraryInfo, QTranslator

    from core import i18n

    folder = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
    if not QTranslator().load("qtbase_de", folder):
        pytest.skip("Qt's German translation is not in this installation")
    app_ = QApplication.instance()
    monkeypatch.setattr(app_, "_ax_qt_own", None, raising=False)
    monkeypatch.setattr(i18n.active(), "language", "de", raising=False)
    UB.qt_words_in_language()
    try:
        assert app_._ax_qt_own and QApplication.translate("QFileDialog", "&Open") != "&Open"
    finally:
        for own in app_._ax_qt_own:
            app_.removeTranslator(own)
