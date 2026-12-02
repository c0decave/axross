"""The SQLite browser's first independent review: the window's findings.

Each test reproduces one finding (H3, M2-M8, L1-L5, L7, L8) through the
real window (ui.sqlite_browser) or its SQL tab, offscreen, and failed
before its fix. The engine's findings are in tests/test_sqlite_review1.py.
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
from PyQt6.QtGui import QKeySequence  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import (  # noqa: E402
    QAbstractButton, QFileDialog, QLineEdit, QMessageBox, QWidget)

from core import sqlite_browser as SB  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, make_db, on_disk, open_window, pump, settle, wait_for)
from ui import sqlite_browser as UB  # noqa: E402
from ui import sqlite_grid as G  # noqa: E402

APP = app()


@pytest.fixture(autouse=True)
def settings(tmp_path, monkeypatch):
    from core import open_limits as OL

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "config" / "settings.json")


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
    w._write_ok = True          # the first-write questions are tested elsewhere
    return w


def choose(window, kind: str, name: str) -> None:
    window.tree.setCurrentIndex(window.tree_model.find(kind, name))
    settle(window)


def col(window, name: str) -> int:
    return window.grid.model.columns.index(name)


# -- H3: a view's row through the window ---------------------------------------------------


def test_sad_a_views_row_with_its_key_column_hidden_is_edited_alone(tmp_path, windows, boxes):
    path = make_db(tmp_path / "v.db", """
        CREATE TABLE people(id INTEGER PRIMARY KEY, name TEXT, city TEXT);
        INSERT INTO people VALUES (1, 'Anna', 'Wien'), (2, 'Anna', 'Wien');
        CREATE VIEW v AS SELECT id, name, city FROM people;
        CREATE TRIGGER v_upd INSTEAD OF UPDATE ON v BEGIN
            UPDATE people SET city = new.city WHERE id = old.id; END;
        CREATE TRIGGER v_del INSTEAD OF DELETE ON v BEGIN
            DELETE FROM people WHERE id = old.id; END;
    """, customers=0)
    window = open_window(LocalFS(), path)
    windows.append(window)
    window._write_ok = True
    choose(window, "view", "v")
    window.grid.set_columns(["name", "city"])          # Columns…: id hidden
    settle(window)
    window.grid.set_cell(0, col(window, "city"), "Linz")
    settle(window)
    window.grid.view.selectRow(1)
    boxes.answers["Delete Rows"] = QMessageBox.StandardButton.Yes
    window.grid.delete_rows()
    settle(window)
    window.commit()
    settle(window)
    assert on_disk(path, "SELECT id, city FROM people ORDER BY id") == [(1, "Linz")]


# -- M2: the file replaced on disk -----------------------------------------------------------


def test_sad_a_commit_into_a_replaced_file_is_refused_and_a_copy_can_be_saved(
        window, db, boxes, tmp_path, monkeypatch):
    window.grid.set_cell(0, col(window, "name"), "mine")
    settle(window)
    theirs = make_db(tmp_path / "theirs.db", "CREATE TABLE other(a);", customers=0)
    os.replace(theirs, db)
    rescued = tmp_path / "rescued.db"
    monkeypatch.setattr(QFileDialog, "getSaveFileName",
                        staticmethod(lambda *a, **k: (str(rescued), "")))
    boxes.answers["File Replaced"] = "Save a Copy…"
    window.commit()
    settle(window)
    assert "File Replaced" in boxes.titles() and "replaced" in boxes.text_of("File Replaced")
    # nothing was committed, nothing dropped by itself (review 4): the change still waits
    wait_for(lambda: rescued.exists(), 10, "the saved copy")
    assert window.pending == 1
    assert on_disk(rescued, "SELECT name FROM customers WHERE id = 1") == [("mine",)]
    boxes.answers["Revert"] = QMessageBox.StandardButton.Yes
    window.revert()
    settle(window)
    assert window.pending == 0 and not os.path.exists(db + "-journal")
    assert on_disk(db, "SELECT name FROM sqlite_master") == [("other",)]


# -- M3: a row changed by another program ----------------------------------------------------


def test_sad_a_cell_changed_by_another_program_is_not_overwritten(window, db, boxes):
    other = sqlite3.connect(db)
    other.execute("UPDATE customers SET name = 'theirs' WHERE id = 1")
    other.commit()
    other.close()
    window.grid.set_cell(0, col(window, "city"), "mine")
    settle(window)
    assert "changed or deleted since" in " ".join(text for _t, text in boxes.shown)
    assert window.pending == 0
    assert window.grid.model.value(0, col(window, "name")) == "theirs"     # read again
    assert on_disk(db, "SELECT name, city FROM customers WHERE id = 1")[0][0] == "theirs"


# -- M4: pending changes hold other programs off ----------------------------------------------


def test_sad_the_window_says_other_programs_wait_while_changes_are_pending(window, db):
    window.grid.set_cell(0, col(window, "name"), "mine")
    settle(window)
    assert "other programs" in window.pending_label.toolTip().lower()
    assert "cannot write" in window.pending_label.toolTip().lower()
    assert "other programs" in window.changes_note.toolTip().lower()
    other = sqlite3.connect(db, timeout=0.1)
    with pytest.raises(sqlite3.OperationalError):
        other.execute("UPDATE customers SET name = 'x' WHERE id = 2")
    other.close()


# -- M5: Stop in the SQL tab ------------------------------------------------------------------


def test_sad_the_sql_tabs_stop_stops_the_query_the_grid_runs(window):
    tab = window.sql_tab
    window.tabs.setCurrentWidget(tab)
    tab.editor.setPlainText("SELECT count(*) FROM customers a, customers b, customers c, "
                            "customers d")
    tab.run()
    wait_for(lambda: window.sql_tab.grid._fetch is not None, 10, "the grid's page")
    pump(0.3)
    assert tab.stop_button.isEnabled() and not tab.run_button.isEnabled()
    assert "0.000 s" not in tab.summary.text()
    began = time.monotonic()
    tab.stop()
    wait_for(lambda: tab.grid._fetch is None, 5, "the stop")
    assert time.monotonic() - began < 2
    settle(window)
    assert "Stopped" in tab.grid.note.text() and tab.run_button.isEnabled()
    assert not tab.stop_button.isEnabled()


# -- M7: the layout ---------------------------------------------------------------------------


@pytest.fixture
def german():
    from core import i18n

    i18n.install("de")
    yield
    i18n.install(i18n.DEFAULT_LANGUAGE)


def _clipped(window) -> list[str]:
    out = []
    for button in window.findChildren(QAbstractButton):
        if button.isVisibleTo(window) and button.text() and \
                button.width() < button.minimumSizeHint().width() - 1:
            out.append(f"{button.text()} {button.width()}<{button.minimumSizeHint().width()}")
    return out


@pytest.mark.parametrize("language", ["en", "de"])
def test_sad_the_layout_holds_at_the_default_size_at_760_and_at_its_least(
        db, windows, boxes, language, request):
    if language == "de":
        request.getfixturevalue("german")
    window = open_window(LocalFS(), db)
    windows.append(window)
    for width, height in ((1100, 720), (760, 560), (1, 300)):
        window.resize(width, height)
        pump(0.15)
        # review 2, N22: a width floor (as the Markdown viewer's), the height free
        assert window.width() >= UB.MIN_WIDTH
        assert window.tree.width() >= 170, (width, window.tree.width())
        names = window.tree.columnWidth(0)
        assert names >= 110, (width, names)
        assert _clipped(window) == [], (width, _clipped(window))
        for page in (window.data_page, window.schema_page, window.database_page):
            window.tabs.setCurrentWidget(page)
            pump(0.05)
            assert _clipped(window) == [], (width, page, _clipped(window))
        window.tabs.setCurrentWidget(window.data_page)
    window.resize(UB.MIN_WIDTH, 400)
    pump(0.1)
    hidden = [a.text() for a in window.data_bar.more_actions()]
    assert hidden and window.data_bar.more.isVisible()    # what does not fit is in More


# -- M8: production ---------------------------------------------------------------------------


def test_sad_a_production_profile_is_read_only_with_no_way_around(tmp_path, windows, boxes,
                                                                  monkeypatch):
    from core import safety_tarpit as ST

    class Profile:
        production, name, host, protocol = True, "prod", "db1", "sftp"

    server = RamFsSession()
    server.mkdir("/data")
    with server.open_write("/data/shop.db") as fh:
        fh.write(Path(make_db(tmp_path / "s.db", customers=5)).read_bytes())
    server._axross_profile = Profile()
    window = UB.open_sqlite_browser(server, "/data/shop.db", None, read_only=False)
    windows.append(window)
    settle(window)
    assert window.read_only and not window.mode_button.isVisible()
    assert "production" in window.production_note.text().lower()
    assert window.production_note.isVisible()
    monkeypatch.setattr(ST, "should_arm", lambda *a, **k: False)    # the toll paid elsewhere
    window.toggle_read_only()
    settle(window)
    assert window.read_only
    window.grid.set_cell(0, 1, "PROD-EDIT")
    settle(window)
    assert window.pending == 0


# -- L1: what a typed text becomes ------------------------------------------------------------


@pytest.mark.parametrize("typed, column, stored", [
    ("1_000", "qty", ("text", "1_000")),
    ("١٢٣", "qty", ("text", "١٢٣")),
    ("inf", "qty", ("text", "inf")),
    ("42", "qty", ("integer", 42)),            # INTEGER affinity: SQLite makes it a number
    ("4.5", "qty", ("real", 4.5)),
    ("007", "notes", ("text", "007")),          # no affinity: a text stays a text
    ("+4930", "notes", ("text", "+4930")),
])
def test_sad_a_typed_text_is_converted_only_as_the_columns_affinity_says(tmp_path, windows,
                                                                        typed, column, stored):
    path = make_db(tmp_path / "t.db", "CREATE TABLE o(id INTEGER PRIMARY KEY, qty INT, notes);"
                   "INSERT INTO o VALUES (1, 5, 7);", customers=0)
    window = open_window(LocalFS(), path)
    windows.append(window)
    window._write_ok = True
    choose(window, "table", "o")
    window.grid._edit_typed(0, col(window, column), typed)
    settle(window)
    window.commit()
    settle(window)
    assert on_disk(path, f"SELECT typeof({column}), {column} FROM o") == [stored]


# -- L2: stopping a temporary write with changes pending ---------------------------------------


def test_sad_stopping_a_temp_write_asks_first_when_changes_are_pending(window, boxes):
    window.grid.set_cell(0, col(window, "name"), "mine")
    settle(window)
    tab = window.sql_tab
    tab.editor.setPlainText("CREATE TEMP TABLE slow AS SELECT count(*) AS n FROM customers a, "
                            "customers b, customers c, customers d")
    tab.run()
    wait_for(lambda: window.link.worker.current is not None
             and window.link.worker.current.label == "Running SQL…"
             and window.link.worker.current.state == "running", 10, "the statement")
    boxes.answers["Stop"] = QMessageBox.StandardButton.No
    tab.stop()
    assert "Stop" in boxes.titles()
    boxes.answers["Stop"] = QMessageBox.StandardButton.Yes
    tab.stop()
    wait_for(lambda: tab._running is None, 10, "the stop")


# -- L3: a result stays in the status line -----------------------------------------------------


def test_sad_a_finished_jobs_message_is_not_wiped_by_the_busy_line(window, tmp_path, monkeypatch):
    from core import sqlite_transfer as ST

    real = ST.export_rows
    monkeypatch.setattr(ST, "export_rows", lambda *a, **k: (time.sleep(0.6), real(*a, **k))[1])
    out = tmp_path / "customers.csv"
    window.export_to(str(out), {"scope": "table", "format": "csv", "delimiter": ",",
                                "header": True}, window.grid, window.info)
    wait_for(lambda: "Exported" in window.status.text(), 10, "the export")
    pump(0.6)                                   # several ticks of the busy line
    assert "Exported 300 rows" in window.status.text()


# -- L4: shortcuts ------------------------------------------------------------------------------


def test_sad_the_shortcuts_do_what_they_say(window, monkeypatch):
    called = []
    monkeypatch.setattr(window, "load_schema", lambda *a, **k: called.append("refresh"))
    window.activateWindow()
    window.tree.setFocus()
    QTest.keySequence(window.tree, QKeySequence("Ctrl+R"))
    pump(0.05)
    assert called == ["refresh"]
    QTest.keySequence(window.tree, QKeySequence("Ctrl+E"))
    pump(0.05)
    assert window.tabs.currentWidget() is window.sql_tab
    assert window.sql_tab.editor.hasFocus()


def test_sad_duplicate_keeps_the_rows_in_view(window):
    grid = window.grid
    shown = grid.model.rowCount()
    first = grid.model.value(0, 0)
    grid.view.setCurrentIndex(grid.model.index(3, 1))
    grid.duplicate_row()
    settle(window)
    assert grid.model.value(0, 0) == first and grid.model.rowCount() >= shown


# -- L5: a hot journal --------------------------------------------------------------------------


def test_sad_a_hot_journal_on_a_read_only_open_is_explained_and_can_be_recovered(
        tmp_path, windows, boxes):
    from tests.test_sqlite_review1 import hot_journal

    path = hot_journal(tmp_path)
    window = UB.SqliteBrowserWindow(LocalFS(), path, None, read_only=True)
    windows.append(window)
    window.show()
    window.start()
    settle(window)
    text = boxes.text_of("SQLite Browser")
    assert "journal" in text and "Make Writable" in text
    assert window.mode_button.isEnabled()
    window.toggle_read_only()
    settle(window)
    assert window._opened and not window.read_only


# -- L7: a backend that cannot rename ---------------------------------------------------------


def test_sad_an_upload_that_cannot_be_atomic_asks_first(tmp_path, windows, boxes, monkeypatch):
    from core import sqlite_remote as SR

    server = RamFsSession()
    server.mkdir("/data")
    with server.open_write("/data/shop.db") as fh:
        fh.write(Path(make_db(tmp_path / "s.db", customers=5)).read_bytes())
    monkeypatch.setattr(SR, "upload_route", lambda backend: "in_place")
    monkeypatch.setattr(SR, "WRITE_BACK_ENABLED", True)        # (off in 0.15.186)
    monkeypatch.setattr(SR, "intent_dir", lambda: tmp_path / "intents")
    window = open_window(server, "/data/shop.db")
    windows.append(window)
    window._write_ok = True
    window.grid.set_cell(0, 1, "edit")
    settle(window)
    boxes.answers["Upload"] = QMessageBox.StandardButton.No
    window.commit()
    settle(window)
    assert "not atomic" in boxes.text_of("Upload").lower() or \
        "in place" in boxes.text_of("Upload").lower()
    assert window.not_uploaded


# -- L8: names and the order of the keys -----------------------------------------------------


def test_sad_every_control_has_a_name_and_tab_goes_from_the_top_down(window):
    for widget in (window.tree, window.tree_filter, window.grid.view, window.goto_edit,
                   window.sql_tab.editor, window.sql_tab.parameters, window.sql_tab.messages,
                   window.check_output, window.changes_view, window.columns_view):
        assert widget.accessibleName(), widget
    edits = list(window.grid.filters._edits.values())
    assert edits and all(e.accessibleName().startswith("Filter") for e in edits)
    chain, widget = [], window.mode_button
    for _ in range(400):
        chain.append(widget)
        widget = widget.nextInFocusChain()
        if widget is window.mode_button:
            break
    order = [chain.index(w) for w in (window.mode_button, window.commit_button,
                                      window.menu_button, window.tree_filter, window.tree,
                                      window.tabs)]
    assert order == sorted(order), order
    first_filter = min(chain.index(e) for e in edits if e in chain)
    assert chain.index(window.tabs) < first_filter < chain.index(window.grid.view)
