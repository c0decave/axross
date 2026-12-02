"""The SQLite browser's second independent review: the window's findings.

Each test reproduces one finding (N4, N7, N9-N11, N16-N18, N20-N23)
through the real window (ui.sqlite_browser) offscreen, and failed before
its fix. The engine's findings are in tests/test_sqlite_review2.py.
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

from PyQt6.QtWidgets import (  # noqa: E402
    QAbstractButton, QHeaderView, QInputDialog, QMessageBox, QScrollArea, QToolButton)

from core.local_fs import LocalFS  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, make_db, on_disk, open_window, pump, settle, wait_for)
from ui import sqlite_browser as UB  # noqa: E402

APP = app()


@pytest.fixture(autouse=True)
def settings(tmp_path, monkeypatch):
    from core import open_limits as OL
    from core import sqlite_remote as SR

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


@pytest.fixture
def german():
    from core import i18n

    i18n.install("de")
    yield
    i18n.install(i18n.DEFAULT_LANGUAGE)


def col(window, name: str) -> int:
    return window.grid.model.columns.index(name)


def clipped(window) -> list[str]:
    return [f"{b.text()} {b.width()}<{b.minimumSizeHint().width()}"
            for b in window.findChildren(QAbstractButton)
            if b.isVisibleTo(window) and b.text()
            and b.width() < b.minimumSizeHint().width() - 1]


# -- N4: replaced while a large change waits ---------------------------------------------------


def test_sad_a_replacement_is_said_once_at_commit_and_nothing_is_done_by_itself(
        window, db, tmp_path, boxes):
    # review 4: no look every 3 s, no rescue by itself - Commit refuses, once per try
    boxes.answers["Run Script"] = QMessageBox.StandardButton.Yes
    tab = window.sql_tab
    tab.editor.setPlainText("UPDATE customers SET notes = hex(randomblob(2000)) WHERE 1")
    tab.run()
    wait_for(lambda: window.pending == 1, 20, "the change")
    theirs = make_db(tmp_path / "theirs.db", "CREATE TABLE other(a);", customers=0)
    os.replace(theirs, db)
    pump(0.5)
    settle(window)
    assert "File Replaced" not in boxes.titles() and window.pending == 1
    boxes.answers["File Replaced"] = "Revert"
    window.commit()
    settle(window)
    assert boxes.titles().count("File Replaced") == 1
    assert window.pending == 0 and not os.path.exists(db + "-journal")
    other = sqlite3.connect(db)
    assert other.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert other.execute("SELECT name FROM sqlite_master").fetchall() == [("other",)]
    other.close()


# -- N7: several edits of one row --------------------------------------------------------------


def test_sad_set_null_on_several_cells_of_a_row_and_two_quick_edits_go_through(window, db,
                                                                               boxes):
    grid = window.grid
    selection = grid.view.selectionModel()
    for name in ("city", "balance", "notes"):
        selection.select(grid.model.index(0, col(window, name)), selection.SelectionFlag.Select)
    grid.set_null()
    settle(window)
    assert not [t for t in boxes.titles() if t == "SQLite Browser"], boxes.shown
    grid._edit_typed(1, col(window, "name"), "A2")
    grid._edit_typed(1, col(window, "city"), "B2")
    settle(window)
    assert not [t for t in boxes.titles() if t == "SQLite Browser"], boxes.shown
    window.commit()
    settle(window)
    assert on_disk(db, "SELECT city, balance, notes FROM customers WHERE id = 1") == [
        (None, None, None)]
    assert on_disk(db, "SELECT name, city FROM customers WHERE id = 2") == [("A2", "B2")]


# -- N9, N22: a width floor only; the content fits it -------------------------------------------


@pytest.mark.parametrize("language", ["en", "de"])
def test_sad_the_content_fits_the_windows_least_width_and_a_low_height(db, windows, boxes,
                                                                      language, request):
    if language == "de":
        request.getfixturevalue("german")
    window = open_window(LocalFS(), db)
    windows.append(window)
    assert window.minimumHeight() < 100              # the house rule: the height is free
    window.resize(UB.MIN_WIDTH, 300)
    pump(0.2)
    assert window.width() == UB.MIN_WIDTH
    for page in (window.data_page, window.schema_page, window.sql_tab, window.changes_page,
                 window.database_page):
        window.tabs.setCurrentWidget(page)
        pump(0.1)
        assert clipped(window) == [], (page, clipped(window))
    assert window.database_page.findChild(QScrollArea) is not None
    assert window.sql_tab.bar.more is not None


# -- N10: the Schema tab in German at 760 -------------------------------------------------------


def test_sad_the_german_schema_tab_at_760_shows_every_header(db, windows, boxes, german):
    window = open_window(LocalFS(), db)
    windows.append(window)
    window.resize(760, 560)
    window.tabs.setCurrentWidget(window.schema_page)
    pump(0.3)
    header = window.columns_view.horizontalHeader()
    for section in range(header.count()):
        assert header.sectionSize(section) >= header.sectionSizeHint(section), section


# -- N11: More carries the fields; state is never hidden ----------------------------------------


def test_sad_go_to_is_reachable_when_its_field_is_hidden(window, monkeypatch):
    window.resize(UB.MIN_WIDTH, 400)
    pump(0.2)
    assert not window.goto_edit.isVisible()
    texts = [a.text() for a in window.data_bar.more_actions()]
    assert "Go to rowid…" in texts
    monkeypatch.setattr(QInputDialog, "getText", staticmethod(lambda *a, **k: ("250", True)))
    window._focus_goto()                                   # Ctrl+G
    settle(window)
    assert window.grid.model.value(0, 0) == 250


def test_sad_production_and_not_uploaded_states_are_never_hidden(tmp_path, windows, boxes):
    class Profile:
        production, name, host, protocol = True, "prod", "db1", "sftp"

    server = RamFsSession()
    server.mkdir("/data")
    with server.open_write("/data/shop.db") as fh:
        fh.write(Path(make_db(tmp_path / "s.db", customers=5)).read_bytes())
    server._axross_profile = Profile()
    window = open_window(server, "/data/shop.db")
    windows.append(window)
    window.resize(UB.MIN_WIDTH, 400)
    pump(0.2)
    assert window.state_strip.isVisible() and "Production" in window.state_strip.text()
    assert not window.commit_button.isVisible() and not window.revert_button.isVisible()
    assert "Commit" not in [a.text() for a in window.top_bar.more_actions()]


# -- N16: Make Writable while the first table is read --------------------------------------------


def test_sad_make_writable_during_the_first_load_shows_the_rows(db, windows, boxes):
    window = UB.SqliteBrowserWindow(LocalFS(), db, None, read_only=True)
    windows.append(window)
    window.show()
    window.start()
    wait_for(lambda: window._opened, 10, "the schema")
    window.toggle_read_only()           # while the table and its rows are being read
    settle(window)
    assert not window.read_only and window.grid.model.rowCount() > 0


# -- N17: an archive member ----------------------------------------------------------------------


def test_sad_an_archive_member_is_read_only_with_no_switch(db, windows, boxes):
    from ui.file_pane import open_local_file_in_viewer

    assert open_local_file_in_viewer(None, db) == "sqlite"
    window = next(w for w in UB._WINDOWS.values() if w.remote_path == db)
    windows.append(window)
    settle(window)
    assert window.read_only and not window.mode_button.isVisible()
    assert "archive" in window.state_strip.text()
    window.toggle_read_only()
    settle(window)
    assert window.read_only


# -- N18: F3 on a database open read-write -------------------------------------------------------


def test_sad_f3_on_a_writable_window_opens_a_read_only_one(db, windows, boxes):
    writable = UB.open_sqlite_browser(LocalFS(), db, None)
    windows.append(writable)
    settle(writable)
    backend = writable.backend
    looked = UB.open_sqlite_browser(backend, db, None, read_only=True)
    windows.append(looked)
    settle(looked)
    assert looked is not writable and looked.read_only and not writable.read_only


# -- N20: the summary after Stop ------------------------------------------------------------------


def test_sad_the_summary_after_stop_says_stopped(window):
    tab = window.sql_tab
    window.tabs.setCurrentWidget(tab)
    tab.editor.setPlainText("SELECT count(*) FROM customers a, customers b, customers c, "
                            "customers d")
    tab.run()
    wait_for(lambda: tab.grid._fetch is not None, 10, "the read")
    pump(0.3)
    tab.stop()
    wait_for(lambda: tab.grid._fetch is None, 5, "the stop")
    settle(window)
    assert "Stopped" in tab.summary.text() and "first rows" not in tab.summary.text()
    assert "shown below" not in tab.messages.toPlainText()


# -- N21: the keys ---------------------------------------------------------------------------------


def test_sad_tab_goes_through_the_bar_in_order_and_out_of_the_grid(window):
    chain, widget = [], window.mode_button
    for _ in range(600):
        chain.append(widget)
        widget = widget.nextInFocusChain()
        if widget is window.mode_button:
            break
    position = {id(w): i for i, w in enumerate(chain)}
    order = [position[id(w)] for w in (window.add_button, window.first_button,
                                       window.next_button, window.data_bar.more)]
    assert order == sorted(order), order
    assert not window.grid.view.tabKeyNavigation()


# -- N23: small flaws ------------------------------------------------------------------------------


def test_sad_the_count_header_and_the_menu_arrows_have_their_room(window, german):
    window._fit_tree()
    header = window.tree.header()
    assert window.tree.columnWidth(1) >= header.sectionSizeHint(1)
    for button in window.findChildren(QToolButton):
        if button.menu() is not None:
            assert "menu-indicator" in button.styleSheet()


def test_sad_a_production_window_takes_a_temporary_table(tmp_path, windows, boxes):
    class Profile:
        production, name, host, protocol = True, "prod", "db1", "sftp"

    server = RamFsSession()
    server.mkdir("/data")
    with server.open_write("/data/shop.db") as fh:
        fh.write(Path(make_db(tmp_path / "s.db", customers=5)).read_bytes())
    server._axross_profile = Profile()
    window = open_window(server, "/data/shop.db")
    windows.append(window)
    tab = window.sql_tab
    tab.editor.setPlainText("CREATE TEMP TABLE scratch AS SELECT * FROM customers; "
                            "SELECT count(*) FROM scratch")
    tab.run()
    wait_for(lambda: tab._running is None, 10, "the script")
    settle(window)
    assert "read-only" not in tab.messages.toPlainText().lower(), tab.messages.toPlainText()
    assert tab.grid.model.rows == [[5]]
