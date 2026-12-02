"""ui.sqlite_browser: the SQLite browser window, and how a pane opens it.

A database is told by its first bytes; a local file is opened in place, a
remote one fetched into a private copy and written back on Commit - after a
look at what the server holds now; read-only is the default where writing
would be wrong; every edit waits in the pending transaction; the questions
before the first write are asked; names from the file are shown as text.
The file itself is never touched from the GUI thread.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QEvent, QItemSelectionModel, Qt  # noqa: E402
from PyQt6.QtWidgets import QDialog, QLabel, QMenu, QMessageBox, QToolButton  # noqa: E402

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_remote as SR  # noqa: E402
from core import sqlite_settings as SS  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, make_db, on_disk, open_window, pump, settle, wait_for)
from ui import sqlite_browser as UB  # noqa: E402

APP = app()
REMOTE = "/data/shop.db"
HOSTILE = '<b>bold</b><img src=x width=4000>\nline\u202e'


@pytest.fixture(autouse=True)
def settings(tmp_path, monkeypatch):
    from core import open_limits as OL

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "config" / "settings.json")
    # the write-back stays tested here, switched on (it is off in 0.15.186: a remote
    # database is read-only there - tests/test_sqlite_review3*.py)
    monkeypatch.setattr(SR, "WRITE_BACK_ENABLED", True)
    monkeypatch.setattr(SR, "intent_dir", lambda: tmp_path / "intents")


@pytest.fixture
def boxes(monkeypatch):
    return Boxes(monkeypatch)


@pytest.fixture
def gate(monkeypatch):
    """The production gate, recorded; ``gate.allow`` is its answer."""
    import ui.production_gate as PG

    class Gate:
        allow = True
        asked: list[str] = []

    Gate.asked = []
    monkeypatch.setattr(PG, "confirm_production",
                        lambda parent, backend, what, **kw: (Gate.asked.append(what),
                                                             Gate.allow)[1])
    return Gate


@pytest.fixture
def db(tmp_path):
    return make_db(tmp_path / "shop.db", customers=300)


@pytest.fixture
def windows():
    made = []
    yield made
    for window in made:
        close_window(window)


@pytest.fixture
def window(db, windows, boxes):
    w = open_window(LocalFS(), db)
    windows.append(w)
    return w


@pytest.fixture
def server(tmp_path):
    backend = RamFsSession()
    backend.mkdir("/data")
    with backend.open_write(REMOTE) as fh:
        fh.write(Path(make_db(tmp_path / "source.db", customers=300)).read_bytes())
    return backend


def remote_rows(backend, tmp_path, sql: str) -> list:
    out = tmp_path / f"check-{time.monotonic_ns()}.db"
    with backend.open_read(REMOTE) as fh:
        out.write_bytes(fh.read())
    return on_disk(out, sql)


def select(window, kind: str, name: str) -> None:
    index = window.tree_model.find(kind, name)
    assert index.isValid(), (kind, name)
    window.tree.setCurrentIndex(index)
    settle(window)


def edit(window, row: int, name: str, value) -> None:
    window.grid.set_cell(row, window.grid.model.columns.index(name), value)
    settle(window)


# -- opening --------------------------------------------------------------------


def test_happy_a_local_database_opens_in_place_with_its_schema_and_rows(window, db):
    assert window.local and window.copy is None and window.local_path == db
    assert not window.read_only and window.badge.text() == "READ-WRITE"
    assert not window.state_strip.isVisible()           # nothing to say of a local file
    assert "in place" in window.badge.toolTip()
    tree = window.tree_model
    assert [name for name, _t in tree.groups[0]] == ["customers", "orders", "settings"]
    assert [name for name, _t in tree.groups[1]] == ["spenders"]
    assert tree.groups[2][0] == ("orders_customer", "orders")
    assert tree.index(0, 1).data() == "3" and tree.index(0, 0).data() == "Tables"
    assert window.info.name == "customers" and window.grid.model.rowCount() == 200
    assert window.grid.total == 300 and "of 300" in window.grid.status_text()
    wait_for(lambda: tree.counts.get("orders") == "600", what="the tree's counts")
    assert tree.counts["customers"] == "300" and tree.counts["settings"] == "2"
    assert "SQLite: shop.db" in window.windowTitle()
    assert len(window.findChildren(QToolButton, "axCloseCorner")) == 1
    assert not window.windowIcon().isNull()


def test_happy_the_file_is_never_touched_from_the_gui_thread(db, windows, boxes, monkeypatch):
    threads = []
    real = sqlite3.connect
    monkeypatch.setattr(sqlite3, "connect",
                        lambda *a, **k: (threads.append(threading.get_ident()), real(*a, **k))[1])
    window = open_window(LocalFS(), db)
    windows.append(window)
    edit(window, 0, "name", "changed")
    window.commit()
    settle(window)
    window.tabs.setCurrentWidget(window.database_page)
    window.run_check("integrity_check")
    settle(window)
    assert threads and threading.get_ident() not in threads
    assert window.check_output.toPlainText() == "PRAGMA integrity_check\nok"


def test_happy_one_window_per_file(db, windows, boxes):
    backend = LocalFS()
    first = UB.open_sqlite_browser(backend, db)
    windows.append(first)
    settle(first)
    assert UB.open_sqlite_browser(backend, db) is first
    other = UB.open_sqlite_browser(LocalFS(), db)
    windows.append(other)
    assert other is first        # one window writes a file, whatever pane asks (review 4, L10)


def test_sad_a_file_that_is_no_database_says_so_and_the_window_can_be_closed(tmp_path, windows,
                                                                            boxes):
    path = tmp_path / "notes.db"
    path.write_text("these are notes, not a database - but long enough for a header")
    window = open_window(LocalFS(), str(path))
    windows.append(window)
    assert "no SQLite database" in boxes.text_of("SQLite Browser")
    assert not window.tabs.isEnabled() and "no SQLite database" in window.status.text()
    window.close()
    assert not window.isVisible()


def test_sad_a_database_made_to_crash_sqlite_is_refused_in_words(tmp_path, windows, boxes):
    path = tmp_path / "deep.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE base(a)")
    conn.execute("CREATE VIEW v0 AS SELECT a FROM base")
    conn.execute("PRAGMA writable_schema=ON")
    conn.executemany("INSERT INTO sqlite_master VALUES ('view', ?, ?, 0, ?)", (
        (f"v{i}", f"v{i}", f"CREATE VIEW v{i} AS SELECT a FROM v{i - 1}")
        for i in range(1, 5000)))
    conn.commit()
    conn.close()
    window = open_window(LocalFS(), str(path))
    windows.append(window)
    assert "levels deep" in boxes.text_of("SQLite Browser")
    assert not window.tabs.isEnabled()


# -- how a pane opens it --------------------------------------------------------


@pytest.fixture
def pane(tmp_path, db, monkeypatch):
    from ui.main_window import MainWindow

    folder = tmp_path / "files"
    folder.mkdir()
    data = Path(db).read_bytes()
    (folder / "real.db").write_bytes(data)
    (folder / "no-extension").write_bytes(data)
    (folder / "renamed.txt").write_bytes(data)
    (folder / "fake.sqlite").write_bytes(b"not a database" * 40)
    (folder / "plain").write_text("just text\n")
    win = MainWindow()
    win._reconnect_timer.stop()
    win.show()
    win._active_pane.navigate(str(folder))
    pump(0.2)
    opened: list = []
    pane = win._active_pane
    monkeypatch.setattr(UB, "open_sqlite_browser",
                        lambda backend, path, parent=None, **kw: opened.append(
                            (os.path.basename(path), kw.get("read_only"))))
    monkeypatch.setattr(pane, "_open_hex_editor",
                        lambda path, read_only=False: opened.append(
                            ("hex", os.path.basename(path))))
    monkeypatch.setattr(pane, "_open_editor",
                        lambda path, read_only=False: opened.append(
                            ("text", os.path.basename(path))))
    yield pane, folder, opened, win
    win.close()
    win.deleteLater()
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def item_named(pane, name):
    return next(i for i in pane._backend.list_dir(pane._current_path) if i.name == name)


def activate(pane, name, opened, before=0) -> None:
    pane._open_item(item_named(pane, name))
    wait_for(lambda: len(opened) > before, 10, f"{name} to open")


def test_happy_a_double_click_opens_what_starts_with_the_sqlite_header(pane):
    pane, _folder, opened, _win = pane
    activate(pane, "real.db", opened)
    activate(pane, "no-extension", opened, 1)
    assert opened == [("real.db", None), ("no-extension", None)]


def test_sad_the_name_alone_opens_nothing_in_the_browser(pane):
    pane, _folder, opened, _win = pane
    activate(pane, "fake.sqlite", opened)       # the name of a database, the content of none
    activate(pane, "plain", opened, 1)
    activate(pane, "renamed.txt", opened, 2)    # a known text name: its content is not read
    assert opened == [("hex", "fake.sqlite"), ("text", "plain"), ("text", "renamed.txt")]


def test_happy_open_with_offers_the_browser_for_any_file(pane):
    pane, folder, opened, _win = pane
    proxy = pane._table.model()
    selection = pane._table.selectionModel()
    selection.clearSelection()
    for row in range(proxy.rowCount()):
        if proxy.index(row, 0).data() == "renamed.txt":
            selection.select(proxy.index(row, 0), QItemSelectionModel.SelectionFlag.Select
                             | QItemSelectionModel.SelectionFlag.Rows)

    def find(menu: QMenu, command: str):
        for action in menu.actions():
            if action.property("axCommand") == command:
                return action
            if action.menu() is not None:
                found = find(action.menu(), command)
                if found is not None:
                    return found
        return None

    menu = pane._build_context_menu()
    action = find(menu, "open-sqlite")
    assert action is not None and action.isEnabled() and not action.icon().isNull()
    assert find(menu, "open-hex") is not None and find(menu, "open-text") is not None
    action.trigger()
    assert opened == [("renamed.txt", None)]


def test_happy_f3_views_a_database_read_only(pane):
    pane, _folder, opened, _win = pane
    proxy = pane._table.model()
    for row in range(proxy.rowCount()):
        if proxy.index(row, 0).data() == "real.db":
            pane._table.selectRow(row)
    pane._view_selected()
    wait_for(lambda: opened, 10, "the viewer")
    assert opened == [("real.db", True)]


def test_edge_the_paranoid_mode_opens_no_database_by_itself(pane, monkeypatch):
    from core import security_mode as SM

    pane, _folder, opened, _win = pane
    monkeypatch.setattr(SM, "current_policy", lambda: SM.PARANOID)
    activate(pane, "real.db", opened)
    assert opened == [("hex", "real.db")]


def test_happy_the_pane_menu_opens_the_selected_file(pane):
    pane, _folder, opened, win = pane
    proxy = pane._table.model()
    for row in range(proxy.rowCount()):
        if proxy.index(row, 0).data() == "real.db":
            pane._table.selectRow(row)
    win._sync_sqlite_browser_action()
    assert win._sqlite_browser_action.isEnabled()
    assert win._open_sqlite_browser() is True and opened == [("real.db", None)]
    pane._table.clearSelection()
    win._sync_sqlite_browser_action()
    assert not win._sqlite_browser_action.isEnabled() and win._open_sqlite_browser() is None


# -- read-only --------------------------------------------------------------------


def test_happy_the_caller_the_setting_and_a_production_profile_open_read_only(db, windows,
                                                                             boxes, gate):
    asked = open_window(LocalFS(), db, read_only=True)
    windows.append(asked)
    assert asked.read_only and asked.badge.text() == "READ-ONLY"
    assert asked.mode_button.isEnabled() and asked.mode_button.text() == "Make Writable…"
    assert not asked.add_button.isEnabled() and not asked.act_import.isEnabled()
    assert not asked.grid.model.flags(asked.grid.model.index(0, 1)) & Qt.ItemFlag.ItemIsEditable
    edit(asked, 0, "name", "x")
    assert "read-only" in boxes.text_of("SQLite Browser") and asked.pending == 0
    SS.set_open_read_only(True)
    by_setting = open_window(LocalFS(), db)
    windows.append(by_setting)
    assert by_setting.read_only
    SS.set_open_read_only(False)

    class Profile:
        production, name, host, protocol = True, "prod", "db1", "sftp"

    backend = LocalFS()
    backend._axross_profile = Profile()
    production = open_window(backend, db)
    windows.append(production)
    assert production.read_only and "production" in production.badge.toolTip()


def test_happy_the_switch_reopens_the_file_and_a_production_profile_has_none(
        db, windows, boxes, gate):
    class Profile:
        production, name, host, protocol = True, "prod", "db1", "sftp"

    backend = LocalFS()
    backend._axross_profile = Profile()
    production = open_window(backend, db)
    windows.append(production)
    # read-only with no way around (review 1, M8): no switch, a note, no gate to pass
    assert not production.mode_button.isVisible() and production.production_note.isVisible()
    production.toggle_read_only()
    settle(production)
    assert production.read_only and gate.asked == []
    window = open_window(LocalFS(), db, read_only=True)
    windows.append(window)
    window.toggle_read_only()
    settle(window)
    assert not window.read_only and window.badge.text() == "READ-WRITE"
    assert window.grid.model.flags(window.grid.model.index(0, 1)) & Qt.ItemFlag.ItemIsEditable
    edit(window, 0, "name", "written")
    assert window.pending == 1
    window.toggle_read_only()                      # not with changes pending
    assert "Commit or revert" in boxes.text_of("SQLite Browser") and not window.read_only
    window.commit()
    settle(window)
    window.toggle_read_only()
    settle(window)
    assert window.read_only and on_disk(db, "SELECT name FROM customers WHERE id=1") == [
        ("written",)]


def test_sad_a_file_that_cannot_be_written_has_no_switch(db, windows, boxes, monkeypatch):
    monkeypatch.setattr(SR, "local_writable", lambda path: False)
    window = open_window(LocalFS(), db)
    windows.append(window)
    assert window.read_only and not window.mode_button.isEnabled()
    assert "cannot be written" in window.mode_button.toolTip()
    window.toggle_read_only()
    settle(window)
    assert window.read_only
    assert window.link.worker.submit(lambda s, r: s.read_only).state in ("queued", "running",
                                                                         "done")


def test_edge_a_production_gate_that_says_no_stops_the_first_change(db, windows, boxes, gate):
    window = open_window(LocalFS(), db)
    windows.append(window)
    gate.allow = False
    edit(window, 0, "name", "x")
    assert window.pending == 0 and gate.asked and on_disk(
        db, "SELECT name FROM customers WHERE id = 1") == [("Customer 1",)]


# -- the pending transaction --------------------------------------------------


def test_happy_edits_wait_are_listed_and_commit_writes_them_with_a_backup(window, db, tmp_path):
    edit(window, 0, "name", "Renamed")
    window.grid.insert_row({"name": "New", "city": "Graz"})
    settle(window)
    assert window.pending == 2 and window.pending_label.text() == "2 pending changes"
    assert window.commit_button.isEnabled() and window.revert_button.isEnabled()
    assert window.tabs.tabText(window.tabs.indexOf(window.changes_page)) == "Changes (2)"
    rows = window.changes_model.rows
    assert [r[1] for r in rows] == ["customers: name = 'Renamed'", "customers: row added"]
    assert "UPDATE" in rows[0][3] and "?" in rows[0][3] and "Renamed" in rows[0][4]
    assert on_disk(db, "SELECT count(*), max(name) FROM customers") == [(300, "Customer 99")]
    window.commit()
    settle(window)
    assert window.pending == 0 and window.pending_label.text() == "No pending changes"
    assert not window.commit_button.isEnabled() and "2 changes committed" in window.status.text()
    assert on_disk(db, "SELECT name FROM customers WHERE id IN (1, 301) ORDER BY id") == [
        ("Renamed",), ("New",)]
    backups = list(tmp_path.glob("shop.db.*.bak"))
    assert len(backups) == 1
    assert on_disk(backups[0], "SELECT count(*), min(name) FROM customers") == [
        (300, "Customer 1")]
    window.tabs.setCurrentWidget(window.database_page)
    settle(window)
    assert window.info_labels["backup"].text() == str(backups[0])


def test_happy_revert_and_undo_bring_the_rows_back(window, db, boxes):
    boxes.answers["Delete Rows"] = boxes.answers["Revert"] = QMessageBox.StandardButton.Yes
    edit(window, 0, "name", "one")
    edit(window, 1, "name", "two")
    window.undo_last()
    settle(window)
    assert window.pending == 1 and "Taken back" in window.status.text()
    assert window.grid.model.value(1, 1) == "Customer 2"
    window.grid.view.selectRow(5)
    window.grid.delete_rows()
    settle(window)
    assert window.pending == 2 and window.grid.total == 299
    window.revert()
    settle(window)
    assert window.pending == 0 and window.grid.model.value(0, 1) == "Customer 1"
    assert window.grid.total == 300 and on_disk(db, "SELECT count(*) FROM customers") == [(300,)]


def test_sad_revert_and_closing_with_changes_ask_and_no_keeps_them(window, boxes, db):
    edit(window, 0, "name", "kept")
    boxes.answers["Revert"] = QMessageBox.StandardButton.No
    window.revert()
    settle(window)
    assert window.pending == 1
    window.close()                                  # the box's default: Cancel
    assert window.isVisible() and "Pending Changes" in boxes.titles()
    assert "1 change" in boxes.text_of("Pending Changes")
    boxes.answers["Pending Changes"] = "Discard Them"
    window.close()
    assert not window.isVisible()
    assert on_disk(db, "SELECT name FROM customers WHERE id = 1") == [("Customer 1",)]


def test_happy_no_backup_when_the_setting_is_off(db, windows, boxes, tmp_path):
    SS.set_backup_before_write(False)
    window = open_window(LocalFS(), db)
    windows.append(window)
    edit(window, 0, "name", "x")
    window.commit()
    settle(window)
    assert list(tmp_path.glob("*.bak")) == []
    assert on_disk(db, "SELECT name FROM customers WHERE id = 1") == [("x",)]


def test_sad_a_backup_that_cannot_be_written_asks_before_the_change(window, boxes, monkeypatch,
                                                                    db):
    def fail(session):
        raise OSError("no space left on device")

    monkeypatch.setattr(SR, "backup_beside", fail)
    window.toggle_read_only()
    settle(window)
    window.toggle_read_only()                       # a new session: it asks for a backup again
    settle(window)
    edit(window, 0, "name", "x")
    assert "No Backup" in boxes.titles() and "no space left" in boxes.text_of("No Backup")
    assert window.pending == 0                      # the default answer: No
    boxes.answers["No Backup"] = QMessageBox.StandardButton.Yes
    edit(window, 0, "name", "x")
    assert window.pending == 1


def test_sad_another_programs_lock_is_said_and_retried(window, boxes, db):
    other = sqlite3.connect(db, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    boxes.answers["Database Is Locked"] = QMessageBox.StandardButton.Cancel
    edit(window, 0, "name", "blocked")
    assert "Database Is Locked" in boxes.titles() and window.pending == 0
    assert "Another program" in boxes.text_of("Database Is Locked")
    other.execute("ROLLBACK")
    other.close()
    boxes.answers["Database Is Locked"] = QMessageBox.StandardButton.Retry
    edit(window, 0, "name", "free now")
    assert window.pending == 1


def test_happy_triggers_are_named_before_the_first_write(tmp_path, windows, boxes):
    path = make_db(tmp_path / "t.db", """
        CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE log(what);
        INSERT INTO t(name) VALUES ('a');
        CREATE TRIGGER t_au AFTER UPDATE ON t BEGIN INSERT INTO log VALUES (new.name); END;""",
                   customers=0)
    window = open_window(LocalFS(), path)
    windows.append(window)
    assert window.has_triggers
    select(window, "table", "t")
    edit(window, 0, "name", "b")                    # the box's default: Cancel
    assert boxes.titles() == ["This Database Has Triggers"] and window.pending == 0
    boxes.answers["This Database Has Triggers"] = "Show Triggers"
    edit(window, 0, "name", "b")
    settle(window)
    assert window.pending == 0 and window._selected == ("trigger", "t_au", "t")
    assert window.tabs.currentWidget() is window.schema_page
    assert "INSERT INTO log" in window.sql_view.toPlainText()
    assert window.schema_title.text() == "Trigger t_au on t"
    select(window, "table", "t")
    boxes.answers["This Database Has Triggers"] = "Go Ahead"
    edit(window, 0, "name", "b")
    edit(window, 0, "name", "c")
    assert window.pending == 2 and boxes.titles().count("This Database Has Triggers") == 3


# -- the tabs ---------------------------------------------------------------------


def test_happy_the_schema_tab_describes_what_is_chosen(window):
    select(window, "table", "orders")
    window.tabs.setCurrentWidget(window.schema_page)
    assert window.schema_title.text().startswith("Table orders · 4 columns")
    columns = window.columns_model.rows
    assert columns[0][:3] == ["id", "INTEGER", "1"] and "is the rowid" in columns[0][6]
    assert columns[1][5] == "customers(id)"
    kinds = [row[0] for row in window.keys_model.rows]
    assert kinds == ["Index", "Foreign key"]
    assert "ON DELETE CASCADE" in window.keys_model.rows[1][2]
    assert "CREATE TABLE orders" in window.sql_view.toPlainText()
    select(window, "view", "spenders")
    assert "read-only" in window.schema_title.text()
    assert not window.add_button.isEnabled() and not window.rename_table_button.isEnabled()
    select(window, "index", "orders_customer")
    assert window.schema_title.text() == "Index orders_customer on orders"
    assert window.grid.model.rowCount() == 0 and window.info is None
    select(window, "table", "settings")
    assert "WITHOUT ROWID" in window.schema_title.text()
    assert "rows addressed by key" in window.schema_title.text()


def test_happy_the_trees_filter_asks_sqlite(window):
    window.tree_filter.setText("ord")
    wait_for(lambda: [n for n, _t in window.tree_model.groups[0]] == ["orders"],
             what="the filtered tree")
    settle(window)
    assert [n for n, _t in window.tree_model.groups[2]] == ["orders_customer"]
    assert window.tree_model.index(0, 1).data() == "1 of 3"
    window.tree_filter.clear()
    wait_for(lambda: len(window.tree_model.groups[0]) == 3, what="the whole tree")


def test_happy_structure_changes_go_through_the_pending_transaction(window, boxes, monkeypatch,
                                                                    db):
    from ui import sqlite_dialogs as D

    def accept(prepare):
        def run(dialog):
            prepare(dialog)
            return QDialog.DialogCode.Accepted
        return run

    monkeypatch.setattr(D.CreateTableDialog, "exec", accept(
        lambda d: (d.name.setText("made"), d.add_column("label", "TEXT"))))
    window.create_table()
    settle(window)
    assert window._selected == ("table", "made", "made") and window.info.name == "made"
    assert window.info.column_names == ["id", "label"]
    monkeypatch.setattr(D.AddColumnDialog, "exec", accept(
        lambda d: (d.name.setText("extra"), d.decl.setCurrentText("INTEGER"))))
    window.add_column()
    settle(window)
    assert window.info.column_names == ["id", "label", "extra"]
    monkeypatch.setattr(UB.SqliteBrowserWindow, "_ask_name", lambda self, *a: "renamed")
    window.columns_view.setCurrentIndex(window.columns_model.index(2, 0))
    window.rename_column()
    settle(window)
    assert window.info.column_names == ["id", "label", "renamed"]
    monkeypatch.setattr(D.CreateIndexDialog, "exec", accept(
        lambda d: (d.list.item(1).setCheckState(Qt.CheckState.Checked), d.name.setText("ix"))))
    window.create_index()
    settle(window)
    assert ("ix", "made") in window.tree_model.groups[2]
    boxes.answers["Drop Column"] = QMessageBox.StandardButton.Yes
    window.columns_view.setCurrentIndex(window.columns_model.index(2, 0))
    window.drop_column()
    settle(window)
    assert window.info.column_names == ["id", "label"]
    window.rename_table()
    settle(window)
    assert window.info.name == "renamed" and window.pending == 6
    assert on_disk(db, "SELECT count(*) FROM sqlite_master WHERE name IN ('made','renamed')") \
        == [(0,)]
    window.drop_selected()                          # the default answer: No
    settle(window)
    assert window.info.name == "renamed"
    boxes.answers["Drop"] = QMessageBox.StandardButton.Yes
    window.drop_selected()
    settle(window)
    assert "renamed" not in [n for n, _t in window.tree_model.groups[0]]
    assert "all its rows" in boxes.text_of("Drop")
    window.commit()
    settle(window)
    assert on_disk(db, "SELECT count(*) FROM sqlite_master WHERE name IN ('made','renamed','ix')"
                   ) == [(0,)]


def test_sad_what_sqlite_cannot_alter_is_explained(window, boxes):
    select(window, "table", "orders")
    window.tabs.setCurrentWidget(window.schema_page)
    window.drop_column()                            # no column chosen
    assert "Choose a column" in boxes.text_of("SQLite Browser")
    boxes.answers["Drop Column"] = QMessageBox.StandardButton.Yes
    window.columns_view.setCurrentIndex(window.columns_model.index(1, 0))   # indexed
    window.drop_column()
    settle(window)
    assert "rebuild" in boxes.text_of("SQLite Browser") and window.pending == 0


def test_happy_the_sql_tab_runs_in_the_same_transaction(window, boxes, db):
    boxes.answers["Run Script"] = QMessageBox.StandardButton.Yes
    tab = window.sql_tab
    tab.editor.setPlainText("CREATE TABLE made(a); INSERT INTO made VALUES (1), (2); "
                            "SELECT a FROM made ORDER BY a")
    tab.run()
    wait_for(lambda: tab._running is None and window.pending == 1, what="the script")
    settle(window)
    assert tab.grid.model.rows == [[1], [2]] and "Run Script" in boxes.titles()
    assert "made" in [n for n, _t in window.tree_model.groups[0]]
    assert window.changes_model.rows[0][1] == "SQL: 3 statements"
    assert on_disk(db, "SELECT count(*) FROM sqlite_master WHERE name = 'made'") == [(0,)]
    boxes.answers["Revert"] = QMessageBox.StandardButton.Yes
    window.revert()
    settle(window)
    assert "made" not in [n for n, _t in window.tree_model.groups[0]]


#: A statement that changes every row of a table and takes minutes doing it.
QUADRATIC = ("UPDATE orders SET qty = (SELECT count(*) FROM orders AS o, orders AS p "
             "WHERE o.id <= orders.id) WHERE 1")


def _run_long_write(window, boxes):
    """Two pending changes, then the long UPDATE running in the SQL tab."""
    boxes.answers["Run Script"] = QMessageBox.StandardButton.Yes
    window.grid.set_cell(0, 1, "first")
    settle(window)
    window.grid.set_cell(1, 1, "second")
    settle(window)
    assert window.pending == 2
    tab = window.sql_tab
    tab.editor.setPlainText(QUADRATIC)
    tab.run()
    wait_for(lambda: window.link.worker.current is not None
             and window.link.worker.current.label == "Running SQL…"
             and window.link.worker.current.state == "running", what="the long UPDATE")
    time.sleep(0.2)
    return tab


def test_sad_stopping_a_write_asks_first_when_changes_are_pending(window, boxes, db):
    """A write that is stopped makes SQLite roll back the WHOLE transaction:
    the window says so before, and No lets the statement run on."""
    tab = _run_long_write(window, boxes)
    running = window.link.worker.current
    assert running.writes
    boxes.answers["Stop"] = QMessageBox.StandardButton.No
    tab.stop()
    assert "Stop" in boxes.titles() and "2 pending changes" in boxes.text_of("Stop")
    pump(0.3)
    assert window.link.worker.current is running and not running.cancelled
    boxes.answers["Stop"] = QMessageBox.StandardButton.Yes
    began = time.monotonic()
    window.stop()                             # the busy line's Stop asks the same
    wait_for(lambda: tab._running is None, what="the stop")
    settle(window)
    assert time.monotonic() - began < 5
    assert window.pending == 0 and window.changes_model.rows == []
    assert "rolled the whole open transaction back" in tab.messages.toPlainText()
    assert window.grid.model.value(0, 1) == "Customer 1"        # read again: as committed
    assert on_disk(db, "SELECT name FROM customers WHERE id = 1") == [("Customer 1",)]
    window.grid.set_cell(0, 1, "after")                         # and the window goes on
    settle(window)
    assert window.pending == 1


def test_edge_a_write_with_nothing_pending_is_stopped_without_a_question(window, boxes):
    boxes.answers["Run Script"] = QMessageBox.StandardButton.Yes
    tab = window.sql_tab
    tab.editor.setPlainText(QUADRATIC)
    tab.run()
    wait_for(lambda: window.link.worker.current is not None
             and window.link.worker.current.state == "running"
             and window.link.worker.current.label == "Running SQL…", what="the long UPDATE")
    tab.stop()
    wait_for(lambda: tab._running is None, what="the stop")
    settle(window)
    assert "Stop" not in boxes.titles() and window.pending == 0
    assert "Stopped" in tab.messages.toPlainText()


def test_happy_import_and_export_through_the_window(window, boxes, tmp_path, monkeypatch, db):
    from PyQt6.QtWidgets import QFileDialog

    from ui import sqlite_dialogs as D

    source = tmp_path / "cities.csv"
    source.write_text("city,people\nWien,1900000\nGraz,290000\n", encoding="utf-8")
    monkeypatch.setattr(QFileDialog, "getOpenFileName",
                        staticmethod(lambda *a, **k: (str(source), "")))

    def accept(dialog):
        wait_for(lambda: dialog.preview is not None, what="the preview")
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(D.CsvImportDialog, "exec", accept)
    window.import_csv()
    settle(window)
    assert window.info.name == "cities" and window.grid.model.rows == [
        ["Wien", 1900000], ["Graz", 290000]]
    assert window.pending == 1 and "2 rows imported" in window.changes_model.rows[0][1]
    out = tmp_path / "cities.json"
    window.export_to(str(out), {"scope": "rows", "format": "json", "delimiter": ",",
                                "header": True}, window.grid, window.info)
    settle(window)
    assert '"city": "Wien"' in out.read_text() and "Exported 2 rows" in window.status.text()
    dump = tmp_path / "all.sql"
    window.export_to(str(dump), {"scope": "dump", "format": "sql", "delimiter": ",",
                                 "header": True}, None, None)
    settle(window)
    assert 'INSERT INTO "cities"' in dump.read_text() and "Exported 4 tables" in \
        window.status.text()
    assert on_disk(db, "SELECT count(*) FROM sqlite_master WHERE name = 'cities'") == [(0,)]


def test_happy_the_database_tab_says_what_protects_the_window(window):
    window.tabs.setCurrentWidget(window.database_page)
    settle(window)
    labels = window.info_labels
    assert labels["journal"].text() == "delete" and labels["encoding"].text() == "UTF-8"
    assert "pages of 4096 bytes" in labels["pages"].text()
    assert labels["mode"].text() == "read-write"
    protection = labels["protection"].text()
    assert "trusted_schema off" in protection and "ATTACH refused" in protection
    assert "extensions off" in protection and "foreign_keys on" in protection
    for check in ("quick_check", "foreign_key_check"):
        window.run_check(check)
        settle(window)
        assert window.check_output.toPlainText() == f"PRAGMA {check}\nok"


def test_edge_a_cell_that_is_not_edited_in_place_opens_its_window(window):
    from ui.sqlite_dialogs import CellDialog

    photo = window.grid.model.columns.index("photo")
    window.grid.cell_opened.emit(window.grid.model.index(49, photo))     # customer 50: a BLOB
    pump(0.1)
    dialogs = window.findChildren(CellDialog)
    assert len(dialogs) == 1 and dialogs[0].isModal()
    assert dialogs[0].hex.toPlainText().startswith("00000000  89 50 4e 47")
    dialogs[0].close()


# -- names are data -----------------------------------------------------------------


def test_sad_a_name_from_the_file_is_never_markup(tmp_path, windows, boxes):
    path = tmp_path / "names.db"
    conn = sqlite3.connect(path)
    quoted = SB.quote_ident(HOSTILE)
    conn.execute(f"CREATE TABLE {quoted} ({quoted} TEXT, other INT)")
    conn.execute(f"INSERT INTO {quoted} VALUES (?, 1)", (HOSTILE,))
    conn.execute(f"CREATE INDEX {SB.quote_ident(HOSTILE + ' index')} ON {quoted} (other)")
    conn.commit()
    conn.close()
    window = open_window(LocalFS(), str(path))
    windows.append(window)
    assert window.info.name == HOSTILE and window.grid.model.rowCount() == 1
    window.tabs.setCurrentWidget(window.schema_page)
    edit(window, 0, "other", 2)
    window.tabs.setCurrentWidget(window.changes_page)
    settle(window)
    for label in window.findChildren(QLabel):
        text = label.text()
        if "bold" in text or "img" in text:
            assert label.textFormat() == Qt.TextFormat.PlainText, text
            assert "\n" not in text and "\u202e" not in text, text
    shown = window.tree_model.index(0, 0, window.tree_model.index(0, 0)).data()
    assert "\n" not in shown and "\u202e" not in shown
    assert "\u202e" not in window.grid.model.headerData(0, Qt.Orientation.Horizontal)
    assert "\u202e" not in window.grid.model.index(0, 0).data()
    tooltip = window.tree_model.index(0, 0, window.tree_model.index(0, 0)).data(
        Qt.ItemDataRole.ToolTipRole)
    assert "<img" not in tooltip and "&lt;b&gt;" in tooltip
    boxes.answers["Drop"] = QMessageBox.StandardButton.No
    window.drop_selected()
    question = boxes.text_of("Drop")
    assert "<b>bold</b>" not in question and "&lt;b&gt;bold" in question
    assert "<img" not in question


# -- remote files --------------------------------------------------------------------


def test_happy_a_remote_database_is_a_private_copy_and_says_so(server, windows, boxes):
    window = open_window(server, REMOTE)
    windows.append(window)
    assert not window.local and window.copy is not None
    assert window.state_strip.text() == f"Working on a copy of {REMOTE}."
    assert window.local_path == window.copy.path and os.path.exists(window.copy.path)
    assert (os.stat(window.copy.path).st_mode & 0o777) == 0o600
    wait_for(lambda: window.grid.total == 300, what="the count")   # (on state: N24)
    assert not window.read_only
    window.tabs.setCurrentWidget(window.database_page)
    settle(window)
    assert REMOTE in window.info_labels["file"].text()
    assert "a copy in" in window.info_labels["file"].text()
    assert "stays as it is until an upload" in window.info_labels["backup"].text()
    folder = window.copy.folder
    close_window(window)
    wait_for(lambda: not os.path.exists(folder), what="the copy to be removed")


def test_happy_commit_writes_the_copy_back(server, windows, boxes, tmp_path):
    window = open_window(server, REMOTE)
    windows.append(window)
    edit(window, 0, "name", "Remote Edit")
    assert remote_rows(server, tmp_path, "SELECT name FROM customers WHERE id = 1") == [
        ("Customer 1",)]
    window.commit()
    settle(window)
    assert remote_rows(server, tmp_path, "SELECT name FROM customers WHERE id = 1") == [
        ("Remote Edit",)]
    assert not window.not_uploaded and f"Uploaded to {REMOTE}" in window.status.text()
    assert not window.upload_button.isVisible()
    assert [i.name for i in server.list_dir("/data")] == ["shop.db"]
    assert [n for n in os.listdir(window.copy.folder) if n.startswith("upload-")] == []
    edit(window, 1, "name", "Second")               # and again: the new state is the baseline
    window.commit()
    settle(window)
    assert boxes.titles() == []
    assert remote_rows(server, tmp_path, "SELECT name FROM customers WHERE id = 2") == [
        ("Second",)]


def test_sad_a_file_changed_on_the_server_asks_before_it_is_replaced(server, windows, boxes,
                                                                     tmp_path):
    window = open_window(server, REMOTE)
    windows.append(window)
    edit(window, 0, "name", "Mine")
    theirs = make_db(tmp_path / "theirs.db", customers=7)
    with server.open_write(REMOTE) as fh:
        fh.write(Path(theirs).read_bytes())
    window.commit()                                  # the default answer: No
    settle(window)
    assert "Upload" in boxes.titles() and "changed on the server" in boxes.text_of("Upload")
    assert window.not_uploaded and "NOT uploaded" in window.state_strip.text()
    assert window.state_strip.isVisible()
    assert window.upload_button.isVisible()
    assert remote_rows(server, tmp_path, "SELECT count(*) FROM customers") == [(7,)]
    window.close()                                   # and closing asks again: No
    assert window.isVisible() and "Not Uploaded" in boxes.titles()
    boxes.answers["Upload"] = QMessageBox.StandardButton.Yes
    window.upload()
    settle(window)
    assert not window.not_uploaded
    assert remote_rows(server, tmp_path, "SELECT name FROM customers WHERE id = 1") == [
        ("Mine",)]


def test_sad_a_journal_on_the_server_stops_the_upload(server, windows, boxes, tmp_path):
    window = open_window(server, REMOTE)
    windows.append(window)
    edit(window, 0, "name", "Mine")
    before = server.open_read(REMOTE).read()
    with server.open_write(REMOTE + "-journal") as fh:
        fh.write(b"j" * 1024)
    window.commit()
    settle(window)
    assert "Not Uploaded" in boxes.titles() and "rollback journal" in boxes.text_of(
        "Not Uploaded")
    assert server.open_read(REMOTE).read() == before and window.not_uploaded
    server.remove(REMOTE + "-journal")
    with server.open_write(REMOTE + "-wal") as fh:
        fh.write(b"w" * 1024)
    window.upload()                                  # a log there: asked, default No
    settle(window)
    assert "write-ahead log" in boxes.text_of("Upload") and window.not_uploaded
    boxes.answers["Upload"] = QMessageBox.StandardButton.Yes
    window.upload()
    settle(window)
    assert not window.not_uploaded and not server.exists(REMOTE + "-wal")
    assert remote_rows(server, tmp_path, "SELECT name FROM customers WHERE id = 1") == [
        ("Mine",)]


def test_sad_a_failed_upload_keeps_the_changes_in_the_copy(server, windows, boxes, tmp_path,
                                                           monkeypatch):
    window = open_window(server, REMOTE)
    windows.append(window)
    edit(window, 0, "name", "Mine")
    real = server.open_write
    monkeypatch.setattr(server, "open_write",
                        lambda path, append=False: (_ for _ in ()).throw(OSError("link down")))
    window.commit()
    settle(window)
    assert window.not_uploaded and "Not uploaded" in boxes.text_of("SQLite Browser")
    assert on_disk(window.copy.path, "SELECT name FROM customers WHERE id = 1") == [("Mine",)]
    monkeypatch.setattr(server, "open_write", real)
    window.upload()
    settle(window)
    assert not window.not_uploaded
    assert remote_rows(server, tmp_path, "SELECT name FROM customers WHERE id = 1") == [
        ("Mine",)]


def test_happy_a_large_remote_file_asks_before_the_download(server, windows, boxes,
                                                            monkeypatch):
    monkeypatch.setattr(SR, "ASK_ABOVE", 1024)
    boxes.answers["Large Database"] = QMessageBox.StandardButton.No
    fetched = []
    real = SR.WorkingCopy.fetch
    monkeypatch.setattr(SR.WorkingCopy, "fetch",
                        classmethod(lambda cls, *a, **k: fetched.append(1) or real(*a, **k)))
    window = UB.SqliteBrowserWindow(server, REMOTE, None)
    windows.append(window)
    window.show()
    window.start()
    wait_for(lambda: "Large Database" in boxes.titles(), what="the question")
    wait_for(lambda: not window.isVisible(), what="the window to close")   # on state (N24)
    assert fetched == [] and window.copy is None
    assert "temporary copy" in boxes.text_of("Large Database")
    boxes.answers["Large Database"] = QMessageBox.StandardButton.Yes
    yes = open_window(server, REMOTE)
    windows.append(yes)
    wait_for(lambda: yes.grid.total == 300, what="the count")
    assert fetched == [1]


def test_sad_a_download_that_fails_or_is_stopped_leaves_no_copy(server, windows, boxes,
                                                               monkeypatch):
    folders = []
    real = SR.WorkingCopy.new_folder
    monkeypatch.setattr(SR.WorkingCopy, "new_folder",
                        staticmethod(lambda: folders.append(real()) or folders[-1]))
    monkeypatch.setattr(server, "open_read",
                        lambda path: (_ for _ in ()).throw(OSError("connection reset")))
    window = open_window(server, REMOTE)
    windows.append(window)
    assert window.copy is None and not window.tabs.isEnabled()
    assert "SQLite Browser" in boxes.titles()
    assert not any(os.path.exists(folder) for folder in folders)


def test_happy_a_production_server_is_read_only_whatever_is_tried(server, windows, boxes,
                                                                   gate, tmp_path):
    class Profile:
        production, name, host, protocol = True, "prod", "db1", "sftp"

    server._axross_profile = Profile()
    window = open_window(server, REMOTE)
    windows.append(window)
    assert window.read_only and window.badge.text() == "READ-ONLY"
    window.toggle_read_only()
    settle(window)
    edit(window, 0, "name", "prod edit")
    window.commit()
    window.upload()
    settle(window)
    assert window.read_only and window.pending == 0 and gate.asked == []
    assert "production" in boxes.text_of("SQLite Browser")
    assert remote_rows(server, tmp_path, "SELECT name FROM customers WHERE id = 1") == [
        ("Customer 1",)]
