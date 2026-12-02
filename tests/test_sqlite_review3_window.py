"""The SQLite browser's third independent review: the window's findings for
axross 0.15.186 (local databases read and written, remote ones read-only).

Each test reproduces one finding (the remote decision, R4, R6, R9-R12, R14)
through the real window offscreen, and failed before its fix. The heartbeats
of R5 (a 20 MB line pasted, typed after, a tab switched) are in
tests/test_sqlite_browser_heartbeat.py.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QMimeData, Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from core import sqlite_remote as SR  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, make_db, open_window, pump, settle, wait_for)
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


def remote(tmp_path):
    server = RamFsSession()
    server.mkdir("/data")
    with server.open_write("/data/shop.db") as fh:
        fh.write(Path(make_db(tmp_path / "s.db", customers=5)).read_bytes())
    return server


# -- remote databases are read-only in 0.15.186 ---------------------------------------------------


def test_sad_a_remote_database_is_read_only_with_no_way_to_write_it_back(tmp_path, windows,
                                                                        boxes):
    server = remote(tmp_path)
    window = open_window(server, "/data/shop.db", read_only=False)
    windows.append(window)
    assert window.read_only and not window.mode_button.isVisible()
    assert "Remote database: read-only" in window.state_strip.text()
    window.toggle_read_only()
    settle(window)
    window.grid.set_cell(0, 1, "edit")
    window.not_uploaded = True          # even forced: no upload path
    window.upload()
    settle(window)
    assert window.read_only and window.pending == 0 and not window._transfer_text
    with server.open_read("/data/shop.db") as fh:
        assert fh.read() == Path(tmp_path / "s.db").read_bytes()


def test_sad_an_earlier_unfinished_upload_is_reported_and_nothing_is_done(tmp_path, windows,
                                                                         boxes):
    server = remote(tmp_path)
    SR.UploadIntent(server, "/data/shop.db", {
        "remote": "/data/shop.db", "route": "rename", "step": "aside",
        "snapshot": {"size": 1, "head": "", "digest": ""},
        "old": SR.remote_signature(server, "/data/shop.db"), "old_wal": "",
        "temp": None, "aside": [["/data/shop.db-wal", "/data/shop.db-wal.0a.old"]],
        "move_logs": True, "replaced": None, "mode": None}).save()
    before = sorted((i.name, i.size) for i in server.list_dir("/data"))
    window = open_window(server, "/data/shop.db", read_only=True)
    windows.append(window)
    assert "did not finish" in window.state_strip.text()
    assert "shop.db-wal.0a.old" in window.state_strip.text()
    assert sorted((i.name, i.size) for i in server.list_dir("/data")) == before


# -- R6: after "File Replaced" -----------------------------------------------------------------


def test_sad_after_a_refused_commit_more_edits_and_a_refresh_open_the_new_file(
        window, db, tmp_path, boxes):
    window.grid.set_cell(0, 1, "mine")
    settle(window)
    theirs = make_db(tmp_path / "theirs.db", "CREATE TABLE other(a);", customers=0)
    os.replace(theirs, db)
    boxes.answers["File Replaced"] = "Revert"
    window.commit()
    settle(window)
    assert boxes.titles().count("File Replaced") == 1 and window.pending == 0
    window.refresh()                       # nothing pending: the file that has the name now
    settle(window)
    assert [name for name, _t in window.tree_model.groups[0]] == ["other"]
    assert not os.path.exists(db + "-journal")


# -- R9: Escape -------------------------------------------------------------------------------


def test_sad_escape_never_loses_a_typed_script_or_closes_from_the_editor(window, boxes):
    tab = window.sql_tab
    window.tabs.setCurrentWidget(tab)
    tab.editor.setFocus()
    QTest.keyClicks(tab.editor, "SELECT 1")
    QTest.keyClick(tab.editor, Qt.Key.Key_Escape)
    pump(0.1)
    assert window.isVisible()
    window.tabs.setCurrentWidget(window.data_page)
    edit = window.grid.filters.editor(1)
    edit.setFocus()
    QTest.keyClicks(edit, "abc")
    QTest.keyClick(edit, Qt.Key.Key_Escape)
    pump(0.1)
    assert window.isVisible() and edit.text() == ""
    boxes.answers["SQL Script Not Run"] = QMessageBox.StandardButton.No
    window.reject()
    assert window.isVisible() and "SQL Script Not Run" in boxes.titles()


# -- R10: Tab leaves every table and the editor --------------------------------------------------


def test_sad_tab_leaves_the_schema_and_changes_tables_and_the_editor(window):
    for view in (window.columns_view, window.keys_view, window.changes_view,
                 window.sql_tab.parameters):
        assert not view.tabKeyNavigation(), view
    tab = window.sql_tab
    window.tabs.setCurrentWidget(tab)
    tab.editor.setFocus()
    pump(0.05)
    QTest.keyClick(tab.editor, Qt.Key.Key_Tab, Qt.KeyboardModifier.ControlModifier)
    pump(0.05)
    assert QApplication.focusWidget() is not tab.editor


# -- R11: the filter cells' names ------------------------------------------------------------------


def test_sad_filter_cells_are_named_after_the_columns_they_are_over_now(window):
    window.tree.setCurrentIndex(window.tree_model.find("table", "orders"))
    settle(window)
    pump(0.1)
    for column, edit in window.grid.filters._edits.items():
        name = window.grid.model.headerData(column, Qt.Orientation.Horizontal)
        assert edit.accessibleName() == f"Filter for {name}"


# -- R12: the least width and a low window ---------------------------------------------------------


def test_sad_a_narrow_window_folds_the_schema_list_and_no_pane_is_zero(window):
    window.resize(UB.MIN_WIDTH, 360)
    pump(0.3)
    assert window.splitter.sizes()[0] == 0              # folded: the tabs get the width
    window.tabs.setCurrentWidget(window.schema_page)
    pump(0.1)
    assert window.columns_view.height() > 20 and window.keys_view.height() > 20
    window.tabs.setCurrentWidget(window.sql_tab)
    pump(0.1)
    assert window.sql_tab.grid.height() > 60
    window.resize(1100, 700)
    pump(0.3)
    assert window.splitter.sizes()[0] >= UB.TREE_MIN_WIDTH        # back when wide


# -- R14: an archive's lock is the file's; F3 after Make Writable ---------------------------------


def test_sad_the_archive_lock_belongs_to_the_file_and_f3_gets_its_own_window(db, windows,
                                                                            boxes):
    locked = UB.open_sqlite_browser(LocalFS(), db, None, read_only=True,
                                    locked_reason="an archive member")
    windows.append(locked)
    settle(locked)
    other = UB.open_sqlite_browser(LocalFS(), db, None)       # another way to the same file
    windows.append(other)
    settle(other)
    assert other.read_only and other.locked
    UB._LOCKED_FOLDERS.clear()


def test_sad_f3_after_make_writable_opens_a_read_only_window(tmp_path, windows, boxes):
    db = make_db(tmp_path / "f3.db", customers=5)
    backend = LocalFS()
    first = UB.open_sqlite_browser(backend, db, None, read_only=True)
    windows.append(first)
    settle(first)
    first.toggle_read_only()
    settle(first)
    assert not first.read_only
    second = UB.open_sqlite_browser(backend, db, None, read_only=True)
    windows.append(second)
    settle(second)
    assert second is not first and second.read_only
