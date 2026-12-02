"""The SQLite browser's fifth independent review: the window's findings for
axross 0.15.186.

Each test reproduces one finding (H1, H2, M4, M5, M8-M13, L3, L4, L13)
through the real window offscreen, and failed before its fix.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QMimeData, QUrl  # noqa: E402
from PyQt6.QtGui import QFont  # noqa: E402
from PyQt6.QtWidgets import QFileDialog, QMessageBox  # noqa: E402

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_remote as SR  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, make_db, on_disk, open_window, pump, settle, wait_for)
from tests.test_sqlite_review5 import fake_mounts  # noqa: E402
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


def wal_db(path) -> str:
    make_db(path, customers=20)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.close()
    return str(path)


# -- H2, M12: a database on a mount of a remote file system ----------------------------------------


@pytest.mark.parametrize("kind", ["fuse.sshfs", "nfs4", "cifs"])
def test_sad_a_database_on_a_mount_is_read_from_a_private_copy_and_nothing_written_there(
        tmp_path, windows, boxes, monkeypatch, kind):
    mount = tmp_path / "mnt"
    mount.mkdir()
    fake_mounts(monkeypatch, [(str(mount), kind)])
    path = wal_db(mount / "phone.db")
    listing = {p.name: p.stat().st_mtime_ns for p in mount.iterdir()}
    window = open_window(LocalFS(), path)
    windows.append(window)
    assert window.read_only and window.locked and not window.local
    assert window.copy is not None and not window.local_path.startswith(str(mount))
    assert kind in window.state_strip.text()
    window.grid.set_cell(0, col(window, "name"), "x")
    settle(window)
    close_window(window)
    pump(0.5)
    assert {p.name: p.stat().st_mtime_ns for p in mount.iterdir()} == listing


# -- M13: nothing shown before it is known ---------------------------------------------------------------


def test_sad_a_slow_mount_shows_no_read_write_while_it_is_looked_at(tmp_path, windows, boxes,
                                                                    monkeypatch):
    mount = tmp_path / "mnt"
    mount.mkdir()
    fake_mounts(monkeypatch, [(str(mount), "fuse.sshfs")])
    path = make_db(mount / "slow.db", customers=5)
    real = SR.local_mode
    monkeypatch.setattr(SR, "local_mode", lambda p: (time.sleep(1.0), real(p))[1])
    window = UB.SqliteBrowserWindow(LocalFS(), path, None)
    windows.append(window)
    window.show()
    window.start()
    seen = set()
    end = time.monotonic() + 0.8
    while time.monotonic() < end:
        APP.processEvents()
        seen.add(window.badge.text())
        seen.add(window.commit_button.isVisible())
    assert "READ-WRITE" not in seen and True not in seen
    settle(window)
    assert window.badge.text() == "READ-ONLY"


def test_sad_a_hot_journal_on_a_mount_is_recovered_in_the_copy_never_on_the_mount(
        tmp_path, windows, boxes, monkeypatch):
    # (it said "Make Writable… to recover it", which cannot work on a mount: review 5, M13 -
    # the private copy is recovered instead, the mount is not touched)
    from tests.test_sqlite_review1 import hot_journal

    mount = tmp_path / "mnt"
    mount.mkdir()
    fake_mounts(monkeypatch, [(str(mount), "fuse.sshfs")])
    (tmp_path / "src").mkdir()
    source = hot_journal(tmp_path / "src")
    for suffix in ("", "-journal"):
        (mount / ("hot.db" + suffix)).write_bytes(Path(source + suffix).read_bytes())
    listing = {p.name: p.read_bytes() for p in mount.iterdir()}
    window = open_window(LocalFS(), str(mount / "hot.db"))
    windows.append(window)
    assert window._opened and window.read_only
    assert not [t for t, text in boxes.shown if "Make Writable" in text]
    close_window(window)
    pump(0.3)
    assert {p.name: p.read_bytes() for p in mount.iterdir()} == listing


# -- M4: the question when the backup cannot be written ---------------------------------------------


def test_sad_a_backup_that_fails_inside_sqlite_still_asks_to_go_on(window, boxes, monkeypatch):
    def failing(conn, dest, **kwargs):
        raise SB.BrowserError("The copy could not be written: disk I/O error")

    monkeypatch.setattr(SB, "copy_database", failing)
    window.grid.set_cell(0, col(window, "name"), "x")
    settle(window)
    assert "No Backup" in boxes.titles() and "disk" in boxes.text_of("No Backup")


# -- M5: a file moved over the database while a large change waits -----------------------------------


def test_sad_a_file_moved_over_a_database_with_a_large_pending_change_stays_whole(
        tmp_path, windows, boxes):
    path = tmp_path / "app.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT)")
    conn.executemany("INSERT INTO t(a) VALUES (?)", ((f"orig {i:06d} " + "x" * 90,)
                                                     for i in range(60_000)))
    conn.commit()
    conn.close()
    new = tmp_path / "new.db"
    conn = sqlite3.connect(new)
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT)")
    conn.executemany("INSERT INTO t(a) VALUES (?)", (("NEW",) for _ in range(20_000)))
    conn.commit()
    conn.close()
    window = open_window(LocalFS(), str(path))
    windows.append(window)
    window._write_ok = True
    boxes.answers["Run Script"] = QMessageBox.StandardButton.Yes
    window.tabs.setCurrentWidget(window.sql_tab)
    window.sql_tab.editor.setPlainText("UPDATE t SET a = upper(a);")
    window.sql_tab.run()
    wait_for(lambda: window.pending == 1, 60, "the change")
    os.replace(new, path)
    code = ("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); "
            "print(c.execute('PRAGMA integrity_check').fetchone()[0], "
            "c.execute('SELECT count(*), min(a) FROM t').fetchone())")
    done = subprocess.run([sys.executable, "-c", code, str(path)], capture_output=True,
                          text=True, timeout=60)
    assert done.stdout.strip() == "ok (20000, 'NEW')", done.stdout + done.stderr


# -- M8: the state strip ----------------------------------------------------------------------------


def test_sad_a_state_of_exactly_two_lines_is_laid_out_as_two():
    from PyQt6.QtGui import QFontMetrics

    font = QFont()
    text = "word " * 30
    width = QFontMetrics(font).horizontalAdvance(text) // 2 + 60      # two lines' worth
    shown, cut = UB.two_lines(text.strip(), font, width)
    assert not cut and shown.count("\n") == 1
    assert shown.replace("\n", " ").split() == text.split()


# -- M9: closing while a commit runs -----------------------------------------------------------------


def test_sad_closing_during_a_commit_never_offers_to_discard(window, boxes, monkeypatch, db):
    real = SB.Session.commit

    def slow(session):
        time.sleep(1.5)
        return real(session)

    monkeypatch.setattr(SB.Session, "commit", slow)
    window.grid.set_cell(0, col(window, "name"), "COMMITTED")
    settle(window)
    window.commit()
    pump(0.2)
    boxes.answers["Commit Running"] = QMessageBox.StandardButton.Yes
    window.close()
    assert "Pending Changes" not in boxes.titles() and "Commit Running" in boxes.titles()
    assert window.isVisible()
    wait_for(lambda: not window.isVisible(), 15, "the close after the commit")
    assert on_disk(db, "SELECT name FROM customers WHERE id = 1") == [("COMMITTED",)]


# -- M10: the SQL tab's order with a result shown ------------------------------------------------------


def test_sad_the_sql_result_comes_after_the_editor_in_the_tab_order(window):
    tab = window.sql_tab
    window.tabs.setCurrentWidget(tab)
    tab.editor.setPlainText("SELECT id, name FROM customers")
    tab.run()
    wait_for(lambda: tab.grid.model.rowCount() > 0, 20, "the result")
    settle(window)
    chain, widget = [window.mode_button], window.mode_button
    for _ in range(600):
        widget = widget.nextInFocusChain()
        if widget is window.mode_button:
            break
        chain.append(widget)
    index = {id(w): i for i, w in enumerate(chain)}
    filters = list(tab.grid.filters._edits.values())
    assert filters
    assert index[id(tab.editor)] < index[id(tab.parameters)] < index[id(tab.grid.view)]
    assert all(index[id(tab.editor)] < index[id(f)] < index[id(tab.grid.view)] for f in filters)


# -- M11: no keyboard trap in the dialogs ---------------------------------------------------------


def test_sad_tab_leaves_the_tables_of_create_table_and_import(window, tmp_path):
    from ui.sqlite_dialogs import CreateTableDialog, CsvImportDialog, RowDialog

    csv = tmp_path / "in.csv"
    csv.write_text("a,b\n1,2\n")
    create = CreateTableDialog(window)
    importer = CsvImportDialog(str(csv), [], window)
    row = RowDialog(window.info, window)
    try:
        assert not create.table.tabKeyNavigation()
        assert not importer.columns.tabKeyNavigation()
        assert not row.table.tabKeyNavigation()
    finally:
        for dialog in (create, importer, row):
            dialog.deleteLater()


# -- L3: a second writing window of the same file, by another name -----------------------------------


def test_sad_a_link_to_a_file_another_window_writes_opens_read_only(db, windows, tmp_path):
    link = tmp_path / "link.db"
    link.symlink_to(db)
    first = open_window(LocalFS(), db)
    windows.append(first)
    second = open_window(LocalFS(), str(link))
    windows.append(second)
    assert not first.read_only and second.read_only
    assert "Another window" in second.state_strip.text()


# -- H1 in the window: onto another window's database ---------------------------------------------------


def test_sad_save_a_copy_onto_another_windows_database_is_refused(window, windows, boxes,
                                                                   tmp_path, monkeypatch):
    other = make_db(tmp_path / "other.db", customers=7)
    second = open_window(LocalFS(), other)
    windows.append(second)
    window.grid.set_cell(0, col(window, "name"), "mine")
    settle(window)
    monkeypatch.setattr(QFileDialog, "getSaveFileName",
                        staticmethod(lambda *a, **k: (other, "")))
    window.save_copy()
    settle(window)
    assert "another window" in boxes.text_of("SQLite Browser")
    assert on_disk(other, "SELECT count(*) FROM customers") == [(7,)]


# -- L4, L13 ---------------------------------------------------------------------------------------


def test_happy_f1_opens_the_browser_in_the_guide_and_a_dropped_file_is_no_script(window):
    from ui.handbook import HELP_TOPIC_PROPERTY

    assert window.property(HELP_TOPIC_PROPERTY) == "sqlite"
    editor = window.sql_tab.editor
    editor.setPlainText("SELECT 1;")
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile("/tmp/x.db")])
    mime.setText("file:///tmp/x.db")
    editor.insertFromMimeData(mime)
    assert editor.toPlainText() == "SELECT 1;"
