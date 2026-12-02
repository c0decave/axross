"""The SQLite browser's ninth independent review: the window's findings
for axross 0.15.186.

Each test reproduces one finding (N1-N4, N6, U9's overclaim) through the
real window offscreen, and failed before its fix. The principle: what an
action acts on names its row by key and what was read, the table it is of
and the session that read it; a selection is taken by its ranges and only
when Delete or Set to NULL is chosen - never cell by cell on every
right-click.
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

from PyQt6.QtWidgets import QApplication, QMenu  # noqa: E402

from core import sqlite_remote as SR  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, open_window, pump, settle)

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


def make(tmp_path, name: str, script: str) -> str:
    path = str(tmp_path / name)
    conn = sqlite3.connect(path)
    conn.executescript(script)
    conn.commit()
    conn.close()
    return path


def opened(windows, path, table: str, kind: str = "table"):
    w = open_window(LocalFS(), path)
    windows.append(w)
    w._write_ok = True
    w.tree.setCurrentIndex(w.tree_model.find(kind, table))
    settle(w)
    return w


def in_session(window, sql):
    out = []
    window.submit(lambda s, _r: s._all(sql), out.append)
    settle(window)
    return out[0]


def two_tables(tmp_path, windows):
    path = make(tmp_path, "two.db",
                "CREATE TABLE a(id INTEGER PRIMARY KEY, note TEXT);"
                "CREATE TABLE b(id INTEGER PRIMARY KEY, note TEXT);"
                + "".join(f"INSERT INTO a VALUES({i}, 'a-note-{i}');" for i in range(1, 6))
                + "".join(f"INSERT INTO b VALUES({i}, 'b-note-{i}');" for i in range(1, 6)))
    return opened(windows, path, "a")


def cells():
    from ui.sqlite_dialogs import CellDialog

    return [w for w in QApplication.topLevelWidgets()
            if isinstance(w, CellDialog) and w.isVisible()]


# -- N1: the table the row is of ------------------------------------------------------------


def test_sad_the_cell_window_never_writes_another_tables_row(tmp_path, windows, boxes):
    from ui.sqlite_dialogs import CellDialog

    window = two_tables(tmp_path, windows)
    grid = window.grid
    window.submit(lambda s, r: time.sleep(0.8), label="busy")
    window.tree.setCurrentIndex(window.tree_model.find("table", "b"))   # queued behind it
    pump(0.05)
    dialog = CellDialog(grid, 0, grid.model.columns.index("note"), window)   # a's cell
    dialog.show()
    settle(window)
    assert grid.info.name == "b"
    dialog.text.setPlainText("MEANT FOR a")
    dialog.apply()
    settle(window)
    assert in_session(window, "SELECT note FROM b WHERE id = 1") == [("b-note-1",)]
    assert QApplication.clipboard().text() == "MEANT FOR a"           # never lost
    for d in cells():
        d.close()


def test_sad_menu_actions_never_act_on_another_tables_row(tmp_path, windows, boxes,
                                                         monkeypatch):
    window = two_tables(tmp_path, windows)
    grid = window.grid

    def exec_(menu, *_args):
        settle(window)                     # the switch to b lands while the menu is open
        for item in menu.actions():
            if item.text() == "Duplicate Row":
                item.trigger()

    monkeypatch.setattr(QMenu, "exec", exec_)
    window.submit(lambda s, r: time.sleep(0.6), label="busy")
    window.tree.setCurrentIndex(window.tree_model.find("table", "b"))
    pump(0.05)
    grid._context_menu(grid.view.visualRect(grid.model.index(0, 1)).center())
    settle(window)
    assert in_session(window, "SELECT count(*) FROM a") == [(5,)]
    assert in_session(window, "SELECT count(*) FROM b") == [(5,)]


# -- N2: another program's change of the edited cell -------------------------------------------


def test_sad_the_cell_window_never_overwrites_another_programs_change_of_its_cell(
        tmp_path, windows, boxes):
    from ui.sqlite_dialogs import CellDialog

    path = make(tmp_path, "lu.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT, v TEXT);"
                + "".join(f"INSERT INTO t VALUES({i}, 'a{i}', 'v{i}');" for i in range(1, 11)))
    window = opened(windows, path, "t")
    grid = window.grid
    vcol = grid.model.columns.index("v")
    window.submit(lambda s, r: time.sleep(0.8), label="busy")
    grid.view.setCurrentIndex(grid.model.index(5, 0))
    grid.duplicate_row()                                     # queued: the grid is read again
    dialog = CellDialog(grid, 0, vcol, window)
    dialog.show()
    other = sqlite3.connect(path)
    other.execute("UPDATE t SET v = 'THEIRS' WHERE id = 1")
    other.commit()
    other.close()
    settle(window)
    assert grid.model.value(0, vcol) == "THEIRS"
    dialog.text.setPlainText("v1 edited by me")
    dialog.apply()
    settle(window)
    assert in_session(window, "SELECT v FROM t WHERE id = 1") == [("THEIRS",)]
    again = cells()
    assert again and again[-1].text.toPlainText() == "v1 edited by me"
    assert "THEIRS" in again[-1].note.text()                 # what differs is said
    for d in again:
        d.close()


# -- N3: a right-click with a large selection --------------------------------------------------


def test_the_window_answers_a_right_click_after_select_all_on_10000_rows(tmp_path, windows,
                                                                        boxes, monkeypatch):
    from tests.markdown_heartbeat import machine_factor

    columns = 40
    path = str(tmp_path / "wide.db")
    conn = sqlite3.connect(path)
    conn.execute(f"CREATE TABLE t(id INTEGER PRIMARY KEY, "
                 f"{', '.join(f'c{i} TEXT' for i in range(columns))})")
    conn.executemany(f"INSERT INTO t VALUES (NULL, {', '.join('?' * columns)})",
                     ([f"r{r}c{i}" for i in range(columns)] for r in range(10_000)))
    conn.commit()
    conn.close()
    window = opened(windows, path, "t")
    grid = window.grid
    while grid.more and len(grid.model.rows) < 10_000:
        grid._ask_page()
        settle(window)
    assert len(grid.model.rows) == 10_000
    grid.view.selectAll()
    pump(0.1)
    monkeypatch.setattr(QMenu, "exec", lambda menu, *_a: None)
    began = time.perf_counter()
    grid._context_menu(grid.view.visualRect(grid.model.index(3, 2)).center())
    spent = time.perf_counter() - began
    assert spent < 0.2 * machine_factor(), f"the right-click took {spent * 1000:.0f} ms"
    began = time.perf_counter()
    grid.copy_selection()                                   # Ctrl+C on all of it
    spent = time.perf_counter() - began
    assert spent < 2.0 * machine_factor(), f"Copy took {spent * 1000:.0f} ms"


def test_sad_delete_of_a_huge_selection_is_bounded_and_said(tmp_path, windows, boxes):
    path = make(tmp_path, "many.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, v);"
                "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE "
                "x < 3000) INSERT INTO t(v) SELECT x FROM c;")
    window = opened(windows, path, "t")
    grid = window.grid
    while grid.more:
        grid._ask_page()
        settle(window)
    grid.view.selectAll()
    grid.delete_rows()
    settle(window)
    assert "At most" in boxes.text_of("SQLite Browser")
    assert window.pending == 0


# -- N4: a view's row after a Delete -------------------------------------------------------------


def test_sad_after_a_delete_on_a_view_the_menu_opens_the_row_it_was_opened_on(
        tmp_path, windows, boxes, monkeypatch):
    path = make(tmp_path, "vw.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, n TEXT, v TEXT);"
                + "".join(f"INSERT INTO t VALUES({i}, 'n{i:02d}', 'v{i}');" for i in range(1, 11))
                + "CREATE VIEW vw AS SELECT n, v FROM t;"
                "CREATE TRIGGER tu INSTEAD OF UPDATE ON vw BEGIN UPDATE t SET v = new.v "
                "WHERE n = old.n; END;"
                "CREATE TRIGGER td INSTEAD OF DELETE ON vw BEGIN DELETE FROM t "
                "WHERE n = old.n; END;")
    window = opened(windows, path, "vw", kind="view")
    grid = window.grid
    opened_on = []
    grid.cell_opened.disconnect()
    grid.cell_opened.connect(lambda index: opened_on.append(grid.model.value(index.row(), 0)))

    def exec_(menu, *_args):
        settle(window)                                       # the queued Delete lands
        for item in menu.actions():
            if item.text() == "Open Cell…":
                item.trigger()

    monkeypatch.setattr(QMenu, "exec", exec_)
    monkeypatch.setattr(window, "confirm", lambda *_a: True)
    window.submit(lambda s, r: time.sleep(0.6), label="busy")
    grid.delete_rows(targets=grid.targets([1]))             # n02, queued
    grid.view.setCurrentIndex(grid.model.index(4, 1))
    assert grid.model.value(4, 0) == "n05"
    grid._context_menu(grid.view.visualRect(grid.model.index(4, 1)).center())
    settle(window)
    assert grid.model.value(4, 0) == "n06"                    # the rows moved up
    assert opened_on == ["n05"]


# -- N6: Add Row across a table switch ---------------------------------------------------------


def test_sad_add_row_after_a_table_switch_leaves_the_other_tables_grid_alone(
        tmp_path, windows, boxes, monkeypatch):
    from ui import sqlite_dialogs as D

    path = make(tmp_path, "two.db",
                "CREATE TABLE a(id INTEGER PRIMARY KEY, note TEXT);"
                "CREATE TABLE b(id INTEGER PRIMARY KEY, note TEXT);"
                + "".join(f"INSERT INTO a VALUES({i}, 'a{i}');" for i in range(1, 300))
                + "".join(f"INSERT INTO b VALUES({i}, 'b{i}');" for i in range(1, 600)))
    window = opened(windows, path, "a")
    grid = window.grid
    window.submit(lambda s, r: time.sleep(0.6), label="busy")
    window.tree.setCurrentIndex(window.tree_model.find("table", "b"))
    pump(0.05)

    def exec_(_dialog):
        settle(window)                                       # the switch lands meanwhile
        return 1

    monkeypatch.setattr(D.RowDialog, "exec", exec_)
    monkeypatch.setattr(D.RowDialog, "values", lambda _self: {"note": "NEW IN a"})
    window.add_row()
    settle(window)
    assert in_session(window, "SELECT id FROM a WHERE note = 'NEW IN a'") == [(300,)]
    assert grid.info.name == "b" and grid.start_key is None
    assert grid.model.rows[0][0] == 1


# -- U9: the handbook says what the menu does --------------------------------------------------


def test_sad_the_handbook_no_longer_overclaims_the_menu():
    usage = (ROOT / "docs" / "USAGE.md").read_text("utf-8")
    assert "also when the rows are read again while it\n    is open" not in usage
    assert "or says it is no longer there" in usage
