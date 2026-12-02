"""The SQLite browser's tenth independent review: the window's findings
for axross 0.15.186.

Each test reproduces one finding (M3-M5, L4, S4) through the real window
offscreen, and failed before its fix. M3-M5 are GUI freezes: each test
measures the GUI thread's longest turn with a heartbeat, against the
no-freeze rule's 200 ms (scaled by the machine's speed).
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

from PyQt6.QtCore import QItemSelection, QItemSelectionModel  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import sqlite_remote as SR  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from tests import markdown_heartbeat as HB  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, open_window, pump, settle, wait_for)

APP = app()
TURN = 0.2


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


def opened(windows, path, name: str, kind: str = "table"):
    w = open_window(LocalFS(), path)
    windows.append(w)
    w._write_ok = True
    w.tree.setCurrentIndex(w.tree_model.find(kind, name))
    settle(w)
    return w


def loaded(window, rows: int):
    grid = window.grid
    while grid.more and len(grid.model.rows) < rows:
        grid._ask_page()
        settle(window)
    return grid


def wide_table(tmp_path, rows: int, columns: int = 40) -> str:
    path = str(tmp_path / "wide.db")
    conn = sqlite3.connect(path)
    conn.execute(f"CREATE TABLE t(id INTEGER PRIMARY KEY, "
                 f"{', '.join(f'c{i} TEXT' for i in range(columns))})")
    conn.executemany(f"INSERT INTO t VALUES (NULL, {', '.join('?' * columns)})",
                     ([f"r{r}c{i}" for i in range(columns)] for r in range(rows)))
    conn.commit()
    conn.close()
    return path


def assert_no_freeze(heartbeat, what: str) -> None:
    """Neither a turn of the GUI thread's CPU nor a wall-clock gap between two
    ticks (the machine's own wait for a CPU left out) past TURN."""
    turn, gap = heartbeat.stop()
    limit = TURN * HB.machine_factor()
    assert turn < limit and gap < limit, (
        f"{what}: a turn of {turn * 1000:.0f} ms, a gap of {gap * 1000:.0f} ms")


# -- M3: Copy --------------------------------------------------------------------------------------


@pytest.mark.parametrize("shape", ["columns", "rows", "all"])
def test_the_window_answers_while_a_fragmented_selection_is_copied(tmp_path, windows, boxes,
                                                                   shape):
    window = opened(windows, wide_table(tmp_path, 5000), "t")
    grid = loaded(window, 5000)
    model, selection = grid.model, grid.view.selectionModel()
    selection.clearSelection()
    if shape == "columns":                        # Ctrl+click on 40 column headers
        for col in range(1, 41):
            selection.select(QItemSelection(model.index(0, col), model.index(4999, col)),
                             QItemSelectionModel.SelectionFlag.Select)
    elif shape == "rows":                         # 1,000 rows, one by one
        chosen = QItemSelection()
        for row in range(0, 2000, 2):
            chosen.select(model.index(row, 0), model.index(row, 40))
        selection.select(chosen, QItemSelectionModel.SelectionFlag.Select)
    else:
        grid.view.selectAll()
    pump(0.1)
    QApplication.clipboard().setText("")
    heartbeat = HB.Heartbeat()
    grid.copy_selection()
    wait_for(lambda: QApplication.clipboard().text(), 30, "the copied text")
    assert_no_freeze(heartbeat, f"Copy of {shape}")
    lines = QApplication.clipboard().text().split("\n")
    assert len(lines) == {"columns": 5000, "rows": 1000, "all": 5000}[shape]
    if shape == "rows":
        assert lines[0].split("\t")[1] == "r0c0" and lines[1].split("\t")[1] == "r2c0"


# -- M4: rows found again after they moved ---------------------------------------------------------


def test_the_window_answers_while_two_queued_deletes_land_on_a_repetitive_view(
        tmp_path, windows, boxes, monkeypatch):
    path = str(tmp_path / "view.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a, b, c, d, e, f, g, h, n)")
    conn.executemany("INSERT INTO t VALUES (NULL, 1, 1, 1, 1, 1, 1, 1, 1, ?)",
                     ((f"n{i:06d}",) for i in range(10_000)))
    conn.execute("CREATE VIEW v AS SELECT a, b, c, d, e, f, g, h, n FROM t")
    conn.execute("CREATE TRIGGER vd INSTEAD OF DELETE ON v BEGIN DELETE FROM t "
                 "WHERE n = old.n; END")
    conn.commit()
    conn.close()
    window = opened(windows, path, "v", kind="view")
    grid = loaded(window, 10_000)
    monkeypatch.setattr(window, "confirm", lambda *_a: True)
    window.submit(lambda s, r: time.sleep(0.5), label="busy")
    grid.delete_rows(targets=grid.targets(list(range(0, 2000))))
    grid.delete_rows(targets=grid.targets(list(range(2000, 4000))))
    heartbeat = HB.Heartbeat()
    settle(window, 60)
    assert_no_freeze(heartbeat, "two queued deletes of 2,000 view rows")
    loaded(window, 6000)
    assert len(grid.model.rows) == 6000 and grid.model.rows[0][8] == "n004000"


# -- M5: the schema of thousands of objects -----------------------------------------------------


def test_the_window_answers_while_a_schema_of_20000_objects_is_shown(tmp_path, windows,
                                                                     boxes):
    path = str(tmp_path / "many.db")
    conn = sqlite3.connect(path)
    conn.execute("BEGIN")
    for i in range(10_000):
        conn.execute(f"CREATE TABLE t{i:05d}(id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute(f"CREATE INDEX t{i:05d}_name ON t{i:05d}(name)")
    conn.commit()
    conn.close()
    heartbeat = HB.Heartbeat()
    window = open_window(LocalFS(), path)
    windows.append(window)
    settle(window, 60)
    assert_no_freeze(heartbeat, "opening a schema of 20,000 objects")
    assert window.tree_model.find("table", "t09999") is not None
    # what one fit of the tree costs, counted rather than timed (the freeze of 0.5-0.8 s
    # was seen on a loaded machine): it measures the rows in view and a few more, not
    # Qt's 1,000 per column at every fit
    model, calls = window.tree_model, [0]
    real = type(model).data

    def counted(self, *args):
        calls[0] += 1
        return real(self, *args)

    type(model).data = counted
    try:
        window._tree_fit.fit()
    finally:
        type(model).data = real
    assert calls[0] < 3000, f"{calls[0]} cells read for one fit"


# -- L4: Set to NULL says when it stops ----------------------------------------------------------


def test_sad_set_to_null_says_when_it_stops_at_its_cap(tmp_path, windows, boxes):
    window = opened(windows, wide_table(tmp_path, 1000, columns=5), "t")
    grid = loaded(window, 1000)
    model = grid.model
    grid.view.selectionModel().select(        # the text columns of every row
        QItemSelection(model.index(0, 1), model.index(999, 5)),
        QItemSelectionModel.SelectionFlag.Select)
    grid.set_null()
    settle(window, 60)
    assert "took the first 200 rows" in boxes.text_of("SQLite Browser")
    # one change for its 200 rows (review 12, N12-M1: it was a change, and a box, each)
    assert window.pending == 1
    done = []
    window.submit(lambda s, _r: s._all("SELECT count(*) FROM main.t WHERE c0 IS NULL"),
                  done.append)
    settle(window)
    assert done == [[(200,)]]


# -- S4: two tables that swapped their names ---------------------------------------------------------


def test_sad_a_row_of_a_table_whose_name_another_took_is_not_written(tmp_path, windows, boxes):
    path = str(tmp_path / "swap.db")
    conn = sqlite3.connect(path)
    conn.executescript("CREATE TABLE a(id INTEGER PRIMARY KEY, v); "
                       "CREATE TABLE b(id INTEGER PRIMARY KEY, v); "
                       "INSERT INTO a VALUES (1, 'same'); INSERT INTO b VALUES (1, 'same');")
    conn.close()
    window = opened(windows, path, "a")
    grid = window.grid
    target = grid.anchor(0)                       # a row of the old a
    for old, new in (("a", "tmp"), ("b", "a"), ("tmp", "b")):
        window.submit(lambda s, _r, old=old, new=new: s.rename_table(old, new))
    settle(window)
    window.load_schema()
    settle(window)
    window.tree.setCurrentIndex(window.tree_model.find("table", "a"))
    settle(window)
    grid.show_table(grid.info)                     # the name a, another table now
    settle(window)
    assert grid.find_anchor(target, 0) is None
