"""The SQLite browser's eleventh independent review: the window's findings
for axross 0.15.186.

Each test reproduces one finding (N-M1, N-M2, N-L6) through the real
window offscreen, and failed before its fix; the column header's painting
cost (review 10's M3 win) is pinned beside N-M1.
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

from PyQt6.QtCore import QItemSelection, QItemSelectionModel, QPoint, Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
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


def in_session(window, sql):
    out = []
    window.submit(lambda s, _r: s._all(sql), out.append)
    settle(window)
    return out[0]


def make(tmp_path, name: str, script: str) -> str:
    path = str(tmp_path / name)
    conn = sqlite3.connect(path)
    conn.executescript(script)
    conn.commit()
    conn.close()
    return path


# -- N-M1: Ctrl+click on a selected row's header ----------------------------------------------


def test_sad_ctrl_click_on_a_row_header_takes_the_row_out_of_delete_rows(tmp_path, windows,
                                                                         boxes, monkeypatch):
    path = make(tmp_path, "h.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);"
                "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 30) "
                "INSERT INTO t SELECT x, 'a' || x FROM r;")
    window = opened(windows, path, "t")
    grid = window.grid
    header = grid.view.verticalHeader()

    def click(row, modifier=Qt.KeyboardModifier.NoModifier):
        y = header.sectionViewportPosition(row) + header.sectionSize(row) // 2
        QTest.mouseClick(header.viewport(), Qt.MouseButton.LeftButton, modifier,
                         QPoint(header.width() // 2, y))
        pump(0.05)

    click(0)
    click(9, Qt.KeyboardModifier.ShiftModifier)            # rows 1-10
    click(4, Qt.KeyboardModifier.ControlModifier)          # id 5 taken out
    asked = []
    monkeypatch.setattr(window, "confirm", lambda *a: (asked.append(a), True)[1])
    grid.delete_rows()
    settle(window)
    assert "Delete 9 rows" in asked[0][1]
    assert in_session(window, "SELECT id FROM main.t WHERE id <= 10") == [(5,)]


def test_the_column_header_paints_a_selection_of_columns_cheaply(tmp_path, windows, boxes):
    columns = 40
    path = str(tmp_path / "wide.db")
    conn = sqlite3.connect(path)
    conn.execute(f"CREATE TABLE t(id INTEGER PRIMARY KEY, "
                 f"{', '.join(f'c{i} TEXT' for i in range(columns))})")
    conn.executemany(f"INSERT INTO t VALUES (NULL, {', '.join('?' * columns)})",
                     ([f"r{r}c{i}" for i in range(columns)] for r in range(5000)))
    conn.commit()
    conn.close()
    window = opened(windows, path, "t")
    grid = loaded(window, 5000)
    model, selection = grid.model, grid.view.selectionModel()
    for col in range(1, columns + 1):
        selection.select(QItemSelection(model.index(0, col), model.index(4999, col)),
                         QItemSelectionModel.SelectionFlag.Select)
    pump(0.1)
    calls = [0]
    real = type(model).flags

    def flags(self, index):
        calls[0] += 1
        return real(self, index)

    type(model).flags = flags
    try:
        grid.view.horizontalHeader().viewport().repaint()
    finally:
        type(model).flags = real
    assert calls[0] < 1000, f"{calls[0]} flags asked to paint the column header"


# -- N-M2: Copy of large cells -------------------------------------------------------------------


def test_the_window_answers_while_large_cells_are_copied_and_the_copy_is_bounded(
        tmp_path, windows, boxes):
    from ui import sqlite_grid as G

    columns, size = 20, 4000
    path = str(tmp_path / "big.db")
    conn = sqlite3.connect(path)
    conn.execute(f"CREATE TABLE t(id INTEGER PRIMARY KEY, "
                 f"{', '.join(f'c{i} TEXT' for i in range(columns))})")
    text = "x" * size
    conn.executemany(f"INSERT INTO t VALUES (NULL, {', '.join('?' * columns)})",
                     ([text] * columns for _ in range(2000)))
    conn.commit()
    conn.close()
    window = opened(windows, path, "t")
    grid = loaded(window, 2000)
    grid.view.selectAll()
    pump(0.1)
    QApplication.clipboard().setText("")
    heartbeat = HB.Heartbeat()
    grid.copy_selection()
    wait_for(lambda: QApplication.clipboard().text(), 60, "the copied text")
    turn, gap = heartbeat.stop()
    limit = TURN * HB.machine_factor()
    assert turn < limit and gap < limit, f"a turn of {turn * 1000:.0f}, a gap of {gap * 1000:.0f} ms"
    copied = QApplication.clipboard().text()
    assert len(copied) <= G.COPY_BYTES
    rows = copied.count("\n") + 1
    assert rows < 2000 and f"The first {rows:,} of 2,000 rows were copied" in grid.note.text()


# -- N-L6: view rows that moved far ---------------------------------------------------------------


def test_sad_a_delete_on_a_view_leaves_no_deleted_row_shown(tmp_path, windows, boxes,
                                                           monkeypatch):
    constants = ", ".join(f"'same' AS k{i}" for i in range(16))
    path = make(tmp_path, "vg.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, n TEXT UNIQUE, v);"
                "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 2000) "
                "INSERT INTO t SELECT x, printf('n%06d', x), 'v' || x FROM r;"
                f"CREATE VIEW vw AS SELECT {constants}, n, v, 'w' AS w1, 'w' AS w2 FROM t;"
                "CREATE TRIGGER td INSTEAD OF DELETE ON vw BEGIN DELETE FROM t "
                "WHERE n = old.n; END;")
    window = opened(windows, path, "vw", kind="view")
    grid = loaded(window, 2000)
    monkeypatch.setattr(window, "confirm", lambda *_a: True)
    window.submit(lambda s, r: time.sleep(0.5), label="busy")
    grid.delete_rows(targets=grid.targets(list(range(0, 150))))
    grid.delete_rows(targets=grid.targets(list(range(1000, 1100))))
    settle(window, 120)
    loaded(window, 2000)
    shown = {row[16] for row in grid.model.rows}
    assert len(grid.model.rows) == 1750
    assert not shown & {f"n{x:06d}" for x in range(1001, 1101)}
