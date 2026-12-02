"""The SQLite browser's thirteenth independent review: the window's finding
for axross 0.15.186 (N13-L1), through the real windows offscreen. It failed
before its fix. (N13-L3 widened the thread audit in
tests/test_sqlite_review12_window.py.)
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

from PyQt6.QtCore import QItemSelection, QItemSelectionModel  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import sqlite_remote as SR  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from tests.sqlite_testkit import Boxes, app, close_window, open_window, pump, settle  # noqa: E402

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


def opened(windows, path):
    w = open_window(LocalFS(), path)
    windows.append(w)
    w.tree.setCurrentIndex(w.tree_model.find("table", "t"))
    settle(w)
    grid = w.grid
    while grid.more:
        grid._ask_page()
        settle(w)
    return grid


@pytest.mark.parametrize("delays", [(0.3, 1.0), (1.0, 0.3)])
def test_sad_of_two_grids_copying_the_last_ctrl_c_is_on_the_clipboard(tmp_path, windows, boxes,
                                                                     monkeypatch, delays):
    from ui import sqlite_grid as G

    path = str(tmp_path / "c.db")
    conn = sqlite3.connect(path)
    conn.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY, " + ", ".join(
        f"c{i} TEXT" for i in range(10)) + ");"
        "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 1000) "
        "INSERT INTO t SELECT x, " + ", ".join("'v' || x" for _ in range(10)) + " FROM r;")
    conn.close()
    first, second = opened(windows, path), opened(windows, path)
    waits = list(delays)
    real = G._copy_text

    def slowed(*args):
        wait = waits.pop(0)
        made = real(*args)
        time.sleep(wait)          # a slow machine: which copy lands first is chosen here
        return made

    monkeypatch.setattr(G, "_copy_text", slowed)
    QApplication.clipboard().setText("BEFORE")
    first.view.selectAll()
    first.copy_selection()                                   # all 11 columns
    model = second.model
    second.view.selectionModel().select(QItemSelection(model.index(0, 1), model.index(999, 3)),
                                        QItemSelectionModel.SelectionFlag.Select)
    second.copy_selection()                                  # 3 columns: the last Ctrl+C
    for thread in [t for t in threading.enumerate() if t.name == "sqlite-grid-copy"]:
        thread.join(10)
    pump(0.3)
    text = QApplication.clipboard().text()
    assert text.split("\n")[0].count("\t") == 2, text[:80]
    assert second.note.text() == "Copied 1,000 rows."
    assert not first.note.text().startswith("Copied")
