"""The SQLite browser's twelfth independent review: the window's findings
for axross 0.15.186.

Each test reproduces one finding (N12-H1, N12-M1, N12-L4 to N12-L6, notes 1
and 3) through the real window offscreen, and failed before its fix. The
crash of N12-H1 runs in a child process: it took the whole process down.
"""

from __future__ import annotations

import ast
import os
import sqlite3
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QItemSelection, QItemSelectionModel, QPoint, Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QDialog  # noqa: E402

from core import sqlite_remote as SR  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, open_window, pump, settle)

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


def wide(tmp_path, rows: int, columns: int) -> str:
    return make(tmp_path, "wide.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, "
                + ", ".join(f"c{i} TEXT" for i in range(columns)) + ");"
                f"WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < {rows}) "
                "INSERT INTO t SELECT x, " + ", ".join(f"'v{i}-' || x" for i in range(columns))
                + " FROM r;")


def slow_copies(monkeypatch, seconds: float = 0.5):
    """The copy thread takes *seconds* more (a slow machine)."""
    import time

    from ui import sqlite_grid as G

    real = G._copy_text
    monkeypatch.setattr(G, "_copy_text", lambda *a: (time.sleep(seconds), real(*a))[1])


def copy_threads() -> list:
    import threading

    return [t for t in threading.enumerate() if t.name == "sqlite-grid-copy"]


# -- N12-H1: the window closed while Copy's thread runs -------------------------------------------


CHILD = textwrap.dedent("""
    import os, sys, tempfile, threading, time, faulthandler, sqlite3, pathlib
    faulthandler.enable()
    sys.path.insert(0, {root!r})
    from PyQt6.QtCore import QEvent, Qt
    from PyQt6.QtTest import QTest
    from core import open_limits as OL
    from core import sqlite_settings as SS
    from core.local_fs import LocalFS
    from tests.sqlite_testkit import app, pump, settle
    from ui import sqlite_grid as G
    from ui import viewer_window as VW
    from ui.sqlite_browser import SqliteBrowserWindow
    APP = app()
    OL.SETTINGS_PATH = pathlib.Path({base!r}) / "settings.json"
    SS.backup_before_write = lambda: False
    real = G._copy_text
    G._copy_text = lambda *a: (time.sleep(0.6), real(*a))[1]   # a slow machine
    path = os.path.join({base!r}, "esc.db")
    conn = sqlite3.connect(path)
    conn.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY, " + ", ".join(
        f"c{{i}} TEXT" for i in range(60)) + ");"
        "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 400) "
        "INSERT INTO t SELECT x, " + ", ".join(f"'v' || x" for i in range(60)) + " FROM r;")
    conn.commit(); conn.close()
    APP.clipboard().setText("BEFORE")
    for run in range(2):
        w = SqliteBrowserWindow(LocalFS(), path, None)
        w.resize(1100, 700)
        VW.show_independent(w)            # as axross shows it: deleted on close
        w.start(); settle(w)
        w.tree.setCurrentIndex(w.tree_model.find("table", "t")); settle(w)
        g = w.grid
        while g.more:
            g._ask_page(); settle(w)
        g.view.setFocus(); g.view.selectAll(); pump(0.02)
        QTest.keyClick(g.view, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
        pump(0.1)
        alive = [t for t in threading.enumerate() if t.name == "sqlite-grid-copy"]
        assert alive, "the copy thread was already done"
        QTest.keyClick(g.view, Qt.Key.Key_Escape)       # closes the window
        for _ in range(50):
            APP.sendPostedEvents(None, QEvent.Type.DeferredDelete); pump(0.01)
        for thread in alive:
            thread.join(10)
        pump(0.3)
    assert APP.clipboard().text() == "BEFORE", "a dropped copy reached the clipboard"
    print("SURVIVED", flush=True)
""")


def test_sad_closing_the_window_while_a_copy_is_made_never_crashes_the_process(tmp_path):
    base = tmp_path / "child"
    base.mkdir()
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
    done = subprocess.run([sys.executable, "-c", CHILD.format(root=str(ROOT), base=str(base))],
                          cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=240)
    assert done.returncode == 0, f"rc {done.returncode}:\n{done.stderr[-3000:]}"
    assert "SURVIVED" in done.stdout


#: Attributes of the windows whose values are plain data (no QObject), as a
#: closure that runs off the GUI thread may capture them: descriptions, keys,
#: texts, paths, the worker, the working copy, the backend, the progress list.
PLAIN = frozenset({
    "info", "key", "column", "value", "loaded", "sql", "params", "name",
    "result_width", "local_path", "remote_path", "backend", "copy", "worker", "path",
    "_progress_box"})
#: Calls that run their callable argument off the GUI thread: (name, argument index).
OFF_GUI = {"submit": 0, "write": 0, "start": 0, "_run_job": 1}


def _off_gui_offenders(source: str, where: str = "") -> list[str]:
    """What a callable that runs off the GUI thread - a Thread's target
    (keyword or positional, ``threading.Thread`` or a bare ``Thread``), the
    work of ``submit``/``write`` (the worker thread), ``_run_job`` and
    ``ScanJob.start`` - reaches of the window: ``self``, an alias of it, a
    method of it handed over, or a local name taken from one of its
    attributes that is not plain data (PLAIN). Local helpers it calls are
    followed (review 13, N13-L3)."""
    tree = ast.parse(source)
    scopes = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
        scopes += [n for n in cls.body if isinstance(n, ast.FunctionDef)]
    out = []
    for scope in scopes:
        local = {n.name: n for n in ast.walk(scope) if isinstance(n, ast.FunctionDef)
                 and n is not scope}
        assigned: dict[str, list] = {}
        for node in ast.walk(scope):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assigned.setdefault(target.id, []).append(node.value)
                    elif isinstance(target, ast.Tuple):
                        values = node.value.elts if isinstance(node.value, ast.Tuple) and len(
                            node.value.elts) == len(target.elts) else [node.value] * len(
                                target.elts)
                        for element, value in zip(target.elts, values):
                            if isinstance(element, ast.Name):
                                assigned.setdefault(element.id, []).append(value)

        def suspect(expr, seen=()) -> bool:
            if isinstance(expr, ast.Name):
                if expr.id == "self":
                    return True
                if expr.id in assigned and expr.id not in seen:
                    return any(suspect(v, seen + (expr.id,)) for v in assigned[expr.id])
                return False
            if isinstance(expr, ast.Attribute):
                root = expr
                while isinstance(root, ast.Attribute):
                    root = root.value
                return suspect(root, seen) and expr.attr not in PLAIN
            if isinstance(expr, ast.BoolOp):
                return any(suspect(v, seen) for v in expr.values)
            if isinstance(expr, ast.IfExp):
                return suspect(expr.body, seen) or suspect(expr.orelse, seen)
            if isinstance(expr, ast.Tuple):
                return any(suspect(v, seen) for v in expr.elts)
            return False      # a call's result, a subscript, a comprehension: a value

        for call in ast.walk(scope):
            if not isinstance(call, ast.Call):
                continue
            func = call.func
            called = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if called == "Thread":
                targets = [k.value for k in call.keywords if k.arg == "target"] + call.args[1:2]
            elif called in OFF_GUI:
                targets = call.args[OFF_GUI[called]:OFF_GUI[called] + 1]
            else:
                continue
            for target in targets:
                if isinstance(target, ast.Attribute) and suspect(target.value):
                    out.append(f"{where}:{call.lineno} a method of the window: "
                               f"{ast.unparse(target)}")
                    continue
                todo, bodies, followed = [target], [], set()
                while todo:
                    body = todo.pop()
                    if isinstance(body, ast.Name) and body.id in local \
                            and body.id not in followed:
                        followed.add(body.id)
                        body = local[body.id]
                    if not isinstance(body, (ast.Lambda, ast.FunctionDef)):
                        continue
                    bodies.append(body)
                    todo += [n.func for n in ast.walk(body) if isinstance(n, ast.Call)
                             and isinstance(n.func, ast.Name) and n.func.id in local]
                for body in bodies:
                    own = {a.arg for n in ast.walk(body) if isinstance(
                        n, (ast.Lambda, ast.FunctionDef)) for a in n.args.args + n.args.kwonlyargs}
                    own |= {n.id for n in ast.walk(body) if isinstance(n, ast.Name)
                            and isinstance(n.ctx, ast.Store)}
                    for node in ast.walk(body):
                        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) \
                                and node.id not in own and suspect(node):
                            out.append(f"{where}:{call.lineno} {node.id}")
    return sorted(set(out))


#: What review 13 found the first audit blind to (ui/audit_test_blindspots13.py): each
#: reaches a Qt object off the GUI thread, and each must be found.
BLIND_SPOTS = {
    "emit in a lambda target":
        "def f(self):\n    threading.Thread(target=lambda: self.done.emit(1)).start()",
    "alias of self":
        "def f(self):\n    grid = self\n    threading.Thread(target=lambda: grid._copied(1)).start()",
    "a widget in a local name":
        "def f(self):\n    note = self.note\n"
        "    threading.Thread(target=lambda: note.setText('x')).start()",
    "positional target": "def f(self):\n    threading.Thread(None, lambda: self._copied(1)).start()",
    "from threading import Thread": "def f(self):\n    Thread(target=lambda: self._copied(1)).start()",
    "helper called by the target":
        "def f(self):\n    def helper():\n        self._copied(1)\n    def make():\n"
        "        helper()\n    threading.Thread(target=make).start()",
    "a worker closure": "def f(self):\n    self.host.submit(lambda session, _r: self.model.reset([]), None)",
    "a ScanJob work": "def f(self):\n    self._job.start(lambda _c, _p: self.status.setText('x'))",
    "a method handed to the worker": "def f(self):\n    self.host.submit(self._work, None)",
    "a run job": "def f(self):\n    w = self.view\n    self._run_job('x', lambda c, r: w.update(), None)",
}


@pytest.mark.parametrize("label", sorted(BLIND_SPOTS))
def test_the_thread_audit_finds_each_way_to_a_qt_object(label):
    assert _off_gui_offenders(BLIND_SPOTS[label]), label


def test_the_thread_audit_lets_plain_captures_pass():
    assert not _off_gui_offenders(
        "def f(self):\n    info, rows = self.info, list(self.model.rows)\n"
        "    deliver = GuiCall(self._copied)\n"
        "    self.host.write(lambda s, _r: s.update(info, rows), None)\n"
        "    threading.Thread(target=lambda: deliver(rows)).start()\n"
        "    self._timer.start(100)")


def test_no_thread_of_the_sqlite_browser_touches_a_qt_object():
    """The audit after N12-H1, widened after review 13 (N13-L3): nothing that
    runs off the GUI thread in the SQLite browser's windows reaches a widget;
    results come back through a GuiCall."""
    offenders = []
    for name in ("ui/sqlite_grid.py", "ui/sqlite_browser.py", "ui/sqlite_sql.py",
                 "ui/sqlite_dialogs.py"):
        offenders += _off_gui_offenders((ROOT / name).read_text(encoding="utf-8"), name)
    assert not offenders, offenders


# -- N12-L5: a copy that lands late --------------------------------------------------------------


def test_sad_a_late_copy_never_overwrites_text_copied_meanwhile(tmp_path, windows, boxes,
                                                               monkeypatch):
    path = wide(tmp_path, 1000, 20)
    window = opened(windows, path, "t")
    grid = loaded(window, 1000)
    slow_copies(monkeypatch)
    grid.view.selectAll()
    grid.copy_selection()
    threads = copy_threads()
    assert threads
    QApplication.clipboard().setText("COPIED IN THE SQL EDITOR")
    for thread in threads:
        thread.join(10)
    pump(0.3)
    assert QApplication.clipboard().text() == "COPIED IN THE SQL EDITOR"
    assert not grid.note.isVisible()


def test_sad_a_copy_of_a_table_left_meanwhile_never_lands(tmp_path, windows, boxes,
                                                         monkeypatch):
    path = wide(tmp_path, 1000, 20)
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE other(z)")
    window = opened(windows, path, "t")
    grid = loaded(window, 1000)
    QApplication.clipboard().setText("BEFORE")
    slow_copies(monkeypatch)
    grid.view.selectAll()
    grid.copy_selection()
    threads = copy_threads()
    window.tree.setCurrentIndex(window.tree_model.find("table", "other"))
    settle(window)
    for thread in threads:
        thread.join(10)
    pump(0.3)
    assert QApplication.clipboard().text() == "BEFORE"
    assert not grid.note.text().startswith("Copying")


# -- note 3: the copy's bound in bytes -------------------------------------------------------------


def test_a_copy_of_text_beyond_ascii_is_bounded_in_bytes():
    from ui import sqlite_grid as G

    cell = "ä€" * 1000
    rows = list(range(30_000))
    text, taken = G._copy_text(rows, [[cell]] * len(rows), ([0], [((0, 0),)]), [0])
    assert 0 < taken < len(rows)
    assert len(text.encode("utf-8")) <= G.COPY_BYTES
    assert G.COPY_BYTES <= 8 * 1024 * 1024        # set on the GUI thread in 20-50 ms


# -- N12-M1: Set to NULL on whole rows ---------------------------------------------------------------


def test_sad_set_to_null_on_whole_rows_skips_the_key_and_asks_no_box_per_row(tmp_path, windows,
                                                                            boxes):
    path = make(tmp_path, "n.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT NOT NULL, "
                "b TEXT);"
                "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 200) "
                "INSERT INTO t SELECT x, 'a' || x, 'b' || x FROM r;")
    window = opened(windows, path, "t")
    grid = loaded(window, 200)
    grid.view.selectAll()
    window.null_button.click()
    settle(window)
    assert boxes.shown == []
    assert window.pending == 1                        # one change for the 200 rows
    assert in_session(window, "SELECT count(*) FROM main.t WHERE b IS NULL") == [(200,)]
    assert in_session(window, "SELECT count(*) FROM main.t WHERE a IS NULL OR id IS NULL") \
        == [(0,)]
    assert "left out id, a:" in grid.note.text()


def test_sad_set_to_null_that_fails_on_one_row_says_it_once(tmp_path, windows, boxes):
    path = make(tmp_path, "c.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, "
                "b TEXT CHECK (b IS NOT NULL OR id < 100));"
                "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 200) "
                "INSERT INTO t SELECT x, 'b' || x FROM r;")
    window = opened(windows, path, "t")
    grid = loaded(window, 200)
    grid.view.selectAll()
    window.null_button.click()
    settle(window)
    assert len(boxes.shown) == 1, boxes.titles()
    assert "None of the rows was changed" in boxes.shown[0][1]
    assert window.pending == 0
    assert in_session(window, "SELECT count(*) FROM main.t WHERE b IS NULL") == [(0,)]


# -- N12-L4: another program's DDL, then the cell window and Add Row --------------------------------


def other(path: str, sql: str) -> None:
    conn = sqlite3.connect(path)
    conn.execute(sql)
    conn.commit()
    conn.close()


def test_sad_the_cell_window_goes_in_on_its_retry_after_another_program_s_ddl(tmp_path, windows,
                                                                              boxes):
    path = make(tmp_path, "d.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);"
                "INSERT INTO t VALUES (1, 'a1'), (2, 'a2'); CREATE TABLE u(z);")
    window = opened(windows, path, "t")
    grid = window.grid
    other(path, "CREATE INDEX ui ON u(z)")
    said = []
    for attempt in range(2):
        grid.set_cells(1, {"a": f"CELL{attempt}"}, anchor=grid.anchor(1),
                       refused=lambda exc: said.append(type(exc).__name__))
        settle(window)
        pump(0.2)
        settle(window)
    assert said == ["TableChanged"]
    assert in_session(window, "SELECT a FROM main.t WHERE id = 2") == [("CELL1",)]


def test_sad_add_row_goes_in_on_its_retry_after_another_program_s_ddl(tmp_path, windows, boxes,
                                                                     monkeypatch):
    from ui import sqlite_dialogs as D

    path = make(tmp_path, "r.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);"
                "INSERT INTO t VALUES (1, 'a1'); CREATE TABLE u(z);")
    window = opened(windows, path, "t")
    asked = []
    monkeypatch.setattr(D.RowDialog, "exec",
                        lambda self: (asked.append(1), QDialog.DialogCode.Accepted)[1]
                        if len(asked) < 3 else QDialog.DialogCode.Rejected)
    monkeypatch.setattr(D.RowDialog, "values", lambda self: {"a": "NEW"})
    other(path, "CREATE INDEX ui ON u(z)")
    window.add_row()
    settle(window)
    pump(0.2)
    settle(window)
    assert len(asked) == 2                     # offered again once, and that went in
    assert in_session(window, "SELECT a FROM main.t WHERE id > 1") == [("NEW",)]


# -- N12-L6: Ctrl+click on a static grid's column header -------------------------------------------


def test_sad_ctrl_click_takes_a_selected_column_out_of_a_static_grid(tmp_path, windows, boxes):
    path = make(tmp_path, "s.db", "CREATE TABLE t(x);")
    window = opened(windows, path, "t")
    grid = window.grid
    grid.show_static(["x", "y"], [[i, i * 10] for i in range(10)])
    header = grid.view.horizontalHeader()

    def click(column, modifier=Qt.KeyboardModifier.NoModifier):
        x = header.sectionViewportPosition(column) + header.sectionSize(column) // 2
        QTest.mouseClick(header.viewport(), Qt.MouseButton.LeftButton, modifier,
                         QPoint(x, header.height() // 2))
        pump(0.05)

    def columns():
        return sorted({c for _t, _b, left, right in grid._ranges()
                       for c in range(left, right + 1)})

    click(0)
    click(1, Qt.KeyboardModifier.ControlModifier)
    assert columns() == [0, 1]
    click(1, Qt.KeyboardModifier.ControlModifier)
    assert columns() == [0]
    grid.copy_selection()
    assert QApplication.clipboard().text().split("\n")[1] == "1"


# -- note 1: Duplicate on the selection ----------------------------------------------------------------


def test_sad_duplicate_copies_the_selected_rows_not_the_one_taken_out(tmp_path, windows, boxes):
    path = make(tmp_path, "u.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);"
                "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 10) "
                "INSERT INTO t SELECT x, 'a' || x FROM r;")
    window = opened(windows, path, "t")
    grid = window.grid
    header = grid.view.verticalHeader()

    def click(row, modifier=Qt.KeyboardModifier.NoModifier):
        y = header.sectionViewportPosition(row) + header.sectionSize(row) // 2
        QTest.mouseClick(header.viewport(), Qt.MouseButton.LeftButton, modifier,
                         QPoint(header.width() // 2, y))
        pump(0.05)

    click(1)
    click(3, Qt.KeyboardModifier.ShiftModifier)          # ids 2-4
    click(2, Qt.KeyboardModifier.ControlModifier)        # id 3 out: the current row
    assert grid.view.currentIndex().row() == 2
    window.duplicate_button.click()
    settle(window)
    assert in_session(window, "SELECT a FROM main.t WHERE id > 10 ORDER BY id") == [
        ("a2",), ("a4",)]
    assert window.pending == 1
    model, selection = grid.model, grid.view.selectionModel()
    selection.clearSelection()
    selection.setCurrentIndex(model.index(4, 1), QItemSelectionModel.SelectionFlag.NoUpdate)
    selection.select(QItemSelection(), QItemSelectionModel.SelectionFlag.Clear)
    window.duplicate_button.click()                      # nothing selected: the current row
    settle(window)
    assert in_session(window, "SELECT a FROM main.t WHERE id > 12") == [("a5",)]
