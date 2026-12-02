"""The SQLite browser never holds the window: a heartbeat on the GUI thread.

The owner's hard rule (a double-click once froze axross for minutes):
opening a file must never hang. Here the browser is given what would hang
it if any of the work ran on the GUI thread - and a QTimer ticks on that
thread the whole time (tests/markdown_heartbeat.py): the longest turn (the
GUI thread's own CPU time between two ticks) and the longest gap (the time
it did not answer) are measured from the double-click to the last result.

* a view of twenty million rows of 100 bytes ("2 GB") - opened, counted,
  sorted by a column without an index, stopped;
* a table of 300,000 real rows - scrolled to its end page by page, edited,
  committed;
* a table of 2000 columns (the most SQLite's default build takes);
* a cell holding a BLOB of 500 MB (``AXROSS_SQLITE_BLOB_MB`` for another
  size) - shown, opened, saved to a file, and never in Python's memory;
* statements written to run for ever, and one that returns a million rows.

A turn over the gate fails the test in every job (tests/conftest.py); a gap
over its budget is measured again before it fails.
"""

from __future__ import annotations

import os
import resource
import sqlite3
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from core import sqlite_browser as SB  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from tests import markdown_heartbeat as HB  # noqa: E402
from tests import markdown_timing as TB  # noqa: E402
from tests.sqlite_testkit import (  # noqa: E402
    Boxes, app, close_window, on_disk, pump, settle, wait_for)
from ui import sqlite_browser as UB  # noqa: E402

APP = app()
BLOB_MB = int(os.environ.get("AXROSS_SQLITE_BLOB_MB", "500"))
HUGE_ROWS = 20_000_000
REAL_ROWS = 300_000
WIDE_COLUMNS = 2000
#: Where each test's measurements go (read by the release notes: -s shows them).
MEASURED: dict[str, tuple[float, float]] = {}


@pytest.fixture(autouse=True)
def settings(tmp_path, monkeypatch):
    from core import open_limits as OL

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "config" / "settings.json")


@pytest.fixture
def boxes(monkeypatch):
    return Boxes(monkeypatch)


@pytest.fixture(scope="module")
def volume(tmp_path_factory) -> str:
    path = tmp_path_factory.mktemp("sqlite-volume") / "volume.db"
    conn = sqlite3.connect(path)
    conn.executescript(f"""
        CREATE TABLE real_rows(id INTEGER PRIMARY KEY, name TEXT, amount REAL, note TEXT);
        CREATE VIEW huge AS
            WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < {HUGE_ROWS})
            SELECT n AS id, printf('row %d of the big one', n) AS name,
                   zeroblob(100) AS payload FROM c;
    """)
    conn.executemany("INSERT INTO real_rows(name, amount, note) VALUES (?, ?, ?)",
                     ((f"name {i}", i / 7, "x" * (i % 90)) for i in range(REAL_ROWS)))
    conn.commit()
    conn.close()
    return str(path)


@pytest.fixture(scope="module")
def wide(tmp_path_factory) -> str:
    path = tmp_path_factory.mktemp("sqlite-wide") / "wide.db"
    conn = sqlite3.connect(path)
    names = [f"column_{i:04d}" for i in range(WIDE_COLUMNS)]
    conn.execute("CREATE TABLE wide(" + ", ".join(f"{n} TEXT" for n in names) + ")")
    conn.executemany("INSERT INTO wide VALUES (" + ", ".join("?" * WIDE_COLUMNS) + ")",
                     ([f"r{row}c{col}" for col in range(WIDE_COLUMNS)] for row in range(200)))
    conn.commit()
    conn.close()
    return str(path)


@pytest.fixture(scope="module")
def blob(tmp_path_factory) -> str:
    path = tmp_path_factory.mktemp("sqlite-blob") / "blob.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE files(id INTEGER PRIMARY KEY, name TEXT, data BLOB)")
    conn.execute("INSERT INTO files(name, data) VALUES ('small', x'89504e47')")
    conn.execute("INSERT INTO files(name, data) VALUES ('big', zeroblob(?))",
                 (BLOB_MB * 1024 * 1024,))
    conn.commit()
    conn.close()
    return str(path)


#: The longest the window may not answer, wall clock, on the machine the budgets
#: were measured on (machine_factor) - a hard gate, not a budget.
WALL_GATE = 0.5


class Beat:
    """A heartbeat over a block; its turn and gap are judged when it ends."""

    def __init__(self, label: str) -> None:
        self.label = label

    def __enter__(self) -> "Beat":
        pump(0.02)
        self.heartbeat = HB.Heartbeat()
        return self

    def __exit__(self, kind, error, trace) -> None:
        turn, gap = self.heartbeat.stop()
        MEASURED[self.label] = (turn, gap)
        print(f"\nSQLITE-HEARTBEAT {self.label}: longest turn {turn * 1000:.0f} ms, "
              f"longest gap {gap * 1000:.0f} ms")
        if kind is None:
            HB.assert_turn(turn, self.label)
            HB.assert_responsive(gap, self.label)
            # the gate above is the GUI thread's CPU time: a thread held by a lock or a
            # file passes it - the window's own wall-clock silence (the machine's wait
            # for a CPU left out) has a hard gate too (review 7)
            wall_gate = WALL_GATE * HB.machine_factor()
            assert gap < wall_gate, (self.label, f"the window did not answer for "
                                                 f"{gap:.3f} s (gate {wall_gate:.3f} s)")


def opened(path: str, **kw):
    """A window as a double-click makes it: shown and started, not waited for."""
    window = UB.SqliteBrowserWindow(LocalFS(), path, None, **kw)
    window.resize(1100, 700)
    window.show()
    window.start()
    return window


def choose(window, kind: str, name: str) -> None:
    index = window.tree_model.find(kind, name)
    assert index.isValid()
    window.tree.setCurrentIndex(index)


def test_the_window_answers_while_a_2_gb_view_is_opened_counted_sorted_and_stopped(volume,
                                                                                  boxes):
    window = None
    try:
        with Beat("2 GB view: open, count, sort, stop"):
            began = time.monotonic()
            window = opened(volume)
            wait_for(lambda: window._opened, 10, "the schema")
            choose(window, "view", "huge")
            wait_for(lambda: window.grid.info is not None and window.grid.info.name == "huge"
                     and window.grid.model.rowCount() == window.page_rows, 10, "the first page")
            first_page = time.monotonic() - began
            assert window.grid.model.index(0, 1).data() == "row 1 of the big one"
            assert window.grid.model.index(0, 2).data().startswith("BLOB · 100 B")
            # twenty million rows are being counted in the background meanwhile
            assert window.grid.total is None and "(counting…)" in window.grid.status_text()
            pump(0.5)
            # sorted by a text column: SQLite has to make every row first
            window.grid._header_clicked(1)
            pump(1.0)
            assert window.grid.model.rowCount() == 0 and window.stop_button.isVisible()
            assert "Reading rows…" in window.status.text()
            stop_began = time.monotonic()
            window.stop()
            wait_for(lambda: window.grid._fetch is None, 5, "the stop")
            stopped = time.monotonic() - stop_began
            assert "Stopped" in window.grid.note.text()
            # and the window is as usable as before: the table's own order again
            window.grid._header_clicked(1)
            window.grid._header_clicked(1)
            wait_for(lambda: window.grid.model.rowCount() == window.page_rows, 10, "the rows")
            window.goto_edit.setText(str(HUGE_ROWS - 5))
            assert window.grid.go_to_key(window.goto_edit.text()) is False   # a view has no key
        TB.budget(first_page < 3.0, f"the first page of the view took {first_page:.2f} s")
        TB.budget(stopped < 1.0, f"stopping the sort took {stopped:.2f} s")
    finally:
        close_window(window)


def test_the_window_answers_while_a_big_table_is_scrolled_edited_and_committed(volume, boxes,
                                                                              tmp_path):
    import shutil

    path = str(tmp_path / "copy.db")
    shutil.copyfile(volume, path)
    window = None
    try:
        with Beat("300,000 rows: scroll, edit, commit"):
            window = opened(path)
            wait_for(lambda: window.grid.total == REAL_ROWS, 20, "the table and its count")
            grid = window.grid
            bar = grid.view.verticalScrollBar()
            for page in range(2, 12):
                pump(0.03)                                # the view lays the new rows out
                bar.setValue(bar.maximum())
                wait_for(lambda: grid.model.rowCount() == window.page_rows * page, 10,
                         f"page {page}")
            assert grid.model.rowCount() == 2200          # eleven pages, not the table
            grid.set_cell(0, 1, "edited")
            grid.filters.set_text(1, "name 29999")
            wait_for(lambda: grid.total == 11, 20, "the filtered rows")   # a scan, in SQLite
            window.grid.go_to_key(str(REAL_ROWS - 3))
            wait_for(lambda: grid.model.rowCount() == 4 and grid.model.value(0, 0)
                     == REAL_ROWS - 3, 10, "the last rows")
            wait_for(lambda: window.pending == 1, 10, "the pending change")
            window.commit()
            wait_for(lambda: window.pending == 0 and "committed" in window.status.text(), 20,
                     "the commit")
        assert on_disk(path, "SELECT name FROM real_rows WHERE id = 1") == [("edited",)]
        assert list(tmp_path.glob("copy.db.*.bak"))       # the backup: 20 MB, off the GUI thread
    finally:
        close_window(window)


def test_the_window_answers_with_a_table_of_2000_columns(wide, boxes):
    from ui.sqlite_dialogs import ColumnsDialog

    window = None
    try:
        with Beat("2000 columns: open, schema, columns"):
            window = opened(wide)
            wait_for(lambda: window.grid.total == 200, 20, "the wide table")
            grid = window.grid
            assert grid.model.columnCount() == SB.MAX_GRID_COLUMNS
            assert f"{WIDE_COLUMNS - SB.MAX_GRID_COLUMNS} more columns" in grid.status_text()
            assert grid.model.index(199, 255).data() == "r199c255"
            assert len(grid.filters._edits) < 40          # editors only for what is on screen
            window.tabs.setCurrentWidget(window.schema_page)
            pump(0.2)
            assert window.columns_model.rowCount() == WIDE_COLUMNS
            assert "2000 columns" in window.schema_title.text()
            names = [c.name for c in window.info.columns]
            dialog = ColumnsDialog(names, grid.window_columns, window)
            dialog.show()
            pump(0.2)
            dialog._set_all(False)
            for row in range(WIDE_COLUMNS - 3, WIDE_COLUMNS):
                dialog.list.item(row).setCheckState(Qt.CheckState.Checked)
            chosen = dialog.chosen()
            dialog.close()
            window.tabs.setCurrentWidget(window.data_page)
            grid.set_columns(chosen)
            wait_for(lambda: grid.model.columns == names[-3:] and grid.model.rowCount() == 200,
                     10, "the last columns")
            assert grid.model.index(0, 2).data() == "r0c1999"
            grid.filters.set_text(2, "=r7c1999")
            wait_for(lambda: grid.total == 1, 10, "the filter")
            grid.view.horizontalScrollBar().setValue(grid.view.horizontalScrollBar().maximum())
            pump(0.2)
    finally:
        close_window(window)


def test_the_window_answers_with_a_500_mb_blob_and_python_never_holds_it(blob, boxes, tmp_path):
    from ui.sqlite_dialogs import CellDialog

    size = BLOB_MB * 1024 * 1024
    out = tmp_path / "saved.bin"
    window = None
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    try:
        with Beat(f"{BLOB_MB} MB BLOB: show, open, save"):
            window = opened(blob)
            wait_for(lambda: window.grid.total == 2, 20, "the table")
            grid = window.grid
            assert grid.model.value(1, 2) == SB.Big("blob", size)
            assert grid.model.index(1, 2).data().startswith("BLOB · ")
            dialog = CellDialog(grid, 1, 2, window)
            dialog.show()
            wait_for(lambda: isinstance(dialog.loaded, bytes), 10, "the cell's start")
            assert len(dialog.loaded) == 64 * 1024
            assert dialog.hex.toPlainText().startswith("00000000  00 00 00 00")
            assert "of " in dialog.note.text()
            dialog.save_to(str(out))
            wait_for(lambda: "Saved" in dialog.note.text(), 180, "the saved file")
            dialog.close()
            window.tabs.setCurrentWidget(window.database_page)
            wait_for(lambda: window.info_labels["size"].text() != "–", 10, "the database tab")
        assert out.stat().st_size == size
        out.unlink()
        grown = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) / 1024
        print(f"\nSQLITE-HEARTBEAT memory grew by {grown:.0f} MB while a {BLOB_MB} MB BLOB "
              "was shown and saved")
        assert grown < max(64, BLOB_MB / 4), f"the process grew by {grown:.0f} MB"
    finally:
        out.unlink(missing_ok=True)
        close_window(window)


def test_the_window_answers_while_statements_written_to_run_for_ever_run_and_stop(volume, boxes):
    window = None
    endless = ("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
               "SELECT count(*) FROM c a, c b")
    try:
        with Beat("SQL editor: endless statements, a million rows"):
            window = opened(volume)
            wait_for(lambda: window._opened, 10, "the schema")
            window.tabs.setCurrentWidget(window.sql_tab)
            tab = window.sql_tab
            for script in (endless + "; SELECT 1",
                           "SELECT count(*) FROM huge a JOIN huge b ON a.name = b.name; SELECT 2",
                           "SELECT sum(length(hex(randomblob(1000000)))) FROM huge; SELECT 3"):
                tab.editor.setPlainText(script)
                tab.run()
                wait_for(lambda: tab.stop_button.isEnabled() and window.link.worker.current
                         is not None and window.link.worker.current.label == "Running SQL…",
                         10, "the running script")
                pump(0.6)
                assert "Running SQL…" in window.status.text() and window.stop_button.isVisible()
                began = time.monotonic()
                window.stop()                                 # the window's own Stop
                wait_for(lambda: tab._running is None, 5, "the stop")
                assert time.monotonic() - began < 2.0
                assert "Stopped" in tab.messages.toPlainText()
            tab.editor.setPlainText(
                "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE "
                "x < 1000000) SELECT x, printf('%09d', x) AS text FROM c")
            tab.run()
            wait_for(lambda: tab._running is None and tab.grid.model.rowCount()
                     == window.page_rows, 10, "the first rows of a million")
            wait_for(lambda: tab.grid.total == 1_000_000, 30, "the count")
            assert tab.grid.model.rowCount() == window.page_rows and tab.grid.more
            # (a computed value is at most SB.COMPUTED_LIMIT, 256 MB: review 9, C3)
            tab.editor.setPlainText("SELECT hex(zeroblob(40000000)) AS big, zeroblob(200000000)")
            tab.run()
            wait_for(lambda: tab._running is None and tab.grid.model.rowCount() == 1, 30,
                     "the huge values")
            assert tab.grid.model.value(0, 0).size == 80_000_000
            assert tab.grid.model.value(0, 1) == SB.Big("blob", 200000000)
    finally:
        close_window(window)


def test_the_window_answers_while_a_remote_database_comes_and_goes(volume, boxes, tmp_path,
                                                                    monkeypatch):
    """A slow server: every read and write of the file takes its time."""
    from core import sqlite_remote as SR
    from core.ram_fs import RamFsSession

    source = tmp_path / "small.db"
    conn = sqlite3.connect(source)
    conn.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);")
    conn.executemany("INSERT INTO t(v) VALUES (?)", (("x" * 500,) for _ in range(6000)))
    conn.commit()
    conn.close()
    server = RamFsSession()
    server.mkdir("/data")
    with server.open_write("/data/slow.db") as fh:
        fh.write(source.read_bytes())
    monkeypatch.setattr(SR, "CHUNK", 256 * 1024)
    monkeypatch.setattr(SR, "WRITE_BACK_ENABLED", True)        # (off in 0.15.186)
    monkeypatch.setattr(SR, "intent_dir", lambda: tmp_path / "intents")
    real_read, real_stat = server.open_read, server.stat

    class Slow:
        def __init__(self, handle) -> None:
            self.handle = handle

        def read(self, size=-1):
            time.sleep(0.12)
            return self.handle.read(size)

        def __enter__(self):
            return self

        def __exit__(self, *exc) -> None:
            self.handle.close()

    monkeypatch.setattr(server, "open_read", lambda path: Slow(real_read(path)))
    monkeypatch.setattr(server, "stat", lambda path: (time.sleep(0.15), real_stat(path))[1])
    window = None
    try:
        with Beat("remote: slow download, edit, upload"):
            window = UB.SqliteBrowserWindow(server, "/data/slow.db", None)
            window.resize(1100, 700)
            window.show()
            window.start()
            wait_for(lambda: "Downloading" in window.status.text(), 10, "the download to show")
            assert window.busy_bar.isVisible() and window.stop_button.isVisible()
            wait_for(lambda: window.grid.total == 6000, 60, "the copy")
            window.grid.set_cell(0, 1, "edited on a slow link")
            wait_for(lambda: window.pending == 1, 10, "the change")
            window.commit()
            # on state, not on a line of text (review 1, L9)
            wait_for(lambda: window.pending == 0 and not window.not_uploaded
                     and not window._transfer_text and not window._job.running, 90,
                     "the upload")
            assert "Uploaded" in window.status.text()
        check = tmp_path / "check.db"
        with real_read("/data/slow.db") as fh:
            check.write_bytes(fh.read())
        assert on_disk(check, "SELECT v FROM t WHERE id = 1") == [("edited on a slow link",)]
        assert QMessageBox.StandardButton.Yes and boxes.titles() == []
    finally:
        close_window(window)


MILLION = 1_000_000


@pytest.fixture(scope="module")
def million(tmp_path_factory) -> str:
    """A file whose schema names a million tables (all on one page: what a
    hand-made file holds). SQLite takes many minutes to read such a schema,
    and nothing can be read from the file before it has."""
    path = tmp_path_factory.mktemp("sqlite-million") / "million.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE base(a)")
    conn.commit()
    root = conn.execute("SELECT rootpage FROM sqlite_master").fetchone()[0]
    conn.execute("PRAGMA writable_schema=ON")
    conn.executemany("INSERT INTO sqlite_master VALUES ('table', ?, ?, ?, ?)",
                     ((f"t{i}", f"t{i}", root, f"CREATE TABLE t{i}(a)") for i in range(MILLION)))
    conn.commit()
    conn.close()
    return str(path)


def test_the_window_answers_while_a_schema_of_a_million_tables_is_read_and_given_up(
        million, boxes, monkeypatch):
    """Opened, stopped by hand, opened again until its time limit: the
    window answers throughout, says why it shows nothing, and closes at once."""
    monkeypatch.setattr(UB, "SCHEMA_SECONDS", 3.0)
    window = None
    try:
        with Beat("a million tables: read, stop, time limit, close"):
            window = opened(million)
            wait_for(lambda: window.stop_button.isVisible(), 10, "the busy line")
            assert "Reading the schema…" in window.status.text()
            pump(1.0)
            assert not window._opened and not window.tabs.isEnabled()
            began = time.monotonic()
            window.stop()
            wait_for(lambda: "SQLite Browser" in boxes.titles(), 10, "the stop")
            stopped = time.monotonic() - began
            assert "Stopped." in boxes.text_of("SQLite Browser")
            assert "hundreds of thousands of tables" in boxes.text_of("SQLite Browser")
            boxes.shown.clear()
            began = time.monotonic()
            window.load_schema(first=True)                 # again, until the time limit
            wait_for(lambda: "SQLite Browser" in boxes.titles(), 20, "the time limit")
            limited = time.monotonic() - began
            assert "time limit" in boxes.text_of("SQLite Browser")
            assert not window._opened
            began = time.monotonic()
            link = window.link
            window.close()
            closed = time.monotonic() - began
            assert link.worker.close(wait=10)
        TB.budget(stopped < 1.5, f"stopping the schema read took {stopped:.2f} s")
        TB.budget(2.5 < limited < 6.0, f"the time limit ended the read after {limited:.2f} s")
        TB.budget(closed < 0.5, f"closing the window took {closed:.2f} s")
    finally:
        close_window(window)


def test_the_window_answers_while_a_script_of_30_mb_is_read_and_run(volume, boxes):
    """Run on a pasted 30 MB script (review 1, M6: its parameters were looked
    for on the window's thread, 2.3 s): every parse is the worker's."""
    padding = "-- " + "x" * 96 + "\n"
    script = padding * (30 * 1024 * 1024 // len(padding)) + "SELECT count(*) AS n FROM real_rows;\n"
    assert len(script) > 30_000_000
    window = None
    try:
        window = opened(volume)
        wait_for(lambda: window._opened, 20, "the schema")
        tab = window.sql_tab
        window.tabs.setCurrentWidget(tab)
        tab.editor.setPlainText(script)
        pump(0.3)
        with Beat("SQL editor: Run on a 30 MB script"):
            began = time.monotonic()
            tab.run()
            wait_for(lambda: tab._running is None and tab.grid._fetch is None
                     and tab.grid.model.rowCount() == 1, 120, "the script's result")
            took = time.monotonic() - began
        assert tab.grid.model.rows == [[REAL_ROWS]]
        print(f"\nSQLITE-HEARTBEAT the 30 MB script ran in {took:.1f} s")
    finally:
        close_window(window)


def test_the_window_answers_while_a_script_with_a_20_mb_literal_is_read_and_run(volume, boxes):
    """One long token (review 2, N3): a 20 MB string literal held Python's
    lock for 5 s in the tokenizer's old pattern."""
    script = "SELECT length('" + "x" * (20 * 1024 * 1024) + "') AS n;\n"
    window = None
    try:
        window = opened(volume)
        wait_for(lambda: window._opened, 20, "the schema")
        tab = window.sql_tab
        window.tabs.setCurrentWidget(tab)
        tab.editor.setPlainText(script)
        pump(0.5)
        with Beat("SQL editor: Run on a 20 MB literal"):
            began = time.monotonic()
            tab.run()
            wait_for(lambda: tab._running is None and tab.grid._fetch is None
                     and tab.grid.model.rowCount() == 1, 120, "the literal's length")
            took = time.monotonic() - began
        assert tab.grid.model.rows == [[20 * 1024 * 1024]]
        print(f"\nSQLITE-HEARTBEAT the 20 MB literal ran in {took:.1f} s")
    finally:
        close_window(window)


def test_the_window_answers_while_a_20_mb_line_is_pasted_typed_after_and_its_tab_switched(
        volume, boxes):
    """Review 3, R5: Qt lays a long line out on the GUI thread whenever the
    text changes or is shown - pasted, a 20 MB line took 5 s, then 1 s a key
    and 2 s a tab switch. Such a script never goes into the editor: it is
    kept aside and run from there."""
    from PyQt6.QtCore import QMimeData
    from PyQt6.QtTest import QTest

    script = "SELECT length('" + "x" * (20 * 1024 * 1024) + "') AS n;\n"
    window = None
    try:
        window = opened(volume)
        wait_for(lambda: window._opened, 20, "the schema")
        tab = window.sql_tab
        window.tabs.setCurrentWidget(tab)
        tab.editor.setFocus()
        mime = QMimeData()
        mime.setText(script)                             # (the clipboard: not the window's)
        pump(0.3)
        with Beat("SQL editor: a 20 MB line pasted, typed after, its tab switched"):
            tab.editor.insertFromMimeData(mime)          # Ctrl+V
            pump(0.2)
            for key in "abcd":
                QTest.keyClick(tab.editor, key)
                pump(0.05)
            for page in (window.data_page, tab, window.schema_page, tab):
                window.tabs.setCurrentWidget(page)
                pump(0.2)
            tab.run()
            wait_for(lambda: tab._running is None and tab.grid._fetch is None
                     and tab.grid.model.rowCount() == 1, 120, "the literal's length")
        assert tab.aside == script and tab.editor.document().characterCount() < 20_000
        assert tab.grid.model.rows == [[20 * 1024 * 1024]]
    finally:
        close_window(window)


def _paste(tab, text: str) -> None:
    from PyQt6.QtCore import QMimeData

    mime = QMimeData()
    mime.setText(text)                                   # (the clipboard: not the window's)
    tab.editor.insertFromMimeData(mime)                  # Ctrl+V


def test_the_window_answers_while_19_lines_of_99_999_characters_are_pasted_and_typed_after(
        volume, boxes):
    """Review 4, H4: each line was under the limit of one line, the script
    under the limit of a script - the paste held the window 26 s (an
    unanchored search for a long line tried every position again). The
    long lines are counted together now: such a script goes aside."""
    from PyQt6.QtTest import QTest

    script = "\n".join("SELECT '" + "w" * 99_988 + "';" for _ in range(19))
    window = None
    try:
        window = opened(volume)
        wait_for(lambda: window._opened, 20, "the schema")
        tab = window.sql_tab
        window.tabs.setCurrentWidget(tab)
        tab.editor.setFocus()
        tab.editor.setPlainText("SELECT 1; -- typed first\n")
        tab.editor.moveCursor(tab.editor.textCursor().MoveOperation.End)
        pump(0.3)
        with Beat("SQL editor: 19 lines of 99,999 characters pasted, typed after"):
            _paste(tab, script)
            pump(0.2)
            for key in "abcd":
                QTest.keyClick(tab.editor, key)
                pump(0.05)
            for page in (window.data_page, tab):
                window.tabs.setCurrentWidget(page)
                pump(0.2)
        assert tab.aside is not None and tab.aside.endswith(script)
        assert tab.aside.startswith("SELECT 1; -- typed first")     # nothing typed lost (M6)
        tab.discard_aside()
        assert tab.editor.toPlainText() == "SELECT 1; -- typed first\n"
    finally:
        close_window(window)


def test_the_window_answers_while_20_pastes_build_one_line_and_keys_follow(volume, boxes):
    """Review 4, H4: each paste was judged alone, so twenty pastes of 99,999
    characters built a line of 2 MB in the editor - 0.65 s a paste, 1 s for
    four keys. A paste is judged by the line it joins: from the second one
    on, the script goes aside."""
    from PyQt6.QtTest import QTest

    piece = "x" * 99_999
    window = None
    try:
        window = opened(volume)
        wait_for(lambda: window._opened, 20, "the schema")
        tab = window.sql_tab
        window.tabs.setCurrentWidget(tab)
        tab.editor.setFocus()
        tab.editor.setPlainText("SELECT '")
        tab.editor.moveCursor(tab.editor.textCursor().MoveOperation.End)
        pump(0.3)
        with Beat("SQL editor: 20 pastes of 99,999 characters on one line, keys after each"):
            for _ in range(20):
                _paste(tab, piece)
                pump(0.02)
                for key in "abcd":
                    QTest.keyClick(tab.editor, key)
                pump(0.02)
        assert tab.aside is not None and len(tab.aside) >= 20 * 99_999
        assert max(len(line) for line in tab.editor.toPlainText().splitlines()) <= 100_000
    finally:
        close_window(window)


def test_the_window_answers_while_a_30_mb_unnamed_literal_and_an_unterminated_string_run(
        volume, boxes):
    """Review 5, M6: a result column named by its 30 MB expression was written
    13 times into the page's SQL (390 MB) - 0.9 s without a turn; an error
    quoting an unterminated string of 2 M characters was one line of the
    messages - 0.4 s on the GUI thread."""
    window = None
    try:
        window = opened(volume)
        wait_for(lambda: window._opened, 20, "the schema")
        tab = window.sql_tab
        window.tabs.setCurrentWidget(tab)
        for label, script in (
                ("a 30 MB literal, unnamed", "SELECT length('" + "x" * 30_000_000 + "');"),
                ("an unterminated string of 2 M characters", "SELECT '" + "y" * 2_000_000)):
            tab.keep_aside(script, "")
            pump(0.3)
            with Beat(f"SQL editor: Run on {label}"):
                tab.run()
                wait_for(lambda: tab._running is None and not tab._collecting
                         and tab.grid._fetch is None, 120, label)
                pump(0.3)
            assert max(len(line) for line in tab.messages.toPlainText().split("\n")) < 500
            tab.discard_aside()
    finally:
        close_window(window)


def test_the_window_answers_while_small_pastes_build_one_long_line(volume, boxes):
    """Review 5, M7: pastes of 2,000 characters were not looked at - 600 of
    them built a line of 1.2 M characters, 0.57 s a key. Every paste is
    judged by the line it joins."""
    from PyQt6.QtTest import QTest

    piece = "z" * 2_000
    window = None
    try:
        window = opened(volume)
        wait_for(lambda: window._opened, 20, "the schema")
        tab = window.sql_tab
        window.tabs.setCurrentWidget(tab)
        tab.editor.setFocus()
        tab.editor.setPlainText("SELECT '")
        tab.editor.moveCursor(tab.editor.textCursor().MoveOperation.End)
        pump(0.3)
        with Beat("SQL editor: 600 pastes of 2,000 characters on one line, keys between"):
            for index in range(600):
                _paste(tab, piece)                  # (each paste its own event, as Ctrl+V)
                pump(0.002)
                if index % 50 == 0:
                    QTest.keyClick(tab.editor, "a")
                    pump(0.01)
        assert tab.aside is not None and len(tab.aside) > 1_000_000
        assert max(len(line) for line in tab.editor.toPlainText().splitlines()) <= 100_000
    finally:
        close_window(window)


@pytest.fixture(scope="module")
def huge_schema(tmp_path_factory):
    """A table with a 25 MB DEFAULT, one with a 25 MB CHECK, a trigger whose
    body holds a 25 MB literal, and a view of one."""
    path = tmp_path_factory.mktemp("schema") / "huge.db"
    text = "q" * 25_000_000
    conn = sqlite3.connect(path)
    conn.execute(f"CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT DEFAULT '{text}')")
    conn.execute(f"CREATE TABLE c(id INTEGER PRIMARY KEY, b TEXT CHECK (b <> '{text}'))")
    conn.execute(f"CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT '{text}'; END")
    conn.execute(f"CREATE VIEW v AS SELECT id, '{text}' AS big FROM t")
    conn.execute("INSERT INTO t(id, a) VALUES (1, 'x')")
    conn.commit()
    conn.close()
    return str(path)


def test_the_window_answers_while_a_schema_of_25_mb_texts_is_shown_and_resized(huge_schema,
                                                                             boxes):
    """Review 6, H1: a 25 MB DEFAULT or trigger body was cleaned up whole at
    every paint and size hint of the Schema tab - 2.7 s a turn, 7 s a
    resize. Every schema value is cut before anything looks at it."""
    window = None
    try:
        window = opened(huge_schema)
        wait_for(lambda: window._opened, 60, "the schema")
        import gc

        gc.collect()        # (what the module's earlier tests left is not this window's turn)
        with Beat("Schema of 25 MB texts: table, trigger, view, Schema tab, resizes"):
            for kind, name in (("table", "t"), ("table", "c"), ("trigger", "tr"),
                               ("view", "v"), ("table", "t")):
                window.tree.setCurrentIndex(window.tree_model.find(kind, name))
                settle(window, 60)
                window.tabs.setCurrentWidget(window.schema_page)
                pump(0.2)
            for size in ((760, 560), (480, 360), (1100, 720)):
                window.resize(*size)
                pump(0.3)
            window.tabs.setCurrentWidget(window.data_page)
            pump(0.2)
    finally:
        close_window(window)


def _keys_on_a_long_line(volume, label: str, build) -> None:
    from PyQt6.QtTest import QTest

    window = None
    try:
        window = opened(volume)
        wait_for(lambda: window._opened, 20, "the schema")
        tab = window.sql_tab
        window.tabs.setCurrentWidget(tab)
        tab.editor.setFocus()
        tab.editor.setPlainText("SELECT '")
        tab.editor.moveCursor(tab.editor.textCursor().MoveOperation.End)
        pump(0.3)
        with Beat(label):
            build(tab, QTest)
            for key in "abcd":
                QTest.keyClick(tab.editor, key)
                pump(0.02)
        widest = max((b.length() for b in _blocks(tab.editor.document())), default=0)
        assert widest <= 100_002, widest
    finally:
        close_window(window)


def _blocks(document):
    block = document.begin()
    while block.isValid():
        yield block
        block = block.next()


def test_the_window_answers_while_pastes_with_line_separators_build_a_block(volume, boxes):
    """Review 6, M3: U+2028 (copied from a web page) keeps a block whole - 500
    pastes built one of 1.2 M characters, 0.39 s a key."""
    def build(tab, _qtest):
        for _ in range(500):
            _paste(tab, "w" * 2_399 + "\u2028")
            pump(0.001)

    _keys_on_a_long_line(volume, "SQL editor: 500 pastes ending in U+2028", build)


def test_the_window_answers_while_shift_return_joins_pastes(volume, boxes):
    """Review 6, M3: Shift+Return put Qt's line separator between pastes."""
    from PyQt6.QtCore import Qt

    def build(tab, qtest):
        for _ in range(500):
            _paste(tab, "s" * 2_399)
            qtest.keyClick(tab.editor, Qt.Key.Key_Return, Qt.KeyboardModifier.ShiftModifier)
            pump(0.001)

    _keys_on_a_long_line(volume, "SQL editor: 500 pastes with Shift+Return between", build)


def test_the_window_answers_while_end_and_delete_join_long_lines(volume, boxes):
    """Review 6, M3: End+Delete joined 399 allowed lines into one of 2 M
    characters - 1.4 s a key."""
    from PyQt6.QtCore import Qt

    def build(tab, qtest):
        tab.editor.setPlainText("\n".join("j" * 4_990 for _ in range(399)))
        tab.editor.moveCursor(tab.editor.textCursor().MoveOperation.Start)
        pump(0.2)
        for _ in range(60):
            qtest.keyClick(tab.editor, Qt.Key.Key_End)
            qtest.keyClick(tab.editor, Qt.Key.Key_Delete)
            pump(0.005)

    _keys_on_a_long_line(volume, "SQL editor: End+Delete joining lines of 5,000 characters",
                         build)


def test_the_window_answers_while_an_input_method_commits_text(volume, boxes):
    """Review 6, M3: an input method's commits were never judged - 1.2 M
    characters on one line, 0.9 s a key; one commit of 3 M went in."""
    from PyQt6.QtGui import QInputMethodEvent

    def build(tab, _qtest):
        for _ in range(500):
            event = QInputMethodEvent("", [])
            event.setCommitString("i" * 2_399)
            QApplication.sendEvent(tab.editor, event)
            pump(0.001)
        event = QInputMethodEvent("", [])
        event.setCommitString("k" * 3_000_000)
        QApplication.sendEvent(tab.editor, event)

    _keys_on_a_long_line(volume, "SQL editor: 500 input-method commits on one line, then 3 M",
                         build)


def test_the_window_answers_while_hostile_schema_lines_and_computed_huge_values_are_shown(
        tmp_path_factory, boxes):
    """Review 7, M5 and M6: a view whose CREATE holds 200,000 short lines took
    0.25 s to show; a view of computed 150 MB values ran for many seconds
    after Stop, its memory without a bound."""
    path = tmp_path_factory.mktemp("hostile") / "h.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(a)")
    conn.executemany("INSERT INTO t VALUES (?)", ((i,) for i in range(40)))
    conn.execute("CREATE VIEW lines AS SELECT 1 AS x /*" + "\n" * 200_000 + "*/")
    conn.execute("CREATE VIEW big AS SELECT randomblob(150000000) c0, randomblob(150000000) c1 "
                 "FROM t")
    conn.commit()
    conn.close()
    window = None
    try:
        window = opened(str(path))
        wait_for(lambda: window._opened, 30, "the schema")
        with Beat("Hostile views: 200,000 lines of CREATE, computed 150 MB values, Stop"):
            window.tree.setCurrentIndex(window.tree_model.find("view", "lines"))
            settle(window, 30)
            window.tabs.setCurrentWidget(window.schema_page)
            pump(0.3)
            window.tabs.setCurrentWidget(window.data_page)
            window.tree.setCurrentIndex(window.tree_model.find("view", "big"))
            wait_for(lambda: window.link.worker.current is not None, 10, "the big view's read")
            pump(0.5)
            began = time.monotonic()
            window.stop()
            wait_for(lambda: window.link.worker.current is None, 10, "the stop")
            stopped = time.monotonic() - began
        assert stopped < 3.0, f"Stop took {stopped:.1f} s"
    finally:
        close_window(window)
