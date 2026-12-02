"""ui.sqlite_grid: the data grid of the SQLite browser.

Rows come page by page from the worker; sorting, filtering and counting are
statements, not work on the rows in memory; a cell shows what is stored and
says its storage class; an edit goes through the pending transaction and
the row is read back.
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

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import sqlite_browser as SB  # noqa: E402
from tests.sqlite_testkit import FakeHost, app, make_db, on_disk, pump, wait_for  # noqa: E402
from ui import sqlite_grid as G  # noqa: E402

APP = app()


@pytest.fixture
def db(tmp_path):
    return make_db(tmp_path / "shop.db")


@pytest.fixture
def host(db):
    h = FakeHost(db)
    yield h
    h.close()


@pytest.fixture
def grid(host):
    g = G.DataGrid(host, page_rows=100)
    g.resize(900, 500)
    g.show()
    yield g
    g.clear()
    g.deleteLater()


def show(grid, host, table="customers"):
    info = host.call(lambda s: s.describe(table))
    grid.show_table(info)
    host.idle()
    return info


def column(grid, name) -> int:
    return grid.model.columns.index(name)


# -- what a cell shows --------------------------------------------------------


def test_happy_a_cell_shows_what_is_stored():
    assert G.cell_text(None) == "NULL"
    assert G.cell_text(5) == "5" and G.cell_text(1.5) == "1.5" and G.cell_text(1e300) == "1e+300"
    assert G.cell_text("two\nlines\r\nhere") == "two lines here"
    assert G.cell_text(b"\x00\xff") == "BLOB · 2 B · 00 ff"
    assert G.cell_text(bytes(100)).endswith("…")
    assert G.cell_text(SB.Big("blob", 300 * 1024 * 1024)).startswith("BLOB · 300")
    assert "start" in G.cell_text(SB.Big("text", 9000, "start of it"))
    assert len(G.cell_text("x" * 5000)) == G.CELL_CHARS
    hidden = G.cell_text("inv\u202efdp.exe")
    assert "\u202e" not in hidden


def test_happy_the_note_names_the_storage_class_and_a_surprise():
    assert G.cell_note(5, "INTEGER") == "INTEGER"
    assert G.cell_note("abc", "TEXT") == "TEXT · 3 characters"
    assert G.cell_note("x", "") == "TEXT · 1 character"
    assert "the column is declared INTEGER" in G.cell_note("abc", "INTEGER")
    assert G.cell_note(None, "INTEGER") == "NULL"
    assert G.cell_note(b"12", "BLOB") == "BLOB · 2 B"
    assert G.cell_note(SB.Big("blob", 2048), "") == "BLOB · 2.0 KB"


def test_happy_typed_text_becomes_a_number_only_where_one_is_meant():
    assert G.typed_input("42", "old text", "TEXT") == "42"
    # a column without a type keeps the text, whatever the cell held (review 1, L1)
    assert G.typed_input("42", 7, "") == "42" and G.typed_input(" 1.5 ", 2.0, "") == " 1.5 "
    assert G.typed_input("42", None, "INTEGER") == 42
    assert G.typed_input(" 1.5 ", None, "NUMERIC") == 1.5
    assert G.typed_input("forty", 7, "INTEGER") == "forty"       # SQLite stores the text
    assert G.typed_input("NULL", None, "INT") == "NULL"          # the word, not NULL
    assert G.typed_input(str(2 ** 70), 1, "INT") == str(2 ** 70)  # SQLite makes it a REAL
    assert G.typed_input("nan", 1.0, "REAL") == "nan"
    for text in ("1_000", "\u0661\u0662\u0663", "inf", "Infinity", "0x10"):
        assert G.typed_input(text, 1, "INTEGER") == text
    assert G.typed_input("007", "x", "") == "007"


# -- the model ------------------------------------------------------------------


def test_happy_the_model_holds_only_the_rows_it_was_given(grid, host):
    show(grid, host)
    model = grid.model
    assert model.rowCount() == 100 and grid.more and grid.total == 500
    assert model.columns == ["id", "name", "city", "balance", "photo", "notes"]
    index = model.index(0, column(grid, "name"))
    assert index.data() == "Customer 1"
    assert model.headerData(0, Qt.Orientation.Vertical) == "1"
    assert model.headerData(1, Qt.Orientation.Horizontal) == "name"
    null = model.index(0, column(grid, "city"))        # customer 1: i % 3 == 1 -> Wien
    assert null.data() == "Wien"
    none = model.index(1, column(grid, "city"))
    assert none.data() == "NULL" and none.data(Qt.ItemDataRole.ForegroundRole) is not None
    assert none.data(Qt.ItemDataRole.FontRole).italic()
    number = model.index(0, column(grid, "balance"))
    assert number.data(Qt.ItemDataRole.TextAlignmentRole) & int(Qt.AlignmentFlag.AlignRight)
    odd = model.index(4, column(grid, "notes"))        # 42 in an untyped column: no surprise
    assert odd.data() == "42" and odd.data(Qt.ItemDataRole.FontRole) is None
    assert "TEXT" in model.index(0, 1).data(Qt.ItemDataRole.ToolTipRole)
    assert model.data(model.index(999, 0)) is None


def test_edge_what_is_edited_in_place_and_what_is_not(grid, host):
    show(grid, host)
    model = grid.model
    editable = Qt.ItemFlag.ItemIsEditable
    assert model.flags(model.index(0, column(grid, "name"))) & editable
    assert not model.flags(model.index(49, column(grid, "photo"))) & editable     # a BLOB
    model.rows[0][1] = "two\nlines"
    assert not model.flags(model.index(0, 1)) & editable
    model.rows[0][1] = SB.Big("text", 99999, "start")
    assert not model.flags(model.index(0, 1)) & editable
    assert not model.setData(model.index(1, 1), "Customer 2")       # nothing typed
    assert not model.setData(model.index(1, column(grid, "city")), "")   # NULL left alone
    host.idle()
    assert host.writes == 0
    view = host.call(lambda s: s.describe("spenders"))
    grid.show_table(view)
    host.idle()
    assert not grid.editable and not model.flags(model.index(0, 1)) & editable


# -- pages, sorting, filtering -----------------------------------------------


def test_happy_more_rows_come_when_the_end_is_reached(grid, host):
    show(grid, host)
    bar = grid.view.verticalScrollBar()
    bar.setValue(bar.maximum())
    # on state, and against the page boundaries (review 1, L9): a short view under load
    # may ask for a further page by itself (DataGrid._fill_view)
    wait_for(lambda: grid.model.rowCount() >= 200 and grid._fetch is None, what="page 2")
    host.idle()
    rows = grid.model.rowCount()
    assert rows % 100 == 0 and 200 <= rows < 500 and grid.more
    assert grid.model.index(199, 0).data() == "200"
    assert f"Rows 1–{rows} of 500" in grid.status_text()
    for _ in range(5):
        bar.setValue(bar.maximum())
        wait_for(lambda: grid._fetch is None, what="a page")
        host.idle()
    assert grid.model.rowCount() == 500 and not grid.more and not grid.can_go_on


def test_happy_sorting_is_asked_of_sqlite(grid, host):
    show(grid, host)
    name = column(grid, "name")
    grid._header_clicked(name)
    host.idle()
    assert grid.order == [("name", False)]
    assert grid.model.index(1, name).data() == "Customer 10"
    grid._header_clicked(name)
    host.idle()
    assert grid.order == [("name", True)] and grid.model.index(0, name).data() == "Customer 99"
    assert "sorted by name" in grid.status_text()
    grid._header_clicked(name)
    host.idle()
    assert grid.order == [] and grid.model.index(0, name).data() == "Customer 1"
    # never the whole table: a page boundary (a tall view under load reads one more: L10)
    assert grid.model.rowCount() % 100 == 0 and grid.model.rowCount() < 500


def test_happy_a_filter_cell_filters_in_sql_and_counts_again(grid, host):
    show(grid, host)
    grid.filters.set_text(column(grid, "city"), "Wien")
    host.idle()
    assert grid.total == 167 and "filtered" in grid.status_text()
    assert {grid.model.index(r, 2).data() for r in range(grid.model.rowCount())} == {"Wien"}
    grid.filters.set_text(column(grid, "id"), "<=10")
    host.idle()
    assert [grid.model.index(r, 0).data() for r in range(grid.model.rowCount())] == [
        "1", "4", "7", "10"]
    grid.filters.set_text(column(grid, "city"), "NULL")
    host.idle()
    assert grid.total == 3
    grid.clear_filters()
    host.idle()
    assert grid.total == 500 and grid.active_filters() == []


def test_happy_the_filter_row_has_editors_only_for_columns_on_screen(tmp_path):
    path = tmp_path / "wide.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE wide(" + ", ".join(f"c{i}" for i in range(400)) + ")")
    conn.execute("INSERT INTO wide(c0, c399) VALUES (1, 2)")
    conn.commit()
    conn.close()
    host = FakeHost(str(path))
    grid = G.DataGrid(host, page_rows=50)
    grid.resize(800, 400)
    grid.show()
    try:
        info = host.call(lambda s: s.describe("wide"))
        grid.show_table(info)
        host.idle()
        assert grid.model.columnCount() == SB.MAX_GRID_COLUMNS
        assert "144 more columns" in grid.status_text()
        assert 0 < len(grid.filters._edits) < 40
        typed = grid.filters.editor(0)
        typed.setText("=1")
        typed.returnPressed.emit()
        host.idle()
        assert grid.total == 1
        grid.view.horizontalScrollBar().setValue(grid.view.horizontalScrollBar().maximum())
        pump(0.05)
        assert 0 in grid.filters._edits and not grid.filters._edits[0].isVisible()
        assert grid.filters.texts[0] == "=1" and len(grid.filters._edits) < 40
        grid.set_columns(["c399", "c0"])
        host.idle()
        assert grid.model.columns == ["c399", "c0"] and grid.model.rows == [[2, 1]]
    finally:
        grid.clear()
        grid.deleteLater()
        host.close()


def test_happy_go_to_a_rowid_and_on_from_the_last_row(grid, host):
    show(grid, host)
    assert grid.go_to_key("450")
    host.idle()
    assert grid.model.index(0, 0).data() == "450" and grid.model.rowCount() == 51
    assert "from 450" in grid.status_text()
    assert not grid.go_to_key("not a number") and grid.note.text()
    grid.first_rows()
    host.idle()
    # a tall view under load reads a page more to fill itself (N24): the next window
    # starts after the rows read, however many pages that was (review 10, L5)
    before = grid.model.rowCount()
    assert before % 100 == 0 and before >= 100
    grid.next_rows()
    host.idle()
    first = str(before + 1)
    assert grid.model.index(0, 0).data() == first
    assert grid.model.headerData(0, Qt.Orientation.Vertical) == first
    last = before + grid.model.rowCount()
    assert grid.model.rowCount() % 100 == 0 and f"Rows {first}–{last}" in grid.status_text()
    settings = host.call(lambda s: s.describe("settings"))
    grid.show_table(settings)
    host.idle()
    assert grid.go_to_key("theme")
    host.idle()
    assert grid.model.rows == [["theme", "dark"]]


def test_happy_a_statement_and_a_fetched_result_are_shown_read_only(grid, host):
    grid.show_query("SELECT name, id FROM customers WHERE id > ? ORDER BY id", [495],
                    ["name", "id"])
    host.idle()
    assert grid.model.rows == [[f"Customer {i}", i] for i in range(496, 501)]
    assert grid.total == 5 and not grid.editable
    grid.filters.set_text(1, ">498")
    host.idle()
    assert grid.total == 2
    grid.show_static(["a", "b"], [[1, "x"], [2, None]], truncated=True)
    assert grid.model.rowCount() == 2 and "shortened" in grid.status_text()
    assert not grid.filters.isVisible()
    grid._header_clicked(0)
    assert grid.order == []            # rows fetched whole are not sorted again
    grid.clear()
    assert grid.status_text() == "" and grid.model.rowCount() == 0


def test_sad_a_failing_page_is_said_under_the_grid(grid, host):
    grid.show_query("SELECT * FROM nowhere", (), ["a"])
    host.idle()
    assert "nowhere" in grid.note.text() and grid.note.isVisible()
    assert grid.model.rowCount() == 0 and host.errors == []
    broken = SB.TableInfo(name="broken", error="its columns cannot be read")
    grid.show_table(broken)
    assert "cannot be read" in grid.note.text()


def test_edge_a_newer_request_drops_the_answer_of_an_older_one(grid, host):
    info = show(grid, host)
    grid.filters.set_text(column(grid, "city"), "Berlin")
    grid.filters.set_text(column(grid, "city"), "Wien")
    grid.show_table(host.call(lambda s: s.describe("orders")))
    host.idle()
    assert grid.info.name == "orders" and grid.model.columns[2] == "item"
    assert grid.total == 1000 and grid.active_filters() == []
    assert info.name == "customers"


def test_edge_the_selection_is_copied_as_text(grid, host):
    show(grid, host)
    selection = grid.view.selectionModel()
    for row in (0, 1):
        for col in (1, 2):
            selection.select(grid.model.index(row, col), selection.SelectionFlag.Select)
    grid.copy_selection()
    assert QApplication.clipboard().text() == "Customer 1\tWien\nCustomer 2\tNULL"
    assert grid.selected_rows() == [0, 1]


# -- edits ------------------------------------------------------------------------


def test_happy_a_typed_cell_goes_through_the_transaction_and_is_read_back(grid, host, db):
    show(grid, host)
    changed = []
    grid.changed.connect(lambda: changed.append(1))
    balance = column(grid, "balance")
    assert grid.model.setData(grid.model.index(0, balance), "12") is False
    host.idle()
    assert grid.model.value(0, balance) == 12.0          # REAL affinity: SQLite's value
    assert grid.model.index(0, balance).data(Qt.ItemDataRole.BackgroundRole) is not None
    grid.model.setData(grid.model.index(0, column(grid, "name")), "Renamed")
    host.idle()
    assert changed == [1, 1] and host.call(lambda s: s.pending) == 2
    assert on_disk(db, "SELECT name, balance FROM customers WHERE id = 1") == [
        ("Customer 1", 1.5)]
    host.call(lambda s: s.commit())
    grid.model.forget_changes()
    assert grid.model.index(0, balance).data(Qt.ItemDataRole.BackgroundRole) is None
    assert on_disk(db, "SELECT name, balance FROM customers WHERE id = 1") == [("Renamed", 12.0)]


def test_happy_rows_are_added_duplicated_set_null_and_deleted(grid, host):
    show(grid, host)
    grid.insert_row({"name": "New", "city": "Graz"})
    host.idle()
    assert grid.model.rows[0][:3] == [501, "New", "Graz"]        # the window starts at it
    grid.view.setCurrentIndex(grid.model.index(0, 1))
    grid.duplicate_row()
    host.idle()
    # the rows in view stay (review 1, L4); the copy follows the row it copies
    assert grid.model.rows[0][:3] == [501, "New", "Graz"]
    assert grid.model.rows[1][:3] == [502, "New", "Graz"]
    grid.first_rows()
    host.idle()
    selection = grid.view.selectionModel()
    selection.select(grid.model.index(0, column(grid, "city")), selection.SelectionFlag.Select)
    grid.set_null()
    host.idle()
    assert grid.model.value(0, column(grid, "city")) is None
    selection.clearSelection()
    selection.select(grid.model.index(2, 0), selection.SelectionFlag.Select)
    selection.select(grid.model.index(3, 0), selection.SelectionFlag.Select)
    grid.delete_rows()
    host.idle()
    assert [r[0] for r in grid.model.rows[:4]] == [1, 2, 5, 6] and grid.total == 500
    assert host.questions[-1][0] == "Delete Rows" and "2 rows" in host.questions[-1][1]
    assert host.call(lambda s: [c.kind for c in s.changes]) == [
        "insert", "insert", "update", "delete"]
    assert host.call(lambda s: s.count_rows("customers")) == 500


def test_sad_no_means_no_and_a_refused_edit_changes_nothing(grid, host):
    show(grid, host)
    host.answer = False
    grid.view.selectionModel().select(grid.model.index(0, 0),
                                      grid.view.selectionModel().SelectionFlag.Select)
    grid.delete_rows()
    host.idle()
    # a page boundary, not a count: a tall view under load may read a page more (N24)
    assert grid.model.rowCount() % 100 == 0 and host.writes == 0
    grid.model.setData(grid.model.index(0, column(grid, "name")), "")
    grid.set_cell(0, column(grid, "name"), None)        # NOT NULL
    host.idle()
    assert len(host.errors) == 1 and isinstance(host.errors[0], SB.BrowserError)
    assert grid.model.value(0, 1) == "" and host.call(lambda s: s.pending) == 1


def test_sad_a_read_only_host_takes_no_edit(db):
    host = FakeHost(db, read_only=True)
    grid = G.DataGrid(host, page_rows=50)
    try:
        grid.show_table(host.call(lambda s: s.describe("customers")))
        host.idle()
        assert not grid.editable
        assert not grid.model.flags(grid.model.index(0, 1)) & Qt.ItemFlag.ItemIsEditable
        grid.view.selectionModel().select(grid.model.index(0, 1),
                                          grid.view.selectionModel().SelectionFlag.Select)
        grid.set_null()
        grid.delete_rows()
        host.idle()
        assert host.writes == 0 and host.questions == []
    finally:
        grid.clear()
        grid.deleteLater()
        host.close()


def test_edge_a_views_row_is_edited_through_its_trigger_and_read_again(tmp_path):
    path = make_db(tmp_path / "v.db", """
        CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT);
        INSERT INTO t(name) VALUES ('a'), ('b');
        CREATE VIEW v AS SELECT id, name FROM t;
        CREATE TRIGGER v_upd INSTEAD OF UPDATE ON v
            BEGIN UPDATE t SET name = new.name WHERE id = old.id; END;""", customers=0)
    host = FakeHost(path)
    grid = G.DataGrid(host, page_rows=50)
    try:
        grid.show_table(host.call(lambda s: s.describe("v")))
        host.idle()
        assert grid.editable and grid.model.keys == [None, None]
        grid.model.setData(grid.model.index(1, 1), "B")
        host.idle()
        assert grid.model.rows == [[1, "a"], [2, "B"]]
        assert host.call(lambda s: s._all("SELECT name FROM t")) == [("a",), ("B",)]
    finally:
        grid.clear()
        grid.deleteLater()
        host.close()


def test_edge_the_link_drops_answers_once_it_is_closed(db):
    host = FakeHost(db)
    answers = []
    host.link.submit(lambda s, r: 1, answers.append)
    wait_for(lambda: answers == [1])
    host.link.submit(lambda s, r: __import__("time").sleep(0.2) or 2, answers.append)
    assert host.link.close(wait=10) and not host.link.is_open
    pump(0.1)
    assert answers == [1]
    assert host.link.submit(lambda s, r: 3, answers.append).state == "cancelled"
