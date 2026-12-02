"""ui.sqlite_sql: the SQL editor of the SQLite browser.

A script is read ahead, what the rules refuse never runs, a script that
changes the database asks where it should and then waits in the pending
transaction as one change; reading statements just run; the last result is
paged in the grid; a long statement can be stopped; the scripts run are
kept per database.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtGui import QTextCursor  # noqa: E402

from core import sqlite_browser as SB  # noqa: E402
from tests.sqlite_testkit import FakeHost, app, make_db, on_disk, pump, wait_for  # noqa: E402
from ui import sqlite_sql as Q  # noqa: E402

APP = app()
ENDLESS = ("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
           "SELECT count(*) FROM c")


@pytest.fixture
def db(tmp_path):
    return make_db(tmp_path / "shop.db", customers=50)


@pytest.fixture
def host(db):
    h = FakeHost(db)
    yield h
    h.close()


@pytest.fixture
def tab(host, tmp_path):
    t = Q.SqlTab(host, Q.History("test database", tmp_path / "history.json"), page_rows=20)
    t.resize(900, 600)
    t.show()
    yield t
    t.grid.clear()
    t.deleteLater()


def run(tab, host, sql: str, params: dict | None = None) -> None:
    tab.editor.setPlainText(sql)
    pump(0.01)
    for row in range(tab.parameters.rowCount()):
        label = tab.parameters.item(row, 0).text()
        if params and label in params:
            tab.parameters.item(row, 1).setText(params[label])
    tab.run()
    wait_for(lambda: tab._running is None, what="the script")
    host.idle()


# -- running ------------------------------------------------------------------


def test_happy_a_select_is_shown_in_the_grid_and_paged(tab, host):
    run(tab, host, "SELECT id, name FROM customers ORDER BY id")
    assert tab.grid.model.columns == ["id", "name"]
    # a page boundary: a view taller than a page reads the next one by itself (N24)
    rows = tab.grid.model.rowCount()
    assert rows % 20 == 0 and 20 <= rows < 50 and tab.grid.total == 50 and tab.grid.more
    assert "shown below" in tab.messages.toPlainText()
    assert tab.summary.text().startswith("1 statement")
    assert host.writes == 0 and host.call(lambda s: s.pending) == 0
    assert tab.history.entries == ["SELECT id, name FROM customers ORDER BY id"]


def test_happy_several_statements_say_what_each_did(tab, host, db):
    run(tab, host, "INSERT INTO settings VALUES ('a', 1); UPDATE settings SET value = 2 "
                   "WHERE key = 'a'; PRAGMA page_size; SELECT key, value FROM settings")
    text = tab.messages.toPlainText()
    assert "1 row changed" in text and "1 row ·" in text and "shown below" in text
    assert "pending until Commit" in tab.summary.text()
    assert ["a", 2] in tab.grid.model.rows
    assert host.questions[-1][0] == "Run Script" and "4 statements" in host.questions[-1][1]
    assert host.call(lambda s: [c.kind for c in s.changes]) == ["sql"]
    assert on_disk(db, "SELECT count(*) FROM settings") == [(2,)]       # not committed


def test_happy_the_selected_part_runs_alone(tab, host):
    tab.editor.setPlainText("SELECT 1 AS one;\nSELECT 2 AS two;")
    cursor = tab.editor.textCursor()
    cursor.movePosition(QTextCursor.MoveOperation.Start)
    cursor.movePosition(QTextCursor.MoveOperation.EndOfLine, QTextCursor.MoveMode.KeepAnchor)
    tab.editor.setTextCursor(cursor)
    assert tab.script() == "SELECT 1 AS one;"
    tab.run()
    wait_for(lambda: tab._running is None)
    host.idle()
    assert tab.grid.model.columns == ["one"] and tab.grid.model.rows == [[1]]


def test_happy_parameters_get_a_row_each_and_are_bound_typed(tab, host):
    run(tab, host, "SELECT name FROM customers WHERE id = :id OR name = @n OR city = $c",
        {":id": "3", "@n": "'7'", "$c": "NULL"})
    assert [tab.parameters.item(r, 0).text() for r in range(3)] == [":id", "@n", "$c"]
    assert tab.parameters.isVisible()
    assert tab.grid.model.rows == [["Customer 3"]]
    assert tab.bound_parameters(tab.script()) == {"id": 3, "n": "7", "c": None}
    run(tab, host, "SELECT ? + ?, ?", {"?1": "2", "?2": "1.5", "?3": "text"})
    assert tab.grid.model.rows == [[3.5, "text"]]
    run(tab, host, "SELECT 1")
    assert not tab.parameters.isVisible()
    assert Q.typed_input_any("'12'") == "12" and Q.typed_input_any("12") == 12
    assert Q.typed_input_any("it''s") == "it''s" and Q.typed_input_any("'it''s'") == "it's"


def test_sad_mixed_or_numbered_parameters_are_said(tab, host):
    run(tab, host, "SELECT ?, :a")
    assert "either ? or named" in tab.messages.toPlainText()
    run(tab, host, "SELECT ?2")
    assert "Numbered parameters" in tab.messages.toPlainText()
    assert tab.history.entries == []


def test_happy_explain_shows_the_plan_as_a_tree(tab, host):
    tab.editor.setPlainText("SELECT * FROM orders WHERE customer_id = ?")
    tab.explain()
    wait_for(lambda: tab._running is None)
    host.idle()
    assert tab.grid.model.columns == ["Query plan"]
    assert "orders_customer" in tab.grid.model.rows[0][0]
    assert Q.plan_tree([(2, 0, "SCAN a"), (5, 2, "SEARCH b"), (9, 0, "USE TEMP B-TREE")]) == [
        ["SCAN a"], ["    SEARCH b"], ["USE TEMP B-TREE"]]


# -- what asks, what is refused ---------------------------------------------


def test_happy_one_statement_with_its_where_runs_without_a_question(tab, host):
    run(tab, host, "UPDATE settings SET value = 'x' WHERE key = 'theme'")
    assert host.questions == [] and host.writes == 1
    assert "1 row changed" in tab.messages.toPlainText()


def test_sad_destructive_scripts_ask_first_and_no_means_nothing_ran(tab, host):
    host.answer = False
    for sql, expected in (("DELETE FROM orders", "no WHERE"),
                          ("DROP TABLE orders", "drops: table orders"),
                          ("UPDATE customers SET city = NULL", "no WHERE"),
                          ("INSERT INTO settings VALUES ('a', 1); SELECT 1", "2 statements")):
        run(tab, host, sql)
        assert expected in host.questions[-1][1], sql
        assert "Nothing was run" in tab.messages.toPlainText()
    assert host.writes == 0 and host.call(lambda s: s.pending) == 0
    assert host.call(lambda s: s.count_rows("orders")) == 100
    assert tab.history.entries == []
    host.answer = True
    run(tab, host, "DELETE FROM orders")
    assert host.call(lambda s: s.count_rows("orders")) == 0
    assert host.call(lambda s: s.pending) == 1


def test_sad_what_the_rules_refuse_never_runs(tab, host, tmp_path):
    other = tmp_path / "other.db"
    for sql in (f"ATTACH '{other}' AS o", "COMMIT", "BEGIN; DELETE FROM orders; COMMIT",
                "PRAGMA writable_schema = 1", "VACUUM", "SELECT load_extension('x')"):
        run(tab, host, sql)
        assert "Nothing was run" in tab.messages.toPlainText(), sql
    assert not other.exists() and host.writes == 0 and host.questions == []
    assert host.call(lambda s: s.count_rows("orders")) == 100


def test_sad_an_error_is_shown_and_a_failed_script_keeps_nothing(tab, host):
    run(tab, host, "SELEC 1")
    assert "syntax error" in tab.messages.toPlainText()
    run(tab, host, "SELECT * FROM nowhere")
    assert "nowhere" in tab.messages.toPlainText()
    run(tab, host, "INSERT INTO settings VALUES ('a', 1); INSERT INTO settings VALUES ('a', 2)")
    assert "Nothing of this script was kept" in tab.messages.toPlainText()
    assert "failed: nothing was kept" in tab.summary.text()
    assert host.call(lambda s: s.pending) == 0
    assert host.call(lambda s: s.count_rows("settings")) == 2
    run(tab, host, "   -- only a comment")
    assert "no statement" in tab.messages.toPlainText()


def test_sad_a_read_only_database_runs_no_changing_script(db, tmp_path):
    host = FakeHost(db, read_only=True)
    tab = Q.SqlTab(host, Q.History("ro", tmp_path / "h.json"))
    try:
        run(tab, host, "DELETE FROM orders WHERE id = 1")
        assert "read-only" in tab.messages.toPlainText() and host.questions == []
        run(tab, host, "SELECT count(*) AS n FROM orders")
        assert tab.grid.model.rows == [[100]]
    finally:
        tab.grid.clear()
        tab.deleteLater()
        host.close()


def test_happy_a_long_statement_is_stopped(tab, host):
    tab.editor.setPlainText(ENDLESS + "; SELECT 1")
    tab.run()
    wait_for(lambda: tab.stop_button.isEnabled() and host.link.worker.current is not None
             and host.link.worker.current.label == "Running SQL…", what="the running script")
    assert not tab.run_button.isEnabled()
    time.sleep(0.2)
    began = time.monotonic()
    tab.stop()
    wait_for(lambda: tab._running is None, what="the stop")
    assert time.monotonic() - began < 3
    assert "Stopped" in tab.messages.toPlainText()
    assert tab.run_button.isEnabled() and not tab.stop_button.isEnabled()
    run(tab, host, "SELECT 5 AS five")             # the database is still there
    assert tab.grid.model.rows == [[5]]


def test_edge_the_question_names_what_is_at_stake():
    plan = SB.ScriptPlan(["DELETE FROM a", "DROP TABLE b"], writes=True, drops=["table b"],
                         unfiltered=["DELETE FROM a"])
    question = Q.SqlTab.question(plan)
    assert "2 statements" in question and "table b" in question and "every row" in question
    assert "Commit" in question
    assert Q.SqlTab.question(SB.ScriptPlan(["UPDATE a SET b = 1 WHERE c"], writes=True)) == ""


# -- history ----------------------------------------------------------------------


def test_happy_the_history_is_per_database_newest_first_and_private(tmp_path):
    path = tmp_path / "history.json"
    first = Q.History("sftp://host\x00/a.db", path)
    first.add("SELECT 1")
    first.add("SELECT 2")
    first.add("SELECT 1 ")                     # again: moves to the front, once
    other = Q.History("sftp://host\x00/b.db", path)
    other.add("SELECT 'other'")
    assert Q.History("sftp://host\x00/a.db", path).entries == ["SELECT 1", "SELECT 2"]
    assert Q.History("sftp://host\x00/b.db", path).entries == ["SELECT 'other'"]
    stored = path.read_text()
    assert "host" not in stored and "a.db" not in stored      # named by a hash only
    assert (path.stat().st_mode & 0o777) == 0o600
    assert len(json.loads(stored)) == 2


def test_edge_the_history_is_bounded_and_survives_a_broken_file(tmp_path):
    path = tmp_path / "history.json"
    history = Q.History("db", path)
    for index in range(Q.History.PER_DATABASE + 10):
        history.add(f"SELECT {index}")
    history.add("x" * (Q.History.MAX_CHARS + 1))         # too long to keep
    history.add("   ")
    assert len(history.entries) == Q.History.PER_DATABASE
    assert history.entries[0] == f"SELECT {Q.History.PER_DATABASE + 9}"
    for garbage in ("{ not json", "[1, 2]", json.dumps({history.key: "no list", "k": [1, "a"]})):
        path.write_text(garbage)
        assert Q.History("db", path).entries == []
    path.write_text(json.dumps({f"k{i}": ["q"] for i in range(Q.History.DATABASES + 5)}))
    fresh = Q.History("db", path)
    fresh.add("SELECT 1")
    assert len(json.loads(path.read_text())) == Q.History.DATABASES


def test_happy_a_script_from_the_history_goes_back_into_the_editor(tab, host):
    run(tab, host, "SELECT 1 AS a")
    run(tab, host, "SELECT 2 AS b")
    assert tab.history_combo.count() == 3 and "History (2)" in tab.history_combo.itemText(0)
    tab._history_chosen(2)
    assert tab.editor.toPlainText() == "SELECT 1 AS a"
    assert tab.history_combo.currentIndex() == 0


def test_edge_the_line_of_what_a_statement_did_starts_at_its_first_word():
    assert Q.statement_head("-- why\n/* and how */\n  SELECT 1") == "SELECT 1"
    assert Q.statement_head("SELECT 'a\nb'") == "SELECT 'a b'"
    long = Q.statement_head("SELECT " + "x, " * 100 + "y")
    assert len(long) == 80 and long.endswith("…")
    assert Q.statement_head("-- only a comment") == "-- only a comment"
