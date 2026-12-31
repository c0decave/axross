"""The SQLite browser's seventh independent review: the engine's findings
for axross 0.15.186.

Each test reproduces one finding (M3, M4, M6, M9, L1-L4, L6, L7) and failed
before its fix. The window's are in tests/test_sqlite_review7_window.py.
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

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_transfer as ST  # noqa: E402
from core.sqlite_worker import Request  # noqa: E402


def request() -> Request:
    return Request(lambda *_: None)


def db(tmp_path, script: str, name: str = "s.db") -> str:
    path = str(tmp_path / name)
    conn = sqlite3.connect(path)
    conn.executescript(script)
    conn.commit()
    conn.close()
    return path


def rows(path, sql):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


# -- M3: a STRICT TEXT over 4 MB in Save a Copy ------------------------------------------------


def test_sad_a_copy_keeps_the_rows_of_a_strict_table_with_a_large_text(tmp_path):
    path = db(tmp_path, "CREATE TABLE st(id INTEGER PRIMARY KEY, t TEXT, b BLOB) STRICT;")
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO st(t, b) VALUES (?, ?)", ("x" * 5_000_000, b"\x01" * 5_000_000))
    conn.commit()
    conn.close()
    session = SB.open_session(path, read_only=False)
    session.update_cell(session.describe("st"), (1,), "id", 7)          # something pending
    try:
        result = ST.save_copy(session, request(), str(tmp_path / "c.db"), [path])
    finally:
        session.close()
    assert result["rows_skipped"] == []
    assert rows(tmp_path / "c.db", "SELECT id, length(t), length(b) FROM st") == [
        (7, 5_000_000, 5_000_000)]


# -- M4: an application's collation -------------------------------------------------------------


def test_sad_a_copy_with_nothing_pending_keeps_a_table_of_an_apps_collation(tmp_path):
    path = str(tmp_path / "contacts.db")
    conn = sqlite3.connect(path)
    conn.create_collation("LOCALIZED", lambda a, b: (a > b) - (a < b))
    conn.execute("CREATE TABLE b(id INTEGER PRIMARY KEY, name TEXT COLLATE LOCALIZED)")
    conn.execute("CREATE INDEX b_name ON b(name COLLATE LOCALIZED)")
    conn.executemany("INSERT INTO b(name) VALUES (?)", (("n%d" % i,) for i in range(50)))
    conn.execute("CREATE TABLE other(a)")
    conn.commit()
    conn.close()
    session = SB.open_session(path)
    try:
        result = ST.save_copy(session, request(), str(tmp_path / "c.db"), [path])
    finally:
        session.close()
    assert result["skipped"] == [] and result.get("whole")
    copy = sqlite3.connect(tmp_path / "c.db")
    try:
        assert copy.execute("SELECT name FROM sqlite_master ORDER BY name").fetchall() == [
            ("b",), ("b_name",), ("other",)]
        assert copy.execute("SELECT count(*) FROM b").fetchone() == (50,)
    finally:
        copy.close()


def test_edge_with_changes_pending_an_apps_collation_is_said(tmp_path):
    path = str(tmp_path / "contacts.db")
    conn = sqlite3.connect(path)
    conn.create_collation("LOCALIZED", lambda a, b: (a > b) - (a < b))
    conn.execute("CREATE TABLE b(id INTEGER PRIMARY KEY, name TEXT COLLATE LOCALIZED)")
    conn.execute("CREATE INDEX b_name ON b(name COLLATE LOCALIZED)")
    conn.execute("CREATE TABLE other(id INTEGER PRIMARY KEY, a)")
    conn.execute("INSERT INTO other(a) VALUES (1)")
    conn.commit()
    conn.close()
    session = SB.open_session(path, read_only=False)
    session.update_cell(session.describe("other"), (1,), "a", 2)
    try:
        result = ST.save_copy(session, request(), str(tmp_path / "c.db"), [path])
    finally:
        session.close()
    # (review 8, M4: the table and its rows are copied; only the index ordered by the
    # other program's collation is left out, and said)
    assert "b_name" in result.get("collations", []) and "b" not in result["skipped"]


# -- M6: a view of computed huge values ---------------------------------------------------------


def test_sad_a_view_of_computed_huge_values_is_bounded_and_stops(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(a); WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL "
                        "SELECT x + 1 FROM c WHERE x < 60) INSERT INTO t SELECT x FROM c; "
                        "CREATE VIEW v AS SELECT randomblob(150000000) c0, randomblob(150000000) "
                        "c1, randomblob(150000000) c2 FROM t;")
    session = SB.open_session(path)
    # (review 8, A1: no heap limit any more - a read's memory is watched instead)
    # (no meter where _sqlite3 is built into the interpreter: nothing is watched there)
    watched = SB.MEMORY_BUDGET if SB.memory_meter() is not None else 0
    assert session.report.get("memory_watch") == watched
    info = session.describe("v")
    calls = []
    real = session.conn.execute

    request_ = Request(lambda *_: None)
    session.guard.cancelled = request_.is_cancelled
    # what Stop does (core.sqlite_worker.SqliteWorker.cancel): the request, then the statement
    threading.Timer(0.5, lambda: (request_.cancel(), session.interrupt())).start()
    # This thread's CPU time, not the wall clock: unstopped, the 60 rows' 27 GB of random bytes
    # take a minute of it; stopped, at most the row under way (3 x 150 MB, about 1 s). On a host
    # whose CPU is oversubscribed one 150 MB randomblob took 1.5 s of wall clock for 0.32 s of
    # CPU, and the stopped read 6.3 s of wall clock (full suite 0.15.186).
    began = time.thread_time()
    try:
        with pytest.raises(SB.BrowserError):
            session.fetch_page(SB.PageRequest(table="v", info=info, columns=["c0", "c1", "c2"],
                                              limit=200))
    finally:
        session.guard.cancelled = None
        session.close()
    assert time.thread_time() - began < 5.0, "Stop did not stop it"
    del calls, real


def test_happy_a_views_page_reads_each_value_once(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(a); INSERT INTO t VALUES (1);"
                        "CREATE TABLE n(c); CREATE VIEW v AS SELECT a, "
                        "(SELECT count(*) FROM n) + abs(random() % 1) AS x FROM t;")
    session = SB.open_session(path)
    try:
        sql, _params, _keys = SB.page_sql(SB.PageRequest(
            table="v", info=session.describe("v"), columns=["a", "x"], limit=10))
        # a view's row is made once, then looked at: its page is a subquery that SQLite
        # does not flatten (its OFFSET), the filter and the order inside (review 8, A4)
        assert "FROM (SELECT * FROM main.\"v\"" in sql and sql.endswith("LIMIT ? OFFSET ?)")
    finally:
        session.close()


# -- M9: a valid schema deeper than 400 -------------------------------------------------------------


def test_sad_a_schema_expression_deeper_than_400_opens(tmp_path):
    check = " + ".join(["a"] * 600)
    path = db(tmp_path, f"CREATE TABLE odd(a INTEGER CHECK ({check} >= 0)); "
                        "INSERT INTO odd VALUES (1);")
    session = SB.open_session(path)
    try:
        assert session._one("SELECT count(*) FROM odd") == (1,)
    finally:
        session.close()


# -- L1: table-valued pragmas in a read-only window -------------------------------------------------


def test_sad_table_valued_pragmas_are_read_in_a_read_only_session(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(id INTEGER PRIMARY KEY, a); CREATE INDEX t_a ON t(a);")
    session = SB.open_session(path)
    try:
        for sql in ("SELECT name FROM pragma_table_info('t')",
                    "SELECT name FROM pragma_index_list('t')"):
            results = session.run_script(sql)
            assert not results[-1].error, (sql, results[-1].error)
        assert session.classify("UPDATE t SET a = 1").refused      # a change: still refused
    finally:
        session.close()


# -- L2: INTEGER PRIMARY KEY DESC is no rowid ---------------------------------------------------


def test_sad_integer_primary_key_desc_keeps_its_rowids_in_copy_and_dump(tmp_path):
    path = db(tmp_path, "CREATE TABLE desc_pk(id INTEGER PRIMARY KEY DESC, a);"
                        "INSERT INTO desc_pk(rowid, id, a) VALUES (10, 5, 'x'), (20, 6, 'y');")
    session = SB.open_session(path, read_only=False)
    info = session.describe("desc_pk")
    assert info.integer_primary_key is None
    session.update_cell(info, (10,), "a", "X")
    try:
        ST.save_copy(session, request(), str(tmp_path / "c.db"), [path])
        ST.export_dump(session, request(), str(tmp_path / "d.sql"))
    finally:
        session.close()
    assert rows(tmp_path / "c.db", "SELECT rowid, id, a FROM desc_pk ORDER BY rowid") == [
        (10, 5, "X"), (20, 6, "y")]
    back = sqlite3.connect(":memory:")
    back.executescript((tmp_path / "d.sql").read_text(encoding="utf-8"))
    assert back.execute("SELECT rowid, id FROM desc_pk ORDER BY rowid").fetchall() == [
        (10, 5), (20, 6)]


# -- L3: a dump of rows that break a CHECK ---------------------------------------------------------


def test_sad_a_dump_of_rows_that_break_a_check_replays(tmp_path):
    path = str(tmp_path / "c.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(a INTEGER CHECK (a > 0))")
    conn.execute("PRAGMA ignore_check_constraints=ON")
    conn.execute("INSERT INTO t VALUES (-5), (7)")
    conn.commit()
    conn.close()
    session = SB.open_session(path)
    try:
        ST.export_dump(session, request(), str(tmp_path / "d.sql"))
    finally:
        session.close()
    back = sqlite3.connect(":memory:")
    back.executescript((tmp_path / "d.sql").read_text(encoding="utf-8"))
    assert back.execute("SELECT a FROM t ORDER BY a").fetchall() == [(-5,), (7,)]


# -- L4: typed filters ----------------------------------------------------------------------------


def test_sad_filters_keep_19_digit_integers_and_a_text_columns_text():
    assert SB.parse_filter("n", "=1234567890123456789", "INTEGER").value == 1234567890123456789
    assert SB.parse_filter("code", "=007", "TEXT").value == "007"
    assert SB.parse_filter("n", "=007", "INTEGER").value == 7


# -- L6: a virtual table's storage is not written by hand ---------------------------------------------


def test_sad_writing_a_virtual_tables_storage_by_hand_is_refused(tmp_path):
    path = db(tmp_path, "CREATE VIRTUAL TABLE f USING fts5(body); "
                        "INSERT INTO f VALUES ('hello world');")
    session = SB.open_session(path, read_only=False)
    try:
        plan = session.classify("UPDATE f_data SET block = x'00'")
        # (a SQLite that guards shadow tables itself refuses before axross's own check)
        assert ("storage of a virtual table" in plan.refused
                or "may not be modified" in (plan.error or ""))
        assert not session.classify("INSERT INTO f VALUES ('more')").refused
    finally:
        session.close()


# -- L7: false refusals ------------------------------------------------------------------------------


@pytest.mark.parametrize("script", [
    "EXPLAIN INSERT INTO t(a) VALUES (1)",
    "CREATE TEMP TRIGGER tt AFTER INSERT ON main.t BEGIN SELECT 1; END",
    "CREATE TEMP TABLE q(x); WITH a AS (SELECT 1 AS v) INSERT INTO main.t(a) SELECT v FROM a",
])
def test_sad_harmless_or_writing_scripts_are_not_refused_as_the_wrong_kind(tmp_path, script):
    path = db(tmp_path, "CREATE TABLE t(id INTEGER PRIMARY KEY, a);")
    session = SB.open_session(path, read_only=False)
    try:
        results = session.run_script(script)
        assert not any("read as one that does not" in (r.error or "") for r in results), \
            [r.error for r in results]
    finally:
        session.close()
