"""The SQLite browser's twelfth independent review: the core's findings for
axross 0.15.186.

Each test reproduces one finding (N12-M1's one change, N12-L1, N12-L2,
N12-L3, N12-L7, notes 1 and 5) and failed before its fix.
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
from core.sqlite_worker import Request, SqliteWorker  # noqa: E402


def db(tmp_path, script: str, name: str = "t.db") -> str:
    path = str(tmp_path / name)
    conn = sqlite3.connect(path, isolation_level=None)
    conn.executescript(script)
    conn.close()
    return path


def on_disk(path: str, sql: str) -> list:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


# -- N12-L1: repeated result column names -----------------------------------------------------


SEVEN = "".join(f"CREATE TABLE t{i}(id INTEGER, v TEXT); INSERT INTO t{i} VALUES (1, 'row {i}');"
                for i in range(7))
JOINED = "SELECT * FROM " + ", ".join(f"t{i}" for i in range(7))


def test_sad_a_result_with_six_or_more_equal_names_shows_what_sqlite_returns(tmp_path):
    session = SB.open_session(db(tmp_path, SEVEN))
    try:
        result = session.run_script(JOINED)[-1]
        assert result.pageable
        names = result.columns
        assert names[10].startswith("id:") and names[10] != "id:5"    # a random name
        page = session.fetch_page(SB.PageRequest(sql=JOINED, columns=names, limit=10,
                                                 width=len(names)))
        expected = [value for i in range(7) for value in (1, f"row {i}")]
        assert page.rows[0] == expected
        # without the width too (it is read)
        assert session.fetch_page(SB.PageRequest(sql=JOINED, columns=names)).rows[0] == expected
        # a filter and its count on such a column
        flt = [SB.Filter(names[12], "=", 1)]
        filtered = session.fetch_page(SB.PageRequest(sql=JOINED, columns=names, filters=flt,
                                                     order=[(names[13], True)],
                                                     width=len(names)))
        assert filtered.rows and filtered.rows[0] == expected
        assert session.count_rows(None, flt, JOINED, (), columns=names,
                                  width=len(names)) == 1
    finally:
        session.close()


def test_sad_repeated_names_before_the_last_statement_are_right(tmp_path):
    session = SB.open_session(db(tmp_path, "CREATE TABLE one(x); INSERT INTO one VALUES (1);"))
    try:
        statement = "SELECT " + ", ".join(f"{i} AS a" for i in range(10)) + " FROM one"
        results = session.run_script(statement + "; SELECT 1")
        assert results[0].rows[0] == list(range(10))
    finally:
        session.close()


def test_a_result_named_like_the_page_s_own_table_still_reads(tmp_path):
    session = SB.open_session(db(tmp_path, "CREATE TABLE _axross_result(x, x2);"
                                 "INSERT INTO _axross_result VALUES (1, 2);"))
    try:
        sql = "SELECT x, x, x2 FROM _axross_result"
        names = session.result_columns(sql)
        page = session.fetch_page(SB.PageRequest(sql=sql, columns=names, width=3))
        assert page.rows[0] == [1, 1, 2]
    finally:
        session.close()


# -- N12-L2: a FIFO made beside the database after the open ---------------------------------------


def _release(fifo: str) -> None:
    """A reader blocked in open() on *fifo* goes on (a test thread stays no
    longer than the test)."""
    try:
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
        os.close(fd)
    except OSError:
        pass


def test_sad_a_fifo_journal_made_after_a_writable_open_is_refused_not_waited_on(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);"
              "INSERT INTO t VALUES (1, 'one');")
    fifo = path + "-journal"
    out: list = []

    def edit() -> None:              # (a session is used on the thread that opened it)
        session = SB.open_session(path, read_only=False)
        try:
            info = session.describe("t")
            os.mkfifo(fifo)
            try:
                session.update_cell(info, (1,), "v", "two", original=(["id", "v"], [1, "one"]))
                out.append("changed")
            except BaseException as exc:      # noqa: BLE001 - looked at below
                out.append(exc)
            out.append(session.pending)
        finally:
            session.close()

    thread = threading.Thread(target=edit, daemon=True)
    thread.start()
    thread.join(10)
    hung = thread.is_alive()
    if hung:
        _release(fifo)
        thread.join(10)
    try:
        assert not hung, "the edit waited on the FIFO"
        assert isinstance(out[0], SB.BrowserError) and "no regular file" in str(out[0])
        assert out[1] == 0
    finally:
        os.remove(fifo)
    assert on_disk(path, "SELECT v FROM t") == [("one",)]


def test_sad_a_read_after_a_fifo_journal_appeared_is_refused_not_waited_on(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);"
              "INSERT INTO t VALUES (1, 'one');")
    worker = SqliteWorker(lambda: SB.open_session(path, read_only=False))
    got: list = []
    done = threading.Event()
    worker.submit(lambda s, _r: s.count_rows("t"), lambda v: (got.append(v), done.set()))
    assert done.wait(10) and got == [1]
    fifo = path + "-journal"
    os.mkfifo(fifo)
    done.clear()
    began = time.monotonic()
    worker.submit(lambda s, _r: s.count_rows("t"), lambda v: (got.append(v), done.set()),
                  lambda exc: (got.append(exc), done.set()))
    answered = done.wait(10)
    if not answered:
        _release(fifo)
    try:
        assert answered, "the read waited on the FIFO journal"
        assert time.monotonic() - began < 5
        assert isinstance(got[1], SB.BrowserError) and "no regular file" in str(got[1])
    finally:
        os.remove(fifo)
        assert worker.close(wait=10)


# -- N12-L3: the re-read after an edit and Open Cell of a VIRTUAL generated column ----------------


GENERATED = ("CREATE TABLE t(id INTEGER PRIMARY KEY, n INT, "
             "big BLOB AS (CASE WHEN n > 0 THEN zeroblob(n) END) VIRTUAL);"
             "INSERT INTO t(id, n) VALUES (1, 0);")


def test_sad_the_re_read_after_an_edit_bounds_a_virtual_generated_value(tmp_path, monkeypatch):
    monkeypatch.setattr(SB, "COMPUTED_LIMIT", 1 << 20)
    session = SB.open_session(db(tmp_path, GENERATED), read_only=False)
    try:
        info = session.describe("t")
        session.update_cell(info, (1,), "n", 4 << 20, original=(["id", "n"], [1, 0]))
        with pytest.raises(SB.BrowserError):
            session.read_row(info, (1,), ["id", "n"], ["big"])        # 4 MB > the limit
        with pytest.raises(SB.BrowserError):
            session.read_cell(info, (1,), "big")
    finally:
        session.close()


def test_a_virtual_generated_value_is_computed_once_for_its_parts(tmp_path, monkeypatch):
    session = SB.open_session(db(tmp_path, GENERATED), read_only=False)
    try:
        info = session.describe("t")
        session.update_cell(info, (1,), "n", 3 << 20, original=(["id", "n"], [1, 0]))
        calls = []
        real = SB.Session._read_cell
        monkeypatch.setattr(SB.Session, "_read_cell",
                            lambda self, *a: (calls.append(a), real(self, *a))[1])
        parts = list(session.cell_chunks(info, (1,), "big"))
        assert b"".join(parts) == bytes(3 << 20) and len(parts) == 3
        assert len(calls) == 1, f"the value was computed {len(calls)} times"
    finally:
        session.close()


# -- N12-L7: the SQL export of a table with generated columns -------------------------------------


def test_sad_the_sql_export_of_a_table_with_generated_columns_imports_again(tmp_path):
    create = ("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT, n INT, "
              "s TEXT AS (upper(a)) STORED, g INT AS (n * 2) VIRTUAL);")
    path = db(tmp_path, create + "INSERT INTO t(id, a, n) VALUES (1, 'x', 2), (2, NULL, 5);")
    session = SB.open_session(path)
    out = tmp_path / "t.sql"
    try:
        ST.export_rows(session, Request(lambda *_: None),
                       ST.ExportSource(info=session.describe("t"), name="t"), str(out), "sql")
    finally:
        session.close()
    text = out.read_text()
    assert '"s"' not in text and '"g"' not in text
    again = sqlite3.connect(":memory:")
    again.executescript(create + text)
    assert again.execute("SELECT * FROM t ORDER BY id").fetchall() == [
        (1, "x", 2, "X", 4), (2, None, 5, None, 10)]


# -- N12-M1: Set to NULL on many rows is one change -----------------------------------------------


ROWS = ("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT, b TEXT CHECK (b IS NOT NULL OR id < 3));"
        "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 5) "
        "INSERT INTO t SELECT x, 'a' || x, 'b' || x FROM r;")


def test_sad_set_to_null_on_many_rows_is_one_change_and_a_failure_takes_it_all_back(tmp_path):
    path = db(tmp_path, ROWS)
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        batch = [((i,), {"a": None}, (["id", "a", "b"], [i, f"a{i}", f"b{i}"]))
                 for i in range(1, 6)]
        session.update_rows(info, batch)
        assert session.pending == 1                    # one change for five rows
        assert session._all("SELECT count(*) FROM main.t WHERE a IS NULL") == [(5,)]
        failing = [((i,), {"b": None}, (["id", "a", "b"], [i, None, f"b{i}"]))
                   for i in range(1, 6)]
        with pytest.raises(SB.BrowserError) as raised:
            session.update_rows(info, failing)          # row 3 breaks the CHECK
        assert raised.value.rows_at == 2
        assert session.pending == 1
        assert session._all("SELECT count(*) FROM main.t WHERE b IS NULL") == [(0,)]
    finally:
        session.close()


# -- note 1: Duplicate on the selected rows -------------------------------------------------------


def test_several_rows_are_duplicated_as_one_change(tmp_path):
    path = db(tmp_path, ROWS)
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        _change, keys = session.duplicate_rows(info, [(2,), (4,)])
        assert session.pending == 1 and keys == [(6,), (7,)]
        assert session._all("SELECT a FROM main.t WHERE id > 5 ORDER BY id") == [
            ("a2",), ("a4",)]
        with pytest.raises(SB.BrowserError):
            session.duplicate_rows(info, [(1,), (99,)])  # one row gone: none is copied
        assert session.pending == 1
        assert session._all("SELECT count(*) FROM main.t") == [(7,)]
    finally:
        session.close()


# -- note 5: the names before a change could not be read -----------------------------------------


def test_sad_an_edit_is_not_refused_as_a_clash_when_the_names_before_could_not_be_read(
        tmp_path):
    path = db(tmp_path, "CREATE TABLE b(id INTEGER PRIMARY KEY, v TEXT);"
              "INSERT INTO b VALUES (1, 'b1');")
    session = SB.open_session(path, read_only=False)
    try:
        session.run_script("CREATE TEMP TABLE x(id)", writes=False)
        other = sqlite3.connect(path)
        other.execute("CREATE TABLE x(id)")       # another program's clash
        other.commit()
        other.close()
        session.run_script("SELECT 1", writes=False)
        session.take_notice()
        info = session.describe("b")
        real, calls = session._names, [0]

        def flaky() -> bool:
            calls[0] += 1
            if calls[0] == 1:                     # the read before the change
                session._names_of = None
                return False
            return real()

        session._names = flaky
        session.update_cell(info, (1,), "v", "EDIT",
                            original=(["id", "v"], [1, "b1"]))
        assert session.pending == 1
    finally:
        session.close()
