"""The SQLite browser's eighth independent review: the core's findings for
axross 0.15.186.

Each test reproduces one finding (A1-A8, M4, S2) and failed before its fix.
The design behind them: every error of every statement goes through one
check that the pending list and SQLite agree (A1); no process-wide heap
limit, a read's memory is watched and stopped as a Stop is (A1, A7); a
write is told by what SQLite reports, never by a table's name (A2, A6);
immutable only for a file SQLite cannot open otherwise, read anew once
another program wrote it (A3); a Stop is the request's flag, looked at
before every statement (A5).
"""

from __future__ import annotations

import ctypes
import os
import sqlite3
import subprocess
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
    conn = sqlite3.connect(path)
    conn.executescript(script)
    conn.commit()
    conn.close()
    return path


def on_disk(path: str, sql: str) -> list:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def _library():
    import _sqlite3

    if not hasattr(_sqlite3, "__file__"):
        pytest.skip("_sqlite3 is built into this interpreter: its library cannot be opened")
    lib = ctypes.CDLL(_sqlite3.__file__)
    lib.sqlite3_hard_heap_limit64.restype = ctypes.c_int64
    lib.sqlite3_hard_heap_limit64.argtypes = [ctypes.c_int64]
    return lib


def _run(worker: SqliteWorker, fn, *, cancel_after: float | None = None, wait: float = 60):
    box: dict = {}
    done = threading.Event()
    request = worker.submit(fn, lambda v: (box.setdefault("value", v), done.set()),
                            lambda e: (box.setdefault("error", e), done.set()))
    if cancel_after is not None:
        time.sleep(cancel_after)
        box["asked"] = time.monotonic()
        worker.cancel(request)
    assert done.wait(wait), "the request never answered"
    box["ended"] = time.monotonic()
    return box


EDIT = "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO t VALUES (1, 'one');"


# -- A1: out of memory with changes pending ------------------------------------------------------


def test_sad_a_read_out_of_memory_says_the_pending_changes_are_gone_and_commit_claims_none(
        tmp_path):
    path = db(tmp_path, EDIT + "CREATE VIEW big AS SELECT randomblob(40000000) a, "
                        "randomblob(40000000) b, randomblob(40000000) c;")
    lib = _library()
    before = lib.sqlite3_hard_heap_limit64(-1)
    session = SB.open_session(path, read_only=False)
    try:
        session.update_cell(session.describe("t"), (1,), "name", "EDITED",
                            original=(["id", "name"], [1, "one"]))
        # SQLite's own "out of memory" (here: a limit set by something else in the process)
        lib.sqlite3_hard_heap_limit64(64 * 1024 * 1024)
        try:
            view = session.describe("big")
            with pytest.raises(SB.TransactionLost) as lost:
                session.fetch_page(SB.PageRequest(table="big", info=view,
                                                  columns=view.column_names))
        finally:
            lib.sqlite3_hard_heap_limit64(before)
        assert "EDITED" in lost.value.script            # kept as a script to run again
        assert session.changes == [] and not session.conn.in_transaction
        assert session.commit() == 0                     # never "1 change committed"
    finally:
        session.close()
    assert on_disk(path, "SELECT name FROM t") == [("one",)]


def test_sad_commit_refuses_loudly_when_sqlite_left_no_transaction(tmp_path):
    path = db(tmp_path, EDIT)
    session = SB.open_session(path, read_only=False)
    try:
        session.update_cell(session.describe("t"), (1,), "name", "EDITED",
                            original=(["id", "name"], [1, "one"]))
        with SB.trusted(session.guard):
            session.conn.execute("ROLLBACK")             # as SQLite does on NOMEM or IOERR
        with pytest.raises(SB.TransactionLost) as lost:
            session.commit()
        assert "Nothing was committed" in str(lost.value) and "EDITED" in lost.value.script
        assert session.changes == []
    finally:
        session.close()


def test_sad_a_request_that_swallows_the_error_still_reports_the_lost_transaction(tmp_path):
    path = db(tmp_path, EDIT)
    worker = SqliteWorker(lambda: SB.open_session(path, read_only=False, probe=False))
    try:
        assert "value" in _run(worker, lambda s, r: s.update_cell(
            s.describe("t"), (1,), "name", "EDITED", original=(["id", "name"], [1, "one"])))

        def swallowing(session, _request):
            with SB.trusted(session.guard):
                session.conn.execute("ROLLBACK")         # SQLite drops it on the way
            return "read"                                # and the request says nothing

        answer = _run(worker, swallowing)
        assert isinstance(answer.get("error"), SB.TransactionLost)
        assert _run(worker, lambda s, r: len(s.changes))["value"] == 0
    finally:
        assert worker.close(wait=20)


def test_sad_no_heap_limit_holds_for_the_rest_of_the_process(tmp_path):
    path = db(tmp_path, EDIT)
    session = SB.open_session(path)
    try:
        other = sqlite3.connect(":memory:")             # the metadata index, the CAS, ...
        assert other.execute("PRAGMA hard_heap_limit").fetchone()[0] == 0
        other.close()
    finally:
        session.close()


def test_sad_a_read_over_the_memory_budget_is_stopped_and_keeps_the_pending_changes(
        tmp_path, monkeypatch):
    monkeypatch.setattr(SB, "MEMORY_BUDGET", 64 * 1024 * 1024, raising=False)
    path = db(tmp_path, EDIT + "CREATE TABLE one(x); INSERT INTO one VALUES (1), (2), (3), "
                        "(4); CREATE VIEW big AS SELECT randomblob(40000000) a, "
                        "randomblob(40000000) b FROM one;")
    session = SB.open_session(path, read_only=False)
    if session.guard.meter is None:
        session.close()
        pytest.skip("SQLite's memory use cannot be read in this build")
    try:
        session.update_cell(session.describe("t"), (1,), "name", "EDITED",
                            original=(["id", "name"], [1, "one"]))
        view = session.describe("big")
        with pytest.raises(SB.BrowserError) as stopped:
            session.fetch_page(SB.PageRequest(table="big", info=view, columns=view.column_names))
        assert not isinstance(stopped.value, SB.TransactionLost)
        assert "64 MB" in str(stopped.value)             # the limit in force, in words
        assert len(session.changes) == 1 and session.conn.in_transaction
        assert session.commit() == 1
    finally:
        session.close()
    assert on_disk(path, "SELECT name FROM t") == [("EDITED",)]


# -- A2: a crafted table named like SQLite's own -----------------------------------------------


def crafted(tmp_path) -> str:
    path = str(tmp_path / "crafted.db")
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("CREATE TABLE a(x)")
    conn.execute("INSERT INTO a VALUES ('precious 1'), ('precious 2')")
    conn.execute("CREATE TABLE b(x)")
    conn.execute("PRAGMA writable_schema=ON")
    for old, name in (("a", "sqlite_temp_master"), ("b", "sqlite_temp_schema")):
        conn.execute("UPDATE sqlite_master SET name=?, tbl_name=?, sql=? WHERE name=?",
                     (name, name, f'CREATE TABLE "{name}"(x)', old))
    conn.execute("PRAGMA writable_schema=OFF")
    conn.close()
    return path


def test_sad_a_main_table_named_sqlite_temp_master_is_written_only_in_the_transaction(
        tmp_path):
    path = crafted(tmp_path)
    before = Path(path).read_bytes()
    session = SB.open_session(path, read_only=False)
    try:
        for statement in ("DELETE FROM main.sqlite_temp_master",
                          "INSERT INTO main.sqlite_temp_schema VALUES ('planted')"):
            assert session.classify(statement).writes
            session.run_script(statement)
            assert session.conn.in_transaction and session.changes
        assert Path(path).read_bytes() == before        # nothing reached the file
        session.rollback()
    finally:
        session.close()
    assert on_disk(path, "SELECT count(*) FROM main.sqlite_temp_master") == [(2,)]


def test_happy_table_valued_pragmas_still_read_in_a_read_only_session(tmp_path):
    path = db(tmp_path, EDIT)
    session = SB.open_session(path, read_only=True)
    try:
        result = session.run_script("SELECT name FROM pragma_table_info('t')")
        assert not result[-1].error
    finally:
        session.close()


# -- A3: an immutable open that another program writes -----------------------------------------


def wal_db(tmp_path, rows: int = 2000) -> str:
    path = str(tmp_path / "w.db")
    conn = sqlite3.connect(path)
    conn.executescript(
        "PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);"
        f"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{rows}) "
        "INSERT INTO t SELECT i, hex(randomblob(60)) FROM n;")
    conn.commit()
    conn.close()
    assert not os.path.exists(path + "-wal")
    return path


WRITER = ("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); "
          "c.execute('DELETE FROM t WHERE id % 2 = 0'); c.commit(); c.close()")


def test_sad_an_immutable_session_is_read_anew_once_another_program_wrote(tmp_path):
    path = wal_db(tmp_path)
    worker = SqliteWorker(lambda: SB.open_session(path, read_only=True, immutable=True,
                                                  probe=False))
    try:
        assert _run(worker, lambda s, r: s.count_rows("t"))["value"] == 2000
        subprocess.run([sys.executable, "-c", WRITER, path], check=True)
        answer = _run(worker, lambda s, r: s.count_rows("t"))
        assert isinstance(answer.get("error"), SB.FileChanged)
        assert _run(worker, lambda s, r: s.count_rows("t"))["value"] == 1000
    finally:
        assert worker.close(wait=20)


def test_sad_save_a_copy_of_a_stale_immutable_session_is_refused(tmp_path):
    path = wal_db(tmp_path)
    session = SB.open_session(path, read_only=True, immutable=True)
    try:
        session.count_rows("t")
        subprocess.run([sys.executable, "-c", WRITER, path], check=True)
        dest = str(tmp_path / "copy.db")
        with pytest.raises(SB.FileChanged):
            ST.save_copy(session, Request(lambda *_: None), dest, [path])
        assert not os.path.exists(dest)
    finally:
        session.close()


def test_sad_a_read_only_look_at_a_wal_database_leaves_no_logs(tmp_path):
    path = wal_db(tmp_path)
    session = SB.open_session(path, read_only=True)
    try:
        assert not session.immutable
        assert session.count_rows("t") == 2000
    finally:
        session.close()
    assert not os.path.exists(path + "-wal") and not os.path.exists(path + "-shm")


def test_happy_a_read_only_look_sees_what_another_program_writes_and_keeps_its_log(tmp_path):
    path = wal_db(tmp_path)
    session = SB.open_session(path, read_only=True)
    try:
        assert session.count_rows("t") == 2000
        subprocess.run([sys.executable, "-c", WRITER, path], check=True)
        assert session.count_rows("t") == 1000           # SQLite's own locking: seen
    finally:
        session.close()
    # the log holds the other program's commit (not yet in the file): never removed
    assert on_disk(path, "SELECT count(*) FROM t") == [(1000,)]
    assert on_disk(path, "PRAGMA integrity_check") == [("ok",)]


@pytest.mark.skipif(os.name != "posix", reason="POSIX locks")
def test_happy_logs_another_program_uses_are_left_where_they_are(tmp_path):
    path = wal_db(tmp_path)
    holder = subprocess.Popen(
        [sys.executable, "-c", "import sqlite3, sys, time; c = sqlite3.connect(sys.argv[1]); "
         "c.execute('SELECT count(*) FROM t').fetchall(); print('open', flush=True); "
         "sys.stdin.readline()", path], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        text=True)
    try:
        assert holder.stdout.readline().strip() == "open"
        session = SB.open_session(path, read_only=True)
        session.count_rows("t")
        session.close()
        assert os.path.exists(path + "-shm")            # the other program's: kept
    finally:
        holder.stdin.write("\n")
        holder.stdin.flush()
        holder.wait(20)
    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    conn.close()


# -- A4: a filter on a view uses the table's index ----------------------------------------------


def test_sad_a_filter_on_a_view_searches_by_the_tables_index(tmp_path):
    path = db(tmp_path, "CREATE TABLE big(id INTEGER PRIMARY KEY, code TEXT, v TEXT);"
                        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n "
                        "WHERE i<20000) INSERT INTO big SELECT i, printf('C%08d', i), 'x' "
                        "FROM n; CREATE INDEX big_code ON big(code);"
                        "CREATE VIEW v AS SELECT id, code, v FROM big;")
    session = SB.open_session(path, read_only=True)
    try:
        info = session.describe("v")
        for request in (
                SB.PageRequest(table="v", info=info, columns=info.column_names,
                               filters=[SB.parse_filter("code", "=C00010000")]),
                SB.PageRequest(table="v", info=info, columns=info.column_names,
                               order=[("code", False)])):
            sql, params, _keys = SB.page_sql(request)
            plan = " ".join(r[3] for r in session.conn.execute("EXPLAIN QUERY PLAN " + sql,
                                                               params))
            assert "INDEX big_code" in plan, plan
        page = session.fetch_page(SB.PageRequest(
            table="v", info=info, columns=info.column_names,
            filters=[SB.parse_filter("code", "=C00010000")]))
        assert [row[0] for row in page.rows] == [10000]
    finally:
        session.close()


# -- A5: a Stop between two statements -------------------------------------------------------------


def test_sad_a_stop_between_two_statements_of_a_request_is_kept(tmp_path):
    path = db(tmp_path, EDIT)
    worker = SqliteWorker(lambda: SB.open_session(path, read_only=True, probe=False))
    try:
        _run(worker, lambda s, r: s.describe("t"))

        def two_steps(session, _request):
            session._all("SELECT count(*) FROM sqlite_master")
            time.sleep(0.3)                     # Python work between the statements
            # few VM steps, seconds of work: only the interrupt flag could stop it
            return session._all("SELECT length(randomblob(250000000)) + "
                                "length(randomblob(250000000))")

        answer = _run(worker, two_steps, cancel_after=0.1)
        assert isinstance(answer.get("error"), SB.Cancelled), answer
        assert answer["ended"] - answer["asked"] < 1.0
        assert not hasattr(SB.Session, "spend_interrupt")   # the no-op is gone
        assert "value" in _run(worker, lambda s, r: s._all("SELECT 1"))  # nothing left over
    finally:
        assert worker.close(wait=30)


def test_happy_the_clean_up_after_a_stop_still_runs(tmp_path):
    path = db(tmp_path, EDIT)
    worker = SqliteWorker(lambda: SB.open_session(path, read_only=False, probe=False))
    try:
        def stopped_change(session, request):
            def work():
                request.cancel()                 # Stop, inside the change
                session._run("UPDATE t SET name = 'x'")
                return 1
            return session.record_change("sql", "t", "x", work)

        assert isinstance(_run(worker, stopped_change).get("error"), SB.Cancelled)
        assert _run(worker, lambda s, r: (len(s.changes), s.conn.in_transaction))["value"] == (
            0, False)
    finally:
        assert worker.close(wait=20)


# -- A6: shadow tables by what SQLite says -------------------------------------------------------


def test_sad_shadow_tables_are_told_by_sqlite_not_by_their_names(tmp_path):
    path = str(tmp_path / "s.db")
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        conn.executescript("CREATE VIRTUAL TABLE docs USING fts5(b); INSERT INTO docs "
                           "VALUES('hello'); CREATE TABLE docs_notes(x); INSERT INTO "
                           "docs_notes VALUES(1); CREATE VIRTUAL TABLE g USING fts5(b);")
    except sqlite3.OperationalError:
        pytest.skip("no FTS5 in this SQLite")
    conn.execute("PRAGMA writable_schema=ON")
    conn.execute("UPDATE sqlite_master SET sql = replace(sql, 'CREATE VIRTUAL TABLE', "
                 "'CREATE' || char(9) || 'VIRTUAL TABLE') WHERE name='g'")
    conn.execute("PRAGMA writable_schema=OFF")
    conn.close()
    session = SB.open_session(path, read_only=False)
    try:
        assert not session.classify("UPDATE docs_notes SET x = 2").refused
        assert session.describe("docs_notes").can_update
        plan = session.classify("UPDATE g_data SET block = x'00' WHERE id = 1")
        # (refused by axross, or by a SQLite that guards shadow tables itself)
        assert plan.refused or "may not be modified" in (plan.error or "")
        assert not session.describe("g_data").can_update
    finally:
        session.close()


# -- M4: an application's collation with changes pending ---------------------------------------


def test_sad_with_changes_pending_a_table_with_an_apps_collation_keeps_its_rows(tmp_path):
    path = str(tmp_path / "contacts.db")
    conn = sqlite3.connect(path)
    conn.create_collation("LOCALIZED", lambda a, b: (a > b) - (a < b))
    conn.execute("CREATE TABLE b(id INTEGER PRIMARY KEY, name TEXT COLLATE LOCALIZED)")
    conn.execute("CREATE INDEX b_name ON b(name COLLATE LOCALIZED)")
    conn.executemany("INSERT INTO b(name) VALUES (?)", [("Zoe",), ("Adam",)])
    conn.execute("CREATE TABLE u(name TEXT COLLATE LOCALIZED UNIQUE)")   # ordered by it
    conn.execute("CREATE TABLE other(id INTEGER PRIMARY KEY, a)")
    conn.execute("INSERT INTO other(a) VALUES (1)")
    conn.commit()
    conn.close()
    session = SB.open_session(path, read_only=False)
    session.update_cell(session.describe("other"), (1,), "a", 2)
    dest = str(tmp_path / "c.db")
    try:
        result = ST.save_copy(session, Request(lambda *_: None), dest, [path])
    finally:
        session.close()
    assert "b" not in result["skipped"] and {"b_name", "u"} <= set(result["skipped"])
    assert {"b_name", "u"} <= set(result["collations"])
    copy = sqlite3.connect(dest)
    try:
        assert copy.execute("SELECT name FROM b ORDER BY id").fetchall() == [("Zoe",),
                                                                              ("Adam",)]
        assert copy.execute("SELECT a FROM other").fetchall() == [(2,)]
        assert copy.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    finally:
        copy.close()
