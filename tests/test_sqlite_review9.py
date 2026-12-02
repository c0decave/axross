"""The SQLite browser's ninth independent review: the core's findings for
axross 0.15.186.

Each test reproduces one finding (C1-C5, L2, L4, L5, S-c) and failed
before its fix. The design behind them: every statement axross builds
names the file's table (``main."t"``), and a TEMP table may not take a
file table's name (C1); only a statement that reads is watched and its
values bounded, on every read path (C2, C3, C5); the logs a read-only look
made are removed by SQLite itself, under its own locks (C4).
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tracemalloc
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_transfer as ST  # noqa: E402
from core.sqlite_worker import Request  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
EDIT = "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO t VALUES (1, 'one');"


def db(tmp_path, script: str, name: str = "t.db", wal: bool = False) -> str:
    path = str(tmp_path / name)
    conn = sqlite3.connect(path, isolation_level=None)
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(script)
    conn.close()
    return path


def on_disk(path: str, sql: str) -> list:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def edited(session) -> None:
    session.update_cell(session.describe("t"), (1,), "name", "EDITED",
                        original=(["id", "name"], [1, "one"]))


# -- C1: a TEMP table named like the file's table ------------------------------------------


def test_sad_the_grid_commit_and_a_copy_reach_the_files_table_past_a_temp_one(tmp_path):
    path = db(tmp_path, EDIT + "INSERT INTO t VALUES (2, 'two');")
    session = SB.open_session(path, read_only=False)
    try:
        with SB.trusted(session.guard):       # however it came to be: a TEMP table "t"
            session.conn.execute("CREATE TEMP TABLE t AS SELECT * FROM main.t WHERE id = 1")
        info = session.describe("t")
        page = session.fetch_page(SB.PageRequest(table="t", info=info,
                                                 columns=info.column_names))
        assert [row[0] for row in page.rows] == [1, 2] and session.count_rows("t") == 2
        session.update_cell(info, (1,), "name", "EDITED",
                            original=(["id", "name"], [1, "one"]))
        session.insert_row(info, {"id": 3, "name": "three"})
        assert session.commit() == 2
        assert on_disk(path, "SELECT * FROM t ORDER BY id") == [
            (1, "EDITED"), (2, "two"), (3, "three")]
        session.update_cell(info, (2,), "name", "AGAIN", original=(["id", "name"], [2, "two"]))
        copy = str(tmp_path / "copy.db")
        ST.save_copy(session, Request(lambda *_: None), copy, [path])
        assert on_disk(copy, "SELECT * FROM t ORDER BY id") == [
            (1, "EDITED"), (2, "AGAIN"), (3, "three")]
    finally:
        session.close()


def test_sad_a_temp_table_may_not_take_the_name_of_a_table_of_the_file(tmp_path):
    path = db(tmp_path, EDIT)
    session = SB.open_session(path, read_only=False)
    try:
        for statement in ("CREATE TEMP TABLE t AS SELECT * FROM main.t WHERE id = 1",
                          "CREATE TEMP VIEW T AS SELECT 1"):
            assert "would hide the table" in session.classify(statement).refused
            assert session.run_script(statement, writes=False)[-1].error
        results = session.run_script("CREATE TEMP TABLE x(a); CREATE TABLE x(b)", writes=True)
        assert "temporary table or view of that name exists" in results[-1].error
    finally:
        session.close()


def test_sad_structure_changes_and_an_export_reach_the_files_table_past_a_temp_one(tmp_path):
    path = db(tmp_path, EDIT + "INSERT INTO t VALUES (2, 'two');")
    session = SB.open_session(path, read_only=False)
    try:
        with SB.trusted(session.guard):
            session.conn.execute("CREATE TEMP TABLE t AS SELECT * FROM main.t WHERE id = 1")
        out = tmp_path / "t.csv"
        ST.export_rows(session, Request(lambda *_: None),
                       ST.ExportSource(info=session.describe("t"), name="t"), str(out), "csv")
        assert out.read_text().count("\n") == 3                  # a header and both rows
        session.add_column("t", "extra", "TEXT")
        session.create_index("t_extra", "t", [("extra", False)])
        session.commit()
    finally:
        session.close()
    assert [r[1] for r in on_disk(path, "PRAGMA table_info(t)")] == ["id", "name", "extra"]
    assert on_disk(path, "SELECT name FROM sqlite_master WHERE type = 'index'") == [
        ("t_extra",)]


def test_sad_a_temp_table_cannot_be_renamed_to_a_name_of_the_file(tmp_path):
    path = db(tmp_path, EDIT)
    session = SB.open_session(path, read_only=False)
    try:
        results = session.run_script("CREATE TEMP TABLE x(a); ALTER TABLE temp.x RENAME TO t",
                                     writes=False)
        assert "not altered here" in results[-1].error
        assert session.classify("ALTER TABLE t ADD COLUMN c").writes      # the file's: fine
    finally:
        session.close()


# -- C2: a TEMP-writing script under the memory watch ---------------------------------------


def test_sad_the_watch_never_stops_a_temp_write_and_the_pending_change_stays(tmp_path,
                                                                            monkeypatch):
    monkeypatch.setattr(SB, "MEMORY_BUDGET", 48 * 1024 * 1024)
    path = db(tmp_path, EDIT + "CREATE TABLE one(x); INSERT INTO one VALUES (1), (2), (3);")
    session = SB.open_session(path, read_only=False)
    if session.guard.meter is None:
        session.close()
        pytest.skip("SQLite's memory use cannot be read in this build")
    try:
        edited(session)
        script = "CREATE TEMP TABLE big AS SELECT randomblob(20000000) AS b FROM one"
        plan = session.classify(script)
        assert plan.temp_writes and not plan.writes
        session.run_script(script, writes=False)
        assert len(session.changes) == 1 and session.conn.in_transaction
        assert session.commit() == 1
    finally:
        session.close()
    assert on_disk(path, "SELECT name FROM t") == [("EDITED",)]


# -- C3: every read path watched, a computed value bounded ----------------------------------


def big_view(tmp_path) -> str:
    return db(tmp_path, EDIT + "CREATE TABLE one(x); INSERT INTO one VALUES (1), (2), (3);"
                        "CREATE VIEW big AS SELECT " + ", ".join(
                            f"randomblob(30000000) AS c{i}" for i in range(6)) + " FROM one;")


def test_sad_an_export_of_a_view_is_watched_and_keeps_the_pending_change(tmp_path,
                                                                        monkeypatch):
    monkeypatch.setattr(SB, "MEMORY_BUDGET", 64 * 1024 * 1024)
    path = big_view(tmp_path)
    session = SB.open_session(path, read_only=False)
    if session.guard.meter is None:
        session.close()
        pytest.skip("SQLite's memory use cannot be read in this build")
    try:
        edited(session)
        source = ST.ExportSource(info=session.describe("big"), name="big")
        with pytest.raises(SB.BrowserError, match="64 MB"):
            ST.export_rows(session, Request(lambda *_: None), source,
                           str(tmp_path / "big.csv"), "csv")
        assert not (tmp_path / "big.csv").exists()
        assert len(session.changes) == 1 and session.conn.in_transaction
    finally:
        session.close()


def test_sad_a_computed_value_is_bounded_on_its_connection_and_said(tmp_path):
    path = db(tmp_path, EDIT + "CREATE VIEW over AS SELECT zeroblob(300000000) AS z;"
                        "CREATE TABLE stored(b); INSERT INTO stored VALUES (zeroblob(300000000));")
    session = SB.open_session(path, read_only=True)
    try:
        over = session.describe("over")
        with pytest.raises(SB.BrowserError, match="256 MB"):
            session.fetch_page(SB.PageRequest(table="over", info=over, columns=["z"]))
        result = session.run_script("SELECT length(zeroblob(300000000)); SELECT 1")
        assert "256 MB" in result[0].error
        # a table's own stored value is read at SQLite's full length
        stored = session.describe("stored")
        page = session.fetch_page(SB.PageRequest(table="stored", info=stored, columns=["b"]))
        assert page.rows[0][0] == SB.Big("blob", 300000000)
        assert session.conn.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) == 1_000_000_000
    finally:
        session.close()


def test_sad_reading_a_cell_and_a_row_is_watched(tmp_path, monkeypatch):
    seen = []
    real = SB._MemoryWatch.add
    monkeypatch.setattr(SB._MemoryWatch, "add",
                        lambda self, guard, conn: (seen.append(1), real(self, guard, conn)))
    path = db(tmp_path, EDIT)
    session = SB.open_session(path, read_only=True)
    if session.guard.meter is None:
        session.close()
        pytest.skip("SQLite's memory use cannot be read in this build")
    try:
        info = session.describe("t")
        session.read_cell(info, (1,), "name")
        assert len(seen) == 1
        session.read_row(info, (1,), ["name"])
        assert len(seen) == 2
    finally:
        session.close()


# -- C4: the logs of a read-only look ----------------------------------------------------------


def test_sad_logs_another_connection_of_this_process_uses_are_never_removed(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(id INTEGER PRIMARY KEY, v); INSERT INTO t VALUES "
                        "(1, 'a');", wal=True)
    session = SB.open_session(path, read_only=True)
    session.count_rows("t")
    other = sqlite3.connect(path, isolation_level=None)      # another part of the program
    try:
        other.execute("SELECT count(*) FROM t").fetchall()
        session.close()
        other.execute("INSERT INTO t VALUES (2, 'b')")
        seen = subprocess.run([sys.executable, "-c",
                               "import sqlite3, sys; print(sqlite3.connect(sys.argv[1])"
                               ".execute('SELECT group_concat(v) FROM t').fetchone()[0])",
                               path], capture_output=True, text=True, check=True)
        assert seen.stdout.strip() == "a,b"                  # one log, seen by everyone
    finally:
        other.close()
    assert on_disk(path, "SELECT group_concat(v) FROM t") == [("a,b",)]
    assert on_disk(path, "PRAGMA integrity_check") == [("ok",)]


# -- C5: a result before the last statement ------------------------------------------------


def test_sad_a_result_before_the_last_is_never_read_whole_into_python(tmp_path):
    path = db(tmp_path, EDIT)
    session = SB.open_session(path, read_only=True)
    try:
        tracemalloc.start()
        results = session.run_script(
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 60) "
            "SELECT randomblob(8000000) FROM c; SELECT 1")
        _now, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert len(results[0].rows) == 60
        assert results[0].rows[0][0] == SB.Big("blob", 8000000)
        assert peak < 64 * 1024 * 1024, f"{peak // (1024 * 1024)} MB in Python"
    finally:
        session.close()


# -- L2: a statement's page reads each row once ---------------------------------------------


def test_sad_a_statements_page_has_the_shape_of_a_views():
    sql, _params, _keys = SB.page_sql(SB.PageRequest(sql="SELECT * FROM v", columns=["a"],
                                                      limit=10))
    assert "FROM (SELECT * FROM (\nSELECT * FROM v\n)" in sql
    assert sql.endswith("LIMIT ? OFFSET ?)")


# -- L4: TEMP work in a read-only window -------------------------------------------------------


def test_sad_a_read_only_window_runs_a_script_that_fills_its_own_temp_table(tmp_path):
    path = db(tmp_path, EDIT)
    session = SB.open_session(path, read_only=True)
    try:
        script = "CREATE TEMP TABLE x(a); INSERT INTO x VALUES (1); SELECT a FROM x"
        assert not session.classify(script).writes
        assert [r.error for r in session.run_script(script)] == ["", "", ""]
        with pytest.raises(SB.BrowserError):             # the file itself: refused
            session.run_script("INSERT INTO t VALUES (9, 'no')")
    finally:
        session.close()
    assert on_disk(path, "SELECT count(*) FROM t") == [(1,)]


# -- S-c: an immutable session and a writer in exclusive locking mode --------------------------


def test_sad_an_immutable_session_notices_a_writer_that_makes_no_shm(tmp_path):
    path = db(tmp_path, EDIT, wal=True)
    Path(path + "-wal").write_bytes(b"")                    # an empty log, as left
    session = SB.open_session(path, read_only=True, immutable=True)
    writer = subprocess.Popen(
        [sys.executable, "-c", "import sqlite3, sys; c = sqlite3.connect(sys.argv[1], "
         "isolation_level=None); c.execute('PRAGMA locking_mode=EXCLUSIVE'); "
         "c.execute(\"INSERT INTO t VALUES (2, 'two')\"); print('wrote', flush=True); "
         "sys.stdin.readline()", path], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        text=True)
    try:
        assert writer.stdout.readline().strip() == "wrote"
        assert not os.path.exists(path + "-shm")
        with pytest.raises(SB.FileChanged):
            session.check_fresh()
    finally:
        writer.stdin.write("\n")
        writer.stdin.flush()
        writer.wait(20)
        session.close()


# -- L5 ----------------------------------------------------------------------------------------


def test_sad_the_german_note_on_shadow_tables_reads_as_a_consequence():
    german = json.loads((ROOT / "resources" / "i18n" / "de.json").read_text("utf-8"))
    text = german["{name} is the storage of a virtual table: it is not written by hand here "
                  "(that would damage its index)."]
    assert "(das würde ihren Index beschädigen)" in text
