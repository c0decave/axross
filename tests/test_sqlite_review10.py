"""The SQLite browser's tenth independent review: the core's findings for
axross 0.15.186.

Each test reproduces one finding (M1, M2, L1-L3, L6, S3) and failed before
its fix; the guard tests (S1) pin what was checked and held.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_transfer as ST  # noqa: E402
from core.sqlite_worker import Request  # noqa: E402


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


def both(session) -> list:
    return session.conn.execute(
        "SELECT name FROM main.sqlite_master WHERE type IN ('table', 'view') INTERSECT "
        "SELECT name FROM temp.sqlite_master").fetchall()


# -- M1: a file table onto a TEMP name, on every path ------------------------------------------


def test_sad_no_path_gives_a_file_table_the_name_of_a_temp_table(tmp_path):
    path = db(tmp_path, "CREATE TABLE a(id INTEGER PRIMARY KEY, v TEXT); "
                        "INSERT INTO a VALUES (1, 'a1');")
    csv = tmp_path / "in.csv"
    csv.write_text("id,v\n1,c1\n")
    session = SB.open_session(path, read_only=False)
    try:
        session.run_script("CREATE TEMP TABLE x(id INTEGER PRIMARY KEY, v TEXT); "
                           "CREATE TEMP TABLE y(a); CREATE TEMP TABLE z(a); "
                           "CREATE TEMP TABLE w(a)", writes=False)
        attempts = [
            lambda: session.rename_table("a", "x"),
            lambda: session.create_table("y", [{"name": "id", "decl": "INTEGER"}]),
            lambda: ST.import_csv(session, Request(lambda *_: None), str(csv), "z",
                                  names=["id", "v"]),
        ]
        for attempt in attempts:
            with pytest.raises(SB.BrowserError, match="name of a temporary table"):
                attempt()
        results = session.run_script("ALTER TABLE a RENAME TO w", writes=True)
        assert "name of a temporary table" in results[-1].error
        assert both(session) == [] and session.changes == []
        assert session.describe("a").name == "a"
    finally:
        session.close()
    assert on_disk(path, "SELECT name FROM sqlite_master WHERE type = 'table'") == [("a",)]


def test_happy_a_shadow_already_there_does_not_block_other_changes(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); "
                        "INSERT INTO t VALUES (1, 'one');")
    session = SB.open_session(path, read_only=False)
    try:
        with SB.trusted(session.guard):
            session.conn.execute("CREATE TEMP TABLE t AS SELECT * FROM main.t")
        session.update_cell(session.describe("t"), (1,), "v", "EDITED",
                            original=(["id", "v"], [1, "one"]))
        assert session.commit() == 1
    finally:
        session.close()
    assert on_disk(path, "SELECT v FROM t") == [("EDITED",)]


# -- M2: the count of a view is bounded like its page ------------------------------------------


def test_sad_the_count_of_a_view_is_bounded_by_the_value_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(SB, "COMPUTED_LIMIT", 16 * 1024 * 1024)
    path = db(tmp_path, "CREATE TABLE one(x); INSERT INTO one VALUES (1), (2);"
                        "CREATE VIEW big AS SELECT DISTINCT randomblob(20000000) AS b FROM one;")
    session = SB.open_session(path, read_only=True)
    try:
        with pytest.raises(SB.BrowserError, match="16 MB"):
            session.count_rows("big")
        assert session.conn.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) == 1_000_000_000
    finally:
        session.close()


# -- L1: the limit's message says how to read the value ------------------------------------------


def test_sad_the_value_limit_says_how_to_read_a_stored_value(tmp_path, monkeypatch):
    monkeypatch.setattr(SB, "COMPUTED_LIMIT", 16 * 1024 * 1024)
    path = db(tmp_path, "CREATE TABLE stored(b); INSERT INTO stored VALUES "
                        "(zeroblob(20000000)); CREATE VIEW v AS SELECT * FROM stored;")
    session = SB.open_session(path, read_only=True)
    try:
        info = session.describe("v")
        with pytest.raises(SB.BrowserError) as refused:
            session.fetch_page(SB.PageRequest(table="v", info=info, columns=["b"]))
        assert "length()" in str(refused.value) and "table itself" in str(refused.value)
        stored = session.describe("stored")
        assert session.fetch_page(SB.PageRequest(table="stored", info=stored,
                                                 columns=["b"])).rows[0][0].size == 20000000
    finally:
        session.close()


# -- L2: a wide SELECT before the last statement -------------------------------------------------


def test_sad_a_wide_select_before_the_last_statement_keeps_a_writing_script(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(a); INSERT INTO t VALUES (1);")
    session = SB.open_session(path, read_only=False)
    try:
        wide = "SELECT " + ", ".join(f"{i} AS c{i}" for i in range(300))
        results = session.run_script(f"INSERT INTO t VALUES (2); {wide}; SELECT 1",
                                     writes=True)
        assert [r.error for r in results] == ["", "", ""]
        # (its first 256 columns, said as cut - review 11, N-L5)
        assert len(results[1].columns) == 256 and results[1].columns_total == 300
        assert results[1].rows[0][255] == 255
        assert len(session.changes) == 1
    finally:
        session.close()


# -- L3: SQLite's own tables are not names to refuse -----------------------------------------------


def test_sad_sqlites_own_tables_are_exempt_and_read_from_main(tmp_path):
    path = db(tmp_path, "CREATE TABLE a(id INTEGER PRIMARY KEY AUTOINCREMENT, v);"
                        "INSERT INTO a(v) VALUES (1), (2); DELETE FROM a WHERE id = 2;"
                        "CREATE INDEX av ON a(v); ANALYZE;")
    session = SB.open_session(path, read_only=False)
    try:
        temp = session.run_script(
            "CREATE TEMP TABLE s(id INTEGER PRIMARY KEY AUTOINCREMENT, v); "
            "INSERT INTO s(v) VALUES (1), (2), (3), (4), (5); ANALYZE temp", writes=False)
        assert [r.error for r in temp] == ["", "", ""]
        made = session.run_script("CREATE TABLE b(id INTEGER PRIMARY KEY AUTOINCREMENT, v); "
                                  "ANALYZE main", writes=True)
        assert [r.error for r in made] == ["", ""]
        copy = str(tmp_path / "copy.db")
        ST.save_copy(session, Request(lambda *_: None), copy, [path])
        dump = tmp_path / "dump.sql"
        ST.export_dump(session, Request(lambda *_: None), str(dump))
    finally:
        session.close()
    assert ("a", 2) in on_disk(copy, "SELECT name, seq FROM sqlite_sequence")
    assert ("s", 5) not in on_disk(copy, "SELECT name, seq FROM sqlite_sequence")
    assert "'s'" not in dump.read_text().split('DELETE FROM "sqlite_sequence"')[1].split(
        "\n\n")[0]


# -- L6: the clean-up connection never waits ---------------------------------------------------------


def test_sad_the_log_clean_up_never_waits_for_a_lock(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(a); INSERT INTO t VALUES (1);", wal=True)
    holder = subprocess.Popen(
        [sys.executable, "-c", "import sqlite3, sys; c = sqlite3.connect(sys.argv[1], "
         "isolation_level=None); c.execute('PRAGMA locking_mode=EXCLUSIVE'); "
         "c.execute('BEGIN EXCLUSIVE'); print('held', flush=True); sys.stdin.readline()",
         path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held"
        Path(path + "-wal").write_bytes(b"") if not os.path.exists(path + "-wal") else None
        began = time.monotonic()
        assert SB.remove_own_logs(path) is False
        assert time.monotonic() - began < 0.5
    finally:
        holder.stdin.write("\n")
        holder.stdin.flush()
        holder.wait(20)


# -- S3: an immutable session notices a rewrite that keeps size and time ---------------------------


def test_sad_an_immutable_session_notices_a_commit_that_keeps_size_and_mtime(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(a); INSERT INTO t VALUES (1);")
    session = SB.open_session(path, read_only=True, immutable=True)
    try:
        st = os.stat(path)
        with open(path, "r+b") as fh:          # what a commit does to the header, alone
            fh.seek(24)
            counter = int.from_bytes(fh.read(4), "big")
            fh.seek(24)
            fh.write((counter + 1).to_bytes(4, "big"))
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))     # a coarse clock: same time
        with pytest.raises(SB.FileChanged):
            session.check_fresh()
    finally:
        session.close()


# -- S1 (checked, held): an interrupt after a read never reaches the next statement ------------


def test_happy_an_interrupt_that_lands_after_a_read_leaves_the_next_write_alone(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(a); INSERT INTO t VALUES (1);")
    session = SB.open_session(path, read_only=False)
    try:
        session.update_cell(session.describe("t"), (1,), "a", 2)
        session.count_rows("t")
        session.conn.interrupt()        # the watcher's interrupt, just after the read ended
        session.insert_row(session.describe("t"), {"a": 3})
        assert len(session.changes) == 2 and session.conn.in_transaction
    finally:
        session.close()
