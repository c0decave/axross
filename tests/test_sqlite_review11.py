"""The SQLite browser's eleventh independent review: the core's findings
for axross 0.15.186.

Each test reproduces one finding (N-M3, N-L1 to N-L5, N-L7) and failed
before its fix.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import tracemalloc
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import sqlite_browser as SB  # noqa: E402


def db(tmp_path, script: str, name: str = "t.db", wal: bool = False) -> str:
    path = str(tmp_path / name)
    conn = sqlite3.connect(path, isolation_level=None)
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(script)
    conn.close()
    return path


def both(session) -> list:
    return session.conn.execute(
        "SELECT name FROM main.sqlite_master WHERE type IN ('table', 'view') INTERSECT "
        "SELECT name FROM temp.sqlite_master").fetchall()


# -- N-M3: a table's VIRTUAL generated columns are computed values ------------------------------


def test_sad_a_tables_virtual_generated_columns_are_bounded_like_a_views(tmp_path,
                                                                         monkeypatch):
    monkeypatch.setattr(SB, "COMPUTED_LIMIT", 16 * 1024 * 1024)
    path = db(tmp_path, "CREATE TABLE t(id INTEGER PRIMARY KEY, "
                        "g BLOB AS (zeroblob(20000000 + id)) VIRTUAL); "
                        "INSERT INTO t(id) VALUES (1), (2);")
    session = SB.open_session(path, read_only=True)
    try:
        info = session.describe("t")
        with pytest.raises(SB.BrowserError, match="16 MB"):
            session.fetch_page(SB.PageRequest(table="t", info=info, columns=info.column_names))
        with pytest.raises(SB.BrowserError, match="16 MB"):
            session.count_rows("t", [SB.parse_filter("g", "!NULL")])
        assert session.count_rows("t") == 2                # no filter: nothing computed
        assert session.conn.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) == 1_000_000_000
    finally:
        session.close()


def test_happy_a_stored_generated_column_is_read_at_full_length(tmp_path, monkeypatch):
    monkeypatch.setattr(SB, "COMPUTED_LIMIT", 16 * 1024 * 1024)
    path = db(tmp_path, "CREATE TABLE t(id INTEGER PRIMARY KEY, "
                        "g BLOB AS (zeroblob(20000000)) STORED); INSERT INTO t(id) VALUES (1);")
    session = SB.open_session(path, read_only=True)
    try:
        info = session.describe("t")
        page = session.fetch_page(SB.PageRequest(table="t", info=info,
                                                 columns=info.column_names))
        assert page.rows[0][1] == SB.Big("blob", 20000000)
    finally:
        session.close()


# -- N-L1: the clash check under a Stop ----------------------------------------------------------


def test_sad_the_clash_check_reads_the_names_through_a_stop(tmp_path):
    path = db(tmp_path, "".join(f"CREATE TABLE t{i}(a);" for i in range(300))
              + "CREATE TABLE a(id INTEGER PRIMARY KEY, v);")
    session = SB.open_session(path, read_only=False)
    try:
        session.run_script("CREATE TEMP TABLE x(a)", writes=False)
        stopped = []
        real = session._clashes

        def clashes():
            if stopped:                       # a Stop lands just after the ALTER ended
                session.guard.cancelled = lambda: True
            stopped.append(1)
            return real()

        session._clashes = clashes
        results = session.run_script("ALTER TABLE a RENAME TO x", writes=True)
        session.guard.cancelled = None
        assert results[-1].error
        assert both(session) == [] and session.changes == []
    finally:
        session.close()


def test_sad_a_failed_read_of_the_names_takes_the_change_back(tmp_path, monkeypatch):
    path = db(tmp_path, "CREATE TABLE a(id INTEGER PRIMARY KEY, v);")
    session = SB.open_session(path, read_only=False)
    try:
        calls = []
        real = session._names

        def names():
            calls.append(1)
            return real() if len(calls) == 1 else False      # the check after it fails

        monkeypatch.setattr(session, "_names", names)
        with pytest.raises(SB.BrowserError, match="could not be read"):
            session.rename_table("a", "b")
        assert session.changes == []
    finally:
        session.close()
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT name FROM sqlite_master").fetchall() == [("a",)]
    conn.close()


# -- N-L2: the names cache after Undo and another program --------------------------------------


def test_sad_the_names_are_read_again_after_undo_and_another_programs_change(tmp_path):
    path = db(tmp_path, "CREATE TABLE a(id INTEGER PRIMARY KEY, v); CREATE TABLE y(a);")
    session = SB.open_session(path, read_only=False)
    try:
        session.run_script("DROP TABLE y", writes=True)
        session.undo_last()
        session.rollback()
        other = sqlite3.connect(path)
        other.execute("CREATE INDEX a_v ON a(v)")           # the schema's version again
        other.commit()
        other.close()
        results = session.run_script("CREATE TEMP TABLE y(a)", writes=False)
        assert "would hide the table" in results[-1].error
        assert both(session) == []
    finally:
        session.close()


def test_sad_a_file_table_another_program_names_like_a_temp_table_is_said(tmp_path):
    path = db(tmp_path, "CREATE TABLE a(id INTEGER PRIMARY KEY, v);")
    session = SB.open_session(path, read_only=False)
    try:
        session.run_script("CREATE TEMP TABLE x(a); SELECT 1", writes=False)
        assert session.take_notice() == ""
        other = sqlite3.connect(path)
        other.execute("CREATE TABLE x(v)")
        other.commit()
        other.close()
        session.run_script("SELECT 1", writes=False)
        assert "temporary x" in session.take_notice()
        assert session.take_notice() == ""                   # said once
    finally:
        session.close()


# -- N-L3: names compared as SQLite compares them ----------------------------------------------


def test_sad_names_that_differ_beyond_ascii_case_are_no_clash(tmp_path):
    path = db(tmp_path, 'CREATE TABLE "Ä"(a); CREATE TABLE b(id INTEGER PRIMARY KEY);')
    session = SB.open_session(path, read_only=False)
    try:
        assert not session.run_script('CREATE TEMP TABLE "ä"(a)', writes=False)[-1].error
        session.run_script('CREATE TEMP TABLE "ö"(a)', writes=False)
        session.rename_table("b", "Ö")
        assert "would hide" in session.run_script('CREATE TEMP TABLE "ö2"(a); '
                                                  'CREATE TEMP TABLE "Ä"(a)',
                                                  writes=False)[-1].error
    finally:
        session.close()


# -- N-L4: a FIFO by the name of a log ---------------------------------------------------------------


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_sad_a_fifo_named_like_a_log_is_refused_before_it_is_opened(tmp_path, suffix):
    path = db(tmp_path, "CREATE TABLE t(a); INSERT INTO t VALUES (1);", wal=True)
    for name in ("-wal", "-shm"):
        if os.path.exists(path + name):
            os.remove(path + name)
    os.mkfifo(path + suffix)
    with pytest.raises(SB.BrowserError, match="no regular file"):
        SB.open_session(path, read_only=True, immutable=True)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_sad_the_freshness_check_never_opens_a_fifo(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(a);", wal=True)
    session = SB.open_session(path, read_only=True, immutable=True)
    try:
        os.mkfifo(path + "-wal")                            # appears after the open
        with pytest.raises(SB.FileChanged):
            session.check_fresh()                           # never blocks on it
    finally:
        session.close()


# -- N-L5: a wide result before the last statement -----------------------------------------------


def test_sad_a_wide_result_before_the_last_is_read_as_a_page(tmp_path):
    path = db(tmp_path, "CREATE TABLE t(a);")
    session = SB.open_session(path, read_only=True)
    try:
        wide = "SELECT " + ", ".join(f"randomblob(200000) AS c{i}" for i in range(300))
        tracemalloc.start()
        results = session.run_script(f"{wide}; SELECT 1")
        _now, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert results[0].columns_total == 300 and len(results[0].columns) == 256
        assert results[0].rows[0][0] == SB.Big("blob", 200000)
        assert peak < 20 * 1024 * 1024, f"{peak // (1024 * 1024)} MB in Python"
    finally:
        session.close()


# -- N-L7: a table made anew on a page handed out again ----------------------------------------


def test_sad_an_edit_of_a_table_read_before_the_schema_changed_is_refused(tmp_path):
    path = db(tmp_path, "PRAGMA auto_vacuum=FULL; CREATE TABLE a(id INTEGER PRIMARY KEY, v);"
                        "CREATE TABLE b(id INTEGER PRIMARY KEY, v);"
                        "CREATE TABLE c(id INTEGER PRIMARY KEY, v);"
                        "INSERT INTO c VALUES (1, 'same');")
    session = SB.open_session(path, read_only=False)
    try:
        session.run_script("DROP TABLE b", writes=True)
        old = session.describe("c")
        session.run_script("ALTER TABLE c RENAME TO c_old; "
                           "CREATE TABLE c(id INTEGER PRIMARY KEY, v); "
                           "INSERT INTO c VALUES (1, 'same')", writes=True)
        with pytest.raises(SB.TableChanged):
            session.update_cell(old, (1,), "v", "MEANT FOR THE OLD c",
                                original=(["id", "v"], [1, "same"]))
        fresh = session.describe("c")
        session.update_cell(fresh, (1,), "v", "NOW", original=(["id", "v"], [1, "same"]))
        assert session._one("SELECT v FROM c_old WHERE id = 1") == ("same",)
    finally:
        session.close()
