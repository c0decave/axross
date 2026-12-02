"""The SQLite browser's first independent review: the engine's findings.

Each test reproduces one finding of the review (H = data loss, M = medium,
L = low) against core.sqlite_browser, core.sqlite_remote and
core.sqlite_transfer, and failed before its fix:

* H1 - a journal mode or synchronous level that gives up atomic commit is
  refused, and the safe ones are put back before every transaction;
* H2 - a write-back that breaks at ANY step leaves the server's database
  and its write-ahead log exactly as they were;
* H3 - a view's row is addressed by all its columns, and an edit that
  would reach more than one row is refused;
* M1 - a file changed on the server is seen by its header, not only by a
  size and a time a backend may round to the minute;
* M2 - a file replaced on disk while changes wait is not "committed" into
  the unlinked old one;
* M3 - a row is changed only when it still holds what was read;
* L5, L6, L10 - a hot journal on a read-only open, the dump's fidelity,
  Stop during the backup before the first change.
"""

from __future__ import annotations

import dataclasses
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_remote as SR  # noqa: E402
from core import sqlite_transfer as ST  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402
from core.sqlite_worker import Request  # noqa: E402

REMOTE = "/data/app.db"


def make(path, script: str) -> str:
    conn = sqlite3.connect(path)
    conn.executescript(script)
    conn.commit()
    conn.close()
    return str(path)


def on_disk(path, sql: str) -> list:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def page(session, name: str, columns: list[str] | None = None) -> SB.Page:
    info = session.describe(name)
    cols = columns or [c.name for c in info.columns if c.hidden != 1]
    return session.fetch_page(SB.PageRequest(table=name, info=info, columns=cols, limit=100))


def original(pg: SB.Page, row: int):
    """What the grid hands an edit: the shown columns and the others read
    with the row (``Page.extra_columns``)."""
    return (list(pg.columns) + list(pg.extra_columns), list(pg.rows[row]) + list(pg.extras[row]))


# -- H1: the journal ---------------------------------------------------------------------


@pytest.fixture
def big(tmp_path):
    path = make(tmp_path / "big.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);")
    conn = sqlite3.connect(path)
    conn.executemany("INSERT INTO t(a) VALUES (?)", ((f"row {i} " + "x" * 40,)
                                                     for i in range(200_000)))
    conn.commit()
    conn.close()
    return path


@pytest.mark.parametrize("sql", [
    "PRAGMA journal_mode=OFF", "PRAGMA journal_mode = MEMORY", "PRAGMA main.journal_mode='off'",
    "pragma JOURNAL_MODE = Off", "PRAGMA synchronous=OFF", "PRAGMA synchronous = 0",
    "PRAGMA main.synchronous='off'",
])
def test_sad_a_journal_or_sync_setting_that_gives_up_atomic_commit_is_refused(tmp_path, sql):
    path = make(tmp_path / "a.db", "CREATE TABLE t(a); INSERT INTO t VALUES (1);")
    session = SB.open_session(path, read_only=False)
    try:
        plan = session.classify(sql)
        assert plan.refused and "atomic" in plan.refused
        with pytest.raises(SB.BrowserError):
            session.run_script(sql)
        results = session.run_script(sql, writes=True)     # the read-ahead left out
        assert "atomic" in results[-1].error
        assert session.pending == 0
        assert session._one("PRAGMA journal_mode")[0] == "delete"
        assert session._one("PRAGMA synchronous")[0] >= 1
    finally:
        session.close()


@pytest.mark.parametrize("sql", ["PRAGMA journal_mode=DELETE", "PRAGMA journal_mode=truncate",
                                 "PRAGMA synchronous=NORMAL", "PRAGMA synchronous = 2",
                                 "PRAGMA journal_mode", "PRAGMA synchronous"])
def test_happy_safe_journal_settings_and_reading_them_are_allowed(tmp_path, sql):
    path = make(tmp_path / "a.db", "CREATE TABLE t(a);")
    session = SB.open_session(path, read_only=False)
    try:
        assert not session.classify(sql).refused
        session.run_script(sql)
    finally:
        session.close()


def test_sad_revert_restores_every_row_even_after_an_attempt_to_turn_the_journal_off(big):
    session = SB.open_session(big, read_only=False)
    try:
        with pytest.raises(SB.BrowserError):
            session.run_script("PRAGMA journal_mode=OFF")
        session.rollback()
        session.run_script("UPDATE t SET a = 'GONE'", writes=True)
        session.rollback()
    finally:
        session.close()
    assert on_disk(big, "SELECT count(*) FROM t WHERE a = 'GONE'") == [(0,)]


def test_sad_an_unsafe_mode_set_behind_the_rules_is_put_back_before_a_transaction(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(a); INSERT INTO t VALUES (1);")
    session = SB.open_session(path, read_only=False)
    try:
        session.conn.set_authorizer(None)
        session.conn.execute("PRAGMA journal_mode=OFF").fetchall()
        session.conn.execute("PRAGMA synchronous=OFF")
        session.conn.set_authorizer(session.guard.authorize)
        session.update_cell(session.describe("t"), (1,), "a", 2)
        assert session._one("PRAGMA journal_mode")[0] == "delete"
        assert session._one("PRAGMA synchronous")[0] >= 1
        session.rollback()
        assert on_disk(path, "SELECT a FROM t") == [(1,)]
    finally:
        session.close()


# -- H2: the write-back -------------------------------------------------------------------


class Flaky(RamFsSession):
    """A server whose connection drops once, at the *fail_at*-th call of
    any file operation (counted from :meth:`arm`) - a write of a chunk
    included."""

    OPS = ("open_write", "open_read", "rename", "remove", "stat", "exists", "chmod",
           "list_dir", "mkdir")

    def __init__(self) -> None:
        super().__init__()
        self.calls = 0
        self.fail_at = 0
        self.failed = ""

    def arm(self, at: int) -> None:
        self.calls, self.fail_at, self.failed = 0, at, ""

    def _tick(self, name: str) -> None:
        if self.fail_at:
            self.calls += 1
            if self.calls == self.fail_at:
                self.fail_at = 0
                self.failed = name
                raise ConnectionResetError(f"the connection dropped at {name}")

    def __getattribute__(self, name):
        value = super().__getattribute__(name)
        if name in Flaky.OPS:
            def wrapped(*args, **kwargs):
                self._tick(name)
                result = value(*args, **kwargs)
                if name == "open_write":
                    return _FlakyHandle(self, result)
                return result
            return wrapped
        return value


class _FlakyHandle:
    def __init__(self, owner: Flaky, inner) -> None:
        self.owner, self.inner = owner, inner

    def write(self, data):
        self.owner._tick("write")
        return self.inner.write(data)

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def __enter__(self):
        self.inner.__enter__()
        return self

    def __exit__(self, *exc):
        return self.inner.__exit__(*exc)


def wal_database(tmp_path) -> dict[str, bytes]:
    """A database in WAL mode whose table and rows are only in its -wal."""
    path = tmp_path / "server.db"
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
    conn.execute("INSERT INTO t(v) VALUES ('one'), ('two')")
    files = {"": path.read_bytes(), "-wal": Path(str(path) + "-wal").read_bytes(),
             "-shm": Path(str(path) + "-shm").read_bytes()}
    conn.close()
    assert len(files["-wal"]) > 0
    return files


def server_files(backend) -> dict[str, bytes]:
    out = {}
    for item in backend.list_dir("/data"):
        with backend.open_read("/data/" + item.name) as fh:
            out[item.name] = fh.read()
    return out


def test_sad_a_write_back_that_breaks_at_any_step_leaves_the_server_as_it_was(tmp_path):
    files = wal_database(tmp_path)
    for at in range(1, 400):
        server = Flaky()
        server.mkdir("/data")
        for suffix, data in files.items():
            with server.open_write(REMOTE + suffix) as fh:
                fh.write(data)
        before = server_files(server)
        copy = SR.WorkingCopy.fetch(server, REMOTE)
        try:
            session = SB.open_session(copy.path, read_only=False)
            session.update_cell(session.describe("t"), (1,), "v", "mine")
            session.commit()
            session.checkpoint()
            snapshot = copy.snapshot_path()
            session.snapshot(snapshot)
            session.close()
            assert copy.remote_state().wal
            server.arm(at)
            try:
                copy.upload(snapshot, remove_sidecars=True)
            except OSError:
                server.fail_at = 0
                assert server.failed, at
                assert server_files(server) == before, (at, server.failed)
                continue
            # it went through (or broke only once the new file was in place)
            server.fail_at = 0
            names = sorted(server_files(server))
            assert "app.db-wal" not in names and "app.db-shm" not in names, (at, names)
            check = tmp_path / f"check{at}.db"
            check.write_bytes(server_files(server)["app.db"])
            assert on_disk(check, "SELECT v FROM t ORDER BY id") == [("mine",), ("two",)]
            if not server.failed:
                assert names == ["app.db"], names
                break
        finally:
            copy.cleanup()
    else:
        raise AssertionError("the upload never went through")
    assert at > 5   # it was broken at every step before the last


# -- H3: a view's row ---------------------------------------------------------------------


VIEWS = """
    CREATE TABLE people(id INTEGER PRIMARY KEY, name TEXT, city TEXT);
    INSERT INTO people VALUES (1, 'Anna', 'Wien'), (2, 'Anna', 'Wien'), (3, 'Bert', 'Graz');
    CREATE VIEW v AS SELECT id, name, city FROM people;
    CREATE TRIGGER v_upd INSTEAD OF UPDATE ON v BEGIN
        UPDATE people SET name = new.name, city = new.city WHERE id = old.id; END;
    CREATE TRIGGER v_del INSTEAD OF DELETE ON v BEGIN DELETE FROM people WHERE id = old.id; END;
    CREATE VIEW v2 AS SELECT name, city FROM people;
    CREATE TRIGGER v2_upd INSTEAD OF UPDATE ON v2 BEGIN
        UPDATE people SET city = new.city WHERE rowid = (SELECT min(rowid) FROM people
                                                         WHERE name = old.name); END;
    CREATE TRIGGER v2_del INSTEAD OF DELETE ON v2 BEGIN
        DELETE FROM people WHERE rowid = (SELECT min(rowid) FROM people WHERE name = old.name);
    END;
"""


@pytest.fixture
def views(tmp_path):
    path = make(tmp_path / "views.db", VIEWS)
    session = SB.open_session(path, read_only=False)
    yield session, path
    session.close()


def test_sad_a_views_row_with_a_column_left_out_of_the_window_is_found_by_all_of_them(views):
    session, path = views
    info = session.describe("v")
    pg = page(session, "v", ["name", "city"])          # id hidden through Columns…
    assert pg.extra_columns == ["id"] and pg.extras[0] == [1]
    session.update_cell(info, None, "city", "Linz", original=original(pg, 0))
    session.delete_rows(info, [None], originals=[original(pg, 2)])
    session.commit()
    assert on_disk(path, "SELECT id, city FROM people ORDER BY id") == [(1, "Linz"), (2, "Wien")]


def test_sad_an_edit_of_a_view_row_that_is_not_unique_is_refused(views):
    session, path = views
    info = session.describe("v2")
    pg = page(session, "v2")
    with pytest.raises(SB.BrowserError, match="2 rows"):
        session.update_cell(info, None, "city", "Linz", original=original(pg, 0))
    with pytest.raises(SB.BrowserError, match="2 rows"):
        session.delete_rows(info, [None], originals=[original(pg, 1)])
    # the old keyword still works, and is held to the same rule
    with pytest.raises(SB.BrowserError, match="2 rows"):
        session.update_cell(info, None, "city", "Linz", shown_row=original(pg, 0))
    assert session.pending == 0 and not session.conn.in_transaction
    assert on_disk(path, "SELECT count(*) FROM people") == [(3,)]
    session.update_cell(info, None, "city", "Salzburg", original=original(pg, 2))   # Bert: one
    assert session.pending == 1


def test_sad_a_trigger_that_reaches_more_rows_than_the_edit_named_is_taken_back(tmp_path):
    path = make(tmp_path / "wide.db", """
        CREATE TABLE p(id INTEGER PRIMARY KEY, g TEXT, v TEXT);
        INSERT INTO p VALUES (1, 'x', 'a'), (2, 'x', 'b');
        CREATE VIEW w AS SELECT id, g, v FROM p;
        CREATE TRIGGER w_del INSTEAD OF DELETE ON w BEGIN DELETE FROM p WHERE g = old.g; END;
    """)
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("w")
        pg = page(session, "w")
        session.delete_rows(info, [None], originals=[original(pg, 0)])   # the trigger's business
        assert session.count_rows("p") == 0    # the view's one row went, its trigger did more
    finally:
        session.close()


# -- M1: the server's file changed --------------------------------------------------------


class MinuteClock(RamFsSession):
    """A backend that reports times to the minute (FTP's LIST, ls -l)."""

    def stat(self, path):
        item = super().stat(path)
        return dataclasses.replace(item, modified=item.modified.replace(second=0,
                                                                        microsecond=0))

    def list_dir(self, path):
        return [dataclasses.replace(i, modified=i.modified.replace(second=0, microsecond=0))
                for i in super().list_dir(path)]


def test_sad_a_change_on_the_server_of_the_same_size_in_the_same_minute_is_seen(tmp_path):
    source = make(tmp_path / "s.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); "
                                     "INSERT INTO t(v) VALUES ('one'), ('two');")
    server = MinuteClock()
    server.mkdir("/data")
    with server.open_write(REMOTE) as fh:
        fh.write(Path(source).read_bytes())
    copy = SR.WorkingCopy.fetch(server, REMOTE)
    try:
        conn = sqlite3.connect(source)
        conn.execute("UPDATE t SET v = 'THEM' WHERE id = 2")
        conn.commit()
        conn.close()
        with server.open_write(REMOTE) as fh:          # another client writes it back
            fh.write(Path(source).read_bytes())
        assert server.stat(REMOTE).size == copy.fetched.files[""][0]
        state = copy.remote_state()
        assert state.changed and not state.clean
    finally:
        copy.cleanup()


def test_edge_the_wal_header_is_compared_too(tmp_path):
    files = wal_database(tmp_path)
    server = MinuteClock()
    server.mkdir("/data")
    for suffix, data in files.items():
        with server.open_write(REMOTE + suffix) as fh:
            fh.write(data)
    copy = SR.WorkingCopy.fetch(server, REMOTE)
    try:
        assert not copy.remote_state().changed
        wal = bytearray(files["-wal"])
        wal[16:24] = bytes(8)                    # a new log: other salts, the same size
        with server.open_write(REMOTE + "-wal") as fh:
            fh.write(bytes(wal))
        assert copy.remote_state().changed
    finally:
        copy.cleanup()


# -- M2: the file replaced on disk --------------------------------------------------------


def test_sad_a_file_replaced_on_disk_is_not_committed_into_the_old_one(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); "
                                   "INSERT INTO t(v) VALUES ('mine?');")
    theirs = make(tmp_path / "theirs.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); "
                                          "INSERT INTO t(v) VALUES ('theirs');")
    session = SB.open_session(path, read_only=False)
    try:
        session.update_cell(session.describe("t"), (1,), "v", "mine")
        os.replace(theirs, path)
        with pytest.raises(SB.FileReplaced, match="replaced"):
            session.commit()
        assert session.pending == 1 and session.conn.in_transaction   # nothing is lost
        rescue = tmp_path / "rescued.db"
        ST.rescue_copy(session, Request(lambda *_: None), str(rescue))
        assert on_disk(rescue, "SELECT v FROM t") == [("mine",)]
        assert on_disk(path, "SELECT v FROM t") == [("theirs",)]
    finally:
        session.close()


def test_sad_a_file_replaced_before_the_first_change_says_so(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); "
                                   "INSERT INTO t(v) VALUES ('x');")
    theirs = make(tmp_path / "theirs.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); "
                                          "INSERT INTO t(v) VALUES ('theirs');")
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        os.replace(theirs, path)
        with pytest.raises(SB.FileReplaced, match="replaced") as said:
            session.update_cell(info, (1,), "v", "mine")
        assert "read-only" not in str(said.value)
        assert session.pending == 0
    finally:
        session.close()


# -- M3: a row changed by someone else ------------------------------------------------------


def test_sad_a_row_changed_by_another_program_since_it_was_read_is_not_overwritten(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(a TEXT, b TEXT); "
                                   "INSERT INTO t VALUES ('x', ''), ('y', ''), ('z', '');")
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        pg = page(session, "t")
        assert pg.keys[2] == (3,)
        other = sqlite3.connect(path)
        other.execute("DELETE FROM t WHERE rowid = 3")
        other.execute("INSERT INTO t(rowid, a, b) VALUES (3, 'NEW important', '')")
        other.commit()
        other.close()
        with pytest.raises(SB.RowChanged):
            session.update_cell(info, pg.keys[2], "b", "edited z", original=original(pg, 2))
        with pytest.raises(SB.RowChanged):
            session.delete_rows(info, [pg.keys[2]], originals=[original(pg, 2)])
        assert session.pending == 0
        session.update_cell(info, pg.keys[0], "b", "edited x", original=original(pg, 0))
        session.commit()
        assert on_disk(path, "SELECT rowid, a, b FROM t ORDER BY rowid") == [
            (1, "x", "edited x"), (2, "y", ""), (3, "NEW important", "")]
    finally:
        session.close()


def test_edge_a_large_value_and_a_text_with_bad_bytes_are_compared_by_what_was_read(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, big BLOB, txt, n);")
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO t VALUES (1, zeroblob(100000), CAST(X'41FF42' AS TEXT), 1)")
    conn.commit()
    conn.close()
    session = SB.open_session(path, read_only=False)
    try:
        pg = page(session, "t")
        info = session.describe("t")
        session.update_cell(info, (1,), "n", 2, original=original(pg, 0))
        assert session.pending == 1
        other_value = original(pg, 0)
        session.rollback()
        conn = sqlite3.connect(path)
        conn.execute("UPDATE t SET big = zeroblob(100001)")
        conn.commit()
        conn.close()
        with pytest.raises(SB.RowChanged):
            session.update_cell(info, (1,), "n", 3, original=other_value)
    finally:
        session.close()


# -- L5: a hot journal on a read-only open -------------------------------------------------


def hot_journal(tmp_path) -> str:
    path = make(tmp_path / "hot.db", "CREATE TABLE t(a); INSERT INTO t VALUES ('before');")
    code = ("import os, sqlite3, sys\n"
            "c = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
            "c.execute('PRAGMA cache_size=1')\n"
            "c.execute('BEGIN')\n"
            "c.execute(\"INSERT INTO t SELECT hex(randomblob(500)) FROM "
            "(WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<2000) "
            "SELECT i FROM n)\")\n"
            "os._exit(0)\n")
    subprocess.run([sys.executable, "-c", code, path], check=True, timeout=60)
    assert os.path.getsize(path + "-journal") > 0
    return path


def test_sad_a_hot_journal_on_a_read_only_open_is_explained(tmp_path):
    path = hot_journal(tmp_path)
    with pytest.raises(SB.HotJournal) as said:
        SB.open_session(path, read_only=True)
    assert "journal" in str(said.value) and "writ" in str(said.value)
    session = SB.open_session(path, read_only=False)      # read-write recovers it
    try:
        assert session._all("SELECT a FROM t") == [("before",)]
    finally:
        session.close()


# -- L6: the dump ---------------------------------------------------------------------------


def dump_and_load(session, tmp_path, target_encoding: str = "UTF-8") -> sqlite3.Connection:
    out = tmp_path / "dump.sql"
    ST.export_dump(session, Request(lambda *_: None), str(out))
    target = sqlite3.connect(":memory:")
    target.execute(f"PRAGMA encoding = '{target_encoding}'")
    target.executescript(out.read_text(encoding="utf-8"))
    return target


def test_sad_the_dump_keeps_the_versions_and_the_virtual_tables(tmp_path):
    path = make(tmp_path / "a.db", """
        PRAGMA user_version = 42; PRAGMA application_id = 1234567;
        CREATE TABLE t(a);
        INSERT INTO t VALUES ('plain');
        CREATE VIRTUAL TABLE docs USING fts5(title, body);
        INSERT INTO docs VALUES ('first', 'the quick brown fox'), ('second', 'lazy dogs');
        CREATE VIRTUAL TABLE places USING rtree(id, x0, x1);
        INSERT INTO places VALUES (1, 0.5, 2.5);
    """)
    session = SB.open_session(path, read_only=True)
    try:
        target = dump_and_load(session, tmp_path)
    finally:
        session.close()
    assert target.execute("PRAGMA user_version").fetchone() == (42,)
    assert target.execute("PRAGMA application_id").fetchone() == (1234567,)
    assert target.execute("SELECT title FROM docs WHERE docs MATCH 'fox'").fetchall() == [
        ("first",)]
    assert target.execute("SELECT id, x0, x1 FROM places").fetchall() == [(1, 0.5, 2.5)]
    assert target.execute("SELECT a FROM t").fetchall() == [("plain",)]


def test_sad_a_large_text_of_a_utf16_database_comes_back_the_same_in_a_utf16_one(tmp_path):
    text = ("Grüße, 'quoted' – " + "世界 " * 3000 + "\x00 after a NUL")
    path = tmp_path / "u16.db"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA encoding = 'UTF-16le'")
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT, s TEXT)")
    conn.execute("INSERT INTO t VALUES (1, ?, ?)", (text, "short\x00nul"))
    conn.commit()
    conn.close()
    session = SB.open_session(str(path), read_only=True)
    try:
        for encoding in ("UTF-16le", "UTF-8"):
            target = dump_and_load(session, tmp_path, encoding)
            assert target.execute("SELECT v = ?, s = ? FROM t", (text, "short\x00nul")
                                  ).fetchone() == (1, 1), encoding
    finally:
        session.close()


# -- L10: Stop during the backup --------------------------------------------------------------


def test_sad_stop_during_the_backup_before_the_first_change_stops_it(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB);")
    conn = sqlite3.connect(path)
    conn.executemany("INSERT INTO t(v) VALUES (zeroblob(100000))", ((),) * 600)   # 60 MB
    conn.commit()
    conn.close()
    session = SB.open_session(path, read_only=False)
    try:
        session.backup_before_write = SR.backup_beside
        seen = []
        session.guard.report = lambda done, total, text: seen.append((done, total, text))
        began = time.monotonic()
        # on the first headway, not on a time: a fast machine finished before 50 ms (L10)
        session.guard.cancelled = lambda: bool(seen) and began is not None
        with pytest.raises(SB.Cancelled):
            session.update_cell(session.describe("t"), (1,), "v", b"x")
        assert seen and "backup" in seen[0][2].lower()
        assert session.pending == 0 and not session.conn.in_transaction
        assert not list(tmp_path.glob("a.db.*.bak"))         # no half a backup left
        session.guard.cancelled = None
        session.update_cell(session.describe("t"), (1,), "v", b"x")   # the next try backs up
        assert len(list(tmp_path.glob("a.db.*.bak"))) == 1 and session.pending == 1
    finally:
        session.close()
