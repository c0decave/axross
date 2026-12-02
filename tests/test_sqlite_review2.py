"""The SQLite browser's second independent review: the engine's findings.

Each test reproduces one finding (N1-N8, N12-N15, N19) against
core.sqlite_browser, core.sqlite_remote and core.sqlite_transfer, and
failed before its fix. The window's findings are in
tests/test_sqlite_review2_window.py.

The write-back (N2) is tried against a server that fails in three ways -
the connection gone from one step on ("dead"), one reply lost ("lost"),
both ("lostdead") - at every step, for each way a backend puts a file back,
and against a real child process killed at random moments: the server must
hold the old database whole or the new one, never one without its log and
never a stale log beside the new file.
"""

from __future__ import annotations

import ast
import hashlib
import os
import random
import signal
import sqlite3
import subprocess
import sys
import threading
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
from tests.sqlite_folder_server import (  # noqa: E402
    FolderServer, server_database, what_the_server_holds)

REMOTE = "/data/app.db"


@pytest.fixture(autouse=True)
def intents(tmp_path, monkeypatch):
    folder = tmp_path / "intents"
    monkeypatch.setattr(SR, "intent_dir", lambda: folder, raising=False)
    return folder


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


def request() -> Request:
    return Request(lambda *_: None)


# -- N1: every connection through one factory; no schema text replayed ----------------------


BROWSER_MODULES = ["core/sqlite_browser.py", "core/sqlite_remote.py", "core/sqlite_transfer.py",
                   "core/sqlite_worker.py", "core/sqlite_settings.py", "ui/sqlite_browser.py",
                   "ui/sqlite_grid.py", "ui/sqlite_dialogs.py", "ui/sqlite_sql.py"]


def test_sad_no_connection_of_the_browser_is_opened_outside_its_factory():
    found = []
    for name in BROWSER_MODULES:
        tree = ast.parse((ROOT / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                for call in ast.walk(node):
                    if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                            and call.func.attr == "connect"
                            and getattr(call.func.value, "id", "") == "sqlite3"):
                        found.append(f"{name}:{node.name}")
    assert found == ["core/sqlite_browser.py:connect"], found


def test_sad_every_connection_opened_while_working_is_the_factorys(tmp_path, monkeypatch):
    """At run time too: the session, the backup, the rescue copy's target and
    the working copy's recovery each open theirs through SB.connect."""
    real = sqlite3.connect
    callers = []

    def watched(*args, **kwargs):
        frame = sys._getframe(1)
        callers.append(f"{Path(frame.f_code.co_filename).name}:{frame.f_code.co_name}")
        return real(*args, **kwargs)

    path = make(tmp_path / "a.db", "CREATE TABLE t(a); INSERT INTO t VALUES (1);")
    monkeypatch.setattr(sqlite3, "connect", watched)
    session = SB.open_session(path, read_only=False)
    session.backup_before_write = SR.backup_beside
    session.update_cell(session.describe("t"), (1,), "a", 2)
    ST.rescue_copy(session, request(), str(tmp_path / "rescued.db"))
    session.rollback()
    session.snapshot(str(tmp_path / "snap.db"))
    session.close()
    assert callers and set(callers) == {"sqlite_browser.py:connect"}, callers


def evil(tmp_path, tail: str) -> str:
    path = tmp_path / "evil.db"
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("CREATE TABLE t(a)")
    c.execute("INSERT INTO t VALUES (1)")
    c.execute("PRAGMA writable_schema=ON")
    c.execute("UPDATE sqlite_master SET sql=? WHERE name='t'", ("CREATE TABLE t(a)\n;\n" + tail,))
    c.close()
    return str(path)


@pytest.mark.parametrize("kind", ["attach", "vacuum"])
def test_sad_a_schema_text_with_more_statements_runs_nothing_in_a_rescue_or_a_dump(
        tmp_path, kind):
    target = tmp_path / "pwned.db"
    tail = (f"ATTACH '{target}' AS e\n;\nCREATE TABLE e.owned(x)\n;\n"
            f"INSERT INTO e.owned VALUES('hello from the dump')") if kind == "attach" \
        else f"VACUUM INTO '{target}'"
    path = evil(tmp_path, tail)
    session = SB.open_session(path, read_only=False)
    try:
        session.update_cell(session.describe("t"), (1,), "a", 2)
        result = ST.rescue_copy(session, request(), str(tmp_path / "rescued.db"))
        dump = tmp_path / "dump.sql"
        ST.export_dump(session, request(), str(dump))
    finally:
        session.close()
    assert not target.exists()
    assert "t" in result["skipped"]
    text = dump.read_text(encoding="utf-8")
    assert "ATTACH" not in text and "VACUUM" not in text and "not one CREATE" in text


def test_happy_a_schema_statement_is_one_create_of_its_kind():
    assert SB.schema_statement("CREATE TABLE t(a)", "table") == "CREATE TABLE t(a)"
    trigger = "CREATE TRIGGER x AFTER INSERT ON t BEGIN SELECT 1; SELECT 2; END"
    assert SB.schema_statement(trigger, "trigger") == trigger
    for sql, kind in (("CREATE TABLE t(a); ATTACH 'x' AS y", "table"),
                      ("CREATE VIEW v AS SELECT 1", "table"), ("ATTACH 'x' AS y", "table"),
                      ("CREATE TABLE t(a)\x00", "table"), (None, "table"),
                      ("CREATE INDEX i ON t(a); DROP TABLE t", "index")):
        assert SB.schema_statement(sql, kind) is None, sql


# -- N2: the write-back --------------------------------------------------------------------


class Faulty(RamFsSession):
    """A server whose connection fails from the *at*-th file operation of
    an arming on: ``dead`` - not done, and every later one fails too;
    ``lost`` - done, but its reply is lost (once); ``lostdead`` - both."""

    OPS = ("open_write", "open_read", "rename", "remove", "stat", "exists", "chmod",
           "list_dir", "mkdir", "is_dir")

    def __init__(self) -> None:
        super().__init__()
        self.calls, self.at, self.model, self.failed = 0, 0, "", ""

    def arm(self, at: int, model: str) -> None:
        self.calls, self.at, self.model, self.failed = 0, at, model, ""

    def disarm(self) -> None:
        self.at, self.model = 0, ""

    def __getattribute__(self, name):
        value = super().__getattribute__(name)
        if name not in Faulty.OPS:
            return value

        def call(*args, **kwargs):
            if not self.at:
                return value(*args, **kwargs)
            self.calls += 1
            if self.calls < self.at:
                return value(*args, **kwargs)
            if self.calls == self.at and self.model in ("lost", "lostdead"):
                value(*args, **kwargs)        # done ...
                self.failed = name
                if self.model == "lost":
                    self.at = 0
                raise TimeoutError(f"the reply to {name} was lost")   # ... but not said
            self.failed = self.failed or name
            raise ConnectionResetError(f"the connection is gone ({name})")
        return call


#: (registry flags) -> the route: renames (SFTP), atomic and renames (Dropbox), atomic only
#: (S3; "s3-checkpointed": its database without a log - what S3 can take), in place (TFTP)
CLASSES = {"sftp": (False, False), "dropbox": (True, False), "s3": (True, True),
           "s3-checkpointed": (True, True), "tftp-checkpointed": (False, True)}


def setup_server(tmp_path, backend_flags, monkeypatch, checkpointed=False):
    from core import atomic_io as AIO

    native, no_rename = backend_flags
    monkeypatch.setattr(AIO, "_is_native_atomic", lambda backend: native)
    monkeypatch.setattr(AIO, "_cannot_rename", lambda backend: no_rename)
    folder = tmp_path / "source"
    folder.mkdir()
    files = server_database(folder)
    if checkpointed:
        conn = sqlite3.connect(folder / "app.db")
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.close()
        files = {"": (folder / "app.db").read_bytes()}
    server = Faulty()
    server.mkdir("/data")
    for suffix, data in files.items():
        with server.open_write(REMOTE + suffix) as fh:
            fh.write(data)
    return server


def check(server, tmp_path, old_rows, new_rows) -> str:
    """"old" or "new": what SQLite reads of the server's files; anything
    else fails the test."""
    folder = tmp_path / "server"
    folder.mkdir(exist_ok=True)
    for old in folder.iterdir():
        old.unlink()
    for item in server.list_dir("/data"):
        with server.open_read("/data/" + item.name) as fh:
            (folder / item.name).write_bytes(fh.read())
    result, rows = what_the_server_holds(folder, tmp_path / "scratch")
    assert result == "ok", (result, sorted(p.name for p in folder.iterdir()))
    if rows == new_rows:
        assert not (folder / "app.db-wal").exists() or (folder / "app.db-wal").stat().st_size == 0
        return "new"
    assert rows == old_rows, (rows[:3], len(rows))
    return "old"


def edited_snapshot(copy) -> str:
    session = SB.open_session(copy.path, read_only=False)
    session.run_script("UPDATE t SET v = 'new ' || id WHERE id <= 500", writes=True)
    session.run_script("DELETE FROM t WHERE id > 1500", writes=True)
    session.commit()
    session.checkpoint()
    snapshot = copy.snapshot_path()
    session.snapshot(snapshot)
    session.close()
    return snapshot


OLD = [(i, f"row {i - 1}") for i in range(1, 2001)]
NEW = [(i, f"new {i}" if i <= 500 else f"row {i - 1}") for i in range(1, 1501)]


@pytest.mark.parametrize("model", ["dead", "lost", "lostdead"])
@pytest.mark.parametrize("backend_class", sorted(CLASSES))
def test_sad_a_write_back_that_breaks_at_any_step_never_loses_or_corrupts(
        tmp_path, monkeypatch, model, backend_class, intents):
    outcomes = {}
    for at in range(1, 80):
        run = tmp_path / f"run{at}"
        run.mkdir()
        server = setup_server(run, CLASSES[backend_class], monkeypatch,
                              checkpointed=backend_class.endswith("checkpointed"))
        copy = SR.WorkingCopy.fetch(server, REMOTE)
        try:
            snapshot = edited_snapshot(copy)
            server.arm(at, model)
            try:
                copy.upload(snapshot, remove_sidecars=True)
                error = None
            except (OSError, SR.TransferStopped) as exc:
                error = exc
            server.disarm()
            # the next look (what the window does before the next upload or fetch)
            try:
                SR.settle_pending(server, REMOTE)
            except OSError:
                pass
            if backend_class == "tftp-checkpointed" and error is not None and \
                    "damaged" in str(error):
                # written over in place and broken off - said; a new upload puts it right
                copy.upload(edited_snapshot(copy))
                assert check(server, run, OLD, NEW) == "new"
                outcomes[at] = ("damaged, then new", "damaged", server.failed)
                continue
            state = check(server, run, OLD, NEW)
            outcomes[at] = (state, type(error).__name__ if error else "ok", server.failed)
            if backend_class == "s3":
                assert state == "old"
                if isinstance(error, SR.UploadRefused):
                    break       # a log with content: refused before the first write
                continue

            if error is None:
                assert state == "new"
            if not server.failed:
                assert error is None and state == "new"
                break
            names = [i.name for i in server.list_dir("/data")]
            assert not [n for n in names if n.endswith(".old") and state == "new"], names
            assert not SR.UploadIntent.load(server, REMOTE), "a record was left"
        finally:
            copy.cleanup()
    else:
        raise AssertionError("never went through")
    print(f"\n{backend_class}/{model}: {len(outcomes)} steps:",
          {k: v[:2] for k, v in outcomes.items()})


def test_sad_a_lost_reply_on_the_final_rename_is_the_upload_done_not_a_stale_log_back(
        tmp_path, monkeypatch):
    server = setup_server(tmp_path, CLASSES["sftp"], monkeypatch)
    copy = SR.WorkingCopy.fetch(server, REMOTE)
    try:
        snapshot = edited_snapshot(copy)
        real = server.rename

        def rename(src, dst):
            real(src, dst)
            if dst == REMOTE:
                raise TimeoutError("the reply was lost")
        server.rename = rename
        copy.upload(snapshot, remove_sidecars=True)     # decided by a look: it is there
        server.rename = real
        assert check(server, tmp_path, OLD, NEW) == "new"
        assert sorted(i.name for i in server.list_dir("/data")) == ["app.db"]
    finally:
        copy.cleanup()


def test_sad_a_write_back_broken_for_good_is_finished_by_the_next_look(tmp_path, monkeypatch,
                                                                       intents):
    server = setup_server(tmp_path, CLASSES["sftp"], monkeypatch)
    copy = SR.WorkingCopy.fetch(server, REMOTE)
    try:
        snapshot = edited_snapshot(copy)
        real = server.rename
        moved = []

        def rename(src, dst):          # the logs moved aside, then the connection dies
            if moved and dst == REMOTE:
                raise ConnectionResetError("gone")
            real(src, dst)
            moved.append(dst)
        server.rename = rename
        server.stat_dead = True
        real_stat = server.stat

        def stat(path):
            if moved and len(moved) >= 2 and path == REMOTE and not getattr(server, "back", 0):
                raise ConnectionResetError("gone")
            return real_stat(path)
        server.stat = stat
        with pytest.raises(SR.UploadUnresolved) as said:
            copy.upload(snapshot, remove_sidecars=True)
        assert ".old" in str(said.value)                  # the parked log is named
        assert list(intents.glob("*.json"))               # and written down
        server.rename, server.stat = real, real_stat
        assert SR.settle_pending(server, REMOTE) == "uploaded"   # the next look finishes it
        assert check(server, tmp_path, OLD, NEW) == "new"
        assert not list(intents.glob("*.json"))
    finally:
        copy.cleanup()


def test_sad_a_write_back_killed_at_random_moments_never_loses_the_database(tmp_path):
    """A real child process uploads to a folder "server" (50 ms a call) and
    is killed at a random moment; the next look settles what it left. The
    reviewer's harness lost the database in 13 of 30 runs."""
    rng = random.Random(1234)
    states = {"old": 0, "new": 0}
    for run in range(30):
        folder = tmp_path / f"server{run}"
        folder.mkdir()
        server_database(folder)
        intents = tmp_path / f"intents{run}"
        home = tmp_path / f"home{run}"
        home.mkdir()
        env = {**os.environ, "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
               "XDG_CACHE_HOME": str(home / ".cache"), "PYTHONPATH": str(ROOT)}
        child = subprocess.Popen([sys.executable, "-m", "tests.sqlite_folder_server",
                                  str(folder), str(intents), "0.05"], cwd=str(ROOT),
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        line = child.stdout.readline()
        assert b"UPLOADING" in line
        time.sleep(rng.uniform(0.0, 1.2))
        child.send_signal(signal.SIGKILL)
        child.wait(10)
        backend = FolderServer()
        remote = str(folder / "app.db")
        original = SR.intent_dir
        SR.intent_dir = lambda: intents
        try:
            SR.settle_pending(backend, remote)
        finally:
            SR.intent_dir = original
        result, rows = what_the_server_holds(folder, tmp_path / "scratch")
        assert result == "ok", (run, result, sorted(p.name for p in folder.iterdir()))
        if rows == NEW:
            states["new"] += 1
            assert not (folder / "app.db-wal").exists() or not \
                (folder / "app.db-wal").stat().st_size
        else:
            assert rows == OLD, (run, len(rows))
            states["old"] += 1
        leftovers = [p.name for p in folder.iterdir() if p.name.endswith(".old")]
        assert not (rows == NEW and leftovers), leftovers
    print(f"\nkilled 30 times: {states}")
    assert states["old"] and states["new"]          # the kills fell before and after


def test_sad_a_backend_without_rename_never_reports_a_stale_log_away(tmp_path, monkeypatch):
    """S3 / Azure / rsync / TFTP cannot move the server's log aside: a log
    with content refuses the upload up front - never "Uploaded" with the old
    log left to replay over the new file."""
    server = setup_server(tmp_path, CLASSES["s3"], monkeypatch)
    copy = SR.WorkingCopy.fetch(server, REMOTE)
    try:
        with pytest.raises(SR.UploadRefused, match="write-ahead log"):
            copy.upload(edited_snapshot(copy), remove_sidecars=True)
        assert check(server, tmp_path, OLD, NEW) == "old"
    finally:
        copy.cleanup()


# -- N3: a long string literal ---------------------------------------------------------------


def test_sad_a_long_literal_is_tokenized_in_linear_time():
    for quote in ("'", '"', "`"):
        literal = quote + "x" * 20_000_000 + quote
        began = time.monotonic()
        kinds = [kind for kind, _text, _pos in SB.tokens("SELECT " + literal)]
        assert time.monotonic() - began < 1.0
        assert kinds[-1] in ("string", "ident")
    comment = "/*" + "x*" * 5_000_000 + "*/ SELECT 1"
    began = time.monotonic()
    assert [k for k, _t, _p in SB.tokens(comment)][0] == "comment"
    assert time.monotonic() - began < 1.0


# -- N4: our journal beside someone else's file ----------------------------------------------


def test_sad_a_file_replaced_during_a_large_pending_change_is_not_corrupted(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(a);")
    conn = sqlite3.connect(path)
    conn.executemany("INSERT INTO t VALUES (?)", (("x" * 100,) for _ in range(60_000)))
    conn.commit()
    conn.close()
    theirs = make(tmp_path / "theirs.db", "CREATE TABLE t(a);")
    conn = sqlite3.connect(theirs)
    conn.executemany("INSERT INTO t VALUES (?)", (("theirs %d" % i,) for i in range(60_000)))
    conn.commit()
    conn.close()
    session = SB.open_session(path, read_only=False)
    try:
        session.run_script("UPDATE t SET a = upper(a)", writes=True)
        assert os.path.getsize(path + "-journal") > 1_000_000      # spilled: page images
        os.replace(theirs, path)
        with pytest.raises(SB.FileReplaced):
            session.commit()
        # review 4: nothing is done by itself - Save a Copy, then Revert, as the user picks
        rescued = tmp_path / "rescued.db"
        ST.rescue_copy(session, request(), str(rescued))
        assert on_disk(rescued, "SELECT count(*) FROM t WHERE a LIKE 'X%'") == [(60_000,)]
        session.rollback()
        assert not os.path.exists(path + "-journal")
    finally:
        session.close()
    other = sqlite3.connect(path)
    assert other.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert other.execute("SELECT count(*) FROM t WHERE a LIKE 'theirs%'").fetchone() == (60_000,)
    other.close()


def test_sad_a_replacement_is_refused_at_commit_also_after_more_changes(tmp_path):
    # (review 4: looked at once, at Commit - not before every change)
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a);"
                                   "INSERT INTO t VALUES (1, 'x'), (2, 'y');")
    theirs = make(tmp_path / "theirs.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a);")
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        session.update_cell(info, (1,), "a", "first")
        os.replace(theirs, path)
        session.update_cell(info, (2,), "a", "second")
        with pytest.raises(SB.FileReplaced):
            session.commit()
        session.rollback()
        assert not os.path.exists(path + "-journal")
    finally:
        session.close()
    assert on_disk(path, "SELECT count(*) FROM t") == [(0,)]


# -- N5: a change in WAL mode ----------------------------------------------------------------


class MinuteClock(RamFsSession):
    def stat(self, path):
        import dataclasses

        item = super().stat(path)
        return dataclasses.replace(item, modified=item.modified.replace(second=0, microsecond=0))


def test_sad_a_change_of_a_wal_database_with_the_same_size_and_header_is_seen(tmp_path):
    source = tmp_path / "s.db"
    conn = sqlite3.connect(source, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
    conn.execute("INSERT INTO t(v) VALUES ('one'), ('two')")
    conn.close()
    server = MinuteClock()
    server.mkdir("/data")
    with server.open_write(REMOTE) as fh:
        fh.write(source.read_bytes())
    copy = SR.WorkingCopy.fetch(server, REMOTE)
    try:
        before = source.read_bytes()
        conn = sqlite3.connect(source, isolation_level=None)
        conn.execute("UPDATE t SET v = 'TWO' WHERE id = 2")
        conn.close()
        after = source.read_bytes()
        assert len(after) == len(before) and after[:100] == before[:100]
        with server.open_write(REMOTE) as fh:
            fh.write(after)
        assert copy.remote_state().changed
    finally:
        copy.cleanup()


# -- N6: a wide row -------------------------------------------------------------------------


@pytest.mark.parametrize("width", [400, 1000, 1990])
def test_sad_a_row_of_a_wide_table_is_edited_and_deleted(tmp_path, width):
    cols = ", ".join(f"c{i}" for i in range(width))
    path = make(tmp_path / "w.db", f"CREATE TABLE w({cols});")
    conn = sqlite3.connect(path)
    conn.execute(f"INSERT INTO w VALUES ({', '.join('?' * width)})", list(range(width)))
    conn.execute(f"INSERT INTO w VALUES ({', '.join('?' * width)})", list(range(width)))
    conn.commit()
    conn.close()
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("w")
        page = session.fetch_page(SB.PageRequest(table="w", info=info,
                                                 columns=[f"c{i}" for i in range(256)]))
        original = (page.columns + page.extra_columns, page.rows[0] + page.extras[0])
        session.update_cell(info, page.keys[0], "c1", "edited", original=original)
        original = (page.columns + page.extra_columns, page.rows[1] + page.extras[1])
        session.delete_rows(info, [page.keys[1]], originals=[original])
        assert session.pending == 2
    finally:
        session.close()


def test_happy_and_tree_is_balanced():
    tree = SB.and_tree([f"c{i}" for i in range(1000)])
    depth = max_depth = 0
    for ch in tree:
        depth += ch == "("
        depth -= ch == ")"
        max_depth = max(max_depth, depth)
    assert max_depth <= 11 and tree.count("AND") == 999


# -- N7: several cells of one row ------------------------------------------------------------


def test_sad_several_cells_of_a_row_are_set_in_one_compare_and_set(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a, b, c);"
                                   "INSERT INTO t VALUES (1, 'a', 'b', 'c');")
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        page = session.fetch_page(SB.PageRequest(table="t", info=info,
                                                 columns=["id", "a", "b", "c"]))
        original = (page.columns, page.rows[0])
        session.update_cells(info, (1,), {"a": None, "b": None, "c": None}, original=original)
        session.commit()
    finally:
        session.close()
    assert on_disk(path, "SELECT a, b, c FROM t") == [(None, None, None)]


# -- N8: the backup beside a database another program writes ----------------------------------


def test_sad_the_backup_finishes_while_another_program_keeps_writing(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB);"
                                   "CREATE TABLE beat(n);")
    conn = sqlite3.connect(path)
    conn.executemany("INSERT INTO t(v) VALUES (zeroblob(20000))", ((),) * 3000)   # 60 MB
    conn.commit()
    conn.close()
    stop = threading.Event()
    commits = [0]

    def writer() -> None:
        other = sqlite3.connect(path, timeout=0.05, isolation_level=None)
        while not stop.is_set():
            try:
                other.execute("INSERT INTO beat VALUES (1)")
                commits[0] += 1
            except sqlite3.OperationalError:
                pass
            time.sleep(0.01)
        other.close()

    thread = threading.Thread(target=writer)
    thread.start()
    session = SB.open_session(path, read_only=False)
    try:
        session.backup_before_write = SR.backup_beside
        steps = []
        session.guard.report = lambda done, total, text: steps.append(done)
        session.guard.deadline = time.monotonic() + 60
        time.sleep(0.2)
        began = time.monotonic()
        session.update_cell(session.describe("t"), (1,), "v", b"x")
        took = time.monotonic() - began
        assert took < 30 and steps == sorted(steps)          # never started over
        backups = list(tmp_path.glob("a.db.*.bak"))
        assert len(backups) == 1 and on_disk(backups[0], "PRAGMA integrity_check") == [("ok",)]
    finally:
        stop.set()
        thread.join()
        session.close()


# -- N12: reading a script ahead runs nothing -------------------------------------------------


def test_sad_reading_a_pragma_ahead_does_not_set_it(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE p(id INTEGER PRIMARY KEY);"
                                   "CREATE TABLE c(p REFERENCES p(id));")
    session = SB.open_session(path, read_only=False)
    try:
        assert session._one("PRAGMA foreign_keys")[0] == 1
        for script in ("PRAGMA foreign_keys=OFF", "PRAGMA foreign_keys=OFF; DELETE FROM p",
                       "PRAGMA recursive_triggers = 1", "PRAGMA defer_foreign_keys(1)"):
            plan = session.classify(script)
            assert not plan.refused
            assert session._one("PRAGMA foreign_keys")[0] == 1, script
            assert session._one("PRAGMA recursive_triggers")[0] == 0, script
        assert session.classify("PRAGMA user_version = 3").writes
        assert "refused" in session.classify("PRAGMA writable_schema = 1").refused
        assert "atomic" in session.classify("PRAGMA main.journal_mode = 'off'").refused
        assert not session.classify("PRAGMA table_info(p)").refused
    finally:
        session.close()


# -- N13: the compare-and-set is byte for byte -----------------------------------------------


def test_sad_a_change_in_a_nocase_or_rtrim_column_is_seen(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, n TEXT COLLATE "
                                   "NOCASE, r TEXT COLLATE RTRIM, mine);"
                                   "INSERT INTO t VALUES (1, 'abc', 'a', '');")
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        page = session.fetch_page(SB.PageRequest(table="t", info=info,
                                                 columns=["id", "n", "r", "mine"]))
        for change in ("UPDATE t SET n = 'ABC'", "UPDATE t SET r = 'a   '"):
            other = sqlite3.connect(path)
            other.execute(change)
            other.commit()
            other.close()
            with pytest.raises(SB.RowChanged):
                session.update_cell(info, (1,), "mine", "x",
                                    original=(page.columns, page.rows[0]))
            other = sqlite3.connect(path)
            other.execute("UPDATE t SET n = 'abc', r = 'a'")
            other.commit()
            other.close()
    finally:
        session.close()


# -- N14: what a copy keeps ------------------------------------------------------------------


@pytest.fixture
def particular(tmp_path):
    path = tmp_path / "p.db"
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("PRAGMA page_size = 8192")
    conn.execute("PRAGMA encoding = 'UTF-16le'")
    conn.execute("PRAGMA auto_vacuum = 2")
    conn.execute("CREATE TABLE t(a TEXT)")
    conn.execute("CREATE INDEX t_a ON t(a)")
    for rowid, text in ((10, "ten"), (20, "twenty"), (1000, "x" + "\x00" * 600 + "y")):
        conn.execute("INSERT INTO t(rowid, a) VALUES (?, ?)", (rowid, text))
    conn.execute("ANALYZE")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.close()
    return str(path)


def properties(conn) -> tuple:
    return tuple(conn.execute(f"PRAGMA {p}").fetchone()[0]
                 for p in ("page_size", "encoding", "auto_vacuum", "journal_mode"))


def test_sad_the_rescue_copy_keeps_the_files_properties_rowids_and_statistics(particular,
                                                                             tmp_path):
    session = SB.open_session(particular, read_only=True)
    try:
        rescued = tmp_path / "rescued.db"
        ST.rescue_copy(session, request(), str(rescued))
    finally:
        session.close()
    conn = sqlite3.connect(rescued)
    try:
        assert properties(conn) == (8192, "UTF-16le", 2, "wal")
        assert conn.execute("SELECT rowid, a FROM t ORDER BY rowid").fetchall() == [
            (10, "ten"), (20, "twenty"), (1000, "x" + "\x00" * 600 + "y")]
        assert conn.execute("SELECT count(*) FROM sqlite_stat1").fetchone()[0] >= 1
    finally:
        conn.close()


def test_sad_the_dump_keeps_them_too_and_loads(particular, tmp_path):
    session = SB.open_session(particular, read_only=True)
    try:
        out = tmp_path / "dump.sql"
        ST.export_dump(session, request(), str(out))
    finally:
        session.close()
    target = tmp_path / "loaded.db"
    conn = sqlite3.connect(target, isolation_level=None)
    conn.executescript(out.read_text(encoding="utf-8"))
    try:
        assert properties(conn) == (8192, "UTF-16le", 2, "wal")
        assert conn.execute("SELECT rowid, a FROM t ORDER BY rowid").fetchall() == [
            (10, "ten"), (20, "twenty"), (1000, "x" + "\x00" * 600 + "y")]
        assert conn.execute("SELECT count(*) FROM sqlite_stat1").fetchone()[0] >= 1
    finally:
        conn.close()


# -- N15: which way a backend puts a file back ------------------------------------------------


def test_happy_the_route_follows_what_the_backend_can(monkeypatch):
    from core import atomic_io as AIO

    for (native, no_rename), route in (((False, False), "rename"), ((True, False), "rename"),
                                       ((True, True), "atomic"), ((False, True), "in_place")):
        monkeypatch.setattr(AIO, "_is_native_atomic", lambda b, n=native: n)
        monkeypatch.setattr(AIO, "_cannot_rename", lambda b, r=no_rename: r)
        assert SR.upload_route(object()) == route


# -- N19: a view that computes a value anew -----------------------------------------------------


def test_sad_a_view_with_a_volatile_column_says_why_it_cannot_be_edited(tmp_path):
    path = make(tmp_path / "v.db", """
        CREATE TABLE p(id INTEGER PRIMARY KEY, name TEXT);
        INSERT INTO p VALUES (1, 'a');
        CREATE VIEW v AS SELECT id, name, random() AS r FROM p;
        CREATE TRIGGER v_upd INSTEAD OF UPDATE ON v BEGIN
            UPDATE p SET name = new.name WHERE id = old.id; END;
    """)
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("v")
        page = session.fetch_page(SB.PageRequest(table="v", info=info,
                                                 columns=["id", "name", "r"]))
        with pytest.raises(SB.RowChanged, match="anew"):
            session.update_cell(info, None, "name", "b",
                                original=(page.columns, page.rows[0]))
    finally:
        session.close()


# -- N23: a temporary table on a read-only database ------------------------------------------


def test_sad_a_read_only_database_takes_a_temporary_table(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(a); INSERT INTO t VALUES (1);")
    session = SB.open_session(path, read_only=True)
    try:
        results = session.run_script("CREATE TEMP TABLE scratch AS SELECT a FROM t; "
                                     "SELECT count(*) FROM scratch")
        assert [r.error for r in results] == ["", ""]
        results = session.run_script("INSERT INTO t VALUES (2)", writes=False)
        assert "read-only" in results[0].error
    finally:
        session.close()
    assert on_disk(path, "SELECT count(*) FROM t") == [(1,)]
