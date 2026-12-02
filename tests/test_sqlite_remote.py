"""core.sqlite_remote: a remote database's private working copy, its way
back, and the backup beside a local one.

The "server" is a RAM workspace (core.ram_fs.RamFsSession): a backend that
is not the local file system, like SFTP or S3 to the browser.
"""

from __future__ import annotations

import os
import sqlite3
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_remote as SR  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402

REMOTE = "/data/app.db"


def database(tmp_path, name="src.db", script="", wal=False) -> Path:
    path = tmp_path / name
    conn = sqlite3.connect(path)
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); "
                       "INSERT INTO t(v) VALUES ('one'), ('two');" + script)
    conn.commit()
    conn.close()
    return path


def put(backend, path: str, data: bytes) -> None:
    with backend.open_write(path) as fh:
        fh.write(data)


@pytest.fixture
def server(tmp_path):
    backend = RamFsSession()
    backend.mkdir("/data")
    put(backend, REMOTE, database(tmp_path).read_bytes())
    return backend


@pytest.fixture
def copy(server):
    c = SR.WorkingCopy.fetch(server, REMOTE)
    yield c
    c.cleanup()


def rows(path) -> list:
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT v FROM t ORDER BY id").fetchall()
    finally:
        conn.close()


def remote_rows(backend, tmp_path) -> list:
    out = tmp_path / "check.db"
    with backend.open_read(REMOTE) as fh:
        out.write_bytes(fh.read())
    return rows(out)


# -- where a file lives ---------------------------------------------------------


def test_happy_local_and_remote_backends_are_told_apart(server, tmp_path):
    assert SR.is_local(LocalFS()) and not SR.is_local(server)
    assert not SR.is_production(server)

    class Profile:
        production = True

    server._axross_profile = Profile()
    assert SR.is_production(server)


def test_happy_a_file_is_writable_only_with_its_folder(tmp_path, monkeypatch):
    path = database(tmp_path)
    assert SR.local_writable(str(path))
    real = os.access
    monkeypatch.setattr(os, "access", lambda p, mode: False if p == str(path) else real(p, mode))
    assert not SR.local_writable(str(path))            # the file itself
    monkeypatch.setattr(os, "access",
                        lambda p, mode: False if p == str(tmp_path) else real(p, mode))
    assert not SR.local_writable(str(path))            # no journal could be made beside it


def test_edge_immutable_only_for_a_wal_database_in_a_folder_that_takes_no_shm(tmp_path,
                                                                             monkeypatch):
    plain = database(tmp_path, "plain.db")
    wal = database(tmp_path, "wal.db", wal=True)
    assert not SR.immutable_needed(str(plain)) and not SR.immutable_needed(str(wal))
    real = os.access
    monkeypatch.setattr(os, "access",
                        lambda p, mode: False if p == str(tmp_path) else real(p, mode))
    assert SR.immutable_needed(str(wal)) and not SR.immutable_needed(str(plain))
    session = SB.open_session(str(wal), read_only=True, immutable=True)
    assert session.count_rows("t") == 2 and session.database_info()["immutable"]
    session.close()
    assert not os.path.exists(str(wal) + "-shm")       # immutable makes no file
    (tmp_path / "wal.db-wal").write_bytes(b"x" * 64)   # a log with content: never immutable
    assert not SR.immutable_needed(str(wal))
    os.remove(tmp_path / "wal.db-wal")
    (tmp_path / "wal.db-shm").write_bytes(b"")         # an index is there: SQLite can use it
    assert not SR.immutable_needed(str(wal))
    assert not SR.immutable_needed(str(tmp_path / "missing.db"))


# -- the working copy ----------------------------------------------------------


def test_happy_the_copy_is_private_and_holds_the_database(copy, server):
    assert rows(copy.path) == [("one",), ("two",)]
    assert stat.S_IMODE(os.stat(copy.folder).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(copy.path).st_mode) == 0o600
    assert os.path.basename(copy.folder).startswith(".axross-spool-sqlite-")
    assert not copy.busy and copy.sidecars == {}
    assert copy.fetched.files[""][0] == server.stat(REMOTE).size
    assert copy.remote_state().clean


def test_happy_headway_is_reported_and_cleanup_leaves_nothing(server):
    seen = []
    copy = SR.WorkingCopy.fetch(server, REMOTE, progress=lambda done, total: seen.append(
        (done, total)))
    folder = copy.folder
    assert seen and seen[-1][0] == seen[-1][1] == server.stat(REMOTE).size
    copy.keep_alive()
    copy.cleanup()
    copy.cleanup()
    assert not os.path.exists(folder)


def test_sad_a_stopped_or_failed_download_leaves_no_copy(server, monkeypatch):
    made = []
    real = SR.WorkingCopy.new_folder
    monkeypatch.setattr(SR.WorkingCopy, "new_folder",
                        staticmethod(lambda: made.append(real()) or made[-1]))
    with pytest.raises(SR.TransferStopped):
        SR.WorkingCopy.fetch(server, REMOTE, cancelled=lambda: True)
    with pytest.raises(FileNotFoundError):
        SR.WorkingCopy.fetch(server, "/data/none.db")
    server.open_read = lambda path: (_ for _ in ()).throw(OSError("link down"))
    with pytest.raises(OSError):
        SR.WorkingCopy.fetch(server, REMOTE)
    assert made and not any(os.path.exists(folder) for folder in made)


def test_happy_a_write_ahead_log_comes_along_and_its_transactions_are_in_the_copy(tmp_path):
    source = tmp_path / "live.db"
    writer = sqlite3.connect(source)
    writer.execute("PRAGMA journal_mode=WAL")
    writer.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);")
    writer.execute("PRAGMA wal_autocheckpoint=0")
    writer.execute("INSERT INTO t(v) VALUES ('only in the log')")
    writer.commit()
    backend = RamFsSession()
    backend.mkdir("/data")
    put(backend, REMOTE, source.read_bytes())
    put(backend, REMOTE + "-wal", (tmp_path / "live.db-wal").read_bytes())
    put(backend, REMOTE + "-shm", (tmp_path / "live.db-shm").read_bytes())
    writer.close()
    without = SR.WorkingCopy.fetch(backend, REMOTE)
    try:
        assert "-wal" in without.sidecars
        assert rows(without.path) == [("only in the log",)]
        assert without.local_clean() == ""            # checkpointed into the copy
        state = without.remote_state()
        assert state.wal and not state.clean and state.stale_sidecars == ["-wal", "-shm"]
    finally:
        without.cleanup()


def test_happy_an_interrupted_transaction_is_rolled_back_in_the_copy(tmp_path):
    source = database(tmp_path, "crash.db")
    writer = sqlite3.connect(source, isolation_level=None)
    writer.execute("PRAGMA cache_size=1")
    writer.execute("BEGIN")
    writer.execute("UPDATE t SET v = 'half written'")
    writer.execute("CREATE TABLE filler AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT "
                   "x + 1 FROM c WHERE x < 4000) SELECT x, hex(randomblob(200)) h FROM c")
    journal = Path(str(source) + "-journal")
    assert journal.stat().st_size > 0        # spilled: the file itself holds the new pages
    backend = RamFsSession()
    backend.mkdir("/data")
    put(backend, REMOTE, source.read_bytes())
    put(backend, REMOTE + "-journal", journal.read_bytes())
    writer.execute("ROLLBACK")
    writer.close()
    copy = SR.WorkingCopy.fetch(backend, REMOTE)
    try:
        assert rows(copy.path) == [("one",), ("two",)]
        check = sqlite3.connect(copy.path)
        assert check.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        check.close()
        assert copy.remote_state().journal
    finally:
        copy.cleanup()


def downloading() -> bool:
    """Whether the open_read asked for now is the download itself, not the
    look at a header (core.sqlite_remote.fingerprint)."""
    import inspect

    return any(frame.function == "_download" for frame in inspect.stack()[1:6])


def test_edge_a_database_written_during_the_download_is_fetched_again(tmp_path):
    first, second = database(tmp_path, "a.db"), database(tmp_path, "b.db",
                                                         "INSERT INTO t(v) VALUES ('later');")
    backend = RamFsSession()
    backend.mkdir("/data")
    put(backend, REMOTE, first.read_bytes())
    real, reads = backend.open_read, []

    def open_read(path):
        handle = real(path)
        if downloading():
            reads.append(path)
            if len(reads) == 1:
                put(backend, REMOTE, second.read_bytes())   # the writer was faster
        return handle

    backend.open_read = open_read
    copy = SR.WorkingCopy.fetch(backend, REMOTE)
    try:
        assert len(reads) == 2 and not copy.busy
        assert rows(copy.path) == [("one",), ("two",), ("later",)]
    finally:
        copy.cleanup()


def test_edge_a_database_that_never_holds_still_is_said_to_be_busy(tmp_path):
    backend = RamFsSession()
    backend.mkdir("/data")
    data = database(tmp_path).read_bytes()
    put(backend, REMOTE, data)
    real, count = backend.open_read, [0]

    def open_read(path):
        handle = real(path)
        if downloading():
            count[0] += 1
            put(backend, REMOTE, data + b"\x00" * count[0])
        return handle

    backend.open_read = open_read
    copy = SR.WorkingCopy.fetch(backend, REMOTE)
    try:
        assert copy.busy and count[0] == SR.FETCH_TRIES
    finally:
        copy.cleanup()


# -- writing back ---------------------------------------------------------------


def edited_snapshot(copy) -> str:
    session = SB.open_session(copy.path, read_only=False)
    session.update_cell(session.describe("t"), (1,), "v", "edited")
    dest = copy.snapshot_path()
    with pytest.raises(SB.BrowserError):
        session.snapshot(dest)                 # never half a transaction
    session.commit()
    session.checkpoint()
    assert copy.local_clean() == ""
    session.snapshot(dest)
    session.close()
    return dest


def test_happy_the_committed_copy_replaces_the_remote_file(copy, server, tmp_path):
    dest = edited_snapshot(copy)
    seen = []
    new = copy.upload(dest, progress=lambda done, total: seen.append((done, total)))
    assert remote_rows(server, tmp_path) == [("edited",), ("two",)]
    assert not os.path.exists(dest) and seen[-1][0] == seen[-1][1]
    assert new is copy.fetched and copy.remote_state().clean
    assert [i.name for i in server.list_dir("/data")] == ["app.db"]   # no temp file left


def test_sad_a_remote_change_since_the_fetch_is_seen(copy, server, tmp_path):
    put(server, REMOTE, database(tmp_path, "other.db",
                                 "INSERT INTO t(v) VALUES ('theirs');").read_bytes())
    state = copy.remote_state()
    assert state.changed and not state.clean and not state.missing
    server.remove(REMOTE)
    assert copy.remote_state().missing


def test_sad_a_journal_on_the_server_is_seen_and_a_log_is_removed_first(copy, server, tmp_path):
    put(server, REMOTE + "-journal", b"j" * 512)
    assert copy.remote_state().journal
    server.remove(REMOTE + "-journal")
    put(server, REMOTE + "-wal", b"w" * 512)
    put(server, REMOTE + "-shm", b"s" * 32768)
    state = copy.remote_state()
    assert state.wal and state.stale_sidecars == ["-wal", "-shm"]
    order = []
    real_remove = server.remove
    server.remove = lambda path, recursive=False: (order.append(("remove", path)),
                                                   real_remove(path, recursive))[1]
    real_rename = server.rename
    server.rename = lambda src, dst: (order.append(("rename", src)), real_rename(src, dst))[1]
    copy.upload(edited_snapshot(copy), remove_sidecars=True)
    # the logs are renamed aside just before the new file takes the database's place by a
    # rename, and removed only after it - nothing is removed while the old file is there
    assert [o for o in order if o[0] == "rename"][:2] == [("rename", REMOTE + "-wal"),
                                                          ("rename", REMOTE + "-shm")]
    last_rename = max(i for i, o in enumerate(order) if o[0] == "rename")
    assert ".tmp" in order[last_rename][1]          # the new file into the database's place
    assert all(o[0] == "rename" for o in order[:last_rename])
    removed = [o[1] for o in order[last_rename + 1:]]
    assert sum(p.endswith(".old") for p in removed) == 2 and len(removed) == len(order) - \
        last_rename - 1
    assert not server.exists(REMOTE + "-wal") and not server.exists(REMOTE + "-shm")
    assert [i.name for i in server.list_dir("/data")] == ["app.db"]
    assert remote_rows(server, tmp_path) == [("edited",), ("two",)]


def test_sad_a_stopped_or_failed_upload_leaves_the_remote_file_as_it_was(copy, server, tmp_path):
    before = server.open_read(REMOTE).read()
    with pytest.raises(SR.TransferStopped):
        copy.upload(edited_snapshot(copy), cancelled=lambda: True)
    assert server.open_read(REMOTE).read() == before
    assert [i.name for i in server.list_dir("/data")] == ["app.db"]
    junk = copy.snapshot_path()
    Path(junk).write_bytes(b"not a database at all")
    with pytest.raises(OSError):
        copy.upload(junk)
    assert server.open_read(REMOTE).read() == before and not os.path.exists(junk)


def test_edge_a_working_copy_with_a_journal_is_not_clean(copy):
    Path(copy.path + "-journal").write_bytes(b"x" * 100)
    assert "-journal" in copy.local_clean()
    os.remove(copy.path + "-journal")
    Path(copy.path + "-wal").write_bytes(b"")
    assert copy.local_clean() == ""


# -- the backup before the first change --------------------------------------


def test_happy_the_first_change_of_a_local_database_leaves_a_backup_beside_it(tmp_path):
    path = database(tmp_path, "local.db")
    path.chmod(0o640)
    session = SB.open_session(str(path), read_only=False)
    session.backup_before_write = SR.backup_beside
    t = session.describe("t")
    session.update_cell(t, (1,), "v", "changed")
    session.update_cell(t, (2,), "v", "changed too")
    session.commit()
    session.close()
    backups = sorted(tmp_path.glob("local.db.*.bak"))
    assert len(backups) == 1 and str(backups[0]) == session.backup_path
    assert rows(backups[0]) == [("one",), ("two",)]
    assert rows(path) == [("changed",), ("changed too",)]
    assert stat.S_IMODE(backups[0].stat().st_mode) == 0o640


def test_edge_a_second_backup_in_the_same_second_gets_its_own_name(tmp_path, monkeypatch):
    path = database(tmp_path, "local.db")
    monkeypatch.setattr(SR, "backup_name", lambda p, now=None: f"{p}.20260101-000000.bak")
    names = []
    for _ in range(3):
        session = SB.open_session(str(path), read_only=False)
        names.append(SR.backup_beside(session))
        session.close()
    assert len(set(names)) == 3 and all(os.path.exists(n) for n in names)


def test_sad_a_backup_that_cannot_be_written_stops_the_change(tmp_path):
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        blocked = "/proc/axross-no-such-folder"
    else:
        blocked = None
    path = database(tmp_path, "local.db")
    session = SB.open_session(str(path), read_only=False)

    def nowhere(s):
        s.path, real = (blocked or "/nonexistent-folder") + "/local.db", s.path
        try:
            return SR.backup_beside(s)
        finally:
            s.path = real

    session.backup_before_write = nowhere
    with pytest.raises(SB.BackupFailed):
        session.update_cell(session.describe("t"), (1,), "v", "x")
    session.close()
    assert rows(path) == [("one",), ("two",)]
    assert SR.backup_name("/a/b.db", 0).startswith("/a/b.db.") and SR.backup_name(
        "/a/b.db", 0).endswith(".bak")
