"""The SQLite browser's fourth independent review: the engine's findings for
axross 0.15.186 (local databases read and written, remote ones read-only).

The replacement of a file while it is open (H1, H2, M1-M3) is answered as
SQLite answers it: changing a database behind an open connection's back is
not supported (sqlite.org/howtocorrupt.html, 1.1, 2.4, 3) and cannot be
made safe. There is one cheap look by device and inode, at Commit - no
fingerprint every 3 s, no rescue by itself. The other tests reproduce one
finding each (M2, M4, M5, L1, L2, L5-L7, L9) and failed before its fix. The
window's are in tests/test_sqlite_review4_window.py.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_remote as SR  # noqa: E402
from core import sqlite_transfer as ST  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402
from core.sqlite_worker import Request  # noqa: E402
from tests.test_sqlite_review3 import make, other_reads_and_writes  # noqa: E402


@pytest.fixture(autouse=True)
def intents(tmp_path, monkeypatch):
    monkeypatch.setattr(SR, "intent_dir", lambda: tmp_path / "intents", raising=False)
    return tmp_path / "intents"


def request() -> Request:
    return Request(lambda *_: None)


# -- review 4: Commit refuses a file renamed over, nothing more -------------------------------


@pytest.mark.parametrize("wal", [False, True])
def test_sad_a_commit_after_a_rename_over_is_refused_and_revert_leaves_their_file(tmp_path,
                                                                                    wal):
    script = "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);"
    path = make(tmp_path / "a.db", script, rows=100, wal=wal)
    theirs = make(tmp_path / "theirs.db", script, rows=10)
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        session.update_cell(info, (1,), "a", "mine")
        os.replace(theirs, path)
        with pytest.raises(SB.FileReplaced, match="Save a copy"):
            session.commit()
        assert session.pending == 1 and session.conn.in_transaction
        assert session.rollback() == 1
    finally:
        session.close()
    assert not os.path.exists(path + "-journal")
    assert other_reads_and_writes(path) == "ok"
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT count(*) FROM t").fetchone()[0] == 11
    conn.close()


@pytest.mark.parametrize("wal", [False, True])
def test_happy_metadata_and_another_programs_checkpoint_are_no_replacement(tmp_path, wal):
    # review 4, M1: touch, chmod, an xattr, a hard link, a checkpoint - nothing is said
    script = "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);"
    path = make(tmp_path / "a.db", script, rows=1000, wal=wal)
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        session.update_cell(info, (1,), "a", "mine")
        os.utime(path)
        os.chmod(path, os.stat(path).st_mode)
        os.link(path, str(tmp_path / "hard.db"))
        try:
            os.setxattr(path, "user.axross_test", b"1")
        except OSError:
            pass                    # (a file system without user xattrs)
        reader = sqlite3.connect(path)
        reader.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()
        reader.close()
        assert session.commit() == 1
    finally:
        session.close()
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT a FROM t WHERE id = 1").fetchone() == ("mine",)
    conn.close()


def test_edge_a_checkpoint_a_reader_blocks_is_left_to_sqlite(tmp_path):
    # review 4, H2 (accepted): a reader's snapshot keeps our frames in the -wal; the
    # commit stands, nothing else is done about it
    script = "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);"
    path = make(tmp_path / "a.db", script, rows=1000, wal=True)
    reader = sqlite3.connect(path, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM t").fetchone()
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        session.update_cell(info, (1,), "a", "mine")
        assert session.commit() == 1
    finally:
        reader.execute("COMMIT")
        reader.close()
        session.close()
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT a FROM t WHERE id = 1").fetchone() == ("mine",)
    assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    conn.close()


def test_edge_no_fingerprint_is_kept_or_taken_after_each_request():
    # the heuristics are gone, not only switched off
    for name in ("file_mark", "settle_mark", "drop_after_replacement", "journal_aside"):
        assert not hasattr(SB.Session, name)


# -- M2: Save a Copy of a table of more than 1,000 columns --------------------------------------


@pytest.mark.parametrize("columns", [999, 1200, 1999])
def test_sad_a_copy_of_a_wide_table_keeps_its_rows(tmp_path, columns):
    path = str(tmp_path / "w.db")
    conn = sqlite3.connect(path)
    names = ", ".join(f"c{i}" for i in range(columns))
    conn.execute(f"CREATE TABLE wide({names})")
    conn.execute(f"INSERT INTO wide VALUES ({', '.join('?' * columns)})",
                 [i if i % 3 else f"t{i}" for i in range(columns)])
    conn.execute("INSERT INTO wide(c0, c1) VALUES (?, ?)", (b"\xff\xfe", "x"))
    conn.commit()
    conn.close()
    session = SB.open_session(path, read_only=False)
    try:
        session.update_cell(session.describe("wide"), (1,), "c1", "mine")
        dest = tmp_path / "copy.db"
        result = ST.rescue_copy(session, request(), str(dest))
    finally:
        session.close()
    assert result.get("rows_skipped") == [] and result["skipped"] == []
    conn = sqlite3.connect(dest)
    try:
        assert conn.execute("SELECT count(*) FROM wide").fetchone() == (2,)
        assert conn.execute("SELECT c1, c3 FROM wide WHERE rowid = 1").fetchone() == ("mine", "t3")
        assert conn.execute("SELECT typeof(c0), c0 FROM wide WHERE rowid = 2").fetchone() == (
            "blob", b"\xff\xfe")
    finally:
        conn.close()


# -- M4: a mount of a remote file system, reached as a local path --------------------------------


def test_sad_an_mtp_or_gvfs_or_fuse_mount_is_handled_as_remote(tmp_path, monkeypatch):
    from core import tmpfs_detect

    phone = tmp_path / "axross-mtp-x1y2z3w4" / "DCIM" / "app.db"
    gvfs = tmp_path / "run" / "gvfs" / "mtp:host=Pixel_7" / "Internal" / "app.db"
    smb = tmp_path / "run" / "gvfs" / "smb-share:server=nas,share=data" / "app.db"
    assert "MTP" in SR.mount_reason(str(phone))
    assert "MTP" in SR.mount_reason(str(gvfs))
    assert "smb-share" in SR.mount_reason(str(smb))
    plain = tmp_path / "plain" / "app.db"
    monkeypatch.setattr(tmpfs_detect, "fs_type", lambda path: "ext4")
    assert SR.mount_reason(str(plain)) == ""
    monkeypatch.setattr(tmpfs_detect, "fs_type", lambda path: "fuse.sshfs")
    assert "fuse.sshfs" in SR.mount_reason(str(plain))
    monkeypatch.setattr(tmpfs_detect, "fs_type", lambda path: "fuseblk")    # NTFS on a disk
    assert SR.mount_reason(str(plain)) == ""
    phone.parent.mkdir(parents=True)
    make(phone, "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);")
    mode = SR.local_mode(str(phone))
    assert mode["remote"] and not mode["writable"]


# -- L1, L6: the backup beside the database -------------------------------------------------------


def test_sad_a_backup_broken_off_leaves_no_file_with_a_backup_name(tmp_path, monkeypatch):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);", rows=10)
    session = SB.open_session(path, read_only=False)
    real = SB.copy_database

    def broken(conn, dest, **kwargs):
        open(dest, "wb").close()                  # what a kill left: an empty file
        raise sqlite3.OperationalError("killed")

    monkeypatch.setattr(SB, "copy_database", broken)
    try:
        with pytest.raises(sqlite3.OperationalError):
            SR.backup_beside(session)
        assert not [p for p in os.listdir(tmp_path) if p.endswith(".bak")]
        assert not [p for p in os.listdir(tmp_path) if ".part" in p]
        monkeypatch.setattr(SB, "copy_database", real)
        made = SR.backup_beside(session)
        assert made.endswith(".bak") and os.path.getsize(made) > 0
    finally:
        session.close()


def test_happy_only_the_newest_backups_are_kept_and_stale_parts_swept(tmp_path):
    # (review 5, M1: only axross's own, marked names; the user's .bak stays)
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);", rows=10)
    for stamp in ("20260101-000000", "20260102-000000", "20260103-000000", "20260104-000000"):
        Path(f"{path}.axross-{stamp}.bak").write_bytes(b"old")
    Path(f"{path}.20200101-120000.bak").write_bytes(b"my own notes")
    stale = Path(f"{path}.axross-20260105-000000.bak.part")
    stale.write_bytes(b"")
    os.utime(stale, (time.time() - 3600, time.time() - 3600))
    Path(tmp_path / "other.db.axross-20260101-000000.bak").write_bytes(b"not ours")
    session = SB.open_session(path, read_only=False)
    session.backups_kept = 2
    try:
        newest = SR.backup_beside(session)
    finally:
        session.close()
    left = {p for p in os.listdir(tmp_path) if ".bak" in p}
    assert left == {"a.db.axross-20260104-000000.bak", os.path.basename(newest),
                    "a.db.20200101-120000.bak", "other.db.axross-20260101-000000.bak"}


# -- L2: a large text that is no valid UTF-8, in the SQL dump -------------------------------------


def test_sad_the_dump_keeps_the_bytes_of_a_large_text_that_is_no_utf8(tmp_path):
    path = str(tmp_path / "n.db")
    raw = (b"caf\xe9 \xff" + bytes(range(32, 127))) * 30_000           # 3 MB, not UTF-8
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT)")
    conn.execute("INSERT INTO t(a) VALUES (CAST(? AS TEXT))", (raw,))
    conn.execute("INSERT INTO t(a) VALUES (?)", ("ü valid " * 300_000,))
    conn.commit()
    conn.close()
    session = SB.open_session(path)
    try:
        ST.export_dump(session, request(), str(tmp_path / "d.sql"))
    finally:
        session.close()
    back = sqlite3.connect(":memory:")
    back.executescript((tmp_path / "d.sql").read_text(encoding="utf-8"))
    assert back.execute("SELECT CAST(a AS BLOB) FROM t WHERE id = 1").fetchone()[0] == raw
    assert back.execute("SELECT a FROM t WHERE id = 2").fetchone()[0] == "ü valid " * 300_000
    assert "ü valid" in (tmp_path / "d.sql").read_text(encoding="utf-8")   # still readable
    back.close()


# -- L5: the pending changes when SQLite drops them at Commit ------------------------------------


def test_sad_the_pending_changes_can_be_written_as_a_script_and_run_again(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT, b BLOB);",
                rows=5)
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        session.update_cell(info, (1,), "a", "it's mine ?")
        session.update_cell(info, (2,), "b", b"\x00\x01")
        session.insert_row(info, {"a": "new"})
        session.delete_rows(info, [(3,)])
        session.run_script("UPDATE t SET a = :v WHERE id = 4", {"v": "named"}, writes=True)
        script = SB.replay_script(session.changes)
        session.rollback()
        assert "it''s mine ?" in script and "X'0001'" in script
        session.run_script(script, writes=True)
        session.commit()
    finally:
        session.close()
    conn = sqlite3.connect(path)
    rows = conn.execute("SELECT id, a, b FROM t ORDER BY id").fetchall()
    conn.close()
    assert rows[0][1] == "it's mine ?" and rows[1][2] == b"\x00\x01"
    assert [r[0] for r in rows] == [1, 2, 4, 5, 6] and rows[2][1] == "named"
    assert rows[-1][1] == "new"


def test_edge_a_change_that_cannot_be_replayed_says_so():
    change = SB.Change(1, "update", "t", "t: a file loaded", "UPDATE t SET b = zeroblob(?)",
                       replay=[], replay_complete=False)
    assert "do that part again" in SB.replay_script([change])
    assert SB.bound_sql("SELECT ?, ?2, :x, '?'", {"x": "a'b"}) == "SELECT NULL, NULL, 'a''b', '?'"
    assert SB.bound_sql("SELECT ?, ?1", [7]) == "SELECT 7, 7"


def test_sad_a_full_disk_at_commit_hands_the_changes_over_as_a_script(tmp_path):
    import subprocess

    code = r'''
import os, resource, signal, sys
sys.path.insert(0, sys.argv[2])
from core import sqlite_browser as SB
path = sys.argv[1]
session = SB.open_session(path, read_only=False)
session.run_script("INSERT INTO t(a) SELECT a FROM t", writes=True)
session.update_cell(session.describe("t"), (1,), "a", "MINE")
pending = list(session.changes)
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (os.path.getsize(path) + 20_000, resource.RLIM_INFINITY))
try:
    session.commit()
    print("COMMITTED")
except SB.TransactionLost:
    print(SB.replay_script(pending))
'''
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);",
                rows=20_000)
    done = subprocess.run([sys.executable, "-c", code, path, str(Path(__file__).parent.parent)],
                          capture_output=True, text=True, timeout=120)
    assert "INSERT INTO t(a) SELECT a FROM t;" in done.stdout, done.stdout + done.stderr
    assert "'MINE'" in done.stdout


# -- L7: an export onto the open database --------------------------------------------------------


def test_sad_an_export_or_a_copy_never_goes_onto_the_open_database(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);", rows=5)
    os.link(path, tmp_path / "hard.db")
    for dest in (path, path + "-wal", str(tmp_path / "hard.db"),
                 str(tmp_path / "." / "a.db")):
        with pytest.raises(SB.BrowserError, match="open in this window"):
            ST.refuse_own_file(dest, [path])
    ST.refuse_own_file(str(tmp_path / "other.csv"), [path])


# -- L9: an upload an earlier version left half done -------------------------------------------


def test_sad_a_leftover_upload_is_said_whole_and_once(tmp_path, intents):
    server = RamFsSession()
    server.mkdir("/data")
    with server.open_write("/data/shop.db") as fh:
        fh.write(Path(make(tmp_path / "s.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a);"))
                 .read_bytes())
    intent = SR.UploadIntent(server, "/data/shop.db", {
        "remote": "/data/shop.db", "temp": "/data/.shop.db.axross-1a.tmp", "replaced": None,
        "aside": [["/data/shop.db-wal", "/data/shop.db-wal.axross-parked-1"]]})
    intent.save()
    copy = SR.WorkingCopy.fetch(server, "/data/shop.db")
    try:
        text = SR.unfinished_text(copy.unfinished)
        assert "/data/.shop.db.axross-1a.tmp" in text
        assert "rename it back to /data/shop.db-wal" in text
        assert "shown once" in text
        SR.mark_reported(copy.unfinished)
    finally:
        copy.cleanup()
    again = SR.WorkingCopy.fetch(server, "/data/shop.db")
    try:
        assert again.unfinished is None
        assert SR.UploadIntent.load(server, "/data/shop.db") is not None    # kept on disk
    finally:
        again.cleanup()
