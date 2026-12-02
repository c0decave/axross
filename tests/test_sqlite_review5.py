"""The SQLite browser's fifth independent review: the engine's findings for
axross 0.15.186 (local databases read and written, remote ones - and local
paths on a remote file system's mount - read-only).

Each test reproduces one finding (H1, M1-M5, M12, L1-L3, L8, L9) and failed
before its fix. The window's are in tests/test_sqlite_review5_window.py,
the freezes (M6, M7) in tests/test_sqlite_browser_heartbeat.py.
"""

from __future__ import annotations

import builtins
import io
import os
import sqlite3
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_remote as SR  # noqa: E402
from core import sqlite_transfer as ST  # noqa: E402
from core.sqlite_worker import Request  # noqa: E402
from tests.test_sqlite_review3 import make  # noqa: E402

ROOT = str(Path(__file__).resolve().parent.parent)


@pytest.fixture(autouse=True)
def intents(tmp_path, monkeypatch):
    monkeypatch.setattr(SR, "intent_dir", lambda: tmp_path / "intents", raising=False)


def request() -> Request:
    return Request(lambda *_: None)


def fake_mounts(monkeypatch, mounts) -> None:
    """mountinfo with *mounts* ((point, type) pairs) added - read by the real
    core.tmpfs_detect.fs_type."""
    from core import tmpfs_detect as TD

    real = open("/proc/self/mountinfo", encoding="utf-8").read().rstrip("\n")
    lines = [real] + [f"{900 + i} 1 0:{90 + i} / {point} rw,relatime shared:{500 + i} - "
                      f"{kind} src{i} rw" for i, (point, kind) in enumerate(mounts)]
    data = "\n".join(lines) + "\n"
    real_open = builtins.open

    def fake_open(file, *args, **kwargs):
        if str(file) == "/proc/self/mountinfo":
            return io.StringIO(data)
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(TD, "open", fake_open, raising=False)


def edited(tmp_path, rows: int = 3000) -> SB.Session:
    path = make(tmp_path / "app.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);",
                rows=rows)
    session = SB.open_session(path, read_only=False)
    session.update_cell(session.describe("t"), (1,), "a", "MINE")
    return session


def count(path, sql="SELECT count(*) FROM t"):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchone()
    finally:
        conn.close()


# -- H1: Save a Copy -------------------------------------------------------------------------------


@pytest.mark.parametrize("leftover", ["-wal", "-journal"])
def test_sad_save_a_copy_refuses_a_file_with_a_crashed_writers_log_beside_it(tmp_path, leftover):
    dest = tmp_path / "copy.sqlite"
    make(dest, "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);", rows=500)
    Path(str(dest) + leftover).write_bytes(b"\xd9\xd5\x05\xf9 a log of an earlier writer")
    before = dest.read_bytes()
    session = edited(tmp_path)
    try:
        with pytest.raises(SB.BrowserError, match="lies beside that file"):
            ST.save_copy(session, request(), str(dest), [session.path])
    finally:
        session.close()
    assert dest.read_bytes() == before
    assert not [p for p in os.listdir(tmp_path) if ".part" in p]


def test_happy_orphaned_logs_of_a_file_that_is_gone_are_removed_first(tmp_path):
    dest = tmp_path / "copy.sqlite"
    Path(str(dest) + "-wal").write_bytes(b"an orphan")
    Path(str(dest) + "-journal").write_bytes(b"an orphan")
    session = edited(tmp_path)
    try:
        ST.save_copy(session, request(), str(dest), [session.path])
    finally:
        session.close()
    assert not os.path.exists(str(dest) + "-wal") and not os.path.exists(str(dest) + "-journal")
    assert count(dest) == (3000,) and count(dest, "SELECT a FROM t WHERE id = 1") == ("MINE",)


def test_sad_save_a_copy_never_goes_over_a_database_another_window_has_open(tmp_path):
    other = make(tmp_path / "other.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);",
                 rows=100)
    os.link(other, tmp_path / "other-link.db")
    held = SB.open_session(other, read_only=False, owner="window B")
    session = edited(tmp_path)
    try:
        for dest in (other, str(tmp_path / "other-link.db")):
            with pytest.raises(SB.BrowserError, match="another window"):
                ST.save_copy(session, request(), dest, [session.path])
    finally:
        session.close()
        held.close()
    assert count(other) == (100,)


# -- M2: AUTOINCREMENT in the copy ----------------------------------------------------------------


def test_sad_the_copy_keeps_autoincrement_exactly(tmp_path):
    path = str(tmp_path / "s.db")
    conn = sqlite3.connect(path)
    conn.execute('CREATE TABLE "a t"(id INTEGER PRIMARY KEY AUTOINCREMENT, v)')
    conn.executemany('INSERT INTO "a t"(v) VALUES (?)', ((i,) for i in range(300)))
    conn.execute('DELETE FROM "a t" WHERE id > 250')
    conn.commit()
    conn.close()
    session = SB.open_session(path)
    try:
        ST.rescue_copy(session, request(), str(tmp_path / "c.db"))
    finally:
        session.close()
    conn = sqlite3.connect(tmp_path / "c.db")
    assert conn.execute("SELECT name, seq FROM sqlite_sequence").fetchall() == [("a t", 300)]
    conn.execute('INSERT INTO "a t"(v) VALUES (1)')
    assert conn.execute('SELECT max(id) FROM "a t"').fetchone() == (301,)
    conn.close()


# -- M3: memory of a copy, bounded by bytes ---------------------------------------------------------


def test_sad_a_copy_of_large_values_never_holds_many_of_them(tmp_path):
    path = str(tmp_path / "big.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, b BLOB, x TEXT)")
    for i in range(12):
        conn.execute("INSERT INTO t(b) VALUES (randomblob(10000000))")
    conn.execute("INSERT INTO t(x) VALUES (CAST(? AS TEXT))", (b"\xff\xfe" + b"z" * 9_000_000,))
    conn.commit()
    conn.close()
    session = SB.open_session(path, read_only=False)
    session.update_cell(session.describe("t"), (2,), "b", b"small")
    tracemalloc.start()
    try:
        ST.rescue_copy(session, request(), str(tmp_path / "c.db"))
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
        session.close()
    assert peak < 60_000_000, f"peak {peak / 1e6:.0f} MB"
    src, dst = sqlite3.connect(path), sqlite3.connect(tmp_path / "c.db")
    try:
        query = "SELECT id, typeof(b), length(b), hex(substr(b, 1, 16)), typeof(x), " \
                "length(CAST(x AS BLOB)), hex(substr(CAST(x AS BLOB), 1, 4)) FROM t ORDER BY id"
        assert dst.execute(query).fetchall() == [
            r if r[0] != 2 else (2, "blob", 5, b"small".hex().upper(), "null", None, "")
            for r in src.execute(query).fetchall()]
    finally:
        src.close()
        dst.close()


# -- M1: the backups axross prunes are its own -----------------------------------------------------


def test_sad_pruning_keeps_the_users_files_and_the_newest_backup(tmp_path):
    path = make(tmp_path / "app.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);", rows=1)
    mine = Path(f"{path}.20200101-120000.bak")
    mine.write_text("my own notes")
    made = []
    for rows in range(2, 7):                   # five sessions within a second or two
        session = SB.open_session(path, read_only=False)
        session.backups_kept = 2
        session.backup_before_write = SR.backup_beside
        try:
            session.run_script(f"INSERT INTO t(a) VALUES ('{rows}')", writes=True)
            made.append(session.backup_path)
            session.commit()
        finally:
            session.close()
    assert mine.exists()
    left = SR._backups(path)
    assert len(left) == 2 and made[-1] in left and os.path.exists(made[-1])
    assert count(made[-1]) == (5,)              # the newest: the state before the 5th change


# -- M4: a backup that cannot be written ----------------------------------------------------------


def test_sad_a_backup_failing_with_sqlites_own_io_error_asks_the_backup_question(tmp_path):
    code = r'''
import os, resource, signal, sys
sys.path.insert(0, sys.argv[2])
from core import sqlite_browser as SB, sqlite_remote as SR
session = SB.open_session(sys.argv[1], read_only=False)
session.backup_before_write = SR.backup_beside
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (1_000_000, resource.RLIM_INFINITY))
try:
    session.update_cell(session.describe("t"), (1,), "a", "x")
    print("CHANGED")
except SB.BackupFailed as exc:
    print("BACKUP-FAILED", exc)
except Exception as exc:
    print("OTHER", type(exc).__name__, exc)
'''
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);",
                rows=40_000)
    done = subprocess.run([sys.executable, "-c", code, path, ROOT], capture_output=True,
                          text=True, timeout=120)
    assert done.stdout.startswith("BACKUP-FAILED"), done.stdout + done.stderr
    assert "disk" in done.stdout


# -- M5: nothing of a pending change in the file before Commit -------------------------------------


def test_sad_a_writable_rollback_session_never_spills_into_the_file(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);",
                rows=60_000)
    before = Path(path).read_bytes()
    session = SB.open_session(path, read_only=False)
    try:
        session.run_script("UPDATE t SET a = upper(a)", writes=True)
        # (review 6, M1: in memory up to SPILL_BYTES - a bound, not "off")
        assert session._one("PRAGMA cache_spill")[0] * 4096 >= SB.SPILL_BYTES // 2
        assert Path(path).read_bytes() == before          # the file untouched until Commit
        assert not session.spilled
    finally:
        session.close()


# -- M12, L8, L9: mounts of remote file systems -------------------------------------------------------


@pytest.mark.parametrize("kind", ["nfs4", "nfs", "cifs", "smb3", "9p", "ceph", "fuse.sshfs"])
def test_sad_network_file_systems_are_mounts_handled_as_remote(tmp_path, monkeypatch, kind):
    fake_mounts(monkeypatch, [(str(tmp_path / "net"), kind)])
    (tmp_path / "net").mkdir()
    assert kind in SR.mount_reason(str(tmp_path / "net" / "app.db"))
    assert SR.mount_reason(str(tmp_path / "app.db")) == ""


def test_sad_a_link_into_a_mount_is_the_mount_and_lookalike_names_are_not(tmp_path):
    phone = tmp_path / "axross-mtp-k3j2h1g0"
    phone.mkdir()
    (tmp_path / "shortcut").symlink_to(phone)
    assert "MTP" in SR.mount_reason(str(tmp_path / "shortcut" / "app.db"))
    for folder in ("axross-mtp-backup", "gvfs/notes:2024"):
        (tmp_path / folder).mkdir(parents=True)
        assert SR.mount_reason(str(tmp_path / folder / "app.db")) == "", folder


# -- L1, L2: a copy that breaks off -------------------------------------------------------------------


def test_sad_a_copy_on_a_full_disk_says_the_disk_error_and_leaves_no_part(tmp_path):
    code = r'''
import os, resource, signal, sys
sys.path.insert(0, sys.argv[2])
from core import sqlite_browser as SB, sqlite_transfer as ST
from core.sqlite_worker import Request
session = SB.open_session(sys.argv[1])
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (300_000, resource.RLIM_INFINITY))
try:
    ST.save_copy(session, Request(lambda *_: None), sys.argv[3], [sys.argv[1]])
    print("SAVED")
except Exception as exc:
    print("ERROR", exc)
'''
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);",
                rows=20_000)
    dest = tmp_path / "out" / "copy.sqlite"
    dest.parent.mkdir()
    done = subprocess.run([sys.executable, "-c", code, path, ROOT, str(dest)],
                          capture_output=True, text=True, timeout=120)
    assert done.stdout.startswith("ERROR"), done.stdout + done.stderr
    assert "savepoint" not in done.stdout and ("disk" in done.stdout or "full" in done.stdout)
    assert os.listdir(dest.parent) == []


def test_happy_parts_of_a_killed_copy_are_swept(tmp_path):
    dest = tmp_path / "copy.sqlite"
    dead = subprocess.run([sys.executable, "-c", "import os; print(os.getpid())"],
                          capture_output=True, text=True).stdout.strip()
    for suffix in ("", "-journal"):
        Path(f"{dest}.axross-copy-{dead}.part{suffix}").write_bytes(b"x" * 100)
    session = edited(tmp_path)
    try:
        ST.save_copy(session, request(), str(dest), [session.path])
    finally:
        session.close()
    assert sorted(os.listdir(tmp_path)) == ["app.db", "copy.sqlite"]


# -- L3: the same file by another name ---------------------------------------------------------------


def test_sad_another_name_of_an_open_file_is_known_as_open(tmp_path):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);", rows=1)
    (tmp_path / "link.db").symlink_to(path)
    os.link(path, tmp_path / "hard.db")
    session = SB.open_session(path, read_only=False, owner="A")
    try:
        for name in ("link.db", "hard.db", "./a.db"):
            assert SB.open_here(str(tmp_path / name)) == "write"
            assert SB.open_here(str(tmp_path / name), but="A") == ""
    finally:
        session.close()
    assert SB.open_here(path) == ""
    time.sleep(0)
