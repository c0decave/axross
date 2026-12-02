"""The SQLite browser's sixth independent review: the engine's findings for
axross 0.15.186.

Each test reproduces one finding (M1, M2, L2, L3, L5, L8, L9) and failed
before its fix. The window's are in tests/test_sqlite_review6_window.py, the
freezes (H1, M3) in tests/test_sqlite_browser_heartbeat.py.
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
from core import sqlite_remote as SR  # noqa: E402
from core import sqlite_transfer as ST  # noqa: E402
from core.sqlite_worker import Request, SqliteWorker  # noqa: E402
from tests.test_sqlite_review3 import make  # noqa: E402
from tests.test_sqlite_review5 import fake_mounts  # noqa: E402

ROOT = str(Path(__file__).resolve().parent.parent)


def request() -> Request:
    return Request(lambda *_: None)


# -- M1: a pending change in memory, with a bound ------------------------------------------------


def test_sad_a_large_pending_change_is_bounded_in_memory_and_said_to_have_spilled(tmp_path):
    code = r'''
import resource, sys
sys.path.insert(0, sys.argv[2])
from core import sqlite_browser as SB
SB.SPILL_BYTES = 16 * 1024 * 1024
session = SB.open_session(sys.argv[1], read_only=False)
before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
session.run_script("UPDATE t SET a = upper(a) || 'x'", writes=True)
grown = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) // 1024
print("SPILL", session._one("PRAGMA cache_spill")[0], "GROWN", grown, "SPILLED", session.spilled)
session.rollback()
small = SB.open_session(sys.argv[1], read_only=False)
small.update_cell(small.describe("t"), (1,), "a", "x")
print("SMALL", small.spilled)
'''
    path = str(tmp_path / "big.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT)")
    conn.executemany("INSERT INTO t(a) VALUES (?)", (("v" * 400,) for _ in range(250_000)))
    conn.commit()
    conn.close()                                       # ~110 MB
    done = subprocess.run([sys.executable, "-c", code, path, ROOT], capture_output=True,
                          text=True, timeout=300)
    words = done.stdout.split()
    assert "SPILL" in words, done.stdout + done.stderr
    spill, grown = int(words[words.index("SPILL") + 1]), int(words[words.index("GROWN") + 1])
    assert spill > 0 and grown < 60, done.stdout       # (it grew with the change: +330 MB)
    assert words[words.index("SPILLED") + 1] == "True"
    assert words[words.index("SMALL") + 1] == "False"


# -- M2: the streamed copy only where it is safe ----------------------------------------------------


@pytest.mark.parametrize("schema", [
    "CREATE TABLE t(id INTEGER PRIMARY KEY, img BLOB UNIQUE)",
    "CREATE TABLE t(b BLOB PRIMARY KEY, n INT)",
    "CREATE TABLE t(id INTEGER PRIMARY KEY, img BLOB, "
    "head TEXT AS (hex(substr(img, 1, 4))) STORED)",
])
def test_sad_a_copy_of_large_values_in_an_index_or_read_by_a_generated_column_is_whole(
        tmp_path, schema):
    path = str(tmp_path / "s.db")
    conn = sqlite3.connect(path)
    conn.execute(schema)
    column = "img" if "img" in schema else "b"
    for i in range(3):
        conn.execute(f"INSERT INTO t({column}) VALUES (?)",
                     (bytes([i + 1]) * 4 + os.urandom(5_000_000),))
    conn.commit()
    conn.close()
    session = SB.open_session(path)
    try:
        result = ST.rescue_copy(session, request(), str(tmp_path / "c.db"))
    finally:
        session.close()
    assert result["rows_skipped"] == [] and result["skipped"] == []
    src, dst = sqlite3.connect(path), sqlite3.connect(tmp_path / "c.db")
    try:
        query = "SELECT * FROM t ORDER BY rowid"
        assert dst.execute(query).fetchall() == src.execute(query).fetchall()
    finally:
        src.close()
        dst.close()


# -- L2: a stop reaches only the request it was meant for -------------------------------------------


def test_sad_stopping_a_request_never_stops_the_next_one(tmp_path, monkeypatch):
    path = make(tmp_path / "a.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);", rows=10)
    worker = SqliteWorker(lambda: SB.open_session(path, probe=False))
    results = []
    try:
        endless = worker.submit(lambda s, _r: s._all(
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
            "SELECT count(*) FROM c"), results.append, results.append, background=True)
        time.sleep(0.3)
        worker.cancel(endless)
        nxt = worker.submit(lambda s, _r: s._one("SELECT count(*) FROM t"), results.append,
                            results.append)
        end = time.monotonic() + 10
        while nxt.state not in ("done", "failed", "cancelled") and time.monotonic() < end:
            time.sleep(0.05)
    finally:
        worker.close(wait=10)
    # (review 7: interrupted at once again - a flag left over is spent before the next one)
    assert isinstance(results[0], SB.Cancelled) and results[1] == (10,)


# -- L3: folders shared with a host ---------------------------------------------------------------


@pytest.mark.parametrize("kind", ["vboxsf", "virtiofs", "drvfs", "prl_fs", "vmhgfs"])
def test_sad_a_folder_shared_with_another_system_is_a_mount(tmp_path, monkeypatch, kind):
    (tmp_path / "share").mkdir()
    fake_mounts(monkeypatch, [(str(tmp_path / "share"), kind)])
    assert kind in SR.mount_reason(str(tmp_path / "share" / "app.db"))


# -- L5: backups within one second ----------------------------------------------------------------


def test_sad_backups_in_one_second_keep_the_newest(tmp_path, monkeypatch):
    path = make(tmp_path / "app.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);", rows=1)
    real = time.localtime
    monkeypatch.setattr(SR.time, "localtime", lambda *_a: real(1_800_000_000))
    made = []
    for rows in range(2, 7):
        session = SB.open_session(path, read_only=False)
        session.backups_kept = 2
        session.backup_before_write = SR.backup_beside
        try:
            session.run_script(f"INSERT INTO t(a) VALUES ('{rows}')", writes=True)
            made.append(session.backup_path)
            session.commit()
        finally:
            session.close()
    left = SR._backups(path)
    assert left == made[-2:]
    counts = [sqlite3.connect(p).execute("SELECT count(*) FROM t").fetchone()[0] for p in left]
    assert counts == [4, 5]


# -- L8, L9 -----------------------------------------------------------------------------------------


def test_sad_two_logs_lie_and_parts_of_other_copies_are_swept(tmp_path):
    dest = tmp_path / "copy.sqlite"
    make(dest, "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);", rows=1)
    for suffix in ("-wal", "-shm"):
        Path(str(dest) + suffix).write_bytes(b"x")
    path = make(tmp_path / "app.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);", rows=5)
    dead = subprocess.run([sys.executable, "-c", "import os; print(os.getpid())"],
                          capture_output=True, text=True).stdout.strip()
    stale = tmp_path / f"other.sqlite.axross-copy-{dead}.part"
    stale.write_bytes(b"x" * 100)
    session = SB.open_session(path)
    try:
        with pytest.raises(SB.BrowserError, match="lie beside that file"):
            ST.save_copy(session, request(), str(dest), [path])
        ST.save_copy(session, request(), str(tmp_path / "fresh.sqlite"), [path])
    finally:
        session.close()
    assert not stale.exists()
