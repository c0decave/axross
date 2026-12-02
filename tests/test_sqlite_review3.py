"""The SQLite browser's third independent review: the engine's findings that
apply to axross 0.15.186, which writes local databases only (a remote one is
read-only there; its write-back stays switched off).

Each test reproduces one finding (R1, R4, R13, L2, L9) and failed before
its fix. R6 and R7 (a file replaced or overwritten while open) were
answered differently after review 4 - one look by device and inode, at
Commit: tests/test_sqlite_review4.py. The window's are in
tests/test_sqlite_review3_window.py.
"""

from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_remote as SR  # noqa: E402
from core import sqlite_transfer as ST  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402
from core.sqlite_worker import Request  # noqa: E402


@pytest.fixture(autouse=True)
def intents(tmp_path, monkeypatch):
    monkeypatch.setattr(SR, "intent_dir", lambda: tmp_path / "intents", raising=False)
    return tmp_path / "intents"


def make(path, script: str, rows: int = 0, wal: bool = False) -> str:
    conn = sqlite3.connect(path, isolation_level=None)
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(script)
    if rows:
        conn.execute("BEGIN")
        conn.executemany("INSERT INTO t(a) VALUES (?)", ((f"orig {i} " + "x" * 90,)
                                                         for i in range(rows)))
        conn.execute("COMMIT")
    conn.close()
    return str(path)


def other_reads_and_writes(path) -> str:
    """What another program (a process of its own) finds: integrity_check
    after reading and writing."""
    import subprocess

    code = ("import sqlite3, sys\n"
            "c = sqlite3.connect(sys.argv[1], timeout=2)\n"
            "try:\n"
            "    c.execute('SELECT count(*) FROM t').fetchone()\n"
            "    c.execute(\"INSERT INTO t(a) VALUES ('theirs')\")\n"
            "    c.commit()\n"
            "    print(c.execute('PRAGMA integrity_check').fetchone()[0])\n"
            "except Exception as e:\n"
            "    print('ERR', e)\n")
    done = subprocess.run([sys.executable, "-c", code, str(path)], capture_output=True,
                          text=True, timeout=60)
    return (done.stdout + done.stderr).strip()


def request() -> Request:
    return Request(lambda *_: None)


# -- R1: WAL mode, a file renamed over ours ---------------------------------------------


@pytest.mark.parametrize("pending", [False, True])
def test_sad_our_wal_never_lies_beside_a_file_renamed_over_ours(tmp_path, pending):
    # (review 4: the replacement is looked at once, at Commit - by device and inode)
    script = "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);"
    path = make(tmp_path / "a.db", script, rows=60_000, wal=True)
    theirs = make(tmp_path / "theirs.db", script, rows=60_000)
    session = SB.open_session(path, read_only=False)
    try:
        info = session.describe("t")
        session.run_script("UPDATE t SET a = 'mine' WHERE id % 50 = 0", writes=True)
        session.commit()
        if pending:
            session.update_cell(info, (3,), "a", "pending")       # small: no spill
        os.replace(theirs, path)
        if pending:
            with pytest.raises(SB.FileReplaced):
                session.commit()
            assert session.pending == 1          # nothing done by itself: kept, said
            session.rollback()
        assert other_reads_and_writes(path) == "ok"
    finally:
        session.close()
    assert other_reads_and_writes(path) == "ok"
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT count(*) FROM t").fetchone()[0] == 60_002
    conn.close()


# -- R13: a rescue copy of rows that break a CHECK ----------------------------------------------


def test_sad_the_rescue_copy_keeps_rows_that_break_a_check(tmp_path):
    path = tmp_path / "c.db"
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a INTEGER CHECK (a > 0))")
    conn.execute("CREATE TABLE u(b)")
    conn.execute("PRAGMA ignore_check_constraints=ON")
    conn.execute("INSERT INTO t(a) VALUES (5), (-1)")
    conn.execute("INSERT INTO u VALUES ('fine')")
    conn.close()
    session = SB.open_session(str(path), read_only=True)
    try:
        rescued = tmp_path / "rescued.db"
        result = ST.rescue_copy(session, request(), str(rescued))
    finally:
        session.close()
    assert result["rows_skipped"] == []
    conn = sqlite3.connect(rescued)
    assert conn.execute("SELECT a FROM t ORDER BY id").fetchall() == [(5,), (-1,)]
    assert conn.execute("SELECT b FROM u").fetchall() == [("fine",)]
    conn.close()


def test_sad_a_table_that_cannot_be_copied_leaves_only_its_rows_out(tmp_path, monkeypatch):
    path = make(tmp_path / "a.db", "CREATE TABLE t(a); CREATE TABLE u(b); "
                                   "INSERT INTO t VALUES (1); INSERT INTO u VALUES (2);")
    real = ST._copy_rows

    def copy(session, request_, conn, info, name, result):
        if name == "t":
            raise sqlite3.IntegrityError("constraint failed")
        return real(session, request_, conn, info, name, result)

    monkeypatch.setattr(ST, "_copy_rows", copy)
    session = SB.open_session(path, read_only=True)
    try:
        result = ST.rescue_copy(session, request(), str(tmp_path / "r.db"))
    finally:
        session.close()
    assert result["rows_skipped"] == ["t"]
    conn = sqlite3.connect(tmp_path / "r.db")
    assert conn.execute("SELECT b FROM u").fetchall() == [(2,)]
    conn.close()


# -- L2: text that is no valid UTF-8 ------------------------------------------------------------


RAW = bytes.fromhex("48C3A46C6CFF6F80FE")


def test_sad_undecodable_text_keeps_its_bytes_in_the_rescue_copy_and_the_dump(tmp_path):
    path = tmp_path / "raw.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(a)")
    conn.execute("INSERT INTO t VALUES (CAST(? AS TEXT))", (RAW,))
    conn.commit()
    conn.close()
    session = SB.open_session(str(path), read_only=True)
    try:
        ST.rescue_copy(session, request(), str(tmp_path / "r.db"))
        ST.export_dump(session, request(), str(tmp_path / "d.sql"))
    finally:
        session.close()
    for target in (tmp_path / "r.db", None):
        if target is None:
            target = tmp_path / "loaded.db"
            conn = sqlite3.connect(target)
            conn.executescript((tmp_path / "d.sql").read_text(encoding="utf-8"))
            conn.close()
        conn = sqlite3.connect(target)
        assert conn.execute("SELECT typeof(a), CAST(a AS BLOB) FROM t").fetchone() == (
            "text", RAW), target
        conn.close()


# -- R4: opening never settles an old upload -----------------------------------------------------


def test_sad_opening_a_file_reports_an_unfinished_upload_and_writes_nothing(tmp_path, intents):
    server = RamFsSession()
    server.mkdir("/data")
    source = make(tmp_path / "s.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT);",
                  rows=3)
    with server.open_write("/data/app.db") as fh:
        fh.write(Path(source).read_bytes())
    with server.open_write("/data/.tmp-0123456789ab.tmp") as fh:
        fh.write(Path(source).read_bytes()[:100] + b"x" * 10)
    intent = SR.UploadIntent(server, "/data/app.db", {
        "remote": "/data/app.db", "route": "rename", "step": "aside",
        "snapshot": {"size": 1, "head": "", "digest": ""},
        "old": SR.remote_signature(server, "/data/app.db"),
        "old_wal": "", "temp": "/data/.tmp-0123456789ab.tmp", "aside": [],
        "move_logs": False, "replaced": None, "mode": None})
    intent.save()
    before = sorted((i.name, i.size) for i in server.list_dir("/data"))
    copy = SR.WorkingCopy.fetch(server, "/data/app.db")
    try:
        assert copy.unfinished is not None
        assert "did not finish" in SR.unfinished_text(copy.unfinished)
        assert sorted((i.name, i.size) for i in server.list_dir("/data")) == before
        assert list(intents.glob("*.json"))              # the record is left alone
    finally:
        copy.cleanup()


# -- L9: an MTP mount is no local file system for SQLite --------------------------------------------


def test_sad_an_mtp_mount_is_handled_as_a_remote_database():
    from core.local_fs import LocalFS
    from core.mtp_client import MtpSession

    assert SR.is_local(LocalFS())
    assert not SR.is_local(object.__new__(MtpSession))


# -- the switch -------------------------------------------------------------------------------------


def test_happy_the_remote_write_back_is_switched_off_in_this_version():
    assert SR.WRITE_BACK_ENABLED is False
