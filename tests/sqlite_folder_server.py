"""A local folder that plays a remote server for the SQLite browser's
write-back tests (tests/test_sqlite_review2.py): not core.local_fs.LocalFS
to the browser (so it is fetched into a working copy and written back),
each call delayed like a round trip, and - for the kill test - usable from
a child process that is killed at any moment.

``python -m tests.sqlite_folder_server FOLDER INTENTS DELAY`` (from the
repository) fetches FOLDER/app.db, changes it, commits and writes it back:
the child the kill test kills.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import time
from pathlib import Path


class FolderServer:
    """Every file operation of LocalFS on real paths, *delay* seconds each."""

    def __init__(self, delay: float = 0.0) -> None:
        from core.local_fs import LocalFS

        self._fs = LocalFS()
        self.delay = delay
        self.name = "folder-server"

    def __getattr__(self, name):
        attr = getattr(self._fs, name)
        if not callable(attr) or name.startswith("_"):
            return attr

        def call(*args, **kwargs):
            if self.delay:
                time.sleep(self.delay)
            return attr(*args, **kwargs)

        return call


def server_database(folder: Path) -> dict[str, bytes]:
    """A database in WAL mode at *folder*/app.db whose table and rows are
    only in its -wal (what a program that has it open leaves on a server)."""
    path = folder / "app.db"
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
    conn.executemany("INSERT INTO t(v) VALUES (?)", (("row %d" % i,) for i in range(2000)))
    files = {"": path.read_bytes(), "-wal": Path(str(path) + "-wal").read_bytes(),
             "-shm": Path(str(path) + "-shm").read_bytes()}
    conn.close()
    for suffix, data in files.items():
        Path(str(path) + suffix).write_bytes(data)
    return files


def what_the_server_holds(folder: Path, scratch: Path) -> tuple[str, list]:
    """("ok" | the error, the rows of t) as SQLite reads the server's files
    (copied, so that reading them changes nothing there)."""
    scratch.mkdir(parents=True, exist_ok=True)
    for old in scratch.iterdir():
        old.unlink()
    for item in folder.iterdir():
        if item.name.startswith("app.db"):
            (scratch / item.name).write_bytes(item.read_bytes())
    conn = sqlite3.connect(scratch / "app.db")
    try:
        check = conn.execute("PRAGMA integrity_check").fetchone()[0]
        rows = conn.execute("SELECT id, v FROM t ORDER BY id").fetchall()
        return check, rows
    except sqlite3.Error as exc:
        return str(exc), []
    finally:
        conn.close()


def _child(folder: str, intents: str, delay: float) -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from core import sqlite_browser as SB
    from core import sqlite_remote as SR

    SR.intent_dir = lambda: Path(intents)
    backend = FolderServer(delay)
    remote = os.path.join(folder, "app.db")
    copy = SR.WorkingCopy.fetch(backend, remote)
    session = SB.open_session(copy.path, read_only=False)
    session.run_script("UPDATE t SET v = 'new ' || id WHERE id <= 500", writes=True)
    session.run_script("DELETE FROM t WHERE id > 1500", writes=True)
    session.commit()
    session.checkpoint()
    snapshot = copy.snapshot_path()
    session.snapshot(snapshot)
    session.close()
    print("UPLOADING", flush=True)
    copy.upload(snapshot, remove_sidecars=True)
    print("UPLOADED", flush=True)


if __name__ == "__main__":
    _child(sys.argv[1], sys.argv[2], float(sys.argv[3]))
