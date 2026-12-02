"""The SQLite browser's settings, in ``settings.json`` beside the others.

* ``sqlite_page_rows`` - rows the data grid fetches per page (50-5000,
  default 200);
* ``sqlite_backup_before_write`` - a backup copy beside a local database
  before its first change in a session (default on);
* ``sqlite_open_read_only`` - open every database read-only until the
  window's switch is flipped (default off);
* ``sqlite_backups_kept`` - backups kept beside a database, the newest
  first; older ones are removed after a new one is made (0-100, 0 keeps
  all; default 3).

The file is hand-editable: a value of the wrong type or out of range reads
as the default. Each is read when a browser window opens.
"""

from __future__ import annotations

from core import open_limits as OL

PAGE_ROWS = "sqlite_page_rows"
BACKUP = "sqlite_backup_before_write"
READ_ONLY = "sqlite_open_read_only"
BACKUPS_KEPT = "sqlite_backups_kept"

MIN_PAGE_ROWS, MAX_PAGE_ROWS, DEFAULT_PAGE_ROWS = 50, 5000, 200
DEFAULT_BACKUP = True
DEFAULT_READ_ONLY = False
MAX_BACKUPS_KEPT, DEFAULT_BACKUPS_KEPT = 100, 3


def _valid_rows(value) -> bool:
    return type(value) is int and MIN_PAGE_ROWS <= value <= MAX_PAGE_ROWS


def page_rows() -> int:
    """Rows the grid fetches per page."""
    value = OL.read_setting(PAGE_ROWS, DEFAULT_PAGE_ROWS)
    return value if _valid_rows(value) else DEFAULT_PAGE_ROWS


def set_page_rows(rows: int) -> None:
    if not _valid_rows(rows):
        raise ValueError(f"rows per page must be {MIN_PAGE_ROWS}-{MAX_PAGE_ROWS}, got {rows!r}")
    OL.write_setting(PAGE_ROWS, rows)


def backup_before_write() -> bool:
    """Whether a local database is copied before its first change."""
    value = OL.read_setting(BACKUP, DEFAULT_BACKUP)
    return value if type(value) is bool else DEFAULT_BACKUP


def set_backup_before_write(on: bool) -> None:
    if type(on) is not bool:
        raise ValueError(f"backup before write must be true or false, got {on!r}")
    OL.write_setting(BACKUP, on)


def open_read_only() -> bool:
    """Whether databases open read-only by default."""
    value = OL.read_setting(READ_ONLY, DEFAULT_READ_ONLY)
    return value if type(value) is bool else DEFAULT_READ_ONLY


def set_open_read_only(on: bool) -> None:
    if type(on) is not bool:
        raise ValueError(f"open read-only must be true or false, got {on!r}")
    OL.write_setting(READ_ONLY, on)


def backups_kept() -> int:
    """Backups kept beside a database (0: all)."""
    value = OL.read_setting(BACKUPS_KEPT, DEFAULT_BACKUPS_KEPT)
    return value if type(value) is int and 0 <= value <= MAX_BACKUPS_KEPT \
        else DEFAULT_BACKUPS_KEPT


def set_backups_kept(count: int) -> None:
    if type(count) is not int or not 0 <= count <= MAX_BACKUPS_KEPT:
        raise ValueError(f"backups kept must be 0-{MAX_BACKUPS_KEPT}, got {count!r}")
    OL.write_setting(BACKUPS_KEPT, count)


__all__ = [
    "BACKUPS_KEPT", "DEFAULT_BACKUPS_KEPT", "MAX_BACKUPS_KEPT", "backups_kept",
    "set_backups_kept",
    "BACKUP", "DEFAULT_BACKUP", "DEFAULT_PAGE_ROWS", "DEFAULT_READ_ONLY", "MAX_PAGE_ROWS",
    "MIN_PAGE_ROWS", "PAGE_ROWS", "READ_ONLY", "backup_before_write", "open_read_only",
    "page_rows", "set_backup_before_write", "set_open_read_only", "set_page_rows",
]
