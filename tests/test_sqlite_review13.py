"""The SQLite browser's thirteenth independent review: the core's finding
for axross 0.15.186 (N13-L2). It failed before its fix.
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_transfer as ST  # noqa: E402
from core.sqlite_worker import Request  # noqa: E402

GENERATED = ("CREATE TABLE t(id INTEGER PRIMARY KEY, n INT, "
             "big BLOB AS (CASE WHEN n > 0 THEN zeroblob(n) END) VIRTUAL);"
             f"INSERT INTO t(id, n) VALUES (1, {4 << 20});")


@pytest.mark.parametrize("fmt", ["sql", "csv"])
@pytest.mark.parametrize("how", ["filter", "order"])
def test_sad_an_export_that_filters_or_sorts_on_a_virtual_column_is_bounded(
        tmp_path, monkeypatch, fmt, how):
    monkeypatch.setattr(SB, "COMPUTED_LIMIT", 1 << 20)
    path = str(tmp_path / "g.db")
    conn = sqlite3.connect(path)
    conn.executescript(GENERATED)
    conn.close()
    session = SB.open_session(path)
    try:
        info = session.describe("t")
        source = ST.ExportSource(info=info, name="t",
                                 filters=[SB.Filter("big", "notnull")] if how == "filter" else [],
                                 order=[("big", False)] if how == "order" else [])
        # the 4 MB value is over the (lowered) limit: refused, as the CSV export is
        with pytest.raises(SB.BrowserError):
            ST.export_rows(session, Request(lambda *_: None), source,
                           str(tmp_path / f"t.{fmt}"), fmt)
    finally:
        session.close()


def test_the_sql_export_still_names_no_generated_column(tmp_path):
    path = str(tmp_path / "s.db")
    conn = sqlite3.connect(path)
    conn.executescript("CREATE TABLE t(id INTEGER PRIMARY KEY, n INT, g INT AS (n * 2) VIRTUAL);"
                       "INSERT INTO t(id, n) VALUES (1, 2), (2, 3);")
    conn.close()
    session = SB.open_session(path)
    out = tmp_path / "t.sql"
    try:
        ST.export_rows(session, Request(lambda *_: None),
                       ST.ExportSource(info=session.describe("t"), name="t",
                                       filters=[SB.Filter("g", ">", 4)], order=[("g", True)]),
                       str(out), "sql")
    finally:
        session.close()
    assert out.read_text().strip() == 'INSERT INTO "t" ("id", "n") VALUES (2, 3);'
