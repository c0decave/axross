"""core.sqlite_transfer: CSV into a table; a table, a result or the whole
database out as CSV, JSON and SQL - streamed, cancellable, large values
never held in memory whole.
"""

from __future__ import annotations

import base64
import csv
import json
import os
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import sqlite_browser as SB  # noqa: E402
from core import sqlite_transfer as ST  # noqa: E402
from core.sqlite_worker import Request  # noqa: E402

BIG = ST.EXPORT_CAP + 4321


@pytest.fixture
def session(tmp_path):
    path = tmp_path / "t.db"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE t(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, n REAL, b BLOB,
                       g AS (id * 2) STORED);
        CREATE TABLE w(k TEXT PRIMARY KEY, v) WITHOUT ROWID;
        CREATE INDEX t_name ON t(name);
        CREATE VIEW names AS SELECT name FROM t;
        CREATE TRIGGER t_ai AFTER INSERT ON t BEGIN SELECT 1; END;
        CREATE VIRTUAL TABLE docs USING fts5(body);
        INSERT INTO docs VALUES ('hello');
        INSERT INTO w VALUES ('a', 1);
    """)
    conn.execute("INSERT INTO t(name, n, b) VALUES (?, ?, ?)", ("plain", 1.5, b"\x00\xff"))
    conn.execute("INSERT INTO t(name, n, b) VALUES (?, ?, ?)",
                 ('it\'s "q", line\nbreak', None, bytes(range(256)) * (BIG // 256 + 1)))
    conn.execute("INSERT INTO t(name, n, b) VALUES (?, ?, ?)", ("nul\x00x", float("inf"), None))
    conn.execute("INSERT INTO t(name) VALUES (?)", ("ä" * BIG,))
    conn.commit()
    conn.close()
    s = SB.open_session(str(path), read_only=False)
    yield s
    s.close()


def request() -> Request:
    return Request(None)


def write_csv(path: Path, text: str, encoding: str = "utf-8") -> str:
    path.write_bytes(text.encode(encoding))
    return str(path)


# -- the preview --------------------------------------------------------------


def test_happy_the_preview_guesses_delimiter_header_and_types(tmp_path):
    path = write_csv(tmp_path / "c.csv", "id;city;pop;zip;empty\n1;Köln;1000000;050667;\n"
                                          "2;\"Bad; Ems\";;56130;\n3;x;1.5;1;\n")
    preview = ST.preview_csv(path)
    assert (preview.encoding, preview.delimiter, preview.header) == ("utf-8", ";", True)
    assert preview.names == ["id", "city", "pop", "zip", "empty"]
    assert preview.types == ["INTEGER", "TEXT", "REAL", "TEXT", "TEXT"]   # 050667 stays text
    assert preview.rows[1] == ["2", "Bad; Ems", "", "56130", ""]
    assert preview.size == os.path.getsize(path)


def test_happy_what_is_given_is_not_guessed(tmp_path):
    path = write_csv(tmp_path / "c.csv", "a,b\n1,2\n")
    forced = ST.preview_csv(path, delimiter=";", header=False, encoding="latin-1")
    assert forced.delimiter == ";" and not forced.header and forced.encoding == "latin-1"
    assert forced.rows == [["a,b"], ["1,2"]] and len(forced.names) == 1


def test_happy_encodings_are_told_by_their_first_bytes(tmp_path):
    assert ST.guess_encoding("ä,ö".encode("utf-8")) == "utf-8"
    assert ST.guess_encoding(b"\xef\xbb\xbfa,b") == "utf-8"
    assert ST.guess_encoding("a,b".encode("utf-16")) == "utf-16"
    assert ST.guess_encoding("Köln,ä".encode("cp1252")) == "cp1252"
    cut = ("x" * 10 + "ä").encode("utf-8")[:-1]     # a character cut by the sample's end
    assert ST.guess_encoding(cut) == "utf-8"
    bom = write_csv(tmp_path / "bom.csv", "\ufeffname,n\nx,1\n")
    assert ST.preview_csv(bom).names == ["name", "n"]         # no mark in the first name
    wide = write_csv(tmp_path / "wide.csv", "name\tn\nKöln\t1\n", "utf-16")
    preview = ST.preview_csv(wide)
    assert preview.encoding == "utf-16" and preview.delimiter == "\t"
    assert preview.rows == [["Köln", "1"]]


def test_edge_delimiters_headers_and_names(tmp_path):
    assert ST.guess_delimiter("a|b|c\n1|2|3\n") == "|"
    assert ST.guess_delimiter("one column\nonly\n") == ","
    assert ST.guess_delimiter("a,b;c\n1;2,3\n") == ","     # nothing splits evenly
    assert ST.unique_names(["a", "A", "", "a", " b "]) == ["a", "A_2", "column3", "a_3", "b"]
    numbers = write_csv(tmp_path / "n.csv", "1,2\n3,4\n")
    assert not ST.preview_csv(numbers).header
    assert ST.preview_csv(numbers).names == ["column1", "column2"]
    doubled = write_csv(tmp_path / "d.csv", "a,a\n1,2\n")
    assert not ST.preview_csv(doubled).header
    empty = write_csv(tmp_path / "e.csv", "")
    assert ST.preview_csv(empty).names == []
    assert ST.guess_types([["1", "x"], ["", ""], ["-2", "1e3"]], 3) == ["INTEGER", "TEXT", "TEXT"]
    assert ST.guess_types([["1.5"], ["2"], ["1e3"]], 1) == ["REAL"]


def test_sad_a_file_that_is_no_csv_of_that_encoding_says_so(tmp_path):
    binary = tmp_path / "b.csv"
    binary.write_bytes(b"\xff\xfe\x00\x00" + os.urandom(100) + b"\x80\x81" * 50)
    with pytest.raises(SB.BrowserError):
        ST.preview_csv(str(binary), encoding="utf-8")
    with pytest.raises(SB.BrowserError):
        ST.preview_csv(write_csv(tmp_path / "x.csv", "a\n"), encoding="klingon")
    too_wide = write_csv(tmp_path / "w.csv", ",".join("c" for _ in range(ST.MAX_COLUMNS + 5)))
    with pytest.raises(SB.BrowserError):
        ST.preview_csv(too_wide)
    with pytest.raises(OSError):
        ST.preview_csv(str(tmp_path / "missing.csv"))


# -- the import ---------------------------------------------------------------


def do_import(session, path, table, **over):
    preview = ST.preview_csv(path)
    args = dict(names=preview.names, types=preview.types, encoding=preview.encoding,
                delimiter=preview.delimiter, header=preview.header, create=True)
    args.update(over)
    return ST.import_csv(session, request(), path, table, **args)


def test_happy_a_csv_becomes_a_typed_table_as_one_pending_change(session, tmp_path):
    path = write_csv(tmp_path / "c.csv", "id;city;pop;zip\n1;Köln;1000000;050667\n"
                                          "2;\"Bad; Ems\";;56130\n3;\"two\nlines\";1.5;1\n")
    change = do_import(session, path, "cities")
    assert change.rows == 3 and "3 rows imported" in change.summary and session.pending == 1
    assert session._all("SELECT *, typeof(id), typeof(pop), typeof(zip) FROM cities") == [
        (1, "Köln", 1000000.0, "050667", "integer", "real", "text"),
        (2, "Bad; Ems", None, "56130", "integer", "null", "text"),
        (3, "two\nlines", 1.5, "1", "integer", "real", "text")]
    check = sqlite3.connect(session.path)
    assert check.execute("SELECT name FROM sqlite_master WHERE name='cities'").fetchall() == []
    check.close()
    session.undo_last()
    with pytest.raises(SB.BrowserError):
        session.describe("cities")


def test_happy_rows_go_into_an_existing_table_and_columns_can_be_left_out(session, tmp_path):
    path = write_csv(tmp_path / "c.csv", "label,ignored,amount\nx,1,2.5\ny,2,\n,3,7\n")
    change = ST.import_csv(session, request(), path, "t", names=["name", None, "n"],
                           create=False, header=True)
    assert change.rows == 3
    assert session._all("SELECT name, n FROM t ORDER BY id DESC LIMIT 3") == [
        (None, 7.0), ("y", None), ("x", 2.5)]
    kept = ST.import_csv(session, request(), path, "t", names=["name", None, "n"],
                         create=False, header=False, empty_is_null=False)
    assert kept.rows == 4
    assert session._one("SELECT count(*) FROM t WHERE name = ''")[0] == 1


def test_happy_a_long_file_is_read_in_batches_and_reports_headway(session, tmp_path):
    path = tmp_path / "long.csv"
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["n", "text"])
        for index in range(ST.BATCH * 4 + 7):
            writer.writerow([index, f"row {index}"])
    req = request()
    change = ST.import_csv(session, req, str(path), "long", names=["n", "text"],
                           types=["INTEGER", "TEXT"], create=True)
    assert change.rows == ST.BATCH * 4 + 7
    assert session._one("SELECT count(*), sum(n) FROM long") == (
        ST.BATCH * 4 + 7, sum(range(ST.BATCH * 4 + 7)))
    assert req.progress[1] == os.path.getsize(path) and req.progress[0] > 0


def test_sad_a_bad_line_or_a_stop_leaves_nothing(session, tmp_path):
    ragged = write_csv(tmp_path / "r.csv", "a,b\n1,2\n3,4,5,6\n")
    with pytest.raises(SB.BrowserError) as error:
        ST.import_csv(session, request(), ragged, "ragged", names=["a", "b"], create=True)
    assert "Line 3" in str(error.value)
    long = write_csv(tmp_path / "l.csv", "a\n" + "x\n" * (ST.BATCH * 3))
    stopped = request()
    stopped.cancel()
    with pytest.raises(SB.Cancelled):
        ST.import_csv(session, stopped, long, "stopped", names=["a"], create=True)
    latin = tmp_path / "latin.csv"
    latin.write_bytes(b"a\n" + b"ok\n" * 10 + "Köln\n".encode("cp1252"))
    with pytest.raises(SB.BrowserError):
        ST.import_csv(session, request(), str(latin), "latin", names=["a"], create=True)
    for table in ("ragged", "stopped", "latin"):
        with pytest.raises(SB.BrowserError):
            session.describe(table)
    assert session.pending == 0 and not session.conn.in_transaction
    with pytest.raises(SB.BrowserError):
        ST.import_csv(session, request(), ragged, "x", names=[None, None], create=True)
    with pytest.raises(SB.BrowserError):
        ST.import_csv(session, request(), ragged, "x", names=["a"], delimiter="||", create=True)
    with pytest.raises(SB.BrowserError):       # the table is not there
        ST.import_csv(session, request(), ragged, "nowhere", names=["a", "b"], create=False)


def test_sad_a_column_name_from_the_file_is_never_sql(session, tmp_path):
    hostile = 'x"); DROP TABLE t; --'
    path = write_csv(tmp_path / "h.csv", f'"{hostile.replace(chr(34), chr(34) * 2)}",b\n1,2\n')
    preview = ST.preview_csv(path)
    assert preview.names[0] == hostile
    do_import(session, path, "hostile")
    assert session.describe("hostile").column_names == [hostile, "b"]
    assert session.count_rows("t") == 4


def test_edge_a_read_only_database_takes_no_import(session, tmp_path):
    path = write_csv(tmp_path / "c.csv", "a\n1\n")
    session.commit()
    ro = SB.open_session(session.path, read_only=True)
    try:
        with pytest.raises(SB.BrowserError):
            ST.import_csv(ro, request(), path, "nope", names=["a"], create=True)
    finally:
        ro.close()


# -- exports -------------------------------------------------------------------


def test_happy_a_table_goes_out_as_csv_with_large_values_streamed(session, tmp_path):
    out = tmp_path / "t.csv"
    count = ST.export_rows(session, request(), ST.ExportSource(info=session.describe("t")),
                           str(out), "csv")
    assert count == 4
    limit = csv.field_size_limit(64 * 1024 * 1024)      # this test reads the large cells back
    try:
        with open(out, encoding="utf-8", newline="") as fh:
            rows = list(csv.reader(fh))
    finally:
        csv.field_size_limit(limit)
    assert rows[0] == ["id", "name", "n", "b", "g"]
    assert rows[1] == ["1", "plain", "1.5", "00ff", "2"]
    blob = bytes(range(256)) * (BIG // 256 + 1)
    assert rows[2][1] == 'it\'s "q", line\nbreak' and rows[2][2] == "" and rows[2][3] == blob.hex()
    assert rows[3][1] == "nul\x00x" and rows[3][2] == "Infinity" and rows[3][3] == ""
    assert rows[4][1] == "ä" * BIG
    assert not list(tmp_path.glob("*.part"))


def test_happy_csv_options_and_a_filtered_sorted_source(session, tmp_path):
    out = tmp_path / "f.tsv"
    source = ST.ExportSource(info=session.describe("t"),
                             filters=[SB.parse_filter("id", "<3")], order=[("id", True)])
    assert ST.export_rows(session, request(), source, str(out), "csv", delimiter="\t",
                          header=False) == 2
    lines = out.read_bytes().decode("utf-8").split("\r\n")
    assert lines[0].startswith("2\t") and lines[1].startswith("1\tplain\t1.5\t00ff")


def test_happy_json_keeps_types_and_marks_blobs(session, tmp_path):
    out = tmp_path / "t.json"
    ST.export_rows(session, request(), ST.ExportSource(info=session.describe("t")), str(out),
                   "json")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data[0] == {"id": 1, "name": "plain", "n": 1.5, "b": {"$blob": "AP8="}, "g": 2}
    assert base64.b64decode(data[1]["b"]["$blob"]) == bytes(range(256)) * (BIG // 256 + 1)
    assert data[1]["n"] is None and data[2]["n"] == "Infinity" and data[2]["name"] == "nul\x00x"
    assert data[3]["name"] == "ä" * BIG
    query = tmp_path / "q.json"
    assert ST.export_rows(session, request(), ST.ExportSource(
        sql="SELECT id, name AS id FROM t WHERE id < ?", params=[2]), str(query), "json") == 1
    assert json.loads(query.read_text()) == [{"id": 1, "id_2": "plain"}]
    none = tmp_path / "none.json"
    ST.export_rows(session, request(), ST.ExportSource(sql="SELECT 1 WHERE 0"), str(none), "json")
    assert json.loads(none.read_text()) == []


def test_happy_sql_inserts_reload_into_the_same_rows(session, tmp_path):
    out = tmp_path / "t.sql"
    source = ST.ExportSource(info=session.describe("w"), name="w")
    ST.export_rows(session, request(), source, str(out), "sql")
    assert out.read_text() == 'INSERT INTO "w" ("k", "v") VALUES (\'a\', 1);\n'
    result = tmp_path / "r.sql"
    ST.export_rows(session, request(), ST.ExportSource(
        sql="SELECT name, b FROM t ORDER BY id", name='res"ult'), str(result), "sql")
    target = sqlite3.connect(":memory:")
    target.execute('CREATE TABLE "res""ult"(name, b)')
    target.executescript(result.read_text(encoding="utf-8"))
    assert target.execute('SELECT count(*), sum(length(b)) FROM "res""ult"').fetchone()[0] == 4


def test_happy_the_dump_rebuilds_the_database(session, tmp_path):
    out = tmp_path / "dump.sql"
    result = ST.export_dump(session, request(), str(out))
    # the FTS5 table is dumped with its row (review 1, L6); its storage tables are not
    assert result["tables"] == 3 and result["rows"] == 6 and result["skipped"] == []
    text = out.read_text(encoding="utf-8")
    # the file's properties first (review 2, N14), then the transaction
    # (rows that break a CHECK replay too: review 7, L3)
    assert text.startswith("PRAGMA page_size=4096;\nPRAGMA auto_vacuum=0;\n"
                           "PRAGMA encoding='UTF-8';\nPRAGMA foreign_keys=OFF;\n"
                           "PRAGMA ignore_check_constraints=ON;\nBEGIN TRANSACTION;\n")
    assert text.endswith("COMMIT;\nPRAGMA ignore_check_constraints=OFF;\n") \
        and "docs_data" not in text
    target = sqlite3.connect(":memory:")
    target.executescript(text)
    original = sqlite3.connect(session.path)
    for sql in ("SELECT id, name, n, b, g FROM t ORDER BY id", "SELECT * FROM w",
                "SELECT * FROM sqlite_sequence",
                "SELECT type, name FROM sqlite_master ORDER BY name",
                "SELECT body FROM docs WHERE docs MATCH 'hello'"):
        assert target.execute(sql).fetchall() == original.execute(sql).fetchall(), sql
    assert target.execute("SELECT name FROM names WHERE name = 'plain'").fetchall() == [
        ("plain",)]
    original.close()


def test_edge_the_dump_holds_what_is_pending(session, tmp_path):
    session.update_cell(session.describe("w"), ("a",), "v", "pending")
    out = tmp_path / "dump.sql"
    ST.export_dump(session, request(), str(out))
    assert "'pending'" in out.read_text()
    assert session.pending == 1 and session.conn.in_transaction


def test_sad_a_stopped_or_failed_export_leaves_no_file(session, tmp_path):
    for index in range(450):
        session.insert_row(session.describe("w"), {"k": f"k{index}", "v": index})
    stopped = request()
    stopped.cancel()
    out = tmp_path / "s.csv"
    with pytest.raises(SB.Cancelled):
        ST.export_rows(session, stopped, ST.ExportSource(info=session.describe("w")), str(out),
                       "csv")
    with pytest.raises(SB.BrowserError):
        ST.export_rows(session, request(), ST.ExportSource(sql="SELECT * FROM nowhere"),
                       str(out), "json")
    with pytest.raises(SB.BrowserError):
        ST.export_rows(session, request(), ST.ExportSource(info=session.describe("w")), str(out),
                       "xlsx")
    with pytest.raises(SB.BrowserError):       # the rules hold for an exported statement too
        ST.export_rows(session, request(), ST.ExportSource(sql="PRAGMA writable_schema=1"),
                       str(out), "csv")
    with pytest.raises(OSError):
        ST.export_rows(session, request(), ST.ExportSource(info=session.describe("w")),
                       str(tmp_path / "no" / "folder.csv"), "csv")
    with pytest.raises(SB.Cancelled):
        ST.export_dump(session, stopped, str(tmp_path / "d.sql"))
    assert [p.name for p in tmp_path.iterdir() if not p.name.startswith("t.db")] == []


def test_edge_an_export_replaces_its_destination_only_when_complete(session, tmp_path):
    out = tmp_path / "keep.csv"
    out.write_text("the old export")
    with pytest.raises(SB.BrowserError):
        ST.export_rows(session, request(), ST.ExportSource(sql="SELECT nope"), str(out), "csv")
    assert out.read_text() == "the old export"
    ST.export_rows(session, request(), ST.ExportSource(sql="SELECT 1 AS one"), str(out), "csv")
    assert out.read_bytes() == b"one\r\n1\r\n"


def test_edge_a_schema_statement_ending_in_a_comment_keeps_its_semicolon(tmp_path):
    """SQLite keeps a comment at the end of a CREATE VIEW or TRIGGER in its
    schema; written as it is, "-- note;" would swallow the dump's semicolon
    and run the next statement into it."""
    path = tmp_path / "comments.db"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE t(a);
        INSERT INTO t VALUES (1), (2);
        CREATE VIEW v AS SELECT a FROM t -- every row
        ;
        CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT 1; END /* block */ ;
        CREATE VIEW w AS SELECT a * 2 AS b FROM v
    """)
    conn.close()
    session = SB.open_session(str(path), read_only=True)
    try:
        out = tmp_path / "dump.sql"
        ST.export_dump(session, request(), str(out))
    finally:
        session.close()
    text = out.read_text(encoding="utf-8")
    assert "-- every row\n;\n" in text
    target = sqlite3.connect(":memory:")
    target.executescript(text)
    assert target.execute("SELECT b FROM w ORDER BY b").fetchall() == [(2,), (4,)]
    assert [n for (n,) in target.execute(
        "SELECT name FROM sqlite_master ORDER BY name")] == ["t", "tr", "v", "w"]
