"""core.sqlite_browser: the engine of the SQLite browser.

Opening (never creating, read-only by URI), the schema, pages that never
load a table or a large value, edits addressed by rowid or primary key with
bound values and quoted names, the pending transaction (nothing in the file
before Commit, Revert, Undo), structure changes, and what a script would do
read before it runs.
"""

from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import sqlite_browser as SB  # noqa: E402

NASTY = 'we"ird\n];--\u202e name'


def make(path, script: str = "", rows=()):
    conn = sqlite3.connect(path)
    conn.executescript(script)
    for sql, params in rows:
        conn.execute(sql, params)
    conn.commit()
    conn.close()
    return str(path)


@pytest.fixture
def db(tmp_path):
    return make(tmp_path / "shop.db", """
        CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT 'x', n INT, b BLOB,
                       g AS (n * 2));
        CREATE TABLE w(a TEXT, b INT, v, PRIMARY KEY(a, b)) WITHOUT ROWID;
        CREATE TABLE parent(id INTEGER PRIMARY KEY);
        CREATE TABLE child(id INTEGER PRIMARY KEY, p REFERENCES parent(id) ON DELETE CASCADE);
        CREATE VIEW v AS SELECT id, name FROM t;
        CREATE VIEW plain AS SELECT id FROM t;
        CREATE TRIGGER v_upd INSTEAD OF UPDATE ON v
            BEGIN UPDATE t SET name = new.name WHERE id = old.id; END;
        CREATE INDEX t_n ON t(n);
        INSERT INTO t(name, n, b) VALUES ('a', 1, x'00ff'), ('b', 2, zeroblob(100000)),
                                         ('c', 'text in int', NULL);
        INSERT INTO w VALUES ('k', 1, 'one'), ('k', 2, 'two');
        INSERT INTO parent VALUES (1);
        INSERT INTO child VALUES (1, 1);
    """)


@pytest.fixture
def session(db):
    s = SB.open_session(db, read_only=False)
    yield s
    s.close()


def on_disk(path, sql):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def page(session, name, **kw):
    info = session.describe(name)
    return session.fetch_page(SB.PageRequest(table=name, info=info, columns=info.column_names,
                                             **kw))


# -- names, literals, the lexer ---------------------------------------------


def test_happy_the_header_tells_a_database_not_its_name(tmp_path, db):
    assert SB.is_sqlite_header(SB.read_header(db))
    assert not SB.is_sqlite_header(b"SQLite format 2\x00")
    assert not SB.is_sqlite_header(b"")
    assert SB.has_sqlite_name("Data.SQLITE3") and SB.has_sqlite_name("x.db")
    assert not SB.has_sqlite_name("x.txt")


def test_happy_identifiers_are_quoted_and_literals_round_trip(session):
    assert SB.quote_ident('a"b') == '"a""b"'
    session.create_table(NASTY, [{"name": NASTY, "decl": "TEXT"}])
    info = session.describe(NASTY)
    assert info.column_names == [NASTY]
    for value in (None, 0, -5, 2 ** 62, 1.5, float("inf"), "it's", "nul\x00inside", b"\x00\xff",
                  "line\nbreak", ""):
        got = session._one(f"SELECT {SB.sql_literal(value)}")[0]
        assert got == value and type(got) is type(value)
    assert session._one(f"SELECT {SB.sql_literal(float('nan'))}")[0] is None


def test_sad_a_name_with_a_nul_and_a_type_with_sql_are_refused():
    with pytest.raises(SB.BrowserError):
        SB.quote_ident("a\x00b")
    with pytest.raises(SB.BrowserError):
        SB.quote_ident(5)
    for bad in ("TEXT); DROP TABLE t; --", "INT DEFAULT (1)", "a'b", "x" * 80):
        with pytest.raises(SB.BrowserError):
            SB.check_type_name(bad)
    assert SB.check_type_name(" VARCHAR(40) ") == "VARCHAR(40)"
    assert SB.check_type_name("DECIMAL(10, 2)") == "DECIMAL(10, 2)"
    assert SB.check_type_name("") == ""


def test_edge_a_shown_name_hides_nothing_and_is_bounded():
    text = SB.shown("a\u202eb\nc\x07d" + "x" * 1000)
    assert "\u202e" not in text and "\n" not in text and "\x07" not in text
    assert len(text) <= 200
    assert SB.shown(None) == ""


def test_happy_statements_are_split_where_sqlite_ends_them():
    script = """SELECT ';' AS a; -- a ; in a comment
        CREATE TRIGGER tr AFTER INSERT ON t BEGIN UPDATE t SET n = 1; DELETE FROM w; END;
        /* ; */ INSERT INTO t(name) VALUES('x;y')"""
    parts = SB.split_statements(script)
    assert len(parts) == 3
    assert "CREATE TRIGGER" in parts[1] and parts[1].endswith("END")
    assert SB.first_keyword(parts[1]) == "CREATE"
    assert SB.split_statements("  ;; -- nothing\n") == []


def test_happy_parameters_and_the_missing_where_are_found():
    assert SB.parameters("SELECT ?, :a, ':b', ?, :a, @c, $d -- :e") == ["?", ":a", "?", "@c", "$d"]
    assert SB.lacks_where("DELETE FROM t")
    assert SB.lacks_where("update t set n = (select 1 from w where a = 1)")
    assert SB.lacks_where("WITH c AS (SELECT 1 WHERE 1) DELETE FROM t")
    assert not SB.lacks_where("DELETE FROM t WHERE id = 1")
    assert not SB.lacks_where("SELECT 1")
    assert not SB.lacks_where("INSERT INTO t(name) VALUES ('delete from t')")
    assert SB.placeholder_binding("SELECT :a, :b") == {"a": None, "b": None}
    assert SB.placeholder_binding("SELECT ?, ?") == [None, None]
    assert SB.placeholder_binding("SELECT ?3") == [None, None, None]


def test_happy_affinity_and_the_storage_class_follow_sqlite():
    assert [SB.affinity(d) for d in ("BIGINT", "VARCHAR(9)", "", "BLOB", "DOUBLE", "DECIMAL")] == [
        "INTEGER", "TEXT", "BLOB", "BLOB", "REAL", "NUMERIC"]
    assert SB.storage_class(None) == "null" and SB.storage_class(b"") == "blob"
    assert SB.storage_class(SB.Big("text", 9)) == "text"
    assert SB.unexpected_class("INTEGER", "abc") and SB.unexpected_class("TEXT", b"x")
    assert not SB.unexpected_class("INTEGER", 5) and not SB.unexpected_class("", "abc")
    assert not SB.unexpected_class("INTEGER", None)


# -- opening ----------------------------------------------------------------


def test_happy_read_only_opens_by_uri_and_writes_nothing(db):
    before = Path(db).read_bytes()
    s = SB.open_session(db, read_only=True)
    try:
        assert s.read_only
        with pytest.raises(SB.BrowserError):
            s.update_cell(s.describe("t"), (1,), "name", "z")
        with pytest.raises(SB.BrowserError):
            s._run("INSERT INTO t(name) VALUES('direct')")
    finally:
        s.close()
    assert Path(db).read_bytes() == before
    assert "mode=ro" in SB.database_uri(db, read_only=True)
    assert SB.database_uri("/a b/c?d#e.db", read_only=False) == "file:/a%20b/c%3Fd%23e.db?mode=rw"
    assert SB.database_uri(db, read_only=True, immutable=True).endswith("&immutable=1")


def test_sad_a_missing_file_is_never_created_and_a_text_file_is_no_database(tmp_path):
    missing = tmp_path / "none.db"
    with pytest.raises(SB.BrowserError):
        SB.open_session(str(missing), read_only=False)
    assert not missing.exists()
    text = tmp_path / "notes.db"
    text.write_text("just some notes, long enough to pass for a header maybe")
    with pytest.raises(SB.BrowserError) as error:
        SB.open_session(str(text), read_only=True)
    assert "SQLite" in str(error.value)


def test_edge_an_empty_file_is_an_empty_database(tmp_path):
    empty = tmp_path / "empty.db"
    empty.write_bytes(b"")
    s = SB.open_session(str(empty), read_only=True)
    try:
        assert s.schema_objects()["objects"] == []
    finally:
        s.close()
    assert empty.read_bytes() == b""


def test_happy_the_defensive_settings_are_in_force(session):
    report = session.report
    assert report["trusted_schema"] == "off" and report["authorizer"]
    assert report["limits"]["attached"] == 0
    assert report["limits"]["sql_length"] == 32 * 1024 * 1024
    assert report["limits"]["trigger_depth"] == 100
    assert session._one("PRAGMA cell_size_check")[0] == 1
    assert session._one("PRAGMA foreign_keys")[0] == 1
    assert session._one("PRAGMA mmap_size")[0] in (0, None)
    # SQLITE_DBCONFIG_DEFENSIVE needs Connection.setconfig (Python 3.12)
    assert report["defensive"] is hasattr(session.conn, "setconfig")


# -- the schema -------------------------------------------------------------


def test_happy_the_schema_lists_every_kind_and_filters_by_name(session):
    found = session.schema_objects()
    kinds = {(k, n) for k, n, _t in found["objects"]}
    assert {("table", "t"), ("view", "v"), ("index", "t_n"), ("trigger", "v_upd")} <= kinds
    assert found["totals"]["table"] == 4 and not found["truncated"]
    assert [n for _k, n, _t in session.schema_objects("upd")["objects"]] == ["v_upd"]
    assert session.schema_objects("100%_x")["objects"] == []
    assert session.schema_objects(limit=2)["truncated"]
    assert session.has_triggers()


def test_happy_a_table_is_described_with_its_key(session):
    t = session.describe("t")
    assert (t.kind, t.key, t.key_is_rowid, t.rowid) == ("table", ["rowid"], True, "rowid")
    assert t.integer_primary_key == "id"
    assert [c.name for c in t.columns if c.generated] == ["g"]
    assert t.column("name").notnull and t.column("name").default == "'x'"
    assert [i.name for i in t.indexes] == ["t_n"] and t.indexes[0].columns == ["n"]
    assert t.can_insert and t.can_update and t.can_delete
    w = session.describe("w")
    assert w.without_rowid and w.key == ["a", "b"] and not w.key_is_rowid
    child = session.describe("child")
    assert child.foreign_keys[0].table == "parent" and child.foreign_keys[0].on_delete == "CASCADE"


def test_happy_a_view_is_editable_only_through_its_instead_of_triggers(session):
    v = session.describe("v")
    assert v.kind == "view" and (v.can_insert, v.can_update, v.can_delete) == (False, True, False)
    plain = session.describe("plain")
    assert not plain.can_update and plain.read_only_reason


def test_edge_a_table_whose_rowid_names_are_all_columns_is_addressed_by_its_key(tmp_path):
    path = make(tmp_path / "r.db", """
        CREATE TABLE shadowed(rowid TEXT, _rowid_ TEXT, oid TEXT, k TEXT PRIMARY KEY);
        CREATE TABLE lost(rowid TEXT, _rowid_ TEXT, oid TEXT);
        CREATE TABLE one(rowid TEXT, v);
        INSERT INTO shadowed VALUES ('a', 'b', 'c', 'key');
        INSERT INTO one VALUES ('not the rowid', 5);""")
    s = SB.open_session(path, read_only=False)
    try:
        shadowed = s.describe("shadowed")
        assert shadowed.key == ["k"] and not shadowed.key_is_rowid
        s.update_cell(shadowed, ("key",), "rowid", "changed")
        assert s._one("SELECT rowid FROM shadowed")[0] == "changed"
        lost = s.describe("lost")
        assert not lost.can_update and "rowid" in lost.read_only_reason
        one = s.describe("one")
        assert one.key == ["_rowid_"] and one.key_is_rowid
        got = s.fetch_page(SB.PageRequest(table="one", info=one, columns=one.column_names))
        assert got.keys == [(1,)] and got.rows == [["not the rowid", 5]]
    finally:
        s.close()


def test_sad_a_missing_or_broken_object_is_said_not_raised(tmp_path):
    path = make(tmp_path / "b.db", "CREATE TABLE t(a); CREATE VIEW broken AS SELECT a FROM t; "
                                   "DROP TABLE t;")
    s = SB.open_session(path, read_only=True)
    try:
        with pytest.raises(SB.BrowserError):
            s.describe("nothing")
        info = s.describe("broken")
        assert info.error and not info.can_update
    finally:
        s.close()


# -- pages ------------------------------------------------------------------


def test_happy_a_page_is_a_window_and_a_large_value_stays_in_the_file(session):
    got = page(session, "t", limit=2)
    assert got.columns == ["id", "name", "n", "b", "g"]
    assert got.rows[0] == [1, "a", 1, b"\x00\xff", 2]
    assert got.rows[1][3] == SB.Big("blob", 100000) and got.more
    assert got.keys == [(1,), (2,)]
    rest = page(session, "t", limit=2, offset=2)
    assert rest.rows == [[3, "c", "text in int", None, 0]] and not rest.more


def test_happy_sorting_and_filtering_are_sql(session):
    by_n = page(session, "t", order=[("name", True)])
    assert [r[1] for r in by_n.rows] == ["c", "b", "a"]
    only = page(session, "t", filters=[SB.parse_filter("name", "=b")])
    assert [r[0] for r in only.rows] == [2]
    assert [r[0] for r in page(session, "t", filters=[SB.parse_filter("b", "NULL")]).rows] == [3]
    assert [r[0] for r in page(session, "t", filters=[SB.parse_filter("n", ">=2")]).rows] == [
        2, 3]   # SQLite orders a text after every number
    assert [r[0] for r in page(session, "t", filters=[SB.parse_filter("n", "ext in")]).rows] == [3]
    assert session.count_rows("t", [SB.parse_filter("name", "<>a")]) == 2


def test_happy_a_filter_text_is_read_as_its_user_means_it():
    flt = SB.parse_filter
    assert flt("c", "  ") is None
    assert (flt("c", "abc").op, flt("c", "abc").value) == ("contains", "abc")
    assert (flt("c", "=5").op, flt("c", "=5").value) == ("=", 5)
    assert flt("c", "='5'").value == "5" and flt("c", "<= 2.5").value == 2.5
    assert flt("c", "!=x").op == "<>" and flt("c", "=").value == ""
    assert flt("c", "null").op == "null" and flt("c", "!NULL").op == "notnull"
    sql, params = SB.filter_sql([flt("we\"ird", "50%_\\")])
    assert sql == ' WHERE "we""ird" LIKE ? ESCAPE \'\\\'' and params == ["%50\\%\\_\\\\%"]


def test_sad_a_filter_value_is_never_sql(session):
    hostile = "x' OR 1=1; DROP TABLE t; --"
    assert page(session, "t", filters=[SB.parse_filter("name", "=" + hostile)]).rows == []
    assert page(session, "t", filters=[SB.parse_filter("name", hostile)]).rows == []
    assert session.count_rows("t") == 3
    with pytest.raises(SB.BrowserError):
        SB.filter_sql([SB.Filter("name", "; DROP")])


def test_happy_go_to_a_key_and_on_from_the_last_row(session):
    t = session.describe("t")
    req = SB.PageRequest(table="t", info=t, columns=["id"], start_key=(2,))
    assert [r[0] for r in session.fetch_page(req).rows] == [2, 3]
    req.start_after = True
    assert [r[0] for r in session.fetch_page(req).rows] == [3]
    w = session.describe("w")
    after = SB.PageRequest(table="w", info=w, columns=["v"], start_key=("k", 1), start_after=True)
    assert session.fetch_page(after).rows == [["two"]]
    with pytest.raises(SB.BrowserError):
        session.fetch_page(SB.PageRequest(table="w", info=w, columns=["v"], start_key=("k",)))


def test_edge_a_large_text_comes_as_its_start_and_its_size(tmp_path):
    path = make(tmp_path / "big.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)",
                [("INSERT INTO t(body) VALUES (?)", ("ä" * 5000,)),
                 ("INSERT INTO t(body) VALUES (?)", ("a\x00" + "b" * 9000,)),
                 ("INSERT INTO t(body) VALUES (?)", ("x" * SB.CELL_CAP,))])
    s = SB.open_session(path, read_only=True)
    try:
        rows = page(s, "t").rows
        assert rows[0][1] == SB.Big("text", 10000, "ä" * SB.TEXT_PREVIEW)
        # length() stops at a NUL; the size must not
        assert isinstance(rows[1][1], SB.Big) and rows[1][1].size == 9002
        assert rows[2][1] == "x" * SB.CELL_CAP
        t = s.describe("t")
        assert s.read_cell(t, (1,), "body") == "ä" * 5000
        assert s.read_cell(t, (1,), "body", offset=2, length=4, as_blob=True) == "ää".encode()
        assert b"".join(s.cell_chunks(t, (2,), "body", chunk=1000)) == b"a\x00" + b"b" * 9000
        assert s.read_row(t, (3,), ["id", "body"]) == [3, "x" * SB.CELL_CAP]
        assert s.read_row(t, (99,), ["id"]) is None
    finally:
        s.close()


def test_sad_too_many_columns_at_once_are_refused(session):
    t = session.describe("t")
    with pytest.raises(SB.BrowserError):
        SB.page_sql(SB.PageRequest(table="t", info=t, columns=["id"] * (SB.MAX_GRID_COLUMNS + 1)))
    with pytest.raises(SB.BrowserError):
        SB.page_sql(SB.PageRequest(table="t", info=t, columns=[]))


def test_happy_a_statements_result_is_paged_as_a_subquery(session):
    sql = "SELECT name, n FROM t WHERE id > ? ORDER BY id -- trailing comment"
    assert session.result_columns(sql, [0]) == ["name", "n"]
    req = SB.PageRequest(sql=sql, params=[1], columns=["name", "n"], limit=1)
    got = session.fetch_page(req)
    assert got.rows == [["b", 2]] and got.more and got.keys == [None]
    named = SB.PageRequest(sql="SELECT name FROM t WHERE id = :id", params={"id": 3},
                           columns=["name"])
    assert session.fetch_page(named).rows == [["c"]]
    assert session.count_rows(None, [], sql, [1]) == 2
    assert session.result_columns("PRAGMA page_size") is None
    assert session.result_columns("INSERT INTO t(name) VALUES('q')") is None
    assert session.count_rows("t") == 3


# -- edits and the pending transaction ---------------------------------------


def test_happy_nothing_reaches_the_file_before_commit(session, db):
    t = session.describe("t")
    session.update_cell(t, (1,), "name", "changed")
    _change, key = session.insert_row(t, {"name": "new", "n": 7})
    session.delete_rows(t, [(3,)])
    assert key == (4,) and session.pending == 3
    assert session._one("SELECT name FROM t WHERE id = 1")[0] == "changed"
    assert on_disk(db, "SELECT id, name FROM t ORDER BY id") == [(1, "a"), (2, "b"), (3, "c")]
    assert session.commit() == 3 and session.pending == 0
    assert on_disk(db, "SELECT id, name FROM t ORDER BY id") == [(1, "changed"), (2, "b"),
                                                                (4, "new")]


def test_happy_revert_and_undo_take_changes_back(session, db):
    t = session.describe("t")
    session.update_cell(t, (1,), "name", "one")
    session.update_cell(t, (1,), "name", "two")
    undone = session.undo_last()
    assert "two" in undone.summary
    assert session._one("SELECT name FROM t WHERE id = 1")[0] == "one" and session.pending == 1
    session.undo_last()
    assert session.pending == 0 and not session.conn.in_transaction
    assert session.undo_last() is None
    session.delete_rows(t, [(1,), (2,)])
    assert session.rollback() == 1
    assert session.count_rows("t") == 3 and on_disk(db, "SELECT count(*) FROM t") == [(3,)]


def test_happy_a_row_without_rowid_is_addressed_by_its_whole_key(session):
    w = session.describe("w")
    session.update_cell(w, ("k", 2), "v", "TWO")
    assert session._all("SELECT v FROM w ORDER BY b") == [("one",), ("TWO",)]
    session.delete_rows(w, [("k", 1)])
    _change, key = session.insert_row(w, {"a": "n", "b": 9, "v": None})
    assert key == ("n", 9)
    assert session._all("SELECT a, b FROM w ORDER BY a") == [("k", 2), ("n", 9)]


def test_happy_values_are_bound_never_built_into_the_statement(session):
    t = session.describe("t")
    hostile = "x'); DROP TABLE t; --"
    change = session.update_cell(t, (1,), "name", hostile)
    assert hostile not in change.sql and "?" in change.sql
    assert session._one("SELECT name FROM t WHERE id = 1")[0] == hostile
    session.insert_row(t, {"name": hostile, "b": b"\x00'\xff"})
    assert session.count_rows("t") == 4


def test_happy_the_stored_class_is_what_sqlite_made_of_the_value(session):
    t = session.describe("t")
    session.update_cell(t, (1,), "n", "12")      # INT affinity: becomes a number
    session.update_cell(t, (2,), "n", "twelve")  # stays the text
    session.update_cell(t, (3,), "name", 5)      # TEXT affinity: becomes '5'
    rows = {r[0]: r for r in page(session, "t").rows}
    assert rows[1][2] == 12 and rows[2][2] == "twelve" and rows[3][1] == "5"


def test_happy_a_views_row_is_changed_through_its_trigger(session):
    v = session.describe("v")
    session.update_cell(v, None, "name", "via view", shown_row=(["id", "name"], [2, "b"]))
    assert session._one("SELECT name FROM t WHERE id = 2")[0] == "via view"
    with pytest.raises(SB.BrowserError):
        session.delete_rows(v, [], shown_rows=[(["id", "name"], [2, "via view"])])
    with pytest.raises(SB.BrowserError):
        session.update_cell(session.describe("plain"), None, "id", 9,
                            shown_row=(["id"], [1]))


def test_happy_a_row_is_duplicated_inside_sqlite(session):
    t = session.describe("t")
    _change, key = session.duplicate_row(t, (2,))
    assert key == (4,)
    assert session._one("SELECT name, n, length(b) FROM t WHERE id = 4") == ("b", 2, 100000)
    with pytest.raises(SB.BrowserError):          # the key would be there twice
        session.duplicate_row(session.describe("w"), ("k", 1))
    assert session.pending == 1


def test_sad_a_failed_change_leaves_nothing_behind(session):
    t = session.describe("t")
    with pytest.raises(SB.BrowserError):
        session.update_cell(t, (1,), "name", None)        # NOT NULL
    with pytest.raises(SB.BrowserError):
        session.update_cell(t, (99,), "name", "nobody")   # no such row
    with pytest.raises(SB.BrowserError):
        session.update_cell(t, (1,), "g", 5)              # generated
    with pytest.raises(SB.BrowserError):
        session.update_cell(t, (1,), "nope", 5)
    with pytest.raises(SB.BrowserError):
        session.insert_row(t, {"g": 1})
    with pytest.raises(SB.BrowserError):
        session.delete_rows(t, [])
    with pytest.raises(SB.BrowserError):
        session.update_cell(t, (1,), "n", 2 ** 70)        # no 64-bit integer
    assert session.pending == 0 and not session.conn.in_transaction


def test_sad_a_foreign_key_is_enforced(session):
    child = session.describe("child")
    with pytest.raises(SB.BrowserError):
        session.update_cell(child, (1,), "p", 42)
    session.delete_rows(session.describe("parent"), [(1,)])   # ON DELETE CASCADE
    assert session.count_rows("child") == 0
    assert session.check("foreign_key_check") == ["ok"]


def test_edge_a_file_goes_into_a_cell_as_a_blob_streamed(session, tmp_path):
    t = session.describe("t")
    source = tmp_path / "payload.bin"
    source.write_bytes(os.urandom(3 * 1024 * 1024 + 17))
    change = session.write_cell_from_file(t, (1,), "b", str(source))
    assert "zeroblob" in change.sql
    assert session.read_cell(t, (1,), "b") == source.read_bytes()
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    session.write_cell_from_file(t, (2,), "b", str(empty))
    assert session.read_cell(t, (2,), "b") == b""
    w = session.describe("w")
    session.write_cell_from_file(w, ("k", 1), "v", str(source))    # no rowid: bound whole
    assert session.read_cell(w, ("k", 1), "v") == source.read_bytes()
    with pytest.raises(SB.BrowserError):
        session.write_cell_from_file(t, (1,), "g", str(source))
    with pytest.raises(SB.Cancelled):
        session.write_cell_from_file(t, (3,), "b", str(source), cancelled=lambda: True)
    assert session.read_cell(t, (3,), "b") is None


def test_sad_another_programs_lock_is_said_and_can_be_tried_again(session, db):
    other = sqlite3.connect(db, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    t = session.describe("t")
    try:
        with pytest.raises(SB.DatabaseLocked):
            session.update_cell(t, (1,), "name", "blocked")
        assert session.pending == 0
    finally:
        other.execute("ROLLBACK")
        other.close()
    session.update_cell(t, (1,), "name", "now")
    assert session.commit() == 1


def test_happy_the_backup_is_asked_for_once_before_the_first_change(session):
    calls = []
    session.backup_before_write = lambda s: calls.append(s) or "/the/backup"
    t = session.describe("t")
    session.update_cell(t, (1,), "name", "x1")
    session.update_cell(t, (1,), "name", "x2")
    session.commit()
    session.update_cell(t, (1,), "name", "x3")
    assert calls == [session] and session.backup_path == "/the/backup"


def test_sad_a_failed_backup_stops_the_change_until_it_is_waived(session):
    def fail(_session):
        raise OSError("disk full")

    session.backup_before_write = fail
    t = session.describe("t")
    with pytest.raises(SB.BackupFailed):
        session.update_cell(t, (1,), "name", "x")
    assert session.pending == 0 and not session.conn.in_transaction
    session.skip_backup()
    session.update_cell(t, (1,), "name", "x")
    assert session.pending == 1


# -- structure ----------------------------------------------------------------


def test_happy_tables_columns_and_indexes_are_made_renamed_and_dropped(session, db):
    session.create_table("made", [
        {"name": "id", "decl": "INTEGER", "primary_key": True},
        {"name": "label", "decl": "TEXT", "notnull": True, "has_default": True,
         "default": "it's"},
        {"name": "n", "decl": "REAL", "unique": True}])
    session.add_column("made", "extra", "INT", notnull=True, has_default=True, default=0)
    session.rename_column("made", "extra", "more")
    session.create_index("made_label", "made", [("label", True)], unique=True)
    session.rename_table("made", "renamed")
    info = session.describe("renamed")
    assert info.column_names == ["id", "label", "n", "more"]
    assert "made_label" in [i.name for i in info.indexes]
    session.insert_row(info, {})
    assert session._one("SELECT label, more FROM renamed") == ("it's", 0)
    session.drop_column("renamed", "more")
    session.drop_object("index", "made_label")
    assert session.describe("renamed").column_names == ["id", "label", "n"]
    assert on_disk(db, "SELECT name FROM sqlite_master WHERE name = 'renamed'") == []
    session.commit()
    assert on_disk(db, "SELECT name FROM sqlite_master WHERE name = 'renamed'") == [("renamed",)]
    session.drop_object("table", "renamed")
    session.rollback()
    assert session.describe("renamed").kind == "table"


def test_happy_several_primary_key_columns_and_the_options(session):
    sql = SB.create_table_sql("k", [{"name": "a", "decl": "TEXT", "primary_key": True},
                                    {"name": "b", "decl": "INT", "primary_key": True}],
                              without_rowid=True, strict=True)
    assert 'PRIMARY KEY ("a", "b")' in sql and sql.endswith("WITHOUT ROWID, STRICT")
    session.create_table("k", [{"name": "a", "decl": "TEXT", "primary_key": True},
                               {"name": "b", "decl": "INT", "primary_key": True}],
                         without_rowid=True)
    assert session.describe("k").key == ["a", "b"]


def test_sad_structure_changes_sqlite_cannot_do_in_place_say_so(session):
    with pytest.raises(SB.BrowserError) as error:
        session.drop_column("t", "n")           # indexed
    assert "rebuild" in str(error.value)
    with pytest.raises(SB.BrowserError) as error:
        session.add_column("t", "must", "TEXT", notnull=True)
    assert "default" in str(error.value)
    for name, columns in (("", [{"name": "a"}]), ("sqlite_x", [{"name": "a"}]), ("ok", []),
                          ("ok", [{"name": "a"}, {"name": "A"}]), ("ok", [{"name": " "}])):
        with pytest.raises(SB.BrowserError):
            SB.create_table_sql(name, columns)
    with pytest.raises(SB.BrowserError):
        SB.create_table_sql("ok", [{"name": "a"}], without_rowid=True)
    with pytest.raises(SB.BrowserError):
        session.create_index("i", "t", [])
    with pytest.raises(SB.BrowserError):
        session.drop_object("database", "main")
    with pytest.raises(SB.BrowserError):
        session.rename_table("t", "sqlite_evil")
    assert session.pending == 0


# -- scripts ------------------------------------------------------------------


def test_happy_a_script_is_read_before_it_runs(session):
    plan = session.classify(
        "SELECT 1; DELETE FROM t; DROP TABLE w; CREATE TABLE q(a); INSERT INTO q VALUES (:v); "
        "SELECT * FROM pragma_table_info('t'); UPDATE t SET n = ? WHERE id = ?")
    assert plan.writes and plan.drops == ["table w"] and plan.unfiltered == ["DELETE FROM t"]
    assert plan.unknown == 1 and not plan.refused and plan.triggers
    assert session.count_rows("t") == 3 and session.pending == 0      # nothing ran
    reading = session.classify("SELECT * FROM t; EXPLAIN DELETE FROM t; PRAGMA page_size; "
                               "SELECT * FROM pragma_table_xinfo('t')")
    assert not reading.writes and not reading.error and not reading.refused
    assert session.classify("PRAGMA user_version = 5").writes
    assert session.classify("SELEC 1").error
    assert session.classify("CREATE TEMP TABLE scratch(a)").writes is False


def test_edge_a_script_read_twice_is_read_the_same_way(session):
    """A statement cache would hand the second look a prepared statement -
    and the authorizer, asked only at a prepare, would see nothing: the
    script would count as harmless and run without its question."""
    for _ in range(3):
        plan = session.classify("DELETE FROM t; DROP TABLE w")
        assert plan.writes and plan.drops == ["table w"] and plan.unfiltered == ["DELETE FROM t"]
        assert session.classify("ATTACH 'x' AS y").refused
        assert session.classify("COMMIT").refused


def test_sad_what_the_rules_refuse_is_named(session, tmp_path):
    other = tmp_path / "other.db"
    for sql in (f"ATTACH '{other}' AS o", "DETACH main", f"VACUUM INTO '{other}'", "VACUUM",
                "BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT s", "PRAGMA writable_schema = 1",
                "PRAGMA trusted_schema = ON", "PRAGMA query_only = 0",
                "PRAGMA temp_store_directory = '/x'", "PRAGMA optimize",
                "SELECT load_extension('x')", "SELECT fts3_tokenizer('simple')"):
        plan = session.classify(sql)
        assert plan.refused, sql
        with pytest.raises(SB.BrowserError):
            session.run_script(sql)
    assert not other.exists() and session.pending == 0
    assert session._one("PRAGMA trusted_schema")[0] == 0


def test_happy_a_writing_script_is_one_pending_change(session, db):
    results = session.run_script(
        "INSERT INTO t(name) VALUES (?); UPDATE t SET n = ? WHERE name = ?; SELECT name, n FROM t "
        "WHERE n = ?", ["new", 9, "new", 9])
    assert [r.rows_changed for r in results[:2]] == [1, 1]
    assert results[2].pageable and results[2].columns == ["name", "n"] and results[2].bound == [9]
    assert session.pending == 1 and session.changes[0].kind == "sql"
    assert on_disk(db, "SELECT count(*) FROM t") == [(3,)]
    session.undo_last()
    assert session.count_rows("t") == 3


def test_sad_a_failing_statement_takes_the_whole_script_back(session):
    results = session.run_script("INSERT INTO t(name) VALUES ('kept?'); INSERT INTO nowhere "
                                 "VALUES (1); INSERT INTO t(name) VALUES ('never')")
    assert len(results) == 2 and "Nothing of this script was kept" in results[1].error
    assert session.pending == 0 and session.count_rows("t") == 3
    with pytest.raises(SB.BrowserError):
        session.run_script("   ")
    assert "too few" in session.run_script("SELECT ?, ?", [1])[0].error
    with pytest.raises(SB.Cancelled):
        session.run_script("INSERT INTO t(name) VALUES ('x')", cancelled=lambda: True)
    assert session.pending == 0


def test_happy_reading_statements_run_outside_the_transaction(session):
    results = session.run_script("PRAGMA page_size; SELECT name FROM t WHERE id = :id",
                                 {"id": 2, "unused": 1})
    assert results[0].rows == [[4096]] and results[0].columns == ["page_size"]
    assert results[1].pageable and results[1].bound == {"id": 2}
    assert session.pending == 0 and not session.conn.in_transaction
    plan = session.explain_query_plan("SELECT * FROM t WHERE n = ?; SELECT 2")
    assert len(plan) == 1 and "t_n" in plan[0][2]
    with pytest.raises(SB.BrowserError):
        session.explain_query_plan("")


def test_edge_a_result_that_cannot_be_paged_is_fetched_up_to_its_cap(session, monkeypatch):
    monkeypatch.setattr(SB, "RESULT_CAP", 2)
    result = session.run_script("INSERT INTO t(name, b) VALUES ('r', zeroblob(9000)) "
                                "RETURNING id, b; SELECT 1")[0]
    assert result.rows == [[4, SB.Big("blob", 9000)]]
    session.rollback()
    rows = session.run_script("EXPLAIN SELECT * FROM t")[0]
    assert rows.truncated and len(rows.rows) == 2


# -- the database itself ------------------------------------------------------


def test_happy_the_database_tab_has_its_facts(session, db):
    info = session.database_info()
    assert info["page_size"] == 4096 and info["encoding"] == "UTF-8"
    assert info["journal_mode"] == "delete" and info["file_size"] == os.path.getsize(db)
    assert info["sidecars"] == {} and not info["in_transaction"]
    session.update_cell(session.describe("t"), (1,), "name", "j")
    assert session.database_info()["in_transaction"]
    assert "-journal" in session.database_info()["sidecars"]
    assert session.check("integrity_check") == ["ok"] and session.check("quick_check") == ["ok"]
    with pytest.raises(SB.BrowserError):
        session.check("anything")


def test_sad_a_dangling_reference_is_reported(tmp_path):
    path = make(tmp_path / "fk.db", "CREATE TABLE p(id INTEGER PRIMARY KEY); "
                "CREATE TABLE c(id INTEGER PRIMARY KEY, p REFERENCES p(id)); "
                "INSERT INTO c VALUES (1, 77);")
    s = SB.open_session(path, read_only=True)
    try:
        lines = s.check("foreign_key_check")
        assert len(lines) == 1 and "c" in lines[0] and "p" in lines[0]
    finally:
        s.close()


def test_happy_a_snapshot_is_the_committed_database_and_never_half_a_transaction(session,
                                                                                tmp_path):
    t = session.describe("t")
    session.update_cell(t, (1,), "name", "pending")
    with pytest.raises(SB.BrowserError):
        session.snapshot(str(tmp_path / "half.db"))
    with pytest.raises(SB.BrowserError):
        session.checkpoint()
    assert not (tmp_path / "half.db").exists()
    session.commit()
    dest = tmp_path / "snap.db"
    session.snapshot(str(dest))
    assert on_disk(dest, "SELECT name FROM t WHERE id = 1") == [("pending",)]
    assert (dest.stat().st_mode & 0o777) == 0o600
    assert session.checkpoint() == (0, 0, 0) or session.checkpoint()[0] == 0
    with pytest.raises(FileExistsError):
        session.snapshot(str(dest))
    with pytest.raises(SB.Cancelled):
        session.snapshot(str(tmp_path / "stopped.db"), cancelled=lambda: True)
    assert not (tmp_path / "stopped.db").exists()


def test_edge_closing_rolls_the_pending_changes_back(db):
    s = SB.open_session(db, read_only=False)
    s.update_cell(s.describe("t"), (1,), "name", "lost")
    s.close()
    assert on_disk(db, "SELECT name FROM t WHERE id = 1") == [("a",)]
    assert not os.path.exists(db + "-journal")


# -- a write SQLite ends by itself ---------------------------------------------------------


def _slow(session, after: float = 0.3):
    """Make the session's next statements stop after *after* seconds, as
    the Stop button and the time limit do (through the progress handler)."""
    import time as _time

    session.guard.deadline = _time.monotonic() + after


def _big(session, rows: int = 4000):
    session.run_script("CREATE TABLE big(a INTEGER)")
    session.run_script(f"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c "
                       f"WHERE x < {rows}) INSERT INTO big SELECT x FROM c")
    session.commit()


#: An UPDATE that runs for minutes: every row counts the rows below it.
QUADRATIC = "UPDATE big SET a = (SELECT count(*) FROM big AS o WHERE o.a <= big.a) WHERE 1"


def test_sad_a_stopped_write_loses_the_whole_transaction_and_says_so(session, db):
    """SQLite answers a write that is interrupted inside a transaction by
    rolling ALL of it back. The change list must then be empty - never name
    changes the database no longer holds - and the session go on."""
    _big(session)
    t = session.describe("t")
    session.update_cell(t, (1,), "name", "first")
    session.update_cell(t, (2,), "name", "second")
    assert session.pending == 2
    _slow(session)
    with pytest.raises(SB.TransactionLost) as lost:
        session.run_script(QUADRATIC)
    session.guard.deadline = None
    assert "2 pending changes" in str(lost.value) and "stopped" in str(lost.value)
    assert session.pending == 0 and session.changes == []
    assert not session.conn.in_transaction
    assert session.read_cell(t, (1,), "name") == "a"          # nothing of it is left
    session.update_cell(t, (1,), "name", "again")             # and the session goes on
    assert session.commit() == 1
    assert on_disk(db, "SELECT name FROM t WHERE id = 1") == [("again",)]


def test_edge_a_stopped_first_write_is_only_stopped(session):
    _big(session)
    _slow(session)
    with pytest.raises(SB.Cancelled) as stopped:
        session.run_script(QUADRATIC)
    session.guard.deadline = None
    assert not isinstance(stopped.value, SB.TransactionLost)
    assert session.pending == 0 and not session.conn.in_transaction


def test_sad_a_stopped_structure_change_loses_the_transaction_too(session):
    """CREATE INDEX is ended the same way (seen with SQLite 3.40)."""
    _big(session, 200_000)
    t = session.describe("t")
    session.update_cell(t, (1,), "name", "first")
    session.guard.deadline = __import__("time").monotonic() + 0.001
    try:
        session.create_index("big_a", "big", [("a", False)])
    except SB.TransactionLost:
        assert session.pending == 0 and not session.conn.in_transaction
    else:      # the machine was fast enough to finish it: then both are pending
        assert session.pending == 2
    finally:
        session.guard.deadline = None


def test_sad_a_script_read_as_reading_cannot_write_by_itself(session, db):
    """Should the read-ahead ever take a writing statement for a reading
    one, it would run outside the pending transaction - committed at once.
    The authorizer refuses it instead."""
    results = session.run_script("SELECT 1; DELETE FROM t WHERE id = 1", writes=False)
    assert results[0].error == "" and "read as one that does not" in results[1].error
    results = session.run_script("PRAGMA user_version = 7", writes=False)
    assert "read as one that does not" in results[0].error
    assert on_disk(db, "SELECT count(*) FROM t") == [(3,)]
    assert on_disk(db, "PRAGMA user_version") == [(0,)]
    # what is the session's own, and the temporary schema, stay usable
    results = session.run_script("CREATE TEMP TABLE scratch(a); INSERT INTO scratch VALUES (1); "
                                 "SELECT count(*) FROM scratch", writes=False)
    assert [r.error for r in results] == ["", "", ""]
    session.update_cell(session.describe("t"), (1,), "name", "z")
    assert session.pending == 1 and not session.guard.reads_only
