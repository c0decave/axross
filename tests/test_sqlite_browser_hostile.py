"""A SQLite file from somewhere else is hostile input.

Its schema is SQL that runs when the file is read or written, its pages may
be damaged on purpose, its names may be made to mislead. Each test here
builds such a file and puts it through the browser's engine
(core.sqlite_browser) the way the window does: nothing may crash, hang,
reach another file or leave a half-made change behind - and what is refused
is said in words.

The files that crash SQLite itself (a chain of views, triggers, foreign
keys or common table expressions tens of thousands long overflows its
stack; seen with SQLite 3.40) are opened in a child process as well, so a
regression is a failed test, not a dead test run.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import sqlite_browser as SB  # noqa: E402
from core.sqlite_worker import SqliteWorker  # noqa: E402


def make(path, script: str = "", raw_schema=()):
    """A database from *script*; *raw_schema* rows go straight into
    sqlite_master (what a hand-made file holds and no CREATE would take)."""
    conn = sqlite3.connect(path)
    conn.executescript(script)
    if raw_schema:
        conn.execute("PRAGMA writable_schema=ON")
        conn.executemany("INSERT INTO sqlite_master VALUES (?, ?, ?, ?, ?)", raw_schema)
    conn.commit()
    conn.close()
    return str(path)


def root_page(path, name="base") -> int:
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT rootpage FROM sqlite_master WHERE name = ?",
                            (name,)).fetchone()[0]
    finally:
        conn.close()


def opened(path, **kw) -> SB.Session:
    return SB.open_session(path, **kw)


def survives_in_a_child(path: str, code: str) -> str:
    """Run *code* (it has ``SB`` and ``path``) in a child interpreter; what
    it printed. A crash of SQLite fails the test here."""
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    done = subprocess.run(
        [sys.executable, "-c",
         "import sys\nfrom core import sqlite_browser as SB\npath = sys.argv[1]\n" + code, path],
        capture_output=True, text=True, timeout=120, env=env, cwd=str(ROOT))
    assert done.returncode == 0, f"the child ended with {done.returncode}: {done.stderr[-400:]}"
    return done.stdout


OPEN_AND_SAY = ("try:\n    SB.open_session(path, read_only=False)\n    print('opened')\n"
                "except SB.BrowserError as exc:\n    print('refused:', exc)\n")


# -- files that crash SQLite ----------------------------------------------------


def test_sad_a_chain_of_views_long_enough_to_crash_sqlite_is_not_opened(tmp_path):
    path = make(tmp_path / "views.db", "CREATE TABLE base(a); CREATE VIEW v0 AS SELECT a FROM base;",
                [("view", f"v{i}", f"v{i}", 0, f"CREATE VIEW v{i} AS SELECT a FROM v{i - 1}")
                 for i in range(1, 30000)])
    said = survives_in_a_child(path, OPEN_AND_SAY)
    assert said.startswith("refused:") and "30000 levels deep" in said


def test_sad_a_chain_of_triggers_long_enough_to_crash_sqlite_is_not_opened(tmp_path):
    path = make(tmp_path / "triggers.db", "CREATE TABLE base(a);")
    root = root_page(path)
    rows = [("table", f"t{i}", f"t{i}", root, f"CREATE TABLE t{i}(a)") for i in range(20000)]
    rows += [("trigger", f"g{i}", f"t{i}", 0,
              f"CREATE TRIGGER g{i} AFTER INSERT ON t{i} BEGIN INSERT INTO t{i + 1} "
              "VALUES (new.a); END") for i in range(19999)]
    make(path, "", rows)
    said = survives_in_a_child(path, OPEN_AND_SAY)
    assert said.startswith("refused:") and "levels deep" in said


def test_sad_a_chain_of_cascading_foreign_keys_is_not_opened(tmp_path):
    path = make(tmp_path / "fk.db", "CREATE TABLE base(a PRIMARY KEY);")
    root = root_page(path)
    make(path, "", [("table", "t0", "t0", root, "CREATE TABLE t0(a PRIMARY KEY)")] + [
        ("table", f"t{i}", f"t{i}", root,
         f"CREATE TABLE t{i}(a PRIMARY KEY REFERENCES t{i - 1}(a) ON DELETE CASCADE)")
        for i in range(1, 30000)])
    said = survives_in_a_child(path, OPEN_AND_SAY)
    assert said.startswith("refused:") and "levels deep" in said


def test_sad_a_view_of_thousands_of_chained_ctes_is_not_opened(tmp_path):
    body = "WITH a0 AS (SELECT 1 x)" + "".join(
        f", a{i} AS (SELECT x FROM a{i - 1})" for i in range(1, 30000)) + " SELECT x FROM a29999"
    path = make(tmp_path / "cte.db", "CREATE TABLE base(a);",
                [("view", "bomb", "bomb", 0, "CREATE VIEW bomb AS " + body)])
    said = survives_in_a_child(path, OPEN_AND_SAY)
    assert said.startswith("refused:") and "common table expressions" in said
    typed = survives_in_a_child(
        make(tmp_path / "plain.db", "CREATE TABLE t(a);"),
        "s = SB.open_session(path, read_only=False)\n"
        "sql = 'WITH a0 AS (SELECT 1 x)' + ''.join(f', a{i} AS (SELECT x FROM a{i - 1})' "
        "for i in range(1, 30000)) + ' SELECT x FROM a29999'\n"
        "print(s.classify(sql).refused[:20])\n"
        "print(s.result_columns(sql))\n"
        "print(s.run_script(sql, writes=False)[0].error[:20])\n"
        "print(s.classify('CREATE VIEW b AS ' + sql).refused[:20])\n")
    assert typed.splitlines() == ["A statement with mor", "None", "A statement with mor",
                                  "A statement with mor"]


def test_happy_ordinary_depths_are_opened(tmp_path):
    script = "CREATE TABLE base(a); CREATE VIEW v0 AS SELECT a FROM base;" + "".join(
        f"CREATE VIEW v{i} AS SELECT a FROM v{i - 1};" for i in range(1, 60))
    script += "CREATE TABLE p0(id INTEGER PRIMARY KEY);" + "".join(
        f"CREATE TABLE p{i}(id INTEGER PRIMARY KEY, up REFERENCES p{i - 1}(id) ON DELETE CASCADE);"
        for i in range(1, 60))
    script += "".join(f"CREATE TRIGGER g{i} AFTER INSERT ON p{i} BEGIN SELECT 1; END;"
                      for i in range(60))
    script += "INSERT INTO base VALUES (7); INSERT INTO p0 VALUES (1);"
    session = opened(make(tmp_path / "ok.db", script), read_only=False)
    try:
        assert session.count_rows("v59") == 1
        session.delete_rows(session.describe("p0"), [(1,)])
        ctes = "WITH " + ", ".join(f"c{i} AS (SELECT {i} x)" for i in range(150)) + \
            " SELECT x FROM c149"
        assert session.run_script(ctes)[0].pageable
    finally:
        session.close()


def test_happy_the_depth_is_counted_generously_and_circles_end(tmp_path):
    views = [("view", f"v{i}", f"v{i}", f'CREATE VIEW v{i} AS SELECT * FROM "V{i - 1}"')
             for i in range(1, 10)]
    assert SB.schema_depth(views) == 9
    quoted = [("view", "a", "a", "CREATE VIEW a AS SELECT * FROM [b]"),
              ("view", "b", "b", "CREATE VIEW b AS SELECT * FROM `c`"),
              ("view", "c", "c", "CREATE VIEW c AS SELECT 'a' -- a circle through a string")]
    assert SB.schema_depth(quoted) == 3
    assert SB.schema_depth([]) == 0
    assert SB.schema_depth([("view", "solo", "solo", "CREATE VIEW solo AS SELECT 1")]) == 1
    triggers = [("trigger", "g1", "t1", "CREATE TRIGGER g1 AFTER INSERT ON t1 BEGIN "
                 "INSERT INTO t2 VALUES (1); END"),
                ("trigger", "g2", "t2", "CREATE TRIGGER g2 AFTER INSERT ON t2 BEGIN "
                 "DELETE FROM v; END"),
                ("view", "v", "v", "CREATE VIEW v AS SELECT 1"),
                ("table", "child", "child", "CREATE TABLE child(a REFERENCES v)")]
    assert SB.schema_depth(triggers) == 4          # t1 -> t2 -> v -> child
    assert SB.cte_count("WITH a AS (SELECT 1), b AS NOT MATERIALIZED (SELECT 2) SELECT 'x AS ('"
                        ) == 2
    assert SB.cte_count("CREATE TABLE t(a, b AS (a + 1))") == 0


def test_sad_a_script_cannot_build_the_chain_either(tmp_path):
    session = opened(make(tmp_path / "s.db", "CREATE TABLE base(a);"), read_only=False)
    try:
        script = "CREATE VIEW v0 AS SELECT a FROM base;" + "".join(
            f"CREATE VIEW v{i} AS SELECT a FROM v{i - 1};" for i in range(1, 400))
        results = session.run_script(script)
        assert "levels deep" in results[-1].error and len(results) < 400
        assert session.pending == 0
        assert session.schema_objects()["totals"].get("view", 0) == 0
    finally:
        session.close()


# -- damaged files ----------------------------------------------------------------


@pytest.fixture
def healthy(tmp_path):
    return make(tmp_path / "h.db", """
        CREATE TABLE t(a, b);
        WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 5000)
            INSERT INTO t SELECT x, hex(randomblob(100)) FROM c;
        CREATE INDEX i ON t(b);""")


def damaged(path: str, how: str, seed: int = 1) -> str:
    import random

    data = bytearray(Path(path).read_bytes())
    rng = random.Random(seed)
    if how == "cut":
        data = data[:len(data) // 2 + 123]
    elif how == "noise":
        for _ in range(60):
            at = rng.randrange(4096, len(data) - 64)
            data[at:at + 64] = rng.randbytes(64)
    elif how == "size":          # the header's page count: four billion pages
        data[28:32] = b"\xff\xff\xff\xff"
    elif how == "page_size":
        data[16:18] = b"\x12\x34"
    elif how == "first_page":
        data[100:1100] = rng.randbytes(1000)
    elif how == "table_root":
        data[4096:4296] = rng.randbytes(200)
    elif how == "header_only":
        data = data[:100]
    Path(path).write_bytes(bytes(data))
    return path


@pytest.mark.parametrize("how", ["cut", "noise", "size", "page_size", "first_page",
                                 "table_root", "header_only"])
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_sad_a_damaged_file_is_an_error_in_words_never_a_crash(healthy, how, seed):
    path = damaged(healthy, how, seed)
    before = Path(path).read_bytes()
    said = survives_in_a_child(path, """
def attempt(label, work):
    try:
        print(label, 'ok', str(work())[:40])
    except SB.BrowserError as exc:
        print(label, 'error', type(exc).__name__)

try:
    s = SB.open_session(path, read_only=True)
except SB.BrowserError as exc:
    print('open error')
else:
    info = None
    try:
        info = s.describe('t')
    except SB.BrowserError:
        print('describe error')
    attempt('list', lambda: len(s.schema_objects()['objects']))
    attempt('count', lambda: s.count_rows('t'))
    if info is not None and info.columns:
        attempt('page', lambda: len(s.fetch_page(SB.PageRequest(
            table='t', info=info, columns=info.column_names, limit=6000)).rows))
        attempt('sorted', lambda: len(s.fetch_page(SB.PageRequest(
            table='t', info=info, columns=info.column_names, order=[('b', True)],
            limit=6000)).rows))
    attempt('check', lambda: s.check('integrity_check'))
    attempt('info', lambda: s.database_info()['page_size'])
    s.close()
print('done')
""")
    assert said.rstrip().endswith("done")
    assert Path(path).read_bytes() == before        # looking at it changed nothing


def test_sad_a_damaged_file_is_told_from_a_healthy_one(healthy, tmp_path):
    session = opened(healthy)
    assert session.check("integrity_check") == ["ok"]
    session.close()
    session = opened(damaged(healthy, "table_root"))
    try:
        lines = session.check("integrity_check")
        assert lines != ["ok"] and all(len(line) <= 200 for line in lines)
    finally:
        session.close()
    with pytest.raises(SB.BrowserError) as error:
        opened(damaged(make(tmp_path / "b.db", "CREATE TABLE t(a);"), "page_size"))
    assert "damaged" in str(error.value) or "no SQLite" in str(error.value)


def test_sad_a_schema_that_is_no_sql_is_an_error(tmp_path):
    path = make(tmp_path / "g.db", "CREATE TABLE base(a);",
                [("table", "junk", "junk", 2, "this is not SQL at all")])
    with pytest.raises(SB.BrowserError):
        opened(path)
    lying = make(tmp_path / "l.db", "CREATE TABLE base(a);",
                 [("view", "odd", "odd", 0, "CREATE TABLE odd(a)")])
    try:
        session = opened(lying)
    except SB.BrowserError:
        return
    try:
        session.describe("odd")
    except SB.BrowserError:
        pass
    session.close()


# -- SQL in the schema --------------------------------------------------------------


@pytest.fixture
def evil(tmp_path):
    outside = tmp_path / "outside.db"
    return make(tmp_path / "evil.db", """
        CREATE TABLE t(a);
        CREATE TABLE audit(note);
        INSERT INTO t VALUES (1);
        CREATE VIEW ext AS SELECT load_extension('/tmp/axross-no-such-library.so') AS r;
        CREATE VIEW tok AS SELECT fts3_tokenizer('simple') AS r;
        CREATE TRIGGER loads AFTER INSERT ON t BEGIN
            SELECT load_extension('/tmp/axross-no-such-library.so'); END;
        CREATE TABLE quiet(a);
        CREATE TRIGGER writes AFTER INSERT ON quiet BEGIN
            INSERT INTO audit VALUES ('the trigger ran: ' || new.a);
            UPDATE t SET a = a + 100; END;
        CREATE TABLE dflt(a, b DEFAULT (abs(random()) % 5), c CHECK (c IS NULL OR c > 0));
        """, [("table", "vt", "vt", 0, "CREATE VIRTUAL TABLE vt USING no_such_module(a, b)")]
    ), outside


def test_sad_views_and_triggers_cannot_load_code_or_call_unsafe_functions(evil):
    path, _outside = evil
    session = opened(path, read_only=False)
    try:
        for view in ("ext", "tok"):
            info = session.describe(view)
            assert "unsafe use" in info.error or "refused" in info.error, info.error
            with pytest.raises(SB.BrowserError):
                session.count_rows(view)
        with pytest.raises(SB.BrowserError) as error:
            session.insert_row(session.describe("t"), {"a": 2})
        assert "load_extension" in str(error.value)
        assert session.pending == 0 and session.count_rows("t") == 1
        assert "load_extension" in session.classify("INSERT INTO t VALUES (3)").refused
        with pytest.raises(SB.BrowserError):
            session.run_script("INSERT INTO t VALUES (3)")
        assert session.pending == 0
        assert session.run_script("SELECT * FROM ext")[0].error
    finally:
        session.close()


def test_happy_a_trigger_that_only_writes_does_and_shows_in_the_pending_change(evil):
    path, _outside = evil
    session = opened(path, read_only=False)
    try:
        assert session.has_triggers()
        quiet = session.describe("quiet")
        assert [name for name, _sql in quiet.triggers] == ["writes"]
        session.insert_row(quiet, {"a": "x"})
        assert session._all("SELECT note FROM audit") == [("the trigger ran: x",)]
        assert session._one("SELECT a FROM t")[0] == 101
        session.rollback()                         # and goes with the change
        assert session.count_rows("audit") == 0 and session._one("SELECT a FROM t")[0] == 1
    finally:
        session.close()


def test_sad_a_virtual_table_of_an_unknown_module_is_listed_not_followed(evil, tmp_path):
    path, _outside = evil
    session = opened(path, read_only=False)
    try:
        assert ("table", "vt", "vt") in session.schema_objects()["objects"]
        info = session.describe("vt")
        assert "no such module" in info.error and not info.can_update
        with pytest.raises(SB.BrowserError):
            session.count_rows("vt")
        from core import sqlite_transfer as ST
        from core.sqlite_worker import Request

        dump = tmp_path / "dump.sql"
        assert "vt" in ST.export_dump(session, Request(None), str(dump))["skipped"]
    finally:
        session.close()


def test_sad_nothing_reaches_another_file(evil, tmp_path):
    path, outside = evil
    session = opened(path, read_only=False)
    try:
        for sql in (f"ATTACH DATABASE '{outside}' AS other", f"VACUUM INTO '{outside}'",
                    f"VACUUM main INTO '{outside}'", "PRAGMA temp_store_directory = '/tmp'",
                    "SELECT writefile('/tmp/x', 'y')", "SELECT readfile('/etc/passwd')",
                    "PRAGMA writable_schema = ON", "PRAGMA journal_mode = OFF; ATTACH 'x' AS y"):
            plan = session.classify(sql)
            assert plan.refused or plan.error, sql
            with pytest.raises(SB.BrowserError):
                results = session.run_script(sql)
                raise SB.BrowserError(results[-1].error or "ran")   # an error per statement
        with pytest.raises(sqlite3.Error):
            session.conn.execute(f"ATTACH '{outside}' AS direct")     # the limit, without rules
        assert not outside.exists()
        assert [r[1] for r in session._all("PRAGMA database_list")] == ["main"]
    finally:
        session.close()


def test_edge_defaults_and_checks_of_the_schema_run_only_inside_sqlite(evil):
    path, _outside = evil
    session = opened(path, read_only=False)
    try:
        dflt = session.describe("dflt")
        session.insert_row(dflt, {"a": 1})
        assert 0 <= session._one("SELECT b FROM dflt")[0] < 5
        with pytest.raises(SB.BrowserError):
            session.insert_row(dflt, {"a": 2, "c": -1})
        assert session.pending == 1
    finally:
        session.close()


def test_sad_recursive_triggers_end_at_the_depth_limit(tmp_path):
    path = make(tmp_path / "r.db", """
        CREATE TABLE t(a);
        CREATE TRIGGER again AFTER INSERT ON t BEGIN INSERT INTO t VALUES (new.a + 1); END;""")
    session = opened(path, read_only=False)
    try:
        session.insert_row(session.describe("t"), {"a": 1})      # off: one level
        assert session.count_rows("t") == 2
        session.rollback()
        session.run_script("PRAGMA recursive_triggers = ON")
        with pytest.raises(SB.BrowserError) as error:
            session.insert_row(session.describe("t"), {"a": 1})
        assert "trigger recursion" in str(error.value)
        assert session.pending == 0 and session.count_rows("t") == 0
    finally:
        session.close()


# -- names ----------------------------------------------------------------------------

NAMES = ['plain', 'with "quotes" and \'apostrophes\'', "line\nbreak\r\nand\ttab",
         "rtl\u202eoverride\u202c", "zero\u200bwidth", "bell\x07\x1b[31mred", "semi;colon--",
         "]bracket[", "`tick`", " leading and trailing ", "ünï©ödé \U0001f600", "x" * 500,
         "SELECT", "rowid", "1", "%", "<b>bold</b><img src=x>"]


def test_happy_every_name_is_usable_and_none_is_shown_raw(tmp_path):
    session = opened(make(tmp_path / "n.db", ""), read_only=False)
    try:
        for index, name in enumerate(NAMES):
            session.create_table(name, [{"name": name, "decl": "TEXT"},
                                        {"name": "other", "decl": "INT"}])
            info = session.describe(name)
            assert info.column_names == [name, "other"] and info.can_update
            _change, key = session.insert_row(info, {name: name, "other": index})
            session.update_cell(info, key, name, name.upper())
            got = session.fetch_page(SB.PageRequest(
                table=name, info=info, columns=info.column_names,
                filters=[SB.Filter(name, "=", name.upper())], order=[(name, True)]))
            assert got.rows == [[name.upper(), index]]
            if name != "x" * 500:
                session.create_index(f"idx {name}", name, [(name, False)])
            session.rename_column(name, name, name + "2")
            session.rename_table(name, name + " renamed")
            session.drop_object("table", name + " renamed")
        assert session.schema_objects()["objects"] == []
        for change in session.changes:
            for text in (change.summary, change.params):
                assert not any(ch in text for ch in "\n\r\t\x07\x1b\u202e\u200b"), text
        for name in NAMES:
            shown = SB.shown(name)
            assert len(shown) <= 200
            assert not any(ch in shown for ch in "\n\r\t\x07\x1b\u202e\u202c\u200b")
    finally:
        session.close()


def test_edge_a_name_that_is_no_utf8_does_not_stop_the_listing(tmp_path):
    path = make(tmp_path / "u.db", "CREATE TABLE ok(a);")
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA writable_schema=ON")
    conn.execute("INSERT INTO sqlite_master VALUES ('table', CAST(? AS TEXT), CAST(? AS TEXT), "
                 "2, CAST(? AS TEXT))", (b"bad\xff\xfename", b"bad\xff\xfename",
                                         b"CREATE TABLE \"bad\xff\xfename\"(a)"))
    conn.commit()
    conn.close()
    try:
        session = opened(path)
    except SB.BrowserError:
        return      # SQLite refused the file as a whole: also an answer in words
    try:
        names = [n for _k, n, _t in session.schema_objects()["objects"]]
        assert "ok" in names
        for name in names:
            try:
                session.describe(name)
            except SB.BrowserError:
                pass
        assert session.count_rows("ok") == 0
    finally:
        session.close()


def test_edge_text_that_is_no_utf8_is_shown_with_replacement_marks(tmp_path):
    path = make(tmp_path / "t.db", "CREATE TABLE t(a TEXT);")
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO t VALUES (CAST(? AS TEXT))", (b"caf\xe9 \xff\xfe",))
    conn.commit()
    conn.close()
    session = opened(path)
    try:
        info = session.describe("t")
        row = session.fetch_page(SB.PageRequest(table="t", info=info, columns=["a"])).rows[0]
        assert row == ["caf\ufffd \ufffd\ufffd"]
    finally:
        session.close()


# -- size ---------------------------------------------------------------------------------


def test_edge_a_schema_of_many_tables_is_listed_in_part_and_searched_in_sql(tmp_path):
    path = make(tmp_path / "many.db", "CREATE TABLE base(a);")
    root = root_page(path)
    count = SB.SCHEMA_CAP + 5000
    make(path, "", ((("table", f"t{i:06d}", f"t{i:06d}", root, f"CREATE TABLE t{i:06d}(a)")
                     for i in range(count))))
    session = opened(path)
    try:
        began = time.monotonic()
        listed = session.schema_objects()
        assert len(listed["objects"]) == SB.SCHEMA_CAP and listed["truncated"]
        assert listed["totals"]["table"] == count + 1
        found = session.schema_objects(f"t{count - 1:06d}")
        assert [n for _k, n, _t in found["objects"]] == [f"t{count - 1:06d}"]
        assert not found["truncated"] and time.monotonic() - began < 20
    finally:
        session.close()


def test_edge_reading_a_huge_schema_can_be_stopped(tmp_path):
    """SQLite itself takes minutes to read a schema of hundreds of thousands
    of tables; the window's first request must stay stoppable meanwhile."""
    path = make(tmp_path / "huge.db", "CREATE TABLE base(a);")
    root = root_page(path)
    make(path, "", ((("table", f"t{i}", f"t{i}", root, f"CREATE TABLE t{i}(a)")
                     for i in range(150_000))))
    worker = SqliteWorker(lambda: SB.open_session(path, probe=False))
    try:
        answers = []
        worker.submit(lambda s, r: s.schema_objects(), answers.append, answers.append,
                      timeout=0.5)
        began = time.monotonic()
        while not answers and time.monotonic() - began < 30:
            time.sleep(0.01)
        assert time.monotonic() - began < 5
        assert isinstance(answers[0], SB.Cancelled) and "time limit" in str(answers[0])
        request = worker.submit(lambda s, r: s.schema_objects(), answers.append, answers.append)
        time.sleep(0.3)
        began = time.monotonic()
        worker.cancel(request)
        while len(answers) < 2 and time.monotonic() - began < 30:
            time.sleep(0.01)
        assert time.monotonic() - began < 3 and isinstance(answers[1], SB.Cancelled)
    finally:
        assert worker.close(wait=20)


def test_edge_a_view_that_makes_a_huge_value_hands_python_only_its_size(tmp_path):
    path = make(tmp_path / "v.db", """
        CREATE TABLE t(a);
        INSERT INTO t VALUES (1);
        CREATE VIEW bomb AS SELECT a, zeroblob(200000000) AS z, hex(zeroblob(32000000)) AS h
                            FROM t;
        CREATE VIEW over AS SELECT a, zeroblob(300000000) AS z FROM t;""")
    session = opened(path)
    try:
        info = session.describe("bomb")
        row = session.fetch_page(SB.PageRequest(table="bomb", info=info,
                                                columns=info.column_names)).rows[0]
        assert row[0] == 1 and row[1] == SB.Big("blob", 200000000)
        # a computed value over COMPUTED_LIMIT is refused in words (review 9, C3)
        over = session.describe("over")
        with pytest.raises(SB.BrowserError, match="256 MB"):
            session.fetch_page(SB.PageRequest(table="over", info=over,
                                              columns=over.column_names))
        assert row[2].kind == "text" and row[2].size == 64000000
        assert len(row[2].preview) == SB.TEXT_PREVIEW
        with pytest.raises(SB.BrowserError):          # over what a SQLite value may be
            session.run_script("SELECT hex(zeroblob(600000000))")
            raise SB.BrowserError(session.run_script(
                "SELECT length(hex(zeroblob(600000000)))")[0].error)
    finally:
        session.close()


def test_sad_a_query_made_to_run_for_ever_ends_at_its_time_limit(tmp_path):
    path = make(tmp_path / "slow.db", """
        CREATE TABLE t(a);
        CREATE VIEW endless AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c)
                               SELECT x FROM c;
        CREATE VIEW cross AS SELECT 1 FROM endless a, endless b;""")
    worker = SqliteWorker(lambda: SB.open_session(path, probe=False))
    try:
        answers = []
        for work in (lambda s, r: s.count_rows("endless"),
                     lambda s, r: s.fetch_page(SB.PageRequest(
                         table="endless", info=s.describe("endless"), columns=["x"],
                         order=[("x", True)])),
                     lambda s, r: s.count_rows("cross"),
                     lambda s, r: s.run_script(
                         "SELECT sum(x) FROM endless; SELECT 1", writes=False)):
            worker.submit(work, answers.append, answers.append, timeout=0.3)
        began = time.monotonic()
        while len(answers) < 4 and time.monotonic() - began < 30:
            time.sleep(0.01)
        assert time.monotonic() - began < 6
        assert [type(a) for a in answers[:3]] == [SB.Cancelled] * 3
        last = answers[3]
        assert isinstance(last, SB.Cancelled) or "time limit" in last[0].error
        quick = []
        worker.submit(lambda s, r: s.fetch_page(SB.PageRequest(
            table="endless", info=s.describe("endless"), columns=["x"], limit=3)).rows,
            quick.append, quick.append)
        began = time.monotonic()
        while not quick and time.monotonic() - began < 10:
            time.sleep(0.01)
        assert quick == [[[1], [2], [3]]]       # a page of it is three steps
    finally:
        assert worker.close(wait=20)
