"""The engine of the SQLite browser: one database file, read and written.

ui.sqlite_browser shows a SQLite database - its tables, views, indexes and
triggers, their rows page by page, a SQL editor - and edits it. This module
is everything of that which is not a widget: opening a file defensively,
reading its schema, building the page queries, the edits and the structure
changes, and the pending transaction they collect in. No Qt here.

**One thread.** A :class:`Session` wraps one ``sqlite3`` connection and is
used by the one thread that opened it (core.sqlite_worker); only
:meth:`Session.interrupt` may be called from another.

**The file is hostile input.** A database from a server is data someone else
wrote: its schema holds SQL (views, triggers, defaults, CHECKs, generated
columns) that runs when the tables are read or written. :func:`open_session`
therefore

* never creates a file (``mode=ro`` or ``mode=rw``; ``immutable`` only when
  asked for), keeps memory mapping off and checks cell sizes
  (``cell_size_check``);
* sets ``trusted_schema=OFF``, so the schema's SQL may not call functions
  and virtual tables with side effects, leaves extension loading off, and -
  where Python's sqlite3 reaches it (``Connection.setconfig``, 3.12) - sets
  ``SQLITE_DBCONFIG_DEFENSIVE``;
* lowers the run-time limits (:data:`LIMITS`): SQL length, expression
  depth, trigger depth, variables, and no attached database at all;
* installs an authorizer (:class:`Guard`) that refuses ATTACH, DETACH,
  ``VACUUM INTO``, the pragmas that weaken the above, and - for the SQL a
  user types - transaction control and every pragma not on a list;
* installs a progress handler, through which every statement can be
  cancelled and has a time limit.

**Never a whole table.** A page query (:func:`page_sql`) reads a window of
rows and of columns, sorted and filtered by SQL, and never loads a large
value: a text or BLOB over :data:`CELL_CAP` bytes arrives as a :class:`Big`
(its storage class, its size, the start of a text) - for a BLOB without
SQLite reading its content at all.

**Nothing is committed until Commit.** The first change starts a transaction
(``BEGIN IMMEDIATE``, after the backup the caller asked for); every change is
a savepoint inside it and an entry of :attr:`Session.changes`. Commit ends
it, Revert rolls it back, Undo takes the last change back. Values are bound
as parameters, identifiers are quoted (:func:`quote_ident`), and a row is
addressed by its rowid or its primary key.
"""

from __future__ import annotations

import logging
import os
import re
import sqlite3
import stat
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import quote as _url_quote

from core.i18n import format_count, tr, tr_n

log = logging.getLogger(__name__)

#: The first 16 bytes of every SQLite 3 database file.
MAGIC = b"SQLite format 3\x00"
#: Names a double-click reads the header of (any file opens through Open With).
EXTENSIONS = (".sqlite", ".sqlite3", ".db", ".db3", ".sdb", ".s3db", ".sqlitedb", ".sl3")

#: A text or BLOB of more bytes than this is not loaded with its row.
CELL_CAP = 4096
#: Characters of a large text that come with its row.
TEXT_PREVIEW = 256
#: Columns of a table shown at once (the result set of SQLite holds 2000).
MAX_GRID_COLUMNS = 256
#: Rows of a statement that cannot be paged (a PRAGMA, EXPLAIN, RETURNING).
RESULT_CAP = 10_000
#: Objects of the schema listed at once (the tree asks for more by name).
SCHEMA_CAP = 20_000
#: Milliseconds SQLite waits for another program's lock before it gives up.
BUSY_MS = 1500
#: Views and triggers may lead into one another this deep (schema_depth).
MAX_SCHEMA_DEPTH = 64
#: Views and triggers whose SQL is read to measure that depth.
MAX_SCHEMA_SCAN = 50_000
#: Common table expressions one statement may hold (cte_count).
MAX_CTES = 200
#: Virtual-machine steps between two looks at Cancel and the time limit (a step
#: may be a function over 1 MB; Stop also interrupts at once).
PROGRESS_STEPS = 500

#: (limit name, value): the run-time limits of a connection. LENGTH and
#: COLUMN stay at what SQLite was built with - a value or a table over a
#: lowered limit could not be read at all.
LIMITS = (
    ("SQLITE_LIMIT_LENGTH", 1_000_000_000),
    ("SQLITE_LIMIT_SQL_LENGTH", 32 * 1024 * 1024),
    ("SQLITE_LIMIT_COLUMN", 2000),
    # the build's own: a schema deeper than a lowered limit made a valid file unopenable
    # (review 7, M9); the browser's own trees are balanced and stay shallow
    ("SQLITE_LIMIT_EXPR_DEPTH", 1000),
    ("SQLITE_LIMIT_COMPOUND_SELECT", 500),
    ("SQLITE_LIMIT_VDBE_OP", 25_000_000),
    ("SQLITE_LIMIT_FUNCTION_ARG", 127),
    ("SQLITE_LIMIT_ATTACHED", 0),
    ("SQLITE_LIMIT_LIKE_PATTERN_LENGTH", 50_000),
    ("SQLITE_LIMIT_VARIABLE_NUMBER", 32_766),
    ("SQLITE_LIMIT_TRIGGER_DEPTH", 100),
    ("SQLITE_LIMIT_WORKER_THREADS", 0),
)


class BrowserError(Exception):
    """What the browser refuses or cannot do, in words for its user."""


class Cancelled(BrowserError):
    """The request was cancelled, or ran into its time limit."""


class DatabaseLocked(BrowserError):
    """Another program holds the database; the same request can be tried again."""


class BackupFailed(BrowserError):
    """The backup before the first change could not be written."""


class FileReplaced(BrowserError):
    """The database file was replaced or moved on disk while it was open:
    what is written now would go into a file that is no longer there."""


class FileChanged(BrowserError):
    """A database opened ``immutable`` was written by another program since:
    what this session reads of it now could be torn (review 8, A3)."""


class RowChanged(BrowserError):
    """The row no longer holds what was read: another program changed or
    deleted it since (or it was never one row)."""


class TableChanged(RowChanged):
    """The table was changed, replaced or the schema changed since its
    rows were read: read it again (review 11, N-L7)."""


class HotJournal(BrowserError):
    """A rollback journal of an interrupted write lies beside the file;
    SQLite must roll it back - which needs write access - before the
    database can be read."""


class TransactionLost(BrowserError):
    """SQLite rolled the whole pending transaction back by itself - a
    statement that writes was stopped (``interrupt`` and the progress
    handler both end it that way), or the disk was full: every pending
    change is gone, not only the one that failed."""


# ---------------------------------------------------------------------------
# Names and literals
# ---------------------------------------------------------------------------


def is_sqlite_header(data: bytes) -> bool:
    """Whether *data* (the start of a file) is a SQLite 3 database's header."""
    return bytes(data[:16]) == MAGIC


def has_sqlite_name(name: str) -> bool:
    """Whether *name* ends as SQLite databases usually do."""
    return name.lower().endswith(EXTENSIONS)


def qualified(name: str) -> str:
    """*name* as a table of the database file: ``main."name"``. An unqualified
    name means a TEMP table of that name first - one made in the SQL editor
    took the file's table's place in the grid, at Commit and in Save a Copy
    (review 9, C1)."""
    return "main." + quote_ident(name)


def quote_ident(name: str) -> str:
    """*name* as an SQL identifier: in double quotes, its own doubled."""
    if not isinstance(name, str):
        raise BrowserError(tr("A name must be text."))
    if "\x00" in name:
        raise BrowserError(tr("A name cannot hold a NUL character."))
    return '"' + name.replace('"', '""') + '"'


def sql_literal(value) -> str:
    """*value* as an SQL literal - for a dump and for DEFAULT clauses, the
    places a parameter cannot stand. A text with a NUL is written in pieces
    joined by ``char(0)`` (SQL text ends at a NUL) - never as a cast of its
    bytes, which would be read in the wrong encoding by a UTF-16 database."""
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value != value:
            return "NULL"
        if value in (float("inf"), float("-inf")):
            return "9e999" if value > 0 else "-9e999"
        return repr(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "X'" + bytes(value).hex() + "'"
    text = str(value)
    if "\x00" in text:
        return "(" + text_literal(text) + ")"
    return "'" + text.replace("'", "''") + "'"


def text_literal(text: str) -> str:
    """*text* as an SQL expression of quoted pieces, a NUL as ``char(0)``,
    joined as a balanced tree (600 NULs in a row passed SQLite's expression
    depth as a chain - N14)."""
    pieces: list[str] = []
    for index, part in enumerate(text.split("\x00")):
        if index:
            pieces.append("char(0)")
        if part or not pieces:
            pieces.append("'" + part.replace("'", "''") + "'")
    return concat_tree(pieces)


def concat_tree(pieces: list[str]) -> str:
    """SQL expressions joined by ``||`` as a balanced tree (log depth)."""
    if not pieces:
        return "''"
    while len(pieces) > 1:
        pieces = [f"({pieces[i]} || {pieces[i + 1]})" if i + 1 < len(pieces) else pieces[i]
                  for i in range(0, len(pieces), 2)]
    return pieces[0]


#: The shapes a statement of the schema may have, by its type (sqlite_master.type).
_SCHEMA_SHAPES = {
    "table": (("CREATE", "TABLE"), ("CREATE", "VIRTUAL", "TABLE")),
    "index": (("CREATE", "INDEX"), ("CREATE", "UNIQUE", "INDEX")),
    "view": (("CREATE", "VIEW"),),
    "trigger": (("CREATE", "TRIGGER"),),
}


def schema_statement(sql, kind: str) -> str | None:
    """The CREATE statement of one schema object, made safe to run again -
    or None. A file's ``sqlite_master.sql`` is its author's text: SQLite
    reads its first statement and ignores what follows, and a hostile file
    hides an ATTACH, a VACUUM INTO, anything there (N1). Only exactly one
    statement, a CREATE of the object's own kind, passes."""
    if not isinstance(sql, str) or "\x00" in sql or kind not in _SCHEMA_SHAPES:
        return None
    statements = split_statements(sql)
    if len(statements) != 1:
        return None
    statement = statements[0]
    if not sqlite3.complete_statement(statement + "\n;"):
        return None
    words = _words(statement)[:3]
    if not any(words[:len(shape)] == list(shape) for shape in _SCHEMA_SHAPES[kind]):
        return None
    return statement


def shown(name) -> str:
    """A name from the database for a label: control, bidi and invisible
    characters as U+FFFD, line breaks as spaces, bounded."""
    from core.remote_name import sanitize_for_display

    text = "" if name is None else str(name)
    text = re.sub("[\r\n\x0b\x0c\x85\u2028\u2029\t]", " ", text[:400])
    text = sanitize_for_display(text)
    return text if len(text) <= 200 else text[:199] + "…"


_TYPE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_ ]{0,62}(\(\s*\d{1,9}\s*(,\s*\d{1,9}\s*)?\))?\Z")


#: Words that start a column constraint: "INT DEFAULT (1)" is no type.
_NOT_IN_A_TYPE = frozenset({"DEFAULT", "PRIMARY", "KEY", "NOT", "NULL", "UNIQUE", "CHECK",
                            "REFERENCES", "COLLATE", "GENERATED", "ALWAYS", "AS", "CONSTRAINT",
                            "ON", "AUTOINCREMENT"})


def check_type_name(decl: str) -> str:
    """A declared column type as it may stand in DDL: words, and one
    ``(n)`` or ``(n, m)``. Empty is SQLite's "no type"."""
    decl = (decl or "").strip()
    words = {w.upper() for w in re.split(r"[^A-Za-z_]+", decl)}
    if decl and (not _TYPE_NAME.match(decl) or words & _NOT_IN_A_TYPE):
        raise BrowserError(tr("'{type}' is no column type: letters, digits and spaces, "
                              "optionally a size as in VARCHAR(40).").format(type=shown(decl)))
    return decl


def affinity(decl: str) -> str:
    """The affinity SQLite gives a column declared *decl* (its five rules)."""
    upper = (decl or "").upper()
    if "INT" in upper:
        return "INTEGER"
    if "CHAR" in upper or "CLOB" in upper or "TEXT" in upper:
        return "TEXT"
    if "BLOB" in upper or not upper.strip():
        return "BLOB"
    if "REAL" in upper or "FLOA" in upper or "DOUB" in upper:
        return "REAL"
    return "NUMERIC"


_EXPECTED = {"INTEGER": ("integer",), "TEXT": ("text",), "REAL": ("real",),
             "NUMERIC": ("integer", "real")}


def storage_class(value) -> str:
    """The storage class of a value as it came from SQLite."""
    if value is None:
        return "null"
    if isinstance(value, Big):
        return value.kind
    if isinstance(value, bool) or isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "real"
    if isinstance(value, str):
        return "text"
    return "blob"


def unexpected_class(decl: str, value) -> bool:
    """Whether *value* is stored in another class than a column declared
    *decl* suggests (a text in an INTEGER column: SQLite stores it as it is)."""
    kind = storage_class(value)
    expected = _EXPECTED.get(affinity(decl))
    return kind != "null" and expected is not None and kind not in expected


# ---------------------------------------------------------------------------
# A small SQL lexer: statements, parameters, what a statement would do
# ---------------------------------------------------------------------------

_TOKEN = re.compile(
    r"""(?P<space>\s+)
      | (?P<comment>--[^\n]*|/\*)
      | (?P<string>'[^']*(?:''[^']*)*(?:'|\Z))
      | (?P<ident>"[^"]*(?:""[^"]*)*(?:"|\Z)|`[^`]*(?:``[^`]*)*(?:`|\Z)|\[[^\]]*(?:\]|\Z))
      | (?P<blob>[xX]'[0-9A-Fa-f]*')
      | (?P<number>(?:\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?|0[xX][0-9A-Fa-f]+))
      | (?P<param>\?\d*|[:@$][A-Za-z_][A-Za-z0-9_]*)
      | (?P<word>[A-Za-z_\u0080-\uffff][A-Za-z0-9_$\u0080-\uffff]*)
      | (?P<punct>.)
    """,
    re.VERBOSE | re.DOTALL,
)

KEYWORDS = frozenset("""
ABORT ACTION ADD AFTER ALL ALTER ALWAYS ANALYZE AND AS ASC ATTACH AUTOINCREMENT BEFORE BEGIN
BETWEEN BY CASCADE CASE CAST CHECK COLLATE COLUMN COMMIT CONFLICT CONSTRAINT CREATE CROSS
CURRENT CURRENT_DATE CURRENT_TIME CURRENT_TIMESTAMP DATABASE DEFAULT DEFERRABLE DEFERRED DELETE
DESC DETACH DISTINCT DO DROP EACH ELSE END ESCAPE EXCEPT EXCLUDE EXCLUSIVE EXISTS EXPLAIN FAIL
FILTER FIRST FOLLOWING FOR FOREIGN FROM FULL GENERATED GLOB GROUP GROUPS HAVING IF IGNORE
IMMEDIATE IN INDEX INDEXED INITIALLY INNER INSERT INSTEAD INTERSECT INTO IS ISNULL JOIN KEY
LAST LEFT LIKE LIMIT MATCH MATERIALIZED NATURAL NO NOT NOTHING NOTNULL NULL NULLS OF OFFSET ON
OR ORDER OTHERS OUTER OVER PARTITION PLAN PRAGMA PRECEDING PRIMARY QUERY RAISE RANGE RECURSIVE
REFERENCES REGEXP REINDEX RELEASE RENAME REPLACE RESTRICT RETURNING RIGHT ROLLBACK ROW ROWS
SAVEPOINT SELECT SET TABLE TEMP TEMPORARY THEN TIES TO TRANSACTION TRIGGER UNBOUNDED UNION
UNIQUE UPDATE USING VACUUM VALUES VIEW VIRTUAL WHEN WHERE WINDOW WITH WITHOUT STRICT ROWID
""".split())


#: Characters of a script tokenized between two hand-overs of Python's lock.
YIELD_EVERY_CHARS = 64 * 1024


def tokens(sql: str):
    """``(kind, text, start)`` for each token of *sql*; kinds: space,
    comment, string, ident, blob, number, param, word, punct.

    Linear in the length of the longest token (N3): the quoted forms are
    unrolled patterns, a block comment's end is found by ``str.find`` - a
    20 MB literal took the old alternation 5 seconds, Python's lock held
    all the while. A long script (on the worker) hands the lock on by hand
    every YIELD_EVERY_CHARS (M6)."""
    size = len(sql)
    long = size >= YIELD_EVERY_CHARS
    mark = YIELD_EVERY_CHARS
    pos = 0
    while pos < size:
        for found in _TOKEN.finditer(sql, pos):
            text = found.group()
            start = found.start()
            if text == "/*":
                end = sql.find("*/", start + 2)
                end = size if end < 0 else end + 2
                yield "comment", sql[start:end], start
                pos = end
                break           # on after the comment's end
            if long and start >= mark:
                mark = start + YIELD_EVERY_CHARS
                time.sleep(0)
            yield found.lastgroup, text, start
        else:
            return


def split_statements(sql: str) -> list[str]:
    """The statements of *sql*, each without its semicolon. A ``;`` inside a
    string, a comment or a trigger's body ends none (sqlite3.complete_statement
    decides)."""
    out: list[str] = []
    start = 0
    for kind, text, pos in tokens(sql):
        if kind == "punct" and text == ";":
            piece = sql[start:pos + 1]
            if sqlite3.complete_statement(piece):
                if _has_words(piece):
                    out.append(piece[:-1].strip())
                start = pos + 1
    tail = sql[start:]
    if _has_words(tail):
        out.append(tail.strip())
    return out


def _has_words(sql: str) -> bool:
    return any(kind not in ("space", "comment") and text != ";" for kind, text, _pos in tokens(sql))


def _words(sql: str) -> list[str]:
    """The upper-cased bare words and punctuation of *sql*, strings, quoted
    names and comments left out - what a statement's shape is read from."""
    out = []
    for kind, text, _pos in tokens(sql):
        if kind == "word":
            out.append(text.upper())
        elif kind == "punct":
            out.append(text)
        elif kind in ("string", "ident", "blob", "number", "param"):
            out.append("?")
    return out


def main_verb(sql: str) -> str:
    """The statement's verb after any WITH clause: SELECT, VALUES, INSERT,
    UPDATE, DELETE, REPLACE - or its first word."""
    depth, seen_with = 0, False
    for kind, text, _pos in tokens(sql[:200_000]):
        if kind in ("space", "comment"):
            continue
        if kind == "punct":
            depth += text == "("
            depth -= text == ")"
            continue
        if kind != "word":
            continue
        word = text.upper()
        if not seen_with:
            if word != "WITH":
                return word
            seen_with = True
            continue
        if depth == 0 and word in ("SELECT", "VALUES", "INSERT", "UPDATE", "DELETE", "REPLACE"):
            return word
    return "WITH"


def first_keyword(sql: str) -> str:
    words = _words(sql)
    return words[0] if words else ""


def parameters(sql: str) -> list[str]:
    """The parameters of *sql* in order, each once: ``?`` (every one its
    own), ``?3``, ``:name``, ``@name``, ``$name``."""
    seen: list[str] = []
    for kind, text, _pos in tokens(sql):
        if kind == "param" and (text == "?" or text not in seen):
            seen.append(text)
    return seen


def placeholder_binding(sql: str):
    """NULL for every parameter of *sql* - to prepare a statement without
    running it (Python's sqlite3 counts the bindings before SQLite sees
    the statement)."""
    names = parameters(sql)
    named = [n for n in names if n[0] in ":@$"]
    plain = sum(1 for n in names if n == "?")
    numbered = [int(n[1:]) for n in names if n[0] == "?" and len(n) > 1]
    if named and not plain and not numbered:
        return {n[1:]: None for n in named}
    return [None] * max([plain + len(named)] + numbered)


def lacks_where(sql: str) -> bool:
    """Whether *sql* is a DELETE or UPDATE of every row: no WHERE of its own
    (one inside brackets belongs to a subquery)."""
    words = _words(sql)
    while words and words[0] == "WITH":
        # WITH name AS (...) [, ...] DELETE ...: skip to the statement itself
        depth, index = 0, 1
        while index < len(words):
            if words[index] == "(":
                depth += 1
            elif words[index] == ")":
                depth -= 1
            elif depth == 0 and words[index] in ("DELETE", "UPDATE", "INSERT", "SELECT", "REPLACE"):
                break
            index += 1
        words = words[index:]
    if not words or words[0] not in ("DELETE", "UPDATE"):
        return False
    depth = 0
    for word in words:
        if word == "(":
            depth += 1
        elif word == ")":
            depth -= 1
        elif word == "WHERE" and depth == 0:
            return False
    return True


def _named(sql: str) -> set[str]:
    """Every name *sql* might mean, lower-cased: its bare words, its quoted
    names and - SQLite takes them for names in places - its strings."""
    out = set()
    for kind, text, _pos in tokens(sql):
        if kind == "word":
            out.add(text.lower())
        elif kind == "ident":
            body = text[1:-1] if len(text) >= 2 else ""
            out.add((body.replace('""', '"') if text[0] == '"' else
                     body.replace("``", "`") if text[0] == "`" else body).lower())
        elif kind == "string":
            out.add(text[1:-1].replace("''", "'").lower())
    return out


def cte_count(sql: str) -> int:
    """How many common table expressions (``name AS (...)`` after WITH)
    *sql* holds. SQLite resolves a chain of them by recursion: 30,000, each
    selecting from the one before, overflow its stack (seen with 3.40) -
    and 10,000 take seconds to prepare."""
    count, seen_with, after_as = 0, False, False
    for kind, text, _pos in tokens(sql):
        if kind in ("space", "comment"):
            continue
        if kind == "word":
            upper = text.upper()
            if upper == "WITH":
                seen_with = True
            if upper == "AS":
                after_as = True
                continue
            if after_as and upper in ("NOT", "MATERIALIZED"):
                continue
        elif kind == "punct" and text == "(" and after_as and seen_with:
            count += 1
        after_as = False
    return count


def check_cte_count(sql: str) -> None:
    if len(sql) > 15 * MAX_CTES and cte_count(sql) > MAX_CTES:
        raise BrowserError(tr(
            "A statement with more than {max} common table expressions (WITH … AS) is not "
            "run here: SQLite follows them by recursion and a long chain overflows its "
            "stack.").format(max=MAX_CTES))


def judge_pragma(statement: str) -> tuple[str, bool]:
    """``(refused, writes)`` of one PRAGMA statement, by its words - the
    authorizer's rules, without preparing it (N12). *refused* is the reason
    ("" when it may run), *writes* whether it changes the file."""
    words = [(kind, text) for kind, text, _pos in tokens(statement)
             if kind not in ("space", "comment")]
    index = 1
    if len(words) > 3 and words[2] == ("punct", "."):
        index = 3                                    # PRAGMA main.name
    if index >= len(words):
        return "", False
    name = words[index][1].strip('"`[]').lower()
    rest = words[index + 1:]
    value = None
    if rest and rest[0][1] in ("=", "("):
        value = "".join(text for _kind, text in rest[1:] if text != ")").strip().strip("'\"")
    if name in DENIED_PRAGMAS:
        return tr("PRAGMA {name} is refused here: it would take a protection away.").format(
            name=shown(name)), False
    if value is not None and name in ("journal_mode", "synchronous"):
        safe = SAFE_JOURNAL_MODES if name == "journal_mode" else SAFE_SYNCHRONOUS
        if value.lower() not in safe:
            return tr(
                "PRAGMA {name} = {value} is refused here: it gives up atomic commit – "
                "changed pages could reach the file before Commit, and Revert or a "
                "crash would leave them there.").format(name=shown(name),
                                                         value=shown(value)), False
    if value is None or name in ARG_READ_PRAGMAS:
        if name not in READ_PRAGMAS:
            return tr("PRAGMA {name} is not run from the editor.").format(name=shown(name)), False
        return "", False
    if name not in SET_PRAGMAS:
        return tr("PRAGMA {name} is not run from the editor.").format(name=shown(name)), False
    return "", name in STORED_PRAGMAS


def _referenced(sql: str) -> set[str]:
    """The tables a CREATE TABLE's foreign keys point to (the name after
    each REFERENCES), lower-cased."""
    out, after = set(), False
    for kind, text, _pos in tokens(sql):
        if kind in ("space", "comment"):
            continue
        if after:
            out |= _named(text)
        after = kind == "word" and text.upper() == "REFERENCES"
    return out


def schema_depth(objects) -> int:
    """How deep the views, triggers and foreign keys of a schema lead into
    one another.

    *objects*: ``(type, name, table, sql)`` of every view, every trigger
    and every table that declares a foreign key. A view leads to the views
    it names; a table or view with triggers to whatever those triggers
    name; a table to the tables that reference it (ON DELETE / ON UPDATE
    actions are triggers inside SQLite). SQLite follows such a chain by
    recursion when it prepares a statement - 30,000 views each selecting
    from the next, 20,000 triggers each writing the next table, or 30,000
    tables each cascading into the next overflow its stack and end the
    program (seen with SQLite 3.40; SQLITE_LIMIT_TRIGGER_DEPTH counts only
    when the statement runs). The answer is the longest chain, counted
    generously: a view's or trigger's word, quoted name or string that is
    the name of another such object counts as a reference to it.
    """
    leads: dict[str, set[str]] = {}
    named_by: dict[str, set[str]] = {}
    for kind, name, table, sql in objects:
        if not isinstance(sql, str):
            continue
        if kind == "table":
            if isinstance(name, str):
                child = name.lower()
                leads.setdefault(child, set())
                for parent in _referenced(sql) - {child}:
                    leads.setdefault(parent, set()).add(child)
            continue
        node = name if kind == "view" else table
        if isinstance(node, str):
            leads.setdefault(node.lower(), set())
            named_by.setdefault(node.lower(), set()).update(_named(sql))
    for node, named in named_by.items():
        named.discard(node)
        leads[node].update(other for other in named if other in leads)
    depth: dict[str, int] = {}
    for start in leads:
        if start in depth:
            continue
        stack = [(start, iter(leads[start]))]
        on_path = {start}
        while stack:
            node, rest = stack[-1]
            for other in rest:
                if other in depth or other in on_path:
                    continue          # known already, or a circle (SQLite refuses those)
                on_path.add(other)
                stack.append((other, iter(leads[other])))
                break
            else:
                stack.pop()
                on_path.discard(node)
                depth[node] = 1 + max((depth.get(o, 0) for o in leads[node]), default=0)
    return max(depth.values(), default=0)


# ---------------------------------------------------------------------------
# The authorizer and the progress handler
# ---------------------------------------------------------------------------

#: Pragmas no statement may run: each takes a protection away or names a file.
DENIED_PRAGMAS = frozenset({
    "writable_schema", "trusted_schema", "temp_store_directory", "data_store_directory",
    "cell_size_check", "mmap_size", "ignore_check_constraints", "query_only", "key", "rekey",
    "lock_proxy_file", "locking_mode", "read_uncommitted",
})
#: Pragmas the SQL editor may read.
READ_PRAGMAS = frozenset({
    "application_id", "auto_vacuum", "automatic_index", "busy_timeout", "cache_size",
    "case_sensitive_like", "collation_list", "compile_options", "data_version", "database_list",
    "defer_foreign_keys", "encoding", "foreign_key_check", "foreign_key_list", "foreign_keys",
    "freelist_count", "function_list", "index_info", "index_list", "index_xinfo",
    "integrity_check", "journal_mode", "journal_size_limit", "max_page_count", "module_list",
    "page_count", "page_size", "pragma_list", "quick_check", "recursive_triggers",
    "reverse_unordered_selects", "schema_version", "secure_delete", "synchronous", "table_info",
    "table_list", "table_xinfo", "temp_store", "user_version", "wal_autocheckpoint",
})
#: Pragmas the SQL editor may set: each is a change of the database or of
#: how its statements are read, none takes a protection away.
SET_PRAGMAS = frozenset({
    "application_id", "user_version", "auto_vacuum", "case_sensitive_like", "defer_foreign_keys",
    "foreign_keys", "journal_mode", "recursive_triggers", "reverse_unordered_selects",
    "secure_delete", "synchronous",
})
#: The journal modes a change may run with: each keeps commit atomic and
#: Revert complete. OFF and MEMORY do not - SQLite then writes changed pages
#: into the file before Commit, and Revert or a crash leaves them there.
SAFE_JOURNAL_MODES = frozenset({"delete", "truncate", "persist", "wal"})
#: The synchronous levels allowed (OFF hands a commit to the disk's cache).
SAFE_SYNCHRONOUS = frozenset({"normal", "full", "extra", "1", "2", "3"})
#: Pragmas whose argument names what they read (``table_info(t)``), not a setting.
ARG_READ_PRAGMAS = frozenset({
    "table_info", "table_xinfo", "index_info", "index_xinfo", "index_list", "foreign_key_list",
    "foreign_key_check", "integrity_check", "quick_check", "table_list",
})
#: Pragmas whose setting is written into the file.
STORED_PRAGMAS = frozenset({"application_id", "user_version", "auto_vacuum", "journal_mode"})
#: Functions no statement may call.
DENIED_FUNCTIONS = frozenset({"load_extension", "fts3_tokenizer", "readfile", "writefile",
                              "edit", "zipfile"})

_WRITE_ACTIONS = {
    getattr(sqlite3, name): name[7:].replace("_", " ")
    for name in (
        "SQLITE_INSERT", "SQLITE_UPDATE", "SQLITE_DELETE", "SQLITE_CREATE_INDEX",
        "SQLITE_CREATE_TABLE", "SQLITE_CREATE_TRIGGER", "SQLITE_CREATE_VIEW",
        "SQLITE_CREATE_VTABLE", "SQLITE_DROP_INDEX", "SQLITE_DROP_TABLE", "SQLITE_DROP_TRIGGER",
        "SQLITE_DROP_VIEW", "SQLITE_DROP_VTABLE", "SQLITE_ALTER_TABLE", "SQLITE_REINDEX",
        "SQLITE_ANALYZE",
    )
}
_DROP_ACTIONS = {sqlite3.SQLITE_DROP_INDEX: "index", sqlite3.SQLITE_DROP_TABLE: "table",
                 sqlite3.SQLITE_DROP_TRIGGER: "trigger", sqlite3.SQLITE_DROP_VIEW: "view",
                 sqlite3.SQLITE_DROP_VTABLE: "table"}
_TEMP_CREATES = frozenset(getattr(sqlite3, name) for name in (
    "SQLITE_CREATE_TEMP_TABLE", "SQLITE_CREATE_TEMP_INDEX", "SQLITE_CREATE_TEMP_TRIGGER",
    "SQLITE_CREATE_TEMP_VIEW", "SQLITE_DROP_TEMP_TABLE", "SQLITE_DROP_TEMP_INDEX",
    "SQLITE_DROP_TEMP_TRIGGER", "SQLITE_DROP_TEMP_VIEW"))
_ROW_ACTIONS = frozenset({sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE})
#: What makes a table or view: of the file, or temporary.
_SHADOWING = frozenset(getattr(sqlite3, name) for name in (
    "SQLITE_CREATE_TABLE", "SQLITE_CREATE_VIEW", "SQLITE_CREATE_VTABLE",
    "SQLITE_CREATE_TEMP_TABLE", "SQLITE_CREATE_TEMP_VIEW"))


#: Statements a Stop never keeps from running: they end a transaction or a
#: savepoint (the clean-up after it), or begin one that the next statement fills.
_UNSTOPPED = frozenset({"BEGIN", "SAVEPOINT", "RELEASE", "ROLLBACK", "END"})


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def fold(name: str) -> str:
    """*name* as SQLite compares names: ASCII letters folded, no others - "Ä"
    and "ä" are two names to it (review 11, N-L3)."""
    return name.translate(_ASCII_LOWER)


def is_write(action, arg1, dbname) -> bool:
    """Whether an authorizer call means the database file is changed.

    The temporary schema is not the file. The one exemption is what a
    table-valued pragma (``pragma_table_info('t')``) reports while it is
    prepared: an UPDATE of ``main.sqlite_master`` that never happens -
    sqlite_master is not written without writable_schema, which is refused.
    It is told by what SQLite reports, never by a table's name alone: a file
    may hold a real table named ``sqlite_temp_master`` in main, and a DELETE
    of it went straight into the file (review 8, A2)."""
    if action not in _WRITE_ACTIONS or dbname == "temp":
        return False
    return not (action == sqlite3.SQLITE_UPDATE and dbname == "main"
                and arg1 in ("sqlite_master", "sqlite_schema"))


class Guard:
    """The authorizer and the progress handler of one connection.

    *trusted* is set by the session around its own statements (which need
    BEGIN, SAVEPOINT and pragmas the editor may not run); what the schema's
    SQL does while such a statement runs is still held to the rules that
    never bend. *record* collects what a statement would do while it is
    prepared (:meth:`Session.classify`).
    """

    def __init__(self) -> None:
        self.trusted = 0
        self.record: list | None = None
        self.refused = ""
        self.deadline: float | None = None
        self.cancelled = None  # a callable: True once the request was cancelled
        #: ``report(done, total, text)`` of the running request (its headway).
        self.report = None
        self.stopped_by = ""
        #: A script read as one that changes nothing runs with this set: a
        #: statement that would change the database after all is refused, so
        #: it can never be committed by itself outside the pending transaction.
        self.reads_only = False
        #: The database is open read-only: a change of it is refused in words
        #: (the temporary schema stays writable: mode=ro keeps the file safe).
        self.read_only = False
        #: An EXPLAIN is prepared: its statement is only shown, never run.
        self.explaining = False
        #: The lower-case names of the tables and views of the file and of the
        #: temporary schema (Session._names): neither may take the other's name.
        self.main_names: frozenset = frozenset()
        self.temp_names: frozenset = frozenset()
        #: SQLite's length limit while it is lowered for computed values (computing).
        self.value_limit = 0
        #: ``sqlite3_memory_used`` (memory_meter): None where it cannot be read;
        #: and how many reads (:class:`reading`) have its memory watched now.
        self.meter = None
        self.watched = 0

    def authorize(self, action, arg1, arg2, dbname, source) -> int:
        try:
            return self._authorize(action, arg1, arg2, dbname, source)
        except Exception:  # noqa: BLE001 - an exception here would let the statement through
            return sqlite3.SQLITE_DENY

    def _authorize(self, action, arg1, arg2, dbname, source) -> int:
        if self.record is not None:
            self.record.append((action, arg1, arg2, dbname, source))
        if action in (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH):
            self.refused = tr("Other database files are not attached here (ATTACH, DETACH and "
                              "VACUUM INTO are refused).")
            return sqlite3.SQLITE_DENY
        writes = not self.explaining and is_write(action, arg1, dbname)
        if not self.trusted and action == sqlite3.SQLITE_ALTER_TABLE and "temp" in (
                arg1, dbname):
            # a TEMP table renamed to a name of the file would hide that table (C1)
            self.refused = tr("A temporary table is not altered here: make a new one "
                              "instead.")
            return sqlite3.SQLITE_DENY
        if not self.trusted and action in _SHADOWING:
            # a TEMP table or view named like one of the file takes its place for every
            # unqualified name - the grid's, at Commit, in a copy (review 9, C1)
            temp = action in _TEMP_CREATES or dbname == "temp"
            name = fold(arg1 or "")
            if name.startswith("sqlite_"):
                # SQLite's own tables (a TEMP AUTOINCREMENT's sqlite_sequence, ANALYZE
                # temp's sqlite_stat1) are its own business: axross reads main's by name
                # (review 10, L3)
                pass
            elif temp and name in self.main_names:
                self.refused = tr("A temporary table or view of that name would hide the "
                                  "table {name} of the file: choose another name.").format(
                                      name=shown(arg1))
                return sqlite3.SQLITE_DENY
            elif not temp and name in self.temp_names:
                self.refused = tr("A temporary table or view of that name exists: drop it "
                                  "first (DROP TABLE temp.{name}), or choose another "
                                  "name.").format(name=quote_ident(arg1))
                return sqlite3.SQLITE_DENY
        if self.read_only and not self.trusted and (
                writes or (action == sqlite3.SQLITE_PRAGMA and arg2 is not None
                           and (arg1 or "").lower() in STORED_PRAGMAS)):
            self.refused = tr("The database is open read-only.")
            return sqlite3.SQLITE_DENY
        if self.reads_only and not self.trusted and (
                writes or (action == sqlite3.SQLITE_PRAGMA and arg2 is not None
                           and (arg1 or "").lower() in STORED_PRAGMAS)):
            self.refused = tr("This statement would change the database, but the script was "
                              "read as one that does not; it was not run.")
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_FUNCTION:
            if (arg2 or "").lower() in DENIED_FUNCTIONS:
                self.refused = tr("The function {name}() is refused here.").format(
                    name=shown(arg2))
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_PRAGMA:
            name = (arg1 or "").lower()
            if arg2 is not None and name in ("journal_mode", "synchronous"):
                value = str(arg2).strip().strip("'\"").lower()
                safe = SAFE_JOURNAL_MODES if name == "journal_mode" else SAFE_SYNCHRONOUS
                if value not in safe:
                    self.refused = tr(
                        "PRAGMA {name} = {value} is refused here: it gives up atomic commit – "
                        "changed pages could reach the file before Commit, and Revert or a "
                        "crash would leave them there.").format(name=shown(name),
                                                                 value=shown(value))
                    return sqlite3.SQLITE_DENY
            if name in DENIED_PRAGMAS and not (self.trusted and source is None
                                               and name in ("query_only", "cell_size_check",
                                                            "trusted_schema", "mmap_size",
                                                            "ignore_check_constraints")):
                self.refused = tr("PRAGMA {name} is refused here: it would take a protection "
                                  "away.").format(name=shown(name))
                return sqlite3.SQLITE_DENY
            if self.trusted and source is None:
                return sqlite3.SQLITE_OK
            allowed = READ_PRAGMAS if arg2 is None or name in ARG_READ_PRAGMAS else SET_PRAGMAS
            if name not in allowed:
                self.refused = tr("PRAGMA {name} is not run from the editor.").format(
                    name=shown(name))
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        if action in (sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_SAVEPOINT) and not self.trusted:
            self.refused = tr("Transactions are not ended from the editor: every change waits "
                              "for Commit or Revert.")
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    def progress(self) -> int:
        """Non-zero stops the running statement: cancelled, or out of time."""
        cancelled = self.cancelled
        if cancelled is not None and cancelled():
            self.stopped_by = "cancel"
            return 1
        if self.deadline is not None and time.monotonic() > self.deadline:
            self.stopped_by = "time"
            return 1
        return 0


# ---------------------------------------------------------------------------
# What a database holds
# ---------------------------------------------------------------------------


@dataclass
class Column:
    cid: int
    name: str
    decl: str
    notnull: bool
    default: str | None
    pk: int          # 0, or its place in the primary key
    hidden: int      # 0 normal, 1 hidden (virtual table), 2 / 3 generated

    @property
    def generated(self) -> bool:
        return self.hidden in (2, 3)


@dataclass
class ForeignKey:
    id: int
    table: str
    columns: list[str]
    parent_columns: list[str | None]
    on_update: str
    on_delete: str


@dataclass
class Index:
    name: str
    unique: bool
    origin: str      # c (CREATE INDEX), u (UNIQUE), pk
    partial: bool
    columns: list[str | None]   # None: an expression


@dataclass
class TableInfo:
    """One table or view as the browser reads and edits it."""

    name: str
    kind: str = "table"                 # table, view, virtual, shadow
    sql: str = ""
    columns: list[Column] = field(default_factory=list)
    without_rowid: bool = False
    strict: bool = False
    rowid: str | None = None            # the name the rowid answers to
    key: list[str] = field(default_factory=list)   # what addresses a row
    key_is_rowid: bool = False
    foreign_keys: list[ForeignKey] = field(default_factory=list)
    indexes: list[Index] = field(default_factory=list)
    triggers: list[tuple[str, str]] = field(default_factory=list)   # name, sql
    can_insert: bool = False
    can_update: bool = False
    can_delete: bool = False
    read_only_reason: str = ""
    error: str = ""
    #: Its b-tree's first page (0 for a view): a row's identity names it too, as two
    #: tables that swapped their names have the same name (review 10, S4).
    rootpage: int = 0
    #: The schema's version when it was read: a table made anew under its name and on
    #: its page (auto_vacuum hands pages out again) is told apart only by this
    #: (review 11, N-L7).
    schema_version: int = -1

    @property
    def column_names(self) -> list[str]:
        return [c.name for c in self.columns]

    def column(self, name: str) -> Column | None:
        return next((c for c in self.columns if c.name == name), None)

    @property
    def integer_primary_key(self) -> str | None:
        """The column that is the rowid (INTEGER PRIMARY KEY), if any."""
        if self.without_rowid or self.kind != "table":
            return None
        pk = [c for c in self.columns if c.pk]
        if len(pk) == 1 and pk[0].decl.strip().upper() == "INTEGER" \
                and not _primary_key_desc(self.sql, pk[0].name):
            return pk[0].name
        return None


def _primary_key_desc(sql: str, column: str) -> bool:
    """Whether *sql* (a CREATE TABLE) declares *column* ``INTEGER PRIMARY
    KEY DESC`` - which SQLite does not make the rowid (review 7, L2)."""
    if not isinstance(sql, str) or "DESC" not in sql.upper():
        return False
    words = [(kind, text) for kind, text, _pos in tokens(sql[:200_000])
             if kind not in ("space", "comment")]
    target = column.lower()
    for index, (kind, text) in enumerate(words):
        name = text.strip('"`[]').lower() if kind in ("ident", "word") else None
        if name != target:
            continue
        run = [t.upper() for _k, t in words[index + 1:index + 5]]
        if run == ["INTEGER", "PRIMARY", "KEY", "DESC"]:
            return True
    for index in range(len(words) - 2):      # PRIMARY KEY (col DESC) as a table constraint
        if [t.upper() for _k, t in words[index:index + 2]] == ["PRIMARY", "KEY"] \
                and words[index + 2][1] == "(":
            inner = [t for _k, t in words[index + 3:index + 6]]
            if len(inner) >= 3 and inner[0].strip('"`[]').lower() == target \
                    and inner[1].upper() == "DESC" and inner[2] == ")":
                return True
    return False


class Big:
    """A value too large to come with its row: its storage class (``text``
    or ``blob``), its size in bytes and, of a text, its first characters."""

    __slots__ = ("kind", "size", "preview")

    def __init__(self, kind: str, size: int, preview: str = "") -> None:
        self.kind, self.size, self.preview = kind, int(size), preview

    def __repr__(self) -> str:
        return f"Big({self.kind}, {self.size})"

    def __eq__(self, other) -> bool:
        return (isinstance(other, Big) and (self.kind, self.size, self.preview)
                == (other.kind, other.size, other.preview))

    __hash__ = None


@dataclass
class Filter:
    """One column's condition. *op*: contains, =, <>, <, <=, >, >=, null, notnull."""

    column: str
    op: str
    value: object = None


_COMPARISONS = ("<>", "!=", "<=", ">=", "=", "<", ">")


def parse_filter(column: str, text: str, decl: str = "") -> Filter | None:
    """What a filter cell's *text* asks of *column*: ``abc`` contains,
    ``=abc`` ``<>abc`` ``<5`` ``<=5`` ``>5`` ``>=5`` compares, ``NULL`` and
    ``!NULL`` test for NULL, ``=`` alone is the empty text. A number is
    compared as a number, ``='5'`` as the text."""
    raw = text.strip()
    if not raw:
        return None
    upper = raw.upper()
    if upper in ("NULL", "=NULL", "IS NULL"):
        return Filter(column, "null")
    if upper in ("!NULL", "<>NULL", "!=NULL", "NOT NULL", "IS NOT NULL"):
        return Filter(column, "notnull")
    for op in _COMPARISONS:
        if raw.startswith(op):
            return Filter(column, "<>" if op == "!=" else op,
                          _typed(raw[len(op):].strip(), affinity(decl) if decl else ""))
    return Filter(column, "contains", raw)


def _typed(text: str, kind: str = ""):
    """A typed-in value: an integer or a real when it reads as one, the
    text between quotes as that text, else the text. A column of TEXT
    affinity keeps the text (``=007`` found nothing as 7); an integer is one
    whatever its digits while it fits 64 bits (19 digits became a real:
    review 7, L4)."""
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if kind == "TEXT":
        return text
    if re.fullmatch(r"[+-]?[0-9]+", text) and -(2 ** 63) <= int(text) < 2 ** 63:
        return int(text)
    if re.fullmatch(r"[+-]?(\d+\.\d*|\.\d+|\d+)([eE][+-]?\d+)?", text):
        return float(text)
    return text


def and_tree(parts: list[str]) -> str:
    """*parts* joined by AND as a balanced tree, ``((a AND b) AND (c AND
    d))``: its depth grows with the logarithm of their number. SQLite builds
    ``a AND b AND c …`` left-deep, and a row of 400 columns passed the
    expression depth the browser allows (N6)."""
    if not parts:
        return "1"
    while len(parts) > 1:
        parts = [f"({parts[i]} AND {parts[i + 1]})" if i + 1 < len(parts) else parts[i]
                 for i in range(0, len(parts), 2)]
    return parts[0]


def filter_sql(filters: list[Filter]) -> tuple[str, list]:
    """``(" WHERE ...", parameters)`` for *filters* ("" when there are none)."""
    parts, params = [], []
    for flt in filters:
        col = quote_ident(flt.column)
        if flt.op == "null":
            parts.append(f"{col} IS NULL")
        elif flt.op == "notnull":
            parts.append(f"{col} IS NOT NULL")
        elif flt.op == "contains":
            pattern = str(flt.value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            parts.append(f"{col} LIKE ? ESCAPE '\\'")
            params.append(f"%{pattern}%")
        elif flt.op in ("=", "<>", "<", "<=", ">", ">="):
            parts.append(f"{col} {flt.op} ?")
            params.append(flt.value)
        else:
            raise BrowserError(tr("Unknown filter."))
    return (" WHERE " + " AND ".join(parts), params) if parts else ("", params)


@dataclass
class PageRequest:
    """One window of rows. Either *table* (with its *info*) or *sql* - a
    statement that can stand in a subquery."""

    table: str | None = None
    info: TableInfo | None = None
    sql: str | None = None
    params: object = ()
    columns: list[str] = field(default_factory=list)   # the column window
    filters: list[Filter] = field(default_factory=list)
    order: list[tuple[str, bool]] = field(default_factory=list)   # column, descending
    #: Rows from this key on (default order only): "go to rowid", and where
    #: the window goes on after its last row.
    start_key: tuple | None = None
    start_after: bool = False
    offset: int = 0
    limit: int = 200
    #: A statement's result columns in all (*columns* are its first ones): its page
    #: names them by place (:func:`by_place`); 0 when not known.
    width: int = 0


@dataclass
class Page:
    columns: list[str]
    rows: list[list]
    keys: list[tuple | None]
    more: bool                 # there are rows after these
    seconds: float = 0.0
    #: The table's or view's other columns, read with each row (:attr:`extras`)
    #: so that an edit can name the whole row it read (:func:`page_extras`).
    extra_columns: list[str] = field(default_factory=list)
    extras: list[list] = field(default_factory=list)


def _guarded(col: str, cap: int = CELL_CAP, preview: int = TEXT_PREVIEW) -> tuple[str, str]:
    """Two expressions for the column *col* (quoted): its value unless it is
    a large text or BLOB, and what was left out (a BLOB's size, a text's
    negative size, NULL when nothing was). ``typeof`` and ``length`` of a
    BLOB read its header only, so a large BLOB costs nothing."""
    cap, preview = int(cap), int(preview)
    value = (f"CASE typeof({col}) WHEN 'blob' THEN CASE WHEN length({col})>{cap} THEN NULL "
             f"ELSE {col} END WHEN 'text' THEN CASE WHEN length(CAST({col} AS BLOB))>{cap} "
             f"THEN substr({col},1,{preview}) ELSE {col} END ELSE {col} END")
    left = (f"CASE typeof({col}) WHEN 'blob' THEN CASE WHEN length({col})>{cap} THEN "
            f"length({col}) END WHEN 'text' THEN CASE WHEN length(CAST({col} AS BLOB))>{cap} "
            f"THEN -length(CAST({col} AS BLOB)) END END")
    return value, left


#: A result column's name longer than this is written once in a page's SQL.
LONG_NAME = 256
#: Result columns a page may use (SQLite's default build allows 2000).
MAX_RESULT_COLUMNS = 1990


def _computed_column(info: "TableInfo", column: str) -> bool:
    """Whether reading *column* of *info* computes its value: a VIRTUAL
    generated column, or a view's."""
    col = info.column(column)
    return info.kind == "view" or (col is not None and col.hidden == 2)


def _computes(info: "TableInfo") -> bool:
    """Whether reading *info*'s rows computes values: a VIRTUAL generated
    column is computed at every read, as a view's are (hidden 2; a STORED
    one, 3, is stored) - bounded as a view's (review 11, N-M3)."""
    return any(column.hidden == 2 for column in info.columns)


def page_extras(req: PageRequest) -> list[str]:
    """The columns of a table or view a page reads besides its window - so
    that an edit names the whole row it was read as (a view's row has no key
    but its values; any row may have been changed by another program since).
    As many as fit SQLite's result columns, each read as a cell is."""
    info = req.info
    if req.table is None or info is None:
        return []
    shown = set(req.columns)
    extra = [c.name for c in info.columns if c.hidden != 1 and c.name not in shown]
    room = (MAX_RESULT_COLUMNS - len(info.key) - 2 * len(req.columns)) // 2
    return extra[:max(0, room)]


def placeable(sql: str | None, width: int) -> bool:
    """Whether :func:`by_place` may wrap *sql*: its width is known, and its
    one WITH more keeps a statement at the limit of common table
    expressions (check_cte_count) under it."""
    return bool(sql) and width > 0 and not (
        len(sql) > 15 * MAX_CTES - 40 and cte_count(sql) >= MAX_CTES)


def by_place(sql: str, width: int) -> tuple[str, list[str]]:
    """``(source, names)``: the statement *sql* as a subquery whose *width*
    columns are named by their place - SQLite names repeated result names
    ``id:1``…``id:4`` and then ``id:<random>``, drawn anew at every prepare,
    so a page that named them read a string literal of that name instead
    (review 12, N12-L1)."""
    table = "_axross_result"
    while table in sql.lower():
        table += "_"
    names = [f"_c{i}" for i in range(width)]
    return (f'(WITH "{table}"({", ".join(names)}) AS (\n{sql}\n) SELECT * FROM "{table}")',
            names)


def page_sql(req: PageRequest, *, literal: bool = False) -> tuple[str, list, int]:
    """``(sql, parameters, number of key columns)`` of the page *req* asks for
    (*literal*: LIMIT and OFFSET written as numbers, for a statement with
    named parameters)."""
    if not req.columns:
        raise BrowserError(tr("Nothing to show: no columns."))
    if len(req.columns) > MAX_GRID_COLUMNS:
        raise BrowserError(tr("At most {n} columns are shown at once.").format(n=MAX_GRID_COLUMNS))
    params: list = []
    key: list[str] = []
    view = False
    if req.table is not None:
        source = qualified(req.table)
        info = req.info
        if info is not None and info.key:
            key = [k if info.key_is_rowid else quote_ident(k) for k in info.key]
        view = info is not None and info.kind == "view"
    else:
        source = f"(\n{req.sql}\n)"
        if isinstance(req.params, dict):
            raise BrowserError("named parameters are bound by the caller")  # pragma: no cover
        params.extend(req.params or ())
    names = req.columns + page_extras(req)
    filters, ordering = list(req.filters), list(req.order or ())
    if req.table is None and req.width >= len(names) and placeable(req.sql, req.width) and all(
            f.column in names for f in filters) and all(n in names for n, _d in ordering):
        # the statement's columns by their place: the window is its first columns
        source, places = by_place(req.sql, req.width)
        alias: dict[str, str] = {}
        for index, name in enumerate(names):
            alias.setdefault(name, places[index])
        names = places[:len(names)]
        filters = [Filter(alias[f.column], f.op, f.value) for f in filters]
        ordering = [(alias[n], d) for n, d in ordering]
    elif req.table is None and any(len(n) > LONG_NAME for n in names):
        # a result column named by a long expression (SELECT length('<30 MB>')): each name
        # is written once, as an alias, never once per use - the page's SQL was 390 MB and
        # held the window 0.9 s (review 5, M6)
        used = list(dict.fromkeys(names + [f.column for f in filters]
                                  + [n for n, _d in ordering]))
        alias = {n: f"_c{i}" for i, n in enumerate(used)}
        inner = ", ".join(f"{quote_ident(n)} AS {quote_ident(a)}" for n, a in alias.items())
        source = f"(SELECT {inner} FROM {source})"
        names = [alias[n] for n in names]
        filters = [Filter(alias[f.column], f.op, f.value) for f in filters]
        ordering = [(alias[n], d) for n, d in ordering]
    select = list(key)
    for name in names:
        select.extend(_guarded(quote_ident(name)))
    where, where_params = filter_sql(filters)
    params.extend(where_params)
    order = ""
    if ordering:
        order = " ORDER BY " + ", ".join(
            f"{quote_ident(name)}{' DESC' if desc else ''}" for name, desc in ordering)
        if key:
            order += ", " + ", ".join(key)
    elif key:
        order = " ORDER BY " + ", ".join(key)
        if req.start_key is not None:
            if len(req.start_key) != len(key):
                raise BrowserError(tr("That key does not fit this table."))
            op = ">" if req.start_after else ">="
            cond = (f"({', '.join(key)}) {op} ({', '.join('?' * len(key))})"
                    if len(key) > 1 else f"{key[0]} {op} ?")
            where = f"{where} AND {cond}" if where else f" WHERE {cond}"
            params.extend(req.start_key)
    limit, offset = int(req.limit) + 1, max(0, int(req.offset))
    page = f"LIMIT {limit} OFFSET {offset}" if literal else "LIMIT ? OFFSET ?"
    if view or req.table is None:
        # A view's or a statement's row is made once and then looked at: the filter, the
        # order and the page are inside, where SQLite flattens a view and uses its indexes,
        # and the looks of _guarded (about ten per column) are outside, on the subquery's
        # values - flattened, each look computed the expression again (review 7, M6; a
        # statement of the SQL editor too: review 9, L2). Its OFFSET keeps the subquery
        # whole. (A filtered computed column is computed once more for the filter: review
        # 9, L1.) The page went through a whole-view subquery before, which read every
        # row of the view (review 8, A4).
        sql = f"SELECT {', '.join(select)} FROM (SELECT * FROM {source}{where}{order} {page})"
    else:
        sql = f"SELECT {', '.join(select)} FROM {source}{where}{order} {page}"
    if not literal:
        params.extend((limit, offset))
    return sql, params, len(key)


def _cells(raw: tuple, nkey: int, ncols: int) -> list:
    out = []
    for index in range(ncols):
        value = raw[nkey + 2 * index]
        left = raw[nkey + 2 * index + 1]
        if left is None:
            out.append(value)
        elif left < 0:
            out.append(Big("text", -left, value or ""))
        else:
            out.append(Big("blob", left))
    return out


#: Bytes of a statement's rows kept for the result list (not the last statement's,
#: which is paged): past it the list ends there, said as cut.
RESULT_BYTES = 32 * 1024 * 1024


def _nothing():
    from contextlib import nullcontext

    return nullcontext()


def _bounded_rows(cursor) -> tuple[list, bool]:
    """The rows of *cursor* for a result list: one at a time, each value
    clipped at once, at most RESULT_CAP rows and RESULT_BYTES."""
    rows: list = []
    held = 0
    while True:
        raw = cursor.fetchone()
        if raw is None:
            return rows, False
        if len(rows) >= RESULT_CAP or held > RESULT_BYTES:
            return rows, True
        cells = [clip(v) for v in raw]
        held += sum(len(c) if isinstance(c, (str, bytes)) else 16 for c in cells)
        rows.append(cells)


def clip(value):
    """A value fetched whole, as a page would have brought it."""
    if isinstance(value, str) and len(value) > CELL_CAP // 4:
        size = len(value.encode("utf-8", "replace"))
        if size > CELL_CAP:
            return Big("text", size, value[:TEXT_PREVIEW])
    elif isinstance(value, (bytes, bytearray)) and len(value) > CELL_CAP:
        return Big("blob", len(value))
    return value


# ---------------------------------------------------------------------------
# Changes
# ---------------------------------------------------------------------------


@dataclass
class Change:
    """One entry of the pending transaction."""

    number: int
    kind: str           # update, insert, delete, structure, sql, import
    target: str         # the table, or "" for a script
    summary: str        # one line for the list
    sql: str            # the statement(s) as run, parameters as ?
    params: str = ""    # the bound values, shortened
    rows: int = 0       # rows it changed, where SQLite says
    #: The statements that changed something, with their values: (sql, params) -
    #: what :func:`replay_script` writes out when SQLite drops the transaction.
    replay: list = field(default_factory=list)
    #: False when some of it cannot be written as a script (a file loaded into a
    #: cell, a CSV import, a value over REPLAY_VALUE_CAP).
    replay_complete: bool = True


#: A value is kept for :func:`replay_script` only up to this many bytes or characters.
REPLAY_VALUE_CAP = 1 << 20
#: Statements a change's replay keeps at most (a script of 100,000 statements).
REPLAY_STATEMENTS = 10_000
_NOT_REPLAYED = frozenset({"SAVEPOINT", "RELEASE", "ROLLBACK", "SELECT", "VALUES", "PRAGMA",
                           "BEGIN", "COMMIT", "END", "EXPLAIN", "ANALYZE", ""})


def head_word(sql: str) -> str:
    """The first word of *sql*, upper-cased ("" for none) - read token by
    token, never the whole of a long statement."""
    for kind, text, _pos in tokens(sql):
        if kind in ("space", "comment"):
            continue
        return text.upper() if kind == "word" else ""
    return ""


def bound_sql(sql: str, params) -> str:
    """*sql* with its parameters written as literals (:func:`sql_literal`):
    ``?`` in order, ``?N`` by number, ``:name`` / ``@name`` / ``$name`` by
    name."""
    positional = list(params) if not isinstance(params, dict) else []
    named = params if isinstance(params, dict) else {}
    out, last, index = [], 0, 0
    for kind, text, pos in tokens(sql):
        if kind != "param":
            continue
        if text == "?":
            value = positional[index] if index < len(positional) else None
            index += 1
        elif text[0] == "?":
            number = int(text[1:])
            value = positional[number - 1] if 0 < number <= len(positional) else None
        else:
            value = named.get(text[1:])
        out.append(sql[last:pos])
        out.append(sql_literal(value))
        last = pos + len(text)
    out.append(sql[last:])
    return "".join(out)


def replay_script(changes: list) -> str:
    """The pending *changes* as a script with their values written out -
    run again, it makes them again (each row still only where it holds what
    was read). For when SQLite rolled them back at Commit: a full disk
    (review 4, L5). "" when none can be written."""
    out = []
    for change in changes:
        if not change.replay and change.replay_complete:
            continue
        out.append(f"-- {change.number}. {shown(change.summary)}")
        if not change.replay_complete:
            out.append("-- " + tr("(not all of this change can be written as a script – a "
                                  "file loaded into a cell, a CSV import or a very large "
                                  "value: do that part again)"))
        for sql, params in change.replay:
            out.append(bound_sql(sql, params).rstrip().rstrip(";") + ";")
    if not out:
        return ""
    head = "-- " + tr("The changes that were pending, as a script. Run it, then Commit.")
    return head + "\n" + "\n".join(out) + "\n"


@dataclass
class ScriptPlan:
    """What a script would do, read before it runs."""

    statements: list[str]
    writes: bool = False                # some statement changes the database
    unknown: int = 0                    # statements that could not be read ahead
    drops: list[str] = field(default_factory=list)       # "table x", "index y"
    unfiltered: list[str] = field(default_factory=list)  # DELETE / UPDATE of every row
    triggers: bool = False              # the database has triggers
    temp_writes: bool = False           # it writes the temporary schema (not the file)
    refused: str = ""                   # the first statement the rules refuse
    error: str = ""                     # the first syntax error


@dataclass
class StatementResult:
    sql: str
    seconds: float = 0.0
    rows_changed: int = -1
    #: Columns of a result that are more than were read (its first MAX_GRID_COLUMNS).
    columns_total: int = 0
    message: str = ""
    error: str = ""
    columns: list[str] | None = None    # of a result fetched whole
    rows: list[list] | None = None
    truncated: bool = False
    pageable: bool = False              # the grid pages it as a subquery
    bound: object = ()                  # the parameters it ran with


def _short(value, limit: int = 60) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"BLOB ({len(value)} B)"
    text = shown(value if isinstance(value, str) else repr(value))
    if isinstance(value, str):
        text = "'" + text + "'"
    return text if len(text) <= limit else text[:limit - 1] + "…"


# ---------------------------------------------------------------------------
# Structure
# ---------------------------------------------------------------------------


def column_definition(name: str, decl: str = "", *, notnull: bool = False,
                      default=None, has_default: bool = False, unique: bool = False,
                      primary_key: bool = False) -> str:
    """One column of CREATE TABLE / ADD COLUMN; *default* a value, written
    as a literal."""
    parts = [quote_ident(name)]
    decl = check_type_name(decl)
    if decl:
        parts.append(decl)
    if primary_key:
        parts.append("PRIMARY KEY")
    if notnull:
        parts.append("NOT NULL")
    if unique:
        parts.append("UNIQUE")
    if has_default:
        parts.append("DEFAULT " + sql_literal(default))
    return " ".join(parts)

def create_table_sql(name: str, columns: list[dict], *, without_rowid: bool = False,
                     strict: bool = False) -> str:
    """The CREATE TABLE for *columns* (dicts of :meth:`column_definition`'s
    arguments). Several primary-key columns become one table constraint."""
    if not name.strip():
        raise BrowserError(tr("The table needs a name."))
    if name.lower().startswith("sqlite_"):
        raise BrowserError(tr("Names starting with sqlite_ are SQLite's own."))
    if not columns:
        raise BrowserError(tr("A table needs at least one column."))
    seen = set()
    for col in columns:
        lowered = str(col.get("name", "")).lower()
        if not lowered.strip():
            raise BrowserError(tr("Every column needs a name."))
        if lowered in seen:
            raise BrowserError(tr("Two columns have the same name: {name}").format(
                name=shown(col["name"])))
        seen.add(lowered)
    pk = [c["name"] for c in columns if c.get("primary_key")]
    defs = []
    for col in columns:
        spec = dict(col)
        if len(pk) > 1:
            spec["primary_key"] = False
        defs.append("  " + column_definition(**spec))
    if len(pk) > 1:
        defs.append("  PRIMARY KEY (" + ", ".join(quote_ident(n) for n in pk) + ")")
    if without_rowid and not pk:
        raise BrowserError(tr("A table WITHOUT ROWID needs a primary key."))
    options = [o for o, on in (("WITHOUT ROWID", without_rowid), ("STRICT", strict)) if on]
    return (f"CREATE TABLE {quote_ident(name)} (\n" + ",\n".join(defs) + "\n)"
            + (" " + ", ".join(options) if options else ""))


# ---------------------------------------------------------------------------
# Opening
# ---------------------------------------------------------------------------


def database_uri(path: str, *, read_only: bool, immutable: bool = False) -> str:
    """The ``file:`` URI that opens *path* without ever creating it (a new
    database is made empty first, core.local_fs.create_private_file)."""
    uri = "file:" + _url_quote(os.path.abspath(path), safe="/") + (
        "?mode=ro" if read_only else "?mode=rw")
    if immutable:
        uri += "&immutable=1"
    return uri


def sidecars(path: str) -> dict[str, int]:
    """The journal files beside the local database *path* and their sizes:
    ``-journal`` (a rollback journal), ``-wal`` and ``-shm`` (write-ahead
    log); a missing one is left out."""
    found = {}
    for suffix in ("-journal", "-wal", "-shm"):
        try:
            found[suffix] = os.stat(path + suffix).st_size
        except OSError:
            continue
    return found


def read_header(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(100)


def hardening(conn: sqlite3.Connection, guard: Guard, *, read_only: bool) -> dict:
    """Apply the defensive settings to *conn*; what is in force, by name."""
    report: dict = {"sqlite": sqlite3.sqlite_version}
    conn.set_authorizer(guard.authorize)
    conn.set_progress_handler(guard.progress, PROGRESS_STEPS)
    report["authorizer"] = True
    try:
        conn.enable_load_extension(False)
        report["load_extension"] = "off"
    except (AttributeError, sqlite3.Error):
        report["load_extension"] = "not built in"
    limits = {}
    if hasattr(conn, "setlimit"):
        for name, value in LIMITS:
            code = getattr(sqlite3, name, None)
            if code is None:
                continue
            conn.setlimit(code, value)
            limits[name[len("SQLITE_LIMIT_"):].lower()] = conn.getlimit(code)
    report["limits"] = limits
    defensive = False
    if hasattr(conn, "setconfig") and hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE"):
        try:
            conn.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            defensive = bool(conn.getconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE))
        except sqlite3.Error as exc:
            log.info("SQLITE_DBCONFIG_DEFENSIVE could not be set: %s", exc)
    report["defensive"] = defensive
    guard.trusted += 1
    try:
        conn.execute(f"PRAGMA busy_timeout={BUSY_MS}")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA cell_size_check=ON")
        conn.execute("PRAGMA mmap_size=0")
        conn.execute("PRAGMA foreign_keys=ON")
        # no process-wide heap limit: an "out of memory" from SQLite rolls the whole open
        # transaction back, even from a SELECT, and the limit held for every other SQLite
        # user of axross as well (review 8, A1, A7). A read of this connection is watched
        # instead (_MemoryWatch) and stopped as a Stop is: a stopped read keeps the
        # pending transaction.
        guard.meter = memory_meter()
        report["memory_watch"] = MEMORY_BUDGET if guard.meter is not None else 0
        guard.read_only = read_only
        row = conn.execute("PRAGMA trusted_schema").fetchone()
        report["trusted_schema"] = "off" if row is not None and not row[0] else "not supported"
    finally:
        guard.trusted -= 1
    return report


def file_identity(path: str) -> tuple[int, int] | None:
    """(device, inode) of the local file *path*; None when it is not there."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


#: The database files this process has open, by (device, inode): one
#: [owner, writable] per session. Save a Copy and Export never rename over one
#: (review 5, H1); a second writing window of one file is told (L3).
_OPEN: dict[tuple, list] = {}
_OPEN_LOCK = threading.Lock()


def _count_open(identity, entry: list, step: int) -> None:
    if identity is None:
        return
    with _OPEN_LOCK:
        entries = _OPEN.setdefault(identity, [])
        if step > 0:
            entries.append(entry)
        elif entry in entries:
            entries.remove(entry)
        if not entries:
            _OPEN.pop(identity, None)


def open_here(path: str, *, but=None) -> str:
    """Whether a session of this process has the file *path* open: "write",
    "read" or "" - by device and inode, so another name of the same file
    (a link, ``./``) counts too; sessions of the owner *but* (a window
    opening the file anew) are left out. Looks at the file system: not for
    the GUI thread."""
    identity = file_identity(path)
    with _OPEN_LOCK:
        entries = [e for e in _OPEN.get(identity, ()) if but is None or e[0] is not but] \
            if identity is not None else []
    if not entries:
        return ""
    return "write" if any(writable for _owner, writable in entries) else "read"


#: The most memory SQLite may hold in this process while a read of the browser runs
#: (a page, a count, a statement of the editor that changes nothing): past it, the read is
#: stopped (_MemoryWatch). Room for a value of SQLite's 1 GB length limit read twice.
MEMORY_BUDGET = 3 * 1024 * 1024 * 1024
#: Bytes of changed pages a pending change of a rollback-journal database keeps
#: in memory before SQLite writes some into the file (PRAGMA cache_spill).
SPILL_BYTES = 256 * 1024 * 1024


def _out_of_memory() -> str:
    """SQLite itself had no memory left (SQLITE_NOMEM, Python's MemoryError)."""
    return tr("SQLite ran out of memory: the statement was stopped.")


def _over_budget() -> str:
    return tr("This read needed more memory than SQLite may hold here ({limit}): it was "
              "stopped. Nothing was changed by it.").format(
                  limit=f"{MEMORY_BUDGET // (1024 * 1024)} MB")


_METER: list = []


def memory_meter():
    """``sqlite3_memory_used()`` of the SQLite library this Python runs - the
    bytes SQLite holds now, in all of the process - or None where it cannot be
    reached (then nothing is watched)."""
    if _METER:
        return _METER[0]
    meter = None
    try:
        import ctypes
        import _sqlite3

        names = [_sqlite3.__file__]
        if os.name == "nt":
            names.append("sqlite3")       # the DLL the module was linked with
        for name in names:
            try:
                function = ctypes.CDLL(name).sqlite3_memory_used
            except (OSError, AttributeError):
                continue
            function.restype, function.argtypes = ctypes.c_int64, []
            if function() > 0:            # a connection is open: a library that counts
                meter = function
                break
    except (ImportError, AttributeError, OSError) as exc:  # pragma: no cover - platform
        log.info("SQLite's memory use cannot be read here: %s", exc)
    _METER.append(meter)
    return meter


def _file_state(path: str) -> tuple | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_size, st.st_mtime_ns)


def _log_state(path: str) -> tuple:
    """What tells that another program writes the database *path*: the
    file's size, time and inode, and whether a ``-wal`` or ``-shm`` is
    beside it (a writer of a WAL database makes both before anything else)."""
    try:
        st = os.stat(path)
        state: tuple = (st.st_size, st.st_mtime_ns, st.st_ino, st.st_dev)
        if not stat.S_ISREG(st.st_mode):
            return state + ("not a regular file",)     # never opened: a FIFO blocks
        with open(path, "rb") as fh:
            # the file change counter (offsets 24-28), written by every commit that
            # reaches the file: a coarse mtime misses a rewrite (review 10, S3)
            state += (fh.read(28)[24:28],)
    except OSError:
        state = ()
    for suffix in ("-wal", "-shm"):
        try:
            st = os.stat(path + suffix)
            # (a writer in locking_mode=EXCLUSIVE makes no -shm; its frames grow the
            # -wal - review 9, S-c; a restarted log of the same size has new salts in its
            # header, bytes 12-24 - review 10, S3)
            head = b""
            if suffix == "-wal" and stat.S_ISREG(st.st_mode):
                with open(path + suffix, "rb") as fh:
                    head = fh.read(24)[12:24]
            elif not stat.S_ISREG(st.st_mode):
                head = b"not a regular file"            # never opened (review 11, N-L4)
            state += ((st.st_size, st.st_mtime_ns, head),)
        except OSError:
            state += (None,)
    return state


def _wal_header(header: bytes) -> bool:
    return len(header) >= 20 and header[18] == 2


def remove_own_logs(path: str) -> bool:
    """Let SQLite itself remove the empty ``-wal`` and the ``-shm`` that a
    read-only look at the WAL database *path* made beside it: a short
    connection that may write (``query_only``: it changes nothing) is
    opened and closed - the last connection to close takes the database
    file's EXCLUSIVE lock, as SQLite always does, and only then removes
    both. Another program, or another connection of this process, that
    holds the file keeps them where they are. Removing them by hand,
    under a lock on the ``-shm`` alone, could unlink a log another program
    had just opened, and its commit was lost (review 9, C4).

    Nothing happens when the log holds frames (another program's commit,
    never folded into the file from here) or the file cannot be written.
    True when both are gone."""
    if open_here(path):
        return False
    try:
        if os.path.getsize(path + "-wal") != 0:
            return False
    except FileNotFoundError:
        return not os.path.exists(path + "-shm")
    except OSError:
        return False
    try:
        conn, guard, _report = connect(path, read_only=False, timeout=0)
    except (BrowserError, sqlite3.Error):
        return False          # not writable here: SQLite keeps them, as for any reader
    try:
        with trusted(guard):
            conn.execute("PRAGMA busy_timeout=0")     # never waits (review 10, L6)
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA schema_version").fetchone()     # joins the log
    except sqlite3.Error as exc:
        log.info("the logs of %s were left: %s", path, exc)
    finally:
        try:
            conn.close()
        except sqlite3.Error:
            pass
    return not os.path.exists(path + "-wal") and not os.path.exists(path + "-shm")


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def connect(path: str, *, read_only: bool = True, immutable: bool = False,
            timeout: float = BUSY_MS / 1000) -> tuple[sqlite3.Connection, "Guard", dict]:
    """THE way the SQLite browser opens a database - the session's, the
    backup's and the rescue copy's target, the working copy's recovery:
    every connection gets the protections of :func:`hardening` (the
    authorizer, the limits, ``trusted_schema=OFF``, no extensions, the
    progress handler) before it runs a single statement. No other module of
    the browser calls ``sqlite3.connect`` (tests/test_sqlite_review2.py
    looks). Returns ``(connection, its Guard, what is in force)``."""
    guard = Guard()
    try:
        conn = sqlite3.connect(
            database_uri(path, read_only=read_only, immutable=immutable), uri=True,
            isolation_level=None, timeout=timeout,
            # no statement cache: a statement taken from it is not prepared again, and the
            # authorizer - which reads what a script would do - is asked only at a prepare
            cached_statements=0)
    except sqlite3.Error as exc:
        raise BrowserError(tr("The database cannot be opened: {error}").format(error=exc)) from exc
    conn.text_factory = _decode
    try:
        report = hardening(conn, guard, read_only=read_only)
    except BaseException:
        conn.close()
        raise
    return conn, guard, report


class trusted:  # noqa: N801 - a context manager, used like a function
    """``with trusted(guard):`` - the browser's own statements (pragmas it
    sets, its transactions) under the rules that never bend."""

    def __init__(self, guard: "Guard") -> None:
        self.guard = guard

    def __enter__(self):
        self.guard.trusted += 1
        return self.guard

    def __exit__(self, *exc) -> None:
        self.guard.trusted -= 1


class _MemoryWatch:
    """One thread for the process that looks at SQLite's memory while a
    browser's read runs (:class:`reading`) and stops that read once SQLite
    holds more than MEMORY_BUDGET. A thread, not the progress handler: a
    view's few rows of computed huge values are made in fewer VM steps than
    the handler waits for. An interrupted read keeps the open transaction;
    SQLite's own "out of memory" would roll it back - so there is no heap
    limit, which held for every SQLite user of the process (review 8, A1, A7)."""

    POLL = 0.02

    def __init__(self) -> None:
        self._wake = threading.Condition(threading.Lock())
        self._reads: dict[int, tuple] = {}
        self._thread: threading.Thread | None = None

    def add(self, guard: "Guard", conn: sqlite3.Connection) -> None:
        with self._wake:
            self._reads[id(guard)] = (guard, conn)
            if self._thread is None:
                self._thread = threading.Thread(target=self._loop, name="sqlite-memory-watch",
                                                daemon=True)
                self._thread.start()
            self._wake.notify()

    def remove(self, guard: "Guard") -> None:
        with self._wake:          # never an interrupt after the read was let go
            self._reads.pop(id(guard), None)
            if guard.stopped_by == "memory":
                guard.stopped_by = ""

    def _loop(self) -> None:
        while True:
            with self._wake:
                while not self._reads:
                    self._wake.wait()
                over = False
                for guard, conn in list(self._reads.values()):
                    meter = guard.meter
                    if meter is None:
                        continue
                    if over or meter() > MEMORY_BUDGET:
                        over = True
                        guard.stopped_by = "memory"
                        try:
                            conn.interrupt()
                        except sqlite3.Error:
                            pass
                self._wake.wait(self.POLL)


_WATCH = _MemoryWatch()


#: The longest value a view, a statement of the SQL editor or the count or export of
#: one may make or read (SQLITE_LIMIT_LENGTH, on this connection, while it runs): one
#: row of computed values is made whole before a Stop or the memory watch can stop
#: it, so its size is bounded by this times its columns (review 9, C3). A table's own
#: rows are read at SQLite's full length (1 GB).
COMPUTED_LIMIT = 256 * 1024 * 1024


class computing:  # noqa: N801 - a context manager, used like a function
    """``with computing(session):`` - SQLite's length limit lowered to
    COMPUTED_LIMIT on the session's connection while computed values are
    read; put back after."""

    def __init__(self, session: "Session") -> None:
        self.session = session
        self.before: int | None = None

    def __enter__(self):
        conn, guard = self.session.conn, self.session.guard
        if hasattr(conn, "setlimit") and not guard.value_limit:
            self.before = conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, COMPUTED_LIMIT)
            guard.value_limit = COMPUTED_LIMIT
        return self.session

    def __exit__(self, *exc) -> None:
        if self.before is not None:
            self.session.conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, self.before)
            self.session.guard.value_limit = 0


class reading:  # noqa: N801 - a context manager, used like a function
    """``with reading(session):`` - a read whose memory is watched: past
    MEMORY_BUDGET it is stopped (:class:`_MemoryWatch`). Only reads: a
    write stopped in its middle makes SQLite roll back the whole
    transaction."""

    def __init__(self, session: "Session") -> None:
        self.session = session

    def __enter__(self):
        guard = self.session.guard
        guard.watched += 1
        if guard.watched == 1 and guard.meter is not None:
            _WATCH.add(guard, self.session.conn)
        return self.session

    def __exit__(self, *exc) -> None:
        guard = self.session.guard
        guard.watched -= 1
        if guard.watched == 0 and guard.meter is not None:
            _WATCH.remove(guard)


def irregular_beside(path: str, suffixes=("", "-journal", "-wal", "-shm")) -> str | None:
    """The name of the first of *path*'s files (the database, its journal,
    its WAL and shared memory) that is there and no regular file - a FIFO,
    a device, a folder: SQLite would block opening it, or read what no
    database is. ``os.stat`` never opens a file, so this never blocks."""
    for suffix in suffixes:
        try:
            mode = os.stat(path + suffix).st_mode
        except OSError:
            continue
        if not stat.S_ISREG(mode):
            return os.path.basename(path + suffix)
    return None


def open_session(path: str, *, read_only: bool = True, immutable: bool = False,
                 probe: bool = True, owner=None) -> "Session":
    """Open the local database file *path*. BrowserError when it is no
    SQLite database or cannot be opened. With *probe* off the schema is not
    read here: the caller runs :meth:`Session.probe` where it can be
    stopped (core.sqlite_worker - SQLite takes minutes to read a schema of
    hundreds of thousands of tables)."""
    # a FIFO, a device or a folder by the database's name, or its journal's: opening it
    # would block or read what no database is (review 11, N-L4)
    odd = irregular_beside(path)
    if odd is not None:
        raise BrowserError(tr("{name} is no regular file (a pipe, a device, a folder): "
                              "the database is not opened.").format(name=shown(odd)))
    try:
        header = read_header(path)
    except OSError as exc:
        raise BrowserError(tr("The file cannot be read: {error}").format(
            error=exc.strerror or exc)) from exc
    if len(header) and not is_sqlite_header(header):
        raise BrowserError(tr("This is no SQLite database: the file does not start with the "
                              "SQLite 3 header."))
    # a read-only open of a WAL database makes a -wal and a -shm when none are there:
    # they are removed again at close, when nobody uses them (remove_own_logs)
    own_logs = (read_only and not immutable and _wal_header(header)
                and not os.path.exists(path + "-wal") and not os.path.exists(path + "-shm"))
    conn, guard, report = connect(path, read_only=read_only, immutable=immutable)
    session = None
    try:
        session = Session(conn, guard, path, read_only=read_only, immutable=immutable,
                          report=report, owner=owner)
        session.own_logs = own_logs
        if probe:
            session.probe()
    except BaseException:
        if session is not None:
            session.close()
        else:
            conn.close()
        raise
    return session


def _translate(exc: sqlite3.Error, guard: Guard) -> BrowserError:
    """*exc* in words; the reason the rules gave when they refused."""
    text = str(exc)
    lower = text.lower()
    if getattr(exc, "sqlite_errorname", "") == "SQLITE_READONLY_DBMOVED":
        return FileReplaced(tr(
            "The database file was replaced or moved on disk by another program while it was "
            "open here; nothing can be written into it any more. Save a copy of what this "
            "window shows, or revert; Refresh (Ctrl+R) then opens the file that has its "
            "name now."))
    if guard.stopped_by and "interrupt" in lower:
        reason, guard.stopped_by = guard.stopped_by, ""
        if reason == "memory":
            return BrowserError(_over_budget())
        return Cancelled(tr("Stopped: it ran into its time limit.") if reason == "time"
                         else tr("Stopped."))
    if "interrupted" in lower:
        return Cancelled(tr("Stopped."))
    if "too big" in lower and guard.value_limit:
        return BrowserError(tr(
            "A value here is larger than {limit}: a view, a statement of the SQL editor or a "
            "generated column makes or reads values up to that size – a table's stored value "
            "too, read through them. Open the table itself (its grid reads every stored "
            "value), or read the value with length() or substr(). Nothing was changed by "
            "it.").format(
                limit=f"{guard.value_limit // (1024 * 1024)} MB"))
    if "not authorized" in lower or "authorization denied" in lower or "prohibited" in lower:
        refused, guard.refused = guard.refused, ""
        return BrowserError(refused or tr("Refused: {error}").format(error=text))
    if "database is locked" in lower or "database table is locked" in lower or "busy" in lower:
        return DatabaseLocked(tr("Another program holds the database right now (\"database is "
                                 "locked\"). Try again once it is done."))
    if "readonly" in lower or "read-only" in lower:
        return BrowserError(tr("The database is open read-only: {error}").format(error=text))
    if "malformed" in lower or "not a database" in lower or "corrupt" in lower:
        return BrowserError(tr("The database is damaged or no SQLite database: {error}").format(
            error=text))
    return BrowserError(text)


class Session:
    """One open database. Every method runs on the thread that opened it."""

    def __init__(self, conn: sqlite3.Connection, guard: Guard, path: str, *, read_only: bool,
                 immutable: bool = False, report: dict | None = None, owner=None) -> None:
        self.conn = conn
        self.guard = guard
        self.path = path
        self.read_only = read_only
        self.immutable = immutable
        #: What the file was as an immutable session opened it (check_fresh).
        self._frozen = _log_state(path) if immutable else None
        #: The -wal and -shm beside the file are this read-only session's own.
        self.own_logs = False
        self.report = report or {}
        self.changes: list[Change] = []
        self._counter = 0
        #: Asked for before the first change of this session: ``backup()``
        #: writes the copy and returns its path (core.sqlite_remote).
        self.backup_before_write = None
        self.backup_path: str | None = None
        self._backed_up = False
        self._table_list: bool | None = None
        self.probed = False
        #: (device, inode) of the file as it was opened: looked at again at Commit.
        self.identity = file_identity(path)
        self.closed = False
        self._open_entry = [owner, not read_only]
        _count_open(self.identity, self._open_entry, 1)
        #: The statements of the change that runs now (see Change.replay); None outside one.
        self._recording: list | None = None
        #: Whether the pending change outgrew SPILL_BYTES and is partly in the file.
        self.spilled = False
        #: A change of this session runs (its clashes are its own, taken back); what
        #: the session has to say once (take_notice).
        self._recording_change = False
        self._notice = ""
        self._file_before: tuple | None = None
        self._replay_ok = True

    # -- running statements ------------------------------------------------

    def interrupt(self) -> None:
        """Stop the statement that runs now. From any thread."""
        try:
            self.conn.interrupt()
        except sqlite3.Error:
            pass

    def _error(self, exc: BaseException) -> BrowserError:
        """*exc* - a ``sqlite3.Error``, or the ``MemoryError`` Python raises
        for SQLITE_NOMEM - in words; and when SQLite ended the pending
        transaction with it, :class:`TransactionLost` (:meth:`_lost`). Every
        error of every statement comes through here: SQLite rolls the whole
        transaction back on "out of memory" even in a SELECT, and that went
        by unseen, with Commit saying "committed" after it (review 8, A1)."""
        if isinstance(exc, MemoryError):
            error: BrowserError = BrowserError(_out_of_memory())
        else:
            error = _translate(exc, self.guard)
        if isinstance(error, Cancelled):
            reason = tr("The statement was stopped")
        else:
            reason = tr("The statement failed ({error})").format(error=str(error).rstrip("."))
        return self._lost(reason) or error

    def _lost(self, reason: str = "") -> TransactionLost | None:
        """The one check that the change list and SQLite agree: changes are
        listed but no transaction is open - SQLite rolled it back by itself
        (a stopped write, a full disk, no memory). The list is emptied, so it
        never names changes the database no longer holds, and what they were
        goes with the error as a script (``.script``). None when all is well."""
        if not self.changes or self.conn.in_transaction:
            return None
        self._names_of = None
        changes, self.changes = self.changes, []
        self.spilled = False
        reason = reason or tr("SQLite ended the open transaction by itself")
        lost = TransactionLost(tr_n(
            len(changes),
            "{reason}, and SQLite rolled the whole open transaction back with it: the {n} "
            "pending change before it is gone as well. The database is as it was last "
            "committed.",
            "{reason}, and SQLite rolled the whole open transaction back with it: the {n} "
            "pending changes before it are gone as well. The database is as it was last "
            "committed.", reason=reason))
        lost.script = replay_script(changes)
        return lost

    def settle(self) -> None:
        """After every request (core.sqlite_worker): raise TransactionLost when
        SQLite dropped the pending transaction during it, whatever the request
        made of its errors."""
        lost = self._lost()
        if lost is not None:
            raise lost

    def _record(self, sql: str, params) -> None:
        """Keep a statement of the change that runs now for its replay."""
        if head_word(sql) in _NOT_REPLAYED:
            return
        values = params.values() if isinstance(params, dict) else (params or ())
        if len(self._recording) >= REPLAY_STATEMENTS or any(
                isinstance(v, (bytes, bytearray, str)) and len(v) > REPLAY_VALUE_CAP
                for v in values):
            self._replay_ok = False
            return
        self._recording.append((sql, dict(params) if isinstance(params, dict)
                                else tuple(params or ())))

    def reads(self, *, computed: bool = False):
        """A read of this session: its memory watched (:class:`reading`), and,
        for *computed* values (a view, a statement), each value bounded by
        COMPUTED_LIMIT (:class:`computing`). Never around a statement that
        may write - TEMP included: an interrupted write makes SQLite roll
        back the whole transaction (review 9, C2)."""
        from contextlib import ExitStack

        stack = ExitStack()
        stack.enter_context(reading(self))
        if computed:
            stack.enter_context(computing(self))
        return stack

    def _stop_here(self, sql: str = "") -> None:
        """Cancelled when the running request was stopped: looked at before
        every statement, as SQLite forgets an interrupt that lands between
        two of them (review 8, A5). What ends a transaction or a savepoint
        still runs - the clean-up after a Stop."""
        cancelled = self.guard.cancelled
        if cancelled is not None and cancelled() and head_word(sql) not in _UNSTOPPED:
            raise Cancelled(tr("Stopped."))

    def _names(self) -> bool:
        """Keep the Guard's names of the file's and the temporary tables and
        views current - read again when either schema changed, or another
        program committed (``data_version``: an Undo brings schema_version
        back, and a stale list was reused - review 11, N-L2). Read with the
        progress handler held off: a Stop landing in it left the old names,
        and the clash check passed on them (N-L1). False when they could not
        be read."""
        guard = self.guard
        held = guard.cancelled, guard.deadline
        guard.cancelled = guard.deadline = None
        try:
            with trusted(guard):
                # (the temporary schema only when it is there: asking makes it)
                schemas = ["main"] + [str(r[1]) for r in self.conn.execute(
                    "PRAGMA database_list") if str(r[1]) == "temp"]
                versions = tuple(self.conn.execute(f"PRAGMA {schema}.schema_version")
                                 .fetchone() for schema in schemas) + (
                    self.conn.execute("PRAGMA data_version").fetchone(),)
                if versions == getattr(self, "_names_of", None):
                    return True
                names = {"temp": frozenset()}
                for schema in schemas:
                    table = "sqlite_master" if schema == "main" else "sqlite_temp_master"
                    names[schema] = frozenset(
                        fold(str(n)) for (n,) in self.conn.execute(
                            f"SELECT name FROM {schema}.{table} WHERE type IN "
                            "('table', 'view')"))
        except sqlite3.Error as exc:
            log.info("the schema's names could not be read: %s", exc)
            self._names_of = None
            return False
        finally:
            guard.cancelled, guard.deadline = held
        before = guard.main_names & guard.temp_names
        guard.main_names, guard.temp_names = names["main"], names["temp"]
        self._names_of = versions
        found = {n for n in guard.main_names & guard.temp_names - before
                 if not n.startswith("sqlite_")}
        if found and not self._recording_change:
            # not this session's change (that is taken back): another program made a table
            # of the file with a temporary one's name - said once (N-L2)
            self._notice = tr_n(
                len(found), "The file now has a table named like your temporary {names}: SQL "
                "that names it without main. reaches the temporary one.",
                "The file now has tables named like your temporary {names}: SQL that names "
                "them without main. reaches the temporary ones.",
                names=", ".join(shown(n) for n in sorted(found)))
        return True

    def take_notice(self) -> str:
        """What the session has to say once (a clash another program made)."""
        notice, self._notice = getattr(self, "_notice", ""), ""
        return notice

    def _clashes(self) -> frozenset | None:
        """The names the file's tables and views share with the temporary ones
        (SQLite's own ``sqlite_*`` tables apart); None when the names could
        not be read - a clash check then fails closed (N-L1)."""
        if not self._names():
            return None
        return frozenset(n for n in self.guard.main_names & self.guard.temp_names
                         if not n.startswith("sqlite_"))

    def _run(self, sql: str, params=(), *, trusted: bool = True):
        self._stop_here(sql)
        if not self.conn.in_transaction:
            # a statement outside a transaction takes the file's lock, and SQLite opens a
            # journal it finds there (N12-L2): never one that is a FIFO
            self.sidecars_regular()
        if not trusted:
            self._names()
        if self._recording is not None:
            self._record(sql, params)
        if trusted:
            self.guard.trusted += 1
        else:
            check_cte_count(sql)
            self.guard.explaining = head_word(sql) == "EXPLAIN"
        self.guard.refused = ""
        try:
            return self.conn.execute(sql, params)
        except (sqlite3.Error, MemoryError) as exc:
            raise self._error(exc) from exc
        except (OverflowError, ValueError, TypeError, UnicodeError) as exc:
            # a value SQLite cannot take (an integer over 64 bits, a NUL in the SQL)
            raise BrowserError(tr("That value cannot be stored: {error}").format(
                error=exc)) from exc
        finally:
            if trusted:
                self.guard.trusted -= 1
            else:
                self.guard.explaining = False

    def _all(self, sql: str, params=(), *, trusted: bool = True, cap: int | None = None) -> list:
        cursor = self._run(sql, params, trusted=trusted)
        try:
            return cursor.fetchall() if cap is None else cursor.fetchmany(cap)
        except (sqlite3.Error, MemoryError) as exc:
            raise self._error(exc) from exc
        finally:
            cursor.close()

    def _one(self, sql: str, params=(), *, trusted: bool = True):
        rows = self._all(sql, params, trusted=trusted, cap=1)
        return rows[0] if rows else None

    def probe(self) -> None:
        """Read the schema once: a damaged or encrypted file fails here."""
        if not self.probed:
            try:
                self._one("SELECT count(*) FROM sqlite_master")
            except BrowserError as exc:
                if self.read_only and not isinstance(exc, (Cancelled, DatabaseLocked)) \
                        and sidecars(self.path).get("-journal", 0) > 0:
                    raise HotJournal(tr(
                        "A write to this database was interrupted: its rollback journal "
                        "({name}) lies beside it. SQLite must roll that write back before the "
                        "file can be read, and that needs write access – opened read-only, "
                        "it cannot. Open it writable (Make Writable…) to recover it, or copy "
                        "the file and its journal somewhere writable.").format(
                            name=shown(os.path.basename(self.path) + "-journal"))) from exc
                raise
            self.check_schema_depth()
            self.probed = True

    def check_schema_depth(self) -> None:
        """Refuse a schema whose views and triggers are chained deeper than
        :data:`MAX_SCHEMA_DEPTH` - before any statement makes SQLite follow
        the chain (see :func:`schema_depth`). Reading ``sqlite_master`` is
        safe: it follows nothing."""
        long_sql = self._all(
            "SELECT name, sql FROM sqlite_master WHERE type IN ('view', 'trigger') AND "
            f"length(sql) > {15 * MAX_CTES} LIMIT {MAX_SCHEMA_SCAN + 1}")
        if len(long_sql) > MAX_SCHEMA_SCAN:
            raise BrowserError(tr(
                "This database has more than {n} long views and triggers. That many cannot "
                "be checked for what would crash SQLite, so it is not opened here.").format(
                    n=MAX_SCHEMA_SCAN))
        for name, sql in long_sql:
            if isinstance(sql, str) and cte_count(sql) > MAX_CTES:
                raise BrowserError(tr(
                    "The view or trigger {name} of this database holds more than {max} common "
                    "table expressions (WITH … AS). SQLite would overflow its stack reading "
                    "them – a file made to crash the program that opens it. It is not opened "
                    "here.").format(name=shown(name), max=MAX_CTES))
        where = ("type IN ('view', 'trigger') OR (type = 'table' AND "
                 "sql LIKE '%REFERENCES%')")
        count = self._one(f"SELECT count(*) FROM sqlite_master WHERE {where}")[0]
        if count <= MAX_SCHEMA_DEPTH:
            return        # too few to form a longer chain
        if count > MAX_SCHEMA_SCAN:
            raise BrowserError(tr(
                "This database has {n} views, triggers and tables with foreign keys. That "
                "many cannot be checked for chains that would crash SQLite, so it is not "
                "opened here.").format(n=count))
        depth = schema_depth(self._all(
            f"SELECT type, name, tbl_name, sql FROM sqlite_master WHERE {where}"))
        if depth > MAX_SCHEMA_DEPTH:
            raise BrowserError(tr(
                "The views, triggers and foreign keys of this database lead into one another "
                "{n} levels deep (at most {max} are followed). SQLite would overflow its "
                "stack reading them – a file made to crash the program that opens it. It is "
                "not opened here.").format(n=depth, max=MAX_SCHEMA_DEPTH))

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        _count_open(self.identity, self._open_entry, -1)
        try:
            if self.conn.in_transaction:
                with trusted(self.guard):
                    self.conn.execute("ROLLBACK")
        except sqlite3.Error as exc:
            log.info("rollback while closing %s: %s", self.path, exc)
        try:
            self.conn.close()
        except sqlite3.Error as exc:
            log.info("closing %s: %s", self.path, exc)
        if self.own_logs:
            remove_own_logs(self.path)

    def check_fresh(self) -> None:
        """FileChanged when another program wrote the database since it was
        opened ``immutable`` - SQLite reads such a file without locks and
        keeps what it read, so a page read now could be torn and a copy
        corrupt (review 8, A3). Before every request (core.sqlite_worker)."""
        if self.immutable and self._frozen is not None and _log_state(self.path) != self._frozen:
            raise FileChanged(tr(
                "Another program wrote the database since it was opened here, and it is "
                "opened in a way that does not see such changes (immutable: its folder takes "
                "no lock file). It is read anew now."))

    # -- the schema --------------------------------------------------------

    def schema_objects(self, like: str = "", limit: int = SCHEMA_CAP) -> dict:
        """The objects of the schema: ``{"objects": [(type, name, table)],
        "totals": {type: count}, "truncated": bool}``, by type and name;
        *like* keeps the names holding it."""
        totals = dict(self._all("SELECT type, count(*) FROM sqlite_master GROUP BY type"))
        sql = "SELECT type, name, tbl_name FROM sqlite_master"
        params: list = []
        if like:
            pattern = like.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            sql += " WHERE name LIKE ? ESCAPE '\\'"
            params.append(f"%{pattern}%")
        sql += " ORDER BY type, name COLLATE NOCASE LIMIT ?"
        params.append(int(limit) + 1)
        rows = self._all(sql, params)
        objects = [(str(t), n, tb) for t, n, tb in rows[:limit]
                   if isinstance(n, str) and isinstance(tb, str)]
        return {"objects": objects, "totals": {str(k): int(v) for k, v in totals.items()},
                "truncated": len(rows) > limit}

    def has_triggers(self) -> bool:
        return self._one("SELECT 1 FROM sqlite_master WHERE type='trigger' LIMIT 1") is not None

    def _has_table_list(self) -> bool:
        if self._table_list is None:
            self._table_list = sqlite3.sqlite_version_info >= (3, 37, 0)
        return self._table_list

    def describe(self, name: str) -> TableInfo:
        """What the table or view *name* is. A broken one (a view over a
        missing table, an unknown virtual-table module) comes back with
        :attr:`TableInfo.error` set instead of an exception."""
        row = self._one("SELECT type, sql, rootpage FROM sqlite_master WHERE name=? AND "
                        "type IN ('table','view')", (name,))
        if row is None:
            if name.lower() in ("sqlite_master", "sqlite_schema"):
                row = ("table", "", 1)
            else:
                raise BrowserError(tr("There is no table or view of that name."))
        info = TableInfo(name=name, kind=str(row[0]), sql=row[1] or "",
                         rootpage=row[2] if isinstance(row[2], int) else 0,
                         schema_version=int((self._one("PRAGMA main.schema_version")
                                             or (-1,))[0]))
        try:
            self._describe(info)
        except BrowserError as exc:
            if isinstance(exc, (Cancelled, DatabaseLocked)):
                raise
            info.error = str(exc)
            info.read_only_reason = info.error
        return info

    def _describe(self, info: TableInfo) -> None:
        name = info.name
        if self._has_table_list():
            row = self._one("SELECT type, wr, strict FROM pragma_table_list WHERE schema='main' "
                            "AND name=?", (name,))
            if row is not None:
                info.kind = str(row[0])
                info.without_rowid, info.strict = bool(row[1]), bool(row[2])
        elif info.kind == "table":
            words = _words(info.sql)
            info.without_rowid = words[-2:] == ["WITHOUT", "ROWID"] or "WITHOUT" in words[-4:]
            if words[:3] == ["CREATE", "VIRTUAL", "TABLE"]:
                info.kind = "virtual"
        for cid, col, decl, notnull, default, pk, hidden in self._all(
                'SELECT cid, name, type, "notnull", dflt_value, pk, hidden '
                "FROM pragma_table_xinfo(?, 'main')", (name,)):
            info.columns.append(Column(int(cid), str(col), decl or "", bool(notnull),
                                       default, int(pk or 0), int(hidden or 0)))
        if not info.columns:
            raise BrowserError(tr("Its columns cannot be read."))
        info.triggers = [(str(n), s or "") for n, s in self._all(
            "SELECT name, sql FROM sqlite_master WHERE type='trigger' AND tbl_name=? "
            "ORDER BY name LIMIT 500", (name,))]
        if info.kind == "view":
            instead = set()
            for _name, sql in info.triggers:
                words = _words(sql)
                for index, word in enumerate(words[:-2]):
                    if word == "INSTEAD" and words[index + 1] == "OF":
                        instead.add(words[index + 2])
            info.can_insert, info.can_update, info.can_delete = (
                "INSERT" in instead, "UPDATE" in instead, "DELETE" in instead)
            if not instead:
                info.read_only_reason = tr("A view is read-only (it has no INSTEAD OF trigger).")
            return
        fks: dict[int, ForeignKey] = {}
        for fid, _seq, table, src, dst, on_update, on_delete in self._all(
                'SELECT id, seq, "table", "from", "to", on_update, on_delete '
                "FROM pragma_foreign_key_list(?, 'main') ORDER BY id, seq", (name,)):
            fk = fks.setdefault(int(fid), ForeignKey(int(fid), str(table), [], [],
                                                     str(on_update), str(on_delete)))
            fk.columns.append(str(src))
            fk.parent_columns.append(dst)
        info.foreign_keys = list(fks.values())
        for iname, unique, origin, partial in self._all(
                'SELECT name, "unique", origin, partial FROM pragma_index_list(?, \'main\') '
                'LIMIT 200',
                (name,)):
            cols = [c for (c,) in self._all(
                "SELECT name FROM pragma_index_xinfo(?, 'main') WHERE key=1 ORDER BY seqno",
                (iname,))]
            info.indexes.append(Index(str(iname), bool(unique), str(origin), bool(partial), cols))
        lower = {c.name.lower() for c in info.columns}
        if info.without_rowid:
            info.key = [c.name for c in sorted((c for c in info.columns if c.pk),
                                               key=lambda c: c.pk)]
        else:
            for alias in ("rowid", "_rowid_", "oid"):
                if alias in lower:
                    continue
                try:
                    self._run(f"SELECT {alias} FROM {qualified(name)} LIMIT 0").close()
                except BrowserError as exc:
                    if isinstance(exc, (Cancelled, DatabaseLocked)):
                        raise
                    break
                info.rowid, info.key, info.key_is_rowid = alias, [alias], True
                break
            if not info.key:
                pk = [c.name for c in sorted((c for c in info.columns if c.pk),
                                             key=lambda c: c.pk)]
                info.key = pk
        if info.kind == "shadow" or name.lower() in self.shadow_tables():
            info.read_only_reason = tr("A virtual table's own storage is not edited by hand.")
        elif name.lower().startswith("sqlite_"):
            info.read_only_reason = tr("SQLite's own tables are not edited by hand.")
        elif not info.key:
            info.read_only_reason = tr("Its rows cannot be told apart: it has no rowid the "
                                       "browser can name and no primary key.")
        else:
            info.can_insert = info.can_update = info.can_delete = True

    def count_rows(self, table: str | None, filters: list[Filter] | None = None,
                   sql: str | None = None, params=(), *, columns: list[str] | None = None,
                   width: int = 0) -> int:
        """The rows of *table*, or of the statement *sql*, that *filters*
        let through; a statement's filters name its first *columns* (of
        *width* in all), which are counted by their place (N12-L1)."""
        source = None
        if table is None and filters and columns and not width:
            width = len(self.result_columns(sql, params) or ())
        if table is None and filters and columns and width >= len(columns) \
                and placeable(sql, width) and all(
                f.column in columns for f in filters):
            source, places = by_place(sql, width)
            alias: dict[str, str] = {}
            for index, name in enumerate(columns):
                alias.setdefault(name, places[index])
            filters = [Filter(alias[f.column], f.op, f.value) for f in filters]
        where, where_params = filter_sql(filters or [])
        # a view is computed: its count makes its rows, bounded as its page is (review 10, M2)
        computed = table is None or (self._one(
            "SELECT type FROM main.sqlite_master WHERE name = ?", (table,)) or ("",))[0] == "view"
        if not computed and filters:
            # a filter on a VIRTUAL generated column computes it for every row (review 11,
            # N-M3)
            computed = any(int(row[0] or 0) == 2 for row in self._all(
                "SELECT hidden FROM pragma_table_xinfo(?, 'main') WHERE name IN "
                f"({', '.join('?' * len(filters))})", (table, *[f.column for f in filters])))
        with self.reads(computed=computed):
            if table is not None:
                row = self._one(f"SELECT count(*) FROM {qualified(table)}{where}",
                                where_params)
            elif source is not None:
                row = self._one(f"SELECT count(*) FROM {source}{where}",
                                self._bind(params, where_params), trusted=False)
            else:
                row = self._one(f"SELECT count(*) FROM (\n{sql}\n){where}",
                                self._bind(params, where_params), trusted=False)
        return int(row[0])

    @staticmethod
    def _bind(params, more: list):
        """A statement's own parameters followed by the page's."""
        if isinstance(params, dict):
            if more:
                raise BrowserError(tr("A result with named parameters cannot be filtered: use "
                                      "? in the statement, or put the filter into it."))
            return params
        return list(params or ()) + list(more)

    # -- pages --------------------------------------------------------------

    def fetch_page(self, req: PageRequest) -> Page:
        began = time.monotonic()
        if req.sql is not None and not req.width:
            # a statement's columns are named by their place (N12-L1): how many it has
            # (the statement cache of the connection keeps this prepare cheap)
            width = len(self.result_columns(req.sql, req.params) or ())
            req = PageRequest(**{**req.__dict__, "width": width})
        if req.sql is not None and isinstance(req.params, dict):
            own, req = req.params, PageRequest(**{**req.__dict__, "params": ()})
            # LIMIT and OFFSET as literals: named and positional parameters do not mix
            sql, params, nkey = page_sql(req, literal=True)
            if params:
                raise BrowserError(tr("A result with named parameters cannot be filtered: use "
                                      "? in the statement, or put the filter into it."))
            params = own
        else:
            sql, params, nkey = page_sql(req)
        computed = req.table is None or (req.info is not None and (
            req.info.kind == "view" or _computes(req.info)))
        with self.reads(computed=computed):
            cursor = self._run(sql, params, trusted=req.table is not None)
            try:
                raw = cursor.fetchall()
            except (sqlite3.Error, MemoryError) as exc:
                raise self._error(exc) from exc
            finally:
                cursor.close()
        more = len(raw) > req.limit
        raw = raw[:req.limit]
        ncols = len(req.columns)
        extra = page_extras(req)
        rows = [_cells(r, nkey, ncols) for r in raw]
        keys = [tuple(r[:nkey]) if nkey else None for r in raw]
        extras = [_cells(r, nkey + 2 * ncols, len(extra)) for r in raw]
        return Page(list(req.columns), rows, keys, more, time.monotonic() - began,
                    extra, extras)

    def result_columns(self, sql: str, params=()) -> list[str] | None:
        """The column names of *sql* read as a subquery, or None when it
        cannot stand in one (a PRAGMA, an INSERT, EXPLAIN)."""
        try:
            cursor = self._run(f"SELECT * FROM (\n{sql}\n) LIMIT 0", params, trusted=False)
        except BrowserError as exc:
            if isinstance(exc, (Cancelled, DatabaseLocked)):
                raise
            return None
        try:
            return [d[0] for d in cursor.description or ()]
        finally:
            cursor.close()

    # -- one cell -----------------------------------------------------------

    def _where_key(self, info: TableInfo, key: tuple) -> tuple[str, list]:
        if not info.key or key is None or len(key) != len(info.key):
            raise BrowserError(tr("That row cannot be addressed."))
        names = [k if info.key_is_rowid else quote_ident(k) for k in info.key]
        return and_tree([f"{n} IS ?" for n in names]), list(key)

    def read_cell(self, info: TableInfo, key: tuple, column: str, *, offset: int = 0,
                  length: int | None = None, as_blob: bool = False):
        """The value of one cell - whole, or *length* bytes from *offset*
        (``as_blob``: its bytes whatever its class). A part of a value in a
        rowid table is read through incremental BLOB I/O, which never loads
        the rest. A VIRTUAL generated column's value is computed by the read:
        bounded as a view's (review 12, N12-L3)."""
        with self.reads(computed=_computed_column(info, column)):
            return self._read_cell(info, key, column, offset, length, as_blob)

    def _read_cell(self, info, key, column, offset, length, as_blob):
        where, params = self._where_key(info, key)
        col = quote_ident(column)
        if length is None and not as_blob:
            row = self._one(f"SELECT {col} FROM {qualified(info.name)} WHERE {where}", params)
            if row is None:
                raise BrowserError(tr("That row is gone."))
            return row[0]
        if info.key_is_rowid and isinstance(key[0], int):
            try:
                with self.conn.blobopen(info.name, column, key[0], readonly=True) as blob:
                    size = len(blob)
                    if offset >= size:
                        return b""
                    blob.seek(offset)
                    return blob.read(size - offset if length is None else min(length, size - offset))
            except sqlite3.Error:
                pass  # a number, NULL, a generated column: read it the plain way
        take = "" if length is None else f", {int(length)}"
        row = self._one(f"SELECT substr(CAST({col} AS BLOB), {int(offset) + 1}{take}) "
                        f"FROM {qualified(info.name)} WHERE {where}", params)
        if row is None:
            raise BrowserError(tr("That row is gone."))
        return row[0] if row[0] is not None else b""

    def cell_chunks(self, info: TableInfo, key: tuple, column: str, chunk: int = 1 << 20):
        """The bytes of one cell, *chunk* at a time. A VIRTUAL generated
        column's value is computed whole by every read of a part of it: it is
        read once, bounded (N12-L3), and handed out in parts."""
        if _computed_column(info, column):
            data = memoryview(self.read_cell(info, key, column, as_blob=True) or b"")
            for start in range(0, len(data), chunk):
                yield bytes(data[start:start + chunk])
            return
        offset = 0
        while True:
            data = self.read_cell(info, key, column, offset=offset, length=chunk, as_blob=True)
            if not data:
                return
            yield data
            offset += len(data)
            if len(data) < chunk:
                return

    def read_row(self, info: TableInfo, key: tuple, columns: list[str],
                 extra: list[str] | None = None):
        """The cells of one row as a page brings them; None when it is gone.
        With *extra* (the page's other columns): ``(cells, extras)``."""
        where, params = self._where_key(info, key)
        names = list(columns) + list(extra or ())
        select = []
        for name in names:
            select.extend(_guarded(quote_ident(name)))
        # (the re-read after every edit: a VIRTUAL generated column bounded as its page
        # reads it - review 12, N12-L3)
        with self.reads(computed=_computes(info)):
            row = self._one(f"SELECT {', '.join(select)} FROM {qualified(info.name)} "
                            f"WHERE {where}", params)
        if row is None:
            return None
        cells = _cells(row, 0, len(names))
        if extra is None:
            return cells
        return cells[:len(columns)], cells[len(columns):]

    # -- the pending transaction ------------------------------------------

    @property
    def pending(self) -> int:
        return len(self.changes)

    def _writable(self) -> None:
        if self.read_only:
            raise BrowserError(tr("The database is open read-only."))

    def begin(self) -> None:
        """Start the pending transaction (a no-op inside one): the backup
        first, then ``BEGIN IMMEDIATE``, which takes the write lock - another
        program's lock shows here, not at Commit."""
        self._writable()
        self.sidecars_regular()
        if self.conn.in_transaction:
            return
        self.safe_journal()
        if not self._backed_up and self.backup_before_write is not None:
            try:
                self.backup_path = self.backup_before_write(self)
            except (Cancelled, DatabaseLocked):
                raise
            except (OSError, sqlite3.Error, BrowserError) as exc:
                # also SQLite's own I/O error, said in words by copy_database (it
                # passed as a plain error: the question was never asked - review 5, M4)
                raise BackupFailed(tr("The backup before the first change could not be "
                                      "written (is the disk full?): {error}").format(
                                          error=exc)) from exc
            self._backed_up = True
        if not self._wal_mode:
            # a pending change stays in memory up to SPILL_BYTES - nothing of it in the
            # file before Commit (a spilled journal beside a file moved over this one is
            # rolled into that file by the next program that opens it: review 5, M5) -
            # and only a change larger than that is spilled, as SQLite does: never
            # memory without a bound (review 6, M1). Whether it spilled is told.
            page = int((self._one("PRAGMA page_size") or (4096,))[0]) or 4096
            with trusted(self.guard):
                # the size first, then ON: SQLite reads N as a flag through a byte cast as
                # well - 65536 pages read as 0 and switched spilling off
                self.conn.execute(f"PRAGMA cache_spill={max(1, SPILL_BYTES // page)}").close()
                self.conn.execute("PRAGMA cache_spill=ON").close()
        self._run("BEGIN IMMEDIATE")
        self.spilled = False
        self._file_before = _file_state(self.path)

    @property
    def _wal_mode(self) -> bool:
        try:
            with trusted(self.guard):
                row = self.conn.execute("PRAGMA journal_mode").fetchone()
        except sqlite3.Error:
            return False
        return bool(row) and str(row[0]).lower() == "wal"

    def sidecars_regular(self) -> None:
        """Refuse to go on while a file beside the database - its journal, its
        WAL, its shared memory - is no regular file: one made after the open
        (a FIFO) blocked the next write's open() for good, and a read's too
        (SQLite opens a journal it finds to see whether it is hot), where no
        Stop reaches (review 12, N12-L2). Looked at before every request
        (core.sqlite_worker), every statement outside a transaction, every
        change and Commit; an immutable open never looks at those files."""
        if self.immutable:
            return
        odd = irregular_beside(self.path, ("-journal", "-wal", "-shm"))
        if odd is not None:
            raise BrowserError(tr(
                "{name} is no regular file (a pipe, a device, a folder): SQLite would wait "
                "on it for good, so the database is not read or written while it lies "
                "beside it. Nothing was changed.").format(name=shown(odd)))

    def check_identity(self) -> None:
        """FileReplaced when the file at :attr:`path` is no longer the one
        that was opened: another program renamed or moved a file over it, or
        deleted it - told by device and inode, a cheap look before Commit.

        It is a best effort, not a guard: SQLite requires that nothing
        writes a database behind an open connection's back
        (sqlite.org/howtocorrupt.html, 1.1, 2.4, 3), and an overwrite in
        place (``cp other.db app.db``) keeps device and inode - it is not
        seen, and no look at the file could tell it reliably."""
        if self.identity is not None and file_identity(self.path) != self.identity:
            raise FileReplaced(tr(
                "The database file was replaced, moved or deleted on disk by another program "
                "while it was open here: another file has its name now. Nothing was "
                "committed – the changes would go into the old file, which is no longer "
                "there. Save a copy of what this window shows (it holds the pending "
                "changes), or revert."))

    def safe_journal(self) -> None:
        """Put back a journal mode and a synchronous level that keep commit
        atomic, should anything have changed them (H1); outside a
        transaction, where SQLite lets them change."""
        mode = str((self._one("PRAGMA journal_mode") or ("delete",))[0]).lower()
        if mode not in SAFE_JOURNAL_MODES:
            if self.conn.in_transaction:
                raise BrowserError(tr("The journal mode is {mode}: a change would not be "
                                      "atomic. Revert first.").format(mode=shown(mode)))
            log.warning("journal_mode was %s; set back to DELETE", mode)
            self._all("PRAGMA journal_mode=DELETE")
        level = (self._one("PRAGMA synchronous") or (2,))[0]
        if isinstance(level, int) and level < 1:
            log.warning("synchronous was %s; set back to FULL", level)
            self._run("PRAGMA synchronous=FULL").close()

    def skip_backup(self) -> None:
        """Write without the backup (the user said so after it failed)."""
        self._backed_up = True

    def _change(self, kind: str, target: str, summary: str, work, *, sql: str = "",
                params: str = "") -> Change:
        """Run *work()* as one change: a savepoint of its own, taken back
        when it fails; recorded when it succeeds. *work* returns the rows it
        changed (or -1)."""
        self.begin()
        self._counter += 1
        name = f"axross_{self._counter}"
        self._run(f"SAVEPOINT {name}")
        clashes = self._clashes()
        if clashes is None:
            clashes = self._clashes()         # once more: a busy schema read (note 5)
        self._recording_change = True
        recording: list = []
        self._recording, self._replay_ok = recording, True
        try:
            try:
                rows = work()
            finally:
                self._recording = None
        except BaseException as exc:
            self._recording_change = False
            self._names_of = None          # (what the failed change made is taken back)
            if not self.conn.in_transaction:
                # SQLite ended the transaction itself (a stopped write, a full disk):
                # nothing is left to take back, and nothing pending either
                lost = self._lost(tr("The statement was stopped") if isinstance(
                    exc, Cancelled) else tr("The statement failed ({error})").format(
                        error=str(exc).rstrip(".") or type(exc).__name__))
                if lost is not None and not isinstance(exc, TransactionLost):
                    raise lost from exc
                raise
            self._take_back(name)
            raise
        after = self._clashes()
        self._recording_change = False
        clash = "" if after is not None else "?"
        if after is not None and clashes is None and after:
            # the names before could not be read, and a clash is there now: whether this
            # change made it cannot be told. It counted as this change's - a plain cell
            # edit was refused as a clash another program had made (review 12, note 5)
            self._take_back(name)
            raise BrowserError(tr(
                "The names of the database's tables could not be read before this change, "
                "and a table of the file has a temporary table's name now: whether this "
                "change gave it that name cannot be told, so it was taken back. Nothing was "
                "changed; try again."))
        if after is not None:
            clash = min(after - (clashes or frozenset()), default="")
        if clash == "?":
            self._take_back(name)
            raise BrowserError(tr(
                "The names of the database's tables could not be read after this change, so "
                "it could not be checked: it was taken back. Nothing was changed; try again."))
        if clash:
            # a table of the file took a temporary table's name (Rename Table, Create
            # Table, an import, ALTER … RENAME in the editor - SQLite reports no new name
            # to the authorizer): taken back, or the user's own unqualified SQL would reach
            # the temporary one from now on (review 10, M1)
            self._take_back(name)
            self._names()
            raise BrowserError(tr(
                "The table {name} of the file would have the name of a temporary table: SQL "
                "that names it without main. would reach the temporary one. Nothing was "
                "changed. Drop the temporary table first (DROP TABLE temp.{quoted}), or "
                "choose another name.").format(name=shown(clash), quoted=quote_ident(clash)))
        change = Change(self._counter, kind, target, summary, sql, params,
                        rows if isinstance(rows, int) else -1, replay=recording,
                        replay_complete=self._replay_ok)
        self.changes.append(change)
        if not self.spilled and self._file_before is not None \
                and _file_state(self.path) != self._file_before:
            # the write lock is ours: only this transaction writes the file now
            self.spilled = True
        return change

    record_change = _change

    def _take_back(self, name: str) -> None:
        """Roll the change's savepoint *name* back - and the transaction, when
        nothing else is pending."""
        try:
            self._run(f"ROLLBACK TO {name}")
            self._run(f"RELEASE {name}")
            if not self.changes:
                self._run("ROLLBACK")
        except BrowserError as error:
            log.warning("could not take a change back: %s", error)

    def run_many(self, sql: str, rows) -> int:
        """``executemany`` of the session's own statement *sql*; the rows changed."""
        if self._recording is not None:
            self._replay_ok = False       # the rows are streamed, not kept
        self._stop_here(sql)
        self.guard.trusted += 1
        try:
            cursor = self.conn.executemany(sql, rows)
            changed = cursor.rowcount
            cursor.close()
            return changed
        except (sqlite3.Error, MemoryError) as exc:
            raise self._error(exc) from exc
        except (OverflowError, ValueError, TypeError, UnicodeError) as exc:
            raise BrowserError(tr("That value cannot be stored: {error}").format(
                error=exc)) from exc
        finally:
            self.guard.trusted -= 1

    def cursor(self, sql: str, params=(), *, trusted: bool = True):
        """A cursor over *sql* for a caller that reads it in steps (an
        export); errors of the steps are translated with :meth:`translate`."""
        return self._run(sql, params, trusted=trusted)

    def translate(self, exc: BaseException) -> BrowserError:
        return self._error(exc)

    def encoding(self) -> str:
        """The Python codec of the database's text encoding."""
        row = self._one("PRAGMA encoding")
        name = str(row[0]).lower() if row else "utf-8"
        return {"utf-16le": "utf-16-le", "utf-16be": "utf-16-be"}.get(name, "utf-8")

    def commit(self) -> int:
        """Write the pending changes; how many there were. On "database is
        locked" (DatabaseLocked) they stay pending."""
        lost = self._lost()
        if lost is not None:
            # never "committed" for changes SQLite no longer holds (review 8, A1)
            error = TransactionLost(tr("Nothing was committed: {error}").format(error=lost))
            error.script = lost.script
            raise error
        count = len(self.changes)
        if self.conn.in_transaction:
            self.check_identity()
            self.sidecars_regular()
            self._run("COMMIT")
            if self._wal_mode:
                # the log emptied where SQLite can (another reader's snapshot keeps its
                # frames: that is SQLite's normal way, and nothing more is done about it)
                try:
                    with trusted(self.guard):
                        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                except sqlite3.Error as exc:
                    log.info("checkpoint after a commit of %s: %s", self.path, exc)
        self.changes = []
        self.spilled = False
        return count

    def rollback(self) -> int:
        self._names_of = None               # the schema may go back to an earlier version
        count = len(self.changes)
        if self.conn.in_transaction:
            self._run("ROLLBACK")
        self.changes = []
        self.spilled = False
        return count

    def undo_last(self) -> Change | None:
        """Take the newest pending change back."""
        if not self.changes:
            return None
        change = self.changes[-1]
        name = f"axross_{change.number}"
        self._names_of = None               # schema_version goes back (review 11, N-L2)
        self._run(f"ROLLBACK TO {name}")
        self._run(f"RELEASE {name}")
        self.changes.pop()
        if not self.changes and self.conn.in_transaction:
            self._run("ROLLBACK")
        return change

    # -- rows ---------------------------------------------------------------

    def _editable(self, info: TableInfo, what: str) -> None:
        self._writable()
        if not getattr(info, f"can_{what}"):
            raise BrowserError(info.read_only_reason or tr("This cannot be edited."))
        # the table as it was read: the same b-tree and the same CREATE - a table made
        # under the name, or on the page, of one read before is another table (a name
        # swap; auto_vacuum reuses a page - review 10, S4; review 11, N-L7)
        row = self._one("SELECT rootpage, sql FROM main.sqlite_master WHERE name = ? AND "
                        "type IN ('table', 'view')", (info.name,))
        version = int((self._one("PRAGMA main.schema_version") or (-1,))[0])
        if row is None or (row[1] or "") != info.sql or (
                info.rootpage and isinstance(row[0], int) and row[0] != info.rootpage) or (
                info.schema_version >= 0 and version != info.schema_version):
            raise TableChanged(tr("The table {name} was changed or replaced since its rows were "
                                "read. Nothing was changed; read it again.").format(
                                    name=shown(info.name)))

    def _match(self, info: TableInfo | None, columns: list[str], values: list
               ) -> tuple[list[str], list]:
        """Conditions that hold only while each of *columns* still holds the
        value read (a compare-and-set): a large value by its class and size,
        a text read with replacement marks by its class, the rest by ``IS``."""
        parts, params = [], []
        for name, value in zip(columns, values):
            col = info.column(name) if info is not None else None
            if info is not None and (col is None or col.hidden == 1 or col.generated):
                continue      # (a generated value follows the others: not compared)
            q = quote_ident(name)
            if isinstance(value, Big):
                if value.kind == "blob":
                    parts.append(f"(typeof({q}) = 'blob' AND length({q}) = ?)")
                else:
                    parts.append(f"(typeof({q}) = 'text' AND length(CAST({q} AS BLOB)) = ?)")
                params.append(value.size)
            elif isinstance(value, str) and "\ufffd" in value:
                parts.append(f"typeof({q}) = 'text'")
            else:
                # byte for byte: a NOCASE or RTRIM column would take 'ABC' for 'abc' (N13)
                parts.append(f"{q} IS ? COLLATE BINARY")
                params.append(value)
        return parts, params

    def _view_where(self, columns: list[str], values: list, info: TableInfo | None = None
                    ) -> tuple[str, list]:
        """A view's row by every value it was read with."""
        parts, params = self._match(info, columns, values)
        if not parts:
            raise BrowserError(tr("That row cannot be addressed."))
        return and_tree(parts), params

    def _row_where(self, info: TableInfo, key, original=None) -> tuple[str, list]:
        """The WHERE that names exactly the row read: a view's by all its
        values, a table's by its key and - given *original* - the values it
        was read with."""
        if info.kind == "view":
            if not original:
                raise BrowserError(tr("That row cannot be addressed."))
            return self._view_where(*original, info=info)
        where, params = self._where_key(info, key)
        if original:
            parts, more = self._match(info, *original)
            if parts:
                where = and_tree([f"({where})"] + parts)
                params = params + more
        return where, params

    def _one_view_row(self, info: TableInfo, where: str, params: list) -> None:
        """Refuse an edit through a view unless its WHERE names exactly one
        row (an INSTEAD OF trigger runs once for every row it names - and
        SQLite counts none of them, so this is asked first)."""
        count = int(self._one(f"SELECT count(*) FROM {qualified(info.name)} WHERE {where}",
                              params)[0])
        if count == 0:
            raise RowChanged(tr(
                "That row of the view cannot be found again by the values it was read with: "
                "another program changed it, or the view computes a value anew on every read "
                "(random(), the time). Such a view cannot be edited safely here; read the rows "
                "again, or edit the table behind it."))
        if count != 1:
            raise BrowserError(tr(
                "This row of the view cannot be told apart from others: {n} rows hold exactly "
                "these values, and a change through the view would reach all of them. Nothing "
                "was changed; edit the table behind the view instead.").format(
                    n=format_count(count)))

    def _changed_one(self, info: TableInfo, cursor) -> int:
        changed = cursor.rowcount
        cursor.close()
        if info.kind != "view" and changed != 1:
            # (not always another program: a trigger of an earlier change, or an earlier
            # change of this window still on its way or failed - review 8, U2)
            raise RowChanged(tr("That row is no longer as it was read: it was changed or "
                                "deleted since – by an earlier change made here, a trigger, "
                                "or another program. Nothing was changed; read the rows "
                                "again."))
        return 1 if info.kind == "view" else changed

    def update_cell(self, info: TableInfo, key, column: str, value, *, original=None,
                    shown_row=None) -> Change:
        """Set one cell of the row *key* - only while the row still holds
        *original* (``(columns, values)`` as it was read: every column of a
        view's row; a table's for a compare-and-set). *shown_row* is the old
        name of *original*."""
        original = original or shown_row
        self._editable(info, "update")
        col = info.column(column)
        if col is None:
            raise BrowserError(tr("There is no such column."))
        if col.generated:
            raise BrowserError(tr("A generated column is computed, not stored: it cannot be set."))
        where, params = self._row_where(info, key, original)
        sql = f"UPDATE {qualified(info.name)} SET {quote_ident(column)} = ? WHERE {where}"

        def work() -> int:
            if info.kind == "view":
                self._one_view_row(info, where, params)
            return self._changed_one(info, self._run(sql, [value, *params]))

        return self._change(
            "update", info.name,
            tr("{table}: {column} = {value}").format(table=shown(info.name), column=shown(column),
                                                     value=_short(value)),
            work, sql=sql, params=", ".join(_short(v) for v in [value, *params]))

    def update_cells(self, info: TableInfo, key, values: dict, *, original=None) -> Change:
        """Set several cells of one row in ONE statement (Set NULL on a
        selection; N7) - only while the row still holds *original*."""
        if len(values) == 1:
            ((column, value),) = values.items()
            return self.update_cell(info, key, column, value, original=original)
        self._editable(info, "update")
        for column in values:
            col = info.column(column)
            if col is None:
                raise BrowserError(tr("There is no such column."))
            if col.generated:
                raise BrowserError(tr("A generated column is computed, not stored: it cannot "
                                      "be set."))
        where, params = self._row_where(info, key, original)
        names = list(values)
        sql = (f"UPDATE {qualified(info.name)} SET "
               + ", ".join(f"{quote_ident(n)} = ?" for n in names) + f" WHERE {where}")
        bound = [values[n] for n in names]

        def work() -> int:
            if info.kind == "view":
                self._one_view_row(info, where, params)
            return self._changed_one(info, self._run(sql, [*bound, *params]))

        return self._change(
            "update", info.name,
            tr("{table}: {columns} = {value}").format(
                table=shown(info.name), columns=", ".join(shown(n) for n in names),
                value=_short(bound[0]) if len(set(map(repr, bound))) == 1 else "…"),
            work, sql=sql, params=", ".join(_short(v) for v in [*bound, *params]))

    def update_rows(self, info: TableInfo, rows: list) -> Change:
        """Set cells of several rows as ONE change (Set to NULL on a
        selection): *rows* are ``(key, values, original)``, each row set in
        one statement while it still holds *original*. The first row that
        fails takes the whole change back; its error carries ``rows_at``
        (which of them, from 0) - one failure is said once, not once a row
        (review 12, N12-M1)."""
        if len(rows) == 1:
            key, values, original = rows[0]
            return self.update_cells(info, key, values, original=original)
        self._editable(info, "update")
        if not rows:
            raise BrowserError(tr("No row is selected."))
        statements = []
        for key, values, original in rows:
            for column in values:
                col = info.column(column)
                if col is None:
                    raise BrowserError(tr("There is no such column."))
                if col.generated:
                    raise BrowserError(tr("A generated column is computed, not stored: it "
                                          "cannot be set."))
            where, params = self._row_where(info, key, original)
            names = list(values)
            sql = (f"UPDATE {qualified(info.name)} SET "
                   + ", ".join(f"{quote_ident(n)} = ?" for n in names) + f" WHERE {where}")
            statements.append((sql, [values[n] for n in names], where, params))
        first_sql = statements[0][0]

        def work() -> int:
            total = 0
            for index, (sql, bound, where, params) in enumerate(statements):
                try:
                    if info.kind == "view":
                        self._one_view_row(info, where, params)
                    total += self._changed_one(info, self._run(sql, [*bound, *params]))
                except BrowserError as exc:
                    exc.rows_at = index
                    raise
            return total

        count = len(rows)
        change = self._change(
            "update", info.name,
            tr_n(count, "{table}: {n} row set to NULL", "{table}: {n} rows set to NULL",
                 table=shown(info.name)), work)
        change.sql = first_sql
        return change

    def insert_row(self, info: TableInfo, values: dict) -> tuple[Change, tuple | None]:
        """Add a row with *values* (column -> value; a column left out gets
        its default). Returns the change and the new row's key where SQLite
        tells it."""
        self._editable(info, "insert")
        for name in values:
            col = info.column(name)
            if col is None:
                raise BrowserError(tr("There is no such column."))
            if col.generated:
                raise BrowserError(tr("A generated column is computed, not stored: it cannot "
                                      "be set."))
        table = qualified(info.name)
        if values:
            names = list(values)
            sql = (f"INSERT INTO {table} ({', '.join(quote_ident(n) for n in names)}) "
                   f"VALUES ({', '.join('?' * len(names))})")
            params = [values[n] for n in names]
        else:
            sql, params = f"INSERT INTO {table} DEFAULT VALUES", []
        new_key: list = []

        def work() -> int:
            cursor = self._run(sql, params)
            changed, rowid = cursor.rowcount, cursor.lastrowid
            cursor.close()
            if info.kind != "view" and changed != 1:
                raise BrowserError(tr("The row was not added."))
            if info.key_is_rowid and rowid is not None and info.kind != "view":
                new_key.append((rowid,))
            elif info.key and all(k in values for k in info.key):
                new_key.append(tuple(values[k] for k in info.key))
            return changed

        change = self._change("insert", info.name,
                              tr("{table}: row added").format(table=shown(info.name)),
                              work, sql=sql, params=", ".join(_short(v) for v in params))
        return change, (new_key[0] if new_key else None)

    def delete_rows(self, info: TableInfo, keys: list, *, originals=None,
                    shown_rows=None) -> Change:
        """Delete the rows *keys* as one change - each only while it holds
        what it was read with (*originals*, one ``(columns, values)`` per
        row; a view's rows are named by them alone). A row that is not
        exactly one any more takes the whole change back."""
        originals = originals or shown_rows
        self._editable(info, "delete")
        if info.kind == "view" and not originals:
            raise BrowserError(tr("That row cannot be addressed."))
        targets = list(keys) if keys else [None] * len(originals or ())
        if not targets:
            raise BrowserError(tr("No row is selected."))
        table = qualified(info.name)
        first_sql = ""

        def work() -> int:
            nonlocal first_sql
            total = 0
            for index, key in enumerate(targets):
                original = originals[index] if originals else None
                where, params = self._row_where(info, key, original)
                if info.kind == "view":
                    self._one_view_row(info, where, params)
                first_sql = f"DELETE FROM {table} WHERE {where}"
                total += self._changed_one(info, self._run(first_sql, params))
            return total

        count = len(targets)
        change = self._change(
            "delete", info.name,
            tr_n(count, "{table}: {n} row deleted", "{table}: {n} rows deleted",
                 table=shown(info.name)), work)
        change.sql = first_sql
        return change

    def duplicate_row(self, info: TableInfo, key: tuple) -> tuple[Change, tuple | None]:
        """Insert a copy of the row *key*, inside SQLite (a large value is
        never loaded). The INTEGER PRIMARY KEY is left out, so the copy gets
        a rowid of its own; a table with another primary key refuses the
        copy itself (the key would be there twice)."""
        change, keys = self.duplicate_rows(info, [key])
        return change, (keys[0] if keys else None)

    def duplicate_rows(self, info: TableInfo, keys: list) -> tuple[Change, list]:
        """Insert a copy of each row of *keys* as ONE change (see
        :meth:`duplicate_row`); the copies' keys where SQLite tells them. A
        row that is gone takes the whole change back."""
        self._editable(info, "insert")
        if info.kind == "view":
            raise BrowserError(tr("A view's row is not duplicated: add a row instead."))
        if not keys:
            raise BrowserError(tr("No row is selected."))
        skip = info.integer_primary_key
        names = [c.name for c in info.columns if not c.generated and c.hidden == 0
                 and c.name != skip]
        if not names:
            raise BrowserError(tr("There is nothing to copy in that row."))
        cols = ", ".join(quote_ident(n) for n in names)
        table = qualified(info.name)
        statements = []
        for key in keys:
            where, params = self._where_key(info, key)
            statements.append((f"INSERT INTO {table} ({cols}) SELECT {cols} FROM {table} "
                               f"WHERE {where}", params))
        new_keys: list = []

        def work() -> int:
            for sql, params in statements:
                cursor = self._run(sql, params)
                changed, rowid = cursor.rowcount, cursor.lastrowid
                cursor.close()
                if changed != 1:
                    raise BrowserError(tr("That row is gone: nothing was copied."))
                if info.key_is_rowid:
                    new_keys.append((rowid,))
            return len(statements)

        sql, params = statements[0]
        summary = tr("{table}: row duplicated").format(table=shown(info.name)) \
            if len(keys) == 1 else tr_n(len(keys), "{table}: {n} row duplicated",
                                        "{table}: {n} rows duplicated", table=shown(info.name))
        change = self._change("insert", info.name, summary, work, sql=sql,
                              params=", ".join(_short(v) for v in params))
        return change, new_keys

    def write_cell_from_file(self, info: TableInfo, key: tuple, column: str, path: str,
                             *, cancelled=None, original=None) -> Change:
        """Store the content of the local file *path* in one cell as a BLOB,
        streamed (``zeroblob`` and incremental BLOB I/O) where the table has
        a rowid."""
        self._editable(info, "update")
        col = info.column(column)
        if col is None or col.generated or info.kind == "view":
            raise BrowserError(tr("A file cannot be loaded into that cell."))
        size = os.path.getsize(path)
        limit = self.conn.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) if hasattr(
            self.conn, "getlimit") else 1_000_000_000
        if size > limit:
            raise BrowserError(tr("The file is larger than a SQLite value may be "
                                  "({limit} bytes).").format(limit=limit))
        where, params = self._row_where(info, key, original)
        table, qcol = qualified(info.name), quote_ident(column)
        sql = f"UPDATE {table} SET {qcol} = zeroblob(?) WHERE {where}"

        def work() -> int:
            self._replay_ok = False       # the file's content is not kept for a replay
            streamed = (info.key_is_rowid and isinstance(key[0], int) and size > 0
                        and self._blobs_open(info.name, column, key[0]))
            if streamed:
                cursor = self._run(sql, [size, *params])
                changed = cursor.rowcount
                cursor.close()
                if changed != 1:
                    raise BrowserError(tr("That row is gone or its key is not unique: nothing "
                                          "was changed."))
                try:
                    with open(path, "rb") as fh, self.conn.blobopen(
                            info.name, column, key[0]) as blob:
                        done = 0
                        while done < size:
                            if cancelled is not None and cancelled():
                                raise Cancelled(tr("Stopped."))
                            data = fh.read(min(1 << 20, size - done))
                            if not data:
                                raise BrowserError(tr("The file became shorter while it "
                                                      "was read."))
                            blob.write(data)
                            done += len(data)
                    return 1
                except (sqlite3.Error, MemoryError) as exc:
                    raise self._error(exc) from exc
            if cancelled is not None and cancelled():
                raise Cancelled(tr("Stopped."))
            with open(path, "rb") as fh:
                data = fh.read(size + 1)
            cursor = self._run(f"UPDATE {table} SET {qcol} = ? WHERE {where}", [data, *params])
            changed = cursor.rowcount
            cursor.close()
            if changed != 1:
                raise BrowserError(tr("That row is gone or its key is not unique: nothing "
                                      "was changed."))
            return 1

        return self._change(
            "update", info.name,
            tr("{table}: {column} = the file {file}").format(
                table=shown(info.name), column=shown(column), file=shown(os.path.basename(path))),
            work, sql=sql, params=f"{size} B")

    def _blobs_open(self, table: str, column: str, rowid: int) -> bool:
        """Whether this SQLite opens a BLOB of *table* at all: a newer one opens none of a
        table with generated columns, and a file is then bound whole."""
        try:
            self.conn.blobopen(table, column, rowid, readonly=True).close()
        except sqlite3.Error as exc:  # (also: the cell holds no BLOB now - that says nothing)
            return "generated columns" not in str(exc)
        return True

    # -- structure ----------------------------------------------------------

    def _structure(self, summary: str, sql: str, target: str = "") -> Change:
        def work() -> int:
            self._run(sql).close()
            return -1

        return self._change("structure", target, summary, work, sql=sql)

    column_definition = staticmethod(lambda *a, **k: column_definition(*a, **k))

    def create_table_sql(self, name: str, columns: list[dict], **options) -> str:
        return create_table_sql(name, columns, **options)

    def create_table(self, name: str, columns: list[dict], **options) -> Change:
        sql = self.create_table_sql(name, columns, **options)
        return self._structure(tr("Table {name} created").format(name=shown(name)), sql, name)

    def rename_table(self, old: str, new: str) -> Change:
        if not new.strip() or new.lower().startswith("sqlite_"):
            raise BrowserError(tr("That is no name a table may have."))
        return self._structure(
            tr("Table {old} renamed to {new}").format(old=shown(old), new=shown(new)),
            f"ALTER TABLE {qualified(old)} RENAME TO {quote_ident(new)}", new)

    def drop_object(self, kind: str, name: str) -> Change:
        if kind not in ("table", "view", "index", "trigger"):
            raise BrowserError(tr("That cannot be dropped."))
        summary = {"table": tr("Table {name} dropped"), "view": tr("View {name} dropped"),
                   "index": tr("Index {name} dropped"),
                   "trigger": tr("Trigger {name} dropped")}[kind]
        return self._structure(summary.format(name=shown(name)),
                               f"DROP {kind.upper()} {qualified(name)}", name)

    def add_column(self, table: str, name: str, decl: str = "", *, notnull: bool = False,
                   default=None, has_default: bool = False) -> Change:
        """ALTER TABLE ADD COLUMN, with SQLite's own conditions said first."""
        if notnull and (not has_default or default is None):
            raise BrowserError(tr("A NOT NULL column added to a table needs a default other "
                                  "than NULL: the rows that are there get it."))
        definition = self.column_definition(name, decl, notnull=notnull, default=default,
                                            has_default=has_default)
        return self._structure(
            tr("{table}: column {column} added").format(table=shown(table), column=shown(name)),
            f"ALTER TABLE {qualified(table)} ADD COLUMN {definition}", table)

    def rename_column(self, table: str, old: str, new: str) -> Change:
        if sqlite3.sqlite_version_info < (3, 25, 0):
            raise BrowserError(self.needs_rebuild(tr("renaming a column"), "3.25"))
        if not new.strip():
            raise BrowserError(tr("Every column needs a name."))
        return self._structure(
            tr("{table}: column {old} renamed to {new}").format(
                table=shown(table), old=shown(old), new=shown(new)),
            f"ALTER TABLE {qualified(table)} RENAME COLUMN {quote_ident(old)} "
            f"TO {quote_ident(new)}", table)

    def drop_column(self, table: str, column: str) -> Change:
        """ALTER TABLE DROP COLUMN. SQLite refuses a column that is part of
        the primary key, UNIQUE, indexed, or named in a view, trigger, CHECK
        or foreign key; the browser then says a rebuild is needed - it does
        not rebuild the table itself."""
        if sqlite3.sqlite_version_info < (3, 35, 0):
            raise BrowserError(self.needs_rebuild(tr("dropping a column"), "3.35"))
        try:
            return self._structure(
                tr("{table}: column {column} dropped").format(table=shown(table),
                                                              column=shown(column)),
                f"ALTER TABLE {qualified(table)} DROP COLUMN {quote_ident(column)}", table)
        except (Cancelled, DatabaseLocked):
            raise
        except BrowserError as exc:
            raise BrowserError(tr(
                "SQLite cannot drop this column in place: {error}\n\nIt would take a rebuild of "
                "the table (a new table, the rows copied, the old one dropped, every index, "
                "trigger and view made again). The browser does not do that; run the steps in "
                "the SQL editor if you need it.").format(error=exc)) from exc

    @staticmethod
    def needs_rebuild(what: str, version: str) -> str:
        return tr("This SQLite ({have}) cannot do {what} in place (it takes {need} or newer); "
                  "it would take a rebuild of the table, which the browser does not do.").format(
            have=sqlite3.sqlite_version, what=what, need=version)

    def create_index(self, name: str, table: str, columns: list[tuple[str, bool]],
                     *, unique: bool = False) -> Change:
        """CREATE [UNIQUE] INDEX *name* ON *table* (*columns*: name, descending)."""
        if not name.strip() or name.lower().startswith("sqlite_"):
            raise BrowserError(tr("That is no name an index may have."))
        if not columns:
            raise BrowserError(tr("An index needs at least one column."))
        cols = ", ".join(f"{quote_ident(c)}{' DESC' if desc else ''}" for c, desc in columns)
        return self._structure(
            tr("Index {name} created on {table}").format(name=shown(name), table=shown(table)),
            f"CREATE {'UNIQUE ' if unique else ''}INDEX {qualified(name)} "
            f"ON {quote_ident(table)} ({cols})", table)

    # -- scripts ------------------------------------------------------------

    def classify(self, sql: str) -> ScriptPlan:
        """Read *sql* ahead without running it: each statement is prepared
        (``EXPLAIN``) while the authorizer notes what it would do."""
        plan = ScriptPlan(split_statements(sql))
        plan.triggers = self.has_triggers()
        after_write = False
        for statement in plan.statements:
            first = first_keyword(statement)
            if first == "EXPLAIN":
                continue
            if first == "VACUUM":
                plan.refused = plan.refused or tr(
                    "VACUUM is not run here: it rewrites the whole file and cannot wait in "
                    "the pending transaction.")
                continue
            if first == "PRAGMA":
                # judged by its words, never prepared: SQLite sets a flag pragma
                # (foreign_keys=OFF) while it prepares it - reading ahead would run it (N12)
                refused, writes = judge_pragma(statement)
                if refused:
                    plan.refused = plan.refused or refused
                elif writes:
                    plan.writes = after_write = True
                continue
            if lacks_where(statement):
                plan.unfiltered.append(statement)
            self.guard.record = record = []
            self.guard.refused = ""
            try:
                check_cte_count(statement)
            except BrowserError as exc:
                self.guard.record = None
                plan.refused = plan.refused or str(exc)
                continue
            self._names()
            try:
                self.conn.execute("EXPLAIN " + statement, placeholder_binding(statement)).close()
            except sqlite3.Error as exc:
                error = _translate(exc, self.guard)
                if isinstance(error, (Cancelled, DatabaseLocked)):
                    raise error from exc
                if "not authorized" in str(exc).lower() or "prohibited" in str(exc).lower():
                    plan.refused = plan.refused or str(error)
                elif after_write or first == "PRAGMA":
                    # it may read what an earlier statement of the script makes
                    plan.unknown += 1
                    if main_verb(statement) not in ("SELECT", "VALUES") and not self.read_only:
                        # (a WITH … INSERT too: review 7, L7). Read-only, it runs as a read:
                        # the Guard refuses it there should it write the file after all - an
                        # INSERT into a TEMP table the script made was refused before it
                        # ran (review 9, L4)
                        plan.writes = True
                else:
                    plan.error = plan.error or str(error)
                continue
            except (ValueError, sqlite3.Warning) as exc:
                plan.error = plan.error or str(exc)
                continue
            finally:
                self.guard.record = None
            wrote = False
            shadow = self.shadow_tables() if record else frozenset()
            for action, arg1, arg2, dbname, _source in record:
                if action in _ROW_ACTIONS and (arg1 or "").lower() in shadow and dbname != "temp":
                    # a virtual table's own storage, by hand: its index would be damaged
                    # once committed (SQLite's defensive mode is not there in this Python -
                    # review 7, L6)
                    plan.refused = plan.refused or tr(
                        "{name} is the storage of a virtual table: it is not written by "
                        "hand here (that would damage its index).").format(name=shown(arg1))
                if action in _TEMP_CREATES or (dbname == "temp" and action in _WRITE_ACTIONS):
                    # what a later statement reads may only exist once this ran (N23)
                    plan.temp_writes = after_write = True
                if action in _DROP_ACTIONS and dbname != "temp":
                    plan.drops.append(f"{_DROP_ACTIONS[action]} {shown(arg1)}")
                if is_write(action, arg1, dbname):
                    wrote = True
                if (action == sqlite3.SQLITE_PRAGMA and arg2 is not None
                        and (arg1 or "").lower() in STORED_PRAGMAS):
                    wrote = True
            if wrote:
                plan.writes = after_write = True
        return plan

    def shadow_tables(self) -> frozenset:
        """The lower-case names of the tables that are a virtual table's own
        storage (``<vtable>_data``, ``_idx``, ``_content``, …)."""
        version = self._one("PRAGMA schema_version")
        cached = getattr(self, "_shadow", None)
        if cached is None or cached[0] != version:
            if self._has_table_list():
                # what SQLite itself says, from the modules: not a guess by the names -
                # an ordinary table "docs_notes" beside an FTS5 "docs" was refused, and a
                # CREATE written with a TAB was missed (review 8, A6)
                listed = self._all("SELECT name, type FROM pragma_table_list "
                                   "WHERE schema = 'main'")
                names = {str(n).lower() for n, kind in listed if kind == "shadow"}
                # a module this Python lacks cannot name its tables: by the names then,
                # for that virtual table only (the program that made it has the module)
                tables = [str(n).lower() for n, kind in listed if kind == "table"]
                for vname in [str(n) for n, kind in listed if kind == "virtual"][:200]:
                    try:
                        self._run(f"SELECT 1 FROM {qualified(vname)} LIMIT 0").close()
                        continue
                    except BrowserError as exc:
                        if isinstance(exc, (Cancelled, DatabaseLocked)):
                            raise
                        if "no such module" not in str(exc).lower():
                            continue
                    prefix = vname.lower() + "_"
                    names.update(n for n in tables if n.startswith(prefix))
                names = frozenset(names)
            else:      # an SQLite before 3.37: by the names
                rows = self._all("SELECT name, sql FROM sqlite_master WHERE type = 'table'")
                virtual = [str(n).lower() for n, sql in rows
                           if _words(sql or "")[:3] == ["CREATE", "VIRTUAL", "TABLE"]]
                names = frozenset(str(n).lower() for n, _sql in rows for v in virtual
                                  if str(n).lower().startswith(v + "_") and str(n).lower() != v)
            self._shadow = (version, names)
        return self._shadow[1]

    def run_script(self, sql: str, params=(), *, cancelled=None, writes: bool | None = None
                   ) -> list[StatementResult]:
        """Run the statements of *sql*. The ones that change the database
        run inside the pending transaction as ONE change; a failing
        statement takes the whole script back. A script's last statement
        is left for the grid to page (``StatementResult.pageable``) when it
        returns rows and can stand in a subquery; other results are fetched
        up to :data:`RESULT_CAP` rows.

        *params*: a dict of named parameters (used by every statement), or a
        sequence - each statement takes as many ``?`` as it has."""
        statements = split_statements(sql)
        if not statements:
            raise BrowserError(tr("There is no statement to run."))
        if writes is None:
            plan = self.classify(sql)
            if plan.refused:
                raise BrowserError(plan.refused)
            writes = plan.writes
        results: list[StatementResult] = []
        positional = None if isinstance(params, dict) else list(params or ())

        def bind(statement: str):
            if positional is None:
                wanted = {p[1:] for p in parameters(statement) if p[0] in ":@$"}
                return {k: v for k, v in params.items() if k in wanted}
            count = sum(1 for p in parameters(statement) if p == "?")
            taken = positional[:count]
            del positional[:count]
            if len(taken) < count:
                raise BrowserError(tr_n(
                    count, "The statement takes {n} parameter and too few are given.",
                    "The statement takes {n} parameters and too few are given."))
            return taken

        last_rows = max((i for i, s in enumerate(statements)
                         if first_keyword(s) in ("SELECT", "VALUES", "WITH")), default=-1)

        made = [0]

        def work() -> int:
            total = 0
            for index, statement in enumerate(statements):
                if cancelled is not None and cancelled():
                    raise Cancelled(tr("Stopped."))
                result = StatementResult(statement)
                results.append(result)
                began = time.monotonic()
                first = first_keyword(statement)
                try:
                    bound = result.bound = bind(statement)
                    # only a statement that reads is watched and its values bounded: an
                    # interrupted write - a TEMP one too - makes SQLite roll back the
                    # whole transaction (review 9, C2)
                    reads = main_verb(statement) in ("SELECT", "VALUES")
                    columns = self.result_columns(statement, bound) if reads else None
                    if columns is not None and index == last_rows \
                            and index == len(statements) - 1:
                        result.pageable, result.columns = True, columns
                        result.seconds = time.monotonic() - began
                        continue
                    width = len(columns) if columns is not None else 0
                    if columns is not None and len(columns) > MAX_GRID_COLUMNS:
                        # read as a page as well, its first 256 columns, said as cut: row by
                        # row, each row came into Python whole (review 10, L2; review 11,
                        # N-L5)
                        result.columns_total = len(columns)
                        columns = columns[:MAX_GRID_COLUMNS]
                    if columns is not None:
                        # a result before the last: read as a page is - each value cut
                        # by SQLite, at most RESULT_CAP rows; it came into Python whole
                        # first, 10,000 rows of any size (review 9, C5)
                        page = self.fetch_page(PageRequest(
                            sql=statement, params=bound, columns=columns, limit=RESULT_CAP,
                            width=width))
                        result.columns, result.rows = columns, page.rows
                        result.truncated = page.more
                        result.seconds = time.monotonic() - began
                        continue
                    with self.reads(computed=True) if reads else _nothing():
                        cursor = self._run(statement, bound, trusted=False)
                        try:
                            if cursor.description:
                                result.columns = [d[0] for d in cursor.description]
                                result.rows, result.truncated = _bounded_rows(cursor)
                            elif first in ("INSERT", "UPDATE", "DELETE", "REPLACE", "WITH"):
                                result.rows_changed = cursor.rowcount
                                total += max(0, cursor.rowcount)
                        except (sqlite3.Error, MemoryError) as exc:
                            raise self._error(exc) from exc
                        finally:
                            cursor.close()
                except BrowserError as exc:
                    result.error = str(exc)
                    result.seconds = time.monotonic() - began
                    raise
                result.seconds = time.monotonic() - began
                if writes and first in ("CREATE", "ALTER"):
                    made[0] += 1
                    if made[0] % 32 == 0:
                        self.check_schema_depth()   # never far past the depth that is safe
            if writes and made[0]:
                self.check_schema_depth()    # the script may have made views or triggers
            return total

        if not writes:
            self.guard.reads_only = True
            try:
                work()
            except (Cancelled, DatabaseLocked, TransactionLost):
                raise
            except BrowserError:
                pass  # the failed statement carries its error
            finally:
                self.guard.reads_only = False
                self._journal_after_script()
            return results
        self._writable()
        summary = tr_n(len(statements), "SQL: {n} statement", "SQL: {n} statements")
        try:
            change = self._change("sql", "", summary, work, sql=";\n".join(statements))
            change.params = ", ".join(_short(v) for v in (
                params.values() if isinstance(params, dict) else params or ()))
        except (Cancelled, DatabaseLocked, BackupFailed, TransactionLost, FileReplaced):
            raise
        except BrowserError as exc:
            if not results:
                raise
            results[-1].error = tr("{error}\n\nNothing of this script was kept.").format(
                error=exc)
        finally:
            self._journal_after_script()
        return results

    def _journal_after_script(self) -> None:
        """After every script: the journal mode and synchronous level are
        still safe (the authorizer refuses the others; this is the check
        behind it)."""
        if self.read_only:
            return
        try:
            self.safe_journal()
        except (Cancelled, DatabaseLocked):
            pass
        except BrowserError as exc:
            log.warning("the journal could not be checked after a script: %s", exc)

    def explain_query_plan(self, sql: str, params=()) -> list[tuple[int, int, str]]:
        """``(id, parent, detail)`` of EXPLAIN QUERY PLAN for the first statement."""
        statements = split_statements(sql)
        if not statements:
            raise BrowserError(tr("There is no statement to explain."))
        statement = statements[0]
        if isinstance(params, dict):
            wanted = {p[1:] for p in parameters(statement) if p[0] in ":@$"}
            bound = {k: v for k, v in params.items() if k in wanted}
        else:
            count = sum(1 for p in parameters(statement) if p == "?")
            bound = (list(params or ()) + [None] * count)[:count]
        rows = self._all("EXPLAIN QUERY PLAN " + statement, bound, trusted=False, cap=2000)
        return [(int(r[0]), int(r[1]), str(r[3])) for r in rows]

    # -- the database itself ---------------------------------------------

    def database_info(self) -> dict:
        """Page size, encoding, journal mode and the rest of the Database tab."""
        info: dict = {"path": self.path, "read_only": self.read_only,
                      "immutable": self.immutable, "hardening": self.report}
        for pragma in ("page_size", "page_count", "freelist_count", "encoding", "journal_mode",
                       "user_version", "application_id", "schema_version", "auto_vacuum",
                       "foreign_keys", "data_version"):
            try:
                row = self._one(f"PRAGMA {pragma}")
                info[pragma] = row[0] if row else None
            except (Cancelled, DatabaseLocked):
                raise
            except BrowserError as exc:
                info[pragma] = None
                info.setdefault("errors", []).append(str(exc))
        try:
            info["file_size"] = os.path.getsize(self.path)
        except OSError:
            info["file_size"] = None
        info["sidecars"] = sidecars(self.path)
        info["in_transaction"] = bool(self.conn.in_transaction)
        info["pending"] = len(self.changes)
        info["backup"] = self.backup_path
        return info

    def check(self, kind: str, limit: int = 200) -> list[str]:
        """``integrity_check``, ``quick_check`` or ``foreign_key_check``:
        the lines SQLite reports (``["ok"]`` when it finds nothing)."""
        if kind in ("integrity_check", "quick_check"):
            rows = self._all(f"PRAGMA {kind}({int(limit)})", cap=limit)
            return [shown(line) for r in rows for line in str(r[0]).splitlines()[:limit]]
        if kind == "foreign_key_check":
            rows = self._all("PRAGMA foreign_key_check", cap=limit)
            if not rows:
                return ["ok"]
            return [tr("{table}: the row {rowid} points to a missing row of {parent}").format(
                table=shown(r[0]), rowid=_short(r[1]), parent=shown(r[2])) for r in rows]
        raise BrowserError(tr("Unknown check."))

    def checkpoint(self) -> tuple[int, int, int]:
        """``wal_checkpoint(TRUNCATE)``: (busy, log frames, checkpointed) -
        (0, 0, 0) for a database without a write-ahead log."""
        if self.conn.in_transaction:
            raise BrowserError(tr("There are pending changes: commit or revert them first."))
        row = self._one("PRAGMA wal_checkpoint(TRUNCATE)")
        return (int(row[0]), int(row[1]), int(row[2])) if row else (0, 0, 0)

    def snapshot(self, dest: str, *, cancelled=None, progress=None) -> None:
        """A consistent copy of the committed database in the new file
        *dest* (SQLite's backup: pages, not statements). Refused while a
        transaction is open - a copy must never hold half of one."""
        if self.conn.in_transaction:
            raise BrowserError(tr("There are pending changes: commit or revert them first."))
        copy_database(self.conn, dest, cancelled=cancelled, progress=progress,
                      guard=self.guard)


def copy_database(conn: sqlite3.Connection, dest: str, *, cancelled=None, progress=None,
                  guard: "Guard | None" = None) -> None:
    """SQLite's online backup of *conn* into the new private file *dest*,
    opened through :func:`connect`. The copy is made inside a read
    transaction of *conn* (N8): another program writing meanwhile waits for
    it (a rollback journal) or writes past it (a write-ahead log) - it can
    no longer make the backup start over and over, as it did with each of
    its commits. Bounded: as many steps as the file has pages / BACKUP_PAGES."""
    from core.local_fs import create_private_file

    create_private_file(dest, 0o600).close()
    target, _target_guard, _report = connect(dest, read_only=False)
    began_here = False
    try:
        def step(_status, remaining, total) -> None:
            if progress is not None:
                progress(total - remaining, total)
            if cancelled is not None and cancelled():
                raise Cancelled(tr("Stopped."))

        try:
            if not conn.in_transaction:
                with trusted(guard) if guard is not None else _nothing():
                    conn.execute("BEGIN")
                    conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
                began_here = True
            conn.backup(target, pages=BACKUP_PAGES, progress=step, sleep=0)
        except sqlite3.Error as exc:
            raise BrowserError(tr("The copy could not be written: {error}").format(
                error=exc)) from exc
    except BaseException:
        target.close()
        try:
            os.remove(dest)
        except OSError:
            pass
        raise
    finally:
        if began_here:
            try:
                with trusted(guard) if guard is not None else _nothing():
                    conn.execute("COMMIT")
            except sqlite3.Error as exc:
                log.info("ending the backup's read: %s", exc)
    target.close()


class _nothing:
    def __enter__(self):
        return None

    def __exit__(self, *exc) -> None:
        return None


#: Pages a backup step copies (8 MB of 4 KB pages; Stop is looked at between two).
BACKUP_PAGES = 2048


__all__ = [
    "BUSY_MS", "CELL_CAP", "EXTENSIONS", "LIMITS", "MAGIC", "MAX_GRID_COLUMNS", "RESULT_CAP",
    "SCHEMA_CAP", "TEXT_PREVIEW", "BackupFailed", "Big", "BrowserError", "Cancelled", "Change",
    "Column", "DatabaseLocked", "Filter", "ForeignKey", "Guard", "Index", "Page", "PageRequest",
    "ScriptPlan", "Session", "StatementResult", "TableInfo", "TransactionLost", "FileReplaced",
    "FileChanged", "remove_own_logs", "TableChanged", "fold",
    "RowChanged", "HotJournal", "page_extras", "text_literal", "file_identity", "connect",
    "replay_script", "bound_sql", "head_word", "open_here", "SPILL_BYTES", "MEMORY_BUDGET",
    "reading", "memory_meter", "is_write", "qualified", "computing", "COMPUTED_LIMIT",
    "trusted", "and_tree", "concat_tree", "schema_statement", "judge_pragma", "affinity", "check_type_name",
    "clip", "column_definition", "copy_database", "create_table_sql", "database_uri", "filter_sql", "first_keyword", "has_sqlite_name",
    "is_sqlite_header", "lacks_where", "open_session", "page_sql", "parameters", "parse_filter", "placeholder_binding",
    "quote_ident", "read_header", "schema_depth", "MAX_SCHEMA_DEPTH", "MAX_CTES", "cte_count", "cells_of", "guarded", "shown", "sidecars", "split_statements", "sql_literal",
    "storage_class", "tokens", "unexpected_class",
]


#: For the import and export (core.sqlite_transfer), which build their own reads.
guarded = _guarded
cells_of = _cells
