"""Import and export of the SQLite browser: CSV in; CSV, JSON and SQL out.

All of it runs on the worker that owns the connection (core.sqlite_worker)
and is streamed: a file is read and written in pieces, rows are fetched in
batches, and a value too large for memory (a BLOB of hundreds of megabytes)
is copied from the database to the file piece by piece
(core.sqlite_browser.Session.cell_chunks). Every loop looks at the request's
Cancel.

* :func:`preview_csv` reads the start of a CSV file and guesses its
  encoding, delimiter, whether the first line is a header, and a type per
  column; :func:`import_csv` then loads the file into a new or an existing
  table as ONE pending change - cancelled or failed, nothing of it stays.
* :func:`export_rows` writes a table or a statement's result as CSV, JSON
  or SQL ``INSERT`` statements; :func:`export_dump` the whole database as an
  SQL script (schema, rows, then indexes, triggers and views).

An export is written to a temporary name beside its destination and renamed
into place when it is complete.
"""

from __future__ import annotations

import base64
import codecs
import csv
import io
import json
import logging
import os
import re
import secrets
import sqlite3
from dataclasses import dataclass, field

from core import sqlite_browser as SB
from core.i18n import tr, tr_n

log = logging.getLogger(__name__)

#: Encodings offered for a CSV file; the first that decodes the sample wins.
ENCODINGS = ("utf-8", "utf-16", "cp1252", "latin-1")
#: Delimiters offered, and tried when guessing.
DELIMITERS = (",", ";", "\t", "|")
#: Bytes of a CSV file read for the preview.
SAMPLE_BYTES = 256 * 1024
#: Rows of the preview.
PREVIEW_ROWS = 50
#: Rows inserted per batch.
BATCH = 500
#: Columns a CSV file may have (SQLite's own limit for a table).
MAX_COLUMNS = 2000
#: A value over this many bytes is streamed into an export, not loaded.
EXPORT_CAP = 1024 * 1024
#: Tables up to this many columns are exported with large values streamed
#: (two expressions per column must fit SQLite's 2000 result columns).
STREAMED_COLUMNS = 900

FORMATS = ("csv", "json", "sql")


@dataclass
class CsvPreview:
    encoding: str
    delimiter: str
    header: bool
    names: list[str]
    types: list[str]
    rows: list[list[str]] = field(default_factory=list)
    size: int = 0


def guess_encoding(sample: bytes) -> str:
    """The encoding of a CSV file from its first bytes: a byte-order mark
    says it; else UTF-8 when it decodes, else Windows-1252."""
    if sample.startswith(codecs.BOM_UTF8):
        return "utf-8"
    if sample.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.start < len(sample) - 4:   # not just a character cut by the sample's end
            return "cp1252"
    return "utf-8"


def _codec(encoding: str) -> str:
    """The codec that reads *encoding* without handing a byte-order mark on."""
    name = (encoding or "utf-8").lower().replace("_", "-")
    if name in ("utf-8", "utf8"):
        return "utf-8-sig"
    try:
        codecs.lookup(name)
    except LookupError as exc:
        raise SB.BrowserError(tr("Unknown text encoding: {name}").format(
            name=SB.shown(encoding))) from exc
    return name


def guess_delimiter(text: str) -> str:
    """The delimiter of CSV *text*: the one that splits its first lines into
    the same number (more than one) of fields; a comma when none does."""
    lines = [line for line in text.splitlines()[:20] if line.strip()]
    best, best_fields = ",", 1
    for delimiter in DELIMITERS:
        try:
            counts = [len(row) for row in csv.reader(lines, delimiter=delimiter)]
        except csv.Error:
            continue
        if counts and counts[0] > best_fields and len(set(counts)) == 1:
            best, best_fields = delimiter, counts[0]
    return best


_INT = re.compile(r"[+-]?\d{1,18}\Z")
_REAL = re.compile(r"[+-]?(\d+\.\d*|\.\d+|\d+)([eE][+-]?\d+)?\Z")


def guess_types(rows: list[list[str]], width: int) -> list[str]:
    """INTEGER, REAL or TEXT per column, from the values of *rows* (empty
    cells say nothing; a column of only empty cells is TEXT). A number with
    a leading zero ("007", a postcode) stays TEXT."""
    types = []
    for index in range(width):
        values = [row[index].strip() for row in rows if index < len(row) and row[index].strip()]
        if not values:
            types.append("TEXT")
        elif all(_INT.match(v) and not _leading_zero(v) for v in values):
            types.append("INTEGER")
        elif all(_REAL.match(v) and not _leading_zero(v) for v in values):
            types.append("REAL")
        else:
            types.append("TEXT")
    return types


def _leading_zero(text: str) -> bool:
    digits = text.lstrip("+-")
    return len(digits) > 1 and digits[0] == "0" and digits[1].isdigit()


def _looks_like_header(rows: list[list[str]]) -> bool:
    """The first row names the columns: every cell non-empty, distinct, no
    number - and the rows below hold a number somewhere or are there at all."""
    if not rows:
        return False
    first = [cell.strip() for cell in rows[0]]
    if not all(first) or len(set(c.lower() for c in first)) != len(first):
        return False
    return not any(_REAL.match(cell) for cell in first)


def unique_names(names: list[str]) -> list[str]:
    """*names* made usable as column names: empty ones named, repeated ones
    numbered (case does not tell SQLite's column names apart)."""
    out, seen = [], set()
    for index, name in enumerate(names, 1):
        base = name.strip() or tr("column{n}").format(n=index)
        candidate, number = base, 1
        while candidate.lower() in seen:
            number += 1
            candidate = f"{base}_{number}"
        seen.add(candidate.lower())
        out.append(candidate)
    return out


def preview_csv(path: str, *, encoding: str | None = None, delimiter: str | None = None,
                header: bool | None = None) -> CsvPreview:
    """Read the start of the CSV file *path*; what is not given is guessed."""
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        sample = fh.read(SAMPLE_BYTES)
    encoding = encoding or guess_encoding(sample)
    codec = _codec(encoding)
    try:
        text = codecs.getincrementaldecoder(codec)("strict").decode(sample, final=False)
    except UnicodeDecodeError as exc:
        raise SB.BrowserError(tr("The file is not {encoding} text (byte {offset}). Choose "
                                 "another encoding.").format(encoding=encoding,
                                                             offset=exc.start)) from exc
    if len(sample) == SAMPLE_BYTES and "\n" in text:
        text = text[:text.rindex("\n") + 1]   # the last line may be cut
    delimiter = delimiter or guess_delimiter(text)
    rows: list[list[str]] = []
    try:
        for row in csv.reader(io.StringIO(text, newline=""), delimiter=delimiter):
            if row:
                rows.append(row)
            if len(rows) > PREVIEW_ROWS:
                break
    except csv.Error as exc:
        raise SB.BrowserError(tr("The file cannot be read as CSV: {error}").format(
            error=exc)) from exc
    width = max((len(row) for row in rows), default=0)
    if width > MAX_COLUMNS:
        raise SB.BrowserError(tr("The file has {n} columns; a SQLite table holds {max}. "
                                 "Is the delimiter right?").format(n=width, max=MAX_COLUMNS))
    if header is None:
        header = _looks_like_header(rows)
    body = rows[1:] if header else rows
    names = unique_names((rows[0] if header and rows else []) + [""] * width)[:width]
    return CsvPreview(encoding, delimiter, bool(header), names,
                      guess_types(body, width), body[:PREVIEW_ROWS], size)


def _convert(text: str, decl: str, empty_is_null: bool):
    if text == "" and empty_is_null:
        return None
    if decl == "INTEGER" and _INT.match(text.strip()):
        return int(text)
    if decl in ("INTEGER", "REAL") and _REAL.match(text.strip()):
        return float(text)
    return text


def import_csv(session: SB.Session, request, path: str, table: str, *, names: list[str | None],
               types: list[str] | None = None, encoding: str = "utf-8", delimiter: str = ",",
               header: bool = True, create: bool = True, empty_is_null: bool = True) -> SB.Change:
    """Load the CSV file *path* into *table* as one pending change.

    *names*: the table column each CSV column goes into (None: left out).
    With *create* the table is made first, its columns typed by *types*
    (INTEGER, REAL, TEXT) and the values converted accordingly; into an
    existing table the texts are bound as they are and the columns'
    affinity decides. An empty cell is NULL unless *empty_is_null* is off.
    A line with more cells than columns stops the import (nothing stays)."""
    if len(delimiter) != 1:
        raise SB.BrowserError(tr("The delimiter is one character."))
    used = [(index, name) for index, name in enumerate(names) if name]
    if not used:
        raise SB.BrowserError(tr("No column is chosen for the import."))
    types = list(types or [])
    types += ["TEXT"] * (len(names) - len(types))
    decls = [types[index] if create else "" for index, _name in used]
    codec = _codec(encoding)
    size = max(1, os.path.getsize(path))
    insert = (f"INSERT INTO {SB.qualified(table)} "
              f"({', '.join(SB.quote_ident(name) for _i, name in used)}) "
              f"VALUES ({', '.join('?' * len(used))})")
    created = ""
    if create:
        created = session.create_table_sql(
            table, [{"name": name, "decl": types[index]} for index, name in used])
    counted = [0]

    def work() -> int:
        if created:
            session.cursor(created).close()
        batch: list[list] = []
        with open(path, "rb") as raw:
            text = io.TextIOWrapper(raw, encoding=codec, errors="strict", newline="")
            reader = csv.reader(text, delimiter=delimiter)
            try:
                for row in reader:
                    if not row:
                        continue
                    if skip_header[0]:
                        skip_header[0] = False
                        continue
                    if len(row) > len(names):
                        raise SB.BrowserError(tr(
                            "Line {line} has {n} cells, more than the {width} columns of the "
                            "preview. Nothing was imported.").format(
                                line=reader.line_num, n=len(row), width=len(names)))
                    batch.append([
                        _convert(row[index], decl, empty_is_null) if index < len(row) else None
                        for (index, _name), decl in zip(used, decls)])
                    if len(batch) >= BATCH:
                        request.check()
                        session.run_many(insert, batch)
                        counted[0] += len(batch)
                        batch = []
                        request.report(raw.tell(), size, tr_n(
                            counted[0], "{n} row", "{n} rows"))
            except UnicodeDecodeError as exc:
                raise SB.BrowserError(tr(
                    "The file is not {encoding} text (near line {line}). Nothing was "
                    "imported.").format(encoding=encoding, line=reader.line_num + 1)) from exc
            except csv.Error as exc:
                raise SB.BrowserError(tr(
                    "Line {line} cannot be read as CSV: {error}. Nothing was imported.").format(
                        line=reader.line_num, error=exc)) from exc
            finally:
                text.detach()
        if batch:
            request.check()
            session.run_many(insert, batch)
            counted[0] += len(batch)
        return counted[0]

    skip_header = [bool(header)]
    change = session.record_change(
        "import", table,
        tr("{table}: CSV import of {file}").format(table=SB.shown(table),
                                                  file=SB.shown(os.path.basename(path))),
        work, sql=(created + ";\n" if created else "") + insert)
    change.summary = tr_n(change.rows, "{table}: {n} row imported from {file}",
                          "{table}: {n} rows imported from {file}",
                          table=SB.shown(table), file=SB.shown(os.path.basename(path)))
    return change


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------


@dataclass
class ExportSource:
    """What to export: a table or view (*info*), or a statement."""

    info: SB.TableInfo | None = None
    sql: str | None = None
    params: object = ()
    filters: list = field(default_factory=list)
    order: list = field(default_factory=list)
    name: str = "result"       # the table name of an SQL export


class _Rows:
    """The rows of an :class:`ExportSource`, one list of cells at a time. A
    large value of a table with a key is a :class:`~core.sqlite_browser.Big`
    whose bytes :meth:`chunks` hands out."""

    def __init__(self, session: SB.Session, source: ExportSource, *,
                 stored_only: bool = False) -> None:
        self.session = session
        self.source = source
        info = source.info
        self.streamed = False
        self.nkey = 0
        if info is not None:
            # (*stored_only*: no generated column - an INSERT may not name one)
            self.names = [c.name for c in info.columns if c.hidden != 1
                          and not (stored_only and c.generated)]
            table = SB.qualified(info.name)
            where, params = SB.filter_sql(source.filters)
            order = ""
            if source.order:
                order = " ORDER BY " + ", ".join(
                    f"{SB.quote_ident(n)}{' DESC' if d else ''}" for n, d in source.order)
            self.streamed = bool(info.key) and info.kind != "view" \
                and len(self.names) <= STREAMED_COLUMNS
            if self.streamed:
                key = [k if info.key_is_rowid else SB.quote_ident(k) for k in info.key]
                self.nkey = len(key)
                select = list(key)
                for name in self.names:
                    select.extend(SB.guarded(SB.quote_ident(name), EXPORT_CAP, 0))
            else:
                select = [SB.quote_ident(n) for n in self.names]
            self.cursor = session.cursor(
                f"SELECT {', '.join(select)} FROM {table}{where}{order}", params)
        else:
            self.cursor = session.cursor(source.sql, source.params or (), trusted=False)
            self.names = [d[0] for d in self.cursor.description or ()]
        self.key: tuple | None = None

    def __iter__(self):
        ncols = len(self.names)
        try:
            while True:
                try:
                    batch = self.cursor.fetchmany(100)
                except (sqlite3.Error, MemoryError) as exc:
                    raise self.session.translate(exc) from exc
                if not batch:
                    return
                for raw in batch:
                    if self.streamed:
                        self.key = tuple(raw[:self.nkey])
                        yield SB.cells_of(raw, self.nkey, ncols)
                    else:
                        yield list(raw)
        finally:
            self.cursor.close()

    def chunks(self, column: str):
        """The bytes of the current row's large cell *column*."""
        return self.session.cell_chunks(self.source.info, self.key, column)

    def text_chunks(self, column: str):
        """The same as text, decoded piece by piece."""
        decoder = codecs.getincrementaldecoder(self.session.encoding())("replace")
        for data in self.chunks(column):
            text = decoder.decode(data)
            if text:
                yield text
        tail = decoder.decode(b"", final=True)
        if tail:
            yield tail


def _hex_chunks(chunks):
    for data in chunks:
        yield data.hex()


def _float_text(value: float) -> str | None:
    if value != value:
        return None
    if value in (float("inf"), float("-inf")):
        return "Infinity" if value > 0 else "-Infinity"
    return repr(value)


class _CsvWriter:
    extension = "csv"

    def __init__(self, out, names: list[str], *, delimiter: str = ",", header: bool = True,
                 **_ignored) -> None:
        self.out = out
        self.buffer = io.StringIO(newline="")
        self.writer = csv.writer(self.buffer, delimiter=delimiter, lineterminator="\r\n")
        self.mark = "AXROSS" + secrets.token_hex(16).upper()
        if header:
            self.out.write(self._line(names))

    def _line(self, cells: list) -> str:
        self.buffer.seek(0)
        self.buffer.truncate()
        self.writer.writerow(cells)
        return self.buffer.getvalue()

    def row(self, cells: list, rows: _Rows) -> None:
        plain, big = [], []
        for name, value in zip(rows.names, cells):
            if isinstance(value, SB.Big):
                plain.append(f"{self.mark}{len(big)}Z")
                big.append((name, value))
            elif value is None:
                plain.append("")
            elif isinstance(value, (bytes, bytearray)):
                plain.append(bytes(value).hex())
            elif isinstance(value, float):
                plain.append(_float_text(value) or "")
            else:
                plain.append(value)
        line = self._line(plain)
        if not big:
            self.out.write(line)
            return
        for index, (name, value) in enumerate(big):
            before, line = line.split(f"{self.mark}{index}Z", 1)
            self.out.write(before)
            if value.kind == "blob":
                for piece in _hex_chunks(rows.chunks(name)):
                    self.out.write(piece)
            else:
                self.out.write('"')
                for piece in rows.text_chunks(name):
                    self.out.write(piece.replace('"', '""'))
                self.out.write('"')
        self.out.write(line)

    def close(self) -> None:
        pass


class _JsonWriter:
    extension = "json"

    def __init__(self, out, names: list[str], **_ignored) -> None:
        self.out = out
        self.keys = [json.dumps(name, ensure_ascii=False) for name in unique_names(names)]
        self.first = True
        self.out.write("[")

    def row(self, cells: list, rows: _Rows) -> None:
        out = self.out
        out.write("\n {" if self.first else ",\n {")
        self.first = False
        for index, (name, value) in enumerate(zip(rows.names, cells)):
            out.write(("" if index == 0 else ", ") + self.keys[index] + ": ")
            if isinstance(value, SB.Big):
                if value.kind == "blob":
                    out.write('{"$blob": "')
                    carry = b""
                    for data in rows.chunks(name):
                        data = carry + data
                        cut = len(data) - len(data) % 3
                        out.write(base64.b64encode(data[:cut]).decode("ascii"))
                        carry = data[cut:]
                    out.write(base64.b64encode(carry).decode("ascii") + '"}')
                else:
                    out.write('"')
                    for piece in rows.text_chunks(name):
                        out.write(json.dumps(piece, ensure_ascii=False)[1:-1])
                    out.write('"')
            elif isinstance(value, (bytes, bytearray)):
                out.write('{"$blob": "' + base64.b64encode(bytes(value)).decode("ascii") + '"}')
            elif isinstance(value, float):
                text = _float_text(value)
                out.write("null" if text is None else
                          json.dumps(text) if "Infinity" in text else text)
            else:
                out.write(json.dumps(value, ensure_ascii=False))
        out.write("}")

    def close(self) -> None:
        self.out.write("\n]\n")


#: Bytes of a large cell read at a time (core.sqlite_browser.Session.cell_chunks).
CELL_CHUNK = 1 << 20


class RawText(bytes):
    """A stored text that is no valid UTF-8: its bytes (a dump writes them
    back as text, ``CAST(X'…' AS TEXT)``, never with replacement marks)."""


def _raw_text(raw: bytes):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return RawText(raw)


class _SqlWriter:
    extension = "sql"

    def __init__(self, out, names: list[str], *, table: str = "result",
                 columns: list[str] | None = None, **_ignored) -> None:
        self.out = out
        cols = columns if columns is not None else unique_names(names)
        self.head = (f"INSERT INTO {SB.quote_ident(table)} "
                     f"({', '.join(SB.quote_ident(c) for c in cols)}) VALUES (")

    def row(self, cells: list, rows: _Rows) -> None:
        out = self.out
        out.write(self.head)
        for index, (name, value) in enumerate(zip(rows.names, cells)):
            if index:
                out.write(", ")
            if isinstance(value, SB.Big):
                if value.kind == "blob":
                    out.write("X'")
                    for piece in _hex_chunks(rows.chunks(name)):
                        out.write(piece)
                    out.write("'")
                elif rows.session.encoding() == "utf-8" and not _valid_text(
                        rows.chunks(name), "utf-8"):
                    # its bytes, as a small value's are (CAST(X'…' AS TEXT)): decoded with
                    # replacement marks it lost them (review 4, L2)
                    out.write("CAST(")
                    _write_hex_tree(out, rows.chunks(name), -(-value.size // CELL_CHUNK))
                    out.write(" AS TEXT)")
                else:
                    # quoted pieces, never a cast of bytes: the target's encoding reads them
                    out.write("(''")
                    for piece in rows.text_chunks(name):
                        out.write(" || " + SB.text_literal(piece))
                    out.write(")")
            elif isinstance(value, RawText):
                out.write("CAST(X'" + bytes(value).hex() + "' AS TEXT)")
            else:
                out.write(SB.sql_literal(value))
        out.write(");\n")

    def close(self) -> None:
        pass


_WRITERS = {"csv": _CsvWriter, "json": _JsonWriter, "sql": _SqlWriter}


class _Output:
    """The file an export writes: a temporary name beside *path*, renamed
    into place by :meth:`commit`, removed otherwise."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.part = f"{path}.{secrets.token_hex(4)}.part"
        self.fh = open(self.part, "x", encoding="utf-8", newline="")

    def commit(self) -> None:
        self.fh.flush()
        os.fsync(self.fh.fileno())
        self.fh.close()
        os.replace(self.part, self.path)

    def abort(self) -> None:
        try:
            self.fh.close()
        finally:
            try:
                os.remove(self.part)
            except OSError:
                pass


def _write_rows(session, request, source: ExportSource, writer_for, counted: list, *,
                stored_only: bool = False) -> int:
    # every read of an export is watched, and a view's or a statement's values bounded
    # (it ran unwatched to its end - review 9, C3); a statement that may write is not
    # stopped by the watch (C2). The bound is decided from the whole description: a
    # filter or a sort on a VIRTUAL column computes it even where it is not written
    # (review 13, N13-L2)
    computed = source.info is None or source.info.kind == "view" or SB._computes(source.info)
    if source.info is None and SB.main_verb(source.sql or "") not in ("SELECT", "VALUES"):
        return _write_rows_of(session, request, source, writer_for, counted, stored_only)
    with session.reads(computed=computed):
        return _write_rows_of(session, request, source, writer_for, counted, stored_only)


def _write_rows_of(session, request, source: ExportSource, writer_for, counted: list,
                   stored_only: bool = False) -> int:
    rows = _Rows(session, source, stored_only=stored_only)
    writer = writer_for(rows)
    count = 0
    for cells in rows:
        writer.row(cells, rows)
        count += 1
        if count % 200 == 0:
            request.check()
            counted[0] += 200
            request.report(counted[0], 0, tr_n(counted[0], "{n} row", "{n} rows"))
    writer.close()
    counted[0] += count % 200
    return count


def export_rows(session: SB.Session, request, source: ExportSource, path: str, fmt: str,
                *, delimiter: str = ",", header: bool = True) -> int:
    """Write *source* to the local file *path* as *fmt* (csv, json, sql);
    the number of rows. In CSV a BLOB is its hex digits and NULL an empty
    cell; in JSON a BLOB is ``{"$blob": base64}``; SQL is one INSERT per
    row into the table ``source.name``."""
    if fmt not in _WRITERS:
        raise SB.BrowserError(tr("Unknown export format."))
    # INSERTs name the stored columns only: SQLite refuses a value for a generated one, and
    # the export could not be read in again (review 12, N12-L7) - as the dump. Only the
    # columns read and written are narrowed; the description stays whole (N13-L2)
    stored_only = fmt == "sql" and source.info is not None and source.info.kind != "view"
    output = _Output(path)
    try:
        def writer_for(rows: _Rows):
            columns = None
            if fmt == "sql" and source.info is not None:
                columns = rows.names
            return _WRITERS[fmt](output.fh, rows.names, delimiter=delimiter, header=header,
                                 table=source.name, columns=columns)

        count = _write_rows(session, request, source, writer_for, [0], stored_only=stored_only)
        output.commit()
        return count
    except BaseException:
        output.abort()
        raise


#: Virtual-table modules whose rows are written into a dump as INSERTs.
DUMPED_MODULES = ("fts3", "fts4", "fts5", "rtree", "rtree_i32")


def _module(sql: str) -> tuple[str, str]:
    """(module, its arguments as written) of a CREATE VIRTUAL TABLE."""
    words = list(SB.tokens(sql))
    for index, (kind, text, pos) in enumerate(words):
        if kind == "word" and text.upper() == "USING":
            for kind2, text2, pos2 in words[index + 1:]:
                if kind2 in ("word", "ident"):
                    name = text2.strip('"`[]').lower()
                    return name, sql[pos2 + len(text2):]
    return "", ""


def _content_option(arguments: str) -> str | None:
    """The ``content=`` option of an FTS table: None when it has none, ""
    for a contentless one, else the table it reads from."""
    match = re.search(r"\bcontent\s*=\s*('(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|[\w$]+)",
                      arguments, re.IGNORECASE)
    if match is None:
        return None
    value = match.group(1)
    return value[1:-1] if value[:1] in "'\"" else value


def _properties(session: SB.Session) -> dict:
    """What a copy of the database must have of its file: page size,
    encoding, auto-vacuum, journal mode and the two version numbers."""
    out = {}
    for pragma in ("page_size", "encoding", "auto_vacuum", "journal_mode", "user_version",
                   "application_id"):
        row = session._one(f"PRAGMA {pragma}")
        out[pragma] = row[0] if row else None
    out["encoding"] = {"utf-16le": "UTF-16le", "utf-16be": "UTF-16be"}.get(
        str(out["encoding"] or "").lower(), "UTF-8")
    for pragma in ("page_size", "auto_vacuum", "user_version", "application_id"):
        out[pragma] = int(out[pragma]) if isinstance(out[pragma], int) else 0
    out["journal_mode"] = str(out["journal_mode"] or "delete").lower()
    return out


def _stored_columns(info: SB.TableInfo) -> list[SB.Column]:
    """The columns a copy of *info*'s rows writes: the stored ones - and the
    rowid of a rowid table that has no INTEGER PRIMARY KEY (anything that
    keeps rowids would point elsewhere with new ones - N14)."""
    stored = [c for c in info.columns if not c.generated and c.hidden == 0]
    if (info.kind in ("table", "virtual") and not info.without_rowid and info.key_is_rowid
            and info.rowid and info.integer_primary_key is None
            and not info.column(info.rowid)):
        stored = [SB.Column(-1, info.rowid, "", False, None, 0, 0)] + stored
    return stored


def _schema(session: SB.Session):
    """(tables, later, refused): the schema in its own order, each
    statement checked (core.sqlite_browser.schema_statement); *refused*
    names what holds more than one statement or is no CREATE of its kind."""
    tables, later, refused = [], [], []
    for kind, name, _table, sql in session._all(
            "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL "
            "ORDER BY rowid"):
        if not isinstance(name, str) or not isinstance(sql, str):
            continue
        statement = SB.schema_statement(sql, str(kind))
        if statement is None:
            refused.append(name)
            continue
        (tables if kind == "table" else later).append((str(kind), name, statement))
    return tables, later, refused


def export_dump(session: SB.Session, request, path: str) -> dict:
    """See :func:`_export_dump`: every read of it watched (review 9, C3)."""
    with session.reads():
        return _export_dump(session, request, path)


def _export_dump(session: SB.Session, request, path: str) -> dict:
    """Write the whole database as an SQL script to the local file *path*:
    its page size, encoding and auto-vacuum (for an empty target), its
    user_version and application_id, the tables and their rows (with the
    rowids of a table that has no INTEGER PRIMARY KEY), the virtual tables
    of FTS3/4/5 and R*Tree with theirs (an external-content FTS table
    rebuilt from its table, a contentless one created empty), sqlite_stat1,
    then indexes, triggers and views, and a write-ahead log's journal mode.
    Each schema statement is checked first: one that is not exactly one
    CREATE of its kind is left out, with a comment (N1). Returns
    ``{"tables": n, "rows": n, "skipped": [names]}``."""
    tables, later, refused = _schema(session)
    props = _properties(session)
    modules = {str(m).lower() for (m,) in session._all("PRAGMA module_list")}
    names = {str(n).lower() for (n,) in session._all(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    output = _Output(path)
    out = output.fh
    total = [0]
    done_tables = 0
    skipped = list(refused)
    # texts read as their bytes when they are no valid UTF-8 (review 3, L2)
    factory, session.conn.text_factory = session.conn.text_factory, _raw_text
    virtual: list[tuple[str, str, SB.TableInfo]] = []
    try:
        for name in refused:
            out.write(f"-- not dumped: the schema text of {SB.shown(name)} is not one CREATE "
                      f"statement\n")
        out.write(f"PRAGMA page_size={props['page_size']};\n"
                  f"PRAGMA auto_vacuum={props['auto_vacuum']};\n"
                  f"PRAGMA encoding='{props['encoding']}';\n")
        # rows that break a CHECK exist in real files (an older schema wrote them): the
        # dump keeps them, and its replay takes them (review 7, L3)
        out.write("PRAGMA foreign_keys=OFF;\nPRAGMA ignore_check_constraints=ON;\n"
                  "BEGIN TRANSACTION;\n")
        for pragma in ("user_version", "application_id"):
            if props[pragma]:
                out.write(f"PRAGMA {pragma}={props[pragma]};\n")
        sequence = False
        for _kind, name, sql in tables:
            request.check()
            info = session.describe(name)
            if info.kind == "shadow":
                continue        # a virtual table's own storage: made again with it
            if info.kind == "virtual" or "VIRTUAL" in SB._words(sql)[:3]:
                virtual.append((name, sql, info))
                continue
            if info.error:
                skipped.append(name)
                out.write(f"-- not dumped (unreadable): {SB.shown(name)}\n")
                continue
            lowered = name.lower()
            if lowered == "sqlite_sequence":
                sequence = True
                continue
            if lowered.startswith("sqlite_"):
                continue
            out.write(_statement(sql))
            _dump_rows(session, request, info, name, out, total)
            done_tables += 1
        rebuild = []
        for name, sql, info in virtual:
            request.check()
            module, arguments = _module(sql)
            if module not in modules or info.error:
                skipped.append(name)
                out.write("-- not dumped: the virtual table {name} of the module {module} "
                          "(not available here, or unreadable)\n".format(
                              name=SB.shown(name), module=SB.shown(module) or "?"))
                continue
            out.write(_statement(sql))
            done_tables += 1
            if module not in DUMPED_MODULES:
                out.write(f"-- the rows of {SB.shown(name)} ({SB.shown(module)}) are not "
                          f"dumped\n")
                continue
            content = _content_option(arguments) if module.startswith("fts") else None
            if content == "":
                out.write(f"-- {SB.shown(name)} is contentless: its rows cannot be read back\n")
                continue
            if content is not None:
                rebuild.append(name)      # it reads its rows from that table
                continue
            _dump_rows(session, request, info, name, out, total)
        for name in rebuild:
            out.write(f"INSERT INTO {SB.quote_ident(name)}({SB.quote_ident(name)}) "
                      f"VALUES ('rebuild');\n")
        if sequence:
            out.write('DELETE FROM "sqlite_sequence";\n')
            for seq_name, seq in session._all("SELECT name, seq FROM main.sqlite_sequence"):
                out.write('INSERT INTO "sqlite_sequence" ("name", "seq") VALUES ('
                          f"{SB.sql_literal(seq_name)}, {SB.sql_literal(seq)});\n")
        if "sqlite_stat1" in names:
            out.write('ANALYZE sqlite_master;\nDELETE FROM "sqlite_stat1";\n')
            for tbl, idx, stat in session._all("SELECT tbl, idx, stat FROM main.sqlite_stat1"):
                out.write('INSERT INTO "sqlite_stat1" ("tbl", "idx", "stat") VALUES ('
                          f"{SB.sql_literal(tbl)}, {SB.sql_literal(idx)}, "
                          f"{SB.sql_literal(stat)});\n")
        skip = {s.lower() for s in skipped}
        for kind, name, sql in later:
            if kind == "index" and name.lower().startswith("sqlite_"):
                continue
            row = session._one("SELECT tbl_name FROM sqlite_master WHERE name=? AND type=?",
                               (name, kind))
            if row is not None and str(row[0]).lower() in skip:
                continue
            out.write(_statement(sql))
        out.write("COMMIT;\nPRAGMA ignore_check_constraints=OFF;\n")
        if props["journal_mode"] == "wal":
            out.write("PRAGMA journal_mode=WAL;\n")
        output.commit()
    except BaseException:
        output.abort()
        raise
    finally:
        session.conn.text_factory = factory
    return {"tables": done_tables, "rows": total[0], "skipped": skipped}


def _dump_rows(session, request, info: SB.TableInfo, name: str, out, total: list) -> None:
    columns = _stored_columns(info)
    trimmed = SB.TableInfo(**{**info.__dict__, "columns": columns, "kind": "table"})

    def writer_for(rows: _Rows, _name=name):
        return _SqlWriter(out, rows.names, table=_name, columns=rows.names)

    _write_rows(session, request, ExportSource(info=trimmed, name=name), writer_for, total)


def _stand_in(a: str, b: str) -> int:
    """A collation of another program, stood in for while a table is made and
    its rows copied: nothing ordered by it is made here (rescue_copy)."""
    return (a > b) - (a < b)


def rescue_copy(session: SB.Session, request, dest: str) -> dict:
    """The database as this session sees it - its pending changes included -
    as the new database *dest*, made object by object from the schema and
    the rows (N1, N14): no script text is run. The target is opened through
    core.sqlite_browser.connect (every protection on), each schema
    statement is checked (exactly one CREATE of its kind), rows are bound
    as values with their rowids, and the file keeps its page size,
    encoding, auto-vacuum, journal mode, sqlite_stat1, sqlite_sequence and
    version numbers. For when the file was replaced on disk and nothing can
    be committed (SQLite's backup cannot copy from inside the session's own
    write transaction). Returns ``{"tables": n, "rows": n, "skipped": [names]}``."""
    from core.local_fs import create_private_file

    create_private_file(dest, 0o600).close()
    conn, guard, _report = SB.connect(dest, read_only=False)
    result = {"tables": 0, "rows": 0, "skipped": []}
    try:
        with session.reads():          # every read of the copy watched (review 9, C3)
            _rebuild(session, request, conn, guard, result)
    except BaseException:
        conn.close()
        try:
            os.remove(dest)
        except OSError:
            pass
        raise
    conn.close()
    return result


def _rebuild(session: SB.Session, request, conn, guard, result: dict) -> None:
    props = _properties(session)
    tables, later, refused = _schema(session)
    result["skipped"].extend(refused)
    result.setdefault("rows_skipped", [])
    modules = {str(m).lower() for (m,) in session._all("PRAGMA module_list")}
    names = {str(n).lower() for (n,) in session._all(
        "SELECT name FROM sqlite_master WHERE type='table'")}

    def own(sql: str, params=()):
        with SB.trusted(guard):
            return conn.execute(sql, params)

    standins: set[str] = set()

    def ordered_by(name: str, origins: tuple) -> set[str]:
        """The collations the keys of *name*'s indexes of *origins* use."""
        found = set()
        for (index,) in session._all("SELECT name FROM pragma_index_list(?, 'main') WHERE origin IN "
                                     f"({', '.join('?' * len(origins))})", (name, *origins)):
            found.update(str(c).lower() for (c,) in session._all(
                "SELECT coll FROM pragma_index_xinfo(?, 'main') WHERE key = 1", (index,))
                if c)
        return found

    def theirs(name: str, sql: str, *, table: bool = False) -> bool:
        """A checked schema statement, run under every rule (no trust). A
        collation of the program that made the database (Android's LOCALIZED)
        is not here: for a table's CREATE it is stood in for, so the table
        and its rows are copied - unless the table's own order or a UNIQUE
        of it needs that collation; an index that needs it is left out, and
        the program that made the database makes it again (review 8, M4)."""
        if table and standins and ordered_by(name, ("pk", "u")) & standins:
            result["skipped"].append(name)          # its own order is that collation
            result.setdefault("collations", []).append(name)
            return False
        for _attempt in range(8):
            try:
                conn.execute(sql)
                return True
            except sqlite3.Error as exc:
                text = str(exc)
                missing = text.split(":", 1)[1].strip() if (
                    "no such collation sequence" in text.lower() and ":" in text) else ""
                if not (table and missing and missing.lower() not in standins
                        and missing.lower() not in ordered_by(name, ("pk", "u"))):
                    log.info("rescue copy: %s not made: %s", name, exc)
                    result["skipped"].append(name)
                    if "collation" in text.lower():
                        result.setdefault("collations", []).append(name)
                    return False
                standins.add(missing.lower())
                conn.create_collation(missing, _stand_in)
        result["skipped"].append(name)
        return False

    own(f"PRAGMA page_size={props['page_size']}")
    own(f"PRAGMA encoding='{props['encoding']}'")
    own(f"PRAGMA auto_vacuum={props['auto_vacuum']}")
    own("PRAGMA foreign_keys=OFF")
    # rows that break a CHECK exist in real files (written by older versions of the
    # schema, or another tool): the copy keeps them (review 3, R13) - on the target only
    own("PRAGMA ignore_check_constraints=ON")
    own("BEGIN")
    rebuild = []
    for _kind, name, sql in tables:
        request.check()
        lowered = name.lower()
        if lowered == "sqlite_sequence" or lowered.startswith("sqlite_"):
            continue
        info = session.describe(name)
        if info.kind == "shadow":
            continue
        if info.kind == "virtual" or "VIRTUAL" in SB._words(sql)[:3]:
            module, arguments = _module(sql)
            if module not in modules or info.error or not theirs(name, sql):
                if name not in result["skipped"]:
                    result["skipped"].append(name)
                continue
            result["tables"] += 1
            content = _content_option(arguments) if module.startswith("fts") else None
            if module not in DUMPED_MODULES or content == "":
                continue
            if content is not None:
                rebuild.append(name)
                continue
        else:
            if info.error or not theirs(name, sql, table=True):
                continue
            result["tables"] += 1
        try:
            own("SAVEPOINT copy_rows")
            _copy_rows(session, request, conn, info, name, result)
            own("RELEASE copy_rows")
        except (sqlite3.Error, SB.BrowserError, OSError) as exc:
            if isinstance(exc, (SB.Cancelled, SB.TransactionLost)):
                raise
            # one table that cannot be copied leaves only its rows out, said by name
            log.info("rescue copy: the rows of %s not copied: %s", name, exc)
            try:
                own("ROLLBACK TO copy_rows")
                own("RELEASE copy_rows")
            except sqlite3.Error:
                # the target itself failed (a full disk): its error, not the follow-up
                # "no such savepoint" (review 5, L1)
                raise exc from None
            result.setdefault("rows_skipped", []).append(name)
    if "sqlite_sequence" in names:
        # the rows above made their own entries (max(id)); the source's take their place,
        # or AUTOINCREMENT would hand deleted ids out again (review 5, M2)
        conn.execute('DELETE FROM "sqlite_sequence"')
        for seq_name, seq in session._all("SELECT name, seq FROM main.sqlite_sequence"):
            conn.execute('INSERT INTO "sqlite_sequence" ("name", "seq") VALUES (?, ?)',
                         (seq_name, seq))
    if "sqlite_stat1" in names:
        own("ANALYZE sqlite_master")
        own('DELETE FROM "sqlite_stat1"')
        rows = session._all("SELECT tbl, idx, stat FROM main.sqlite_stat1")
        conn.executemany('INSERT INTO "sqlite_stat1" ("tbl", "idx", "stat") VALUES (?, ?, ?)',
                         rows)
    skip = {s.lower() for s in result["skipped"]}
    for kind, name, sql in later:
        request.check()
        if kind == "index" and name.lower().startswith("sqlite_"):
            continue
        row = session._one("SELECT tbl_name FROM sqlite_master WHERE name=? AND type=?",
                           (name, kind))
        if row is not None and str(row[0]).lower() in skip:
            continue
        if kind == "index" and standins and {str(c).lower() for (c,) in session._all(
                "SELECT coll FROM pragma_index_xinfo(?, 'main') WHERE key = 1", (name,))
                if c} & standins:
            # its order is the other program's collation: never made in another order
            result["skipped"].append(name)
            result.setdefault("collations", []).append(name)
            continue
        theirs(name, sql)
    for name in rebuild:
        conn.execute(f"INSERT INTO {SB.quote_ident(name)}({SB.quote_ident(name)}) "
                     f"VALUES ('rebuild')")
    for pragma in ("user_version", "application_id"):
        if props[pragma]:
            own(f"PRAGMA {pragma}={props[pragma]}")
    own("COMMIT")
    if props["journal_mode"] == "wal":
        own("PRAGMA journal_mode=WAL").fetchall()


#: A value larger than this is not read whole into a copy's batch: it is streamed
#: into the target in pieces (review 5, M3: 500 rows of 10 MB took 424 MB).
COPY_VALUE_CAP = 4 * 1024 * 1024
#: Bytes of values a batch of the copy holds at most.
COPY_BATCH_BYTES = 16 * 1024 * 1024


def _copy_rows(session, request, conn, info: SB.TableInfo, name: str, result: dict) -> None:
    """The rows of *name* into the target *conn*, as they are stored: a
    text whose bytes are no valid text of the encoding is read as its bytes
    and written back as text (``CAST(? AS TEXT)``) - not with replacement
    marks (review 3, L2). Memory is bounded by bytes, not rows: a batch
    ends at COPY_BATCH_BYTES, and a value over COPY_VALUE_CAP of a rowid
    table is written as ``zeroblob`` and streamed in, piece by piece."""
    columns = [c.name for c in _stored_columns(info)]
    if not columns:
        return
    quoted = [SB.quote_ident(c) for c in columns]
    table = SB.quote_ident(name)
    try:
        limit = session.conn.getlimit(sqlite3.SQLITE_LIMIT_COLUMN)
    except (AttributeError, sqlite3.Error):
        limit = 2000
    raw = session.encoding() == "utf-8" and len(columns) + 2 <= limit
    stream = raw and info.kind == "table" and not info.without_rowid and bool(info.rowid)
    streamable = _streamable(info, columns) if stream else set()
    stream = bool(streamable)
    cap = COPY_VALUE_CAP
    if raw:
        # one column of type letters (a balanced || tree; upper case: too large to read
        # whole, left out here) and one per column - two per column passed SQLite's 2,000
        # result columns at 1,001 (review 4, M2)
        big_letter = ("CASE WHEN typeof({q}) IN ('text', 'blob') AND length(CAST({q} AS BLOB)) > "
                      + str(cap) + " THEN upper(substr(typeof({q}), 1, 1)) "
                      "ELSE substr(typeof({q}), 1, 1) END")
        big_value = ("CASE WHEN typeof({q}) IN ('text', 'blob') AND length(CAST({q} AS BLOB)) > "
                     + str(cap) + " THEN NULL WHEN typeof({q}) = 'text' THEN CAST({q} AS BLOB) "
                     "ELSE {q} END")
        letter = "substr(typeof({q}), 1, 1)"
        value = "CASE typeof({q}) WHEN 'text' THEN CAST({q} AS BLOB) ELSE {q} END"
        # only a column in no index, of a table with no generated column, is streamed:
        # SQLite refuses BLOB I/O on an indexed column (the rows were left out), and it
        # computes no generated column from the pieces (a wrong copy) - review 6, M2.
        # Any other value is copied whole, alone in its batch.
        types = SB.concat_tree([(big_letter if c in streamable else letter).format(q=q)
                                for c, q in zip(columns, quoted)])
        select = types + ", " + ", ".join((big_value if c in streamable else value).format(q=q)
                                          for c, q in zip(columns, quoted))
        if stream:
            select = f"{SB.quote_ident(info.rowid) if info.rowid != 'rowid' else 'rowid'}, " \
                + select
        values = ", ".join(f"CASE WHEN ?{2 * i + 1} = 't' THEN CAST(?{2 * i + 2} AS TEXT) "
                           f"WHEN ?{2 * i + 1} IN ('T', 'B') THEN zeroblob(?{2 * i + 2}) "
                           f"ELSE ?{2 * i + 2} END" for i in range(len(columns)))
    else:
        # a UTF-16 database: SQLite hands every text over as text (its bytes are kept);
        # a table of 2,000 columns: its texts as text
        select = ", ".join(quoted)
        values = ", ".join("?" * len(columns))
    insert = f"INSERT INTO {table} ({', '.join(quoted)}) VALUES ({values})"
    cursor = session.cursor(f"SELECT {select} FROM {SB.qualified(name)}")
    batch: list = []
    big: list = []           # (rowid, column, text?, size) of the values streamed after the batch
    held = 0

    def flush() -> None:
        nonlocal batch, big, held
        if batch:
            conn.executemany(insert, batch)
            result["rows"] += len(batch)
            request.report(result["rows"], 0, tr_n(result["rows"], "{n} row", "{n} rows"))
        for rowid, column, text in big:
            _stream_value(session, request, conn, info, name, rowid, column, text)
        batch, big, held = [], [], 0

    try:
        while True:
            try:
                row = cursor.fetchone()
            except (sqlite3.Error, MemoryError) as exc:
                raise session.translate(exc) from exc
            if row is None:
                break
            if stream:
                rowid, row = row[0], row[1:]
            if raw:
                params = _typed_pairs(row)
                if stream:
                    letters = row[0] or ""
                    for index, letter in enumerate(letters):
                        if letter in "TB":
                            size = _cell_size(session, name, quoted[index], info, rowid)
                            params[2 * index + 1] = size
                            big.append((rowid, columns[index], letter == "T"))
                row = params
            held += sum(len(v) for v in row if isinstance(v, (bytes, str)))
            batch.append(row)
            if len(batch) >= BATCH or held >= COPY_BATCH_BYTES or big:
                request.check()
                flush()
        flush()
    finally:
        cursor.close()


def _streamable(info: SB.TableInfo, columns: list[str]) -> set:
    """The columns of *info* whose large values may be streamed into a copy:
    none of a table with a generated column, none in an index (an index on an
    expression: none at all)."""
    if any(c.generated for c in info.columns):
        return set()
    if info.strict:
        # a STRICT column takes a BLOB (the streamed zeroblob) only as BLOB or ANY: a
        # TEXT column refused it, and the table's rows were left out (review 7, M3)
        columns = [c for c in columns if c == info.rowid or (
            info.column(c) is not None and info.column(c).decl.strip().upper() in ("BLOB",
                                                                                   "ANY"))]
    indexed: set = set()
    for index in info.indexes:
        if any(c is None for c in index.columns):
            return set()
        indexed.update(index.columns)
    if info.rowid in columns:
        indexed.add(info.rowid)
    return {c for c in columns if c not in indexed}


def _cell_size(session, table: str, column: str, info: SB.TableInfo, rowid) -> int:
    key = "rowid" if info.rowid == "rowid" else SB.quote_ident(info.rowid)
    row = session._one(f"SELECT length(CAST({column} AS BLOB)) FROM {SB.qualified(table)} "
                       f"WHERE {key} = ?",
                       (rowid,))
    return int(row[0] or 0) if row else 0


def _stream_value(session, request, conn, info: SB.TableInfo, name: str, rowid, column: str,
                  text: bool) -> None:
    """A large value of the source's row *rowid* into the target's same row,
    which holds ``zeroblob`` of its size: in pieces through incremental BLOB
    I/O - never the whole value in memory. A text is made text again after."""
    offset = 0
    with conn.blobopen(name, column, rowid) as blob:
        for piece in session.cell_chunks(info, (rowid,), column):
            request.check()
            blob.seek(offset)
            blob.write(piece)
            offset += len(piece)
    if text:
        # (SQLite holds this one value while it casts it - never a batch of them)
        conn.execute(f"UPDATE {SB.quote_ident(name)} SET {SB.quote_ident(column)} = "
                     f"CAST({SB.quote_ident(column)} AS TEXT) WHERE rowid = ?", (rowid,))


def _typed_pairs(row: tuple) -> list:
    """A row read as (type letters, value, value, …) as the insert's
    parameters: (letter, value) for each column."""
    letters = row[0] or ""
    out = []
    for index, value in enumerate(row[1:]):
        out.append(letters[index:index + 1])
        out.append(value)
    return out


def save_copy(session: SB.Session, request, dest: str, own: list[str]) -> dict:
    """Database ▸ Save a Copy: the database as *session* sees it, its
    pending changes too (:func:`rescue_copy`), as the file *dest* - built
    under a temporary name in *dest*'s folder, synced, then renamed into
    place (review 5, H1). Refused: the open database itself (*own*), a
    database another axross window has open (the rename would pull it from
    under that window), and a *dest* with a journal or log beside it - the
    next program to open the copy would play that into it. Orphaned
    journals of a *dest* that is gone are removed first, so are parts of
    copies a kill left behind."""
    refuse_own_file(dest, own)
    refuse_busy(dest)
    _sweep_copy_parts(dest)
    if not os.path.lexists(dest):
        for suffix in _SIDECARS:
            try:
                os.remove(dest + suffix)       # nothing they belonged to is there any more
            except FileNotFoundError:
                pass
    part = f"{dest}.axross-copy-{os.getpid()}.part"
    _remove_with_sidecars(part)
    try:
        if not session.changes and not session.conn.in_transaction:
            # nothing pending: SQLite's page copy, exact by construction - a table with an
            # application's collation (Android's LOCALIZED) was left out of a rebuilt copy
            # (review 7, M4)
            SB.copy_database(session.conn, part, cancelled=request.is_cancelled,
                             progress=None, guard=session.guard)
            result = {"tables": 0, "rows": 0, "skipped": [], "rows_skipped": [],
                      "whole": True}
        else:
            result = rescue_copy(session, request, part)
        # a session that reads its file immutable sees no other program's writes: a copy
        # made while one wrote could be torn - it is not kept (review 8, A3)
        session.check_fresh()
        with open(part, "rb+") as fh:
            os.fsync(fh.fileno())
        refuse_own_file(dest, own)
        refuse_busy(dest)                     # once more: it may have changed meanwhile
        os.replace(part, dest)
        _sync_folder(os.path.dirname(os.path.abspath(dest)))
    except BaseException:
        _remove_with_sidecars(part)
        raise
    return result


_SIDECARS = ("-journal", "-wal", "-shm")


def refuse_busy(dest: str) -> None:
    if SB.open_here(dest):
        raise SB.BrowserError(tr("That database is open in another window of axross: a copy "
                                 "renamed over it would pull it from under that window. "
                                 "Choose another file, or close that window first."))
    if os.path.lexists(dest):
        beside = [os.path.basename(dest) + s for s in _SIDECARS if os.path.lexists(dest + s)]
        if beside:
            raise SB.BrowserError(tr_n(
                len(beside),
                "{names} lies beside that file: a program has it open, or stopped while "
                "writing it, and the next program to open the file would play that into the "
                "copy. Nothing was saved. Choose another file, or open that one first (SQLite "
                "then finishes or rolls back what was left).",
                "{names} lie beside that file: a program has it open, or stopped while "
                "writing it, and the next program to open the file would play them into the "
                "copy. Nothing was saved. Choose another file, or open that one first (SQLite "
                "then finishes or rolls back what was left).",
                names=", ".join(SB.shown(n) for n in beside)))


def _remove_with_sidecars(path: str) -> None:
    for suffix in ("",) + _SIDECARS:
        try:
            os.remove(path + suffix)
        except FileNotFoundError:
            pass
        except OSError as exc:
            log.info("%s could not be removed: %s", path + suffix, exc)


def _sweep_copy_parts(dest: str) -> None:
    """Parts of earlier copies in *dest*'s folder - onto any name - whose
    process is gone (a kill: review 5, L2; review 6, L9)."""
    folder = os.path.dirname(os.path.abspath(dest))
    pattern = re.compile(r".+\.axross-copy-(\d+)\.part(?:-journal|-wal|-shm)?")
    try:
        entries = os.listdir(folder or ".")
    except OSError:
        return
    for entry in entries:
        match = pattern.fullmatch(entry)
        if not match or int(match.group(1)) == os.getpid():
            continue
        try:
            os.kill(int(match.group(1)), 0)
            continue                            # its process still runs
        except ProcessLookupError:
            pass
        except OSError:
            continue
        try:
            os.remove(os.path.join(folder, entry))
        except OSError:
            pass


def _sync_folder(folder: str) -> None:
    try:
        fd = os.open(folder or ".", os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def refuse_own_file(dest: str, own: list[str]) -> None:
    """BrowserError when *dest* is the open database - one of *own*, by its
    path, as the same file under another name, or as one of its journals.
    An export or a copy never writes there (review 4, L7: an SQL dump
    replaced a phone's database with text). On the worker: it looks at the
    file system."""
    target = os.path.normcase(os.path.abspath(dest))
    try:
        st = os.stat(dest)
    except OSError:
        st = None
    for path in own:
        if not path:
            continue
        mine = os.path.normcase(os.path.abspath(path))
        if target == mine or any(target == mine + suffix
                                 for suffix in ("-journal", "-wal", "-shm")):
            raise SB.BrowserError(_OWN_FILE())
        if st is not None:
            try:
                other = os.stat(path)
            except OSError:
                continue
            if (other.st_dev, other.st_ino) == (st.st_dev, st.st_ino):
                raise SB.BrowserError(_OWN_FILE())


def _OWN_FILE() -> str:  # noqa: N802 - a text, read when said
    return tr("That is the database open in this window (or its own file under another name): "
              "nothing is written there. Choose another file.")


def _valid_text(chunks, encoding: str) -> bool:
    """Whether the bytes of *chunks* are valid text of *encoding*."""
    decoder = codecs.getincrementaldecoder(encoding)("strict")
    try:
        for data in chunks:
            decoder.decode(data)
        decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        return False
    return True


def _write_hex_tree(out, chunks, count: int) -> None:
    """``X'…'`` literals of *chunks* (*count* of them) joined by ``||`` as a
    balanced tree, written as they are read - never the whole value at once,
    never deeper than SQLite's expression limit."""
    pieces = iter(chunks)

    def emit(n: int) -> None:
        if n <= 1:
            out.write("X'" + next(pieces, b"").hex() + "'")
            return
        half = n // 2
        out.write("(")
        emit(half)
        out.write(" || ")
        emit(n - half)
        out.write(")")

    emit(max(1, count))
    for data in pieces:          # (only if the value grew meanwhile)
        out.write(" || X'" + data.hex() + "'")


def _statement(sql: str) -> str:
    """A CREATE statement from the schema as one statement of the dump. Its
    text is the file's: one that ends in a ``--`` comment gets its semicolon
    on a line of its own, where the comment cannot swallow it."""
    body = sql.rstrip().rstrip(";").rstrip()
    last = body.rsplit("\n", 1)[-1]
    if "--" in last or not sqlite3.complete_statement(body + ";"):
        return body + "\n;\n"
    return body + ";\n"


__all__ = [
    "BATCH", "DELIMITERS", "ENCODINGS", "FORMATS", "CsvPreview", "ExportSource", "export_dump",
    "export_rows", "guess_delimiter", "guess_encoding", "guess_types", "import_csv",
    "rescue_copy", "refuse_own_file", "save_copy", "refuse_busy",
    "preview_csv", "unique_names",
]
