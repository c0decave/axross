"""ui.sqlite_dialogs: the SQLite browser's dialogs.

One cell (a text to edit, a BLOB as hex dump or picture, Save to File and
Load from File - large values streamed, never loaded whole), a new row, a
new table with its statement shown, a new column, a new index, the columns
of a wide table, the CSV import's preview, and the export's options.
"""

from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtWidgets import QDialogButtonBox, QToolButton  # noqa: E402

from core import sqlite_browser as SB  # noqa: E402
from tests.sqlite_testkit import FakeHost, app, make_db, pump, wait_for  # noqa: E402
from ui import sqlite_dialogs as D  # noqa: E402
from ui.sqlite_grid import DataGrid  # noqa: E402

APP = app()
BIG_TEXT = "long line of text\n" * 3000          # 54,000 characters
BIG_BLOB = bytes(range(256)) * 9000              # 2.3 MB

def _png() -> bytes:
    from PyQt6.QtCore import QBuffer, QIODevice
    from PyQt6.QtGui import QColor, QImage

    image = QImage(24, 16, QImage.Format.Format_RGB32)
    image.fill(QColor("#3366ff"))
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return bytes(buffer.data())


PNG = _png()


@pytest.fixture
def db(tmp_path):
    path = make_db(tmp_path / "cells.db", """
        CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT, data BLOB, n INT, g AS (n + 1));
        CREATE TABLE w(k TEXT PRIMARY KEY, body TEXT) WITHOUT ROWID;
        CREATE VIEW v AS SELECT id, body FROM t;
    """, customers=0)
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO t(body, data, n) VALUES (?, ?, ?)", ("short text", b"\x00\x01", 5))
    conn.execute("INSERT INTO t(body, data, n) VALUES (?, ?, ?)", (BIG_TEXT, BIG_BLOB, None))
    conn.execute("INSERT INTO t(body, data, n) VALUES (?, ?, ?)", ("x" * 400_000, PNG, 1))
    conn.execute("INSERT INTO w VALUES (?, ?)", ("key", BIG_TEXT))
    conn.commit()
    conn.close()
    return path


@pytest.fixture
def host(db):
    h = FakeHost(db)
    yield h
    h.close()


@pytest.fixture
def grid(host):
    g = DataGrid(host, page_rows=50)
    g.show_table(host.call(lambda s: s.describe("t")))
    host.idle()
    yield g
    g.clear()
    g.deleteLater()


def cell(grid, host, row, name) -> D.CellDialog:
    dialog = D.CellDialog(grid, row, grid.model.columns.index(name))
    host.idle()
    return dialog


def ok(dialog):
    return dialog.findChild(QDialogButtonBox).button(QDialogButtonBox.StandardButton.Ok)


def has_corner(dialog) -> bool:
    return len(dialog.findChildren(QToolButton, "axCloseCorner")) == 1


# -- helpers --------------------------------------------------------------------


def test_happy_a_hex_dump_and_a_pictures_first_bytes():
    dump = D.hex_dump(b"SQLite\x00\xff" + bytes(10), start=16)
    assert dump.splitlines()[0].startswith("00000010  53 51 4c 69 74 65 00 ff")
    assert dump.splitlines()[0].endswith("SQLite..........")
    assert len(dump.splitlines()) == 2 and D.hex_dump(b"") == ""
    assert D.image_suffix(PNG) == ".png" and D.image_suffix(b"\xff\xd8\xff\xe0") == ".jpg"
    assert D.image_suffix(b"GIF89a") == ".gif" and D.image_suffix(b"RIFF\x00\x00\x00\x00WEBP") == ".webp"
    assert D.image_suffix(b"<svg") == "" and D.image_suffix(b"") == ""


# -- one cell ---------------------------------------------------------------------


def test_happy_a_short_text_is_edited_and_stored_as_the_chosen_class(grid, host):
    dialog = cell(grid, host, 0, "body")
    assert has_corner(dialog) and dialog.text.toPlainText() == "short text"
    assert "TEXT" in dialog.kind.text() and not dialog.text.isReadOnly()
    dialog.text.setPlainText("two\nlines")
    dialog.apply()
    host.idle()
    assert grid.model.value(0, 1) == "two\nlines"
    number = cell(grid, host, 0, "body")
    number.text.setPlainText(" 42 ")
    number.store_combo.setCurrentIndex(number.store_combo.findData("integer"))
    assert number.typed_value() == 42
    number.store_combo.setCurrentIndex(number.store_combo.findData("real"))
    number.text.setPlainText("1,5")
    assert number.typed_value() == 1.5
    number.store_combo.setCurrentIndex(number.store_combo.findData("null"))
    number.apply()
    host.idle()
    assert grid.model.value(0, 1) is None
    empty = cell(grid, host, 0, "body")
    assert "NULL" in empty.note.text()
    empty.apply()                                 # Text, nothing typed: the empty text
    host.idle()
    assert grid.model.value(0, 1) == ""


def test_sad_a_text_that_is_no_number_is_said_not_stored(grid, host):
    dialog = cell(grid, host, 0, "n")
    assert dialog.store_combo.currentData() == "integer"
    dialog.text.setPlainText("five")
    dialog.apply()
    host.idle()
    assert "whole number" in dialog.note.text() and grid.model.value(0, 3) == 5
    dialog.text.setPlainText(str(2 ** 64))
    dialog.apply()
    assert "64 bits" in dialog.note.text()
    dialog.store_combo.setCurrentIndex(dialog.store_combo.findData("real"))
    dialog.text.setPlainText("x")
    dialog.apply()
    host.idle()
    assert "no number" in dialog.note.text() and host.writes == 0


def test_happy_a_large_text_is_read_whole_when_it_can_be_edited(grid, host):
    assert isinstance(grid.model.value(1, 1), SB.Big)
    dialog = cell(grid, host, 1, "body")
    assert dialog.text.toPlainText() == BIG_TEXT and not dialog.partial
    assert not dialog.text.isReadOnly() and dialog.apply_button.isEnabled()


def test_edge_a_text_too_long_to_edit_shows_its_start_and_cannot_be_applied(grid, host):
    dialog = cell(grid, host, 2, "body")
    assert dialog.partial and dialog.text.isReadOnly() and not dialog.apply_button.isEnabled()
    assert 0 < len(dialog.text.toPlainText()) <= D.PREVIEW_BYTES
    assert "start" in dialog.note.text()
    dialog.apply()
    host.idle()
    assert host.writes == 0


def test_happy_a_blob_is_a_hex_dump_and_only_its_start_is_read(grid, host):
    small = cell(grid, host, 0, "data")
    assert small.hex.toPlainText().startswith("00000000  00 01")
    assert not small.apply_button.isEnabled() and not small.view_combo.isVisible()
    large = cell(grid, host, 1, "data")
    assert isinstance(large.loaded, bytes) and len(large.loaded) == D.PREVIEW_BYTES
    assert len(large.hex.toPlainText().splitlines()) == D.HEX_BYTES // 16
    assert "of 2.2 MB" in large.note.text()


def test_happy_a_blob_that_is_a_picture_is_decoded_outside_the_window(grid, host):
    from core import previews

    if not previews.preview_available():
        pytest.skip("no image decoding here")
    dialog = cell(grid, host, 2, "data")
    dialog.show()
    assert dialog.view_combo.isVisible()
    dialog.view_combo.setCurrentIndex(dialog.view_combo.findData("picture"))
    wait_for(lambda: dialog.picture.pixmap() is not None and not dialog.picture.pixmap().isNull()
             or dialog.picture.text() not in ("", "Reading…"), 40, "the picture")
    assert not dialog.picture.pixmap().isNull(), dialog.picture.text()
    assert dialog._picture_file == ""              # the private copy is gone again
    dialog.close()


def test_sad_a_blob_that_only_claims_to_be_a_picture_says_so(grid, host, db):
    from core import previews

    if not previews.preview_available():
        pytest.skip("no image decoding here")
    host.call(lambda s: (s.update_cell(s.describe("t"), (1,), "data",
                                       b"\x89PNG\r\n\x1a\n" + b"junk" * 50), s.commit()))
    grid.reload()
    host.idle()
    dialog = cell(grid, host, 0, "data")
    dialog.show()
    dialog.view_combo.setCurrentIndex(dialog.view_combo.findData("picture"))
    wait_for(lambda: "cannot be shown" in dialog.picture.text(), 40, "the refusal")
    assert dialog._picture_file == ""
    dialog.close()


def test_happy_a_cell_is_saved_to_a_file_streamed(grid, host, tmp_path):
    for row, name, expected in ((1, "data", BIG_BLOB), (1, "body", BIG_TEXT.encode()),
                                (0, "body", b"short text"), (0, "n", b"5"),
                                (2, "body", b"x" * 400_000)):
        out = tmp_path / f"{row}-{name}.bin"
        dialog = cell(grid, host, row, name)
        dialog.save_to(str(out))
        host.idle()
        assert out.read_bytes() == expected, (row, name)
        assert "Saved" in dialog.note.text()
    assert not list(tmp_path.glob("*.part"))


def test_sad_a_save_that_fails_leaves_no_part_file(grid, host, tmp_path):
    dialog = cell(grid, host, 1, "data")
    dialog.save_to(str(tmp_path / "missing" / "folder.bin"))
    host.idle()
    assert dialog.note.text() and "Saved" not in dialog.note.text()
    assert list(tmp_path.iterdir()) == [tmp_path / "cells.db"]


def test_happy_a_file_is_loaded_into_a_cell_as_a_pending_change(grid, host, tmp_path, db):
    source = tmp_path / "in.bin"
    source.write_bytes(os.urandom(1_500_000))
    dialog = cell(grid, host, 0, "data")
    assert dialog.load_button.isVisibleTo(dialog)
    dialog.load_from(str(source))
    host.idle()
    assert grid.model.value(0, 2) == SB.Big("blob", 1_500_000)
    assert host.call(lambda s: s.read_cell(s.describe("t"), (1,), "data")) == source.read_bytes()
    assert host.call(lambda s: s.pending) == 1
    check = sqlite3.connect(db)
    assert check.execute("SELECT length(data) FROM t WHERE id = 1").fetchone() == (2,)
    check.close()


def test_edge_what_cannot_be_changed_offers_no_change(grid, host, db):
    generated = cell(grid, host, 0, "g")
    assert not generated.editable and generated.text.isReadOnly()
    assert not generated.apply_button.isVisibleTo(generated)
    assert not generated.load_button.isVisibleTo(generated)
    view_grid = DataGrid(host, page_rows=50)
    view_grid.show_table(host.call(lambda s: s.describe("v")))
    host.idle()
    of_view = D.CellDialog(view_grid, 1, 1)
    host.idle()
    assert "Only the start" in of_view.note.text() and of_view.loaded is None
    of_view.save_to("/nowhere/at/all")
    assert "cannot be saved" in of_view.note.text()
    view_grid.clear()
    read_only = FakeHost(db, read_only=True)
    try:
        ro_grid = DataGrid(read_only, page_rows=50)
        ro_grid.show_table(read_only.call(lambda s: s.describe("t")))
        read_only.idle()
        dialog = D.CellDialog(ro_grid, 0, 1)
        assert dialog.text.isReadOnly() and not dialog.apply_button.isVisibleTo(dialog)
        ro_grid.clear()
    finally:
        read_only.close()


def test_edge_a_large_text_of_a_table_without_rowid_is_read_too(host):
    grid = DataGrid(host, page_rows=50)
    grid.show_table(host.call(lambda s: s.describe("w")))
    host.idle()
    dialog = D.CellDialog(grid, 0, 1)
    host.idle()
    assert dialog.text.toPlainText() == BIG_TEXT
    grid.clear()


# -- a new row --------------------------------------------------------------------


def test_happy_a_new_rows_values_are_the_ticked_columns(host):
    info = host.call(lambda s: s.describe("t"))
    dialog = D.RowDialog(info)
    assert has_corner(dialog)
    names = [dialog.table.item(r, 0).text() for r in range(dialog.table.rowCount())]
    assert names == ["id", "body", "data", "n"]          # the generated column is not offered
    assert dialog.values() == {}
    dialog.table.item(3, 2).setText("7")                 # typing ticks the column
    dialog.table.item(1, 0).setCheckState(Qt.CheckState.Checked)
    assert dialog.values() == {"body": "", "n": 7}
    preset = D.RowDialog(info, values={"body": "copy", "n": 1.5})
    assert preset.values() == {"body": "copy", "n": 1.5}


def test_edge_a_column_that_must_be_set_starts_ticked(tmp_path):
    path = make_db(tmp_path / "nn.db", "CREATE TABLE t(id INTEGER PRIMARY KEY, must TEXT NOT "
                   "NULL, has TEXT NOT NULL DEFAULT 'x', free)", customers=0)
    host = FakeHost(path)
    try:
        dialog = D.RowDialog(host.call(lambda s: s.describe("t")))
        ticked = [dialog.table.item(r, 0).checkState() == Qt.CheckState.Checked
                  for r in range(4)]
        assert ticked == [False, True, False, False]
    finally:
        host.close()


# -- structure ------------------------------------------------------------------------


def test_happy_the_new_tables_statement_follows_the_form():
    dialog = D.CreateTableDialog()
    assert has_corner(dialog) and not ok(dialog).isEnabled()       # no name yet
    dialog.name.setText('my "table"')
    dialog.add_column("label", "VARCHAR(40)")
    dialog.table.item(1, 3).setCheckState(Qt.CheckState.Checked)
    dialog.table.item(1, 5).setText("it's")
    dialog.add_column("amount", "REAL")
    dialog.table.item(2, 5).setText("1.5")
    assert ok(dialog).isEnabled()
    assert dialog.preview.toPlainText() == (
        'CREATE TABLE "my ""table""" (\n  "id" INTEGER PRIMARY KEY,\n'
        '  "label" VARCHAR(40) NOT NULL DEFAULT \'it\'\'s\',\n  "amount" REAL DEFAULT 1.5\n)')
    conn = sqlite3.connect(":memory:")
    conn.execute(dialog.statement())
    dialog.strict.setChecked(True)
    assert dialog.options() == {"without_rowid": False, "strict": True}
    assert dialog.statement().endswith(") STRICT")
    dialog.table.setCurrentCell(2, 0)
    dialog.remove_column()
    assert len(dialog.columns()) == 2


def test_sad_a_form_that_makes_no_table_cannot_be_accepted():
    dialog = D.CreateTableDialog()
    dialog.name.setText("t")
    dialog.table.item(0, 1).setText("INTEGER); DROP TABLE x; --")
    assert not ok(dialog).isEnabled() and "no column type" in dialog.preview.toPlainText()
    dialog.table.item(0, 1).setText("INTEGER")
    dialog.add_column("ID")
    assert not ok(dialog).isEnabled() and "same name" in dialog.preview.toPlainText()
    dialog.remove_column()
    dialog.table.item(0, 2).setCheckState(Qt.CheckState.Unchecked)
    dialog.without_rowid.setChecked(True)
    assert not ok(dialog).isEnabled() and "primary key" in dialog.preview.toPlainText()
    dialog.name.setText("sqlite_mine")
    assert not ok(dialog).isEnabled()


def test_happy_a_new_column_and_a_new_index(host):
    column = D.AddColumnDialog("t")
    assert has_corner(column)
    column.name.setText("extra")
    column.decl.setCurrentText("INTEGER")
    column.notnull.setChecked(True)
    column.default.setText("0")
    assert column.values() == {"name": "extra", "decl": "INTEGER", "notnull": True,
                               "has_default": True, "default": 0}
    column.default.setText("")
    assert column.values()["has_default"] is False
    info = host.call(lambda s: s.describe("t"))
    index = D.CreateIndexDialog(info)
    assert has_corner(index)
    index.list.item(3).setCheckState(Qt.CheckState.Checked)      # n first, then body
    index.list.item(1).setCheckState(Qt.CheckState.Checked)
    index.unique.setChecked(True)
    assert index.name.text() == "idx_t_n_body"
    assert index.values() == {"name": "idx_t_n_body", "table": "t",
                              "columns": [("n", False), ("body", False)], "unique": True}
    index.list.item(3).setCheckState(Qt.CheckState.Unchecked)
    index.descending.setChecked(True)
    assert index.values()["columns"] == [("body", True)]
    host.call(lambda s: s.create_index(**{k: v for k, v in index.values().items()
                                          if k != "unique"}, unique=False))


def test_happy_the_columns_of_a_wide_table_are_chosen_up_to_the_limit():
    names = [f"c{i}" for i in range(1000)]
    dialog = D.ColumnsDialog(names, names[:SB.MAX_GRID_COLUMNS])
    assert has_corner(dialog) and ok(dialog).isEnabled()
    assert dialog.chosen() == names[:SB.MAX_GRID_COLUMNS]
    dialog.list.item(999).setCheckState(Qt.CheckState.Checked)
    assert not ok(dialog).isEnabled()              # one too many
    dialog._set_all(False)
    assert dialog.chosen() == [] and not ok(dialog).isEnabled()
    dialog.search.setText("c99")
    visible = [names[r] for r in range(1000) if not dialog.list.item(r).isHidden()]
    assert visible == ["c99"] + [f"c99{i}" for i in range(10)]
    dialog._set_all(True)                          # the first of what is listed
    assert dialog.chosen() == visible and ok(dialog).isEnabled()
    assert "11 of 1000" in dialog.count.text()


# -- import and export ----------------------------------------------------------------


def test_happy_the_import_preview_is_read_off_the_gui_thread_and_guessed(tmp_path):
    path = tmp_path / "people.csv"
    path.write_text("name;age;city\nAda;36;London\nKurt;;Wien\n", encoding="utf-8")
    dialog = D.CsvImportDialog(str(path), ["existing"])
    assert has_corner(dialog) and dialog.preview is None and not ok(dialog).isEnabled()
    wait_for(lambda: dialog.preview is not None, what="the preview")
    assert ok(dialog).isEnabled()
    assert [dialog.columns.item(r, 0).text() for r in range(3)] == ["name", "age", "city"]
    assert [dialog.columns.item(r, 1).text() for r in range(3)] == ["TEXT", "INTEGER", "TEXT"]
    assert dialog.columns.item(0, 2).text() == "Ada, Kurt"
    assert dialog.target.currentText() == "people" and "new table" in dialog.target_note.text()
    dialog.columns.item(2, 0).setCheckState(Qt.CheckState.Unchecked)
    dialog.columns.item(1, 0).setText("years")
    values = dialog.values()
    assert values == {"path": str(path), "table": "people", "names": ["name", "years", None],
                      "types": ["TEXT", "INTEGER", "TEXT"], "encoding": "utf-8",
                      "delimiter": ";", "header": True, "create": True, "empty_is_null": True}
    dialog.target.setCurrentText("existing")
    assert "exists" in dialog.target_note.text() and dialog.values()["create"] is False
    dialog.delimiter.setCurrentIndex(dialog.delimiter.findData(","))
    wait_for(lambda: dialog.preview is not None and dialog.preview.delimiter == ",",
             what="the new preview")
    assert dialog.columns.rowCount() == 1
    dialog.done(0)


def test_sad_a_file_that_cannot_be_previewed_cannot_be_imported(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_bytes(b"a,b\n" + b"\xff\xfe\x80\x81" * 200)
    dialog = D.CsvImportDialog(str(path), [])
    dialog.encoding.setCurrentIndex(dialog.encoding.findData("utf-8"))
    wait_for(lambda: "utf-8" in dialog.note.text() or "encoding" in dialog.note.text(),
             what="the error")
    assert dialog.preview is None and not ok(dialog).isEnabled()
    missing = D.CsvImportDialog(str(tmp_path / "missing.csv"), [])
    wait_for(lambda: missing.note.text() not in ("", "Reading…"), what="the error")
    assert missing.preview is None and not ok(missing).isEnabled()
    for d in (dialog, missing):
        d.done(0)


def test_happy_the_export_options_follow_what_is_exported():
    dialog = D.ExportDialog("The table t", pending=2)
    assert has_corner(dialog)
    assert dialog.values() == {"scope": "rows", "format": "csv", "delimiter": ",",
                               "header": True}
    dialog.format.setCurrentIndex(dialog.format.findData("json"))
    assert not dialog.delimiter.isEnabled() and dialog.values()["format"] == "json"
    dialog.scope.setCurrentIndex(dialog.scope.findData("dump"))
    assert not dialog.format.isEnabled() and dialog.values()["format"] == "sql"
    only_dump = D.ExportDialog("", has_rows=False)
    assert only_dump.scope.count() == 1 and only_dump.values()["scope"] == "dump"
    pump(0.01)
