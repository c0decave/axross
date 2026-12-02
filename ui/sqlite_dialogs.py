"""The SQLite browser's dialogs: one cell, a new row, a new table, a new
column, a new index, the columns of a wide table, CSV import and export.

Each collects what the browser window then hands to the database's worker;
none runs a statement itself, and a file is only ever read off the GUI
thread (the CSV preview, a cell's content, an image in a BLOB - which is
decoded in axross's killable picture process, core.previews).
"""

from __future__ import annotations

import logging
import math
import os
import re

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core import sqlite_browser as SB
from core import sqlite_transfer as ST
from core.i18n import tr, tr_n
from ui.close_corner import add_close_corner
from ui.column_fit import ColumnFitter
from ui.format_utils import human_bytes
from ui.icon_provider import set_window_icon
from ui.plain_text import set_plain, shown_length
from ui.scan_job import ScanJob
from ui.sqlite_grid import ButtonBar, cell_note, cell_text, typed_input

log = logging.getLogger(__name__)

#: Characters of a text edited in the cell window; a longer one is shown by
#: its start and replaced from a file.
EDIT_CHARS = 256 * 1024
#: Bytes of a large value read for the cell window's preview.
PREVIEW_BYTES = 64 * 1024
#: Bytes of a BLOB shown as a hex dump.
HEX_BYTES = 4096
#: A BLOB up to this size is tried as a picture.
IMAGE_BYTES = 16 * 1024 * 1024
#: Column types offered for a new column (any other may be typed).
TYPES = ("INTEGER", "TEXT", "REAL", "BLOB", "NUMERIC")

_IMAGE_MAGIC = ((b"\x89PNG\r\n\x1a\n", ".png"), (b"\xff\xd8\xff", ".jpg"), (b"GIF87a", ".gif"),
                (b"GIF89a", ".gif"), (b"BM", ".bmp"))


def image_suffix(head: bytes) -> str:
    """The file suffix of the picture *head* starts, "" when it starts none."""
    for magic, suffix in _IMAGE_MAGIC:
        if head.startswith(magic):
            return suffix
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return ".webp"
    return ""


def hex_dump(data: bytes, start: int = 0) -> str:
    """*data* as offset, hex bytes and printable ASCII, 16 bytes a line."""
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{start + offset:08x}  {chunk.hex(' '):<47}  {text}")
    return "\n".join(lines)


def _mono() -> QFont:
    font = QFont("Monospace")
    font.setStyleHint(QFont.StyleHint.Monospace)
    return font


#: A list's tick boxes drawn with a border: unticked they were invisible in a dark
#: theme (1.05:1 - review 6, N3).
TICK_BOXES = ("QListView::indicator { width: 13px; height: 13px; border: 1px solid "
              "palette(text); border-radius: 2px; background: palette(base); } "
              "QListView::indicator:checked { background: palette(highlight); }")


#: Characters the text editor hands back changed - CR (of CRLF), a no-break space,
#: the line and paragraph separators, U+FDD0 and U+FDD1 (Qt's own frame marks): what
#: is said of them. Whether a text is kept is told by a round trip through the editor
#: itself, not by this list (review 8, U4).
UNKEEPABLE = ("\r", "\xa0", "\u2028", "\u2029", "\ufdd0", "\ufdd1")


def _buttons(dialog: QDialog, ok_text: str) -> QDialogButtonBox:
    box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                           | QDialogButtonBox.StandardButton.Cancel, dialog)
    box.button(QDialogButtonBox.StandardButton.Ok).setText(ok_text)
    box.accepted.connect(dialog.accept)
    box.rejected.connect(dialog.reject)
    return box


def _typed_default(text: str):
    """A DEFAULT typed into a field: a number when it reads as one, else text."""
    return typed_input(text, 0, "NUMERIC")


# ---------------------------------------------------------------------------
# One cell
# ---------------------------------------------------------------------------


class CellDialog(QDialog):
    """One cell, whole: a text to read or edit, a BLOB as hex dump or
    picture; its storage class; Save to File and Load from File.

    *grid* is the DataGrid the cell is in; *row*, *col* its place there.
    """

    def __init__(self, grid, row: int, col: int, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        set_window_icon(self, "database")
        self.grid, self.host = grid, grid.host
        self.info: SB.TableInfo | None = grid.info
        self.column = grid.model.columns[col]
        self.decl = grid.model.decls[col]
        self.key = grid.model.keys[row]
        self.row, self.col = row, col
        #: The row as it is now, kept: Apply changes this row, found again by its key,
        #: compared with what was read now (review 7, H1).
        self.anchor = grid.anchor(row)
        self.value = grid.model.value(row, col)
        self.loaded = None          # the value read for the window (None: the grid's)
        self.partial = False        # only the start of the value is shown
        self._picture_job: ScanJob | None = None
        self._picture_file = ""
        self.setWindowTitle(tr("Cell: {column}").format(column=SB.shown(self.column)))
        self.resize(720, 520)

        layout = QVBoxLayout(self)
        self.kind = set_plain(QLabel(self), cell_note(self.value, self.decl))
        self.kind.setProperty("role", "muted")
        layout.addWidget(self.kind)
        self.stack = QStackedWidget(self)
        self.text = QPlainTextEdit(self)
        self.text.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.hex = QPlainTextEdit(self)
        self.hex.setReadOnly(True)
        self.hex.setFont(_mono())
        self.hex.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.picture = QLabel(self)
        self.picture.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.picture.setTextFormat(Qt.TextFormat.PlainText)
        self.text.setAccessibleName(tr("Value of the cell"))
        self.text.setTabChangesFocus(True)        # Tab leaves the value (review 6, N4)
        self.hex.setAccessibleName(tr("The cell's bytes as a hex dump"))
        self.picture.setAccessibleName(tr("The cell as a picture"))
        for widget in (self.text, self.hex, self.picture):
            self.stack.addWidget(widget)
        layout.addWidget(self.stack, 1)
        self.note = set_plain(QLabel(self), "")
        self.note.setWordWrap(True)
        self.note.setProperty("role", "muted")
        layout.addWidget(self.note)

        # two rows: what is shown and how it is stored, then the buttons - one row was cut
        # at 480 px, every button with it (review 4, L13); what does not fit goes to More
        row_layout = QHBoxLayout()
        self.view_combo = QComboBox(self)
        self.view_combo.setAccessibleName(tr("Show the BLOB as"))
        self.view_combo.addItem(tr("Hex"), "hex")
        self.view_combo.addItem(tr("Picture"), "picture")
        self.view_combo.currentIndexChanged.connect(self._view_changed)
        self.view_combo.hide()
        row_layout.addWidget(self.view_combo)
        self.store_label = QLabel(tr("Store as"), self)
        row_layout.addWidget(self.store_label)
        self.store_combo = QComboBox(self)
        self.store_combo.setAccessibleName(tr("Store as"))
        self.store_label.setBuddy(self.store_combo)
        for label, data in ((tr("Text"), "text"), (tr("Integer"), "integer"),
                            (tr("Real"), "real"), ("NULL", "null")):
            self.store_combo.addItem(label, data)
        self.store_combo.currentIndexChanged.connect(lambda _i: self._kind_changed())
        row_layout.addWidget(self.store_combo)
        row_layout.addStretch(1)
        layout.addLayout(row_layout)
        self.button_bar = ButtonBar(self)
        self.button_bar.more.setAccessibleName(tr("More commands of the cell"))
        self.button_bar.add_stretch()
        self.save_button = QPushButton(tr("Save to File…"), self)
        self.save_button.clicked.connect(lambda _c=False: self.save_to_file())
        self.button_bar.add(self.save_button, priority=1)
        self.load_button = QPushButton(tr("Load from File…"), self)
        self.load_button.clicked.connect(lambda _c=False: self.load_from_file())
        self.button_bar.add(self.load_button, priority=2)
        self.apply_button = QPushButton(tr("Apply"), self)
        self.apply_button.clicked.connect(lambda _c=False: self.apply())
        self.button_bar.add(self.apply_button, keep=True)
        self.close_button = QPushButton(tr("Close"), self)
        self.close_button.clicked.connect(self.reject)
        self.close_button.setAccessibleName(tr("Close the cell"))   # (review 5, L18)
        self.button_bar.add(self.close_button, keep=True)
        for button in (self.save_button, self.load_button, self.apply_button, self.close_button):
            button.setAutoDefault(False)
        layout.addWidget(self.button_bar)
        add_close_corner(self)

        editable = grid.editable and col not in grid.model.locked
        self.editable = editable
        addressed = self.info is not None and self.key is not None and self.info.kind != "view"
        self.button_bar.set_wanted(self.load_button, editable and addressed)
        self.button_bar.set_wanted(self.apply_button, editable)
        for widget in (self.store_combo, self.store_label):
            widget.setVisible(editable)
        self.text.setReadOnly(not editable)
        self._show(self.value)
        if isinstance(self.value, SB.Big) and addressed:
            self._read()

    # -- showing ------------------------------------------------------------

    def _show(self, value) -> None:
        kind = SB.storage_class(value)
        index = self.store_combo.findData(kind if kind in ("integer", "real") else "text")
        self.store_combo.setCurrentIndex(max(0, index))
        self._shown_kind = self.store_combo.currentIndex()
        if isinstance(value, SB.Big):
            if value.kind == "text":
                self._show_text(value.preview, partial=True)
            else:
                self.hex.setPlainText("")
                self.stack.setCurrentWidget(self.hex)
            self.note.setText(tr("Reading…") if self.key is not None else
                              tr("Only the start of this value is in the grid."))
            return
        if isinstance(value, (bytes, bytearray)):
            self._show_blob(bytes(value), len(value))
        elif value is None:
            self._show_text("", partial=False)
            self.note.setText(tr("The cell is NULL. Apply stores what is typed here."))
        else:
            self._show_text(repr(value) if isinstance(value, float) else str(value),
                            partial=False)

    def _show_text(self, text: str, *, partial: bool) -> None:
        cut = shown_length(text, EDIT_CHARS)
        self.partial = partial or cut < len(text)
        self.shown_text = text[:cut]
        self.text.setPlainText(text[:cut])
        # characters the editor does not hand back as they are (CRLF, a no-break space, a
        # line separator, Qt's frame marks U+FDD0/U+FDD1): shown, not edited - Apply wrote
        # them back changed (review 7, M7). Told by the round trip itself: a fixed list
        # missed two (review 8, U4)
        self.unkeepable = self.text.toPlainText() != text[:cut]
        self.text.setReadOnly(not self.editable or self.partial or self.unkeepable)
        self.stack.setCurrentWidget(self.text)
        self.view_combo.hide()
        if self.unkeepable and not self.partial:
            # what can still be done, and only that: a file is stored as a BLOB, which
            # changes a text column's class (review 8, U5)
            self.note.setText(tr("This text holds characters the editor cannot keep as they "
                                 "are (the CR of a CRLF, a no-break space, a line separator): "
                                 "it is shown, not edited here. Store as NULL can be applied; "
                                 "for another text, use an UPDATE in the SQL editor."))
            self._kind_changed()
        elif self.partial:
            self.note.setText(tr("Only the start is shown (the text is long or has very long "
                                 "lines). Save it to a file to read all of it; it can be "
                                 "replaced from a file, not edited here."))
            self.apply_button.setEnabled(False)
        else:
            self.note.setText("")
            self.apply_button.setEnabled(True)

    def _kind_changed(self) -> None:
        """A text the editor cannot keep: only NULL can be applied to it."""
        if getattr(self, "unkeepable", False) and not self.partial:
            self.apply_button.setEnabled(self.editable
                                         and self.store_combo.currentData() == "null")

    def _show_blob(self, head: bytes, size: int) -> None:
        self.hex.setPlainText(hex_dump(head[:HEX_BYTES]))
        self.stack.setCurrentWidget(self.hex)
        self.apply_button.setEnabled(False)
        self.store_combo.setEnabled(False)
        shown = min(size, HEX_BYTES)
        self.note.setText("" if shown == size else tr(
            "The first {shown} of {size}.").format(shown=human_bytes(shown),
                                                   size=human_bytes(size)))
        suffix = image_suffix(head[:16])
        self.view_combo.setVisible(bool(suffix) and size <= IMAGE_BYTES
                                   and self._can_read_whole())
        self._suffix = suffix

    def _can_read_whole(self) -> bool:
        return (not isinstance(self.value, SB.Big)) or (
            self.info is not None and self.key is not None and self.info.kind != "view")

    def _read(self) -> None:
        """Read the large value's start (or all of a text that can be edited)."""
        info, key, column, big = self.info, self.key, self.column, self.value

        def work(session: SB.Session, _request):
            if big.kind == "text" and big.size <= EDIT_CHARS:
                return session.read_cell(info, key, column)
            data = session.read_cell(info, key, column, offset=0, length=PREVIEW_BYTES,
                                     as_blob=True)
            if big.kind == "text":
                return SB.Big("text", big.size,
                              bytes(data).decode(session.encoding(), "replace"))
            return bytes(data)

        def done(value) -> None:
            self.loaded = value
            if isinstance(value, SB.Big):
                self._show_text(value.preview, partial=True)
            elif isinstance(value, str):
                self._show_text(value, partial=False)
            elif isinstance(value, bytes):
                self._show_blob(value, big.size)
            else:   # the cell changed meanwhile
                self.value = value
                self.kind.setText(cell_note(value, self.decl))
                self._show(value)

        def failed(exc: BaseException) -> None:
            self.note.setText(str(exc))

        self.host.submit(work, done, failed, label=tr("Reading a cell…"))

    def _view_changed(self, _index: int) -> None:
        if self.view_combo.currentData() == "picture":
            self.stack.setCurrentWidget(self.picture)
            if self.picture.pixmap() is None or self.picture.pixmap().isNull():
                self._load_picture()
        else:
            self.stack.setCurrentWidget(self.hex)

    def _load_picture(self) -> None:
        """Write the BLOB to a private file (on the database's worker), then
        have axross's picture process decode it (on a thread of its own)."""
        from core import read_spool

        self.picture.setText(tr("Reading…"))
        info, key, column, value = self.info, self.key, self.column, self.value
        try:
            handle = read_spool.new_named_spool(tag="sqlite", suffix=self._suffix, delete=False)
        except OSError as exc:
            self.picture.setText(str(exc))
            return
        path = handle.name
        handle.close()
        self._picture_file = path

        def work(session: SB.Session, request):
            with open(path, "wb") as fh:
                if isinstance(value, SB.Big):
                    for chunk in session.cell_chunks(info, key, column):
                        request.check()
                        fh.write(chunk)
                else:
                    fh.write(bytes(value))
            return path

        def failed(exc: BaseException) -> None:
            self.picture.setText(str(exc))
            self._drop_picture_file()

        self.host.submit(work, self._decode_picture, failed, label=tr("Reading a cell…"))

    def _decode_picture(self, path: str) -> None:
        def decode(_cancel, _progress):
            from core import previews
            from core.local_fs import LocalFS

            return previews.thumbnail(LocalFS(), path, edge=1024, use_cache=False).data

        job = self._picture_job = ScanJob(self)
        job.finished.connect(self._picture_decoded)
        job.start(decode)

    def _picture_decoded(self, kind: str, value, _cancelled: bool) -> None:
        self._drop_picture_file()
        if kind != "done":
            self.picture.setText(tr("This BLOB cannot be shown as a picture: {error}").format(
                error=value))
            return
        pixmap = QPixmap()
        if not pixmap.loadFromData(value, "PNG"):
            self.picture.setText(tr("This BLOB cannot be shown as a picture."))
            return
        area = self.stack.size()
        if pixmap.width() > area.width() or pixmap.height() > area.height():
            pixmap = pixmap.scaled(area, Qt.AspectRatioMode.KeepAspectRatio,
                                   Qt.TransformationMode.SmoothTransformation)
        self.picture.setPixmap(pixmap)

    def _drop_picture_file(self) -> None:
        from core import read_spool

        path, self._picture_file = self._picture_file, ""
        read_spool.remove_quietly(path)

    # -- changing -----------------------------------------------------------

    def typed_value(self):
        """What Apply would store; BrowserError when the text is no number
        of the chosen class."""
        kind = self.store_combo.currentData()
        text = self.text.toPlainText()
        if kind == "null":
            return None
        if kind == "integer":
            # ASCII digits only, as SQLite writes them: int() took "1_000" and the digits
            # of other scripts (review 7, L11)
            if not re.fullmatch(r"\s*[+-]?[0-9]+\s*", text):
                raise SB.BrowserError(tr("That is no whole number."))
            number = int(text.strip())
            if not -(2 ** 63) <= number < 2 ** 63:
                raise SB.BrowserError(tr("A SQLite integer has 64 bits; this one is too large."))
            return number
        if kind == "real":
            number = text.strip().replace(",", ".")
            if not re.fullmatch(r"[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?", number):
                # "nan" was stored as NULL, "inf" as 9e999 (L11)
                raise SB.BrowserError(tr("That is no number."))
            value = float(number)
            if math.isinf(value):
                # 1e999 and a 400-digit number passed the pattern and became Infinity
                # (review 8, A8)
                raise SB.BrowserError(tr("That number is too large for a SQLite real (at most "
                                         "about 1.8e308)."))
            return value
        return text

    def apply(self) -> None:
        if not self.editable or self.partial:
            return
        if getattr(self, "unkeepable", False) and self.store_combo.currentData() != "null":
            return
        if self.value is not None and self.text.toPlainText() == getattr(
                self, "shown_text", None) and self.store_combo.currentIndex() == self._shown_kind:
            # (a NULL cell's Apply stores what is typed, even nothing: the empty text)
            self.accept()          # nothing touched: nothing written (review 7, M7)
            return
        try:
            value = self.typed_value()
        except SB.BrowserError as exc:
            self.note.setText(str(exc))
            return
        grid, column = self.grid, self.column
        anchor = self.anchor_now()
        typed, kind = self.text.toPlainText(), self.store_combo.currentData()
        hint = self.row
        self.grid.set_cells(self.row, {column: value}, anchor=anchor, refused=lambda exc: (
            offer_again(grid, anchor, hint, column, typed, kind, exc)))
        self.accept()

    def anchor_now(self) -> tuple:
        """The row to change, as it is shown now: found again by its key, with
        what the grid holds of it now - the edits of this window on their way,
        what they and their triggers changed, without one that failed. The
        values taken when the window opened made each of those a false "the
        row changed" (review 8, U2). A view's row (no key) by what was read."""
        if self.anchor[0] is None:
            return self.anchor
        at = self.grid.find_anchor(self.anchor, self.row)
        if at is None:
            return self.anchor
        key, (columns, values), layout, place = self.grid.anchor(at)
        # the edited cell compared with what this window showed: another program's
        # change of it, read in by a reload, was overwritten (review 9, N2)
        seen = dict(zip(*self.anchor[1])) if self.anchor[1] else {}
        values = [seen[name] if name == self.column and name in seen else value
                  for name, value in zip(columns, values)]
        return key, (columns, values), layout, place

    def offer(self, typed: str, kind: str, reason: str) -> bool:
        """Show *typed* (stored as *kind*) again in this window, with why it
        was not stored; False when this cell cannot take it here."""
        if not self.editable or self.partial or getattr(self, "unkeepable", False) \
                or isinstance(self.value, SB.Big) or self.stack.currentWidget() is not self.text:
            return False
        self.text.setPlainText(typed)
        index = self.store_combo.findData(kind)
        if index >= 0:
            self.store_combo.setCurrentIndex(index)
        self.note.setText(reason)
        return True

    def save_to_file(self) -> None:
        from ui.sqlite_browser import qt_words_in_language

        qt_words_in_language()
        path, _filter = QFileDialog.getSaveFileName(self, tr("Save Cell to File"),
                                                    os.path.expanduser("~"))
        if path:
            self.save_to(path)

    def save_to(self, path: str) -> None:
        """Write the cell's content to the local file *path*, streamed."""
        info, key, column, value = self.info, self.key, self.column, self.value
        whole = self.loaded if isinstance(self.loaded, (str, bytes)) and not isinstance(
            self.value, SB.Big) else None
        if isinstance(value, SB.Big) and not self._can_read_whole():
            self.note.setText(tr("Only the start of this value is in the grid; it cannot be "
                                 "saved from here."))
            return

        def work(session: SB.Session, request):
            # never over the open database, nor one another window has open (review 6, L1)
            ST.refuse_own_file(path, [session.path])
            ST.refuse_busy(path)
            part = f"{path}.{os.getpid()}.part"
            written = 0
            try:
                with open(part, "wb") as fh:
                    if isinstance(value, SB.Big):
                        for chunk in session.cell_chunks(info, key, column):
                            request.check()
                            fh.write(chunk)
                            written += len(chunk)
                            request.report(written, value.size)
                    else:
                        data = whole if whole is not None else value
                        if data is None:
                            data = b""
                        elif isinstance(data, float):
                            data = repr(data)
                        if not isinstance(data, (bytes, bytearray)):
                            data = str(data).encode("utf-8", "replace")
                        fh.write(data)
                        written = len(data)
                os.replace(part, path)
            except BaseException:
                try:
                    os.remove(part)
                except OSError:
                    pass
                raise
            return written

        def done(written: int) -> None:
            self.note.setText(tr("Saved {size} to {file}.").format(
                size=human_bytes(written), file=os.path.basename(path)))

        self.host.submit(work, done, lambda exc: self.note.setText(str(exc)),
                         label=tr("Saving a cell…"))

    def load_from_file(self) -> None:
        from ui.sqlite_browser import qt_words_in_language

        qt_words_in_language()
        path, _filter = QFileDialog.getOpenFileName(self, tr("Load File into Cell"),
                                                    os.path.expanduser("~"))
        if path:
            self.load_from(path)

    def load_from(self, path: str) -> None:
        """Store the local file *path* in the cell as a BLOB."""
        info, key, column, grid, row = (self.info, self.key, self.column, self.grid, self.row)
        if grid.find_anchor(self.anchor, row) is None:
            self.note.setText(tr("That row is no longer shown here – deleted, or the rows were "
                                 "read again. Nothing was changed."))
            return
        original = self.anchor[1]
        columns = list(grid.model.columns)

        def work(session: SB.Session, request):
            # only while the row holds what was read when the window opened (H1)
            session.write_cell_from_file(info, key, column, path, cancelled=request.is_cancelled,
                                         original=original)
            return session.read_row(info, key, columns)

        def done(cells) -> None:
            at = grid._row_of(key, row) if key is not None \
                and grid._place() == self.anchor[3] else None
            if cells is not None and at is not None and column in grid.model.columns:
                grid.model.replace_row(at, cells, [grid.model.columns.index(column)])
            grid.changed.emit()
            self.accept()

        self.host.write(work, done, label=tr("Loading a file into a cell…"))

    def done(self, result: int) -> None:  # noqa: D401 - Qt override
        if self._picture_job is not None:
            self._picture_job.abandon()
        self._drop_picture_file()
        super().done(result)


def offer_again(grid, anchor: tuple, hint: int, column: str, typed: str, kind: str,
                exc: BaseException) -> None:
    """The cell window's change was not made: what was typed is never lost
    (review 8, U2). The window opens again on the row as it is now, with
    the text, why it was not stored and what of the row differs from what
    was shown; Apply then stores it. Where the row or the cell cannot take
    it any more, the text goes to the clipboard and that is said."""
    host = grid.host
    if getattr(host, "_closing", False):
        return
    reason = str(exc) if isinstance(exc, SB.BrowserError) else tr(
        "It failed: {error}").format(error=exc)
    at = grid.find_anchor(anchor, hint)
    if at is not None and column in grid.model.columns:
        columns, now = grid.anchor(at)[1]
        before = dict(zip(*anchor[1])) if anchor[1] else {}
        differs = [f"{SB.shown(name)}: {cell_text(before[name])} → {cell_text(value)}"
                   for name, value in zip(columns, now)
                   if name in before and before[name] != value][:5]
        dialog = CellDialog(grid, at, grid.model.columns.index(column), host)
        text = tr("Not stored: {reason}").format(reason=reason)
        if differs:
            text += "\n" + tr("The row now: {changes}").format(changes="; ".join(differs))
        if dialog.offer(typed, kind, text + "\n" + tr("Apply stores the typed text now.")):
            dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
            dialog.setModal(True)
            dialog.show()
            return
        dialog.deleteLater()
    QApplication.clipboard().setText(typed)
    host.fail(SB.BrowserError(tr("{reason}\n\nWhat was typed is on the clipboard.").format(
        reason=reason)))


# ---------------------------------------------------------------------------
# A new row
# ---------------------------------------------------------------------------


class RowDialog(QDialog):
    """The values of a new row: one line per column, set or left to its
    default."""

    #: Columns listed; a wider table's other columns get their defaults.
    MAX_COLUMNS = 300

    def __init__(self, info: SB.TableInfo, parent: QWidget | None = None,
                 values: dict | None = None) -> None:
        super().__init__(parent)
        set_window_icon(self, "database")
        self.info = info
        self.setWindowTitle(tr("Add Row to {table}").format(table=SB.shown(info.name)))
        self.resize(560, 480)
        layout = QVBoxLayout(self)
        note = set_plain(QLabel(self), tr(
            "Tick the columns to set; the others get their default (or NULL). An empty "
            "ticked value is the empty text."))
        note.setWordWrap(True)
        layout.addWidget(note)
        self.columns = [c for c in info.columns if not c.generated and c.hidden == 0]
        listed = self.columns[:self.MAX_COLUMNS]
        self.table = QTableWidget(len(listed), 3, self)
        self.table.setAccessibleName(tr("Values of the new row"))
        self.table.setTabKeyNavigation(False)      # Tab leaves it (review 5, M11)
        self.table.setHorizontalHeaderLabels([tr("Column"), tr("Type"), tr("Value")])
        self.table.verticalHeader().hide()
        values = values or {}
        for row, col in enumerate(listed):
            name = QTableWidgetItem(SB.shown(col.name))
            name.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
            preset = col.name in values
            needed = col.notnull and col.default is None and col.name != info.integer_primary_key
            name.setCheckState(Qt.CheckState.Checked if preset or needed
                               else Qt.CheckState.Unchecked)
            self.table.setItem(row, 0, name)
            kind = QTableWidgetItem(SB.shown(col.decl) + (" NOT NULL" if col.notnull else ""))
            kind.setFlags(Qt.ItemFlag.ItemIsEnabled)
            self.table.setItem(row, 1, kind)
            value = values.get(col.name)
            self.table.setItem(row, 2, QTableWidgetItem(
                "" if value is None else repr(value) if isinstance(value, float) else str(value)))
        self.table.itemChanged.connect(self._item_changed)
        self._fit = ColumnFitter(self.table, fill=2)
        layout.addWidget(self.table, 1)
        if len(self.columns) > len(listed):
            more = set_plain(QLabel(self), tr_n(
                len(self.columns) - len(listed),
                "{n} more column is not listed and gets its default.",
                "{n} more columns are not listed and get their defaults."))
            more.setProperty("role", "muted")
            layout.addWidget(more)
        layout.addWidget(_buttons(self, tr("Add Row")))
        add_close_corner(self)

    def _item_changed(self, item: QTableWidgetItem) -> None:
        if item.column() == 2 and item.text():
            name = self.table.item(item.row(), 0)
            if name is not None and name.checkState() != Qt.CheckState.Checked:
                name.setCheckState(Qt.CheckState.Checked)

    def values(self) -> dict:
        """column -> value of the ticked columns."""
        out = {}
        for row in range(self.table.rowCount()):
            if self.table.item(row, 0).checkState() != Qt.CheckState.Checked:
                continue
            col = self.columns[row]
            out[col.name] = typed_input(self.table.item(row, 2).text(), None, col.decl)
        return out


# ---------------------------------------------------------------------------
# Structure
# ---------------------------------------------------------------------------


class CreateTableDialog(QDialog):
    """Name, columns and options of a new table, with the statement shown."""

    HEADERS = ("Name", "Type", "Primary key", "NOT NULL", "Unique", "Default")

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        set_window_icon(self, "database")
        self.setWindowTitle(tr("Create Table"))
        self.resize(680, 520)
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.name = QLineEdit(self)
        self.name.setAccessibleName(tr("Table name"))
        form.addRow(tr("Table name"), self.name)
        layout.addLayout(form)
        self.table = QTableWidget(0, len(self.HEADERS), self)
        self.table.setAccessibleName(tr("Columns of the new table"))
        self.table.setTabKeyNavigation(False)      # Tab leaves it (review 5, M11)
        self.table.setHorizontalHeaderLabels([tr(h) for h in self.HEADERS])
        self.table.verticalHeader().hide()
        self._fit = ColumnFitter(self.table, fill=0)
        layout.addWidget(self.table, 1)
        row = QHBoxLayout()
        self.add_button = QPushButton(tr("Add Column"), self)
        self.add_button.clicked.connect(lambda _c=False: self.add_column())
        row.addWidget(self.add_button)
        self.remove_button = QPushButton(tr("Remove Column"), self)
        self.remove_button.clicked.connect(lambda _c=False: self.remove_column())
        row.addWidget(self.remove_button)
        row.addStretch(1)
        self.without_rowid = QCheckBox(tr("WITHOUT ROWID"), self)
        row.addWidget(self.without_rowid)
        self.strict = QCheckBox(tr("STRICT"), self)
        self.strict.setToolTip(tr("Every value must be of its column's type (SQLite 3.37)."))
        row.addWidget(self.strict)
        layout.addLayout(row)
        self.preview = QPlainTextEdit(self)
        self.preview.setAccessibleName(tr("CREATE statement"))
        self.preview.setReadOnly(True)
        self.preview.setFont(_mono())
        self.preview.setMaximumHeight(140)
        layout.addWidget(self.preview)
        self.buttons = _buttons(self, tr("Create Table"))
        layout.addWidget(self.buttons)
        add_close_corner(self)
        for button in (self.add_button, self.remove_button):
            button.setAutoDefault(False)
        self.name.textChanged.connect(self.refresh)
        self.table.itemChanged.connect(self.refresh)
        self.without_rowid.toggled.connect(self.refresh)
        self.strict.toggled.connect(self.refresh)
        self.add_column("id", "INTEGER", primary_key=True)
        self.refresh()

    def add_column(self, name: str = "", decl: str = "TEXT", *, primary_key: bool = False) -> None:
        row = self.table.rowCount()
        self.table.blockSignals(True)
        self.table.insertRow(row)
        self.table.setItem(row, 0, QTableWidgetItem(name))
        self.table.setItem(row, 1, QTableWidgetItem(decl))
        for column, on in ((2, primary_key), (3, False), (4, False)):
            item = QTableWidgetItem()
            item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)
            self.table.setItem(row, column, item)
        self.table.setItem(row, 5, QTableWidgetItem(""))
        self.table.blockSignals(False)
        self.table.setCurrentCell(row, 0)
        self.refresh()

    def remove_column(self) -> None:
        row = self.table.currentRow()
        if row >= 0:
            self.table.removeRow(row)
            self.refresh()

    def columns(self) -> list[dict]:
        out = []
        for row in range(self.table.rowCount()):
            def checked(column: int) -> bool:
                return self.table.item(row, column).checkState() == Qt.CheckState.Checked

            default = self.table.item(row, 5).text()
            out.append({
                "name": self.table.item(row, 0).text(),
                "decl": self.table.item(row, 1).text(),
                "primary_key": checked(2), "notnull": checked(3), "unique": checked(4),
                "has_default": bool(default), "default": _typed_default(default),
            })
        return out

    def options(self) -> dict:
        return {"without_rowid": self.without_rowid.isChecked(),
                "strict": self.strict.isChecked()}

    def statement(self) -> str:
        return SB.create_table_sql(self.name.text(), self.columns(), **self.options())

    def refresh(self, *_args) -> None:
        ok = self.buttons.button(QDialogButtonBox.StandardButton.Ok)
        try:
            self.preview.setPlainText(self.statement())
            ok.setEnabled(True)
        except SB.BrowserError as exc:
            self.preview.setPlainText(str(exc))
            ok.setEnabled(False)


class AddColumnDialog(QDialog):
    """A column to add to a table (ALTER TABLE ADD COLUMN)."""

    def __init__(self, table: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        set_window_icon(self, "database")
        self.setWindowTitle(tr("Add Column to {table}").format(table=SB.shown(table)))
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.name = QLineEdit(self)
        form.addRow(tr("Column name"), self.name)
        self.decl = QComboBox(self)
        self.decl.setEditable(True)
        self.decl.addItems(list(TYPES))
        self.decl.setCurrentText("TEXT")
        form.addRow(tr("Type"), self.decl)
        self.notnull = QCheckBox(tr("NOT NULL"), self)
        form.addRow("", self.notnull)
        self.default = QLineEdit(self)
        self.default.setPlaceholderText(tr("no default"))
        form.addRow(tr("Default"), self.default)
        layout.addLayout(form)
        note = set_plain(QLabel(self), tr(
            "SQLite adds a column at the end. A NOT NULL column needs a default: the rows "
            "that are there get it."))
        note.setWordWrap(True)
        note.setProperty("role", "muted")
        layout.addWidget(note)
        layout.addWidget(_buttons(self, tr("Add Column")))
        add_close_corner(self)

    def values(self) -> dict:
        default = self.default.text()
        return {"name": self.name.text(), "decl": self.decl.currentText(),
                "notnull": self.notnull.isChecked(), "has_default": bool(default),
                "default": _typed_default(default)}


class CreateIndexDialog(QDialog):
    """Name, columns and uniqueness of a new index on one table."""

    def __init__(self, info: SB.TableInfo, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        set_window_icon(self, "database")
        self.info = info
        self.setWindowTitle(tr("Create Index on {table}").format(table=SB.shown(info.name)))
        self.resize(420, 420)
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.name = QLineEdit(self)
        form.addRow(tr("Index name"), self.name)
        self.unique = QCheckBox(tr("Unique: no two rows with the same values"), self)
        form.addRow("", self.unique)
        layout.addLayout(form)
        layout.addWidget(QLabel(tr("Columns, in the order they are ticked:"), self))
        self.list = QListWidget(self)
        self.list.setAccessibleName(tr("Columns"))       # (review 5, L18)
        self.list.setStyleSheet(TICK_BOXES)               # (review 6, N3)
        self._names = [c.name for c in info.columns if c.hidden == 0][:2000]
        for name in self._names:
            item = QListWidgetItem(SB.shown(name), self.list)
            item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Unchecked)
        self._order: list[int] = []
        self.list.itemChanged.connect(self._ticked)
        layout.addWidget(self.list, 1)
        self.descending = QCheckBox(tr("Descending"), self)
        layout.addWidget(self.descending)
        layout.addWidget(_buttons(self, tr("Create Index")))
        add_close_corner(self)

    def _ticked(self, item: QListWidgetItem) -> None:
        row = self.list.row(item)
        on = item.checkState() == Qt.CheckState.Checked
        if on and row not in self._order:
            self._order.append(row)
        elif not on and row in self._order:
            self._order.remove(row)
        if not self.name.isModified() and self._order:
            suggested = "_".join(["idx", self.info.name] + [self._names[r] for r in self._order])
            self.name.setText(suggested[:60])

    def values(self) -> dict:
        desc = self.descending.isChecked()
        return {"name": self.name.text(), "table": self.info.name,
                "columns": [(self._names[r], desc) for r in self._order],
                "unique": self.unique.isChecked()}


class ColumnsDialog(QDialog):
    """Which columns of a wide table the grid shows (at most
    core.sqlite_browser.MAX_GRID_COLUMNS at once)."""

    def __init__(self, names: list[str], chosen: list[str], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        set_window_icon(self, "database")
        self.setWindowTitle(tr("Columns"))
        self.resize(420, 520)
        self._names = list(names)
        layout = QVBoxLayout(self)
        self.search = QLineEdit(self)
        self.search.setAccessibleName(tr("Find a column"))
        self.search.setPlaceholderText(tr("Find a column"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._filter)
        layout.addWidget(self.search)
        self.list = QListWidget(self)
        self.list.setAccessibleName(tr("Columns"))       # (review 5, L18)
        self.list.setStyleSheet(TICK_BOXES)               # (review 6, N3)
        on = set(chosen)
        for name in self._names:
            item = QListWidgetItem(SB.shown(name), self.list)
            item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked if name in on else Qt.CheckState.Unchecked)
        self.list.itemChanged.connect(lambda _item: self._count())
        layout.addWidget(self.list, 1)
        row = QHBoxLayout()
        self.none_button = QPushButton(tr("None"), self)
        self.none_button.clicked.connect(lambda _c=False: self._set_all(False))
        row.addWidget(self.none_button)
        self.first_button = QPushButton(tr("The First {n}").format(n=SB.MAX_GRID_COLUMNS), self)
        self.first_button.clicked.connect(lambda _c=False: self._set_all(True))
        row.addWidget(self.first_button)
        row.addStretch(1)
        layout.addLayout(row)
        self.count = set_plain(QLabel(self), "")
        self.count.setProperty("role", "muted")
        layout.addWidget(self.count)
        self.buttons = _buttons(self, tr("Show"))
        layout.addWidget(self.buttons)
        add_close_corner(self)
        for button in (self.none_button, self.first_button):
            button.setAutoDefault(False)
        self._count()

    def _filter(self, text: str) -> None:
        needle = text.strip().lower()
        for row, name in enumerate(self._names):
            self.list.item(row).setHidden(bool(needle) and needle not in name.lower())

    def _set_all(self, on: bool) -> None:
        self.list.blockSignals(True)
        taken = 0
        for row in range(self.list.count()):
            item = self.list.item(row)
            check = on and not item.isHidden() and taken < SB.MAX_GRID_COLUMNS
            taken += check
            item.setCheckState(Qt.CheckState.Checked if check else Qt.CheckState.Unchecked)
        self.list.blockSignals(False)
        self._count()

    def chosen(self) -> list[str]:
        return [name for row, name in enumerate(self._names)
                if self.list.item(row).checkState() == Qt.CheckState.Checked]

    def _count(self) -> None:
        count = len(self.chosen())
        ok = 0 < count <= SB.MAX_GRID_COLUMNS
        self.count.setText(tr("{n} of {total} chosen (at most {max} at once)").format(
            n=count, total=len(self._names), max=SB.MAX_GRID_COLUMNS))
        self.buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled(ok)


# ---------------------------------------------------------------------------
# Import and export
# ---------------------------------------------------------------------------

_DELIMITER_NAMES = {",": "Comma (,)", ";": "Semicolon (;)", "\t": "Tab character", "|": "Pipe (|)"}


class CsvImportDialog(QDialog):
    """A CSV file's preview - encoding, delimiter, header, column names and
    guessed types - and the table it goes into."""

    def __init__(self, path: str, tables: list[str], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        set_window_icon(self, "database")
        self.path = path
        self.preview: ST.CsvPreview | None = None
        self._tables = list(tables)
        self.setWindowTitle(tr("Import CSV"))
        self.resize(760, 560)
        layout = QVBoxLayout(self)
        self.file_label = set_plain(QLabel(self), path)
        self.file_label.setProperty("role", "muted")
        layout.addWidget(self.file_label)
        form = QFormLayout()
        self.encoding = QComboBox(self)
        self.encoding.setAccessibleName(tr("Encoding"))
        self.encoding.addItem(tr("Guess"), "")
        for name in ST.ENCODINGS:
            self.encoding.addItem(name, name)
        form.addRow(tr("Encoding"), self.encoding)
        self.delimiter = QComboBox(self)
        self.delimiter.setAccessibleName(tr("Delimiter"))
        self.delimiter.addItem(tr("Guess"), "")
        for char in ST.DELIMITERS:
            self.delimiter.addItem(tr(_DELIMITER_NAMES[char]), char)
        form.addRow(tr("Delimiter"), self.delimiter)
        self.header = QCheckBox(tr("The first line names the columns"), self)
        self.header.setTristate(True)
        self.header.setCheckState(Qt.CheckState.PartiallyChecked)
        form.addRow("", self.header)
        self.empty_null = QCheckBox(tr("An empty cell is NULL"), self)
        self.empty_null.setChecked(True)
        form.addRow("", self.empty_null)
        self.target = QComboBox(self)
        self.target.setAccessibleName(tr("Into table"))
        self.target.setEditable(True)
        base = os.path.splitext(os.path.basename(path))[0] or "import"
        self.target.addItem(base)
        self.target.addItems(self._tables)
        form.addRow(tr("Into table"), self.target)
        layout.addLayout(form)
        self.target_note = set_plain(QLabel(self), "")
        self.target_note.setProperty("role", "muted")
        layout.addWidget(self.target_note)
        self.columns = QTableWidget(0, 3, self)
        self.columns.setAccessibleName(tr("Columns of the import"))
        self.columns.setTabKeyNavigation(False)    # Tab leaves it (review 5, M11)
        self.columns.setHorizontalHeaderLabels([tr("Column"), tr("Type"), tr("First values")])
        self.columns.verticalHeader().hide()
        self._fit = ColumnFitter(self.columns, fill=2)
        layout.addWidget(self.columns, 1)
        self.note = set_plain(QLabel(self), "")
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        self.buttons = _buttons(self, tr("Import"))
        layout.addWidget(self.buttons)
        add_close_corner(self)
        self._job = ScanJob(self)
        self._job.finished.connect(self._previewed)
        for combo in (self.encoding, self.delimiter):
            combo.currentIndexChanged.connect(lambda _i: self.refresh())
        self.header.stateChanged.connect(lambda _s: self.refresh())
        self.target.currentTextChanged.connect(lambda _t: self._say_target())
        self.refresh()

    def refresh(self) -> None:
        """Read the preview again (off the GUI thread)."""
        path = self.path
        encoding = self.encoding.currentData() or None
        delimiter = self.delimiter.currentData() or None
        state = self.header.checkState()
        header = None if state == Qt.CheckState.PartiallyChecked else (
            state == Qt.CheckState.Checked)
        self.buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled(False)
        self.note.setText(tr("Reading…"))
        self._job.start(lambda _cancel, _progress: ST.preview_csv(
            path, encoding=encoding, delimiter=delimiter, header=header), replace=True)

    def _previewed(self, kind: str, value, _cancelled: bool) -> None:
        if kind != "done":
            self.preview = None
            self.columns.setRowCount(0)
            self.note.setText(str(value) if isinstance(value, (SB.BrowserError, OSError))
                              else tr("The file cannot be read: {error}").format(error=value))
            return
        preview = self.preview = value
        self.columns.setRowCount(len(preview.names))
        for row, name in enumerate(preview.names):
            item = QTableWidgetItem(name)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked)
            self.columns.setItem(row, 0, item)
            self.columns.setItem(row, 1, QTableWidgetItem(preview.types[row]))
            sample = ", ".join(SB.shown(r[row])[:30] for r in preview.rows[:4] if row < len(r))
            cell = QTableWidgetItem(sample)
            cell.setFlags(Qt.ItemFlag.ItemIsEnabled)
            self.columns.setItem(row, 2, cell)
        self.note.setText(tr("{size}, {encoding}, {columns} columns; the first {rows} rows were "
                             "read for this preview.").format(
            size=human_bytes(preview.size), encoding=preview.encoding,
            columns=len(preview.names), rows=len(preview.rows)))
        self.buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled(bool(preview.names))
        self._say_target()

    def _say_target(self) -> None:
        exists = self.target.currentText() in self._tables
        self.target_note.setText(
            tr("The table exists: the rows are added to it; the column names must be its own.")
            if exists else tr("A new table is created with these columns."))

    def values(self) -> dict:
        """The arguments of core.sqlite_transfer.import_csv."""
        preview = self.preview
        names, types = [], []
        for row in range(self.columns.rowCount()):
            item = self.columns.item(row, 0)
            names.append(item.text() if item.checkState() == Qt.CheckState.Checked else None)
            types.append(self.columns.item(row, 1).text().strip().upper() or "TEXT")
        table = self.target.currentText().strip()
        return {"path": self.path, "table": table, "names": names, "types": types,
                "encoding": preview.encoding, "delimiter": preview.delimiter,
                "header": preview.header, "create": table not in self._tables,
                "empty_is_null": self.empty_null.isChecked()}

    def done(self, result: int) -> None:  # noqa: D401 - Qt override
        self._job.abandon()
        super().done(result)


class ExportDialog(QDialog):
    """What to export and how: the shown table or result as CSV, JSON or
    SQL, or the whole database as an SQL script."""

    def __init__(self, what: str, parent: QWidget | None = None, *, pending: int = 0,
                 has_rows: bool = True) -> None:
        super().__init__(parent)
        set_window_icon(self, "database")
        self.setWindowTitle(tr("Export"))
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.scope = QComboBox(self)
        if has_rows:
            self.scope.addItem(what, "rows")
        self.scope.addItem(tr("The whole database (SQL script)"), "dump")
        form.addRow(tr("Export"), self.scope)
        self.format = QComboBox(self)
        for label, data in (("CSV", "csv"), ("JSON", "json"), (tr("SQL (INSERT statements)"),
                                                               "sql")):
            self.format.addItem(label, data)
        form.addRow(tr("Format"), self.format)
        self.delimiter = QComboBox(self)
        for char in ST.DELIMITERS:
            self.delimiter.addItem(tr(_DELIMITER_NAMES[char]), char)
        form.addRow(tr("Delimiter"), self.delimiter)
        self.header = QCheckBox(tr("The first line names the columns"), self)
        self.header.setChecked(True)
        form.addRow("", self.header)
        layout.addLayout(form)
        text = tr("The rows as they are filtered and sorted now, all of them – not only "
                  "the ones the grid holds.")
        if pending:
            text += "\n" + tr("The export includes the pending changes, committed or not.")
        note = set_plain(QLabel(self), text)
        note.setWordWrap(True)
        note.setProperty("role", "muted")
        layout.addWidget(note)
        layout.addWidget(_buttons(self, tr("Export…")))
        add_close_corner(self)
        self.scope.currentIndexChanged.connect(lambda _i: self._sync())
        self.format.currentIndexChanged.connect(lambda _i: self._sync())
        self._sync()

    def _sync(self) -> None:
        dump = self.scope.currentData() == "dump"
        self.format.setEnabled(not dump)
        csv = not dump and self.format.currentData() == "csv"
        self.delimiter.setEnabled(csv)
        self.header.setEnabled(csv)

    def values(self) -> dict:
        dump = self.scope.currentData() == "dump"
        return {"scope": self.scope.currentData(),
                "format": "sql" if dump else self.format.currentData(),
                "delimiter": self.delimiter.currentData(), "header": self.header.isChecked()}


__all__ = ["AddColumnDialog", "CellDialog", "ColumnsDialog", "CreateIndexDialog",
           "CreateTableDialog", "CsvImportDialog", "ExportDialog", "RowDialog", "hex_dump",
           "image_suffix"]
