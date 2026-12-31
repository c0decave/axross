"""Hex editor dialog for viewing/editing binary files."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from PyQt6 import sip
from PyQt6.QtCore import QPointF, QRect, Qt, pyqtSignal
from PyQt6.QtGui import (
    QColor,
    QFont,
    QFontMetrics,
    QKeyEvent,
    QKeySequence,
    QPainter,
    QPaintEvent,
    QStaticText,
    QWheelEvent,
)
from PyQt6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollBar,
    QVBoxLayout,
    QWidget,
)

from core.open_limits import DEFAULT_MAX_OPEN_MB, describe_limit, max_open_bytes
from ui.close_corner import add_close_corner
from ui.scan_job import ScanJob
from ui.icon_provider import set_window_icon
from core.i18n import tr
from core.remote_name import sanitize_for_display as _shown


def SAVING_NOTE() -> str:  # noqa: N802 - a text, translated when shown
    """The status while a save runs: the bytes take no keys then, and say so."""
    return tr("Saving… (the bytes take no edits until they are saved)")

if TYPE_CHECKING:
    from core.backend import FileBackend

log = logging.getLogger(__name__)

#: The conflict check before a save, at most (s).
CHECK_TIMEOUT_S = 120.0
#: The write of a save, at most (s).
SAVE_TIMEOUT_S = 600.0

# Default cap, kept for importers; the effective limit is the user
# setting (core.open_limits), read at every open.
MAX_HEX_FILE_SIZE = DEFAULT_MAX_OPEN_MB * 1024 * 1024


class HexEditorReadLimitError(OSError):
    """Raised when a backend returns more data than the hex editor cap."""


def _read_capped(handle, cap: int | None = None) -> bytes:
    if cap is None:
        cap = max_open_bytes()
    # Read to the end (or past the cap) across short reads: a network
    # reader may give less per call, and one read showed - and a save wrote
    # back - only the first part of the file.
    parts, size = [], 0
    while size <= cap:
        chunk = handle.read(cap + 1 - size)
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8", errors="replace")
        parts.append(bytes(chunk))
        size += len(chunk)
    data = b"".join(parts)
    if len(data) > cap:
        raise HexEditorReadLimitError(f"file exceeds {cap} byte hex editor cap")
    return bytes(data)


class HexFileTooLargeError(Exception):
    """The file is above the open size limit; ``size_human`` says how big."""

    def __init__(self, size_human: str) -> None:
        super().__init__(size_human)
        self.size_human = size_human


def read_for_hex(backend, path: str, cap: int):
    """``(stat, data)`` of *path* - on any thread, no widget touched.
    Raises HexFileTooLargeError above *cap* bytes and OSError."""
    stat = backend.stat(path)
    if stat.size > cap:
        raise HexFileTooLargeError(stat.size_human)
    with backend.open_read(path) as f:
        return stat, _read_capped(f, cap)


BYTES_PER_LINE = 16


class HexWidget(QWidget):
    """Custom widget that renders a hex dump with offset | hex | ASCII columns.

    Supports editing individual bytes, cursor navigation, and selection.
    """

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

        self._data = bytearray()
        self._cursor_pos = 0  # Byte offset of cursor
        self._cursor_nibble = 0  # 0 = high nibble, 1 = low nibble
        self._selection_start = -1
        self._selection_end = -1
        self._modified_offsets: set[int] = set()
        self._scroll_offset = 0  # First visible line index
        self._editing_hex = True  # True = hex column, False = ASCII column
        # A viewer: navigation and search only, no byte is changed.
        self.read_only = False

        # Font setup
        font = QFont("Monospace", 10)
        font.setStyleHint(QFont.StyleHint.Monospace)
        self.setFont(font)
        self._fm = QFontMetrics(font)
        self._char_w = self._fm.horizontalAdvance("0")
        self._char_h = self._fm.height()

        # Colors
        self._bg_color = QColor("#1e1e1e")
        self._text_color = QColor("#d4d4d4")
        self._offset_color = QColor("#569cd6")
        self._ascii_color = QColor("#ce9178")
        self._modified_color = QColor("#e06c75")
        self._cursor_color = QColor("#264f78")
        self._selection_color = QColor("#264f78")
        self._separator_color = QColor("#444444")

        # Layout metrics
        self._offset_chars = 10  # "00000000: "
        self._hex_start = self._offset_chars * self._char_w
        self._hex_chars = BYTES_PER_LINE * 3  # "XX " per byte
        self._ascii_start = self._hex_start + self._hex_chars * self._char_w + self._char_w
        self._total_width = self._ascii_start + BYTES_PER_LINE * self._char_w + self._char_w

        self.setMinimumWidth(self._total_width)
        self.setMinimumHeight(self._char_h * 10)

        # Scrollbar will be set externally
        self._scrollbar: QScrollBar | None = None
        # (font key, 256 hex pairs, 256 ASCII cells) as prepared texts: a
        # repaint draws them instead of laying out two texts per byte.
        self._static_texts: tuple | None = None

    def set_scrollbar(self, scrollbar: QScrollBar) -> None:
        self._scrollbar = scrollbar
        scrollbar.valueChanged.connect(self._on_scroll)
        self._update_scrollbar()

    def set_data(self, data: bytes) -> None:
        self._data = bytearray(data)
        self._cursor_pos = 0
        self._cursor_nibble = 0
        self._selection_start = -1
        self._selection_end = -1
        self._modified_offsets.clear()
        self._scroll_offset = 0
        self._update_scrollbar()
        self.update()

    def get_data(self) -> bytes:
        return bytes(self._data)

    @property
    def is_modified(self) -> bool:
        return len(self._modified_offsets) > 0

    def _visible_lines(self) -> int:
        return max(1, self.height() // self._char_h)

    def _total_lines(self) -> int:
        return max(1, (len(self._data) + BYTES_PER_LINE - 1) // BYTES_PER_LINE)

    def _update_scrollbar(self) -> None:
        if self._scrollbar:
            total = self._total_lines()
            visible = self._visible_lines()
            self._scrollbar.setRange(0, max(0, total - visible))
            self._scrollbar.setPageStep(visible)

    def _on_scroll(self, value: int) -> None:
        self._scroll_offset = value
        self.update()

    def _ensure_cursor_visible(self) -> None:
        line = self._cursor_pos // BYTES_PER_LINE
        visible = self._visible_lines()
        if line < self._scroll_offset:
            self._scroll_offset = line
        elif line >= self._scroll_offset + visible:
            self._scroll_offset = line - visible + 1
        if self._scrollbar:
            self._scrollbar.setValue(self._scroll_offset)
        self.update()

    def _texts(self) -> tuple[list[QStaticText], list[QStaticText]]:
        """The hex pair and the ASCII cell of every byte value, prepared
        for the widget's font (again when the font changed)."""
        font = self.font()
        key = font.key()
        if self._static_texts is None or self._static_texts[0] != key:
            def prepared(text: str) -> QStaticText:
                static = QStaticText(text)
                static.setTextFormat(Qt.TextFormat.PlainText)
                static.prepare(font=font)
                return static

            self._static_texts = (
                key,
                [prepared(f"{byte:02X}") for byte in range(256)],
                [prepared(chr(byte) if 32 <= byte < 127 else ".") for byte in range(256)],
            )
        return self._static_texts[1], self._static_texts[2]

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.fillRect(self.rect(), self._bg_color)
        painter.setFont(self.font())
        hex_texts, ascii_texts = self._texts()
        ascent = self._fm.ascent()
        # A prepared text is drawn from its top left, its baseline the font's
        # ascent below: shifted, it sits where drawText at y + ascent puts it.
        shift = ascent - QFontMetrics(self.font()).ascent()

        visible = self._visible_lines()
        start_line = self._scroll_offset
        end_line = min(start_line + visible + 1, self._total_lines())
        if self._selection_start >= 0:
            sel_low = min(self._selection_start, self._selection_end)
            sel_high = max(self._selection_start, self._selection_end)
        else:
            sel_low, sel_high = 1, 0  # no byte is selected
        pen = None  # set only when the colour changes

        for line_idx in range(start_line, end_line):
            y = (line_idx - start_line) * self._char_h
            offset = line_idx * BYTES_PER_LINE
            line_bytes = self._data[offset : offset + BYTES_PER_LINE]

            # Offset column
            painter.setPen(self._offset_color)
            offset_text = f"{offset:08X}: "
            painter.drawText(0, y + ascent, offset_text)

            # Separator line
            painter.setPen(self._separator_color)
            sep_x = int(self._hex_start - self._char_w * 0.5)
            painter.drawLine(sep_x, y, sep_x, y + self._char_h)
            sep_x2 = int(self._ascii_start - self._char_w * 0.5)
            painter.drawLine(sep_x2, y, sep_x2, y + self._char_h)
            pen = None

            # Hex + ASCII columns
            top = y + shift
            for i, byte in enumerate(line_bytes):
                byte_offset = offset + i
                is_cursor = byte_offset == self._cursor_pos
                is_selected = sel_low <= byte_offset <= sel_high
                is_modified = byte_offset in self._modified_offsets

                # Hex position
                hex_x = int(self._hex_start + i * 3 * self._char_w)

                # Draw cursor/selection background in hex
                if is_cursor and self._editing_hex:
                    painter.fillRect(
                        QRect(hex_x, y, int(self._char_w * 2), self._char_h),
                        self._cursor_color,
                    )
                elif is_selected:
                    painter.fillRect(
                        QRect(hex_x, y, int(self._char_w * 2), self._char_h),
                        self._selection_color,
                    )

                colour = self._modified_color if is_modified else self._text_color
                if colour is not pen:
                    painter.setPen(colour)
                    pen = colour
                painter.drawStaticText(QPointF(hex_x, top), hex_texts[byte])

                # ASCII position
                ascii_x = int(self._ascii_start + i * self._char_w)

                # Draw cursor/selection background in ASCII
                if is_cursor and not self._editing_hex:
                    painter.fillRect(
                        QRect(ascii_x, y, self._char_w, self._char_h),
                        self._cursor_color,
                    )
                elif is_selected:
                    painter.fillRect(
                        QRect(ascii_x, y, self._char_w, self._char_h),
                        self._selection_color,
                    )

                colour = self._modified_color if is_modified else self._ascii_color
                if colour is not pen:
                    painter.setPen(colour)
                    pen = colour
                painter.drawStaticText(QPointF(ascii_x, top), ascii_texts[byte])

        painter.end()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        key = event.key()
        mods = event.modifiers()
        text = event.text()

        # Tab — switch between hex and ASCII editing
        if key == Qt.Key.Key_Tab:
            self._editing_hex = not self._editing_hex
            self._cursor_nibble = 0
            self.update()
            return

        # Navigation
        if key == Qt.Key.Key_Left:
            if self._editing_hex:
                if self._cursor_nibble == 1:
                    self._cursor_nibble = 0
                elif self._cursor_pos > 0:
                    self._cursor_pos -= 1
                    self._cursor_nibble = 1
            else:
                if self._cursor_pos > 0:
                    self._cursor_pos -= 1
            self._ensure_cursor_visible()
            return

        if key == Qt.Key.Key_Right:
            if self._editing_hex:
                if self._cursor_nibble == 0:
                    self._cursor_nibble = 1
                elif self._cursor_pos < len(self._data) - 1:
                    self._cursor_pos += 1
                    self._cursor_nibble = 0
            else:
                if self._cursor_pos < len(self._data) - 1:
                    self._cursor_pos += 1
            self._ensure_cursor_visible()
            return

        if key == Qt.Key.Key_Up:
            if self._cursor_pos >= BYTES_PER_LINE:
                self._cursor_pos -= BYTES_PER_LINE
            self._ensure_cursor_visible()
            return

        if key == Qt.Key.Key_Down:
            if self._cursor_pos + BYTES_PER_LINE < len(self._data):
                self._cursor_pos += BYTES_PER_LINE
            self._ensure_cursor_visible()
            return

        if key == Qt.Key.Key_Home:
            if mods & Qt.KeyboardModifier.ControlModifier:
                self._cursor_pos = 0
            else:
                self._cursor_pos = (self._cursor_pos // BYTES_PER_LINE) * BYTES_PER_LINE
            self._cursor_nibble = 0
            self._ensure_cursor_visible()
            return

        if key == Qt.Key.Key_End:
            if mods & Qt.KeyboardModifier.ControlModifier:
                self._cursor_pos = len(self._data) - 1 if self._data else 0
            else:
                if not self._data:
                    self._cursor_pos = 0
                else:
                    line_start = (self._cursor_pos // BYTES_PER_LINE) * BYTES_PER_LINE
                    self._cursor_pos = min(line_start + BYTES_PER_LINE - 1, len(self._data) - 1)
            self._cursor_nibble = 0
            self._ensure_cursor_visible()
            return

        if key in (Qt.Key.Key_PageUp, Qt.Key.Key_PageDown):
            delta = self._visible_lines() * BYTES_PER_LINE
            if key == Qt.Key.Key_PageUp:
                self._cursor_pos = max(0, self._cursor_pos - delta)
            else:
                self._cursor_pos = max(0, min(len(self._data) - 1, self._cursor_pos + delta))
            self._ensure_cursor_visible()
            return

        if self.read_only:
            super().keyPressEvent(event)
            return

        # Only a typed character writes. Backspace, Enter, Esc and Ctrl+C
        # carry control characters as their text, Ctrl / Cmd + letter is a
        # command: those go on to the dialog (Esc closes it). Ctrl+Alt is
        # AltGr on Windows and types a character.
        ctrl = Qt.KeyboardModifier.ControlModifier
        command = bool(mods & ctrl) and not mods & Qt.KeyboardModifier.AltModifier
        typed = len(text) == 1 and text.isprintable() and not command

        # Editing in hex mode
        if self._editing_hex and typed:
            if not self._data:
                return
            ch = text.upper()
            if ch in "0123456789ABCDEF":
                nibble_val = int(ch, 16)
                old_byte = self._data[self._cursor_pos]
                if self._cursor_nibble == 0:
                    new_byte = (nibble_val << 4) | (old_byte & 0x0F)
                    self._data[self._cursor_pos] = new_byte
                    self._modified_offsets.add(self._cursor_pos)
                    self._cursor_nibble = 1
                else:
                    new_byte = (old_byte & 0xF0) | nibble_val
                    self._data[self._cursor_pos] = new_byte
                    self._modified_offsets.add(self._cursor_pos)
                    self._cursor_nibble = 0
                    if self._cursor_pos < len(self._data) - 1:
                        self._cursor_pos += 1
                self.update()
                return

        # Editing in ASCII mode
        if not self._editing_hex and typed:
            if not self._data:
                return
            byte_val = ord(text)
            if 0 <= byte_val < 256:
                self._data[self._cursor_pos] = byte_val
                self._modified_offsets.add(self._cursor_pos)
                if self._cursor_pos < len(self._data) - 1:
                    self._cursor_pos += 1
                self.update()
                return

        super().keyPressEvent(event)

    def focusNextPrevChild(self, next: bool) -> bool:
        # Tab switches between the hex and the ASCII column (keyPressEvent);
        # without this Qt moves the focus on before the key arrives.
        # Shift+Tab still moves the focus out of the view.
        if next:
            return False
        return super().focusNextPrevChild(next)

    def wheelEvent(self, event: QWheelEvent) -> None:
        delta = event.angleDelta().y()
        lines = -delta // 40 if delta else 0
        new_offset = max(
            0, min(self._scroll_offset + lines, self._total_lines() - self._visible_lines())
        )
        self._scroll_offset = new_offset
        if self._scrollbar:
            self._scrollbar.setValue(new_offset)
        self.update()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            pos = self._pos_to_offset(event.position().x(), event.position().y())
            if pos >= 0:
                self._cursor_pos = pos
                self._cursor_nibble = 0
                self.update()

    def _pos_to_offset(self, x: float, y: float) -> int:
        """Convert mouse coordinates to byte offset."""
        line = int(y / self._char_h) + self._scroll_offset
        if line < 0 or line >= self._total_lines():
            return -1

        offset = line * BYTES_PER_LINE

        # Check if click is in hex area
        if self._hex_start <= x < self._ascii_start - self._char_w:
            col = int((x - self._hex_start) / (3 * self._char_w))
            col = max(0, min(col, BYTES_PER_LINE - 1))
            self._editing_hex = True
            return min(offset + col, len(self._data) - 1)

        # Check if click is in ASCII area
        if x >= self._ascii_start:
            col = int((x - self._ascii_start) / self._char_w)
            col = max(0, min(col, BYTES_PER_LINE - 1))
            self._editing_hex = False
            return min(offset + col, len(self._data) - 1)

        return -1

    def goto_offset(self, offset: int) -> bool:
        """Jump cursor to a specific byte offset; False when the file has
        no byte there."""
        if 0 <= offset < len(self._data):
            self._cursor_pos = offset
            self._cursor_nibble = 0
            self._ensure_cursor_visible()
            return True
        return False

    def search_bytes(self, pattern: bytes) -> int:
        """Search for a byte pattern starting from cursor. Returns offset or -1."""
        start = self._cursor_pos + 1
        idx = self._data.find(pattern, start)
        if idx == -1 and start > 0:
            # From the top again, up to and including a match that begins
            # at the cursor (the end bound is where such a match ends).
            idx = self._data.find(pattern, 0, start - 1 + len(pattern))
        if idx >= 0:
            self._cursor_pos = idx
            self._ensure_cursor_visible()
        return idx

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._update_scrollbar()


class HexEditorDialog(QDialog):
    """Hex editor dialog for viewing/editing binary files via any FileBackend.

    With *background* the file is read off the GUI thread (the window shows
    "Loading…" meanwhile and closes with a message when the read fails), so
    a slow remote file freezes nothing; without it the constructor reads.
    """

    #: A save went through: the pane showing the file's folder refreshes.
    saved = pyqtSignal()

    def __init__(
        self,
        backend: FileBackend,
        file_path: str,
        parent: QWidget | None = None,
        read_only: bool = False,
        *,
        background: bool = False,
        start_offset: int | None = None,
    ):
        super().__init__(parent)
        set_window_icon(self, "hex")
        #: Where the cursor goes once the file is read (Watermark Spy's "Show").
        self._start_offset = start_offset
        self._backend = backend
        self._file_path = file_path
        self._original_data = b""
        self._read_only = read_only
        self._background = background
        self._load_job: ScanJob | None = None
        # True once the file was read; see exec().
        self._loaded_once = False
        #: A save under way (the view is off until it has ended).
        self._saving = False

        filename = file_path.rsplit(backend.separator(), 1)[-1]
        prefix = tr("View Hex") if read_only else tr("Hex")
        self.setWindowTitle(f"{prefix}: {_shown(filename)} [{backend.name}]")
        self.resize(900, 600)

        self._setup_ui()
        self._load_file()

    @property
    def loaded(self) -> bool:
        """Whether the file was read (a failed or running load: False)."""
        return self._loaded_once

    @property
    def loading(self) -> bool:
        return self._load_job is not None and self._load_job.running

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)

        # Info bar
        info = QHBoxLayout()
        self._path_label = QLabel(self._file_path)
        self._path_label.setProperty("role", "muted")
        info.addWidget(self._path_label)

        self._size_label = QLabel()
        self._size_label.setProperty("role", "muted")
        info.addStretch()
        info.addWidget(self._size_label)
        layout.addLayout(info)

        # Hex view + scrollbar
        hex_layout = QHBoxLayout()
        self._hex_widget = HexWidget()
        self._hex_widget.read_only = self._read_only
        hex_layout.addWidget(self._hex_widget, stretch=1)

        self._scrollbar = QScrollBar(Qt.Orientation.Vertical)
        self._hex_widget.set_scrollbar(self._scrollbar)
        hex_layout.addWidget(self._scrollbar)

        layout.addLayout(hex_layout, stretch=1)

        # Search / goto bar
        search_layout = QHBoxLayout()

        search_layout.addWidget(QLabel(tr("Search:")))
        self._search_edit = QLineEdit()
        self._search_edit.setPlaceholderText(tr("Hex bytes (e.g. FF 00 AB) or text: hello"))
        self._search_edit.returnPressed.connect(self._on_search)
        search_layout.addWidget(self._search_edit)

        search_btn = QPushButton(tr("Find Next"))
        search_btn.clicked.connect(self._on_search)
        search_layout.addWidget(search_btn)

        search_layout.addWidget(QLabel(tr("Goto:")))
        self._goto_edit = QLineEdit()
        self._goto_edit.setPlaceholderText(tr("Hex offset (e.g. 1A0)"))
        self._goto_edit.setFixedWidth(120)
        self._goto_edit.returnPressed.connect(self._on_goto)
        search_layout.addWidget(self._goto_edit)

        goto_btn = QPushButton(tr("Go"))
        goto_btn.clicked.connect(self._on_goto)
        search_layout.addWidget(goto_btn)

        layout.addLayout(search_layout)

        # Status bar
        status = QHBoxLayout()
        self._status_label = QLabel()
        status.addWidget(self._status_label)

        self._offset_label = QLabel(tr("Offset: 0x00000000"))
        self._offset_label.setProperty("role", "muted")
        status.addStretch()
        status.addWidget(self._offset_label)

        self._mode_label = QLabel(tr("[HEX]"))
        self._mode_label.setProperty("role", "muted")
        status.addWidget(self._mode_label)
        layout.addLayout(status)

        # Buttons
        btn_layout = QHBoxLayout()

        self._btn_save = QPushButton(tr("Save"))
        self._btn_save.setShortcut(QKeySequence("Ctrl+S"))
        self._btn_save.setEnabled(False)
        self._btn_save.clicked.connect(self._save_file)
        if self._read_only:
            self._btn_save.hide()
        btn_layout.addWidget(self._btn_save)

        self._btn_reload = QPushButton(tr("Reload"))
        self._btn_reload.clicked.connect(self._reload_file)
        btn_layout.addWidget(self._btn_reload)
        # A click on Save or Reload leaves the keys in the bytes: Save, once
        # disabled, sent the focus on to Close (release review 0.15.186,
        # N7-L2). Tab still reaches them.
        for button in (self._btn_save, self._btn_reload):
            button.setFocusPolicy(Qt.FocusPolicy.TabFocus)

        btn_layout.addStretch()

        self._btn_close = QPushButton(tr("Close"))
        self._btn_close.clicked.connect(self._on_close)
        btn_layout.addWidget(self._btn_close)

        # No default button: Enter in the Goto field clicked "Find Next" (the
        # first auto-default button) after going to the offset, and Enter in
        # the Search field searched twice.
        for button in (search_btn, goto_btn, self._btn_save, self._btn_reload, self._btn_close):
            button.setAutoDefault(False)

        layout.addLayout(btn_layout)

        # Update status on cursor move
        self._hex_widget.installEventFilter(self)
        # The title row: icon, name, _ [] x (the [x] asks about unsaved edits).
        add_close_corner(self, self._on_close)

    def eventFilter(self, watched, event) -> bool:
        if watched is self._hex_widget:
            if event.type() in (
                event.Type.KeyPress,
                event.Type.MouseButtonPress,
                event.Type.KeyRelease,
            ):
                self._update_status()
        return super().eventFilter(watched, event)

    def _update_status(self) -> None:
        if self.loading:
            return  # "Loading…" stays until the bytes are there
        if getattr(self, "_saving", False):
            # (said all the while: a key typed then is refused - the status
            # said "Modified" and nothing explained it, N7-L3)
            self._status_label.setText(SAVING_NOTE())
            return
        pos = self._hex_widget._cursor_pos
        self._offset_label.setText(tr("Offset: 0x{pos:08X} ({pos})").format(pos=pos))
        self._mode_label.setText("[HEX]" if self._hex_widget._editing_hex else "[ASCII]")

        if self._hex_widget.is_modified:
            self._btn_save.setEnabled(True)
            self._status_label.setText(
                tr("Modified ({n} bytes changed)").format(n=len(self._hex_widget._modified_offsets))
            )
        else:
            self._status_label.setText(tr("Loaded"))

    def _load_file(self) -> None:
        cap = max_open_bytes()
        if not self._background:
            try:
                result = read_for_hex(self._backend, self._file_path, cap)
            except (HexFileTooLargeError, OSError) as exc:
                self._load_failed(exc)
                return
            self._show_loaded(result)
            return
        job = self._load_job
        if job is None:
            job = self._load_job = ScanJob(self)
            job.finished.connect(self._on_load_finished)
        # Nothing to edit or save until the bytes are there.
        self._hex_widget.read_only = True
        self._btn_save.setEnabled(False)
        self._btn_reload.setEnabled(False)
        self._status_label.setText(tr("Loading…"))
        backend, path = self._backend, self._file_path
        job.start(lambda _cancel, _progress: read_for_hex(backend, path, cap), replace=True)

    def _on_load_finished(self, kind: str, value, _cancelled: bool) -> None:
        self._btn_reload.setEnabled(True)
        self._hex_widget.read_only = self._read_only
        if kind == "done":
            self._show_loaded(value)
        else:
            self._load_failed(value)

    def _show_loaded(self, result) -> None:
        stat, data = result
        self._size_label.setText(tr("{size:,} bytes").format(size=stat.size))
        self._original_data = data
        self._hex_widget.set_data(self._original_data)
        self._status_label.setText(tr("Loaded"))
        self._btn_save.setEnabled(False)
        self._loaded_once = True
        if self._start_offset is not None:
            self._hex_widget.goto_offset(self._start_offset)
        log.debug("Hex loaded: %s (%d bytes)", self._file_path, len(self._original_data))

    def _load_failed(self, exc: BaseException) -> None:
        if isinstance(exc, HexFileTooLargeError):
            QMessageBox.warning(
                self,
                tr("File Too Large"),
                tr("File is {size_human} – only files up to {describe_limit} are opened "
                    "(change it under Edit → Settings… → Files & Panes → Open Size Limit).").format(size_human=exc.size_human, describe_limit=describe_limit()),
            )
        else:
            log.error("Cannot read file %s: %s", self._file_path, exc)
            QMessageBox.critical(self, tr("Error"), tr("Cannot read file:\n{exc}").format(exc=exc))
        self.reject()

    def _reload_file(self) -> None:
        if self._hex_widget.is_modified:
            reply = QMessageBox.question(
                self,
                tr("Unsaved Changes"),
                tr("Reload and discard changes?"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        self._load_file()

    def exec(self) -> int:
        # ``_load_file`` already said why and called reject() from the
        # constructor; without this the caller's exec() showed an empty view.
        if not self._loaded_once:
            return 0
        return super().exec()

    def _save_file(self) -> None:
        """The conflict check, then the write - in the background (a wait
        held every key and click while a stuck server answered, release
        review 0.15.186, N5-H1). The view and its buttons are off until the
        save has ended; a cancelled check is no save."""
        if not self._loaded_once or self._saving:
            return
        from ui import background_task

        backend, path = self._backend, self._file_path

        def read_current() -> bytes:
            with backend.open_read(path) as f:
                return _read_capped(f)

        def checked(current: bytes) -> None:
            if current != self._original_data:
                reply = QMessageBox.question(
                    self,
                    tr("File Changed"),
                    tr("File was modified on server. Overwrite?"),
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if reply != QMessageBox.StandardButton.Yes:
                    self._end_save(tr("Not saved"))
                    return
            self._write()

        def check_failed(exc: BaseException) -> None:
            if isinstance(exc, HexEditorReadLimitError):
                QMessageBox.warning(
                    self,
                    tr("File Too Large"),
                    tr("Cannot safely check remote changes:\n{e}").format(e=exc),
                )
                self._end_save(tr("Not saved"))
                return
            if isinstance(exc, FileNotFoundError):
                self._write()  # (gone from the server: nothing it could overwrite)
                return
            reply = QMessageBox.question(
                self,
                tr("Not Checked"),
                tr("Whether the file was changed on the server could not be checked:\n"
                   "{e}\n\nSave anyway?").format(e=exc),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply == QMessageBox.StandardButton.Yes:
                self._write()
            else:
                self._end_save(tr("Not saved"))

        self._set_saving(True)
        task = background_task.start(
            self, read_current, checked, failed=check_failed,
            on_cancel=lambda: self._end_save(tr("Not saved: the check was cancelled.")),
            timeout=CHECK_TIMEOUT_S, text=tr("Checking…"), title=tr("Save"))
        if task is None:
            self._end_save()

    def _write(self) -> None:
        from core.atomic_io import atomic_write
        from ui import background_task

        backend, path = self._backend, self._file_path
        content = self._hex_widget.get_data()
        self._status_label.setText(SAVING_NOTE())

        def written(_result) -> None:
            self._original_data = content
            self._hex_widget._modified_offsets.clear()
            self._end_save(tr("Saved"))
            self._btn_save.setEnabled(False)
            log.info("Hex saved: %s (%d bytes)", self._file_path, len(content))
            self.saved.emit()

        def not_written(e: BaseException) -> None:
            log.error("Cannot save file %s: %s", self._file_path, e,
                      exc_info=not isinstance(e, OSError))
            if isinstance(e, TimeoutError):
                message = tr("The save did not end within {seconds} s; it may still finish "
                             "in the background.").format(seconds=f"{SAVE_TIMEOUT_S:g}")
            else:
                message = tr("Cannot save:\n{e}").format(e=e)
            QMessageBox.critical(self, tr("Save Error"), message)
            self._end_save(tr("Not saved"))

        # A write is not taken back: its Cancel only hides the note.
        task = background_task.start(
            self, lambda: atomic_write(backend, path, content), written, failed=not_written,
            write=True, timeout=SAVE_TIMEOUT_S, text=tr("Saving…"), title=tr("Save"))
        if task is None:
            self._end_save(tr("Not saved"))

    def _set_saving(self, saving: bool) -> None:
        if sip.isdeleted(self):
            return
        from ui.background_task import FocusKeeper

        if saving:
            self._focus_keeper = FocusKeeper(self, fallback=self._hex_widget)
        self._saving = saving
        # Read-only while it saves, never disabled: a disabled view threw the
        # keyboard focus away and the next keys were lost (N6-H1).
        self._hex_widget.read_only = True if saving else self._read_only
        self._btn_save.setEnabled(not saving and self._hex_widget.is_modified)
        self._btn_reload.setEnabled(not saving)
        if saving:
            self._focus_keeper.disabled()
            self._status_label.setText(SAVING_NOTE())
        else:
            getattr(self, "_focus_keeper", None) and self._focus_keeper.restore()

    def _end_save(self, status: str = "") -> None:
        if sip.isdeleted(self):
            return
        self._set_saving(False)
        if status:
            self._status_label.setText(status)

    def _on_search(self) -> None:
        query = self._search_edit.text().strip()
        if not query:
            return

        # Try as text: prefix
        if query.lower().startswith("text:"):
            text_query = query[5:].strip()
            if text_query:
                pattern = text_query.encode("utf-8")
            else:
                return
        else:
            # Parse as hex bytes
            try:
                hex_str = query.replace(" ", "").replace(",", "")
                pattern = bytes.fromhex(hex_str)
            except ValueError:
                # Fallback: treat as text search
                pattern = query.encode("utf-8")

        idx = self._hex_widget.search_bytes(pattern)
        if idx >= 0:
            self._status_label.setText(tr("Found at offset 0x{idx:08X}").format(idx=idx))
        else:
            self._status_label.setText(tr("Not found"))

    def _on_goto(self) -> None:
        text = self._goto_edit.text().strip()
        if not text:
            return
        try:
            if text.lower().startswith("0x"):
                offset = int(text, 16)
            else:
                offset = int(text, 16)
        except ValueError:
            offset = -1
        if offset < 0:
            self._status_label.setText(tr("Invalid offset"))
            return
        if not self._hex_widget.goto_offset(offset):
            size = len(self._hex_widget.get_data())
            self._status_label.setText(tr("Offset 0x{offset:X} is past the end ({size} bytes)").format(offset=offset, size=size))
            return
        self._update_status()

    def _on_close(self) -> None:
        if self._saving:
            self._status_label.setText(tr("Saving… – close once it is done."))
            return
        if self._hex_widget.is_modified:
            reply = QMessageBox.question(
                self,
                tr("Unsaved Changes"),
                tr("Discard changes?"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        self.accept()

    def done(self, result: int) -> None:  # noqa: D401 - Qt override
        # A read still running is dropped with the window.
        if self._load_job is not None:
            self._load_job.abandon()
        super().done(result)

    def reject(self) -> None:
        if self._saving:
            self._status_label.setText(tr("Saving… – close once it is done."))
            return
        # Esc must not throw away edits silently either.
        if self._hex_widget.is_modified:
            reply = QMessageBox.question(
                self,
                tr("Unsaved Changes"),
                tr("Discard changes?"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        super().reject()

    def closeEvent(self, event) -> None:
        if self._saving:
            # (a second close while it saves - a stuck server: asked, N6-L3)
            from ui.background_task import close_while_saving

            if close_while_saving(self, _shown(self._file_path)):
                self._saving = False
                event.accept()
                return
            event.ignore()
            return
        if self._hex_widget.is_modified:
            reply = QMessageBox.question(
                self,
                tr("Unsaved Changes"),
                tr("Discard changes?"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
        if self._load_job is not None:
            self._load_job.abandon()
        event.accept()
