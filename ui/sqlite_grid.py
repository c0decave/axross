"""The SQLite browser's data grid: rows fetched page by page, never a table.

:class:`GridModel` holds only the rows that were fetched - a window of a
table or of a statement's result. :class:`DataGrid` is the view around it:
it asks the database's worker (core.sqlite_worker, through
:class:`DbLink`) for the next page when the user scrolls to the end, sorts
and filters by asking again with another ``ORDER BY`` / ``WHERE`` (never in
memory), and counts the rows in the background - cancellable, and giving
way to anything the user asks for.

What a cell shows is what is stored (SQLite types values, not columns): the
text of a number or a text, ``NULL`` in the muted colour, a BLOB as its size
and first bytes, a large value as its size - and the tooltip and the status
line name the storage class, with a note where it is not what the column's
declared type suggests.

Edits do not touch the model first: an edited cell goes to the worker as an
``UPDATE`` inside the pending transaction and the row is read back, so the
grid shows what SQLite stored (a text typed into an INTEGER column may have
become a number, a trigger may have changed another column).

Nothing here runs a statement on the GUI thread.
"""

from __future__ import annotations

import bisect
import logging
import re
import threading
import weakref

from PyQt6 import sip
from PyQt6.QtCore import (QAbstractTableModel, QEvent, QItemSelection, QItemSelectionModel,
                          QModelIndex, QObject, QSize, Qt, QTimer, pyqtSignal)
from PyQt6.QtGui import QColor, QContextMenuEvent, QFont, QKeySequence, QPalette
from PyQt6.QtWidgets import (
    QAbstractButton,
    QAbstractItemView,
    QApplication,
    QHBoxLayout,
    QLabel,
    QLayout,
    QLineEdit,
    QMenu,
    QSizePolicy,
    QTableView,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from core import sqlite_browser as SB
from ui.column_fit import detach_header_selection
from core.i18n import format_count, tr, tr_n
from core.sqlite_worker import Request, SqliteWorker
from core.thread_relay import GuiCall
from ui.format_utils import human_bytes
from ui.plain_text import one_line, plain_tooltip

log = logging.getLogger(__name__)

#: Characters of a cell drawn in the grid.
CELL_CHARS = 200
#: Pages a grid holds before it asks to go on from its last row.
MAX_PAGES = 50
#: Rows Copy takes from a selection; rows Delete Rows or Set to NULL act on at once.
COPY_ROWS = 5000
#: Cells copied on the GUI thread; more are copied by a thread. Bytes (UTF-8) a copy
#: holds at most: the clipboard takes the whole text at once, on the GUI thread - 32 M
#: characters held it 70-130 ms there, and were up to 4 times that in UTF-8 (review
#: 12, note 3); 8 MB take 20-50 ms on a loaded machine.
COPY_AT_ONCE = 2_000
COPY_BYTES = 8 * 1024 * 1024
ACTION_ROWS = 2000
#: The grid that copied last, of every window: the last Ctrl+C wins - a copy that
#: lands later from another grid is dropped (review 13, N13-L1).
_LAST_COPY: list = [None]
#: Set while a grid puts its own copy on the clipboard: that change drops no copy.
_OWN_SET = [0]
#: Rows Set to NULL changes at once (each row is one pending change).
NULL_ROWS = 200
#: Cells of a view's row its index is made of (the rest is compared, not indexed).
VIEW_KEY_CELLS = 8
#: Rows of a bucket looked at for one view row (the nearest its old place); and how
#: many rows that moved are searched for, not read again.
VIEW_CANDIDATES = 64
FIND_ROWS = 200
#: Milliseconds after the last key in a filter cell before it is applied.
FILTER_DELAY_MS = 400
#: Seconds a background row count may take.
COUNT_SECONDS = 30.0
#: The colour a changed, not yet committed cell is tinted with.
PENDING_TINT = "#f59e0b"
#: Pixels: the narrowest and widest column a fresh grid lays out.
MIN_COLUMN, MAX_COLUMN = 60, 360


class ElidedLabel(QLabel):
    """A one-line plain-text label that shortens its text in the middle to
    the room it gets, instead of asking for the room (the tooltip has it all)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self._full = ""

    def set_full_text(self, text: str) -> None:
        self._full = text
        self._fit()

    def full_text(self) -> str:
        return self._full

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt
        super().resizeEvent(event)
        self._fit()

    def _fit(self) -> None:
        # (the room inside a style sheet's padding: the text was cut, not shortened)
        room = self.width() - 20 if self.width() < self.sizeHint().width() else self.width()
        self.setText(self.fontMetrics().elidedText(self._full, Qt.TextElideMode.ElideRight,
                                                   max(0, room)))

    def minimumSizeHint(self) -> QSize:  # noqa: N802 - Qt
        return QSize(0, super().minimumSizeHint().height())

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt
        """As wide as the whole text (and the style's padding) - shortened
        only where the room is not there."""
        hint = super().sizeHint()
        width = self.fontMetrics().horizontalAdvance(self._full) + 24
        return QSize(max(hint.width(), width), hint.height())


class ButtonBar(QWidget):
    """A row of buttons and fields that never asks for more width than it
    gets: what does not fit is hidden and offered by its *More* button
    (lowest :meth:`add` *priority* first, the rightmost of equals first). A
    *stretch* item takes the room that is left; a *keep* one is never
    hidden."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._layout = QHBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        # the bar decides what fits: its own least width is the More button's
        self._layout.setSizeConstraint(QLayout.SizeConstraint.SetNoConstraint)
        self._items: list[tuple[QWidget | None, int, bool]] = []   # widget, priority, keep
        self._hidden: list[QWidget] = []
        self._unwanted: set[int] = set()     # id() of the widgets their owner hides
        self._fixed = 0                       # pixels of the spacings added
        self._more_actions: dict[int, tuple] = {}
        self.more = QToolButton(self)
        self.more.setText(tr("More"))
        _menu_button_style(self.more)
        self.more.setAccessibleName(tr("More commands"))
        self.more.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._menu = QMenu(self.more)
        self._menu.aboutToShow.connect(self._fill_menu)
        self.more.setMenu(self._menu)
        self.more.hide()
        self._layout.addWidget(self.more)

    def add(self, widget: QWidget, *, priority: int = 1, keep: bool = False,
            stretch: int = 0, more: tuple | None = None) -> QWidget:
        """*more*: ``(text, callback)`` - what More offers for a hidden widget
        that is no button (a field: Go to rowid…)."""
        self._layout.insertWidget(self._layout.count() - 1, widget, stretch)
        if self._items:
            QWidget.setTabOrder(self._items[-1][0], widget)   # the keys go as the bar reads
        QWidget.setTabOrder(widget, self.more)
        self._items.append((widget, priority, keep))
        if more is not None:
            self._more_actions[id(widget)] = more
        return widget

    def first(self) -> QWidget | None:
        return self._items[0][0] if self._items else None

    def chain(self) -> list[QWidget]:
        """The bar's widgets that take the focus, in reading order, then More
        (for the window's one tab order); a box of a label and a field
        counts as its field."""
        out = []
        for widget, _p, _k in self._items:
            if widget.focusPolicy() != Qt.FocusPolicy.NoFocus:
                out.append(widget)
                continue
            for child in widget.findChildren(QWidget):
                if child.focusPolicy() != Qt.FocusPolicy.NoFocus:
                    out.append(child)
                    break
        return out + [self.more]

    def add_stretch(self) -> None:
        self._layout.insertStretch(self._layout.count() - 1, 1)

    def add_spacing(self, pixels: int) -> None:
        self._layout.insertSpacing(self._layout.count() - 1, pixels)
        self._fixed += pixels + self._layout.spacing()

    def set_wanted(self, widget: QWidget, wanted: bool) -> None:
        """Show *widget* where it fits (True), or never (False) - instead of
        its setVisible, which the bar itself uses."""
        if wanted:
            self._unwanted.discard(id(widget))
        else:
            self._unwanted.add(id(widget))
        self.relayout()

    def more_actions(self) -> list:
        """What the More button offers now (for the tests: its texts)."""
        self._fill_menu()
        return list(self._menu.actions())

    def minimumSizeHint(self) -> QSize:  # noqa: N802 - Qt
        kept = sum(w.minimumSizeHint().width() + self._layout.spacing()
                   for w, _p, keep in self._items if keep and self._wanted(w))
        height = max([w.sizeHint().height() for w, _p, _k in self._items] + [0])
        return QSize(kept + self.more.sizeHint().width(), height)

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt
        width = sum(w.sizeHint().width() + self._layout.spacing() for w, _p, _k in self._items
                    if self._wanted(w))
        return QSize(width, self.minimumSizeHint().height())

    def _wanted(self, widget: QWidget) -> bool:
        """Whether *widget* is to be shown at all (its owner may not want it)."""
        return id(widget) not in self._unwanted

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt
        super().resizeEvent(event)
        self.relayout()

    def showEvent(self, event) -> None:  # noqa: N802 - Qt
        super().showEvent(event)
        self.relayout()

    def relayout(self) -> None:
        """Show what fits, hand the rest to More."""
        self._hidden = []
        for widget, _p, _k in self._items:
            if widget.isHidden() == self._wanted(widget):
                widget.setHidden(not self._wanted(widget))
        wanted = [(w, p, k) for w, p, k in self._items if self._wanted(w)]
        if not self.isVisible():
            self.more.hide()       # not laid out yet: its width says nothing (shown, it fits)
            return
        spacing = self._layout.spacing()

        def need(items) -> int:
            # a kept label is counted whole: buttons go into More before it is shortened
            return self._fixed + spacing + sum(
                (w.minimumSizeHint().width() if isinstance(w, ElidedLabel) and not keep
                 else max(w.sizeHint().width(), w.minimumSizeHint().width())) + spacing
                for w, _p, keep in items)

        room = self.width()
        if need(wanted) <= room:
            self.more.hide()
            return
        room -= self.more.sizeHint().width() + spacing
        order = sorted((i for i, (_w, _p, k) in enumerate(wanted) if not k),
                       key=lambda i: (wanted[i][1], -i))
        drop: set[int] = set()
        for index in order:
            if need([x for i, x in enumerate(wanted) if i not in drop]) <= room:
                break
            drop.add(index)
        for index in sorted(drop):
            widget = wanted[index][0]
            widget.setHidden(True)
            self._hidden.append(widget)
        self.more.setVisible(bool(self._hidden))

    def _fill_menu(self) -> None:
        self._menu.clear()
        for widget in self._hidden:
            if isinstance(widget, QToolButton) and widget.menu() is not None:
                sub = self._menu.addMenu(widget.text().replace("&", "&&"))
                for action in widget.menu().actions():
                    sub.addAction(action)
            elif isinstance(widget, QAbstractButton):
                action = self._menu.addAction(widget.text())
                action.setEnabled(widget.isEnabled())
                action.setToolTip(widget.toolTip())
                action.triggered.connect(lambda _c=False, b=widget: b.click())
            elif id(widget) in self._more_actions:
                text, callback = self._more_actions[id(widget)]
                action = self._menu.addAction(text)
                action.setEnabled(widget.isEnabled())
                action.triggered.connect(lambda _c=False, f=callback: f())


def _menu_button_style(button: QToolButton) -> None:
    """Room for a menu button's arrow beside its text (it was drawn over the
    last letter: N23)."""
    button.setStyleSheet(
        "QToolButton { padding-right: 18px; } "
        "QToolButton::menu-indicator { subcontrol-origin: padding; "
        "subcontrol-position: center right; right: 4px; }")


class DbLink(QObject):
    """The window's side of a database's worker thread: requests go to the
    worker, their results come back as calls on the GUI thread - and are
    dropped once the link is closed (the window is going)."""

    def __init__(self, opener, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._open = True
        self._relay = GuiCall(self._call)
        self._lock = threading.Lock()
        #: Results handed over by the worker and not yet taken on the GUI thread.
        self._in_flight = 0
        self.worker = SqliteWorker(opener, deliver=self._deliver)

    def _deliver(self, call) -> None:
        with self._lock:
            self._in_flight += 1
        try:
            self._relay(call)
        except BaseException:
            with self._lock:
                self._in_flight -= 1
            raise

    def _call(self, call) -> None:
        try:
            if self._open and not sip.isdeleted(self):
                call()
        finally:
            with self._lock:
                self._in_flight -= 1

    @property
    def quiet(self) -> bool:
        """Nothing runs, waits, or is on its way back to the GUI thread."""
        with self._lock:
            return self._in_flight == 0 and not self.worker.busy

    def submit(self, fn, done=None, failed=None, *, background: bool = False,
               timeout: float | None = None, label: str = "") -> Request:
        return self.worker.submit(fn, done, failed, background=background, timeout=timeout,
                                  label=label)

    def cancel(self, request: Request | None) -> None:
        self.worker.cancel(request)

    def cancel_all(self) -> None:
        self.worker.cancel_all()

    @property
    def is_open(self) -> bool:
        return self._open

    def close(self, wait: float | None = None) -> bool:
        """End the worker (it rolls back and closes the database); results
        still on their way are dropped."""
        self._open = False
        return self.worker.close(wait)


def _key_cells(width: int) -> list[int]:
    """The cells of a view's row its index is made of: the first
    VIEW_KEY_CELLS and as many spread over the rest - a view whose leading
    columns repeat put every row into one bucket (review 10, M4)."""
    first = list(range(min(width, VIEW_KEY_CELLS)))
    rest = width - len(first)
    if rest <= 0:
        return first
    step = max(1, rest // VIEW_KEY_CELLS)
    return first + list(range(len(first), width, step))[:VIEW_KEY_CELLS]


def _nearest(bucket: list[int], hint: int, most: int):
    """At most *most* rows of the sorted *bucket*, nearest *hint* first."""
    right = bisect.bisect_left(bucket, hint)
    left = right - 1
    for _ in range(min(most, len(bucket))):
        if right < len(bucket) and (left < 0 or bucket[right] - hint <= hint - bucket[left]):
            yield bucket[right]
            right += 1
        elif left >= 0:
            yield bucket[left]
            left -= 1
        else:
            return


def _copy_text(rows: list[int], cells: list, shapes: tuple, cols: list[int]
               ) -> tuple[str, int]:
    """``(text, rows taken)``: *rows* (their *cells*), the columns of each
    row's shape (:func:`_row_shapes`) among *cols*, tab-separated - at most
    COPY_BYTES bytes in UTF-8. Plain Python on values, never on the model or
    any other Qt object: a thread runs it."""
    starts, kinds = shapes
    sets: dict = {}
    lines: list[str] = []
    held = 0
    for row, values in zip(rows, cells):
        spans = kinds[bisect.bisect_right(starts, row) - 1] if starts and row >= starts[0] \
            else ()
        picked = sets.get(spans)
        if picked is None:      # (rows of the same ranges share it: once per shape)
            picked = sets[spans] = frozenset(
                c for left, right in spans for c in range(left, right + 1))
        out = []
        for col in cols:
            if col not in picked or col >= len(values):
                out.append("")
                continue
            cell = values[col]
            if isinstance(cell, str):
                out.append(cell.replace("\t", " ").replace("\n", " "))
            elif cell is None:
                out.append("NULL")
            elif isinstance(cell, (int, float)):
                out.append(repr(cell) if isinstance(cell, float) else str(cell))
            else:
                out.append(cell_text(cell))
        line = "\t".join(out)
        held += (len(line) if line.isascii() else len(line.encode("utf-8", "replace"))) + 1
        if held > COPY_BYTES and lines:
            break
        lines.append(line)
    return "\n".join(lines), len(lines)


def _row_shapes(ranges) -> tuple[list[int], list[tuple]]:
    """``(starts, shapes)``: from row ``starts[i]`` on (to the next start), a
    row's selected columns are the spans ``shapes[i]`` - one sweep over the
    selection's ranges, not one look per cell and range."""
    events: dict[int, list] = {}
    for top, bottom, left, right in ranges:
        events.setdefault(top, []).append((1, (left, right)))
        events.setdefault(bottom + 1, []).append((-1, (left, right)))
    active: dict[tuple[int, int], int] = {}
    starts: list[int] = []
    shapes: list[tuple] = []
    for row in sorted(events):
        for step, span in events[row]:
            active[span] = active.get(span, 0) + step
            if not active[span]:
                del active[span]
        starts.append(row)
        shapes.append(tuple(sorted(active)))
    return starts, shapes


def _cells_key(cells) -> tuple:
    """A hashable stand-in for a row's shown cells (a large value by its text)."""
    return tuple(c if c is None or isinstance(c, (str, int, float, bytes)) else repr(c)
                 for c in cells)


def cell_text(value) -> str:
    """One line for a cell: what is stored, shortened."""
    if value is None:
        return "NULL"
    if isinstance(value, SB.Big):
        if value.kind == "blob":
            return tr("BLOB · {size}").format(size=human_bytes(value.size))
        return tr("{start}… ({size})").format(start=one_line(value.preview[:CELL_CHARS // 2]),
                                               size=human_bytes(value.size))
    if isinstance(value, (bytes, bytearray)):
        head = bytes(value[:12]).hex(" ")
        return tr("BLOB · {size} · {hex}").format(
            size=human_bytes(len(value)), hex=head + ("…" if len(value) > 12 else ""))
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        text = one_line(value[:CELL_CHARS * 2])
        return text if len(text) <= CELL_CHARS else text[:CELL_CHARS - 1] + "…"
    return str(value)


def cell_note(value, decl: str = "") -> str:
    """The storage class and size of a value, and whether the column's
    declared type suggests another class."""
    kind = SB.storage_class(value)
    if isinstance(value, SB.Big):
        size = human_bytes(value.size)
    elif isinstance(value, str):
        size = tr_n(len(value), "{n} character", "{n} characters")
    elif isinstance(value, (bytes, bytearray)):
        size = human_bytes(len(value))
    else:
        size = ""
    note = kind.upper() + (f" · {size}" if size else "")
    if SB.unexpected_class(decl, value):
        note += " · " + tr("the column is declared {type}").format(type=SB.shown(decl))
    return note


_INTEGER_TEXT = re.compile(r"[+-]?[0-9]+")
_REAL_TEXT = re.compile(r"[+-]?([0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)([eE][+-]?[0-9]+)?")


def typed_input(text: str, old=None, decl: str = ""):
    """What a text typed into a cell is stored as: a number only where the
    column's affinity (INTEGER, REAL, NUMERIC) makes SQLite store one and
    the text is a number as SQLite writes it (ASCII digits, an optional
    sign, a point, an exponent) - else the text itself. Python's own idea of
    a number is wider ("1_000", "inf", the digits of other scripts) and is
    never asked, and what the cell held before does not matter: "007" typed
    into a column without a type stays the text "007". (NULL is set with its
    own command; the cell's window can store a value as another class.)
    *old* is kept for the callers."""
    if SB.affinity(decl) not in ("INTEGER", "REAL", "NUMERIC"):
        return text
    stripped = text.strip()
    if _INTEGER_TEXT.fullmatch(stripped):
        number = int(stripped)
        if -(2 ** 63) <= number < 2 ** 63:
            return number
    elif _REAL_TEXT.fullmatch(stripped):
        number = float(stripped)
        if number not in (float("inf"), float("-inf")):
            return number
    return text


class GridModel(QAbstractTableModel):
    """The fetched rows of one table or result."""

    #: (row, column, text): the user typed *text* into a cell.
    edit_requested = pyqtSignal(int, int, str)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.columns: list[str] = []
        self.decls: list[str] = []
        self.rows: list[list] = []
        self.keys: list[tuple | None] = []
        #: The values of the table's other columns, per row (core.sqlite_browser.page_extras).
        self.extras: list[list] = []
        self.extra_columns: list[str] = []
        #: (row mark, column) -> the value an edit on its way stores there.
        self.on_the_way: dict[tuple, object] = {}
        #: Counts every change of which row is at which number (a reset, rows removed).
        self.layout = 0
        self.first_row = 0          # the number of the first row shown (0-based)
        self.editable = False
        self.locked: set[int] = set()     # columns that cannot be set (generated)
        self.changed: set[tuple] = set()  # (key, column name) changed since the last commit
        self._muted = QColor()
        self._marked = QColor()
        self._italic = QFont()
        self._italic.setItalic(True)
        self.restyle()

    def restyle(self, palette: QPalette | None = None) -> None:
        """Take the colours of NULL and of changed cells from *palette*."""
        palette = palette or QApplication.palette()
        self._muted = palette.color(QPalette.ColorRole.PlaceholderText)
        base = palette.color(QPalette.ColorRole.Base)
        # amber over the cell's own ground: told apart from the selection (the theme's
        # highlight) in light and dark themes alike, and the text stays readable on it
        mark = QColor(PENDING_TINT)
        self._marked = QColor(*(int(b * 0.68 + m * 0.32) for b, m in (
            (base.red(), mark.red()), (base.green(), mark.green()), (base.blue(), mark.blue()))))

    # -- content ------------------------------------------------------------

    def reset(self, columns: list[str], decls: list[str] | None = None, *,
              editable: bool = False, locked: set[int] | None = None,
              first_row: int = 0) -> None:
        self.beginResetModel()
        self.columns = list(columns)
        self.decls = list(decls or [""] * len(columns))
        self.rows, self.keys, self.extras, self.extra_columns = [], [], [], []
        self.on_the_way = {}
        self.layout += 1
        self.first_row = first_row
        self.editable = editable
        self.locked = set(locked or ())
        self.endResetModel()

    def append(self, rows: list[list], keys: list | None = None,
               extras: list[list] | None = None) -> None:
        if not rows:
            return
        start = len(self.rows)
        self.beginInsertRows(QModelIndex(), start, start + len(rows) - 1)
        self.rows.extend(rows)
        self.keys.extend(keys if keys is not None else [None] * len(rows))
        self.extras.extend(extras if extras else [[] for _ in rows])
        self.endInsertRows()

    def original(self, row: int) -> tuple[list[str], list]:
        """``(columns, values)`` of the row *row* as it was read - the shown
        columns and the others - for an edit that names the whole row; with
        the values of the edits of this row still on their way (N7: a second
        edit compares against what the first one stores, not against what
        was read before it)."""
        extra = self.extras[row] if row < len(self.extras) else []
        columns = list(self.columns) + list(self.extra_columns)[:len(extra)]
        values = list(self.rows[row]) + list(extra)
        mark = self.row_mark(row)
        for index, name in enumerate(columns):
            if (mark, name) in self.on_the_way:
                values[index] = self.on_the_way[(mark, name)]
        return columns, values

    def row_mark(self, row: int):
        key = self.keys[row] if row < len(self.keys) else None
        return key if key is not None else ("row", row)

    def replace_row(self, row: int, cells: list, changed_columns: list[int] | None = None,
                    extras: list | None = None) -> None:
        if not 0 <= row < len(self.rows):
            return
        key = self.keys[row]
        for col in changed_columns or ():
            self.changed.add((key, self.columns[col]))
        self.rows[row] = cells
        if extras is not None and row < len(self.extras):
            self.extras[row] = list(extras)
        self.dataChanged.emit(self.index(row, 0), self.index(row, len(self.columns) - 1))

    def remove_rows(self, rows: list[int]) -> None:
        # rows move up: a row number taken before means another row now (review 9, N4)
        self.layout += 1
        wanted = sorted({r for r in rows if 0 <= r < len(self.rows)}, reverse=True)
        runs: list[tuple[int, int]] = []          # (first, last), from the bottom up:
        for row in wanted:                         # one removal per run of rows
            if runs and runs[-1][0] == row + 1:
                runs[-1] = (row, runs[-1][1])
            else:
                runs.append((row, row))
        for first, last in runs:
            self.beginRemoveRows(QModelIndex(), first, last)
            del self.rows[first:last + 1]
            del self.keys[first:last + 1]
            del self.extras[first:last + 1]
            self.endRemoveRows()

    def forget_changes(self) -> None:
        if self.changed:
            self.changed.clear()
            if self.rows:
                self.dataChanged.emit(self.index(0, 0),
                                      self.index(len(self.rows) - 1, len(self.columns) - 1))

    def value(self, row: int, col: int):
        return self.rows[row][col]

    # -- Qt -----------------------------------------------------------------

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802 - Qt
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802 - Qt
        return 0 if parent.isValid() else len(self.columns)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row, col = index.row(), index.column()
        try:
            value = self.rows[row][col]
        except IndexError:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return cell_text(value)
        if role == Qt.ItemDataRole.EditRole:
            if value is None:
                return ""
            return repr(value) if isinstance(value, float) else str(value)
        if role == Qt.ItemDataRole.ForegroundRole:
            if value is None or isinstance(value, (bytes, bytearray, SB.Big)):
                return self._muted
            return None
        if role == Qt.ItemDataRole.FontRole:
            if value is None or SB.unexpected_class(self.decls[col], value):
                return self._italic
            return None
        if role == Qt.ItemDataRole.BackgroundRole:
            if self.changed and (self.keys[row], self.columns[col]) in self.changed:
                return self._marked
            return None
        if role == Qt.ItemDataRole.TextAlignmentRole:
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            return None
        if role == Qt.ItemDataRole.ToolTipRole:
            return plain_tooltip(cell_note(value, self.decls[col]))
        if role == Qt.ItemDataRole.AccessibleTextRole and value is None:
            # a screen reader heard NULL and the text 'NULL' alike (review 7, L12)
            return tr("NULL, no value")
        return None

    def headerData(self, section: int, orientation: Qt.Orientation,  # noqa: N802 - Qt
                   role: int = Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal:
            if not 0 <= section < len(self.columns):
                return None
            if role == Qt.ItemDataRole.DisplayRole:
                return SB.shown(self.columns[section])
            if role == Qt.ItemDataRole.ToolTipRole:
                decl, name = self.decls[section][:600], self.columns[section][:600]
                return plain_tooltip(f"{name}\n{decl}" if decl else name)   # cut first
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return format_count(self.first_row + section + 1)
        return None

    def flags(self, index: QModelIndex) -> Qt.ItemFlag:
        flags = Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled
        if not index.isValid() or not self.editable or index.column() in self.locked:
            return flags
        value = self.rows[index.row()][index.column()]
        if isinstance(value, (bytes, bytearray, SB.Big)):
            return flags   # edited in the cell window
        if isinstance(value, str) and ("\n" in value or "\r" in value or len(value) > 2000):
            return flags   # a one-line editor would join its lines
        return flags | Qt.ItemFlag.ItemIsEditable

    def setData(self, index: QModelIndex, value, role: int = Qt.ItemDataRole.EditRole) -> bool:  # noqa: N802
        if role != Qt.ItemDataRole.EditRole or not index.isValid():
            return False
        old = self.rows[index.row()][index.column()]
        text = "" if value is None else str(value)
        if old is not None and text == self.data(index, Qt.ItemDataRole.EditRole):
            return False   # nothing typed
        if old is None and text == "":
            return False   # NULL left alone: the empty text is typed in the cell window
        self.edit_requested.emit(index.row(), index.column(), text)
        return False       # the cell changes when SQLite has stored it


class FilterRow(QWidget):
    """One filter cell per visible column, between the header and the rows.

    Only the columns on screen have an editor (a table may have hundreds):
    they are placed over the header's sections and follow its scrolling and
    resizing. :attr:`texts` holds what was typed, by column."""

    #: The filters changed (after a pause in the typing, or at once on Enter).
    changed = pyqtSignal()

    def __init__(self, view: QTableView, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._view = view
        self.texts: dict[int, str] = {}
        self._edits: dict[int, QLineEdit] = {}
        probe = QLineEdit(self)
        self.setFixedHeight(probe.sizeHint().height() + 2)
        probe.deleteLater()
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(FILTER_DELAY_MS)
        self._timer.timeout.connect(self.changed)
        header = view.horizontalHeader()
        header.sectionResized.connect(self.place)
        header.sectionMoved.connect(self.place)
        header.geometriesChanged.connect(self.place)
        view.horizontalScrollBar().valueChanged.connect(self.place)
        view.verticalHeader().geometriesChanged.connect(self.place)

    def clear(self, *, silent: bool = False) -> None:
        had = any(self.texts.values())
        self.texts = {}
        for edit in self._edits.values():
            edit.blockSignals(True)
            edit.clear()
            edit.blockSignals(False)
        self._timer.stop()
        if had and not silent:
            self.changed.emit()

    def set_text(self, column: int, text: str) -> None:
        self.texts[column] = text
        edit = self._edits.get(column)
        if edit is not None:
            edit.blockSignals(True)
            edit.setText(text)
            edit.blockSignals(False)
        self._timer.stop()
        self.changed.emit()

    def editor(self, column: int) -> QLineEdit | None:
        """The editor of *column* when it is on screen."""
        self.place()
        return self._edits.get(column)

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt
        super().resizeEvent(event)
        self.place()

    def place(self, *_args) -> None:
        view = self._view
        header = view.horizontalHeader()
        model = view.model()
        count = model.columnCount() if model is not None else 0
        offset = view.verticalHeader().width() + view.frameWidth()
        width = view.viewport().width()
        visible = set()
        if count:
            first = header.visualIndexAt(0)
            last = header.visualIndexAt(max(0, width - 1))
            first = 0 if first < 0 else first
            last = count - 1 if last < 0 else last
            for visual in range(first, min(last, count - 1) + 1):
                logical = header.logicalIndex(visual)
                if logical < 0 or header.isSectionHidden(logical):
                    continue
                visible.add(logical)
                edit = self._edits.get(logical)
                if edit is None:
                    edit = self._edits[logical] = self._new_edit(logical)
                # the name of the column it is over now (the editors are kept across
                # tables and windows of columns: R11)
                name = model.headerData(logical, Qt.Orientation.Horizontal) or logical + 1
                label = tr("Filter for {column}").format(column=name)
                if edit.accessibleName() != label:
                    edit.setAccessibleName(label)
                edit.setGeometry(offset + header.sectionViewportPosition(logical), 0,
                                 header.sectionSize(logical), self.height())
                edit.show()
        for logical, edit in list(self._edits.items()):
            if logical not in visible:
                if logical >= count or not self.texts.get(logical):
                    edit.deleteLater()
                    del self._edits[logical]
                else:
                    edit.hide()

    def _new_edit(self, column: int) -> QLineEdit:
        edit = QLineEdit(self)
        model = self._view.model()
        name = model.headerData(column, Qt.Orientation.Horizontal) if model is not None else ""
        edit.setAccessibleName(tr("Filter for {column}").format(column=name or column + 1))
        # in the order of the keys: after what comes before the rows (the window names
        # it: focus_before - the chain's own neighbour moved them to its end, review 4,
        # M10), then the filters left to right, then the rows
        anchor = getattr(self.parent(), "focus_before", None)
        before = None
        for other in sorted(self._edits):
            if other < column:
                before = self._edits[other]
        before = before or anchor or self._view.previousInFocusChain()
        if before is not None and before is not edit:
            QWidget.setTabOrder(before, edit)
        QWidget.setTabOrder(edit, self._view)
        edit.setPlaceholderText(tr("Filter"))
        edit.setClearButtonEnabled(True)
        edit.setToolTip(tr("abc: contains abc · =abc · <>abc · <5 · >=5 · NULL · !NULL"))
        edit.setText(self.texts.get(column, ""))
        edit.textChanged.connect(lambda text, c=column: self._typed(c, text))
        edit.returnPressed.connect(self._now)
        return edit

    def _typed(self, column: int, text: str) -> None:
        self.texts[column] = text
        self._timer.start()

    def _now(self) -> None:
        self._timer.stop()
        self.changed.emit()


class MenuReason(QObject):
    """Remembers whether a view's context menu came from the keyboard (the
    Menu key, Shift+F10): its position is then no cell's - the menu acted on
    the row below (review 7, M8)."""

    def __init__(self, view) -> None:
        super().__init__(view)
        self.keyboard = False
        view.installEventFilter(self)
        view.viewport().installEventFilter(self)
        view._ax_menu_reason = self

    def eventFilter(self, watched, event) -> bool:  # noqa: N802 - Qt
        if event.type() == QEvent.Type.ContextMenu:
            self.keyboard = event.reason() == QContextMenuEvent.Reason.Keyboard
        return False


class _ColumnToggle(QObject):
    """Ctrl+click on the column header of a static grid takes a selected
    column out, as on the row header. Qt asks the header's own selection
    model whether the column is selected, and that one is kept empty (its
    painting asked every row - review 10, M3): a selected column was
    selected again, and Copy took it (review 12, N12-L6). Tables and views
    sort on a header click instead."""

    def __init__(self, grid: "DataGrid") -> None:
        super().__init__(grid)
        self._grid = grid
        grid.view.horizontalHeader().viewport().installEventFilter(self)

    def eventFilter(self, watched, event) -> bool:  # noqa: N802 - Qt
        if event.type() != QEvent.Type.MouseButtonPress:
            return False
        grid = self._grid
        if sip.isdeleted(grid) or not grid.static \
                or event.button() != Qt.MouseButton.LeftButton \
                or not event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            return False
        column = grid.view.horizontalHeader().logicalIndexAt(event.position().toPoint())
        rows = grid.model.rowCount()
        if column < 0 or not rows or not grid.column_selected(column):
            return False
        model, selection = grid.model, grid.view.selectionModel()
        selection.select(QItemSelection(model.index(0, column), model.index(rows - 1, column)),
                         QItemSelectionModel.SelectionFlag.Deselect)
        return True


def menu_index(view, pos) -> QModelIndex:
    """The index a context menu at *pos* is about: the current one when it
    came from the keyboard, else the one under the pointer."""
    watch = getattr(view, "_ax_menu_reason", None)
    if watch is not None and watch.keyboard:
        return view.currentIndex()
    return view.indexAt(pos)


class _Table(QTableView):
    """The table: Ctrl+C copies the selected cells, Delete asks the grid."""

    copy_requested = pyqtSignal()
    delete_requested = pyqtSignal()
    open_requested = pyqtSignal(QModelIndex)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt
        if event.matches(QKeySequence.StandardKey.Copy):
            self.copy_requested.emit()
            return
        if event.key() == Qt.Key.Key_Delete and self.state() != QAbstractItemView.State.EditingState:
            self.delete_requested.emit()
            return
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) \
                and self.state() != QAbstractItemView.State.EditingState:
            index = self.currentIndex()
            if index.isValid() and not (self.model().flags(index) & Qt.ItemFlag.ItemIsEditable):
                self.open_requested.emit(index)
                return
        super().keyPressEvent(event)


class DataGrid(QWidget):
    """The grid of one table or result; see the module.

    *host* is the browser window (or a stand-in): ``submit(fn, done, failed,
    background=, timeout=, label=)`` queues a read, ``write(fn, done,
    label)`` a change (after the window's questions), ``fail(exc)`` shows an
    error."""

    #: A change went into the pending transaction.
    changed = pyqtSignal()
    #: (index): a cell that is not edited in place was opened.
    cell_opened = pyqtSignal(QModelIndex)
    #: The status line changed.
    status_changed = pyqtSignal(str)
    #: (True) a page is being read, (False) it came or failed.
    fetching = pyqtSignal(bool)

    def __init__(self, host, parent: QWidget | None = None, *, page_rows: int = 200) -> None:
        super().__init__(parent)
        self.host = host
        self.page_rows = max(1, int(page_rows))
        self.info: SB.TableInfo | None = None
        self.sql: str | None = None
        self.params: object = ()
        self.window_columns: list[str] = []
        self.order: list[tuple[str, bool]] = []
        self.start_key: tuple | None = None
        self.start_after = False
        self.base_offset = 0
        self.more = False
        self.total: int | None = None
        self.count_failed = ""
        self.static = False
        self.result_width = 0
        self.truncated = False
        self.last_seconds = 0.0
        self._generation = 0
        self._after_read: list = []
        self._fetch: Request | None = None
        self._count: Request | None = None
        self._user_sized: set[int] = set()
        self._sizing = False

        self.model = GridModel(self)
        self.model.edit_requested.connect(self._edit_typed)
        #: The copy whose text a thread makes (dropped by another copy, by what is shown
        #: changing, by a copy made elsewhere - review 12, N12-L5).
        self._copy_job: object | None = None
        self._copy_note = ""
        self.view = _Table(self)
        MenuReason(self.view)
        self.view.setModel(self.model)
        # the column header paints "selected" by asking every row's flags: with columns
        # selected, every repaint held the window 0.5-1.2 s (review 10, M3) - it keeps an
        # empty selection of its own (a click on it sorts). The row header keeps the
        # view's: Qt reads its selection to make a Ctrl+click take a row out, and with an
        # empty one Delete Rows deleted the row taken out (review 11, N-M1); a row's
        # check asks at most its 256 columns, for the rows in view
        detach_header_selection(self.view)
        _ColumnToggle(self)
        self.view.setAccessibleName(tr("Rows"))
        # Tab leaves the grid (the arrow keys move in it): what comes after it stays
        # reachable from the keyboard (N21)
        self.view.setTabKeyNavigation(False)
        self.view.setWordWrap(False)
        self.view.setAlternatingRowColors(True)
        self.view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectItems)
        self.view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self._context_menu)
        self.view.doubleClicked.connect(self._double_clicked)
        self.view.open_requested.connect(self.cell_opened)
        self.view.copy_requested.connect(self.copy_selection)
        self.view.delete_requested.connect(self.delete_rows)
        self.view.verticalScrollBar().valueChanged.connect(self._scrolled)
        self.view.selectionModel().currentChanged.connect(lambda *_: self._say())
        header = self.view.horizontalHeader()
        header.setSectionsClickable(True)
        header.setHighlightSections(False)
        header.setDefaultSectionSize(140)
        header.setMinimumSectionSize(40)
        header.sectionClicked.connect(self._header_clicked)
        header.sectionResized.connect(self._section_resized)
        self.view.verticalHeader().setDefaultSectionSize(self.view.fontMetrics().height() + 8)
        self.filters = FilterRow(self.view, self)
        self.filters.changed.connect(self._filters_changed)
        self.filters.hide()   # until there are columns to filter
        self.note = QLabel("", self)
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        self.note.setProperty("role", "muted")
        self.note.setWordWrap(True)
        self.note.hide()
        self.status = QLabel("", self)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setProperty("role", "muted")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        layout.addWidget(self.filters)
        layout.addWidget(self.view, 1)
        row = QHBoxLayout()
        row.addWidget(self.status, 1)
        layout.addWidget(self.note)
        layout.addLayout(row)
        # text copied elsewhere meanwhile is never overwritten by a copy that lands late
        # (review 12, N12-L5)
        QApplication.clipboard().dataChanged.connect(self._clipboard_changed)

    # -- what is shown ------------------------------------------------------

    @property
    def editable(self) -> bool:
        info = self.info
        return bool(info is not None and info.can_update and not self.host.read_only)

    def show_table(self, info: SB.TableInfo, columns: list[str] | None = None) -> None:
        """Show the table or view *info*, from its first row."""
        self.info, self.sql, self.params, self.static = info, None, (), False
        names = [c.name for c in info.columns if c.hidden != 1]
        self.window_columns = list(columns) if columns else names[:SB.MAX_GRID_COLUMNS]
        self.order, self.start_key, self.start_after, self.base_offset = [], None, False, 0
        self.filters.clear(silent=True)
        self._user_sized.clear()
        self.drop_copy()
        self._restart()

    def show_query(self, sql: str, params, columns: list[str]) -> None:
        """Show the result of the statement *sql*, paged as a subquery."""
        self.info, self.sql, self.params, self.static = None, sql, params, False
        #: The statement's columns in all: its page names them by place (review 12, N12-L1).
        self.result_width = len(columns)
        self.window_columns = list(columns)[:SB.MAX_GRID_COLUMNS]
        self.order, self.start_key, self.start_after, self.base_offset = [], None, False, 0
        self.filters.clear(silent=True)
        self._user_sized.clear()
        self.drop_copy()
        self._restart()

    def show_static(self, columns: list[str], rows: list[list], truncated: bool = False) -> None:
        """Show rows that were fetched whole (a PRAGMA's, EXPLAIN's)."""
        self._cancel_requests()
        self._generation += 1
        self.drop_copy()
        self.info, self.sql, self.static, self.truncated = None, None, True, truncated
        self.window_columns = list(columns)
        self.order, self.more, self.total = [], False, len(rows)
        self.filters.clear(silent=True)
        self.filters.setVisible(False)
        self.model.reset(columns)
        self.model.append(rows)
        self._user_sized.clear()
        self._fit_columns()
        self._say()

    def clear(self) -> None:
        self._cancel_requests()
        self._generation += 1
        self.drop_copy()
        self.info = self.sql = None
        self.static = False
        self.model.reset([])
        self.total, self.more = None, False
        self.note.hide()
        self.filters.clear(silent=True)
        self.filters.hide()
        self._say()
        # what waited for the next read is told now: no read comes for it (a cell
        # window's typed text, after its table was described anew - review 12, N12-L4)
        self._run_after_read()

    def set_columns(self, columns: list[str]) -> None:
        """Show another window of the table's columns."""
        self.window_columns = list(columns)[:SB.MAX_GRID_COLUMNS]
        self.order = [(n, d) for n, d in self.order if n in self.window_columns]
        self.filters.clear(silent=True)
        self._user_sized.clear()
        self._restart()

    def reload(self) -> None:
        """Fetch the shown window again (after a change, a commit, a revert)."""
        if self.static or (self.info is None and self.sql is None):
            return
        self._restart(keep=max(self.page_rows, len(self.model.rows)))

    def refresh_editable(self) -> None:
        self.model.editable = self.editable
        if self.model.rows:
            self.model.dataChanged.emit(self.model.index(0, 0), self.model.index(
                len(self.model.rows) - 1, len(self.model.columns) - 1))

    def active_filters(self) -> list[SB.Filter]:
        out = []
        for column, text in sorted(self.filters.texts.items()):
            if 0 <= column < len(self.window_columns):
                name = self.window_columns[column]
                col = self.info.column(name) if self.info is not None else None
                flt = SB.parse_filter(name, text, col.decl if col is not None else "")
                if flt is not None:
                    out.append(flt)
        return out

    def _cancel_requests(self) -> None:
        fetching = self._fetch is not None
        for request in (self._fetch, self._count):
            if request is not None:
                self.host.cancel(request)
        self._fetch = self._count = None
        if fetching:
            self.fetching.emit(False)

    def stop_fetch(self) -> bool:
        """Stop the page being read (the SQL tab's Stop); whether one was."""
        request = self._fetch
        if request is None:
            return False
        self.host.cancel(request)     # its failed() says "Stopped." under the grid
        return True

    def _restart(self, keep: int = 0) -> None:
        self._cancel_requests()
        self._generation += 1
        info = self.info
        decls, locked = [], set()
        for index, name in enumerate(self.window_columns):
            col = info.column(name) if info is not None else None
            decls.append(col.decl if col is not None else "")
            if col is not None and col.generated:
                locked.add(index)
        self.filters.setVisible(True)
        position = (self.view.verticalScrollBar().value(),
                    self.view.horizontalScrollBar().value()) if keep else None
        self.model.reset(self.window_columns, decls, editable=self.editable, locked=locked,
                         first_row=self.base_offset)
        self.total, self.count_failed, self.more, self.truncated = None, "", False, False
        self.note.hide()
        self._show_sort()
        self.filters.place()
        self._fit_columns()
        if info is not None and info.error:
            self._note(info.error)
            self._say()
            self._run_after_read()        # (no read comes)
            return
        self._ask_page(limit=keep or self.page_rows, restore=position)

    def _request(self, limit: int) -> SB.PageRequest:
        return SB.PageRequest(
            table=self.info.name if self.info is not None else None, info=self.info,
            sql=self.sql, params=self.params, columns=list(self.window_columns),
            filters=self.active_filters(), order=list(self.order), start_key=self.start_key,
            start_after=self.start_after, offset=self.base_offset + len(self.model.rows)
            if self.start_key is None or self.order else len(self.model.rows), limit=limit,
            width=self.result_width if self.sql is not None else 0)

    def _ask_page(self, limit: int | None = None, restore=None) -> None:
        if self._fetch is not None:
            return
        try:
            request = self._request(limit or self.page_rows)
        except SB.BrowserError as exc:
            self._note(str(exc))
            return
        generation = self._generation

        def done(page: SB.Page) -> None:
            if generation != self._generation:
                return
            self._fetch = None
            self.fetching.emit(False)
            self._page(page, restore)

        def failed(exc: BaseException) -> None:
            if generation != self._generation:
                return
            self._fetch = None
            self.more = False
            if not isinstance(exc, SB.Cancelled):
                self._note(str(exc) if isinstance(exc, SB.BrowserError)
                           else tr("The rows could not be read: {error}").format(error=exc))
            else:
                self._note(str(exc))
            self._say()
            self.fetching.emit(False)          # (after the note: the SQL tab reads it - N20)
            self._run_after_read()

        self._fetch = self.host.submit(lambda session, _r: session.fetch_page(request), done,
                                       failed, label=tr("Reading rows…"))
        if self._fetch is not None:
            self.fetching.emit(True)
        self._say()

    def _run_after_read(self) -> None:
        calls, self._after_read = self._after_read, []
        for call in calls:
            call()

    def when_read(self, call) -> None:
        """Call *call* once the rows were read the next time (a page came, or
        reading it failed) - at once when nothing is read here."""
        if self.static or (self.info is None and self.sql is None):
            call()
            return
        self._after_read.append(call)

    def _page(self, page: SB.Page, restore=None) -> None:
        first = not self.model.rows
        self.last_seconds = page.seconds
        if page.extra_columns:
            self.model.extra_columns = list(page.extra_columns)
        self.model.append(page.rows, page.keys, page.extras)
        self.more = page.more
        if first:
            self._fit_columns()
            if not page.more:
                self.total = len(self.model.rows) if not (self.base_offset or self.start_key) \
                    else None
            if self.total is None:
                self._ask_count()
        if restore is not None:
            self.view.verticalScrollBar().setValue(restore[0])
            self.view.horizontalScrollBar().setValue(restore[1])
        if self.more and len(self.model.rows) >= self.page_rows * MAX_PAGES:
            self._note(tr("The grid holds {n} rows. Use Next Rows to go on from the last one, "
                          "or a filter.").format(n=format_count(len(self.model.rows))))
        self._say()
        # a short page in a tall window: there is no scroll bar to reach the end of
        QTimer.singleShot(0, self._fill_view)
        self._run_after_read()

    def _ask_count(self) -> None:
        if self._count is not None or self.static:
            return
        generation = self._generation
        table = self.info.name if self.info is not None else None
        filters, sql, params = self.active_filters(), self.sql, self.params
        columns, width = list(self.window_columns), self.result_width

        def done(total: int) -> None:
            if generation == self._generation:
                self._count, self.total = None, int(total)
                self._say()

        def failed(exc: BaseException) -> None:
            if generation == self._generation:
                self._count = None
                self.count_failed = "?"
                self._say()

        self._count = self.host.submit(
            lambda session, _r: session.count_rows(table, filters, sql, params,
                                                   columns=columns, width=width), done, failed,
            background=True, timeout=COUNT_SECONDS, label=tr("Counting rows…"))

    def count_now(self) -> None:
        """Count the rows again (the background count gave way or ran out of time)."""
        self.count_failed = ""
        self._count = None
        self._ask_count()
        self._say()

    @property
    def can_go_on(self) -> bool:
        return self.more and not self.static

    def next_rows(self) -> None:
        """Start the window anew after its last row."""
        if not self.can_go_on or not self.model.rows:
            return
        info = self.info
        last_key = self.model.keys[-1]
        self.base_offset += len(self.model.rows)
        if info is not None and info.key and not self.order and last_key is not None:
            self.start_key, self.start_after = last_key, True
        self._restart()

    def first_rows(self) -> None:
        self.start_key, self.start_after, self.base_offset = None, False, 0
        self._restart()

    def go_to_key(self, text: str) -> bool:
        """Show the rows from the rowid (or one-column primary key) *text* on."""
        info = self.info
        if info is None or len(info.key) != 1:
            self._note(tr("Go to works for a table with a rowid or a one-column primary key."))
            return False
        raw = text.strip()
        if not raw:
            self.first_rows()
            return True
        value: object = raw
        if info.key_is_rowid:
            try:
                value = int(raw)
            except ValueError:
                self._note(tr("A rowid is a whole number."))
                return False
        else:
            value = typed_input(raw, None, info.column(info.key[0]).decl)
        self.order = []
        self.start_key, self.start_after, self.base_offset = (value,), False, 0
        self._restart()
        return True

    # -- the view -----------------------------------------------------------

    def _note(self, text: str) -> None:
        self.note.setText(one_line(text)[:600])
        self.note.setVisible(bool(text))

    def _say(self) -> None:
        self.status.setText(self.status_text())
        self.status_changed.emit(self.status.text())

    def status_text(self) -> str:
        rows = len(self.model.rows)
        parts = []
        if self.info is None and self.sql is None and not self.static:
            return ""
        first = self.model.first_row + 1
        if rows:
            shown = tr("Rows {first}–{last}").format(first=format_count(first),
                                                     last=format_count(first + rows - 1))
        else:
            shown = tr("Reading rows…") if self._fetch is not None else tr("No rows")
        if self.total is not None:
            shown += " " + tr("of {total}").format(total=format_count(self.total))
        elif self._count is not None:
            shown += " " + tr("(counting…)")
        elif self.count_failed:
            shown += " " + tr("of ?")
        elif self.more:
            shown += " " + tr("(more)")
        parts.append(shown)
        if self.start_key is not None and not self.start_after:
            parts.append(tr("from {key}").format(key=cell_text(self.start_key[0])))
        if self.active_filters():
            parts.append(tr("filtered"))
        if self.order:
            name, desc = self.order[0]
            parts.append(tr("sorted by {column} ↓").format(column=SB.shown(name)) if desc
                         else tr("sorted by {column} ↑").format(column=SB.shown(name)))
        if self.truncated:
            parts.append(tr("shortened to {n} rows").format(n=format_count(SB.RESULT_CAP)))
        if self.info is not None:
            hidden = len([c for c in self.info.columns if c.hidden != 1]) - len(
                self.window_columns)
            if hidden > 0:
                parts.append(tr_n(hidden, "{n} more column", "{n} more columns"))
        index = self.view.currentIndex()
        if index.isValid() and index.row() < rows:
            parts.append(cell_note(self.model.value(index.row(), index.column()),
                                   self.model.decls[index.column()]))
        return " · ".join(parts)

    def _fit_columns(self) -> None:
        """Lay the columns out by what the first rows hold - measured from
        the texts' lengths, not by Qt asking every cell."""
        header = self.view.horizontalHeader()
        metrics = self.view.fontMetrics()
        self._sizing = True
        try:
            for col, name in enumerate(self.model.columns):
                if col in self._user_sized:
                    continue
                longest = SB.shown(name) + "MMM"   # the sort arrow's room
                for row in self.model.rows[:20]:
                    text = cell_text(row[col])[:80]
                    if len(text) > len(longest):
                        longest = text
                header.resizeSection(col, max(MIN_COLUMN, min(
                    MAX_COLUMN, metrics.horizontalAdvance(longest) + 28)))
        finally:
            self._sizing = False
        self.filters.place()

    def _section_resized(self, index: int, _old: int, _new: int) -> None:
        if not self._sizing:
            self._user_sized.add(index)

    def _show_sort(self) -> None:
        header = self.view.horizontalHeader()
        if self.order and self.order[0][0] in self.window_columns:
            name, desc = self.order[0]
            header.setSortIndicatorShown(True)
            header.setSortIndicator(self.window_columns.index(name),
                                    Qt.SortOrder.DescendingOrder if desc
                                    else Qt.SortOrder.AscendingOrder)
        else:
            header.setSortIndicatorShown(False)

    def _header_clicked(self, column: int) -> None:
        """Ascending, descending, then the table's own order again."""
        if self.static or not 0 <= column < len(self.window_columns):
            return
        name = self.window_columns[column]
        if self.order and self.order[0][0] == name:
            self.order = [] if self.order[0][1] else [(name, True)]
        else:
            self.order = [(name, False)]
        self.start_key, self.start_after, self.base_offset = None, False, 0
        self._restart()

    def _filters_changed(self) -> None:
        if self.static:
            return
        self.start_key, self.start_after, self.base_offset = None, False, 0
        self._restart()

    def clear_filters(self) -> None:
        self.filters.clear()

    def _scrolled(self, *_args) -> None:
        if sip.isdeleted(self) or self.static or not self.more or self._fetch is not None:
            return
        if len(self.model.rows) >= self.page_rows * MAX_PAGES:
            return
        bar = self.view.verticalScrollBar()
        if bar.maximum() - bar.value() <= bar.pageStep():
            self._ask_page()

    def _fill_view(self) -> None:
        if sip.isdeleted(self):
            return
        # Whether the rows fill the view: the header's length follows the
        # rows at once, the scroll bar's range only after a deferred layout.
        # Under load it was still 0 here and a view the rows did fill read a
        # page more (N24: the second page started at row 201, not 101).
        view = self.view
        if view.verticalHeader().length() < view.viewport().height():
            self._scrolled()

    def _double_clicked(self, index: QModelIndex) -> None:
        if index.isValid() and not (self.model.flags(index) & Qt.ItemFlag.ItemIsEditable):
            self.cell_opened.emit(index)

    def _ranges(self) -> list[tuple[int, int, int, int]]:
        """The selection as ``(top, bottom, left, right)`` ranges - cheap at any
        size: ``selectedIndexes()`` makes one index per cell and asked
        ``flags()`` of each, 13.7 s for Ctrl+A on 10,000 rows of 41 columns on
        every right-click (review 9, N3)."""
        return [(r.top(), r.bottom(), r.left(), r.right())
                for r in self.view.selectionModel().selection()]

    def column_selected(self, column: int) -> bool:
        """Whether every row of *column* is selected - from the selection's
        ranges, never one look per cell."""
        spans = sorted((top, bottom) for top, bottom, left, right in self._ranges()
                       if left <= column <= right)
        reach = -1
        for top, bottom in spans:
            if top > reach + 1:
                return False
            reach = max(reach, bottom)
        return reach >= self.model.rowCount() - 1 and bool(spans)

    @staticmethod
    def _rows_in(ranges, cap: int | None = None) -> list[int]:
        rows: set[int] = set()
        for top, bottom, _left, _right in ranges:
            rows.update(range(top, bottom + 1))
            if cap is not None and len(rows) > cap:
                break
        return sorted(rows)

    def selected_rows(self, cap: int | None = None) -> list[int]:
        """The rows with a selected cell (more than *cap* stop the count)."""
        return self._rows_in(self._ranges(), cap)

    def copy_selection(self) -> None:
        """The selected cells as tab-separated text on the clipboard (what
        the grid holds: a large value as its shortened text) - at most
        COPY_ROWS rows and COPY_BYTES bytes, said when it stops there.
        Each row's chosen columns come from one sweep over the selection's
        ranges (2.0-4.9 s on the GUI thread - review 10, M3). A copy of more
        than COPY_AT_ONCE cells is made by a thread from the rows as they are
        now; only the clipboard is set on the GUI thread (5,000 rows of 4 KB
        cells froze it 2.1 s and took 2 GB - review 11, N-M2)."""
        ranges = self._ranges()
        if not ranges:
            return
        count = len(self.model.rows)
        rows = [r for r in self._rows_in(ranges, COPY_ROWS)[:COPY_ROWS] if r < count]
        if not rows:
            return
        shapes = _row_shapes(ranges)
        cols = sorted({c for _t, _b, left, right in ranges for c in range(left, right + 1)
                       if c < len(self.model.columns)})
        cells = [self.model.rows[r] for r in rows]     # the rows as they are now
        job = object()
        self._copy_job = job
        # the last Ctrl+C wins in every grid: another grid's copy still made is dropped
        # (it landed later and overwrote this one, or its own setText dropped this one -
        # review 13, N13-L1)
        before = _LAST_COPY[0]() if _LAST_COPY[0] is not None else None
        if before is not None and before is not self and not sip.isdeleted(before):
            before.drop_copy()
        _LAST_COPY[0] = weakref.ref(self)
        if len(rows) * len(cols) <= COPY_AT_ONCE:
            self._copy_note = ""
            self._copied(job, _copy_text(rows, cells, shapes, cols), len(rows))
            return
        self._copy_note = tr("Copying {n} rows…").format(n=format_count(len(rows)))
        self._note(self._copy_note)
        # the thread touches no Qt object: it makes the text from plain values and hands
        # it over through a GuiCall, which drops it once the grid is deleted. It emitted
        # a signal of the grid, and a window closed meanwhile (Escape) crashed the whole
        # process in that emit (review 12, N12-H1; core/thread_relay.py)
        deliver = GuiCall(self._copied)
        total = len(rows)

        def make() -> None:
            made = _copy_text(rows, cells, shapes, cols)
            deliver(job, made, total)

        threading.Thread(target=make, name="sqlite-grid-copy", daemon=True).start()

    def drop_copy(self) -> None:
        """Forget the copy a thread is making: its text never reaches the
        clipboard (other rows are shown now, or the window is going)."""
        if self._copy_job is None:
            return
        self._copy_job = None
        if self.note.text() == one_line(self._copy_note)[:600]:
            self._note("")

    def _clipboard_changed(self) -> None:
        if _OWN_SET[0]:
            return                       # a grid's own copy landing: no other copy is dropped
        if not sip.isdeleted(self) and self._copy_job is not None:
            self.drop_copy()             # copied elsewhere meanwhile: that stays

    def _copied(self, job, made: tuple[str, int], total: int) -> None:
        if self._copy_job is not job:
            return              # another copy was asked for meanwhile, or it was dropped
        self._copy_job = None
        text, taken = made
        _OWN_SET[0] += 1
        try:
            QApplication.clipboard().setText(text)
        finally:
            _OWN_SET[0] -= 1
        if taken < total:
            self._note(tr("The first {n} of {total} rows were copied: a copy holds at most "
                          "{size}. Select fewer rows or columns, or export them.").format(
                              n=format_count(taken), total=format_count(total),
                              size=human_bytes(COPY_BYTES)))
        elif self.note.text() == one_line(self._copy_note)[:600]:     # (a hidden tab too)
            self._note(tr("Copied {n} rows.").format(n=format_count(taken)))

    def _context_menu(self, pos) -> None:
        index = menu_index(self.view, pos)
        menu = QMenu(self)
        if index.isValid():
            # what the menu acts on is taken NOW: the one row pointed at, by key and what
            # was read (menu.exec is an event loop of its own, and a reload landing in it
            # put another row at that number - review 8, U3); of a selection only its
            # ranges and where the rows were - its rows are taken when Delete or Set to
            # NULL is chosen, and refused when the rows moved meanwhile (review 9, N3)
            row, name = index.row(), self.model.columns[index.column()]
            target = self.anchor(row)
            value = self.model.value(row, index.column())
            ranges = self._ranges() or [(row, row, index.column(), index.column())]
            mark = self._mark()
            menu.addAction(tr("Open Cell…"), lambda: self._open_cell_at(target, row, name))
            menu.addAction(tr("Copy"), self.copy_selection)
            # sorting from the keyboard too (review 7, L12)
            menu.addAction(tr("Sort by This Column"), lambda: self._sort_by_name(name))
            if not self.static:
                menu.addAction(tr("Filter by This Value"),
                               lambda: self._filter_by_value(name, value))
            if self.editable:
                menu.addSeparator()
                menu.addAction(tr("Set to NULL"), lambda: self._set_null_in(ranges, mark))
            if self.info is not None and not self.host.read_only:
                if self.info.can_insert and self.info.kind != "view":
                    menu.addAction(tr("Duplicate Row"),
                                   lambda: self.duplicate_row(target=(target, row)))
                if self.info.can_delete:
                    menu.addAction(tr("Delete Rows…"),
                                   lambda: self.delete_rows(ranges=ranges, mark=mark))
        if not self.static and (self.info is not None or self.sql is not None):
            menu.addSeparator()
            menu.addAction(tr("Clear Filters"), self.clear_filters)
            menu.addAction(tr("Count Rows"), self.count_now)
        if menu.actions():
            menu.exec(self.view.viewport().mapToGlobal(pos))
        menu.deleteLater()

    # -- what an action acts on ---------------------------------------------
    #
    # A row number points at another row once the grid was read again, and every
    # question, menu or dialog is an event loop in which that can happen. So an action
    # takes its rows at the moment it is asked for - by key and what was read
    # (anchor) - and finds them again when it runs (review 7, H1; review 8, U1, U3).

    def targets(self, rows: list[int]) -> list[tuple]:
        """``(anchor, row)`` of each of *rows*, taken now."""
        return [(self.anchor(r), r) for r in rows if 0 <= r < len(self.model.rows)]

    def find_targets(self, targets: list[tuple]) -> list[int | None]:
        """The rows *targets* name now (None for one no longer shown) - a
        view's rows found in one pass."""
        found: list[int | None] = [None] * len(targets)
        views = []
        here = (self._generation, self.model.layout)
        keyed: dict | None = None
        for number, (anchor, hint) in enumerate(targets):
            key, original, layout, place = anchor
            if place != self._place():
                continue
            if key is not None:
                if layout == here and 0 <= hint < len(self.model.keys) \
                        and self.model.keys[hint] == key:
                    found[number] = hint
                    continue
                if keyed is None:        # one look-up table for all of them
                    keyed = {}
                    for at, row_key in enumerate(self.model.keys):
                        keyed.setdefault(row_key, at)
                found[number] = keyed.get(key)
            elif layout == here and 0 <= hint < len(self.model.rows) \
                    and self._shown_row(hint) == original:
                found[number] = hint
            else:
                views.append(number)
        if views:
            for number, at in zip(views, self._find_view_rows(
                    [(targets[n][0][1], targets[n][1]) for n in views])):
                found[number] = at
        return found

    def _gone(self) -> None:
        self.host.fail(SB.BrowserError(tr(
            "That row is no longer shown here – deleted, or the rows were read again. "
            "Nothing was done.")))

    def _moved(self) -> None:
        self.host.fail(SB.BrowserError(tr(
            "The rows were read again, or another table is shown, while the menu was open: "
            "nothing was done. Select the rows again.")))

    def _open_cell_at(self, target: tuple, hint: int, name: str) -> None:
        at = self.find_anchor(target, hint)
        if at is None or name not in self.model.columns:
            self._gone()
            return
        self.cell_opened.emit(self.model.index(at, self.model.columns.index(name)))

    def _sort_by_name(self, name: str) -> None:
        if name in self.model.columns:
            self._header_clicked(self.model.columns.index(name))

    def filter_by(self, index: QModelIndex) -> None:
        self._filter_by_value(self.model.columns[index.column()],
                              self.model.value(index.row(), index.column()))

    def _filter_by_value(self, name: str, value) -> None:
        """Filter the column *name* by *value* - the value the user pointed
        at, taken when the menu opened."""
        if name not in self.model.columns:
            return
        if value is None:
            typed = "NULL"
        elif isinstance(value, (int, float)):
            typed = f"={value!r}" if isinstance(value, float) else f"={value}"
        elif isinstance(value, str):
            typed = "='" + value.replace("'", "''") + "'"
        else:
            self._note(tr("A BLOB or a large value cannot be filtered by."))
            return
        self.filters.set_text(self.model.columns.index(name), typed)

    # -- edits --------------------------------------------------------------

    def _shown_row(self, row: int):
        """The row *row* as it was read: every column of it the page brought."""
        return self.model.original(row)

    def _edit_typed(self, row: int, col: int, text: str) -> None:
        old = self.model.value(row, col)
        self.set_cell(row, col, typed_input(text, old, self.model.decls[col]))

    def set_cell(self, row: int, col: int, value) -> None:
        """Store *value* in a cell (through the pending transaction)."""
        self.set_cells(row, {col: value})

    def _place(self) -> tuple:
        """Which rows the grid shows: the table (by name) of this window's
        session - a row's key means nothing in another table, nor after the
        file was opened anew (review 9, N1)."""
        info = self.info
        generation = getattr(self.host, "session_generation", 0)
        return (info.name if info is not None else None,
                getattr(info, "rootpage", 0) if info is not None else 0,
                # its CREATE and the schema it was read in too: a page handed out again
                # names another table (N-L7)
                hash(getattr(info, "sql", "")) if info is not None else 0,
                getattr(info, "schema_version", -1) if info is not None else -1, self.sql,
                generation if isinstance(generation, int) else 0)

    def _mark(self) -> tuple:
        """Where each row is now: the place, and the read and layout of the rows."""
        return (self._place(), self._generation, self.model.layout)

    def anchor(self, row: int) -> tuple:
        """What addresses the row *row* now - its key and what was read of it,
        the table and session it is of - for a change made later (the cell
        window, a menu): a row number points at another row once the grid was
        read again (review 7, H1), a key at another table's row once another
        table is shown (review 9, N1)."""
        return (self.model.keys[row], self._shown_row(row),
                (self._generation, self.model.layout), self._place())

    def find_anchor(self, anchor: tuple, hint: int) -> int | None:
        """The row the *anchor* names now; None when it is no longer shown."""
        key, original, layout, place = anchor
        if place != self._place():
            return None
        rows = self.model.rows
        count = len(rows)
        if layout == (self._generation, self.model.layout) and 0 <= hint < count and (
                self.model.keys[hint] == key if key is not None
                else self._shown_row(hint) == original):
            return hint
        if key is not None:
            return self._row_of(key, hint)
        return self._find_view_rows([(original, hint)])[0]

    def _view_index(self) -> dict:
        """The shown rows by their first cells (VIEW_KEY_CELLS of them), kept
        while the rows stay where they are."""
        rows = self.model.rows
        mark = (self._generation, self.model.layout, len(rows))
        cached = getattr(self, "_view_rows", None)
        if cached is None or cached[0] != mark:
            width = len(rows[0]) if rows else 0
            picks = _key_cells(width)
            index: dict = {}
            for at, row in enumerate(rows):
                index.setdefault(_cells_key([row[c] for c in picks]), []).append(at)
            cached = self._view_rows = (mark, index, picks)
        return cached[1]

    def _find_view_rows(self, wanted: list[tuple]) -> list[int | None]:
        """Rows of a view by what they hold: ``(original, hint)`` each. The
        candidates come from one index of the rows' first cells; each is
        compared as shown (a list compare, in C), then whole; a row with an
        edit on its way is compared with that value (only then is the whole
        row built for rows near the hint). A search per target over every
        row took 1.5 s for 200 targets (review 9, N5; 1.7 s for one at 1,000
        columns before - review 8, U6)."""
        rows = self.model.rows
        if not rows:
            return [None] * len(wanted)
        width = len(self.model.columns)
        kind = type(rows[0])
        index = self._view_index()
        found: list[int | None] = []
        taken: set[int] = set()
        for original, hint in wanted:
            at_found = None
            if original:
                shown = kind(original[1][:width])
                picks = self._view_rows[2]
                bucket = index.get(_cells_key([shown[c] for c in picks if c < len(shown)]), ())
                for at in _nearest(bucket, hint, VIEW_CANDIDATES):
                    if at not in taken and rows[at] == shown \
                            and self._shown_row(at) == original:
                        at_found = at
                        break
                if at_found is None and self.model.on_the_way:
                    lo, hi = max(0, hint - 200), min(len(rows), hint + 200)
                    for at in range(lo, hi):
                        if at not in taken and self._shown_row(at) == original:
                            at_found = at
                            break
            if at_found is not None:
                taken.add(at_found)
            found.append(at_found)
        return found

    def set_cells(self, row: int, values: dict, *, anchor: tuple | None = None,
                  refused=None) -> None:
        """Store several cells of one row in ONE compare-and-set (Set NULL
        on a selection - N7). With *anchor* (:meth:`anchor`), the row is the
        one it names - found again by its key - and the values compared are
        what was read when the anchor was taken; *values* may be keyed by
        column name. *refused(exc)*, when given, is told instead of a box
        when the change is not made - once the rows were read again after a
        RowChanged (the cell window offers what was typed again: review 8, U2)."""
        info = self.info
        if info is None or not values:
            return
        if anchor is not None:
            at = self.find_anchor(anchor, row)
            if at is None:
                gone = SB.BrowserError(tr(
                    "That row is no longer shown here – deleted, or the rows were read "
                    "again. Nothing was changed."))
                if refused is not None:
                    refused(gone)
                else:
                    self.host.fail(gone)
                return
            row = at
        if not 0 <= row < len(self.model.rows):
            return
        key = self.model.keys[row] if anchor is None else anchor[0]
        named = {(self.model.columns[col] if isinstance(col, int) else col): value
                 for col, value in values.items()}
        original = self._shown_row(row) if anchor is None else anchor[1]
        values = {self.model.columns.index(name): value for name, value in named.items()
                  if name in self.model.columns}
        columns = list(self.model.columns)
        extra = list(self.model.extra_columns)
        generation = self._generation
        mark = self.model.row_mark(row)
        for name, value in named.items():
            self.model.on_the_way[(mark, name)] = value

        def forget() -> None:
            for name, value in named.items():
                if self.model.on_the_way.get((mark, name), object()) is value:
                    del self.model.on_the_way[(mark, name)]

        def work(session: SB.Session, _request):
            session.update_cells(info, key, named, original=original)
            if info.kind == "view":
                return None
            return session.read_row(info, key, columns, extra)

        def done(read) -> None:
            forget()
            if generation != self._generation:
                return
            if read is None:
                self.reload()   # a view's row is found again by reading
            else:
                at = self._row_of(key, row)
                if at is not None:
                    self.model.replace_row(at, read[0], list(values), read[1])
            self.changed.emit()
            self._say()

        def failed(exc: BaseException) -> None:
            forget()
            if refused is None:
                self._edit_failed(exc)
            elif isinstance(exc, SB.TableChanged) and callable(
                    getattr(self.host, "load_schema", None)):
                # the table described anew first: the cell window offered the text again
                # on the old description, and each Apply was refused again (review 12,
                # N12-L4). It is told once the new description's rows are read (or the
                # grid is cleared: the table is gone)
                self.when_read(lambda: refused(exc))
                self.host.load_schema()
            elif isinstance(exc, SB.RowChanged):
                self.when_read(lambda: refused(exc))
                self.reload()
                if self._fetch is None:      # nothing is read (a broken table): at once
                    self._run_after_read()
            else:
                refused(exc)

        if self.host.write(work, done, label=tr("Changing a cell…"), failed=failed) is None:
            forget()
            if refused is not None:
                refused(SB.Cancelled(tr("Nothing was changed.")))

    def _edit_failed(self, exc: BaseException, text: str | None = None) -> None:
        """An edit was refused: said (as *text*, when given) - and, when the
        row is no longer what was read, the rows are read again (they show
        what is there now)."""
        self.host.fail(SB.BrowserError(text) if text else exc)
        if isinstance(exc, SB.TableChanged) and callable(getattr(self.host, "load_schema",
                                                                 None)):
            self.host.load_schema()        # the table described anew, then read
        elif isinstance(exc, SB.RowChanged):
            self.reload()

    def _row_of(self, key, hint: int) -> int | None:
        if 0 <= hint < len(self.model.keys) and self.model.keys[hint] == key:
            return hint
        try:
            return self.model.keys.index(key)
        except ValueError:
            return None

    def set_null(self) -> None:
        """Set the selected cells to NULL - all rows as one change, each row's
        selected cells in one statement (N7; review 12, N12-M1)."""
        self._set_null_in(self._ranges(), self._mark())

    def _never_null(self) -> set[int]:
        """The shown columns that cannot be NULL: the INTEGER PRIMARY KEY (the
        rowid), a WITHOUT ROWID table's key, a NOT NULL column."""
        info = self.info
        if info is None:
            return set()
        rowid = info.integer_primary_key
        out = set()
        for index, name in enumerate(self.model.columns):
            col = info.column(name)
            if col is not None and (name == rowid or col.notnull
                                    or (info.without_rowid and col.pk)):
                out.add(index)
        return out

    def _set_null_in(self, ranges, mark: tuple) -> None:
        """Set to NULL the cells of *ranges* that are not NULL - refused when
        the rows moved since *mark* (the menu was open meanwhile); at most
        NULL_ROWS rows, ACTION_ROWS cells (review 9, N3). Columns that cannot
        be NULL are left out, said in one line; the rows go as ONE change,
        and a row that fails takes it back and is said once - each row failed
        on its own before, a box each, nested up to 99 deep (N12-M1)."""
        if not self.editable:
            return
        if mark != self._mark():
            self._moved()
            return
        never = self._never_null()
        left_out: set[int] = set()
        rows: dict[int, dict[str, None]] = {}
        cells = looked = 0
        capped = False
        last = len(self.model.rows) - 1
        for number, (top, bottom, left, right) in enumerate(ranges):
            end = min(bottom, last)
            for row in range(top, end + 1):
                for col in range(left, min(right, len(self.model.columns) - 1) + 1):
                    looked += 1
                    if col in self.model.locked or self.model.value(row, col) is None:
                        continue
                    if col in never:
                        left_out.add(col)
                        continue
                    rows.setdefault(row, {})[self.model.columns[col]] = None
                    cells += 1
                # (bounded by the cells looked at too: a selection of NULLs is no walk
                # over every cell of the grid)
                if len(rows) >= NULL_ROWS or cells >= ACTION_ROWS \
                        or looked >= 20 * ACTION_ROWS:
                    capped = row < end or any(t <= last for t, *_r in ranges[number + 1:])
                    break
            if capped:
                break
        if left_out:
            self._note(tr("Set to NULL left out {columns}: they cannot be NULL (the row's key, "
                          "or NOT NULL).").format(columns=", ".join(
                              SB.shown(self.model.columns[c]) for c in sorted(left_out))))
        if not rows:
            return
        cap = SB.BrowserError(tr(
            "Set to NULL took the first {n} rows of the selection: it sets at most {rows} "
            "rows ({cells} cells) at once. Narrow the selection, or use an UPDATE in the "
            "SQL editor.").format(n=format_count(len(rows)), rows=format_count(NULL_ROWS),
                                  cells=format_count(ACTION_ROWS))) if capped else None
        self._set_rows(rows, cap)

    def _set_rows(self, rows: dict[int, dict], cap: BaseException | None = None) -> None:
        """Store *rows* (row -> column name -> value) as one change; *cap* is
        said once it went in (never a second box beside a failure's)."""
        info = self.info
        if info is None:
            return
        order = sorted(rows)
        batch = [(self.model.keys[row], rows[row], self._shown_row(row)) for row in order]
        keys = [key for key, _values, _original in batch]
        columns = list(self.model.columns)
        extra = list(self.model.extra_columns)
        generation = self._generation
        marks = [(self.model.row_mark(row), rows[row]) for row in order]
        for mark, values in marks:
            for name, value in values.items():
                self.model.on_the_way[(mark, name)] = value

        def forget() -> None:
            for mark, values in marks:
                for name, value in values.items():
                    if self.model.on_the_way.get((mark, name), object()) is value:
                        del self.model.on_the_way[(mark, name)]

        def work(session: SB.Session, _request):
            session.update_rows(info, batch)
            if info.kind == "view":
                return None
            return [session.read_row(info, key, columns, extra) for key in keys]

        def done(read) -> None:
            forget()
            if generation == self._generation:
                if read is None:
                    self.reload()   # a view's rows are found again by reading
                else:
                    for hint, key, got in zip(order, keys, read):
                        at = self._row_of(key, hint)
                        if at is not None and got is not None:
                            self.model.replace_row(at, got[0], [
                                columns.index(n) for n in rows[hint] if n in columns], got[1])
                self._say()
            self.changed.emit()
            if cap is not None:
                self.host.fail(cap)

        def failed(exc: BaseException) -> None:
            forget()
            text = None
            if len(batch) > 1 and getattr(exc, "rows_at", None) is not None \
                    and not isinstance(exc, SB.Cancelled):
                text = tr("Set to NULL was refused for one of the {total} rows: {error}\n\n"
                          "None of the rows was changed.").format(
                              total=format_count(len(batch)), error=str(exc))
            self._edit_failed(exc, text)

        if self.host.write(work, done, label=tr("Changing a cell…"), failed=failed) is None:
            forget()

    def duplicate_row(self, target: tuple | None = None) -> None:
        """Duplicate the selected rows (Duplicate, Ctrl+D) - the current row
        when none is selected - as one change; or *target* (``(anchor,
        row)``, taken when the menu opened: the row pointed at). It took the
        current row even when a Ctrl+click had just taken that row out of
        the selection (review 12, note 1)."""
        info = self.info
        if info is None:
            return
        if target is None:
            rows = [r for r in self.selected_rows(NULL_ROWS) if r < len(self.model.rows)]
            if len(rows) > NULL_ROWS:
                self.host.fail(SB.BrowserError(tr(
                    "Duplicate copies at most {n} rows at once. Select fewer rows, or use an "
                    "INSERT … SELECT in the SQL editor. Nothing was copied.").format(
                        n=format_count(NULL_ROWS))))
                return
            if not rows:
                index = self.view.currentIndex()
                if not index.isValid():
                    return
                rows = [index.row()]
            keys = [self.model.keys[r] for r in rows]
        else:
            if self.find_anchor(*target) is None:
                self._gone()          # (also when another table is shown now: review 9, N1)
                return
            keys = [target[0][0]]

        def done(_result) -> None:
            self.changed.emit()
            self.reload()     # the rows in view stay where they are; the copy is at its place

        self.host.write(lambda session, _r: session.duplicate_rows(info, keys), done,
                        label=tr("Duplicating a row…"), failed=self._edit_failed)

    def insert_row(self, values: dict, failed=None, info: SB.TableInfo | None = None) -> None:
        """Add a row - to *info*, the table the values were typed for (taken
        before the dialog), else the one shown; *failed(exc)* is called when
        it is refused (the window offers the typed values again - review 7,
        L10)."""
        info = info or self.info
        if info is None:
            return

        def done(result) -> None:
            _change, new_key = result
            self.changed.emit()
            if self.info is not None and self.info.name == info.name:
                # (another table shown meanwhile is not moved to this one's key: review 9, N6)
                self._after_insert(new_key)

        self.host.write(lambda session, _r: session.insert_row(info, values), done,
                        label=tr("Adding a row…"), failed=failed)

    def _after_insert(self, new_key) -> None:
        """Show the new row: the window starts at it where the table's own
        order lets it be found by its key."""
        info = self.info
        if (new_key is not None and info is not None and len(info.key) == 1
                and not self.order and not self.active_filters()):
            self.start_key, self.start_after, self.base_offset = tuple(new_key), False, 0
            self._restart()
        else:
            self.reload()

    def delete_rows(self, targets: list[tuple] | None = None, *, ranges=None,
                    mark: tuple | None = None) -> None:
        """Delete the selected rows - or those of *ranges*, chosen when the
        menu opened at *mark* - after a question. The rows are taken before
        the question, by key and what was read (its event loop let a reload
        put another row at a selected number: review 8, U1), with the table
        they are of (review 9, N1); refused when they moved while the menu
        was open. Each is deleted only while it holds what was read."""
        info = self.info
        if info is None or not info.can_delete or self.host.read_only:
            return
        if targets is None:
            if mark is not None and mark != self._mark():
                self._moved()
                return
            rows = self._rows_in(ranges, ACTION_ROWS) if ranges is not None \
                else self.selected_rows(ACTION_ROWS)
            rows = [r for r in rows if r < len(self.model.rows)]
            if len(rows) > ACTION_ROWS:
                self.host.fail(SB.BrowserError(tr(
                    "At most {n} rows are deleted at once here. Narrow the rows with a "
                    "filter, or use a DELETE in the SQL editor.").format(
                        n=format_count(ACTION_ROWS))))
                return
            targets = self.targets(rows)
        if not targets:
            return
        place = self._place()
        if not self.host.confirm(
                tr("Delete Rows"),
                tr_n(len(targets), "Delete {n} row from {table}?",
                     "Delete {n} rows from {table}?", table=SB.shown(info.name))
                + "\n\n" + tr("The rows go when you commit; Revert brings them back.")):
            return
        if self._place() != place or any(anchor[3] != place for anchor, _h in targets):
            self._gone()
            return
        keys = [anchor[0] for anchor, _hint in targets]
        originals = [anchor[1] for anchor, _hint in targets]

        def done(_change) -> None:
            if self._place() != place:
                self.changed.emit()
                return
            here = (self._generation, self.model.layout)
            if all(anchor[2] == here for anchor, _h in targets):
                shown = [hint for _a, hint in targets]       # nothing moved: where they were
            elif len(targets) > FIND_ROWS:
                # the rows moved meanwhile and there are many: read again rather than
                # searched for on the GUI thread (4.4 s for 2,000 view rows - review 10, M4)
                self.reload()
                self.changed.emit()
                return
            else:
                shown = self.find_targets(targets)
                if any(at is None for at in shown):
                    # not found near its place (a view row moved far in a bucket of equal
                    # cells): read again rather than leave a deleted row shown (N-L6)
                    self.reload()
                    self.changed.emit()
                    return
            self.model.remove_rows(sorted({at for at in shown if at is not None}))
            if self.total is not None:
                self.total = max(0, self.total - len(targets))
            self.changed.emit()
            self._say()

        self.host.write(lambda session, _r: session.delete_rows(info, keys,
                                                                originals=originals),
                        done, label=tr("Deleting rows…"), failed=self._edit_failed)


__all__ = ["ButtonBar", "CELL_CHARS", "DataGrid", "ElidedLabel", "DbLink", "FilterRow", "GridModel", "MAX_PAGES",
           "cell_note", "cell_text", "typed_input"]
