"""The SQLite browser: a database file's tables, rows and schema in a window
of its own - read and written.

Opened by a double-click or Enter on a SQLite file (told by its first 16
bytes, core.sqlite_browser.is_sqlite_header) and by Open With > Open as
SQLite Database for any file (ui.file_pane). One window per file.

* **Left:** the schema - tables, views, indexes, triggers - filtered by
  name (in SQL), with row counts that are read in the background, one at a
  time, and give way to whatever the user asks for.
* **Data:** the rows of the chosen table or view, page by page
  (ui.sqlite_grid), with a filter cell per column, sorting by a click on a
  header, Go to rowid, and the edits: a cell in place or in its own window,
  Add Row, Duplicate, Delete, Set NULL.
* **Schema:** columns, keys, indexes, triggers and the CREATE statement;
  Create / Rename / Drop Table, Add / Rename / Drop Column, Create / Drop
  Index.
* **SQL:** the editor (ui.sqlite_sql).
* **Changes:** the pending transaction, change by change, with Undo Last.
* **Database:** page size, encoding, journal mode, the write-ahead log, the
  protections in force, and Integrity Check / Foreign Key Check.

**Threads.** The database is opened, read and written by one worker thread
that owns its connection (core.sqlite_worker); the window queues requests
and is called back. Downloads and uploads of a remote file run on a thread
of their own (ui.scan_job). The GUI thread never touches the file.

**Local and remote.** A local file is opened in place. A file on any other
backend is fetched into a private working copy (core.sqlite_remote) and the
window says so; Commit then also writes it back - after comparing the
server's file with what was fetched and asking when it changed.

**Read-only** is how a database opens when it cannot be written, when its
profile is flagged production, when the setting says so, or when the caller
asks; the badge shows it and the switch beside it changes it (a production
profile first passes ui.production_gate, as every other change to it).

**Nothing is committed until Commit.** Every edit - also what the SQL
editor changes - joins one pending transaction; the bar shows how many
changes wait, Commit writes them, Revert drops them. Before the first one
the window says when the database has triggers (they run on writes), and a
local file gets a backup copy beside it (a setting, on by default).

Names from the database are data: every label that shows one is plain
text, every message box escapes it (ui.plain_text).
"""

from __future__ import annotations

import logging
import os
import threading
import time
import weakref

from PyQt6 import sip
from PyQt6.QtCore import (QAbstractItemModel, QAbstractTableModel, QEvent, QModelIndex, QSize,
                          Qt, QTimer)
from PyQt6.QtGui import QFontMetrics, QKeySequence, QShortcut, QTextLayout, QTextOption
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QTableView,
    QTabWidget,
    QToolButton,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from core import sqlite_browser as SB
from core import sqlite_remote as SR
from core import sqlite_settings as SS
from core import sqlite_transfer as ST
from core.i18n import format_count, format_decimal, tr, tr_n
from ui import viewer_window as VW
from ui.close_corner import add_close_corner
from ui.column_fit import ColumnFitter
from ui.format_utils import backend_label, human_bytes
from ui.icon_provider import set_window_icon
from ui.plain_text import as_written, one_line, plain_tooltip, set_plain, shown_length
from ui.scan_job import ScanJob
from ui.sqlite_grid import (ButtonBar, DataGrid, DbLink, ElidedLabel, MenuReason,
                            _menu_button_style, menu_index)
from ui.sqlite_sql import History, SqlTab

log = logging.getLogger(__name__)

STATE_NAME = "sqlite"
VW.DEFAULT_SIZES.setdefault(STATE_NAME, (1100, 720))

#: Tables whose rows are counted for the tree without being asked.
AUTO_COUNTS = 40
#: Below this width the schema list folds away by itself (R12).
FOLD_TREE_BELOW = 640
#: The narrowest the schema tree gets (it holds names).
TREE_MIN_WIDTH = 200
#: The least width of the window (its height is free: ui.close_corner).
MIN_WIDTH = 480
#: Seconds the schema may take to be read (SQLite reads all of it first).
SCHEMA_SECONDS = 120.0
#: Seconds one of those counts may take.
TREE_COUNT_SECONDS = 5.0
#: Milliseconds after the last key in the tree's filter before it applies.
TREE_FILTER_MS = 350
#: Seconds a request runs before the busy line shows it.
BUSY_AFTER = 0.25
#: Characters of a CREATE statement shown.
#: Rows of the schema tree its column fit measures besides the visible ones.
TREE_FIT_ROWS = 60
SQL_SHOWN = 200_000

GROUPS = (("table", "Tables"), ("view", "Views"), ("index", "Indexes"), ("trigger", "Triggers"))

#: One window per file: (id of the backend, path) -> window.
_WINDOWS: "weakref.WeakValueDictionary[tuple, SqliteBrowserWindow]" = weakref.WeakValueDictionary()


#: Folders whose files are only read, whatever window opens them (an archive's
#: extract): folder -> why (R14).
_LOCKED_FOLDERS: dict[str, str] = {}


def locked_for(path: str) -> str:
    """Why the local file *path* is only read here ("" when it is not)."""
    folder = os.path.dirname(os.path.abspath(path))
    while True:
        if folder in _LOCKED_FOLDERS:
            return _LOCKED_FOLDERS[folder]
        parent = os.path.dirname(folder)
        if parent == folder:
            return ""
        folder = parent


def writable_window(backend, path: str, but=None) -> "SqliteBrowserWindow | None":
    """The open window that writes *path* (of *backend*, or of any local
    backend for a local file), other than *but*; None when there is none."""
    local = SR.is_local(backend)
    for window in list(_WINDOWS.values()):
        if window is None or window is but or sip.isdeleted(window) or window.read_only \
                or window._closing or window.remote_path != path:
            continue
        if window.backend is backend or (local and window.local):
            return window
    return None


def open_sqlite_browser(backend, path: str, parent: QWidget | None = None, *,
                        source_pane=None, read_only: bool | None = None,
                        locked_reason: str = "") -> "SqliteBrowserWindow":
    """The browser window of the file *path* on *backend*, made or raised.
    Returns at once; the file is opened (a remote one fetched) in the
    background. Asked read-only (F3) while a read-write window of the file
    is open, a read-only window of its own opens (N18) - the writable one is
    not handed out for a look."""
    if locked_reason:
        # the lock belongs to the file (its extract folder), not to one window (R14)
        _LOCKED_FOLDERS[os.path.dirname(os.path.abspath(path))] = locked_reason
    else:
        locked_reason = locked_for(path)
    key = (id(backend), path, "ro" if read_only else "")
    window = _WINDOWS.get(key)
    found = None
    if not read_only and (window is None or sip.isdeleted(window)):
        # one window writes a file: a second open finds it (F3 made writable since: two
        # writable windows of one file - review 4, L10)
        window = found = writable_window(backend, path)
    if read_only and window is not None and not sip.isdeleted(window) and not window.read_only:
        window = None       # made writable since: a look gets a read-only window (R14)
    if read_only and window is None:
        other = _WINDOWS.get((id(backend), path, ""))
        if other is not None and not sip.isdeleted(other) and other.read_only \
                and other.backend is backend:
            window = other          # an open read-only window serves a look as well
    if window is None or sip.isdeleted(window) or (window.backend is not backend
                                                   and window is not found):
        window = SqliteBrowserWindow(backend, path, VW.owner_window(parent) if parent else None,
                                     read_only=read_only, source_pane=source_pane,
                                     locked_reason=locked_reason)
        _WINDOWS[key] = window
        VW.show_independent(window)
        window.start()
    else:
        window.show()
        window.raise_()
        window.activateWindow()
    return window


# ---------------------------------------------------------------------------
# Small models
# ---------------------------------------------------------------------------


#: A ring around the widget that has the keyboard's focus (this window's own sheet:
#: only the focus, the theme does the rest).
FOCUS_RING = (
    "QPushButton:focus, QToolButton:focus { outline: none; border: 2px solid palette(highlight); "
    "border-radius: 3px; } "
    "QAbstractItemView:focus, QPlainTextEdit:focus, QScrollArea:focus "
    "{ border: 1px solid palette(highlight); }")

#: Characters of a value from the database kept for a list (the Schema, Changes and
#: Database tabs); the rest is said, not laid out.
LIST_VALUE = 600
#: Characters of one line of a CREATE statement shown, and lines shown.
SQL_LINE = 5_000
SQL_LINES = 5_000


def cut_value(value):
    """*value* for a list: a long text cut to LIST_VALUE characters first."""
    if isinstance(value, str) and len(value) > LIST_VALUE:
        return value[:LIST_VALUE] + "…"
    return value


class RowsModel(QAbstractTableModel):
    """A few columns of plain text rows (the Schema, Changes and Database tabs)."""

    def __init__(self, headers: list[str], parent=None) -> None:
        super().__init__(parent)
        self.headers = list(headers)
        self.rows: list[list] = []

    def set_rows(self, rows: list[list]) -> None:
        # every value cut before anything looks at it: a 25 MB DEFAULT or trigger body
        # was cleaned up whole at every paint and size hint - 2.7 s a turn (review 6, H1)
        self.beginResetModel()
        self.rows = [[cut_value(v) for v in r] for r in rows]
        self.endResetModel()

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802 - Qt
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802 - Qt
        return 0 if parent.isValid() else len(self.headers)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            value = self.rows[index.row()][index.column()]
            text = one_line("" if value is None else str(value))
            return text if len(text) <= 300 else text[:299] + "…"
        if role == Qt.ItemDataRole.ToolTipRole:
            value = self.rows[index.row()][index.column()]
            text = "" if value is None else str(value)
            return plain_tooltip(text[:2000]) if len(text) > 60 else None
        return None

    def headerData(self, section: int, orientation: Qt.Orientation,  # noqa: N802 - Qt
                   role: int = Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal \
                and 0 <= section < len(self.headers):
            return self.headers[section]
        return None


class SchemaTreeModel(QAbstractItemModel):
    """The four groups of the schema and their objects, with a row count
    beside each table and view once it is known."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.groups: list[list[tuple[str, str]]] = [[] for _ in GROUPS]   # (name, table)
        self.totals: dict[str, int] = {}
        self.counts: dict[str, str] = {}    # table or view -> the count as text
        self.truncated = False

    def set_objects(self, objects: list[tuple], totals: dict, truncated: bool) -> None:
        self.beginResetModel()
        kinds = [g[0] for g in GROUPS]
        self.groups = [[] for _ in GROUPS]
        for kind, name, table in objects:
            if kind in kinds:
                self.groups[kinds.index(kind)].append((name, table))
        self.totals, self.truncated = dict(totals), bool(truncated)
        self.endResetModel()

    def set_count(self, name: str, text: str) -> None:
        self.counts[name] = text
        for group in (0, 1):
            for row, (other, _table) in enumerate(self.groups[group]):
                if other == name:
                    index = self.index(row, 1, self.index(group, 0))
                    self.dataChanged.emit(index, index)
                    return

    def object_at(self, index: QModelIndex) -> tuple[str, str, str] | None:
        """``(kind, name, table)`` of an object's row; None for a group."""
        if not index.isValid() or not index.internalId():
            return None
        group = index.internalId() - 1
        name, table = self.groups[group][index.row()]
        return GROUPS[group][0], name, table

    def find(self, kind: str, name: str) -> QModelIndex:
        kinds = [g[0] for g in GROUPS]
        if kind in kinds:
            group = kinds.index(kind)
            for row, (other, _table) in enumerate(self.groups[group]):
                if other == name:
                    return self.index(row, 0, self.index(group, 0))
        return QModelIndex()

    def index(self, row: int, column: int, parent: QModelIndex = QModelIndex()) -> QModelIndex:
        if not parent.isValid():
            return self.createIndex(row, column, 0) if 0 <= row < len(GROUPS) else QModelIndex()
        if parent.internalId():
            return QModelIndex()
        if 0 <= row < len(self.groups[parent.row()]):
            return self.createIndex(row, column, parent.row() + 1)
        return QModelIndex()

    def parent(self, index: QModelIndex = QModelIndex()) -> QModelIndex:  # type: ignore[override]
        if not index.isValid() or not index.internalId():
            return QModelIndex()
        return self.createIndex(index.internalId() - 1, 0, 0)

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802 - Qt
        if not parent.isValid():
            return len(GROUPS)
        if parent.internalId() or parent.column():
            return 0
        return len(self.groups[parent.row()])

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802 - Qt
        return 2

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        if not index.internalId():
            if role != Qt.ItemDataRole.DisplayRole:
                return None
            kind, label = GROUPS[index.row()]
            if index.column() == 0:
                return tr(label)
            total = self.totals.get(kind, 0)
            listed = len(self.groups[index.row()])
            return format_count(total) if listed >= total else tr("{listed} of {total}").format(
                listed=format_count(listed), total=format_count(total))
        name, table = self.groups[index.internalId() - 1][index.row()]
        if role == Qt.ItemDataRole.DisplayRole:
            if index.column() == 0:
                return SB.shown(name)
            if index.internalId() - 1 < 2:
                return self.counts.get(name, "")
            return SB.shown(table)
        if role == Qt.ItemDataRole.ToolTipRole and index.column() == 0:
            return plain_tooltip(name[:2000])
        if role == Qt.ItemDataRole.TextAlignmentRole and index.column() == 1 \
                and index.internalId() - 1 < 2:
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return None

    def headerData(self, section: int, orientation: Qt.Orientation,  # noqa: N802 - Qt
                   role: int = Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return tr("Name") if section == 0 else tr("Rows")
        if role == Qt.ItemDataRole.ToolTipRole and orientation == Qt.Orientation.Horizontal \
                and section == 1:
            return tr("The rows of a table or view; the table of an index or trigger")
        return None


class _LabelFitter(ColumnFitter):
    """The schema's tables: fitted as everywhere, but every column at least
    as wide as its header label and a short value (up to 160 px) - the view
    scrolls sideways before either is cut (German at 760 px read "y|",
    "ırschl": N10)."""

    def fit(self) -> None:
        super().fit()
        header = self._view.horizontalHeader()
        self._fitting = True
        try:
            for col in range(header.count()):
                if header.isSectionHidden(col) or col in self.user_sized:
                    continue
                # its label, and its content up to a short type name or number
                floor = max(header.sectionSizeHint(col),
                            min(self._view.sizeHintForColumn(col), 160))
                if header.sectionSize(col) < floor:
                    header.resizeSection(col, floor)
        finally:
            self._fitting = False


class _PageScroll(QScrollArea):
    """A tab page's scroll area: the page as large as the view, but never
    lower than its least height - it scrolls then. (Qt's own resizable area
    sizes a page with a wrapped label by its preferred height: the SQL tab
    scrolled at 760 × 560.)"""

    def setWidget(self, page: QWidget) -> None:  # noqa: N802 - Qt
        super().setWidget(page)
        page.installEventFilter(self)
        self.viewport().installEventFilter(self)

    def eventFilter(self, watched, event) -> bool:  # noqa: N802 - Qt
        if event.type() in (QEvent.Type.Resize, QEvent.Type.LayoutRequest):
            QTimer.singleShot(0, self._fit) if event.type() == QEvent.Type.LayoutRequest \
                else self._fit()
        return super().eventFilter(watched, event)

    def _fit(self) -> None:
        page = self.widget()
        if page is None or sip.isdeleted(page):
            return
        view = self.viewport().size()
        least = max(page.minimumSizeHint().height(), page.minimumHeight())
        size = QSize(view.width(), max(view.height(), least))
        if page.size() != size:
            page.resize(size)


class _PageTabs(QTabWidget):
    """Tabs whose pages scroll when the window is too low for them (their
    parts were drawn over each other at 480 × 360: review 4, M8). Each page
    sits in a scroll area of its own; the page objects stand for their tabs
    (setCurrentWidget, currentWidget, indexOf)."""

    def addTab(self, page: QWidget, title: str) -> int:  # noqa: N802 - Qt
        scroll = _PageScroll(self)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        scroll.setWidget(page)
        page._tab_scroll = scroll
        return super().addTab(scroll, title)

    @staticmethod
    def _page(widget):
        inner = widget.widget() if isinstance(widget, QScrollArea) else None
        return inner if inner is not None and getattr(inner, "_tab_scroll", None) is widget \
            else widget

    def setCurrentWidget(self, page: QWidget) -> None:  # noqa: N802 - Qt
        super().setCurrentWidget(getattr(page, "_tab_scroll", page))

    def currentWidget(self):  # noqa: N802 - Qt
        return self._page(super().currentWidget())

    def widget(self, index: int):
        return self._page(super().widget(index))

    def indexOf(self, page: QWidget) -> int:  # noqa: N802 - Qt
        return super().indexOf(getattr(page, "_tab_scroll", page))


def _empty(path: str) -> bool:
    try:
        return os.path.getsize(path) == 0
    except OSError:
        return False


def qt_words_in_language() -> None:
    """Qt's own words (a file dialog's) in the interface language, where Qt's
    translation files are there - once (review 6, N6: they stayed English)."""
    app = QApplication.instance()
    if app is None or getattr(app, "_ax_qt_own", None) is not None:
        return
    from PyQt6.QtCore import QLibraryInfo, QTranslator

    from core import i18n

    app._ax_qt_own = []  # noqa: SLF001 - kept with the application
    language = i18n.active().language
    if language == i18n.DEFAULT_LANGUAGE:
        return
    folder = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
    for name in ("qtbase", "qt"):
        own = QTranslator(app)
        if own.load(f"{name}_{language}", folder):
            app.installTranslator(own)
            app._ax_qt_own.append(own)  # noqa: SLF001
            catalogue = getattr(app, "_ax_qt_translator", None)
            if catalogue is not None:        # axross's own words stay first
                app.removeTranslator(catalogue)
                app.installTranslator(catalogue)
            return


def two_lines(text: str, font, width: int) -> tuple[str, bool]:
    """*text* as at most two lines of *width* pixels, the second shortened
    with "…"; whether anything was left out."""
    marked = text.replace("\n", "\u2028")
    layout = QTextLayout(marked, font)
    option = QTextOption()
    option.setWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
    layout.setTextOption(option)
    spans = []
    layout.beginLayout()
    while len(spans) < 3:
        line = layout.createLine()
        if not line.isValid():
            break
        line.setLineWidth(max(40, width))
        spans.append((line.textStart(), line.textLength()))
    layout.endLayout()
    if len(spans) <= 2:
        # the lines as laid out, each its own: the label does not wrap, and a text of
        # exactly two lines was drawn as one and cut without "…" (review 5, M8)
        return "\n".join(marked[a:a + n].replace("\u2028", "").rstrip()
                         for a, n in spans), False
    first = marked[spans[0][0]:spans[0][0] + spans[0][1]].replace("\u2028", "").rstrip()
    rest = marked[spans[1][0]:].replace("\u2028", " ")
    second = QFontMetrics(font).elidedText(rest, Qt.TextElideMode.ElideRight, max(40, width))
    return first + "\n" + second, True


class StateStrip(QWidget):
    """The state strip under the bar: at most two lines, the second
    shortened with "…" - the whole text in its tooltip and behind Details…
    (it took 146 px at 480 × 360 and was cut at the top: review 4, M9)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(4)
        self.label = QLabel("", self)
        self.label.setTextFormat(Qt.TextFormat.PlainText)
        self.label.setObjectName("axSqliteState")
        self.label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.label.setAccessibleName(tr("State of the database"))
        row.addWidget(self.label, 1)
        self.details = QToolButton(self)
        self.details.setText(tr("Details…"))
        self.details.setAccessibleName(tr("Details of the state"))
        self.details.clicked.connect(self._show_details)
        self.details.hide()
        row.addWidget(self.details, 0, Qt.AlignmentFlag.AlignTop)
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        self._full = ""
        self.hide()

    def setText(self, text: str) -> None:  # noqa: N802 - as QLabel's
        self._full = text
        self.label.setToolTip(plain_tooltip(text) if text else "")
        self.setVisible(bool(text))
        self._fit()

    def text(self) -> str:
        return self._full

    def setStyleSheet(self, sheet: str) -> None:  # noqa: N802 - as QLabel's
        self.label.setStyleSheet(sheet)
        self._fit()

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt
        super().resizeEvent(event)
        self._fit()

    def _fit(self) -> None:
        width = self.width() - (self.details.sizeHint().width() + 4) - 20
        shown, cut = two_lines(self._full, self.label.font(), width)
        if cut:
            shown, cut = two_lines(self._full, self.label.font(), width)
        self.details.setVisible(cut)
        if self.label.text() != shown:
            self.label.setText(shown)
            self.updateGeometry()

    def _show_details(self) -> None:
        box = QMessageBox(QMessageBox.Icon.Information, tr("State of the Database"),
                          as_written(self._full), QMessageBox.StandardButton.Close, self)
        box.exec()
        box.deleteLater()


def _table_view(model: RowsModel, parent: QWidget, fill: int) -> QTableView:
    view = QTableView(parent)
    view.setModel(model)
    view.setWordWrap(False)
    view.setAlternatingRowColors(True)
    view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.verticalHeader().hide()
    view.setTabKeyNavigation(False)      # Tab leaves the table (it was a trap: R10)
    view.setMinimumHeight(view.fontMetrics().height() * 3 + 16)   # never 0 px (R12)
    view.verticalHeader().setDefaultSectionSize(view.fontMetrics().height() + 8)
    # the fit measures this many rows, not Qt's 1000: a table of 2000 columns has 2000 here
    view.horizontalHeader().setResizeContentsPrecision(40)
    view._fit = _LabelFitter(view, fill=fill)
    return view


def _button(text: str, slot, parent: QWidget, tip: str = "") -> QPushButton:
    button = QPushButton(text, parent)
    button.setAutoDefault(False)
    if tip:
        button.setToolTip(tip)
    button.clicked.connect(lambda _checked=False: slot())
    return button


# ---------------------------------------------------------------------------
# The window
# ---------------------------------------------------------------------------


class SqliteBrowserWindow(QDialog):
    """One database file; see the module."""

    def __init__(self, backend, path: str, parent: QWidget | None = None, *,
                 read_only: bool | None = None, source_pane=None,
                 locked_reason: str = "") -> None:
        super().__init__(parent)
        set_window_icon(self, "database")
        self.backend = backend
        self.remote_path = path
        self.local = SR.is_local(backend)
        self.production = SR.is_production(backend)
        #: What remote file system a local path lies on ("" for none; looked at on start).
        self.mount_reason = ""
        #: Why the file is only read here whatever is asked (an archive member: its
        #: changes would go into a temporary extract - N17); "" when it is not.
        self.locked_reason = locked_reason or (locked_for(path) if self.local else "")
        if not self.local and not SR.WRITE_BACK_ENABLED and not self.locked_reason:
            # axross 0.15.186: a remote database is only read (its write-back waits
            # for a later release); an MTP phone is said by name (review 3, L9)
            mtp = any(cls.__name__ == "MtpSession" for cls in type(backend).__mro__)
            self.locked_reason = SR.remote_lock_text(tr("An MTP phone") if mtp else "")
        self._source_pane = weakref.ref(source_pane) if source_pane is not None else None
        self.copy: SR.WorkingCopy | None = None
        self.local_path = path if self.local else ""
        self.link: DbLink | None = None
        self.read_only = True
        self.immutable = False
        #: Why the switch to read-write is not offered ("" when it is).
        self.write_refused = ""
        self._wanted_read_only = read_only
        self.pending = 0
        self.not_uploaded = False
        self.has_triggers = False
        self._write_ok = False        # the first-write questions were answered
        self._closing = False
        self._opened = False
        self.info: SB.TableInfo | None = None
        self._selected: tuple | None = None
        self._count_queue: list[str] = []
        self._count_request = None
        self._transfer_text = ""
        #: ``[(done, total)]`` of the running transfer, written by its thread: a plain
        #: list, so that the thread never touches the window (review 12, N12-H1's audit).
        self._progress_box: list[tuple[int, int]] = [(0, 0)]
        self._last_error = ""
        self.page_rows = SS.page_rows()

        sep = backend.separator() if hasattr(backend, "separator") else "/"
        self.file_name = path.rsplit(sep, 1)[-1] or path
        self.setWindowTitle(tr("SQLite: {name} [{backend}]").format(
            name=SB.shown(self.file_name), backend=backend_label(getattr(backend, "name", ""))))
        self._build()
        # where the keyboard is, visible on every button, field and list of the window (the
        # theme drew no focus on them: review 6, N2)
        self.setStyleSheet(FOCUS_RING)
        VW.allow_maximize(self)
        VW.restore_window_state(self, STATE_NAME)
        add_close_corner(self, self.reject)
        VW.install_window_keys(self, fullscreen=False)
        from ui.handbook import install_help_key

        install_help_key(self, "sqlite")   # F1: the browser in the guide (review 5, L4)
        self._set_tab_order()       # the corner buttons last (review 4, M10)
        self._job = ScanJob(self, formatter=lambda _state: self._transfer_text)
        self._job.finished.connect(self._job_finished)
        self._job_then = None
        self._busy_timer = QTimer(self)
        self._busy_timer.setInterval(150)
        self._busy_timer.timeout.connect(self._show_busy)
        self._busy_timer.start()
        self._folded_by_width = False
        self._list_wanted = True
        self._shut = False
        #: Whether read-only or read-write is known yet (a local path is looked at first:
        #: never a READ-WRITE shown for a moment on a slow mount - review 5, M13).
        self._mode_known = not self.local
        self._probed_mode: dict | None = None
        #: The sessions of this window (core.sqlite_browser.open_here).
        self._owner = object()
        self._committing = False
        self._close_when_committed = False
        #: Changes queued or running, not yet answered (review 7, M1).
        self._unsettled = 0
        #: The pending change outgrew the memory kept for it (core: SPILL_BYTES).
        self._spilled = False
        self._show_mode()
        self._keep_alive = QTimer(self)
        self._keep_alive.setInterval(10 * 60 * 1000)
        self._keep_alive.timeout.connect(lambda: self.copy and self.copy.keep_alive())
        self._enable(False)

    # -- building -----------------------------------------------------------

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setSpacing(4)
        top = self.top_bar = ButtonBar(self)
        top.more.setAccessibleName(tr("More commands of the window"))
        self.badge = QLabel("", self)
        self.badge.setTextFormat(Qt.TextFormat.PlainText)
        self.badge.setObjectName("axSqliteBadge")
        self.badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        top.add(self.badge, keep=True)
        self.mode_button = _button("", self.toggle_read_only, self)
        top.add(self.mode_button, priority=1)
        top.add_stretch()
        self.pending_label = ElidedLabel(self)      # shortened with "…", never cut (N23)
        self.pending_label.setSizePolicy(QSizePolicy.Policy.Preferred,
                                         QSizePolicy.Policy.Preferred)
        self.pending_label.setObjectName("axSqlitePending")
        top.add(self.pending_label, keep=True)
        self.commit_button = _button(tr("Commit"), self.commit, self,
                                     tr("Write the pending changes (Ctrl+S)"))
        top.add(self.commit_button, priority=5)
        self.revert_button = _button(tr("Revert"), self.revert, self,
                                     tr("Drop the pending changes"))
        top.add(self.revert_button, priority=4)
        self.upload_button = _button(tr("Upload"), self.upload, self,
                                     tr("Write the committed copy back to where it came from"))
        top.add(self.upload_button, priority=5)
        top.set_wanted(self.upload_button, False)
        self.menu_button = QToolButton(self)
        self.menu_button.setText(tr("Database"))
        _menu_button_style(self.menu_button)
        self.menu_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        menu = QMenu(self.menu_button)
        self.act_create = menu.addAction(tr("Create Table…"), self.create_table)
        self.act_import = menu.addAction(tr("Import CSV…"), self.import_csv)
        self.act_export = menu.addAction(tr("Export…"), self.export)
        menu.addSeparator()
        self.act_refresh = menu.addAction(tr("Refresh"), self.refresh)
        # one binding of Ctrl+R: the action's, for the whole window (shown in the menu)
        self.act_refresh.setShortcut(QKeySequence("Ctrl+R"))
        self.act_refresh.setShortcutContext(Qt.ShortcutContext.WindowShortcut)
        self.addAction(self.act_refresh)
        self.act_triggers = menu.addAction(tr("Show Triggers"), self.show_triggers)
        self.act_schema_list = menu.addAction(tr("Schema List"))
        self.act_schema_list.setCheckable(True)
        self.act_schema_list.setChecked(True)
        self.act_schema_list.triggered.connect(lambda on: self.show_schema_list(on, chosen=True))
        menu.addSeparator()
        self.act_save_copy = menu.addAction(tr("Save a Copy…"), self.save_copy)
        self.act_save_copy.setToolTip(tr("The database as this window shows it – with the "
                                         "pending changes – as a new file"))
        self.menu_button.setMenu(menu)
        top.add(self.menu_button, priority=3)
        layout.addWidget(top)
        # what the window's state is, never hidden by a narrow bar (N11): a production
        # profile, a working copy and whether it is uploaded, a parked server log
        self.state_strip = StateStrip(self)
        layout.addWidget(self.state_strip)
        self.production_note = self.state_strip      # (the note lives in the strip)
        self._parked = ""

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        left = self.schema_pane = QWidget(splitter)
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        self.tree_filter = QLineEdit(left)
        self.tree_filter.setPlaceholderText(tr("Find a table, view, index or trigger"))
        self.tree_filter.setClearButtonEnabled(True)
        left_layout.addWidget(self.tree_filter)
        self.tree_model = SchemaTreeModel(self)
        self.tree = QTreeView(left)
        self.tree.setModel(self.tree_model)
        self.tree.setUniformRowHeights(True)
        self.tree.setAccessibleName(tr("Tables, views, indexes and triggers"))
        self.tree_filter.setAccessibleName(tr("Find in the schema"))
        left.setMinimumWidth(TREE_MIN_WIDTH)
        self.tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._tree_menu)
        MenuReason(self.tree)
        self.tree.selectionModel().currentChanged.connect(self._tree_current)
        # the names get the room, the counts (a table's name for an index) their width -
        # fitted as every list of axross is: each column can be dragged (tests/test_column_fit)
        self.tree.header().setStretchLastSection(False)
        # the fit measures the visible rows and this many more, not Qt's 1000: a schema of
        # 6,000 objects held the window 0.8 s at every fit while it opened (review 10, M5)
        self.tree.header().setResizeContentsPrecision(TREE_FIT_ROWS)
        self._tree_fit = ColumnFitter(self.tree, fill=0, keep=(0,))
        self.tree_model.dataChanged.connect(lambda *_a: self._fit_tree())
        left_layout.addWidget(self.tree, 1)
        self.tree_note = set_plain(QLabel(left), "")
        self.tree_note.setWordWrap(True)
        self.tree_note.setProperty("role", "muted")
        self.tree_note.hide()
        left_layout.addWidget(self.tree_note)
        splitter.addWidget(left)
        self._tree_timer = QTimer(self)
        self._tree_timer.setSingleShot(True)
        self._tree_timer.setInterval(TREE_FILTER_MS)
        self._tree_timer.timeout.connect(self.load_schema)
        self.tree_filter.textChanged.connect(lambda _t: self._tree_timer.start())

        self.tabs = _PageTabs(splitter)
        self.tabs.setAccessibleName(tr("Tabs of the database"))     # (review 7, L12)
        self._build_data_tab()
        self._build_schema_tab()
        self.sql_tab = SqlTab(self, History(self._identity()), self.tabs,
                              page_rows=self.page_rows)
        self.sql_tab.changed.connect(self._script_changed)
        self.tabs.addTab(self.sql_tab, tr("SQL"))
        self._build_changes_tab()
        self._build_database_tab()
        self.tabs.currentChanged.connect(self._tab_changed)
        splitter.addWidget(self.tabs)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 4)
        splitter.setChildrenCollapsible(True)       # the schema list may be folded away
        splitter.setCollapsible(1, False)
        splitter.setSizes([260, 840])
        splitter.setHandleWidth(6)
        handle = splitter.handle(1)
        handle.setToolTip(tr("Drag to make the schema list wider or narrower; drag it to the "
                             "left edge to fold it away (Database ▸ Schema List brings it back)"))
        handle.setAccessibleName(tr("Width of the schema list"))
        splitter.splitterMoved.connect(self._splitter_moved)
        self.splitter = splitter
        layout.addWidget(splitter, 1)

        bottom = QHBoxLayout()
        bottom.setContentsMargins(0, 0, 0, 0)
        self.busy_bar = QProgressBar(self)
        self.busy_bar.setRange(0, 0)
        self.busy_bar.setTextVisible(False)
        self.busy_bar.setMaximumWidth(140)
        bottom.addWidget(self.busy_bar)
        self.status = QLabel("", self)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setProperty("role", "muted")
        bottom.addWidget(self.status, 1)
        self.stop_button = QToolButton(self)
        self.stop_button.setText(tr("Stop"))
        self.stop_button.setToolTip(tr("Stop what is running"))
        self.stop_button.setAutoRaise(True)
        self.stop_button.clicked.connect(lambda _c=False: self.stop())
        bottom.addWidget(self.stop_button)
        layout.addLayout(bottom)
        # the busy line keeps its height and room when it comes and goes: the window's
        # content is never resized by it (Qt lays a long line of the SQL editor out again
        # for a resize - a 20 MB literal took the GUI thread 3 s: N3); its text never asks
        # for width
        for widget in (self.busy_bar, self.stop_button):
            policy = widget.sizePolicy()
            policy.setRetainSizeWhenHidden(True)
            widget.setSizePolicy(policy)
        self.status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.status.setMinimumHeight(self.stop_button.sizeHint().height())
        self.busy_bar.setMaximumHeight(self.stop_button.sizeHint().height())
        self.busy_bar.hide()
        self.stop_button.hide()

        for keys, slot in (("Ctrl+S", self.commit), ("Ctrl+G", self._focus_goto),
                           ("Ctrl+F", self._focus_filter), ("Ctrl+E", self._focus_editor)):
            shortcut = QShortcut(QKeySequence(keys), self)
            shortcut.activated.connect(slot)
        self._show_mode()
        self._show_pending()
        self._set_tab_order()

    def _set_tab_order(self) -> None:
        """One chain, as the window reads (review 4, M10): the top bar, the
        schema list, the tab bar, the controls of each tab in reading order
        (only the shown tab's are reached), the busy line's Stop - and the
        window's corner buttons last."""
        sql = self.sql_tab
        chain = [*self.top_bar.chain(), self.state_strip.details, self.tree_filter, self.tree,
                 self.tabs,
                 *self.data_bar.chain(), self.grid.view,
                 *self.schema_bar.chain(), self.columns_view, self.keys_view, self.sql_view,
                 *sql.bar.chain(), sql.editor, sql.parameters, sql.grid.view, sql.messages,
                 self.changes_view, *self.changes_bar.chain(),
                 self.info_scroll, *self.database_bar.chain(), self.check_output,
                 self.stop_button]
        for name in ("axDockCorner", "axMaximizeCorner", "axCloseCorner"):
            corner = self.findChild(QToolButton, name)
            if corner is not None:
                chain.append(corner)
        for first, second in zip(chain, chain[1:]):
            QWidget.setTabOrder(first, second)
        self.grid.focus_before = self.data_bar.more         # where its filters go
        sql.grid.focus_before = sql.parameters        # after the editor (review 5, M10)

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt
        super().resizeEvent(event)
        # below FOLD_TREE_BELOW pixels the schema list folds away by itself (its 200 px
        # left the tabs 246 at the least width: R12); wider again, it comes back - when
        # the user has not folded it away himself (review 4, L12)
        if not hasattr(self, "act_schema_list"):
            return
        narrow = self.width() < FOLD_TREE_BELOW
        if narrow != self._folded_by_width:
            self._folded_by_width = narrow
            self.show_schema_list(not narrow and self._list_wanted)

    def show_schema_list(self, on: bool, *, chosen: bool = False) -> None:
        """Show or fold away the schema list. Folded, it is hidden - out of
        the keys' way (it kept the focus off screen: review 4, M7). *chosen*:
        the user's own choice, kept across the width's folding (L12)."""
        if chosen:
            self._list_wanted = on
        pane = self.schema_pane
        if on:
            pane.show()
            sizes = self.splitter.sizes()
            total = max(1, sum(sizes))
            left = max(TREE_MIN_WIDTH, min(260, total // 3))
            self.splitter.setSizes([left, max(1, total - left)])
        else:
            if pane.isAncestorOf(QApplication.focusWidget()):
                self.tabs.setFocus()
            pane.hide()
        self.act_schema_list.setChecked(on)

    def _splitter_moved(self, pos: int, _index: int) -> None:
        if pos <= 0 and self.schema_pane.isVisible():
            self.show_schema_list(False, chosen=True)      # dragged shut: folded away

    def showEvent(self, event) -> None:  # noqa: N802 - Qt
        super().showEvent(event)
        # ui.close_corner's house rule: an extra window may shrink to its title row. Only
        # a width floor, as the Markdown viewer keeps one (N22): below it the schema and
        # a tab's bar could not share the width; the height is free - the content
        # scrolls or gives up rows (N9)
        self.setMinimumWidth(MIN_WIDTH)

    def _fit_tree(self) -> None:
        """The schema list's columns fitted again (a count came in)."""
        self._tree_fit.fit()

    def _focus_editor(self) -> None:
        self.tabs.setCurrentWidget(self.sql_tab)
        self.sql_tab.editor.setFocus(Qt.FocusReason.ShortcutFocusReason)

    def _build_data_tab(self) -> None:
        page = QWidget(self.tabs)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 6, 6, 6)
        bar = self.data_bar = ButtonBar(page)
        bar.more.setAccessibleName(tr("More commands of the Data tab"))
        self.add_button = _button(tr("Add Row…"), self.add_row, page, tr("Add a row (Insert)"))
        self.duplicate_button = _button(tr("Duplicate"), lambda: self.grid.duplicate_row(), page,
                                        tr("Insert a copy of the current row (Ctrl+D)"))
        self.delete_button = _button(tr("Delete…"), lambda: self.grid.delete_rows(), page,
                                     tr("Delete the selected rows (Delete)"))
        self.null_button = _button(tr("Set NULL"), lambda: self.grid.set_null(), page,
                                   tr("Set the selected cells to NULL (Ctrl+0)"))
        for priority, button in zip((6, 4, 5, 3), (self.add_button, self.duplicate_button,
                                                   self.delete_button, self.null_button)):
            bar.add(button, priority=priority)
        bar.add_spacing(12)
        # the label and its field are one item: the field went into More alone and left
        # "Go to" standing (review 4, L13)
        self.goto_box = QWidget(page)
        goto_row = QHBoxLayout(self.goto_box)
        goto_row.setContentsMargins(0, 0, 0, 0)
        self.goto_label = QLabel(tr("Go to"), self.goto_box)
        goto_row.addWidget(self.goto_label)
        self.goto_edit = QLineEdit(self.goto_box)
        goto_row.addWidget(self.goto_edit)
        self.goto_label.setBuddy(self.goto_edit)
        self.goto_edit.setPlaceholderText(tr("rowid"))
        self.goto_edit.setAccessibleName(tr("Go to rowid"))
        self.goto_edit.setMaximumWidth(120)
        self.goto_edit.setToolTip(tr("Show the rows from this rowid (or primary key) on (Ctrl+G); "
                                     "empty: from the first row"))
        self.goto_edit.returnPressed.connect(lambda: self.grid.go_to_key(self.goto_edit.text()))
        bar.add(self.goto_box, priority=2, more=(tr("Go to rowid…"), self._ask_goto))
        bar.add_stretch()
        self.next_button = _button(tr("Next Rows"), lambda: self.grid.next_rows(), page,
                                   tr("Start the grid anew after its last row"))
        self.first_button = _button(tr("First Rows"), lambda: self.grid.first_rows(), page)
        self.columns_button = _button(tr("Columns…"), self.choose_columns, page,
                                      tr("Which columns of a wide table are shown"))
        self.clear_button = _button(tr("Clear Filters"), lambda: self.grid.clear_filters(), page)
        for button in (self.first_button, self.next_button, self.columns_button,
                       self.clear_button):
            bar.add(button, priority=1)
        layout.addWidget(bar)
        self.grid = DataGrid(self, page, page_rows=self.page_rows)
        # a few rows always: in a low window the tab scrolls rather than show none (the
        # production Data tab showed 0 rows at 480 x 360: review 4, M8)
        self.grid.view.setMinimumHeight(self.grid.view.fontMetrics().height() * 4 + 30)
        self.grid.changed.connect(self._changed)
        self.grid.cell_opened.connect(lambda index: self.open_cell(self.grid, index))
        self.grid.status_changed.connect(lambda _text: self._sync_data_buttons())
        layout.addWidget(self.grid, 1)
        self.tabs.addTab(page, tr("Data"))
        self.data_page = page
        for keys, slot in (("Insert", self.add_row), ("Ctrl+D", lambda: self.grid.duplicate_row()),
                           ("Ctrl+0", lambda: self.grid.set_null()),
                           ("Ctrl+Z", self.undo_last)):       # (review 7, L12)
            shortcut = QShortcut(QKeySequence(keys), page)
            shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            shortcut.activated.connect(slot)

    def _build_schema_tab(self) -> None:
        page = QWidget(self.tabs)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 6, 6, 6)
        self.schema_title = set_plain(QLabel(page), "")
        self.schema_title.setWordWrap(True)
        layout.addWidget(self.schema_title)
        bar = self.schema_bar = ButtonBar(page)
        bar.more.setAccessibleName(tr("More commands of the Schema tab"))
        self.rename_table_button = _button(tr("Rename Table…"), self.rename_table, page)
        self.add_column_button = _button(tr("Add Column…"), self.add_column, page)
        self.rename_column_button = _button(tr("Rename Column…"), self.rename_column, page)
        self.drop_column_button = _button(tr("Drop Column…"), self.drop_column, page)
        self.create_index_button = _button(tr("Create Index…"), self.create_index, page)
        self.drop_button = _button(tr("Drop…"), self.drop_selected, page,
                                   tr("Drop the table, view, index or trigger chosen on the left"))
        for button in (self.rename_table_button, self.add_column_button,
                       self.rename_column_button, self.drop_column_button,
                       self.create_index_button, self.drop_button):
            bar.add(button)
        bar.add_stretch()
        layout.addWidget(bar)
        split = QSplitter(Qt.Orientation.Vertical, page)
        self.columns_model = RowsModel([tr("Column"), tr("Type"), tr("Primary key"),
                                        tr("NOT NULL"), tr("Default"), tr("Foreign key"),
                                        tr("Notes")], self)
        self.columns_view = _table_view(self.columns_model, split, 0)
        self.columns_view.setAccessibleName(tr("Columns"))
        split.addWidget(self.columns_view)
        self.keys_model = RowsModel([tr("Kind"), tr("Name"), tr("Details")], self)
        self.keys_view = _table_view(self.keys_model, split, 2)
        self.keys_view.setAccessibleName(tr("Indexes, foreign keys and triggers"))
        split.addWidget(self.keys_view)
        from ui.code_editor import CodeEditor

        self.sql_view = CodeEditor(split)
        self.sql_view.setAccessibleName(tr("CREATE statement"))
        self.sql_view.setReadOnly(True)
        self.sql_view.set_language("SQL")
        split.addWidget(self.sql_view)
        split.setSizes([300, 120, 160])
        split.setChildrenCollapsible(False)
        self.sql_view.setMinimumHeight(self.sql_view.fontMetrics().height() * 2 + 16)
        layout.addWidget(split, 1)
        self.tabs.addTab(page, tr("Schema"))
        self.schema_page = page

    def _build_changes_tab(self) -> None:
        page = QWidget(self.tabs)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 6, 6, 6)
        self.changes_note = set_plain(QLabel(page), "")
        self.changes_note.setWordWrap(True)
        layout.addWidget(self.changes_note)
        self.changes_model = RowsModel([tr("No."), tr("Change"), tr("Rows"), tr("Statement"),
                                        tr("Values")], self)
        self.changes_view = _table_view(self.changes_model, page, 3)
        self.changes_view.setAccessibleName(tr("Pending changes"))
        layout.addWidget(self.changes_view, 1)
        bar = self.changes_bar = ButtonBar(page)
        bar.more.setAccessibleName(tr("More commands of the Changes tab"))
        self.undo_button = _button(tr("Undo Last"), self.undo_last, page,
                                   tr("Take the newest pending change back (Ctrl+Z)"))
        bar.add(self.undo_button, priority=2)
        bar.add_stretch()
        self.commit_button2 = _button(tr("Commit"), self.commit, page)
        self.revert_button2 = _button(tr("Revert"), self.revert, page)
        bar.add(self.commit_button2, priority=3)
        bar.add(self.revert_button2, priority=3)
        layout.addWidget(bar)
        self.changes_page = page
        self.tabs.addTab(page, tr("Changes"))
        undo = QShortcut(QKeySequence("Ctrl+Z"), page)        # (review 7, L12)
        undo.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        undo.activated.connect(self.undo_last)

    def _build_database_tab(self) -> None:
        page = QWidget(self.tabs)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 6, 6, 6)
        holder = QWidget(page)
        form = QFormLayout(holder)
        form.setContentsMargins(0, 0, 0, 0)
        self.info_labels: dict[str, QLabel] = {}
        for key, label in (("file", "File"), ("size", "Size"), ("pages", "Pages"),
                           ("encoding", "Encoding"), ("journal", "Journal mode"),
                           ("wal", "Journal files"), ("versions", "Versions"),
                           ("mode", "Opened"), ("protection", "Protection"),
                           ("backup", "Backup")):
            value = QLabel("–", page)
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setWordWrap(True)
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.info_labels[key] = value
            form.addRow(tr(label), value)
        # scrolled, not squeezed, when the window is low (its rows overlapped: N9)
        self.info_scroll = QScrollArea(page)
        self.info_scroll.setWidgetResizable(True)
        self.info_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.info_scroll.setWidget(holder)
        self.info_scroll.setMinimumHeight(60)
        # reached by the keys in its place (its rows scroll with the arrows: review 6, N1),
        # named, before the tab's buttons (it was a stop after the corners: review 5, L17)
        self.info_scroll.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.info_scroll.setAccessibleName(tr("Details of the database"))
        layout.addWidget(self.info_scroll, 2)
        bar = self.database_bar = ButtonBar(page)
        bar.more.setAccessibleName(tr("More commands of the Database tab"))
        self.integrity_button = _button(tr("Integrity Check"), lambda: self.run_check(
            "integrity_check"), page, tr("PRAGMA integrity_check: every page and index"))
        self.quick_button = _button(tr("Quick Check"), lambda: self.run_check("quick_check"),
                                    page, tr("PRAGMA quick_check: the pages, not the indexes"))
        self.fk_button = _button(tr("Foreign Key Check"), lambda: self.run_check(
            "foreign_key_check"), page, tr("PRAGMA foreign_key_check: rows that point nowhere"))
        self.info_button = _button(tr("Refresh"), self.load_info, page)
        for button in (self.integrity_button, self.quick_button, self.fk_button,
                       self.info_button):
            bar.add(button)
        bar.add_stretch()
        layout.addWidget(bar)
        self.check_output = QPlainTextEdit(page)
        self.check_output.setAccessibleName(tr("Result of the check"))
        self.check_output.setReadOnly(True)
        self.check_output.setPlaceholderText(tr("The result of a check appears here."))
        layout.addWidget(self.check_output, 1)
        self.database_page = page
        self.tabs.addTab(page, tr("Database"))

    def _identity(self) -> str:
        return f"{getattr(self.backend, 'name', '')}\x00{self.remote_path}"

    # -- the host of the grids and the SQL tab ------------------------------

    def submit(self, fn, done=None, failed=None, *, background: bool = False,
               timeout: float | None = None, label: str = ""):
        """Queue a read for the database's worker; None when it is closed."""
        if self.link is None or not self.link.is_open:
            return None
        handler = failed or self.fail

        def on_failed(exc: BaseException) -> None:
            # whatever was asked: changes SQLite dropped on the way are said and kept as a
            # script - a read that ran out of memory took them with it (review 8, A1) - and
            # a file read immutable that another program wrote is read anew (A3)
            if not self._closing:
                if isinstance(exc, SB.TransactionLost):
                    self._lost_changes(exc)
                elif isinstance(exc, SB.FileChanged):
                    QTimer.singleShot(0, self.refresh)
            handler(exc)

        return self.link.submit(fn, done, on_failed, background=background,
                                timeout=timeout, label=label)

    def cancel(self, request) -> None:
        if self.link is not None:
            self.link.cancel(request)

    def may_stop(self, request) -> bool:
        """Whether *request* may be stopped: a change that runs while
        others are pending only after a question - SQLite answers a stopped
        write by rolling back the whole transaction."""
        if request is None or not getattr(request, "writes", False) or not self.pending \
                or request.state != "running":
            return True
        return self.confirm(tr("Stop"), tr_n(
            self.pending,
            "Stopping a statement that changes the database makes SQLite roll back the whole "
            "open transaction: the {n} pending change before it is lost as well.",
            "Stopping a statement that changes the database makes SQLite roll back the whole "
            "open transaction: the {n} pending changes before it are lost as well.")
            + "\n\n" + tr("Stop it anyway?"))

    def confirm(self, title: str, question: str) -> bool:
        """A question whose Yes changes or loses something; No is the default."""
        return QMessageBox.question(
            self, title, as_written(question),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes

    def fail(self, exc: BaseException) -> None:
        """Say why a request failed - in the status line when it was only
        stopped, in a box otherwise."""
        if self._closing:
            return
        if isinstance(exc, SB.Cancelled):
            self.status.setText(str(exc))
            return
        text = str(exc) if isinstance(exc, (SB.BrowserError, OSError)) else tr(
            "It failed: {error}").format(error=exc)
        self._last_error = text
        log.info("SQLite browser (%s): %s", self.file_name, text)
        QMessageBox.warning(self, tr("SQLite Browser"), as_written(text))

    def write(self, fn, done=None, *, label: str = "", failed=None):
        """Queue a change: after the first-write questions, with "database
        is locked" and a failed backup asked about. None when it was not
        queued."""
        if self.read_only or self.locked:
            # the reason when there is one: the switch is not offered then (review 4, L3)
            self.fail(SB.BrowserError(self.write_refused or tr(
                "The database is open read-only. Switch it to read-write first (Make "
                "Writable…, beside the badge).")))
            return None
        if not self._first_write_ok():
            return None

        def on_done(value) -> None:
            self._unsettled = max(0, self._unsettled - 1)
            self.pending += 1          # (counted until the list is read again: M1)
            if self.status.text() == tr("Not changed: the database is locked."):
                self.status.setText("")             # (review 5, L6)
            self._after_write()
            if done is not None:
                done(value)

        def on_failed(exc: BaseException) -> None:
            self._unsettled = max(0, self._unsettled - 1)
            if self._closing:
                return
            if self.status.text() == tr("Not changed: the database is locked."):
                self.status.setText("")             # (review 6, L7)
            if isinstance(exc, SB.TransactionLost):
                self._lost_changes(exc)    # the rows are as they were last committed
            if isinstance(exc, SB.FileReplaced):
                self._after_write()
                self._file_replaced(exc)
                if failed is not None:
                    failed(SB.Cancelled(tr("Nothing was changed.")))
                return
            if isinstance(exc, SB.DatabaseLocked):
                again = QMessageBox.question(
                    self, tr("Database Is Locked"),
                    as_written(str(exc) + "\n\n" + tr("Try again?")),
                    QMessageBox.StandardButton.Retry | QMessageBox.StandardButton.Cancel,
                    QMessageBox.StandardButton.Retry)
                if again == QMessageBox.StandardButton.Retry:
                    self.write(fn, done, label=label, failed=failed)
                    return
                # Cancel ends it: the same error is not said a second time (review 4, L4)
                self._after_write()
                self.status.setText(tr("Not changed: the database is locked."))
                if failed is not None:
                    failed(SB.Cancelled(tr("Not changed: the database is locked.")))
                return
            elif isinstance(exc, SB.BackupFailed):
                if self.confirm(tr("No Backup"), str(exc) + "\n\n" + tr(
                        "Change the database without a backup?")):
                    # counted until it is queued again: a Close meanwhile asks (review 8, S1)
                    self._unsettled += 1

                    def again(_value) -> None:
                        self._unsettled = max(0, self._unsettled - 1)
                        self.write(fn, done, label=label, failed=failed)

                    def not_again(error: BaseException) -> None:
                        self._unsettled = max(0, self._unsettled - 1)
                        self.fail(error)

                    if self.submit(lambda session, _r: session.skip_backup(), again,
                                   not_again) is None:
                        self._unsettled = max(0, self._unsettled - 1)
                    return
            self._after_write()
            if failed is not None:
                failed(exc)
            else:
                self.fail(exc)

        if self.link is None or not self.link.is_open:
            return None
        request = self.link.submit(fn, on_done, on_failed, label=label)
        request.writes = True
        self._unsettled += 1
        return request

    @property
    def changes_waiting(self) -> int:
        """Pending changes, and changes still queued or being made: what Close,
        Commit, Refresh and the switch must count (a change queued behind a
        slow read was lost on close - review 7, M1)."""
        return self.pending + self._unsettled

    def _first_write_ok(self) -> bool:
        """The questions before the first change of this window's session."""
        if self._write_ok:
            return True
        from ui.production_gate import confirm_production

        if not confirm_production(self, self.backend, tr("change the database {name}").format(
                name=SB.shown(self.file_name))):
            return False
        if self.has_triggers:
            box = QMessageBox(QMessageBox.Icon.Warning, tr("This Database Has Triggers"),
                              as_written(tr(
                                  "Triggers are SQL stored in the database that runs when rows "
                                  "are written: a change here can change other rows and tables "
                                  "as well. They are part of the file – look at them before you "
                                  "trust it.\n\nEvery change still waits for Commit.")),
                              QMessageBox.StandardButton.NoButton, self)
            view = box.addButton(tr("Show Triggers"), QMessageBox.ButtonRole.ActionRole)
            go = box.addButton(tr("Go Ahead"), QMessageBox.ButtonRole.AcceptRole)
            cancel = box.addButton(QMessageBox.StandardButton.Cancel)
            box.setDefaultButton(cancel)
            box.exec()
            clicked = box.clickedButton()
            box.deleteLater()
            if clicked is view:
                self.show_triggers()
                return False
            if clicked is not go:
                return False
        self._write_ok = True
        return True

    # -- opening ------------------------------------------------------------

    def start(self) -> None:
        """Open the file: in place when local, else fetch a working copy. A
        local path is looked at first, on a thread of its own: on a mount of
        a remote file system (MTP, GVFS, FUSE, NFS, SMB, …) it is fetched
        into a private copy as a remote file is - nothing is ever written
        there, not even SQLite's -shm (review 5, H2, M12) - and the window
        shows its state only once it is known (M13)."""
        if self.local:
            path = self.local_path
            self.status.setText(tr("Opening…"))
            self._run_job(tr("Opening…"), lambda _cancel, _report: SR.local_mode(path),
                          self._local_probed)
            return
        self._start_remote()

    def _local_probed(self, kind: str, value, _cancelled: bool) -> None:
        if kind != "done":
            from core.user_errors import describe

            self._mode_known = True
            self._open_failed(describe(value, self.remote_path))
            return
        if value.get("remote"):
            self.local = False                       # a mount: as a remote file
            self.mount_reason = value["remote"]
            if not self.production:
                self.locked_reason = SR.remote_lock_text(value["remote"])
            self.local_path = ""
            self._mode_known = True
            self._show_mode()
            self._start_remote()
            return
        self._probed_mode = value
        self._mode_known = True
        self._open(self.local_path)

    def _start_remote(self) -> None:
        self.status.setText(tr("Asking for {name}…").format(name=SB.shown(self.file_name)))
        backend, path = self.backend, self.remote_path
        self._run_job(tr("Asking for {name}…").format(name=SB.shown(self.file_name)),
                      lambda _cancel, _report: SR.fingerprint(backend, path, ("",)),
                      self._remote_sized)

    def _run_job(self, text: str, work, then) -> None:
        self._transfer_text = text
        self._progress_box[0] = (0, 0)
        self._job_then = then
        self._job.start(work, replace=True)

    def _job_finished(self, kind: str, value, cancelled: bool) -> None:
        then, self._job_then = self._job_then, None
        self._transfer_text = ""
        if self._closing or then is None:
            return
        then(kind, value, cancelled)

    def _remote_sized(self, kind: str, value, _cancelled: bool) -> None:
        if kind != "done" or "" not in value.files:
            from core.user_errors import describe

            self._open_failed(describe(value, self.remote_path) if kind != "done"
                              else tr("The file is no longer there."))
            return
        size = value.files[""][0]
        if size > SR.ASK_ABOVE and QMessageBox.question(
                self, tr("Large Database"), as_written(tr(
                    "{name} is {size}. It is downloaded into a temporary copy on this "
                    "computer to be opened. Download it?").format(
                        name=SB.shown(self.file_name), size=human_bytes(size))),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes) != QMessageBox.StandardButton.Yes:
            self._closing = True
            QTimer.singleShot(0, self.close)
            return
        self.fetch()

    def fetch(self) -> None:
        backend, path = self.backend, self.remote_path

        box = self._progress_box

        def work(cancel, _report):
            def progress(done: int, total: int) -> None:
                box[0] = (done, total)          # (a plain list: never the window itself)

            return SR.WorkingCopy.fetch(backend, path, cancelled=cancel, progress=progress)

        self._run_job(tr("Downloading {name}…").format(name=SB.shown(self.file_name)), work,
                      self._fetched)

    def _fetched(self, kind: str, value, cancelled: bool) -> None:
        if kind != "done":
            if isinstance(value, SR.TransferStopped) or cancelled:
                self._closing = True
                QTimer.singleShot(0, self.close)
                return
            from core.user_errors import describe

            self._open_failed(describe(value, self.remote_path))
            return
        if cancelled:
            value.cleanup()
            self._closing = True
            QTimer.singleShot(0, self.close)
            return
        self.copy = value
        self.local_path = value.path
        self._keep_alive.start()
        self._open(self.local_path)
        if value.busy:
            QMessageBox.information(self, tr("SQLite Browser"), as_written(tr(
                "The database was being written on the server while it was downloaded. The "
                "copy may hold a state between two of its transactions; run Integrity Check "
                "(Database tab) before you rely on it.")))

    def _open_failed(self, text: str) -> None:
        self._last_error = text
        self.status.setText(one_line(text))
        self._show_mode()
        QMessageBox.warning(self, tr("SQLite Browser"), as_written(text))

    def _decide_mode(self) -> None:
        """Read-only or read-write, and why the switch is not offered - from
        what is known without the file; the worker adds what the file says
        (:meth:`_open`)."""
        self.write_refused, self.immutable = "", False
        if self.production:
            self.write_refused = tr("Its profile is flagged production: the SQLite browser "
                                    "only reads it.")
        elif self.locked_reason:
            self.write_refused = self.locked_reason
        wanted = self._wanted_read_only
        if wanted is None:
            wanted = SS.open_read_only()
        self.read_only = bool(wanted or self.write_refused)

    def _open(self, path: str, *, read_only: bool | None = None) -> None:
        """Start the worker on the local file *path*. Whether the file can be
        written, and whether it lies on a mount handled as remote, is looked
        at by the worker as it opens it - ``os.access`` on a hanging mount
        froze the window (review 4, M5)."""
        if read_only is None:
            self._decide_mode()
            known = self._probed_mode
            if known is not None and not known.get("writable", True) and not self.write_refused:
                # known before anything is shown (review 5, M13)
                self.write_refused = tr("The file or its folder cannot be written: it is "
                                        "opened read-only.")
                self.read_only = True
        else:
            self.read_only = read_only
        wanted_read_only = self.read_only
        chosen = read_only is not None           # the switch, asked for: as it says
        probe = self.local
        probed, self._probed_mode = self._probed_mode, None
        backup = self.local and SS.backup_before_write()
        keep = SS.backups_kept()
        owner = self._owner
        production = bool(self.production)

        def opener() -> SB.Session:
            mode = probed or (SR.local_mode(path) if probe else {"remote": "", "writable": True,
                                                               "immutable": False})
            read_only = wanted_read_only or not mode["writable"] or bool(mode["remote"])
            if not read_only and not chosen and probe and _empty(path):
                # an empty file is no database yet: it becomes one only when asked (Make
                # Writable) - not by the first edit, without a word (review 7, L9)
                read_only, mode = True, dict(mode, empty=True)
            if not read_only and SB.open_here(path, but=owner) == "write":
                # another window of axross writes this file (also by another name: a
                # link, ./ - review 5, L3): this one reads it
                read_only, mode = True, dict(mode, other_window=True)
            # immutable only where SQLite cannot open the file otherwise (a WAL database in a
            # folder that takes no lock file): it then sees no other program's writes, and
            # the worker reads it anew once one wrote (review 8, A3). A WAL database only
            # looked at is opened read-only as usual; the -wal and -shm that makes are
            # removed at close when nobody uses them (core.sqlite_browser.remove_own_logs)
            immutable = read_only and mode["immutable"]
            session = SB.open_session(path, read_only=read_only, owner=owner,
                                      immutable=immutable, probe=False)
            session.opened_mode = mode
            if production or mode.get("remote"):
                # a production database's folder is not touched, nor a file on a network
                # or shared mount, where SQLite's locks may not hold (review 10, S2)
                session.own_logs = False
            if backup and not read_only:
                session.backups_kept = keep
                session.backup_before_write = SR.backup_beside
            return session

        if self.link is not None:
            self.link.close()
        # a row's key of the session before means nothing in this one (review 9, N1)
        self.session_generation = getattr(self, "session_generation", 0) + 1
        self.link = DbLink(opener, self)
        self._opened = False
        self._write_ok = False
        self._show_mode()
        self.status.setText(tr("Opening…"))
        self.load_schema(first=True)

    def _opened_as(self, read_only: bool, immutable: bool, mode: dict | None) -> None:
        """What the worker found as it opened the file: a mount handled as
        remote (M4), a file that cannot be written (L3), immutable."""
        self.read_only, self.immutable = read_only, immutable
        mode = mode or {}
        if mode.get("remote") and not self.production:
            self.locked_reason = SR.remote_lock_text(mode["remote"])
            self.write_refused = self.locked_reason
        elif mode.get("empty") and not self.write_refused:
            self.empty_note = tr("The file is empty: no database yet. Make Writable turns it "
                                 "into one with the first change.")
        elif mode.get("other_window") and not self.write_refused:
            self.write_refused = tr("Another window of axross writes this file: this one only "
                                    "reads it.")
        elif not mode.get("writable", True) and not self.write_refused:
            self.write_refused = tr("The file or its folder cannot be written: it is opened "
                                    "read-only.")
        self._show_mode()

    def _enable(self, on: bool) -> None:
        for widget in (self.tabs, self.tree, self.tree_filter, self.menu_button):
            widget.setEnabled(on)

    # -- the schema ---------------------------------------------------------

    def load_schema(self, first: bool = False, select: tuple | None = None) -> None:
        like = self.tree_filter.text().strip()

        def work(session: SB.Session, _request):
            return (session.schema_objects(like), session.has_triggers(),
                    session.database_info(), session.pending,
                    (session.read_only, session.immutable, getattr(session, "opened_mode", None)))

        def done(value) -> None:
            objects, triggers, info, pending, mode = value
            if first:
                self._opened_as(*mode)
            self.has_triggers = triggers
            self.tree_model.set_objects(objects["objects"], objects["totals"],
                                        objects["truncated"])
            self.tree_note.setText(tr("Only the first {n} are listed. Type a part of the name "
                                      "above.").format(n=format_count(SB.SCHEMA_CAP))
                                   if objects["truncated"] else "")
            self.tree_note.setVisible(objects["truncated"])
            for group in range(2):
                self.tree.expand(self.tree_model.index(group, 0))
            self._show_info(info)
            self.pending = pending
            self._show_pending()
            if not self._opened:
                self._opened = True
                self._enable(True)
                self._show_mode()
                self.status.setText("")
            self._queue_counts()
            wanted = select or self._selected
            index = self.tree_model.find(*wanted[:2]) if wanted else QModelIndex()
            if not index.isValid() and first and self.tree_model.groups[0]:
                index = self.tree_model.index(0, 0, self.tree_model.index(0, 0))
            if index.isValid():
                if first:
                    # a new link (Make Writable while the first table was still being
                    # read - N16): the object is described anew, even the same one
                    self._selected = None
                    self.tree.setCurrentIndex(QModelIndex())
                self.tree.setCurrentIndex(index)
                if select is None and wanted is not None and not first:
                    self._describe(wanted)   # the same object, read again
            elif not first:
                self._selected, self.info = None, None
                self.grid.clear()
                self._show_schema(None)

        def failed(exc: BaseException) -> None:
            if not self._opened:
                text = str(exc)
                if isinstance(exc, SB.HotJournal) and self.locked:
                    # Make Writable cannot help here (review 5, M13)
                    text = tr("A write to this database was interrupted: its rollback journal "
                              "lies beside it, and SQLite must roll that write back before the "
                              "file can be read – which needs write access. This database is "
                              "only read here ({why}). Copy the file and its journal to a local "
                              "folder and open it there: SQLite recovers it on the first "
                              "open.").format(why=one_line(self.locked_reason)[:200])
                if isinstance(exc, SB.Cancelled):
                    text += "\n\n" + tr(
                        "SQLite reads the whole schema of a database before it can show any "
                        "of it, and this one's was not read in time – a file of hundreds of "
                        "thousands of tables or views takes minutes. Nothing was changed.")
                self._open_failed(text)
            else:
                self.fail(exc)

        self.submit(work, done, failed, label=tr("Reading the schema…"),
                    timeout=SCHEMA_SECONDS)

    def _queue_counts(self) -> None:
        """Count the rows of the first tables for the tree, one at a time."""
        self.cancel(self._count_request)
        self._count_request = None
        names = [name for name, _t in self.tree_model.groups[0][:AUTO_COUNTS]]
        self._count_queue = [n for n in names if n not in self.tree_model.counts]
        self._next_count()

    def _next_count(self) -> None:
        if self._count_request is not None or not self._count_queue or self.link is None:
            return
        name = self._count_queue.pop(0)

        def done(total: int) -> None:
            self._count_request = None
            self.tree_model.set_count(name, format_count(total))
            self._next_count()

        def failed(exc: BaseException) -> None:
            self._count_request = None
            self.tree_model.set_count(name, "?")
            # the user asked for something meanwhile: the rest wait for the next refresh
            if not isinstance(exc, SB.Cancelled):
                self._next_count()
            else:
                QTimer.singleShot(1500, self._next_count)

        self._count_request = self.submit(
            lambda session, _r: session.count_rows(name), done, failed, background=True,
            timeout=TREE_COUNT_SECONDS, label=tr("Counting rows…"))

    def _tree_current(self, current: QModelIndex, _previous: QModelIndex = QModelIndex()) -> None:
        found = self.tree_model.object_at(current)
        if found is None or found == self._selected:
            return
        self._describe(found)

    def _describe(self, found: tuple) -> None:
        kind, name, table = found
        self._selected = found
        if kind in ("table", "view"):
            def done(info: SB.TableInfo) -> None:
                if self._selected != found:
                    return
                self.info = info
                self.grid.show_table(info)
                self._show_schema(info)
                self._sync_data_buttons()

            self.submit(lambda session, _r: session.describe(name), done,
                        label=tr("Reading the table…"), timeout=60.0)
            return

        def done_sql(row) -> None:
            if self._selected != found:
                return
            self.info = None
            self.grid.clear()
            self._show_object(kind, name, table, row[0] if row else "")
            self.tabs.setCurrentWidget(self.schema_page)
            self._sync_data_buttons()

        self.submit(lambda session, _r: session._one(
            "SELECT sql FROM sqlite_master WHERE type=? AND name=?", (kind, name)), done_sql,
            label=tr("Reading the schema…"))

    def _set_sql(self, sql: str) -> None:
        """A CREATE statement for the Schema tab: cut first - SQL_SHOWN in all,
        SQL_LINE a line (a 25 MB DEFAULT was one line: seconds of layout at
        every resize - review 6, H1)."""
        sql = sql or ""
        head = sql[:SQL_SHOWN]
        # and SQL_LINES lines: 200,000 short lines took 0.25 s to show (review 7, M5)
        lines = head.split("\n", SQL_LINES)[:SQL_LINES]
        text = "\n".join(line if len(line) <= SQL_LINE else line[:SQL_LINE] + " …"
                         for line in lines)
        cut = shown_length(text, SQL_SHOWN)
        shortened = len(sql) > len(head) or cut < len(text) or text != head
        text = text[:cut]
        if shortened:
            text += "\n-- " + tr("(shortened: {n} characters in all)").format(
                n=format_count(len(sql)))
        self.sql_view.setPlainText(text)

    def _show_object(self, kind: str, name: str, table: str, sql: str) -> None:
        label = {"index": tr("Index {name} on {table}"),
                 "trigger": tr("Trigger {name} on {table}")}[kind]
        self.schema_title.setText(label.format(name=SB.shown(name), table=SB.shown(table)))
        self.columns_model.set_rows([])
        self.keys_model.set_rows([])
        self._set_sql(sql or tr("-- made by SQLite itself (a PRIMARY KEY or UNIQUE constraint)"))
        self._sync_schema_buttons()

    def _show_schema(self, info: SB.TableInfo | None) -> None:
        if info is None:
            self.schema_title.setText("")
            self.columns_model.set_rows([])
            self.keys_model.set_rows([])
            self.sql_view.setPlainText("")
            self._sync_schema_buttons()
            return
        kinds = {"table": tr("Table {name}"), "view": tr("View {name}"),
                 "virtual": tr("Virtual table {name}"),
                 "shadow": tr("Storage of a virtual table: {name}")}
        parts = [kinds.get(info.kind, "{name}").format(name=SB.shown(info.name)),
                 tr_n(len(info.columns), "{n} column", "{n} columns")]
        if info.without_rowid:
            parts.append("WITHOUT ROWID")
        if info.strict:
            parts.append("STRICT")
        if info.key:
            parts.append(tr("rows addressed by {key}").format(
                key=", ".join(SB.shown(k) for k in info.key)))
        if info.read_only_reason:
            parts.append(info.read_only_reason)
        self.schema_title.setText(" · ".join(parts))
        fk_of: dict[str, str] = {}
        for fk in info.foreign_keys:
            for src, dst in zip(fk.columns, fk.parent_columns):
                fk_of[src] = f"{fk.table}({dst})" if dst else fk.table
        rows = []
        for col in info.columns:
            notes = []
            if col.hidden == 1:
                notes.append(tr("hidden"))
            elif col.hidden == 2:
                notes.append(tr("generated (virtual)"))
            elif col.hidden == 3:
                notes.append(tr("generated (stored)"))
            if info.integer_primary_key == col.name:
                notes.append(tr("is the rowid"))
            rows.append([col.name, col.decl or tr("(none)"), str(col.pk) if col.pk else "",
                         tr("yes") if col.notnull else "",
                         "" if col.default is None else col.default,
                         fk_of.get(col.name, ""), ", ".join(notes)])
        self.columns_model.set_rows(rows)
        keys = []
        for index in info.indexes:
            origin = {"pk": tr("primary key"), "u": tr("UNIQUE constraint")}.get(index.origin, "")
            spec = ("UNIQUE " if index.unique else "") + "(" + ", ".join(
                tr("expression") if c is None else c for c in index.columns) + ")"
            if index.partial:
                spec += " WHERE …"
            keys.append([tr("Index"), index.name, spec + (f" · {origin}" if origin else "")])
        for fk in info.foreign_keys:
            keys.append([tr("Foreign key"), ", ".join(fk.columns),
                         f"→ {fk.table}({', '.join(c or '' for c in fk.parent_columns)}) · "
                         f"ON DELETE {fk.on_delete} · ON UPDATE {fk.on_update}"])
        for name, sql in info.triggers:
            keys.append([tr("Trigger"), name, sql])
        self.keys_model.set_rows(keys)
        self._set_sql(info.sql or "")
        self._sync_schema_buttons()

    def _sync_schema_buttons(self) -> None:
        table = self.info is not None and self.info.kind == "table" and not \
            self.info.name.lower().startswith("sqlite_")
        writable = not self.read_only
        for button in (self.rename_table_button, self.add_column_button,
                       self.rename_column_button, self.drop_column_button,
                       self.create_index_button):
            button.setEnabled(bool(table and writable))
        self.drop_button.setEnabled(bool(writable and self._selected is not None))
        self.act_create.setEnabled(writable)
        self.act_import.setEnabled(writable)

    def _sync_data_buttons(self) -> None:
        info = self.info
        writable = info is not None and not self.read_only
        self.add_button.setEnabled(bool(writable and info.can_insert))
        self.duplicate_button.setEnabled(bool(writable and info.can_insert
                                              and info.kind != "view"))
        self.delete_button.setEnabled(bool(writable and info.can_delete))
        self.null_button.setEnabled(bool(writable and info.can_update))
        self.goto_box.setEnabled(info is not None and len(info.key) == 1)
        self.next_button.setEnabled(self.grid.can_go_on)
        wide = info is not None and len(info.columns) > 1
        self.columns_button.setEnabled(bool(wide))
        if info is not None and self.grid.total is not None and not self.grid.active_filters():
            self.tree_model.set_count(info.name, format_count(self.grid.total))

    def show_triggers(self) -> None:
        group = self.tree_model.index(3, 0)
        self.tree.expand(group)
        if self.tree_model.rowCount(group):
            self.tree.setCurrentIndex(self.tree_model.index(0, 0, group))
        self.tree.scrollTo(group)
        self.tabs.setCurrentWidget(self.schema_page)

    def _tree_menu(self, pos) -> None:
        index = menu_index(self.tree, pos)          # (the keyboard's: review 7, M8)
        found = self.tree_model.object_at(index)
        menu = QMenu(self)
        if found is not None and found[0] in ("table", "view"):
            menu.addAction(tr("Count Rows"), lambda: self._count_one(found[1]))
        if found is not None and not self.read_only:
            menu.addAction(tr("Drop…"), self.drop_selected)
        menu.addAction(tr("Refresh"), self.refresh)
        menu.exec(self.tree.viewport().mapToGlobal(pos))
        menu.deleteLater()

    def _count_one(self, name: str) -> None:
        self.tree_model.set_count(name, "…")
        self.submit(lambda session, _r: session.count_rows(name),
                    lambda total: self.tree_model.set_count(name, format_count(total)),
                    lambda exc: (self.tree_model.set_count(name, "?"), self.fail(exc)),
                    label=tr("Counting rows…"))

    def refresh(self) -> None:
        """Read the schema and the shown rows again - the file that has the
        name now, when another program replaced it and nothing is pending
        (looked at on the worker: never a file system call here)."""
        self.tree_model.counts.clear()
        if not self.local and self.copy is not None and not self.changes_waiting \
                and not self.not_uploaded and not self._transfer_text:
            # a working copy is fetched again: the file there is read anew, not the copy
            # made at opening (review 6, L4)
            copy, self.copy = self.copy, None
            if self.link is not None:
                self.link.close()
                worker, self.link = self.link.worker, None    # (no Qt object to the thread)
                threading.Thread(target=lambda: (worker.close(wait=30), copy.cleanup()),
                                 name="sqlite-browser-refetch", daemon=True).start()
            else:
                copy.cleanup()
            self._opened = False
            self._enable(False)
            self.status.setText(tr("Fetching {name} again…").format(name=SB.shown(self.file_name)))
            self._start_remote()
            return

        def look(session: SB.Session, _request) -> bool:
            return session.identity is not None and \
                SB.file_identity(session.path) != session.identity

        def looked(replaced: bool) -> None:
            if replaced and self.local and not self.changes_waiting:
                self.status.setText(tr("The file was replaced on disk: opened anew."))
                self._open(self.local_path, read_only=self.read_only)
                return
            self.load_schema()

        self.submit(look, looked)

    # -- the bars -----------------------------------------------------------

    def _show_mode(self) -> None:
        if not getattr(self, "_mode_known", True):
            self.badge.setText(tr("OPENING…"))
            self.badge.setStyleSheet(
                "QLabel#axSqliteBadge { border: 1px solid palette(mid); border-radius: 3px; "
                "padding: 2px 8px; font-weight: bold; }")
            self.badge.setToolTip("")
            for button in (self.mode_button, self.commit_button, self.revert_button,
                           self.upload_button):
                self.top_bar.set_wanted(button, False)
            for bar, buttons in self._edit_buttons():
                for button in buttons:
                    bar.set_wanted(button, False)       # (review 6, N7)
            self.state_strip.setText("")
            return
        if self.read_only:
            self.badge.setText(tr("READ-ONLY"))
            self.badge.setStyleSheet(
                "QLabel#axSqliteBadge { background: #b45309; color: #ffffff; "
                "border-radius: 3px; padding: 2px 8px; font-weight: bold; }")
            self.mode_button.setText(tr("Make Writable…"))
            # (also before the file opened: a hot journal is recovered by opening it
            # writable; the worker still opens read-only what cannot be written)
            self.mode_button.setEnabled(not self.write_refused and self.link is not None)
            self.mode_button.setToolTip(self.write_refused or tr(
                "Open the database read-write: edits become possible"))
            # a production profile or an archive member has no switch at all (M8, N17)
            self.top_bar.set_wanted(self.mode_button, not self.locked)
            self.top_bar.set_wanted(self.upload_button, bool(self.not_uploaded))
            reason = self.write_refused or (
                tr("Its profile is flagged production.") if self.production else "")
            self.badge.setToolTip(plain_tooltip(tr("Nothing can be changed.") + (
                " " + reason if reason else "")))
        else:
            self.badge.setText(tr("READ-WRITE"))
            self.badge.setStyleSheet(
                "QLabel#axSqliteBadge { background: #15803d; color: #ffffff; "
                "border-radius: 3px; padding: 2px 8px; font-weight: bold; }")
            self.mode_button.setText(tr("Make Read-only"))
            self.mode_button.setEnabled(self.link is not None)
            # shown again after the opening state hid it (review 7, M2)
            self.top_bar.set_wanted(self.mode_button, not self.locked)
            self.mode_button.setToolTip(tr("Open the database read-only: nothing can be changed"))
            self.badge.setToolTip(plain_tooltip(tr(
                "Edits are possible; nothing is written before Commit.") + (
                " " + tr("Opened in place.") if self.local else "")))
        dead = self.locked or bool(self.read_only and self.write_refused)
        for button in (self.commit_button, self.revert_button):
            self.top_bar.set_wanted(button, not self.locked)   # never usable there: not shown
        # nor the edit buttons of the tabs (three dead buttons at 480 px: review 4, L13)
        for bar, buttons in self._edit_buttons():
            for button in buttons:
                bar.set_wanted(button, not dead)
        self.top_bar.set_wanted(self.upload_button, bool(self.not_uploaded))
        self._show_state()
        self.grid.refresh_editable()
        self._sync_schema_buttons()
        self._sync_data_buttons()

    def _edit_buttons(self):
        return ((self.data_bar, (self.add_button, self.duplicate_button, self.delete_button,
                                 self.null_button)),
                (self.schema_bar, (self.rename_table_button, self.add_column_button,
                                   self.rename_column_button, self.drop_column_button,
                                   self.create_index_button, self.drop_button)),
                (self.changes_bar, (self.undo_button, self.commit_button2,
                                    self.revert_button2)))

    def _show_state(self) -> None:
        """The state strip under the bar: what must never be hidden by a
        narrow window (N11) - a production profile, an archive member, the
        working copy and whether it is uploaded, a parked server log."""
        lines = []
        unfinished = getattr(self.copy, "unfinished", None) if self.copy is not None else None
        if unfinished is not None:
            lines.append(SR.unfinished_text(unfinished))   # first: it is said once (L9)
        if self.production and self.local and not self.mount_reason:
            lines.append(tr("Production profile: read-only here. To change the database, take "
                            "the production flag off the profile (Connection Manager), or "
                            "export a copy (Database ▸ Export…) and work on that."))
        elif self.production:
            # a remote database stays read-only without the flag too (review 4, L8); so does
            # one on a mount, said by name (review 5, L10)
            lines.append(tr("Production profile: read-only here."))
            if self.mount_reason and not self.locked_reason:
                lines.append(SR.remote_lock_text(self.mount_reason))
        if self.locked_reason and (self.locked_reason != self.write_refused
                                   or not self.production):
            lines.append(self.locked_reason)
        elif self.write_refused and not self.production:
            lines.append(self.write_refused)       # why there is no switch (L3)
        if not self.local:
            if self.not_uploaded:
                lines.append(tr("Working on a copy of {path} – committed changes are NOT "
                                "uploaded yet (Upload).").format(
                                    path=SB.shown(self.remote_path)))
            else:
                lines.append(tr("Working on a copy of {path}.").format(
                    path=SB.shown(self.remote_path)))
        if self.immutable:
            lines.append(tr("Opened immutable (its folder takes no lock file): once another "
                            "program writes it, it is read anew."))
        if self._parked:
            lines.append(self._parked)
        if getattr(self, "empty_note", "") and self.read_only:
            lines.append(self.empty_note)
        if getattr(self, "_spilled", False) and self.pending:
            # (review 6, M1: memory is bounded; what that means is said)
            lines.append(tr("This change is larger than the memory kept for it ({size}): part "
                            "of it is in the file already. Until Commit or Revert, no other "
                            "program may replace the file – it would be damaged.").format(
                                size=human_bytes(SB.SPILL_BYTES)))
        warn = bool(self.not_uploaded or self._parked or self.production
                    or (getattr(self, "_spilled", False) and self.pending) or (
            self.copy is not None and getattr(self.copy, "unfinished", None) is not None))
        self.state_strip.setStyleSheet(
            "QLabel#axSqliteState { background: #b45309; color: #ffffff; border-radius: 3px; "
            "padding: 3px 8px; }" if warn else "QLabel#axSqliteState { padding: 1px 2px; }")
        self.state_strip.setText("\n".join(lines))

    @property
    def locked(self) -> bool:
        """Read-only with no way to switch: a production profile (M8), an
        archive member (N17)."""
        return bool(self.production or self.locked_reason)

    def _show_pending(self) -> None:
        count = self.pending
        held = tr("Other programs cannot write to the database while changes are pending: "
                  "this window holds its write lock until Commit or Revert. After a large "
                  "change they may not be able to read it either.") if self.local else tr(
                  "The changes are in the working copy; the file on the server is not locked.")
        if count:
            self.pending_label.set_full_text(tr_n(count, "{n} pending change",
                                                  "{n} pending changes"))
            self.pending_label.setStyleSheet(
                "QLabel#axSqlitePending { background: #1d4ed8; color: #ffffff; "
                "border-radius: 3px; padding: 2px 8px; font-weight: bold; }")
            self.pending_label.setToolTip(plain_tooltip(held))
        else:
            self.pending_label.set_full_text(tr("No pending changes"))
            self.pending_label.setStyleSheet("")
            self.pending_label.setToolTip("")
        for button in (self.commit_button, self.revert_button, self.commit_button2,
                       self.revert_button2, self.undo_button):
            button.setEnabled(bool(count))
        self.tabs.setTabText(self.tabs.indexOf(self.changes_page),
                             tr("Changes ({n})").format(n=count) if count else tr("Changes"))
        self.changes_note.setText(
            tr("Nothing waits: the file is as it was last committed.") if not count else tr(
                "These changes are in one open transaction. Nothing of them is in the "
                "database file's committed content until Commit; Revert drops them all."))
        # (what it means for other programs: the badge's and this note's tooltip - in a
        # low window the note would push the list away)
        self.changes_note.setToolTip(plain_tooltip(held) if count else "")

    def _show_busy(self) -> None:
        """The busy line: what runs, for how long, how far."""
        text, done, total = "", 0, 0
        if self._transfer_text:
            text, (done, total) = self._transfer_text, self._progress_box[0]
        elif self.link is not None:
            request = self.link.worker.current
            if request is not None and not request.background and request.started \
                    and time.monotonic() - request.started > BUSY_AFTER:
                seconds = time.monotonic() - request.started
                done, total, detail = request.progress
                text = (request.label or tr("Working…")) + " " + tr("{seconds} s").format(
                    seconds=format_decimal(seconds, 1))
                if detail:
                    text += " · " + detail
        busy = bool(text)
        if busy:
            if total > 0:
                self.busy_bar.setRange(0, 1000)
                self.busy_bar.setValue(min(1000, int(done * 1000 / total)))
                if self._transfer_text:
                    text += " " + tr("{done} of {total}").format(done=human_bytes(done),
                                                                total=human_bytes(total))
            else:
                self.busy_bar.setRange(0, 0)
            self.status.setText(text)
            self._busy_text = text
        elif getattr(self, "_busy_text", ""):
            # only what the busy line wrote itself: a result said meanwhile stays
            if self.status.text() == self._busy_text:
                self.status.setText("")
            self._busy_text = ""
        self.busy_bar.setVisible(busy)
        self.stop_button.setVisible(busy)

    def stop(self) -> None:
        """Stop what the busy line shows."""
        if self._transfer_text:
            self._job.cancel()
        elif self.link is not None:
            current = self.link.worker.current
            if self.may_stop(current):
                self.link.cancel(current)

    def _tab_changed(self, _index: int) -> None:
        page = self.tabs.currentWidget()
        if page is self.database_page:
            self.load_info()
        elif page is self.changes_page:
            self._load_changes()

    def _focus_goto(self) -> None:
        self.tabs.setCurrentWidget(self.data_page)
        if not self.goto_edit.isVisible() or not self.goto_edit.isEnabled():
            self._ask_goto()          # the field is in More: asked in a window of its own
            return
        self.goto_edit.setFocus()
        self.goto_edit.selectAll()

    def _ask_goto(self) -> None:
        if not self.goto_edit.isEnabled():
            self.grid._note(tr("Go to works for a table with a rowid or a one-column "
                               "primary key."))
            return
        text, ok = QInputDialog.getText(self, tr("Go to rowid"), tr(
            "Show the rows from this rowid (or primary key) on; empty: from the first row"),
            QLineEdit.EchoMode.Normal, self.goto_edit.text())
        if ok:
            self.goto_edit.setText(text)
            self.grid.go_to_key(text)

    def _focus_filter(self) -> None:
        if not self.schema_pane.isVisible():
            self.show_schema_list(True, chosen=True)     # Ctrl+F shows it first (M7)
        self.tree_filter.setFocus()
        self.tree_filter.selectAll()

    # -- changes ------------------------------------------------------------

    def _after_write(self) -> None:
        self._load_changes()

    def _changed(self) -> None:
        self._load_changes()

    def _script_changed(self) -> None:
        """A script changed the database: its tables may be others now."""
        self.tree_model.counts.clear()
        self.load_schema()
        if self.info is not None:
            self.grid.reload()

    def _load_changes(self) -> None:
        def done(value) -> None:
            changes, spilled = value
            self.pending = len(changes)
            if spilled != self._spilled:
                self._spilled = spilled
                self._show_state()
            self.changes_model.set_rows([
                [c.number, c.summary, "" if c.rows < 0 else format_count(c.rows), c.sql,
                 c.params] for c in changes])
            self._show_pending()

        self.submit(lambda session, _r: (list(session.changes), session.spilled), done)

    def commit(self) -> None:
        """Write the pending changes; a remote file is then uploaded."""
        # a change still on its way is committed too: the worker takes requests in turn
        # (Ctrl+S did nothing while one was queued - review 7, M1)
        if not self.changes_waiting or self.read_only:
            return

        def done(count: int) -> None:
            self._commit_over()
            if self._spilled:
                self._spilled = False
                self._show_state()
            self.pending = 0
            self.changes_model.set_rows([])
            self._show_pending()
            self.grid.model.forget_changes()
            # (a change still on its way that then failed left nothing: never "0 committed" -
            # review 8, U8)
            self.status.setText(tr_n(count, "{n} change committed.", "{n} changes committed.")
                                if count else tr("Nothing was committed: no change was "
                                                 "pending."))
            pane = self._source_pane() if self._source_pane is not None else None
            if self.local and pane is not None and not sip.isdeleted(pane):
                refresh = getattr(pane, "refresh_after_change", None)
                if callable(refresh):
                    refresh()
            self.load_info()
            if not self.local:
                self.not_uploaded = True
                self._show_mode()
                self.upload()

        def failed(exc: BaseException) -> None:
            if self._commit_over():
                return                      # the window was asked to close: it goes
            if isinstance(exc, SB.DatabaseLocked):
                again = QMessageBox.question(
                    self, tr("Database Is Locked"),
                    as_written(str(exc) + "\n\n" + tr(
                        "The changes are still pending. Try to commit again?")),
                    QMessageBox.StandardButton.Retry | QMessageBox.StandardButton.Cancel,
                    QMessageBox.StandardButton.Retry)
                if again == QMessageBox.StandardButton.Retry:
                    self.commit()
                return
            if isinstance(exc, SB.FileReplaced):
                self._file_replaced(exc)
                return
            self.fail(exc)
            if isinstance(exc, SB.TransactionLost):
                self._lost_changes(exc)
            self._load_changes()

        def work(session: SB.Session, _request):
            pending = list(session.changes)     # a failed COMMIT empties the list
            try:
                return session.commit()
            except SB.TransactionLost as exc:
                if not getattr(exc, "script", ""):
                    exc.script = SB.replay_script(pending)
                raise

        if self.submit(work, done, failed, label=tr("Committing…")) is not None:
            self._committing = True

    def _commit_over(self) -> bool:
        """A commit ended; True when the window was asked to close meanwhile
        (it closes now)."""
        self._committing = False
        if self._close_when_committed:
            self._close_when_committed = False
            QTimer.singleShot(0, self.close)
            return True
        return False

    def _file_replaced(self, exc: BaseException) -> None:
        """Commit (or SQLite, at a write) found the file replaced on disk:
        nothing was committed, nothing is done by itself - said once, with
        Save a Copy and Revert offered (review 4: no rescue machinery, no
        repeated boxes)."""
        box = QMessageBox(QMessageBox.Icon.Warning, tr("File Replaced"), as_written(str(exc)),
                          QMessageBox.StandardButton.NoButton, self)
        save = box.addButton(tr("Save a Copy…"), QMessageBox.ButtonRole.ActionRole)
        revert = box.addButton(tr("Revert"), QMessageBox.ButtonRole.DestructiveRole) \
            if self.pending else None
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(save)
        box.exec()
        clicked = box.clickedButton()
        box.deleteLater()
        if clicked is save:
            self.save_copy()
        elif revert is not None and clicked is revert:
            self._revert_now()

    def save_copy(self) -> None:
        """Database ▸ Save a Copy…: the database as this window shows it -
        its pending changes too - as a new file, made object by object on
        the worker (core.sqlite_transfer.rescue_copy); never over the open
        database itself."""
        qt_words_in_language()
        path, _filter = QFileDialog.getSaveFileName(
            self, tr("Save a Copy"), os.path.join(self._dialog_folder(),
                                                  self.file_name + ".copy.sqlite"),
            tr("SQLite databases (*.sqlite *.db);;All files (*)"))
        if not path:
            return
        own = self._own_paths()

        def work(session: SB.Session, request):
            return ST.save_copy(session, request, path, [session.path, *own])

        def done(result: dict) -> None:
            left = list(result.get("skipped") or [])
            rows = list(result.get("rows_skipped") or [])
            name = os.path.basename(path)
            if not left and not rows:
                self.status.setText(tr("Saved a copy as {file}.").format(file=name) + (
                    " " + tr("It holds the pending changes.") if self.pending else ""))
                return
            # never "saved" without what is missing (review 4, M2)
            parts = []
            if left:
                parts.append(tr("left out: {names}").format(
                    names=", ".join(SB.shown(n) for n in left[:20])))
            if rows:
                parts.append(tr("without their rows: {names}").format(
                    names=", ".join(SB.shown(n) for n in rows[:20])))
            text = tr("A copy was saved as {file}, but not all of it: {what}.").format(
                file=name, what="; ".join(parts))
            if result.get("collations"):
                # (review 7, M4: copied whole by SQLite's page copy once nothing waits)
                text += " " + tr("{names} use a collation of the program that made the "
                                 "database: commit or revert first – then Save a Copy copies "
                                 "the file page by page, whole.").format(
                                     names=", ".join(SB.shown(n) for n in result["collations"][:20]))
            self.status.setText(one_line(text))
            QMessageBox.warning(self, tr("Save a Copy"), as_written(text))

        self.submit(work, done, label=tr("Saving a copy…"))

    def _dialog_folder(self) -> str:
        """Where a file dialog starts: beside a local database, else the home
        folder - never the program's working folder (review 6, N6). (A path
        string only: nothing is looked at here.)"""
        if self.local and os.path.isabs(self.remote_path):
            return os.path.dirname(self.remote_path)
        return os.path.expanduser("~")

    def _own_paths(self) -> list[str]:
        """Local paths that are this window's database by another name: the
        file itself, and a remote file's path where it is a local one too (an
        MTP phone's mount) - an export never goes there (review 4, L7)."""
        paths = [self.remote_path] if self.local else []
        if not self.local:
            paths.append(self.remote_path)
            mount = getattr(self.backend, "_mount_dir", "")
            if isinstance(mount, str) and mount:
                paths.append(os.path.join(mount, self.remote_path.lstrip("/")))
        return paths

    def _lost_changes(self, exc: BaseException) -> None:
        """The pending changes are gone (SQLite rolled the transaction back -
        at Commit, at a write, at a read that ran out of memory): what they
        were goes into the SQL editor as a script, to be run again once the
        cause is gone (review 4, L5; review 8, A1). Once per error."""
        self.pending = 0
        self._script_changed()          # the rows are as they were last committed
        self._load_changes()
        script = getattr(exc, "script", "")
        if not script or getattr(exc, "offered", False):
            return
        exc.offered = True
        self.sql_tab.offer_script(script)
        self.tabs.setCurrentWidget(self.sql_tab)
        QMessageBox.information(self, tr("Changes Kept as a Script"), as_written(tr(
            "SQLite rolled the changes back, but what they were is in the SQL editor now, as "
            "a script. Once the cause is gone (room on the disk), run it and commit "
            "again.")))

    def revert(self) -> None:
        if not self.pending:
            return
        if not self.confirm(tr("Revert"), tr_n(
                self.pending, "Drop {n} pending change?", "Drop {n} pending changes?")
                + "\n\n" + tr("The database stays as it was last committed.")):
            return
        self._revert_now()

    def _revert_now(self) -> None:
        def done(_count: int) -> None:
            self.status.setText(tr("Reverted."))
            self._script_changed()
            self._load_changes()

        self.submit(lambda session, _r: session.rollback(), done, label=tr("Reverting…"))

    def undo_last(self) -> None:
        if not self.pending:
            return

        def done(change) -> None:
            if change is not None:
                self.status.setText(tr("Taken back: {change}").format(change=change.summary))
            self._script_changed()
            self._load_changes()

        self.submit(lambda session, _r: session.undo_last(), done, label=tr("Undoing…"))

    def toggle_read_only(self) -> None:
        """The switch beside the badge: reopen the file the other way."""
        if self.link is None or self.locked:
            return       # a production profile is read-only here, with no way around (M8)
        if self.changes_waiting:
            QMessageBox.information(self, tr("SQLite Browser"), tr(
                "Commit or revert the pending changes first.") if self.pending else tr(
                "A change is still being made: wait until it is done, then commit or revert "
                "it first."))
            return
        if self.read_only and self.write_refused:
            return
        if self.read_only:
            other = writable_window(self.backend, self.remote_path, but=self)
            if other is not None:
                QMessageBox.information(self, tr("SQLite Browser"), tr(
                    "This database is open for writing in another window already; that window "
                    "is brought to the front. One window writes a file at a time."))
                other.show()
                other.raise_()
                other.activateWindow()
                return
        self._open(self.local_path, read_only=not self.read_only)

    # -- remote: writing back ------------------------------------------------

    def upload(self) -> None:
        """Write the committed working copy back (see core.sqlite_remote)."""
        copy = self.copy
        if copy is None or self._transfer_text or self.production or not SR.WRITE_BACK_ENABLED:
            return          # a production profile's database is never written (M8); nor,
            # in this version, any remote one
        if self.pending:
            QMessageBox.information(self, tr("SQLite Browser"), tr(
                "Commit or revert the pending changes first."))
            return
        from ui.production_gate import confirm_production

        if not confirm_production(self, self.backend, tr("upload the database {name}").format(
                name=SB.shown(self.file_name))):
            return
        self._run_job(tr("Looking at the file on the server…"),
                      lambda _cancel, _report: copy.remote_state(), self._remote_looked)

    def _remote_looked(self, kind: str, state, _cancelled: bool) -> None:
        if kind != "done":
            from core.user_errors import describe

            self.fail(OSError(tr("Not uploaded: {error}").format(
                error=describe(state, self.remote_path))))
            return
        name = SB.shown(self.remote_path)
        if state.journal:
            QMessageBox.warning(self, tr("Not Uploaded"), as_written(tr(
                "A rollback journal lies beside {name} on the server: a program there is in "
                "the middle of writing the database, or stopped half way. Uploading now would "
                "let that journal overwrite parts of the new file.\n\nNothing was uploaded; "
                "your changes are kept in the working copy. Try Upload again later.").format(
                    name=name)))
            return
        remove_sidecars = False
        questions = []
        if state.missing:
            questions.append(tr("{name} is no longer on the server.").format(name=name))
        elif state.changed:
            questions.append(tr("{name} was changed on the server since it was downloaded. "
                                "Uploading replaces those changes with yours.").format(name=name))
        route = SR.upload_route(self.backend)
        if state.wal and route != "rename":
            QMessageBox.warning(self, tr("Not Uploaded"), as_written(tr(
                "A write-ahead log with content lies beside {name} on the server, and this "
                "connection cannot move it aside safely: written over in its place, the new "
                "file would get the old log's pages. Nothing was uploaded; your changes are "
                "kept in the working copy. Let the program that uses the database on the "
                "server finish its log (a checkpoint), then upload again.").format(name=name)))
            return
        if state.wal or state.stale_sidecars:
            remove_sidecars = route == "rename"
            if state.wal:
                questions.append(tr(
                    "A write-ahead log lies beside it on the server. If a program there still "
                    "has the database open, replacing the file corrupts what that program "
                    "sees. The new file is uploaded and checked first; then the log and its "
                    "index are renamed aside, the new file renamed into place, and the old "
                    "log removed. Whatever breaks off, the next look settles it."))
        if route == "in_place":
            # neither a rename nor an atomic put (TFTP): S3, Azure Blob and rsync are
            # atomic, and are not warned about (N15)
            questions.append(tr(
                "This connection can neither rename files nor replace one whole, so the "
                "upload is not atomic: the database on the server is written over in place, "
                "and an upload that breaks off leaves it damaged. Make sure nothing else uses "
                "it, and keep a copy."))
        if questions and not self.confirm(tr("Upload"), "\n\n".join(
                questions + [tr("Upload anyway?")])):
            self.status.setText(tr("Not uploaded: the committed changes are in the working "
                                   "copy."))
            return
        copy = self.copy
        dest = copy.snapshot_path()

        def snapshot(session: SB.Session, request):
            busy, _log, _done = session.checkpoint()
            if busy:
                raise SB.DatabaseLocked(tr("The working copy is busy."))
            problem = copy.local_clean()
            if problem:
                raise SB.BrowserError(problem)
            session.snapshot(dest, cancelled=request.is_cancelled, progress=request.report)
            return dest

        def snapped(path: str) -> None:
            box = self._progress_box

            def work(cancel, _report):
                def progress(done: int, total: int) -> None:
                    box[0] = (done, total)      # (a plain list: never the window itself)

                return copy.upload(path, cancelled=cancel, progress=progress,
                                   remove_sidecars=remove_sidecars)

            self._run_job(tr("Uploading {name}…").format(name=SB.shown(self.file_name)), work,
                          self._uploaded)

        self.submit(snapshot, snapped, label=tr("Preparing the upload…"))

    def _uploaded(self, kind: str, value, cancelled: bool) -> None:
        if kind != "done":
            if isinstance(value, SR.TransferStopped):
                self.status.setText(tr("Upload stopped: the committed changes are in the "
                                       "working copy."))
                return
            from core.user_errors import describe

            if isinstance(value, SR.UploadUnresolved):
                # what the server holds is not known: said, and kept in sight (N2)
                self._parked = str(value)
                self._show_state()
            self.fail(OSError(tr("Not uploaded: {error}\n\nThe committed changes are in the "
                                 "working copy; try Upload again.").format(
                error=str(value) if isinstance(value, OSError) and str(value)
                else describe(value, self.remote_path))))
            return
        self.not_uploaded = False
        self._parked = ""
        self._show_mode()
        self.status.setText(tr("Uploaded to {path}.").format(path=SB.shown(self.remote_path)))
        pane = self._source_pane() if self._source_pane is not None else None
        if pane is not None and not sip.isdeleted(pane):
            refresh = getattr(pane, "refresh_after_change", None)
            if callable(refresh):
                refresh()

    # -- rows and cells -----------------------------------------------------

    def open_cell(self, grid: DataGrid, index: QModelIndex) -> None:
        from ui.sqlite_dialogs import CellDialog

        if not index.isValid():
            return
        dialog = CellDialog(grid, index.row(), index.column(), self)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        dialog.setModal(True)
        dialog.show()

    def add_row(self, typed: dict | None = None) -> None:
        from ui.sqlite_dialogs import RowDialog

        info = self.info
        if info is None or self.read_only or not info.can_insert:
            return
        dialog = RowDialog(info, self, typed)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            values = dialog.values()

            def refused(exc: BaseException) -> None:
                # what was typed is offered again, with why it was refused (review 7, L10)
                self.fail(exc)
                if isinstance(exc, SB.Cancelled) or self.info is not info:
                    return
                if isinstance(exc, SB.TableChanged):
                    # offered again on the table described anew: with the old description
                    # every try was refused again (review 12, N12-L4)
                    def again() -> None:
                        if self.info is not None and self.info.name == info.name \
                                and not self._closing:
                            self.add_row(values)

                    self.grid.when_read(again)
                    self.load_schema()
                    return
                self.add_row(values)

            self.grid.insert_row(values, failed=refused, info=info)
        dialog.deleteLater()

    def choose_columns(self) -> None:
        from ui.sqlite_dialogs import ColumnsDialog

        info = self.info
        if info is None:
            return
        names = [c.name for c in info.columns if c.hidden != 1]
        dialog = ColumnsDialog(names, self.grid.window_columns, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.grid.set_columns(dialog.chosen())
        dialog.deleteLater()

    # -- structure ----------------------------------------------------------

    def _structure(self, work, label: str, select: tuple | None = None) -> None:
        def done(_change) -> None:
            self.tree_model.counts.clear()
            self.load_schema(select=select)

        self.write(work, done, label=label)

    def create_table(self) -> None:
        from ui.sqlite_dialogs import CreateTableDialog

        if self.read_only:
            return
        dialog = CreateTableDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            name, columns, options = dialog.name.text(), dialog.columns(), dialog.options()
            self._structure(lambda session, _r: session.create_table(name, columns, **options),
                            tr("Creating a table…"), ("table", name, name))
        dialog.deleteLater()

    def _ask_name(self, title: str, label: str, text: str = "") -> str | None:
        dialog = QInputDialog(self)
        dialog.setWindowTitle(title)
        dialog.setLabelText(label)
        dialog.setTextValue(text)
        for child in dialog.findChildren(QLabel):
            set_plain(child)
        ok = dialog.exec() == QDialog.DialogCode.Accepted
        value = dialog.textValue()
        dialog.deleteLater()
        return value if ok and value.strip() else None

    def rename_table(self) -> None:
        info = self.info
        if info is None or self.read_only:
            return
        new = self._ask_name(tr("Rename Table"), tr("New name of {table}:").format(
            table=SB.shown(info.name)), info.name)
        if new and new != info.name:
            old = info.name
            self._structure(lambda session, _r: session.rename_table(old, new),
                            tr("Renaming a table…"), ("table", new, new))

    def add_column(self) -> None:
        from ui.sqlite_dialogs import AddColumnDialog

        info = self.info
        if info is None or self.read_only:
            return
        dialog = AddColumnDialog(info.name, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            values, table = dialog.values(), info.name
            name = values.pop("name")
            decl = values.pop("decl")
            self._structure(lambda session, _r: session.add_column(table, name, decl, **values),
                            tr("Adding a column…"))
        dialog.deleteLater()

    def _current_column(self) -> str | None:
        info = self.info
        index = self.columns_view.currentIndex()
        if info is None or not index.isValid() or index.row() >= len(info.columns):
            QMessageBox.information(self, tr("SQLite Browser"),
                                    tr("Choose a column in the list first."))
            return None
        return info.columns[index.row()].name

    def rename_column(self) -> None:
        info = self.info
        column = self._current_column() if info is not None and not self.read_only else None
        if column is None:
            return
        new = self._ask_name(tr("Rename Column"), tr("New name of {column}:").format(
            column=SB.shown(column)), column)
        if new and new != column:
            table = info.name
            self._structure(lambda session, _r: session.rename_column(table, column, new),
                            tr("Renaming a column…"))

    def drop_column(self) -> None:
        info = self.info
        column = self._current_column() if info is not None and not self.read_only else None
        if column is None:
            return
        if not self.confirm(tr("Drop Column"), tr(
                "Drop the column {column} of {table} and everything stored in it?").format(
                    column=SB.shown(column), table=SB.shown(info.name))
                + "\n\n" + tr("It goes when you commit; Revert brings it back.")):
            return
        table = info.name
        self._structure(lambda session, _r: session.drop_column(table, column),
                        tr("Dropping a column…"))

    def create_index(self) -> None:
        from ui.sqlite_dialogs import CreateIndexDialog

        info = self.info
        if info is None or self.read_only:
            return
        dialog = CreateIndexDialog(info, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            values = dialog.values()
            self._structure(lambda session, _r: session.create_index(
                values["name"], values["table"], values["columns"], unique=values["unique"]),
                tr("Creating an index…"))
        dialog.deleteLater()

    def drop_selected(self) -> None:
        found = self._selected
        if found is None or self.read_only:
            return
        kind, name, _table = found
        words = {"table": tr("Drop the table {name} and all its rows?"),
                 "view": tr("Drop the view {name}?"),
                 "index": tr("Drop the index {name}?"),
                 "trigger": tr("Drop the trigger {name}?")}
        if not self.confirm(tr("Drop"), words[kind].format(name=SB.shown(name))
                            + "\n\n" + tr("It goes when you commit; Revert brings it back.")):
            return
        self._selected = None
        self._structure(lambda session, _r: session.drop_object(kind, name), tr("Dropping…"))

    # -- import and export --------------------------------------------------

    def import_csv(self) -> None:
        from ui.sqlite_dialogs import CsvImportDialog

        if self.read_only:
            return
        qt_words_in_language()
        path, _filter = QFileDialog.getOpenFileName(
            self, tr("Import CSV"), self._dialog_folder(), tr("CSV files (*.csv *.tsv *.txt);;All files (*)"))
        if not path:
            return
        dialog = CsvImportDialog(path, [n for n, _t in self.tree_model.groups[0]], self)
        accepted = dialog.exec() == QDialog.DialogCode.Accepted and dialog.preview is not None
        values = dialog.values() if accepted else None
        dialog.deleteLater()
        if values is None:
            return
        table = values["table"]
        if not table:
            QMessageBox.information(self, tr("Import CSV"), tr("The table needs a name."))
            return
        file_path = values.pop("path")

        def done(change: SB.Change) -> None:
            self.status.setText(change.summary)
            self.tree_model.counts.clear()
            self.load_schema(select=("table", table, table))

        self.write(lambda session, request: ST.import_csv(session, request, file_path, **values),
                   done, label=tr("Importing…"))

    def export(self) -> None:
        from ui.sqlite_dialogs import ExportDialog

        on_sql = self.tabs.currentWidget() is self.sql_tab and self.sql_tab.grid.sql is not None
        grid = self.sql_tab.grid if on_sql else self.grid
        info = None if on_sql else self.info
        has_rows = on_sql or (info is not None and not info.error)
        what = tr("The shown result") if on_sql else (
            tr("The table {name}").format(name=SB.shown(info.name)) if info is not None else "")
        dialog = ExportDialog(what, self, pending=self.pending, has_rows=has_rows)
        accepted = dialog.exec() == QDialog.DialogCode.Accepted
        values = dialog.values()
        dialog.deleteLater()
        if not accepted:
            return
        fmt = values["format"]
        base = "database" if values["scope"] == "dump" else (
            "result" if on_sql else info.name)
        safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in base)[:60] or "export"
        qt_words_in_language()
        path, _filter = QFileDialog.getSaveFileName(
            self, tr("Export"), os.path.join(self._dialog_folder(), f"{safe}.{fmt}"))
        if not path:
            return
        self.export_to(path, values, grid if has_rows else None, info)

    def export_to(self, path: str, values: dict, grid: DataGrid | None,
                  info: SB.TableInfo | None) -> None:
        """Write the export described by *values* to the local file *path* -
        never onto the open database (review 4, L7)."""
        own = self._own_paths()

        def guarded(work):
            def run(session: SB.Session, request):
                ST.refuse_own_file(path, [session.path, *own])
                ST.refuse_busy(path)       # nor another window's database (review 6, L1)
                return work(session, request)
            return run

        if values["scope"] == "dump":
            def dumped(result: dict) -> None:
                text = tr("Exported {tables} tables, {rows} rows to {file}.").format(
                    tables=result["tables"], rows=format_count(result["rows"]),
                    file=os.path.basename(path))
                if result["skipped"]:
                    text += " " + tr_n(len(result["skipped"]),
                                       "{n} virtual table was left out.",
                                       "{n} virtual tables were left out.")
                self.status.setText(text)

            self.submit(guarded(lambda session, request: ST.export_dump(session, request, path)),
                        dumped, label=tr("Exporting…"))
            return
        if info is not None:
            source = ST.ExportSource(info=info, filters=grid.active_filters(),
                                     order=list(grid.order), name=info.name)
        else:
            source = ST.ExportSource(sql=grid.sql, params=grid.params, name="result")
        fmt, delimiter, header = values["format"], values["delimiter"], values["header"]

        def done(count: int) -> None:
            self.status.setText(tr_n(count, "Exported {n} row to {file}.",
                                     "Exported {n} rows to {file}.",
                                     file=os.path.basename(path)))

        self.submit(guarded(lambda session, request: ST.export_rows(
            session, request, source, path, fmt, delimiter=delimiter, header=header)), done,
            label=tr("Exporting…"))

    # -- the Database tab ---------------------------------------------------

    def load_info(self) -> None:
        self.submit(lambda session, _r: session.database_info(), self._show_info,
                    label=tr("Reading the database…"))

    def _show_info(self, info: dict) -> None:
        labels = self.info_labels
        where = self.remote_path if self.local else tr("{remote} (a copy in {local})").format(
            remote=self.remote_path, local=info.get("path", ""))
        labels["file"].setText(one_line(where))
        size = info.get("file_size")
        labels["size"].setText("–" if size is None else human_bytes(size))
        labels["pages"].setText(tr("{count} pages of {size} bytes, {free} free").format(
            count=format_count(info.get("page_count") or 0), size=info.get("page_size") or 0,
            free=format_count(info.get("freelist_count") or 0)))
        labels["encoding"].setText(str(info.get("encoding") or "–"))
        labels["journal"].setText(str(info.get("journal_mode") or "–"))
        side = info.get("sidecars") or {}
        labels["wal"].setText(", ".join(
            f"{suffix} ({human_bytes(size)})" for suffix, size in side.items()) or tr("none"))
        pragmas = " · ".join(f"{name} {info.get(name)}" for name in (
            "user_version", "application_id", "schema_version"))
        labels["versions"].setText(pragmas)
        mode = tr("read-only") if info.get("read_only") else tr("read-write")
        if info.get("immutable"):
            mode += " · immutable"
        if info.get("in_transaction"):
            mode += " · " + tr("a transaction is open")
        labels["mode"].setText(mode)
        hard = info.get("hardening") or {}
        limits = hard.get("limits") or {}
        parts = [f"SQLite {hard.get('sqlite', '')}",
                 "trusted_schema " + str(hard.get("trusted_schema", "")),
                 tr("extensions off"),
                 tr("defensive mode on") if hard.get("defensive") else tr(
                     "defensive mode not available in this Python"),
                 tr("ATTACH refused"), "foreign_keys " + ("on" if info.get("foreign_keys")
                                                          else "off")]
        # whether a read's memory is watched: a SQLite built without memory statistics
        # cannot be (review 9, S-b) - said, not hidden
        parts.append(tr("reads stopped past {size} of memory").format(
            size=human_bytes(hard["memory_watch"])) if hard.get("memory_watch")
            else tr("memory of reads not watched (this SQLite keeps no memory statistics)"))
        if limits:
            parts.append(tr("limits: SQL {sql}, expression depth {depth}, trigger depth "
                            "{trigger}").format(
                sql=human_bytes(limits.get("sql_length", 0)), depth=limits.get("expr_depth"),
                trigger=limits.get("trigger_depth")))
        labels["protection"].setText(" · ".join(parts))
        backup = info.get("backup")
        labels["backup"].setText(
            one_line(backup) if backup else (
                tr("made before the first change, beside the file") if self.local
                and SS.backup_before_write() else tr("off") if self.local
                else tr("the file on the server stays as it is until an upload")))

    def run_check(self, kind: str) -> None:
        self.check_output.setPlainText(tr("Checking…"))

        def done(lines: list[str]) -> None:
            self.check_output.setPlainText(f"PRAGMA {kind}\n" + "\n".join(lines)[:200_000])

        def failed(exc: BaseException) -> None:
            self.check_output.setPlainText(f"PRAGMA {kind}\n{exc}")

        self.submit(lambda session, _r: session.check(kind), done, failed,
                    label=tr("Checking…"))

    # -- closing ------------------------------------------------------------

    def _may_close(self) -> bool:
        if self._closing:
            return True
        if self._committing:
            # never "Discard Them" while the changes are being written (review 5, M9)
            if self.confirm(tr("Commit Running"), tr(
                    "A commit is running: the changes are being written now. Close the window "
                    "when it is done?")):
                self._close_when_committed = True
            return False
        if self.sql_tab.has_unrun_script() and not self.confirm(tr("SQL Script Not Run"), tr(
                "The SQL editor holds a script that was not run. Closing the window loses "
                "it.") + "\n\n" + tr("Close and lose it?")):
            return False
        if self.changes_waiting:
            text = tr_n(self.pending, "{n} change of {name} is not committed.",
                        "{n} changes of {name} are not committed.",
                        name=SB.shown(self.file_name)) if self.pending else ""
            if self._unsettled:
                # (a change queued behind a slow read was lost without a word: M1)
                text = (text + " " + tr("A change is still being made; it is not committed "
                                        "either.")) if text else tr(
                    "A change of {name} is still being made; it is not committed.").format(
                        name=SB.shown(self.file_name))
            box = QMessageBox(QMessageBox.Icon.Question, tr("Pending Changes"), as_written(
                text),
                QMessageBox.StandardButton.NoButton, self)
            discard = box.addButton(tr("Discard Them"), QMessageBox.ButtonRole.DestructiveRole)
            cancel = box.addButton(QMessageBox.StandardButton.Cancel)
            box.setDefaultButton(cancel)
            box.exec()
            clicked = box.clickedButton()
            box.deleteLater()
            if clicked is not discard:
                return False
        if self.not_uploaded:
            if not self.confirm(tr("Not Uploaded"), tr(
                    "The committed changes are only in the working copy of {name}; they were "
                    "not uploaded. Closing the window removes the copy.").format(
                        name=SB.shown(self.remote_path)) + "\n\n" + tr("Close and lose them?")):
                return False
        return True

    def shutdown(self) -> None:
        """End the worker and remove the working copy (never waits on the
        GUI thread: the copy is removed by a thread once the worker let go)."""
        self._closing = True
        if self._shut:
            return
        self._shut = True
        self._busy_timer.stop()
        self._keep_alive.stop()
        self._job.abandon()
        for grid in self.findChildren(DataGrid):
            grid.drop_copy()                 # a copy still made never lands (N12-H1, L5)
        link, self.link = self.link, None
        copy, self.copy = self.copy, None
        # the thread below is handed the worker, never the link: no Qt object is touched
        # off the GUI thread (review 12, N12-H1's audit)
        worker = link.worker if link is not None else None
        if link is not None:
            link.close()
        unfinished = getattr(copy, "unfinished", None) if copy is not None else None
        if unfinished is not None:
            SR.mark_reported(unfinished)     # said once (review 4, L9)

        def finish() -> None:
            if worker is not None:
                worker.close(wait=30)
            if copy is not None:
                copy.cleanup()

        if link is not None or copy is not None:
            threading.Thread(target=finish, name="sqlite-browser-close", daemon=True).start()

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt
        """Escape, on the key only (review 4, H3; L11): in a field with text
        it empties the field; in the SQL editor it does nothing (the editor
        takes it); else it closes the window (reject)."""
        if event.key() == Qt.Key.Key_Escape and not event.modifiers():
            focus = QApplication.focusWidget()
            if isinstance(focus, QLineEdit) and self.isAncestorOf(focus) and focus.text() \
                    and not focus.isReadOnly():
                focus.clear()
                event.accept()
                return
        super().keyPressEvent(event)

    def reject(self) -> None:
        """The [x], Escape, the window manager's close: the window closes -
        after a question only when changes wait or a script was not run (R9).
        Nothing here looks at the focus (the [x] did nothing while the SQL
        editor had it: review 4, H3)."""
        if not self._closing:
            if not self._may_close():
                return
            self.shutdown()
        super().reject()

    def done(self, result: int) -> None:  # noqa: D401 - Qt override
        VW.save_window_state(self, STATE_NAME)
        super().done(result)

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt
        """The window manager's close: asked first (nothing is shut down
        before the answer), then always closed - never a window left on the
        screen without its worker (review 4, H3)."""
        if not self._closing and not self._may_close():
            event.ignore()
            return
        self.shutdown()
        event.accept()
        super().closeEvent(event)
        if self.isVisible():
            self.hide()


__all__ = ["RowsModel", "SchemaTreeModel", "SqliteBrowserWindow", "open_sqlite_browser"]
