"""Every extension found, switched on or off one by one, with the reason
when one cannot be loaded: :class:`ExtensionsPage` in Edit > Settings…
(Extensions > Manage Extensions… opens it), :class:`ExtensionsDialog` as a
dialog of its own."""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import QEvent, QObject, Qt, QTimer, QUrl
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core import desktop_open
from core import extensions as EX
from core.i18n import tr
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon
from ui.plain_text import plain_tooltip

_COLUMNS = ("On", "Name", "Version", "Source", "Description", "Status")

#: The extension's id on its row's first item: rows can be sorted, so a row
#: number says nothing about which extension it shows.
_ID_ROLE = Qt.ItemDataRole.UserRole + 1


class _OnItem(QTableWidgetItem):
    """The On column's tick, sorted by its state: ascending puts the
    extensions that are on first; equal states go by name."""

    def __lt__(self, other) -> bool:
        if not isinstance(other, _OnItem):
            return super().__lt__(other)
        mine = self.checkState() == Qt.CheckState.Checked
        theirs = other.checkState() == Qt.CheckState.Checked
        if mine != theirs:
            return mine and not theirs
        return (self.data(Qt.ItemDataRole.UserRole) or "").lower() < (
            other.data(Qt.ItemDataRole.UserRole) or ""
        ).lower()


class _VersionItem(QTableWidgetItem):
    """A version sorted as numbers: 1.10 after 1.9."""

    @staticmethod
    def _key(text: str):
        parts = []
        for piece in text.replace("-", ".").split("."):
            parts.append((0, int(piece), "") if piece.isdigit() else (1, 0, piece.lower()))
        return parts

    def __lt__(self, other) -> bool:
        if not isinstance(other, _VersionItem):
            return super().__lt__(other)
        return self._key(self.text()) < self._key(other.text())


class _TextItem(QTableWidgetItem):
    """Text sorted without regard to case."""

    def __lt__(self, other) -> bool:
        return self.text().casefold() < other.text().casefold()

#: Below this width of the table, Version and Source give their room to
#: the description (the details under the table show them): at the
#: Settings page's default size the description was squeezed to "ri".
NARROW_TABLE = 680
#: The columns that make way in a narrow table.
_NARROW_HIDDEN = (2, 3)


class _NarrowColumns(QObject):
    """Version and Source hidden while the table is narrow, shown again
    when it is wide enough; the description gets the room."""

    def __init__(self, table: QTableWidget) -> None:
        super().__init__(table)
        self._table = table
        table.installEventFilter(self)
        self.apply()

    def apply(self) -> None:
        narrow = 0 < self._table.width() < NARROW_TABLE
        header = self._table.horizontalHeader()
        for column in _NARROW_HIDDEN:
            if header.isSectionHidden(column) != narrow:
                header.setSectionHidden(column, narrow)

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt
        if obj is self._table and event.type() in (QEvent.Type.Resize, QEvent.Type.Show):
            self.apply()
        return False


WARNING = (
    "An extension is Python code that runs inside axross with your rights – "
    "it can read, change and send anything you can. Switch on only extensions "
    "you trust. Nothing of an extension runs while it is off."
)


class _ExtensionsForm:
    """The extension table with the warning, Open Extensions Folder and
    Reload. :class:`ExtensionsDialog` switches an extension at once;
    :class:`ExtensionsPage` (Edit > Settings…) keeps the switches until the
    Settings dialog saves, like every other setting there."""

    #: True: a tick switches the extension at once; False: on save().
    _immediate = True

    def _build_form(self, host, layout: QVBoxLayout) -> QHBoxLayout:
        """Build the form into *layout*; returns the button row."""
        self._host = host
        self._ids: list[str] = []
        self._filling = False
        #: ext id -> on/off chosen here and not yet applied (deferred mode).
        self._pending: dict[str, bool] = {}

        self._warning = QLabel(tr(WARNING))
        self._warning.setWordWrap(True)
        layout.addWidget(self._warning)
        self._blocked = QLabel(
            tr("The paranoid security mode is on: no extension is loaded.")
        )
        self._blocked.setStyleSheet("font-weight: bold;")
        layout.addWidget(self._blocked)

        self.table = QTableWidget(0, len(_COLUMNS))
        self.table.setHorizontalHeaderLabels([tr(c) for c in _COLUMNS])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        # A click on a column's header sorts by it, a second one the other
        # way round; by name at first.
        self.table.setSortingEnabled(True)
        self.table.horizontalHeader().setSortIndicatorShown(True)
        self.table.sortByColumn(1, Qt.SortOrder.AscendingOrder)
        from ui.column_fit import ColumnFitter

        # The description takes the free width; name, version and source
        # keep their content (a long description and status squeezed the
        # name to "…"); every divider stays draggable.
        self._columns = ColumnFitter(self.table, fill=4, keep=(1, 2, 3))
        self._narrow = _NarrowColumns(self.table)
        self.table.itemChanged.connect(self._on_item_changed)
        layout.addWidget(self.table, 1)
        # The chosen row in full: the description wraps here, with what the
        # extension adds and where (read from its source, never run).
        self._details = QLabel()
        self._details.setObjectName("axExtensionDetails")
        self._details.setWordWrap(True)
        self._details.setTextFormat(Qt.TextFormat.PlainText)
        self._details.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._infos: dict[str, EX.ExtensionInfo] = {}
        self.table.currentCellChanged.connect(lambda *_args: self._show_details())
        layout.addWidget(self._details)

        buttons = QHBoxLayout()
        folder_btn = QPushButton(tr("Open Extensions Folder"))
        # The desktop's file manager: this page sits in the modal Settings
        # dialog, so a pane behind it would not be seen.
        folder_btn.clicked.connect(lambda _checked=False: open_extensions_folder(self))
        reload_btn = QPushButton(tr("Reload"))
        reload_btn.clicked.connect(self._reload)
        buttons.addWidget(folder_btn)
        buttons.addWidget(reload_btn)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        self.refresh()
        return buttons

    # -- table ----------------------------------------------------------------
    def refresh(self) -> None:
        allowed = EX.extensions_allowed()
        self._blocked.setVisible(not allowed)
        from ui.extension_offers import shown

        enabled = EX.enabled_ids()
        infos = EX.discover()
        self._infos = {info.ext_id: info for info in infos}
        # The chosen extension and column stay chosen: the rows are built
        # anew after every tick, and the current row fell back to the first
        # (UX release review, M5).
        current = self.table.item(self.table.currentRow(), 0) \
            if self.table.currentRow() >= 0 else None
        keep_id = current.data(_ID_ROLE) if current is not None else None
        keep_column = max(0, self.table.currentColumn())
        self._filling = True
        # (rows filled unsorted, then sorted once by the column chosen -
        # sorting while filling moved rows under the items being set)
        header = self.table.horizontalHeader()
        sort_column, sort_order = header.sortIndicatorSection(), header.sortIndicatorOrder()
        self.table.setSortingEnabled(False)
        try:
            self.table.setRowCount(0)
            self._ids = []
            for info in infos:
                row = self.table.rowCount()
                self.table.insertRow(row)
                self._ids.append(info.ext_id)
                check = _OnItem()
                check.setData(_ID_ROLE, info.ext_id)
                check.setData(Qt.ItemDataRole.UserRole, shown(info.name))
                flags = Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsSelectable
                if allowed and not info.error:
                    flags |= Qt.ItemFlag.ItemIsEnabled
                check.setFlags(flags)
                on = self._pending.get(info.ext_id, info.ext_id in enabled)
                check.setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)
                self.table.setItem(row, 0, check)
                status = info.error or self._host.error(info.ext_id)
                if not status:
                    status = (
                        tr("loaded") if self._host.module(info.ext_id) is not None else tr("off")
                    )
                if info.ext_id in self._pending:
                    status = tr("switched on when saved") if on else tr("switched off when saved")
                # In the interface language where the catalogue has the
                # manifest's text (the bundled ones; UX release review, L4).
                cells = (shown(info.name), info.version, tr(info.source),
                         shown(info.description), status)
                for col, text in enumerate(cells, start=1):
                    item = _VersionItem(text) if col == 2 else _TextItem(text)
                    # Manifest text is the extension author's: shown as
                    # written, never as markup (ui.plain_text).
                    item.setToolTip(plain_tooltip(f"{info.path}\n{text}" if col == 1 else text))
                    self.table.setItem(row, col, item)
        finally:
            self.table.setSortingEnabled(True)
            self.table.sortByColumn(sort_column, sort_order)
            self._filling = False
        row = self.row_of(keep_id) if keep_id else -1
        if row >= 0:
            self.table.setCurrentCell(row, keep_column)
        elif self.table.rowCount():
            self.table.setCurrentCell(0, 1)
        self._show_details()

    def details_text(self) -> str:
        """What the details under the table say about the chosen row."""
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        info = self._infos.get(item.data(_ID_ROLE)) if item is not None else None
        if info is None:
            return tr("Choose an extension to read what it does.")
        from ui.extension_offers import shown

        status = self.table.item(row, 5).text() if self.table.item(row, 5) else ""
        lines = [" – ".join(p for p in (f"{shown(info.name)} {info.version}".strip(),
                                         tr(info.source), status) if p)]
        if info.description:
            lines.append(shown(info.description))
        where = {"dock": tr("a panel"), "menu": tr("an entry in the Extensions menu"),
                 "context": tr("a right-click entry")}
        tools = [f"{tr(t.label)} ({where.get(t.kind, t.kind)})" for t in info.tools]
        if tools:
            lines.append(tr("Adds: {tools}").format(tools=", ".join(tools)))
        return "\n".join(lines)

    def _show_details(self) -> None:
        details = getattr(self, "_details", None)
        if details is not None:
            details.setText(self.details_text())

    def _on_item_changed(self, item: QTableWidgetItem) -> None:
        if self._filling or item.column() != 0:
            return
        ext_id = item.data(_ID_ROLE)
        if not ext_id:
            return
        on = item.checkState() == Qt.CheckState.Checked
        if self._immediate:
            self._host.set_enabled(ext_id, on)
        elif on == (ext_id in EX.enabled_ids()):
            self._pending.pop(ext_id, None)  # back to what is stored
        else:
            self._pending[ext_id] = on
        # Not from inside the table's own signal: refresh() rebuilds the rows.
        QTimer.singleShot(0, self.refresh)

    def _reload(self) -> None:
        self._host.reload()
        self.refresh()

    # -- for tests ----------------------------------------------------------------
    def row_of(self, ext_id: str) -> int:
        """The row showing *ext_id* as the table is sorted now, or -1."""
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item is not None and item.data(_ID_ROLE) == ext_id:
                return row
        return -1

    def is_checked(self, row: int) -> bool:
        return self.table.item(row, 0).checkState() == Qt.CheckState.Checked

    def set_checked(self, row: int, on: bool) -> None:
        self.table.item(row, 0).setCheckState(
            Qt.CheckState.Checked if on else Qt.CheckState.Unchecked
        )

    def warning_text(self) -> str:
        return self._warning.text()


class ExtensionsPage(_ExtensionsForm, QWidget):
    """Edit > Settings… > Extensions (Extensions > Manage Extensions… opens
    it): the ticks are applied when the Settings dialog saves."""

    _immediate = False

    def __init__(self, host, parent=None) -> None:
        QWidget.__init__(self, parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self._build_form(host, layout)

    def pending(self) -> dict[str, bool]:
        return dict(self._pending)

    def is_dirty(self) -> bool:
        return bool(self._pending)

    def save(self) -> bool:
        """Switch the chosen extensions on or off (each is stored by the host)."""
        for ext_id, on in list(self._pending.items()):
            try:
                self._host.set_enabled(ext_id, on)
            except OSError as exc:
                QMessageBox.warning(self, tr("Extensions"), str(exc))
                return False
            del self._pending[ext_id]
        self.refresh()
        return True


class ExtensionsDialog(_ExtensionsForm, QDialog):
    """The extension table as a dialog of its own; a tick switches at once."""

    def __init__(self, host, parent=None) -> None:
        QDialog.__init__(self, parent)
        set_window_icon(self, "extensions")
        self.setWindowTitle(tr("Extensions"))
        self.resize(860, 420)
        layout = QVBoxLayout(self)
        buttons = self._build_form(host, layout)
        box = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        box.rejected.connect(self.reject)
        buttons.addWidget(box)
        add_close_corner(self)


def ensure_extensions_folder() -> Path:
    """The user's extension folder, created (owner only) when missing.
    Raises ``OSError`` when it cannot be."""
    folder = EX.extensions_dir()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return folder


def open_extensions_folder(parent: QWidget | None = None) -> bool:
    """Create the user's extension folder if needed and show it in the
    desktop's file manager; a failure is shown in a message box. Returns
    whether the file manager could be started."""
    try:
        folder = ensure_extensions_folder()
    except OSError as exc:
        QMessageBox.warning(
            parent,
            tr("Extensions"),
            tr("Could not create {folder}: {error}").format(
                folder=EX.extensions_dir(), error=exc.strerror or exc
            ),
        )
        return False
    if not desktop_open.open_url(QUrl.fromLocalFile(str(folder))):
        QMessageBox.warning(
            parent,
            tr("Extensions"),
            tr("Could not open {folder} in the desktop's file manager.").format(folder=folder),
        )
        return False
    return True


__all__ = [
    "ExtensionsDialog",
    "ExtensionsPage",
    "WARNING",
    "ensure_extensions_folder",
    "open_extensions_folder",
]
