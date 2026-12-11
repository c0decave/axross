"""The failed transfers of the Transfers dock, as a list of their own.

A copy of 100,000 files with 1,688 failures spread their rows over the
whole transfer table: the user could neither see them together nor keep
them. This dialog lists them - file, source, destination, error - in a
table over a model (thousands of rows cost nothing to show), and copies
or saves them as tab-separated text. Saving runs off the GUI thread: the
chosen folder may be on a slow mount.
"""

from __future__ import annotations

import csv
import io
import logging
import threading

from PyQt6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTableView,
    QVBoxLayout,
)

from core.i18n import format_count, tr, tr_n
from core.thread_relay import GuiCall
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon

log = logging.getLogger(__name__)

#: (header, what of a job) per column.
COLUMNS = (
    ("File", lambda job: job.filename),
    ("Source", lambda job: job.source_path),
    ("Destination", lambda job: job.dest_path),
    ("Error", lambda job: job.error_message or ""),
)


class FailedJobsModel(QAbstractTableModel):
    """A fixed snapshot of failed jobs: the rows are their texts, read once."""

    def __init__(self, jobs, parent=None) -> None:
        super().__init__(parent)
        self._rows = [tuple(str(get(job) or "") for _name, get in COLUMNS) for job in jobs]

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802 - Qt
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802 - Qt
        return 0 if parent.isValid() else len(COLUMNS)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            return self._rows[index.row()][index.column()]
        return None

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return tr(COLUMNS[section][0])
        return None

    def rows(self) -> list[tuple[str, ...]]:
        return list(self._rows)


#: What makes a spreadsheet take a cell for a formula (OWASP's list): a
#: field starting so - a remote file name "=HYPERLINK(...)" - gets a "'".
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _cell(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def errors_text(rows) -> str:
    """*rows* as tab-separated text with a header line (opens in a
    spreadsheet; a tab or line break inside a field is quoted, a field that
    a spreadsheet would take for a formula begins with "'")."""
    out = io.StringIO()
    writer = csv.writer(out, delimiter="\t", lineterminator="\n")
    writer.writerow([tr(name) for name, _get in COLUMNS])
    writer.writerows([_cell(value) for value in row] for row in rows)
    return out.getvalue()


class TransferErrorsDialog(QDialog):
    """See the module docstring."""

    def __init__(self, jobs, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Failed Transfers"))
        set_window_icon(self, "download")  # (the Transfers panel's)
        self.resize(900, 420)
        self.model = FailedJobsModel(jobs, self)
        layout = QVBoxLayout(self)
        count = self.model.rowCount()
        self.summary = QLabel(tr_n(count, "{count} transfer failed:", "{count} transfers failed:",
                                   count=format_count(count)))
        layout.addWidget(self.summary)
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setWordWrap(False)
        layout.addWidget(self.table, stretch=1)
        self.status = QLabel("")
        self.status.setProperty("role", "muted")
        layout.addWidget(self.status)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        self.copy_button = QPushButton(tr("Copy All"))
        self.copy_button.clicked.connect(self.copy_all)
        self.save_button = QPushButton(tr("Save As…"))
        self.save_button.clicked.connect(self.ask_save)
        close = QPushButton(tr("Close"))
        close.clicked.connect(self.close)
        for button in (self.copy_button, self.save_button, close):
            buttons.addWidget(button)
        layout.addLayout(buttons)
        self.copy_button.setEnabled(bool(count))
        self.save_button.setEnabled(bool(count))
        add_close_corner(self)
        self._saved = GuiCall(self._on_saved)

    def text(self) -> str:
        return errors_text(self.model.rows())

    def copy_all(self) -> None:
        QApplication.clipboard().setText(self.text())
        self.status.setText(tr("Copied to the clipboard."))

    def ask_save(self) -> None:
        path, _filter = QFileDialog.getSaveFileName(
            self, tr("Save the Failed Transfers"), "failed-transfers.tsv",
            tr("Tab-separated text (*.tsv *.txt)"))
        if path:
            self.save(path)

    def save(self, path: str) -> threading.Thread:
        """Write the list to *path* on a thread of its own; the status line
        says when it is there (or why not)."""
        text = self.text()
        self.save_button.setEnabled(False)
        self.status.setText(tr("Saving…"))
        saved = self._saved

        def run() -> None:
            try:
                with open(path, "w", encoding="utf-8", newline="") as fh:
                    fh.write(text)
            except OSError as exc:
                saved(path, str(exc))
                return
            saved(path, "")

        thread = threading.Thread(target=run, name="axross-save-transfer-errors", daemon=True)
        thread.start()
        return thread

    def _on_saved(self, path: str, error: str) -> None:
        self.save_button.setEnabled(True)
        if error:
            log.warning("Could not save the failed transfers to %s: %s", path, error)
            self.status.setText(tr("Not saved: {error}").format(error=error))
        else:
            self.status.setText(tr("Saved to {path}").format(path=path))
