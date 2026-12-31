"""Analyse App: the report of a local APK or IPA, in a window.

The file is read by a child process with limits (core.fetch_app.worker),
started from a background task: the window opens at once and says it is
working, Cancel kills the child, and a hostile file ends with a sentence,
never a hang. The report is shown as text (Markdown, every string of the
app escaped) and exported as JSON or Markdown.
"""

from __future__ import annotations

import logging
import os
import threading

from PyQt6 import sip
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
)

from core.fetch_app import service
from core.fetch_app.analyse import report as R
from core.i18n import tr, tr_n
from ui import background_task
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon
from ui.plain_text import as_written

log = logging.getLogger(__name__)

APP_SUFFIXES = (".apk", ".ipa")


def is_app_file(name: str) -> bool:
    return bool(name) and name.lower().endswith(APP_SUFFIXES)


class AnalysisDialog(QDialog):
    """One analysis: the report, with Export JSON / Markdown."""

    def __init__(self, parent, path: str, *, report: dict | None = None) -> None:
        super().__init__(parent)
        self.path = path
        self.report: dict | None = None
        self._cancel = threading.Event()
        self._task = None
        self.setObjectName("axAnalyseAppDialog")
        self.setWindowTitle(tr("Analyse App") + " – " + os.path.basename(path))
        self.resize(900, 500)
        set_window_icon(self, "download")
        layout = QVBoxLayout(self)
        add_close_corner(self)
        self.status = QLabel(self)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.view = QTextBrowser(self)
        self.view.setObjectName("axAnalyseAppView")
        self.view.setOpenLinks(False)
        self.view.setOpenExternalLinks(False)
        layout.addWidget(self.view, 1)
        buttons = QHBoxLayout()
        self.export_json = QPushButton(tr("Export &JSON…"), self)
        self.export_json.clicked.connect(lambda _c=False: self._export("json"))
        self.export_md = QPushButton(tr("Export &Markdown…"), self)
        self.export_md.clicked.connect(lambda _c=False: self._export("md"))
        self.close_button = QPushButton(tr("&Close"), self)
        self.close_button.clicked.connect(self.close)
        for b in (self.export_json, self.export_md):
            b.setEnabled(False)
            buttons.addWidget(b)
        buttons.addStretch(1)
        buttons.addWidget(self.close_button)
        layout.addLayout(buttons)
        if report is not None:
            self._show(report)
        else:
            self.start()

    def start(self) -> None:
        self.status.setText(as_written(tr("Reading {name} in a separate process with limits…")
                                       .format(name=os.path.basename(self.path))))
        self._cancel.clear()
        path, cancel = self.path, self._cancel
        def cancelled() -> None:
            cancel.set()
            if not sip.isdeleted(self):
                self.status.setText(tr("Cancelled."))

        self._task = background_task.start(
            self, lambda: service.analyse(path, cancel=cancel), self._show,
            text=tr("Analysing the app…"), failed=self._failed, on_cancel=cancelled)

    def _show(self, report) -> None:
        self.report = report
        self.view.setMarkdown(R.to_markdown(report))
        self.status.setText(as_written(tr_n(
            len(report.get("findings", [])), "Analysis of {name}: {n} finding.",
            "Analysis of {name}: {n} findings.", name=os.path.basename(self.path))))
        self.export_json.setEnabled(True)
        self.export_md.setEnabled(True)

    def _failed(self, exc: BaseException) -> None:
        log.info("analyse app failed: %s", exc)
        self.view.setPlainText("")
        self.status.setText(as_written(tr("The file cannot be analysed: {why}").format(why=str(exc))))

    def _export(self, kind: str) -> None:
        if self.report is None:
            return
        base = os.path.splitext(os.path.basename(self.path))[0] + (".analysis.json" if kind == "json"
                                                                    else ".analysis.md")
        target, _filter = QFileDialog.getSaveFileName(self, tr("Export the report"), base)
        if not target:
            return
        text = R.to_json(self.report) if kind == "json" else R.to_markdown(self.report)
        try:
            from core.fetch_app.layout import write_private

            write_private(target, text.encode("utf-8"))
        except OSError as exc:
            QMessageBox.warning(self, tr("Export the report"),
                                as_written(tr("The report cannot be written: {why}").format(
                                    why=exc.strerror or str(exc))))

    def closeEvent(self, event) -> None:  # noqa: N802
        self._cancel.set()
        super().closeEvent(event)


def open_analysis(parent, path: str) -> AnalysisDialog:
    """The Analyse App window for the local file *path* (kept alive by its parent)."""
    dialog = AnalysisDialog(parent, path)
    dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    dialog.show()
    return dialog
