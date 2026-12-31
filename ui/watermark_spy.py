"""Watermark Spy window: findings per file, grouped by kind (docs/WATERMARK-SPY.md).

Opened from the pane's right-click menu (More ▸ Metadata ▸ Watermark
Spy…) or Tools ▸ Watermark Spy… for the selection or the folder. One row
per file (its worst severity and the number of findings), below it the
categories, below those the findings: severity, confidence, where. The
pane below the list shows the selected finding in full, as plain text.

* Scans, the cleaned copy and the online check run on a
  :class:`~ui.scan_job.ScanJob` (progress, Cancel); the window never
  blocks. Each file is parsed in a killable child (core.watermark.worker).
* **Show** opens the file at the finding: a PDF page in the media viewer,
  a byte offset in the hex viewer (the pane does it: :attr:`open_at`).
* **Make a Cleaned Copy…** asks first, naming the copy; the result lists
  what was removed and what remains.
* **Check Certificate Online…** asks first for that file, naming the host;
  nothing goes online without that yes.
* Export as JSON or Markdown.
"""

from __future__ import annotations

import logging
import re

from PyQt6.QtCore import QEvent, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QToolTip,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.i18n import tr, tr_n
from core.watermark import model as M
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon
from ui.scan_job import BusyStrip, ScanJob, shorten

log = logging.getLogger("ui.watermark_spy")

SEVERITY_TEXT = {M.INFO: "info", M.LOW: "low", M.MEDIUM: "medium", M.HIGH: "high"}
CATEGORY_TEXT = {
    M.OVERLAY: "Visible watermarks and overlays",
    M.TRACKING: "Tracking fingerprints",
    M.PROVENANCE: "Provenance and AI marks",
    M.STEGO: "Hidden data (heuristic)",
}
HEURISTIC_NOTE = ("Heuristic: noise, editing and compression can cause this; a careful "
                  "embedding can hide from it.")
_ROLE = Qt.ItemDataRole.UserRole
#: Finding rows the tree shows at most (a big folder could make millions; the
#: GUI thread lays out every row). The export has them all.
MAX_TREE_FINDINGS = 20_000


def _plain(text: str) -> str:
    """*text* as a tooltip Qt shows verbatim: a file's words are never markup
    (an ``<img src=...>`` in evidence made Qt open that path on the GUI thread)."""
    return Qt.convertFromPlainText(text) if text else ""


def question_box(parent, title: str, text: str, checkbox: str = "") -> QMessageBox:
    """A Yes / No question whose text is plain text (file names are anyone's:
    ``a<br><!--.jpg`` blanked the rest of a rich-text question); *checkbox*
    adds an opt-in box below it, off."""
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Question)
    box.setWindowTitle(title)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(text)
    box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
    box.setDefaultButton(QMessageBox.StandardButton.No)
    if checkbox:
        box.setCheckBox(QCheckBox(checkbox, box))
    return box


def _run_box(box: QMessageBox) -> bool:
    """Whether the user said Yes (tests replace this)."""
    return box.exec() == QMessageBox.StandardButton.Yes


def warn(parent, title: str, text: str) -> None:
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Warning)
    box.setWindowTitle(title)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(text)
    _run_box(box)


PROVENANCE_CHOICE = "Also remove provenance (C2PA)"
PROVENANCE_NOTE = ("Content Credentials (C2PA) are kept by default: they can prove where a "
                   "picture, video or PDF comes from, and removing them removes that proof. "
                   "Keeping them can identify the creator or the device. Once anything else is "
                   "removed from the copy, a validator will report the kept credentials as no "
                   "longer matching the file.")


def ask_clean(parent, report: M.FileReport) -> tuple[bool, bool]:
    """``(write the copy?, also remove C2PA?)`` for *report*'s file."""
    from core.metadata_tools import clean_copy_name

    c2pa = any(f.kind.startswith("c2pa.") for f in report.findings)
    text = (tr("Write a copy of {name} without its identifying metadata as {copy}?").format(
                name=report.name, copy=clean_copy_name(report.name))
            + "\n\n" + tr("The original is not changed. Visible watermarks, hidden text, "
                           "comments, deleted text of tracked changes and anything else in the "
                           "content stay in the copy; the result lists what was removed and what "
                           "remains.")
            + ("\n\n" + tr(PROVENANCE_NOTE) if c2pa else ""))
    box = question_box(parent, tr("Make a Cleaned Copy"), text,
                       tr(PROVENANCE_CHOICE) if c2pa else "")
    yes = _run_box(box)
    return yes, bool(yes and box.checkBox() is not None and box.checkBox().isChecked())


def ask_online(parent, report: M.FileReport) -> bool:
    """Consent for the online certificate check of this one file."""
    from core.watermark import online as ON

    text = (tr("Check the C2PA signer of {name} against the C2PA trust list?").format(
                name=report.name)
            + "\n\n" + tr("This connects to {host}.").format(host=ON.HOST) + "\n"
            + tr("Two public files are downloaded from {host}; nothing from the file is sent. "
                 "The server sees your address and the time.").format(host=ON.HOST))
    return _run_box(question_box(parent, tr("Check Certificate Online"), text))


_INVISIBLE_TITLE = re.compile(r"^(\d+) x invisible character (.+)\Z")


def tr_title(title: str) -> str:
    """A finding's title translated: whole, or its fixed start with the
    file-specific rest (counts, pages, names) kept - "Watermark-like text
    (rotated; 4 of 4 pages)" is the entry "Watermark-like text" + detail."""
    done = tr(title)
    if done != title:
        return done
    m = _INVISIBLE_TITLE.match(title)
    if m:
        return tr("{n} x invisible character {what}").format(n=m.group(1), what=m.group(2))
    cuts = sorted({i for sep in (" (", " - ", " – ", ": ") for i in _positions(title, sep)},
                  reverse=True)
    for i in cuts:
        base = title[:i]
        if tr(base) != base:
            return tr(base) + title[i:]
    return title


def _positions(text: str, sep: str) -> list[int]:
    out, i = [], text.find(sep)
    while i > 0 and len(out) < 8:
        out.append(i)
        i = text.find(sep, i + 1)
    return out


def summary_text(result) -> str:
    """The cleaned copy's one-line result, translated (the count by tr_n)."""
    left = result.left()
    if not result.error and not (result.unverified or result.notes) and left:
        remains = any(f.severity != M.INFO for f in result.remains)
        new = any(f.severity != M.INFO for f in result.new)
        if remains and new:
            return tr_n(len(left),
                        "The copy still holds {n} finding that can identify a person, a device "
                        "or a copy: see \"Remains in the copy\" and \"New in the copy\".",
                        "The copy still holds {n} findings that can identify a person, a device "
                        "or a copy: see \"Remains in the copy\" and \"New in the copy\".")
        if new:
            return tr_n(len(left),
                        "The copy still holds {n} finding that can identify a person, a device "
                        "or a copy: see \"New in the copy\".",
                        "The copy still holds {n} findings that can identify a person, a device "
                        "or a copy: see \"New in the copy\".")
        return tr_n(len(left),
                    "The copy still holds {n} finding that can identify a person, a device "
                    "or a copy: see \"Remains in the copy\".",
                    "The copy still holds {n} findings that can identify a person, a device "
                    "or a copy: see \"Remains in the copy\".")
    return tr(result.summary())


def finding_text(f: M.Finding) -> str:
    lines = [tr_title(f.title), "",
             tr("Kind: {kind}").format(kind=f.kind),
             tr("Category: {category}").format(category=tr(CATEGORY_TEXT[f.category])),
             tr("Severity: {severity}").format(severity=tr(SEVERITY_TEXT[f.severity])),
             tr("Confidence: {percent}%").format(percent=round(f.confidence * 100))]
    if f.where():
        lines.append(tr("Where: {where}").format(where=f.where()))
    if f.evidence:
        lines += ["", tr("Evidence:"), f.evidence]
    lines.append("")
    if f.heuristic:
        lines.append(tr(HEURISTIC_NOTE))
    if f.kind.startswith("c2pa."):
        lines.append(tr("A cleaned copy keeps it unless \"{choice}\" is chosen.").format(
            choice=tr(PROVENANCE_CHOICE)))
    else:
        lines.append(tr("A cleaned copy removes it (metadata).") if f.removable
                     else tr("A cleaned copy keeps it (content)."))
    return "\n".join(lines)


#: Findings a cleaned-copy result lists per section before "and N more".
MAX_RESULT_ITEMS = 30


def clean_result_text(result) -> str:
    """The cleaned copy's result as plain text: where it went, whether the
    rescan found anything identifying, C2PA (only when the file had it),
    then removed / remains / new / not confirmed, each ``title: evidence``."""
    def listed(findings) -> list[str]:
        lines = [f"– {tr_title(f.title)}: {f.evidence}" if f.evidence
                 else f"– {tr_title(f.title)}"
                 for f in findings[:MAX_RESULT_ITEMS]]
        if len(findings) > MAX_RESULT_ITEMS:
            lines.append(tr("… and {n} more (Export lists them all)").format(
                n=len(findings) - MAX_RESULT_ITEMS))
        return lines or [tr("(none)")]

    if result.error:
        return tr("No cleaned copy: {error}").format(error=result.error)
    lines = [tr("Written: {path}").format(path=result.output), tr(result.original_text()),
             "", summary_text(result)]
    if result.c2pa_present:
        lines.append(tr("C2PA Content Credentials: removed (as asked).")
                     if result.provenance == "removed"
                     else tr("C2PA Content Credentials: kept (the default)."))
        if result.provenance == "kept" and (result.removed or result.steps):
            lines.append(tr("Kept Content Credentials no longer match this copy (its other "
                            "metadata changed); a validator will report them as invalid."))
    lines += ["", tr("Removed:")] + listed(result.removed)
    lines += ["", tr("Remains in the copy:")] + listed(result.remains)
    if result.new:
        lines += ["", tr("New in the copy:")] + listed(result.new)
    if result.unverified or result.notes:
        lines += ["", tr("Not confirmed (removed or not: the copy's rescan cannot say):")]
        lines += listed(result.unverified) if result.unverified else []
        lines += [tr("Why: {reason}").format(reason=n) for n in result.notes]
    return "\n".join(lines)


class WatermarkSpyDialog(QDialog):
    """Scan files and folders for watermarks, fingerprints and provenance."""

    #: (path, page 1-based or 0, byte offset or -1 - 64-bit: a file past 2 GiB): show it there.
    open_at = pyqtSignal(str, int, "qlonglong")
    #: A cleaned copy was written (the pane refreshes its listing).
    changed = pyqtSignal()

    def __init__(self, backend, targets: list[tuple[str, bool]], *, recursive: bool = False,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        set_window_icon(self, "shield")
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self._backend = backend
        self._targets = list(targets)
        self._reports: list[M.FileReport] = []
        self._cleaned: list = []
        self._notes: list[str] = []
        self._phase = ""
        self._closed = False
        self._first_done = False
        self._hidden_rows = 0
        label = self._targets[0][0] if len(self._targets) == 1 else tr("{n} items").format(
            n=len(self._targets))
        self.setWindowTitle(tr("Watermark Spy") + f" — {label}")
        self.resize(940, 540)  # fits 1024 x 600

        root = QVBoxLayout(self)
        add_close_corner(self)
        top = QHBoxLayout()
        self.recursive_box = QCheckBox(tr("Include subfolders"))
        self.recursive_box.setChecked(recursive)
        self.recursive_box.setVisible(any(d for _p, d in self._targets))
        self.recursive_box.toggled.connect(self._recursive_toggled)
        top.addWidget(self.recursive_box)
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText(tr("Filter…"))
        self.filter_edit.setAccessibleName(tr("Filter findings"))
        self.filter_edit.setClearButtonEnabled(True)
        self.filter_edit.textChanged.connect(self._apply_filter)
        top.addWidget(self.filter_edit, stretch=1)
        from core.watermark import quick

        self.badge_box = QCheckBox(tr("Badge in the info card"))
        self.badge_box.setToolTip(tr("Resting the mouse on a picture or PDF shows a Provenance "
                                     "row when a quick check finds C2PA or AI marks (local "
                                     "files only, not on network folders)"))
        self.badge_box.setChecked(quick.enabled())
        self.badge_box.toggled.connect(self._badge_toggled)
        top.addWidget(self.badge_box)
        root.addLayout(top)

        split = QSplitter(Qt.Orientation.Vertical, self)
        self.tree = QTreeWidget(split)
        self.tree.setHeaderLabels([tr("Finding"), tr("Severity"), tr("Confidence"), tr("Where")])
        self.tree.setAccessibleName(tr("Watermark Spy findings"))
        self.tree.setColumnWidth(0, 460)
        self.tree.setColumnWidth(1, 90)
        self.tree.setColumnWidth(2, 90)
        self.tree.currentItemChanged.connect(self._current_changed)
        self.tree.itemActivated.connect(lambda _i, _c: self.show_location())
        # Finding rows get their tooltip when asked (row_tooltip): set on
        # 20 000 rows it cost most of the fill on the GUI thread.
        self.tree.viewport().installEventFilter(self)
        self.details = QPlainTextEdit(split)
        self.details.setReadOnly(True)
        self.details.setAccessibleName(tr("Finding details"))
        self.details.setPlaceholderText(tr("Select a finding to see its evidence."))
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 1)
        root.addWidget(split, stretch=1)

        self.status_label = QLabel("")
        # Plain text: file names, paths and errors are the file's words.
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setProperty("role", "muted")
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)
        self.job = ScanJob(self, formatter=self._progress_text)
        self.job.finished.connect(self._on_finished)
        self.busy = BusyStrip(self.job, self, cancel_text=tr("Cancel"))
        root.addWidget(self.busy)

        buttons = QHBoxLayout()
        self.show_button = QPushButton(tr("Show"))
        self.show_button.setToolTip(tr("Open the file at the finding: a PDF page, or the byte "
                                       "offset in the hex viewer"))
        self.show_button.clicked.connect(self.show_location)
        buttons.addWidget(self.show_button)
        self.json_button = QPushButton(tr("Export JSON…"))
        self.json_button.clicked.connect(lambda: self.export("json"))
        buttons.addWidget(self.json_button)
        self.md_button = QPushButton(tr("Export Markdown…"))
        self.md_button.clicked.connect(lambda: self.export("markdown"))
        buttons.addWidget(self.md_button)
        buttons.addStretch(1)
        self.online_button = QPushButton(tr("Check Certificate Online…"))
        self.online_button.setToolTip(tr("Asks first; then checks the C2PA signer against the "
                                         "C2PA trust list"))
        self.online_button.clicked.connect(self.check_online)
        buttons.addWidget(self.online_button)
        self.clean_button = QPushButton(tr("Make a Cleaned Copy…"))
        self.clean_button.setToolTip(tr("A copy without identifying metadata next to the "
                                        "original; the original is not changed"))
        self.clean_button.clicked.connect(self.make_clean_copy)
        buttons.addWidget(self.clean_button)
        close = QPushButton(tr("Close"))
        close.clicked.connect(self.close)
        buttons.addWidget(close)
        root.addLayout(buttons)
        self._update_buttons()

    # -- state for callers and tests --------------------------------------------------
    @property
    def idle(self) -> bool:
        return self._first_done and not self.job.running

    def reports(self) -> list[M.FileReport]:
        return list(self._reports)

    def cleaned(self) -> list:
        return list(self._cleaned)

    # -- scanning ------------------------------------------------------------------------
    @staticmethod
    def _progress_text(state: dict) -> str:
        if state.get("indexed"):
            return tr("Scanning {done} of {total} – {path}").format(
                done=state["scanned"] + 1, total=state["indexed"], path=shorten(state["path"]))
        return tr("Looking for files… {path}").format(path=shorten(state.get("path", "")))

    def start(self) -> None:
        from core.watermark import worker as W

        backend, targets = self._backend, list(self._targets)
        recursive = self.recursive_box.isChecked()

        def work(cancel, progress):
            return W.scan_targets(backend, targets, recursive=recursive, cancel=cancel,
                                  progress=lambda done, total, path: progress(done, total, path))

        self._phase = "scan"
        self.job.start(work, replace=True)
        self._update_buttons()

    def _recursive_toggled(self, _checked: bool) -> None:
        # (the box is off while a cleaned copy or an online check runs:
        # a rescan would drop their result)
        if self._phase in ("", "scan"):
            self.start()

    def _on_finished(self, kind: str, value, cancelled: bool) -> None:
        phase, self._phase = self._phase, ""
        if self._closed:
            return
        self._first_done = True
        if kind != "done":
            log.warning("watermark spy %s failed: %r", phase, value)
            self.status_label.setText(tr("Failed: {error}").format(error=value))
        elif phase == "scan":
            self._reports, self._notes = value
            self._fill()
            self._status(cancelled)
        elif phase == "clean":
            self._clean_done(value)
        elif phase == "online":
            self._online_done(value)
        self._update_buttons()

    def _status(self, cancelled: bool = False) -> None:
        findings = sum(len(r.findings) for r in self._reports)
        parts = [tr_n(len(self._reports), "{n} file", "{n} files"),
                 tr_n(findings, "{n} finding", "{n} findings")]
        failed = sum(1 for r in self._reports if r.error)
        if failed:
            parts.append(tr_n(failed, "{n} not read", "{n} not read"))
        partial = sum(1 for r in self._reports if not r.error and (r.truncated or r.incomplete))
        if partial:
            parts.append(tr_n(partial, "{n} scanned incompletely", "{n} scanned incompletely"))
        if self._hidden_rows:
            parts.append(tr_n(self._hidden_rows, "{n} more finding not shown; Export has them all",
                              "{n} more findings not shown; Export has them all"))
        if cancelled:
            parts.append(tr("cancelled"))
        text = ", ".join(parts)
        self.status_label.setText(text)
        self.status_label.setToolTip(_plain("\n".join(self._notes)))

    # -- the tree -------------------------------------------------------------------------
    def _fill(self) -> None:
        self.tree.setUpdatesEnabled(False)
        try:
            self._fill_rows()
        finally:
            self.tree.setUpdatesEnabled(True)
        self._apply_filter(self.filter_edit.text())

    def _fill_rows(self) -> None:
        self.tree.clear()
        self._hidden_rows = 0
        shown = 0
        cleaned_of: dict[str, list[int]] = {}
        for k, result in enumerate(self._cleaned):
            cleaned_of.setdefault(result.path, []).append(k)
        for index, report in enumerate(self._reports):
            worst = report.worst()
            # Positions by identity: findings.index() was quadratic per file.
            position = {id(f): n for n, f in enumerate(report.findings)}
            partial = not report.error and (report.truncated or report.incomplete)
            top = QTreeWidgetItem([
                report.name + ("  — " + report.error if report.error else "")
                + ("  — " + tr("incomplete") if partial else ""),
                tr(SEVERITY_TEXT[worst]) if worst else "",
                tr_n(len(report.findings), "{n} finding", "{n} findings"),
                report.path,
            ])
            top.setData(0, _ROLE, ("file", index, -1))
            top.setToolTip(0, _plain("\n".join([report.path] + report.skipped)))
            for category, items in report.by_category().items():
                if not items:
                    continue
                group = QTreeWidgetItem([f"{tr(CATEGORY_TEXT[category])} ({len(items)})"])
                group.setData(0, _ROLE, ("category", index, -1))
                for finding in items:
                    if shown >= MAX_TREE_FINDINGS:
                        self._hidden_rows += 1
                        continue
                    shown += 1
                    n = position[id(finding)]
                    title = tr_title(finding.title)
                    if finding.heuristic:
                        title += " " + tr("(heuristic)")
                    child = QTreeWidgetItem([title, tr(SEVERITY_TEXT[finding.severity]),
                                             f"{finding.confidence:.0%}", finding.where()])
                    child.setData(0, _ROLE, ("finding", index, n))
                    child.setData(1, _ROLE, finding.evidence)
                    group.addChild(child)
                top.addChild(group)
            for check in report.online:
                top.addChild(QTreeWidgetItem([tr("Online check: {result}").format(
                    result=check.get("result", "")), "", "", check.get("host", "")]))
            for k in cleaned_of.get(report.path, []):
                result = self._cleaned[k]
                row = QTreeWidgetItem([
                    tr("Cleaned copy: {name}").format(name=result.output or "-")
                    if not result.error else tr("No cleaned copy: {error}").format(
                        error=result.error), "", "", result.output])
                row.setData(0, _ROLE, ("cleaned", index, k))
                row.setToolTip(0, _plain(clean_result_text(result)))
                top.addChild(row)
            self.tree.addTopLevelItem(top)
            top.setExpanded(len(self._reports) <= 20)
            for i in range(top.childCount()):
                top.child(i).setExpanded(True)

    def row_tooltip(self, item) -> str:
        """The tooltip of a row: a finding's evidence as plain text (made
        when the mouse rests on it), else what the row was given."""
        data = item.data(0, _ROLE) if item is not None else None
        if data and data[0] == "finding":
            return _plain(str(item.data(1, _ROLE) or ""))
        return item.toolTip(0) if item is not None else ""

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt override
        if event.type() == QEvent.Type.ToolTip and obj is self.tree.viewport():
            item = self.tree.itemAt(event.pos())
            tip = self.row_tooltip(item)
            if tip:
                QToolTip.showText(event.globalPos(), tip, self.tree.viewport())
            else:
                QToolTip.hideText()
            return True
        return super().eventFilter(obj, event)

    def _apply_filter(self, text: str) -> None:
        needle = text.strip().lower()
        for i in range(self.tree.topLevelItemCount()):
            top = self.tree.topLevelItem(i)
            any_visible = False
            for j in range(top.childCount()):
                group = top.child(j)
                visible = 0
                for k in range(group.childCount()):
                    item = group.child(k)
                    hay = " ".join(item.text(c) for c in range(4)) + " " + str(
                        item.data(1, _ROLE) or "")
                    hide = bool(needle) and needle not in hay.lower() \
                        and needle not in top.text(0).lower()
                    item.setHidden(hide)
                    visible += not hide
                group.setHidden(group.childCount() > 0 and visible == 0)
                any_visible |= visible > 0 or group.childCount() == 0
            top.setHidden(bool(needle) and not any_visible and needle not in top.text(0).lower())

    def _selected(self) -> tuple[M.FileReport | None, M.Finding | None]:
        item = self.tree.currentItem()
        data = item.data(0, _ROLE) if item is not None else None
        if not data:
            return None, None
        what, index, n = data
        report = self._reports[index] if 0 <= index < len(self._reports) else None
        finding = report.findings[n] if report is not None and n >= 0 and what == "finding" \
            else None
        return report, finding

    def _selected_cleaned(self):
        item = self.tree.currentItem()
        data = item.data(0, _ROLE) if item is not None else None
        if data and data[0] == "cleaned" and 0 <= data[2] < len(self._cleaned):
            return self._cleaned[data[2]]
        return None

    def select_cleaned(self) -> bool:
        """Make the last cleaned-copy row current (for callers and tests)."""
        for i in range(self.tree.topLevelItemCount()):
            top = self.tree.topLevelItem(i)
            for j in range(top.childCount() - 1, -1, -1):
                data = top.child(j).data(0, _ROLE)
                if data and data[0] == "cleaned" and data[2] == len(self._cleaned) - 1:
                    self.tree.setCurrentItem(top.child(j))
                    return True
        return False

    def select_finding(self, kind: str) -> bool:
        """Make the first finding of *kind* current (for callers and tests)."""
        it = self.tree.invisibleRootItem()
        stack = [it.child(i) for i in range(it.childCount())]
        while stack:
            item = stack.pop(0)
            data = item.data(0, _ROLE)
            if data and data[0] == "finding":
                report = self._reports[data[1]]
                if report.findings[data[2]].kind == kind:
                    self.tree.setCurrentItem(item)
                    return True
            stack.extend(item.child(i) for i in range(item.childCount()))
        return False

    def select_file(self, index: int) -> None:
        self.tree.setCurrentItem(self.tree.topLevelItem(index))

    def _current_changed(self, *_args) -> None:
        report, finding = self._selected()
        cleaned = self._selected_cleaned()
        if cleaned is not None:
            self.details.setPlainText(clean_result_text(cleaned))
        elif finding is not None:
            self.details.setPlainText(finding_text(finding))
        elif report is not None:
            lines = [report.path, tr_n(len(report.findings), "{n} finding", "{n} findings")]
            if report.error:
                lines.append(tr("Not read: {error}").format(error=report.error))
            lines += [tr("Not analysed: {what}").format(what=s) for s in report.skipped]
            if report.incomplete:
                lines.append(tr("Did not finish: {what}").format(
                    what=", ".join(report.incomplete)))
            if report.stopped:
                lines.append(tr("The scan stopped early; the list is incomplete."))
            elif report.capped:
                lines.append(tr("Only the first {n} findings of each of these kinds are listed: "
                                "{kinds}").format(n=M.MAX_PER_KIND, kinds=", ".join(report.capped)))
            self.details.setPlainText("\n".join(lines))
        else:
            self.details.clear()
        self._update_buttons()

    def _update_buttons(self) -> None:
        report, finding = self._selected()
        busy = self.job.running
        self.show_button.setEnabled(finding is not None and (
            "page" in finding.location or "offset" in finding.location))
        self.clean_button.setEnabled(not busy and report is not None and not report.error)
        self.online_button.setEnabled(not busy and report is not None
                                      and bool(report.extras.get("c2pa_chains")))
        self.recursive_box.setEnabled(not busy or self._phase == "scan")
        has = bool(self._reports)
        self.json_button.setEnabled(has)
        self.md_button.setEnabled(has)

    # -- actions --------------------------------------------------------------------------------
    def show_location(self) -> None:
        report, finding = self._selected()
        if report is None or finding is None:
            return
        page = min(2**31 - 1, int(finding.location.get("page", 0) or 0))  # a 32-bit argument
        offset = int(finding.location.get("offset", -1)) if "offset" in finding.location else -1
        if page <= 0 and offset < 0:
            return
        self.open_at.emit(report.path, page if report.kind == "pdf" else 0, offset)

    def export(self, fmt: str) -> None:
        if not self._reports:
            return
        suffix = "json" if fmt == "json" else "md"
        path, _chosen = QFileDialog.getSaveFileName(
            self, tr("Export Watermark Spy Report"), f"watermark-spy.{suffix}",
            "JSON (*.json)" if fmt == "json" else "Markdown (*.md)")
        if not path:
            return
        if not path.lower().endswith("." + suffix):
            path += "." + suffix
        self.write_export(path, fmt)

    def write_export(self, path: str, fmt: str) -> bool:
        import os

        from core.watermark import report as R

        text = R.export(self._reports, fmt, cleaned=self._cleaned)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write(text)
        except OSError as exc:
            warn(self, tr("Export Watermark Spy Report"), f"{path}\n\n{exc}")
            return False
        self.status_label.setText(tr("Exported to {path} (the evidence can contain names and "
                                     "addresses)").format(path=path))
        return True

    def make_clean_copy(self) -> None:
        report, _finding = self._selected()
        if report is None or self.job.running:
            return
        yes, remove_provenance = ask_clean(self, report)
        if not yes:
            return
        from core.watermark import clean as CL

        backend = self._backend

        def work(cancel, progress):
            progress(0, 1, report.path)
            return CL.make_clean_copy(backend, report.path, report, cancel=cancel,
                                      remove_provenance=remove_provenance)

        self._phase = "clean"
        self.job.start(work)
        self._update_buttons()

    def _clean_done(self, result) -> None:
        self._cleaned.append(result)
        if result.error:
            self.status_label.setText(tr("No cleaned copy: {error}").format(error=result.error))
            warn(self, tr("Make a Cleaned Copy"), result.error)
            return
        self.changed.emit()
        self._fill()
        self.select_cleaned()
        self.details.setPlainText(clean_result_text(result))
        self.status_label.setText(tr("Cleaned copy written: {path}").format(path=result.output)
                                  + " – " + summary_text(result))

    def check_online(self) -> None:
        report, _finding = self._selected()
        if report is None or self.job.running or not report.extras.get("c2pa_chains"):
            return
        if not ask_online(self, report):
            self.status_label.setText(tr("Nothing was checked online."))
            return
        from core.watermark import online as ON

        def work(cancel, progress):
            progress(0, 1, ON.HOST)
            try:
                return report, ON.check_c2pa_trust(report, cancel=cancel), ""
            except ON.OnlineError as exc:
                return report, None, "cancelled" if cancel() else str(exc)

        self._phase = "online"
        self.job.start(work)
        self._update_buttons()

    def _online_done(self, value) -> None:
        report, result, error = value
        if error == "cancelled":
            self.status_label.setText(tr("Online check cancelled; nothing was recorded."))
            return
        if error:
            self.status_label.setText(tr("Online check failed: {error}").format(error=error))
            return
        self._fill()
        self.status_label.setText(tr("Online check: {result}").format(result=result["result"]))

    def _badge_toggled(self, on: bool) -> None:
        from core.watermark import quick

        try:
            quick.set_enabled(bool(on))
        except OSError as exc:
            self.status_label.setText(str(exc))

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        self._closed = True
        self.job.abandon()
        super().closeEvent(event)
