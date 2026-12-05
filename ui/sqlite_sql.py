"""The SQL editor of the SQLite browser.

A script is read ahead before it runs (core.sqlite_browser.Session.classify:
each statement is prepared, never executed, while the authorizer notes what
it would do). What it finds decides what happens: a statement the rules
refuse (ATTACH, a transaction, a pragma that takes a protection away) is
said and nothing runs; a script that changes the database runs inside the
pending transaction as one change - after a question when it drops
something, deletes or updates every row of a table, or is more than one
statement; a script that only reads just runs.

The last statement that returns rows is shown in the grid, paged like a
table (as a subquery) where it can stand in one. Everything runs on the
database's worker and can be stopped; the line under the editor says what
each statement did and how long it took.

The scripts run are kept per database (:class:`History`, a private file in
axross's settings folder: the last :data:`History.PER_DATABASE` of each
database, named by a hash of where it lives - never the path itself).
"""

from __future__ import annotations

import functools
import hashlib
import logging
import re
import time
from pathlib import Path

from PyQt6.QtCore import QEvent, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QKeyEvent, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core import sqlite_browser as SB
from core.i18n import format_count, format_decimal, tr, tr_n
from ui.column_fit import ColumnFitter
from ui.plain_text import one_line
from ui.sqlite_grid import ButtonBar, DataGrid

log = logging.getLogger(__name__)

#: Milliseconds after the last key before the parameters are looked for.
PARAMETERS_DELAY_MS = 300
#: Characters of a script whose parameters are looked for at every key.
PARAMETERS_AT_ONCE = 20_000
#: Characters of a script whose parameters are looked for while it is typed.
PARAMETERS_CAP = 200_000
#: Characters of a script read from the editor in one call; a longer one is
#: read a slice of lines per turn of the event loop (SqlTab.script_in_steps).
COLLECT_IN_ONE = 2_000_000
#: Seconds one such slice may take.
COLLECT_SLICE = 0.02
#: Statements of a script said one by one under the editor; the rest are counted.
SAID_STATEMENTS = 500
#: Characters of one line said under the editor.
SAID_LINE = 400


class History:
    """The scripts run on each database, newest first; see the module."""

    PER_DATABASE = 50
    DATABASES = 200
    MAX_CHARS = 16 * 1024

    def __init__(self, identity: str, path: Path | str | None = None) -> None:
        self.key = hashlib.sha256(identity.encode("utf-8", "surrogatepass")).hexdigest()[:32]
        self._path = Path(path) if path is not None else None
        self.entries: list[str] = self._load().get(self.key, [])

    def path(self) -> Path:
        if self._path is not None:
            return self._path
        from core import i18n

        return Path(i18n.SETTINGS_FILE).parent / "sqlite_history.json"

    def _load(self) -> dict:
        from ui.state_files import _read_json_file

        try:
            data = _read_json_file(self.path())
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        out = {}
        for key, entries in data.items():
            if isinstance(key, str) and isinstance(entries, list):
                out[key] = [e for e in entries if isinstance(e, str)][:self.PER_DATABASE]
        return out

    def add(self, sql: str) -> None:
        """Put *sql* first (once); a script too long to keep is left out."""
        sql = sql.strip()
        if not sql or len(sql) > self.MAX_CHARS:
            return
        self.entries = ([sql] + [e for e in self.entries if e != sql])[:self.PER_DATABASE]
        data = self._load()
        data.pop(self.key, None)
        data = {self.key: self.entries, **data}
        while len(data) > self.DATABASES:
            data.pop(next(reversed(data)))
        from ui.state_files import _write_private_text

        import json

        try:
            _write_private_text(self.path(), json.dumps(data, ensure_ascii=False, indent=1))
        except OSError as exc:
            log.warning("The SQL history could not be saved: %s", exc)


def plan_tree(rows: list[tuple[int, int, str]]) -> list[list]:
    """EXPLAIN QUERY PLAN's rows as one indented line each."""
    depth: dict[int, int] = {0: -1}
    out = []
    for node, parent, detail in rows:
        level = depth.get(parent, -1) + 1
        depth[node] = level
        out.append(["    " * level + detail])
    return out


#: A line longer than this is never put into the editor: Qt lays a long line
#: out on the GUI thread whenever the text changes or is shown - a line of
#: 20 MB took 5 s to paste, 1 s a key, 2 s a tab switch (review 3, R5).
LONG_LINE = 100_000
#: Lines longer than LONG_PART may hold this many characters in all: each is
#: laid out whole (ten lines of 99,999 took 0.3 s to paste - review 4, H4).
LONG_LINES_TOTAL = 300_000
LONG_PART = 5_000
#: A script longer than this is never put into the editor either (200,000
#: short lines took 0.5 s to paste).
LONG_SCRIPT = 2_000_000
#: Nor one of more lines than this: the editor colours every line in one turn
#: (105,555 short statements took 1.3 s - review 4, L15).
LONG_SCRIPT_LINES = 10_000


def too_long_to_show(text: str) -> bool:
    """Whether the script *text* - what the editor would hold - is kept off
    the editor: more than LONG_SCRIPT characters or LONG_SCRIPT_LINES lines,
    a line over LONG_LINE, or lines over LONG_PART holding more than
    LONG_LINES_TOTAL in all."""
    if len(text) > LONG_SCRIPT:
        return True
    if len(text) <= LONG_PART:
        return False
    if len(text) > LONG_SCRIPT_LINES and text.count("\n") >= LONG_SCRIPT_LINES:
        return True
    if _LONG_LINE_RE.search(text) is not None:
        return True
    if len(text) <= LONG_LINES_TOTAL:
        return False
    total = 0
    for match in _LONG_PART_RE.finditer(text):     # in C, a line at a time
        total += match.end() - match.start()
        if total > LONG_LINES_TOTAL:
            return True
    return False


# anchored at a line's start: unanchored, the engine tried every position of a long line
# again - 7 s for five lines of 99,999 characters (review 4, H4)
_LONG_LINE_RE = re.compile(r"(?m)^[^\n]{%d}" % (LONG_LINE + 1))
_LONG_PART_RE = re.compile(r"(?m)^[^\n]{%d,}" % (LONG_PART + 1))


@functools.lru_cache(maxsize=1)
def _make_editor_class():
    from ui.code_editor import CodeEditor

    class SqlEditor(CodeEditor):
        _unchecked = False
        _moving_aside = False

        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self.document().contentsChange.connect(self._check_change)

        """The SQL tab's editor: a text too long to lay out never goes in
        (it is handed to the tab, which keeps it aside - :attr:`on_too_long`);
        Ctrl+Tab and Ctrl+Shift+Tab leave it (Tab types a tab: R10); Escape
        does nothing here (it closed the window and lost the script: R9)."""

        #: Called with the whole script the editor would hold, too long to show, and
        #: what it holds now (a plain callback: through a Qt signal a 20 MB text was
        #: converted to a QString and back - 40 ms twice).
        on_too_long = None
        #: Called when a key would type into the editor while it only shows a preview.
        on_refused = None
        #: Called with a text pasted while the editor only shows a preview: it joins
        #: the script kept aside (twenty pastes build one script, never a lost one).
        on_paste_aside = None

        def insertFromMimeData(self, source) -> None:  # noqa: N802 - Qt
            text = source.text() if source is not None and source.hasText() else ""
            if text and ("\u2028" in text or "\u2029" in text):
                # a line separator (copied from the web, a word processor) is a line
                # break here: inside one block it built a line of 1.2 M characters
                # past every check (review 6, M3)
                text = text.replace("\u2028", "\n").replace("\u2029", "\n")
                from PyQt6.QtCore import QMimeData

                plain = QMimeData()
                plain.setText(text)
                source = plain
            if self.isReadOnly() and self.on_paste_aside is not None:
                if text:
                    self.on_paste_aside(text)
                return
            if source is not None and source.hasUrls() and text.startswith(("file:", "/")):
                return       # a dropped file is no script: its URL is not typed (review 5, L13)
            if text:
                # judged by what the editor would hold after the paste - every paste, small
                # ones too: the line it joins, the long lines already there (review 4, H4;
                # review 5, M7: pastes of 2,000 characters built a line of 1.2 MB)
                now = self.toPlainText()
                cursor = self.textCursor()
                start, end = cursor.selectionStart(), cursor.selectionEnd()
                after = now[:start] + text + now[end:]
                if too_long_to_show(after):
                    if self.on_too_long is not None:
                        self.on_too_long(after, now)
                    return
            super().insertFromMimeData(source)

        def setPlainText(self, text: str) -> None:  # noqa: N802 - Qt
            if too_long_to_show(text):
                if self.on_too_long is not None:
                    self.on_too_long(text, self.toPlainText())
                return
            super().setPlainText(text)

        def show_text(self, text: str) -> None:
            """Put *text* in, unchecked (the tab's own short summary)."""
            self._unchecked = True
            try:
                super().setPlainText(text)
            finally:
                self._unchecked = False

        def _would_be(self, insert: str) -> tuple[str, str] | None:
            """(after, now) when replacing the selection with *insert* - or
            deleting it, *insert* "" - makes the script too long to show."""
            now = self.toPlainText()
            cursor = self.textCursor()
            start, end = cursor.selectionStart(), cursor.selectionEnd()
            after = now[:start] + insert + now[end:]
            return (after, now) if too_long_to_show(after) else None

        def _aside(self, judged) -> bool:
            if judged is None:
                return False
            if self.on_too_long is not None:
                self.on_too_long(*judged)
            return True

        def inputMethodEvent(self, event) -> None:  # noqa: N802 - Qt
            commit = event.commitString()
            if self.isReadOnly():
                # the preview takes no text - an input method's went into it all the same
                # (a line of 1 M characters, 2.5 s a commit): it joins the script aside
                if commit and self.on_paste_aside is not None:
                    self.on_paste_aside(commit)
                event.accept()
                return
            if commit and self._aside(self._would_be(commit)):
                event.accept()          # an input method's text judged as a paste (M3)
                return
            super().inputMethodEvent(event)

        def _joins_too_long(self, event) -> bool:
            """Delete at a line's end, Backspace at its start, or either over a
            selection: the lines it joins judged first (End+Delete built a line
            of 2 M characters: review 6, M3)."""
            if event.key() not in (Qt.Key.Key_Delete, Qt.Key.Key_Backspace) or self.isReadOnly():
                return False
            cursor = self.textCursor()
            if not cursor.hasSelection():
                block = cursor.block()
                at_end = cursor.position() == block.position() + block.length() - 1
                at_start = cursor.position() == block.position()
                if event.key() == Qt.Key.Key_Delete and at_end and block.next().isValid():
                    joined = block.length() + block.next().length()
                elif event.key() == Qt.Key.Key_Backspace and at_start \
                        and block.previous().isValid():
                    joined = block.length() + block.previous().length()
                else:
                    return False
                if joined <= LONG_LINE:
                    return False
                now = self.toPlainText()
                pos = cursor.position() - (1 if event.key() == Qt.Key.Key_Backspace else 0)
                return self._aside((now[:pos] + now[pos + 1:], now))
            return self._aside(self._would_be(""))

        def _check_change(self, position: int, _removed: int, added: int) -> None:
            """After every change of the document, whatever made it: a line of
            the changed part longer than LONG_LINE, or a script over
            LONG_SCRIPT, goes aside at once (the last net under the routes
            judged before - review 6, M3)."""
            if self._unchecked or self.isReadOnly() or self._moving_aside:
                return
            document = self.document()
            if document.characterCount() > LONG_SCRIPT + 1:
                QTimer.singleShot(0, self._aside_after_edit)
                return
            block = document.findBlock(position)
            end = position + added
            while block.isValid() and block.position() <= end:
                if block.length() > LONG_LINE + 1:
                    QTimer.singleShot(0, self._aside_after_edit)
                    return
                block = block.next()

        def _aside_after_edit(self) -> None:
            if self._moving_aside or self.isReadOnly():
                return
            self._moving_aside = True
            try:
                after = self.toPlainText()
                if not too_long_to_show(after):
                    return
                self.document().undo()           # what was there before that edit
                before = self.toPlainText()
                if self.on_too_long is not None:
                    self.on_too_long(after, before if before != after else "")
            finally:
                self._moving_aside = False

        def event(self, event) -> bool:  # noqa: A003 - Qt
            if event.type() == QEvent.Type.KeyPress and self._leave(event):
                return True
            return super().event(event)

        def _leave(self, event) -> bool:
            """Ctrl+Tab / Ctrl+Shift+Tab: on to the next / previous control."""
            ctrl = event.modifiers() & Qt.KeyboardModifier.ControlModifier
            if not ctrl or event.key() not in (Qt.Key.Key_Tab, Qt.Key.Key_Backtab):
                return False
            backwards = event.key() == Qt.Key.Key_Backtab or bool(
                event.modifiers() & Qt.KeyboardModifier.ShiftModifier)
            # (QPlainTextEdit's own focusNextPrevChild refuses while Tab types a tab)
            QWidget.focusNextPrevChild(self, not backwards)
            return True

        def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt
            if self._leave(event):
                return
            if event.key() == Qt.Key.Key_Escape:
                event.accept()
                return
            if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) \
                    and event.modifiers() & Qt.KeyboardModifier.ShiftModifier:
                # Shift+Return is a line break as Return is - never Qt's line separator
                # inside one block (review 6, M3)
                event = QKeyEvent(QEvent.Type.KeyPress, event.key(),
                                  event.modifiers() & ~Qt.KeyboardModifier.ShiftModifier,
                                  "\r")
            if self._joins_too_long(event):
                event.accept()
                return
            if self.isReadOnly() and self.on_paste_aside is not None \
                    and event.matches(QKeySequence.StandardKey.Paste):
                text = QApplication.clipboard().text()
                if text:
                    self.on_paste_aside(text)
                event.accept()
                return
            if self.isReadOnly() and event.text() and event.text().isprintable() \
                    and self.on_refused is not None:
                self.on_refused()       # said, not refused silently (review 4, L14)
            super().keyPressEvent(event)

    return SqlEditor


class SqlTab(QWidget):
    """The editor, its parameters, the result grid and what each statement did."""

    #: A script changed the database (the tree and the other tabs refresh).
    changed = pyqtSignal()

    def __init__(self, host, history: History, parent: QWidget | None = None,
                 *, page_rows: int = 200) -> None:
        super().__init__(parent)

        self.host = host
        self.history = history
        self._running = None
        self._collecting = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)      # as the window's other tabs
        bar = self.bar = ButtonBar(self)
        self.run_button = QPushButton(tr("Run"), self)
        self.run_button.setToolTip(tr("Run the script, or the selected part of it (F5, "
                                      "Ctrl+Return)"))
        self.run_button.clicked.connect(lambda _c=False: self.run())
        bar.add(self.run_button, priority=5)
        self.explain_button = QPushButton(tr("Explain Query Plan"), self)
        self.explain_button.setToolTip(tr("How SQLite would run the first statement: which "
                                          "index it uses, which table it scans"))
        self.explain_button.clicked.connect(lambda _c=False: self.explain())
        bar.add(self.explain_button, priority=2)
        self.stop_button = QPushButton(tr("Stop"), self)
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(lambda _c=False: self.stop())
        bar.add(self.stop_button, priority=5)
        self.discard_button = QPushButton(tr("Discard Loaded Script"), self)
        self.discard_button.setAutoDefault(False)
        self.discard_button.clicked.connect(lambda _c=False: self.discard_aside())
        bar.add(self.discard_button, priority=4)
        bar.set_wanted(self.discard_button, False)
        bar.add_stretch()
        self.history_combo = QComboBox(self)
        self.history_combo.setMinimumContentsLength(12)
        self.history_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.history_combo.setToolTip(tr("Scripts run on this database before"))
        self.history_combo.setAccessibleName(tr("History"))
        self.history_combo.activated.connect(self._history_chosen)
        bar.add(self.history_combo, priority=1, more=(tr("History"), self._history_menu))
        for button in (self.run_button, self.explain_button, self.stop_button):
            button.setAutoDefault(False)
        layout.addWidget(bar)
        # what a script loaded aside is: wrapped, above the editor and its splitter (inside
        # the editor, which does not wrap, it was cut at 760 px: review 4, L14)
        self.aside_note = QLabel("", self)
        self.aside_note.setTextFormat(Qt.TextFormat.PlainText)
        self.aside_note.setWordWrap(True)
        self.aside_note.setProperty("role", "muted")
        self.aside_note.hide()
        layout.addWidget(self.aside_note)

        splitter = QSplitter(Qt.Orientation.Vertical, self)
        top = QWidget(splitter)
        top_layout = QHBoxLayout(top)
        top_layout.setContentsMargins(0, 0, 0, 0)
        self.editor = _make_editor_class()(top)
        self.editor.on_too_long = self.keep_aside
        self.editor.on_refused = self._preview_refused
        self.editor.on_paste_aside = self._paste_aside
        #: A script too long to show (too_long_to_show): kept here, run from here.
        self.aside: str | None = None
        #: What the editor held before the script went aside (Discard gives it back).
        self._before_aside = ""
        #: Whether the script aside has been run since it was loaded.
        self._aside_ran = False
        #: (document revision, whole script) of the run being read ahead.
        self._run_mark: tuple[int, bool] | None = None
        self.editor.setAccessibleName(tr("SQL script"))
        self.editor.set_language("SQL")
        self.editor.setPlaceholderText(tr("SELECT … ;  several statements end with a semicolon"))
        # the parameters are looked for a moment after the typing stops, not at every key
        # (N3: 190,000 characters took 127 ms a key)
        self._parameters_timer = QTimer(self)
        self._parameters_timer.setSingleShot(True)
        self._parameters_timer.setInterval(PARAMETERS_DELAY_MS)
        self._parameters_timer.timeout.connect(self._sync_parameters)
        self.editor.textChanged.connect(self._text_changed)
        top_layout.addWidget(self.editor, 3)
        self.parameters = QTableWidget(0, 2, top)
        self.parameters.setTabKeyNavigation(False)      # Tab leaves it (R10)
        self.parameters.setAccessibleName(tr("Parameters"))
        self.parameters.setHorizontalHeaderLabels([tr("Parameter"), tr("Value")])
        self.parameters.verticalHeader().hide()
        # never narrower than its two headers: "Parameter" was cut to "ramet" (review 4, M8)
        header = self.parameters.horizontalHeader()
        self.parameters.setMinimumWidth(header.sectionSizeHint(0) + header.sectionSizeHint(1)
                                        + 2 * self.parameters.frameWidth() + 4)
        self.parameters.setToolTip(tr("Values for ?, :name, @name and $name. A number is bound "
                                      "as a number, NULL as NULL, 'text' as that text."))
        self._fit = ColumnFitter(self.parameters, fill=1)
        self.parameters.hide()
        top_layout.addWidget(self.parameters, 1)
        splitter.addWidget(top)
        bottom = QWidget(splitter)
        bottom_layout = QVBoxLayout(bottom)
        bottom_layout.setContentsMargins(0, 0, 0, 0)
        self.grid = DataGrid(host, bottom, page_rows=page_rows)
        self.grid.fetching.connect(self._grid_fetching)
        self._summary_base = ""
        bottom_layout.addWidget(self.grid, 1)
        splitter.addWidget(bottom)
        # a third part of the splitter: in a low window the parts give way in turn
        # (the grid was a sliver at 400 px: N9)
        self.messages = QPlainTextEdit(splitter)
        self.messages.setAccessibleName(tr("What each statement did"))
        self.messages.setReadOnly(True)
        self.messages.setPlaceholderText(tr("What each statement did appears here."))
        splitter.addWidget(self.messages)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 4)
        splitter.setStretchFactor(2, 1)
        splitter.setSizes([180, 300, 70])
        splitter.setChildrenCollapsible(False)
        # no part below a few lines: in a low window the tab is cut at the bottom (the house
        # rule), a part is never squeezed to nothing (the result showed no row: R12)
        top.setMinimumHeight(60)
        bottom.setMinimumHeight(110)
        self.messages.setMinimumHeight(36)
        layout.addWidget(splitter, 1)
        self.summary = QLabel("", self)
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        # its text never asks for width: a wider window resized the editor, and Qt lays a
        # 20 MB line out again for that - seconds on the GUI thread (N3)
        self.summary.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.summary.setProperty("role", "muted")
        layout.addWidget(self.summary)
        for keys in ("F5", "Ctrl+Return", "Ctrl+Enter"):
            shortcut = QShortcut(QKeySequence(keys), self)
            shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            shortcut.activated.connect(self.run)
        self._fill_history()

    # -- the script and its parameters -------------------------------------

    def script(self) -> str:
        """The selected text, or all of it."""
        cursor = self.editor.textCursor()
        if cursor.hasSelection():
            return cursor.selectedText().replace("\u2029", "\n").replace("\u2028", "\n")
        return self.editor.toPlainText()

    def keep_aside(self, text: str, before: str = "") -> None:
        """*text* - the whole script the editor would hold - is too long for
        the editor: kept here and run from here; the editor shows its start,
        read-only. *before* is what the editor held: Discard Loaded Script
        gives it back (a long paste never replaces a typed script for good -
        review 4, M6)."""
        if self.aside is None:
            self._before_aside = before
        self.aside = text
        self._aside_ran = False
        lines = text[:20_000].splitlines()[:30]
        self.editor.show_text("\n".join(line[:160] + " …" if len(line) > 160 else line
                                        for line in lines))
        self.editor.setReadOnly(True)
        self.aside_note.setText(tr(
            "A script of {n} characters is loaded aside: too long for the editor (over {chars} "
            "characters or {lines} lines, a line over {line}, or long lines of over {total} in "
            "all). Below is its start. Run (F5) runs all of it; Discard Loaded Script gives the "
            "editor back as it was.").format(
                n=format_count(len(text)), chars=format_count(LONG_SCRIPT),
                lines=format_count(LONG_SCRIPT_LINES), line=format_count(LONG_LINE),
                total=format_count(LONG_LINES_TOTAL)))
        self.aside_note.show()
        self.bar.set_wanted(self.discard_button, True)
        self.summary.setText(tr("A long script is loaded aside: Run runs it."))

    def discard_aside(self) -> None:
        """Drop the script aside: the editor holds again what it held before."""
        before, self._before_aside = self._before_aside, ""
        self.aside = None
        self._aside_ran = False
        self.editor.setReadOnly(False)
        self.aside_note.hide()
        self.editor.show_text(before)
        self.editor.document().setModified(bool(before.strip()))
        self.bar.set_wanted(self.discard_button, False)
        self.summary.setText("")

    def offer_script(self, script: str) -> None:
        """Put *script* into the editor after what it holds - as one edit Ctrl+Z
        takes back, or aside when the whole would be too long to show; what
        was typed is never lost (the changes a full disk took back: review 4,
        L5)."""
        if self.aside is not None:
            self.keep_aside(self.aside.rstrip("\n") + "\n\n" + script)
            return
        now = self.editor.toPlainText()
        joined = (now.rstrip("\n") + "\n\n" if now.strip() else "") + script
        if too_long_to_show(joined):
            self.keep_aside(joined, now)
            return
        cursor = self.editor.textCursor()
        cursor.beginEditBlock()
        try:  # (closed however it ends: an edit block left open finished no change again)
            cursor.movePosition(cursor.MoveOperation.End)
            cursor.insertText(joined[len(now):] if joined.startswith(now) else "\n\n" + script)
        finally:
            cursor.endEditBlock()
        self.editor.setTextCursor(cursor)

    def _paste_aside(self, text: str) -> None:
        """A paste while a script is aside: it joins that script at its end."""
        if self.aside is None:
            return
        self.keep_aside(self.aside + text)
        self.summary.setText(tr("Pasted at the end of the script loaded aside ({n} "
                                "characters).").format(n=format_count(len(self.aside))))

    def _preview_refused(self) -> None:
        if self.aside is not None:
            QApplication.beep()
            self.summary.setText(tr("The loaded script is only shown here, not edited: run it, "
                                    "or Discard Loaded Script to type again."))

    def has_unrun_script(self) -> bool:
        """Whether the editor holds a script typed and not run since (R9),
        or a script loaded aside that was not run (review 4, M6)."""
        if self.aside is not None:
            return not self._aside_ran
        return self.editor.document().isModified() and \
            self.editor.document().characterCount() > 1

    def script_in_steps(self, then) -> None:
        """Hand the script (the selection, or all of it) to *then(text)*. A
        long one is read from the editor a slice of lines per turn of the
        event loop - its text as one call costs the window 0.1 s per 30 MB
        (M6) - with the editor read-only meanwhile; a short one at once."""
        if self.aside is not None:
            then(self.aside)
            return
        document = self.editor.document()
        cursor = self.editor.textCursor()
        if document.characterCount() <= COLLECT_IN_ONE:
            then(self.script())
            return
        start, end = ((cursor.selectionStart(), cursor.selectionEnd()) if cursor.hasSelection()
                      else (0, document.characterCount() - 1))
        parts: list[str] = []
        block = document.findBlock(start)
        revision = document.revision()
        # (not setReadOnly: Qt lays a 20 MB line out again for it, seconds on the GUI thread)
        self._collecting = True
        self._busy(True)
        self.summary.setText(tr("Reading the script…"))

        def step() -> None:
            nonlocal block
            began = time.monotonic()
            while block.isValid() and block.position() < end:
                text = block.text()
                first = max(0, start - block.position())
                last = min(len(text), end - block.position())
                parts.append(text[first:last])
                block = block.next()
                if time.monotonic() - began > COLLECT_SLICE:
                    QTimer.singleShot(0, step)
                    return
            self._collecting = False
            self._busy(False)
            if document.revision() != revision:
                self.summary.setText(tr("The script changed while it was read; run it again."))
                return
            then("\n".join(parts))

        step()

    def _text_changed(self) -> None:
        if self.editor.document().characterCount() <= PARAMETERS_AT_ONCE:
            self._sync_parameters()          # a short script: its parameter rows at once
        else:
            self._parameters_timer.start()

    def _history_menu(self) -> None:
        """History from More (the field is hidden in a narrow window)."""
        self.history_combo.setVisible(True)
        self.history_combo.showPopup()

    def _sync_parameters(self) -> None:
        if self.editor.document().characterCount() > PARAMETERS_CAP:
            return   # a pasted dump: neither read nor parsed at every key (M6)
        text = self.editor.toPlainText()
        names = SB.parameters(text)
        labels, count = [], 0
        for name in names:
            if name == "?":
                count += 1
                labels.append(f"?{count}")
            else:
                labels.append(name)
        current = [self.parameters.item(r, 0).text() for r in range(self.parameters.rowCount())]
        if labels == current:
            return
        old = {self.parameters.item(r, 0).text(): self.parameters.item(r, 1).text()
               for r in range(self.parameters.rowCount())}
        self.parameters.setRowCount(len(labels))
        for row, label in enumerate(labels[:200]):
            name = QTableWidgetItem(label)
            name.setFlags(Qt.ItemFlag.ItemIsEnabled)
            self.parameters.setItem(row, 0, name)
            self.parameters.setItem(row, 1, QTableWidgetItem(old.get(label, "")))
        self.parameters.setVisible(bool(labels))

    def typed_parameters(self) -> dict[str, str]:
        """What is typed into the parameter table, by label (cheap: no parse)."""
        out = {}
        for row in range(self.parameters.rowCount()):
            name, value = self.parameters.item(row, 0), self.parameters.item(row, 1)
            if name is not None:
                out[name.text()] = value.text() if value is not None else ""
        return out

    def bound_parameters(self, sql: str):
        """The values for *sql* (see :func:`bind_parameters`)."""
        return bind_parameters(sql, self.typed_parameters())

    # -- running ------------------------------------------------------------

    def _busy(self, on: bool) -> None:
        self.run_button.setEnabled(not on)
        self.explain_button.setEnabled(not on)
        self.stop_button.setEnabled(on)

    def stop(self) -> None:
        """Stop the script - or, once it ran, the rows its result is read as."""
        running = self._running
        if running is None:
            self.grid.stop_fetch()
            return
        may_stop = getattr(self.host, "may_stop", None)
        if may_stop is None or may_stop(running):
            self.host.cancel(running)

    def _grid_fetching(self, on: bool) -> None:
        """The grid reads the rows of the shown result: that is still the
        statement running (M5) - Stop stops it."""
        if self._running is not None:
            return
        self._busy(on)
        if not on and self._summary_base:
            problem = self.grid.note.text() if not self.grid.note.isHidden() and \
                not self.grid.model.rows else ""
            if problem:
                # stopped or failed: said, and "shown below" taken back (N20)
                self.summary.setText(self._summary_base + " · " + problem)
                self.messages.setPlainText(self.messages.toPlainText().replace(
                    tr("shown below"), problem))
            else:
                self.summary.setText(self._summary_base + " · " + tr(
                    "the first rows in {seconds} s").format(
                        seconds=format_decimal(self.grid.last_seconds, 3)))
            self._summary_base = ""

    def run(self) -> None:
        """Read the script ahead, ask where it asks for it, then run it."""
        if self._running is not None or self._collecting:
            return
        # the editor counts as run only when all of it ran, unchanged since (a selection
        # run left text typed after it unasked on close: review 4, M6)
        self._run_mark = (self.editor.document().revision(),
                          self.aside is not None or not self.editor.textCursor().hasSelection())
        self.script_in_steps(self._run)

    def _run(self, sql: str) -> None:
        if not sql.strip():
            return
        typed = self.typed_parameters()
        self.grid.stop_fetch()
        self._summary_base = ""
        self._busy(True)
        self.summary.setText(tr("Reading the script…"))

        def read(session: SB.Session, _request):
            # every parse of the script on the worker: a pasted dump of 30 MB took the
            # window seconds when its parameters were looked for here (M6)
            return bind_parameters(sql, typed), session.classify(sql)

        def planned(value) -> None:
            params, plan = value
            self._running = None
            self._busy(False)
            self._planned(sql, params, plan)

        self._running = self.host.submit(read, planned, self._failed,
                                         label=tr("Reading the script…"))

    def _failed(self, exc: BaseException) -> None:
        self._running = None
        self._busy(False)
        self._say([str(exc)], "")
        if not isinstance(exc, SB.BrowserError):
            self.host.fail(exc)

    def _planned(self, sql: str, params, plan: SB.ScriptPlan) -> None:
        if not plan.statements:
            self._say([tr("There is no statement to run.")], "")
            return
        if plan.refused:
            self._say([plan.refused, tr("Nothing was run.")], "")
            return
        if plan.error and not plan.unknown and not plan.writes:
            self._say([plan.error], "")
            return
        if plan.writes:
            if self.host.read_only:
                self._say([tr("The database is open read-only, and this script would change "
                              "it. Nothing was run.")], "")
                return
            question = self.question(plan)
            if question and not self.host.confirm(tr("Run Script"), question):
                self._say([tr("Nothing was run.")], "")
                return
        self.history.add(sql)
        self._fill_history()
        mark, self._run_mark = self._run_mark, None
        if self.aside is not None:
            self._aside_ran = True
        elif mark is not None and mark[1] and mark[0] == self.editor.document().revision():
            self.editor.document().setModified(False)
        self._busy(True)
        self.summary.setText(tr("Running…"))

        def work(session: SB.Session, request):
            results = session.run_script(sql, params, cancelled=request.is_cancelled,
                                         writes=plan.writes)
            return results, session.take_notice()

        def done(value) -> None:
            results, notice = value
            self._running = None
            self._busy(False)
            self._ran(results, plan.writes, notice)

        if plan.writes:
            self._running = self.host.write(work, done, label=tr("Running SQL…"),
                                            failed=self._failed)
            if self._running is None:   # the window's own question was answered No
                self._busy(False)
                self._say([tr("Nothing was run.")], "")
        else:
            self._running = self.host.submit(work, done, self._failed, label=tr("Running SQL…"))
            if self._running is not None and plan.temp_writes:
                # a temporary table written inside the open transaction: stopped, SQLite
                # rolls ALL of it back - the window asks first (L2)
                self._running.writes = True

    @staticmethod
    def question(plan: SB.ScriptPlan) -> str:
        """What to ask before a script that changes the database runs; ""
        for one statement that drops nothing and has its WHERE."""
        lines = []
        if plan.drops:
            lines.append(tr("It drops: {names}.").format(names=", ".join(plan.drops[:12])))
        if plan.unfiltered:
            lines.append(tr_n(len(plan.unfiltered),
                              "{n} DELETE or UPDATE has no WHERE: it changes every row.",
                              "{n} DELETE or UPDATE statements have no WHERE: they change "
                              "every row."))
        if not lines and len(plan.statements) < 2:
            return ""
        head = tr_n(len(plan.statements), "This script of {n} statement changes the database.",
                    "This script of {n} statements changes the database.")
        tail = tr("Its changes wait for Commit like every other; Revert takes them back.")
        return "\n".join([head, *lines, "", tail, "", tr("Run it?")])

    def _ran(self, results: list[SB.StatementResult], wrote: bool, notice: str = "") -> None:
        lines, shown, total = [], False, 0.0
        if notice:
            lines.append(notice)      # (a table another program made: review 11, N-L2)
        failed = False
        for index, result in enumerate(results, 1):
            total += result.seconds
            if index > SAID_STATEMENTS and not (result.error and not failed):
                failed = failed or bool(result.error)
                continue        # 100,000 statements were said one by one: 0.5 s (L15)
            head = f"{index}. {statement_head(result.sql)}"
            took = tr("{seconds} s").format(seconds=format_decimal(result.seconds, 3))
            if result.error:
                failed = True
                lines.append(f"{head}\n    {result.error}")
            elif result.pageable:
                lines.append(f"{head}\n    " + tr("shown below"))
            elif result.rows is not None:
                cut = "" if result.columns_total <= len(result.columns or []) else (
                    " · " + tr("the first {n} of {total} columns").format(
                        n=len(result.columns or []), total=result.columns_total))
                lines.append(f"{head}\n    " + tr_n(len(result.rows), "{n} row", "{n} rows")
                             + cut + f" · {took}")
            elif result.rows_changed >= 0:
                lines.append(f"{head}\n    " + tr_n(
                    result.rows_changed, "{n} row changed", "{n} rows changed") + f" · {took}")
            else:
                lines.append(f"{head}\n    " + tr("done") + f" · {took}")
        if len(results) > SAID_STATEMENTS:
            lines.append(tr("… and {n} more statements.").format(
                n=format_count(len(results) - SAID_STATEMENTS)))
        for result in reversed(results):
            if result.error:
                continue
            if result.pageable:
                self.grid.show_query(result.sql, result.bound, result.columns or [])
                shown = True
                break
            if result.rows is not None:
                self.grid.show_static(result.columns or [], result.rows, result.truncated)
                shown = True
                break
        if not shown:
            self.grid.clear()
        summary = tr_n(len(results), "{n} statement", "{n} statements")
        if not any(r.pageable for r in results) or len(results) > 1:
            summary += " · " + tr("{seconds} s").format(seconds=format_decimal(total, 3))
        if failed and wrote:
            summary += " · " + tr("failed: nothing was kept")
        elif wrote:
            summary += " · " + tr("pending until Commit")
        elif any(r.rows_changed > 0 for r in results if not r.error):
            # a script read as one that changes nothing changed rows: temporary ones only
            # (review 10, M1)
            summary += " · " + tr("only temporary tables changed: nothing to commit")
        self._say(lines, summary)
        if shown and self.grid._fetch is not None:
            # the statement runs now: as the grid reads its rows
            self._summary_base = summary
            self.summary.setText(summary + " · " + tr("reading the rows…"))
            self._busy(True)
        if wrote and not failed:
            self.changed.emit()

    def _say(self, lines: list[str], summary: str) -> None:
        # every line short: one line of 100,000 characters held the window 0.4 s
        # (an error quoting an unterminated string - review 5, M6)
        shown = [line if len(line) <= SAID_LINE else line[:SAID_LINE] + " …"
                 for text in lines for line in str(text).split("\n")]
        self.messages.setPlainText("\n".join(shown)[:100_000])
        self.summary.setText(summary)

    def explain(self) -> None:
        if self._running is not None or self._collecting:
            return
        self.script_in_steps(self._explain)

    def _explain(self, sql: str) -> None:
        if not sql.strip():
            return
        typed = self.typed_parameters()
        self._busy(True)

        def done(rows) -> None:
            self._running = None
            self._busy(False)
            self.grid.show_static([tr("Query plan")], plan_tree(rows))
            self._say([], tr_n(len(rows), "{n} step", "{n} steps"))

        self._running = self.host.submit(
            lambda session, _r: session.explain_query_plan(sql, bind_parameters(sql, typed)),
            done, self._failed, label=tr("Explaining…"))

    # -- history ------------------------------------------------------------

    def _fill_history(self) -> None:
        self.history_combo.blockSignals(True)
        self.history_combo.clear()
        self.history_combo.addItem(tr("History ({n})").format(
            n=format_count(len(self.history.entries))), None)
        for entry in self.history.entries:
            self.history_combo.addItem(one_line(entry)[:80], entry)
        self.history_combo.setCurrentIndex(0)
        self.history_combo.blockSignals(False)

    def _history_chosen(self, index: int) -> None:
        """A script from the history into the editor: as one edit that Ctrl+Z
        takes back (it replaced a typed script for good: review 4, M6)."""
        entry = self.history_combo.itemData(index)
        self.history_combo.setCurrentIndex(0)
        if not isinstance(entry, str):
            return
        if self.aside is not None:
            if not self._aside_ran and not self.host.confirm(tr("Loaded Script Not Run"), tr(
                    "The script loaded aside was not run. Put the script from the history in "
                    "its place?")):
                return
            self.discard_aside()
        cursor = self.editor.textCursor()
        cursor.beginEditBlock()
        try:  # (closed however it ends: an edit block left open finished no change again)
            cursor.select(cursor.SelectionType.Document)
            cursor.insertText(entry)
        finally:
            cursor.endEditBlock()
        self.editor.setTextCursor(cursor)
        self.editor.setFocus()


def statement_head(sql: str, width: int = 80) -> str:
    """The start of a statement for the line of what it did: its leading
    comments left out (they are in the editor), one line, *width* long."""
    head = sql[:4096]       # never a whole pasted dump on the window's thread
    for kind, _text, pos in SB.tokens(head):
        if kind not in ("space", "comment"):
            sql = sql[pos:pos + width * 4]
            break
    else:
        sql = head[:width * 4]
    text = one_line(sql)
    return text if len(text) <= width else text[:width - 1] + "…"


def bind_parameters(sql: str, typed: dict[str, str]):
    """The values for *sql* from the texts *typed* into the parameter table
    (by label: ``?1``, ``?2`` for the ``?`` in order, else the name): a dict
    when it names its parameters, a list for ``?``, () for none; NULL or
    empty is NULL. BrowserError when it mixes both. Runs on the worker - it
    reads the whole script."""
    names = SB.parameters(sql)
    if not names:
        return ()

    def value(label: str):
        text = typed.get(label, "")
        if text.strip().upper() == "NULL" or text == "":
            return None
        return typed_input_any(text)

    positional = [n for n in names if n == "?"]
    named = [n for n in names if n != "?"]
    if positional and named:
        raise SB.BrowserError(tr("Use either ? or named parameters in one script, not both."))
    if positional:
        # the table numbers the ? of the whole text; a selection takes its own from the start
        return [value(f"?{index}") for index in range(1, len(positional) + 1)]
    if any(n[0] == "?" for n in named):
        raise SB.BrowserError(tr("Numbered parameters (?1, ?2) are not bound here: use ? "
                                 "or :name."))
    return {n[1:]: value(n) for n in named}


def typed_input_any(text: str):
    """A parameter's typed text as a value: a number when it reads as one,
    the text between single quotes as that text, else the text."""
    stripped = text.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] == "'":
        return stripped[1:-1].replace("''", "'")
    # a number as SQLite writes one (ASCII digits only: never "1_000", "inf" or the
    # digits of other scripts, which Python's int() and float() would take)
    if re.fullmatch(r"[+-]?[0-9]+", stripped):
        number = int(stripped)
        if -(2 ** 63) <= number < 2 ** 63:
            return number
    if re.fullmatch(r"[+-]?([0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)([eE][+-]?[0-9]+)?", stripped):
        number = float(stripped)
        if number not in (float("inf"), float("-inf")):
            return number
    return text


__all__ = ["History", "SqlTab", "bind_parameters", "plan_tree", "statement_head",
           "typed_input_any"]
