"""The editor window: every file opened for editing, as tabs (item 48).

One window per main window. A tab is a file on any backend (core.
text_document keeps the bytes faithful) or an untitled one (New); the
window has New, Open… (the local file system - remote files open from
their pane), Save, Save As… (a local tab picks a local file, a remote tab a
path on its own backend), Save All, find and replace (regex, case, whole
word), go to line, wrap, zoom, the language, line endings and encoding of a
tab, and read-only tabs. Closing a modified tab or the window asks Save /
Discard / Cancel; Save on an untitled tab asks where first.
"""

from __future__ import annotations

import bisect
import logging
import os
import posixpath
import re

from PyQt6 import sip
from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QKeySequence, QTextCursor, QTextOption
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabBar,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core import text_search
from core.i18n import format_count, tr
from core.remote_name import sanitize_for_display as _shown
from core.text_document import TextDocument, write_ticket
from ui.code_editor import TEXT_ONLY, language_for
from ui.off_gui import Cancelled
from ui.editor_text import FOLD_LINE_CHARS, BigTextEditor, long_lines
from ui.scan_job import ScanJob
from ui.icon_provider import set_window_icon
from ui.plain_text import as_written

log = logging.getLogger(__name__)

#: The languages offered in the status bar (any Pygments one works).
LANGUAGES = (TEXT_ONLY, "Python", "Bash", "JavaScript", "TypeScript", "JSON", "YAML", "TOML", "INI",
             "XML", "HTML", "CSS", "Markdown", "C", "C++", "Go", "Rust", "Java", "SQL", "PHP",
             "Perl", "Ruby", "Lua", "PowerShell", "Dockerfile", "Makefile", "Nginx configuration file",
             "Diff")
#: A line longer than this is folded into one mark (ui.editor_text) - shown
#: all the same (Show Anyway) it is wrapped: not wrapped, Qt lays the whole
#: line out again and again (a 6 MB one held the window 30 s).
WRAP_LINE_CHARS = FOLD_LINE_CHARS
#: A line longer than this, shown all the same, makes the tab read-only as
#: well (Edit Anyway makes it writable): each keypress in it costs most of
#: a second, a 6 MB one 4 s.
READ_ONLY_LINE_CHARS = 1_000_000
#: A read or check of a tab's file, at most (s).
IO_TIMEOUT_S = 120.0
#: The write of a save, at most (s): past it the tab stays modified and the
#: save is said not ended (it may still end in the background).
SAVE_TIMEOUT_S = 600.0
#: The preview's picture is kept at most this long while its page is made
#: anew after typing (then shown whatever it is), and this long after the
#: place typed at was asked for (its part may be laid out a turn later).
PREVIEW_HELD_MS = 1500
PREVIEW_SETTLE_MS = 60


#: What ends a block of the text widget (core.text_document._LINE_BREAK,
#: not captured).
_BLOCK_BREAKS = re.compile("\r\n|\r|\n|\u2029|\ufdd0|\ufdd1")


def _longest_line(text: str) -> tuple[int, int]:
    """(length, 1-based number) of the longest line of *text*; (0, 0)
    without looking when no line can be WRAP_LINE_CHARS long."""
    if len(text) <= WRAP_LINE_CHARS:
        return 0, 0
    best, number = 0, 0
    # (every line end the widget breaks a block at: a CR-only file split at
    # LF only was one line of all its characters, and opened read-only)
    for index, line in enumerate(_BLOCK_BREAKS.split(text)):
        if len(line) > best:
            best, number = len(line), index + 1
    return best, number


ENCODINGS = (("UTF-8", "utf-8", False), ("UTF-8 BOM", "utf-8", True), ("Latin-1", "latin-1", False),
             ("UTF-16", "utf-16", True))

#: What QTextDocument.toPlainText() - the text find searches - shows for the
#: characters QTextCursor.selectedText() keeps: block and line breaks as "\n",
#: a no-break space as a space. One character for one, so offsets agree.
_AS_PLAIN_TEXT = str.maketrans({"\u2029": "\n", "\u2028": "\n", "\ufdd0": "\n",
                                "\ufdd1": "\n", "\u00a0": " "})


#: A character outside the BMP: one Python index, two QTextCursor positions.
_ASTRAL = re.compile("[\U00010000-\U0010ffff]")
#: A text up to this long is searched at once on the GUI thread when the
#: needle is no regular expression (a few milliseconds).
INLINE_SEARCH_CHARS = 200_000
#: Seconds a regular expression's search may take before it is stopped;
#: Replace All of one (every match is expanded) gets longer.
REGEX_SECONDS = 3.0
REPLACE_SECONDS = 20.0
#: A selection up to this long is what Find… looks for.
FIND_FROM_SELECTION_CHARS = 1000
#: Presses of Find Next, Replace ... kept while a search runs (they follow it).
QUEUED_SEARCHES = 50


def _dialog_options():
    """The file dialogs' extra options: in axross-markdown Qt's own dialog (in the theme, not the desktop's
    native one); none in axross (or a tool exported without the Markdown theme)."""
    from PyQt6.QtWidgets import QFileDialog

    try:
        from ui.markdown_theme_ui import file_dialog_options
    except ImportError:
        return QFileDialog.Option(0)
    return file_dialog_options()


class _Offsets:
    """Python string indexes of a text and QTextCursor positions in it.

    Qt counts UTF-16 code units, so every character outside the BMP (an
    emoji) is two positions there and one index here; used as each other,
    find selected the wrong text after the first emoji."""

    def __init__(self, text: str, same: bool | None = None) -> None:
        """*same*: whether no character of *text* is outside the BMP, when
        the caller knows (the document counts as many positions as the text
        has characters) - the text is not encoded to find out, nor at all."""
        self._text = text
        if same:
            self._same, self._astral = True, []
            return
        #: The indexes of the characters outside the BMP, in order.
        self._astral = [match.start() for match in _ASTRAL.finditer(text)]
        self._same = not self._astral

    def to_qt(self, index: int) -> int:
        if self._same:
            return index
        return index + bisect.bisect_left(self._astral, index)

    def to_py(self, position: int) -> int:
        if self._same:
            return position
        # The k-th astral character (index a) begins at the position a + k;
        # a position inside its pair counts as the character's start.
        low, high = 0, len(self._astral)
        while low < high:
            middle = (low + high) // 2
            if self._astral[middle] + middle < position:
                low = middle + 1
            else:
                high = middle
        if low and self._astral[low - 1] + low - 1 == position - 1:
            return self._astral[low - 1]  # (inside the pair of the one before)
        return position - low


def language_of(path: str, text: str) -> str:
    """The language of the file *path* with the text *text* - its lexer's
    module loaded with it. The first one asked for costs 0.1 to 0.5 s
    (Pygments reads its lexers' file name patterns): a file opened in the
    background asks on its worker thread."""
    from ui.code_editor import _lexer

    language = language_for(posixpath.basename(path.replace("\\", "/")), text)
    _lexer(language)
    return language


class EditorTab(QWidget):
    """One file in the editor; *backend* None and *path* "" for an untitled
    tab (New) that has no file until its first save. *slices*: the text
    goes in a slice an event-loop turn (ui.editor_text: a file of some MB
    set at once held the window 0.1 to 0.3 s) - ``loading`` until it is
    all there, then ``loaded``."""

    modified_changed = pyqtSignal(bool)
    #: Edit Anyway on the note of a very long line: the window makes the
    #: tab writable.
    edit_anyway = pyqtSignal()
    #: The tab's text is all there (see *slices*).
    loaded = pyqtSignal()
    #: What the window shows of the tab changed (read-only after Show Anyway).
    changed = pyqtSignal()

    def __init__(self, backend, path: str, text: str, document: TextDocument, read_only: bool,
                 untitled_name: str = "", *, slices: bool = False, language: str | None = None) -> None:
        super().__init__()
        self.backend = backend
        self.path = path
        self.document = document
        self.untitled_name = untitled_name
        #: A line too long to show unwrapped is shown all the same (Show
        #: Anyway): the tab stays wrapped.
        self.long_line = False
        self.read_only = read_only
        self.loading = False
        #: How often the tab's format (its encoding, its line endings) was
        #: changed - part of revision(): a change of it during a save is no
        #: part of the file (N7-L7).
        self.format_changes = 0
        #: The revision() the file holds when it is not the undo stack's
        #: clean point: a save took the text at it while edits came in, and
        #: the clean point stayed at an older text - an undo back to that
        #: one read "unmodified" while the file held another (release review
        #: 0.15.186, N7-M2). None: the clean point is what was written.
        self.written: tuple[int, int] | None = None
        #: Steps the text was zoomed by (the preview follows them).
        self.zoom_steps = 0
        self.editor = BigTextEditor(self)
        self.editor.setAccessibleName(tr("Text of {name}").format(name=self.name))
        if path:
            # The language before the text: set after it, the whole text
            # was painted once more. (*language*: found already, off this thread.)
            self.editor.set_language(language if language is not None else language_of(path, text))
        self.editor.setReadOnly(read_only)
        self.editor.document().modificationChanged.connect(self._modification_changed)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        #: Said above the text: the file was not Unicode (shown as Latin-1).
        self.encoding_note = QLabel(tr(
            "{name} is not valid UTF-8: shown as Latin-1. A save keeps every byte that was not "
            "changed as it is.").format(name=_shown(self.name)))
        self.encoding_note.setWordWrap(True)
        self.encoding_note.setContentsMargins(6, 2, 6, 2)
        self.encoding_note.setHidden(not getattr(document, "not_unicode", False))
        layout.addWidget(self.encoding_note)
        self.long_line_note = QWidget(self)
        note = QHBoxLayout(self.long_line_note)
        note.setContentsMargins(6, 2, 6, 2)
        self.long_line_label = QLabel("")
        self.long_line_label.setWordWrap(True)
        self.show_anyway_button = QPushButton(tr("Show Anyway"))
        self.show_anyway_button.clicked.connect(self.show_long_lines)
        self.edit_anyway_button = QPushButton(tr("Edit Anyway"))
        self.edit_anyway_button.clicked.connect(self.edit_anyway.emit)
        note.addWidget(self.long_line_label, stretch=1)
        note.addWidget(self.show_anyway_button)
        note.addWidget(self.edit_anyway_button)
        self.long_line_note.hide()
        layout.addWidget(self.long_line_note)
        # The text and, beside it on request, its Markdown rendering
        # (set_preview): made only when first shown.
        self.split = QSplitter(Qt.Orientation.Horizontal)
        self.split.addWidget(self.editor)
        layout.addWidget(self.split)
        self.preview = None
        self._typed = False
        #: The preview is made anew after a pause in the typing.
        self._preview_timer = QTimer(self)
        self._preview_timer.setSingleShot(True)
        self._preview_timer.timeout.connect(self._render_preview)
        #: The preview's picture is kept while its page is made anew.
        self._thaw_timer = QTimer(self)
        self._thaw_timer.setSingleShot(True)
        self._thaw_timer.timeout.connect(self._thaw_preview)
        self._folds_timer = QTimer(self)
        self._folds_timer.setSingleShot(True)
        self._folds_timer.setInterval(0)
        self._folds_timer.timeout.connect(self._say_folds)
        self.editor.folds_changed.connect(self._folds_timer.start)
        self.editor.busy_changed.connect(self._busy_changed)
        if slices:
            self.loading = True
            self.editor.load_text(text, self._text_loaded)
        else:
            self.editor.setPlainText(text)
            self.editor.document().setModified(False)
        # (the document's own signal: the widget's textChanged also comes when the text's colours
        # are painted, 0.2 s after every key - the preview was made a second time for it)
        self.editor.document().contentsChange.connect(self._contents_changed)

    def _modification_changed(self, _modified: bool) -> None:
        if not self.loading:  # (a text going in is no change of the user's)
            self.modified_changed.emit(self.is_modified())

    def _text_loaded(self) -> None:
        self.loading = False
        self.written = None  # (the file's text, read anew: the clean point)
        self.editor.document().setModified(False)
        self.modified_changed.emit(False)
        if self.previewing:
            self._render_preview()
        self.loaded.emit()

    def _busy_changed(self, busy: bool) -> None:
        """(a paste, an undo ... in slices is over) the preview follows it now -
        not every slice of it."""
        if not busy and not self.loading:
            self._text_changed()

    @property
    def previewing(self) -> bool:
        return self.preview is not None and not self.preview.isHidden()

    def set_preview(self, on: bool) -> None:
        """Show (or hide) the text rendered as Markdown beside it, following
        the typing (ui.markdown_view: no HTML, nothing loaded from the
        network, images only from beside the file)."""
        if on and self.preview is None:
            from ui import markdown_view as MDV

            source = MDV.ImageSource(self.backend, self.path) if self.backend is not None else None
            self.preview = MDV.MarkdownView(source, outline=False, parent=self)
            # (axross-markdown has no pane: the hint named "F3 in the pane" there)
            hint = (tr("Links open in the Markdown viewer (F3 in the pane).") if program_name() == "axross"
                    else tr("Links open in the Markdown viewer, not in the preview."))
            self.preview.link.connect(lambda _url: self.preview.status.setText(hint))
            self.preview.shown.connect(self._follow_typing)
            self.preview.returned.connect(self._follow_typing)
            self.split.addWidget(self.preview)
            self.split.setSizes([1, 1])
            for _step in range(abs(self.zoom_steps)):  # (the size the text was zoomed to)
                self.preview.zoom_by(1 if self.zoom_steps > 0 else -1)
        if self.preview is None:
            return
        self.preview.setHidden(not on)
        if on and not self.loading:
            self._render_preview()

    def zoom(self, steps: int) -> None:
        """The text - and its preview - *steps* bigger; 0: the size they began with."""
        self.zoom_steps = self.zoom_steps + steps if steps else 0
        self.editor.zoom(steps)
        if self.preview is not None:
            self.preview.zoom_by(steps)

    def _contents_changed(self, _position: int, _removed: int, _added: int) -> None:
        self._text_changed()

    def _text_changed(self) -> None:
        """(the text changed) the preview made anew after a pause in the
        typing - the text is read then, not at every key: toPlainText() of
        20 MB at every key was 0.07 s of each."""
        if self.previewing and not self.editor.busy and not self.loading:
            self._typed = True
            self._preview_timer.start(self.preview.timer.interval())

    def _render_preview(self) -> None:
        if not self.previewing or self.editor.busy or self.loading:
            return
        if self.editor.big:
            # (a big text: read a slice a turn - all of 20 MB read at once was 0.085 s of the turn)
            self.editor.read_text(self._preview_read, "\n")
        else:
            self._preview_read(self.editor.plain_text())

    def _preview_read(self, text: str | None) -> None:
        """(the text read for the preview) its page made anew - unless it is the page's text already."""
        if sip.isdeleted(self) or not self.previewing or self.editor.busy or self.loading:
            return
        if text is None or self._preview_timer.isActive():
            if text is None:
                self._preview_timer.start(self.preview.timer.interval())  # (edited all the while: after the next pause)
            return
        preview = self.preview
        if text == preview.markdown and (getattr(preview, "_page", None) is not None
                                         or not getattr(preview, "_readable", True)):
            # Nothing of the text changed (its colours were painted: Qt says the text changed then too):
            # the page stays - or is on its way. The place typed at is still to be shown when this came
            # between the page's making and its showing: shown now, or by the page when it is readable.
            if self._typed and getattr(preview, "_readable", False):
                self._follow_typing()
            return
        self._show_preview(text)

    def _show_preview(self, text: str) -> None:
        """(the text read after a pause in the typing) its page made."""
        if sip.isdeleted(self) or not self.previewing or self._preview_timer.isActive():
            return  # (typed on meanwhile: the next pause's text is shown)
        preview = self.preview
        if self._typed:
            # The page is shown at the place typed at (_follow_typing), not back
            # where it was read before - and its picture stays until then: its
            # top was painted first, every time.
            preview.pending = ("scroll", preview.browser.verticalScrollBar().value())
            preview.browser.viewport().setUpdatesEnabled(False)
            self._thaw_timer.start(PREVIEW_HELD_MS)
        preview.render(text)

    def _thaw_preview(self) -> None:
        self._thaw_timer.stop()
        if self.preview is None or sip.isdeleted(self.preview):
            return
        viewport = self.preview.browser.viewport()
        if not viewport.updatesEnabled():
            viewport.setUpdatesEnabled(True)
            viewport.update()

    def _follow_typing(self) -> None:
        """The preview at the place typed (once it shows the text as it is now) - it stayed where it was:
        typed at line 170, the preview showed the top; and from the second edit on, where the first was."""
        if not self._typed or not self.previewing:
            return
        if self._preview_timer.isActive():  # (a page of the text before the typing, just shown - a long table's
            return  # first page: followed then, the typed one's never was - the next page follows the typing)
        self._typed = False
        self.preview.show_source_line(self.preview.markdown, self.editor.textCursor().blockNumber())
        # (the place is shown in this turn, or once its part is laid out: the picture back soon after)
        self._thaw_timer.start(PREVIEW_SETTLE_MS)

    @property
    def untitled(self) -> bool:
        return self.backend is None

    @property
    def name(self) -> str:
        if self.untitled:
            return self.untitled_name
        return posixpath.basename(self.path.replace("\\", "/")) or self.path

    def revision(self) -> tuple[int, int]:
        """The state of the tab's text and format: it changes with every edit
        (an undo too) and every change of the encoding or line endings."""
        return self.editor.changes, self.format_changes

    def is_modified(self) -> bool:
        """The tab's text (or format) is not what its file holds as far as is
        known: by the undo stack's clean point - or, when a save wrote a text
        that edits had already gone past (written), by the revision: an undo
        back to exactly the written text reads modified too, never the other
        way round."""
        if self.loading:
            return False
        if self.written is not None and self.revision() != self.written:
            return True
        return self.editor.document().isModified()

    def set_read_only(self, read_only: bool) -> None:
        self.read_only = read_only
        self.editor.setReadOnly(read_only)
        if not read_only:
            self.edit_anyway_button.hide()
            if self.long_line:
                self.long_line_note.hide()

    def mark_modified(self) -> None:
        """The format changed (Format > Encoding, Line Endings): modified, and
        a save that took the text before it does not count as its save."""
        self.format_changes += 1
        self.editor.document().setModified(True)
        self.modified_changed.emit(self.is_modified())

    def blocks(self) -> list[str]:
        """The text's lines as the file is to hold them (a folded line whole)."""
        return self.editor.blocks()

    # -- lines too long to lay out -----------------------------------------------------------

    def _say_folds(self) -> None:
        """The note above the text: which line is folded, and Show Anyway."""
        if self.long_line or sip.isdeleted(self.editor):
            return
        folded = self.editor.folded_lines()
        if not folded:
            self.long_line_note.hide()
            return
        line, chars = max(folded, key=lambda entry: entry[1])
        self.long_line_label.setText(tr(
            "Line {line} is {chars} characters long: folded into one mark – laid out, a line that "
            "long holds the window at every key. It is saved as it is; Find does not look into "
            "it.").format(line=line, chars=format_count(chars)))
        self.show_anyway_button.show()
        self.edit_anyway_button.hide()
        self.long_line_note.show()

    def show_long_lines(self) -> None:
        """Show Anyway: every line as it is, wrapped - the window is held
        while Qt lays a long one out, and at every key typed in it; a line
        longer than READ_ONLY_LINE_CHARS makes the tab read-only (Edit
        Anyway). The undo steps are gone."""
        editor = self.editor
        editor.finish_now()
        blocks = editor.blocks()
        modified = self.is_modified()
        longest, line = max(((len(block), number + 1) for number, block in enumerate(blocks)),
                            default=(0, 0))
        self.long_line = True
        editor.fold_limit = None
        editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        # Anywhere, not at a word boundary first: a line with no place
        # to break (a hex dump, a long token) was searched for one from
        # every character on - 1 MB held the window 145 s.
        editor.setWordWrapMode(QTextOption.WrapMode.WrapAnywhere)
        editor.setPlainText("\n".join(blocks))
        editor.document().setModified(modified)
        self.show_anyway_button.hide()
        if longest > READ_ONLY_LINE_CHARS:
            self.set_read_only(True)
            self.long_line_label.setText(tr(
                "Line {line} is {chars} characters long: shown wrapped and read-only – "
                "typing in it is slow.").format(line=line, chars=format_count(longest)))
            self.edit_anyway_button.show()
            self.long_line_note.show()
        else:
            self.long_line_note.hide()
        self.changed.emit()


class _FindEdit(QLineEdit):
    """The find bar's fields: Enter searches on, Shift+Enter back, Esc
    closes the bar (Enter with Shift searched forwards, Esc did nothing)."""

    #: Enter: True with Shift (backwards).
    submitted = pyqtSignal(bool)
    escaped = pyqtSignal()

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.submitted.emit(bool(event.modifiers() & Qt.KeyboardModifier.ShiftModifier))
            event.accept()
            return
        if event.key() == Qt.Key.Key_Escape:
            self.escaped.emit()
            event.accept()
            return
        super().keyPressEvent(event)


class _SearchStopped(Exception):
    """A search of the find bar was ended past its time."""


class FindBar(QWidget):
    """Find and replace in the current tab.

    A search never runs on the GUI thread but for a short text: what the
    user typed as it is (no Regex) is searched a window at a time on a
    worker thread (core.text_search), a regular expression in a child
    process that is ended past REGEX_SECONDS (core.lex_worker.find) - one
    that backtracks without end froze the window for good. It runs in the
    background (ui.background_task): the window takes every key meanwhile,
    and a Find Next pressed during it follows it - under a wait's note
    those presses were lost (release review 0.15.186, N7-M3)."""

    def __init__(self, window: "EditorWindow") -> None:
        super().__init__(window)
        self._window = window
        layout = QHBoxLayout(self)
        layout.setContentsMargins(4, 2, 4, 2)
        self.find_edit = _FindEdit()
        self.find_edit.setPlaceholderText(tr("Find"))
        self.find_edit.setAccessibleName(tr("Find"))
        self.find_edit.submitted.connect(lambda back: self.find_next(backwards=back))
        self.find_edit.escaped.connect(self.close_bar)
        self.replace_edit = _FindEdit()
        self.replace_edit.setPlaceholderText(tr("Replace with"))
        self.replace_edit.setAccessibleName(tr("Replace with"))
        self.replace_edit.submitted.connect(lambda _back: self.replace_one())
        self.replace_edit.escaped.connect(self.close_bar)
        self.regex = QCheckBox(tr("Regex"))
        self.case = QCheckBox(tr("Case"))
        self.whole_word = QCheckBox(tr("Whole word"))
        previous = QPushButton(tr("Previous"))
        previous.clicked.connect(lambda: self.find_next(backwards=True))
        following = QPushButton(tr("Next"))
        following.clicked.connect(lambda: self.find_next())
        replace = QPushButton(tr("Replace"))
        replace.clicked.connect(self.replace_one)
        replace_all = QPushButton(tr("Replace All"))
        replace_all.clicked.connect(self.replace_all)
        close = QPushButton("×")
        close.setFlat(True)
        close.setAccessibleName(tr("Close the find bar"))
        close.setToolTip(tr("Close the find bar (Esc)"))
        close.clicked.connect(self.close_bar)
        self.close_button = close
        self.message = QLabel("")
        self.replace_widgets = (self.replace_edit, replace, replace_all)
        for widget in (self.find_edit, previous, following, self.replace_edit, replace, replace_all,
                       self.regex, self.case, self.whole_word, self.message, close):
            layout.addWidget(widget)
        #: (the document, its revision, the text searched, its offsets): the
        #: text is read once for all the searches of a text unchanged.
        self._read: tuple | None = None
        #: A search runs (in the background); the presses meanwhile, to run after
        #: it: (the tab pressed in, the press).
        self._running = False
        self._queue: list = []
        #: What the last search ended with (find_next: found; replace_all: the count).
        self.last_result = None

    def close_bar(self) -> None:
        """Esc, or the bar's x: the bar gone, the keys back in the text - and
        the presses kept behind a search dropped (they went on moving the
        selection under the typing, a kept Replace All still replaced: final
        release review 1, U8-M1). The search running is not stopped: it is
        the one asked for (Replace All then Esc replaces), and the note's
        Cancel stops it."""
        self.drop_queued()
        self.hide()
        self._read = None  # (the text read for the searches: let go of)
        tab = self._window.current_tab()
        if tab is not None:
            tab.editor.setFocus()

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt
        if event.key() == Qt.Key.Key_Escape:  # (the focus on one of the bar's buttons or boxes)
            self.close_bar()
            event.accept()
            return
        super().keyPressEvent(event)

    def _pattern(self) -> re.Pattern | None:
        needle = self.find_edit.text()
        if not needle:
            return None
        # MULTILINE: ^ and $ are each line's start and end, as in every
        # editor - without it "^#include" was not found past line 1, and
        # Replace All of "\s+$" removed only the final newline.
        try:
            return text_search.compiled(needle, regex=self.regex.isChecked(), case=self.case.isChecked(),
                                        whole_word=self.whole_word.isChecked())
        except re.error as exc:
            self.message.setText(tr("Bad regex: {error}").format(error=exc))
            return None

    # -- one search at a time; the presses meanwhile follow it -----------------------------

    @property
    def searching(self) -> bool:
        """A search (or replacement) of the bar runs - in the background."""
        return self._running

    def drop_queued(self, *_args) -> None:
        """Drop the presses kept behind the search running: Esc, the note's
        Cancel, a tab switch (currentChanged) - none of them runs after it."""
        self._queue.clear()

    def _job(self, job, queued):
        """Run *job(ended)* - it calls ``ended(value)`` once, now or later;
        returns the value when it ended here, else None. A press while one
        runs is kept (*queued()*, in order, at most QUEUED_SEARCHES) and
        runs after it: F3 pressed while a search of a big text ran reached
        its note and was lost (release review 0.15.186, N7-M3) - in the
        tab it was pressed in only (U8-M1)."""
        if self._running:
            if len(self._queue) < QUEUED_SEARCHES:
                self._queue.append((self._window.current_tab(), queued))
            return None
        self._running = True
        out: list = []

        def ended(value) -> None:
            if out:
                return
            out.append(value)
            self.last_result = value
            self._running = False
            if self._queue and not sip.isdeleted(self):
                QTimer.singleShot(0, self._next_queued)

        try:
            job(ended)
        except BaseException:
            if not out:
                self._running = False
            raise
        return out[0] if out else None

    def _next_queued(self) -> None:
        if self._running or sip.isdeleted(self):
            return
        while self._queue:
            tab, queued = self._queue.pop(0)
            if tab is self._window.current_tab():  # (another tab now: not searched there)
                queued()
                return

    def _text_then(self, tab, then, stop) -> None:
        """*then(text, offsets)*: the text find searches (toPlainText(): a
        no-break space is a space there) and its offsets - read once per
        state of the document; a big text a slice a turn (the window takes
        input meanwhile). *stop(message)* when it could not be read."""
        editor = tab.editor
        document = editor.document()
        read = self._read
        if read is not None and read[0] is document and read[1] == editor.changes:
            then(read[2], read[3])
            return
        count = document.characterCount() - 1
        if not editor.big:
            text = editor.toPlainText()
            offsets = _Offsets(text, same=len(text) == count)
            self._read = (document, editor.changes, text, offsets)
            then(text, offsets)
            return

        # (a big text: a slice a turn, made what find searches off this thread)
        def shape(raw: str):
            text = raw.replace("\u2028", "\n").replace("\u00a0", " ")
            return text, _Offsets(text, same=len(text) == count)

        began = editor.changes

        def got(result, stamp) -> None:
            if sip.isdeleted(self) or sip.isdeleted(editor):
                stop(None)
                return
            text, offsets = result
            if stamp[0] != began:
                offsets = _Offsets(text)  # (edited while it was read: the count above is not its)
            self._read = (document, stamp[0], text, offsets)
            then(text, offsets)

        def failed(exc: BaseException) -> None:
            if isinstance(exc, Cancelled):
                self.drop_queued()  # (the note's Cancel: nothing kept runs after it)
                stop(tr("The search was cancelled."))
            else:
                stop(tr("The search could not be run: {error}").format(error=exc))

        self._window._read_then(tab, shape, got, failed, "\n", False)  # noqa: SLF001

    def _ask(self, op: str, pattern: re.Pattern, text: str, then, stop, **more) -> None:
        """One search: ``op`` "next" / "previous" (a span or None), "all"
        (pieces, count) or "one" (the replacement or None) - *then(answer)*;
        a short literal one at once, any other in the background (a thread;
        a regular expression in a child process ended past its time).
        *stop(message)* when it ended without an answer (cancelled, too
        slow, a bad replacement: said)."""
        from ui import background_task

        literal = not self.regex.isChecked()
        width = len(self.find_edit.text()) if literal else None
        template = more.get("template")

        def here():
            if op == "next":
                return text_search.find_next(pattern, text, more["start"], width)
            if op == "previous":
                return text_search.find_previous(pattern, text, more["start"], width)
            if op == "all":
                return text_search.replacements(pattern, text, None, template, width)
            return text_search.replace_one(pattern, text, None, template)

        def bad(exc: BaseException) -> None:
            if isinstance(exc, re.error):
                stop(tr("Bad replacement: {error}").format(error=exc))
            elif isinstance(exc, _SearchStopped):
                stop(tr("The search took longer than {n} s and was stopped.").format(
                    n=format(seconds, "g")))
            elif isinstance(exc, TimeoutError):
                stop(tr("The search took longer than {n} s and was stopped.").format(
                    n=format(limit, "g")))
            else:
                stop(tr("The search could not be run: {error}").format(error=exc))

        def cancelled() -> None:
            self.drop_queued()  # (the note's Cancel: nothing kept runs after it)
            stop(tr("The search was cancelled."))

        if literal:
            seconds = limit = IO_TIMEOUT_S
            # (a short text at once: a thread and an event loop of its own cost more than the search)
            if len(text) <= INLINE_SEARCH_CHARS:
                try:
                    answer = here()
                except re.error as exc:
                    bad(exc)
                    return
                then(answer)
                return
            background_task.start(self, here, then, failed=bad, on_cancel=cancelled,
                                  timeout=seconds, text=tr("Searching…"), title=tr("Find"))
            return
        request = {"op": op, "source": self.find_edit.text(), "case": self.case.isChecked(),
                   "whole_word": self.whole_word.isChecked(), "text": text, **more}
        seconds = REPLACE_SECONDS if op == "all" else REGEX_SECONDS
        limit = seconds + 30

        def child():
            from core import lex_worker

            try:
                return lex_worker.find(request, seconds)
            except lex_worker.FindTooSlow:
                raise _SearchStopped from None
            except lex_worker.LexError as exc:
                # (no child could be started, or it ended: said, never run here - it could not be stopped)
                log.warning("The search could not be run: %s", exc)
                return {"error": "child", "text": str(exc)}

        def answered(answer) -> None:
            if answer.get("error") == "template":
                bad(re.error(answer.get("text") or "bad replacement"))
                return
            if "error" in answer:
                stop(tr("The search could not be run: {error}").format(
                    error=answer.get("text") or answer["error"]))
                return
            if op == "all":
                then(([tuple(piece) for piece in answer["pieces"]], answer["count"]))
                return
            if op == "one":
                then(answer.get("new"))
                return
            span = answer.get("span")
            then(tuple(span) if span else None)

        background_task.start(self, child, answered, failed=bad, on_cancel=cancelled,
                              timeout=limit, text=tr("Searching…"), title=tr("Find"))

    def find_next(self, backwards: bool = False) -> bool | None:
        """Find the next (previous) match from the cursor and select it: True
        / False when that is known at once (a short text), else None - the
        search runs in the background and selects the match when it ends.
        A press while one runs follows it."""
        return self._job(lambda ended: self._find(backwards, ended),
                         lambda: self.find_next(backwards))

    def _find(self, backwards: bool, ended, tries: int = 3) -> None:
        tab = self._window.current_tab()
        pattern = self._pattern()
        if tab is None or pattern is None:
            ended(False)
            return
        self.message.setText("")
        editor = tab.editor

        def stop(message) -> None:
            if message and not sip.isdeleted(self):
                self.message.setText(message)
            ended(False)

        def with_text(text, offsets) -> None:
            if sip.isdeleted(self) or sip.isdeleted(editor):
                ended(False)
                return
            cursor = editor.textCursor()
            seen = editor.changes
            start = offsets.to_py(cursor.selectionStart() if backwards else cursor.selectionEnd())

            def found(span) -> None:
                if sip.isdeleted(self) or sip.isdeleted(editor):
                    ended(False)
                    return
                if editor.changes != seen:
                    # (the text changed meanwhile: the span is not its place - searched again)
                    if tries > 1:
                        self._find(backwards, ended, tries - 1)
                    else:
                        stop(tr("The text changed during the search; search again."))
                    return
                if span is None:
                    stop(tr("Not found"))
                    return
                cursor = editor.textCursor()
                cursor.setPosition(offsets.to_qt(span[0]))
                cursor.setPosition(offsets.to_qt(span[1]), QTextCursor.MoveMode.KeepAnchor)
                editor.setTextCursor(cursor)
                ended(True)

            self._ask("previous" if backwards else "next", pattern, text, found, stop, start=start)

        self._text_then(tab, with_text, stop)

    def replace_one(self) -> bool | None:
        """Replace the selected match, then find the next one: as find_next()."""
        return self._job(self._replace_one, self.replace_one)

    def _replace_one(self, ended) -> None:
        tab = self._window.current_tab()
        pattern = self._pattern()
        if tab is None or pattern is None or tab.read_only or tab.editor.busy:
            ended(False)
            return
        editor = tab.editor
        cursor = editor.textCursor()
        # As find saw it: a match across a line break is "\n" there, U+2029 here.
        selected = cursor.selectedText().translate(_AS_PLAIN_TEXT)

        def then_find() -> None:
            self._find(False, ended)

        if not selected:
            then_find()
            return
        anchor, position, seen = cursor.anchor(), cursor.position(), editor.changes

        def stop(message) -> None:
            if message and not sip.isdeleted(self):
                self.message.setText(message)
            ended(False)

        def got(new) -> None:
            if sip.isdeleted(self) or sip.isdeleted(editor):
                ended(False)
                return
            if new is not None:
                now = editor.textCursor()
                if editor.changes != seen or (now.anchor(), now.position()) != (anchor, position):
                    stop(tr("The text changed meanwhile: nothing replaced."))
                    return
                now.insertText(new)
            then_find()

        self._ask("one", pattern, selected, got, stop, template=self._replacement())

    def _replacement(self) -> str:
        """The replacement: as it is without Regex, else ``re``'s template."""
        return self.replace_edit.text()

    def replace_all(self) -> int | None:
        """Replace every match as one undo step; returns the count when it is
        known at once (of a big text: the matches found - they are put in a
        part a turn of the event loop, the bar says when it is done), else
        None: the search runs in the background, the bar says the count."""
        return self._job(self._replace_all, self.replace_all)

    def _replace_all(self, ended) -> None:
        tab = self._window.current_tab()
        pattern = self._pattern()
        if tab is None or pattern is None or tab.read_only or tab.editor.busy:
            ended(0)
            return
        editor = tab.editor
        limit = editor.fold_limit

        def stop(message) -> None:
            if message and not sip.isdeleted(self):
                self.message.setText(message)
            ended(0)

        def failed(exc: BaseException) -> None:
            if isinstance(exc, Cancelled):
                self.drop_queued()  # (the note's Cancel: nothing kept runs after it)
                stop(tr("The replacement was cancelled; nothing was changed."))
            else:
                stop(tr("The search could not be run: {error}").format(error=exc))

        # The blocks' own text, not toPlainText(): that one turns no-break
        # spaces into spaces and U+2028 into "\n", and what is between two
        # matches near each other is written back with them.
        def read(text, stamp) -> None:
            if sip.isdeleted(self) or sip.isdeleted(editor):
                ended(0)
                return
            offsets = _Offsets(text, same=len(text) == editor.document().characterCount() - 1)

            def searched(answer) -> None:
                pieces, count = answer
                if not count or limit is None:
                    apply(pieces, count, None)
                    return

                # (lines joined into one too long to lay out - every line break replaced by
                # nothing: the text is set anew, that line folded)
                def joined():
                    new = text_search.replaced(text, pieces)
                    return new if long_lines(new, limit) else None

                if len(text) <= INLINE_SEARCH_CHARS:
                    apply(pieces, count, joined())
                    return
                from ui import background_task

                background_task.start(
                    self, joined, lambda whole: apply(pieces, count, whole), failed=failed,
                    on_cancel=lambda: failed(Cancelled()), timeout=IO_TIMEOUT_S,
                    text=tr("Replacing…"), title=tr("Find"))

            def apply(pieces, count, whole) -> None:
                if sip.isdeleted(self) or sip.isdeleted(editor):
                    ended(0)
                    return
                if not count:
                    self.message.setText(tr("{n} replaced").format(n=0))
                    ended(0)
                    return
                if editor.busy or tab.revision() != stamp:
                    stop(tr("The text changed meanwhile: nothing replaced."))
                    return

                def done() -> None:
                    if not sip.isdeleted(self):
                        self.message.setText(tr("{n} replaced").format(n=count))

                self.message.setText(tr("Replacing {n}…").format(n=count))
                if whole is not None:
                    whole = editor.unfold_marks(whole)  # (a folded line is its mark there: put back whole)
                    if whole is None:
                        stop(tr("The text changed meanwhile: nothing replaced."))
                        return
                    editor.replace_range(0, editor.document().characterCount() - 1, whole, done)
                else:
                    editor.apply_edits([(offsets.to_qt(start), offsets.to_qt(end), new)
                                        for start, end, new in pieces], done)
                if len(text) <= INLINE_SEARCH_CHARS:
                    editor.finish_now()  # (a short text: replaced when this returns)
                ended(count)

            self._ask("all", pattern, text, searched, stop, template=self._replacement())

        self._window._read_then(tab, lambda raw: raw, read, failed, "\n", False)  # noqa: SLF001 - the window reads its tabs


#: Entries another part of the program adds to each new editor window
#: (called with the window at the end of its construction): an export that
#: does not ship that part registers nothing.
window_hooks: list = []


def program_name() -> str:
    """The program the editor is a window of: axross - or a program of its
    own made of axross's tools (axross-markdown: its editor was "Editor —
    axross")."""
    from PyQt6.QtWidgets import QApplication

    app = QApplication.instance()
    name = app.applicationName() if app is not None else ""
    return name if name.startswith("axross-") else "axross"


class EditorWindow(QMainWindow):
    #: (backend, path) after a save: the panes showing its folder refresh.
    saved = pyqtSignal(object, str)
    #: A tab was added (the main window shows the editor then).
    opened = pyqtSignal(object)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        set_window_icon(self, "edit")
        # Files being read in the background: (backend, path, job).
        self._loads: list[tuple[object, str, ScanJob]] = []
        #: Tabs with a read or write of their file under way (_io): disabled
        #: meanwhile, never saved twice at once, closed only once it ended.
        self._busy: dict[int, int] = {}
        #: The writes under way per tab (id), as core.text_document tickets:
        #: Close Anyway gives them up (N7-L1).
        self._tickets: dict[int, list] = {}
        #: Tabs (id) whose Ctrl+S came while they were saving: saved again after it.
        self._queued_saves: set[int] = set()
        #: The window closes once the saves its close asked for have ended.
        self._close_after_saves = False
        #: Loads started read-only (View) that an Edit asked for meanwhile.
        self._edit_wanted: list[tuple[object, str, ScanJob]] = []
        self.setWindowTitle(tr("Editor") + " — " + program_name())
        self.resize(1000, 720)
        self.tabs = QTabWidget()
        self.tabs.setTabsClosable(True)
        self.tabs.setMovable(True)
        self.tabs.setDocumentMode(True)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        #: Called with (menu, tab) for the text's and the tab's right-click menus.
        self.menu_extras: list = []
        self.tabs.tabBar().setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tabs.tabBar().customContextMenuRequested.connect(self._show_tab_menu)
        self.tabs.currentChanged.connect(lambda _i: self._update_status())
        self.find_bar = FindBar(self)
        self.find_bar.hide()
        # (presses kept for the tab left are not run in the next one: U8-M1)
        self.tabs.currentChanged.connect(self.find_bar.drop_queued)
        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.tabs, 1)
        layout.addWidget(self.find_bar)
        self.setCentralWidget(central)
        self.position_label = QLabel("")
        self.encoding_label = QLabel("")
        self.eol_label = QLabel("")
        self.language_combo = QComboBox()
        self.language_combo.addItems(LANGUAGES)
        self.language_combo.setEditable(True)
        self.language_combo.activated.connect(lambda _i: self._language_chosen())
        for widget in (self.position_label, self.encoding_label, self.eol_label, self.language_combo):
            self.statusBar().addPermanentWidget(widget)
        self._untitled_count = 0
        #: Markdown files open with their preview beside them (axross-markdown).
        self.preview_new_tabs = False
        self._build_menus()
        self._add_corner()
        for hook in window_hooks:
            hook(self)

    def _add_corner(self) -> None:
        """The menu bar is the title bar: the name and ``_ [] x`` at its right
        end, as every window has them (ui/close_corner.py). The [x] is
        close(), so unsaved tabs ask as always."""
        from ui.close_corner import add_title_bar

        add_title_bar(self)

    # -- menus ---------------------------------------------------------------------------

    def _action(self, menu, text, slot, shortcut=None, checkable=False) -> QAction:
        action = menu.addAction(tr(text))
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        action.setCheckable(checkable)
        # A checkable action also changes by setChecked, which emits toggled only.
        (action.toggled if checkable else action.triggered).connect(slot)
        return action

    def _build_menus(self) -> None:
        bar = self.menuBar()
        file_menu = bar.addMenu(tr("&File"))
        self._action(file_menu, "&New", lambda: self.new_tab(), "Ctrl+N")
        self._action(file_menu, "&Open…", lambda: self.open_dialog(background=True), "Ctrl+O")
        file_menu.addSeparator()
        self._action(file_menu, "&Save", lambda: self.save_current(), "Ctrl+S")
        self._action(file_menu, "Save &As…", lambda: self.save_as(), "Ctrl+Shift+S")
        # Ctrl+Shift+S is Save As everywhere; Save All takes Kate's key.
        self._action(file_menu, "Save A&ll", lambda: self.save_all(), "Ctrl+L")
        self.reload_action = self._action(file_menu, "&Reload", lambda: self.reload_current())
        self._add_bookmark_action(file_menu)
        self.file_menu = file_menu
        file_menu.addSeparator()
        self._action(file_menu, "&Close Tab", lambda: self.close_tab(self.tabs.currentIndex()), "Ctrl+W")
        # The window's [x] as a menu entry and a key (a tiling window manager
        # draws no title bar): close() - every unsaved tab asks (closeEvent).
        self.close_window_action = self._action(file_menu, "Close &Window", lambda: self.close(),
                                                "Ctrl+Shift+W")
        file_menu.addSeparator()
        # Ctrl+Q, not StandardKey.Quit: that one is empty on Windows, and
        # axross's main window has Ctrl+Q too (macOS reads it as Cmd+Q).
        self.quit_action = self._action(file_menu, "&Quit", lambda: self.quit_program(), "Ctrl+Q")
        self.quit_action.setMenuRole(QAction.MenuRole.QuitRole)
        self.quit_action.setStatusTip(
            tr("Quit {name}; unsaved changes are asked about first").format(name=program_name()))
        edit = bar.addMenu(tr("&Edit"))
        for text, name, shortcut in (("&Undo", "undo", "Ctrl+Z"), ("&Redo", "redo", "Ctrl+Y"),
                                     ("Cu&t", "cut", "Ctrl+X"), ("&Copy", "copy", "Ctrl+C"),
                                     ("&Paste", "paste", "Ctrl+V"), ("Select &All", "selectAll", "Ctrl+A")):
            action = edit.addAction(tr(text))
            action.setShortcut(QKeySequence(shortcut))
            action.setShortcutContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            action.triggered.connect(lambda _c=False, n=name: self._editor_call(n))
        edit.addSeparator()
        self._action(edit, "&Find…", lambda: self.show_find(False), "Ctrl+F")
        self._action(edit, "R&eplace…", lambda: self.show_find(True), "Ctrl+H")
        self._action(edit, "Find &Next", lambda: self.find_bar.find_next(), "F3")
        self._action(edit, "&Go to Line…", lambda: self._ask_line(), "Ctrl+G")
        view = bar.addMenu(tr("&View"))
        self.wrap_action = self._action(view, "&Wrap Lines", lambda on: self._set_wrap(on), checkable=True)
        self._action(view, "Zoom &In", lambda: self._zoom(1), "Ctrl++")
        self._action(view, "Zoom &Out", lambda: self._zoom(-1), "Ctrl+-")
        self._action(view, "&Actual Size", lambda: self._zoom(0), "Ctrl+0")
        view.addSeparator()
        self.preview_action = self._action(view, "&Markdown Preview", lambda on: self._set_preview(on),
                                           "Ctrl+Shift+M", checkable=True)
        fmt = bar.addMenu(tr("F&ormat"))
        endings = fmt.addMenu(tr("Line &Endings"))
        for label, newline in (("LF (Unix)", "\n"), ("CRLF (Windows)", "\r\n"), ("CR (old Mac)", "\r")):
            self._action(endings, label, lambda _c=False, n=newline: self.set_newline(n))
        encodings = fmt.addMenu(tr("En&coding"))
        for label, codec, bom in ENCODINGS:
            self._action(encodings, label, lambda _c=False, c=codec, b=bom: self.set_encoding(c, bom=b))

    # -- the tabs' right-click menu --------------------------------------------------------

    def tab_menu(self, tab: EditorTab) -> QMenu:
        """The right-click menu of *tab*'s handle in the tab bar."""
        menu = QMenu(self)
        close = menu.addAction(tr("&Close Tab"))
        close.setObjectName("axEditorTabCloseAction")
        close.triggered.connect(lambda _c=False: self.close_tab(self.tabs.indexOf(tab)))
        copy = menu.addAction(tr("Copy Path"))
        copy.setObjectName("axEditorTabCopyPathAction")
        copy.setEnabled(bool(tab.path) and not tab.untitled)
        copy.triggered.connect(lambda _c=False: QApplication.clipboard().setText(tab.path))
        self._extend_menu(menu, tab)
        return menu

    def _show_tab_menu(self, pos) -> None:
        bar = self.tabs.tabBar()
        widget = self.tabs.widget(bar.tabAt(pos))
        if isinstance(widget, EditorTab):
            menu = self.tab_menu(widget)
            menu.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
            menu.popup(bar.mapToGlobal(pos))

    def _extend_menu(self, menu, tab: EditorTab) -> None:
        if self.menu_extras:
            menu.addSeparator()
            for extra in self.menu_extras:
                extra(menu, tab)

    def _add_bookmark_action(self, menu) -> None:
        """Bookmark Document, inside axross (a main window owns this one)."""
        from ui import viewer_window as VW

        add = (getattr(VW.owner_window(self), "bookmark_document", None)
               if self.parentWidget() is not None else None)
        if add is None:
            return

        def bookmark() -> None:
            tab = self.current_tab()
            if tab is None or tab.untitled:
                self.statusBar().showMessage(tr("Save the file first to bookmark it."), 6000)
                return
            add(tab.backend, tab.path)

        self.bookmark_action = self._action(menu, "&Bookmark Document", bookmark)
        # The key that bookmarks files in the main window: here, the open one.
        self.bookmark_action.setShortcut("Ctrl+Shift+O")

    def quit_program(self) -> bool | None:
        """File > Quit (Ctrl+Q). Inside axross - a main window owns this
        window - it is axross's own Quit: the main window's close, which asks
        in turn about phone writes, unsaved scripts, running transfers,
        keyring writes, this window's unsaved tabs, then the editor and
        viewer windows of their own and FUSE mounts. A No or Cancel stops it
        there; what closed before (this window, when a later window's
        question is cancelled) stays closed. On its own (axross-markdown) it
        is quit_windows(), and returns what that returns. Inside axross:
        whether the main window closed - False also while the editor's save
        runs, axross closing once it is written (_quit_after_editor)."""
        owner = self.parentWidget()
        if owner is not None:
            return owner.window().close()
        return quit_windows()

    def _editor_call(self, name: str) -> None:
        tab = self.current_tab()
        if tab is not None:
            getattr(tab.editor, name)()

    # -- tabs ----------------------------------------------------------------------------

    def current_tab(self) -> EditorTab | None:
        widget = self.tabs.currentWidget()
        return widget if isinstance(widget, EditorTab) else None

    def _tabs(self) -> list[EditorTab]:
        return [self.tabs.widget(i) for i in range(self.tabs.count())]

    @staticmethod
    def _same_backend(a, b) -> bool:
        """Whether *a* and *b* show the same files: the same object, or two
        plain LocalFS - every local pane has one of its own, and the same
        file opened from two of them became two tabs with separate edits.
        A LocalFS subclass (an MTP device) is a filesystem of its own."""
        from core.local_fs import LocalFS

        return a is b or (type(a) is LocalFS and type(b) is LocalFS)

    @staticmethod
    def _is_local(backend) -> bool:
        """A plain local file system: saved and opened through the local
        file dialog. Anything else (a LocalFS subclass such as an MTP
        device included) is a backend of its own."""
        from core.local_fs import LocalFS

        return type(backend) is LocalFS

    def _tab_of(self, backend, path: str, *, besides: EditorTab | None = None) -> EditorTab | None:
        """The open tab showing *path* on *backend* (other than *besides*)."""
        for tab in self._tabs():
            if (tab is not besides and not tab.untitled and tab.path == path
                    and self._same_backend(tab.backend, backend)):
                return tab
        return None

    def is_loading(self, backend, path: str) -> bool:
        """Whether *path* on *backend* is being read for a tab."""
        return any(self._same_backend(b, backend) and p == path for b, p, _job in self._loads)

    def open_file(self, backend, path: str, *, read_only: bool = False,
                  background: bool = False) -> EditorTab | None:
        """The tab of *path* on *backend*, opened now or already open.

        With *background* a file not open yet is read off the GUI thread -
        a slow remote file freezes no window - and None is returned; the
        tab follows with the ``opened`` signal (an unreadable file: a
        message instead)."""
        tab = self._tab_of(backend, path)
        if tab is not None:
            if not read_only:
                self._make_writable(tab)
            self.tabs.setCurrentWidget(tab)
            return tab
        if background:
            self._load_in_background(backend, path, read_only)
            return None
        document = TextDocument(backend, path)
        try:
            text = document.load()
        except OSError as exc:
            self._report_unreadable(path, exc)
            return None
        return self._add_tab(EditorTab(backend, path, text, document, read_only))

    def new_tab(self) -> EditorTab:
        """File > New: an empty untitled tab (UTF-8, LF); its first save
        asks where."""
        self._untitled_count += 1
        name = tr("Untitled-{n}").format(n=self._untitled_count)
        return self._add_tab(EditorTab(None, "", "", TextDocument.untitled(), False, name))

    def open_dialog(self, background: bool = False) -> list[EditorTab]:
        """File > Open…: files picked on the local file system, each in its
        tab. A remote file opens from its pane (Edit / F4): the pane is that
        backend's file browser, axross has no remote file dialog. With
        *background* (the menu) each is read off the GUI thread and its tab
        follows (open_file): none is returned for those."""
        from core.local_fs import LocalFS

        tabs = []
        for path in self._ask_open_paths():
            tab = self.open_file(LocalFS(), path, background=background)
            if tab is not None:
                tabs.append(tab)
        return tabs

    def _start_folder(self) -> str:
        """Where the local file dialogs start: the current local tab's
        folder, else the home folder."""
        tab = self.current_tab()
        if tab is not None and not tab.untitled and self._is_local(tab.backend):
            return os.path.dirname(tab.path)
        return os.path.expanduser("~")

    def _ask_open_paths(self) -> list[str]:
        paths, _filter = QFileDialog.getOpenFileNames(self, tr("Open"), self._start_folder(),
                                                      options=_dialog_options())
        return list(paths)

    def _report_unreadable(self, path: str, exc: BaseException) -> None:
        QMessageBox.warning(
            self, tr("Open"), tr("Cannot open {path}:\n{error}").format(path=path, error=exc))

    def _load_in_background(self, backend, path: str, read_only: bool) -> None:
        if self.is_loading(backend, path):
            # The tab is on its way; an Edit while a View reads it wants
            # it writable.
            if not read_only:
                self._edit_wanted.extend(
                    e for e in self._loads
                    if self._same_backend(e[0], backend) and e[1] == path)
            return
        document = TextDocument(backend, path)
        job = ScanJob(self)
        entry = (backend, path, job)
        self._loads.append(entry)
        job.finished.connect(
            lambda kind, value, _cancelled, e=entry, d=document, ro=read_only:
            self._background_loaded(e, d, ro, kind, value)
        )
        self.statusBar().showMessage(tr("Opening {path}…").format(path=path))
        def read(_cancel, _progress) -> tuple[str, str]:
            text = document.load()
            return text, language_of(path, text)

        job.start(read)

    def _background_loaded(self, entry, document: TextDocument, read_only: bool,
                           kind: str, value) -> None:
        if entry not in self._loads:
            return  # dropped: the window closed meanwhile
        self._loads.remove(entry)
        if entry in self._edit_wanted:
            self._edit_wanted.remove(entry)
            read_only = False
        backend, path, job = entry
        job.deleteLater()
        if not self._loads:  # another file may still be on its way
            self.statusBar().clearMessage()
        if kind != "done":
            log.info("Cannot open %s: %s", path, value)
            self._report_unreadable(path, value)
            return
        tab = self._tab_of(backend, path)
        if tab is not None:  # opened meanwhile without the background
            if not read_only:
                self._make_writable(tab)
            self.tabs.setCurrentWidget(tab)
            return
        # (its text a slice a turn: set at once, 1 MB and more held the window 0.12 to 0.29 s)
        text, language = value
        self._add_tab(EditorTab(backend, path, text, document, read_only, slices=True, language=language))

    def _add_tab(self, tab: EditorTab) -> EditorTab:
        tab.modified_changed.connect(lambda _m, t=tab: self._update_title(t))
        tab.editor.cursorPositionChanged.connect(self._update_status)
        tab.editor.setLineWrapMode(
            QPlainTextEdit.LineWrapMode.WidgetWidth if self.wrap_action.isChecked() or tab.long_line
            else QPlainTextEdit.LineWrapMode.NoWrap)
        if self.menu_extras:
            tab.editor.context_extras = lambda menu, t=tab: self._extend_menu(menu, t)
        tab.edit_anyway.connect(lambda t=tab: self._make_writable(t))
        tab.changed.connect(lambda t=tab: self._tab_changed(t))
        tab.loaded.connect(lambda t=tab: self._tab_changed(t))
        index = self.tabs.addTab(tab, "")
        self._update_title(tab)
        if getattr(tab.document, "not_unicode", False):
            self.statusBar().showMessage(tab.encoding_note.text(), 8000)
        if self.preview_new_tabs and tab.path.lower().endswith((".md", ".markdown", ".mdown", ".mkd")):
            tab.set_preview(True)
        self.tabs.setCurrentIndex(index)
        self._update_status()
        tab.editor.setFocus()
        self.opened.emit(tab)
        return tab

    def _make_writable(self, tab: EditorTab) -> None:
        """Edit (F4) of a file a View (F3) opened read-only: the same tab,
        writable now - not the read-only one back, whose Save refused."""
        if not tab.read_only:
            return
        tab.set_read_only(False)
        self._update_title(tab)
        self._update_status()

    def _tab_changed(self, tab: EditorTab) -> None:
        if not sip.isdeleted(self) and not sip.isdeleted(tab):
            self._update_title(tab)
            self._update_status()

    def _update_title(self, tab: EditorTab) -> None:
        index = self.tabs.indexOf(tab)
        if index < 0:
            return
        name = _shown(tab.name)  # as the pane shows names
        tab.editor.setAccessibleName(tr("Text of {name}").format(name=name))
        for side in (QTabBar.ButtonPosition.RightSide, QTabBar.ButtonPosition.LeftSide):
            button = self.tabs.tabBar().tabButton(index, side)
            if button is not None:  # (the tab's x: it had no name a screen reader could say)
                button.setAccessibleName(tr("Close {name}").format(name=name))
                button.setToolTip(tr("Close {name}").format(name=name))
        title = (tr("{name} [read-only]").format(name=name) if tab.read_only else name) \
            + (" *" if tab.is_modified() else "")
        self.tabs.setTabText(index, title)
        if tab.untitled:
            tip = tr("{name} (not saved yet)").format(name=name)
        else:
            tip = f"{_shown(tab.path)} [{getattr(tab.backend, 'name', '')}]"
        self.tabs.setTabToolTip(index, tip)

    def _update_status(self) -> None:
        tab = self.current_tab()
        if tab is None:
            for label in (self.position_label, self.encoding_label, self.eol_label):
                label.setText("")
            return
        cursor = tab.editor.textCursor()
        self.position_label.setText(tr("Ln {line}, Col {col}").format(
            line=cursor.blockNumber() + 1, col=cursor.positionInBlock() + 1))
        self.encoding_label.setText(tab.document.encoding_name)
        self.eol_label.setText(tab.document.newline_name)
        self.language_combo.setCurrentText(tab.editor.language)
        # (only shown as it is: its toggled signal set the tab's preview again - a move of the cursor, a tab
        # chosen, made the preview of all of the text anew, 0.012 s of the turn and a parse on a worker)
        blocked = self.preview_action.blockSignals(True)
        try:
            self.preview_action.setChecked(tab.previewing)
        finally:
            self.preview_action.blockSignals(blocked)

    def _set_preview(self, on: bool) -> None:
        tab = self.current_tab()
        if tab is not None:
            tab.set_preview(on)

    def _language_chosen(self) -> None:
        tab = self.current_tab()
        if tab is not None:
            tab.editor.set_language(self.language_combo.currentText())
            self.language_combo.setCurrentText(tab.editor.language)

    # -- saving --------------------------------------------------------------------------

    def rebind_backend(self, old, new) -> int:
        """Tabs opened through the session *old* (dropped, then replaced by
        an automatic reconnect) save through *new* from now on - not the
        dead one, where every Save failed with "Not connected". How many."""
        moved = 0
        for tab in self._tabs():
            if tab.backend is old:
                tab.backend = new
                if getattr(tab.document, "backend", None) is old:
                    tab.document.backend = new
                moved += 1
        return moved

    def save_tab(self, tab: EditorTab, done=None) -> bool | None:
        """Save *tab* to its file - in the background (_io): the conflict
        check and the write are one call there, so no Cancel can skip the
        check (N5-M1). True / False when that is known at once, else None:
        *done(saved)* is told when it has ended."""
        def end(saved: bool) -> bool:
            if done is not None:
                done(saved)
            return saved

        if tab.read_only:
            self.statusBar().showMessage(tr("{name} is open read-only").format(name=tab.name), 4000)
            return end(False)
        if self._still_going_in(tab):
            return end(False)
        if self._busy.get(id(tab)):
            # A second Ctrl+S while one saves: saved again once it has ended
            # (what was typed meanwhile), not just refused (N7-L8).
            self._queued_saves.add(id(tab))
            self.statusBar().showMessage(tr(
                "{name} is being saved; it is saved again once that has ended.").format(
                name=tab.name), 4000)
            return end(False)
        if tab.untitled:
            return self.save_as(tab, done=done)
        outcome: list[bool] = []

        def finish(saved: bool) -> None:
            outcome.append(end(saved))

        release = self._mark_busy(tab)

        def read(blocks: list[str], stamp) -> None:
            release()
            if self._gone(tab):
                finish(False)
                return
            self._write_blocks(tab, blocks, stamp, finish)

        def unread(exc: BaseException) -> None:
            release()
            if not self._gone(tab):
                self.statusBar().showMessage(tr("{name} was not saved: {error}").format(
                    name=tab.name, error=exc), 6000)
            finish(False)
            self._close_if_asked()

        # The text, read here (the widget is the GUI thread's) - a big one a
        # slice a turn, the keys typed meanwhile typed after it: it was read
        # under a note that blocked the window, and they were lost (N7-M3).
        self._blocks_then(tab, read, unread)
        return outcome[0] if outcome and outcome[0] is False else None

    def _write_blocks(self, tab: EditorTab, blocks: list[str], stamp, end) -> None:
        """save_tab(): *blocks* - *tab*'s text at its revision *stamp* -
        written to its file, after the checks and questions; *end(saved)*."""
        # What the user said yes to so far: each question is asked once, and
        # nothing is written before the last of them is answered.
        said = {"force": False, "ask_gone": True, "ask_read_only": True, "ask_unchecked": True}
        questions = {
            "conflict": ("force", True, tr("File Changed"), tr(
                "{path} was changed since it was opened. Overwrite it with your version?")),
            "gone": ("ask_gone", False, tr("File Gone"), tr(
                "{path} is no longer there: it was deleted or moved since it was opened. "
                "Create it again?")),
            "read-only": ("ask_read_only", False, tr("Read-Only File"), tr(
                "{path} is marked read-only. Replace it anyway? It stays read-only.")),
            # (it was written blind: N6-L6)
            "unchecked": ("ask_unchecked", False, tr("Not Checked"), tr(
                "Whether {path} was changed since it was opened could not be checked. "
                "Save anyway?")),
        }

        ticket = write_ticket(tab.backend, tab.path)

        def attempt() -> None:
            self._io(tab, lambda: tab.document.save(blocks, ticket=ticket, **said), "Writing",
                     answered, not_saved, write=True, ticket=ticket)

        def answered(result) -> None:
            if self._gone(tab):
                if result == "saved" and ticket.abandoned.is_set():
                    self._landed_late(tab.document.backend, tab.document.path)
                end(result == "saved")  # the window or tab went meanwhile: no question
                return
            if result == "abandoned":
                end(False)  # (given up by Close Anyway before it wrote: nothing written)
                return
            if result in questions:
                option, value, title, text = questions[result]
                answer = QMessageBox.question(
                    self, title, as_written(text.format(path=tab.path)),
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if answer != QMessageBox.StandardButton.Yes:
                    end(False)
                    return
                said[option] = value
                attempt()
                return
            self._mark_saved(tab, stamp)
            self._update_title(tab)
            self._update_status()
            self.statusBar().showMessage(tr("Saved {name}").format(name=tab.name), 3000)
            self.saved.emit(tab.backend, tab.path)
            end(True)

        def not_saved(exc: BaseException) -> None:
            if isinstance(exc, UnicodeEncodeError):
                QMessageBox.critical(self, tr("Save"), tr(
                    "The text holds characters {encoding} cannot store; nothing was written. "
                    "Choose another encoding (Format → Encoding).\n{error}").format(
                    encoding=tab.document.encoding_name, error=exc))
                end(False)
                return
            # (any failure is "not saved", never "saved": an OSError, or a
            # library error of a backend)
            log.warning("Saving %s failed", tab.path, exc_info=not isinstance(exc, OSError))
            if not self._gone(tab):
                QMessageBox.critical(self, tr("Save"), self._not_saved_text(tab.path, exc))
            end(False)

        attempt()

    def _landed_late(self, backend, path: str) -> None:
        """A save given up by Close Anyway ended after all and wrote its text:
        said (the box had said the file stays as it was), and every tab
        open on that file asks before its next save overwrites it (the
        conflict check sees it changed)."""
        name = posixpath.basename(path.replace("\\", "/")) or path
        log.warning("A save of %s given up by Close Anyway ended after all and replaced the file", path)
        if sip.isdeleted(self):
            return
        self.statusBar().showMessage(tr(
            "A save of {name} given up earlier ended after all and replaced the file.").format(
            name=name), 10000)

    def _blocks_then(self, tab: EditorTab, then, failed) -> None:
        """*then(blocks, stamp)*: *tab*'s lines as its file is to hold them
        (EditorTab.blocks()) and its revision() they are of - at once for a
        text that is not big; a big one is read a slice a turn and split off
        the GUI thread, the window takes input all the while. *failed(exc)*:
        an OSError (edited all the while, closed) or Cancelled."""
        self._read_then(tab, lambda raw: raw.split("\u2029"), then, failed)

    @staticmethod
    def _not_saved_text(path: str, exc: BaseException) -> str:
        if isinstance(exc, TimeoutError):
            return tr("{path} was not saved within {seconds} s; the write may still end in "
                      "the background. The tab stays marked modified.").format(
                path=path, seconds=f"{SAVE_TIMEOUT_S:g}")
        return tr("Cannot save {path}:\n{error}").format(path=path, error=exc)

    def _read_then(self, tab: EditorTab, shape, then, failed, between: str = "\u2029",
                   whole: bool = True) -> None:
        """*then(shape(text), stamp)*: *tab*'s text as its blocks hold it
        (*between* two of them; a folded line whole - not *whole*: its mark,
        as in the document) and the tab's revision() it is of. A text that is
        not big at once, here; a big one read a slice a turn, the keys typed
        meanwhile kept and typed after it, *shape* run off the GUI thread:
        all of 20 MB read and split into its lines at once was a turn of
        0.13 s - and a wait for it under a note that blocked the window
        dropped every key typed then (release review 0.15.186, N7-M3).
        *failed(exc)*: OSError (the text was edited all the while), or
        Cancelled (its note's Cancel)."""
        editor = tab.editor
        if not editor.big:
            editor.finish_now()
            raw = editor.document().toRawText()
            if whole and editor.has_folds:
                raw = editor.unfold_marks(raw)
            then(shape(raw if between == "\u2029" else raw.replace("\u2029", between)), tab.revision())
            return
        from ui import background_task

        name = tab.name
        self.statusBar().showMessage(tr(
            "Reading the text of {name}… (what is typed meanwhile follows)").format(name=name))

        def read(text) -> None:
            if self._gone(tab):
                failed(OSError("the tab was closed while its text was read"))
                return
            self.statusBar().clearMessage()
            if text is None:
                failed(OSError("the text was changed while it was read"))
                return
            stamp = tab.revision()  # (the text read is of now: nothing changed it in between)
            task = background_task.start(
                self, lambda: shape(text), lambda result: then(result, stamp), failed=failed,
                on_cancel=lambda: failed(Cancelled()), timeout=IO_TIMEOUT_S,
                text=tr("Reading the text of {name}…").format(name=name), title=tr("Editor"))
            if task is None:
                return  # (failed was told)

        editor.read_text(read, between, whole, hold=True)

    def _still_going_in(self, tab: EditorTab) -> bool:
        """Whether *tab*'s text is not all there yet (a file being put in, a
        paste, an undo in slices) - said in the status bar: a save now wrote
        a part of it."""
        if not (tab.loading or tab.editor.busy):
            return False
        self.statusBar().showMessage(
            tr("{name} is still being put in; save it in a moment.").format(name=tab.name), 4000)
        return True

    def save_as(self, tab: EditorTab | None = None, done=None) -> bool | None:
        """File > Save As…: *tab* (the current one) written to a file the
        user picks - on the local file system for a local or untitled tab,
        on the tab's own backend otherwise. An existing file asks before it
        is replaced; the tab then is the new file. The check and the write
        run in the background (_io): True / False when known at once, else
        None and *done(saved)* later."""
        def end(saved: bool) -> bool:
            if done is not None:
                done(saved)
            return saved

        tab = tab if tab is not None else self.current_tab()
        if tab is None:
            return end(False)
        if tab.read_only:
            self.statusBar().showMessage(tr("{name} is open read-only").format(name=tab.name), 4000)
            return end(False)
        if self._still_going_in(tab) or self._is_busy(tab):
            return end(False)
        target = self._ask_save_path(tab)
        if target is None:
            return end(False)
        backend, path = target
        if not tab.untitled and path == tab.path and self._same_backend(backend, tab.backend):
            return self.save_tab(tab, done=done)  # its own file: the conflict check of a save
        if self._tab_of(backend, path, besides=tab) is not None:
            QMessageBox.warning(self, tr("Save As"), tr(
                "{path} is open in another tab. Close that tab first, or save under another "
                "name.").format(path=path))
            return end(False)

        def look() -> tuple[bool, bool]:
            there = backend.exists(path)
            return there, bool(there and backend.is_dir(path))

        def looked(answer) -> None:
            exists, folder = answer
            if self._gone(tab):
                end(False)
                return
            if folder:
                QMessageBox.warning(self, tr("Save As"), tr(
                    "{path} is a folder. Choose a file name.").format(path=path))
                end(False)
                return
            if exists and QMessageBox.question(
                    self, tr("Save As"),
                    as_written(tr("{path} already exists. Replace it?").format(path=path)),
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
                end(False)
                return
            write()

        def not_looked(exc: BaseException) -> None:
            # Unknown is not "free": writing now could replace a file the
            # user was never asked about.
            if not self._gone(tab):
                QMessageBox.critical(self, tr("Save As"), tr(
                    "Cannot check whether {path} already exists; nothing was written.\n"
                    "{error}").format(path=path, error=exc))
            end(False)

        def write() -> None:
            release = self._mark_busy(tab)

            def unread(exc: BaseException) -> None:
                release()
                if not self._gone(tab):
                    self.statusBar().showMessage(tr("{name} was not saved: {error}").format(
                        name=tab.name, error=exc), 6000)
                end(False)
                self._close_if_asked()

            def read(blocks: list[str], stamp) -> None:
                release()
                if self._gone(tab):
                    end(False)
                    return
                write_blocks(blocks, stamp)

            self._blocks_then(tab, read, unread)

        def write_blocks(blocks: list[str], stamp) -> None:
            ticket = write_ticket(backend, path)

            def written(result) -> None:
                if self._gone(tab):
                    if result == "saved" and ticket.abandoned.is_set():
                        self._landed_late(backend, path)
                    end(result == "saved")
                    return
                if result != "saved":
                    end(False)
                    return
                tab.backend, tab.path = backend, path
                # Before the language changes: highlighting anew counts as a
                # change of the document (its revision), not of the text.
                self._mark_saved(tab, stamp)
                # The language follows the new name, unless the name says nothing.
                language = language_for(posixpath.basename(path.replace("\\", "/")), "")
                if language != TEXT_ONLY:
                    tab.editor.set_language(language)
                self._update_title(tab)
                self._update_status()
                self.statusBar().showMessage(tr("Saved {name}").format(name=tab.name), 3000)
                self.saved.emit(tab.backend, tab.path)
                end(True)

            def not_written(exc: BaseException) -> None:
                if isinstance(exc, UnicodeEncodeError):
                    QMessageBox.critical(self, tr("Save"), tr(
                        "The text holds characters {encoding} cannot store; nothing was written. "
                        "Choose another encoding (Format → Encoding).\n{error}").format(
                        encoding=tab.document.encoding_name, error=exc))
                elif not self._gone(tab):
                    QMessageBox.critical(self, tr("Save"), self._not_saved_text(path, exc))
                end(False)

            self._io(tab, lambda: tab.document.save_as(backend, path, blocks, ticket=ticket),
                     "Writing", written, not_written, write=True, ticket=ticket)

        # (a cancelled check writes nothing: "not saved")
        self._io(tab, look, "Checking", looked, not_looked, cancelled=lambda: end(False))
        return None

    def _ask_save_path(self, tab: EditorTab):
        """``(backend, path)`` to save *tab* as, or None (cancelled). A local
        or untitled tab: the local file dialog (it does not ask about
        overwriting - save_as() does, for every backend alike). A remote
        tab: a path on its backend; a relative one is below the tab's
        folder."""
        from core.local_fs import LocalFS

        if tab.untitled or self._is_local(tab.backend):
            start = tab.path or os.path.join(self._start_folder(), tab.name)
            path, _filter = QFileDialog.getSaveFileName(
                self, tr("Save As"), start, options=QFileDialog.Option.DontConfirmOverwrite | _dialog_options())
            if not path:
                return None
            return (tab.backend if not tab.untitled else LocalFS()), path
        label = tr("Path on {backend}:").format(backend=getattr(tab.backend, "name", ""))
        text, ok = QInputDialog.getText(self, tr("Save As"), label, text=tab.path)
        path = text.strip() if ok else ""
        if not path:
            return None
        if not re.match(r"[/\\]|[A-Za-z]:[/\\]", path):
            path = tab.backend.join(tab.backend.parent(tab.path), path)
        return tab.backend, path

    @staticmethod
    def _mark_saved(tab: EditorTab, stamp: tuple[int, int]) -> None:
        """The tab is unmodified - unless its text or format changed since it
        was read for the save (*stamp*: its revision() then): a change that
        reached it while the file was being written is not in the file. By
        the editor's own count, not by the document's revision: highlighting
        anew counts as a revision too, and a save during it stayed
        "modified" (nor by reading the text again: all of 20 MB read twice
        for a save). Then the file holds *stamp*'s text, and the undo stack's
        clean point an older one: the tab stays modified until it is saved
        again (written - an undo past the edits read "unmodified", N7-M2)."""
        if tab.revision() == stamp:
            tab.written = None
            tab.editor.document().setModified(False)
        else:
            tab.written = stamp
        tab.modified_changed.emit(tab.is_modified())

    def _io(self, tab: EditorTab, fn, verb: str, then, failed, *, write: bool = False,
            cancelled=None, ticket=None) -> None:
        """*fn()* - a read or write of *tab*'s file - in the background
        (ui.background_task: a note with Cancel when it takes long, a
        timeout): the window takes input all the while (a wait held every
        key and click while a stuck server took half an hour, N5-H1). The
        tab is never disabled (N6-H1); a second save or a close of it waits
        for this one (_busy); *then(result)* / *failed(exc)*
        run then, *cancelled()* on a Cancel. A *write* cannot be cancelled:
        its Cancel hides the note, and how it ended is said either way."""
        from ui import background_task

        texts = {"Reading": tr("Reading {name}…"), "Checking": tr("Checking {name}…")}
        text = texts.get(verb, tr("Writing {name}…")).format(name=tab.name)
        key = id(tab)
        self._busy[key] = self._busy.get(key, 0) + 1
        if ticket is not None:
            # (Close Anyway gives it up: a write that has not begun then never
            # does, one under way is waited for by the next save of the file)
            self._tickets.setdefault(key, []).append(ticket)
        # Nothing is disabled: a disabled tab threw the keyboard focus away
        # and every key after a Ctrl+S was lost (release review 0.15.186,
        # N6-H1). A save keeps the tab editable - the blocks were read before
        # it, and an edit meanwhile leaves the tab modified (_mark_saved's
        # stamp). A read (Reload) makes it read-only until the new text is
        # there, and says so: an edit then would be overwritten.
        reading = verb == "Reading" and not tab.read_only
        if reading:
            tab.editor.setReadOnly(True)
        if not sip.isdeleted(self):
            self.statusBar().showMessage(
                text + (" " + tr("(read-only until it is read)") if reading else ""))

        def over() -> None:
            left = self._busy.get(key, 1) - 1
            if left <= 0:
                self._busy.pop(key, None)
            else:
                self._busy[key] = left
            if ticket is not None and ticket in self._tickets.get(key, ()):
                self._tickets[key].remove(ticket)
                if not self._tickets[key]:
                    self._tickets.pop(key, None)
            if reading and not sip.isdeleted(tab) and not sip.isdeleted(tab.editor):
                tab.editor.setReadOnly(tab.read_only)
            if not sip.isdeleted(self):
                self.statusBar().clearMessage()

        def ok(result) -> None:
            over()
            then(result)
            self._save_queued(tab)
            self._close_if_asked()

        def bad(exc: BaseException) -> None:
            over()
            self._queued_saves.discard(key)  # (it failed: not tried again unasked)
            failed(exc)
            self._close_if_asked()

        def stopped() -> None:
            over()
            self._queued_saves.discard(key)
            if cancelled is not None:
                cancelled()
            self._close_after_saves = False

        # (owned by the window: a tab is not closed while its file is busy)
        task = background_task.start(
            self, fn, ok, failed=bad, on_cancel=stopped, write=write,
            timeout=SAVE_TIMEOUT_S if write else IO_TIMEOUT_S, text=text, title=tr("Editor"))
        if task is None:
            over()

    def _save_queued(self, tab: EditorTab) -> None:
        """The save asked for while *tab* was saving: run now that it has
        ended - if the tab still has changes and nothing else runs for it."""
        key = id(tab)
        if key not in self._queued_saves or self._busy.get(key):
            return
        self._queued_saves.discard(key)
        if self._gone(tab) or not tab.is_modified() or self._close_after_saves:
            return
        QTimer.singleShot(0, lambda: None if self._gone(tab) else self.save_tab(tab))

    def _mark_busy(self, tab: EditorTab):
        """*tab* counts as busy (_is_busy: no second save, no close of it)
        until the function returned is called (once)."""
        key = id(tab)
        self._busy[key] = self._busy.get(key, 0) + 1
        released = []

        def release() -> None:
            if released:
                return
            released.append(True)
            left = self._busy.get(key, 1) - 1
            if left <= 0:
                self._busy.pop(key, None)
            else:
                self._busy[key] = left

        return release

    def _is_busy(self, tab: EditorTab) -> bool:
        """*tab*'s file is being read or written (said in the status bar)."""
        if not self._busy.get(id(tab)):
            return False
        self.statusBar().showMessage(
            tr("{name} is being saved or read; wait for it to end.").format(name=tab.name), 4000)
        return True

    def _close_if_asked(self) -> None:
        if self._close_after_saves and not sip.isdeleted(self) and not self._busy:
            self._close_after_saves = False
            QTimer.singleShot(0, self.close)

    def _gone(self, tab: EditorTab) -> bool:
        """After a background read or write (_io): the window or *tab* was
        deleted meanwhile."""
        return sip.isdeleted(self) or sip.isdeleted(tab) or sip.isdeleted(tab.editor)

    def save_current(self) -> bool | None:
        tab = self.current_tab()
        return self.save_tab(tab) if tab is not None else False

    def save_all(self) -> bool | None:
        """Every modified tab saved (in the background): True / False when
        all are known at once, else None."""
        results = [self.save_tab(t) for t in self._tabs() if t.is_modified() and not t.read_only]
        if any(result is None for result in results):
            return None
        return all(results)

    def reload_current(self) -> None:
        tab = self.current_tab()
        if tab is None or tab.untitled:
            return  # an untitled tab has no file to read again
        if self._is_busy(tab):
            return
        if tab.is_modified() and QMessageBox.question(
                self, tr("Reload"),
                as_written(tr("Discard your changes to {name}?").format(name=tab.name)),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return

        def loaded(text) -> None:
            if self._gone(tab):
                return
            tab.loading = True  # (a slice a turn, as it was opened)
            tab.editor.load_text(text, tab._text_loaded)  # noqa: SLF001 - the tab's own load
            self._update_status()

        def not_loaded(exc: BaseException) -> None:
            if not self._gone(tab):
                QMessageBox.warning(self, tr("Reload"), str(exc))

        # (a cancelled reload keeps the text as it is)
        self._io(tab, tab.document.load, "Reading", loaded, not_loaded)

    def _confirm_close(self, tab: EditorTab, then=None) -> bool | None:
        """Whether *tab* may close: True (nothing unsaved, or Discard),
        False (Cancel, or a save that failed at once) - or None: its save
        runs in the background, *then(saved)* when it has ended."""
        if self._busy.get(id(tab)):
            self._is_busy(tab)
            return False
        if not tab.is_modified():
            return True
        answer = QMessageBox.question(
            self, tr("Unsaved Changes"),
            as_written(tr("Save the changes to {name}?").format(name=tab.name)),
            QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Discard
            | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer == QMessageBox.StandardButton.Save:
            return self.save_tab(tab, done=then)
        return answer == QMessageBox.StandardButton.Discard

    def close_tab(self, index: int) -> bool:
        """Close the tab at *index* (asking for unsaved changes); the last
        tab takes the window with it - an empty editor window has nothing
        to show - unless a file is still being read for a tab. Close Tab in
        an empty window closes the window. A Save asked for first runs in
        the background; the tab closes once it is saved."""
        tab = self.tabs.widget(index)
        if tab is None and self.tabs.count() == 0:
            return self.close()
        if not isinstance(tab, EditorTab):
            return False

        def saved(ok: bool) -> None:
            if ok and not self._gone(tab):
                at = self.tabs.indexOf(tab)
                if at >= 0:
                    self._remove_tab(tab, at)

        answer = self._confirm_close(tab, then=saved)
        if answer is None:
            return False  # (its save runs: the tab closes once it is saved)
        if not answer:
            return False
        self._remove_tab(tab, index)
        return True

    def _remove_tab(self, tab: EditorTab, index: int) -> None:
        self.tabs.removeTab(index)
        tab.deleteLater()
        self._update_status()
        if self.tabs.count() == 0 and not self._loads:
            # Nothing left to ask about: closes at once. A file still being
            # read keeps the window - closing it would drop that read.
            self.close()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt
        alive = {id(t) for t in self._tabs()}
        self._busy = {key: n for key, n in self._busy.items() if key in alive}
        if self._busy and self._close_after_saves:
            # Asked again while its save still runs (a server that never
            # answers): Close Anyway or Keep Waiting (N6-L3). Close Anyway
            # gives up those tabs only: every other one with changes is asked
            # about as a close asks - they were discarded without a word
            # (release review 0.15.186, N7-M1).
            from ui.background_task import close_while_saving

            hung = [t for t in self._tabs() if self._busy.get(id(t))]
            names = ", ".join(t.name for t in hung)
            others = [t.name for t in self._tabs() if t not in hung and t.is_modified()]
            more = tr("The changes of {names} are asked about next.").format(
                names=", ".join(others)) if others else ""
            if not close_while_saving(self, names, more):
                event.ignore()
                return
            self._close_after_saves = False
            for tab in hung:
                self._give_up(tab)
            if not self._tabs():
                self._discard_and_close(event)
                return
        if self._busy:
            # (a save or read under way: the window closes once it has ended)
            self._close_after_saves = True
            self.statusBar().showMessage(tr("Closes once the saves under way have ended…"))
            event.ignore()
            return
        for tab in self._tabs():
            answer = self._confirm_close(tab)
            if answer is None:
                # its save runs in the background: the window closes after it
                self._close_after_saves = True
                event.ignore()
                return
            if not answer:
                event.ignore()
                return
        self._discard_and_close(event)

    def _give_up(self, tab: EditorTab) -> None:
        """Close Anyway: *tab* goes with its changes, and its read or write
        under way is given up - a write that has not begun never does (its
        ticket), one under way is waited for by the next save of the file;
        its late end is said (_landed_late)."""
        key = id(tab)
        for ticket in self._tickets.pop(key, []):
            ticket.abandon()
        self._busy.pop(key, None)
        index = self.tabs.indexOf(tab)
        if index >= 0:
            self.tabs.removeTab(index)
        tab.deleteLater()
        self._update_status()

    def _discard_and_close(self, event) -> None:
        while self.tabs.count():
            widget = self.tabs.widget(0)
            self.tabs.removeTab(0)
            widget.deleteLater()
        for _backend, _path, job in self._loads:
            job.abandon()  # a read still running opens no tab later
        self._loads.clear()
        self._edit_wanted.clear()
        event.accept()

    # -- view and format -------------------------------------------------------------------

    def show_find(self, replace: bool = False) -> None:
        self.find_bar.show()
        for widget in self.find_bar.replace_widgets:
            widget.setVisible(replace)
        tab = self.current_tab()
        if tab is not None and tab.editor.textCursor().hasSelection():
            cursor = tab.editor.textCursor()
            # (a word or a phrase selected is what to find - not a page: all of 20 MB
            # selected went into the field, and held the window while it was laid out)
            if cursor.selectionEnd() - cursor.selectionStart() <= FIND_FROM_SELECTION_CHARS:
                self.find_bar.find_edit.setText(cursor.selectedText())
        self.find_bar.find_edit.setFocus()
        self.find_bar.find_edit.selectAll()

    def go_to_line(self, line: int) -> None:
        tab = self.current_tab()
        if tab is None:
            return
        document = tab.editor.document()
        block = document.findBlockByNumber(max(0, min(line, document.blockCount()) - 1))
        cursor = QTextCursor(block)
        tab.editor.setTextCursor(cursor)
        tab.editor.centerCursor()
        self._update_status()

    def _ask_line(self) -> None:
        tab = self.current_tab()
        if tab is None:
            return
        line, ok = QInputDialog.getInt(self, tr("Go to Line"), tr("Line:"),
                                       tab.editor.textCursor().blockNumber() + 1, 1,
                                       tab.editor.document().blockCount())
        if ok:
            self.go_to_line(line)

    def _set_wrap(self, on: bool) -> None:
        mode = QPlainTextEdit.LineWrapMode.WidgetWidth if on else QPlainTextEdit.LineWrapMode.NoWrap
        for tab in self._tabs():
            if not tab.long_line:  # unwrapped, its line holds the window
                tab.editor.setLineWrapMode(mode)

    def _zoom(self, steps: int) -> None:
        """Zoom In / Out / Actual Size (0): the tab's text and its preview."""
        tab = self.current_tab()
        if tab is not None:
            tab.zoom(steps)

    def set_newline(self, newline: str) -> None:
        tab = self.current_tab()
        if tab is None or tab.read_only:
            return
        tab.document.set_newline(newline)
        tab.mark_modified()
        self._update_status()

    def set_encoding(self, codec: str, *, bom: bool | None = None) -> None:
        tab = self.current_tab()
        if tab is None or tab.read_only:
            return
        tab.document.set_encoding(codec, bom=bom)
        tab.mark_modified()
        self._update_status()


#: The quit of a program of its own (quit_windows) under way: "asking" while
#: its windows are asked, "wait" the timer waiting for an editor's save
#: (when_closed_after_saves), "editor" that editor. A second Quit meanwhile -
#: the menu again, Ctrl+Q in a viewer, the platform's Quit - is that one: two
#: waits ran quit_windows twice, and the second closed the viewers while the
#: first still asked about the next tab (review of quit-menu, F2).
_QUIT: dict = {"asking": False, "wait": None, "editor": None}

def _quit_under_way() -> bool:
    if _QUIT["asking"]:
        return True
    wait = _QUIT["wait"]
    return wait is not None and not sip.isdeleted(wait) and wait.isActive()


def quit_windows() -> bool | None:
    """Quit for a program of its own made of axross's tools (axross-markdown:
    File > Quit in its editor, Ctrl+Q in its viewers, and the platform's
    Quit - routed here by ui.standalone_app). Every editor window closes
    first, each asking about its unsaved tabs exactly as its own close does
    (closeEvent). A Cancel stops the quit there: that editor window and every
    window not closed yet stay open (an editor window closed before it - its
    tabs saved or discarded - stays closed; axross-markdown has one editor
    window). Then every other window closes and the program ends.

    True: every window closed and the program ends (QApplication.exit(0));
    False: a window was kept. None: a Save asked for runs in the background -
    the window closes once it is written and the quit goes on by itself; a
    save that fails or is cancelled keeps the window and ends the quit
    there. None as well for a Quit while one is under way: while it asks it
    is that one; while it waits for a save that still runs the editor's
    close offers Close Anyway / Keep Waiting, else the wait is said again
    in the editor's status bar."""
    from PyQt6.QtWidgets import QApplication

    app = QApplication.instance()
    if app is None:
        return True
    if _quit_under_way():
        editor = _QUIT["editor"]
        if editor is None or sip.isdeleted(editor) or _QUIT["wait"] is None:
            return None
        if not _QUIT["asking"] and editor._busy:  # noqa: SLF001 - its save still runs
            # A save that hangs (a server that never answers): its close offers
            # Close Anyway / Keep Waiting (release review 0.15.186, N6-L3) - the
            # quit's one wait goes on either way and sees it close.
            editor.close()
        else:
            _say_quit_waits(editor)
        return None
    _QUIT["asking"] = True
    try:
        editors = [w for w in app.topLevelWidgets()
                   if isinstance(w, EditorWindow) and not sip.isdeleted(w) and w.parentWidget() is None]
        for editor in editors:
            if editor.close():
                continue
            if editor._close_after_saves:  # noqa: SLF001 - its close waits for its saves
                _quit_once_closed(editor)
                return None
            return False
        app.closeAllWindows()
        if any(w.isVisible() for w in app.topLevelWidgets() if not sip.isdeleted(w)):
            return False  # (a window that asks for something of its own kept itself)
    finally:
        _QUIT["asking"] = False
    # exit(), not quit(): no QEvent.Quit (routed here again) and no round trip
    # through the platform (macOS: [NSApp terminate:]) that could refuse it.
    app.exit(0)
    return True



def when_closed_after_saves(editor: EditorWindow, then, gave_up=None) -> QTimer:
    """*then()* once *editor* - whose close waits for the saves it asked for
    (closeEvent, _close_after_saves) - has closed; *gave_up()* (when given)
    once it stays open: a save failed, or a Cancel at the next tab's
    question. A Quit goes on with it: axross's main window
    (_quit_after_editor) and quit_windows(). It gives up only after two
    looks 0.1 s apart with no save under way, none waited for and no
    question open (QApplication.activeModalWidget): between one tab's save
    and the next tab's question the window is briefly in none of these
    states, and while that question is open it is in none of them for as
    long as the user takes - a single look without the question check ended
    the quit there, and the window closed after a second Save without it."""
    from PyQt6.QtWidgets import QApplication

    timer = QTimer(QApplication.instance())
    timer.setInterval(100)
    idle = [0]

    def stop() -> None:
        timer.stop()
        timer.deleteLater()

    def check() -> None:
        if sip.isdeleted(editor) or not editor.isVisible():
            stop()
            then()
            return
        waiting = editor._close_after_saves or editor._busy  # noqa: SLF001 - the window's own state
        idle[0] = 0 if waiting or QApplication.activeModalWidget() is not None else idle[0] + 1
        if idle[0] >= 2:
            stop()  # (it stays: its save failed or was cancelled)
            if gave_up is not None:
                gave_up()

    timer.timeout.connect(check)
    timer.start()
    return timer


def _quit_once_closed(editor: EditorWindow) -> None:
    """quit_windows() again once *editor* has closed after its saves - the
    one wait of the quit (_QUIT)."""
    _QUIT["wait"] = when_closed_after_saves(editor, quit_windows)
    _QUIT["editor"] = editor
    _say_quit_waits(editor)


def _say_quit_waits(editor: EditorWindow) -> None:
    editor.statusBar().showMessage(
        tr("{name} quits once the editor has saved…").format(name=program_name()), 10000)
