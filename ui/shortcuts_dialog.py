"""Keyboard shortcut reference (Ctrl+F1; F1 is the handbook): a scrollable
list with a search field.

``/`` jumps to the search from anywhere in the dialog; the search matches
keys, descriptions and section names. Escape clears a search first and
closes the dialog second; Down moves from the search into the list.

Window-level shortcuts are QActions on the main window, and
``tests/test_shortcuts_dialog.py`` holds every one of them to this list.
Pane keys are handled in ``FilePaneWidget.eventFilter``.
"""

from __future__ import annotations

from PyQt6.QtCore import QEvent, QRect, Qt
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QDialogButtonBox,
    QLabel,
    QLineEdit,
    QStyledItemDelegate,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
)

from core.i18n import tr, tr_keys
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon

#: (section, keys, description). Keys use QKeySequence's portable text.
SHORTCUTS: list[tuple[str, tuple[str, ...], str]] = [
    ("File operations", ("F2", "F9"), "Rename"),
    ("File operations", ("F3",),
     "View the file read-only in its viewer: text, hex, images, archives, fonts, audio, "
     "Markdown, a SQLite database"),
    ("File operations", ("F4",), "Edit file (text / hex)"),
    ("File operations", ("F5",), "Copy to the target pane"),
    ("File operations", ("F6",), "Move to the target pane"),
    ("File operations", ("Ctrl+C",),
     "Copy: remember the selection for Paste (other programs get its paths as text)"),
    ("File operations", ("Ctrl+X",), "Cut: remember the selection for Paste (nothing is removed)"),
    ("File operations", ("Ctrl+V",),
     "Paste: copy the copied entries, or move the cut ones, into this folder"),
    ("File operations", ("F7",), "New folder"),
    ("File operations", ("Del",), "Move to the trash, or delete permanently where there is none"),
    ("File operations", ("Shift+Del",), "Delete permanently (asks first; No is the default)"),
    ("File operations", ("Return",), "Open file / enter folder"),
    ("File operations", ("Alt+Return",), "Properties (size, owner, permissions)"),
    ("File operations", ("F10", "Shift+F10", "Menu"), "Context menu (at the current row)"),
    ("File operations", ("Ctrl+Z",), "Undo the last operation"),
    ("Navigation", ("Ctrl+R",), "Refresh"),
    ("Navigation", ("Backspace",), "Parent folder"),
    ("Navigation", ("Alt+Left",), "History back"),
    ("Navigation", ("Alt+Right",), "History forward"),
    ("Navigation", ("Ctrl+L",), "Focus the path bar"),
    ("Navigation", ("Ctrl+F",), "Focus the filter (Esc there clears it)"),
    ("Navigation", ("Ctrl+Shift+F",), "Find in index"),
    (
        "Navigation",
        ("Alt+F7", "Ctrl+Alt+F"),
        "Find files by name, type, content, inside archives (Find Files)",
    ),
    ("Navigation", ("Ctrl+Shift+D",), "Duplicate Finder"),
    ("Navigation", ("Ctrl+Alt+C",), "Compare the active pane with the target pane"),
    ("Navigation", ("Ctrl+Alt+U",), "Disk usage of every open connection"),
    ("Navigation", ("Tab",), "Next pane"),
    ("Navigation", ("Shift+Tab",), "Previous pane"),
    ("Navigation", ("Ctrl+F6", "Ctrl+Shift+F6"),
     "Next / previous area of the window: the panes, Transfers, the other panels in view"),
    ("Navigation", ("Esc",), "Console: back to the file pane"),
    ("Selection", ("Space",), "Mark the file and move down"),
    ("Selection", ("Ctrl+A",), "Select all"),
    ("Selection", ("Ctrl+Shift+A",), "Invert selection"),
    ("Selection", ("Shift+Click",), "Select a range"),
    ("Selection", ("Ctrl+Click",), "Add to / remove from the selection"),
    ("Selection", ("Esc",),
     "Stop a running load, else clear the filter, else the selection, else drop the "
     "pending Cut"),
    ("Bookmarks", ("F8", "Ctrl+Shift+B"), "Bookmark the current folder"),
    ("Bookmarks", ("Ctrl+Shift+O",), "Bookmark the selected files"),
    ("Bookmarks", ("Ctrl+D",), "Bookmark the current folder (in the file list)"),
    ("Bookmarks", ("Ctrl+B",), "Open the bookmarks menu"),
    ("Bookmarks", ("F12",), "Show / hide the bookmark sidebar"),
    ("Pane management", ("Ctrl+Shift+H",), "Split horizontally"),
    ("Pane management", ("Ctrl+Shift+V",), "Split vertically"),
    ("Pane management", ("Ctrl+W",), "Close the pane with the keyboard focus"),
    ("Pane management", ("Ctrl+Shift+L",), "Toggle the layout (H / V)"),
    ("Pane management", ("Ctrl+Shift+E",), "Equalize pane sizes"),
    ("Pane management", ("Ctrl+Shift+Left", "Ctrl+Shift+Right"), "Move the pane left / right"),
    ("Pane management", ("Ctrl+Shift+X",), "Extract the pane to the root"),
    ("Pane management", ("Ctrl+Alt+L", "Ctrl+Alt+Shift+L"), "Next / previous layout preset"),
    ("Pane management", ("Ctrl+Alt+N",), "New workspace with a file list (a tab of its own panes)"),
    ("Pane management", ("Ctrl+Alt+Shift+N",), "New workspace with a terminal"),
    ("Pane management", ("Ctrl+Alt+PgDown", "Ctrl+Alt+PgUp"), "Next / previous workspace"),
    ("Window", ("Ctrl+N",), "Quick Connect"),
    ("Window", ("Ctrl+Shift+N",), "Connection Manager"),
    ("Window", ("Ctrl+K",), "Command palette: find any command by typing"),
    ("Window", ("Ctrl+Shift+T",),
     "Open Terminal: a new terminal pane in the focused pane's folder or connection"),
    ("Window", ("Ctrl+Shift+R",), "Restore the last session"),
    ("Window", ("Ctrl+Alt+A",),
     "Android Device: the active pane's phone, or every phone over ADB and in fastboot"),
    ("Window", ("Ctrl+Alt+M",), "Messages: a phone's SMS and contacts (USB or Bluetooth)"),
    ("Window", ("Ctrl+Alt+W",), "Text Editor window"),
    ("Window", ("Ctrl+Alt+J",), "Scheduled jobs"),
    ("Window", ("Ctrl+Shift+I",), "Show / hide the Analysis (sift) panel"),
    ("Window", ("Ctrl+Shift+K",), "Ask the Agent: the Agent panel, at its task field"),
    ("Window", ("Ctrl+H",), "Show / hide hidden files"),
    ("Window", ("Ctrl+Shift+G",), "Thumbnail view for the active pane (images, PDFs, videos)"),
    ("Window", ("Ctrl+=", "Ctrl+-", "Ctrl+0"), "Zoom in / out / reset"),
    ("Window", ("Ctrl+,",), "Settings (every setting, sorted by category)"),
    ("Window", ("Ctrl+Q",), "Quit"),
    ("Window", ("F1",), "Handbook, at the part of the window you are in"),
    ("Window", ("Ctrl+F1",), "This list"),
    (
        "Viewers",
        ("Ctrl+M",),
        "Maximize / restore the window: viewers, editors and dialogs "
        "(also the button left of the [x])",
    ),
    ("Viewers", ("F11",), "Fullscreen on / off (image and media viewer, Media Player "
                          "visualization)"),
    ("Viewers", ("Delete",), "Delete the shown file (image and media viewer)"),
    (
        "Viewers",
        ("Left", "Right", "PageUp", "PageDown", "Space"),
        "Previous / next file (media viewer, pictures and PDFs; never a page)",
    ),
    (
        "Viewers",
        ("PageUp", "PageDown", "Alt+Left", "Alt+Right", "Backspace"),
        "Previous / next file (media viewer, in a video too; Backspace: previous)",
    ),
    (
        "Viewers",
        ("Space", "K", "Left", "Right", "J", "L", "Up", "Down", "M", "Home", "End",
         ",", ".", "[", "]", "R", "F"),
        "Video in the media viewer: pause, skip 10 s (Shift: 60 s), volume, mute, "
        "start / end, one frame, speed, loop, fullscreen",
    ),
    ("Viewers", ("Up", "Down"), "Previous / next page of a PDF (media viewer)"),
    ("Viewers", ("Ctrl+S",), "SQLite browser: commit the pending changes"),
    ("Viewers", ("Insert", "Ctrl+D", "Ctrl+0"),
     "SQLite browser: add a row / duplicate the row / set the cells to NULL"),
    ("Viewers", ("Ctrl+G",), "SQLite browser: go to a rowid"),
    ("Viewers", ("Ctrl+E",), "SQLite browser: the SQL editor (F5 or Ctrl+Return runs the script)"),
    ("Viewers", ("Ctrl+F",), "SQLite browser: find in the schema (shows the schema list)"),
    ("Viewers", ("Ctrl+R",), "SQLite browser: refresh (the file anew when it was replaced)"),
    ("Viewers", ("Ctrl+Tab", "Ctrl+Shift+Tab"),
     "SQLite browser: leave the SQL editor (Tab types a tab there)"),
    ("Viewers", ("Esc",),
     "SQLite browser: empty the field with text, else close the window "
     "(nothing in the SQL editor)"),
    ("Scripting", ("Ctrl+S",), "Save the script (Scripts panel)"),
    ("Scripting", ("Ctrl+Return",), "Run the script in its own process (Scripts panel)"),
    ("Scripting", ("Tab", "Shift+Tab"), "Indent / dedent the line or selection (script editor)"),
    ("Scripting", (".help",), "Console: list the slash commands"),
    ("Scripting", (".scripts",), "Console: list the saved scripts"),
    ("Scripting", (".run <name>",), "Console: run a saved script in the live namespace"),
    ("Scripting", (".save <name>",), "Console: save this session's input as a script"),
    ("Scripting", (".load <name>",), "Console: print a saved script"),
    ("Scripting", (".delete <name>",), "Console: delete a saved script"),
    ("Scripting", (".open",), "Console: show the script folder"),
    ("Terminal pane", ("Ctrl+Shift+P",), "Pin: capture all keyboard input"),
    ("Terminal pane", ("Ctrl+A..Z",), "Terminal control characters (while pinned)"),
    # Matches file_pane._drop_action (tests/test_shortcuts_drag_matches_drop.py).
    ("Drag and drop", ("Drag",), "Move"),
    ("Drag and drop", ("Ctrl+Drag",), "Copy"),
    ("Drag and drop", ("Header drag",), "Rearrange panes"),
]


class _WrapDelegate(QStyledItemDelegate):
    """Rows as high as their Action text needs at the column's width: a
    tree view asks its delegate for a row height without the column width,
    so a long description stayed one line and ended in "…"."""

    def __init__(self, tree: QTreeWidget) -> None:
        super().__init__(tree)
        self._tree = tree

    def sizeHint(self, option, index):  # noqa: N802 - Qt
        size = super().sizeHint(option, index)
        text = index.data()
        if index.column() == 1 and text:
            # Less the item padding of the theme and the text margins.
            width = max(self._tree.columnWidth(1) - 32, 60)
            bounds = option.fontMetrics.boundingRect(
                QRect(0, 0, width, 100000), int(Qt.TextFlag.TextWordWrap), str(text))
            size.setHeight(max(size.height(), bounds.height() + 6))
        return size


class ShortcutsDialog(QDialog):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        set_window_icon(self, "keyboard")
        from axross._version import __version__

        self.setWindowTitle(tr("Keyboard Shortcuts") + f" — axross {__version__}")
        from ui.screen_fit import fit_size

        # Wide enough that the Action column shows its sentences whole; the
        # Keys column is only as wide as its longest key list.
        self.resize(fit_size((820, 640), parent))
        self.entries = SHORTCUTS

        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("Search (press / to focus)"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._apply_filter)
        self.search.installEventFilter(self)

        self.tree = QTreeWidget()
        self.tree.setColumnCount(2)
        self.tree.setHeaderLabels([tr("Keys"), tr("Action")])
        self.tree.setRootIsDecorated(False)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        # Per item: per pixel leaves the last row 1 px under the edge after End.
        self.tree.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerItem)
        from ui.column_fit import ColumnFitter

        # Keys as wide as they are, Action the rest; both dividers draggable.
        self._columns = ColumnFitter(self.tree, fill=1)
        # A long description wraps instead of ending in "…": three German
        # ones were cut at the default size, with no way to read them (UX
        # review round 8). The tooltip has the whole text too.
        self.tree.setWordWrap(True)
        self.tree.setUniformRowHeights(False)
        self.tree.setItemDelegate(_WrapDelegate(self.tree))
        self.tree.header().sectionResized.connect(
            lambda *_args: self.tree.scheduleDelayedItemsLayout())
        self.tree.installEventFilter(self)

        sections: dict[str, QTreeWidgetItem] = {}
        for section, keys, description in SHORTCUTS:
            parent = sections.get(section)
            if parent is None:
                parent = QTreeWidgetItem(self.tree, [tr(section)])
                parent.setFirstColumnSpanned(True)
                parent.setFlags(Qt.ItemFlag.ItemIsEnabled)
                font = parent.font(0)
                font.setBold(True)
                parent.setFont(0, font)
                sections[section] = parent
            # The keys as the keyboard prints them ("Strg+Umschalt+A" in German).
            shown_keys = tuple(tr_keys(key) for key in keys)
            item = QTreeWidgetItem(parent, [" / ".join(shown_keys), tr(description)])
            item.setToolTip(0, item.text(0))
            item.setToolTip(1, item.text(1))
            # English and translated text: what is shown must be findable.
            haystack = " ".join((*keys, *shown_keys, description, tr(description), section,
                                 tr(section)))
            item.setData(0, Qt.ItemDataRole.UserRole, haystack.lower())
        self.tree.expandAll()

        self.empty_hint = QLabel(tr("No shortcut matches."))
        self.empty_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_hint.hide()

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        for button in buttons.buttons():  # Return in the search must not press Close
            button.setAutoDefault(False)
            button.setDefault(False)

        layout = QVBoxLayout(self)
        layout.addWidget(self.search)
        layout.addWidget(self.tree, 1)
        layout.addWidget(self.empty_hint)
        layout.addWidget(buttons)
        self.tree.setFocus()
        add_close_corner(self)
        # F1 here: the handbook on the handbook and its keys (it did nothing:
        # the main window's F1 does not reach a modal dialog).
        from ui.handbook import install_help_key

        self.help_shortcut = install_help_key(self, "handbook")

    def _apply_filter(self, text: str) -> None:
        words = text.lower().split()
        shown = 0
        for i in range(self.tree.topLevelItemCount()):
            section = self.tree.topLevelItem(i)
            visible_rows = 0
            for j in range(section.childCount()):
                item = section.child(j)
                haystack = item.data(0, Qt.ItemDataRole.UserRole)
                match = all(w in haystack for w in words)
                item.setHidden(not match)
                visible_rows += match
            section.setHidden(visible_rows == 0)
            shown += visible_rows
        self.empty_hint.setVisible(shown == 0)

    def _first_visible_row(self) -> QTreeWidgetItem | None:
        for i in range(self.tree.topLevelItemCount()):
            section = self.tree.topLevelItem(i)
            for j in range(section.childCount()):
                if not section.child(j).isHidden():
                    return section.child(j)
        return None

    def keyPressEvent(self, event) -> None:
        """'/' from anywhere the key is not typed into the search itself."""
        if event.key() == Qt.Key.Key_Slash and not self.search.hasFocus():
            self.search.setFocus()
            self.search.selectAll()
            return
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            return  # no default button: Return never closes the dialog
        if event.key() == Qt.Key.Key_Escape and self.search.text():
            self.search.clear()  # from the list too: the search goes first, then the dialog
            return
        super().keyPressEvent(event)

    def eventFilter(self, watched, event) -> bool:
        if event.type() == QEvent.Type.KeyPress:
            key = event.key()
            if watched is self.tree and key == Qt.Key.Key_Slash:
                self.search.setFocus()
                self.search.selectAll()
                return True
            if watched is self.search:
                if key == Qt.Key.Key_Escape and self.search.text():
                    self.search.clear()
                    return True
                if key in (Qt.Key.Key_Down, Qt.Key.Key_PageDown):
                    row = self._first_visible_row()
                    if row is not None:
                        self.tree.setCurrentItem(row)
                        self.tree.setFocus()
                    return True
        return super().eventFilter(watched, event)
