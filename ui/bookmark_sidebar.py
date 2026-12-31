"""Bookmark sidebar — dockable tree of bookmarks and groups.

Bookmarks show their (optionally coloured) icon and name; clicking one
emits :pyattr:`BookmarkSidebar.navigate_requested` with the bookmark, the
main window decides which pane navigates. Groups fold: a click on a group
opens or closes it (the state is remembered). Entries can be reordered and
moved into / out of groups by drag & drop or from the right-click menu.

Every change goes through :class:`core.bookmarks.BookmarkManager`; the tree
rebuilds from it afterwards and ``changed`` tells the main window to refresh
its Bookmarks menu.

Files and folders dragged from a file pane can be dropped here as well:
folders dropped on empty space, onto a group or between entries become
bookmarks there (:pyattr:`BookmarkSidebar.bookmark_drop_requested`), and
anything dropped onto a folder bookmark is moved (Ctrl: copied) into the
bookmarked folder (:pyattr:`BookmarkSidebar.transfer_drop_requested`).
Files dropped anywhere else (empty space, a group, between entries, the
Documents heading or a document bookmark) become document bookmarks
(:pyattr:`BookmarkSidebar.document_drop_requested`).
A Smart Folder (a saved Find Files search) is no folder: a click on it
asks the main window to run the search, and nothing is dropped into it.
The sidebar only reads the drag payload and its own tree - it never
touches a backend, so a dead mount or an unreachable remote behind a
bookmark cannot freeze a drag; the main window does the rest off the GUI
thread. Payloads from other programs (text, URLs) are ignored.
"""

from __future__ import annotations

import dataclasses
import logging
import os
from html import escape

from PyQt6.QtCore import QItemSelectionModel, QRect, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QPainter, QPalette, QPen
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QDockWidget,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QTreeWidgetItemIterator,
    QVBoxLayout,
    QWidget,
)

from core.bookmarks import (
    KIND_TERMINAL,
    LOCAL_SHELL,
    SECTION_DOCUMENTS,
    SECTION_FOLDERS,
    SECTION_SHELLS,
    Bookmark,
    BookmarkGroup,
    BookmarkManager,
    in_section,
    section_nodes,
)
from core.i18n import tr, tr_n
from ui.bookmark_edit_dialog import BookmarkEditDialog, GroupEditDialog
from ui.file_pane import TRANSFER_MIME_TYPE, _drop_action, decode_transfer_payload
from ui.icon_provider import icon, set_window_icon
from ui.plain_text import as_written, defused

log = logging.getLogger(__name__)


def _html_escape(text: str) -> str:
    """*text* for a rich-text tooltip: shown as the file pane shows a name
    (a bidi override or control as U+FFFD), then escaped."""
    return escape(defused(text))

_NODE_ROLE = Qt.ItemDataRole.UserRole
#: The row of a section heading (Shells): its section's name, no node.
_SECTION_ROLE = Qt.ItemDataRole.UserRole + 1


def _count_bookmarks(group: BookmarkGroup) -> int:
    return sum(_count_bookmarks(c) if isinstance(c, BookmarkGroup) else 1 for c in group.children)


def _emit_later(owner: QWidget, signal, *args) -> None:
    """Emit *signal* on the next event-loop turn.

    A drop is handed over this way: rebuilding the tree inside the drop
    handler would delete the item Qt is still working with, and modal
    dialogs do not belong inside a drag. The timer is a child of *owner*,
    so when the owner is destroyed first nothing fires (a bare
    ``QTimer.singleShot`` lambda would then raise a RuntimeError inside
    Qt, which aborts a process without main.py's excepthook)."""
    timer = QTimer(owner)
    timer.setSingleShot(True)

    def fire() -> None:
        timer.deleteLater()
        signal.emit(*args)

    timer.timeout.connect(fire)
    timer.start(0)


class _BookmarkTree(QTreeWidget):
    """Tree whose drops are NOT applied by Qt: they are reported as
    ``(dragged node, target node or None, where)`` and the sidebar applies
    them through the manager, then rebuilds.

    Pane drags (:data:`ui.file_pane.TRANSFER_MIME_TYPE`) are reported as
    ``(payload, target node or None, where, move)`` with *where* one of
    ``onto`` (a bookmark: transfer into it), ``into`` (a group),
    ``above`` / ``below`` (an entry) or ``end`` (empty space)."""

    # (dragged nodes in tree order, target, "above|below|into")
    drop_requested = pyqtSignal(object, object, str)
    external_drop_requested = pyqtSignal(dict, object, str, bool)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._drop_marker: tuple[QRect, str] | None = None
        # Modifiers of the last mouse press: a Ctrl/Shift click only
        # selects (see BookmarkSidebar._on_item_clicked).
        self.press_modifiers = Qt.KeyboardModifier.NoModifier
        #: True while a key press is handled: itemActivated from Enter /
        #: Return opens a bookmark; one from the mouse (a double click, or
        #: a single click on a single-click style) is the click's own.
        self.key_activation = False
        self.setHeaderHidden(True)
        self.setIconSize(QSize(20, 20))
        self.setIndentation(14)
        self.setExpandsOnDoubleClick(False)
        self.setUniformRowHeights(True)
        # Ctrl+click adds to the selection, Shift+click selects a range.
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.setDragEnabled(True)
        self.setAcceptDrops(True)
        self.setDropIndicatorShown(True)
        self.setDragDropMode(QAbstractItemView.DragDropMode.InternalMove)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt override
        self.press_modifiers = event.modifiers()
        super().mousePressEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt override
        self.key_activation = True
        try:
            super().keyPressEvent(event)
        finally:
            self.key_activation = False

    def selected_nodes(self) -> list:
        """The nodes of the selected rows, in tree order."""
        out: list = []

        def walk(parent) -> None:
            for i in range(parent.childCount()):
                child = parent.child(i)
                if child.isSelected() and child.data(0, _NODE_ROLE) is not None:
                    out.append(child.data(0, _NODE_ROLE))  # (not a section heading)
                walk(child)

        walk(self.invisibleRootItem())
        return out

    # -- pane drags -------------------------------------------------------
    def _external_drop(self, event) -> tuple[dict, object, str, QRect] | None:
        """What a pane drag at the event position means:
        ``(payload, target node or None, where, marker rect)``, or ``None``
        when it would do nothing. Reads the payload and the tree only."""
        payload = decode_transfer_payload(event.mimeData())
        if payload is None or not payload["paths"]:
            return None
        pos = event.position().toPoint()
        item = self.itemAt(pos)
        node = item.data(0, _NODE_ROLE) if item is not None else None
        if node is None:
            if (item is not None and item.data(0, _SECTION_ROLE) == SECTION_SHELLS
                    and not payload["dirs"]):
                return None  # a file is no shell
            where, rect = "end", self.viewport().rect()
        else:
            rect = self.visualItemRect(item)
            margin = max(2, min(rect.height() // 4, 12))
            if pos.y() < rect.top() + margin:
                where = "above"
            elif pos.y() > rect.bottom() - margin:
                where = "below"
            elif isinstance(node, Bookmark) and (node.is_smart_folder or node.is_document):
                # A saved search or a file is no folder: nothing can be
                # moved into it.
                where = "above" if pos.y() < rect.center().y() else "below"
            else:
                where = "into" if isinstance(node, BookmarkGroup) else "onto"
            if isinstance(node, Bookmark) and node.is_terminal:
                # A terminal bookmark is no folder: nothing goes into it;
                # folders may still be bookmarked next to it.
                if where == "onto" or not payload["dirs"]:
                    return None
                return payload, node, where, rect
            # Files can only go INTO a folder bookmark; near its edge they
            # still do.
            if (
                isinstance(node, Bookmark)
                and not node.is_smart_folder
                and not node.is_document
                and (where == "onto" or not payload["dirs"])
            ):
                return payload, node, "onto", rect
        return payload, node, where, rect

    def _set_drop_marker(self, marker: tuple[QRect, str] | None) -> None:
        if marker != self._drop_marker:
            self._drop_marker = marker
            self.viewport().update()

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        if self._drop_marker is None:
            return
        rect, where = self._drop_marker
        painter = QPainter(self.viewport())
        try:
            pen = QPen(self.palette().color(QPalette.ColorRole.Highlight))
            pen.setWidth(2)
            painter.setPen(pen)
            if where == "above":
                painter.drawLine(rect.topLeft(), rect.topRight())
            elif where == "below":
                painter.drawLine(rect.bottomLeft(), rect.bottomRight())
            else:
                painter.drawRect(rect.adjusted(1, 1, -2, -2))
        finally:
            painter.end()

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasFormat(TRANSFER_MIME_TYPE):
            self.dragMoveEvent(event)
        elif event.source() is self:
            super().dragEnterEvent(event)  # reordering inside the tree
        else:
            event.ignore()  # text, URLs, other programs' drags

    def dragMoveEvent(self, event) -> None:
        if event.mimeData().hasFormat(TRANSFER_MIME_TYPE):
            target = self._external_drop(event)
            if target is None:
                self._set_drop_marker(None)
                event.ignore()
                return
            self._set_drop_marker((target[3], target[2]))
            event.setDropAction(_drop_action(event))
            event.accept()
        elif event.source() is self:
            super().dragMoveEvent(event)
        else:
            event.ignore()

    def dragLeaveEvent(self, event) -> None:
        self._set_drop_marker(None)
        super().dragLeaveEvent(event)

    def dropEvent(self, event) -> None:
        self._set_drop_marker(None)
        mime = event.mimeData()
        if mime.hasFormat(TRANSFER_MIME_TYPE):
            target = self._external_drop(event)
            if target is None:
                event.ignore()
                return
            payload, node, where, _rect = target
            action = _drop_action(event)
            event.setDropAction(action)
            event.accept()
            _emit_later(
                self,
                self.external_drop_requested,
                payload,
                node,
                where,
                action == Qt.DropAction.MoveAction,
            )
            return
        if not any(mime.hasFormat(fmt) for fmt in self.mimeTypes()):
            event.ignore()  # not one of our own rows: never move the selection
            return
        dragged = self.selected_nodes() or (
            [self.currentItem().data(0, _NODE_ROLE)] if self.currentItem() else []
        )
        if not dragged:
            event.ignore()
            return
        target_item = self.itemAt(event.position().toPoint())
        target = target_item.data(0, _NODE_ROLE) if target_item is not None else None
        position = self.dropIndicatorPosition()
        where = {
            QAbstractItemView.DropIndicatorPosition.AboveItem: "above",
            QAbstractItemView.DropIndicatorPosition.BelowItem: "below",
        }.get(position, "into")
        event.ignore()  # the manager does the move; the tree is rebuilt from it
        _emit_later(self, self.drop_requested, dragged, target, where)


class _DropHint(QLabel):
    """The empty-state hint; folders dragged from a pane can be dropped on
    it (the tree is hidden while there are no bookmarks)."""

    external_drop_requested = pyqtSignal(dict, object, str, bool)

    def __init__(self, text: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setAcceptDrops(True)

    @staticmethod
    def _folders(event) -> dict | None:
        payload = decode_transfer_payload(event.mimeData())
        return payload if payload is not None and payload["paths"] else None

    def dragEnterEvent(self, event) -> None:
        self.dragMoveEvent(event)

    def dragMoveEvent(self, event) -> None:
        if self._folders(event) is None:
            event.ignore()
            return
        event.setDropAction(_drop_action(event))
        event.accept()

    def dropEvent(self, event) -> None:
        payload = self._folders(event)
        if payload is None:
            event.ignore()
            return
        action = _drop_action(event)
        event.setDropAction(action)
        event.accept()
        _emit_later(
            self,
            self.external_drop_requested,
            payload,
            None,
            "end",
            action == Qt.DropAction.MoveAction,
        )


class BookmarkTreeEditing:
    """The bookmark tree and everything done to it - shared by the sidebar
    (:class:`BookmarkSidebar`) and Bookmarks > Manage Bookmarks...
    (:class:`ui.bookmark_manager_dialog.BookmarkManagerDialog`), so both
    edit the one store the same way.

    Signals ``document_action`` (``"open"`` / ``"edit"`` / ``"folder"``, the
    document bookmark) and ``document_drop_requested`` are declared by the
    class mixing it in as well.

    The class mixing it in builds ``_tree`` (a :class:`_BookmarkTree`),
    ``_hint`` (shown when there is nothing), sets ``_manager``,
    ``_terminal_profiles`` and ``_rebuilding`` and declares the signals
    ``navigate_requested``, ``changed``, ``bookmark_drop_requested`` and
    ``transfer_drop_requested`` (PyQt signals live on the QObject class)."""

    #: Shells (the heading of the terminal bookmarks) is unfolded.
    _shells_expanded = True
    #: Documents (the heading of the document bookmarks) is unfolded.
    _documents_expanded = True

    def rebuild(self) -> None:
        """Rebuild the tree from the manager: the folder bookmarks, then the
        shell and document bookmarks under headings of their own, **Shells**
        and **Documents** - one tree in the store (core.bookmarks.in_section),
        three sections on screen. A heading shows only with something under
        it."""
        self._rebuilding = True
        try:
            self._tree.clear()
            nodes = self._manager.tree()
            self._hint.setVisible(not nodes)
            self._tree.setVisible(bool(nodes))
            root = self._tree.invisibleRootItem()
            self._add_nodes(root, section_nodes(nodes, SECTION_FOLDERS), SECTION_FOLDERS)
            self._add_section(
                root, nodes, SECTION_SHELLS, tr("Shells"), "terminal",
                tr("Shell bookmarks: ☆ in a terminal pane's header, or "
                   "Bookmark this Shell… in its right-click menu"), self._shells_expanded)
            self._add_section(
                root, nodes, SECTION_DOCUMENTS, tr("Documents"), "file",
                tr("Document bookmarks: right-click a file, or drag it here"),
                self._documents_expanded)
        finally:
            self._rebuilding = False

    def _add_section(self, root, nodes: list, section: str, title: str, icon_name: str,
                     tip: str, expanded: bool) -> None:
        """The heading of *section* with its entries; nothing when empty."""
        entries = section_nodes(nodes, section)
        if not entries:
            return
        heading = QTreeWidgetItem(root)
        heading.setText(0, title)
        heading.setIcon(0, icon(icon_name, 32))
        heading.setData(0, _SECTION_ROLE, section)
        heading.setToolTip(0, tip)
        # A heading takes a drop (onto the top level), it is not dragged.
        heading.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsDropEnabled)
        font = heading.font(0)
        font.setBold(True)
        heading.setFont(0, font)
        self._add_nodes(heading, entries, section)
        heading.setExpanded(expanded)

    def _decorate_item(self, item: QTreeWidgetItem, node) -> None:
        """More columns for *node*'s row; the sidebar shows the name only."""

    def _add_nodes(self, parent_item: QTreeWidgetItem, nodes: list,
                   section: str | None = None) -> None:
        for node in nodes:
            item = QTreeWidgetItem(parent_item)
            item.setData(0, _NODE_ROLE, node)
            # plain text: markup is not interpreted; a bidi override or
            # control is U+FFFD, as the file pane shows a name
            item.setText(0, defused(node.name))
            if isinstance(node, BookmarkGroup):
                item.setIcon(0, icon(node.icon_name or "folder", 32, node.color))
                # Rich text like the other tooltips, so the escaped name is
                # read back as typed (alone it was shown with its entities).
                item.setToolTip(0, f"<qt>{_html_escape(node.name)}</qt>")
                children = node.children if section is None else section_nodes(
                    node.children, section)
                self._add_nodes(item, children, section)
                item.setExpanded(node.expanded)
            elif node.is_smart_folder:
                from core.file_search import describe_saved_search

                item.setIcon(0, icon(node.icon_name or "find-index", 32, node.color))
                item.setToolTip(
                    0,
                    tr("{name}<br>Smart Folder: {search}<br>Click to run the search again.").format(
                        name=_html_escape(node.name),
                        search=_html_escape(describe_saved_search(node.search))),
                )
            elif node.is_terminal:
                item.setIcon(0, icon(node.icon_name or "terminal", 32, node.color))
                if node.is_host_terminal:
                    host = node.backend_name  # user@host:port, no profile
                else:
                    host = (
                        tr("Local Shell") if node.profile_name == LOCAL_SHELL
                        else node.profile_name
                    )
                item.setToolTip(
                    0,
                    f"{_html_escape(node.name)}<br>"
                    + _html_escape(tr("Terminal: {host}").format(host=host))
                    + (f"<br>{_html_escape(node.path)}" if node.path else ""),
                )
            else:
                default = "file" if node.is_document else "bookmark"
                item.setIcon(0, icon(node.icon_name or default, 32, node.color))
                # Qt renders tooltips as rich text, so escape every value.
                item.setToolTip(
                    0,
                    f"{_html_escape(node.name)}<br>{_html_escape(node.path)}"
                    f"<br>({_html_escape(node.backend_name)})",
                )
            self._show_security(item, node)
            self._decorate_item(item, node)

    def _bookmark_security(self, node):
        """How the connection of bookmark *node* is protected, from its
        profile's settings (core.conn_security); None for a smart folder."""
        from core import conn_security as CS

        if isinstance(node, BookmarkGroup) or node.is_smart_folder:
            return None
        if node.is_terminal and node.is_host_terminal:
            return CS.SecurityInfo(CS.LEVEL_ENCRYPTED, "Terminal over SSH, encrypted, host key checked")
        if node.profile_name == LOCAL_SHELL or (node.is_terminal and not node.profile_name):
            return CS.SecurityInfo(CS.LEVEL_LOCAL, "Local shell - no network", True)
        if not node.profile_name:
            if node.backend_name in ("", "Local"):
                return CS.LOCAL
            return CS.SecurityInfo(CS.LEVEL_UNKNOWN, f"{node.backend_name}: no saved connection - "
                                   "how it is protected is not known")
        lookup = getattr(self, "_profile_lookup", None)
        profile = lookup(node.profile_name) if lookup is not None else None
        if profile is None:
            return CS.SecurityInfo(CS.LEVEL_UNKNOWN, f"The connection {node.profile_name} is not "
                                   "known (any more)")
        return CS.from_profile(profile)

    def _show_security(self, item: QTreeWidgetItem, node) -> None:
        """A remote bookmark's icon carries the security badge of its
        connection; its tooltip says what protects it."""
        info = self._bookmark_security(node)
        if info is None:
            return
        from core import conn_security as CS
        from ui.security_badge import tooltip_lines, with_badge

        if not getattr(self, "_badge_in_name", True):
            return
        if info.level != CS.LEVEL_LOCAL:
            item.setIcon(0, with_badge(item.icon(0), info))
        tip = item.toolTip(0)
        body = tip[4:-5] if tip.startswith("<qt>") and tip.endswith("</qt>") else tip
        lines = "<br>".join(_html_escape(line) for line in tooltip_lines(info))
        item.setToolTip(0, f"<qt>{body}<br>{lines}</qt>")

    # ------------------------------------------------------------------
    # Clicks
    # ------------------------------------------------------------------
    def _on_item_clicked(self, item: QTreeWidgetItem, _col: int) -> None:
        if self._tree.press_modifiers & (
            Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier
        ):
            return  # Ctrl/Shift+click selects; it neither opens nor folds
        node = item.data(0, _NODE_ROLE)
        if isinstance(node, BookmarkGroup) or item.data(0, _SECTION_ROLE):
            item.setExpanded(not item.isExpanded())  # persisted by itemExpanded/Collapsed
        elif isinstance(node, Bookmark):
            self.navigate_requested.emit(node)

    def _on_item_activated(self, item: QTreeWidgetItem, _col: int) -> None:
        """Enter / Return on a row: what a click does (only itemClicked was
        connected, so no bookmark opened from the keyboard)."""
        if not self._tree.key_activation:
            return  # the mouse: its click already opened or folded the row
        node = item.data(0, _NODE_ROLE)
        if isinstance(node, BookmarkGroup) or item.data(0, _SECTION_ROLE):
            item.setExpanded(not item.isExpanded())
        elif isinstance(node, Bookmark):
            self.navigate_requested.emit(node)

    def _on_expanded(self, item: QTreeWidgetItem, expanded: bool) -> None:
        if self._rebuilding:
            return
        section = item.data(0, _SECTION_ROLE)
        if section == SECTION_SHELLS:
            type(self)._shells_expanded = expanded  # (for this run: no store change)
            return
        if section == SECTION_DOCUMENTS:
            type(self)._documents_expanded = expanded
            return
        node = item.data(0, _NODE_ROLE)
        if isinstance(node, BookmarkGroup):
            self._manager.set_expanded(node, expanded)

    # ------------------------------------------------------------------
    # Menu
    # ------------------------------------------------------------------
    def _siblings_of(self, node) -> list:
        """*node*'s siblings as shown: in the section of its row (Shells, or
        the folders) - Move Up / Down / to Top act on what the user sees."""
        parent = self._manager.parent_of(node)
        siblings = self._manager.tree() if parent is None else parent.children
        section = self._section_of(node)
        return [s for s in siblings if s is node or in_section(s, section)]

    def _section_of(self, node) -> str:
        """The section of *node*'s row: the current row's when it shows
        *node* (a group may be shown in several), else its first row's."""
        tree = self._tree
        item = tree.currentItem()
        if item is None or item.data(0, _NODE_ROLE) is not node:
            item = None
            it = QTreeWidgetItemIterator(tree)
            while it.value():
                if it.value().data(0, _NODE_ROLE) is node:
                    item = it.value()
                    break
                it += 1
        while item is not None:
            if item.data(0, _SECTION_ROLE):
                return item.data(0, _SECTION_ROLE)
            item = item.parent()
        return SECTION_FOLDERS

    def _selection_for(self, node) -> list:
        """What a menu opened on *node* acts on: the selection when *node*
        is part of it, else *node* alone."""
        selected = self._tree.selected_nodes()
        if any(n is node for n in selected):
            return selected
        return [node]

    def _add_move_to_group_menu(self, menu: QMenu, nodes: list) -> None:
        """Move to Group ▸ Top Level / every group the nodes can go into."""
        self._fill_move_to_group_menu(menu.addMenu(tr("&Move to Group")), nodes)

    def _fill_move_to_group_menu(self, sub: QMenu, nodes: list) -> None:
        top = sub.addAction(tr("Top Level"))
        top.triggered.connect(lambda _c=False: self._move_nodes(nodes, None))
        moving_groups = [n for n in nodes if isinstance(n, BookmarkGroup)]
        for depth, group in self._manager.groups():
            # As the Bookmarks menu does: no markup, "&" is no mnemonic.
            label = defused(group.name).replace("<", "").replace(">", "").replace("&", "&&")
            action = sub.addAction("    " * depth + label)
            # A group cannot go into itself or below itself.
            action.setEnabled(not any(BookmarkManager._contains(g, group) for g in moving_groups))
            action.triggered.connect(lambda _c=False, g=group: self._move_nodes(nodes, g))

    #: Sort ▸ entries: (label, key, reverse).
    SORT_ENTRIES: tuple[tuple[str, str, bool], ...] = (
        ("By Name", "name", False),
        ("By Name (Reverse)", "name", True),
        ("By Path", "path", False),
        ("By Path (Reverse)", "path", True),
        ("By Name + Path", "name_path", False),
        ("By Name + Path (Reverse)", "name_path", True),
        ("By Age (Oldest First)", "age", False),
        ("By Age (Newest First)", "age", True),
    )

    def _add_sort_menu(self, menu: QMenu, group: BookmarkGroup | None) -> None:
        """Sort ▸ for the entries of *group* (``None`` = the top level)."""
        self._fill_sort_menu(menu.addMenu(tr("&Sort")), group)

    def _fill_sort_menu(self, sub: QMenu, group: BookmarkGroup | None) -> None:
        sub.setToolTipsVisible(True)
        for index, (label, key, reverse) in enumerate(self.SORT_ENTRIES):
            if index and index % 2 == 0:
                sub.addSeparator()
            action = sub.addAction(tr(label))
            action.setToolTip(tr("Groups stay first; the order is saved"))
            action.triggered.connect(
                lambda _c=False, k=key, r=reverse: self._sort(group, k, r)
            )

    def _sort(self, group: BookmarkGroup | None, key: str, reverse: bool) -> None:
        try:
            changed = self._manager.sort_children(group, key, reverse)
        except (KeyError, ValueError) as exc:
            log.debug("bookmark sort ignored: %s", exc)
            return
        if changed:
            self._after_change()

    @staticmethod
    def _entry(menu: QMenu, label: str, slot, icon_name: str = ""):
        """A menu entry; *icon_name* is the icon the same command has
        elsewhere (the file pane menu's New Folder, Rename, Delete and the
        terminal), so it looks the same. Entries without one there get none."""
        action = menu.addAction(label)
        if icon_name:
            action.setProperty("axIcon", icon_name)
            action.setIcon(icon(icon_name))
        action.triggered.connect(lambda _c=False: slot())
        return action

    def _build_menu(self, node) -> QMenu:
        """Create, then edit, then move and sort, then delete - each group
        behind a separator; every entry has its own "&" letter."""
        menu = QMenu(self)
        entry = self._entry
        if node is None:
            entry(menu, tr("&New Group"), lambda: self._new_group(None), "folder")
            entry(menu, tr("New &Terminal Bookmark…"),
                  lambda: self._new_terminal_bookmark(None), "terminal")
            menu.addSeparator()
            self._add_sort_menu(menu, None)
            return menu
        nodes = self._selection_for(node)
        if len(nodes) > 1:
            self._add_move_to_group_menu(menu, nodes)
            menu.addSeparator()
            entry(menu, tr("&Delete {count} Selected…").format(count=len(nodes)),
                  lambda: self._delete_nodes(nodes), "x")
            return menu
        is_group = isinstance(node, BookmarkGroup)
        is_document = not is_group and node.is_document
        if is_document:
            entry(menu, tr("&Open"), lambda: self.document_action.emit("open", node))
            entry(menu, tr("Edit &File"), lambda: self.document_action.emit("edit", node),
                  "edit")
            entry(menu, tr("&Show in Folder"),
                  lambda: self.document_action.emit("folder", node))
            entry(menu, tr("&Copy Path"), lambda: self._copy_path(node))
            menu.addSeparator()
            entry(menu, tr("Re&name…"), lambda: self._rename_node(node))
        if is_group:
            entry(menu, tr("New Group &Inside"), lambda: self._new_group(node), "folder")
            entry(menu, tr("New &Terminal Bookmark…"),
                  lambda: self._new_terminal_bookmark(node), "terminal")
            menu.addSeparator()
        if is_document:
            entry(menu, tr("Bookmark Prope&rties…"), lambda: self._edit_node(node))
        else:
            entry(menu, tr("&Edit…"), lambda: self._edit_node(node), "edit")
        menu.addSeparator()
        siblings = self._siblings_of(node)
        pos = next(i for i, s in enumerate(siblings) if s is node)
        entry(menu, tr("Move &Up"), lambda: self._move_by(node, -1)).setEnabled(pos > 0)
        entry(menu, tr("Move Do&wn"), lambda: self._move_by(node, +1)).setEnabled(
            pos < len(siblings) - 1)
        entry(menu, tr("Move to To&p"), lambda: self._move_to_top(node)).setEnabled(pos > 0)
        self._add_move_to_group_menu(menu, [node])
        if is_group:
            self._add_sort_menu(menu, node)
        menu.addSeparator()
        label = tr("&Delete Group") if is_group else tr("&Delete")
        entry(menu, tr("&Delete Bookmark") if is_document else label,
              lambda: self._delete_node(node), "x")
        return menu

    def _show_context_menu(self, pos) -> None:
        item = self._tree.itemAt(pos)
        node = item.data(0, _NODE_ROLE) if item is not None else None
        if item is not None and not item.isSelected():
            # A right click outside the selection acts on that entry alone,
            # as in a file manager: the selection follows it.
            self._tree.clearSelection()
            self._tree.setCurrentItem(item)
            item.setSelected(True)
        elif item is not None:
            # (the row clicked is the current one - its section is the one
            # Move Up / Down act in - the selection stays)
            self._tree.setCurrentItem(item, 0, QItemSelectionModel.SelectionFlag.NoUpdate)
        menu = self._build_menu(node)
        try:
            menu.exec(self._tree.viewport().mapToGlobal(pos))
        finally:
            menu.deleteLater()  # else every right click leaves it behind

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def _copy_path(self, node) -> None:
        QApplication.clipboard().setText(node.path)

    def _rename_node(self, node) -> None:
        title = tr("Rename Group") if isinstance(node, BookmarkGroup) else tr("Rename Bookmark")
        name, ok = QInputDialog.getText(
            self, title, tr("New name:"), QLineEdit.EchoMode.Normal, node.name
        )
        name = name.strip()
        if not ok or not name or name == node.name:
            return
        try:
            if isinstance(node, BookmarkGroup):
                self._manager.update_group(node, name=name)
            else:
                renamed = dataclasses.replace(node, name=name)
                self._manager.update_bookmark(node, renamed)  # takes node's place
                node = renamed
        except KeyError as exc:
            log.debug("bookmark rename ignored: %s", exc)
            return
        self.rebuild()
        self.select_node(node)
        self.changed.emit()

    def select_node(self, node) -> None:
        """Select and show the row of *node* (none when it is not shown)."""
        it = QTreeWidgetItemIterator(self._tree)
        while it.value():
            item = it.value()
            if item.data(0, _NODE_ROLE) is node:
                parent = item.parent()
                while parent is not None:
                    parent.setExpanded(True)
                    parent = parent.parent()
                self._tree.clearSelection()
                self._tree.setCurrentItem(item)
                self._tree.scrollToItem(item)
                return
            it += 1
    def _after_change(self) -> None:
        self.rebuild()
        self.changed.emit()

    def _move_by(self, node, delta: int) -> None:
        if self._manager.move_by(node, delta, self._section_of(node)):
            self._after_change()

    def _move_to_top(self, node) -> None:
        if self._manager.move_to_top(node, self._section_of(node)):
            self._after_change()

    def _move_nodes(self, nodes: list, group: BookmarkGroup | None) -> None:
        """Move to Group: *nodes* to the end of *group* (``None`` = top level)."""
        try:
            moved = self._manager.move_nodes(nodes, group)
        except (ValueError, KeyError) as exc:
            log.debug("bookmark move ignored: %s", exc)
            return
        if moved:
            if group is not None:
                self._manager.set_expanded(group, True)
            self._after_change()

    def _apply_drop(self, dragged, target, where: str) -> None:
        """Move *dragged* (a node, or a list of nodes in tree order)
        relative to *target* (``None`` = end of the top level). Invalid
        drops (a group into itself) change nothing."""
        nodes = list(dragged) if isinstance(dragged, (list, tuple)) else [dragged]
        if not nodes or (len(nodes) == 1 and nodes[0] is target):
            return
        try:
            if target is None:
                parent, index = None, None
            elif where == "into" and isinstance(target, BookmarkGroup):
                parent, index = target, None
            else:  # above / below a sibling, or "onto" a bookmark = after it
                parent = self._manager.parent_of(target)
                position = next(i for i, s in enumerate(self._siblings_of(target)) if s is target)
                index = position if where == "above" else position + 1
            self._manager.move_nodes(nodes, parent, index)
        except (ValueError, KeyError, StopIteration) as exc:
            log.debug("bookmark drop ignored: %s", exc)
            return
        self._after_change()

    def _apply_external_drop(self, payload: dict, target, where: str, is_move: bool) -> None:
        """Turn a pane drop into a request for the main window: a transfer
        into the bookmark dropped onto, or bookmarks for the dragged folders
        at the drop position. A target that vanished meanwhile (the tree
        was rebuilt) means the end of the top level."""
        paths = list(payload["paths"])
        source_pane_id = payload["source_pane_id"]
        if where == "onto" and isinstance(target, Bookmark):
            if not target.is_smart_folder:
                self.transfer_drop_requested.emit(paths, source_pane_id, target, is_move)
            return
        folders = list(payload["dirs"])
        files = [p for p in paths if p not in set(folders)]
        group, index = None, None
        try:
            if where == "into" and isinstance(target, BookmarkGroup):
                self._manager.parent_of(target)  # KeyError when gone
                group = target
            elif target is not None and where in ("above", "below"):
                group = self._manager.parent_of(target)
                position = next(i for i, s in enumerate(self._siblings_of(target)) if s is target)
                index = position if where == "above" else position + 1
        except (KeyError, StopIteration):
            group, index = None, None
        if folders:
            self.bookmark_drop_requested.emit(folders, source_pane_id, group, index)
        if files:
            self.document_drop_requested.emit(files, source_pane_id, group, index)

    def _new_group(self, parent: BookmarkGroup | None) -> None:
        dialog = GroupEditDialog(parent=self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        name, icon_name, color = dialog.result()
        try:
            self._manager.add_group(name, icon_name, color, parent=parent)
        except ValueError:
            # Deeper than a start reads back (core.bookmarks._MAX_DEPTH).
            QMessageBox.information(self, tr("New Group"), tr(
                "Groups nest 16 levels deep at most: this one would be lost at the next "
                "start."))
            return
        if parent is not None:
            self._manager.set_expanded(parent, True)
        self._after_change()

    def _new_terminal_bookmark(self, group: BookmarkGroup | None) -> None:
        self.new_terminal_bookmark(
            Bookmark(
                name="",
                path="",
                profile_name=LOCAL_SHELL,
                icon_name="terminal",
                kind=KIND_TERMINAL,
            ),
            group,
        )

    def new_terminal_bookmark(self, draft: Bookmark, group: BookmarkGroup | None = None) -> bool:
        """The terminal-bookmark dialog for *draft* (connection, working
        folder, name, icon, group); adds the result. Returns whether a
        bookmark was added."""
        dialog = BookmarkEditDialog(
            draft,
            parent=self,
            groups=self._manager.groups(),
            current_group=group,
            new=True,
            terminal_profiles=list(self._terminal_profiles()),
        )
        try:
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return False
            bookmark = dialog.result_bookmark()
            target = dialog.result_group()
        finally:
            dialog.deleteLater()
        if not self._manager.add(bookmark, group=target):
            taken = self._manager.find(bookmark.path, bookmark.backend_name, bookmark.kind)
            QMessageBox.information(
                self,
                tr("New Terminal Bookmark"),
                tr("Not added: this terminal is already bookmarked as '{name}'.").format(
                    name=taken.name if taken is not None else ""
                ),
            )
            return False
        if target is not None:
            self._manager.set_expanded(target, True)
        self._after_change()
        return True

    def edit_node(self, node) -> None:
        """Open the edit dialog for *node* - the context menu's "Edit..."
        flow, for callers outside the sidebar."""
        self._edit_node(node)

    def _edit_node(self, node) -> None:
        if isinstance(node, BookmarkGroup):
            dialog = GroupEditDialog(node, parent=self)
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            name, icon_name, color = dialog.result()
            self._manager.update_group(node, name=name, icon_name=icon_name, color=color)
        else:
            dialog = BookmarkEditDialog(
                node,
                parent=self,
                groups=self._manager.groups(),
                current_group=self._manager.parent_of(node),
                terminal_profiles=list(self._terminal_profiles()) if node.is_terminal else None,
            )
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            changed = dialog.result_bookmark()
            if changed.is_document:
                path = changed.path
                if changed.backend_name == "Local" and ".." not in path.split(os.sep):
                    path = os.path.normpath(path)
                taken = self._manager.find(path, changed.backend_name, changed.kind)
                if taken is not None and taken is not node:
                    QMessageBox.information(self, tr("Edit Bookmark"), as_written(
                        tr("Already bookmarked as '{name}'.").format(name=taken.name)))
                    return
            try:
                self._manager.update_bookmark(node, changed, group=dialog.result_group())
            except KeyError as exc:
                QMessageBox.warning(self, tr("Edit Bookmark"), tr("Could not save changes: {error}").format(error=exc))
                return
        self._after_change()

    def _delete_nodes(self, nodes: list) -> None:
        """Delete a selection after one question that names the count."""
        if len(nodes) == 1:
            self._delete_node(nodes[0])
            return
        groups = sum(1 for n in nodes if isinstance(n, BookmarkGroup))
        marks = len(nodes) - groups
        parts = []
        if marks:
            parts.append(tr("{count} bookmarks").format(count=marks) if marks > 1
                         else tr("1 bookmark"))
        if groups:
            parts.append(tr("{count} groups").format(count=groups) if groups > 1
                         else tr("1 group"))
        text = tr("Delete {what}?").format(what=tr(" and ").join(parts))
        if any(isinstance(n, Bookmark) and n.is_document for n in nodes):
            text += "\n\n" + tr("Only the bookmarks are removed: no file is deleted.")
        if groups:
            text += "\n\n" + tr(
                "The bookmarks inside a deleted group are kept and move up one level."
            )
        reply = QMessageBox.question(
            self,
            tr("Delete Bookmarks"),
            text,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            self._manager.remove_nodes(nodes)
        except KeyError as exc:
            log.debug("bookmark delete ignored: %s", exc)
        self._after_change()

    def _delete_node(self, node) -> None:
        # QMessageBox guesses rich text from the first line only: that line
        # is fixed text, the names follow as typed on their own lines, so a
        # hostile name like ``<img src="file:///etc/shadow">`` stays text.
        # (Escaped instead, "Bob's & Co" was shown as "Bob&#x27;s &amp; Co".)
        if isinstance(node, BookmarkGroup):
            kept = _count_bookmarks(node)
            text = tr_n(
                kept,
                "Delete this group?\n\n{name}\n\nIts {n} bookmark is kept and moves up one level.",
                "Delete this group?\n\n{name}\n\nIts {n} bookmarks are kept and move up one level.",
                name=node.name,
            )
            title = tr("Delete Group")
        else:
            # A Smart Folder's path is its key in the store, not a place.
            where = "" if node.is_smart_folder or not node.path else f"\n{node.path}"
            text = tr("Delete this bookmark?\n\n{name}").format(name=node.name) + where
            title = tr("Delete Bookmark")
            if node.is_document:
                text += "\n\n" + tr("Only the bookmark is removed: the file itself stays.")
        reply = QMessageBox.question(
            self,
            title,
            as_written(text),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        if isinstance(node, BookmarkGroup):
            self._manager.remove_group(node)
        else:
            self._manager.remove_node(node)
        self._after_change()


class BookmarkSidebar(BookmarkTreeEditing, QDockWidget):
    """Dockable panel listing every bookmark and group."""

    navigate_requested = pyqtSignal(object)  # emits Bookmark
    changed = pyqtSignal()  # after any edit / move / delete / new group
    # Folders dragged from a pane: (folder paths, source pane id,
    # group or None for the top level, index or None to append).
    bookmark_drop_requested = pyqtSignal(list, str, object, object)
    # Items dragged from a pane onto a bookmark:
    # (paths, source pane id, Bookmark, move? - False when Ctrl copies).
    transfer_drop_requested = pyqtSignal(list, str, object, bool)
    # Files dragged from a pane into the bookmarks: (paths, source pane id,
    # group or None for the top level, index or None to append).
    document_drop_requested = pyqtSignal(list, str, object, object)
    # ("open" | "edit" | "folder", a document Bookmark).
    document_action = pyqtSignal(str, object)

    def __init__(
        self, bookmark_manager: BookmarkManager, parent=None, *, terminal_profiles=None,
        profile_lookup=None,
    ) -> None:
        super().__init__(tr("Bookmarks"), parent)
        set_window_icon(self, "bookmark")
        self._manager = bookmark_manager
        # () -> the connection profile names a terminal bookmark may use.
        self._terminal_profiles = terminal_profiles or (lambda: [])
        # name -> the connection profile (for the security badge), or None
        self._profile_lookup = profile_lookup
        self._rebuilding = False
        self.setObjectName("BookmarkSidebar")
        self.setAllowedAreas(
            Qt.DockWidgetArea.LeftDockWidgetArea | Qt.DockWidgetArea.RightDockWidgetArea,
        )
        self._build_ui()
        self.rebuild()

    # ------------------------------------------------------------------
    # UI
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        container = QWidget(self)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)

        self._new_group_btn = QPushButton(tr("New Group"), container)
        self._new_group_btn.setIcon(icon("plus", 16))
        self._new_group_btn.setToolTip(tr("Create a group to collect bookmarks"))
        self._new_group_btn.clicked.connect(lambda _c=False: self._new_group(None))
        layout.addWidget(self._new_group_btn)

        # Empty-state hint — tells the user how to populate the panel so a
        # fresh install doesn't look broken.
        self._hint = _DropHint(
            tr("No bookmarks yet.\n\n"
               "Drag folders here from a pane, or press F8\n"
               "(View → Bookmarks → Bookmark This Folder)\n"
               "to bookmark the folder the active pane shows."),
            container,
        )
        self._hint.external_drop_requested.connect(self._apply_external_drop)
        self._hint.setProperty("role", "muted")
        self._hint.setStyleSheet("padding: 16px;")
        self._hint.setWordWrap(True)
        self._hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._hint)

        self._tree = _BookmarkTree(container)
        self._tree.itemClicked.connect(self._on_item_clicked)
        self._tree.itemActivated.connect(self._on_item_activated)
        self._tree.itemExpanded.connect(lambda item: self._on_expanded(item, True))
        self._tree.itemCollapsed.connect(lambda item: self._on_expanded(item, False))
        self._tree.customContextMenuRequested.connect(self._show_context_menu)
        self._tree.drop_requested.connect(self._apply_drop)
        self._tree.external_drop_requested.connect(self._apply_external_drop)
        layout.addWidget(self._tree, stretch=1)
        self.setWidget(container)
        self._container = container


__all__ = ["BookmarkSidebar", "BookmarkTreeEditing"]
