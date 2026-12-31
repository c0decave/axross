"""The Quick Connect list, with a right-click menu per profile.

Left click (or Enter) connects as before. Right click on a profile opens
a small menu instead of connecting:

* **Connect** - the same as a left click: the list closes, the new pane
  becomes the active one.
* **Connect in Background** - the connection opens in a new pane, but the
  list stays open and the active pane stays where it is, so several
  profiles can be opened one after the other.
* **Connect in New Pane** - like Connect, but always in a new pane: Connect
  opens the connection in the target pane while nobody has used it (a
  local pane still at the home folder). Shift on a left click does the same.
* **Edit Config…** - the list closes and the connection dialog opens with
  that profile loaded.
* **Clone Config…** - the list closes and the connection dialog opens for a
  new profile filled with every setting of this one, named "<name> (copy)"
  (selected, to be typed over). No password or other secret is copied
  (core.profiles.clone_profile); Cancel creates nothing.
* **Delete Connection Config…** - the list closes; after a confirmation
  the profile is deleted, with its stored password.

A profile that a bookmark connects through - a folder or a shell bookmark,
matched by the profile's name as a click on the bookmark resolves it
(core.bookmarks.bookmark_profile_name), never by a label - shows the
bookmark icon (its security badge in the corner, as in the bookmarks
panel), a tooltip naming the bookmarks, and "Bookmarked" in the entry's
text after a tab: a menu entry's accessible name is its text, so a screen
reader says it too. :meth:`QuickConnectMenu.set_bookmarks` updates an open
list in place when the bookmarks change.

A QMenu triggers an action on the release of any mouse button, the right
one included, so the right button is taken off the menu's own handling.
"""

from __future__ import annotations

import logging
from collections.abc import Callable

from PyQt6.QtCore import QPoint, Qt
from PyQt6.QtGui import QAction, QIcon
from PyQt6.QtWidgets import QMenu

log = logging.getLogger(__name__)

PROFILE_MENU_LABELS = ("Connect", "Connect in Background", "Connect in New Pane", "Edit Config…")
CLONE_LABEL = "Clone Config…"
DELETE_LABEL = "Delete Connection Config…"
#: Shown after a tab (the shortcut column) on a bookmarked profile's entry.
BOOKMARKED_LABEL = "Bookmarked"
#: How many paths a tooltip line names before "(+n more)".
TOOLTIP_PATHS = 5


class QuickConnectMenu(QMenu):
    """A QMenu whose profile entries carry a right-click menu."""

    def __init__(
        self,
        title: str,
        parent=None,
        *,
        on_connect: Callable,
        on_background: Callable,
        on_edit: Callable,
        on_delete: Callable | None = None,
        on_new_pane: Callable | None = None,
        on_clone: Callable | None = None,
        bookmarks: dict | None = None,
    ) -> None:
        super().__init__(title, parent)
        self._on_connect = on_connect
        self._on_new_pane = on_new_pane
        self._on_background = on_background
        self._on_edit = on_edit
        self._on_clone = on_clone
        self._on_delete = on_delete
        self._profiles: dict[QAction, object] = {}
        #: Each entry's security info (None: no badge could be made).
        self._security: dict[QAction, object] = {}
        #: Profile name -> core.bookmarks.ProfileMarks.
        self._marks: dict = dict(bookmarks or {})
        self.setToolTipsVisible(True)

    def add_profile(self, label: str, profile) -> QAction:
        """An entry that connects to *profile* on a left click."""
        action = self.addAction(label)
        # how the connection is protected: its own icon, details on hover
        info = None
        try:
            from core.conn_security import from_profile

            info = from_profile(profile)
        except Exception:  # noqa: BLE001 - a badge must never cost the entry
            log.debug("no security badge for %s", label, exc_info=True)
        self._security[action] = info
        self._profiles[action] = profile
        self._decorate(action)
        action.triggered.connect(lambda _checked=False, p=profile: self._on_connect(p))
        return action

    # -- bookmarks ------------------------------------------------------------
    def set_bookmarks(self, marks: dict) -> None:
        """The bookmarks changed: *marks* (profile name ->
        core.bookmarks.ProfileMarks) shown on the entries as they are - no
        entry is made again, the list stays where it is."""
        self._marks = dict(marks or {})
        for action in list(self._profiles):
            self._decorate(action)

    def marks_of(self, action: QAction | None):
        """The ProfileMarks of *action*'s profile (empty: none)."""
        from core.bookmarks import ProfileMarks

        profile = self.profile_of(action)
        name = getattr(profile, "name", None)
        return self._marks.get(name, ProfileMarks()) if name is not None else ProfileMarks()

    def _decorate(self, action: QAction) -> None:
        """*action*'s icon, tooltip and text for its security info and its
        bookmarks."""
        from core.i18n import tr
        from ui.plain_text import plain_tooltip

        info = self._security.get(action)
        marks = self.marks_of(action)
        lines: list[str] = []
        try:
            from ui.icon_provider import icon
            from ui.security_badge import security_icon, tooltip_lines, with_badge

            if marks:
                # The bookmark icon, the security badge kept in its corner
                # (as a bookmark shows in the bookmarks panel).
                action.setIcon(with_badge(icon("bookmark"), info))
            elif info is not None:
                action.setIcon(security_icon(info))
            else:
                action.setIcon(QIcon())
            if info is not None:
                lines = tooltip_lines(info)
        except Exception:  # noqa: BLE001 - a badge must never cost the entry
            log.debug("no badge for %s", action.text(), exc_info=True)
        if marks:
            lines = bookmark_lines(marks) + ([""] + lines if lines else [])
            # (paths are the user's text: escaped, never read as markup)
            action.setToolTip(plain_tooltip("\n".join(lines)))
        else:
            action.setToolTip("\n".join(lines))
        label = action.text().partition("\t")[0]
        action.setText(f"{label}\t{tr(BOOKMARKED_LABEL)}" if marks else label)

    def profile_of(self, action: QAction | None):
        return self._profiles.get(action) if action is not None else None

    def build_profile_menu(self, profile) -> QMenu:
        """The right-click menu for *profile*, in the operator's order."""
        from core.i18n import tr

        menu = QMenu(self)
        # Translated: the German menu showed these in English.
        connect, background, new_pane, edit = (
            menu.addAction(tr(text)) for text in PROFILE_MENU_LABELS)
        connect.triggered.connect(lambda _checked=False: self._connect_now(profile))
        background.triggered.connect(lambda _checked=False: self._on_background(profile))
        if self._on_new_pane is not None:
            new_pane.triggered.connect(lambda _checked=False: self._connect_new_pane(profile))
        else:
            menu.removeAction(new_pane)
        edit.triggered.connect(lambda _checked=False: self._edit(profile))
        if self._on_clone is not None:
            clone = menu.addAction(tr(CLONE_LABEL))
            clone.triggered.connect(lambda _checked=False: self._clone(profile))
        if self._on_delete is not None:
            # Apart from the harmless entries: this one destroys something.
            menu.addSeparator()
            delete = menu.addAction(tr(DELETE_LABEL))
            delete.triggered.connect(lambda _checked=False: self._delete(profile))
        from ui import mnemonics

        mnemonics.install(menu, now=False)
        return menu

    def _connect_now(self, profile) -> None:
        self.close()
        self._on_connect(profile)

    def _connect_new_pane(self, profile) -> None:
        self.close()
        self._on_new_pane(profile)

    def _edit(self, profile) -> None:
        self.close()
        self._on_edit(profile)

    def _clone(self, profile) -> None:
        self.close()
        self._on_clone(profile)

    def _delete(self, profile) -> None:
        # The list closes first: its entries would name a deleted profile.
        self.close()
        self._on_delete(profile)

    def show_profile_menu(self, action: QAction, global_pos: QPoint) -> bool:
        """Open the right-click menu for *action*; False when it is not a
        profile entry (sections, Connection Manager)."""
        profile = self.profile_of(action)
        if profile is None:
            return False
        self.setActiveAction(action)
        self.exec_profile_menu(self.build_profile_menu(profile), global_pos)
        return True

    def exec_profile_menu(self, menu: QMenu, global_pos: QPoint) -> None:
        """Run *menu* modally. Separate so a test can drive it."""
        try:
            menu.exec(global_pos)
        finally:
            menu.deleteLater()

    # -- the right button never triggers an entry ---------------------------
    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt override
        if event.button() == Qt.MouseButton.RightButton:
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt override
        if event.button() == Qt.MouseButton.RightButton:
            event.accept()
            action = self.actionAt(event.position().toPoint())
            self.show_profile_menu(action, event.globalPosition().toPoint())
            return
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt override
        # The context-menu key (or Shift+F10) opens the menu for the
        # highlighted entry, so the keyboard reaches it too.
        key = event.key()
        if key == Qt.Key.Key_Menu or (
            key == Qt.Key.Key_F10 and event.modifiers() == Qt.KeyboardModifier.ShiftModifier
        ):
            action = self.activeAction()
            if action is not None:
                geo = self.actionGeometry(action)
                if self.show_profile_menu(action, self.mapToGlobal(geo.center())):
                    event.accept()
                    return
        super().keyPressEvent(event)


def _paths(paths) -> str:
    shown = ", ".join(paths[:TOOLTIP_PATHS])
    if len(paths) > TOOLTIP_PATHS:
        from core.i18n import tr

        shown += " " + tr("(+{n} more)").format(n=len(paths) - TOOLTIP_PATHS)
    return shown


def bookmark_lines(marks) -> list[str]:
    """The tooltip lines of a profile's bookmarks (core.bookmarks.ProfileMarks):
    "Bookmarked: ~/projects, /srv/www" and "Shell bookmark: ~"."""
    from core.i18n import tr, tr_n

    lines = []
    if marks.folders:
        lines.append(tr("Bookmarked: {paths}").format(paths=_paths(marks.folders)))
    if marks.shells:
        lines.append(tr_n(len(marks.shells), "Shell bookmark: {paths}",
                          "Shell bookmarks: {paths}", paths=_paths(marks.shells)))
    if marks.documents:
        lines.append(tr_n(len(marks.documents), "Document bookmark: {paths}",
                          "Document bookmarks: {paths}", paths=_paths(marks.documents)))
    return lines


__all__ = [
    "BOOKMARKED_LABEL",
    "CLONE_LABEL",
    "DELETE_LABEL",
    "PROFILE_MENU_LABELS",
    "QuickConnectMenu",
    "bookmark_lines",
]
