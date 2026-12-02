"""The What's New panel: shown once after an update, and from Help ▸
What's New….

A small non-modal window with the new features of core.whats_new - each a
title, a sentence or two, and a *Show Me* button: it opens the feature's
menu with its entry highlighted (or shows its toolbar button pressed) and
says the menu path in the status bar, or opens the feature where that is
the point (the command palette). Nothing here waits for an answer: the
start shows the panel and goes on.
"""

from __future__ import annotations

import logging

from PyQt6 import sip
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from core import whats_new as WN
from core.i18n import tr

log = logging.getLogger(__name__)


def menu_path(window, action: QAction) -> str:
    """Where *action* is in *window*'s menu bar ("Tools ▸ Agent ▸ Start
    Agent"), or "" when it is in no menu of it."""
    from ui.command_palette import PATH_SEPARATOR, plain_label

    def walk(menu, path):
        for entry in menu.actions():
            sub = entry.menu()
            if sub is not None and not sip.isdeleted(sub):
                found = walk(sub, (*path, plain_label(sub.title())))
                if found:
                    return found
            elif entry is action:
                return (*path, plain_label(action.text()))
        return None

    for top in window.menuBar().actions():
        if top.menu() is not None:
            found = walk(top.menu(), (plain_label(top.menu().title()),))
            if found:
                return PATH_SEPARATOR.join(found)
    return ""


def _menu_chain(window, action: QAction) -> list:
    """The menus from the menu bar down to the one holding *action* ([]
    when it is in no menu of the menu bar)."""
    def walk(menu, chain):
        for entry in menu.actions():
            sub = entry.menu()
            if entry is action:
                return chain
            if sub is not None and not sip.isdeleted(sub):
                found = walk(sub, [*chain, sub])
                if found:
                    return found
        return None

    for top in window.menuBar().actions():
        if top.menu() is not None:
            found = walk(top.menu(), [top.menu()])
            if found:
                return found
    return []


#: How long a toolbar button Show Me points at stays pressed down.
FLASH_MS = 1500


def highlight(window, action: QAction):
    """Point at *action* without a tour (no "Step 1 of 1", no tour message
    left in the status bar; UX release review, L7): its menu opens with the
    entry - or the submenu holding it - highlighted, else its toolbar
    button is shown pressed for a moment. Returns the menu opened or the
    button, None when neither is there."""
    from PyQt6.QtCore import QTimer
    from PyQt6.QtWidgets import QToolBar

    chain = _menu_chain(window, action)
    if chain:
        top = chain[0]
        window.menuBar().setActiveAction(top.menuAction())
        first = chain[1].menuAction() if len(chain) > 1 else action
        top.setActiveAction(first)
        return top
    for bar in window.findChildren(QToolBar):
        button = bar.widgetForAction(action) if action in bar.actions() else None
        if button is not None and button.isVisible():
            button.setDown(True)
            QTimer.singleShot(FLASH_MS, lambda b=button: None if sip.isdeleted(b)
                              else b.setDown(False))
            return button
    return None


def show_me(window, item: WN.Item):
    """*item*'s feature: opened (True), or its menu entry / button pointed
    at (what :func:`highlight` returns), with where it is in the status bar.
    None when its entry is not in the window."""
    action = window.findChild(QAction, item.target)
    menu = None
    if action is None:
        from PyQt6.QtWidgets import QMenu

        menu = window.findChild(QMenu, item.target)
        action = menu.menuAction() if menu is not None else None
    if action is None:
        log.info("What's new: %s has no entry in this window", item.target)
        return None
    if item.show == "open" and action.isEnabled():
        action.trigger()
        return True
    where = menu_path(window, action) if menu is None else tr(menu.title()).replace("&", "")
    if where:
        window.statusBar().showMessage(
            tr("{title}: {where}").format(title=tr(item.title), where=where), 10000)
    return highlight(window, action)


class WhatsNewDialog(QDialog):
    """The new features, each with Show Me."""

    def __init__(self, window, items) -> None:
        super().__init__(window)
        self._window = window
        self.items = list(items)
        self.setObjectName("axWhatsNew")
        from axross._version import __version__
        from ui.icon_provider import set_window_icon

        set_window_icon(self, "whats-new")
        self.setWindowTitle(tr("What's New in axross {version}").format(version=__version__))
        layout = QVBoxLayout(self)
        intro = QLabel(tr("New since the last version you used. Show Me points at each one; "
                          "Help ▸ What's New… shows this list again."))
        intro.setWordWrap(True)
        layout.addWidget(intro)
        body = QWidget()
        rows = QVBoxLayout(body)
        rows.setContentsMargins(0, 0, 0, 0)
        self.buttons: list[QPushButton] = []
        for item in self.items:
            frame = QFrame()
            frame.setFrameShape(QFrame.Shape.StyledPanel)
            row = QHBoxLayout(frame)
            texts = QVBoxLayout()
            title = QLabel(tr(item.title))
            font = title.font()
            font.setBold(True)
            title.setFont(font)
            text = QLabel(tr(item.text))
            text.setWordWrap(True)
            text.setTextFormat(Qt.TextFormat.PlainText)
            texts.addWidget(title)
            texts.addWidget(text)
            row.addLayout(texts, 1)
            button = QPushButton(tr("Show Me"))
            # Enter closes the panel; it opened the first item (L7).
            button.setAutoDefault(False)
            button.setToolTip(tr("Point at {title} in the window").format(title=tr(item.title)))
            button.clicked.connect(lambda _checked=False, i=item: self._show_me(i))
            row.addWidget(button, 0, Qt.AlignmentFlag.AlignTop)
            self.buttons.append(button)
            rows.addWidget(frame)
        rows.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(body)
        layout.addWidget(scroll, 1)
        box = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        box.rejected.connect(self.close)
        close = box.button(QDialogButtonBox.StandardButton.Close)
        close.setDefault(True)
        close.setText(tr("Close"))
        layout.addWidget(box)
        from ui.close_corner import add_close_corner

        add_close_corner(self, self.close)
        from ui.screen_fit import fit_size

        self.resize(fit_size((620, 560), window))

    def _show_me(self, item: WN.Item) -> None:
        # The panel steps aside: the highlight is on the main window.
        self.hide()
        if show_me(self._window, item) is None:
            self._window.statusBar().showMessage(
                tr("{title} is not in this window.").format(title=tr(item.title)), 5000)


def open_panel(window, items=None) -> WhatsNewDialog:
    """Help ▸ What's New…: the panel with *items* (all there are)."""
    dialog = getattr(window, "_whats_new_dialog", None)
    if dialog is not None and not sip.isdeleted(dialog):
        dialog.close()
    dialog = WhatsNewDialog(window, WN.available(window) if items is None else items)
    dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    window._whats_new_dialog = dialog
    dialog.show()
    dialog.raise_()
    return dialog


def offer_at_start(window, *, first_start: bool) -> WhatsNewDialog | None:
    """At the start: the panel when this version brought something the user
    has not seen (once - it is marked seen at once), None otherwise."""
    items = WN.available(window)
    due = WN.due(items, first_start=first_start)
    try:
        WN.mark_seen(items)
    except OSError as exc:
        log.warning("What's new: not remembered: %s", exc)
    if not due:
        return None
    return open_panel(window, due)


__all__ = ["WhatsNewDialog", "menu_path", "offer_at_start", "open_panel", "show_me"]
