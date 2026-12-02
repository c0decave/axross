"""Tooltips in the menus, and why an entry is greyed out.

Qt shows a menu entry's tooltip only when its menu says so
(``QMenu.setToolTipsVisible``), and the menu bar's menus never did: some
thirty tooltips written for menu entries were never seen, and a greyed-out
entry gave no reason (UX audit of 2026-11-26, H3).

* :func:`show_tooltips` switches tooltips on for a menu and every submenu,
  also the ones built when the menu opens (Actions, Bookmarks, the agent
  profiles).
* :func:`set_enabled` enables or disables an entry and, while it is
  disabled, makes its tooltip say why (:data:`REASON`); enabled again it
  gets its own tooltip back. The command palette (ui.command_palette)
  shows the same reason.
"""

from __future__ import annotations

from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import QMenu

#: The action property holding why it is disabled ("" while enabled).
REASON = "axDisabledReason"
#: The action's own tooltip, kept while the reason stands in for it.
_OWN_TIP = "axOwnToolTip"
#: Marks a menu whose aboutToShow is hooked already.
_HOOKED = "axToolTipsHooked"


def show_tooltips(menu: QMenu) -> None:
    """Tooltips on in *menu* and its submenus, now and each time it opens
    (a menu filled at that moment gets new submenus)."""
    menu.setToolTipsVisible(True)
    if not menu.property(_HOOKED):
        menu.setProperty(_HOOKED, True)
        menu.aboutToShow.connect(lambda m=menu: _show_in_submenus(m))
    _show_in_submenus(menu)


def _show_in_submenus(menu: QMenu) -> None:
    for action in menu.actions():
        sub = action.menu()
        if sub is not None and sub is not menu:
            show_tooltips(sub)


def set_enabled(action: QAction, enabled: bool, reason: str = "") -> None:
    """*action* enabled or not; disabled, its tooltip is *reason* (why, and
    what to do about it)."""
    own = action.property(_OWN_TIP)
    if own is None:
        own = action.toolTip() if action.toolTip() != action.text().replace("&", "") else ""
        action.setProperty(_OWN_TIP, own)
    action.setEnabled(enabled)
    if enabled or not reason:
        action.setProperty(REASON, "")
        action.setToolTip(own)
    else:
        action.setProperty(REASON, reason)
        action.setToolTip(reason)


def reason_of(action: QAction) -> str:
    """Why *action* is disabled: the reason given to :func:`set_enabled`,
    else its tooltip when that says more than its label; "" when enabled."""
    if action.isEnabled():
        return ""
    reason = action.property(REASON)
    if isinstance(reason, str) and reason:
        return reason
    tip = action.toolTip().strip()
    if tip and tip != action.text().replace("&", "").split("\t")[0].strip():
        return tip
    return ""


__all__ = ["REASON", "reason_of", "set_enabled", "show_tooltips"]
