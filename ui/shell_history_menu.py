"""The Shell History choice (core.shell_history) where a terminal is started:
a submenu of radio entries - Default, Off, Session only, Full. A mode chosen
here is for the shells started from now on, local and remote alike, and wins
over the two defaults of Settings ▸ Terminal; Default hands the choice back
to them. A connection profile's own choice still wins for its terminals."""

from __future__ import annotations

import logging

from PyQt6.QtGui import QAction, QActionGroup
from PyQt6.QtWidgets import QMenu

from core import shell_history as SH
from core.i18n import tr

log = logging.getLogger(__name__)

#: The submenu's title as built (through tr()).
TITLE = "Sh&ell History"
#: Each mode's entry, with its mnemonic; "" is the entry that clears the choice.
ENTRY_LABELS = {"": "&Default", SH.OFF: "&Off", SH.SESSION: "&Session Only", SH.FULL: "&Full"}
DEFAULT_TIP = "Local and remote shells follow their defaults in Settings ▸ Terminal"


def add_history_menu(menu: QMenu) -> QMenu:
    """Append the Shell History submenu to *menu* and return it."""
    sub = menu.addMenu(tr(TITLE))
    sub.setObjectName("axShellHistoryMenu")
    sub.setToolTipsVisible(True)
    sub.menuAction().setToolTip(tr("What the next shell keeps of its command history "
                                   "(Settings ▸ Terminal sets the defaults)"))
    group = QActionGroup(sub)
    group.setExclusive(True)
    current = SH.override_mode()
    for mode in ("",) + SH.MODES:
        action = QAction(tr(ENTRY_LABELS[mode]), sub)
        action.setCheckable(True)
        action.setChecked(mode == current)
        action.setToolTip(tr(SH.TIPS[mode] if mode else DEFAULT_TIP))
        action.setData(mode)
        action.triggered.connect(lambda _checked=False, m=mode: choose(m))
        group.addAction(action)
        sub.addAction(action)
    # (shown anew each time it opens: another menu may have changed it)
    sub.aboutToShow.connect(lambda m=sub: _sync(m))
    return sub


def choose(mode: str) -> None:
    """Make *mode* the choice for the shells started from now on ("": the
    defaults of Settings ▸ Terminal again)."""
    try:
        SH.set_override(mode)
    except (OSError, ValueError) as exc:
        log.warning("Shell history default not saved: %s", exc)


def _sync(menu: QMenu) -> None:
    current = SH.override_mode()
    for action in menu.actions():
        if action.isCheckable():
            action.setChecked(action.data() == current)


__all__ = ["DEFAULT_TIP", "ENTRY_LABELS", "TITLE", "add_history_menu", "choose"]
