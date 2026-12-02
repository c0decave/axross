"""What's new: the short list of new features the window shows once after
an update (ui.whats_new), and whether it was shown.

The list is written here, by hand - not parsed from CHANGELOG.md: a few
items, each with the release it came with, a title, one or two sentences
and where "Show me" leads (an action's objectName - the window then
highlights its menu entry or toolbar button, or opens it). An item names
what it needs (``requires``: modules, or an action the window must have),
so a feature whose code is not there is not announced.

State: ``whats_new_seen`` in settings.json - the newest item version that
was shown (or that a first start skipped: a new installation is offered
the Getting Started tour instead). The panel comes at a start when there
are items newer than that; Help ▸ What's New… shows it any time.
"""

from __future__ import annotations

import importlib.util
import re
from dataclasses import dataclass

from core import open_limits as OL

SETTING = "whats_new_seen"


@dataclass(frozen=True)
class Item:
    version: str
    title: str
    text: str
    #: objectName of the QAction "Show me" points at.
    target: str
    #: "highlight" its menu entry / button, or "open" it (trigger).
    show: str = "highlight"
    #: Modules that must be importable for the item to be shown.
    requires: tuple[str, ...] = ()
    #: The item is shown only when the window has a QAction of this objectName.
    requires_action: str = ""


ITEMS: tuple[Item, ...] = (
    Item("0.15.186", "Command palette",
         "Ctrl+K finds any command by typing a few letters of it – every menu entry, the "
         "toolbar, the right-click commands for the selection, the Settings pages and the "
         "extensions that are switched off.",
         "axCommandPaletteAction", show="open"),
    Item("0.15.186", "SQLite browser",
         "A double-click opens a SQLite database in a window of its own: tables, rows, schema "
         "and a SQL editor. Local databases are edited in place, remote ones read. Open With ▸ "
         "Open as SQLite Database opens a file whose name does not say it.",
         "axSqliteBrowserAction", requires=("ui.sqlite_browser",)),
    Item("0.15.186", "Android devices",
         "Tools ▸ Android Device… (Ctrl+Alt+A) shows the active pane's phone – info, apps, "
         "messages, log and screen – or every phone this computer sees.",
         "axAndroidDevicesAction", requires_action="axAndroidDevicesAction"),
    Item("0.15.186", "fastboot",
         "A phone in fastboot or sideload mode is listed in the Android Devices window, with "
         "what can be done there.",
         "axAndroidDevicesAction", requires=("ui.fastboot_panel",),
         requires_action="axAndroidDevicesAction"),
    Item("0.15.186", "Messages",
         "The text messages of a phone – conversations, contacts, sending – in a window of "
         "their own.",
         "axMessagesAction", requires=("ui.messages_window",), requires_action="axMessagesAction"),
    Item("0.15.186", "Logcat search",
         "In the Android Device window's Logcat, Ctrl+F searches: it marks the hits, shows "
         "only the matching lines or hides them; F3 goes to the next hit.",
         "axAndroidDevicesAction", requires=("ui.android_device",),
         requires_action="axAndroidDevicesAction"),
    Item("0.15.186", "Extensions: findable while off",
         "The Extensions menu lists every extension – one that is off says so and is switched "
         "on with a click. The table in Settings ▸ Extensions sorts by any column.",
         "axManageExtensionsAction"),
    Item("0.15.186", "Even panes",
         "A new pane shares the room evenly with the others of its workspace; Pane ▸ Equalize "
         "Pane Sizes (Ctrl+Shift+E) evens them out any time.",
         "axEqualizeAction"),
    Item("0.15.186", "Menus sorted for finding",
         "A Search menu holds every search; the tools that were in View are in Tools, grouped "
         "with Agent, Mail, Audio and Devices submenus; Tags are at the top of the right-click "
         "menu.",
         "axSearchMenu"),
)


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", version or "")) or (0,)


def available(window=None) -> list[Item]:
    """The items whose code is here (and, given *window*, whose action it has)."""
    out = []
    for item in ITEMS:
        if any(importlib.util.find_spec(name) is None for name in item.requires):
            continue
        if item.requires_action and window is not None:
            from PyQt6.QtGui import QAction

            if window.findChild(QAction, item.requires_action) is None:
                continue
        out.append(item)
    return out


def seen_version() -> str:
    value = OL.read_setting(SETTING, "")
    return value if isinstance(value, str) else ""


def mark_seen(items) -> None:
    """The newest version among *items* (or the newest item of all) shown."""
    versions = [i.version for i in items] or [i.version for i in ITEMS]
    if versions:
        OL.write_setting(SETTING, max(versions, key=_version_key))


def unseen(items) -> list:
    """*items* newer than what was shown before."""
    seen = _version_key(seen_version()) if seen_version() else None
    return [i for i in items if seen is None or _version_key(i.version) > seen]


def due(items, *, first_start: bool) -> list:
    """What the start shows: the unseen *items* - none at the very first
    start (that one offers the Getting Started tour; the items are marked
    seen instead)."""
    if not seen_version() and first_start:
        return []
    return unseen(items)


__all__ = ["ITEMS", "SETTING", "Item", "available", "due", "mark_seen", "seen_version", "unseen"]
