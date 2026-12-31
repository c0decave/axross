"""The Tools menu in sections and submenus.

Tools was a flat list of nineteen entries without a separator - real tools,
five Agent entries, mail, audio, devices and six entries that only open a
page of Settings, mixed (UX audit of 2026-11-26, M2). The main window
builds the entries; :func:`group_tools_menu` puts them in order:

1. the tools with a window of their own (Duplicate Finder, Compare Panes,
   Disk Usage, Scheduled Jobs - they were in View);
2. Text Editor, Analyse with sift, Watermark Spy, Fetch App, Diagnostics,
   Recovery Scan;
3. Android Device… and the submenus Agent ▸, Mail ▸, Audio ▸, Devices ▸;
4. the entries that open a page of Settings (Network & Proxy, LLM
   Profiles, Metadata Settings).

Entries are found by their QAction (or their label, as the window built
it); one the window does not have is skipped, and an entry this module
does not know stays in the last section - nothing is dropped.
"""

from __future__ import annotations

from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import QMenu

from core.i18n import tr

#: Submenu id -> (title, icon, the labels of its entries as the window
#: builds them, through tr()). The window's own attributes are matched
#: first (see _ATTRIBUTES).
SUBMENUS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("agent", "&Agent", "agent",
     ("Start &Agent", "New Agent W&indow", "New Agent Tab from &Profile", "A&gent Settings…",
      "M&CP Servers…")),
    ("mail", "Ma&il", "mail", ("Mail D&ocks…", "Mail Pro&ject…")),
    ("audio", "A&udio", "mixer", ("Audio Mi&xer", "Audio && &Video Settings…")),
    ("devices", "De&vices", "bluetooth", ("&Bluetooth", "S&ystem Information…")),
)

#: The first sections, in order: labels as built.
TOOLS = ("Text &Editor", "Analyse with &sift", "&Watermark Spy…", "Fetch A&pp…",
         "Run Active Pane &Diagnostics…", "&Recovery Scan…")
SETTINGS = ("&Network && Proxy…", "&LLM Profiles…", "&Metadata Settings…")
#: Kept at the top level of the devices section (its own entry, before Devices ▸).
DEVICE_TOP = ("axAndroidDevicesAction", "axMessagesAction")


def _key(action: QAction) -> str:
    return action.text()


def group_tools_menu(window, tools: QMenu) -> dict[str, QMenu]:
    """Arrange *tools* (see the module); returns the submenus by id."""
    entries = [a for a in tools.actions() if not a.isSeparator()]
    first: list[QAction] = []
    # The window-of-their-own tools come first: everything up to the first
    # separator of the menu as built.
    for action in tools.actions():
        if action.isSeparator():
            break
        first.append(action)
    rest = [a for a in entries if a not in first]
    by_text = {_key(a): a for a in rest}

    def take(label: str) -> QAction | None:
        action = by_text.pop(tr(label), None)
        if action is not None:
            rest.remove(action)
        return action

    tools_section = [a for a in (take(label) for label in TOOLS) if a is not None]
    device_top = []
    for name in DEVICE_TOP:
        action = next((a for a in rest if a.objectName() == name), None)
        if action is not None:
            rest.remove(action)
            by_text.pop(_key(action), None)
            device_top.append(action)
    submenus: dict[str, QMenu] = {}
    sub_entries: dict[str, list[QAction]] = {}
    for sub_id, _title, _icon, labels in SUBMENUS:
        sub_entries[sub_id] = [a for a in (take(label) for label in labels) if a is not None]
    settings_section = [a for a in (take(label) for label in SETTINGS) if a is not None]

    for action in tools.actions():
        tools.removeAction(action)
    for action in first:
        tools.addAction(action)
    tools.addSeparator()
    for action in tools_section:
        tools.addAction(action)
    tools.addSeparator()
    for action in device_top:
        tools.addAction(action)
    from ui.icon_provider import icon

    for sub_id, title, icon_name, _labels in SUBMENUS:
        actions = sub_entries[sub_id]
        if not actions:
            continue
        sub = QMenu(tr(title), tools)
        sub.setObjectName(f"axTools{sub_id.capitalize()}Menu")
        sub.setToolTipsVisible(True)
        sub.menuAction().setProperty("axIcon", icon_name)
        sub.menuAction().setIcon(icon(icon_name))
        for action in actions:
            sub.addAction(action)
        tools.addMenu(sub)
        submenus[sub_id] = sub
    tools.addSeparator()
    # Anything not named above (an entry added later) before the settings.
    for action in rest:
        if action not in settings_section:
            tools.addAction(action)
    for action in settings_section:
        tools.addAction(action)
    return submenus


__all__ = ["SUBMENUS", "group_tools_menu"]
