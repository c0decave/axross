"""The order every right-click menu keeps, in one place.

The user: New Folder, New File and Send to Workspace always among the first
five entries of a right-click menu, Properties always the very last. A
menu's builder, a backend (a phone's Android ▸, an APK's Install on ▸) or a
loaded extension may add entries anywhere; :func:`arrange` then puts the
entries of :data:`TOP` first, in that order, and those of :data:`LAST` at
the very end - whatever was added before it ran.

An entry is told by its command (the ``axCommand`` property,
``ui.file_pane.CONTEXT_COMMANDS``), never by its label: labels are
translated. Separators and hidden entries do not count as entries. A
disabled entry (greyed out, its tooltip the reason) keeps its place and
counts: only an entry the menu does not have leaves its slot to the next.

Open comes first: a double-click does the same, and its bold entry names
what opens the file. Open With ▸ follows it - the other ways to open the
same file belong next to the first - then New Folder, New File and Send to
Workspace.
"""

from __future__ import annotations

from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import QMenu

#: The commands that come first, in this order, wherever the menu has them.
TOP: tuple[str, ...] = ("open", "open-with", "new-folder", "new-file", "send-to-workspace")
#: The commands that always come last (after the menu's last group; no
#: separator of their own - the longest file pane menu fits 1024x600 so).
LAST: tuple[str, ...] = ("properties",)
#: The first entries (separators not counted) :data:`TOP` lies within.
TOP_LIMIT = 5
#: Marks a menu whose aboutToShow re-arranges it (see :func:`install`).
_HOOKED = "axMenuOrderHooked"

assert len(TOP) <= TOP_LIMIT and not set(TOP) & set(LAST)


def command_of(action: QAction) -> str:
    """The command of *action* ("" for none or a separator)."""
    if action.isSeparator():
        return ""
    return str(action.property("axCommand") or "")


def entries(menu: QMenu) -> list[QAction]:
    """The entries of *menu* as a user sees them: its actions without the
    separators and the hidden ones."""
    return [a for a in menu.actions() if not a.isSeparator() and a.isVisible()]


def _pick(actions: list[QAction], commands: tuple[str, ...]) -> list[QAction]:
    """The first entry of each of *commands* in *actions*, in the order of
    *commands*."""
    found: dict[str, QAction] = {}
    for action in actions:
        command = command_of(action)
        if command in commands and command not in found:
            found[command] = action
    return [found[c] for c in commands if c in found]


def arrange(menu: QMenu, *, lead: int = 0, split_top: bool = True) -> QMenu:
    """Put the entries of :data:`TOP` first and those of :data:`LAST` last
    in *menu* (its top level; a submenu is one entry); the rest keep their
    order and their groups. No separator is left at either end or doubled.
    A menu already in that order is left alone (no action is taken out and
    put back - a QWidgetAction's widget stays as it is).

    *lead*: the menu's own first entries (a terminal's Copy and Paste) stay
    ahead of the :data:`TOP` ones - as many as still keep those within
    :data:`TOP_LIMIT`. *split_top*: the :data:`TOP` entries in a group of
    their own; without it they join the menu's first group (after *lead*).

    Running it again changes nothing; returns *menu*."""
    actions = menu.actions()
    top = _pick(actions, TOP)
    last = _pick(actions, LAST)
    pinned = set(map(id, top + last))
    rest = [a for a in actions if id(a) not in pinned]
    lead = max(0, min(lead, TOP_LIMIT - len(top)))
    head: list[QAction] = []
    while rest and lead:
        action = rest.pop(0)
        head.append(action)
        if not action.isSeparator() and action.isVisible():
            lead -= 1
    wanted: list[QAction | None] = [*head]  # None: a separator wanted here
    if split_top and top:
        wanted += [None, *top, None]
    else:
        wanted += top
    wanted += [*rest, *last]
    # A run of separators becomes one: the menu's own (a section's heading
    # stays with its group, an anchor another builder holds stays alive),
    # a new one (None) only where the menu had none. None first or last.
    final: list[QAction | None] = []
    run: list[QAction | None] = []
    for action in wanted:
        if action is None or action.isSeparator():
            run.append(action)
            continue
        if run and final:
            own = [a for a in run if a is not None]
            titled = [a for a in own if a.text()]
            final.append((titled or own)[0] if own else None)
        run = []
        final.append(action)
    if final == actions:
        return menu
    for action in actions:
        menu.removeAction(action)
    for action in final:
        if action is None:
            menu.addSeparator()
        else:
            menu.addAction(action)
    return menu


def install(menu: QMenu, *, lead: int = 0, split_top: bool = True) -> QMenu:
    """:func:`arrange` *menu* now and again each time it opens, so an entry
    added after it was built cannot push the :data:`TOP` ones down or come
    after Properties. Hook it before ``ui.mnemonics.install`` (the letters
    are chosen in the final order). Returns *menu*."""
    arrange(menu, lead=lead, split_top=split_top)
    if not menu.property(_HOOKED):
        menu.setProperty(_HOOKED, True)
        menu.aboutToShow.connect(lambda: arrange(menu, lead=lead, split_top=split_top))
    return menu


def positions(menu: QMenu) -> dict[str, int]:
    """Each command's position among the entries of *menu*, from 1
    (separators not counted) - for the tests and the audits."""
    found: dict[str, int] = {}
    for index, action in enumerate(entries(menu), start=1):
        found.setdefault(command_of(action), index)
    found.pop("", None)
    return found


def check(menu: QMenu) -> list[str]:
    """What breaks the order in *menu*, as sentences ([] when nothing):
    a :data:`TOP` entry below :data:`TOP_LIMIT` or out of order, an entry
    after a :data:`LAST` one."""
    problems: list[str] = []
    where = positions(menu)
    shown = [c for c in TOP if c in where]
    for command in shown:
        if where[command] > TOP_LIMIT:
            problems.append(f"{command} is entry {where[command]}, not among the first "
                            f"{TOP_LIMIT}")
    if [where[c] for c in shown] != sorted(where[c] for c in shown):
        problems.append(f"the first entries are out of order: {shown}")
    count = len(entries(menu))
    for command in LAST:
        if command in where and where[command] != count:
            problems.append(f"{command} is entry {where[command]} of {count}, not the last")
    return problems


__all__ = ["LAST", "TOP", "TOP_LIMIT", "arrange", "check", "command_of", "entries", "install",
           "positions"]
