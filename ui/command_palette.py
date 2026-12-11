"""The command palette (Ctrl+K): every command of the window, found by typing.

About 150 menu entries in nine menus, two toolbars of icons and right-click
submenus four levels deep - and no way to *search* for a command (UX audit
of 2026-11-26, H1). The palette lists them all and narrows the list as you
type, the way the Settings and the Keyboard Shortcuts search do:

* every entry of the menu bar, with its menu path ("Tools ▸ Agent ▸ Start
  Agent") and its shortcut - the Actions menu is the active pane's
  right-click menu, so the commands for the current selection are there
  too, run on the active pane;
* every toolbar button that is not in a menu;
* the extensions that are switched off, as "Name (off – switch on)":
  choosing one asks to switch it on (ui.extension_offers);
* the pages of Settings.

The entries are collected when the palette opens, by walking the menu bar
(each menu is told it is about to show, so the menus built at that moment
are filled) and the toolbars: a new QAction anywhere in them is listed
without anything to register. A disabled entry is listed greyed out with
the reason (ui.menu_tips); choosing it shows the reason instead of running.

The search is fuzzy: the letters of each typed word in order ("dupfi"
finds "Duplicate Finder…"), a whole word or a word start ranks higher, the
menu path counts too ("tools mail"). The keyboard does everything: type,
Up / Down / Page Up / Page Down, Enter runs, Esc closes.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field

from PyQt6 import sip
from PyQt6.QtCore import QEvent, QRect, QSize, Qt, QTimer
from PyQt6.QtGui import QAction, QFont, QIcon, QKeySequence, QPalette
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QStyle,
    QStyledItemDelegate,
    QToolBar,
    QVBoxLayout,
)

from core.i18n import tr

log = logging.getLogger(__name__)

#: Between the parts of a menu path.
PATH_SEPARATOR = " ▸ "
#: The palette's shortcut.
SHORTCUT = "Ctrl+K"

_ENTRY_ROLE = Qt.ItemDataRole.UserRole + 1


def plain_label(text: str) -> str:
    """A menu text as shown: no mnemonic "&" ("&&" is one "&"), no shortcut
    after a tab."""
    text = text.split("\t")[0]
    return text.replace("&&", "\0").replace("&", "").replace("\0", "&").strip()


def shortcut_text(action: QAction) -> str:
    """The keys of *action* as the keyboard prints them, or the shortcut a
    menu text shows after a tab ("&Next Pane\\tTab")."""
    keys = [k.toString(QKeySequence.SequenceFormat.NativeText) for k in action.shortcuts()]
    keys = [k for k in keys if k]
    if not keys and "\t" in action.text():
        keys = [action.text().split("\t", 1)[1].strip()]
    return ", ".join(keys)


@dataclass
class Entry:
    """One line of the palette."""

    label: str
    path: tuple[str, ...] = ()
    shortcut: str = ""
    enabled: bool = True
    reason: str = ""
    checked: bool | None = None
    icon: QIcon | None = None
    #: Runs the command (after the palette closed).
    run: Callable[[], object] | None = None
    #: The QAction behind it, when there is one.
    action: QAction | None = None
    #: More words it is found by (a Settings page's keywords).
    keywords: str = ""
    #: An extension that is switched off (its id).
    off_extension: str = ""
    #: The label's English source, in another language (found like the label).
    alias: str = ""
    haystack: str = field(default="", repr=False)

    def where(self) -> str:
        return PATH_SEPARATOR.join(self.path)

    def finish(self) -> Entry:
        self.haystack = " ".join((self.label, self.alias, self.where(),
                                  self.keywords)).casefold()
        return self


# -- the fuzzy match --------------------------------------------------------------------------


def _word_score(word: str, text: str, scattered: bool = True) -> int | None:
    """How well the typed *word* matches *text* (both case-folded), None when
    its letters are not all there in order (or, without *scattered*, not
    there as typed)."""
    at = text.find(word)
    if at >= 0:
        start = at == 0 or not text[at - 1].isalnum()
        return 1000 + (500 if start else 0) - min(at, 200) + 10 * len(word)
    if not scattered:
        return None
    score, pos, prev = 0, -1, -2
    for index, ch in enumerate(word):
        pos = text.find(ch, pos + 1)
        if index == 0:
            # The first letter starts a word ("dupfi": the d of "duplicate",
            # not the one inside "edit").
            while pos > 0 and text[pos - 1].isalnum():
                pos = text.find(ch, pos + 1)
        if pos < 0:
            return None
        if pos == prev + 1:
            score += 6
        if pos == 0 or not text[pos - 1].isalnum():
            score += 10
        score += 1
        prev = pos
    # Letters scattered over unrelated words are no match ("dupfi" in
    # "Edit ▸ Settings: Analysis (sift)"): each letter needs a word start
    # or a neighbour on average.
    return score if score >= 4 * len(word) else None


def fuzzy_score(query: str, entry: Entry) -> int | None:
    """*entry*'s rank for *query* (higher is better), None when it does not
    match. Every word of the query must match - the label counts double,
    the menu path and the keywords once."""
    words = query.casefold().split()
    if not words:
        return 0
    label = entry.label.casefold()
    alias = entry.alias.casefold()
    total = 0
    for word in words:
        # Letters in order count in the label (or its English source) only;
        # the menu path and the keywords match the word as typed - scattered
        # over a page's keyword list, "dupfi" found "Settings: Agent"
        # (UX release review, L3).
        in_label = max((s for s in (_word_score(word, label),
                                    _word_score(word, alias) if alias else None)
                        if s is not None), default=None)
        anywhere = _word_score(word, entry.haystack, scattered=False)
        if in_label is None and anywhere is None:
            return None
        total += max(2 * in_label if in_label is not None else 0, anywhere or 0)
    return total


def search(entries: list[Entry], query: str) -> list[Entry]:
    """*entries* that match *query*, best first (enabled before disabled);
    all of them in their order for an empty query."""
    if not query.strip():
        return list(entries)
    scored = []
    for index, entry in enumerate(entries):
        score = fuzzy_score(query, entry)
        if score is not None:
            scored.append((-score, not entry.enabled, index, entry))
    # Where every word is found as it was typed somewhere, letters merely
    # in order elsewhere are noise ("irc" in "Ins Ziel-Pane verschieben").
    whole = 1000 * len(query.split())
    if any(-row[0] >= whole for row in scored):
        scored = [row for row in scored if -row[0] >= whole]
    scored.sort(key=lambda row: row[:3])
    return [row[3] for row in scored]


# -- collecting the entries -------------------------------------------------------------------


def _alive(obj) -> bool:
    return obj is not None and not sip.isdeleted(obj)


def _prepare(menu: QMenu, seen: set[int]) -> None:
    """Tell *menu* and its submenus they are about to show: the menus that
    fill themselves then (Actions, Bookmarks, agent profiles, the
    Extensions offers, the enabled states of the Pane menu) are filled."""
    if id(menu) in seen:
        return
    seen.add(id(menu))
    try:
        menu.aboutToShow.emit()
    except Exception:  # noqa: BLE001 - one broken menu must not hide the others
        log.warning("command palette: filling a menu failed", exc_info=True)
    for action in list(menu.actions()):
        sub = action.menu()
        if _alive(sub):
            _prepare(sub, seen)


def _is_header(action: QAction) -> bool:
    from ui.mnemonics import is_header

    return is_header(action)


def _source_labels() -> dict[str, str]:
    """Shown label -> its English source, for the language in use: the
    palette finds "Duplicate Finder" in German too (the handbooks and the
    CHANGELOG name the English labels; UX release review, L3)."""
    from core import i18n

    entries = getattr(i18n.active(), "_entries", {}) or {}
    return {plain_label(value): plain_label(key) for key, value in entries.items()
            if len(key) < 120 and plain_label(value) != plain_label(key)}


def _action_entry(action: QAction, path: tuple[str, ...], sources: dict | None = None,
                  disabled_reason: str = "") -> Entry:
    from ui import extension_offers, menu_tips

    label = plain_label(action.text())
    english = (sources or {}).get(label, "")
    off = action.property(extension_offers.OFF) or ""
    if off:
        name = action.property(extension_offers.NAME) or label
        label = tr("{name} (off – switch on)").format(name=name)
    enabled = action.isEnabled() and not disabled_reason
    reason = ""
    if not action.isEnabled():
        reason = menu_tips.reason_of(action) or tr("Not available right now")
    elif disabled_reason:
        reason = disabled_reason  # its submenu is greyed out (UX release review, L8)
    return Entry(
        label=label,
        path=path,
        shortcut=shortcut_text(action),
        enabled=enabled,
        reason=reason,
        checked=action.isChecked() if action.isCheckable() else None,
        icon=action.icon() if not action.icon().isNull() else None,
        run=action.trigger,
        action=action,
        off_extension=str(off),
        alias=english,
    ).finish()


def _walk(menu: QMenu, path: tuple[str, ...], seen: set[int], out: list[Entry],
          sources: dict | None = None, disabled_reason: str = "") -> None:
    from ui import menu_tips

    for action in menu.actions():
        if not _alive(action) or action.isSeparator() or not action.isVisible():
            continue
        sub = action.menu()
        if _alive(sub):
            # The entries of a greyed-out submenu cannot run either: listed
            # greyed out, with the submenu's reason.
            reason = disabled_reason
            if not reason and not action.isEnabled():
                reason = menu_tips.reason_of(action) or tr("Not available right now")
            _walk(sub, (*path, plain_label(sub.title() or action.text())), seen, out,
                  sources, reason)
            continue
        if _is_header(action) or not plain_label(action.text()) or id(action) in seen:
            continue
        seen.add(id(action))
        out.append(_action_entry(action, path, sources, disabled_reason))


def _bare(label: str) -> str:
    return label.rstrip("…").rstrip(".").strip().casefold()


def accessible_text(entry: Entry) -> str:
    """What a screen reader says of *entry*: label, on / off, where, keys,
    why it cannot run."""
    state = ""
    if entry.checked is not None:
        state = tr("on") if entry.checked else tr("off")
    return ", ".join(p for p in (entry.label, state, entry.where(), entry.shortcut,
                                 entry.reason if not entry.enabled else "") if p)


def _settings_entries(window) -> list[Entry]:
    """One entry per page of Settings (it opens on that page)."""
    opener = getattr(window, "open_settings", None)
    if not callable(opener):
        return []
    try:
        from ui.settings_dialog import _BUILTIN
    except Exception:  # noqa: BLE001 - the palette works without them
        log.debug("command palette: no settings pages", exc_info=True)
        return []
    settings = tr("Settings")
    out = []
    for page_id, (title, _factory, keywords, _subs) in _BUILTIN.items():
        out.append(Entry(
            label=tr("Settings: {page}").format(page=tr(title)),
            path=(plain_label(tr("&Edit")), plain_label(tr("&Settings…"))),
            keywords=" ".join((settings, title, *keywords)),
            run=lambda p=page_id: opener(p),
        ).finish())
    return out


def collect(window) -> list[Entry]:
    """Every command of *window*: the menu bar's entries (in menu order),
    the toolbar buttons that are in no menu, the Settings pages. A detached
    workspace's window has no menus of its own: its main window's commands
    (Close Pane among them), which act on the pane with the keyboard there."""
    owner = vars(window).get("_owner")  # (ui.workspaces.WorkspaceWindow)
    if owner is not None and not sip.isdeleted(owner):
        window = owner
    out: list[Entry] = []
    seen: set[int] = set()
    menubar = window.menuBar()
    prepared: set[int] = set()
    for top in menubar.actions():
        menu = top.menu()
        if _alive(menu) and top.isVisible():
            _prepare(menu, prepared)
    # The Actions menu (the right-click commands for the selection) last:
    # a command it shares with another menu is found there first.
    tops = [top for top in menubar.actions() if _alive(top.menu()) and top.isVisible()]
    actions_menu = getattr(window, "actions_menu", None)
    tops.sort(key=lambda top: top.menu() is actions_menu)
    sources = _source_labels()
    for top in tops:
        menu = top.menu()
        _walk(menu, (plain_label(menu.title() or top.text()),), seen, out, sources)
    labels = {_bare(entry.label) for entry in out}
    for bar in window.findChildren(QToolBar):
        if bar.parentWidget() is not window:
            continue  # a dock's own toolbar (the Scripts panel's)
        title = plain_label(bar.windowTitle()) or tr("Toolbar")
        for action in bar.actions():
            if (not _alive(action) or action.isSeparator() or id(action) in seen
                    or not plain_label(action.text()) or action.menu() is not None):
                continue
            seen.add(id(action))
            if _bare(plain_label(action.text())) in labels:
                continue  # a button of its own for a menu's command (Duplicate Finder)
            out.append(_action_entry(action, (title,), sources))
    out.extend(_settings_entries(window))
    return out


# -- the window -------------------------------------------------------------------------------


class _EntryDelegate(QStyledItemDelegate):
    """Two lines per entry: the label (and its shortcut at the right), then
    where it is - or, greyed out, why it cannot run now."""

    def _lines(self, option) -> tuple[QFont, QFont, int, int]:
        top = QFont(option.font)
        small = QFont(option.font)
        small.setPointSizeF(max(6.0, option.font.pointSizeF() * 0.86))
        from PyQt6.QtGui import QFontMetrics

        return top, small, QFontMetrics(top).height(), QFontMetrics(small).height()

    def sizeHint(self, option, index):  # noqa: N802 - Qt
        _top, _small, h1, h2 = self._lines(option)
        return QSize(200, h1 + h2 + 10)

    def paint(self, painter, option, index):  # noqa: D102 - Qt
        entry: Entry | None = index.data(_ENTRY_ROLE)
        if entry is None:
            return super().paint(painter, option, index)
        style = option.widget.style() if option.widget is not None else QApplication.style()
        self.initStyleOption(option, index)
        option.text = ""
        option.icon = QIcon()
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, option, painter, option.widget)
        top, small, h1, h2 = self._lines(option)
        rect = option.rect.adjusted(8, 4, -8, -4)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        group = QPalette.ColorGroup.Normal
        text_role = (QPalette.ColorRole.HighlightedText if selected
                     else QPalette.ColorRole.Text)
        text = option.palette.color(group, text_role)
        muted = QPalette.ColorGroup.Disabled
        dim = option.palette.color(muted, QPalette.ColorRole.Text) if not selected else text
        painter.save()
        x = rect.left()
        if entry.icon is not None:
            entry.icon.paint(painter, QRect(x, rect.top() + (h1 - 16) // 2 + 1, 16, 16))
        x += 24
        painter.setFont(top)
        keys = entry.shortcut
        keys_width = painter.fontMetrics().horizontalAdvance(keys) + 12 if keys else 0
        label = entry.label
        if entry.checked is not None:
            label = ("✓ " if entry.checked else "☐ ") + label
        painter.setPen(text if entry.enabled else dim)
        line1 = QRect(x, rect.top(), rect.right() - x - keys_width, h1)
        painter.drawText(line1, int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                         painter.fontMetrics().elidedText(label, Qt.TextElideMode.ElideRight,
                                                          line1.width()))
        if keys:
            painter.setPen(dim)
            painter.drawText(QRect(rect.right() - keys_width, rect.top(), keys_width, h1),
                             int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter),
                             keys)
        painter.setFont(small)
        painter.setPen(dim)
        second = entry.where()
        if not entry.enabled and entry.reason:
            second = f"{second} — {entry.reason}" if second else entry.reason
        line2 = QRect(x, rect.top() + h1 + 2, rect.right() - x, h2)
        painter.drawText(line2, int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                         painter.fontMetrics().elidedText(second, Qt.TextElideMode.ElideRight,
                                                          line2.width()))
        painter.restore()
        return None


class CommandPalette(QDialog):
    """The palette over *window*: a search field and the matching commands."""

    def __init__(self, window) -> None:
        super().__init__(window)
        self._window = window
        self.setObjectName("axCommandPalette")
        self.setWindowTitle(tr("Command Palette"))
        from ui.icon_provider import set_window_icon

        set_window_icon(self, "command-palette")
        self.entries: list[Entry] = []
        self.shown: list[Entry] = []
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        self.search = QLineEdit()
        self.search.setObjectName("axCommandPaletteSearch")
        self.search.setPlaceholderText(tr("Type a command, a menu or a setting…"))
        self.search.setClearButtonEnabled(True)
        self.search.setAccessibleName(tr("Search commands"))
        self.search.textChanged.connect(self._filter)
        self.search.installEventFilter(self)
        layout.addWidget(self.search)
        self.list = QListWidget()
        self.list.setObjectName("axCommandPaletteList")
        self.list.setItemDelegate(_EntryDelegate(self.list))
        self.list.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.list.setUniformItemSizes(True)
        self.list.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerItem)
        self.list.setFocusPolicy(Qt.FocusPolicy.NoFocus)  # the keys stay in the field
        self.list.setAccessibleName(tr("Commands"))
        # One run per click: activated is the platform's way (a double
        # click, or a single click where the desktop opens on one - KDE);
        # a click runs too only where it does not activate. Both connected
        # ran a command twice on such a desktop (UX release review, H3).
        self.list.itemActivated.connect(lambda item: self.run_entry(item.data(_ENTRY_ROLE)))
        self.list.itemClicked.connect(self._clicked)
        # The field keeps the focus: a screen reader hears the current
        # entry through the field's description (UX release review, M6).
        self.list.currentRowChanged.connect(self._announce)
        #: A command was chosen and starts after the palette hid: another
        #: choice before that is the same click again, not a second run.
        self._starting = False
        layout.addWidget(self.list, 1)
        self.status = QLabel()
        self.status.setObjectName("axCommandPaletteStatus")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self._hint = tr("Enter runs the command · Up / Down choose · Esc closes")
        from ui.close_corner import add_close_corner

        add_close_corner(self, self.hide)
        from ui.screen_fit import fit_size

        self.resize(fit_size((640, 460), window))

    # -- filling ------------------------------------------------------------------------------
    def reload(self) -> None:
        """Collect the window's commands anew (the menus may have changed)."""
        try:
            self.entries = collect(self._window)
        except Exception:  # noqa: BLE001 - the palette must open regardless
            log.warning("command palette: collecting the commands failed", exc_info=True)
            self.entries = []
        self._filter(self.search.text())

    def _filter(self, text: str) -> None:
        self.shown = search(self.entries, text)
        self.list.clear()
        for entry in self.shown:
            item = QListWidgetItem(entry.label)
            item.setData(_ENTRY_ROLE, entry)
            tip = entry.where()
            if entry.reason:
                tip += "\n" + entry.reason
            item.setToolTip(tip)
            item.setData(Qt.ItemDataRole.AccessibleTextRole, accessible_text(entry))
            self.list.addItem(item)
        if self.shown:
            self.list.setCurrentRow(0)
            self.status.setText(self._hint)
        else:
            self.status.setText(tr("No command matches."))

    def _announce(self, row: int) -> None:
        """The current entry, told to a screen reader: the list never has
        the focus (the keys stay in the field), so Qt sends no focus event
        for its rows."""
        item = self.list.item(row) if row >= 0 else None
        text = item.data(Qt.ItemDataRole.AccessibleTextRole) if item is not None else ""
        self.search.setAccessibleDescription(text or "")
        try:
            from PyQt6.QtGui import QAccessible, QAccessibleEvent

            if QAccessible.isActive():
                QAccessible.updateAccessibility(
                    QAccessibleEvent(self.search, QAccessible.Event.DescriptionChanged))
        except (ImportError, AttributeError, TypeError):  # an older PyQt: the description only
            pass

    # -- running ------------------------------------------------------------------------------
    def _clicked(self, item) -> None:
        style = self.list.style()
        if style.styleHint(QStyle.StyleHint.SH_ItemView_ActivateItemOnSingleClick,
                           None, self.list):
            return  # itemActivated runs it
        self.run_entry(item.data(_ENTRY_ROLE))

    def current_entry(self) -> Entry | None:
        item = self.list.currentItem()
        return item.data(_ENTRY_ROLE) if item is not None else None

    def run_entry(self, entry: Entry | None) -> bool:
        """Run *entry* after the palette closed; a disabled one shows its
        reason instead. True when it was started."""
        if entry is None or self._starting:
            return False
        if not entry.enabled:
            self.status.setText(tr("“{label}” is not available: {reason}").format(
                label=entry.label, reason=entry.reason))
            return False
        action = entry.action
        if action is not None and not _alive(action):
            self.status.setText(tr("“{label}” is gone; the list is read anew.").format(
                label=entry.label))
            self.reload()
            return False
        if action is not None and not action.isEnabled():
            # Disabled since the list was read (the pane moved on, which
            # retires its right-click entries): Qt would drop the trigger
            # without a word (UX release review, L1).
            from ui import menu_tips

            reason = menu_tips.reason_of(action) or tr(
                "The pane has changed since the list was read")
            self.reload()
            self.status.setText(tr("“{label}” is not available: {reason}").format(
                label=entry.label, reason=reason))
            return False
        run = entry.run
        self._starting = True
        self.hide()

        def start() -> None:
            self._starting = False
            if action is not None and not _alive(action):
                return
            try:
                if run is not None:
                    run()
            except Exception:  # noqa: BLE001 - a failing command must not end the palette's caller
                log.warning("command palette: %s failed", entry.label, exc_info=True)

        # After the palette is gone: a command that opens a dialog (or asks
        # a question) must not open it over the palette.
        QTimer.singleShot(0, start)
        return True

    # -- keys ---------------------------------------------------------------------------------
    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt
        if obj is self.search and event.type() == QEvent.Type.KeyPress:
            key = event.key()
            if key in (Qt.Key.Key_Down, Qt.Key.Key_Up, Qt.Key.Key_PageDown, Qt.Key.Key_PageUp):
                self._move(key)
                return True
            if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                self.run_entry(self.current_entry())
                return True
            if key == Qt.Key.Key_Escape:
                if self.search.text():
                    self.search.clear()
                else:
                    self.hide()
                return True
        return super().eventFilter(obj, event)

    def _move(self, key) -> None:
        count = self.list.count()
        if not count:
            return
        row = max(0, self.list.currentRow())
        page = max(1, self.list.viewport().height() // max(1, self.list.sizeHintForRow(0)) - 1)
        step = {Qt.Key.Key_Down: 1, Qt.Key.Key_Up: -1, Qt.Key.Key_PageDown: page,
                Qt.Key.Key_PageUp: -page}[key]
        if key in (Qt.Key.Key_Down, Qt.Key.Key_Up):
            row = (row + step) % count  # round the end, as menus do
        else:
            row = min(count - 1, max(0, row + step))
        self.list.setCurrentRow(row)
        self.list.scrollToItem(self.list.currentItem())

    def show_palette(self, text: str = "") -> None:
        """Show the palette with the commands read now, *text* typed."""
        self._starting = False
        self.reload()
        self.search.setText(text)
        self.search.selectAll()
        self._place()
        self.show()
        self.raise_()
        self.activateWindow()
        self.search.setFocus()

    def _place(self) -> None:
        window = self._window
        if window is None or not window.isVisible():
            return
        top = window.mapToGlobal(window.rect().topLeft())
        x = top.x() + (window.width() - self.width()) // 2
        y = top.y() + min(80, max(0, window.height() // 10))
        self.move(max(0, x), max(0, y))


def open_palette(window, text: str = "") -> CommandPalette:
    """Ctrl+K: the window's palette (one per window), opened."""
    # (its own: a detached workspace window would hand out its main window's)
    palette = vars(window).get("_command_palette")
    if palette is None or not _alive(palette):
        palette = CommandPalette(window)
        window._command_palette = palette
    palette.show_palette(text)
    return palette


__all__ = ["CommandPalette", "Entry", "PATH_SEPARATOR", "SHORTCUT", "collect", "fuzzy_score",
           "open_palette", "plain_label", "search", "shortcut_text"]
