"""Every extension tool in the Extensions menu, switched on or not.

All bundled extensions start switched off (core.extensions), and an
extension that is off has no menu entry of its own: Chat (IRC, Matrix,
XMPP), Arcade, Markdown Preview, Agent Stats and the right-click tools
(Forensic, VirtualBox, ...) were found only as rows of Settings ▸
Extensions (UX audit of 2026-11-26, H2). The Extensions menu now lists
them all:

* a switched-on extension's own entries, as before (ui.extension_host);
* an extension whose tools are right-click entries only: one entry that
  says where they are;
* *Switch On ▸*: every extension that is off - choosing one asks to switch
  it on (as its toolbar button does; a user's own extension with the trust
  warning of Settings ▸ Extensions, No the default) and then opens what it
  adds (its panel, its window) or says where its entries are.

What an extension adds is read from its source, never run
(core.extensions.DeclaredTool). The section is rebuilt each time the menu
opens; the command palette lists the same entries.
"""

from __future__ import annotations

import logging
import threading

from PyQt6 import sip
from PyQt6.QtCore import QObject
from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import QMenu

from core import extensions as EX
from core.i18n import tr

log = logging.getLogger(__name__)

#: The entry property holding the extension id of an offer.
OFFER = "axExtensionOffer"
#: Set on an offer whose extension is switched off.
OFF = "axOffExtension"
#: The extension's name in the interface language, on an offer.
NAME = "axOfferName"
#: Marks the entries of this section (removed on each rebuild).
_SECTION = "axExtensionOfferSection"


def shown(text: str) -> str:
    """An extension's name or description - the manifest's data, no label:
    in the interface language where the catalogue has it, else as written."""
    from core import i18n

    return i18n.active().known(text) or text


def off_label(name: str) -> str:
    """The menu label of a switched-off extension *name*."""
    return tr("{name} (off – click to switch on)").format(name=shown(name))


def _tool_text(tools) -> str:
    return ", ".join(tr(t.label) for t in tools)


#: Set once the warm-up has read every extension's manifest: before that
#: the menu and the palette do not wait for it on the GUI thread (UX release
#: review, M4) - they show what they know and fill in when it is done.
_SCANNED = threading.Event()


def scanned() -> bool:
    return _SCANNED.is_set()


def offers(window) -> list[tuple[EX.ExtensionInfo, bool]] | None:
    """``(extension, switched off)`` for each extension the section lists:
    every switched-off one that can be loaded, and every switched-on one
    whose tools are right-click entries only. The three with a toolbar
    button (Media Player, Folder Treemap, Drives Overview) have their own
    entries above. None while the manifests are still being read."""
    host = getattr(window, "extension_host", None)
    if host is None:
        return []
    if not _SCANNED.is_set():
        return None
    loaded = set(host.loaded_ids())
    listed = {entry[1] for entry in getattr(window, "TOOLBAR_EXTENSIONS", ())}
    found = []
    for info in EX.discover():
        if info.ext_id in listed or info.error:
            continue
        if info.ext_id not in loaded:
            found.append((info, True))
        elif info.tools and all(t.kind == "context" for t in info.tools):
            found.append((info, False))
    return sorted(found, key=lambda pair: shown(pair[0].name).casefold())


def _tooltip(info: EX.ExtensionInfo) -> str:
    tip = shown(info.description) if info.description else shown(info.name)
    what = _tool_text(info.tools)
    if what:
        tip += "\n" + tr("Adds: {tools}").format(tools=what)
    if info.source != "bundled":
        tip += "\n" + tr("Your own extension: {path}").format(path=info.path)
    return tip


def refresh(window, menu: QMenu) -> list[QAction]:
    """Rebuild the section at the end of *menu* (the Extensions menu): the
    switched-on extensions whose tools are right-click entries, then
    *Switch On ▸* with every extension that is off (a submenu: listed one
    by one they made the menu taller than a 600-pixel screen; UX release
    review, L2). Also marks the toolbar extensions' own entries while they
    are off. Returns the section's entries (those in the submenu too)."""
    for action in list(menu.actions()):
        if action.property(_SECTION):
            menu.removeAction(action)
            sub = action.menu()
            if sub is not None:
                sub.deleteLater()
            action.deleteLater()
    _mark_toolbar_entries(window)
    if not EX.extensions_allowed():
        return []
    entries: list[QAction] = []
    pairs = offers(window)
    if pairs is None:
        # The manifests are being read (a second at most): said, and the
        # menu is filled in when they are (_Scanned.done).
        _separator(menu)
        wait = QAction(tr("Looking for extensions…"), menu)
        wait.setEnabled(False)
        wait.setToolTip(tr("The extensions' descriptions are being read; this menu fills in "
                           "by itself."))
        wait.setProperty(_SECTION, True)
        menu.addAction(wait)
        return [wait]
    if not pairs:
        return entries
    _separator(menu)
    from ui import mnemonics

    taken = {m for a in menu.actions() if (m := mnemonics.mnemonic_of(a.text())) is not None}
    on = [info for info, off in pairs if not off]
    off = [info for info, off in pairs if off]
    for info in on:
        name = _with_letter(shown(info.name), taken)
        action = QAction(tr("{name} (in the right-click menu)").format(name=name), menu)
        action.setToolTip(tr("Right-click a file or folder: {tools}").format(
            tools=_tool_text(info.tools)))
        _offer(window, action, info, False)
        menu.addAction(action)
        entries.append(action)
    if off:
        sub = QMenu(_with_letter(tr("Switch On"), taken), menu)
        sub.setObjectName("axExtensionsSwitchOnMenu")
        sub.setToolTipsVisible(True)
        sub.menuAction().setProperty(_SECTION, True)
        sub.menuAction().setToolTip(tr("The extensions that are switched off: one click "
                                       "switches one on (after a question)"))
        _set_icon(sub.menuAction(), "extensions")
        inside: set[str] = set()
        for info in off:
            action = QAction(_with_letter(shown(info.name), inside), sub)
            action.setProperty(OFF, info.ext_id)
            action.setProperty(NAME, shown(info.name))
            action.setToolTip(tr("{name} is off – click to switch it on.").format(
                name=shown(info.name)) + "\n" + _tooltip(info))
            _offer(window, action, info, True)
            sub.addAction(action)
            entries.append(action)
        menu.addMenu(sub)
    return entries


def _separator(menu: QMenu) -> None:
    if menu.actions() and not menu.actions()[-1].isSeparator():
        separator = menu.addSeparator()
        separator.setProperty(_SECTION, True)


def _with_letter(name: str, taken: set[str]) -> str:
    """*name* with an underlined letter of its own (not one in a suffix
    such as "(off – click to switch on)"; UX release review, L5)."""
    from ui import mnemonics

    text = mnemonics.with_mnemonic(name.replace("&", "&&"), taken)
    letter = mnemonics.mnemonic_of(text)
    if letter is not None:
        taken.add(letter)
    return text


def _offer(window, action: QAction, info: EX.ExtensionInfo, off: bool) -> None:
    action.setProperty(OFFER, info.ext_id)
    action.setProperty(_SECTION, True)
    icon_name = next((t.icon for t in info.tools if t.icon), "extensions")
    _set_icon(action, icon_name)
    action.triggered.connect(lambda _checked=False, i=info, o=off: activate(window, i, o))


def _set_icon(action: QAction, name: str) -> None:
    from ui.icon_provider import icon

    action.setProperty("axIcon", name)
    action.setIcon(icon(name))


def _mark_toolbar_entries(window) -> None:
    """Media Player, Folder Treemap, Drives Overview: their entry says
    "(off – click to switch on)" while the extension is off."""
    host = getattr(window, "extension_host", None)
    buttons = getattr(window, "_extension_buttons", {})
    if host is None:
        return
    loaded = set(host.loaded_ids())
    menu = getattr(window, "extensions_menu", None)
    taken: set[str] = set()
    if menu is not None:
        from ui import mnemonics

        mine = set(buttons.values())
        taken = {m for a in menu.actions() if a not in mine
                 and (m := mnemonics.mnemonic_of(a.text())) is not None}
    for _icon, ext_id, title in getattr(window, "TOOLBAR_EXTENSIONS", ()):
        action = buttons.get(ext_id)
        if action is None:
            continue
        # The letter in the name, not in "(off – click to switch on)" (L5).
        name = _with_letter(tr(title), taken)
        text = name if ext_id in loaded else tr("{name} (off – click to switch on)").format(
            name=name)
        if action.text() != text:
            action.setText(text)
        action.setProperty(OFF, "" if ext_id in loaded else ext_id)
        action.setProperty(NAME, tr(title))


def activate(window, info: EX.ExtensionInfo, off: bool) -> bool:
    """An offer chosen: switch *info* on (after a question) when *off*, then
    show what it adds - its panel, its window, or where its right-click
    entries are. False when it stays off."""
    ext_id, name = info.ext_id, info.name
    host = window.extension_host
    if off and info.source != "bundled":
        # The user's own code: the trust question of Settings ▸ Extensions,
        # with the file and No as the default - one click with a generic
        # "switch it on?" was all it took (UX release review, M2).
        if not confirm_own_extension(window, info):
            return False
        try:
            host.set_enabled(ext_id, True)
        except OSError as exc:
            window.statusBar().showMessage(
                tr("{title} could not be switched on: {why}").format(title=shown(name),
                                                                       why=exc), 8000)
            return False
        if ext_id not in host.loaded_ids():
            why = host.error(ext_id) or tr("see the log")
            window.statusBar().showMessage(
                tr("{title} could not be switched on: {why}").format(title=shown(name),
                                                                       why=why), 8000)
            return False
        off = False
        for dock in host.docks(ext_id):
            dock.show()
            dock.raise_()
            reveal = getattr(window, "reveal_extension_panel", None)
            if callable(reveal):
                reveal(dock)
        if host.docks(ext_id):
            return True
    docks = any(t.kind == "dock" for t in info.tools)
    if docks and off:
        # Its panel: the toolbar button's way (asks, switches on, shows it).
        window._toggle_extension_tool(ext_id, name)
        return ext_id in window.extension_host.loaded_ids()
    if off and not window._switch_on_extension(ext_id, name):
        return False
    entries = host.actions(ext_id)
    if entries:
        entries[0].trigger()  # its own menu entry: Arcade…, System Information…
        return True
    context = [t for t in info.tools if t.kind == "context"]
    if context:
        window.statusBar().showMessage(
            tr("{name} is on: right-click a file or folder for {tools}").format(
                name=shown(name), tools=_tool_text(context)), 10000)
    return True


def confirm_own_extension(window, info: EX.ExtensionInfo) -> bool:
    """Ask before a user's own extension (not one axross ships) is switched
    on from a menu or the palette: what an extension is (the warning of
    Settings ▸ Extensions), which file, No the default."""
    from PyQt6.QtWidgets import QMessageBox

    from ui.extensions_dialog import WARNING
    from ui.plain_text import as_written

    box = QMessageBox(window)
    box.setObjectName("axOwnExtensionQuestion")
    box.setIcon(QMessageBox.Icon.Warning)
    box.setWindowTitle(tr("Switch on {title}?").format(title=shown(info.name)))
    box.setText(as_written(tr("{name} is your own extension, not one that comes with axross: "
                              "Python code in {path}.").format(name=shown(info.name),
                                                                path=info.path)))
    box.setInformativeText(as_written(tr(WARNING) + "\n\n" + tr(
        "Switch it on only if you trust that file. Settings ▸ Extensions switches it off "
        "again.")))
    box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
    box.setDefaultButton(QMessageBox.StandardButton.No)
    box.setEscapeButton(QMessageBox.StandardButton.No)
    return box.exec() == QMessageBox.StandardButton.Yes


def by_id(window, ext_id: str) -> EX.ExtensionInfo | None:
    return next((i for i in EX.discover() if i.ext_id == ext_id), None)


class _Scanned(QObject):
    """Told on the GUI thread when the warm-up is done: an open Extensions
    menu and an open palette fill in the extensions."""

    def __init__(self, window) -> None:
        super().__init__(window)
        self._window = window

    def done(self) -> None:
        window = self._window
        menu = getattr(window, "extensions_menu", None)
        if menu is not None and menu.isVisible():
            refresh(window, menu)
        palette = getattr(window, "_command_palette", None)
        if palette is not None and not sip.isdeleted(palette) and palette.isVisible():
            palette.reload()


def warm_cache(window=None) -> None:
    """Parse every extension's manifest once, off the GUI thread: the
    Extensions menu and the command palette never wait for it (the first
    parse of all of them takes up to a second on a busy machine); *window*'s
    open menu and palette fill in when it is done."""
    from core.thread_relay import GuiCall

    told = GuiCall(_Scanned(window).done) if window is not None else None

    def run() -> None:
        try:
            EX.discover()
        except Exception:  # noqa: BLE001 - a warm-up must never fail loudly
            log.debug("extension manifests: warm-up failed", exc_info=True)
        finally:
            _SCANNED.set()
            if told is not None:
                told()

    try:
        threading.Thread(target=run, name="axross-extension-scan", daemon=True).start()
    except RuntimeError:  # no thread to be had: read on the next look
        _SCANNED.set()


def wait_scanned(timeout: float = 10.0) -> bool:
    """For tests and scripts: wait for the warm-up."""
    return _SCANNED.wait(timeout)


__all__ = ["NAME", "OFF", "OFFER", "activate", "by_id", "confirm_own_extension", "off_label",
           "offers", "refresh", "scanned", "wait_scanned", "warm_cache"]
