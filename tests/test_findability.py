"""Every feature easy to reach (UX audit of 2026-11-26).

* the command palette (Ctrl+K) lists the window's commands with their menu
  path and shortcut, finds them by fuzzy search, shows a disabled one with
  its reason and offers the switched-off extensions;
* the Extensions menu lists every extension, the ones that are off marked;
* every menu shows its tooltips, a disabled entry says why;
* the menus are sorted for finding: a Search menu, the tools out of View,
  Tools in sections and submenus - each moved entry exactly once;
* "Open as SQLite Database" only for a file that may be one, "Open" says
  what opens the file, and neither holds the window on a remote backend;
* the What's New panel appears once after an update;
* the extension table's description is readable, the Connection Manager's
  buttons are not cut off.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QEvent, QItemSelectionModel, Qt  # noqa: E402
from PyQt6.QtGui import QAction  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMenu, QMessageBox  # noqa: E402

APP = QApplication.instance() or QApplication([])

SQLITE_HEADER = b"SQLite format 3\x00" + b"\x10\x00" + b"\x00" * 80


def pump(seconds: float = 0.2) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.01)


@pytest.fixture
def window(tmp_path, monkeypatch):
    from core import open_limits as OL
    from ui.main_window import MainWindow

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    folder = tmp_path / "data"
    folder.mkdir()
    (folder / "notes.txt").write_text("hello\n")
    (folder / "shop.db").write_bytes(SQLITE_HEADER)
    (folder / "store").write_bytes(SQLITE_HEADER)  # no extension, the header says it
    (folder / "photo.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    (folder / "backup.tar.gz").write_bytes(b"\x1f\x8b" + b"\x00" * 40)
    (folder / "empty").mkdir()
    win = MainWindow()
    win._reconnect_timer.stop()
    win.show()
    win._active_pane.navigate(str(folder))
    pump()
    from ui import extension_offers

    assert extension_offers.wait_scanned(20)  # the manifests' warm-up
    yield win
    palette = getattr(win, "_command_palette", None)
    if palette is not None:
        palette.close()
    win.close()
    win.deleteLater()
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def _menubar_menu(window, object_name: str) -> QMenu:
    return next(a.menu() for a in window.menuBar().actions()
                if a.menu() is not None and a.menu().objectName() == object_name)


def _all_menus(menu: QMenu):
    yield menu
    for action in menu.actions():
        if action.menu() is not None:
            yield from _all_menus(action.menu())


def _labels(menu: QMenu) -> list[str]:
    from ui.command_palette import plain_label

    return [plain_label(a.text()) for a in menu.actions() if not a.isSeparator()]


def _select(pane, name: str) -> None:
    proxy = pane._table.model()
    selection = pane._table.selectionModel()
    selection.clearSelection()
    for row in range(proxy.rowCount()):
        if proxy.index(row, 0).data() == name:
            selection.select(proxy.index(row, 0), QItemSelectionModel.SelectionFlag.Select
                             | QItemSelectionModel.SelectionFlag.Rows)
            return
    raise AssertionError(f"{name} not listed")


def _commands(menu: QMenu) -> dict[str, QAction]:
    found = {}
    for action in menu.actions():
        if action.property("axCommand"):
            found[str(action.property("axCommand"))] = action
        if action.menu() is not None:
            found.update(_commands(action.menu()))
    return found


# --- the command palette ------------------------------------------------------------------------


def test_happy_the_palette_lists_the_window_s_commands_with_path_and_shortcut(window):
    from ui.command_palette import collect

    entries = collect(window)
    by_label = {(e.label, e.where()): e for e in entries}
    find = by_label[("Find Files…", "Search")]
    assert "Alt+F7" in find.shortcut and find.enabled
    assert ("Duplicate Finder…", "Tools") in by_label
    assert ("Start Agent", "Tools ▸ Agent") in by_label
    assert by_label[("Command Palette…", "Help")].shortcut == "Ctrl+K"
    # the right-click commands of the selection, through the Actions menu
    assert any(e.where().startswith("Actions") for e in entries)
    # a toolbar button that is in no menu, and the Settings pages
    assert any(e.label == "Settings: Appearance" for e in entries)
    # a command and its own toolbar button are one entry
    assert sum(e.label.rstrip("…") == "Duplicate Finder" and e.where() != "Actions ▸ Analyse"
               for e in entries) == 1


def test_happy_a_new_action_is_listed_without_registering_it(window):
    from ui.command_palette import collect

    tools = _menubar_menu(window, "axToolsMenu")
    extra = tools.addAction("Frobnicate the Widgets")
    try:
        assert any(e.label == "Frobnicate the Widgets" for e in collect(window))
    finally:
        tools.removeAction(extra)


@pytest.mark.parametrize("query, wanted", [
    ("dupfi", "Duplicate Finder…"),
    ("find files", "Find Files…"),
    ("compare", "Compare Panes…"),
    ("palette", "Command Palette…"),
    ("tools mail", "Mail Docks…"),
])
def test_happy_the_fuzzy_search_finds_the_command(window, query, wanted):
    from ui.command_palette import collect, search

    found = [e.label for e in search(collect(window), query)[:3]]
    assert wanted in found, found


def test_sad_a_query_that_matches_nothing_says_so(window):
    palette = window.open_command_palette()
    palette.search.setText("qqqzzzxxx")
    assert palette.shown == [] and palette.list.count() == 0
    assert "No command matches" in palette.status.text()


def test_happy_ctrl_k_opens_the_palette_and_the_keyboard_runs_a_command(window, monkeypatch):
    from PyQt6.QtTest import QTest

    window.activateWindow()
    window._active_pane._table.setFocus()
    pump(0.1)
    QTest.keyClick(window._active_pane._table, Qt.Key.Key_K, Qt.KeyboardModifier.ControlModifier)
    pump(0.1)
    palette = getattr(window, "_command_palette", None)
    assert palette is not None and palette.isVisible()
    assert palette.search.hasFocus() or QApplication.focusWidget() is palette.search
    ran = []
    monkeypatch.setattr(window, "_open_disk_usage", lambda *a: ran.append("disk"))
    window._disk_usage_action.triggered.disconnect()
    window._disk_usage_action.triggered.connect(lambda *_a: window._open_disk_usage())
    QTest.keyClicks(palette.search, "disk usage")
    assert palette.current_entry().label == "Disk Usage…"
    QTest.keyClick(palette.search, Qt.Key.Key_Down)
    QTest.keyClick(palette.search, Qt.Key.Key_Up)
    QTest.keyClick(palette.search, Qt.Key.Key_Return)
    pump(0.1)
    assert ran == ["disk"] and not palette.isVisible()


def test_sad_a_disabled_entry_shows_its_reason_and_does_not_run(window):
    from ui.command_palette import collect

    window._active_pane._table.clearSelection()
    entry = next(e for e in collect(window) if e.label == "Open as SQLite Database"
                 and e.where() == "Pane")
    assert not entry.enabled and "Select one file" in entry.reason
    palette = window.open_command_palette()
    assert palette.run_entry(entry) is False
    assert "Select one file" in palette.status.text() and palette.isVisible()


def test_happy_off_extensions_are_offered_and_choosing_one_asks(window, monkeypatch):
    from ui.command_palette import collect

    assert "bundled:irc" not in window.extension_host.loaded_ids()
    entries = collect(window)
    irc = next(e for e in entries if e.label == "IRC (off – switch on)")
    assert irc.off_extension == "bundled:irc" and irc.where() == "Extensions ▸ Switch On"
    asked = []

    def no(_parent, title, _text, *_args, **_kw):
        asked.append(title)
        return QMessageBox.StandardButton.No

    monkeypatch.setattr(QMessageBox, "question", no)
    irc.run()
    assert asked == ["Switch on IRC?"]
    assert "bundled:irc" not in window.extension_host.loaded_ids()


def test_happy_the_extensions_menu_lists_every_extension(window):
    from core import extensions as EX

    menu = window.extensions_menu
    menu.aboutToShow.emit()
    labels = _labels(menu)
    switch_on = next(a.menu() for a in menu.actions()
                     if a.menu() is not None
                     and a.menu().objectName() == "axExtensionsSwitchOnMenu")
    off = _labels(switch_on)
    for info in EX.discover():
        if info.error:
            continue
        assert any(label.startswith(info.name) for label in labels + off), info.name
    assert "Media Player (off – click to switch on)" in labels
    assert "Forensic Tools" in off
    menu.aboutToShow.emit()  # rebuilt, not doubled
    assert _labels(menu) == labels


# --- tooltips and reasons -----------------------------------------------------------------------


def test_happy_every_menu_shows_its_tooltips_and_disabled_entries_say_why(window):
    from ui import menu_tips
    from ui.mnemonics import is_header

    window._active_pane._table.clearSelection()
    missing = []
    for top in window.menuBar().actions():
        top.menu().aboutToShow.emit()
        for menu in _all_menus(top.menu()):
            menu.aboutToShow.emit()
            assert menu.toolTipsVisible(), menu.title()
            for action in menu.actions():
                if action.isSeparator() or is_header(action) or not action.isVisible():
                    continue
                if not action.isEnabled() and not menu_tips.reason_of(action):
                    missing.append(f"{menu.title()} > {action.text()}")
    # the Actions menu's "No file pane is active" is a note, not a command
    assert [m for m in missing if "No file pane" not in m] == []


def test_edge_set_enabled_gives_the_own_tooltip_back():
    from ui import menu_tips

    action = QAction("Thing")
    action.setToolTip("What the thing does")
    menu_tips.set_enabled(action, False, "Not now: do X first")
    assert action.toolTip() == "Not now: do X first"
    assert menu_tips.reason_of(action) == "Not now: do X first"
    menu_tips.set_enabled(action, True, "Not now: do X first")
    assert action.toolTip() == "What the thing does" and menu_tips.reason_of(action) == ""


# --- the menus sorted for finding ---------------------------------------------------------------

MOVED = {
    "Duplicate Finder…": "axToolsMenu", "Duplicate Index & History…": "axToolsMenu",
    "Compare Panes…": "axToolsMenu", "Disk Usage…": "axToolsMenu",
    "Scheduled Jobs…": "axToolsMenu", "Find Files…": "axSearchMenu",
    "Find in Index…": "axSearchMenu", "Index Active Folder…": "axSearchMenu",
    "Find on Network Hosts (SMB)…": "axSearchMenu", "Tagged Files…": "axSearchMenu",
}


def test_happy_each_moved_entry_is_in_the_menu_bar_exactly_once(window):
    counts = {label: [] for label in MOVED}
    for top in window.menuBar().actions():
        if top.menu() is window.actions_menu:
            continue  # the right-click menu's own entries
        for menu in _all_menus(top.menu()):
            for label in _labels(menu):
                if label in counts:
                    counts[label].append(top.menu().objectName())
    for label, home in MOVED.items():
        assert counts[label] == [home], (label, counts[label])
    view = _labels(_menubar_menu(window, "axViewMenu"))
    assert not {"Duplicate Finder…", "Disk Usage…", "Compare Panes…", "Scheduled Jobs…"} & set(view)


def test_happy_tools_has_sections_and_submenus(window):
    tools = _menubar_menu(window, "axToolsMenu")
    subs = {a.menu().objectName(): _labels(a.menu()) for a in tools.actions()
            if a.menu() is not None}
    assert subs["axToolsAgentMenu"][:2] == ["Start Agent", "New Agent Window"]
    assert subs["axToolsMailMenu"] == ["Mail Docks…", "Mail Project…"]
    assert "Audio Mixer" in subs["axToolsAudioMenu"]
    assert "Bluetooth" in subs["axToolsDevicesMenu"]
    assert sum(a.isSeparator() for a in tools.actions()) >= 3
    # the order of the menu bar: Search after View
    titles = [a.menu().objectName() for a in window.menuBar().actions()]
    assert titles.index("axSearchMenu") == titles.index("axViewMenu") + 1


def test_happy_new_shortcuts_have_one_owner(window):
    from PyQt6.QtGui import QKeySequence

    wanted = {"Ctrl+K": "Command Palette…", "Ctrl+Alt+C": "Compare Panes…",
              "Ctrl+Alt+U": "Disk Usage…", "Ctrl+Alt+J": "Scheduled Jobs…",
              "Ctrl+Alt+W": "Text Editor"}
    owners = {key: [] for key in wanted}
    for action in window.findChildren(QAction):
        if action.shortcutContext() != Qt.ShortcutContext.WindowShortcut:
            continue
        for key in action.shortcuts():
            text = key.toString(QKeySequence.SequenceFormat.PortableText)
            if text in owners:
                owners[text].append(action.text().replace("&", ""))
    assert owners == {key: [label] for key, label in wanted.items()}


def test_happy_terminal_pane_and_panel_look_and_read_apart(window):
    from ui import icon_provider

    svgs = {**icon_provider._BOOKMARK_ICONS, **icon_provider._TOOL_ICONS}
    assert svgs["shell"] != svgs["terminal"]
    shell = window._shell_action
    # (New Terminal Pane became Open Terminal: a pane where the focused one is)
    assert shell.text().replace("&", "") == "Open Terminal"
    panel_tip = window._terminal_dock.toggleViewAction().toolTip()
    assert panel_tip.startswith("Terminal Panel")


# --- the right-click menu -----------------------------------------------------------------------


@pytest.mark.parametrize("name, offered", [
    ("notes.txt", False), ("backup.tar.gz", False), ("photo.png", False),
    ("shop.db", True), ("store", True),
])
def test_happy_open_as_sqlite_only_for_a_plausible_database(window, name, offered):
    pane = window._active_pane
    _select(pane, name)
    assert ("open-sqlite" in _commands(pane._build_context_menu())) is offered


@pytest.mark.parametrize("name, label", [
    ("shop.db", "Open in SQLite Browser"), ("notes.txt", "Open in Text Editor"),
    ("photo.png", "Open in Image Viewer"), ("backup.tar.gz", "Open in Archive Preview"),
    ("empty", "Open"),
])
def test_happy_open_says_what_opens_the_file(window, name, label):
    pane = window._active_pane
    _select(pane, name)
    opener = _commands(pane._build_context_menu())["open"]
    assert opener.text().replace("&", "") == label


def test_sad_a_remote_file_s_bytes_are_never_read_for_the_menu(window, monkeypatch):
    """On another backend the name decides: the menu never waits on it."""
    from ui import pane_hints

    pane = window._active_pane
    _select(pane, "store")
    item = pane.selected_file_items()[0]
    path = pane._safe_item_path(item, warn=False)

    class Remote:
        name = "remote"

        def open_read(self, _path):
            raise AssertionError("read on the GUI thread")

    monkeypatch.setattr(pane, "_backend", Remote())
    started = time.monotonic()
    assert pane_hints.may_be_sqlite(pane, item, path) is False
    assert pane_hints.open_label(pane, item, path).replace("&", "") == "Open"
    assert time.monotonic() - started < 0.5
    # what a double-click read is used from then on
    pane_hints.remember_header(pane, item, path, SQLITE_HEADER)
    assert pane_hints.may_be_sqlite(pane, item, path) is True


def test_sad_a_slow_local_file_holds_the_menu_only_briefly(tmp_path, monkeypatch):
    import threading

    from core.local_fs import LocalFS
    from models.file_item import FileItem
    from ui import pane_hints

    release = threading.Event()

    class Slow(LocalFS):
        def open_read(self, path):
            release.wait(5)
            return super().open_read(path)

    target = tmp_path / "blob"
    target.write_bytes(SQLITE_HEADER)
    cache = pane_hints.HeaderCache()
    started = time.monotonic()
    assert cache.read_local(Slow(), str(target), FileItem(name="blob", size=len(SQLITE_HEADER)),
                            wait=0.05) is None
    assert time.monotonic() - started < 0.5
    release.set()


def test_happy_tags_are_at_the_top_level_of_the_right_click_menu(window):
    pane = window._active_pane
    _select(pane, "notes.txt")
    menu = pane._build_context_menu()
    top = {a.property("axCommand") for a in menu.actions()}
    assert "tags-menu" in top
    more = next(a.menu() for a in menu.actions() if a.property("axCommand") == "more-menu")
    assert "Tags" not in _labels(more)


def test_happy_an_empty_folder_offers_to_connect_on_the_first_start(window, tmp_path,
                                                                     monkeypatch):
    """Only while no connection is saved (tests/test_empty_folder_hint.py
    has the other cases): the File menu's Connection Manager."""
    from core.profiles import ConnectionProfile

    monkeypatch.setattr(window._profile_manager, "_profiles", {})
    pane = window._active_pane
    pane.navigate(str(tmp_path / "data" / "empty"))
    pump()
    hint = pane._empty_hint.label
    assert hint.isVisible() and "Connect to a server" in hint.text()
    opened = []
    action = window.findChild(QAction, "axConnectionManagerAction")
    action.triggered.disconnect()  # (its dialog is modal)
    action.triggered.connect(lambda *_a: opened.append(True))
    hint.linkActivated.emit("connect")
    assert opened == [True]
    pane.navigate(str(tmp_path / "data"))
    pump()
    assert not hint.isVisible()
    # A saved connection: an empty folder no longer offers to connect.
    window._profile_manager._profiles["office"] = ConnectionProfile(name="office")
    pane.navigate(str(tmp_path / "data" / "empty"))
    pump()
    assert hint.isVisible() and "Connect to a server" not in hint.text()


# --- What's New ---------------------------------------------------------------------------------


def test_happy_whats_new_appears_once_after_an_update(window):
    from core import whats_new as WN

    assert WN.seen_version() == ""
    from ui.whats_new import offer_at_start

    dialog = offer_at_start(window, first_start=False)
    assert dialog is not None and dialog.isVisible()
    titles = [item.title for item in dialog.items]
    assert "Command palette" in titles and "SQLite browser" in titles
    assert len(dialog.buttons) == len(dialog.items)
    dialog.close()
    assert offer_at_start(window, first_start=False) is None  # once


def test_edge_a_first_start_shows_no_whats_new(window):
    from core import whats_new as WN
    from ui.whats_new import offer_at_start

    assert offer_at_start(window, first_start=True) is None
    assert WN.seen_version()  # marked: the next start does not show it either
    assert offer_at_start(window, first_start=False) is None


def test_happy_show_me_highlights_the_entry(window):
    from core import whats_new as WN
    from ui.whats_new import menu_path, show_me

    item = next(i for i in WN.ITEMS if i.target == "axManageExtensionsAction")
    opened = show_me(window, item)
    assert opened is window.extensions_menu
    assert opened.activeAction() is window._manage_ext_action
    opened.hide()
    assert menu_path(window, window._find_files_action) == "Search ▸ Find Files…"
    palette_item = next(i for i in WN.ITEMS if i.target == "axCommandPaletteAction")
    assert show_me(window, palette_item) is True
    assert window._command_palette.isVisible()


def test_happy_help_offers_whats_new(window):
    help_menu = _menubar_menu(window, "axHelpMenu")
    assert "What's New…" in _labels(help_menu)
    dialog = window.show_whats_new()
    assert dialog.isVisible() and dialog.items
    dialog.close()


# --- dialogs ------------------------------------------------------------------------------------


def test_happy_the_extension_table_shows_the_description(window):
    from ui.extensions_dialog import ExtensionsPage

    page = ExtensionsPage(window.extension_host)
    page.resize(490, 420)
    page.show()
    pump(0.2)
    header = page.table.horizontalHeader()
    assert header.isSectionHidden(2) and header.isSectionHidden(3)  # narrow: room for it
    assert header.sectionSize(4) >= 120
    row = page.row_of("bundled:irc")
    page.table.setCurrentCell(row, 1)
    assert "IRC" in page.details_text() and "a panel" in page.details_text()
    page.resize(1000, 420)
    pump(0.2)
    assert not header.isSectionHidden(2) and not header.isSectionHidden(3)
    page.close()
    page.deleteLater()


def test_happy_the_connection_manager_buttons_are_not_cut(window):
    from PyQt6.QtWidgets import QPushButton

    from ui.connection_dialog import ConnectionDialog

    dialog = ConnectionDialog(window._profile_manager, parent=window)
    dialog.show()
    pump(0.2)
    cut = [b.text() for b in dialog.findChildren(QPushButton)
           if b.isVisible() and b.width() < b.sizeHint().width()]
    # The dialog asks on a thread whether each backend is installed, which
    # imports every optional SDK - each import makes loggers. Closed before
    # that ends, the thread ran on into the next tests, and pytest's log
    # capture, walking the logger dict meanwhile, died ("dictionary changed
    # size during iteration": test_happy_open_terminal_here_is_on_the_first_level).
    thread = dialog._label_job._thread
    if thread is not None:
        thread.join(60)
        assert not thread.is_alive(), "the backend check did not end"
    pump(0.05)
    dialog.close()
    dialog.deleteLater()
    assert cut == []


# --- Open Terminal Here on the first level ------------------------------------------------------


def _terminal_entry(menu: QMenu) -> QAction | None:
    return next((a for a in menu.actions() if a.property("axCommand") == "terminal"), None)


@pytest.mark.parametrize("selection", ["notes.txt", "empty", ("notes.txt", "shop.db"), None])
def test_happy_open_terminal_here_is_on_the_first_level(window, selection):
    """On a file, a folder, a multi-selection and empty space: near the top,
    in the group of Open (the user: "it is an important feature") - the
    entry right after the ones ui.menu_order puts first (Open, Open With,
    New Folder, New File, Send to Workspace: those the menu has), so at
    most the sixth."""
    from ui import menu_order

    pane = window._active_pane
    pane._table.clearSelection()
    names = (selection,) if isinstance(selection, str) else selection or ()
    for index, name in enumerate(names):
        proxy = pane._table.model()
        for row in range(proxy.rowCount()):
            if proxy.index(row, 0).data() == name:
                flag = QItemSelectionModel.SelectionFlag.Select \
                    | QItemSelectionModel.SelectionFlag.Rows
                pane._table.selectionModel().select(proxy.index(row, 0), flag)
        assert index < 2
    menu = pane._build_context_menu()
    here = _terminal_entry(menu)
    assert here is not None and here.isEnabled(), [a.text() for a in menu.actions()]
    entries = [a for a in menu.actions() if not a.isSeparator()]
    first_group = []
    for action in menu.actions():
        if action.isSeparator():
            break
        first_group.append(action)
    assert here in first_group
    ahead = [a.property("axCommand") for a in entries[:entries.index(here)]]
    assert ahead == [c for c in menu_order.TOP if c in ahead] and set(ahead) <= set(
        menu_order.TOP), ahead
    assert "new-folder" in ahead and "new-file" in ahead and "send-to-workspace" in ahead
    assert entries.index(here) <= menu_order.TOP_LIMIT
    more = next(a.menu() for a in menu.actions() if a.property("axCommand") == "more-menu")
    assert _terminal_entry(more) is None  # once, on the first level
    seen = []
    pane.open_terminal_requested.connect(seen.append)
    here.trigger()
    folder = str(Path(pane.current_path) / "empty") if selection == "empty" else pane.current_path
    assert seen == [folder]


def test_happy_open_terminal_here_on_ssh_and_disabled_without_a_shell(window):
    from core.ram_fs import RamFsSession

    class Transport:
        def is_active(self):
            return True

        def open_session(self):
            raise AssertionError("no shell is started here")

    class SshLike(RamFsSession):
        transport = Transport()

    pane = window._active_pane
    for backend, enabled in ((SshLike(label="ssh-like"), True), (RamFsSession(), False)):
        pane._backend = backend
        here = _terminal_entry(pane._build_context_menu())
        assert here is not None and here.isEnabled() is enabled
        if not enabled:
            assert "no shell" in here.toolTip()


# --- the release review of 0.15.186 (H3, M1, M2, M4-M6, L1-L5, L7, L8) ---------------------------


class _SingleClickStyle:
    """A style that activates an item on one click, as KDE's "single-click to
    open" (Qt's KDE platform theme answers SH_ItemView_ActivateItemOnSingleClick
    with 1)."""

    @staticmethod
    def make():
        from PyQt6.QtWidgets import QProxyStyle, QStyle

        class Style(QProxyStyle):
            def styleHint(self, hint, option=None, widget=None, data=None):  # noqa: N802
                if hint == QStyle.StyleHint.SH_ItemView_ActivateItemOnSingleClick:
                    return 1
                return super().styleHint(hint, option, widget, data)

        return Style()


@pytest.mark.parametrize("single_click", [False, True])
def test_sad_one_click_runs_the_command_once(window, single_click):
    """H3: itemClicked and itemActivated were both connected: on a desktop
    that opens on one click a command ran twice (a toggle did nothing)."""
    from PyQt6.QtTest import QTest

    palette = window.open_command_palette("Show Hidden Files")
    if single_click:
        style = _SingleClickStyle.make()
        palette.list.setStyle(style)
    before = window._hidden_action.isChecked()
    item = palette.list.item(0)
    assert palette.current_entry().label == "Show Hidden Files"
    rect = palette.list.visualItemRect(item)
    QTest.mouseClick(palette.list.viewport(), Qt.MouseButton.LeftButton, pos=rect.center())
    pump(0.2)
    assert window._hidden_action.isChecked() is (not before)
    window._hidden_action.trigger()  # back as it was


def _hung_local(tmp_path):
    import threading

    from core.local_fs import LocalFS
    from models.file_item import FileItem

    release = threading.Event()
    reads = []
    backend = LocalFS()

    def open_read(path, *a, **k):
        reads.append(path)
        release.wait(10)
        return LocalFS.open_read(backend, path, *a, **k)

    backend.open_read = open_read  # still a LocalFS itself: the disk of this computer
    target = tmp_path / "blob"
    target.write_bytes(SQLITE_HEADER)
    return backend, str(target), FileItem(name="blob", size=len(SQLITE_HEADER)), release, reads


def test_sad_a_hung_local_file_costs_one_wait_and_one_thread(tmp_path, monkeypatch):
    """M1: every look waited again (100-200 ms per right-click while a read
    hung) and each look could start another read."""
    from ui import pane_hints

    monkeypatch.setattr(pane_hints, "_mount_reason", lambda path: "")
    backend, path, item, release, reads = _hung_local(tmp_path)
    cache = pane_hints.HeaderCache()
    try:
        started = time.monotonic()
        assert cache.read_local(backend, path, item, wait=0.05) is None
        first = time.monotonic() - started
        for _ in range(5):
            started = time.monotonic()
            assert cache.read_local(backend, path, item, wait=0.05) is None
            assert time.monotonic() - started < 0.02  # no second wait
        assert first < 0.5 and len(reads) == 1 and cache.pending() == 1
    finally:
        release.set()


def test_sad_at_most_a_few_header_reads_run_at_once(tmp_path, monkeypatch):
    from models.file_item import FileItem
    from ui import pane_hints

    monkeypatch.setattr(pane_hints, "_mount_reason", lambda path: "")
    backend, _path, _item, release, reads = _hung_local(tmp_path)
    cache = pane_hints.HeaderCache()
    try:
        for n in range(pane_hints.MAX_PEEKS + 3):
            (tmp_path / f"f{n}").write_bytes(b"x")
            cache.read_local(backend, str(tmp_path / f"f{n}"), FileItem(name=f"f{n}", size=1),
                             wait=0.0)
        time.sleep(0.2)
        assert len(reads) == pane_hints.MAX_PEEKS == cache.pending()
    finally:
        release.set()


def test_sad_a_phone_or_a_fuse_mount_is_never_read(window, tmp_path, monkeypatch):
    """M1: an MTP session is a LocalFS subclass over a FUSE mount that may
    fetch the whole file; a FUSE or network mount is not read either."""
    from core.local_fs import LocalFS
    from ui import pane_hints

    reads = []

    class MtpLike(LocalFS):
        def open_read(self, path, *a, **k):
            reads.append(path)
            return super().open_read(path, *a, **k)

    pane = window._active_pane
    _select(pane, "store")
    item = pane.selected_file_items()[0]
    path = pane._safe_item_path(item, warn=False)
    pane._build_context_menu()  # the first one imports what menus need (py7zr, sqlite3)
    monkeypatch.setattr(pane, "_backend", MtpLike())
    started = time.monotonic()
    pane._build_context_menu()
    assert time.monotonic() - started < 0.5 and reads == []
    # this computer's LocalFS on a FUSE mount: mountinfo is asked, the file not read
    plain = LocalFS()
    monkeypatch.setattr(pane, "_backend", plain)
    monkeypatch.setattr(pane_hints, "_mount_reason", lambda p: "A FUSE mount (fuse.sshfs)")
    monkeypatch.setattr(plain, "open_read", lambda *a, **k: reads.append(a) or 1 / 0)
    cache = pane_hints.HeaderCache()
    monkeypatch.setattr(pane_hints, "HEADERS", cache)
    assert pane_hints.may_be_sqlite(pane, item, path) is False
    time.sleep(0.2)
    assert reads == [] and cache.known(plain, path, item)


def test_sad_a_users_own_extension_asks_with_the_trust_warning(window, monkeypatch, tmp_path):
    """M2: one click switched on a user's own Python code after a generic
    question with Yes as the default."""
    from core import extensions as EX
    from ui import extension_offers

    source = tmp_path / "mine.py"
    source.write_text('EXTENSION = {"name": "Mine"}\n\ndef activate(api):\n    pass\n')
    info = EX.ExtensionInfo(ext_id="user:mine", source="user", module_name="mine",
                            path=str(source), name="Mine")
    shown = []

    def answer(box):
        shown.append((box.text(), box.informativeText(), box.defaultButton()))
        return QMessageBox.StandardButton.No

    monkeypatch.setattr(QMessageBox, "exec", answer)
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: pytest.fail("the generic question was asked"))
    enabled = []
    monkeypatch.setattr(window.extension_host, "set_enabled", lambda *a: enabled.append(a))
    assert extension_offers.activate(window, info, True) is False
    text, more, default = shown[0]
    assert str(source) in text and "your rights" in more
    assert default is not None and default.text().replace("&", "") == "No"
    assert enabled == []


def test_sad_the_menu_does_not_wait_for_the_extension_scan(window, monkeypatch):
    """M4: the first Ctrl+K or Extensions menu parsed every manifest on the
    GUI thread (0.6-1.2 s); now it says so and fills in when the warm-up is
    done."""
    from core import extensions as EX
    from ui import extension_offers

    monkeypatch.setattr(extension_offers, "_SCANNED", __import__("threading").Event())
    monkeypatch.setattr(EX, "discover", lambda *a, **k: pytest.fail("parsed on the GUI thread"))
    started = time.monotonic()
    menu = window.extensions_menu
    menu.aboutToShow.emit()
    assert "Looking for extensions…" in _labels(menu)
    palette = window.open_command_palette("IRC")
    assert time.monotonic() - started < 1.0
    assert not any(e.where().endswith("Switch On") for e in palette.entries)
    monkeypatch.undo()
    menu.aboutToShow.emit()
    assert "Looking for extensions…" not in _labels(menu)


def test_sad_a_tick_keeps_the_extension_chosen(window, monkeypatch):
    """M5: after a tick the table was built anew and the first row was the
    current one: the details told of another extension."""
    from ui.extensions_dialog import ExtensionsPage

    page = ExtensionsPage(window.extension_host)
    page.resize(1000, 420)
    page.show()
    pump(0.2)
    row = page.row_of("bundled:irc")
    assert row > 0
    page.table.setCurrentCell(row, 0)
    page.set_checked(row, True)  # pending in the Settings page; the rows are rebuilt
    pump(0.3)
    current = page.table.item(page.table.currentRow(), 0)
    assert current.data(Qt.ItemDataRole.UserRole + 1) == "bundled:irc"
    assert page.details_text().startswith("IRC")
    page.close()
    page.deleteLater()


def test_happy_a_screen_reader_hears_the_current_entry(window):
    """M6: the list never has the focus, so no row was announced."""
    from PyQt6.QtTest import QTest

    palette = window.open_command_palette("zoom")
    assert palette.list.accessibleName()
    QTest.keyClick(palette.search, Qt.Key.Key_Down)
    entry = palette.current_entry()
    assert entry.label in palette.search.accessibleDescription()
    checked = window.open_command_palette("Show Hidden Files")
    assert ", off," in checked.search.accessibleDescription() or \
        ", on," in checked.search.accessibleDescription()


def test_sad_a_stale_entry_says_why_instead_of_doing_nothing(window):
    """L1: an entry whose action was disabled since the list was read
    closed the palette and nothing happened."""
    palette = window.open_command_palette("Find Files")
    entry = palette.current_entry()
    entry.action.setEnabled(False)
    try:
        assert palette.run_entry(entry) is False
        assert palette.isVisible() and "not available" in palette.status.text()
    finally:
        entry.action.setEnabled(True)


def test_sad_the_extensions_menu_fits_a_small_screen(window):
    """L2: listed one by one the switched-off extensions made the menu 624 px
    tall; now they are under Switch On ▸."""
    menu = window.extensions_menu
    menu.aboutToShow.emit()
    assert menu.sizeHint().height() < 560, menu.sizeHint()


def test_happy_german_finds_the_english_name_and_no_scattered_letters(window, monkeypatch):
    """L3: "dupfi" found unrelated entries, and none in German."""
    from core import i18n
    from ui.command_palette import collect, search

    english = [e.label for e in search(collect(window), "dupfi")]
    assert english[0] == "Duplicate Finder…" and not any(
        e.startswith("Settings:") for e in english)
    monkeypatch.setattr(i18n, "_ACTIVE", i18n.Translator("de"))
    # (the window was built in English: its right-click entries follow the
    # language at once, through the Actions menu)
    german = [e.label for e in search(collect(window), "dupfi")]
    assert any(label.startswith("Duplikatsuche") for label in german), german
    assert all(label.startswith(("Dupli", "Duplikat")) for label in german), german


def test_happy_german_extension_texts_and_letters(window, monkeypatch):
    """L4: the bundled extensions' names and descriptions in German, in the
    table and its details; L5: the letter in the name, not in the suffix."""
    from core import i18n
    from ui import mnemonics
    from ui.extensions_dialog import ExtensionsPage

    monkeypatch.setattr(i18n, "_ACTIVE", i18n.Translator("de"))
    page = ExtensionsPage(window.extension_host)
    names = [page.table.item(r, 1).text() for r in range(page.table.rowCount())]
    assert "Forensik-Tools" in names
    page.table.setCurrentCell(page.row_of("bundled:irc"), 1)
    assert "mitgeliefert" in page.details_text() and "IRC-Client" in page.details_text()
    page.deleteLater()
    window.extensions_menu.aboutToShow.emit()
    for action in window._extension_buttons.values():
        text = action.text()
        letter = mnemonics.mnemonic_of(text)
        assert letter is None or text.index("&") < text.index("(aus"), text


def test_happy_whats_new_enter_closes_and_show_me_starts_no_tour(window):
    """L7: the first Show Me was the default button, and Show Me ran a
    one-step tour ("Step 1 of 1", a tour message left behind)."""
    from PyQt6.QtWidgets import QDialogButtonBox

    dialog = window.show_whats_new()
    assert all(not b.autoDefault() and not b.isDefault() for b in dialog.buttons)
    close = dialog.findChild(QDialogButtonBox).button(QDialogButtonBox.StandardButton.Close)
    assert close.isDefault()
    item = next(i for i in dialog.items if i.target == "axManageExtensionsAction")
    dialog._show_me(item)
    tour = getattr(window, "_tour", None)
    assert tour is None or not tour.running
    window.extensions_menu.hide()


def test_sad_the_entries_of_a_greyed_out_submenu_are_greyed_out(window):
    """L8: the palette listed the entries of a disabled submenu as runnable."""
    from ui.command_palette import collect

    tools = _menubar_menu(window, "axToolsMenu")
    sub = QMenu("Frozen", tools)
    sub.addAction("Inside the frozen menu")
    tools.addMenu(sub)
    sub.menuAction().setEnabled(False)
    sub.menuAction().setToolTip("Not now: thaw it first")
    try:
        entry = next(e for e in collect(window) if e.label == "Inside the frozen menu")
        assert not entry.enabled and "thaw" in entry.reason
    finally:
        tools.removeAction(sub.menuAction())
