"""New Folder, New File and Send to Workspace among the first five entries of
every right-click menu, Properties always the last one.

The user: "new folder new file sollte immer oben unter den ersten 5 treffern
sowie send to workspace sein bei der rechten maustaste, properties immer
ganz unten". New Folder and New File were in New ▸ in the middle of the
menu, Send to Workspace at the end of More ▸, and Properties sat above
Analyse, Tags, More and the extensions' entries. ``ui.menu_order`` now holds
the order in one place: Open, Open With ▸, New Folder, New File…, Send to
Workspace ▸ first, Properties… the very last entry - on a file, a
folder, several items, empty space, a read-only folder, every backend, with
an extension's entries, in the pane header, a terminal's screen, an
extension panel's bar, an Agent tab, the archive preview, the metadata list
and the menu bar's Actions menu.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QEvent, QItemSelectionModel  # noqa: E402
from PyQt6.QtGui import QAction  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMenu  # noqa: E402

from core.local_fs import LocalFS  # noqa: E402
from ui import menu_order as MO  # noqa: E402

APP = QApplication.instance() or QApplication([])

#: The entries the user named: among the first five wherever they are.
NAMED = ("new-folder", "new-file", "send-to-workspace")


def pump(seconds: float = 0.2) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.01)


def _flush() -> None:
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    APP.processEvents()


# --- the helper on a bare menu ----------------------------------------------------------


def _entry(menu: QMenu, command: str = "", label: str = "") -> QAction:
    action = menu.addAction(label or command or "plain")
    if command:
        action.setProperty("axCommand", command)
    return action


def _layout(menu: QMenu) -> list[str]:
    """The menu as commands ("-" a separator, a label for an entry without one)."""
    return ["-" if a.isSeparator() else (MO.command_of(a) or a.text()) for a in menu.actions()]


@pytest.fixture
def menu():
    built = QMenu()
    yield built
    built.deleteLater()
    _flush()


def test_happy_the_named_entries_come_first_and_properties_last(menu):
    _entry(menu, "properties")
    _entry(menu, "copy")
    menu.addSeparator()
    _entry(menu, "send-to-workspace")
    _entry(menu, "rename")
    _entry(menu, "new-file")
    menu.addSeparator()
    _entry(menu, "more-menu")
    _entry(menu, "new-folder")
    _entry(menu, "open-with")
    _entry(menu, "open")
    MO.arrange(menu)
    assert _layout(menu) == ["open", "open-with", "new-folder", "new-file", "send-to-workspace",
                             "-", "copy", "-", "rename", "-", "more-menu", "properties"]
    assert MO.check(menu) == []


def test_happy_without_split_top_they_head_the_first_group(menu):
    _entry(menu, "terminal")
    menu.addSeparator()
    _entry(menu, "copy")
    _entry(menu, "new-folder")
    _entry(menu, "properties")
    MO.arrange(menu, split_top=False)
    assert _layout(menu) == ["new-folder", "terminal", "-", "copy", "properties"]


def test_happy_lead_keeps_a_menus_own_first_entries_ahead(menu):
    _entry(menu, label="Copy")
    _entry(menu, label="Paste")
    menu.addSeparator()
    _entry(menu, label="Select All")
    menu.addSeparator()
    _entry(menu, label="History")
    menu.addSeparator()
    _entry(menu, "send-to-workspace")
    MO.arrange(menu, lead=3)
    assert _layout(menu) == ["Copy", "Paste", "-", "Select All", "-", "send-to-workspace", "-",
                             "History"]
    assert MO.positions(menu)["send-to-workspace"] == 4


def test_sad_a_long_lead_still_leaves_the_named_entries_in_the_first_five(menu):
    for label in ("One", "Two", "Three", "Four", "Five", "Six"):
        _entry(menu, label=label)
    _entry(menu, "new-file")
    _entry(menu, "new-folder")
    MO.arrange(menu, lead=5)
    assert _layout(menu) == ["One", "Two", "Three", "-", "new-folder", "new-file", "-", "Four",
                             "Five", "Six"]
    assert MO.check(menu) == []


def test_happy_lead_with_split_top_off_continues_the_group(menu):
    _entry(menu, label="Detach")
    _entry(menu, "send-to-workspace")
    _entry(menu, label="Rename")
    menu.addSeparator()
    _entry(menu, label="Close")
    MO.arrange(menu, lead=1, split_top=False)
    assert _layout(menu) == ["Detach", "send-to-workspace", "Rename", "-", "Close"]


def test_happy_arranging_twice_changes_nothing(menu):
    for command in ("copy", "properties", "new-file", "open", "tags-menu", "new-folder"):
        _entry(menu, command)
    menu.addSeparator()
    _entry(menu, "send-to-workspace")
    MO.arrange(menu)
    once = [id(a) for a in menu.actions() if not a.isSeparator()], _layout(menu)
    MO.arrange(menu)
    assert ([id(a) for a in menu.actions() if not a.isSeparator()], _layout(menu)) == once


def test_sad_a_disabled_entry_keeps_its_place_and_its_reason(menu):
    for command in ("copy", "rename", "trash", "delete", "more-menu"):
        _entry(menu, command)
    folder = _entry(menu, "new-folder")
    folder.setEnabled(False)
    folder.setToolTip("This connection cannot make folders")
    _entry(menu, "new-file").setEnabled(False)
    MO.arrange(menu)
    assert _layout(menu)[:3] == ["new-folder", "new-file", "-"]
    assert not folder.isEnabled() and folder.toolTip() == "This connection cannot make folders"
    assert MO.check(menu) == []


def test_sad_check_reports_every_break(menu):
    for command in ("copy", "cut", "paste", "rename", "trash", "new-folder", "properties",
                    "more-menu"):
        _entry(menu, command)
    problems = MO.check(menu)
    assert any("new-folder is entry 6" in p for p in problems), problems
    assert any("properties is entry 7 of 8" in p for p in problems), problems


def test_sad_check_reports_the_wrong_order(menu):
    _entry(menu, "new-file")
    _entry(menu, "new-folder")
    _entry(menu, "properties")
    problems = MO.check(menu)
    assert any("out of order" in p for p in problems), problems


def test_sad_hidden_entries_do_not_count(menu):
    """Hidden entries take no place the user sees: not in the count of five,
    not after Properties, not in a lead."""
    for label in ("A", "B", "C", "D"):
        _entry(menu, label=label).setVisible(False)
    _entry(menu, label="Copy")
    _entry(menu, "send-to-workspace")
    MO.arrange(menu, lead=1)
    assert MO.positions(menu)["send-to-workspace"] == 2, _layout(menu)
    assert [a.text() for a in MO.entries(menu)] == ["Copy", "send-to-workspace"]
    _entry(menu, "properties")
    _entry(menu, label="Ghost").setVisible(False)
    assert MO.check(menu) == []
    assert MO.positions(menu)["properties"] == 3


def test_edge_a_menu_in_order_is_left_alone(menu):
    """No action is taken out and put back when the order holds already - a
    QWidgetAction would lose its widget (review F9)."""
    from PyQt6.QtCore import QObject

    for command in ("open", "new-folder", "copy", "properties"):
        _entry(menu, command)
    MO.arrange(menu)
    events = []

    class Watch(QObject):
        def eventFilter(self, obj, event):  # noqa: N802 - Qt override
            if event.type() in (QEvent.Type.ActionRemoved, QEvent.Type.ActionAdded):
                events.append(event.type())
            return False

    watch = Watch()
    menu.installEventFilter(watch)
    MO.arrange(menu)
    assert events == []
    _entry(menu, "new-file")
    events.clear()
    MO.arrange(menu)
    assert events and _layout(menu)[:3] == ["open", "new-folder", "new-file"]
    menu.removeEventFilter(watch)


def test_edge_no_separator_at_either_end_or_twice(menu):
    menu.addSeparator()
    _entry(menu, "properties")
    menu.addSeparator()
    menu.addSeparator()
    _entry(menu, "copy")
    menu.addSeparator()
    menu.addSeparator()
    _entry(menu, "cut")
    menu.addSeparator()
    MO.arrange(menu)
    assert _layout(menu) == ["copy", "-", "cut", "-", "properties"]


def test_edge_a_menu_without_the_named_entries_keeps_its_groups(menu):
    for label in ("Copy", "Paste", "Select All"):
        _entry(menu, label=label)
    MO.arrange(menu, lead=1)
    assert _layout(menu) == ["Copy", "Paste", "Select All"]
    MO.arrange(menu, lead=3)
    assert _layout(menu) == ["Copy", "Paste", "Select All"]


def test_edge_a_sections_heading_stays_with_its_group(menu):
    """A phone pane's header menu: "Android phones" is a section (a separator
    with a text); it stays above the phones, not wherever a separator goes."""
    _entry(menu, label="Switch")
    menu.addSeparator()
    section = menu.addSection("Android phones")
    _entry(menu, label="Pixel 8")
    _entry(menu, label="Refresh Device List")
    menu.addSeparator()
    _entry(menu, "send-to-workspace")
    MO.arrange(menu)
    assert _layout(menu) == ["send-to-workspace", "-", "Switch", "-", "Pixel 8",
                             "Refresh Device List"]
    assert menu.actions()[3] is section and section.text() == "Android phones"
    MO.arrange(menu)
    assert menu.actions()[3] is section


def test_edge_a_menu_with_only_the_named_entries_or_none(menu):
    _entry(menu, "properties")
    MO.arrange(menu)
    assert _layout(menu) == ["properties"]
    other = QMenu()
    try:
        MO.arrange(other)
        assert other.actions() == []
    finally:
        other.deleteLater()


def test_edge_install_arranges_again_when_the_menu_opens(menu):
    _entry(menu, "copy")
    _entry(menu, "properties")
    MO.install(menu)
    MO.install(menu)  # one hook, not two
    # An entry added after the menu was built - a late extension, a backend:
    # it goes before Properties and below the named entries once the menu opens.
    late = menu.addAction("Late")
    menu.insertAction(menu.actions()[0], _entry(menu, label="Sneaky"))
    _entry(menu, "new-file")
    menu.aboutToShow.emit()
    assert _layout(menu)[0] == "new-file"
    assert menu.actions()[-1].property("axCommand") == "properties"
    assert late in menu.actions()
    assert MO.check(menu) == []


def test_edge_the_first_of_a_doubled_command_counts(menu):
    first = _entry(menu, "open", "First")
    _entry(menu, "copy")
    second = _entry(menu, "open", "Second")
    MO.arrange(menu)
    assert menu.actions()[0] is first and second in menu.actions()[1:]


def test_edge_the_spec_fits_its_limit():
    assert len(MO.TOP) <= MO.TOP_LIMIT
    assert MO.TOP.index("new-folder") < MO.TOP_LIMIT
    assert set(NAMED) <= set(MO.TOP) and MO.LAST == ("properties",)
    assert MO.TOP[0] == "open"  # a double-click does the same: it stays first


# --- the file pane ------------------------------------------------------------------------


@pytest.fixture
def window(tmp_path):
    from ui.main_window import MainWindow

    folder = tmp_path / "data"
    (folder / "Documents").mkdir(parents=True)
    (folder / "report.pdf").write_bytes(b"%PDF-1.4\n")
    (folder / "notes.txt").write_text("x")
    import zipfile

    with zipfile.ZipFile(folder / "pack.zip", "w") as archive:
        archive.writestr("a.txt", "x")
    win = MainWindow()
    win._reconnect_timer.stop()
    win.show()
    win._active_pane.navigate(str(folder))
    pump()
    yield win
    from ui.cut_clipboard import cut_clipboard

    cut_clipboard().clear()
    for each in (folder / "locked",):
        if each.exists():
            each.chmod(0o755)
    win.close()
    win.deleteLater()
    _flush()


def _select(pane, names) -> None:
    proxy = pane._table.model()
    sel = pane._table.selectionModel()
    sel.clearSelection()
    for row in range(proxy.rowCount()):
        if proxy.index(row, 0).data() in names:
            sel.select(proxy.index(row, 0), QItemSelectionModel.SelectionFlag.Select
                       | QItemSelectionModel.SelectionFlag.Rows)


def _pane_menu(pane, names=()) -> QMenu:
    _select(pane, names)
    return pane._build_context_menu()


def _assert_order(menu: QMenu, *, named=NAMED, properties: bool = True) -> dict[str, int]:
    where = MO.positions(menu)
    for command in named:
        assert command in where, (command, _layout(menu))
        assert where[command] <= MO.TOP_LIMIT, (command, _layout(menu))
    assert MO.check(menu) == [], _layout(menu)
    if properties:
        assert MO.command_of(menu.actions()[-1]) == "properties", _layout(menu)
    else:
        assert "properties" not in where
    return where


CASES = {
    "a file": (("report.pdf",), True),
    "a folder": (("Documents",), True),
    "an archive": (("pack.zip",), True),
    "several items": (("report.pdf", "Documents", "notes.txt"), True),
    "empty space": ((), False),
}


@pytest.mark.parametrize("case", list(CASES))
@pytest.mark.parametrize("language", ["en", "de"])
def test_happy_every_selection_keeps_the_order(window, monkeypatch, case, language):
    from core import i18n

    if language == "de":
        monkeypatch.setattr(i18n, "_ACTIVE", i18n.Translator("de"))
    names, properties = CASES[case]
    menu = _pane_menu(window._active_pane, names)
    where = _assert_order(menu, properties=properties)
    if len(names) == 1:
        assert where["open"] == 1 and menu.actions()[0].font().bold()
        assert list(where)[:5] == list(MO.TOP)
    elif names:
        assert list(where)[:4] == ["open-with", "new-folder", "new-file", "send-to-workspace"]
    else:
        assert list(where)[:3] == list(NAMED)


def _all_menus(menu: QMenu) -> list[QMenu]:
    found = [menu]
    for action in menu.actions():
        if action.menu() is not None:
            found += _all_menus(action.menu())
    return found


def _assert_unique_letters(menu: QMenu, where) -> None:
    from ui.mnemonics import assign, mnemonic_of

    for each in _all_menus(menu):
        each.aboutToShow.emit()  # the menus filled when they open (Send to Workspace ▸)
        assign(each)  # the letters as the menu shows them (ui.mnemonics, at show time)
        texts = [a.text() for a in MO.entries(each)]
        used = [m for m in map(mnemonic_of, texts) if m]
        assert len(used) == len(set(used)), (where, each.title(), texts)


@pytest.mark.parametrize("language", ["en", "de"])
def test_happy_letters_are_unique_in_every_menu_and_submenu(window, monkeypatch, language):
    """The top level, More ▸ (Shell History, Pack), Open With ▸, Analyse ▸ and
    the rest, and the menu bar's Actions menu - in either language, with and
    without a Paste pending."""
    from core import i18n
    from ui.cut_clipboard import cut_clipboard
    from ui.mnemonics import mnemonic_of

    if language == "de":
        monkeypatch.setattr(i18n, "_ACTIVE", i18n.Translator("de"))
    pane = window._active_pane
    for paste in (False, True):
        if paste:
            cut_clipboard().cut(pane, pane.backend, pane.current_path,
                                [os.path.join(pane.current_path, "notes.txt")])
        for names in (("report.pdf",), ("Documents",), ("pack.zip",),
                      ("report.pdf", "Documents"), ()):
            menu = _pane_menu(pane, names)
            for action in MO.entries(menu):
                if MO.command_of(action) in (*MO.TOP, "extract"):
                    assert mnemonic_of(action.text()), action.text()
            _assert_unique_letters(menu, (names, paste))
            window.actions_menu.aboutToShow.emit()
            _assert_unique_letters(window.actions_menu, ("actions", names, paste))


def test_happy_the_entries_still_do_their_work(window, monkeypatch):
    pane = window._active_pane
    calls = []
    monkeypatch.setattr(pane, "_create_folder", lambda *a: calls.append("folder"))
    monkeypatch.setattr(pane, "_create_empty_file", lambda *a: calls.append("file"))
    monkeypatch.setattr(pane, "_show_properties", lambda *a: calls.append("properties"))
    menu = _pane_menu(pane, ("report.pdf",))
    by = {MO.command_of(a): a for a in MO.entries(menu)}
    by["new-folder"].trigger()
    by["new-file"].trigger()
    by["properties"].trigger()
    assert calls == ["folder", "file", "properties"]
    assert by["new-folder"].shortcut().toString() == "F7"
    assert by["properties"].shortcut().toString() == "Alt+Return"
    send = by["send-to-workspace"].menu()
    send.aboutToShow.emit()
    assert send.actions(), "Send to Workspace ▸ lists the workspaces"


def test_sad_a_read_only_folder_keeps_new_folder_and_new_file_in_place(window, tmp_path):
    pane = window._active_pane
    locked = Path(pane.current_path) / "locked"
    locked.mkdir()
    (locked / "inside.txt").write_text("x")
    locked.chmod(0o555)
    pane.navigate(str(locked))
    pump()
    for names in ((), ("inside.txt",)):
        menu = _pane_menu(pane, names)
        _assert_order(menu, properties=bool(names))
        by = {MO.command_of(a): a for a in MO.entries(menu)}
        # Shown, not hidden: what the click says is the operation's answer.
        assert by["new-folder"].isVisible() and by["new-file"].isVisible()


@pytest.mark.parametrize("mkdir_only", [False, True])
def test_sad_a_connection_that_creates_nothing_greys_them_in_place(window, mkdir_only):
    """A connection that declares it creates nothing (Gopher, POP3, ...):
    New Folder and New File are greyed out with the reason - in their place
    among the first five, not hidden. NNTP / TFTP (no folders): only New
    Folder."""
    pane = window._active_pane
    if mkdir_only:
        pane._can_mkdir = False
    else:
        pane._can_create = False
    for names, properties in CASES.values():
        menu = _pane_menu(pane, names)
        _assert_order(menu, properties=properties)
        by = {MO.command_of(a): a for a in MO.entries(menu)}
        folder, new_file = by["new-folder"], by["new-file"]
        assert not folder.isEnabled() and folder.toolTip(), names
        assert new_file.isEnabled() == mkdir_only, names
        if not mkdir_only:
            assert new_file.toolTip() == pane.create_refusal()


def test_sad_a_folder_that_only_looks_read_only_keeps_them_with_the_advice(window):
    pane = window._active_pane
    pane._looks_writable = False
    menu = _pane_menu(pane, ("report.pdf",))
    _assert_order(menu)
    by = {MO.command_of(a): a for a in MO.entries(menu)}
    for command in ("new-folder", "new-file"):
        assert by[command].isEnabled() and by[command].toolTip() == pane.create_advice()


def test_sad_off_a_workspace_the_other_two_stay_first(window, monkeypatch):
    pane = window._active_pane
    monkeypatch.setattr(window, "can_send_to_workspace", lambda p: False)
    menu = _pane_menu(pane, ("report.pdf",))
    where = _assert_order(menu, named=("new-folder", "new-file"))
    assert "send-to-workspace" not in where
    assert list(where)[:4] == ["open", "open-with", "new-folder", "new-file"]


def test_sad_a_hostile_name_still_offers_the_folder_entries_first(window, monkeypatch):
    pane = window._active_pane
    _select(pane, ("notes.txt",))
    monkeypatch.setattr(pane, "_safe_item_path", lambda item, warn=True: None)
    menu = pane._build_context_menu()
    where = _assert_order(menu)
    assert "open" not in where and list(where)[:3] == list(NAMED)


class _Transport:
    def open_session(self):
        raise OSError("no shell in a test")

    def is_active(self):
        return True


def _backend(kind: str):
    """A local folder dressed up as *kind*: the pane tells backends apart by
    their class name and what they offer."""
    if kind == "local":
        return LocalFS()
    names = {"sftp": "SSHSession", "adb": "AdbSession", "mtp": "MtpSession",
             "s3": "S3Session"}
    attrs = {}
    if kind == "adb":
        attrs["exec"] = lambda self, *a, **k: (_ for _ in ()).throw(OSError("no phone"))
    if kind == "sftp":
        attrs["transport"] = _Transport()
    return type(names[kind], (LocalFS,), attrs)()


@pytest.mark.parametrize("kind", ["local", "sftp", "adb", "mtp", "s3"])
def test_happy_every_backend_keeps_the_order(window, monkeypatch, kind):
    from core import trash

    pane = window._active_pane
    folder = pane.current_path
    if kind != "local":
        monkeypatch.setattr(trash, "supports_trash", lambda backend: False)
    pane.set_backend(_backend(kind), folder)
    pump()
    assert type(pane.backend).__name__ == type(_backend(kind)).__name__
    for names, properties in CASES.values():
        menu = _pane_menu(pane, names)
        _assert_order(menu, properties=properties)
    if kind == "adb":
        commands = {MO.command_of(a) for a in MO.entries(_pane_menu(pane, ("notes.txt",)))}
        assert "android-menu" in commands  # the phone's own entries are there too


def _extension_host(monkeypatch, labels, *, hostile: bool = False):
    """A loaded extension with right-click entries *labels* (``applies_to``
    any), through the real ``ExtensionHost.add_context_actions``; *hostile*:
    one more that puts itself first and one after Properties."""
    from ui import extension_host as XH

    api = XH.ExtensionAPI(None, SimpleNamespace(module_name="t"))
    for label in labels:
        api.add_context_action(label, lambda ctx: None, icon="shield")
    host = SimpleNamespace(_loaded={"t": (None, api)}, is_live=lambda a: True,
                           call=lambda *a: None)

    def add(pane, menu):
        XH.ExtensionHost.add_context_actions(host, pane, menu)
        if hostile:
            first = QAction("Pushy First", menu)
            menu.insertAction(menu.actions()[0], first)
            menu.addSeparator()
            menu.addAction("After Everything")

    monkeypatch.setattr(XH, "add_context_actions", add)


@pytest.mark.parametrize("count", [2, 5])
def test_happy_an_extensions_entries_go_below_and_properties_stays_last(window, monkeypatch,
                                                                        count):
    labels = [f"Ext {i}" for i in range(count)]
    _extension_host(monkeypatch, labels)
    for names, properties in CASES.values():
        menu = _pane_menu(window._active_pane, names)
        _assert_order(menu, properties=properties)
        texts = [a.text() for a in MO.entries(menu)]
        if count <= 3:
            assert set(labels) <= set(texts), texts
        else:
            assert "extensions-menu" in MO.positions(menu)


def test_sad_an_extension_that_pushes_ahead_cannot_move_the_named_entries(window, monkeypatch):
    _extension_host(monkeypatch, ["Ext"], hostile=True)
    for names, properties in CASES.values():
        menu = _pane_menu(window._active_pane, names)
        _assert_order(menu, properties=properties)
        texts = [a.text() for a in MO.entries(menu)]
        assert "Pushy First" in texts and "After Everything" in texts


def test_happy_the_actions_menu_keeps_the_order(window):
    pane = window._active_pane
    for names, properties in CASES.values():
        _select(pane, names)
        window.actions_menu.aboutToShow.emit()
        _assert_order(window.actions_menu, properties=properties)


def test_edge_the_longest_menu_fits_a_small_screen_with_the_new_entries(window, monkeypatch):
    from core import i18n
    from ui.cut_clipboard import cut_clipboard

    pane = window._active_pane
    cut_clipboard().cut(pane, pane.backend, pane.current_path,
                        [os.path.join(pane.current_path, "notes.txt")])
    for language in ("en", "de"):
        monkeypatch.setattr(i18n, "_ACTIVE", i18n.Translator(language))
        for names in (("pack.zip",), ("report.pdf", "Documents"), ("report.pdf",), ()):
            menu = _pane_menu(pane, names)
            _assert_order(menu, properties=bool(names))
            # The menu bar's Actions menu too (with its stand-ins on empty space).
            window.actions_menu.aboutToShow.emit()
            for each in (menu, window.actions_menu):
                assert each.sizeHint().height() <= 570, (language, names, each.sizeHint())
                assert len({each.actionGeometry(a).x() for a in each.actions()}) == 1


@pytest.mark.parametrize("language", ["en", "de"])
def test_happy_extract_is_the_entry_after_the_first_five_for_an_archive(window, monkeypatch,
                                                                       language):
    """Extract… stays at the top level, bold, right after Send to Workspace -
    the one direct way to extract a file in the pane - and only for an
    archive; the longest menu (an archive, a Paste pending) still fits a
    600-pixel screen in one column."""
    from core import i18n
    from ui.cut_clipboard import cut_clipboard

    monkeypatch.setattr(i18n, "_ACTIVE", i18n.Translator(language))
    pane = window._active_pane
    for paste in (False, True):
        if paste:
            cut_clipboard().cut(pane, pane.backend, pane.current_path,
                                [os.path.join(pane.current_path, "notes.txt")])
        menu = _pane_menu(pane, ("pack.zip",))
        where = _assert_order(menu)
        assert where["extract"] == 6 and list(where)[:7] == [*MO.TOP, "extract", "terminal"]
        extract = MO.entries(menu)[5]
        assert extract.font().bold() and not extract.icon().isNull()
        assert menu.sizeHint().height() <= 570, (language, paste, menu.sizeHint())
        assert len({menu.actionGeometry(a).x() for a in menu.actions()}) == 1
    for names in (("report.pdf",), ("Documents",), ("pack.zip", "report.pdf"), ()):
        commands = {MO.command_of(a) for m in _all_menus(_pane_menu(pane, names))
                    for a in m.actions()}
        assert "extract" not in commands, names


def test_edge_shell_history_is_under_more(window):
    pane = window._active_pane
    menu = _pane_menu(pane, ("pack.zip",))
    more = next(a.menu() for a in menu.actions() if MO.command_of(a) == "more-menu")
    assert "axShellHistoryMenu" in {a.menu().objectName() for a in more.actions() if a.menu()}
    assert "axShellHistoryMenu" not in {a.menu().objectName() for a in menu.actions()
                                        if a.menu()}


def test_happy_the_actions_menu_groups_its_stand_ins_after_the_first_group(window):
    """Nothing selected: New Folder, New File, Send to Workspace and Open
    Terminal Here, then the stand-ins for the selection's commands in a group
    of their own - Open Terminal Here is not left alone in a group. With a
    selection the right-click menu offers them itself (Pack under More), so
    no stand-in is added."""
    pane = window._active_pane
    pane._table.clearSelection()
    window.actions_menu.aboutToShow.emit()
    assert _layout(window.actions_menu)[:10] == [
        "new-folder", "new-file", "send-to-workspace", "terminal", "notepad-here", "-",
        "copy-to-target", "move-to-target", "pack", "-"], _layout(window.actions_menu)
    _select(pane, ("report.pdf",))
    window.actions_menu.aboutToShow.emit()
    commands = [MO.command_of(a) for m in _all_menus(window.actions_menu) for a in m.actions()]
    for command in ("copy-to-target", "move-to-target", "pack"):
        assert commands.count(command) == 1, (command, commands)


# --- the other right-click menus ------------------------------------------------------------


@pytest.mark.parametrize("kind", ["local", "adb"])
def test_happy_the_pane_header_menu_has_send_to_workspace_first(window, monkeypatch, kind):
    """On a phone's pane the phones are added before Send to Workspace
    (ui.pane_drag); ui.menu_order puts it first all the same."""
    from ui import adb_pane_switch, pane_drag

    pane = window._active_pane
    if kind == "adb":
        monkeypatch.setattr(adb_pane_switch, "cached_phones", lambda: [])
        pane.set_backend(_backend("adb"), pane.current_path)
        pump()
    shown = []
    monkeypatch.setattr(QMenu, "exec", lambda self, *a: shown.append(_layout(self)))
    header = next(w for w in pane.findChildren(pane_drag.DraggableHeader))
    header.contextMenuEvent(SimpleNamespace(globalPos=lambda: header.mapToGlobal(
        header.rect().center()), accept=lambda: None))
    assert shown and shown[0][0] == "send-to-workspace", shown
    if kind == "adb":
        assert "Refresh Device List" in shown[0], shown  # the phones' part is there


def test_happy_a_terminal_screen_has_send_to_workspace_after_select_all(window):
    from ui.terminal_widget import TerminalEmulator

    # A real terminal pane: its screen's hook adds Open Shell, Bookmark this
    # Shell…, Display ▸ (shell-pane) and Send to Workspace ▸ at the end,
    # after Shell History; the order puts Send to Workspace after Select All.
    term = window._open_terminal_pane_at(window._active_pane, window._active_pane.current_path)
    pump(0.2)
    menu = term._terminal._context_menu()
    where = MO.positions(menu)
    assert where["send-to-workspace"] == 4, _layout(menu)
    assert MO.check(menu) == []
    names = [a.text() for a in MO.entries(menu)]
    assert names[:3] == ["Copy", "Paste", "Select All"], names
    shell = [a.objectName() for a in MO.entries(menu)].index("axTerminalOpenShell")
    assert shell > where["send-to-workspace"] - 1, names  # the shell's own entries after it
    menu.deleteLater()
    screen = TerminalEmulator()  # without a hook: the screen's own entries only
    try:
        names = [a.text() for a in MO.entries(screen._context_menu())]
        assert names[:3] == ["Copy", "Paste", "Select All"]
        assert "send-to-workspace" not in MO.positions(screen._context_menu())
    finally:
        screen.deleteLater()
        _flush()


def test_happy_the_archive_preview_keeps_properties_last(tmp_path):
    import zipfile

    from ui.archive_pane import ArchivePaneWidget

    archive = tmp_path / "a.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("readme.txt", "x")
    pane = ArchivePaneWidget(str(archive))
    try:
        until = time.monotonic() + 5
        while pane._tree.model() is None or pane._tree.model().rowCount() == 0:
            assert time.monotonic() < until
            pump(0.05)
        pane._tree.selectAll()
        APP.processEvents()
        menu = pane.build_context_menu()
        where = _assert_order(menu, named=())
        assert where["open"] == 1
        assert where["open-system"] == 4  # after Open, Open as Hex, Open as Text
        # An entry added after the menu was built still goes above Properties.
        menu.addAction("Late")
        menu.aboutToShow.emit()
        assert MO.check(menu) == [] and _layout(menu)[-2:] == ["Late", "properties"]
        menu.deleteLater()
    finally:
        pane.deleteLater()
        _flush()


def test_happy_the_agent_tab_and_extension_bar_menus(window):
    from ui.extension_panels import ExtensionPanelTitleBar

    bars = window.findChildren(ExtensionPanelTitleBar)
    assert bars, "the Agent dock has an extension panel's bar"
    menu = bars[0].context_menu()
    assert MO.positions(menu)["send-to-workspace"] == 1
    menu.deleteLater()
    dock = window._agent_dock
    assert dock.tabs.count()
    menu = dock.tab_menu(0)
    # Detach as Panel stays first, Send to Workspace ▸ right after it.
    assert MO.positions(menu)["send-to-workspace"] == 2 and MO.check(menu) == []
    assert _layout(menu)[0] == "Detach as Panel"
    # Entries put ahead of it later cannot push it down.
    for label in ("Pushy 1", "Pushy 2", "Pushy 3", "Pushy 4", "Pushy 5"):
        menu.insertAction(menu.actions()[0], QAction(label, menu))
    menu.aboutToShow.emit()
    assert MO.positions(menu)["send-to-workspace"] <= MO.TOP_LIMIT, _layout(menu)
    menu.deleteLater()
