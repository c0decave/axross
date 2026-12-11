"""Quick Connect: Clone a connection, and bookmarked connections highlighted.

Operator request (2026-12-09): "bei quick connect rechte maustaste auf host
und sagen clone danach geht edit fenster auf und man kann werte die man
anpassen will anpassen. beim quickconnect wenn hosts aus der liste auch ein
lesezeichen/bookmark haben mit dem bookmark logo hervorheben."

1. Right click on a profile → *Clone Config…*: the connection dialog opens
   for a new profile with every setting of that one, named "<name> (copy)"
   (made unique, selected for typing over). No secret is copied - the
   source's keyring entries are never even read (a copy usually goes to
   another host). Cancel creates nothing, Save creates a new profile and
   never changes the source, a taken name is refused. Also File → Clone
   Connection… and the Ctrl+K palette.
2. A profile a bookmark connects through - folder or shell bookmark,
   matched by profile name as a click on the bookmark resolves it, never
   by a label - shows the bookmark icon, "Bookmarked" in its text (the
   accessible name of a menu entry) and a tooltip naming the bookmarks;
   the open list follows bookmark changes.
"""

from __future__ import annotations

import dataclasses
import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QPoint, Qt, QTimer  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import (  # noqa: E402
    QApplication,
    QDialogButtonBox,
    QMenu,
    QMessageBox,
    QPushButton,
)

from core.bookmarks import (  # noqa: E402
    KIND_FOLDER,
    KIND_TERMINAL,
    Bookmark,
    ProfileMarks,
    bookmark_profile_name,
    bookmarks_by_profile,
)
from core.profiles import (  # noqa: E402
    SENSITIVE_PROFILE_FIELDS,
    ConnectionProfile,
    clone_name,
    clone_profile,
)

APP = QApplication.instance() or QApplication([])

BOOKMARKED = "Bookmarked"


def pump(seconds: float = 0.05) -> None:
    end = time.time() + seconds
    while time.time() < end:
        APP.processEvents()
        time.sleep(0.01)


def wait_for(condition, seconds: float = 5.0) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        if condition():
            return True
        APP.processEvents()
        time.sleep(0.01)
    return condition()


# -- an in-memory keyring that records every read ------------------------------------------------


class MemoryKeyring:
    """The keyring module's three calls on a dict; reads are recorded."""

    def __init__(self) -> None:
        self.entries: dict[tuple[str, str], str] = {}
        self.reads: list[str] = []
        self._lock = threading.Lock()

    def get_password(self, service, entry):
        with self._lock:
            self.reads.append(entry)
            return self.entries.get((service, entry))

    def set_password(self, service, entry, value):
        with self._lock:
            self.entries[(service, entry)] = value

    def delete_password(self, service, entry):
        with self._lock:
            if (service, entry) not in self.entries:
                import keyring.errors

                raise keyring.errors.PasswordDeleteError(entry)
            del self.entries[(service, entry)]

    def value(self, entry: str):
        from core.credentials import SERVICE_NAME

        return self.entries.get((SERVICE_NAME, entry))

    def put(self, entry: str, value: str) -> None:
        from core.credentials import SERVICE_NAME

        self.entries[(SERVICE_NAME, entry)] = value


@pytest.fixture
def ring(monkeypatch):
    import keyring

    from core import credentials

    mem = MemoryKeyring()
    for name in ("get_password", "set_password", "delete_password"):
        monkeypatch.setattr(keyring, name, getattr(mem, name))
    monkeypatch.setattr(credentials, "_keyring_checked", True)
    monkeypatch.setattr(credentials, "_keyring_usable", True)
    return mem


# -- the window ----------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def _window():
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    win.resize(900, 600)
    win.show()
    pump()
    yield win
    _reset(win)
    win.close()
    win.deleteLater()
    pump()


def _reset(win) -> None:
    pm = win._profile_manager
    for name in list(pm.list_names()):
        pm.remove(name)
    bm = win._bookmark_manager
    bm.remove_nodes(list(bm.tree()))
    win._recent_profiles = []


SOURCE = dict(
    name="alpha", protocol="sftp", host="alpha.lab", port=2222, username="ops",
    auth_type="key", store_password=True,
    address_family="ipv4", sftp_timeout=45, production=True, terminal_theme="Amber",
    ssh_keepalive_interval=30, suppress_shell_history=False, shell_history="session",
    proxy_mode="custom", proxy_type="socks5", proxy_host="jump.lab", proxy_port=1081,
    proxy_username="pu", store_proxy_password=True,
)


@pytest.fixture
def key_file(tmp_path):
    path = tmp_path / "id_alpha"
    path.write_text("not a real key\n")
    return str(path)


@pytest.fixture
def win(_window, ring, monkeypatch, key_file):
    _reset(_window)
    messages: list[tuple[str, str]] = []
    for kind in ("information", "warning", "critical"):
        monkeypatch.setattr(
            QMessageBox, kind,
            staticmethod(lambda *a, _k=kind, **k: messages.append((_k, str(a[2]) if a[2:] else ""))))
    # (a question - "Replace profile?" - is answered No, never left open)
    monkeypatch.setattr(QMessageBox, "question", staticmethod(
        lambda *a, **k: messages.append(("question", str(a[2]) if a[2:] else ""))
        or QMessageBox.StandardButton.No))
    _window.messages = messages
    pm = _window._profile_manager
    pm.add(ConnectionProfile(**SOURCE, key_file=key_file), password="alpha-secret",
           proxy_password="proxy-secret")
    pm.add(ConnectionProfile(name="beta", protocol="sftp", host="beta.lab", username="u"))
    # A fresh manager state: the source's secrets not read yet (as at start).
    pm._secrets_unread.update(pm.list_names())
    ring.reads.clear()
    yield _window
    _reset(_window)


def _menu(win):
    menu = win._build_quick_connect_menu()
    menu.popup(QPoint(10, 10))
    pump()
    return menu


def _entry(menu, name):
    return next(a for a in menu.actions()
                if menu.profile_of(a) is not None and menu.profile_of(a).name == name)


def _right_click(menu, action):
    QTest.mouseClick(menu, Qt.MouseButton.RightButton, pos=menu.actionGeometry(action).center())


def _click_menu_entry(text: str, seen: list) -> None:
    """In the open right-click menu (a real popup), click *text*."""
    popup = QApplication.activePopupWidget()
    if not isinstance(popup, QMenu):
        seen.append("no popup")
        return
    for action in popup.actions():
        if action.text().replace("&", "") == text:
            seen.append(text)
            QTest.mouseClick(popup, Qt.MouseButton.LeftButton,
                             pos=popup.actionGeometry(action).center())
            return
    seen.append(f"no entry {text!r} in {[a.text() for a in popup.actions()]}")
    popup.close()


def _in_dialog(handle, seen: list) -> None:
    """Run handle(dialog) once the clone dialog is the modal window."""
    from ui.connection_dialog import ConnectionDialog

    started = time.time()

    def poll() -> None:
        dialog = QApplication.activeModalWidget()
        if isinstance(dialog, ConnectionDialog):
            try:
                handle(dialog)
            except Exception as exc:  # noqa: BLE001 - reported by the test
                seen.append(f"error: {exc!r}")
                dialog.reject()
            return
        if time.time() - started > 10:
            seen.append("no dialog")
            return
        QTimer.singleShot(20, poll)

    QTimer.singleShot(20, poll)


def clone_by_right_click(win, name: str, handle) -> list:
    """Quick Connect → right click on *name* → Clone Config… with real
    mouse events; handle(dialog) runs inside the dialog and closes it."""
    seen: list = []
    menu = _menu(win)
    QTimer.singleShot(50, lambda: _click_menu_entry("Clone Config…", seen))
    _in_dialog(handle, seen)
    _right_click(menu, _entry(menu, name))
    pump(0.1)
    assert not menu.isVisible()  # the list closed for the dialog
    return seen


def _button(dialog, which):
    box = dialog.findChild(QDialogButtonBox)
    return box.button(which)


def _save_button(dialog) -> QPushButton:
    return dialog._btn_save_profile


# == 1. Clone ====================================================================================


def test_happy_clone_by_right_click_opens_the_prefilled_dialog_name_selected(win, ring, key_file):
    shown = {}

    def handle(dialog):
        shown.update(
            title=dialog.windowTitle(),
            combo=dialog._profile_combo.currentText(),
            name=dialog._profile_name.text(),
            selected=dialog._profile_name.selectedText(),
            # (the dialog's focus widget: offscreen gives no window the focus)
            focus=dialog.focusWidget() is dialog._profile_name,
            host=dialog._host.text(),
            port=dialog._port.value(),
            key=dialog._key_file.text(),
            password=dialog._password.text(),
            placeholder=dialog._password.placeholderText(),
            note=dialog._clone_note.isVisible(),
            note_text=dialog._clone_note.text(),
        )
        QTest.mouseClick(_button(dialog, QDialogButtonBox.StandardButton.Cancel),
                         Qt.MouseButton.LeftButton)

    seen = clone_by_right_click(win, "alpha", handle)
    assert seen == ["Clone Config…"], seen
    assert shown["title"] == "Clone Connection"
    assert shown["combo"] == "(New Connection)"  # a new profile, not alpha
    assert shown["name"] == "alpha (copy)" == shown["selected"]
    assert shown["host"] == "alpha.lab" and shown["port"] == 2222
    assert shown["key"] == key_file
    assert shown["password"] == "" and "Not copied" in shown["placeholder"]
    assert shown["note"] and "'alpha'" in shown["note_text"]
    assert shown["focus"]  # type the new name straight away


def test_happy_typing_replaces_the_selected_name_and_save_creates_the_copy(win, ring):
    before = dataclasses.asdict(win._profile_manager.peek("alpha"))

    def handle(dialog):
        dialog._profile_name.setFocus()  # (offscreen: no window focus of its own)
        QTest.keyClicks(dialog._profile_name, "gamma")  # typed over the selection
        QTest.mouseClick(_save_button(dialog), Qt.MouseButton.LeftButton)
        wait_for(lambda: win._profile_manager.peek("gamma") is not None)
        dialog.reject()

    seen = clone_by_right_click(win, "alpha", handle)
    assert seen == ["Clone Config…"], seen
    assert wait_for(lambda: win._profile_manager.peek("gamma") is not None)
    assert sorted(win._profile_manager.list_names()) == ["alpha", "beta", "gamma"]
    # the source is unchanged, its secrets where they were
    assert dataclasses.asdict(win._profile_manager.peek("alpha")) == before
    assert ring.value("alpha") == "alpha-secret"
    assert ring.value("alpha:proxy") == "proxy-secret"


def _cloned_by_save(win, name, source="alpha", setup=None):
    """The copy saved by the dialog's Save under *name* (no events: the
    dialog's own flow)."""
    from ui.connection_dialog import ConnectionDialog

    dialog = ConnectionDialog(win._profile_manager, parent=win,
                              clone_of=win._profile_manager.peek(source))
    renamed: list = []
    dialog.profile_renamed.connect(lambda old, new: renamed.append((old, new)))
    dialog._profile_name.setText(name)
    if setup is not None:
        setup(dialog)
    dialog._save_profile()
    wait_for(lambda: win._profile_manager.peek(name) is not None, 3)
    dialog.reject()
    dialog.deleteLater()
    # a new profile, not a rename (of the copy's first name or the source):
    # no bookmark or saved pane is moved over to it
    assert renamed == []
    return win._profile_manager.peek(name)


#: Fields the copy differs in: its name, and nothing else.
_IDENTITY = {"name"}


def test_happy_every_field_is_copied_except_the_secrets(win, ring):
    copy = _cloned_by_save(win, "alpha-2")
    source = win._profile_manager.peek("alpha")
    assert copy is not None and copy is not source
    for field in dataclasses.fields(ConnectionProfile):
        if field.name in _IDENTITY or field.name.startswith("_"):
            continue
        assert getattr(copy, field.name) == getattr(source, field.name), field.name
    # no secret: not the password, not the proxy password
    assert ring.value("alpha-2") is None
    assert ring.value("alpha-2:proxy") is None


def test_sad_the_source_secrets_are_never_read_for_a_copy(win, ring):
    """Not even read: the dialog for the copy reads no keyring entry of
    alpha's (a locked keyring is not asked; nothing of alpha's is in
    memory for the copy)."""
    from ui.connection_dialog import ConnectionDialog

    ring.reads.clear()
    dialog = ConnectionDialog(win._profile_manager, parent=win,
                              clone_of=win._profile_manager.peek("alpha"))
    try:
        assert [r for r in ring.reads if r.startswith("alpha")] == []
        assert dialog._password.text() == dialog._simple_password.text() == ""
        assert dialog._proxy_password.text() == ""
        assert "Not copied" in dialog._proxy_password.placeholderText()
    finally:
        dialog.reject()
        dialog.deleteLater()


def test_happy_the_copy_keeps_its_own_typed_password_not_the_sources(win, ring):
    copy = _cloned_by_save(
        win, "alpha-own", setup=lambda d: d._password.setText("own-secret"))
    assert copy is not None and copy.store_password
    assert ring.value("alpha-own") == "own-secret"
    assert ring.value("alpha") == "alpha-secret"


def test_happy_sensitive_fields_are_blank_in_the_copy_even_when_read(win, ring):
    """Azure's connection string and SAS token (keyring fields) are left out
    even when the source has them in memory already."""
    pm = win._profile_manager
    pm.add(ConnectionProfile(name="blob", protocol="azure_blob", host="acct.blob",
                             azure_container="c", azure_account_name="acct",
                             azure_connection_string="DefaultEndpointsProtocol=https;AccountKey=k",
                             azure_sas_token="sv=1&sig=x"))
    source = pm.get("blob")  # read: the secrets are in its fields now
    assert source.azure_sas_token
    copy = clone_profile(source, "blob (copy)")
    for field in SENSITIVE_PROFILE_FIELDS:
        assert getattr(copy, field) == "", field
    assert source.azure_sas_token == "sv=1&sig=x"  # the source keeps its own
    assert copy.azure_container == "c" and copy.azure_account_name == "acct"


def test_happy_clone_profile_copies_every_non_secret_field():
    """Every field of the dataclass, set away from its default, is copied -
    a field added later is copied too unless it is a keyring field."""
    values = {}
    for field in dataclasses.fields(ConnectionProfile):
        if field.name.startswith("_"):
            continue
        default = getattr(ConnectionProfile(), field.name)
        if isinstance(default, bool):
            values[field.name] = not default
        elif isinstance(default, int):
            values[field.name] = default + 7
        else:
            values[field.name] = f"x-{field.name}"
    source = ConnectionProfile(**values)
    source._proxy_password_override = "typed-once"
    copy = clone_profile(source, "new")
    assert copy.name == "new" and source.name == "x-name"
    assert copy._proxy_password_override is None
    for name, value in values.items():
        if name == "name":
            continue
        expected = "" if name in SENSITIVE_PROFILE_FIELDS else value
        assert getattr(copy, name) == expected, name


def test_sad_cancel_creates_nothing(win, ring):
    names = win._profile_manager.list_names()
    entries = dict(ring.entries)

    def handle(dialog):
        dialog._profile_name.setText("would-be")
        dialog._password.setText("typed")
        QTest.mouseClick(_button(dialog, QDialogButtonBox.StandardButton.Cancel),
                         Qt.MouseButton.LeftButton)

    seen = clone_by_right_click(win, "alpha", handle)
    pump(0.2)
    assert seen == ["Clone Config…"], seen
    assert win._profile_manager.list_names() == names
    assert ring.entries == entries


def test_edge_clone_names_are_unique():
    assert clone_name("web", ["web"]) == "web (copy)"
    assert clone_name("web", ["web", "web (copy)"]) == "web (copy 2)"
    assert clone_name("web", ["web", "web (copy)", "web (copy 2)"]) == "web (copy 3)"


def test_happy_the_dialog_starts_with_a_free_name(win):
    from ui.connection_dialog import ConnectionDialog

    win._profile_manager.add(ConnectionProfile(name="alpha (copy)", host="x"))
    dialog = ConnectionDialog(win._profile_manager, parent=win,
                              clone_of=win._profile_manager.peek("alpha"))
    try:
        assert dialog._profile_name.text() == "alpha (copy 2)"
    finally:
        dialog.reject()
        dialog.deleteLater()


@pytest.mark.parametrize("taken", ["beta", "alpha"])
def test_sad_a_taken_name_is_refused_on_save_and_nothing_is_replaced(win, ring, taken):
    from ui.connection_dialog import ConnectionDialog

    pm = win._profile_manager
    before = dataclasses.asdict(pm.peek(taken))
    dialog = ConnectionDialog(pm, parent=win, clone_of=pm.peek("alpha"))
    try:
        dialog._profile_name.setText(taken)
        dialog._password.setText("other")
        dialog._save_profile()
        pump(0.2)
        assert dialog.is_clone
        assert any(kind == "warning" and "already exists" in text
                   for kind, text in win.messages), win.messages
        assert dataclasses.asdict(pm.peek(taken)) == before
        assert sorted(pm.list_names()) == ["alpha", "beta"]
        assert ring.value("alpha") == "alpha-secret"
        assert ring.value("beta") is None
    finally:
        dialog.reject()
        dialog.deleteLater()


def test_sad_a_taken_name_is_refused_on_connect_too(win, ring):
    """Connect would store the typed password under the name: under beta's."""
    from ui.connection_dialog import ConnectionDialog

    pm = win._profile_manager
    dialog = ConnectionDialog(pm, parent=win, clone_of=pm.peek("alpha"))
    try:
        dialog._profile_name.setText("beta")
        dialog._password.setText("typed")
        dialog._on_accept()
        pump(0.2)
        assert dialog.result_profile is None  # not accepted
        assert any("already exists" in text for _kind, text in win.messages)
        assert ring.value("beta") is None
    finally:
        dialog.reject()
        dialog.deleteLater()


def test_edge_after_the_first_save_the_form_edits_the_copy(win, ring):
    """Saved once, the copy is a profile: a second Save edits it (no
    "already exists" refusal of its own name), the source untouched."""
    from ui.connection_dialog import ConnectionDialog

    pm = win._profile_manager
    dialog = ConnectionDialog(pm, parent=win, clone_of=pm.peek("alpha"))
    try:
        dialog._profile_name.setText("delta")
        dialog._save_profile()
        assert wait_for(lambda: pm.peek("delta") is not None)
        assert not dialog.is_clone and not dialog._clone_note.isVisible()
        dialog._host.setText("delta.lab")
        dialog._save_profile()
        assert wait_for(lambda: pm.peek("delta").host == "delta.lab")
        assert pm.peek("alpha").host == "alpha.lab"
        assert not [t for k, t in win.messages if "already exists" in t]
    finally:
        dialog.reject()
        dialog.deleteLater()


def test_happy_connect_with_the_copy_saves_it_as_a_new_profile(win, ring, monkeypatch):
    """OK (Connect) in the clone dialog: the connection made with the copy,
    which is saved under its own name; alpha unchanged."""
    from core.local_fs import LocalFS

    before = dataclasses.asdict(win._profile_manager.peek("alpha"))
    monkeypatch.setattr(win, "_run_connect_async",
                        lambda profile, pw, kp, ok, fail: ok(LocalFS()) or True)
    monkeypatch.setattr(win, "_confirm_password_saved", lambda *a: None)

    def handle(dialog):
        dialog._profile_name.setText("epsilon")
        dialog._password.setText("eps")
        QTest.mouseClick(_button(dialog, QDialogButtonBox.StandardButton.Ok),
                         Qt.MouseButton.LeftButton)

    seen = clone_by_right_click(win, "alpha", handle)
    assert seen == ["Clone Config…"], seen
    assert wait_for(lambda: win._profile_manager.peek("epsilon") is not None)
    assert win._profile_manager.peek("epsilon").host == "alpha.lab"
    assert dataclasses.asdict(win._profile_manager.peek("alpha")) == before
    assert wait_for(lambda: ring.value("epsilon") == "eps")
    assert ring.value("alpha") == "alpha-secret"


def test_happy_the_keyboard_reaches_clone_in_the_quick_connect_list(win, monkeypatch):
    menu = _menu(win)
    opened = []
    monkeypatch.setattr(menu, "exec_profile_menu",
                        lambda sub, _pos: opened.append([a.text() for a in sub.actions()]))
    menu.setActiveAction(_entry(menu, "beta"))
    QTest.keyClick(menu, Qt.Key.Key_Menu)
    pump()
    assert opened and "Clone Config…" in opened[0]
    menu.close()


def test_happy_the_palette_has_clone_connection(win, monkeypatch):
    from PyQt6.QtWidgets import QInputDialog

    from ui import connection_dialog as CD
    from ui.command_palette import collect, open_palette

    entries = [e for e in collect(win) if e.label == "Clone Connection…"]
    assert entries and entries[0].path[0] == "File", [e.where() for e in entries]

    asked, opened = [], []
    monkeypatch.setattr(QInputDialog, "getItem", staticmethod(
        lambda *a, **k: (asked.append(a[3]) or "beta", True)))

    def fake_exec(self):
        opened.append((self.windowTitle(), self._profile_name.text(), self._host.text()))
        return CD.ConnectionDialog.DialogCode.Rejected

    monkeypatch.setattr(CD.ConnectionDialog, "exec", fake_exec)
    palette = open_palette(win, "")
    pump()
    QTest.keyClicks(palette.search, "Clone Connection")
    pump()
    entry = palette.current_entry()
    assert entry is not None and entry.label == "Clone Connection…", entry
    QTest.keyClick(palette.search, Qt.Key.Key_Return)
    assert wait_for(lambda: opened, 3)
    assert asked == [["alpha", "beta"]]
    assert opened == [("Clone Connection", "beta (copy)", "beta.lab")]
    assert sorted(win._profile_manager.list_names()) == ["alpha", "beta"]


def test_sad_clone_connection_without_profiles_says_so(win, monkeypatch):
    from PyQt6.QtWidgets import QInputDialog

    _reset(win)
    monkeypatch.setattr(QInputDialog, "getItem",
                        staticmethod(lambda *a, **k: pytest.fail("asked with nothing to clone")))
    win._clone_connection_chooser()
    assert "no saved connection" in win.statusBar().currentMessage()


def test_sad_clone_of_a_profile_deleted_meanwhile_opens_nothing(win, monkeypatch):
    from ui import connection_dialog as CD

    monkeypatch.setattr(CD.ConnectionDialog, "exec",
                        lambda self: pytest.fail("a dialog for a deleted profile"))
    gone = ConnectionProfile(name="gone", host="g")
    win._clone_connection_config(gone)
    assert "already deleted" in win.statusBar().currentMessage()


# == 2. Bookmarked connections ==================================================================


def _bookmarked(action) -> bool:
    return action.text().endswith("\t" + BOOKMARKED)


def _add(win, bookmark) -> None:
    assert win._bookmark_manager.add(bookmark)
    win._rebuild_bookmarks_menu()  # what every bookmark change in the window ends in


def test_happy_the_icon_appears_and_disappears_live_with_its_tooltip(win):
    menu = _menu(win)
    alpha = _entry(menu, "alpha")
    plain_icon = alpha.icon().cacheKey()
    assert not _bookmarked(alpha) and "Bookmarked" not in alpha.toolTip()

    first = Bookmark(name="Projects", path="~/projects", backend_name="ops@alpha.lab",
                     profile_name="alpha")
    _add(win, first)
    assert menu.isVisible()  # updated in place, the list stays open
    assert _bookmarked(alpha) and alpha.icon().cacheKey() != plain_icon
    assert "Bookmarked: ~/projects" in alpha.toolTip()
    _add(win, Bookmark(name="Web", path="/srv/www", backend_name="ops@alpha.lab",
                       profile_name="alpha"))
    assert "Bookmarked: ~/projects, /srv/www" in alpha.toolTip()
    # the security details stay in the tooltip
    assert "SSH" in alpha.toolTip() or "encrypted" in alpha.toolTip().lower()
    assert not _bookmarked(_entry(menu, "beta"))

    win._bookmark_manager.remove_nodes(list(win._bookmark_manager.tree()))
    win._rebuild_bookmarks_menu()
    assert not _bookmarked(alpha) and "Bookmarked" not in alpha.toolTip()
    assert alpha.text().replace("&", "").startswith("alpha")
    menu.close()


def test_happy_a_bookmark_removed_in_the_sidebar_updates_the_open_list(win):
    """The sidebar's own edits (its changed signal) reach the list too."""
    _add(win, Bookmark(name="Logs", path="/var/log", backend_name="u@beta.lab",
                       profile_name="beta"))
    menu = _menu(win)
    beta = _entry(menu, "beta")
    assert _bookmarked(beta)
    win._bookmark_manager.remove_nodes(list(win._bookmark_manager.tree()))
    win._bookmark_sidebar.changed.emit()
    assert not _bookmarked(beta)
    menu.close()


def test_happy_a_host_with_only_a_shell_bookmark(win):
    _add(win, Bookmark(name="beta: ~/src", path="~/src", backend_name="beta",
                       profile_name="beta", icon_name="terminal", kind=KIND_TERMINAL))
    _add(win, Bookmark(name="beta home", path="", backend_name="beta",
                       profile_name="beta", icon_name="terminal", kind=KIND_TERMINAL))
    menu = _menu(win)
    beta = _entry(menu, "beta")
    assert _bookmarked(beta)
    tip = beta.toolTip()
    assert "Shell bookmarks: ~/src, ~" in tip
    assert "Bookmarked:" not in tip  # no folder bookmark
    assert not _bookmarked(_entry(menu, "alpha"))
    menu.close()


def test_sad_no_icon_for_the_same_label_on_another_profile(win):
    """Matched by the profile a click connects through - never a label: a
    bookmark named "alpha" on alpha's address but connecting through beta
    marks beta; a host terminal bookmark on alpha's host and port, a local
    folder and a local shell mark nobody."""
    pm = win._profile_manager
    pm.add(ConnectionProfile(name="alpha ", protocol="sftp", host="alpha.lab",
                             port=2222, username="ops"))  # the same label, nearly
    _add(win, Bookmark(name="alpha", path="/data", backend_name="ops@alpha.lab",
                       profile_name="beta"))
    _add(win, Bookmark(name="alpha", path="", backend_name="", kind=KIND_TERMINAL,
                       host="alpha.lab", port=2222, username="ops"))
    _add(win, Bookmark(name="alpha", path="/tmp", backend_name="Local", profile_name="alpha"))
    _add(win, Bookmark(name="alpha", path="/tmp", backend_name="Local", kind=KIND_TERMINAL,
                       profile_name="local"))
    menu = _menu(win)
    assert not _bookmarked(_entry(menu, "alpha"))
    assert not _bookmarked(_entry(menu, "alpha "))
    assert _bookmarked(_entry(menu, "beta"))
    assert "/data" in _entry(menu, "beta").toolTip()
    menu.close()


def test_happy_recent_and_all_profiles_entries_both_marked(win):
    win._recent_profiles = ["alpha"]
    _add(win, Bookmark(name="P", path="/p", backend_name="ops@alpha.lab", profile_name="alpha"))
    menu = _menu(win)
    alphas = [a for a in menu.actions() if getattr(menu.profile_of(a), "name", "") == "alpha"]
    assert len(alphas) == 2 and all(_bookmarked(a) for a in alphas)
    menu.close()


def test_edge_a_bookmark_path_is_shown_never_read_as_markup(win):
    _add(win, Bookmark(name="x", path="/srv/<b>bold</b>", backend_name="ops@alpha.lab",
                       profile_name="alpha"))
    menu = _menu(win)
    tip = _entry(menu, "alpha").toolTip()
    assert "<b>bold" not in tip and "&lt;b&gt;bold" in tip
    menu.close()


def test_edge_many_bookmarks_are_counted_not_all_listed():
    from ui.quick_connect_menu import bookmark_lines

    marks = ProfileMarks(folders=tuple(f"/d{i}" for i in range(8)))
    (line,) = bookmark_lines(marks)
    assert line == "Bookmarked: /d0, /d1, /d2, /d3, /d4 (+3 more)"


def test_happy_bookmarks_by_profile_resolves_as_a_click_does():
    marks = bookmarks_by_profile([
        Bookmark(name="a", path="/x", backend_name="u@h", profile_name="p1"),
        Bookmark(name="b", path="", backend_name="p1", profile_name="p1", kind=KIND_TERMINAL),
        Bookmark(name="c", path="/y", backend_name="Local", profile_name="p2"),
        Bookmark(name="d", path="/z", backend_name="u@h", profile_name=""),
        Bookmark(name="e", path="search:1", backend_name="Smart Folder", profile_name="p3",
                 search={"q": "x"}),
    ])
    assert marks == {"p1": ProfileMarks(folders=("/x",), shells=("~",))}
    host = Bookmark(name="h", path="", kind=KIND_TERMINAL, host="h", port=22, username="u")
    from core.bookmarks import _normalise_kind

    _normalise_kind(host)
    assert host.profile_name and bookmark_profile_name(host) is None
    assert bookmark_profile_name(Bookmark(name="l", path="", kind=KIND_TERMINAL,
                                          profile_name="local")) is None
    assert bookmark_profile_name(Bookmark(name="f", path="/a", kind=KIND_FOLDER,
                                          backend_name="u@h", profile_name="p")) == "p"


def test_happy_the_bookmark_icon_reads_in_every_theme(win):
    """The bookmark icon on a Quick Connect entry keeps 3:1 against the
    menu (WCAG 1.4.11) in every theme: the menu entry's background measured
    on its pixels, the stroke as the icon provider draws it now."""
    from ui import themes
    from ui.themes import contrast_ratio

    _add(win, Bookmark(name="P", path="/p", backend_name="ops@alpha.lab", profile_name="alpha"))
    failures = []
    try:
        for theme in [t for t, _label in themes.THEME_CHOICES if t != "modern"]:
            win._apply_theme(theme)
            pump(0.05)
            menu = _menu(win)
            action = _entry(menu, "alpha")
            image = menu.grab(menu.actionGeometry(action)).toImage()
            from collections import Counter

            counts = Counter()
            for x in range(image.width()):
                for y in range(image.height()):
                    counts[image.pixelColor(x, y).name()] += 1
            background = counts.most_common(1)[0][0]
            # The bookmark's stroke: the icon's colour as drawn now.
            from ui.icon_provider import stroke_colour

            stroke = stroke_colour("bookmark")
            if stroke == "#000000":  # drawn in the text colour
                stroke = menu.palette().color(menu.foregroundRole()).name()
            ratio = contrast_ratio(stroke, background)
            if ratio < 3.0:
                failures.append((theme, stroke, background, round(ratio, 2)))
            menu.close()
            menu.deleteLater()
    finally:
        win._apply_theme(themes.DEFAULT_THEME)
    assert not failures, failures
