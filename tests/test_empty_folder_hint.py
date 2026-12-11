"""What an empty folder offers (ui.pane_hints.EmptyFolderHint).

The user asked why an empty folder offered "Connect to a server" (UX audit
of 2026-11-26, L7, put it into every empty list). An empty folder now says
"This folder is empty." and offers what fits there:

* *New Folder* (F7) - the right-click menu's handler, unless the connection
  declares it has no folders to make;
* *Paste* (Ctrl+V) - only while a Cut or Copy waits, live with the app's
  buffer and the system clipboard;
* that files can be dragged in from the other pane;
* *Connect to a server…* only in a pane on this computer while no
  connection is saved (the very first start) - read from the profiles the
  window has loaded, never from disk or a server.

Two kinds of "no" (review of empty-hint, F1):

* *declared* by the backend (``can_create`` / ``can_mkdir``): certain, so
  the hint offers nothing and the menu, F7, New File and Ctrl+V refuse with
  the reason;
* *probed* on this computer's disk (``os.access``): advice. The hint greys
  New Folder / Paste out with the reason, the menu says it - but every
  operation still runs and reports its own error, since the answer may be
  stale (a chmod or remount since). It is checked again on focus and on
  watcher reports.

Every modal dialog is answered in these tests and the transfer queue is
drained before the window closes: a broken guard fails a test, it never
leaves a dialog open (review F5: "Transfers running… Quit anyway?").
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QEvent, Qt  # noqa: E402
from PyQt6.QtGui import QAction  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QDialog, QInputDialog, QMessageBox  # noqa: E402

APP = QApplication.instance() or QApplication([])


def pump(seconds: float = 0.2) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.01)


def wait_for(check, seconds: float = 5.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if check():
            return True
        time.sleep(0.01)
    return check()


def _no_modal_dialogs(monkeypatch) -> list:
    """Every modal dialog answers at once (and is noted): a test that
    reaches one fails on its assertions instead of hanging."""
    seen: list = []
    yes, ok = QMessageBox.StandardButton.Yes, QMessageBox.StandardButton.Ok

    def answer(value):
        def run(*args, **_kwargs):
            seen.append(args)
            return value
        return run

    for name in ("question", "warning", "information", "critical"):
        monkeypatch.setattr(QMessageBox, name,
                            staticmethod(answer(yes if name == "question" else ok)))
    monkeypatch.setattr(QMessageBox, "exec", lambda self: seen.append(self) or yes)
    monkeypatch.setattr(QDialog, "exec", lambda self: seen.append(self) or 0)
    monkeypatch.setattr(QInputDialog, "getText", staticmethod(answer(("", False))))
    return seen


@pytest.fixture
def window(tmp_path, monkeypatch):
    from core import open_limits as OL
    from ui.cut_clipboard import cut_clipboard
    from ui.main_window import MainWindow

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    # Profiles of this test only: none saved yet.
    monkeypatch.setattr("core.profiles.PROFILES_FILE", tmp_path / "profiles.json")
    _no_modal_dialogs(monkeypatch)
    folder = tmp_path / "data"
    folder.mkdir()
    (folder / "notes.txt").write_text("hello\n")
    (folder / "empty").mkdir()
    win = MainWindow()
    win._reconnect_timer.stop()
    win.show()
    # No profile is saved in a test home: this is the very first start.
    assert win._profile_manager.list_names() == []
    yield win
    cut_clipboard().clear()
    # Nothing left in the transfer queue to ask about at close.
    manager = win._transfer_manager
    manager.cancel_all()
    wait_for(lambda: manager.unfinished() == 0, 5.0)
    win._quit_with_transfers = True
    win.close()
    win.deleteLater()
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def _save_profile(window, name: str = "office") -> None:
    from core.profiles import ConnectionProfile

    window._profile_manager.add(ConnectionProfile(name=name, protocol="sftp",
                                                  host="192.0.2.10"))
    assert window._profile_manager.list_names() == [name]


def _empty(pane, path) -> object:
    pane.navigate(str(path))
    pump()
    hint = pane._empty_hint
    assert hint.label.isVisible()
    return hint


def _spy_paste(pane) -> list:
    """Paste reaches the pane's signal; the window's real transfer is not
    started (the test's own receiver keeps can_paste() True)."""
    pasted: list = []
    pane.paste_requested.disconnect()
    pane.paste_requested.connect(lambda: pasted.append(True))
    return pasted


def _cut_notes(pane, tmp_path) -> None:
    from ui.cut_clipboard import cut_clipboard

    cut_clipboard().cut(pane, pane._backend, str(tmp_path / "data"),
                        [str(tmp_path / "data" / "notes.txt")])
    pump(0.05)


def _menu_entry(pane, command: str):
    menu = pane._build_context_menu()
    return next((a for a in menu.actions() if a.property("axCommand") == command), None)


def _asking(monkeypatch, answer=("made-here", True)) -> list:
    asked: list = []

    def get_text(*args, **_kwargs):
        asked.append(args[1:3])
        return answer

    monkeypatch.setattr(QInputDialog, "getText", staticmethod(get_text))
    return asked


# --- an empty local folder --------------------------------------------------------------


def test_happy_an_empty_local_folder_offers_new_folder_and_no_connect_link(
        window, tmp_path, monkeypatch):
    _save_profile(window)
    pane = window._active_pane
    hint = _empty(pane, tmp_path / "data" / "empty")
    text = hint.label.text()
    assert hint.offers() == ["new-folder"]
    assert "This folder is empty." in text
    assert "<a href='new-folder'>New Folder</a> (F7)" in text
    assert "Or drag files here from the other pane." in text
    assert "Connect to a server" not in text and "href='connect'" not in text
    assert "href='paste'" not in text  # nothing waits to be pasted

    # The link runs the menu's own New Folder: its dialog, its backend call.
    asked = _asking(monkeypatch)
    hint.label.linkActivated.emit("new-folder")
    assert asked == [("New Folder", "Folder name:")]
    assert wait_for(lambda: (tmp_path / "data" / "empty" / "made-here").is_dir())
    assert wait_for(lambda: not hint.label.isVisible())  # not empty any more


def test_happy_the_hint_shows_the_keys_of_the_right_click_menu(window, tmp_path):
    from ui.file_pane import CONTEXT_COMMANDS

    pane = window._active_pane
    hint = _empty(pane, tmp_path / "data" / "empty")
    _cut_notes(pane, tmp_path)
    text = hint.label.text()
    assert f"New Folder</a> ({CONTEXT_COMMANDS['new-folder'][1]})" in text
    assert f"Paste</a> ({CONTEXT_COMMANDS['paste'][1]})" in text
    connect = window.findChild(QAction, "axConnectionManagerAction")
    assert f"server…</a> ({connect.shortcut().toString()})" in text


# --- Paste comes and goes with the clipboard ------------------------------------------------


def test_happy_paste_appears_and_disappears_with_a_cut(window, tmp_path):
    from ui.cut_clipboard import cut_clipboard

    pane = window._active_pane
    hint = _empty(pane, tmp_path / "data" / "empty")
    pasted = _spy_paste(pane)
    assert "paste" not in hint.offers()
    _cut_notes(pane, tmp_path)
    assert "paste" in hint.offers() and "href='paste'" in hint.label.text()

    hint.label.linkActivated.emit("paste")
    assert pasted == [True]  # the pane's own Paste (paste_cut)

    cut_clipboard().clear()
    pump(0.05)
    assert "paste" not in hint.offers() and "href='paste'" not in hint.label.text()


def test_happy_paste_of_a_copy_goes_when_the_system_clipboard_changes(window, tmp_path):
    from ui.cut_clipboard import cut_clipboard

    pane = window._active_pane
    hint = _empty(pane, tmp_path / "data" / "empty")
    path = str(tmp_path / "data" / "notes.txt")
    APP.clipboard().setText(path)
    cut_clipboard().copy(pane, pane._backend, str(tmp_path / "data"), [path], clip_text=path)
    pump(0.05)
    assert "href='paste'" in hint.label.text()
    # Something else is copied, in axross or another program: the pending
    # Copy ends, and Paste goes from the hint without a click anywhere.
    APP.clipboard().setText("something else")
    assert wait_for(lambda: "href='paste'" not in hint.label.text(), 2.0)
    assert "paste" not in hint.offers()


# --- a folder that looks read-only: advice, never a refusal -----------------------------------


class _Access:
    """``os.access`` for ui.pane_hints with *folder* not writable while
    :attr:`locked` (also when the tests run as root: chmod does not stop
    root). Records the keyword arguments of each call."""

    def __init__(self, monkeypatch, folder: Path) -> None:
        from ui import pane_hints

        self.folder = str(folder)
        self.locked = True
        self.calls: list = []
        self.threads: list = []
        self._real = os.access
        monkeypatch.setattr(pane_hints.os, "access", self)

    def __call__(self, path, mode, *args, **kwargs):
        self.calls.append((os.fspath(path), mode, kwargs))
        self.threads.append(threading.current_thread().name)
        if self.locked and os.fspath(path) == self.folder and mode & os.W_OK:
            return False
        return self._real(path, mode, *args, **kwargs)


def test_sad_a_folder_that_looks_read_only_greys_out_with_the_reason(
        window, tmp_path, monkeypatch):
    folder = tmp_path / "data" / "empty"
    _Access(monkeypatch, folder)
    _save_profile(window)
    pane = window._active_pane
    _cut_notes(pane, tmp_path)
    hint = _empty(pane, folder)
    assert not pane.folder_looks_writable() and pane.can_create_here()
    assert hint.offers() == []  # no live link
    text = hint.label.text()
    assert "This folder is empty." in text and "href=" not in text
    assert "New Folder" in text and "Paste" in text  # shown, greyed
    assert "looks read-only" in text and "F5 checks again" in text
    assert "drag files" not in text
    # The menu says so but keeps them: the answer may be stale.
    for command in ("new-folder", "new-file", "paste"):
        entry = _menu_entry(pane, command)
        assert entry.isEnabled(), command
        assert "looks read-only" in entry.toolTip(), command


def test_happy_a_stale_read_only_answer_never_blocks_an_operation(
        window, tmp_path, monkeypatch):
    """The folder became writable after the listing (chmod, remount): F7,
    New File and Ctrl+V still run - the operation itself reports."""
    folder = tmp_path / "data" / "empty"
    _Access(monkeypatch, folder)
    pane = window._active_pane
    _empty(pane, folder)
    assert not pane.folder_looks_writable()
    asked = _asking(monkeypatch, ("made-anyway", True))
    pane._table.setFocus()
    QTest.keyClick(pane._table, Qt.Key.Key_F7)
    assert asked == [("New Folder", "Folder name:")]
    assert wait_for(lambda: (folder / "made-anyway").is_dir())

    pane.navigate(str(folder))
    pump()
    asked.clear()
    pane._create_empty_file()
    assert asked == [("New File", "File name:")]

    pasted = _spy_paste(pane)
    _cut_notes(pane, tmp_path)
    assert pane.paste_cut() is True and pasted == [True]


def test_happy_writability_is_checked_again_on_focus_and_watcher_reports(
        window, tmp_path, monkeypatch):
    folder = tmp_path / "data" / "empty"
    access = _Access(monkeypatch, folder)
    pane = window._active_pane
    hint = _empty(pane, folder)
    assert "new-folder" not in hint.offers()

    access.locked = False  # chmod u+w in a terminal
    pane._probed_at = 0.0
    window.activateWindow()
    pane._path_edit.setFocus()
    pump(0.05)
    pane._table.setFocus()
    assert wait_for(lambda: "new-folder" in hint.offers(), 3.0)
    assert pane.folder_looks_writable()
    # What the user sees follows: the live link, the advice gone.
    assert wait_for(lambda: "href='new-folder'" in hint.label.text(), 2.0)
    assert "looks read-only" not in hint.label.text()

    access.locked = True  # and back, seen through a watcher report
    pane._probed_at = 0.0
    pane._on_watch_event_signal()
    assert wait_for(lambda: "new-folder" not in hint.offers(), 3.0)
    assert wait_for(lambda: "looks read-only" in hint.label.text(), 2.0)
    assert "href='new-folder'" not in hint.label.text()
    # Both checks ran off the GUI thread.
    assert len(access.threads) >= 2
    assert all(t != threading.main_thread().name for t in access.threads[-2:])


def test_edge_a_check_for_another_folder_is_dropped(window, tmp_path):
    pane = window._active_pane
    _empty(pane, tmp_path / "data" / "empty")
    pane._on_writable_probed(pane._backend, str(tmp_path / "data"), False)
    assert pane.folder_looks_writable()
    pane._on_writable_probed(object(), pane._current_path, False)
    assert pane.folder_looks_writable()


def test_edge_folder_looks_writable_uses_effective_ids_and_x_ok(tmp_path, monkeypatch):
    from core.local_fs import LocalFS
    from ui import pane_hints

    access = _Access(monkeypatch, tmp_path / "elsewhere")
    assert pane_hints.folder_looks_writable(LocalFS(), str(tmp_path)) is True
    path, mode, kwargs = access.calls[-1]
    assert mode == os.W_OK | os.X_OK
    assert kwargs == ({"effective_ids": True} if pane_hints.EFFECTIVE_IDS else {})
    if sys.platform.startswith("linux"):
        assert pane_hints.EFFECTIVE_IDS


def _permissions_bypassed() -> bool:
    """Whether this process passes permission checks anyway: root with
    CAP_DAC_OVERRIDE (a real root; a sandbox's uid 0 may lack it)."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("CapEff:"):
                return bool(int(line.split()[1], 16) & (1 << 1))  # CAP_DAC_OVERRIDE
    except (OSError, ValueError):
        pass
    return True


@pytest.mark.skipif(_permissions_bypassed(),
                    reason="root with CAP_DAC_OVERRIDE may search and write any folder: "
                           "os.access (effective ids) rightly says writable, and mkdir works")
def test_sad_a_folder_without_x_does_not_look_writable(tmp_path):
    """``-w-`` without ``x``: no entry can be made - for a user whose
    permissions are checked (W_OK and X_OK, effective ids)."""
    from core.local_fs import LocalFS
    from ui.pane_hints import folder_looks_writable

    folder = tmp_path / "wx"
    folder.mkdir()
    folder.chmod(0o600)
    try:
        assert folder_looks_writable(LocalFS(), str(folder)) is False
    finally:
        folder.chmod(0o700)
    assert folder_looks_writable(LocalFS(), str(folder)) is True


def test_edge_in_doubt_a_folder_looks_writable(tmp_path, monkeypatch):
    from core.local_fs import LocalFS
    from ui import pane_hints

    def broken(*_a, **_k):
        raise OSError("no answer")

    monkeypatch.setattr(pane_hints.os, "access", broken)
    assert pane_hints.folder_looks_writable(LocalFS(), str(tmp_path)) is True


def test_edge_folder_looks_writable_never_asks_a_connection():
    """Off the GUI thread or not: a connection's folder is not probed - no
    call on the backend at all."""
    from ui.pane_hints import declared_create, folder_looks_writable, probe_in_background

    class Silent:
        def __getattr__(self, name):
            raise AssertionError(f"the backend was asked: {name}")

    assert folder_looks_writable(Silent(), "/srv/share") is True
    assert declared_create(Silent()) == (True, True)
    assert probe_in_background(Silent(), "/srv/share", lambda _a: None) is False


# --- a connection that declares it creates nothing ------------------------------------------


def _ram_named(name: str):
    """A RamFS under a registered backend's class name: the registry's
    capabilities for that name apply (caps_for_backend goes by name)."""
    from core.ram_fs import RamFsSession

    return type(name, (RamFsSession,), {})()


def test_sad_a_connection_that_creates_nothing_refuses_with_the_reason(
        window, tmp_path, monkeypatch):
    from core.capability_contracts import caps_for_backend

    backend = _ram_named("GopherSession")
    assert caps_for_backend(backend).can_create is False
    backend.mkdir("/void")
    pane = window._add_pane_to_splitter(window._root_splitter, backend)
    hint = _empty(pane, "/void")
    assert not pane.can_create_here() and not pane.can_mkdir_here()
    assert hint.offers() == []
    text = hint.label.text()
    assert "href=" not in text and "drag files" not in text and "New Folder" not in text
    # Menu: New Folder, New File and a pending Paste greyed out with the
    # reason (Paste is shown, not hidden).
    from ui.cut_clipboard import cut_clipboard

    cut_clipboard().cut(window._active_pane, window._active_pane._backend,
                        str(tmp_path / "data"), [str(tmp_path / "data" / "notes.txt")])
    pump(0.05)
    for command in ("new-folder", "new-file", "paste"):
        entry = _menu_entry(pane, command)
        assert entry is not None and not entry.isEnabled(), command
        assert "creates nothing" in entry.toolTip(), command
    # F7, New File and Ctrl+V refuse and say why.
    asked = _asking(monkeypatch)
    pane._create_folder()
    pane._create_empty_file()
    assert asked == [] and not backend.exists("/void/made-here")
    pasted = _spy_paste(pane)
    pane._status.setText("")
    assert pane.paste_cut() is False and pasted == []
    assert "creates nothing" in pane._status.text()  # Ctrl+V's own answer


def test_sad_a_connection_without_folders_offers_files_but_no_new_folder(
        window, monkeypatch):
    """NNTP, TFTP: mkdir only raises, a file is posted / uploaded."""
    backend = _ram_named("TftpSession")
    backend.mkdir("/boot")
    pane = window._add_pane_to_splitter(window._root_splitter, backend)
    hint = _empty(pane, "/boot")
    assert pane.can_create_here() and not pane.can_mkdir_here()
    assert hint.offers() == []
    assert "Or drag files here from the other pane." in hint.label.text()
    entry = _menu_entry(pane, "new-folder")
    assert not entry.isEnabled() and "no folders" in entry.toolTip()
    assert _menu_entry(pane, "new-file").isEnabled()
    asked = _asking(monkeypatch)
    pane._create_folder()
    assert asked == []


def test_happy_a_new_connection_starts_without_the_old_refusal(window):
    """A pane that moves from a connection that creates nothing to another
    one refuses nothing of the new one while its first listing loads."""
    from core.ram_fs import RamFsSession

    gopher = _ram_named("GopherSession")
    gopher.mkdir("/void")
    pane = window._add_pane_to_splitter(window._root_splitter, gopher)
    _empty(pane, "/void")
    assert not pane.can_create_here()
    pane.set_backend(RamFsSession(), "/")
    assert pane.can_create_here() and pane.can_mkdir_here() and pane.folder_looks_writable()


def test_happy_a_writable_folder_keeps_new_folder_in_the_menu(window, tmp_path):
    pane = window._active_pane
    _empty(pane, tmp_path / "data" / "empty")
    entry = _menu_entry(pane, "new-folder")
    assert pane.can_create_here() and entry.isEnabled()
    assert "read-only" not in entry.toolTip()


# --- the connect link: the very first start only ------------------------------------------------


def test_happy_the_first_start_offers_to_connect(window, tmp_path):
    pane = window._active_pane
    hint = _empty(pane, tmp_path / "data" / "empty")
    assert hint.offers() == ["new-folder", "connect"]
    assert "Connect to a server…" in hint.label.text()
    action = window.findChild(QAction, "axConnectionManagerAction")
    opened = []
    action.triggered.disconnect()  # (its dialog is modal)
    action.triggered.connect(lambda *_a: opened.append(True))
    hint.label.linkActivated.emit("connect")  # the File menu's own action
    assert opened == [True]


def test_sad_saved_connections_take_the_connect_link_away(window, tmp_path):
    pane = window._active_pane
    hint = _empty(pane, tmp_path / "data" / "empty")
    assert "connect" in hint.offers()
    _save_profile(window)
    # Back from the Connection Manager: the pane's focus looks again.
    window.activateWindow()
    pane._path_edit.setFocus()
    pump(0.05)
    pane._table.setFocus()
    assert wait_for(lambda: "href='connect'" not in hint.label.text(), 2.0)
    assert "connect" not in hint.offers()


def test_edge_the_connect_rule_reads_no_file(window, tmp_path, monkeypatch):
    """The first-start rule takes the profiles the window loaded: no read of
    profiles.json, nothing that could hold the GUI thread."""
    from core import profiles as P

    def no_read(*_a, **_k):
        raise AssertionError("profiles read again")

    monkeypatch.setattr(P.ProfileManager, "_read_file", staticmethod(no_read))
    monkeypatch.setattr(P.ProfileManager, "load", no_read)
    monkeypatch.setattr(P.ProfileManager, "_merge_from_disk", no_read)
    pane = window._active_pane
    started = time.monotonic()
    hint = _empty(pane, tmp_path / "data" / "empty")
    for _ in range(50):
        hint.update()
    assert "connect" in hint.offers()
    assert time.monotonic() - started < 2.0


def test_edge_a_focus_change_elsewhere_leaves_this_hint_alone(window, tmp_path, monkeypatch):
    """Only the pane whose state changed renders its hint again (review F4:
    every focus change re-rendered every hint)."""
    pane = window._active_pane
    hint = _empty(pane, tmp_path / "data" / "empty")
    from core.ram_fs import RamFsSession

    other = window._add_pane_to_splitter(window._root_splitter, RamFsSession())
    pump()
    calls = []
    real = hint._text
    monkeypatch.setattr(hint, "_text", lambda *a: calls.append(a) or real(*a))
    window.activateWindow()
    other._table.setFocus()
    other._path_edit.setFocus()
    other._table.setFocus()
    pump(0.1)
    assert calls == []
    pane._table.setFocus()  # its own pane: looked at again
    assert wait_for(lambda: calls != [], 2.0)


def test_happy_a_remote_empty_folder_offers_new_folder_but_no_connect_link(
        window, monkeypatch):
    """A connection's empty folder: New Folder (through that connection),
    no connect link - also on the very first start."""
    from core.ram_fs import RamFsSession

    backend = RamFsSession()
    backend.mkdir("/inbox")
    pane = window._add_pane_to_splitter(window._root_splitter, backend)
    hint = _empty(pane, "/inbox")
    assert window._profile_manager.list_names() == []
    assert hint.offers() == ["new-folder"]
    assert "href='connect'" not in hint.label.text()
    _asking(monkeypatch, ("sub", True))
    hint.label.linkActivated.emit("new-folder")
    assert wait_for(lambda: backend.is_dir("/inbox/sub"))


def test_sad_a_folder_with_entries_shows_no_hint(window, tmp_path):
    pane = window._active_pane
    pane.navigate(str(tmp_path / "data"))
    pump()
    assert not pane._empty_hint.label.isVisible()


# --- escaped text, keyboard ---------------------------------------------------------------------


def test_edge_translated_texts_are_escaped(window, tmp_path, monkeypatch):
    from ui import pane_hints

    monkeypatch.setattr(pane_hints, "tr",
                        lambda text: "<b>x</b><img src='/dev/zero'>" if "empty" in text else text)
    pane = window._active_pane
    hint = _empty(pane, tmp_path / "data" / "empty")
    hint.update()
    text = hint.label.text()
    assert "<img" not in text and "&lt;img src='/dev/zero'&gt;" in text


def test_happy_the_links_are_reached_by_keyboard(window, tmp_path, monkeypatch):
    """From the file list the printed keys do what the links do (Tab there
    switches panes) - the label's tooltip says so; on the label itself Tab
    and Enter go through the links."""
    pane = window._active_pane
    hint = _empty(pane, tmp_path / "data" / "empty")
    label = hint.label
    tip = label.toolTip()
    assert "From the file list" in tip and "F7: New Folder" in tip
    assert "Connection Manager" in tip
    assert label.accessibleDescription() == tip
    # F7 in the list: the New Folder of the link.
    asked = _asking(monkeypatch, ("", False))
    pane._table.setFocus()
    QTest.keyClick(pane._table, Qt.Key.Key_F7)
    assert asked == [("New Folder", "Folder name:")]
    # On the label: Tab, Enter through the links.
    assert label.textInteractionFlags() & Qt.TextInteractionFlag.LinksAccessibleByKeyboard
    activated = []
    label.linkActivated.disconnect()
    label.linkActivated.connect(activated.append)
    label.setFocus()
    pump(0.05)
    for _ in range(2):
        QTest.keyClick(label, Qt.Key.Key_Tab)
        QTest.keyClick(label, Qt.Key.Key_Return)
    assert activated == ["new-folder", "connect"]


# --- review confirmation: stamps, a hung recheck, the limits, "unsure means allowed" -----------


class _Gate:
    """``os.access`` for ui.pane_hints whose rechecks (the probe threads)
    wait for :attr:`release` and answer :attr:`answer`; the listing's own
    check answers writable at once."""

    def __init__(self, monkeypatch) -> None:
        from ui import pane_hints

        self.release = threading.Event()
        self.answer = False
        self.started = 0
        self._real = os.access
        monkeypatch.setattr(pane_hints.os, "access", self)

    def __call__(self, path, mode, *args, **kwargs):
        if threading.current_thread().name == "axross-writable-probe":
            self.started += 1
            self.release.wait(10)
            return self.answer
        return self._real(path, mode, *args, **kwargs)


def test_sad_an_older_recheck_never_undoes_a_fresher_listing(window, tmp_path, monkeypatch):
    """N1: a recheck that read "read-only" before a chmod answers after the
    F5 that saw the folder writable: the F5 stands."""
    folder = tmp_path / "data" / "empty"
    gate = _Gate(monkeypatch)
    pane = window._active_pane
    hint = _empty(pane, folder)
    assert pane.folder_looks_writable()
    pane._probed_at = 0.0
    pane.recheck_writable()  # it reads "read-only" now ...
    assert wait_for(lambda: gate.started == 1, 2.0)
    pane.navigate(str(folder))  # ... chmod u+w, F5: writable
    pump()
    gate.release.set()  # the old answer arrives late
    assert wait_for(lambda: not pane._probing, 3.0)
    pump(0.1)
    assert pane.folder_looks_writable()
    assert "href='new-folder'" in hint.label.text()


def test_sad_an_older_listing_never_undoes_a_fresher_recheck(window, tmp_path):
    pane = window._active_pane
    _empty(pane, tmp_path / "data" / "empty")
    # A slow F5 that checked before a recheck answers after it.
    path, items = pane._fetch_listing(pane._current_path)
    assert items.writable is True
    later = next(pane._writable_stamps)  # a recheck that started after it
    pane._on_writable_probed(pane._backend, path, False, later)
    assert not pane.folder_looks_writable()
    pane._apply_listing(path, items, "keep")
    assert not pane.folder_looks_writable()  # the recheck started later
    # A listing that checked later is taken.
    path, items = pane._fetch_listing(pane._current_path)
    pane._apply_listing(path, items, "keep")
    assert pane.folder_looks_writable()
    stamp = pane._writable_applied
    pane._on_writable_probed(pane._backend, pane._current_path, False, stamp + 5)
    assert not pane.folder_looks_writable()
    pane._on_writable_probed(pane._backend, pane._current_path, True, stamp + 1)
    assert not pane.folder_looks_writable()  # older than the one taken


def test_happy_rechecks_are_limited_to_one_a_second(window, tmp_path, monkeypatch):
    from ui import pane_hints

    pane = window._active_pane
    _empty(pane, tmp_path / "data" / "empty")
    started = []

    def probe(_backend, path, done):  # answers at once: none left running
        started.append(path)
        done(True)
        return True

    monkeypatch.setattr(pane_hints, "probe_in_background", probe)
    pane._probed_at = 0.0
    for _ in range(10):
        pane.recheck_writable()
        pump(0.01)
        assert not pane._probing  # (so only the once-a-second limit holds them)
    assert len(started) == 1
    pane._probed_at -= 1.5  # a second later
    pane.recheck_writable()
    assert len(started) == 2


def test_happy_one_recheck_at_a_time_per_folder_and_a_hung_one_gives_way(
        window, tmp_path, monkeypatch):
    """N2: while a recheck runs, no second one for the same folder; one that
    hangs past PROBE_TIMEOUT_S, or one for a folder the pane has left, does
    not stop the next."""
    gate = _Gate(monkeypatch)
    pane = window._active_pane
    _empty(pane, tmp_path / "data" / "empty")
    try:
        pane._probed_at = 0.0
        pane.recheck_writable()
        assert wait_for(lambda: gate.started == 1, 2.0)
        pane._probed_at = 0.0
        pane.recheck_writable()  # the same folder, still running: none
        pump(0.1)
        assert gate.started == 1
        # It hangs: past the timeout a new one starts.
        pane._probe_started -= pane.PROBE_TIMEOUT_S + 1
        pane._probed_at = 0.0
        pane.recheck_writable()
        assert wait_for(lambda: gate.started == 2, 2.0)
        # Another folder: a recheck there at once.
        (tmp_path / "data" / "other").mkdir()
        _empty(pane, tmp_path / "data" / "other")
        pane._probed_at = 0.0
        pane.recheck_writable()
        assert wait_for(lambda: gate.started == 3, 2.0)
    finally:
        gate.release.set()
    assert wait_for(lambda: not pane._probing, 3.0)


def test_sad_hung_rechecks_keep_the_threads_bounded(tmp_path, monkeypatch):
    from core.local_fs import LocalFS
    from ui import pane_hints

    gate = _Gate(monkeypatch)
    answers = []
    try:
        started = [pane_hints.probe_in_background(LocalFS(), str(tmp_path), answers.append)
                   for _ in range(pane_hints.MAX_PROBES + 3)]
        assert started.count(True) == pane_hints.MAX_PROBES
        assert wait_for(lambda: gate.started == pane_hints.MAX_PROBES, 2.0)
    finally:
        gate.release.set()
    assert wait_for(lambda: len(answers) == pane_hints.MAX_PROBES, 3.0)
    # The slots are free again.
    assert pane_hints.probe_in_background(LocalFS(), str(tmp_path), answers.append)
    assert wait_for(lambda: len(answers) == pane_hints.MAX_PROBES + 1, 3.0)


def test_sad_an_unknown_capability_never_blocks_creating(window, monkeypatch):
    """N3: a capability lookup that fails means "allowed" - New Folder, New
    File and Paste stay; the operation reports if it cannot."""
    import core.capability_contracts as CC
    from core.ram_fs import RamFsSession
    from ui.pane_hints import declared_create

    def broken(_backend):
        raise RuntimeError("registry not readable")

    monkeypatch.setattr(CC, "caps_for_backend", broken)
    assert declared_create(RamFsSession()) == (True, True)
    backend = RamFsSession()
    backend.mkdir("/in")
    pane = window._add_pane_to_splitter(window._root_splitter, backend)
    hint = _empty(pane, "/in")
    assert pane.can_create_here() and pane.can_mkdir_here()
    assert hint.offers() == ["new-folder"]
    for command in ("new-folder", "new-file"):
        assert _menu_entry(pane, command).isEnabled(), command
    asked = _asking(monkeypatch, ("", False))
    pane._create_folder()
    assert asked == [("New Folder", "Folder name:")]
