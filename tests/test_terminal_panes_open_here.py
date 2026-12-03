"""Terminals open as panes among the file panes (the user: "a terminal
should get a pane next to the files, not only the log area at the bottom -
then terminals can really be used, several of them").

* Open Terminal Here (a file pane's right-click) opens a new Terminal Pane
  beside the pane, in its folder: a local shell, or a shell on an SSH
  pane's own transport that cds there. Settings > Terminal can send it to
  the Terminal Panel (the dock) as before.
* Open Terminal (toolbar ``>_``, Pane / View menus, Ctrl+Shift+T) opens a
  Terminal Pane for the focused pane - a file pane's folder and connection,
  a terminal pane's shell again, a local shell at home when nothing fits.
* Several side by side; the workspace shares its room evenly when one
  opens and when one closes.
* The title says shell, folder and history mode and never widens the pane.
* The layout keeps them: fresh shells in their folders, nothing replayed.
* The Shell History choice applies to them as to every shell.
* Nothing waits on the GUI thread: a slow server's shell opens in the
  background.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6 import sip  # noqa: E402
from PyQt6.QtCore import QCoreApplication, QEvent, Qt  # noqa: E402
from PyQt6.QtWidgets import QApplication, QSplitter, QToolBar  # noqa: E402

from core import shell_history as SH  # noqa: E402
from core import terminal_here as TH  # noqa: E402
from core.profiles import ConnectionProfile  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402

APP = QApplication.instance() or QApplication([])
HAS_PROC = Path("/proc/self/cwd").exists()
needs_proc = pytest.mark.skipif(not HAS_PROC, reason="needs /proc to read a shell's folder")


# -- fakes -----------------------------------------------------------------------------------------


class FakeChannel:
    def __init__(self, delay: float = 0.0) -> None:
        self.sent: list[bytes] = []
        self.closed = False
        self._delay = delay

    def get_pty(self, **_kw) -> None:
        time.sleep(self._delay)

    def invoke_shell(self) -> None:
        time.sleep(self._delay)

    def sendall(self, data) -> None:
        self.sent.append(bytes(data))

    def recv_ready(self) -> bool:
        return False

    def recv(self, _n) -> bytes:
        return b""

    def resize_pty(self, **_kw) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class FakeTransport:
    """paramiko's Transport as far as a shell needs it; *delay*: a slow
    server (each of the three round trips takes that long)."""

    def __init__(self, delay: float = 0.0) -> None:
        self.channels: list[FakeChannel] = []
        self.delay = delay
        self.threads: list[str] = []

    def is_active(self) -> bool:
        return True

    def open_session(self) -> FakeChannel:
        self.threads.append(threading.current_thread().name)
        time.sleep(self.delay)
        channel = FakeChannel(self.delay)
        self.channels.append(channel)
        return channel


class SshLikeRam(RamFsSession):
    """A RamFS with an SSH transport, as SSHSession / SCPSession carry."""

    def __init__(self, transport: FakeTransport, name: str = "alice@lab") -> None:
        super().__init__(label="ssh-like")
        self._fake_transport = transport
        self._fake_name = name

    @property
    def transport(self) -> FakeTransport:
        return self._fake_transport

    @property
    def name(self) -> str:
        return self._fake_name


# -- helpers ---------------------------------------------------------------------------------------


def pump(seconds: float = 0.05) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.01)
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)


def until(predicate, seconds: float = 5.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if predicate():
            return True
        time.sleep(0.02)
    return bool(predicate())


def cwd_of(term) -> str | None:
    pid = getattr(term._session, "_pid", None)
    try:
        return os.readlink(f"/proc/{pid}/cwd") if pid else None
    except OSError:
        return None


def here_action(pane):
    """The file pane's Open Terminal Here entry (first level)."""
    menu = pane._build_context_menu()
    return next(a for a in menu.actions() if a.property("axCommand") == "terminal")


def visible_terms(win):
    return [t for t in win._terminal_panes if t.isVisible()]


def widths(widgets) -> list[int]:
    return [w.width() for w in widgets]


def evenly(sizes: list[int], slack: int = 12) -> bool:
    return max(sizes) - min(sizes) <= slack


# -- fixtures --------------------------------------------------------------------------------------


@pytest.fixture
def settings(monkeypatch):
    """settings.json in memory: the shell history and where terminals open."""
    from core import open_limits as OL

    store: dict = {}
    monkeypatch.setattr(OL, "read_setting", lambda key, default=None: store.get(key, default))
    monkeypatch.setattr(OL, "write_setting", lambda key, value: store.__setitem__(key, value))
    return store


@pytest.fixture
def home():
    path = Path(tempfile.mkdtemp())
    yield path
    shutil.rmtree(path, ignore_errors=True)


def _make_window(home: Path):
    from ui import main_window as MW

    with mock.patch("pathlib.Path.home", return_value=home):
        win = MW.MainWindow()
    win._reconnect_timer.stop()
    win.resize(1400, 800)
    win.show()
    pump(0.1)
    return win


def _destroy(win) -> None:
    if win is None or sip.isdeleted(win):
        return
    for term in list(win._terminal_panes):
        win._close_terminal_pane(term, equalize=False)
    win._terminal_dock.shutdown()
    win.close()
    win.deleteLater()
    pump()


@pytest.fixture
def window(home, settings, monkeypatch):
    from ui import main_window as MW

    monkeypatch.setenv("SHELL", "/bin/sh")
    monkeypatch.setattr(MW.MainWindow, "_SESSION_FILE", home / "session.json")
    win = _make_window(home)
    with mock.patch("pathlib.Path.home", return_value=home):
        yield win
    _destroy(win)


@pytest.fixture
def folders(home):
    made = []
    for name in ("alpha", "beta dir", "gamma"):
        path = home / name
        path.mkdir()
        made.append(path)
    return made


def _ssh_pane(win, transport, folder="/srv/my app", profile=None):
    backend = SshLikeRam(transport)
    backend.mkdir("/srv")
    backend.mkdir(folder)
    pane = win._add_pane_to_splitter(win._root_splitter, backend)
    if profile is not None:
        win._pane_profiles[pane] = profile
    pane.navigate(folder)
    pump(0.1)
    return pane


# -- Open Terminal Here: a pane, not the dock -------------------------------------------------------


@needs_proc
def test_happy_open_terminal_here_on_a_local_pane_opens_a_pane_in_the_folder(window, folders):
    pane = window._active_pane
    pane.navigate(str(folders[1]))
    pump(0.1)
    dock_sessions = window._terminal_dock._session_combo.count()
    here_action(pane).trigger()
    pump(0.2)
    (term,) = window._terminal_panes
    assert term.isVisible() and term.is_local
    assert term.start_directory == str(folders[1])
    assert until(lambda: cwd_of(term) == str(folders[1])), cwd_of(term)
    # Beside its pane, in the same row - and not in the dock.
    assert term.parent() is pane.parent()
    assert term.parent().indexOf(term) == term.parent().indexOf(pane) + 1
    assert window._terminal_dock._session_combo.count() == dock_sessions
    # The title says where; the keyboard is in the shell.
    assert "beta dir" in term.title_text()
    assert until(lambda: term._terminal.hasFocus() or APP.focusWidget() is term._terminal, 2)


@needs_proc
def test_happy_a_selected_folder_is_where_the_shell_opens(window, folders):
    pane = window._active_pane
    pane.navigate(str(folders[0].parent))
    pump(0.2)
    proxy = pane._table.model()
    for row in range(proxy.rowCount()):
        if proxy.index(row, 0).data() == "gamma":
            pane._table.selectRow(row)
    here_action(pane).trigger()
    pump(0.2)
    (term,) = window._terminal_panes
    assert until(lambda: cwd_of(term) == str(folders[2]))


def test_happy_open_terminal_here_on_an_ssh_pane_opens_a_pane_on_that_connection(window):
    transport = FakeTransport()
    profile = ConnectionProfile(name="lab", protocol="sftp", host="10.0.0.5", username="alice")
    pane = _ssh_pane(window, transport, "/srv/my app", profile)
    here_action(pane).trigger()
    pump(0.1)
    (term,) = window._terminal_panes
    assert term.transport is transport and term.profile is profile and not term.is_local
    assert until(lambda: transport.channels and TH.remote_cd_command("/srv/my app")
                 in transport.channels[-1].sent), "no cd on the pane's own connection"
    # The title names the host and the folder.
    title = term.title_text()
    assert "lab (alice@lab)" in title and "/srv/my app" in title
    assert term.parent().indexOf(term) == term.parent().indexOf(pane) + 1


def test_sad_a_pane_without_a_shell_opens_nothing(window, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox

    told = []
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **_k: told.append(a[2]))
    pane = window._add_pane_to_splitter(window._root_splitter, RamFsSession())
    pump(0.1)
    window._open_terminal_here(pane, "/")
    assert window._terminal_panes == [] and told and "no shell" in told[0]


@needs_proc
def test_happy_the_setting_sends_it_to_the_terminal_panel_again(window, folders, settings):
    from ui.settings_dialog import TerminalPage

    page = TerminalPage(None)
    assert page.open_in_combo.currentData() == TH.OPEN_IN_PANE  # the default
    SH.set_override(SH.OFF)  # a start menu choice: saving "open in" alone keeps it
    page.open_in_combo.setCurrentIndex(TH.OPEN_IN_CHOICES.index(TH.OPEN_IN_PANEL))
    assert page.is_dirty() and page.save()
    assert TH.open_in() == TH.OPEN_IN_PANEL and SH.override_mode() == SH.OFF
    page.deleteLater()

    pane = window._active_pane
    pane.navigate(str(folders[0]))
    pump(0.1)
    assert "Terminal Panel" in here_action(pane).toolTip()
    here_action(pane).trigger()
    pump(0.2)
    assert window._terminal_panes == []
    dock = window._terminal_dock
    tab = dock._tabs[dock._session_combo.currentText()]
    assert until(lambda: os.readlink(f"/proc/{tab.session._pid}/cwd") == str(folders[0]))


def test_edge_a_hand_edited_setting_reads_as_a_pane(settings):
    settings[TH.OPEN_IN_SETTING] = "sideways"
    assert TH.open_in() == TH.OPEN_IN_PANE
    with pytest.raises(ValueError):
        TH.set_open_in("sideways")


# -- several at once, the room shared evenly --------------------------------------------------------


@needs_proc
def test_happy_three_terminal_panes_and_closing_one_share_the_room_evenly(window, folders):
    pane = window._active_pane
    terms = []
    for folder in folders:
        pane.navigate(str(folder))
        pump(0.1)
        here_action(pane).trigger()
        pump(0.3)
        terms.append(window._terminal_panes[-1])
    assert [t.start_directory for t in terms] == [str(f) for f in folders]
    # One row: the file pane, then the shells in the order they were opened.
    row = pane.parent()
    assert [row.widget(i) for i in range(row.count())][-4:] == [pane, *terms]
    assert until(lambda: evenly(widths([pane, *terms])), 3), widths([pane, *terms])
    assert len({cwd_of(t) for t in terms}) == 3  # three shells, three folders

    window._close_terminal_pane(terms[1])
    pump(0.3)
    assert sip.isdeleted(terms[1]) or not terms[1].isVisible()
    left = [pane, terms[0], terms[2]]
    assert until(lambda: evenly(widths(left)), 3), widths(left)
    assert widths(left)[0] > window._root_splitter.width() // 4  # took the freed room


@needs_proc
def test_happy_the_close_button_closes_and_evens_out(window, folders):
    pane = window._active_pane
    for _ in range(3):
        window._open_terminal_pane_at(pane, str(folders[0]))
        pump(0.2)
    first, second, third = window._terminal_panes
    pid = second._session._pid
    second.close_requested.emit()  # its ✕
    pump(0.3)
    assert second not in window._terminal_panes
    assert until(lambda: evenly(widths([pane, first, third])), 3)
    assert until(lambda: not Path(f"/proc/{pid}").exists() or _zombie(pid), 5)


def _zombie(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().split()[2] == "Z"
    except OSError:
        return True


def test_edge_a_pane_of_a_vertical_split_gets_a_row_of_its_own(window):
    window._split_pane(Qt.Orientation.Vertical)
    pump(0.2)
    pane = window._active_pane
    assert pane.parent().orientation() == Qt.Orientation.Vertical
    term = window._open_terminal_pane_at(pane, None)
    pump(0.2)
    row = term.parent()
    assert row.orientation() == Qt.Orientation.Horizontal
    assert [row.widget(i) for i in range(row.count())] == [pane, term]
    window._close_terminal_pane(term)
    pump(0.3)
    assert isinstance(pane.parent(), QSplitter)
    assert pane.parent().orientation() == Qt.Orientation.Vertical  # the row is gone again


# -- the toolbar button: Open Terminal ---------------------------------------------------------------


def test_happy_the_toolbar_has_open_terminal_with_icon_tip_and_key(window):
    bar = next(tb for tb in window.findChildren(QToolBar) if tb.objectName() == "axMainToolbar")
    action = window._shell_action
    assert action in bar.actions()
    assert action.text().replace("&", "") == "Open Terminal"
    assert not action.icon().isNull() and action.property("axIcon") == "shell"
    assert "Ctrl+Shift+T" in action.toolTip() and "folder" in action.toolTip()
    assert action.shortcut().toString() == "Ctrl+Shift+T"
    # Pane > Open Terminal: a stand-in, the key keeps one owner.
    proxy = window._pane_menu_terminal_action
    pane_menu = next(a.menu() for a in window.menuBar().actions() if a.text() == "&Pane")
    assert proxy in pane_menu.actions()
    assert proxy.shortcutContext() == Qt.ShortcutContext.WidgetShortcut
    # Its arrow: a host from a list, and the Shell History.
    arrow = action.menu()
    names = [a.objectName() for a in arrow.actions()] + [
        a.menu().objectName() for a in arrow.actions() if a.menu() is not None]
    assert "axTerminalOnHostAction" in names and "axShellHistoryMenu" in names


@needs_proc
def test_happy_the_toolbar_opens_a_pane_in_the_focused_file_pane_s_folder(window, folders):
    pane = window._active_pane
    pane.navigate(str(folders[2]))
    pump(0.1)
    pane._table.setFocus()
    pump(0.05)
    window._shell_action.trigger()
    pump(0.2)
    (term,) = window._terminal_panes
    assert term.is_local and term.start_directory == str(folders[2])
    assert until(lambda: cwd_of(term) == str(folders[2]))
    # The Pane menu's entry does the same.
    window._pane_menu_terminal_action.trigger()
    pump(0.2)
    assert len(window._terminal_panes) == 2


def test_happy_the_toolbar_on_a_focused_ssh_pane_opens_on_its_connection(window):
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv/data")
    window._set_active_pane(pane)
    pane._table.setFocus()
    pump(0.05)
    term = window._open_terminal_for_focus()
    assert term.transport is transport and term.start_directory == "/srv/data"
    assert until(lambda: transport.channels
                 and TH.remote_cd_command("/srv/data") in transport.channels[-1].sent)


@needs_proc
def test_happy_with_a_terminal_focused_the_toolbar_opens_that_shell_again(window, folders):
    first = window._open_terminal_pane_at(None, str(folders[0]))
    pump(0.3)
    first._session.write(f"cd '{folders[1]}'\n".encode())
    assert until(lambda: cwd_of(first) == str(folders[1]))
    first.focus_terminal()
    pump(0.05)
    second = window._open_terminal_for_focus()
    pump(0.2)
    assert second is not first and second.is_local
    assert second.start_directory == str(folders[1])  # where the shell is now
    row = first.parent()
    assert row.indexOf(second) == row.indexOf(first) + 1
    # The title follows the cd of a local shell.
    assert until(lambda: "beta dir" in first.title_text(), 4), first.title_text()


def test_happy_a_focused_remote_terminal_opens_again_on_its_connection(window):
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv/data")
    first = window._open_terminal_pane_at(pane, "/srv/data")
    pump(0.2)
    second = window._reopen_terminal_pane(first)
    assert second.transport is transport and second.start_directory == "/srv/data"
    assert until(lambda: len(transport.channels) == 2)


def test_sad_a_connection_without_a_shell_gives_a_local_shell_at_home(window, home):
    pane = window._add_pane_to_splitter(window._root_splitter, RamFsSession())
    pump(0.1)
    window._set_active_pane(pane)
    pane._table.setFocus()
    pump(0.05)
    term = window._open_terminal_for_focus()
    assert term.is_local and term.start_directory == str(home)
    assert "home folder" in window.statusBar().currentMessage()
    assert term.parent().indexOf(term) == term.parent().indexOf(pane) + 1


def test_edge_no_pane_at_all_gives_a_local_shell_at_home(window, home):
    window._active_pane = None
    term = window._open_terminal_for_focus()
    assert term is not None and term.is_local and term.start_directory == str(home)
    assert window.workspace_of(term) is window.current_workspace()


# -- the title ---------------------------------------------------------------------------------------


def test_happy_the_title_says_shell_folder_and_history_and_never_widens_the_pane(
        window, settings, home):
    deep = home.joinpath(*(f"a-rather-long-folder-name-{i}" for i in range(12)))
    deep.mkdir(parents=True)
    deep = str(deep)
    term = window._open_terminal_pane_at(None, deep)
    pump(0.2)
    full = term.title_text()
    assert full.startswith("█ Local Shell") and deep in full and "History: Full" in full
    assert term._title.minimumSizeHint().width() == 0
    assert term.minimumSizeHint().width() < 400
    window._close_terminal_pane(term)


def test_edge_a_narrow_title_keeps_the_end_of_the_folder():
    from PyQt6.QtWidgets import QWidget

    from ui.terminal_pane import _TerminalTitle

    holder = QWidget()
    title = _TerminalTitle(holder)
    title.resize(220, 20)
    title.set_parts("█ Local Shell", "/home/me/projects/axross/ui", "History: Full")
    shown = title.text()
    assert "History" not in shown and shown.endswith("/ui"), shown
    assert title.fontMetrics().horizontalAdvance(shown) <= 220
    assert title.full_text().endswith("History: Full")
    holder.deleteLater()


# -- the shell history modes still apply --------------------------------------------------------------


@pytest.mark.parametrize("mode", [SH.OFF, SH.SESSION, SH.FULL])
def test_happy_the_start_menu_s_history_choice_applies_to_a_local_pane(window, settings, mode):
    SH.set_override(mode)
    term = window._open_terminal_pane_at(None, None)
    pump(0.1)
    assert term._session.history_mode == mode
    assert f"History: {SH.LABELS[mode]}" in term.title_text()


def test_happy_a_remote_pane_gets_full_and_only_its_cd(window, settings):
    """Since 0.15.187 a remote shell keeps its own history by default, as
    ``ssh host`` does: no history line is typed, only the cd."""
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv/data")
    window._open_terminal_here(pane, "/srv/data")
    (term,) = window._terminal_panes
    assert term._session.history_mode == SH.FULL  # the remote default
    assert until(lambda: transport.channels and transport.channels[-1].sent)
    assert transport.channels[-1].sent == [TH.remote_cd_command("/srv/data")]


def test_happy_session_only_chosen_for_remote_shells_sends_its_script_first(window, settings):
    SH.set_kind_defaults(None, SH.SESSION)
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv/data")
    window._open_terminal_here(pane, "/srv/data")
    (term,) = window._terminal_panes
    assert term._session.history_mode == SH.SESSION
    assert until(lambda: transport.channels and len(transport.channels[-1].sent) >= 2)
    sent = transport.channels[-1].sent
    # The history line first, then the cd.
    assert sent[0] == SH.script(SH.SESSION)
    assert sent.index(TH.remote_cd_command("/srv/data")) > 0


def test_happy_off_chosen_in_the_menu_applies_to_a_remote_pane(window, settings):
    SH.set_override(SH.OFF)
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv/data")
    window._open_terminal_here(pane, "/srv/data")
    (term,) = window._terminal_panes
    assert term._session.history_mode == SH.OFF
    assert "History: Off" in term.title_text()
    assert until(lambda: transport.channels and transport.channels[-1].sent)
    assert transport.channels[-1].sent[0] == SH.script(SH.OFF)


# -- no GUI freeze --------------------------------------------------------------------------------


def test_regression_a_slow_server_never_holds_the_window(window):
    """Three round trips of 0.4 s each: the click returns at once and the
    channel is opened on a worker, never on the GUI thread."""
    transport = FakeTransport(delay=0.4)
    pane = _ssh_pane(window, transport, "/srv/data")
    started = time.monotonic()
    here_action(pane).trigger()
    took = time.monotonic() - started
    assert took < 0.35, f"Open Terminal Here held the GUI thread {took:.2f} s"
    assert until(lambda: transport.channels and transport.channels[-1].sent, 10)
    assert transport.threads and all(name != threading.main_thread().name
                                     for name in transport.threads)


def test_regression_a_local_folder_on_a_dead_mount_is_not_checked_on_the_gui_thread(
        window, monkeypatch):
    """The toolbar hands the folder to the shell, which enters it after the
    fork: no isdir / stat of it on the GUI thread (a dead NFS mount never
    answers)."""
    looked = []
    real_isdir = os.path.isdir

    def isdir(path):
        if "dead-mount" in str(path):
            looked.append(path)
        return real_isdir(path)

    monkeypatch.setattr(os.path, "isdir", isdir)
    pane = window._active_pane
    monkeypatch.setattr(type(pane), "current_path", property(lambda _self: "/dead-mount/x"))
    pane._table.setFocus()
    pump(0.05)
    started = time.monotonic()
    term = window._open_terminal_for_focus()
    assert time.monotonic() - started < 1.0
    assert term.start_directory == "/dead-mount/x" and looked == []


# -- the layout keeps them --------------------------------------------------------------------------


@needs_proc
def test_happy_the_layout_restores_fresh_shells_in_their_folders_and_replays_nothing(
        home, settings, folders, monkeypatch):
    from ui import main_window as MW

    monkeypatch.setenv("SHELL", "/bin/sh")
    monkeypatch.setattr(MW.MainWindow, "_SESSION_FILE", home / "session.json")
    win = _make_window(home)
    old_pids = []
    try:
        pane = win._active_pane
        for folder in folders[:2]:
            pane.navigate(str(folder))
            pump(0.1)
            here_action(pane).trigger()
            pump(0.3)
        for term in win._terminal_panes:
            old_pids.append(term._session._pid)
            term._session.write(b"echo secret-typed-line\n")
        pump(0.3)
        win._save_session()
        text = (home / "session.json").read_text()
    finally:
        _destroy(win)  # (its close saves the layout again, its shells closed first)
    (home / "session.json").write_text(text)
    assert "secret-typed-line" not in text
    entries = []

    def walk(node):
        if node.get("type") == "terminal":
            entries.append(node)
        for child in node.get("children", []):
            walk(child)

    data = json.loads(text)
    for ws in data.get("workspaces") or [{"splitter": data["splitter"]}]:
        walk(ws["splitter"])
    assert [e["cwd"] for e in entries] == [str(f) for f in folders[:2]]
    assert all(set(e) <= {"type", "local", "cwd", "profile"} for e in entries)

    with mock.patch("pathlib.Path.home", return_value=home):
        win = MW.MainWindow()
        win._reconnect_timer.stop()
        try:
            assert win.restore_layout_on_start()
            win.show()
            pump(0.3)
            terms = win._terminal_panes
            assert [t.start_directory for t in terms] == [str(f) for f in folders[:2]]
            for term in terms:
                assert term._session._pid not in old_pids  # a fresh shell
            assert until(lambda: [cwd_of(t) for t in terms] == [str(f) for f in folders[:2]])
        finally:
            _destroy(win)


def test_happy_a_remote_terminal_keeps_its_folder_through_a_restart(window, monkeypatch):
    from ui.disconnected_pane import KIND_TERMINAL, DisconnectedPanePlaceholder

    profile = ConnectionProfile(name="lab", protocol="sftp", host="10.0.0.5", username="alice")
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv/my app", profile)
    term = window._open_terminal_pane_at(pane, "/srv/my app")
    entry = window._serialize_terminal(term)
    assert entry == {"type": "terminal", "profile": "lab", "cwd": "/srv/my app"}

    # A start never connects: a placeholder that knows the folder ...
    monkeypatch.setattr(window._profile_manager, "peek",
                        lambda name: profile if name == "lab" else None)
    holder = QSplitter()
    window._restore_terminal(holder, entry, connect_remote=False)
    (placeholder,) = [w for w in window._pane_placeholders if w.parent() is holder]
    assert isinstance(placeholder, DisconnectedPanePlaceholder)
    assert placeholder.kind == KIND_TERMINAL and placeholder.path == "/srv/my app"
    assert placeholder.serialize() == entry  # saved again before a reconnect

    # ... and Reconnect sends the fresh shell there.
    other = FakeTransport()

    class Live:
        transport = other

    monkeypatch.setattr(window._connection_manager, "get_session", lambda _p: Live())
    window._reconnect_placeholder(placeholder)
    pump(0.1)
    restored = window._terminal_panes[-1]
    assert restored.profile is profile and restored.start_directory == "/srv/my app"
    assert until(lambda: other.channels
                 and TH.remote_cd_command("/srv/my app") in other.channels[-1].sent)
    holder.deleteLater()


def test_sad_a_restored_remote_folder_with_a_control_character_sends_no_cd(window, monkeypatch):
    profile = ConnectionProfile(name="lab", protocol="sftp", host="10.0.0.5")
    monkeypatch.setattr(window._profile_manager, "peek",
                        lambda name: profile if name == "lab" else None)
    transport = FakeTransport()

    class Live:
        pass

    Live.transport = transport
    monkeypatch.setattr(window._connection_manager, "get_session", lambda _p: Live())
    window._restore_terminal(window._root_splitter,
                             {"type": "terminal", "profile": "lab", "cwd": "/srv\n; rm -rf ~"},
                             connect_remote=True)
    pump(0.1)
    assert until(lambda: transport.channels, 5)
    pump(0.3)
    assert not any(b"rm -rf" in data for data in transport.channels[-1].sent)


def test_security_a_remote_folder_is_shown_as_written_never_as_markup(window):
    """A folder name is the server's: ``<img …>`` or ``<b>`` in it must not
    be rendered in the title or its tooltip, a line break must not break
    the title."""
    from PyQt6.QtCore import Qt as _Qt

    transport = FakeTransport()
    folder = "/srv/<b>bold</b>\n<img src=x width=4000>"
    term = window._open_terminal_pane_at(_ssh_pane(window, transport, "/srv/x"), folder)
    title = term._title
    assert title.textFormat() == _Qt.TextFormat.PlainText
    assert "\n" not in title.text() and "\n" not in title.full_text()
    tip = title.toolTip()
    assert "<b>bold" not in tip and "&lt;b&gt;bold" in tip
    pump(0.2)
    # (the cd itself is refused: a control character - SSHTerminalSession)
    assert not any(b"bold" in data for ch in transport.channels for data in ch.sent)


def test_happy_ctrl_shift_t_typed_in_a_terminal_opens_the_next_one(window):
    """The shell keeps Ctrl+letter, not Ctrl+Shift+T: typed in a terminal
    pane it reaches the window and opens another one beside it."""
    from PyQt6.QtTest import QTest

    first = window._open_terminal_pane_at(None, None)
    window.activateWindow()
    first.focus_terminal()
    pump(0.2)
    if APP.focusWidget() is not first._terminal:
        pytest.skip("this platform plugin gives no window the focus")
    QTest.keyClick(first._terminal, Qt.Key.Key_T,
                   Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier)
    pump(0.2)
    assert len(window._terminal_panes) == 2
    second = window._terminal_panes[1]
    assert second.parent().indexOf(second) == first.parent().indexOf(first) + 1
