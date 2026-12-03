"""Final review of 0.15.186 (round 1): what the terminal-pane review's fixes
still let through.

* A Windows server whose OpenSSH logs in to PowerShell: PowerShell ends a
  single-quoted string at the typographic quotes too, so a folder named
  with one ran what followed it.
* Open Terminal Here into the Terminal Panel when the link dropped between
  the two looks at the transport: a local shell under the SSH name.
* Add Terminal Pane (a workspace tab's menu, a terminal workspace) put
  every shell into the row: ten made the window 2,666 px wide.
* A small window (900 x 600): when no row and no column has room for one
  more terminal, it opens in a workspace of its own, not in a wider window.
* The keyboard after closing the focused terminal of a detached workspace
  window: on the window's Maximize button, not in a pane.
* The deleteLater crash's subprocess test proves the kept Python side, not
  only the timer's bound method.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from PyQt6.QtWidgets import QApplication

from core import terminal_here as TH
from tests.test_terminal_panes_open_here import (  # noqa: F401 - fixtures
    APP,
    FakeTransport,
    _ssh_pane,
    home,
    pump,
    settings,
    window,
)
from tests.test_terminal_panes_review1 import _tree

ROOT = Path(__file__).resolve().parent.parent


# -- PowerShell on a Windows server ------------------------------------------------------------------


@pytest.mark.parametrize("path", [
    "/C:/Users/bob/x\u2018;calc;\u2018",      # ‘ ends a PowerShell '...' string
    "/C:/Users/bob/x\u2019;calc;\u2019",      # ’
    "/D:/a\u201a;calc;\u201a",                # ‚
    "/C:/Users/bob/x\u201b;calc;\u201b",      # ‛
    "/C:/Users/bob/it's",                     # (shlex's '"'"' is cmd.exe's ")
    "/C:/Users/bob/a`b",
])
def test_security_a_windows_folder_with_a_powershell_quote_is_not_sent(path):
    """Windows' OpenSSH is often set to log in to PowerShell, which takes
    ‘ ’ ‚ ‛ as single quotes: "cd -- '/C:/x‘;calc;‘'" ran calc."""
    with pytest.raises(ValueError):
        TH.remote_cd_command(path)


@pytest.mark.parametrize("path", [
    "/C:/Program Files (x86)/App",
    "/C:/Users/bob/Données",
    "/srv/it\u2019s",              # a POSIX server: quoted, sent
    "~'neil",
])
def test_happy_other_folders_with_those_characters_are_still_sent(path):
    assert TH.remote_cd_command(path).startswith(b" cd -- ")


# -- Open Terminal Here into the Terminal Panel ---------------------------------------------------------


def test_security_the_panel_never_gets_a_local_shell_for_an_ssh_pane_whose_link_dropped(
        window, settings, monkeypatch):
    """The transport was looked up twice: down at the second look, the
    panel got None and started a *local* shell named "SSH: ...", in which
    what was typed for the server ran on this computer."""
    from ui import terminal_widget as TW

    settings[TH.OPEN_IN_SETTING] = TH.OPEN_IN_PANEL
    pane = _ssh_pane(window, FakeTransport())
    looks = {"n": 0}
    real = TH.ssh_transport

    def drops_after_the_first_look(backend):
        looks["n"] += 1
        return real(backend) if looks["n"] == 1 else None

    monkeypatch.setattr(TH, "ssh_transport", drops_after_the_first_look)
    started = []
    monkeypatch.setattr(TW.LocalTerminalSession, "start", lambda self: started.append(self))
    monkeypatch.setattr("ui.main_window.QMessageBox.information", lambda *a, **k: None)
    window._open_terminal_here(pane, "/srv")
    pump(0.2)
    assert started == [], "a local shell for an SSH pane"


def test_security_the_panel_opens_no_local_shell_for_an_ssh_entry_without_transport(window):
    dock = window._terminal_dock
    assert dock.open_ssh_shell_at("alice@lab", None, "/srv") is None


# -- many terminals ------------------------------------------------------------------------------------


def test_edge_add_terminal_pane_never_pushes_the_window_past_its_size(window, home):
    """A workspace tab's Add Terminal Pane added each shell to the row."""
    width = window.width()
    for _ in range(10):
        window.add_terminal_pane(cwd=str(home))
        pump(0.05)
    pump(0.2)
    assert window.width() <= width + 4, (window.width(), _tree(window._root_splitter))
    assert window.minimumSizeHint().width() <= width + 4
    assert len(window._terminal_panes) == 10
    assert all(window.workspace_of(t) is not None for t in window._terminal_panes)
    # Stacked below each other in the row first (a new workspace only
    # when no column has room any more).
    first = window.workspaces()[0]
    assert sum(window.workspace_of(t) is first for t in window._terminal_panes) >= 6, \
        _tree(first.root)


@pytest.mark.parametrize("opener", ["beside the pane", "add terminal pane"])
def test_edge_a_small_window_never_grows_for_one_more_terminal(window, home, opener):
    """900 x 600: the fifth shell made the window 1,098 px wide, the
    ninth 1,546 (T9 of the terminal-pane review). With no room left in
    the workspace, a terminal opens in a workspace of its own."""
    window.resize(900, 600)
    pump(0.3)
    pane = window._active_pane
    size = window.size()
    for _ in range(10):
        if opener == "beside the pane":
            window._open_terminal_pane_at(pane, str(home))
        else:
            window.add_terminal_pane(cwd=str(home))
        pump(0.05)
    pump(0.2)
    assert len(window._terminal_panes) == 10
    assert window.width() <= size.width() + 4 and window.height() <= size.height() + 4, (
        window.size(), _tree(window._root_splitter))
    assert all(window.workspace_of(t) is not None for t in window._terminal_panes)
    assert len(window.workspaces()) > 1
    # The terminals left behind still share their room; closing them all
    # leaves the first workspace as it was.
    for term in list(window._terminal_panes):
        window._close_terminal_pane(term)
        pump(0.02)
    pump(0.2)
    assert window._terminal_panes == []
    assert pane.isVisible()


# -- the keyboard after a close in a detached window ---------------------------------------------------


def test_edge_closing_the_focused_terminal_of_a_detached_window_keeps_the_keyboard_in_a_pane(
        window, home):
    ws = window.new_workspace()
    pump(0.1)
    first = window.add_terminal_pane(ws, cwd=str(home))
    second = window.add_terminal_pane(ws, cwd=str(home))
    pump(0.1)
    detached = window.detach_workspace(ws)
    pump(0.3)
    detached.activateWindow()
    second.focus_terminal()
    pump(0.2)
    if QApplication.focusWidget() is not second._terminal:
        pytest.skip("this platform plugin gives no window the focus")
    window._close_terminal_pane(second)
    pump(0.3)
    focus = QApplication.focusWidget()
    assert focus is not None and first.isAncestorOf(focus), (
        focus, focus and focus.objectName())


# -- the deleteLater crash: the Python side is what is kept -----------------------------------------


_HOLLOW_SCRIPT = textwrap.dedent(
    """
    import gc, os, sys, tempfile, types
    from pathlib import Path
    from unittest import mock
    sys.path.insert(0, sys.argv[1])
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PyQt6.QtWidgets import QApplication
    app = QApplication([])
    from ui.main_window import MainWindow
    home = Path(tempfile.mkdtemp())
    with mock.patch("pathlib.Path.home", return_value=home):
        win = MainWindow()
    win._reconnect_timer.stop()
    win.show(); app.processEvents()
    win.thumbnail_view_action.trigger(); win.thumbnail_view_action.trigger()
    app.processEvents()
    win.close(); win.deleteLater(); app.processEvents()  # top level: not deleted yet
    del win
    gc.collect()
    hollow = [f for f in gc.get_objects() if isinstance(f, types.FunctionType)
              and f.__code__.co_freevars and f.__closure__ is None]
    print("HOLLOW", len(hollow), flush=True)
    """
)


def test_regression_no_slot_of_a_window_waiting_for_its_delete_is_emptied(tmp_path):
    """The window's Python side is kept until Qt deletes it: no function
    still connected to it is emptied by a collection (147 were before; the
    subprocess crash test passes on the timer's bound method alone)."""
    script = tmp_path / "hollow.py"
    script.write_text(_HOLLOW_SCRIPT)
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen", HOME=str(tmp_path),
               XDG_CONFIG_HOME=str(tmp_path / "config"), XDG_DATA_HOME=str(tmp_path / "data"))
    proc = subprocess.run([sys.executable, str(script), str(ROOT)], capture_output=True,
                          text=True, timeout=120, env=env, cwd=tmp_path)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-3000:])
    assert "HOLLOW 0" in proc.stdout, proc.stdout[-500:]


# -- Settings > Terminal: the start menu's choice is not stored as a default -------------------------


def test_security_saving_only_the_local_choice_keeps_remote_shells_at_their_default(settings):
    """A start menu choice, then only "Local shells" changed and saved: both
    boxes were stored as shown, so the menu's choice became the remote
    default for good. (0.15.186's remote default was Session only and the
    menu's Full; from 0.15.187 the remote default is Full - so here the menu
    says Session only, and the remote shells must stay at axross's default.)"""
    from core import shell_history as SH
    from ui.settings_dialog import TerminalPage

    assert SH.DEFAULT_REMOTE != SH.SESSION
    SH.set_override(SH.SESSION)
    page = TerminalPage(None)
    try:
        page.history_combo.setCurrentIndex(SH.MODES.index(SH.OFF))
        assert page.is_dirty() and page.save()
        assert SH.override_mode() == ""
        assert SH.default_mode(remote=False) == SH.OFF
        assert SH.default_mode(remote=True) == SH.DEFAULT_REMOTE
    finally:
        page.deleteLater()


# -- older libraries: said where a user sees it --------------------------------------------------


def test_sad_libraries_below_their_advisory_floor_are_said_in_the_status_bar(window):
    """An installation that kept an older Pillow (one beside a distribution
    package, or installed with --no-deps): the warning was in the log file
    only."""
    from PyQt6.QtWidgets import QLabel, QPushButton

    from core.dep_floors import Finding

    found = [Finding("pillow", "11.1.0", "13.0.0"), Finding("urllib3", "2.3.0", "2.8.0")]
    assert window.show_dependency_advisories(found)
    notice = window.findChild(QWidget_type(), "axAdvisoryNotice")
    assert notice is not None and notice.isVisible()
    text = " ".join(label.text() for label in notice.findChildren(QLabel))
    assert "pillow 11.1.0" in text and "pip install -U pillow urllib3" in text
    assert not window.show_dependency_advisories(found)  # (once)
    notice.findChild(QPushButton, "axAdvisoryNoticeClose").click()
    pump(0.1)
    assert window.findChild(QWidget_type(), "axAdvisoryNotice") is None
    assert not window.show_dependency_advisories([])


def QWidget_type():  # noqa: N802 - (a name for findChild)
    from PyQt6.QtWidgets import QWidget

    return QWidget


def test_happy_main_shows_the_findings_it_logged():
    text = (ROOT / "main.py").read_text(encoding="utf-8")
    assert "dep_findings = dep_floors.log_findings(" in text
    assert "window.show_dependency_advisories(dep_findings)" in text


# -- the distribution marker on Windows ---------------------------------------------------------------


@pytest.mark.parametrize("module", ["core.self_update", "core.markdown_update"])
def test_security_the_distribution_marker_counts_on_windows_never(module, tmp_path, monkeypatch):
    """/etc/axross/no-update-check is C:\\etc\\... on Windows, a folder any
    local user may create: it switched the update check off for everybody."""
    import importlib

    mod = importlib.import_module(module)
    marker = tmp_path / "no-update-check"
    marker.write_text("", encoding="utf-8")
    monkeypatch.setattr(mod, "DISTRIBUTION_MARKER", str(marker))
    monkeypatch.setattr(sys, "platform", "linux")
    assert mod.packaged_by_distribution()
    monkeypatch.setattr(sys, "platform", "win32")
    assert not mod.packaged_by_distribution()


# -- the advisory floors are current ----------------------------------------------------------------


def test_security_dnspython_s_advisory_floor_is_the_release_with_the_fix():
    """GHSA-vvf4-9x63-8xvv affects dnspython 2.9.0 (fixed in 2.9.2); the
    bundle lock pins 2.9.2 already."""
    from core import dep_floors

    assert dep_floors.version_tuple(dep_floors.ADVISORY_FLOORS["dnspython"]) >= (2, 9, 2)
    bundle = (ROOT / "build" / "requirements-bundle.in").read_text(encoding="utf-8")
    assert "dnspython>=2.9.2" in bundle


# -- the Terminal Panel takes a saved connection's history choice ------------------------------------


@pytest.mark.parametrize("own", ["off", "session"])
def test_security_the_panel_s_ssh_shell_takes_its_connection_s_history_choice(settings, own):
    """A profile set to Off got Session only in the Terminal Panel (its
    entries carried no profile); the docs and a Terminal Pane put the
    connection's own choice first."""
    from core import shell_history as SH
    from core.profiles import ConnectionProfile
    from tests.test_terminal_dock_session_identity import _Transport, _dock, _start

    profile = ConnectionProfile(name="lab", protocol="sftp", host="h", username="u")
    profile.shell_history = own
    dock = _dock(APP)
    try:
        dock.add_ssh_session("u@h", _Transport(), profile=profile)
        session = _start(APP, dock, "SSH: u@h")
        assert session.history_mode == own
        # (an entry opened in a folder on the same connection too)
        label = dock.open_ssh_shell_at("u@h", _Transport(), "/srv")
        assert dock._remote_history_mode(label) == own
        # Without a profile: the default of remote shells (Full from 0.15.187;
        # the profile's own choices above differ from it).
        assert own != SH.DEFAULT_REMOTE
        dock.add_ssh_session("v@h", _Transport())
        assert _start(APP, dock, "SSH: v@h").history_mode == SH.DEFAULT_REMOTE
    finally:
        dock.shutdown()


# -- a Windows server without drive letters (Bitvise and the like) -----------------------------------


@pytest.mark.parametrize("banner, windows", [
    ("SSH-2.0-OpenSSH_for_Windows_9.5", True),
    ("SSH-2.0-9.42 FlowSsh: Bitvise SSH Server (WinSSHD) 9.42", True),
    ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", False),
    ("SSH-2.0-dropbear_2022.83", False),
    (None, False),
])
def test_edge_a_windows_server_is_told_by_its_banner(banner, windows):
    class Transport:
        remote_version = banner

    assert TH.windows_server(Transport()) is windows


def test_security_a_windows_server_s_virtual_folder_with_a_cmd_operator_is_not_sent():
    """Bitvise and the like show virtual paths without a drive letter and
    log in to cmd.exe: "/share/x & calc & rem" ran calc (F1-7)."""
    from ui.terminal_widget import SSHTerminalSession

    with pytest.raises(ValueError):
        TH.remote_cd_command("/share/x & calc & rem", windows=True)
    assert TH.remote_cd_command("/home/me & you").startswith(b" cd -- ")  # (POSIX)

    transport = FakeTransport()
    transport.remote_version = "SSH-2.0-9.42 FlowSsh: Bitvise SSH Server (WinSSHD) 9.42"
    session = SSHTerminalSession(transport, initial_dir="/share/x & calc & rem", history="off")
    session.start()
    try:
        assert session.wait_started(5)
        said = b""
        for _ in range(5):
            said += session.read()
        assert b"login folder" in said
        assert not any(b"calc" in data for data in transport.channels[-1].sent)
    finally:
        session.close()
