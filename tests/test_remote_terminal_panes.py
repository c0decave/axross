"""Terminal panes over Telnet, rlogin (rsh), ADB and WinRM, in the window:
New Shell ▾ and Terminal Pane on Host list them enabled, Open Terminal Here
opens one in the pane's folder (a pane or the Terminal Panel), a saved
profile opens one, the pane holds its own reference on the connection,
nothing is asked when the password is held, and nothing waits on the GUI
thread (core.remote_shell; tests/test_remote_terminals.py has the
protocols themselves).
"""

from __future__ import annotations

import os
import shutil
import socket
import stat
import sys
import textwrap
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from core import remote_shell as RS  # noqa: E402
from core import shell_history as SH  # noqa: E402
from core import terminal_here as TH  # noqa: E402
from core.profiles import ConnectionProfile  # noqa: E402
from tests.test_terminal_new_shell_menu import action, entries, local_terminal, open_menu  # noqa: E402
from tests.test_terminal_panes_open_here import (  # noqa: E402,F401 - fixtures
    APP,
    home,
    pump,
    settings,
    until,
    window,
)

pytestmark = pytest.mark.skipif(os.name != "posix" or not shutil.which("sh"),
                                reason="needs a POSIX pty and sh")

PASSWORD = "s3cret-pw"


def screen_text(term) -> str:
    return term._terminal.toPlainText()


def flat(term) -> str:
    """The screen's text as one line: a narrow pane wraps long lines."""
    return screen_text(term).replace("\n", "")


def no_password_dialog():
    """QInputDialog.getText that fails the test when asked."""
    def ask(*_a, **_kw):
        raise AssertionError("a password was asked although the session holds it")

    return mock.patch("PyQt6.QtWidgets.QInputDialog.getText", side_effect=ask)


@pytest.fixture
def telnet_server(tmp_path):
    from tests.telnet_pty_server import PtyTelnetServer

    work = tmp_path / "srv"
    (work / "deep dir").mkdir(parents=True)
    server = PtyTelnetServer(username="alice", password=PASSWORD, negotiate=True, cwd=str(work))
    yield server, work
    server.close()


def telnet_profile(server, name="router") -> ConnectionProfile:
    return ConnectionProfile(name=name, protocol="telnet", host=server.host, port=server.port,
                             username="alice", proxy_mode="none")


def telnet_pane(win, server, folder, *, registered=True):
    """A file pane on a Telnet session to *server* that the window's
    ConnectionManager holds (as a connect from the dialog leaves it)."""
    profile = telnet_profile(server)
    if registered:
        session = win._connection_manager.connect(profile, PASSWORD)
    else:
        from core.telnet_client import TelnetSession

        session = TelnetSession(server.host, server.port, username="alice", password=PASSWORD)
    pane = win._add_pane_to_splitter(win._root_splitter, session, profile=profile)
    win._pane_profiles[pane] = profile
    pane.navigate(str(folder))
    pump(0.2)
    return pane, profile, session


def refs(win, profile) -> int:
    cm = win._connection_manager
    with cm._lock:
        key = cm._session_key(profile)
        return cm._ref_counts.get(key, 0)


# -- Telnet ----------------------------------------------------------------------------------------


def test_happy_new_shell_lists_telnet_enabled_and_opens_without_asking(window, telnet_server):
    server, work = telnet_server
    pane, profile, session = telnet_pane(window, server, work / "deep dir")
    term = local_terminal(window)
    menu = open_menu(term)
    entry = action(menu, "alice@127.0.0.1")
    assert entry.isEnabled() and entry.text().startswith("telnet · alice@127.0.0.1:")
    assert "nothing is asked" in entry.toolTip() and "Unencrypted" in entry.toolTip()
    with no_password_dialog():
        started = time.monotonic()
        entry.trigger()
        assert time.monotonic() - started < 0.5  # (the login runs in the background)
        new = window._terminal_panes[-1]
        assert new is not term and isinstance(new.transport, RS.ShellOpener)
        assert new.session_label.startswith("Telnet: router (alice@127.0.0.1:")
        assert new.security_marker == "unencrypted"
        assert "[unencrypted]" in new.title_text()
        assert "Cleartext" in new._title.toolTip()
        # (the cd into the pane's folder went first, and its prompt came back)
        assert until(lambda: "cd --" in flat(new) and flat(new).count("$") >= 2
                     and screen_text(new).rstrip().endswith("$"), 10), screen_text(new)
        new._on_input(b"pwd\r")
        assert until(lambda: f"$ pwd{work / 'deep dir'}$" in flat(new)), screen_text(new)
    assert PASSWORD not in screen_text(new)
    assert refs(window, profile) == 2  # the file pane's and the terminal's
    window._close_terminal_pane(new)
    assert until(lambda: refs(window, profile) == 1)
    assert not session._closed_by_user


def test_happy_open_terminal_here_on_a_telnet_pane_and_the_reference_it_holds(window,
                                                                               telnet_server):
    server, work = telnet_server
    pane, profile, session = telnet_pane(window, server, work / "deep dir")
    assert TH.shell_kind(pane.backend) == TH.TELNET
    window._open_terminal_here(pane, str(work / "deep dir"))
    term = window._terminal_panes[-1]
    assert term.start_directory == str(work / "deep dir") and term.holds_session
    assert until(lambda: "$" in screen_text(term), 10)
    # The file pane goes; its session stays for the terminal ...
    window._close_pane(pane)
    pump(0.3)
    assert refs(window, profile) == 1 and not session._closed_by_user
    term._on_input(b"echo still''-here\r")
    assert until(lambda: "still-here" in screen_text(term))
    # ... until the terminal goes too.
    window._close_terminal_pane(term)
    assert until(lambda: session._closed_by_user, 5)
    assert refs(window, profile) == 0


def test_happy_open_terminal_here_into_the_terminal_panel(window, telnet_server, settings):
    server, work = telnet_server
    settings[TH.OPEN_IN_SETTING] = TH.OPEN_IN_PANEL
    pane, _profile, _session = telnet_pane(window, server, work)
    window._open_terminal_here(pane, str(work))
    dock = window._terminal_dock
    label = dock._current_key()
    assert label.startswith("Telnet: router (alice@127.0.0.1:")
    assert label.endswith(f"@ {work} [unencrypted]")  # (the marker, as the pane's title)
    session = dock._tabs[label].session
    assert isinstance(session, RS.RemoteTerminalSession)
    assert until(lambda: "$" in dock._terminal.toPlainText(), 10)


def test_happy_the_file_pane_offers_open_terminal_here_for_telnet(window, telnet_server):
    from tests.test_terminal_panes_open_here import here_action

    server, work = telnet_server
    pane, _p, _s = telnet_pane(window, server, work)
    here = here_action(pane)
    assert here.isEnabled()
    assert "Telnet" in here.toolTip() and "Unencrypted" in here.toolTip()


def test_happy_a_saved_telnet_profile_opens_a_terminal_without_asking(window, telnet_server):
    """A profile terminal (a bookmark, a restored layout) while the profile's
    session is open: the connect reuses it - no new password, no prompt."""
    from ui.terminal_pane import TerminalPaneWidget

    server, work = telnet_server
    _pane, profile, _session = telnet_pane(window, server, work)
    with no_password_dialog():
        term = TerminalPaneWidget(label=profile.name, profile=profile,
                                  connection_manager=window._connection_manager)
        window._wire_terminal_pane(term)
        window._place_terminal_pane(term, None)
        assert until(lambda: "$" in screen_text(term), 10), screen_text(term)
    assert refs(window, profile) == 2 and server.failed_logins == 0
    window._close_terminal_pane(term)
    assert until(lambda: refs(window, profile) == 1)


def test_edge_a_profile_terminal_asks_whether_its_session_lives_off_the_gui_thread(
        window, telnet_server):
    """Whether a Telnet session is alive is a command on the server (echo
    ok): a profile terminal never asks it on the GUI thread."""
    from core.telnet_client import TelnetSession
    from ui.terminal_pane import TerminalPaneWidget

    server, work = telnet_server
    _pane, profile, _session = telnet_pane(window, server, work)
    on_gui = []
    real = TelnetSession.connected

    def connected(self):
        on_gui.append(threading.current_thread() is threading.main_thread())
        return real.fget(self)

    with mock.patch.object(TelnetSession, "connected", property(connected)):
        term = TerminalPaneWidget(label=profile.name, profile=profile,
                                  connection_manager=window._connection_manager)
        window._wire_terminal_pane(term)
        window._place_terminal_pane(term, None)
        assert until(lambda: "$" in screen_text(term), 10), screen_text(term)
    assert on_gui and not any(on_gui), on_gui
    window._close_terminal_pane(term)


def test_sad_a_saved_telnet_profile_without_a_password_asks_once(window, telnet_server):
    from ui.terminal_pane import TerminalPaneWidget

    server, _work = telnet_server
    profile = telnet_profile(server, "fresh")
    asked = []

    def ask(*args, **_kw):
        asked.append(args[2])
        return PASSWORD, True

    with mock.patch("PyQt6.QtWidgets.QInputDialog.getText", side_effect=ask):
        term = TerminalPaneWidget(label=profile.name, profile=profile,
                                  connection_manager=window._connection_manager)
        window._wire_terminal_pane(term)
        window._place_terminal_pane(term, None)
        assert until(lambda: "$" in screen_text(term), 10), screen_text(term)
        assert asked == [f"Password for alice@{server.host}:"]
        term._restart_session()  # (the session holds it now: not asked again)
        assert until(lambda: "$" in screen_text(term), 10)
    assert len(asked) == 1
    window._close_terminal_pane(term)
    assert until(lambda: refs(window, profile) == 0)


def test_edge_a_slow_telnet_server_never_holds_the_window(window, tmp_path):
    """The menu click returns at once; the connect and the login run on a
    thread, not the GUI thread; closing the pane while it waits ends it."""
    from core import telnet_client as TC
    from core.telnet_client import TelnetSession

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)  # accepts, never answers
    session = TelnetSession.__new__(TelnetSession)
    session._host, session._port = "127.0.0.1", listener.getsockname()[1]
    session._username, session._password = "alice", PASSWORD
    session._proxy, session._address_family = None, "auto"
    session._closed_by_user = False
    from tests.test_remote_terminals import Link

    session._transport = Link(listener.getsockname()[1])
    threads = []
    real = TC._connect_direct

    def connect(*args, **kw):
        threads.append(threading.current_thread() is threading.main_thread())
        return real(*args, **kw)

    pane = type("P", (), {"backend": session})()
    with mock.patch.object(TC, "_connect_direct", connect), \
            mock.patch.object(window, "_pane_profiles", {}):
        started = time.monotonic()
        term = window._open_terminal_pane_at(pane, None, beside=window._active_pane)
        ticks = []
        timer_end = time.monotonic() + 0.5
        while time.monotonic() < timer_end:
            APP.processEvents()
            ticks.append(time.monotonic())
            time.sleep(0.01)
        assert time.monotonic() - started < 2.0
        assert max(b - a for a, b in zip(ticks, ticks[1:])) < 0.25  # (the loop kept running)
        assert threads == [False]
        assert term.is_running  # (connecting)
        window._close_terminal_pane(term)
        pump(0.2)
    listener.close()


# -- ADB -------------------------------------------------------------------------------------------


@pytest.fixture
def phone(tmp_path):
    pytest.importorskip("adb_shell")
    from tests.fake_adbd import FakeAdbd, PtyShell, make_device_tree

    from core import adb_client as adb

    root = str(tmp_path / "device")
    make_device_tree(root)
    device = FakeAdbd(root)
    shell = PtyShell(v2=True, cwd=root)
    device.services[b"shell,v2,TERM=xterm-256color,pty:"] = shell
    session = adb.AdbSession("127.0.0.1", device.port, adb_key_path=str(tmp_path / "key"))
    yield device, shell, session
    session.close()
    device.stop()


def test_happy_adb_phone_in_new_shell_and_its_terminal_resizes(window, phone):
    device, shell, session = phone
    profile = ConnectionProfile(name="pixel", protocol="adb", host="127.0.0.1",
                                port=device.port)
    pane = window._add_pane_to_splitter(window._root_splitter, session, profile=profile)
    pump(0.2)
    menu = open_menu(local_terminal(window))
    entry = action(menu, "adb ·")
    assert entry.isEnabled() and "no new pairing" in entry.toolTip()
    entry.trigger()
    term = window._terminal_panes[-1]
    assert term.session_label.startswith("ADB shell: pixel")
    assert until(lambda: "$" in screen_text(term), 10), screen_text(term)
    term._on_grid_resized(31, 87)
    assert until(lambda: shell.sizes and shell.sizes[-1] == (31, 87)), shell.sizes
    assert pane.backend.connected and "Download" in [i.name for i in session.list_dir("/sdcard")]


# -- WinRM -----------------------------------------------------------------------------------------


def test_happy_winrm_pane_opens_a_line_mode_powershell(window):
    pytest.importorskip("winrm")
    from tests.test_remote_terminals import FakeWinRMProtocol

    from core.winrm_client import WinRMSession

    session = WinRMSession("winbox", "u", "pw", port=5986)
    fake = FakeWinRMProtocol()
    session.terminal_protocol = lambda _t: fake
    profile = ConnectionProfile(name="win", protocol="winrm", host="winbox", port=5986,
                                username="u")
    pane = type("P", (), {"backend": session})()
    with mock.patch.dict(window._pane_profiles, {pane: profile}):
        term = window._open_terminal_pane_at(pane, "C:\\Users\\u",
                                             beside=window._active_pane)
    assert term.session_label == "PowerShell (WinRM, line mode): win (u@winbox)"
    assert "History: Off" in term.title_text()
    assert until(lambda: "PS C:\\Users\\u>" in screen_text(term), 10)
    term._on_input(b"echo hi\r")
    assert until(lambda: "echo hihiPS C:" in flat(term)), screen_text(term)
    window._close_terminal_pane(term)
    assert until(lambda: ("close_shell",) in fake.calls)


# -- rlogin (rsh) ----------------------------------------------------------------------------------


def _fake_programs(tmp_path: Path) -> Path:
    """``rsh`` running its command here, ``rlogin`` giving a shell."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "rsh").write_text(textwrap.dedent(f"""\
        #!{sys.executable}
        import os, sys
        os.chdir({str(tmp_path)!r})
        os.execvp("sh", ["sh", "-c", sys.argv[-1]])
        """))
    (bindir / "rlogin").write_text(f"#!/bin/sh\ncd {str(tmp_path)!r}\nPS1='$ ' exec /bin/sh -i\n")
    for name in ("rsh", "rlogin"):
        path = bindir / name
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return bindir


def test_happy_rsh_pane_gets_an_rlogin_terminal(window, tmp_path, monkeypatch):
    from core.rsh_client import RshSession

    monkeypatch.setenv("PATH", f"{_fake_programs(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    RS.refresh_rlogin()
    session = RshSession(host="oldbox", username="root")
    profile = ConnectionProfile(name="old", protocol="rsh", host="oldbox", username="root",
                                port=514)
    pane = window._add_pane_to_splitter(window._root_splitter, session, profile=profile)
    window._pane_profiles[pane] = profile
    pump(0.2)
    entry = action(open_menu(local_terminal(window)), "root@oldbox")
    assert entry.isEnabled() and "rlogin" in entry.toolTip() and "Unencrypted" in entry.toolTip()
    window._open_terminal_here(pane, str(tmp_path))
    term = window._terminal_panes[-1]
    assert term.session_label.startswith("rlogin: old (root@oldbox")
    assert until(lambda: "cd --" in flat(term) and flat(term).count("$") >= 2
                 and screen_text(term).rstrip().endswith("$"), 10), screen_text(term)
    term._on_input(b"pwd\r")
    assert until(lambda: f"$ pwd{tmp_path}$" in flat(term)), screen_text(term)
    # Without the program: listed, disabled, and why.
    monkeypatch.setenv("PATH", "/nonexistent")
    RS.refresh_rlogin()
    entry = action(open_menu(local_terminal(window)), "root@oldbox")
    assert not entry.isEnabled() and "rlogin program is not installed" in entry.toolTip()


# -- what has no shell -------------------------------------------------------------------------------


def test_sad_the_profile_terminal_list_takes_the_new_protocols(window, monkeypatch):
    names = {"ssh": "sftp", "tel": "telnet", "cis": "cisco-telnet", "pho": "adb", "win": "winrm",
             "ftp": "ftp", "wmi": "wmi"}
    profiles = {n: ConnectionProfile(name=n, protocol=p, host="h") for n, p in names.items()}
    monkeypatch.setattr(window._profile_manager, "list_names", lambda: list(profiles))
    monkeypatch.setattr(window._profile_manager, "peek", lambda n: profiles.get(n))
    assert set(window._terminal_profile_names()) == {"ssh", "tel", "cis", "pho", "win"}


def test_happy_the_history_mode_fixed_by_the_shell_is_what_the_title_says(window):
    pytest.importorskip("winrm")
    from core.winrm_client import WinRMSession

    session = WinRMSession("winbox", "u", "pw", port=5986)
    opener = RS.opener_for(session)
    assert opener.fixed_history == SH.OFF


# -- review 1: the panel and file-pane folder checks, a closed pane, a reconnect, the GUI thread ----


def test_sad_a_winrm_folder_with_a_control_character_is_refused_by_the_panel(window):
    pytest.importorskip("winrm")
    from core.winrm_client import WinRMSession

    backend = WinRMSession("winbox", "u", "pw", port=5986)
    dock = window._terminal_dock
    before = dock._session_combo.count()
    assert dock.open_remote_shell_at("win", RS.opener_for(backend), "C:\\a\nb") is None
    assert dock._session_combo.count() == before
    assert "control character" in dock._status_label.text()


def test_sad_open_terminal_here_refuses_a_folder_the_shell_cannot_be_sent(window, telnet_server):
    server, work = telnet_server
    pane, _profile, _session = telnet_pane(window, server, work)
    before = list(window._terminal_panes)
    with mock.patch.object(pane, "terminal_directory", return_value="/srv/a\rb"), \
            mock.patch("ui.file_pane.QMessageBox.warning") as warned:
        pane.open_terminal_here()
    assert warned.called and "control character" in warned.call_args[0][2]
    assert window._terminal_panes == before


def test_sad_a_closed_telnet_pane_opens_no_local_shell_in_its_place(window, telnet_server):
    """Open Terminal on a remote pane whose connection is closed: nothing -
    a local shell there would run what was meant for the server."""
    server, work = telnet_server
    pane, _profile, session = telnet_pane(window, server, work)
    session._closed_by_user = True
    window._set_active_pane(pane)
    with mock.patch.object(window, "_focused_pane_widget", return_value=pane):
        assert window._open_terminal_for_focus() is None
    assert not any(t.is_local for t in window._terminal_panes)
    assert "closed; reconnect" in window.statusBar().currentMessage()


def test_happy_a_reconnecting_profile_terminal_gives_its_old_reference_back(window,
                                                                            telnet_server):
    """The profile's session closed under a running terminal; Restart
    connects anew - holding one reference, not the old one too."""
    from ui.terminal_pane import TerminalPaneWidget

    server, work = telnet_server
    _pane, profile, session = telnet_pane(window, server, work)
    term = TerminalPaneWidget(label=profile.name, profile=profile,
                              connection_manager=window._connection_manager)
    window._wire_terminal_pane(term)
    window._place_terminal_pane(term, None)
    assert until(lambda: "$" in screen_text(term), 10)
    assert term._refs == 1
    session.close()  # (the link is gone, and with it the password it held)
    asked = []

    def ask(*args, **_kw):
        asked.append(args[2])
        return PASSWORD, True

    with mock.patch("PyQt6.QtWidgets.QInputDialog.getText", side_effect=ask):
        term._restart_session()
        assert until(lambda: term.transport is not None and term.transport.backend is not session
                     and "$" in screen_text(term), 10), screen_text(term)
    assert len(asked) == 1
    assert term._refs == 1  # (the old reference was given back before the new one)
    window._close_terminal_pane(term)


def test_security_nothing_blocks_on_the_gui_thread(window, telnet_server, phone, tmp_path,
                                                   monkeypatch):
    """The reviewer's probe: New Shell lists and opens Telnet, ADB, rlogin
    and WinRM shells, they resize, take keys and close, Open Terminal Here -
    with connect / DNS / send / receive / fork / waitpid / which watched on
    the GUI thread."""
    pytest.importorskip("winrm")
    import pty
    import subprocess

    from tests.test_remote_terminals import FakeWinRMProtocol

    from core.rsh_client import RshSession
    from core.winrm_client import WinRMSession

    server, work = telnet_server
    tpane, _tprof, _ = telnet_pane(window, server, work)
    device, _shell, adb = phone
    aprof = ConnectionProfile(name="pixel", protocol="adb", host="127.0.0.1", port=device.port)
    window._add_pane_to_splitter(window._root_splitter, adb, profile=aprof)
    monkeypatch.setenv("PATH", f"{_fake_programs(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    RS.refresh_rlogin()
    rsh = RshSession(host="oldbox", username="root")
    rprof = ConnectionProfile(name="old", protocol="rsh", host="oldbox", username="root", port=514)
    rpane = window._add_pane_to_splitter(window._root_splitter, rsh, profile=rprof)
    window._pane_profiles[rpane] = rprof
    win = WinRMSession("winbox", "u", "pw", port=5986)
    fake = FakeWinRMProtocol()
    win.terminal_protocol = lambda _t: fake
    wpane = type("P", (), {"backend": win})()
    pump(0.3)
    hits: list[str] = []

    def guard(name, real):
        def wrapper(*a, **kw):
            if threading.current_thread() is threading.main_thread():
                hits.append(name)
            return real(*a, **kw)
        return wrapper

    patches = [mock.patch.object(socket.socket, "connect", guard("connect", socket.socket.connect)),
               mock.patch.object(socket, "getaddrinfo", guard("getaddrinfo", socket.getaddrinfo)),
               mock.patch.object(socket, "create_connection",
                                 guard("create_connection", socket.create_connection)),
               mock.patch.object(subprocess.Popen, "__init__",
                                 guard("Popen", subprocess.Popen.__init__)),
               mock.patch.object(pty, "fork", guard("pty.fork", pty.fork)),
               mock.patch.object(os, "waitpid", guard("waitpid", os.waitpid)),
               mock.patch.object(shutil, "which", guard("which", shutil.which)),
               mock.patch.object(socket.socket, "recv", guard("recv", socket.socket.recv)),
               mock.patch.object(socket.socket, "sendall", guard("sendall", socket.socket.sendall))]
    terms = [local_terminal(window)]  # (made before the watch: a local shell forks here)
    for p in patches:
        p.start()
    try:
        for needle in ("telnet ·", "adb ·", "root@oldbox"):
            action(open_menu(terms[0]), needle).trigger()
            pump(0.05)
        with mock.patch.dict(window._pane_profiles, {wpane: ConnectionProfile(
                name="win", protocol="winrm", host="winbox", port=5986, username="u")}):
            window._open_terminal_pane_at(wpane, "C:\\Users\\u", beside=window._active_pane)
        opened = window._terminal_panes[-4:]
        pump(2.0)
        for t in opened:
            t._on_grid_resized(30, 90)
            t._on_input(b"echo hi\r")
        pump(1.0)
        for t in opened:
            window._close_terminal_pane(t)
        pump(0.5)
        window._open_terminal_here(tpane, str(work))
        pump(0.5)
    finally:
        for p in patches:
            p.stop()
    assert hits == [], hits
