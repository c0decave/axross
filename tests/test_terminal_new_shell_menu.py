"""New Shell ▾ in a terminal pane's header: a shell on a host that is open
anyway (the user: "when shells are open as panes, a dropdown there should
open a shell on a host that is currently open, e.g. via a shell, SFTP or
telnet").

* The menu is built as it opens: Local Shell, then every host open in a
  file pane or a terminal pane - once per host, with its protocol,
  ``user@host`` and where it is open - then the connections without a
  shell, disabled, with the reason.
* A shell opens on the SSH transport already there (a new channel, no
  connect), in a pane beside this terminal, in the file pane's folder.
* A connection that closed after the menu was built opens nothing and
  says so; no hang, no crash.
* The new pane holds its own reference: the connection outlives the file
  pane while the shell runs, and closes with the last pane.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from core import terminal_here as TH  # noqa: E402
from core.profiles import ConnectionProfile  # noqa: E402
from core.ram_fs import RamFsSession  # noqa: E402
from tests.test_terminal_panes_open_here import (  # noqa: E402,F401 - fixtures
    APP,
    FakeChannel,
    FakeTransport,
    SshLikeRam,
    folders,
    home,
    pump,
    settings,
    until,
    window,
)

ROOT = Path(__file__).resolve().parent.parent


# -- helpers ---------------------------------------------------------------------------------------


def profile(name, protocol="sftp", host="nas", user="alice", port=None):
    from core.profiles import default_port

    return ConnectionProfile(name=name, protocol=protocol, host=host, username=user,
                             port=port if port is not None else default_port(protocol))


def _ssh_pane(win, transport, folder, prof=None):
    """A file pane on an SSH transport, in *folder* (made on its RAM disk)."""
    backend = SshLikeRam(transport)
    path = ""
    for part in folder.strip("/").split("/"):
        path += "/" + part
        backend.mkdir(path)
    pane = win._add_pane_to_splitter(win._root_splitter, backend)
    if prof is not None:
        win._pane_profiles[pane] = prof
    pane.navigate(folder)
    pump(0.05)
    return pane


def plain_pane(win, prof, folder="/data"):
    """A file pane of a protocol without a shell (FTP, WMI, ...)."""
    backend = RamFsSession(label=prof.protocol)
    backend.mkdir(folder)
    pane = win._add_pane_to_splitter(win._root_splitter, backend)
    win._pane_profiles[pane] = prof
    pane.navigate(folder)
    pump(0.05)
    return pane


def local_terminal(win):
    term = win._open_terminal_pane_at(None, str(Path.home()))
    pump(0.05)
    return term


def open_menu(term):
    menu = term._btn_new_shell.menu()
    menu.aboutToShow.emit()
    return menu


def entries(menu):
    return [(a.text(), a.isEnabled()) for a in menu.actions() if not a.isSeparator()]


def action(menu, part):
    return next(a for a in menu.actions() if part in a.text())


class _Inactive(FakeTransport):
    def __init__(self):
        super().__init__()
        self.active = True

    def is_active(self):
        return self.active


# -- the list --------------------------------------------------------------------------------------


def test_happy_the_header_has_the_new_shell_button(window):
    term = local_terminal(window)
    button = term._btn_new_shell
    assert button.isVisible() and button.menu() is not None
    assert "New Shell" in button.toolTip()


def test_happy_every_open_host_once_with_protocol_target_and_place(window):
    window.resize(3000, 900)  # (room for every pane in one workspace)
    pump(0.1)
    t_nas, t_web = FakeTransport(), FakeTransport()
    nas = profile("nas")
    first = _ssh_pane(window, t_nas, "/srv/a", nas)
    _ssh_pane(window, t_nas, "/srv/b", nas)                       # the same connection again
    _ssh_pane(window, t_web, "/srv/www", profile("web", "scp", "web.example", "bob", 2222))
    plain_pane(window, profile("ftp", "ftp", "files.example", "carol"))
    plain_pane(window, profile("wmi", "wmi", "winbox", "admin"))
    term = local_terminal(window)
    ssh_term = window._open_terminal_pane_at(first, "/srv/a")    # a shell on nas too
    pump(0.05)

    shown = entries(open_menu(term))
    texts = [t for t, _ in shown]
    assert texts[0] == "Local Shell" and shown[0][1]
    assert texts[1] == "sftp · alice@nas · file pane /srv/a (+2 more)"
    assert texts[2] == "scp · bob@web.example:2222 · file pane /srv/www"
    # Without a shell: after the others, disabled, the reason as tooltip.
    assert texts[3] == "ftp · carol@files.example · file pane /data – no shell"
    assert texts[4] == "wmi · admin@winbox · file pane /data – no shell"
    assert [e for _, e in shown] == [True, True, True, False, False]
    menu = term._btn_new_shell.menu()
    assert "WMI reads file information only: it runs no commands" in \
        action(menu, "winbox").toolTip()
    assert "FTP: axross has no terminal" in action(menu, "carol@files").toolTip()
    # The local file pane (the window's first) is Local Shell's, no host.
    assert len(shown) == 5
    assert ssh_term in window._terminal_panes


def test_happy_the_menu_of_an_ssh_terminal_names_itself(window):
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv/a", profile("nas"))
    term = window._open_terminal_pane_at(pane, "/srv/a")
    window._close_pane(pane)
    pump(0.1)
    texts = [t for t, _ in entries(open_menu(term))]
    assert texts[1] == "sftp · alice@nas · this terminal"


def test_edge_two_profiles_to_one_account_are_two_entries_told_apart(window):
    # Two jump hosts to one inner address: other machines, other entries.
    _ssh_pane(window, FakeTransport(), "/a", profile("via-east", host="10.0.0.5"))
    _ssh_pane(window, FakeTransport(), "/b", profile("via-west", host="10.0.0.5"))
    texts = [t for t, _ in entries(open_menu(local_terminal(window)))]
    assert "sftp · alice@10.0.0.5 [via-east] · file pane /a" in texts
    assert "sftp · alice@10.0.0.5 [via-west] · file pane /b" in texts


def test_edge_a_down_ssh_pane_is_listed_disabled_with_reconnect(window):
    transport = _Inactive()
    _ssh_pane(window, transport, "/srv", profile("nas"))
    transport.active = False
    menu = open_menu(local_terminal(window))
    shown = entries(menu)
    assert ("No open connection with a shell", False) in shown
    down = action(menu, "alice@nas")
    assert not down.isEnabled() and "reconnect" in down.toolTip()


def test_edge_a_host_in_another_workspace_says_which(window):
    _ssh_pane(window, FakeTransport(), "/srv", profile("nas"))
    ws = window.new_workspace(with_pane=True, activate=True)
    pump(0.1)
    term = local_terminal(window)
    assert window.workspace_of(term) is ws
    texts = [t for t, _ in entries(open_menu(term))]
    first = window.numbered_workspaces()[0]
    assert texts[1] == f"sftp · alice@nas · file pane /srv in {first.name}"


def test_security_a_server_folder_is_shown_as_written(window):
    _ssh_pane(window, FakeTransport(), "/srv/R&D <b>x</b>", profile("nas"))
    menu = open_menu(local_terminal(window))
    act = action(menu, "alice@nas")
    assert "R&&D <b>x</b>" in act.text()  # (an & is no mnemonic)


# -- opening a shell -------------------------------------------------------------------------------


def test_happy_a_host_opens_on_its_own_transport_in_the_pane_s_folder(window, monkeypatch):
    transport = FakeTransport()
    nas = profile("nas")
    _ssh_pane(window, transport, "/srv/my app", nas)
    term = local_terminal(window)
    connects = []
    monkeypatch.setattr(window._connection_manager, "connect",
                        lambda *a, **k: connects.append(a) or pytest.fail("connected again"))
    action(open_menu(term), "alice@nas").trigger()
    pump(0.1)
    new = window._terminal_panes[-1]
    assert new is not term and not new.is_local
    assert new.transport is transport and new.profile is nas
    assert new.start_directory == "/srv/my app"
    assert until(lambda: transport.channels
                 and TH.remote_cd_command("/srv/my app") in transport.channels[-1].sent)
    assert connects == []
    # Beside the terminal the menu belongs to.
    assert new.parent() is term.parent()
    assert new.parent().indexOf(new) == new.parent().indexOf(term) + 1


def test_happy_a_host_open_only_in_a_terminal_opens_there_too(window):
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv/x", profile("nas"))
    first = window._open_terminal_pane_at(pane, "/srv/x")
    window._close_pane(pane)
    pump(0.1)
    action(open_menu(first), "alice@nas").trigger()
    pump(0.1)
    new = window._terminal_panes[-1]
    assert new is not first and new.transport is transport
    assert new.start_directory == "/srv/x"
    assert until(lambda: len(transport.channels) == 2)


def test_happy_local_shell_opens_a_local_pane(window):
    term = local_terminal(window)
    action(open_menu(term), "Local Shell").trigger()
    pump(0.1)
    assert len(window._terminal_panes) == 2 and window._terminal_panes[-1].is_local


def test_regression_a_slow_server_never_holds_the_window(window):
    transport = FakeTransport(delay=0.6)
    _ssh_pane(window, transport, "/srv", profile("nas"))
    term = local_terminal(window)
    menu = open_menu(term)
    started = time.monotonic()
    action(menu, "alice@nas").trigger()
    assert time.monotonic() - started < 0.4
    assert until(lambda: transport.channels, 5)


def test_sad_a_connection_gone_before_the_click_opens_nothing_and_says_so(window):
    transport = _Inactive()
    pane = _ssh_pane(window, transport, "/srv", profile("nas"))
    term = local_terminal(window)
    act = action(open_menu(term), "alice@nas")
    transport.active = False                      # closed while the menu was open
    with mock.patch("ui.shell_hosts.QMessageBox.information") as told:
        act.trigger()
        pump(0.05)
    assert window._terminal_panes == [term]
    assert transport.channels == []
    told.assert_called_once()
    assert "closed" in told.call_args.args[2]
    assert pane in window._panes


def test_sad_a_file_pane_closed_before_the_click_opens_nothing(window):
    pane = _ssh_pane(window, FakeTransport(), "/srv", profile("nas"))
    term = local_terminal(window)
    act = action(open_menu(term), "alice@nas")
    window._close_pane(pane)
    pump(0.1)
    with mock.patch("ui.shell_hosts.QMessageBox.information") as told:
        act.trigger()
        pump(0.05)
    assert window._terminal_panes == [term]
    told.assert_called_once()


def test_edge_the_terminal_closed_before_the_click_still_opens_beside_the_pane(window):
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv", profile("nas"))
    term = local_terminal(window)
    from PyQt6.QtWidgets import QMenu

    from ui import shell_hosts

    hosts = shell_hosts.fill_menu(window, term, QMenu())
    window._close_terminal_pane(term)
    pump(0.05)
    shell_hosts.open_on_host(window, hosts[0], term)
    pump(0.1)
    (new,) = window._terminal_panes
    assert new.transport is transport
    assert new.parent().indexOf(new) == new.parent().indexOf(pane) + 1


# -- references ------------------------------------------------------------------------------------


class _Session(SshLikeRam):
    """An SSH session as the ConnectionManager holds it."""

    def __init__(self):
        super().__init__(_Inactive(), name="alice@nas")
        self.disconnects = 0

    @property
    def connected(self):
        return self._fake_transport.active

    def disconnect(self):
        self.disconnects += 1
        self._fake_transport.active = False


def test_happy_references_follow_the_panes(window, monkeypatch):
    cm = window._connection_manager
    made = []

    def create(_cm, _resolved, *_a, **_kw):
        made.append(_Session())
        return made[-1]

    monkeypatch.setattr(type(cm), "_create_session", create)
    nas = profile("nas")
    nas.proxy_mode = "none"
    session = cm.connect(nas)                      # the file pane's reference
    session.mkdir("/srv")
    pane = window._add_pane_to_splitter(window._root_splitter, session, nas)
    pane.navigate("/srv")
    pump(0.05)
    term = local_terminal(window)
    action(open_menu(term), "alice@nas").trigger()
    pump(0.1)
    new = window._terminal_panes[-1]
    assert new.holds_session
    key = cm._session_key(nas)
    assert cm._ref_counts[key] == 2
    # The file pane closes: the shell keeps the connection.
    window._close_pane(pane)
    assert until(lambda: cm._ref_counts.get(key) == 1)
    assert session.disconnects == 0 and session.connected
    # The shell closes too: the connection goes.
    window._close_terminal_pane(new)
    assert until(lambda: session.disconnects == 1)
    assert key not in cm._ref_counts and made == [session]


# -- core: grouping --------------------------------------------------------------------------------


def test_edge_targets_ports_and_addresses():
    assert TH.host_target("sftp", "alice", "nas", 22) == "alice@nas"
    assert TH.host_target("sftp", "alice", "nas", 2222) == "alice@nas:2222"
    assert TH.host_target("telnet", "", "router", 23) == "router"
    assert TH.host_target("sftp", "root", "fe80::1", 22) == "root@[fe80::1]"


def test_edge_one_transport_is_one_entry_whatever_it_is_called():
    shared = object()
    a = TH.ShellSource("a", protocol="sftp", user="u", host="h", port=22, transport=shared,
                       place="file pane /")
    b = TH.ShellSource("b", protocol="ssh", user="", host="", target_text="u@h",
                       transport=shared, place="terminal")
    c = TH.ShellSource("c", protocol="ftp", user="u", host="h", port=21, reason="no", place="x")
    hosts = TH.group_shell_hosts([c, a, b])
    assert [h.sources[0].ref for h in hosts] == ["a", "c"]
    assert hosts[0].places == ["file pane /", "terminal"]
    assert hosts[1].reason == "no" and not hosts[1].has_shell


def test_edge_a_live_place_leads_a_host_found_down_first():
    down = TH.ShellSource("down", protocol="sftp", user="u", host="h", port=22,
                          profile_name="p", reason="reconnect", place="file pane /a")
    live = TH.ShellSource("live", protocol="sftp", user="u", host="h", port=22,
                          profile_name="p", transport=object(), place="file pane /b")
    (host,) = TH.group_shell_hosts([down, live])
    assert host.has_shell and host.sources[0].ref == "live"


# -- i18n ------------------------------------------------------------------------------------------


NEW_TEXTS = (
    "New Shell",
    "New Shell: a local one, or on a host open in axross",
    "Not in a window",
    "A local shell in your home folder",
    "No open connection with a shell",
    "A new shell on this connection (no new login), in a new terminal pane.",
    "Open in: {places}",
    "Saved connection: {name}",
    "{entry} – no shell",
    "{place} in {workspace}",
    "{place} (+{count} more)",
    "file pane {folder}",
    "file pane",
    "this terminal",
    "terminal",
    "The connection to {host} is closed: no shell was opened. Connect to it again "
    "(or pick another host) and try once more.",
    "{protocol}: axross has no terminal for this protocol. A shell opens locally and on SSH "
    "(SFTP / SCP), Telnet, rlogin (rsh), ADB and WinRM connections.",
    "{name} is no longer pinned: the keys go to the new terminal.",
    "Terminal Pane on Ho&st",
    "No SSH (SFTP / SCP), Telnet, rsh, ADB or WinRM connection is open in axross: connect to "
    "a host first.",
    "A Terminal Pane on this computer or on a host open in axross",
)


def test_happy_every_new_text_has_a_german_entry_with_its_placeholders():
    import re

    german = json.loads((ROOT / "resources" / "i18n" / "de.json").read_text(encoding="utf-8"))
    for text in NEW_TEXTS:
        assert text in german, text
        assert sorted(re.findall(r"{\w+}", german[text])) == sorted(re.findall(r"{\w+}", text))


def test_happy_the_usage_guides_describe_it_in_three_languages():
    for name, word in (("USAGE.md", "New Shell"), ("USAGE_de.md", "Neue Shell"),
                       ("USAGE_es.md", "New Shell")):
        assert word in (ROOT / "docs" / name).read_text(encoding="utf-8"), name


# -- review F1: one entry per transport, never another one at the click ----------------------------


def test_security_a_repointed_profile_is_two_entries_and_never_falls_over(window):
    """Profile "prod" moved from old.example to new.example: the old pane
    keeps the old one. Two transports - two entries; the old one dropped
    before the click opens nothing, not a shell on new.example."""
    window.resize(2600, 800)
    old_t, new_t = _Inactive(), FakeTransport()
    _ssh_pane(window, old_t, "/a", profile("prod", host="old.example"))
    _ssh_pane(window, new_t, "/b", profile("prod", host="new.example"))
    term = local_terminal(window)
    menu = open_menu(term)
    texts = [t for t, _ in entries(menu)]
    assert "sftp · alice@old.example · file pane /a" in texts
    assert "sftp · alice@new.example · file pane /b" in texts
    act = action(menu, "old.example")
    old_t.active = False
    with mock.patch("ui.shell_hosts.QMessageBox.information") as told:
        act.trigger()
        pump(0.1)
    told.assert_called_once()
    assert window._terminal_panes == [term]
    assert new_t.channels == [] and old_t.channels == []


def _ssh_terminal(win, transport, label="SSH: root@192.168.1.1", cwd=None):
    from ui.terminal_pane import TerminalPaneWidget

    term = TerminalPaneWidget(transport=transport, label=label,
                              connection_manager=win._connection_manager, cwd=cwd)
    win._show_new_terminal_pane(term, None)
    pump(0.05)
    return term


def test_security_two_shells_to_one_label_behind_other_jump_hosts_stay_apart(window):
    window.resize(2600, 800)
    first_t, second_t = _Inactive(), FakeTransport()
    _ssh_terminal(window, first_t)
    _ssh_terminal(window, second_t)
    term = local_terminal(window)
    menu = open_menu(term)
    texts = [t for t, _ in entries(menu) if "192.168.1.1" in t]
    assert texts == ["ssh · root@192.168.1.1 [1] · terminal",
                     "ssh · root@192.168.1.1 [2] · terminal"]
    # The second router: its own transport, not the first one's.
    action(menu, "[2]").trigger()
    pump(0.1)
    assert window._terminal_panes[-1].transport is second_t
    # The first one gone before the click: nothing, not the second router.
    menu = open_menu(term)
    act = action(menu, "[1]")
    first_t.active = False
    before = list(window._terminal_panes)
    with mock.patch("ui.shell_hosts.QMessageBox.information") as told:
        act.trigger()
        pump(0.1)
    told.assert_called_once()
    assert window._terminal_panes == before
    assert len(second_t.channels) == 2  # (its own shell and the one opened above)


def test_sad_a_terminal_only_host_gone_before_the_click_opens_nothing(window):
    transport = _Inactive()
    source = _ssh_terminal(window, transport, "SSH: lab (alice@lab)", cwd="/srv")
    term = local_terminal(window)
    act = action(open_menu(term), "alice@lab")
    transport.active = False
    before = list(window._terminal_panes)
    with mock.patch("ui.shell_hosts.QMessageBox.information") as told:
        act.trigger()
        pump(0.05)
    told.assert_called_once()
    assert window._terminal_panes == before and len(transport.channels) == 1
    assert source in window._terminal_panes


def test_edge_a_terminal_whose_link_is_down_is_not_listed(window):
    transport = _Inactive()
    _ssh_terminal(window, transport, "SSH: lab (alice@lab)")
    transport.active = False
    texts = [t for t, _ in entries(open_menu(local_terminal(window)))]
    assert not any("alice@lab" in t for t in texts)


def test_happy_the_workspace_of_the_menu_comes_first(window):
    _ssh_pane(window, FakeTransport(), "/one", profile("far", host="far.example"))
    ws = window.new_workspace(with_pane=True, activate=True)
    pump(0.1)
    window._add_pane_to_splitter(window._root_splitter, SshLikeRam(FakeTransport()))
    near = window._panes[-1]
    window._pane_profiles[near] = profile("near", host="near.example")
    pump(0.05)
    term = local_terminal(window)
    assert window.workspace_of(term) is ws
    texts = [t for t, _ in entries(open_menu(term))]
    hosts = [t for t in texts if "example" in t]
    assert "near.example" in hosts[0] and "far.example" in hosts[1]


# -- review F2: a pinned terminal never takes what is typed into the new one -----------------------


def _typed(term, text="a"):
    from PyQt6.QtTest import QTest

    assert until(lambda: term.is_running and not getattr(term._session, "_starting", False), 5)
    QTest.keyClicks(term._terminal, text)
    pump(0.1)


def _sent(channel) -> bytes:
    return b"".join(channel.sent)


class _KeyChannel(FakeChannel):
    """Takes typed input as a real channel does (send_ready / send)."""

    def send_ready(self) -> bool:
        return True

    def send(self, data) -> int:
        self.sent.append(bytes(data))
        return len(data)


class _KeyTransport(FakeTransport):
    def open_session(self):
        channel = _KeyChannel()
        self.channels.append(channel)
        return channel


def test_security_new_shell_from_a_pinned_pane_gets_the_keys(window):
    window.resize(2600, 800)
    host_a, host_b = _KeyTransport(), _KeyTransport()
    _ssh_pane(window, host_b, "/b", profile("b", host="b.example"))
    pinned = _ssh_terminal(window, host_a, "SSH: a (alice@a.example)")
    assert until(lambda: host_a.channels, 5)
    pinned._btn_pin.setChecked(True)
    assert pinned.is_pinned
    action(open_menu(pinned), "b.example").trigger()
    pump(0.1)
    new = window._terminal_panes[-1]
    assert new.transport is host_b
    _typed(new, "zq")
    assert until(lambda: b"zq" in _sent(host_b.channels[-1]), 3), _sent(host_b.channels[-1])
    assert b"zq" not in _sent(host_a.channels[0])
    assert not pinned.is_pinned
    assert "no longer pinned" in window.statusBar().currentMessage()


def test_security_open_terminal_from_a_pinned_pane_gets_the_keys(window):
    transport = _KeyTransport()
    pinned = _ssh_terminal(window, transport, "SSH: a (alice@a.example)")
    assert until(lambda: transport.channels, 5)
    pinned._btn_pin.setChecked(True)
    pinned.focus_terminal()
    pump(0.05)
    new = window._reopen_terminal_pane(pinned)  # Open Terminal with the pinned pane focused
    pump(0.1)
    assert until(lambda: len(transport.channels) == 2, 5)
    _typed(new, "zq")
    assert until(lambda: b"zq" in _sent(transport.channels[1]), 3)
    assert b"zq" not in _sent(transport.channels[0])
    assert not pinned.is_pinned


def _pinned_ssh(window):
    transport = _KeyTransport()
    pinned = _ssh_terminal(window, transport, "SSH: a (alice@a.example)")
    assert until(lambda: transport.channels, 5)
    pinned._btn_pin.setChecked(True)
    assert pinned.is_pinned
    return pinned, transport.channels[0]


def _recorded(session) -> list[bytes]:
    """What reaches *session* (a local shell's) from now on."""
    got: list[bytes] = []
    write = session.write
    session.write = lambda data: (got.append(bytes(data)), write(data))[1]
    return got


def _type_into_local(term, text="zq") -> list[bytes]:
    from PyQt6.QtTest import QTest

    assert until(lambda: term.is_running, 5)
    got = _recorded(term._session)
    QTest.keyClicks(term._terminal, text)
    pump(0.1)
    return got


def _new_local_terminal(window, before):
    (new,) = [t for t in window._terminal_panes if t not in before]
    return new


def test_security_workspace_menu_add_terminal_pane_gets_the_keys(window):
    pinned, channel = _pinned_ssh(window)
    before = list(window._terminal_panes)
    window._add_terminal_pane_action.trigger()
    pump(0.1)
    got = _type_into_local(_new_local_terminal(window, before))
    assert b"zq" in b"".join(got)
    assert b"zq" not in _sent(channel) and not pinned.is_pinned


def test_security_the_tab_s_add_terminal_pane_gets_the_keys(window):
    pinned, channel = _pinned_ssh(window)
    before = list(window._terminal_panes)
    window._add_terminal_pane_and_show(window.current_workspace())
    pump(0.1)
    got = _type_into_local(_new_local_terminal(window, before))
    assert b"zq" in b"".join(got)
    assert b"zq" not in _sent(channel) and not pinned.is_pinned


def test_security_new_workspace_with_terminal_gets_the_keys(window):
    pinned, channel = _pinned_ssh(window)
    before = list(window._terminal_panes)
    window._new_terminal_workspace_action.trigger()
    pump(0.1)
    got = _type_into_local(_new_local_terminal(window, before))
    assert b"zq" in b"".join(got)
    assert b"zq" not in _sent(channel) and not pinned.is_pinned


def test_security_open_terminal_here_into_the_panel_gets_the_keys(window, settings, home):
    from PyQt6.QtTest import QTest

    pinned, channel = _pinned_ssh(window)
    settings[TH.OPEN_IN_SETTING] = TH.OPEN_IN_PANEL
    local = window._panes[0]
    window._open_terminal_here(local, str(home))
    pump(0.2)
    dock = window._terminal_dock
    tab = dock._tabs.get(dock._current_key())
    assert until(lambda: tab.session is not None and tab.session.is_active, 5)
    got = _recorded(tab.session)
    QTest.keyClicks(dock._terminal, "zq")
    pump(0.1)
    assert b"zq" in b"".join(got)
    assert b"zq" not in _sent(channel) and not pinned.is_pinned


# -- review F4: the toolbar's Terminal Pane on Host is the same list -------------------------------


def test_happy_terminal_pane_on_host_is_the_same_list_and_in_the_pane_menu(window):
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv/www", profile("nas"))
    window._set_active_pane(pane)
    host_menu = window._terminal_on_host_menu
    pane_menu = next(a.menu() for a in window.menuBar().actions() if a.text() == "&Pane")
    assert host_menu.menuAction() in pane_menu.actions()
    assert host_menu.menuAction() in window._shell_action.menu().actions()
    host_menu.aboutToShow.emit()
    texts = [t.replace("&", "") for t, _ in entries(host_menu)]
    assert texts[:2] == ["Local Shell", "sftp · alice@nas · file pane /srv/www"]
    action(host_menu, "alice@nas").trigger()
    pump(0.1)
    (new,) = window._terminal_panes
    assert new.transport is transport and new.start_directory == "/srv/www"
    assert new.parent().indexOf(new) == new.parent().indexOf(pane) + 1


def test_security_a_down_place_never_joins_another_machine_s_entry(window):
    """Profile "prod" repointed: the live pane is on new.example, the one on
    old.example is down - listed on its own with the reconnect hint, not as
    "+1 more" of new.example (confirmation review N2)."""
    window.resize(2600, 800)
    old_t = _Inactive()
    _ssh_pane(window, old_t, "/a", profile("prod", host="old.example"))
    _ssh_pane(window, FakeTransport(), "/b", profile("prod", host="new.example"))
    old_t.active = False
    menu = open_menu(local_terminal(window))
    texts = [t for t, _ in entries(menu)]
    assert "sftp · alice@new.example · file pane /b" in texts
    down = action(menu, "old.example")
    assert not down.isEnabled() and "reconnect" in down.toolTip()
    assert down.text().startswith("sftp · alice@old.example · file pane /a")


def test_edge_alike_entries_keep_their_numbers_in_every_workspace(window):
    window.resize(2600, 800)
    first_t, second_t = FakeTransport(), FakeTransport()
    first = _ssh_terminal(window, first_t)
    ws1 = window.workspace_of(first)
    ws2 = window.new_workspace(with_pane=True, activate=True)
    pump(0.1)
    _ssh_terminal(window, second_t)        # opened second, in the workspace on screen

    def numbers():
        hosts = shell_hosts.fill_menu(window, window._shell_anchor(), QMenu())
        return {h.target(): h.lead.transport for h in hosts if "192.168.1.1" in h.target()}

    from PyQt6.QtWidgets import QMenu

    from ui import shell_hosts

    seen_in_2 = numbers()
    window.switch_workspace(ws1)
    pump(0.1)
    seen_in_1 = numbers()
    assert seen_in_1 == seen_in_2
    assert seen_in_1["root@192.168.1.1 [1]"] is first_t
    assert window.current_workspace() is ws1 and ws2 is not ws1


# -- review F3, F5, F6: texts ----------------------------------------------------------------------


def test_happy_a_remote_shell_protocol_without_a_terminal_is_named_not_its_class(window):
    plain_pane(window, profile("r", "rsh", "oldbox", "root"))
    menu = open_menu(local_terminal(window))
    tip = action(menu, "oldbox").toolTip()
    assert "axross has no terminal for this protocol" in tip
    assert "RamFsSession" not in tip and "Session has no shell" not in tip


def test_security_the_closed_message_shows_a_host_name_as_written(window):
    transport = _Inactive()
    _ssh_pane(window, transport, "/srv", profile("x", host="<b>evil</b>"))
    term = local_terminal(window)
    act = action(open_menu(term), "evil")
    transport.active = False
    with mock.patch("ui.shell_hosts.QMessageBox.information") as told:
        act.trigger()
    text = told.call_args.args[2]
    assert "&lt;b&gt;evil&lt;/b&gt;" in text and "<b>evil" not in text


def test_security_a_tab_in_a_folder_fakes_no_shortcut(window):
    _ssh_pane(window, FakeTransport(), "/srv/x\tCtrl+Alt+Del", profile("nas"))
    act = action(open_menu(local_terminal(window)), "alice@nas")
    assert "\t" not in act.text() and "\t" not in act.toolTip()
    assert "x Ctrl+Alt+Del" in act.text()


def test_edge_a_long_host_name_is_cut_to_a_sane_width(window):
    from ui.shell_hosts import MENU_TEXT_CHARS

    host = "h" * 90 + ".example"
    _ssh_pane(window, FakeTransport(), "/srv", profile("long", host=host))
    menu = open_menu(local_terminal(window))
    act = action(menu, "alice@")
    metrics = menu.fontMetrics()
    assert metrics.horizontalAdvance(act.text()) <= metrics.averageCharWidth() * MENU_TEXT_CHARS
    assert "…" in act.text() and host in act.toolTip()
    assert menu.sizeHint().width() < 1000


# -- review F7: the header -------------------------------------------------------------------------


def test_happy_the_host_stays_in_the_title_at_the_minimum_width(window):
    term = _ssh_terminal(window, FakeTransport(), "SSH: lab (alice@lab)", cwd="/srv/a/long/way")
    term.setFixedWidth(term.minimumWidth())
    pump(0.2)
    assert term.width() == 220
    assert "alice@lab" in term._title.text(), term._title.text()


def test_edge_the_title_s_shorter_forms():
    from ui.terminal_pane import _TerminalTitle

    assert _TerminalTitle.shell_forms("\u2588 SSH: lab (alice@lab)") == [
        "\u2588 SSH: lab (alice@lab)", "SSH: lab (alice@lab)", "lab (alice@lab)", "alice@lab"]
    assert _TerminalTitle.shell_forms("\u2588 Local Shell") == ["\u2588 Local Shell", "Local Shell"]


@pytest.mark.parametrize("theme", ["default", "hacker", "modern-dark", "amber"])
def test_happy_the_header_glyphs_have_room_in_every_theme(window, theme):
    """☆, ⇄ and +▾ keep a contents box for their glyph under the themes'
    "QPushButton { padding: 4px 8px }" (⇄ showed only Qt's arrow)."""
    from PyQt6.QtWidgets import QStyle, QStyleOptionButton

    window._apply_theme(theme)
    pump(0.05)
    try:
        term = local_terminal(window)
        for button in (term._btn_bookmark, term._btn_workspace, term._btn_new_shell):
            option = QStyleOptionButton()
            button.initStyleOption(option)
            box = button.style().subElementRect(QStyle.SubElement.SE_PushButtonContents,
                                                option, button)
            glyph = button.fontMetrics().horizontalAdvance(button.text())
            assert box.width() >= glyph, (theme, button.text(), box.width(), glyph)
            assert "menu-indicator" in button.styleSheet()
    finally:
        window._apply_theme("modern")
