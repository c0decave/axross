"""File > Virtual Machines…: the dialog and the window around it (offscreen)."""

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
keyring = pytest.importorskip("keyring")

from PyQt6.QtWidgets import QApplication  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does
from core import credentials  # noqa: E402
from core.vm import access as A  # noqa: E402
from core.vm import discover as D  # noqa: E402
from core.vm import settings as S  # noqa: E402
from core.vm.journal import Journal  # noqa: E402
from tests.test_vm_access import FakeNet  # noqa: E402
from tests.test_vm_discover import FakeSsh  # noqa: E402
from tests.vm_fakes import FakeVmEnv  # noqa: E402
from ui.vm_dialog import VmDialog, hypervisor_icon  # noqa: E402

APP = QApplication.instance() or QApplication([])
pytestmark = pytest.mark.skipif(not hasattr(os, "killpg"), reason="POSIX fakes")


def pump(until, seconds: float = 30.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until():
            return True
        time.sleep(0.01)
    return until()


class RecordingRing:
    def __init__(self):
        self.store = {}
        self.calls = []

    def _note(self, what, entry):
        self.calls.append((what, entry, threading.current_thread() is threading.main_thread()))

    def get_password(self, service, entry):
        self._note("get", entry)
        return self.store.get((service, entry))

    def set_password(self, service, entry, value):
        self._note("set", entry)
        self.store[(service, entry)] = value

    def delete_password(self, service, entry):
        self._note("delete", entry)
        self.store.pop((service, entry), None)


@pytest.fixture
def ring(monkeypatch):
    fake = RecordingRing()
    monkeypatch.setattr(credentials, "_ensure_non_interactive_keyring", lambda: None)
    monkeypatch.setattr(credentials, "_keyring_usable", True)
    monkeypatch.setattr(keyring, "get_password", fake.get_password)
    monkeypatch.setattr(keyring, "set_password", fake.set_password)
    monkeypatch.setattr(keyring, "delete_password", fake.delete_password)
    return fake


@pytest.fixture
def env(tmp_path, monkeypatch, ring):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    e = FakeVmEnv(tmp_path / "fakes", vbox="vbox70", vmrun="ws17", virsh="libvirt10", powershell="missing")
    e.guest_sshd(installed=False)
    return e


def make_dialog(env, net=None, **kw):
    def access_class(vm, host, **akw):
        akw["connector"] = net if net is not None else FakeNet(env)
        return A.VmAccess(vm, host, **akw)

    dialog = VmDialog(hosts_provider=lambda: [env.host()], access_class=access_class, **kw)
    return dialog


def select(dialog, name):
    for row, vm in enumerate(dialog._vms):
        if vm.name == name:
            dialog._table.selectRow(row)
            APP.processEvents()
            return vm
    raise AssertionError(name)


def refreshed(dialog):
    dialog.refresh()
    assert pump(lambda: not dialog._busy and dialog._vms)
    return dialog


def test_lists_the_vms_of_every_hypervisor_with_ip_os_and_state(env):
    dialog = refreshed(make_dialog(env))
    table = dialog._table
    rows = {table.item(r, 2).text(): [table.item(r, c).text() for c in range(7)] for r in range(table.rowCount())}
    assert len(rows) == 7
    ub = rows["Ubuntu 22.04 LTS"]
    assert ub[0] == "local" and ub[1] == "VirtualBox" and ub[3].startswith("Linux") and ub[4] == "10.0.2.15" \
        and ub[5] == "running"
    assert rows["Win11 Test"][3].startswith("Windows") and rows["fedora-server"][1] == "QEMU/KVM (libvirt)"
    assert not table.item(0, 1).icon().isNull() and not hypervisor_icon("hyperv").isNull()
    assert "7 running" in dialog._summary.text()
    assert dialog._table.currentRow() == 0 and dialog._files_btn.isEnabled()


def test_hostile_names_show_as_plain_one_line_text(env):
    env.set(vbox="hostile", vmrun="missing", virsh="missing")
    dialog = refreshed(make_dialog(env))
    for r in range(dialog._table.rowCount()):
        text = dialog._table.item(r, 2).text()
        assert not any(c in text for c in "\x1b\x07\n\r\u202e")


def test_refresh_never_holds_the_window_and_cancel_ends_it(env, monkeypatch):
    env.set(vbox="hang", vmrun="missing", virsh="missing")
    dialog = make_dialog(env)
    t0 = time.monotonic()
    dialog.refresh()
    assert time.monotonic() - t0 < 0.5 and dialog._busy
    assert dialog._bar.isVisibleTo(dialog) and dialog._cancel_btn.isVisibleTo(dialog) and not dialog._refresh_btn.isEnabled()
    for _ in range(20):                      # the event loop keeps running meanwhile
        APP.processEvents()
        time.sleep(0.01)
    dialog._cancel_btn.click()
    # the tool is killed at once, the dialog is free again and shows nothing late
    assert pump(lambda: not dialog._busy, 5)
    assert dialog.wait_idle(10) and dialog._vms == [] and dialog._refresh_btn.isEnabled()


def test_selecting_a_vm_fills_its_login_and_setting_and_notes(env):
    S.put("virtualbox:5f0c3d4a-1b2c-4d5e-8f90-a1b2c3d4e5f6", user="alice", snapshot_before_write=True)
    dialog = refreshed(make_dialog(env))
    select(dialog, "Ubuntu 22.04 LTS")
    assert dialog._user.text() == "alice" and dialog._snapshot.isChecked() and dialog._password.text() == ""
    vm = select(dialog, "Ubuntu 22")
    assert dialog._user.text() == "" and not dialog._snapshot.isChecked()
    assert "command-line argument" in dialog._note.text()             # the vmrun password-in-argv risk is stated
    select(dialog, "fedora-server")
    assert "needs no login" in dialog._note.text()
    dialog._snapshot.setChecked(True)                                  # saved by a worker
    assert dialog.wait_idle(10)
    assert S.get(vm.key)["snapshot_before_write"] is False
    assert S.get(dialog.selected_vm.key)["snapshot_before_write"] is True


def test_files_runs_the_ladder_off_the_gui_thread_and_emits_the_result(env, ring):
    dialog = refreshed(make_dialog(env))
    vm = select(dialog, "Ubuntu 22.04 LTS")
    got = []
    dialog.opened.connect(lambda result, opening, want: got.append((result, opening, want)))
    dialog._user.setText("tester")
    dialog._password.setText("s3cret")
    dialog._remember.setChecked(True)
    dialog.start("files")
    assert dialog._busy and not dialog._files_btn.isEnabled()
    assert pump(lambda: got)
    result, opening, want = got[0]
    assert want == "files" and result.kind == "guestchannel"            # nothing reachable: the guest channel
    assert result.backend.home() == str(env.home)
    assert "step 6" in dialog._log.toPlainText() and "s3cret" not in dialog._log.toPlainText()
    assert not dialog._busy and "guest channel" in dialog._status.text()
    # remembered: user in the settings, password in the keyring (written off the GUI thread)
    assert S.get(vm.key)["user"] == "tester"
    assert ring.store[("axross", S.keyring_entry(vm, "tester"))] == "s3cret"
    assert ring.calls and all(not main for _what, _entry, main in ring.calls)
    result.backend.close()
    assert env.state["shares"] == []


def test_a_remembered_password_is_read_off_the_gui_thread(env, ring):
    dialog = refreshed(make_dialog(env))
    vm = select(dialog, "Ubuntu 22.04 LTS")
    ring.store[("axross", S.keyring_entry(vm, "tester"))] = "s3cret"
    got = []
    dialog.opened.connect(lambda *a: got.append(a))
    dialog._user.setText("tester")
    dialog.start("shell")
    assert pump(lambda: got)
    assert any(what == "get" for what, _e, _m in ring.calls) and all(not main for _w, _e, main in ring.calls)
    got[0][0].backend.close()


def test_a_missing_login_is_asked_for_not_attempted(env):
    dialog = refreshed(make_dialog(env))
    select(dialog, "Ubuntu 22.04 LTS")
    dialog._user.clear()
    dialog.start("files")
    assert not dialog._busy and "user name" in dialog._status.text()
    assert not [c for c in env.calls if "guestcontrol" in c["argv"]]


def test_a_failure_is_said_with_the_steps(env):
    dialog = refreshed(make_dialog(env))
    select(dialog, "Ubuntu 22.04 LTS")
    dialog._user.setText("tester")
    dialog._password.setText("wrong")
    dialog.start("files")
    assert pump(lambda: not dialog._busy)
    assert "refused the login" in dialog._status.text()
    assert "step 1" in dialog._log.toPlainText() or "step 6" in dialog._log.toPlainText()
    assert dialog._files_btn.isEnabled()
    assert env.state["natpf"] == [] and Journal().entries() == []


def test_cancel_in_the_middle_takes_the_changes_back(env):
    class Slow(FakeNet):
        def port_open(self, host, port, timeout, cancel=None):
            if host == "127.0.0.1":
                time.sleep(0.6)
            return super().port_open(host, port, timeout, cancel)

    dialog = refreshed(make_dialog(env, net=Slow(env, guest_ports={22}), ))
    select(dialog, "Ubuntu 22.04 LTS")
    dialog._user.setText("tester")
    dialog._password.setText("s3cret")
    got = []
    dialog.opened.connect(lambda *a: got.append(a))
    dialog.start("files")
    assert pump(lambda: env.state.get("natpf"), 20)       # the forward is up
    dialog.cancel()
    assert pump(lambda: not dialog._busy, 30)
    assert got == []
    assert dialog.wait_idle(20)
    assert env.state["natpf"] == [] and Journal().entries() == []


def test_hosts_come_from_ssh_sessions_too(env):
    ssh = FakeSsh(env)
    from core.vm.hostexec import LocalHost, SshHost

    dialog = VmDialog(hosts_provider=lambda: [LocalHost(extra_env={"AXROSS_FAKE_DIR": "/nonexistent"}, search_path="/nonexistent"),
                                              SshHost(ssh, "build-host")])
    dialog.refresh()
    assert pump(lambda: not dialog._busy and dialog._vms)
    assert {dialog._table.item(r, 0).text() for r in range(dialog._table.rowCount())} == {"build-host"}
    select(dialog, "fedora-server")
    assert "another computer" in dialog._note.text()


# -- the window ---------------------------------------------------------------------------------------
@pytest.fixture
def window(env, monkeypatch):
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    monkeypatch.setattr(win, "_vm_hosts", lambda: [env.host()])
    yield win
    win._vm_dialog = getattr(win, "_vm_dialog", None)
    win.close()


def test_the_menu_entry_opens_the_dialog(window):
    action = window.findChild(type(window.menuBar().actions()[0]), "axVirtualMachinesAction")
    assert action is not None and "Virtual" in action.text()
    window._open_vm_dialog()
    assert window._vm_dialog.isVisible()
    assert pump(lambda: not window._vm_dialog._busy)


def test_files_on_the_guest_channel_make_a_pane_with_a_banner_and_closing_undoes(window, env):
    from core.vm.guestchannel import GuestCredentials

    vm = next(v for v in D.probe_virtualbox(env.host()).vms if v.name == "Ubuntu 22.04 LTS")
    opening = A.VmAccess(vm, env.host(), creds=GuestCredentials("tester", "s3cret"), connector=FakeNet(env))
    result = opening.open("files")
    before = len(window._panes)
    window._on_vm_opened(result, opening, "files")
    assert len(window._panes) == before + 1
    pane = window._panes[-1]
    assert pane.backend is result.backend and pane._banner.isVisibleTo(pane)
    assert "guest channel" in pane._banner.text() and vm.name in pane._banner.text()
    assert pump(lambda: pane._current_path == str(env.home), 20)
    window._close_pane(pane)
    assert pump(lambda: result.backend._closed, 20)
    assert pump(lambda: Journal().entries() == [], 20)


def test_shell_on_the_guest_channel_is_a_line_mode_terminal(window, env):
    from core.vm.guestchannel import GuestCredentials

    vm = next(v for v in D.probe_libvirt(env.host()).vms if v.name == "fedora-server")
    opening = A.VmAccess(vm, env.host(), creds=GuestCredentials("", ""), connector=FakeNet(env))
    result = opening.open("shell")
    window._on_vm_opened(result, opening, "shell")
    term = window._terminal_panes[-1]
    assert term.transport.kind == "vm" and "fedora-server" in term.session_label
    assert pump(lambda: b"Line mode" in _screen(term) or term.is_running, 20)
    term.shutdown()
    assert pump(lambda: result.backend._closed, 10)


def _screen(term) -> bytes:
    try:
        return term._terminal.screen_text().encode()
    except Exception:  # noqa: BLE001
        return b""


def test_quit_takes_the_changes_back(window, env):
    from core.vm.guestchannel import GuestCredentials

    vm = next(v for v in D.probe_virtualbox(env.host()).vms if v.name == "Ubuntu 22.04 LTS")
    opening = A.VmAccess(vm, env.host(), creds=GuestCredentials("tester", "s3cret"), connector=FakeNet(env, guest_ports={22}),
                         free_port=lambda: 52300)
    opening.open("files")
    assert env.state["natpf"]
    window._release_vm_changes()
    assert pump(lambda: env.state["natpf"] == []) and pump(lambda: A.release_all() == 0)


@pytest.mark.parametrize("how", ["quit now", "waits"])
def test_quitting_never_holds_the_window(window, monkeypatch, how):
    from core.vm import hostexec

    go, ended = threading.Event(), []
    monkeypatch.setattr(A, "release_all", lambda *a: go.wait(20))
    monkeypatch.setattr(hostexec, "end_all", lambda: ended.append(1))
    started = time.monotonic()
    window.close()
    assert time.monotonic() - started < 5  # (10 s of waiting before)
    note = window._vm_quit_note
    assert note.isVisible() and not ended
    if how == "waits":
        go.set()
    else:
        note.quit_button.click()
    assert pump(lambda: not note.isVisible()) and ended == [1]
    go.set()


def test_the_hosts_are_the_ssh_sessions_open_in_the_window(window, env):
    """GUI thread: attributes only - no liveness probe of any session."""
    from core.ssh_client import SSHSession
    from core.vm.hostexec import LocalHost, SshHost

    class Transport:
        def is_active(self):
            return True

    class Profile:
        def __init__(self, name):
            self.name = name

    live, dead, mine = (SSHSession.__new__(SSHSession) for _ in range(3))
    live._profile, live._transport = Profile("build-box"), Transport()
    dead._profile, dead._transport = Profile("gone"), None
    mine._profile, mine._transport = Profile("vm-virtualbox-5f0c3d4a-ssh"), Transport()
    mine._profile._host_key_alias = "vm-virtualbox-x"
    window._connection_manager._sessions = {("a",): live, ("b",): dead, ("c",): mine, ("d",): object()}
    window._connection_manager.active_sessions = lambda: (_ for _ in ()).throw(AssertionError("probes liveness"))
    try:
        hosts = type(window)._vm_hosts(window)           # (the fixture replaced the bound one)
    finally:
        window._connection_manager._sessions = {}
    assert [type(h) for h in hosts] == [LocalHost, SshHost] and hosts[1].label == "build-box"


# -- the remembered password can be seen and forgotten (review L3, H7) -----------------------------
def test_a_remembered_password_is_said_and_can_be_forgotten(env, ring):
    vm = next(v for v in D.probe_virtualbox(env.host()).vms if v.name == "Ubuntu 22.04 LTS")
    ring.store[("axross", S.keyring_entry(vm, "tester"))] = "s3cret"
    S.put(vm.key, user="tester", remembered="tester")
    dialog = refreshed(make_dialog(env))
    select(dialog, "Ubuntu 22.04 LTS")
    assert dialog._forget_btn.isEnabled() and "tester" in dialog._note.text()
    assert "remembered" in dialog._password.placeholderText()
    dialog._forget_btn.click()
    assert dialog.wait_idle(10)
    assert ring.store == {} and S.get(vm.key)["remembered"] == "" and not dialog._forget_btn.isEnabled()
    assert all(not main for _w, _e, main in ring.calls)
    select(dialog, "Win11 Test")
    assert not dialog._forget_btn.isEnabled()


def test_no_password_is_remembered_for_another_computers_vm(env, ring):
    from core.vm.hostexec import SshHost

    dialog = refreshed(make_dialog(env))
    dialog._hosts_provider = lambda: [SshHost(FakeSsh(env), "build-host")]
    dialog._vms = []
    refreshed(dialog)
    select(dialog, "fedora-server")
    assert not dialog._remember.isEnabled()


# -- the window, review H2, H8, H9, L6 --------------------------------------------------------------
def _guest_channel_opening(env):
    from core.vm.guestchannel import GuestCredentials

    vm = next(v for v in D.probe_virtualbox(env.host()).vms if v.name == "Ubuntu 22.04 LTS")
    opening = A.VmAccess(vm, env.host(), creds=GuestCredentials("tester", "s3cret"), connector=FakeNet(env))
    return opening, opening.open("files")


def test_h2_a_guest_channel_pane_runs_nothing_on_the_gui_thread(window, env, monkeypatch):
    from core.vm.guestchannel import GuestChannel

    opening, result = _guest_channel_opening(env)
    original, on_gui = GuestChannel.run_script, []

    def slow(self, script, **kw):
        if threading.current_thread() is threading.main_thread():
            on_gui.append(script)
        time.sleep(1.5)
        return original(self, script, **kw)

    monkeypatch.setattr(GuestChannel, "run_script", slow)
    began = time.monotonic()
    window._on_vm_opened(result, opening, "files")
    took = time.monotonic() - began
    assert on_gui == [] and took < 1.0, f"the window was held for {took:.1f} s"
    assert pump(lambda: window._panes[-1]._current_path == str(env.home), 20)
    opening.release()


def test_h9_closing_a_busy_guest_channel_pane_asks_and_keeps_the_connection(window, env, monkeypatch):
    opening, result = _guest_channel_opening(env)
    window._on_vm_opened(result, opening, "files")
    pane, backend = window._panes[-1], result.backend
    busy = [True]
    monkeypatch.setattr(window._transfer_manager, "busy", lambda b: busy[0] and b is backend)
    asked, answer = [], [False]
    monkeypatch.setattr(window, "_ask_yes_no", lambda title, text: asked.append(text) or answer[0])
    window._close_pane(pane)
    assert asked and pane in window._panes and not backend._closed
    answer[0] = True
    window._close_pane(pane)
    assert pane not in window._panes and not backend._closed       # the transfers still use it
    busy[0] = False
    window._release_idle_connections()
    assert pump(lambda: backend._closed, 10)


def test_h9_unsaved_edits_keep_the_connection(window, env, monkeypatch):
    opening, result = _guest_channel_opening(env)
    window._on_vm_opened(result, opening, "files")
    pane, backend = window._panes[-1], result.backend
    monkeypatch.setattr(window, "_editors_use", lambda b: b is backend)
    monkeypatch.setattr(window, "_unsaved_edits", lambda b: b is backend)
    asked = []
    monkeypatch.setattr(window, "_ask_yes_no", lambda title, text: asked.append(text) or True)
    window._close_pane(pane)
    time.sleep(0.2)
    assert asked and pane not in window._panes and not backend._closed
    opening.release()


def test_h9_rebuilding_the_layout_takes_the_vm_changes_back(window, env):
    opening, result = _guest_channel_opening(env)
    window._on_vm_opened(result, opening, "files")
    window._tear_down_panes([window._panes[-1]], [], [])
    assert pump(lambda: result.backend._closed, 10)


def test_h8_closing_a_vm_shell_tab_on_the_network_takes_the_changes_back(window, env, monkeypatch):
    from core.vm.guestchannel import GuestCredentials

    class Transport:
        def is_active(self):
            return True

        def open_session(self, *a, **k):
            raise OSError("no shell in this test")

    class Session:
        transport, closed = Transport(), False

        def disconnect(self):
            self.closed = True

        def is_connected(self):
            return not self.closed

        connected = property(is_connected)

    class Net(A.Connector):
        def port_open(self, host, port, timeout, cancel=None):
            return host == "127.0.0.1"

    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    manager, sessions = window._connection_manager, []
    monkeypatch.setattr(manager, "_create_session", lambda *a: sessions.append(Session()) or sessions[-1])
    monkeypatch.setattr(manager, "_enroll_health", lambda *a: None)
    vm = next(v for v in D.probe_virtualbox(env.host()).vms if v.name == "Ubuntu 22.04 LTS")
    opening = A.VmAccess(vm, env.host(), creds=GuestCredentials("tester", "s3cret"), connector=Net(manager))
    result = opening.open("shell")
    window._on_vm_opened(result, opening, "shell")
    assert env.state["natpf"]
    window._close_terminal_pane(window._terminal_panes[-1])
    assert pump(lambda: sessions[0].closed and not env.state["natpf"], 15)
    assert not manager._ref_counts


def test_l6_profiles_named_like_the_tools_own_are_still_hosts(window, env):
    from core.ssh_client import SSHSession

    class Transport:
        def is_active(self):
            return True

    class Profile:
        def __init__(self, name, alias=""):
            self.name, self._host_key_alias = name, alias

    lab, local, own = (SSHSession.__new__(SSHSession) for _ in range(3))
    lab._profile, lab._transport = Profile("vm-lab"), Transport()
    local._profile, local._transport = Profile("local"), Transport()
    own._profile, own._transport = Profile("vm-virtualbox-5f0c3d4a-ssh", "vm-virtualbox-x"), Transport()
    window._connection_manager._sessions = {("a",): lab, ("b",): local, ("c",): own}
    try:
        labels = [h.label for h in type(window)._vm_hosts(window)]
    finally:
        window._connection_manager._sessions = {}
    assert labels == ["local", "vm-lab", "local (SSH)"]


# -- what is shown is German (review L2) ------------------------------------------------------------
@pytest.fixture
def german():
    from core import i18n

    before = i18n.active()
    i18n.install("de")
    yield
    i18n._ACTIVE = before


def test_the_banner_and_the_table_are_in_the_interface_language(env, german):
    opening, result = _guest_channel_opening(env)
    assert result.description.startswith("über den Gastkanal")
    opening.release()
    dialog = refreshed(make_dialog(env))
    select(dialog, "Ubuntu 22.04 LTS")
    row = dialog._table.currentRow()
    assert dialog._table.item(row, 5).text() == "läuft" and dialog._table.item(row, 6).text() == "bereit"


# -- review 2, N4: a VM of another computer with a private address -----------------------------------
def _remote_dialog(env):
    from core.vm.hostexec import SshHost
    from core.vm.model import VmRecord

    dialog = make_dialog(env)
    dialog._hosts = {"build-host": SshHost(FakeSsh(env), "build-host")}
    vm = VmRecord("libvirt", "build-host", "web", "u-1", guest_os="linux", ips=["192.168.1.50"])
    dialog._vms = [vm]
    dialog._fill()
    return dialog


def test_n4_the_note_says_why_and_what_works_and_the_button_asks_for_ssh(env):
    dialog = _remote_dialog(env)
    note = dialog._note.text()
    assert "192.168.1.50" in note and "SSH" in note and "build-host" in note
    assert dialog._ssh_btn.isVisibleTo(dialog)
    asked = []
    dialog.ssh_requested.connect(lambda *a: asked.append(a))
    dialog._user.setText("alice")
    dialog._ssh_btn.click()
    assert asked == [("web", "192.168.1.50", "alice")]


def test_n4_the_failure_says_it_too(env):
    dialog = _remote_dialog(env)
    dialog._user.setText("alice")
    dialog._password.setText("s3cret")
    dialog.start("files")
    assert pump(lambda: not dialog._busy, 30)
    assert "192.168.1.50" in dialog._status.text() and "jump host" in dialog._status.text()


def test_n4_no_ssh_button_for_a_local_vm(env):
    dialog = refreshed(make_dialog(env))
    select(dialog, "Ubuntu 22.04 LTS")
    assert not dialog._ssh_btn.isVisibleTo(dialog)


def test_n4_the_window_fills_a_new_connection_with_the_address(window, monkeypatch):
    from ui.connection_dialog import ConnectionDialog

    seen = []

    def shown(self):
        built = self._build_profile()
        seen.append((built.name, built.protocol, built.host, built.username, self._loaded_profile_name))
        return ConnectionDialog.DialogCode.Rejected

    monkeypatch.setattr(ConnectionDialog, "exec", shown)
    window._on_vm_ssh("web", "192.168.1.50", "alice")
    assert seen == [("web", "sftp", "192.168.1.50", "alice", None)]


def test_n7_closing_the_editor_later_ends_the_held_connection(window, env, monkeypatch):
    opening, result = _guest_channel_opening(env)
    window._on_vm_opened(result, opening, "files")
    pane, backend = window._panes[-1], result.backend
    editing = [True]
    monkeypatch.setattr(window, "_editors_use", lambda b: editing[0] and b is backend)
    monkeypatch.setattr(window, "_unsaved_edits", lambda b: False)
    window._close_pane(pane)
    assert not backend._closed
    editing[0] = False                  # the editor is closed; no transfer ends
    assert pump(lambda: backend._closed, 10)
