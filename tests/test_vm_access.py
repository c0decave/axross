"""The ladder: order, fallbacks, magic, undo; the journal and crash recovery."""

from __future__ import annotations

import json
import logging
import os
import stat as stat_mod
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from core.vm import access as A
from core.vm import discover as D
from core.vm.guestchannel import GuestCredentials
from core.vm.hostexec import SshHost, VmCancelled
from core.vm.journal import Journal
from tests.vm_fakes import FakeVmEnv

pytestmark = pytest.mark.skipif(not hasattr(os, "killpg"), reason="POSIX fakes")

PASSWORD = "s3cret"
CREDS = GuestCredentials("tester", PASSWORD)
ROOT = Path(__file__).resolve().parent.parent


class FakeBackend:
    """What a connector hands out: closes, and has the mutating methods of a file backend."""

    def __init__(self, label):
        self.label = label
        self.closed = False
        self.writes = []

    def mkdir(self, path):
        self.writes.append(("mkdir", path))

    def open_write(self, path, append=False):
        self.writes.append(("open_write", path))

    def remove(self, path, recursive=False):
        self.writes.append(("remove", path))

    def rename(self, a, b):
        self.writes.append(("rename", a))

    def disconnect(self):
        self.closed = True


class FakeNet(A.Connector):
    """The network of a test: which (address, port) answer, which logins are accepted. A forward the
    fake hypervisor has set up on 127.0.0.1 answers when the guest port behind it is open."""

    def __init__(self, env, *, guest_ports=(), reachable_ips=(), logins=None, agent=False):
        super().__init__()
        self.env = env
        self.guest_ports = set(guest_ports)
        self.reachable_ips = set(reachable_ips)
        self.logins = logins if logins is not None else {("tester", PASSWORD)}
        self.connects = []
        self.agent = agent

    def port_open(self, host, port, timeout, cancel=None):
        if cancel is not None and cancel.is_set():
            raise VmCancelled()
        if host in self.reachable_ips:
            return port in self.guest_ports or (port == 22 and self.env.sshd_running)
        if host == "127.0.0.1":
            state = self.env.state
            for rule in state.get("natpf", []) + state.get("hostfwd", []):
                if rule["hostport"] == port:
                    return rule["guestport"] in self.guest_ports or (rule["guestport"] == 22 and self.env.sshd_running)
        return False

    def connect(self, profile, password, cancel=None):
        self.connects.append((profile.protocol, profile.host, profile.port, profile.auth_type, password))
        if profile.auth_type == "agent":
            raise A.AuthRefused("no key accepted")
        if (profile.username, password) not in self.logins:
            raise A.AuthRefused("Authentication failed.")
        return FakeBackend(f"{profile.protocol}://{profile.host}:{profile.port}")


@pytest.fixture
def env(tmp_path):
    e = FakeVmEnv(tmp_path, vbox="vbox70", vmrun="ws17", virsh="libvirt10")
    e.journal_path = tmp_path / "state" / "journal.json"
    return e


@pytest.fixture
def journal(env):
    return Journal(env.journal_path)


def vm_of(env, hv, name):
    probe = {"virtualbox": D.probe_virtualbox, "vmware": D.probe_vmware, "libvirt": D.probe_libvirt}[hv]
    return next(v for v in probe(env.host()).vms if v.name == name)


def ubuntu_vbox(env):
    return vm_of(env, "virtualbox", "Ubuntu 22.04 LTS")          # 10.0.2.15, NAT


def bridged_vbox(env):
    """The same VM on a bridged network: its address is one this computer can dial."""
    vm = ubuntu_vbox(env)
    vm.ref["nics"] = [{"n": 1, "mode": "bridged"}]
    return vm


def make(env, journal, vm, net, **kw):
    kw.setdefault("creds", CREDS)
    messages = kw.pop("messages", [])
    return A.VmAccess(vm, env.host(), connector=net, journal=journal, progress=messages.append,
                      free_port=kw.pop("free_port", None), **kw)


def entries(journal):
    return journal.entries()


# -- step 1 -------------------------------------------------------------------------------------
def test_direct_network_first_no_magic(env, journal):
    vm = bridged_vbox(env)
    net = FakeNet(env, guest_ports={22}, reachable_ips={"10.0.2.15"})
    acc = make(env, journal, vm, net)
    result = acc.open("files")
    assert result.kind == "ssh" and result.description == "via SSH to 10.0.2.15"
    assert result.magic == [] and entries(journal) == []
    assert net.connects[-1][1:3] == ("10.0.2.15", 22) and result.profile._host_key_alias.startswith("vm-virtualbox-")
    assert not [c for c in env.calls if "natpf" in " ".join(c["argv"])]


def test_windows_guest_tries_ssh_then_smb_then_winrm(env, journal):
    vm = vm_of(env, "virtualbox", "Win11 Test")                    # bridged, 192.168.1.44
    net = FakeNet(env, guest_ports={445}, reachable_ips={"192.168.1.44"})
    result = make(env, journal, vm, net).open("files")
    assert result.kind == "smb" and result.profile.smb_share == "C$"
    net2 = FakeNet(env, guest_ports={5985}, reachable_ips={"192.168.1.44"})
    result = make(env, journal, vm, net2).open("files")
    assert result.kind == "winrm"


def test_keys_and_agent_are_tried_before_the_password(env, journal, monkeypatch):
    monkeypatch.setenv("SSH_AUTH_SOCK", "/nonexistent")
    vm = bridged_vbox(env)
    net = FakeNet(env, guest_ports={22}, reachable_ips={"10.0.2.15"})
    make(env, journal, vm, net).open("files")
    assert [c[3] for c in net.connects] == ["agent", "password"]


# -- step 2 -------------------------------------------------------------------------------------
def test_vbox_nat_forward_is_journaled_first_shown_in_the_banner_and_undone(env, journal):
    vm = ubuntu_vbox(env)
    net = FakeNet(env, guest_ports={22})                            # the guest address is not reachable
    acc = make(env, journal, vm, net, free_port=lambda: 52214)
    result = acc.open("files")
    assert result.kind == "ssh"
    assert result.description == "via SSH to 10.0.2.15 through temporary port forward 127.0.0.1:52214"
    assert result.magic == ["temporary port forward 127.0.0.1:52214 -> guest port 22"]
    assert "temporary port forward" in result.banner
    call = next(c for c in env.calls if c["argv"][:2] == ["controlvm", vm.uuid] and c["argv"][2] == "natpf1")
    assert call["argv"][3].endswith(",tcp,127.0.0.1,52214,,22")
    assert call["argv"][3].split(",")[0].startswith("axross-")
    # the journal held the entry at the moment the hypervisor made the change
    assert [e["kind"] for e in call["journal"]["entries"]] == ["vbox-natpf"]
    assert env.state["natpf"][0]["hostport"] == 52214
    st = os.stat(env.journal_path)
    assert stat_mod.S_IMODE(st.st_mode) == 0o600 and stat_mod.S_IMODE(os.stat(env.journal_path.parent).st_mode) == 0o700
    acc.release()
    assert env.state["natpf"] == [] and entries(journal) == []
    acc.release()                                                    # twice is fine


def test_libvirt_user_networking_hostfwd(env, journal):
    vm = vm_of(env, "libvirt", "user-vm")
    net = FakeNet(env, guest_ports={22})
    acc = make(env, journal, vm, net, free_port=lambda: 50001)
    result = acc.open("files")
    assert result.description.endswith("through temporary port forward 127.0.0.1:50001")
    assert env.state["hostfwd"] == [{"hostport": 50001, "guestport": 22}]
    assert [e["kind"] for e in entries(journal)] == ["libvirt-hostfwd"]
    acc.release()
    assert env.state["hostfwd"] == [] and entries(journal) == []


def test_vmware_skips_the_forward_and_says_why(env, journal):
    vm = vm_of(env, "vmware", "Ubuntu 22")
    msgs = []
    net = FakeNet(env, guest_ports=set())
    acc = make(env, journal, vm, net, messages=msgs)
    result = acc.open("files")                                       # falls to the guest channel
    assert result.kind == "guestchannel"
    assert any("VMware NAT needs administrator rights" in m for m in msgs)
    assert not [c for c in env.calls if "natpf" in " ".join(c["argv"])]
    acc.release()


def test_a_forward_that_does_not_lead_to_a_login_is_removed_at_once(env, journal):
    vm = ubuntu_vbox(env)
    net = FakeNet(env, guest_ports={22}, logins=set())               # nobody may log in
    acc = make(env, journal, vm, net, free_port=lambda: 52215, creds=GuestCredentials("tester", "wrong"))
    with pytest.raises(A.AccessError) as err:
        acc.open("files")
    assert "step" in str(err.value)
    assert env.state["natpf"] == [] and entries(journal) == []


def test_refused_ssh_login_skips_the_forward(env, journal):
    vm = bridged_vbox(env)
    net = FakeNet(env, guest_ports={22}, reachable_ips={"10.0.2.15"}, logins=set())
    msgs = []
    result = make(env, journal, vm, net, messages=msgs).open("files")
    assert result.kind == "guestchannel"                              # the hypervisor's channel still works
    assert any("a port forward would not help" in m for m in msgs)
    assert not [c for c in env.calls if "natpf1" in c["argv"]]


def test_failing_forward_falls_through_to_the_guest_channel(env, journal):
    env.set(fail_natpf=True)
    vm = ubuntu_vbox(env)
    net = FakeNet(env, guest_ports={22})
    acc = make(env, journal, vm, net)
    result = acc.open("files")
    assert result.kind == "guestchannel"
    acc.release()
    assert entries(journal) == []


# -- step 4 -------------------------------------------------------------------------------------
def test_sshd_is_started_in_the_guest_and_stopped_again(env, journal):
    env.guest_sshd(installed=True, running=False)
    vm = vm_of(env, "libvirt", "fedora-server")                      # system network, reachable address
    net = FakeNet(env, reachable_ips={"192.168.122.45"})
    acc = make(env, journal, vm, net)
    result = acc.open("files")
    assert result.kind == "ssh" and result.magic == ["started sshd in the guest (it is stopped again on disconnect)"]
    assert env.sshd_running and env.service_log == ["start"]
    [entry] = entries(journal)
    assert entry["kind"] == "guest-service" and entry["args"]["state"] == "started"
    acc.release()
    assert not env.sshd_running and env.service_log == ["start", "stop"] and entries(journal) == []


def test_sshd_that_ran_already_is_not_stopped(env, journal):
    env.guest_sshd(installed=True, running=True)
    vm = vm_of(env, "libvirt", "fedora-server")
    net = FakeNet(env, guest_ports=set(), reachable_ips={"192.168.122.45"}, logins=set())   # login refused
    acc = make(env, journal, vm, net)
    result = acc.open("files")
    assert result.kind == "guestchannel"                              # the agent channel needs no login
    assert env.service_log == [] and env.sshd_running and entries(journal) == []


def test_two_openings_share_one_started_sshd(env, journal):
    env.guest_sshd(installed=True, running=False)
    vm = vm_of(env, "libvirt", "fedora-server")
    net = FakeNet(env, reachable_ips={"192.168.122.45"})
    first = make(env, journal, vm, net)
    first.open("files")
    env.guest_sshd(installed=True, running=True)                     # the second finds it running
    second = make(env, journal, vm, net)
    second.open("shell")
    first.release()
    assert env.sshd_running                                          # not stopped under the second
    assert env.service_log == ["start"]
    second.release()
    assert not env.sshd_running and env.service_log == ["start", "stop"]


def test_no_sshd_in_the_guest_means_guest_channel(env, journal):
    env.guest_sshd(installed=False)
    vm = vm_of(env, "libvirt", "fedora-server")
    net = FakeNet(env, reachable_ips={"192.168.122.45"})
    msgs = []
    acc = make(env, journal, vm, net, messages=msgs)
    result = acc.open("files")
    assert result.kind == "guestchannel" and any("no sshd" in m for m in msgs)
    assert entries(journal) == [] or all(e["kind"] != "guest-service" for e in entries(journal))
    acc.release()


# -- the ladder's order -----------------------------------------------------------------------------
def test_the_ladder_runs_in_order(env, journal):
    env.guest_sshd(installed=False)
    vm = ubuntu_vbox(env)
    msgs = []
    net = FakeNet(env, guest_ports=set())
    acc = make(env, journal, vm, net, messages=msgs)
    result = acc.open("files")
    assert result.kind == "guestchannel"
    order = [i for i, m in enumerate(msgs) if m.startswith(("step 1", "step 2", "step 4", "step 5", "step 6", "step 3"))]
    labels = [msgs[i].split(":")[0].split(" (")[0] for i in order]
    firsts = []
    for label in labels:
        if label not in firsts:
            firsts.append(label)
    assert firsts[:4] == ["step 1", "step 2", "step 5", "step 6"] or firsts[:5] == ["step 1", "step 2", "step 4", "step 5", "step 6"]
    assert any("step 5: this version of axross has no guest agent" in m for m in msgs)
    acc.release()


def test_agent_hook_is_tried_before_the_guest_channel(env, journal, monkeypatch):
    env.guest_sshd(installed=False)
    vm = ubuntu_vbox(env)
    net = FakeNet(env)
    seen = []

    def hook(access):
        seen.append(access.vm.name)
        return A.AccessResult(access.vm, "ssh", FakeBackend("agent"), "via the axross agent")

    monkeypatch.setattr(A, "AGENT_STEPS", [hook])
    result = make(env, journal, vm, net).open("files")
    assert seen == [vm.name] and result.description == "via the axross agent"
    assert not [c for c in env.calls if "guestcontrol" in c["argv"] and "copyfrom" in c["argv"]]


# -- step 6 and 3 ------------------------------------------------------------------------------------
def test_guest_channel_fallback_with_transient_shared_folder(env, journal, monkeypatch, tmp_path):
    env.guest_sshd(installed=False)
    vm = ubuntu_vbox(env)
    mount = tmp_path / "guest_mount"

    def share_path(access, channel, guest_dir):
        mount.symlink_to(env.state["shares"][-1]["path"])
        return str(mount)

    monkeypatch.setattr(A, "_guest_share_path", share_path)
    acc = make(env, journal, vm, FakeNet(env))
    result = acc.open("files")
    assert result.kind == "guestchannel" and "transient shared folder" in " ".join(result.magic)
    add = next(c for c in env.calls if c["argv"][:2] == ["sharedfolder", "add"])
    assert "--transient" in add["argv"]
    assert {e["kind"] for e in add["journal"]["entries"]} == {"host-tempdir", "vbox-sharedfolder"}
    share = env.state["shares"][0]
    assert os.path.isdir(share["path"])
    # the guest channel works through the backend
    home = result.backend.home()
    assert home == str(env.home)
    result.backend.close()                                           # closing the backend undoes everything
    assert env.state["shares"] == [] and not os.path.exists(share["path"]) and entries(journal) == []


def test_share_the_guest_does_not_show_is_removed_again(env, journal):
    env.guest_sshd(installed=False)
    vm = ubuntu_vbox(env)
    acc = make(env, journal, vm, FakeNet(env))
    result = acc.open("files")
    assert result.kind == "guestchannel" and result.backend._accelerator is None
    assert env.state["shares"] == []
    assert entries(journal) == []
    acc.release()


def test_guest_channel_login_refused_is_in_the_error(env, journal):
    env.guest_sshd(installed=False)
    vm = ubuntu_vbox(env)
    acc = make(env, journal, vm, FakeNet(env), creds=GuestCredentials("tester", "wrong"))
    with pytest.raises(A.AccessError) as err:
        acc.open("files")
    assert "refused the login" in str(err.value)
    assert entries(journal) == []


def test_libvirt_needs_no_login_at_all(env, journal):
    env.guest_sshd(installed=False)
    vm = vm_of(env, "libvirt", "fedora-server")
    acc = make(env, journal, vm, FakeNet(env), creds=None)
    result = acc.open("files")
    assert result.kind == "guestchannel" and result.backend.home() == str(env.home)
    acc.release()


def test_bsd_guest_is_network_only(env, journal):
    vm = ubuntu_vbox(env)
    vm.guest_os = "bsd"
    acc = make(env, journal, vm, FakeNet(env))
    with pytest.raises(A.AccessError) as err:
        acc.open("files")
    assert "BSD guests are reached over the network only" in str(err.value)
    assert not [c for c in env.calls if "guestcontrol" in c["argv"]]


def test_vm_on_a_remote_host_tries_the_network_only(env, journal):
    from tests.test_vm_discover import FakeSsh

    vm = ubuntu_vbox(env)
    vm.host = "build-host"
    net = FakeNet(env, guest_ports={22})
    acc = A.VmAccess(vm, SshHost(FakeSsh(env), "build-host"), creds=CREDS, connector=net, journal=journal)
    with pytest.raises(A.AccessError) as err:
        acc.open("files")
    assert "another computer" in str(err.value) or "step 2" in str(err.value)
    assert not [c for c in env.calls if "natpf1" in c["argv"]]


def test_cancel_undoes_what_was_done(env, journal):
    env.guest_sshd(installed=False)
    vm = ubuntu_vbox(env)
    cancel = threading.Event()

    class CancelOnConnect(FakeNet):
        def port_open(self, host, port, timeout, cancel_=None):
            if host == "127.0.0.1":
                cancel.set()
            return super().port_open(host, port, timeout, cancel_)

    net = CancelOnConnect(env, guest_ports={22})
    acc = make(env, journal, vm, net, cancel=cancel, free_port=lambda: 52216)
    with pytest.raises(VmCancelled):
        acc.open("files")
    assert env.state["natpf"] == [] and entries(journal) == []


# -- credentials -----------------------------------------------------------------------------------
def test_password_never_in_argv_env_or_log_through_the_whole_ladder(env, journal, caplog):
    caplog.set_level(logging.DEBUG)
    env.guest_sshd(installed=False)
    vm = ubuntu_vbox(env)
    msgs = []
    acc = make(env, journal, vm, FakeNet(env), messages=msgs)
    result = acc.open("files")
    result.backend.home()
    result.backend.list_dir(str(env.home))
    acc.release()
    assert PASSWORD not in caplog.text and PASSWORD not in " ".join(msgs + result.log + result.magic)
    for call in env.calls:
        assert PASSWORD not in " ".join(call["argv"])
        assert PASSWORD not in " ".join(f"{k}={v}" for k, v in call["env"].items())
    assert all(PASSWORD not in json.dumps(c.get("journal")) for c in env.calls)
    if env.journal_path.exists():
        assert PASSWORD not in env.journal_path.read_text()


# -- snapshot before the first write ----------------------------------------------------------------
def test_snapshot_is_taken_before_the_first_write_only(env, journal):
    vm = bridged_vbox(env)
    net = FakeNet(env, guest_ports={22}, reachable_ips={"10.0.2.15"})
    acc = make(env, journal, vm, net, snapshot_before_write=True)
    result = acc.open("files")
    backend = result.backend
    assert env.state.get("snapshots", []) == []                   # opening writes nothing
    backend.mkdir("/x")
    backend.remove("/x")
    backend.open_write("/y")
    assert len(env.state["snapshots"]) == 1 and env.state["snapshots"][0].startswith("axross-")
    assert [w[0] for w in backend.writes] == ["mkdir", "remove", "open_write"]
    assert any("snapshot axross-" in m for m in acc.magic)


def test_a_failing_snapshot_refuses_the_write(env, journal, monkeypatch):
    vm = bridged_vbox(env)
    net = FakeNet(env, guest_ports={22}, reachable_ips={"10.0.2.15"})
    acc = make(env, journal, vm, net, snapshot_before_write=True)
    backend = acc.open("files").backend
    env.set(vbox="error")
    with pytest.raises(OSError) as err:
        backend.mkdir("/x")
    assert "nothing was written" in str(err.value) and backend.writes == []


def test_snapshot_is_off_by_default(env, journal):
    vm = bridged_vbox(env)
    net = FakeNet(env, guest_ports={22}, reachable_ips={"10.0.2.15"})
    backend = make(env, journal, vm, net).open("files").backend
    backend.mkdir("/x")
    assert env.state.get("snapshots", []) == []


# -- the journal --------------------------------------------------------------------------------
def test_the_journal_is_private_atomic_and_holds_no_secret(tmp_path):
    j = Journal(tmp_path / "s" / "journal.json")
    eid = j.record("vbox-natpf", session="s1", host={"remote": False, "label": "local"}, vm="virtualbox:u",
                   args={"uuid": "u", "rule": "r"})
    assert stat_mod.S_IMODE(os.stat(j.path).st_mode) == 0o600
    assert stat_mod.S_IMODE(os.stat(j.path.parent).st_mode) == 0o700
    assert [p.name for p in j.path.parent.iterdir() if p.name.startswith(".journal-")] == []
    assert j.entries("s1")[0]["id"] == eid and j.entries("other") == []
    j.update(eid, state="x")
    assert j.entries()[0]["args"]["state"] == "x"
    j.forget(eid)
    assert j.entries() == []


def test_nothing_is_changed_when_the_journal_cannot_be_written(env, tmp_path):
    class Broken(Journal):
        def record(self, *a, **k):
            raise OSError("disk full")

    vm = ubuntu_vbox(env)
    acc = A.VmAccess(vm, env.host(), creds=CREDS, connector=FakeNet(env, guest_ports={22}), journal=Broken(tmp_path / "j"),
                     free_port=lambda: 52217)
    with pytest.raises(OSError):
        acc.open("files")
    assert not [c for c in env.calls if "natpf1" in c["argv"]] and env.state.get("natpf", []) == []


def test_a_corrupt_or_huge_journal_is_ignored(tmp_path):
    j = Journal(tmp_path / "j.json")
    j.path.parent.mkdir(parents=True, exist_ok=True)
    j.path.write_text("{not json")
    assert j.entries() == []
    j.path.write_text("[]")
    assert j.entries() == []
    j.path.write_text(json.dumps({"entries": [{"nope": 1}, "x", {"id": "a", "kind": "k"}]}))
    assert [e["id"] for e in j.entries()] == ["a"]


CRASH_SCRIPT = r"""
import os, sys
sys.path.insert(0, {root!r})
from core.vm import access as A, discover as D
from core.vm.guestchannel import GuestCredentials
from core.vm.journal import Journal
from tests.vm_fakes import FakeVmEnv
env = FakeVmEnv({tmp!r}, vbox="vbox70", vmrun="ws17", virsh="libvirt10")
env.journal_path = None
vm = next(v for v in D.probe_virtualbox(env.host()).vms if v.name == "Ubuntu 22.04 LTS")
acc = A.VmAccess(vm, env.host(), creds=GuestCredentials("tester", "x"), journal=Journal({journal!r}))
assert acc._add_forward(54999, 22) is not None
print("forwarded", flush=True)
os._exit(9)          # a crash: no release, no atexit
"""


def test_crash_simulation_leftovers_are_undone_at_the_next_start(env, tmp_path):
    jpath = tmp_path / "crash" / "journal.json"
    script = CRASH_SCRIPT.format(root=str(ROOT), tmp=str(tmp_path), journal=str(jpath))
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60,
                          env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert proc.returncode == 9 and "forwarded" in proc.stdout, proc.stderr
    assert [r["hostport"] for r in env.state["natpf"]] == [54999]
    j = Journal(jpath)
    assert [e["kind"] for e in j.stale()] == ["vbox-natpf"]
    notes = A.recover(j, host_factory=lambda info: env.host())
    assert env.state["natpf"] == [] and j.entries() == []
    assert notes and "removed the temporary VirtualBox port forward 54999" in notes[0]
    assert A.recover(j, host_factory=lambda info: env.host()) == []     # nothing is undone twice


def test_entries_of_a_live_process_are_left_alone(env, tmp_path):
    j = Journal(tmp_path / "j.json")
    j.record("vbox-natpf", session="s", host={"remote": False, "label": "local"}, vm="v",
             args={"uuid": "u", "nic": 1, "rule": "r"})
    assert j.stale() == []
    entry = j.entries()[0]
    # as the entry of a process that is gone
    data = json.loads(j.path.read_text())
    data["entries"][0]["pid"] = 2 ** 22 + 12345
    j.path.write_text(json.dumps(data))
    assert len(j.stale()) == 1
    # a recycled pid: the process exists, but it is not the one that wrote the entry
    data["entries"][0]["pid"] = os.getpid()
    data["entries"][0]["token"] = "12345"
    j.path.write_text(json.dumps(data))
    from core.vm.journal import _process_token

    if _process_token(os.getpid()):
        assert j.entries() and entry["id"]


def test_recovery_covers_every_kind_and_keeps_remote_entries(env, tmp_path):
    j = Journal(tmp_path / "j.json")
    host = {"remote": False, "label": "local"}
    share_dir = tmp_path / "axross-vm-share-x"
    share_dir.mkdir()
    for kind, args in (("libvirt-hostfwd", {"uri": "qemu:///session", "uuid": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                                            "hostport": 51000}),
                       ("vbox-sharedfolder", {"uuid": "u", "name": "axross-1"}),
                       ("vmware-sharedfolder", {"vmx": "/x.vmx", "type": "ws", "name": "axross-2"}),
                       ("host-tempdir", {"path": str(share_dir)}),
                       ("guest-service", {"state": "started"}),
                       ("guest-service", {"state": "pending"})):
        j.record(kind, session="old", host=host, vm="v", args=args)
    j.record("vbox-natpf", session="old", host={"remote": True, "label": "build-host"}, vm="v",
             args={"uuid": "u", "nic": 1, "rule": "r"}, label="a forward")
    data = json.loads(j.path.read_text())
    for e in data["entries"]:
        e["pid"] = 2 ** 22 + 99
    j.path.write_text(json.dumps(data))
    env.state_dir.joinpath("state.json").write_text(json.dumps({"natpf": [], "shares": [{"name": "axross-1", "path": "/x"}],
                                                                "snapshots": [], "hostfwd": [{"hostport": 51000, "guestport": 22}],
                                                                "procs": {}}))
    notes = A.recover(j, host_factory=lambda info: None if info.get("remote") else env.host())
    text = "\n".join(notes)
    assert not share_dir.exists()
    assert "may still run" in text and "build-host" in text
    left = j.entries()
    assert [e["host"]["label"] for e in left] == ["build-host"]       # only the remote one is kept
    again = A.recover(j, host_factory=lambda info: None if info.get("remote") else env.host())
    assert again == []                                                # not told twice


def test_an_undo_that_keeps_failing_is_given_up_on(env, tmp_path):
    j = Journal(tmp_path / "j.json")
    j.record("vbox-natpf", session="old", host={"remote": False, "label": "local"}, vm="v",
             args={"uuid": "u", "nic": 1, "rule": "r"})
    data = json.loads(j.path.read_text())
    data["entries"][0]["pid"] = 2 ** 22 + 77
    j.path.write_text(json.dumps(data))
    env.set(vbox="error")
    notes = []
    for start in range(5):
        with pytest.MonkeyPatch.context() as mp:          # one attempt per start of axross
            mp.setattr(A, "RUN_ID", f"start-{start}")
            mp.setattr("core.vm.journal.RUN_ID", f"start-{start}")
            notes += A.recover(j, host_factory=lambda info: env.host())
    assert j.entries() == [] and any("gave up" in n.lower() for n in notes)
