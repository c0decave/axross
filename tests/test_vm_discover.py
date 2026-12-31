"""VM discovery: one probe per hypervisor against fake tools that replay recorded outputs."""

from __future__ import annotations

import json
import threading
import time

import pytest

from core.vm import discover as D
from core.vm.hostexec import ExecOut, LocalHost, SshHost, VmCancelled
from core.vm.model import clean
from tests.vm_fakes import FakeVmEnv, outputs

pytestmark = pytest.mark.skipif(not hasattr(__import__("os"), "killpg"), reason="POSIX fakes")


@pytest.fixture
def env(tmp_path):
    return FakeVmEnv(tmp_path)


def by_name(report):
    return {v.name: v for v in report.vms}


# -- VirtualBox ------------------------------------------------------------------------------
@pytest.mark.parametrize("mode", ["vbox70", "vbox71"])
def test_virtualbox_lists_running_vms_with_ip_os_and_capabilities(env, mode):
    env.set(vbox=mode)
    report = D.probe_virtualbox(env.host())
    assert report.problem == "" and not report.missing
    vms = by_name(report)
    ub = vms["Ubuntu 22.04 LTS"]
    assert ub.uuid == outputs.U_UBUNTU and ub.guest_os == "linux" and ub.ips == ["10.0.2.15"]
    assert ub.tools == "ok" and {"guest-exec", "guest-copy", "natpf", "shared-folder"} <= set(ub.capabilities)
    assert ub.ref["nics"] == [{"n": 1, "mode": "nat"}]
    win = vms["Win11 Test"]
    assert win.guest_os == "windows" and win.ips == ["192.168.1.44"] and "natpf" not in win.capabilities


def test_virtualbox_hostile_names(env):
    env.set(vbox="hostile")
    report = D.probe_virtualbox(env.host())
    names = {v.name for v in report.vms}
    assert 'evil "quoted" {not-a-uuid} name' in names
    assert "ünïcödé テスト VM" in names
    for vm in report.vms:
        assert "\x1b" not in vm.name and "\n" not in vm.name and "\x07" not in vm.name
        assert "\u202e" not in vm.name
    assert "split name second line" in names           # a name with a line break is one entry
    assert len(report.vms) == 4                         # the garbage line is skipped


def test_virtualbox_missing_error_empty_and_hang(env, monkeypatch):
    env.set(vbox="missing")
    (env.bin / "VBoxManage").unlink(missing_ok=True)
    r = D.probe_virtualbox(env.host())
    assert r.missing and "not installed" in r.problem and r.vms == []
    env2 = FakeVmEnv(env.root / "b", vbox="error")
    r = D.probe_virtualbox(env2.host())
    assert not r.missing and "IPC daemon" in r.problem or "Failed" in r.problem
    env3 = FakeVmEnv(env.root / "c", vbox="empty")
    r = D.probe_virtualbox(env3.host())
    assert r.problem == "" and r.vms == []
    env4 = FakeVmEnv(env.root / "d", vbox="hang")
    monkeypatch.setattr(D, "LIST_TIMEOUT", 0.6)
    t0 = time.monotonic()
    r = D.probe_virtualbox(env4.host())
    assert time.monotonic() - t0 < 5 and "did not answer in time" in r.problem


def test_parse_vbox_list_edge_cases():
    assert D.parse_vbox_list('"a" {5f0c3d4a-1b2c-4d5e-8f90-a1b2c3d4e5f6}\r\n') == [("a", outputs.U_UBUNTU)]
    assert D.parse_vbox_list('"" {5f0c3d4a-1b2c-4d5e-8f90-a1b2c3d4e5f6}') == [("", outputs.U_UBUNTU)]
    assert D.parse_vbox_list("nothing here\n" * 5000) == []
    assert D.parse_vbox_machinereadable('a="x=y"\nbad line\nb=3\nc="q\\"uote"') == {"a": "x=y", "b": "3", "c": 'q"uote'}


# -- VMware ----------------------------------------------------------------------------------
def test_vmware_workstation(env):
    env.set(vmrun="ws17")
    report = D.probe_vmware(env.host())
    vms = by_name(report)
    assert set(vms) == {"Ubuntu 22", "Win11"}
    ub = vms["Ubuntu 22"]
    assert ub.guest_os == "linux" and ub.ips == ["192.168.150.128"] and ub.tools == "ok"
    assert ub.uuid == "564d4e5f-1234-5678-9abc-def011223344"
    assert ub.ref["vmx"].endswith("Ubuntu 22.vmx") and ub.ref["type"] == "ws"
    assert "guest-exec" in ub.capabilities
    win = vms["Win11"]
    assert win.guest_os == "windows" and win.tools == "missing" and "guest-exec" not in win.capabilities


def test_vmware_fusion_macos_guest(env):
    env.set(vmrun="fusion13")
    report = D.probe_vmware(env.host())
    (vm,) = report.vms
    assert vm.name == "macOS 14" and vm.guest_os == "macos" and vm.ref["type"] == "fusion"


def test_vmware_errors(env, monkeypatch):
    env.set(vmrun="error")
    r = D.probe_vmware(env.host())
    assert r.vms == [] and r.problem
    env2 = FakeVmEnv(env.root / "e", vmrun="empty")
    r = D.probe_vmware(env2.host())
    assert r.vms == [] and r.problem == ""
    env3 = FakeVmEnv(env.root / "m", vmrun="missing")
    assert D.probe_vmware(env3.host()).missing


def test_vmx_and_vmrun_parsers():
    assert D.parse_vmrun_list("Total running VMs: 1\n/a b/c.vmx\n\nnoise\n") == ["/a b/c.vmx"]
    assert D.parse_vmx('displayName = "A \\"b\\""\nbroken\nGuestOS = "x"')["guestos"] == "x"
    assert len(D._vmx_uuid({}, "/x.vmx")) == 32


# -- libvirt ---------------------------------------------------------------------------------
@pytest.mark.parametrize("mode", ["libvirt9", "libvirt10", "libvirt11"])
def test_libvirt_system_and_session(env, mode):
    env.set(virsh=mode)
    report = D.probe_libvirt(env.host())
    vms = by_name(report)
    assert set(vms) == {"fedora-server", "winsrv 2022", "user-vm"}
    fed = vms["fedora-server"]
    assert fed.guest_os == "linux" and fed.ips == ["192.168.122.45"] and fed.tools == "ok"
    assert fed.ref["uri"] == "qemu:///system" and fed.os_detail.startswith("Fedora")
    assert {"guest-exec", "guest-copy"} <= set(fed.capabilities) and "natpf" not in fed.capabilities
    win = vms["winsrv 2022"]
    assert win.guest_os == "windows" and win.ips == ["192.168.122.77"] and win.tools == "missing"   # lease source
    usr = vms["user-vm"]
    assert usr.ref["uri"] == "qemu:///session" and "natpf" in usr.capabilities and usr.ips == ["10.0.2.15"]


def test_libvirt_errors(env, monkeypatch):
    env.set(virsh="error")
    r = D.probe_libvirt(env.host())
    assert r.vms == [] and "Permission denied" in r.problem or "failed to connect" in r.problem
    assert D.probe_libvirt(FakeVmEnv(env.root / "m", virsh="missing").host()).missing
    monkeypatch.setattr(D, "LIST_TIMEOUT", 0.6)
    r = D.probe_libvirt(FakeVmEnv(env.root / "h", virsh="hang").host())
    assert "did not answer" in r.problem


def test_libvirt_parsers():
    assert D.parse_domifaddr(outputs._ifaddr([" eth0 52:54:00:aa:bb:cc ipv4 10.1.2.3/24", " - - ipv6 fd00::5/64"])) \
        == ["10.1.2.3", "fd00::5"]
    assert D.parse_agent_return('{"return":{"id":"x"}}\n') == {"id": "x"}
    assert D.parse_agent_return("error: nope") is None
    assert D.libvirt_interfaces("<interface type='user'/><interface type=\"bridge\">") == ["user", "bridge"]


# -- Hyper-V ---------------------------------------------------------------------------------
@pytest.mark.parametrize("scenario,count", [("hyperv", 2), ("single", 1), ("bom", 1), ("empty", 0)])
def test_hyperv(env, scenario, count):
    env.set(powershell=scenario)
    report = D.probe_hyperv(env.host(windows=True))
    assert report.problem == "" and len(report.vms) == count


def test_hyperv_details_and_refusals(env):
    env.set(powershell="hyperv")
    report = D.probe_hyperv(env.host(windows=True))
    first = report.vms[0]
    assert first.name == "WS2022-Core" and first.ips == ["192.168.50.20"] and first.tools == "ok"
    assert "\n" not in report.vms[1].name
    assert D.probe_hyperv(env.host()).missing                       # not a Windows host
    call = [c for c in env.calls if c["tool"] == "powershell"][0]
    assert "-EncodedCommand" in call["argv"] and "Get-VM" in call["script"]
    env.set(powershell="error")
    assert "permission" in D.probe_hyperv(env.host(windows=True)).problem.lower()
    env.set(powershell="nohyperv")
    r = D.probe_hyperv(env.host(windows=True))
    assert r.missing and "not installed" in r.problem


# -- everything together ---------------------------------------------------------------------
def test_discover_host_runs_every_probe_and_isolates_failures(env, monkeypatch):
    env.set(vbox="vbox70", vmrun="ws17", virsh="libvirt10", powershell="missing")
    reports = D.discover_host(env.host())
    assert [r.hypervisor for r in reports] == list(D.PROBES)
    assert len(D.all_vms(reports)) == 2 + 2 + 3
    monkeypatch.setitem(D.PROBES, "vmware", lambda host, cancel: 1 / 0)
    reports = D.discover_host(env.host())
    assert "ZeroDivisionError" in [r for r in reports if r.hypervisor == "vmware"][0].problem
    assert len(D.all_vms(reports)) == 5


def test_a_hung_tool_does_not_hold_the_others(env, monkeypatch):
    env.set(vbox="hang", vmrun="ws17", virsh="libvirt10", powershell="missing")
    monkeypatch.setattr(D, "LIST_TIMEOUT", 0.7)
    t0 = time.monotonic()
    reports = D.discover_host(env.host())
    assert time.monotonic() - t0 < 8
    assert len(D.all_vms(reports)) == 5


def test_cancel_stops_a_probe(env):
    env.set(vbox="hang")
    cancel = threading.Event()
    threading.Timer(0.4, cancel.set).start()
    with pytest.raises(VmCancelled):
        D.probe_virtualbox(env.host(), cancel)


# -- through an SSH session ---------------------------------------------------------------------
class FakeSsh:
    """An SSH session whose exec channel runs the command in a local sh (the fakes are on PATH)."""

    def __init__(self, env):
        self.env = env
        self.commands: list[str] = []

    def exec(self, cmd, *, timeout=30.0, stdin=None, stdout_cap=1 << 20, stderr_cap=1 << 16):
        import os
        import subprocess

        from models.exec_result import ExecResult

        self.commands.append(cmd)
        e = {"PATH": f"{self.env.bin}:/usr/bin:/bin", "AXROSS_FAKE_DIR": str(self.env.state_dir), "HOME": str(self.env.root)}
        try:
            res = subprocess.run(["/bin/sh", "-c", cmd], input=stdin or b"", capture_output=True, env=e,
                                 timeout=timeout)
        except subprocess.TimeoutExpired:
            raise TimeoutError("exec timed out")
        return ExecResult(res.returncode, res.stdout[:stdout_cap], res.stderr[:stderr_cap])


def test_discovery_through_an_ssh_exec_channel(env):
    env.set(vbox="vbox70", vmrun="missing", virsh="libvirt10", powershell="missing")
    (env.bin / "vmrun").unlink(missing_ok=True)
    ssh = FakeSsh(env)
    host = SshHost(ssh, "build-host")
    reports = D.discover_host(host)
    vms = D.all_vms(reports)
    assert {v.host for v in vms} == {"build-host"}
    assert {v.name for v in vms} >= {"Ubuntu 22.04 LTS", "fedora-server"}
    assert [r for r in reports if r.hypervisor == "vmware"][0].missing
    assert ssh.commands and all("VBoxManage" in c or "vmrun" in c or "virsh" in c for c in ssh.commands)


def test_ssh_host_quotes_hostile_arguments(env):
    ssh = FakeSsh(env)
    host = SshHost(ssh, "h")
    host.run(["echo", "a b", "$(touch /tmp/pwn)", "'; rm -rf / #", "new\nline"])
    cmd = ssh.commands[-1]
    assert "'$(touch /tmp/pwn)'" in cmd and "rm -rf" in cmd and cmd.count("'") >= 8


def test_ssh_host_timeout_and_secret_never_in_command(env):
    class Slow:
        def exec(self, cmd, **kw):
            raise TimeoutError("slow")

    out = SshHost(Slow(), "h").run(["x"])
    assert out.timed_out
    ssh = FakeSsh(env)
    from core.vm.hostexec import SECRET_FILE

    SshHost(ssh, "h").run(["sh", "-c", 'test -s "$1" && echo ok', "sh", SECRET_FILE], secret=b"hunter2pw")
    assert "hunter2pw" not in ssh.commands[-1] and '"$f"' in ssh.commands[-1]


def test_clean_text():
    assert clean("a\x1b[31mb\x1b[0m\nc\x00d") == "ab c d"
    assert clean(None) == "" and clean(b"x\xff") == "x\ufffd"
    assert len(clean("x" * 1000, 50)) == 50


def test_the_log_line_of_a_call_never_holds_a_password_or_a_name():
    from core.vm.hostexec import op_name

    assert op_name(["vmrun", "-T", "ws", "-gu", "root", "-gp", "list", "snapshot", "/vm/x.vmx", "snap"]) == "vmrun snapshot"
    assert op_name(["VBoxManage", "guestcontrol", "5f0c3d4a-1b2c-4d5e-8f90-a1b2c3d4e5f6", "run", "--username",
                    "run", "--passwordfile", "/tmp/x"]) == "VBoxManage guestcontrol run"
    assert op_name(["virsh", "-c", "qemu:///system", "dominfo", "uuid"]) == "virsh dominfo"
