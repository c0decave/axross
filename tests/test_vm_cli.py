"""axross --vms / --vm-connect on the command line, against the fake tools."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import main as axross_main
from core.vm import cli, service
from core.vm import discover as D
from tests.vm_fakes import FakeVmEnv

pytestmark = pytest.mark.skipif(not hasattr(os, "killpg"), reason="POSIX fakes")
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(tmp_path, monkeypatch):
    from core.vm import settings

    monkeypatch.setattr(settings, "remembered_password", lambda vm, user: None)     # (never the real keyring)
    return FakeVmEnv(tmp_path, vbox="vbox70", vmrun="ws17", virsh="libvirt10", powershell="missing")


def parse(*argv):
    return axross_main.build_parser().parse_args(list(argv))


def run(env, *argv, hosts=None):
    out, err = io.StringIO(), io.StringIO()
    code = cli.run(parse(*argv), out=out, err=err, hosts=hosts if hosts is not None else [env.host()])
    return code, out.getvalue(), err.getvalue()


def test_parser_and_request_detection():
    assert cli.requested(parse("--vms")) and not cli.requested(parse())
    assert cli.requested(parse("--vm-connect", "vbox:x", "--vm-files", "/"))
    args = parse("--vms", "--on", "a", "--on", "b", "--vm-format", "json")
    assert args.on == ["a", "b"] and args.vm_format == "json"
    assert axross_main.should_detach(parse("--vms"), {}, (sys.stdout, sys.stderr)) is False


def test_list_as_text(env):
    code, out, err = run(env, "--vms")
    assert code == 0
    lines = out.splitlines()
    assert lines[0].split()[:3] == ["HOST", "HYPERVISOR", "NAME"]
    assert any("Ubuntu 22.04 LTS" in l and "10.0.2.15" in l and "Linux" in l for l in lines)
    assert any("fedora-server" in l and "192.168.122.45" in l for l in lines)
    assert len(lines) == 1 + 7


def test_list_as_json_with_problems(env):
    env.set(vbox="error")
    code, out, err = run(env, "--vms", "--vm-format", "json")
    data = json.loads(out)
    assert code == 0 and {v["hypervisor"] for v in data["vms"]} == {"vmware", "libvirt"}
    assert any("VirtualBox" in p for p in data["problems"])
    assert all(set(v) >= {"name", "uuid", "ips", "guest_os", "state", "tools", "capabilities"} for v in data["vms"])
    assert "s3cret" not in out


def test_nothing_running(env):
    env.set(vbox="empty", vmrun="empty", virsh="empty")
    code, out, err = run(env, "--vms")
    assert code == 0 and "no running virtual machines" in out


def test_hostile_names_cannot_drive_the_terminal(env):
    env.set(vbox="hostile", vmrun="missing", virsh="missing")
    code, out, err = run(env, "--vms")
    assert "\x1b" not in out and "\x07" not in out and "\r" not in out
    assert len(out.splitlines()) == 1 + 4


def test_find_vm(env):
    vms = [v for r in D.discover_host(env.host()) for v in r.vms]
    assert service.find_vm(vms, "vbox:Ubuntu 22.04 LTS").hypervisor == "virtualbox"
    assert service.find_vm(vms, "libvirt:9a8b7c6d-5e4f-4321-bcde-0f1e2d3c4b5a").name == "winsrv 2022"
    assert service.find_vm(vms, "fedora-server").hypervisor == "libvirt"
    with pytest.raises(LookupError):
        service.find_vm(vms, "vbox:nope")
    with pytest.raises(LookupError):
        service.find_vm(vms, "kvm:fedora-server" if False else "Ubuntu")


def test_connect_lists_a_guest_folder_through_the_guest_channel_and_undoes(env, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    env.guest_sshd(installed=False)
    (env.home / "hello.txt").write_text("hi")
    (env.home / "dir").mkdir()
    code, out, err = run(env, "--vm-connect", "libvirt:fedora-server", "--vm-files", str(env.home),
                         "--vm-run", "echo from-guest")
    assert code == 0, err
    assert "hello.txt" in out and "from-guest" in out
    assert "guest channel" in err and "step 6" in err
    assert not (tmp_path / "state" / "axross" / "vm-access" / "journal.json").exists() or \
        json.loads((tmp_path / "state" / "axross" / "vm-access" / "journal.json").read_text())["entries"] == []


def test_connect_failure_is_one_line(env, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    code, out, err = run(env, "--vm-connect", "vbox:no-such-vm", "--vm-files", "/")
    assert code == 1 and "no running VM matches" in err and "Traceback" not in err


def test_the_real_entry_point_prints_the_list(env):
    # axross --vms as a process, with the fake tools on PATH
    proc = subprocess.run([sys.executable, str(ROOT / "main.py"), "--vms", "--vm-format", "json"],
                          capture_output=True, text=True, timeout=120,
                          env={**os.environ, "PATH": f"{env.bin}:{os.environ['PATH']}", "AXROSS_FAKE_DIR": str(env.state_dir),
                               "QT_QPA_PLATFORM": "offscreen"})
    assert proc.returncode == 0, proc.stderr[-500:]
    data = json.loads(proc.stdout)
    assert len(data["vms"]) == 7


def test_m12_vm_run_fails_when_the_command_fails(env):
    env.guest_sshd(installed=False)
    code, out, err = run(env, "--vm-connect", "kvm:fedora-server", "--vm-run", "echo half; exit 3")
    assert code == 1 and "half" in out and "3" in err
    code, _out, _err = run(env, "--vm-connect", "kvm:fedora-server", "--vm-run", "true")
    assert code == 0


def test_l8_scripts_and_mcp_cannot_drive_the_vm_command_line():
    from core import import_guard

    for name in ("core.vm.cli", "core.vm.service"):
        with pytest.raises(ImportError) as err:
            import_guard.check(name)
        assert "virtual machine" in str(err.value) and "Fetch App" not in str(err.value)
