"""Guest logins in the keyring, per-VM settings, the line-mode shell of a terminal pane."""

from __future__ import annotations

import json
import os
import stat
import time

import pytest

from core import credentials, remote_shell
from core import terminal_here as TH
from core.vm import backend as B
from core.vm import discover as D
from core.vm import settings as S
from core.vm.model import VmRecord
from core.vm.guestchannel import GuestCredentials, channel_for
from tests.vm_fakes import FakeVmEnv

keyring = pytest.importorskip("keyring")
pytestmark = pytest.mark.skipif(not hasattr(os, "killpg"), reason="POSIX fakes")


class FakeKeyring:
    def __init__(self):
        self.store = {}
        self.calls = []

    def get_password(self, service, entry):
        self.calls.append(("get", service, entry))
        return self.store.get((service, entry))

    def set_password(self, service, entry, value):
        self.calls.append(("set", service, entry))
        self.store[(service, entry)] = value

    def delete_password(self, service, entry):
        self.calls.append(("delete", service, entry))
        self.store.pop((service, entry), None)


@pytest.fixture
def ring(monkeypatch):
    fake = FakeKeyring()
    monkeypatch.setattr(credentials, "_ensure_non_interactive_keyring", lambda: None)
    monkeypatch.setattr(credentials, "_keyring_usable", True)
    monkeypatch.setattr(keyring, "get_password", fake.get_password)
    monkeypatch.setattr(keyring, "set_password", fake.set_password)
    monkeypatch.setattr(keyring, "delete_password", fake.delete_password)
    return fake


def _vm():
    return VmRecord("virtualbox", "local", "n", "5f0c3d4a-1b2c-4d5e-8f90-a1b2c3d4e5f6")


def test_password_is_kept_in_the_keyring_under_host_vm_and_user(ring, tmp_path, caplog):
    import logging

    caplog.set_level(logging.DEBUG)
    assert S.remember_password(_vm(), "alice", "hunter2xyz")
    entry = "vm-guest:local:virtualbox:5f0c3d4a-1b2c-4d5e-8f90-a1b2c3d4e5f6:alice"
    assert ring.store == {("axross", entry): "hunter2xyz"}
    assert S.remembered_password(_vm(), "alice") == "hunter2xyz"
    assert S.forget_password(_vm(), "alice") and S.remembered_password(_vm(), "alice") is None
    assert "hunter2xyz" not in caplog.text


def test_settings_file_is_private_and_holds_no_password(tmp_path, ring):
    path = tmp_path / "cfg" / "vm-access.json"
    S.put("libvirt:abc", path=path, user="alice", snapshot_before_write=True)
    S.remember_password(_vm(), "alice", "topsecretpw")
    assert S.get("libvirt:abc", path) == {"user": "alice", "snapshot_before_write": True, "remembered": ""}
    assert S.get("libvirt:other", path) == {"user": "", "snapshot_before_write": False, "remembered": ""}   # default off
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert "topsecretpw" not in path.read_text()
    path.write_text("{broken")
    assert S.get("libvirt:abc", path)["snapshot_before_write"] is False


def test_no_profile_can_take_a_guest_entry_name():
    assert credentials.profile_name_problem("vm-guest:virtualbox:x") is not None
    assert credentials.profile_name_problem("my server") is None


@pytest.fixture
def vmenv(tmp_path):
    env = FakeVmEnv(tmp_path, vbox="vbox70", vmrun="missing", virsh="missing")
    vm = next(v for v in D.probe_virtualbox(env.host()).vms if v.name == "Ubuntu 22.04 LTS")
    backend = B.VmGuestChannelBackend(channel_for(env.host(), vm, GuestCredentials("tester", "s3cret")))
    yield env, backend
    backend.close()


def test_the_terminal_pane_gets_a_line_mode_vm_shell(vmenv):
    env, backend = vmenv
    assert TH.shell_kind(backend) == TH.VM and TH.VM in TH.REMOTE_KINDS
    opener = TH.shell_transport(backend)
    assert opener.kind == remote_shell.VM and opener.line_mode and "line mode" in opener.title()
    assert opener.folder_problem("/x'; rm") == ""
    session = opener.session(initial_dir=str(env.home))
    session.start()
    assert session.wait_started(15)
    out = _read_until(session, b"line mode")
    assert b"Line mode" in out and out.rstrip().endswith(f"{env.home}$".encode())
    (env.home / "sub").mkdir()
    session.write(b"echo hello-from-guest\r")
    out = _read_until(session, b"hello-from-guest\r\n")
    assert b"hello-from-guest" in out
    out += _read_until(session, f"{env.home}$ ".encode(), after=out)
    session.write(b"cd sub\r")
    out = _read_until(session, b"sub$ ")
    assert str(env.home / "sub").encode() in out
    session.write(b"exit\r")
    deadline = time.monotonic() + 10
    while session.is_active and time.monotonic() < deadline:
        session.read_ready()
        time.sleep(0.05)
    session.close()


def _read_until(session, needle: bytes, seconds: float = 20.0, after: bytes = b"") -> bytes:
    buf = b""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        buf += session.read_ready()
        if needle in (after + buf)[len(after):] or needle in buf:
            return buf
        time.sleep(0.05)
    return buf


def test_closing_the_backend_ends_the_shell(vmenv):
    env, backend = vmenv
    opener = TH.shell_transport(backend)
    assert opener.is_active()
    backend.close()
    assert not opener.is_active() and TH.shell_kind(backend) == ""


def test_scripts_and_mcp_cannot_reach_the_guest_logins():
    """The fence of core.import_guard (installed in the script child and the MCP server)."""
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    code = (
        "import sys\n"
        f"sys.path.insert(0, {str(root)!r})\n"
        "from core import import_guard\n"
        "import core.vm.discover, core.vm.cli          # the listing is fine\n"
        "import_guard.install()\n"
        "for name in ('core.vm.settings', 'core.vm.access', 'core.vm.backend', 'core.vm.guestchannel_vbox',\n"
        "             'core.vm.guestchannel_vmware', 'core.vm.guestchannel_libvirt', 'core.vm.guestchannel_hyperv'):\n"
        "    try:\n"
        "        __import__(name)\n"
        "    except ImportError:\n"
        "        continue\n"
        "    raise SystemExit('reachable: ' + name)\n"
        "print('fenced')\n")
    proc = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60,
                          env={"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "/")})
    assert proc.returncode == 0 and "fenced" in proc.stdout, proc.stderr[-400:] + proc.stdout
