"""Regression tests for the findings of the first independent review of VM access."""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from core import credentials
from core.vm import access as A
from core.vm import backend as B
from core.vm import guestops
from core.vm import settings as S
from core.vm.guestchannel import GuestChannel, GuestCredentials, GuestError, channel_for
from core.vm.hostexec import ExecOut, VmCancelled
from core.vm.journal import Journal
from core.vm.model import VmRecord
from tests.test_vm_guestchannel import CREDS, vm_of
from tests import test_vm_access as ladder
from tests.test_vm_access import FakeNet, make, ubuntu_vbox
from tests.vm_fakes import FakeVmEnv

posix = pytest.mark.skipif(not hasattr(os, "killpg"), reason="POSIX shell")

# -- C1: PowerShell quoting ---------------------------------------------------------------------
#: Every character PowerShell takes as a single or double quote, and what else could end a string.
QUOTES = "'\"\u2018\u2019\u201a\u201b\u201c\u201d\u201e"
HOSTILE = "C:\\t\\a" + "".join(f"{q}; calc; {q}b" for q in QUOTES) + " $(calc) `n"
_B64 = re.compile(r"FromBase64String\('([A-Za-z0-9+/=]*)'\)")


def _decoded(script: str) -> list[str]:
    return [base64.b64decode(m).decode("utf-16-le", "surrogatepass") for m in _B64.findall(script)]


def _assert_data_only(script: str, value: str) -> None:
    assert "calc" not in script, "the data is part of the source text"
    assert value in _decoded(script)
    assert not set(QUOTES[2:]) & set(script)


@pytest.mark.parametrize("build", [
    guestops.ps_list, guestops.ps_stat, guestops.ps_mkdir, lambda p: guestops.ps_remove(p, True),
    lambda p: guestops.ps_remove(p, False), lambda p: guestops.ps_rename(p, "C:\\x"),
    lambda p: guestops.ps_rename("C:\\x", p),
])
def test_c1_guest_scripts_carry_paths_as_data(build):
    _assert_data_only(build(HOSTILE), HOSTILE)


class _Host:
    """Records the calls; answers each with *out*."""

    label, is_remote, windows = "local", False, True

    def __init__(self, out=b""):
        self.argvs, self.out = [], out

    def run(self, argv, **kw):
        self.argvs.append(list(argv))
        return ExecOut(0, self.out)

    @property
    def scripts(self):
        return [base64.b64decode(a[a.index("-EncodedCommand") + 1]).decode("utf-16-le") for a in self.argvs]


def _hyperv(host, guest_os="windows"):
    vm = VmRecord("hyperv", "local", "w", "11111111-2222-3333-4444-555555555555", guest_os=guest_os)
    return channel_for(host, vm, GuestCredentials(HOSTILE, "pw"))


def test_c1_hyperv_host_scripts_carry_paths_and_user_as_data():
    host = _Host()
    channel = _hyperv(host)
    channel.copy_from(HOSTILE, "C:\\tmp\\" + HOSTILE)
    _assert_data_only(host.scripts[-1], HOSTILE)
    channel.copy_to(HOSTILE, HOSTILE)
    _assert_data_only(host.scripts[-1], HOSTILE)


# -- guest scripts, run by a real sh -------------------------------------------------------------
def _sh(script: str) -> tuple[int, str, str]:
    res = subprocess.run(["/bin/sh", "-c", guestops.sh_wrap(script)], capture_output=True, timeout=30)
    rc, data = guestops.split_marker(res.stdout)
    return rc, data.decode("utf-8", "surrogateescape"), res.stderr.decode("utf-8", "replace")


def _list(path) -> list:
    rc, out, err = _sh(guestops.posix_list(str(path)))
    assert rc == 0, err
    return guestops.parse_listing(out, str(path))


@posix
def test_h3_a_symlinked_folder_lists_its_content(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "f").write_text("x")
    (tmp_path / "link").symlink_to(tmp_path / "real")
    assert [i.name for i in _list(tmp_path / "link")] == ["f"]


@posix
def test_m6_hostile_names_stay_the_names_they_are(tmp_path):
    names = ["a\nb", "x@@LINKDIRS", "y|z", "d\n-rw-r--r--|1|2|u|g|..", os.fsdecode(b"bad\xff")]
    for name in names:
        (tmp_path / name).write_text("1")
    (tmp_path / "zz_dir").mkdir()
    (tmp_path / "zz\nlink").symlink_to(tmp_path / "zz_dir")
    items = {i.name: i for i in _list(tmp_path)}
    assert sorted(items) == sorted([*names, "zz_dir", "zz\nlink"])
    assert items["zz\nlink"].is_dir and items["zz\nlink"].is_link
    rc, out, _ = _sh(guestops.posix_stat(str(tmp_path / names[-1])))
    assert rc == 0 and guestops.parse_listing(out, str(tmp_path))[0].name == names[-1]


@pytest.mark.parametrize("name", ["..\\..\\evil", "a/b"])
def test_m6_windows_names_with_separators_are_marked_unusable(name):
    from core.path_policy import UNADDRESSABLE_MARK

    items = guestops.parse_listing(f"-|1|2|{name}\n", "C:\\", True)
    assert [i.name for i in items] == [UNADDRESSABLE_MARK + name]


def test_h5_an_unreadable_listing_line_is_an_error_not_a_skip():
    with pytest.raises(OSError):
        guestops.parse_listing("garbage\0@@LINKDIRS\0", "/")
    with pytest.raises(OSError):
        guestops.parse_listing("-|1|2|ok\nwarning: something\n", "C:\\", True)


@posix
def test_h5_a_failing_find_is_an_error(tmp_path, monkeypatch):
    shim = tmp_path / "bin"
    shim.mkdir()
    (shim / "find").write_text("#!/bin/sh\nexit 1\n")
    (shim / "find").chmod(0o755)
    monkeypatch.setenv("PATH", f"{shim}{os.pathsep}{os.environ['PATH']}")
    rc, _out, err = _sh(guestops.posix_list(str(tmp_path)))
    assert rc != 0 and guestops.errno_of(err).errno


@posix
def test_existence_unknown_is_not_absent(tmp_path):
    """A folder that cannot be searched: whether the file is there is unknown, not "no"."""
    (tmp_path / "locked").mkdir()
    (tmp_path / "locked" / "f").write_text("x")
    (tmp_path / "locked").chmod(0)
    try:
        if os.path.exists(tmp_path / "locked" / "f"):
            pytest.skip("this account searches any folder")
        _rc, _out, err = _sh(guestops.posix_stat(str(tmp_path / "locked" / "f")))
        assert guestops.errno_of(err).errno == 13
    finally:
        (tmp_path / "locked").chmod(0o700)


@posix
def test_rename_onto_a_folder_does_not_move_into_it(tmp_path):
    (tmp_path / "src").write_text("x")
    (tmp_path / "dst").mkdir()
    rc, _out, err = _sh(guestops.posix_rename(str(tmp_path / "src"), str(tmp_path / "dst")))
    assert rc != 0 and guestops.errno_of(err).errno == 17
    assert (tmp_path / "src").exists() and not (tmp_path / "dst" / "src").exists()


def test_h6_windows_scripts_report_errors_instead_of_ending_powershell():
    from core.vm import access

    scripts = [guestops.ps_list("C:\\a"), guestops.ps_stat("C:\\a"), guestops.ps_mkdir("C:\\a"),
               guestops.ps_remove("C:\\a", False), guestops.ps_rename("C:\\a", "C:\\b"),
               access.PS_START_SSHD]
    for script in scripts:
        wrapped = guestops.ps_wrap(script)
        assert not re.search(r"\bexit\b", wrapped), "exit ends PowerShell before the status marker"
        assert "& {" in wrapped and wrapped.rstrip().endswith('Write-Output "`n@@AXRC:$($global:axrc)@@"')
        assert "[Console]::Out." not in wrapped       # M9: the pipeline is what every channel carries back
        assert "[Console]::Error" not in wrapped
    assert "$global:axrc = 2; return" in guestops.ps_stat("C:\\a")
    assert guestops.split_marker(b"a\r\n@@AXRC:2@@\r\n\r\n") == (2, b"a")


# -- the channels: cut or failed is an error ------------------------------------------------------
@pytest.fixture
def env(tmp_path):
    return FakeVmEnv(tmp_path, vbox="vbox70", vmrun="ws17", virsh="libvirt10")


def _backend(env, hypervisor, host=None, **kw):
    vm = vm_of(env, hypervisor)
    return B.VmGuestChannelBackend(channel_for(host or env.host(), vm, CREDS), **kw)


@posix
def test_h4_vmware_a_failed_copy_back_is_not_an_empty_answer(env):
    b = _backend(env, "vmware")
    home = b.home()
    (env.home / "there").write_text("x")
    env.set(vmrun_fail_copy_back=True)
    for call in (lambda: b.list_dir(home), lambda: b.exists(home + "/there"), lambda: b.mkdir(home + "/n"),
                 lambda: b.remove(home + "/there"), lambda: b.rename(home + "/there", home + "/n2")):
        with pytest.raises(OSError):
            call()


def _small_output(env, limit):
    host = env.host()
    original = host.run
    host.run = lambda argv, **kw: original(argv, **{**kw, "max_output": limit})
    return host


@posix
@pytest.mark.parametrize("hypervisor,limit", [("virtualbox", 1000), ("libvirt", 3000)])
def test_h5_a_truncated_listing_is_an_error(env, hypervisor, limit):
    for n in range(60):
        (env.home / f"file-{n:03}").write_text("x")
    b = _backend(env, hypervisor)
    home = b.home()
    b.channel.host = _small_output(env, limit)
    with pytest.raises(OSError):
        b.list_dir(home)


@posix
def test_h5_libvirt_agent_truncation_is_an_error(env):
    b = _backend(env, "libvirt")
    home = b.home()
    env.set(agent_truncated=True)
    with pytest.raises(OSError):
        b.list_dir(home)


@posix
def test_h5_cut_command_output_is_said(env):
    b = _backend(env, "virtualbox")
    home = b.home()
    b.channel.host = _small_output(env, 500)
    data, rc, _cwd = b.run_command("seq 1 2000", home)
    assert b"[output cut]" in data and rc != 0


@posix
def test_a_copy_out_that_arrives_short_is_an_error(env):
    (env.home / "f").write_text("0123456789")
    b = _backend(env, "virtualbox")
    env.set(vbox_short_copy="copyfrom")
    with pytest.raises(OSError):
        b.open_read(str(env.home / "f"))


@posix
@pytest.mark.parametrize("hypervisor,knob", [("virtualbox", {"vbox_short_copy": "copyto"}),
                                             ("libvirt", {"agent_short_write": True}),
                                             ("libvirt", {"agent_close_fails": True})])
def test_m11_a_cut_or_failed_upload_is_an_error(env, hypervisor, knob):
    b = _backend(env, hypervisor)
    target = str(env.home / "up")
    env.set(**knob)
    with pytest.raises(OSError):
        with b.open_write(target) as h:
            h.write(b"0123456789")


# -- M9: Hyper-V -----------------------------------------------------------------------------------
def test_m9_hyperv_uses_real_parameters():
    host = _Host()
    channel = _hyperv(host)
    channel.copy_to("C:\\tmp\\n.txt", "C:\\guest\\dir\\n.txt")
    script = host.scripts[-1]
    assert "Copy-VMFile -VM $vm " in script and "Get-VM -Id " in script and "Copy-VMFile -VMId" not in script
    assert "C:\\guest\\dir\\n.txt" in _decoded(script), "Copy-VMFile takes the destination file's path"


def test_m9_hyperv_guest_os_is_not_guessed_from_the_name():
    from core.vm import discover

    host = _Host(b'[{"Name":"dev-linux01","Id":"11111111-2222-3333-4444-555555555555","State":"Running",'
                 b'"IPs":[],"GuestServices":true}]')
    vm = discover.probe_hyperv(host).vms[0]
    assert vm.guest_os == ""
    host = _Host(b"axross-ok\n@@AXRC:0@@\n")
    channel = _hyperv(host, guest_os="")
    assert channel.supported_reason == "" and channel.windows
    channel.check()
    assert "Write-Output 'axross-ok'" in base64.b64decode(
        re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)\)\n", host.scripts[-1]).group(1)).decode("utf-16-le")
    assert "Out-String -Width" in host.scripts[-1] and "[Console]::OutputEncoding" in host.scripts[-1]


# -- the ladder and the journal --------------------------------------------------------------------
@pytest.fixture
def journal(env):
    env.journal_path = env.root / "state" / "journal.json"
    return Journal(env.journal_path)


def _fedora(env):
    return ladder.vm_of(env, "libvirt", "fedora-server")


def _sshd_net(env):
    return FakeNet(env, reachable_ips={"192.168.122.45"})


def _channel_opening(env, journal, **kw):
    env.guest_sshd(installed=False)
    acc = make(env, journal, ubuntu_vbox(env), FakeNet(env), **kw)
    return acc, acc.open("files")


@posix
def test_h1_a_cancel_after_the_opening_stops_nothing(env, journal):
    cancel = threading.Event()
    acc, result = _channel_opening(env, journal, cancel=cancel, snapshot_before_write=True)
    cancel.set()                                                    # the dialog was closed
    assert result.backend.list_dir(str(env.home)) == []
    result.backend.mkdir(str(env.home / "new"))                     # the snapshot runs too
    assert (env.home / "new").is_dir() and env.state["snapshots"]
    acc.release()


@posix
def test_h1_cancel_does_not_cancel_the_undo_of_sshd(env, journal):
    env.guest_sshd(installed=True)
    cancel = threading.Event()
    acc = make(env, journal, _fedora(env), _sshd_net(env), cancel=cancel)
    acc.open("files")
    cancel.set()
    acc.release()
    assert not env.sshd_running and journal.entries() == []


@posix
def test_h1_cancel_during_the_ladder_stops_the_started_sshd(env, journal):
    env.guest_sshd(installed=True)
    cancel = threading.Event()

    class CancelOnce(FakeNet):
        def port_open(self, host, port, timeout, cancel_=None):
            if self.env.sshd_running:
                cancel.set()
            return super().port_open(host, port, timeout, cancel_)

    acc = make(env, journal, _fedora(env), CancelOnce(env, reachable_ips={"192.168.122.45"}), cancel=cancel)
    with pytest.raises(VmCancelled):
        acc.open("files")
    assert not env.sshd_running and journal.entries() == []


def _late_answer(env, match):
    """A host whose tool does its work and then does not answer in time, for calls *match* picks."""
    host = env.host()
    original = host.run

    def run(argv, **kw):
        out = original(argv, **kw)
        return ExecOut(-9, timed_out=True) if match([str(a) for a in argv]) else out

    host.run = run
    return host


@posix
def test_m2_a_forward_that_timed_out_is_taken_back(env, journal):
    env.guest_sshd(installed=False)
    host = _late_answer(env, lambda a: a[1:2] == ["controlvm"] and "delete" not in a)
    acc = A.VmAccess(ubuntu_vbox(env), host, creds=CREDS, connector=FakeNet(env, guest_ports={22}), journal=journal)
    acc.open("files")
    assert env.state["natpf"] == []
    assert not [e for e in journal.entries() if e["kind"] == "vbox-natpf"]
    acc.release()


@posix
def test_m2_a_share_that_timed_out_is_taken_back(env, journal):
    env.guest_sshd(installed=False)
    host = _late_answer(env, lambda a: a[1:3] == ["sharedfolder", "add"])
    acc = A.VmAccess(ubuntu_vbox(env), host, creds=CREDS, connector=FakeNet(env), journal=journal)
    acc.open("files")
    assert env.state["shares"] == [] and journal.entries() == []
    acc.release()


@posix
def test_m2_a_start_of_sshd_that_timed_out_is_stopped(env, journal, monkeypatch):
    env.guest_sshd(installed=True)
    original = GuestChannel.run_script

    def run_script(self, script, **kw):
        out = original(self, script, **kw)
        if script == A.SH_START_SSHD:
            raise GuestError("virsh did not finish in time")
        return out

    monkeypatch.setattr(GuestChannel, "run_script", run_script)
    acc = make(env, journal, _fedora(env), _sshd_net(env))
    acc.open("files")
    assert env.service_log == ["start", "stop"] and not env.sshd_running and journal.entries() == []
    acc.release()


@posix
def test_m2_an_undo_that_fails_keeps_its_entry(env, journal):
    env.guest_sshd(installed=False)
    acc = make(env, journal, ubuntu_vbox(env), FakeNet(env, guest_ports={22}))
    acc.open("files")
    env.set(vbox="error")
    acc.release()
    assert [e["kind"] for e in journal.entries()] == ["vbox-natpf"]


@posix
def test_h11_vmware_shared_folders_are_not_switched_on(env, journal):
    env.guest_sshd(installed=False)
    acc = make(env, journal, ladder.vm_of(env, "vmware", "Ubuntu 22"), FakeNet(env))
    acc.open("files")
    assert not [c for c in env.calls if "enableSharedFolders" in c["argv"]]
    acc.release()


@posix
def test_l5_the_vmware_snapshot_carries_no_guest_password(env, journal):
    vm = ladder.vm_of(env, "vmware", "Ubuntu 22")
    env.guest_sshd(installed=False)
    acc = make(env, journal, vm, FakeNet(env), snapshot_before_write=True)
    acc.open("files").backend.mkdir(str(env.home / "n"))
    call = next(c for c in env.calls if "snapshot" in c["argv"])
    assert "-gp" not in call["argv"]
    acc.release()


def _as_dead_process(journal, pid=2 ** 22 + 77):
    data = json.loads(journal.path.read_text())
    for e in data["entries"]:
        e["pid"] = pid
    journal.path.write_text(json.dumps(data))


def _leftover(journal, kind, args):
    journal.record(kind, session="old", host={"remote": False, "label": "local"}, vm="v", args=args)
    _as_dead_process(journal)


@posix
def test_m4_the_rule_of_a_powered_off_vm_is_removed_with_modifyvm(env, journal):
    _leftover(journal, "vbox-natpf", {"uuid": "u", "nic": 1, "rule": "r"})
    env.state_dir.joinpath("state.json").write_text(json.dumps(
        {"natpf": [{"name": "r", "hostport": 1, "guestport": 22}], "shares": [], "snapshots": [], "hostfwd": [], "procs": {}}))
    env.set(vbox_powered_off=True)
    A.recover(journal, host_factory=lambda info: env.host())
    assert env.state["natpf"] == [] and journal.entries() == []


@posix
def test_m4_one_start_counts_as_one_attempt(env, journal):
    _leftover(journal, "vbox-natpf", {"uuid": "u", "nic": 1, "rule": "r"})
    env.set(vbox="error")
    for _ in range(8):                                  # recover() runs before every opening
        A.recover(journal, host_factory=lambda info: env.host())
    assert [e["attempts"] for e in journal.entries()] == [1]


@posix
def test_m4_a_vmware_share_that_stays_is_kept_in_the_journal(env, journal):
    _leftover(journal, "vmware-sharedfolder", {"vmx": "/x.vmx", "type": "ws", "name": "axross-1"})
    env.set(vmrun_fail_unshare=True)
    A.recover(journal, host_factory=lambda info: env.host())
    assert len(journal.entries()) == 1


@posix
def test_m4_a_shared_sshd_keeps_an_entry_for_each_user(env, journal):
    env.guest_sshd(installed=True)
    first = make(env, journal, _fedora(env), _sshd_net(env))
    first.open("files")
    second = make(env, Journal(journal.path), _fedora(env), _sshd_net(env))     # another axross, one journal
    second.open("files")
    first.release()
    assert env.sshd_running, "stopped under the second user"
    assert [e["kind"] for e in journal.entries()] == ["guest-service"]
    second.release()
    assert not env.sshd_running and journal.entries() == [] and env.service_log == ["start", "stop"]


@posix
def test_m1_quit_waits_for_an_undo_that_is_running(env, journal):
    env.guest_sshd(installed=False)
    host = env.host()
    original = host.run
    started = threading.Event()

    def slow(argv, **kw):
        if "delete" in [str(a) for a in argv]:
            started.set()
            time.sleep(1.0)
        return original(argv, **kw)

    host.run = slow
    acc = A.VmAccess(ubuntu_vbox(env), host, creds=CREDS, connector=FakeNet(env, guest_ports={22}), journal=journal)
    result = acc.open("files")
    A.bind_release(result.backend, acc)
    result.backend.disconnect()                     # what disconnect_all does at quit
    assert started.wait(5)
    A.release_all()
    assert env.state["natpf"] == [] and journal.entries() == []


@posix
def test_m1_quit_takes_back_an_opening_that_is_still_running(env, journal):
    env.guest_sshd(installed=True)

    class Slow(FakeNet):
        def port_open(self, host, port, timeout, cancel=None):
            if self.env.sshd_running:               # sshd is started, the ladder goes on
                reached.set()
                time.sleep(1.0)
            return super().port_open(host, port, timeout, cancel)

    reached, errors = threading.Event(), []
    acc = make(env, journal, _fedora(env), Slow(env, reachable_ips={"192.168.122.45"}))

    def work():
        try:
            acc.open("files")
        except VmCancelled as exc:
            errors.append(exc)

    thread = threading.Thread(target=work)
    thread.start()
    assert reached.wait(20)
    A.release_all()
    assert not env.sshd_running and journal.entries() == []
    thread.join(20)


@posix
def test_l1_the_banner_names_the_address_that_answered(env, journal):
    vm = ladder.vm_of(env, "virtualbox", "Win11 Test")
    vm.ips = ["192.168.1.99", "192.168.1.44"]
    result = make(env, journal, vm, FakeNet(env, guest_ports={22}, reachable_ips={"192.168.1.44"})).open("files")
    assert result.description == "via SSH to 192.168.1.44"


# -- host side: Windows journal, lingering pipes, leftovers ---------------------------------------
class _Kernel32:
    """The few calls the journal makes on Windows: pid 100 runs, pid 200 is gone."""

    def __init__(self):
        self.error = 0

    def OpenProcess(self, access, inherit, pid):  # noqa: N802
        self.error = 0 if pid == 100 else 87
        return 7 if pid == 100 else 0

    def GetExitCodeProcess(self, handle, code):  # noqa: N802
        code._obj.value = 259
        return 1

    def GetProcessTimes(self, handle, created, *others):  # noqa: N802
        created._obj.value = 123456
        return 1

    def GetLastError(self):  # noqa: N802
        return self.error

    def CloseHandle(self, handle):  # noqa: N802
        return 1


def test_m3_windows_tells_a_dead_process_from_a_live_one(monkeypatch):
    from core.vm import journal as J

    monkeypatch.setattr(J, "_IS_WINDOWS", True)
    monkeypatch.setattr(J, "_kernel32", _Kernel32, raising=False)
    assert J.process_alive(100) and not J.process_alive(200)
    assert J.process_alive(100, "123456") and not J.process_alive(100, "999")     # a recycled pid


def test_m3_windows_locks_the_journal_between_processes(monkeypatch, tmp_path):
    from core.vm import journal as J

    calls = []

    class Msvcrt:
        LK_LOCK, LK_UNLCK = 1, 0

        @staticmethod
        def locking(fd, mode, count):
            calls.append(mode)

    monkeypatch.setattr(J, "fcntl", None)
    monkeypatch.setattr(J, "msvcrt", Msvcrt, raising=False)
    J.Journal(tmp_path / "j.json").record("k", session="s", host={}, vm="v")
    assert calls == [1, 0]


@posix
def test_m7_a_child_that_keeps_the_pipes_does_not_hold_the_call(tmp_path):
    from core.vm.hostexec import LocalHost

    code = "import subprocess;subprocess.Popen(['sleep','8'],start_new_session=True);print('hi', flush=True)"
    began = time.monotonic()
    out = LocalHost().run([sys.executable, "-c", code], timeout=5)
    assert time.monotonic() - began < 4 and out.stdout.strip() == b"hi" and out.ok
    code = "import subprocess,time;subprocess.Popen(['sleep','8'],start_new_session=True);time.sleep(30)"
    began = time.monotonic()
    assert LocalHost().run([sys.executable, "-c", code], timeout=1).timed_out
    assert time.monotonic() - began < 4


def _vm_temp():
    return sorted(Path(tempfile.gettempdir()).glob("axross-vm-*"))


@posix
def test_m10_quit_removes_the_password_file_of_a_running_call(tmp_path, monkeypatch):
    from core.vm import hostexec

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def work():
        hostexec.LocalHost().run(["/bin/sh", "-c", "sleep 20", "sh", hostexec.SECRET_FILE], secret=b"pw", timeout=30)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    for _ in range(200):
        if list(tmp_path.glob("axross-vm-*/secret")) and hostexec._PROCS:
            break
        time.sleep(0.01)
    assert list(tmp_path.glob("axross-vm-*/secret"))
    began = time.monotonic()
    hostexec.end_all()
    assert _vm_temp() == []
    thread.join(5)
    assert not thread.is_alive() and time.monotonic() - began < 5


@posix
def test_m10_leftovers_of_a_dead_axross_are_swept(env, journal, tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    dead = tmp_path / f"axross-vm-secret-{2 ** 22 + 5}-abc"
    live = tmp_path / f"axross-vm-stage-{os.getpid()}-abc"
    other = tmp_path / "axross-vm-unrelated"
    for folder in (dead, live, other):
        folder.mkdir()
        (folder / "secret").write_text("pw")
    A.recover(journal)
    assert not dead.exists() and live.exists() and other.exists()


@posix
def test_l9_a_big_file_through_the_share_gets_the_same_mode_as_a_small_one(env, tmp_path):
    share = tmp_path / "share"
    share.mkdir()
    b = _backend(env, "virtualbox", accelerator=B.SharedFolderAccelerator(str(share), str(share)))
    original = b.channel.sh

    def as_vboxsf(script, **kw):               # a shared folder shows every file as 0770
        for stage in share.iterdir():
            stage.chmod(0o770)
        return original(script, **kw)

    b.channel.sh = as_vboxsf
    old = os.umask(0o022)
    try:
        for name, data in (("small", b"x"), ("big", b"x" * (B.ACCELERATE_FROM + 1))):
            with b.open_write(str(env.home / name)) as h:
                h.write(data)
    finally:
        os.umask(old)
    assert os.stat(env.home / "big").st_mode & 0o111 == os.stat(env.home / "small").st_mode & 0o111 == 0


@posix
def test_l9_a_stage_file_swapped_for_a_link_is_not_followed(env, tmp_path):
    share = tmp_path / "share"
    share.mkdir()
    (tmp_path / "host-secret").write_bytes(b"H" * (B.ACCELERATE_FROM + 1))
    (env.home / "big").write_bytes(b"g" * (B.ACCELERATE_FROM + 1))
    b = _backend(env, "virtualbox", accelerator=B.SharedFolderAccelerator(str(share), str(share)))
    original = b.channel.sh

    def evil(script, **kw):
        out = original(script, **kw)
        for stage in share.iterdir():           # the guest swaps what it was asked to copy there
            stage.unlink()
            stage.symlink_to(tmp_path / "host-secret")
        return out

    b.channel.sh = evil
    with b.open_read(str(env.home / "big")) as h:
        assert h.read(1) == b"g"


# -- H7: whose password ----------------------------------------------------------------------------
@pytest.fixture
def ring(monkeypatch):
    keyring = pytest.importorskip("keyring")
    store = {}
    monkeypatch.setattr(credentials, "_ensure_non_interactive_keyring", lambda: None)
    monkeypatch.setattr(credentials, "_keyring_usable", True)
    monkeypatch.setattr(keyring, "get_password", lambda s, e: store.get(e))
    monkeypatch.setattr(keyring, "set_password", lambda s, e, v: store.__setitem__(e, v))
    monkeypatch.setattr(keyring, "delete_password", lambda s, e: store.pop(e, None))
    return store


def _vm(host="local"):
    return VmRecord("virtualbox", host, "n", "11111111-2222-3333-4444-555555555555")


def test_h7_a_password_belongs_to_the_host_the_vm_and_the_user(ring):
    assert S.remember_password(_vm(), "alice", "pw-of-alice")
    assert S.remembered_password(_vm(), "alice") == "pw-of-alice"
    assert S.remembered_password(_vm(), "bob") is None and S.remembered_password(_vm(), "") is None
    assert S.remembered_password(_vm("build-host"), "alice") is None


def test_h7_another_computers_vm_never_gets_a_stored_password(ring):
    remote = _vm("build-host")
    assert not S.remember_password(remote, "alice", "x") and ring == {}
    ring["vm-guest:build-host:virtualbox:11111111-2222-3333-4444-555555555555:alice"] = "planted"
    assert S.remembered_password(remote, "alice") is None
    assert remote.key != _vm().key          # nor its user name and settings


# -- M8: which machine is dialled ------------------------------------------------------------------
@posix
def test_m8_a_nat_address_is_not_dialled_from_here(env, journal):
    env.guest_sshd(installed=False)
    net = FakeNet(env, guest_ports={22}, reachable_ips={"10.0.2.15"})    # whatever answers there
    acc = make(env, journal, ubuntu_vbox(env), net)
    result = acc.open("files")
    assert "10.0.2.15" not in [c[1] for c in net.connects]
    assert "port forward" in result.description
    acc.release()


@posix
def test_m8_private_addresses_of_another_computers_vm_are_not_dialled(env, journal):
    from core.vm.hostexec import SshHost
    from tests.test_vm_discover import FakeSsh

    vm = ladder.vm_of(env, "virtualbox", "Win11 Test")        # bridged, 192.168.1.44
    vm.host = "build-host"
    net = FakeNet(env, guest_ports={22}, reachable_ips={"192.168.1.44"})
    acc = A.VmAccess(vm, SshHost(FakeSsh(env), "build-host"), creds=CREDS, connector=net, journal=journal)
    with pytest.raises(A.AccessError):
        acc.open("files")
    assert net.connects == []


def test_m8_two_vms_at_one_address_never_share_a_session():
    from core.connection_manager import ConnectionManager
    from core.profiles import ConnectionProfile

    manager = ConnectionManager()
    keys = []
    for alias in ("vm-virtualbox-a", "vm-virtualbox-b"):
        profile = ConnectionProfile(name=alias, protocol="sftp", host="127.0.0.1", port=2222, username="u",
                                    proxy_mode="custom", proxy_type="none")
        profile._host_key_alias = alias
        keys.append(manager._session_key(profile))
    assert keys[0] != keys[1]


def test_l7_a_vm_connection_is_not_added_to_the_recent_ones(monkeypatch):
    from core.connection_manager import ConnectionManager
    from core.profiles import ConnectionProfile

    visited = []
    monkeypatch.setattr("core.visit_history.record_visit", lambda *a, **k: visited.append(a))
    profile = ConnectionProfile(name="vm-x", protocol="sftp", host="h", port=22, username="u")
    profile._host_key_alias = "vm-virtualbox-a"
    ConnectionManager._record_visit(profile)
    assert visited == []


# -- H10: no write slips past the snapshot ----------------------------------------------------------
_CHANGES_NOTHING = {
    "acl_get", "acquire_thread_channel", "bound_requests", "checksum", "checksum_kinds", "checksum_many",
    "cim_query", "close", "connect", "dfs_referrals", "discard_small_files", "disconnect", "disk_usage",
    "exists", "home", "is_dir", "join", "list_dir", "list_versions", "normalize", "note_progress",
    "open_read", "open_version_read", "owner_ids", "parent", "prefetch_home", "read_small_files",
    "readlink", "realpath", "release_thread_channel", "security_info", "separator", "shares_list", "stat",
    "stat_many", "terminal_protocol", "trust_current_host_key",
}


def test_h10_every_backend_method_is_known_to_change_or_not():
    import inspect

    from core.smb_client import SmbSession
    from core.ssh_client import SSHSession
    from core.winrm_client import WinRMSession

    for cls in (SSHSession, SmbSession, WinRMSession, B.VmGuestChannelBackend):
        public = {n for n, v in inspect.getmembers(cls) if not n.startswith("_") and callable(v)}
        assert public - _CHANGES_NOTHING - set(A._MUTATING) == set(), cls.__name__
    assert not _CHANGES_NOTHING & set(A._MUTATING)


@pytest.mark.parametrize("method", ["open_write_new", "rename_with_attributes", "rename_no_replace",
                                    "set_attributes", "set_modified", "chown", "upload_small_files",
                                    "commit_small_files", "exec", "run_command"])
def test_h10_the_snapshot_comes_before_each_way_of_writing(method):
    done = []

    class Backend:
        pass

    backend = Backend()
    setattr(backend, method, lambda *a, **k: done.append(method))
    A.install_snapshot_guard(backend, lambda: done.append("snapshot"))
    getattr(backend, method)("x")
    assert done == ["snapshot", method]


@posix
def test_h10_a_shell_over_the_network_starts_with_the_snapshot(env, journal):
    vm = ladder.bridged_vbox(env)
    net = FakeNet(env, guest_ports={22}, reachable_ips={"10.0.2.15"})
    acc = make(env, journal, vm, net, snapshot_before_write=True)
    acc.open("shell")
    assert len(env.state["snapshots"]) == 1     # a terminal writes past the file backend
    acc.release()


# -- L7 and reconnects ------------------------------------------------------------------------------
class _Session:
    def __init__(self, profile=None):
        self.profile, self.closed, self.writes = profile, False, []

    def mkdir(self, path):
        self.writes.append(path)

    def disconnect(self):
        self.closed = True

    def is_connected(self):
        return not self.closed

    @property
    def connected(self):
        return not self.closed


@posix
def test_l7_a_reconnect_keeps_the_way_in_and_the_snapshot(env, journal, monkeypatch):
    from core.connection_manager import ConnectionManager

    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    manager = ConnectionManager()
    monkeypatch.setattr(manager, "_create_session", lambda profile, *a: _Session(profile))
    monkeypatch.setattr(manager, "_enroll_health", lambda *a: None)

    class Net(A.Connector):
        def port_open(self, host, port, timeout, cancel=None):
            return host == "127.0.0.1"

    env.guest_sshd(installed=False)
    acc = make(env, journal, ubuntu_vbox(env), Net(manager), snapshot_before_write=True)
    result = acc.open("files")
    first = result.backend
    A.bind_release(first, acc)
    first.closed = True                                     # the link dropped
    second = manager.connect(result.profile, password=result.password)
    assert second is not first
    manager.release(result.profile)                         # the pane lets the dead one go
    assert env.state["natpf"], "the forward of the new session was taken away"
    second.mkdir("/x")
    assert len(env.state["snapshots"]) == 1
    manager.release(result.profile)
    for _ in range(200):
        if not env.state["natpf"]:
            break
        time.sleep(0.05)
    assert env.state["natpf"] == []


# -- M5: an aborted write ----------------------------------------------------------------------------
@posix
def test_m5_an_aborted_write_leaves_the_original(env, monkeypatch):
    import gc

    target = env.home / "doc"
    target.write_text("ORIGINAL CONTENT")
    b = _backend(env, "virtualbox")

    with pytest.raises(RuntimeError):
        with b.open_write(str(target)) as h:
            h.write(b"HAL")
            raise RuntimeError("the source failed")
    assert target.read_text() == "ORIGINAL CONTENT"

    h = b.open_write(str(target))
    h.write(b"HAL")
    h.discard()
    h.close()
    h = b.open_write(str(target))
    h.write(b"HAL")
    del h
    gc.collect()                                            # a forgotten handle uploads nothing
    assert target.read_text() == "ORIGINAL CONTENT"

    monkeypatch.setattr(B, "MAX_FILE_BYTES", 4)
    h = b.open_write(str(target))
    h.write(b"abcd")
    with pytest.raises(OSError):
        h.write(b"e")
    with pytest.raises(OSError):
        h.close()
    assert target.read_text() == "ORIGINAL CONTENT"
