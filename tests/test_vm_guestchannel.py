"""The guest channels and the file backend on them, against the fake hypervisor tools.

The fake "guest" is this computer: what the channel sends into the guest runs here with sh, so
the real command scripts and parsers are exercised; the fake tools check the guest login and record
every call (argv, environment, the password file's mode and content)."""

from __future__ import annotations

import json
import logging
import os
import pickle
import stat as stat_mod

import pytest

from core.vm import backend as B
from core.vm import discover as D
from core.vm import guestops
from core.vm.guestchannel import (
    GuestAuthError,
    GuestCredentials,
    GuestError,
    GuestUnavailable,
    channel_for,
)
from core.vm.hostexec import SshHost
from tests.vm_fakes import FakeVmEnv
from tests.vm_fakes import outputs as O

pytestmark = pytest.mark.skipif(not hasattr(os, "killpg"), reason="POSIX fakes")

PASSWORD = "s3cret"
CREDS = GuestCredentials("tester", PASSWORD)


@pytest.fixture
def env(tmp_path):
    return FakeVmEnv(tmp_path, vbox="vbox70", vmrun="ws17", virsh="libvirt10")


def vm_of(env, hypervisor):
    host = env.host()
    probe = {"virtualbox": D.probe_virtualbox, "vmware": D.probe_vmware, "libvirt": D.probe_libvirt}[hypervisor]
    wanted = {"virtualbox": "Ubuntu 22.04 LTS", "vmware": "Ubuntu 22", "libvirt": "fedora-server"}[hypervisor]
    return next(v for v in probe(host).vms if v.name == wanted)


@pytest.fixture(params=["virtualbox", "vmware", "libvirt"])
def backend(request, env):
    vm = vm_of(env, request.param)
    channel = channel_for(env.host(), vm, CREDS)
    b = B.VmGuestChannelBackend(channel)
    yield b
    b.close()


def test_home_and_check(backend, env):
    backend.channel.check()
    assert backend.home() == str(env.home)
    assert backend.separator() == "/" and backend.join("/a", "b") == "/a/b" and backend.parent("/a/b") == "/a"
    assert "guest channel" in backend.name


def test_list_stat_mkdir_rename_remove(backend, env):
    home = backend.home()
    (env.home / "doc.txt").write_text("hello")
    (env.home / "sub").mkdir()
    os.symlink(env.home / "sub", env.home / "linkdir")
    os.symlink(env.home / "doc.txt", env.home / "linkfile")
    items = {i.name: i for i in backend.list_dir(home)}
    assert set(items) == {"doc.txt", "sub", "linkdir", "linkfile"}
    assert items["doc.txt"].size == 5 and not items["doc.txt"].is_dir
    assert items["sub"].is_dir and items["linkdir"].is_dir and items["linkdir"].is_link
    assert items["linkfile"].is_link and not items["linkfile"].is_dir
    assert items["doc.txt"].permissions & 0o600 == 0o600 and items["doc.txt"].owner
    assert backend.stat(backend.join(home, "doc.txt")).size == 5
    assert backend.is_dir(backend.join(home, "sub")) and not backend.is_dir(backend.join(home, "doc.txt"))
    assert backend.exists(home) and not backend.exists(backend.join(home, "nope"))

    backend.mkdir(backend.join(home, "newdir"))
    assert (env.home / "newdir").is_dir()
    with pytest.raises(FileExistsError):
        backend.mkdir(backend.join(home, "newdir"))
    backend.rename(backend.join(home, "newdir"), backend.join(home, "moved"))
    assert (env.home / "moved").is_dir() and not (env.home / "newdir").exists()
    with pytest.raises(FileNotFoundError):
        backend.rename(backend.join(home, "ghost"), backend.join(home, "x"))
    (env.home / "moved" / "f").write_text("x")
    with pytest.raises(OSError) as err:
        backend.remove(backend.join(home, "moved"))
    assert "not empty" in str(err.value).lower() or err.value.errno == 39
    backend.remove(backend.join(home, "moved"), recursive=True)
    assert not (env.home / "moved").exists()
    backend.remove(backend.join(home, "doc.txt"))
    assert not (env.home / "doc.txt").exists()
    with pytest.raises(FileNotFoundError):
        backend.remove(backend.join(home, "doc.txt"))
    with pytest.raises(FileNotFoundError):
        backend.list_dir(backend.join(home, "nope"))
    (env.home / "plain").write_text("p")
    with pytest.raises(NotADirectoryError):
        backend.list_dir(backend.join(home, "plain"))


HOSTILE = ["with space.txt", "quo'te.txt", 'dq"uote.txt', "$(touch PWNED).txt", "`touch PWNED2`.txt",
           "-dash.txt", "semi;colon.txt", "ünï テスト.txt", "back\\slash.txt", "pipe|name.txt", "line\nbreak.txt"]


def test_hostile_file_names_are_data(backend, env):
    home = backend.home()
    for name in HOSTILE:
        (env.home / name).write_text("x")
    names = {i.name for i in backend.list_dir(home)}
    assert names == set(HOSTILE)
    for name in HOSTILE:
        assert backend.stat(backend.join(home, name)).size == 1
    backend.rename(backend.join(home, "quo'te.txt"), backend.join(home, "$(touch PWNED3).renamed"))
    backend.remove(backend.join(home, "$(touch PWNED).txt"))
    backend.mkdir(backend.join(home, "d'ir $(x)"))
    assert not list(env.home.glob("PWNED*")) and not list(env.root.glob("PWNED*"))
    assert (env.home / "$(touch PWNED3).renamed").exists() and (env.home / "d'ir $(x)").is_dir()


def test_read_write_round_trip_and_temp_cleanup(backend, env, tmp_path, monkeypatch):
    import tempfile

    tmp = str(tmp_path / "private-tmp")
    os.mkdir(tmp)
    monkeypatch.setattr(tempfile, "tempdir", tmp)        # (this test's temporary files only)
    home = backend.home()
    before = set(os.listdir(tmp))
    target = backend.join(home, "out file.bin")
    payload = os.urandom(300_000)
    with backend.open_write(target) as handle:
        handle.write(payload)
    assert (env.home / "out file.bin").read_bytes() == payload
    with backend.open_read(target) as handle:
        assert handle.read() == payload
    with backend.open_write(target, append=True) as handle:
        handle.write(b"TAIL")
    assert (env.home / "out file.bin").read_bytes() == payload + b"TAIL"
    with backend.open_write(backend.join(home, "fresh"), append=True) as handle:
        handle.write(b"new")
    assert (env.home / "fresh").read_bytes() == b"new"
    with pytest.raises(FileNotFoundError):
        backend.open_read(backend.join(home, "ghost"))
    with pytest.raises(IsADirectoryError):
        backend.open_read(home)
    left = [p for p in set(os.listdir(tmp)) - before if p.startswith("axross-vm")]
    assert left == [], "private temp copies must be removed when the handles are closed"


def test_size_limits(backend, env, monkeypatch):
    home = backend.home()
    (env.home / "big").write_bytes(b"x" * 5000)
    monkeypatch.setattr(B, "MAX_FILE_BYTES", 1000)
    with pytest.raises(OSError) as err:
        backend.open_read(backend.join(home, "big"))
    assert err.value.errno == 27
    handle = backend.open_write(backend.join(home, "w"))
    with pytest.raises(OSError):
        handle.write(b"y" * 2000)
    handle._done = True      # (the refused write is the test; nothing is to be uploaded)
    handle.raw.close()
    import shutil

    shutil.rmtree(handle._folder, ignore_errors=True)


def test_a_failed_upload_is_an_error_at_close(backend, env):
    home = backend.home()
    handle = backend.open_write(backend.join(home, "nodir", "sub", "f"))
    handle.write(b"abc")
    with pytest.raises(OSError):
        handle.close()


def test_line_mode_commands(backend, env):
    home = backend.home()
    (env.home / "sub").mkdir()
    out, rc, cwd = backend.run_command("echo hello; echo oops >&2; pwd", home)
    assert b"hello" in out and b"oops" in out and rc == 0 and cwd == home
    out, rc, cwd = backend.run_command("cd sub", home)
    assert cwd == str(env.home / "sub") and rc == 0
    out, rc, cwd = backend.run_command("false", cwd)
    assert rc == 1 and cwd == str(env.home / "sub")
    out, rc, cwd = backend.run_command("echo $((6*7)); exit 3", home)
    assert b"42" in out and rc == 3


def test_closing_runs_the_cleanup_once(env):
    vm = vm_of(env, "libvirt")
    calls = []
    b = B.VmGuestChannelBackend(channel_for(env.host(), vm), on_close=lambda: calls.append(1))
    b.close()
    b.close()
    assert calls == [1]
    with pytest.raises(OSError):
        b.list_dir("/")


# -- credentials -----------------------------------------------------------------------------------
def test_vbox_password_goes_through_a_private_file_never_argv_env_or_log(env, caplog):
    caplog.set_level(logging.DEBUG)
    vm = vm_of(env, "virtualbox")
    ch = channel_for(env.host(), vm, CREDS)
    ch.check()
    ch.sh("echo hi >/dev/null")
    calls = [c for c in env.calls if c["tool"] == "VBoxManage" and "guestcontrol" in c["argv"]]
    assert calls
    for c in calls:
        assert PASSWORD not in " ".join(c["argv"]) and "--password" not in c["argv"]
        assert PASSWORD not in json_env(c["env"]) and PASSWORD not in c["stdin"]
        assert c["secret_file"].strip() == PASSWORD and c["secret_file_mode"] == 0o600
        pwfile = c["argv"][c["argv"].index("--passwordfile") + 1]
        assert not os.path.exists(pwfile) and not os.path.exists(os.path.dirname(pwfile))
    assert PASSWORD not in caplog.text


def json_env(env_dict):
    return " ".join(f"{k}={v}" for k, v in env_dict.items())


def test_vmware_password_is_in_argv_by_necessity_but_never_in_logs(env, caplog):
    caplog.set_level(logging.DEBUG)
    vm = vm_of(env, "vmware")
    ch = channel_for(env.host(), vm, CREDS)
    assert "command-line argument" in ch.argv_password_note
    ch.check()
    calls = [c for c in env.calls if c["tool"] == "vmrun" and "-gp" in c["argv"]]
    assert calls and all(c["argv"][c["argv"].index("-gp") + 1] == PASSWORD for c in calls)
    assert all(PASSWORD not in json_env(c["env"]) for c in calls)
    assert PASSWORD not in caplog.text


def test_libvirt_needs_no_password(env):
    vm = vm_of(env, "libvirt")
    ch = channel_for(env.host(), vm, None)
    assert not ch.needs_credentials and ch.supported_reason == ""
    ch.check()
    assert PASSWORD not in json.dumps(env.calls)


def test_hyperv_password_goes_through_stdin(env):
    from core.vm.model import VmRecord

    vm = VmRecord("hyperv", "local", "WS", "c0ffee00-1111-4222-8333-444455556666", guest_os="windows")
    env.set(hv_ops={"exec": {"out": "axross-ok\n@@AXRC:0@@\n", "rc": 0}})
    ch = channel_for(env.host(windows=True), vm, CREDS)
    assert ch.supported_reason == ""
    ch.check()
    (call,) = [c for c in env.calls if c["tool"] == "powershell"]
    assert PASSWORD not in " ".join(call["argv"]) and PASSWORD not in json_env(call["env"])
    assert call["stdin_text"] == PASSWORD and "Invoke-Command -VMId" in call["script"]
    assert "# axross-op:exec" in call["script"]


def test_hyperv_refuses_non_windows_hosts_and_guests(env):
    from core.vm.model import VmRecord

    vm = VmRecord("hyperv", "local", "L", "c0ffee00-1111-4222-8333-444455556666", guest_os="linux")
    assert "Windows guests" in channel_for(env.host(windows=True), vm, CREDS).supported_reason
    vm.guest_os = "windows"
    assert "Windows host" in channel_for(env.host(windows=False), vm, CREDS).supported_reason


def test_wrong_password_and_missing_guest_tools(env):
    vm = vm_of(env, "virtualbox")
    with pytest.raises(GuestAuthError):
        channel_for(env.host(), vm, GuestCredentials("tester", "wrong")).check()
    vm_w = vm_of(env, "vmware")
    with pytest.raises(GuestAuthError):
        channel_for(env.host(), vm_w, GuestCredentials("tester", "wrong")).check()
    env.set(vbox_no_additions=True)
    with pytest.raises(GuestUnavailable):
        channel_for(env.host(), vm, CREDS).check()
    with pytest.raises(GuestUnavailable) as e:
        channel_for(env.host(), vm, None).check()
    assert "login" in str(e.value)


def test_guest_agent_missing(env):
    vms = {v.name: v for v in D.probe_libvirt(env.host()).vms}
    with pytest.raises(GuestUnavailable):
        channel_for(env.host(), vms["winsrv 2022"]).check()


def test_bsd_and_remote_hosts_have_no_guest_channel(env):
    vm = vm_of(env, "virtualbox")
    vm.guest_os = "bsd"
    assert "network only" in channel_for(env.host(), vm, CREDS).supported_reason
    vm.guest_os = "linux"
    remote = SshHost(object(), "other-host")
    assert "another computer" in channel_for(remote, vm, CREDS).supported_reason


def test_credentials_never_show_or_pickle():
    c = GuestCredentials("u", "hunter2xyz", remember=True)
    assert "hunter2xyz" not in repr(c) and "hunter2xyz" not in str(c) and "hunter2xyz" not in f"{c!s} {c!r}"
    with pytest.raises(TypeError):
        pickle.dumps(c)
    try:
        raise GuestError(f"failed for {c}")
    except GuestError as exc:
        assert "hunter2xyz" not in str(exc)


# -- the scripts ----------------------------------------------------------------------------------
def test_powershell_scripts_quote_and_encode_paths():
    path = "C:\\Users\\o'brien\\$(calc) `x`\\f.txt"
    for script in (guestops.ps_list(path), guestops.ps_stat(path), guestops.ps_mkdir(path),
                   guestops.ps_remove(path, True), guestops.ps_rename(path, path + "2")):
        assert guestops.ps_str(path)[:60] in script and "calc" not in script    # base64, never source text
        assert guestops.encode_ps(script)
    assert guestops.parse_listing("d|0|1700000000|Documents\n-|12|1700000001|a|b.txt\n", "C:\\", True)[1].name == "a|b.txt"
    assert guestops.split_marker(b"out\n@@AXRC:5@@\n") == (5, b"out")
    assert guestops.split_marker(b"no marker") == (None, b"no marker")
    assert guestops.errno_of("AXERR ENOENT").errno == 2
    assert guestops.errno_of("Access is denied").errno == 13
    with pytest.raises(OSError):        # not a listing: an error, never an empty folder
        guestops.parse_listing(O.IFADDR_TABLE.format(rows=""), "/")


def test_shared_folder_accelerator_moves_big_files(env, tmp_path):
    vm = vm_of(env, "virtualbox")
    share_host = tmp_path / "share"
    share_host.mkdir()
    guest_mount = tmp_path / "guest_mount"
    os.symlink(share_host, guest_mount)
    b = B.VmGuestChannelBackend(channel_for(env.host(), vm, CREDS),
                                accelerator=B.SharedFolderAccelerator(str(share_host), str(guest_mount)))
    big = os.urandom(B.ACCELERATE_FROM + 5)
    home = b.home()
    with b.open_write(b.join(home, "big.bin")) as h:
        h.write(big)
    with b.open_read(b.join(home, "big.bin")) as h:
        assert h.read() == big
    assert (env.home / "big.bin").read_bytes() == big
    ops = [c["argv"][3] for c in env.calls if c["tool"] == "VBoxManage" and "guestcontrol" in c["argv"]]
    assert "copyto" not in ops and "copyfrom" not in ops          # the shared folder carried it
    assert list(share_host.iterdir()) == []                       # nothing left behind
    assert stat_mod.S_ISREG(os.stat(env.home / "big.bin").st_mode)
