"""Regression tests for the findings of the second independent review of VM access."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time

import pytest

from core import credentials
from core.vm import access as A
from core.vm import backend as B
from core.vm import guestops
from core.vm import settings as S
from core.vm.guestchannel import channel_for
from core.vm.hostexec import LocalHost
from core.vm.model import VmRecord
from tests.test_vm_guestchannel import CREDS, vm_of
from tests.vm_fakes import FakeVmEnv

posix = pytest.mark.skipif(not hasattr(os, "killpg"), reason="POSIX shell")


@pytest.fixture
def env(tmp_path):
    return FakeVmEnv(tmp_path, vbox="vbox70", vmrun="ws17", virsh="libvirt10")


def _backend(env, hypervisor="virtualbox"):
    return B.VmGuestChannelBackend(channel_for(env.host(), vm_of(env, hypervisor), CREDS))


def _guest_tool(env, name, body):
    path = env.state_dir / "guestbin" / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)


def _locked(env):
    """stat / ls that fail for anything called "locked", as for a mount this user may not look at."""
    for name in ("stat", "ls"):
        _guest_tool(env, name, f'for a; do case $a in */locked) echo "{name}: $a: Permission denied" >&2; exit 1;; '
                               f'esac; done\nexec /usr/bin/{name} "$@"\n')


def _sh(script):
    return subprocess.run(["/bin/sh", "-c", guestops.sh_wrap(script)], capture_output=True, timeout=60).stdout


def _list(path):
    rc, body = guestops.split_marker(_sh(guestops.posix_list(str(path))))
    assert rc == 0, rc
    return guestops.parse_listing(body.decode("utf-8", "surrogateescape"), str(path))


# -- N1 -----------------------------------------------------------------------------------------
@posix
def test_n1_a_folder_with_files_coming_and_going_can_be_listed(tmp_path):
    for i in range(30):
        (tmp_path / f"keep{i}").write_text("x")
    stop = threading.Event()

    def churn():
        while not stop.is_set():
            for i in range(40):
                (tmp_path / f"tmp{i}").write_text("x")
            for i in range(40):
                (tmp_path / f"tmp{i}").unlink()

    thread = threading.Thread(target=churn)
    thread.start()
    try:
        for _ in range(8):
            names = {i.name for i in _list(tmp_path)}
            assert {f"keep{i}" for i in range(30)} <= names
    finally:
        stop.set()
        thread.join()


@posix
def test_n1_an_entry_that_cannot_be_looked_at_is_listed_as_unknown(env):
    b = _backend(env)
    home = b.home()
    (env.home / "ok").write_text("x")
    (env.home / "locked").write_text("x")
    _locked(env)
    items = {i.name: i for i in b.list_dir(home)}
    assert set(items) == {"ok", "locked"}
    assert items["locked"].stat_error and not items["locked"].is_dir and not items["ok"].stat_error
    assert b.stat(home + "/locked").stat_error
    assert b.exists(home + "/locked")


@posix
def test_n1_an_entry_gone_in_between_is_left_out(env):
    b = _backend(env)
    home = b.home()
    (env.home / "ok").write_text("x")
    (env.home / "gone").write_text("x")
    _guest_tool(env, "stat", 'for a; do case $a in */gone) rm -f "$a";; esac; done\nexec /usr/bin/stat "$@"\n')
    assert [i.name for i in b.list_dir(home)] == ["ok"]


@posix
def test_n1_a_listing_that_failed_is_still_an_error(env):
    b = _backend(env)
    home = b.home()
    (env.home / "ok").write_text("x")
    _guest_tool(env, "find", 'echo "find: \'$2\': Input/output error" >&2; exit 1\n')
    with pytest.raises(OSError):
        b.list_dir(home)


@posix
def test_n1_copying_a_folder_reports_the_unknown_entry_and_copies_the_rest(env, tmp_path):
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus
    from PyQt6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    b = _backend(env)
    src = env.home / "tree"
    src.mkdir()
    (src / "a").write_text("A")
    (src / "locked").write_text("x")
    (src / "z").write_text("Z")
    dest = tmp_path / "out"
    dest.mkdir()
    _locked(env)
    manager = TransferManager()
    done = {}
    manager.transfer_files_in_background(
        source_backend=b, dest_backend=LocalFS(), source_paths=[b.home() + "/tree"], dest_dir=str(dest),
        direction=TransferDirection.DOWNLOAD, on_done=lambda jobs: done.setdefault("jobs", jobs),
        on_error=lambda e: done.setdefault("err", e))
    final = (TransferStatus.DONE, TransferStatus.ERROR, TransferStatus.CANCELLED)
    end = time.monotonic() + 60
    while time.monotonic() < end and not ("err" in done or ("jobs" in done and all(j.status in final for j in done["jobs"]))):
        app.processEvents()
        time.sleep(0.02)
    manager.cancel_all()
    manager.shutdown()
    assert (dest / "tree" / "a").read_text() == "A" and (dest / "tree" / "z").read_text() == "Z"
    bad = [j for j in done["jobs"] if j.status == TransferStatus.ERROR]
    assert len(bad) == 1 and bad[0].source_path.endswith("/locked")
    assert not (dest / "tree" / "locked").exists()


# -- N3 -----------------------------------------------------------------------------------------
def test_n3_the_host_key_name_survives_any_connection_name(tmp_path):
    import paramiko

    vm = VmRecord("libvirt", "My NAS, *?|!", "v", "56 4d aa-bb")
    name = A.VmAccess(vm, type("H", (), {"label": vm.host, "is_remote": True})())._vm_name_on_host()
    assert not set(name) & set(" ,*?|!#[]\n\t")
    other = A.VmAccess(VmRecord("libvirt", "My-NAS, *?|!", "v", "56 4d aa-bb"),
                       type("H", (), {"label": "x", "is_remote": True})())._vm_name_on_host()
    assert other != name
    key = paramiko.RSAKey.generate(1024)
    path = tmp_path / "known_hosts"
    path.write_text(f"{name} {key.get_name()} {key.get_base64()}\n")
    assert paramiko.HostKeys(str(path)).lookup(name)


# -- N5 / N6 ------------------------------------------------------------------------------------
@pytest.fixture
def keyring(monkeypatch):
    store: dict = {}
    monkeypatch.setattr(credentials, "get_password", lambda n: store.get(n))
    monkeypatch.setattr(credentials, "store_password", lambda n, p: store.__setitem__(n, p) is None)
    monkeypatch.setattr(credentials, "delete_password", lambda n: store.pop(n, None) is not None)
    return store


def _vm(hypervisor="virtualbox", host="local", **ref):
    return VmRecord(hypervisor, host, "n", "11111111-2222-3333-4444-555555555555", ref=dict(ref))


def test_n5_an_entry_of_the_earlier_form_is_removed_not_used(keyring):
    vm = _vm()
    old = f"vm-guest:virtualbox:{vm.uuid}"
    keyring[old] = "old"
    keyring["somebody-else"] = "keep"
    assert S.remembered_password(vm, "u") is None
    assert old not in keyring and keyring["somebody-else"] == "keep"


def test_n5_forget_removes_every_remembered_user(keyring, tmp_path):
    vm, path = _vm(), tmp_path / "s.json"
    for user in ("a", "b"):
        assert S.remember_password(vm, user, "pw")
        S.put(vm.key, path=path, remembered=user)
    assert S.forget_all(vm, path=path)
    assert not keyring and not S.get(vm.key, path=path)["remembered"]


def test_n5_the_snapshot_setting_of_the_earlier_key_still_holds(tmp_path):
    vm, path = _vm(host="nas"), tmp_path / "s.json"
    S.put(f"virtualbox:{vm.uuid}", path=path, snapshot_before_write=True, user="u")
    got = S.load(vm, path=path)
    assert got["snapshot_before_write"] and not got["user"]
    S.put(vm.key, path=path, snapshot_before_write=False)
    assert not S.load(vm, path=path)["snapshot_before_write"]


@pytest.mark.parametrize("hypervisor,field", [("vmware", "vmx"), ("libvirt", "uri")])
def test_n6_a_copy_with_the_same_uuid_is_another_vm(keyring, hypervisor, field):
    real = _vm(hypervisor, **{field: "/vms/real"})
    copy = _vm(hypervisor, **{field: "/downloads/copy"})
    S.remember_password(real, "root", "s3")
    assert S.remembered_password(real, "root") == "s3"
    assert S.remembered_password(copy, "root") is None
    assert real.key != copy.key


# -- N8 -----------------------------------------------------------------------------------------
@posix
def test_n8_a_daemon_a_successful_tool_started_stays(tmp_path):
    mark = tmp_path / "alive"
    child = f"import time; time.sleep(3); open({str(mark)!r}, 'w').close()"
    code = f"import subprocess, sys; subprocess.Popen([sys.executable, '-c', {child!r}])"
    out = LocalHost().run([sys.executable, "-c", code], timeout=10)
    assert out.ok
    end = time.monotonic() + 8
    while time.monotonic() < end and not mark.exists():
        time.sleep(0.1)
    assert mark.exists()


# -- N9 -----------------------------------------------------------------------------------------
@posix
def test_n9_a_write_only_file_can_be_written(env):
    b = _backend(env)
    home = b.home()
    (env.home / "drop").write_text("")
    os.chmod(env.home / "drop", 0o200)
    with b.open_write(home + "/drop") as handle:
        handle.write(b"hello")
    os.chmod(env.home / "drop", 0o600)
    assert (env.home / "drop").read_text() == "hello"


# -- N2 -----------------------------------------------------------------------------------------
def test_n2_a_shell_reconnect_keeps_the_way_in(env, monkeypatch):
    """The session of a VM shell tab drops; reconnecting must not take the port forward back."""
    from unittest import mock

    from PyQt6.QtWidgets import QApplication

    from core.connection_manager import ConnectionManager
    from core.profiles import ConnectionProfile
    from tests.test_terminal_pane_session_refs import _FakeShell, _FakeSSHSession
    from ui.terminal_pane import TerminalPaneWidget

    app = QApplication.instance() or QApplication([])
    def session(self, *a, **k):
        made = _FakeSSHSession()
        made.transport.open_session = lambda: None
        return made

    monkeypatch.setattr(ConnectionManager, "_create_session", session)
    opening = A.VmAccess(_vm(), env.host())
    released = []
    monkeypatch.setattr(opening, "release", lambda: released.append(1))
    opening._bound = True
    manager = ConnectionManager()
    profile = ConnectionProfile(name="vm-x", protocol="sftp", host="127.0.0.1", port=2200, proxy_mode="none")
    profile._session_hook = opening._adopt_session
    first = manager.connect(profile)
    class Shell(_FakeShell):
        def __init__(self, transport, **kw):
            super().__init__(transport)

        def resize(self, *a):
            pass

    with mock.patch("ui.terminal_pane.SSHTerminalSession", Shell):
        term = TerminalPaneWidget(transport=first.transport, label="t", profile=profile,
                                  connection_manager=manager)
        term.adopt_connection_reference()
        first.transport.active = False      # the network dropped
        term._restart_session()
        end = time.monotonic() + 10
        while term._connecting and time.monotonic() < end:
            app.processEvents()
            time.sleep(0.01)
        time.sleep(0.2)
        assert not released, "the reconnect took the port forward back"
        assert term._refs == 1 and len(manager.active_sessions()) == 1
        term.shutdown()
        end = time.monotonic() + 10
        while (manager.active_sessions() or not released) and time.monotonic() < end:
            app.processEvents()
            time.sleep(0.01)
        assert released and not manager.active_sessions()
    term.deleteLater()


# -- L2: what a person reads is in the catalogue -----------------------------------------------
_SINKS = {"say", "did", "AccessError", "VmError", "GuestError", "GuestUnavailable", "GuestAuthError", "OSError",
          "IsADirectoryError", "_problem_text"}
#: Functions whose returned (or assigned .problem) text is shown.
_RETURNS = {"_problem", "_not_dialled", "supported_reason", "_undo_entry", "problems"}


def _plain_text(node):
    """Literal text of *node* that is not inside tr()."""
    import ast

    if isinstance(node, ast.Call):
        name = getattr(node.func, "id", getattr(node.func, "attr", ""))
        if name == "format":
            return _plain_text(node.func.value)
        return []
    if isinstance(node, ast.Constant):
        return [node.value] if isinstance(node.value, str) else []
    if isinstance(node, ast.JoinedStr):
        return [v.value for v in node.values if isinstance(v, ast.Constant)]
    if isinstance(node, ast.BinOp):
        return _plain_text(node.left) + _plain_text(node.right)
    if isinstance(node, ast.BoolOp):
        return [t for v in node.values for t in _plain_text(v)]
    if isinstance(node, ast.IfExp):
        return _plain_text(node.body) + _plain_text(node.orelse)
    return []


def test_l2_no_english_reaches_a_person_past_tr():
    import ast
    import re
    from pathlib import Path

    words = re.compile(r"[A-Za-z]{3,}[ ,:]+[A-Za-z]{2,}")
    found = []
    root = Path(__file__).resolve().parent.parent / "core" / "vm"
    for path in sorted(root.glob("*.py")):
        if path.name == "cli.py":       # the command line is English
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        texts = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", getattr(node.func, "attr", ""))
                owner = getattr(getattr(node.func, "value", None), "id", "")
                if name in _SINKS or (name == "append" and owner in ("notes", "problems")):
                    texts += [(node.lineno, t) for a in node.args for t in _plain_text(a)]
            elif isinstance(node, ast.FunctionDef) and node.name in _RETURNS:
                for inner in ast.walk(node):
                    if isinstance(inner, ast.Return) and inner.value is not None:
                        value = inner.value.elt if isinstance(inner.value, ast.ListComp) else inner.value
                        texts += [(inner.lineno, t) for t in _plain_text(value)]
            elif isinstance(node, ast.Assign) and any(getattr(t, "attr", "") == "problem" for t in node.targets):
                texts += [(node.lineno, t) for t in _plain_text(node.value)]
        found += [f"{path.name}:{line} {text!r}" for line, text in texts if words.search(text)]
    assert not found, "\n".join(found)
