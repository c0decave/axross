"""Paranoid security mode and VM access: another computer is asked only after a
click, nothing is changed on a virtual machine or its host, and what axross
changed before can still be taken back."""

from __future__ import annotations

import argparse
import io

import pytest

from core import security_mode as SM
from core.vm import access as A
from core.vm import cli
from core.vm import discover as D
from core.vm.guestchannel import GuestCredentials
from core.vm.hostexec import SshHost
from tests.test_vm_access import FakeNet
from tests.test_vm_dialog import APP, env, make_dialog, pump, ring  # noqa: F401 - fixtures


@pytest.fixture(autouse=True)
def _mode_back():
    before = SM.current_policy().name
    yield
    SM.set_policy(before)


def _vm(env, name="Ubuntu 22.04 LTS"):
    return next(v for v in D.probe_virtualbox(env.host()).vms if v.name == name)


def _opening(env, net):
    return A.VmAccess(_vm(env), env.host(), creds=GuestCredentials("tester", "s3cret"),
                      connector=net, free_port=lambda: 52300)


def _changes(env) -> list:
    """The calls of the fake tools that change a VM or its host."""
    words = ("controlvm", "sharedfolder", "guestcontrol", "snapshot")
    return [c for c in env.calls if any(w in str(c) for w in words)]


def test_sad_every_changing_step_is_refused_with_a_reason(env):  # noqa: F811
    SM.set_policy("paranoid")
    opening = _opening(env, FakeNet(env, guest_ports={22}))
    with pytest.raises(A.AccessError) as said:
        opening.open("files")
    text = str(said.value)
    assert "paranoid" in text and "step 2" in text and "step 6" in text
    assert _changes(env) == [] and not env.state.get("natpf")
    with pytest.raises(OSError, match="(?i)paranoid"):
        opening._take_snapshot()
    assert _changes(env) == []


def test_happy_what_was_changed_before_is_taken_back(env):  # noqa: F811
    opening = _opening(env, FakeNet(env, guest_ports={22}))
    opening.open("files")
    assert env.state["natpf"]
    SM.set_policy("paranoid")
    opening.release()
    assert env.state["natpf"] == []


def test_happy_the_direct_network_still_opens(env):  # noqa: F811
    SM.set_policy("paranoid")
    vm = _vm(env)
    result = _opening(env, FakeNet(env, guest_ports={22}, reachable_ips={vm.ips[0]}))
    result.vm.ref["nics"] = []  # no NAT: its address is dialled
    assert result.open("files").kind == A.SSH and _changes(env) == []


def test_sad_the_command_line_runs_no_command_in_a_vm(env):  # noqa: F811
    SM.set_policy("paranoid")
    err = io.StringIO()
    args = argparse.Namespace(vm_connect="virtualbox:Ubuntu 22.04 LTS", vm_run="id", vm_files=None,
                              vm_user="tester", vm_format="text", on=None)
    assert cli.run(args, err=err, hosts=[env.host()]) == 1
    assert "Paranoid" in err.getvalue() and env.calls == []


class _Session:
    def __init__(self):
        self.commands: list = []

    def exec(self, cmd, **kwargs):
        from core.vm.hostexec import ExecOut

        self.commands.append(cmd)
        raise OSError("not a real host")


@pytest.mark.parametrize("mode", ["paranoid", "normal"])
def test_edge_the_dialog_asks_another_computer_only_after_a_click_in_paranoid_mode(env, mode):  # noqa: F811
    from PyQt6.QtWidgets import QPushButton

    SM.set_policy(mode)
    session = _Session()
    dialog = make_dialog(env)
    dialog._hosts_provider = lambda: [env.host(), SshHost(session, "build-box")]

    def asked() -> list:
        return [b for b in dialog.findChildren(QPushButton, "axVmAskHost") if not b.isHidden()]

    def look() -> None:
        dialog.show()
        dialog.refresh()
        assert pump(lambda: not dialog._busy and dialog._vms)
        APP.processEvents()

    look()
    if mode == "normal":
        assert session.commands and not asked()
        return
    assert session.commands == [] and len(asked()) == 1 and "build-box" in asked()[0].text()
    asked()[0].click()
    assert pump(lambda: not dialog._busy and session.commands)
    assert pump(lambda: not asked())
    dialog.close()
    session.commands.clear()
    look()  # a new opening asks again
    assert session.commands == [] and len(asked()) == 1
