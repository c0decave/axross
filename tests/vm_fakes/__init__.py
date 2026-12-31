"""Fake hypervisor tools for the VM access tests (see driver.py)."""
from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

from . import outputs

HERE = Path(__file__).resolve().parent
TOOLS = {"VBoxManage": "vbox", "vmrun": "vmrun", "virsh": "virsh", "powershell.exe": "powershell"}


class FakeVmEnv:
    """A directory of fake executables, the scenario they follow and the log of their calls."""

    def __init__(self, root: Path, **scenario) -> None:
        self.root = Path(root)
        #: When set, the fake tools record the journal's content at the moment of each call.
        self.journal_path = None
        self.bin = self.root / "bin"
        self.state_dir = self.root / "fake"
        self.guest = self.root / "guest"
        self.home = self.guest / "home" / "tester"
        for d in (self.bin, self.state_dir, self.home):
            d.mkdir(parents=True, exist_ok=True)
        self.scenario = {"root": str(self.root), "guest_home": str(self.home), "guest_user": "tester", "guest_password": "s3cret"}
        self.scenario.update(scenario)
        self.write_scenario()
        for vmx_path, text in outputs.VMX_FILES.items():
            target = Path(vmx_path.replace("@ROOT@", str(self.root)))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        self._write_guest_bin()
        for exe, key in TOOLS.items():
            if self.scenario.get(key) == "missing":
                continue
            path = self.bin / exe
            tool = exe.removesuffix(".exe")
            path.write_text(f'#!/bin/sh\n: "${{AXROSS_FAKE_DIR:={self.state_dir}}}"; export AXROSS_FAKE_DIR\nexec "{sys.executable}" "{HERE / "driver.py"}" {tool} "$@"\n')
            path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def _write_guest_bin(self) -> None:
        """Stand-ins for the guest's service tools: a test must never touch a real service."""
        gb = self.state_dir / "guestbin"
        gb.mkdir(exist_ok=True)
        systemctl = """#!/bin/sh
D="$AXROSS_FAKE_DIR"
case "$1" in
  cat) [ -e "$D/guest_has_sshd" ] && [ "$2" = "sshd.service" ] ;;
  is-active) [ -e "$D/guest_sshd_running" ] || exit 3 ;;
  start) [ -e "$D/guest_sshd_denied" ] && exit 1; touch "$D/guest_sshd_running"; echo start >> "$D/guest_services.log" ;;
  stop) rm -f "$D/guest_sshd_running"; echo stop >> "$D/guest_services.log" ;;
  *) exit 1 ;;
esac
"""
        (gb / "systemctl").write_text(systemctl)
        (gb / "service").write_text("#!/bin/sh\nexit 1\n")
        for name in ("systemctl", "service"):
            (gb / name).chmod(0o755)

    def guest_sshd(self, installed=True, running=False, denied=False) -> None:
        for name, on in (("guest_has_sshd", installed), ("guest_sshd_running", running), ("guest_sshd_denied", denied)):
            path = self.state_dir / name
            if on:
                path.write_text("1")
            elif path.exists():
                path.unlink()

    @property
    def sshd_running(self) -> bool:
        return (self.state_dir / "guest_sshd_running").exists()

    @property
    def service_log(self) -> list[str]:
        path = self.state_dir / "guest_services.log"
        return path.read_text().split() if path.exists() else []

    def write_scenario(self) -> None:
        (self.state_dir / "scenario.json").write_text(json.dumps(self.scenario))

    def set(self, **kw) -> None:
        self.scenario.update(kw)
        self.write_scenario()

    def host(self, **kw):
        from core.vm.hostexec import LocalHost

        extra = {"AXROSS_FAKE_DIR": str(self.state_dir)}
        if self.journal_path:
            extra["AXROSS_FAKE_JOURNAL"] = str(self.journal_path)
        return LocalHost(extra_env=extra, search_path=str(self.bin),
                         windows=kw.pop("windows", False), **kw)

    @property
    def calls(self) -> list[dict]:
        path = self.state_dir / "calls.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    @property
    def state(self) -> dict:
        path = self.state_dir / "state.json"
        return json.loads(path.read_text()) if path.exists() else {}
