"""VMware guest channel: ``vmrun`` (VMware Tools in the guest).

**Password in argv.** ``vmrun`` takes the guest password only as ``-gp PASSWORD`` on its command
line - there is no password file and no stdin. While the call runs (as short as it can be: one
call per command or copy) another user of the same computer can read it in the process list.
The connection dialog says so before the login is asked for. axross never logs the argument list.

``vmrun runProgramInGuest`` gives no output and no reliable quoting: a command runs as a script
file copied into the guest (a name made of random hex) that writes its output to another file,
which is copied back; both are deleted again.
"""

from __future__ import annotations

import os
import secrets

from core.vm import guestops
from core.vm.guestchannel import (
    COPY_BASE_TIMEOUT,
    GuestChannel,
    GuestOut,
    classify,
)
from core.vm.hostexec import drop_tempdir, private_tempdir

PATTERNS = {
    "auth": ("invalid user name or password", "authentication failed", "login failed"),
    "unavailable": ("vmware tools are not running", "tools are not running", "tools are not installed",
                    "unable to connect to host", "operation is not supported"),
}


class VmwareGuestChannel(GuestChannel):
    hypervisor = "vmware"
    tool = "vmrun"
    argv_password_note = ("VMware's tool vmrun takes the guest password only as a command-line argument: "
                          "other users of this computer can read it in the process list for the few "
                          "seconds each call runs.")

    def _argv(self, command: str, *rest: str) -> list[str]:
        return [self.tool, "-T", self.vm.ref.get("type", "ws"), "-gu", self.creds.username,
                "-gp", self.creds.password, command, self.vm.ref["vmx"], *rest]

    def _run(self, argv, timeout):
        out = self.host.run(argv, timeout=timeout, cancel=self.cancel)
        classify(out, self.tool, PATTERNS)
        return out

    def _guest_temp(self, suffix: str) -> str:
        name = "axross-" + secrets.token_hex(8) + suffix
        return ("C:\\Windows\\Temp\\" + name) if self.windows else ("/tmp/." + name)

    def _run_program(self, program, args, timeout, script):
        """Run *script* in the guest. vmrun hands a program its arguments through the guest tools'
        own splitting, which no quoting survives reliably - so the script travels as a file: copied
        into the guest, run by its path (no spaces, nothing to quote), writing its own output to a
        file that is copied back. Both files are deleted again."""
        stem = self._guest_temp("")
        script_path = stem + (".ps1" if self.windows else ".sh")
        out_path = stem + ".out"
        if self.windows:
            body = "& {\n" + script + "\n} 2>&1 | Out-File -FilePath " + guestops.ps_str(out_path) + " -Encoding utf8 -Width 32766\n"
            cmd = [r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile",
                   "-ExecutionPolicy", "Bypass", "-File", script_path]
        else:
            body = f"exec >{out_path} 2>&1\n" + script
            cmd = ["/bin/sh", script_path]
        folder = private_tempdir("stage")
        try:
            local_script = os.path.join(folder, "script")
            with open(local_script, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as handle:
                handle.write(body)
            self._run(self._argv("CopyFileFromHostToGuest", local_script, script_path), 60)
            self._run(self._argv("runProgramInGuest", *cmd), timeout + 15)
            local_out = os.path.join(folder, "out")
            # (a failure here is a failure: an empty answer would read as an empty folder)
            self._run(self._argv("CopyFileFromGuestToHost", out_path, local_out), timeout)
            with open(local_out, "rb") as handle:
                data = handle.read()
            if data.startswith(b"\xef\xbb\xbf"):
                data = data[3:]
            return GuestOut(0, data.replace(b"\r\n", b"\n") if self.windows else data, "")
        finally:
            drop_tempdir(folder)
            for leftover in (script_path, out_path):
                try:
                    self.host.run(self._argv("deleteFileInGuest", leftover), timeout=20, cancel=self.cancel)
                except Exception:  # noqa: BLE001 - best effort; a few bytes in the guest's temp
                    pass

    def copy_from(self, guest_path, host_path, *, timeout=COPY_BASE_TIMEOUT):
        self._run(self._argv("CopyFileFromGuestToHost", guest_path, host_path), timeout)

    def copy_to(self, host_path, guest_path, *, timeout=COPY_BASE_TIMEOUT):
        self._run(self._argv("CopyFileFromHostToGuest", host_path, guest_path), timeout)
