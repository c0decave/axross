"""Hyper-V guest channel: PowerShell Direct and ``Copy-VMFile`` (a Windows host, Windows guests).

The guest login goes to powershell.exe on **stdin** (one line) and is turned into a PSCredential
inside the script: never in argv. Running commands needs an elevated session (Hyper-V
Administrators); axross says so when the cmdlets refuse. Copying host to guest uses
``Copy-VMFile`` (the guest's *Guest Service Interface* integration service must be on, no login),
guest to host a ``New-PSSession -VMId`` and ``Copy-Item -FromSession``.
"""

from __future__ import annotations

import base64

from core.i18n import tr
from core.vm.discover import powershell_argv
from core.vm.guestchannel import (
    COPY_BASE_TIMEOUT,
    GuestChannel,
    GuestOut,
    classify,
)
from core.vm.guestops import ps_str

PATTERNS = {
    "auth": ("the user name or password is incorrect", "logon failure", "access is denied", "credential"),
    "unavailable": ("virtual machine is not", "powershell direct", "requires elevation", "you do not have the required "
                    "permission", "hyper-v", "was not found", "is not recognized", "integration service"),
}

_CRED = ("$pw = [Console]::In.ReadLine()\n"
         "$sec = ConvertTo-SecureString -String $pw -AsPlainText -Force\n"
         "$cred = New-Object System.Management.Automation.PSCredential({user}, $sec)\n")


class HyperVGuestChannel(GuestChannel):
    hypervisor = "hyperv"
    tool = "powershell.exe"

    @property
    def windows(self) -> bool:
        # PowerShell Direct reaches Windows only, and Get-VM does not say what a guest runs.
        return self.vm.guest_os in ("windows", "")

    @property
    def supported_reason(self) -> str:
        if not self.host.windows:
            return tr("Hyper-V works on a Windows host only")
        if not self.windows:
            return tr("Hyper-V PowerShell Direct reaches Windows guests only")
        return super().supported_reason

    def _cred(self) -> str:
        return _CRED.format(user=ps_str(self.creds.username))

    def _stdin(self) -> bytes:
        return (self.creds.password + "\r\n").encode("utf-8")

    def _powershell(self, script: str, timeout: float, *, stdin: bytes | None = None) -> GuestOut:
        out = self.host.run(powershell_argv(script), timeout=timeout, stdin=stdin, cancel=self.cancel)
        if not out.ok:
            classify(out, self.tool, PATTERNS)
        return GuestOut(out.returncode, out.stdout, out.err)

    def _run_program(self, program, args, timeout, script):
        guest = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        host_script = ("# axross-op:exec\n$ErrorActionPreference = 'Stop'\n"
                       "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n" + self._cred() +
                       f"$s = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{guest}'))\n"
                       f"$r = Invoke-Command -VMId {ps_str(self.vm.uuid)} -Credential $cred "
                       "-ScriptBlock ([scriptblock]::Create($s))\n"
                       "[Console]::Out.Write(($r | Out-String -Width 32766))\n")
        return self._powershell(host_script, timeout + 20, stdin=self._stdin())

    def _get_vm(self) -> str:
        return f"$vm = Get-VM -Id ([guid]{ps_str(self.vm.uuid)})\n"

    def copy_to(self, host_path, guest_path, *, timeout=COPY_BASE_TIMEOUT):
        # Copy-VMFile takes the VM (or its name), not an id, and the destination file's full path.
        script = ("# axross-op:copy_to\n$ErrorActionPreference = 'Stop'\n" + self._get_vm() +
                  f"Copy-VMFile -VM $vm -SourcePath {ps_str(host_path)} "
                  f"-DestinationPath {ps_str(guest_path)} -CreateFullPath -FileSource Host -Force\n")
        self._powershell(script, timeout)

    def copy_from(self, guest_path, host_path, *, timeout=COPY_BASE_TIMEOUT):
        script = ("# axross-op:copy_from\n$ErrorActionPreference = 'Stop'\n" + self._cred() +
                  f"$ps = New-PSSession -VMId {ps_str(self.vm.uuid)} -Credential $cred\n"
                  f"try {{ Copy-Item -FromSession $ps -LiteralPath {ps_str(guest_path)} "
                  f"-Destination {ps_str(host_path)} -Force }} finally {{ Remove-PSSession $ps }}\n")
        self._powershell(script, timeout, stdin=self._stdin())
