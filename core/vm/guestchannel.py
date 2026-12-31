"""The guest channel: files and commands in a running VM through its hypervisor, no network needed.

One class per hypervisor (guestchannel_vbox, _vmware, _libvirt, _hyperv) on the base here. A channel
offers three things: run a script in the guest (``run_script``), copy a file out of the guest and
into it (``copy_from`` / ``copy_to``) and check that it works at all (``check``).

**Passwords.** The guest login is held in a :class:`GuestCredentials`, whose repr never shows the
password. It reaches the hypervisor tool only like this - per tool, because they differ:

* VBoxManage: ``--passwordfile`` with a private 0600 file that exists for that one call
  (core.vm.hostexec). Not in argv.
* vmrun: ``-gp`` is the only way and puts the password in the argument list, which other users of
  the same computer can read in the process list for as long as the call runs (a few seconds).
  The connection dialog says so; every call is as short as the tool allows.
* virsh (qemu-guest-agent): needs no guest login at all - the agent runs with the rights of the
  system. No password is involved.
* Hyper-V PowerShell Direct: the password goes to powershell.exe on stdin and is turned into a
  PSCredential inside the script. Not in argv.

Passwords never reach a log (core.vm.hostexec logs the tool and its sub-command only), a crash dump
or the MCP server / scripting surface (these classes are not part of either).
"""

from __future__ import annotations

import errno
import os
import re
import shutil
import threading
from dataclasses import dataclass

from core.i18n import tr
from core.vm import guestops
from core.vm.hostexec import ExecOut, HostExec, VmError, drop_tempdir, private_tempdir
from core.vm.model import VmRecord, clean

POSIX_SHELL = "/bin/sh"
WIN_POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


class GuestError(VmError):
    """The guest channel failed."""


class GuestAuthError(GuestError):
    """The guest refused the login."""


class GuestUnavailable(GuestError):
    """The channel cannot work: no Guest Additions / VMware Tools / guest agent, or not supported here."""


class GuestCredentials:
    """A guest login. The password has no way into a repr, a log line or an exception text."""

    __slots__ = ("username", "_password", "remember")

    def __init__(self, username: str = "", password: str = "", remember: bool = False) -> None:
        self.username = username
        self._password = password
        self.remember = remember

    @property
    def password(self) -> str:
        return self._password

    def __repr__(self) -> str:
        return f"GuestCredentials({self.username!r}, password={'***' if self._password else '(none)'})"

    __str__ = __repr__

    def __reduce__(self):  # a pickle or a copy must not carry it around
        raise TypeError("GuestCredentials cannot be pickled")


@dataclass
class GuestOut:
    rc: int
    out: bytes = b""
    err: str = ""
    #: The output was cut somewhere on the way: only a line-mode command may show it.
    truncated: bool = False


#: A guest command that runs this long is given up.
DEFAULT_TIMEOUT = 60.0
#: A file copy takes this long at least, and one second per this many bytes more.
COPY_BASE_TIMEOUT = 60.0
COPY_BYTES_PER_SECOND = 256 * 1024


def copy_timeout(size: int) -> float:
    return COPY_BASE_TIMEOUT + size / COPY_BYTES_PER_SECOND


def classify(out: ExecOut, tool: str, patterns: dict[str, tuple[str, ...]]) -> None:
    """Raise the GuestError that *out* stands for (nothing when it succeeded)."""
    if out.ok:
        return
    if out.missing:
        raise GuestUnavailable(tr("{tool} is not installed").format(tool=tool))
    if out.timed_out:
        raise GuestError(tr("{tool} did not finish in time").format(tool=tool))
    if out.truncated and out.returncode == 0:
        raise GuestError(tr("{tool}: the answer was cut off").format(tool=tool))
    text = (out.err + "\n" + out.text).lower()
    for kind, words in patterns.items():
        if any(w in text for w in words):
            cls = GuestAuthError if kind == "auth" else GuestUnavailable
            raise cls(clean(out.err or out.text, 240))
    raise GuestError(clean(out.err or out.text, 240) or tr("{tool} failed (code {code})").format(tool=tool, code=out.returncode))


class GuestChannel:
    """Base of the four channels."""

    hypervisor = ""
    tool = ""
    #: Whether the guest login is needed (the libvirt agent needs none).
    needs_credentials = True
    #: Said in the connection dialog when the password passes through argv; "" when it does not.
    argv_password_note = ""

    def __init__(self, host: HostExec, vm: VmRecord, creds: GuestCredentials | None = None, *,
                 cancel: threading.Event | None = None) -> None:
        self.host = host
        self.vm = vm
        self.creds = creds
        self.cancel = cancel

    # -- family ------------------------------------------------------------------------------
    @property
    def windows(self) -> bool:
        return self.vm.guest_os == "windows"

    @property
    def supported_reason(self) -> str:
        """Why this channel cannot be used for this VM at all, or ""."""
        if self.host.is_remote:
            return tr("the guest channel of a VM on another computer is not supported yet")
        if self.vm.guest_os == "bsd":
            return tr("BSD guests are reached over the network only")
        if self.needs_credentials and (self.creds is None or not self.creds.username):
            return tr("the login of the VM is needed")
        return ""

    # -- running -----------------------------------------------------------------------------
    def run_script(self, script: str, *, timeout: float = DEFAULT_TIMEOUT) -> GuestOut:
        """Run *script* (sh, or PowerShell for a Windows guest) in the guest. The returned status is the
        script's own; raises GuestAuthError / GuestUnavailable / GuestError when the channel failed."""
        reason = self.supported_reason
        if reason:
            raise GuestUnavailable(reason)
        if self.windows:
            wrapped = guestops.ps_wrap(script)
            program = WIN_POWERSHELL
            args = ["-NoProfile", "-NonInteractive", "-EncodedCommand", guestops.encode_ps(wrapped)]
        else:
            wrapped = guestops.sh_wrap(script)
            program, args = POSIX_SHELL, ["-c", wrapped]
        raw = self._run_program(program, args, timeout, wrapped)
        rc, data = guestops.split_marker(raw.out)
        if raw.truncated:
            return GuestOut(rc or 1, data, raw.err, True)
        if rc is None:
            raise GuestError(clean(raw.err, 200) or tr("the command in the VM did not finish: no result came back"))
        return GuestOut(rc, data, raw.err)

    def sh(self, script: str, *, path: str = "", timeout: float = DEFAULT_TIMEOUT) -> bytes:
        """:meth:`run_script`, raising the OSError of a failed script."""
        out = self.run_script(script, timeout=timeout)
        if out.truncated:
            raise OSError(errno.EIO, tr("the answer of the VM was cut off"), path)
        if out.rc != 0:
            said = out.out.decode("utf-8", "replace")
            # PowerShell reports in its output, sh on stderr.
            raise guestops.errno_of(said if "AXERR " in said and "AXERR " not in out.err else out.err or said, path)
        return out.out

    def check(self) -> None:
        """Raise unless a command can be run in the guest."""
        out = self.run_script("echo axross-ok" if not self.windows else "Write-Output 'axross-ok'",
                              timeout=45.0)
        if b"axross-ok" not in out.out:
            raise GuestError(clean(out.err, 200) or tr("the VM did not run the test command"))

    # -- to implement ------------------------------------------------------------------------
    def _run_program(self, program: str, args: list[str], timeout: float, script: str) -> GuestOut:
        raise NotImplementedError

    def copy_from(self, guest_path: str, host_path: str, *, timeout: float = COPY_BASE_TIMEOUT) -> None:
        raise NotImplementedError

    def copy_to(self, host_path: str, guest_path: str, *, timeout: float = COPY_BASE_TIMEOUT) -> None:
        raise NotImplementedError

    # -- helpers for the tools that copy into a folder ----------------------------------------
    def _guest_basename(self, guest_path: str) -> str:
        return re.split(r"[\\/]", guest_path.rstrip("\\/"))[-1]

    def _stage_in(self, host_path: str, guest_path: str):
        """A private folder holding a copy of *host_path* named like the guest file (tools that copy
        'into a folder' keep the file's name)."""
        folder = private_tempdir("stage")
        name = self._guest_basename(guest_path)
        if not name or name in (".", "..") or "\x00" in name:
            drop_tempdir(folder)
            raise OSError(errno.EINVAL, tr("this name cannot be written in the VM"), guest_path)
        staged = os.path.join(folder, name)
        try:
            os.link(host_path, staged)
        except OSError:
            shutil.copyfile(host_path, staged)
        return folder

    @staticmethod
    def _finish_in(folder: str) -> None:
        drop_tempdir(folder)


def channel_for(host: HostExec, vm: VmRecord, creds: GuestCredentials | None = None, *,
                cancel: threading.Event | None = None) -> GuestChannel:
    """The guest channel of *vm*'s hypervisor."""
    from core.vm.model import HYPERV, LIBVIRT, VIRTUALBOX, VMWARE

    if vm.hypervisor == VIRTUALBOX:
        from core.vm.guestchannel_vbox import VBoxGuestChannel as cls
    elif vm.hypervisor == VMWARE:
        from core.vm.guestchannel_vmware import VmwareGuestChannel as cls
    elif vm.hypervisor == LIBVIRT:
        from core.vm.guestchannel_libvirt import LibvirtGuestChannel as cls
    elif vm.hypervisor == HYPERV:
        from core.vm.guestchannel_hyperv import HyperVGuestChannel as cls
    else:
        raise GuestUnavailable(tr("no guest channel for {hypervisor}").format(hypervisor=vm.hypervisor))
    return cls(host, vm, creds, cancel=cancel)
