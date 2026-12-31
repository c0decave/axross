"""VirtualBox guest channel: ``VBoxManage guestcontrol`` (Guest Additions in the guest).

The guest login goes to VBoxManage in a 0600 ``--passwordfile`` that exists for that one call
only; it is never in argv. Output of a command is captured with ``--wait-stdout/--wait-stderr``.
"""

from __future__ import annotations

import os
import shutil

from core.i18n import tr
from core.vm.guestchannel import (
    COPY_BASE_TIMEOUT,
    GuestChannel,
    GuestError,
    GuestOut,
    classify,
)
from core.vm.hostexec import SECRET_FILE, drop_tempdir, private_tempdir

PATTERNS = {
    "auth": ("not able to logon", "authentication failed", "invalid user", "verr_auth", "wrong password",
             "the specified user was not found"),
    "unavailable": ("execution service is not ready", "guest additions", "not running", "e_notimpl",
                    "verr_not_supported", "vbox_e_not_supported", "no guest session"),
}


class VBoxGuestChannel(GuestChannel):
    hypervisor = "virtualbox"
    tool = "VBoxManage"

    def _base(self, sub: str) -> list[str]:
        return [self.tool, "guestcontrol", self.vm.uuid, sub, "--username", self.creds.username,
                "--passwordfile", SECRET_FILE]

    def _secret(self) -> bytes:
        return (self.creds.password + "\n").encode("utf-8")

    def _run_program(self, program, args, timeout, script):
        argv = self._base("run") + ["--exe", program, "--timeout", str(int(timeout * 1000)),
                                    "--wait-stdout", "--wait-stderr", "--", os.path.basename(
                                        program.replace("\\", "/")), *args]
        out = self.host.run(argv, timeout=timeout + 15, secret=self._secret(), cancel=self.cancel)
        # The guest program's own failure comes back as a status in the marker; only a channel
        # failure (login, Guest Additions, the tool) is an error here.
        if out.returncode != 0 and (not out.stdout or b"@@AXRC:" not in out.stdout):
            classify(out, self.tool, PATTERNS)
        return GuestOut(out.returncode, out.stdout, out.err, out.truncated)

    def copy_from(self, guest_path, host_path, *, timeout=COPY_BASE_TIMEOUT):
        folder = private_tempdir("stage")
        try:
            argv = self._base("copyfrom") + ["--target-directory", folder, guest_path]
            out = self.host.run(argv, timeout=timeout, secret=self._secret(), cancel=self.cancel)
            if not out.ok and "--target-directory" in (out.err or "") + (out.text or ""):
                legacy = self._base("copyfrom") + [guest_path, os.path.join(folder, self._guest_basename(guest_path))]
                out = self.host.run(legacy, timeout=timeout, secret=self._secret(), cancel=self.cancel)
            classify(out, self.tool, PATTERNS)
            produced = os.path.join(folder, self._guest_basename(guest_path))
            if not os.path.isfile(produced):
                raise GuestError(tr("the file was not copied out of the VM"))
            shutil.move(produced, host_path)
        finally:
            drop_tempdir(folder)

    def copy_to(self, host_path, guest_path, *, timeout=COPY_BASE_TIMEOUT):
        folder = self._stage_in(host_path, guest_path)
        try:
            parent = guest_path.rstrip("\\/")
            parent = parent[: max(parent.rfind("/"), parent.rfind("\\"))] or "/"
            staged = os.path.join(folder, self._guest_basename(guest_path))
            argv = self._base("copyto") + ["--target-directory", parent, staged]
            out = self.host.run(argv, timeout=timeout, secret=self._secret(), cancel=self.cancel)
            if not out.ok and "--target-directory" in (out.err or "") + (out.text or ""):
                out = self.host.run(self._base("copyto") + [staged, guest_path], timeout=timeout,
                                    secret=self._secret(), cancel=self.cancel)
            classify(out, self.tool, PATTERNS)
        finally:
            self._finish_in(folder)
