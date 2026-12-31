"""libvirt guest channel: the QEMU guest agent through ``virsh qemu-agent-command``.

No guest login: the agent runs with the rights of the system service in the guest, so no password is
involved anywhere (``needs_credentials`` is False). Commands use ``guest-exec`` /
``guest-exec-status``; files ``guest-file-open`` / ``-read`` / ``-write`` / ``-close`` in
chunks (an agent request travels in one argument of virsh, so a chunk is 32 KiB).
"""

from __future__ import annotations

import base64
import errno
import json
import time

from core.i18n import tr
from core.vm.guestchannel import (
    COPY_BASE_TIMEOUT,
    GuestChannel,
    GuestError,
    GuestOut,
    classify,
)
from core.vm.hostexec import VmCancelled

PATTERNS = {
    "unavailable": ("guest agent is not responding", "agent is not connected", "qemu guest agent",
                    "unable to connect", "domain is not running"),
}
CHUNK = 32 * 1024
READ_CHUNK = 256 * 1024


def _wire(request: dict) -> str:
    """The agent request as JSON. A name that is not UTF-8 cannot travel in it: said, not mangled."""
    text = json.dumps(request, separators=(",", ":"), ensure_ascii=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise OSError(errno.EILSEQ, tr("the QEMU guest agent cannot carry a name that is not UTF-8")) from None
    return text


class LibvirtGuestChannel(GuestChannel):
    hypervisor = "libvirt"
    tool = "virsh"
    needs_credentials = False

    def _agent(self, execute: str, arguments: dict | None = None, *, timeout: float = 30.0):
        request = {"execute": execute}
        if arguments:
            request["arguments"] = arguments
        argv = [self.tool, "-c", self.vm.ref.get("uri", "qemu:///system"), "qemu-agent-command", self.vm.uuid,
                _wire(request)]
        out = self.host.run(argv, timeout=timeout, cancel=self.cancel)
        classify(out, self.tool, PATTERNS)
        try:
            data = json.loads(out.text.strip().splitlines()[-1])
        except (ValueError, IndexError, RecursionError):
            raise GuestError(tr("the guest agent gave no usable answer")) from None
        if isinstance(data, dict) and "error" in data:
            raise GuestError(str(data["error"].get("desc", tr("the guest agent refused")))[:200])
        return data.get("return") if isinstance(data, dict) else None

    def _run_program(self, program, args, timeout, script):
        started = self._agent("guest-exec", {"path": program, "arg": args, "capture-output": True})
        pid = started["pid"]
        end = time.monotonic() + timeout
        while True:
            status = self._agent("guest-exec-status", {"pid": pid})
            if status.get("exited"):
                break
            if time.monotonic() > end:
                raise GuestError(tr("the command in the VM did not finish in time"))
            if self.cancel is not None and self.cancel.is_set():
                raise VmCancelled()
            time.sleep(0.15)
        out = base64.b64decode(status.get("out-data", "") or "")
        err = base64.b64decode(status.get("err-data", "") or "").decode("utf-8", "replace")
        return GuestOut(int(status.get("exitcode", status.get("signal", 1)) or 0), out, err,
                        bool(status.get("out-truncated") or status.get("err-truncated")))

    def copy_from(self, guest_path, host_path, *, timeout=COPY_BASE_TIMEOUT):
        end = time.monotonic() + timeout
        handle = self._agent("guest-file-open", {"path": guest_path, "mode": "r"})
        try:
            with open(host_path, "wb") as target:
                while True:
                    if time.monotonic() > end:
                        raise GuestError(tr("copying out of the VM took too long"))
                    part = self._agent("guest-file-read", {"handle": handle, "count": READ_CHUNK})
                    data = base64.b64decode(part.get("buf-b64", "") or "")
                    target.write(data)
                    if part.get("eof") or not data:
                        break
        finally:
            try:
                self._agent("guest-file-close", {"handle": handle})
            except GuestError:
                pass

    def copy_to(self, host_path, guest_path, *, timeout=COPY_BASE_TIMEOUT):
        end = time.monotonic() + timeout
        handle = self._agent("guest-file-open", {"path": guest_path, "mode": "w"})
        try:
            with open(host_path, "rb") as source:
                while chunk := source.read(CHUNK):
                    if time.monotonic() > end:
                        raise GuestError(tr("copying into the VM took too long"))
                    done = self._agent("guest-file-write",
                                       {"handle": handle, "buf-b64": base64.b64encode(chunk).decode()})
                    if not isinstance(done, dict) or done.get("count") != len(chunk):
                        raise GuestError(tr("the guest agent wrote only part of the data"))
        except BaseException:
            try:
                self._agent("guest-file-close", {"handle": handle})
            except (GuestError, VmCancelled):
                pass
            raise
        # A full disk shows when the guest closes the file: its failure is the copy's.
        self._agent("guest-file-close", {"handle": handle})
