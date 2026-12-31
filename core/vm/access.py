"""The way in to a running VM: network first, then the guest channel, then "magic".

The ladder of docs/VM_ACCESS.md, in this order, each step run by itself without asking and each
shown in the connection log and in the banner:

1. **Direct network.** The guest's address from the hypervisor; SSH (22) with the existing SSH
   backend - keys and agent first, then the password - and for a Windows guest SMB (the ``C$``
   share) and WinRM.
2. **Temporary port forward** when the guest sits behind NAT: VirtualBox ``natpf`` and libvirt
   user networking (``hostfwd_add`` through the QEMU monitor), on 127.0.0.1 and a free port only.
   VMware NAT needs administrator rights to its NAT configuration: skipped, and said why.
3. **Transient shared folder** (VirtualBox ``sharedfolder add --transient``, VMware
   ``addSharedFolder``): carries the big files of step 6.
4. **Start sshd in the guest** over the guest channel, when it is installed but not running; stopped
   again on disconnect, but only if axross started it. Then steps 1 and 2 once more.
5. **The axross guest agent** (phase 2): the hook :data:`AGENT_STEPS`, empty in this version.
6. **Guest channel only:** the file backend on the hypervisor's copy / exec commands
   (core.vm.backend), with a line-mode shell.

**Undo.** Before each change (a forward, a shared folder, a started service, a private staging
folder) an entry goes into the journal (core.vm.journal); disconnecting takes every entry of the
session back, newest first. A step that fails takes back its own change at once. At the next
start, the entries of an axross that crashed are taken back (:func:`recover`) and the user gets a
notice. Nothing is ever started, stopped or paused in a VM except what the ladder says; a VM itself
is never started, stopped or paused.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import os
import secrets
import shlex
import shutil
import socket
import threading
import time
import urllib.parse
import uuid as uuidlib
from collections.abc import Callable
from dataclasses import dataclass, field

from core.i18n import tr
from core.vm import guestops
from core.vm.backend import SharedFolderAccelerator, VmGuestChannelBackend
from core.vm.guestchannel import (
    GuestAuthError,
    GuestChannel,
    GuestCredentials,
    GuestError,
    channel_for,
)
from core.vm.hostexec import (
    HostExec,
    LocalHost,
    SshHost,
    VmCancelled,
    VmError,
    private_tempdir,
    sweep_stale,
)
from core.vm.journal import MAX_ATTEMPTS, RUN_ID, Journal
from core.vm.model import (
    BSD,
    CAP_GUEST_EXEC,
    CAP_NATPF,
    CAP_SHARED_FOLDER,
    HYPERV,
    LIBVIRT,
    VIRTUALBOX,
    VMWARE,
    WINDOWS,
    VmRecord,
    clean,
)

log = logging.getLogger(__name__)

#: Seconds a TCP probe of a guest port waits.
PORT_TIMEOUT = 2.0
#: How long a started sshd may take to listen / a forward to answer.
SERVICE_WAIT = 15.0
FORWARD_WAIT = 4.0

SSH, SMB, WINRM, GUEST_CHANNEL = "ssh", "smb", "winrm", "guestchannel"


class AccessError(VmError):
    """No way in: the message says what each step found."""


class AuthRefused(OSError):
    """A service answered and refused the login (raised by a connector)."""


# ---------------------------------------------------------------------------------------------
# Connector: the network side, replaceable in tests
# ---------------------------------------------------------------------------------------------


class Connector:
    """Opens the connections to the guest's services (default: core.connection_manager)."""

    def __init__(self, manager=None, on_unknown_host: Callable | None = None) -> None:
        self._manager = manager
        self._on_unknown_host = on_unknown_host

    def port_open(self, host: str, port: int, timeout: float, cancel: threading.Event | None = None) -> bool:
        if cancel is not None and cancel.is_set():
            raise VmCancelled()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

    def release(self, profile, backend) -> None:
        """Give back what :meth:`connect` returned."""
        if self._manager is not None and profile is not None:
            self._manager.release(profile)
        else:
            (getattr(backend, "disconnect", None) or getattr(backend, "close"))()

    def connect(self, profile, password: str, cancel: threading.Event | None = None):
        """A connected backend for *profile*; AuthRefused when the login was refused."""
        manager = self._manager
        if manager is None:
            from core.connection_manager import ConnectionManager

            manager = self._manager = ConnectionManager()
        try:
            return manager.connect(profile, password=password, on_unknown_host=self._on_unknown_host)
        except Exception as exc:  # noqa: BLE001 - classified below
            if is_auth_failure(exc):
                raise AuthRefused(str(exc)[:200]) from None
            raise


def paranoid_refusal() -> str:
    """Why a changing step is not taken ("" outside paranoid security mode). Taking back what
    axross changed earlier never asks this."""
    from core.security_mode import is_paranoid

    if not is_paranoid():
        return ""
    return tr("paranoid security mode changes nothing on a virtual machine or its host")


def is_auth_failure(exc: BaseException) -> bool:
    name = type(exc).__name__.lower()
    text = str(exc).lower()
    return ("authentication" in name or "authentication" in text or "logon" in text
            or "access_denied" in text or "access is denied" in text or "unauthorized" in text)


# ---------------------------------------------------------------------------------------------
# What the ladder is given and what it returns
# ---------------------------------------------------------------------------------------------


@dataclass
class AccessResult:
    vm: VmRecord
    kind: str                      # SSH, SMB, WINRM or GUEST_CHANNEL
    backend: object
    description: str               # "via SSH to 10.0.2.15 through temporary port forward 127.0.0.1:52214"
    magic: list[str] = field(default_factory=list)
    log: list[str] = field(default_factory=list)
    profile: object = None         # the ConnectionProfile of a network route (the pane holds it)
    password: str = ""             # of the network route (the pane reconnects with it)

    @property
    def banner(self) -> str:
        lines = [f"{self.vm.name}: {self.description}"]
        lines += [f"{m}" for m in self.magic]
        return "\n".join(lines)


#: Steps for phase 2 (the guest agent): ``fn(access) -> AccessResult | None`` tried before the
#: guest-channel-only step. Empty in this version.
AGENT_STEPS: list[Callable[["VmAccess"], AccessResult | None]] = []

_SERVICE_LOCK = threading.Lock()
#: The openings that run or hold changes right now (so a quitting axross can take them all back).
_ACTIVE: set["VmAccess"] = set()
_ACTIVE_LOCK = threading.Lock()


def release_all(timeout: float = 30.0) -> int:
    """Take back the changes of every opening (the program is ending); returns how many. An opening
    still on its way is cancelled and waited for, an undo already running is waited for."""
    with _ACTIVE_LOCK:
        openings = list(_ACTIVE)
    for opening in openings:
        if not opening._finished.is_set():
            opening.cancel.set()
    end = time.monotonic() + timeout
    for opening in openings:
        opening._finished.wait(max(0.0, end - time.monotonic()))
        opening.release()
    return len(openings)


def bind_release(backend, opening: "VmAccess") -> None:
    """Make closing *backend* (a network session: its ``disconnect``) take back *opening*'s changes -
    on a thread of their own: the hypervisor's tools may take a while."""
    opening._bound = True
    opening._tie(backend)


def drop_connection(opening: "VmAccess", result: "AccessResult") -> None:
    """Close the session of a *result* nobody will use, giving a network session's reference back."""
    with contextlib.suppress(Exception):
        opening.connector.release(result.profile, result.backend)


def is_windows(vm: VmRecord) -> bool:
    """Whether the guest is treated as Windows: a Hyper-V VM of unknown system is (PowerShell Direct
    reaches nothing else)."""
    return vm.guest_os == WINDOWS or (vm.hypervisor == HYPERV and not vm.guest_os)


def ssh_address(vm: VmRecord) -> str:
    """For a VM of another computer: the private address a person can open an ordinary SSH connection to
    (axross does not dial it by itself), or ""."""
    if vm.host == "local":
        return ""
    for ip in vm.ips:
        try:
            address = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            continue
        if address.is_global or address.is_loopback or address.is_link_local:
            continue
        nat = any((nic.get("mode", "") if isinstance(nic, dict) else str(nic)) in ("nat", "natnetwork", "user")
                  for nic in vm.ref.get("nics", []))
        if not (nat and address.version == 4 and address in ipaddress.ip_network("10.0.0.0/16")):
            return ip
    return ""


def remote_hint(vm: VmRecord) -> str:
    """Why a VM of another computer is not opened through a private address, and what works."""
    address = ssh_address(vm)
    if not address:
        return ""
    return tr("axross does not open the private address {address} of a VM on another computer by itself: "
              "from here it could be a different machine. Open a normal SSH connection to {address} "
              "instead; if it cannot be reached from here, use {host} as jump host.").format(
                  address=address, host=vm.host)


def service_ports(vm: VmRecord) -> list[tuple[str, int]]:
    ports = [(SSH, 22)]
    if is_windows(vm):
        ports += [(SMB, 445), (WINRM, 5985)]
    return ports


# ---------------------------------------------------------------------------------------------
# The ladder
# ---------------------------------------------------------------------------------------------


class VmAccess:
    """One opening of one VM. :meth:`open` runs the ladder (on a worker: it blocks) and returns an
    :class:`AccessResult`; :meth:`release` takes back every change it made (idempotent)."""

    def __init__(self, vm: VmRecord, host: HostExec, *, creds: GuestCredentials | None = None,
                 connector: Connector | None = None, journal: Journal | None = None,
                 progress: Callable[[str], None] | None = None, cancel: threading.Event | None = None,
                 snapshot_before_write: bool = False, free_port: Callable[[], int] | None = None) -> None:
        self.vm = vm
        self.host = host
        self.creds = creds
        self.connector = connector or Connector()
        self.journal = journal or Journal()
        self.progress = progress
        self.cancel = cancel or threading.Event()
        self.snapshot_before_write = snapshot_before_write
        self._free_port = free_port or _free_local_port
        self.session = uuidlib.uuid4().hex
        self.log: list[str] = []
        self.magic: list[str] = []
        self._undo: list[tuple[str, Callable[[], None]]] = []   # (journal id, undo), oldest first
        self._released = False
        self._lock = threading.RLock()
        self._release_lock = threading.Lock()      # held while the undos run: a second caller waits
        self._finished = threading.Event()         # set while open() is not running
        self._finished.set()
        self._ssh_refused = False
        self.accelerator: SharedFolderAccelerator | None = None
        self._holds_service = False
        self.result: AccessResult | None = None
        self._guard: SnapshotGuard | None = None
        self._bound = False                     # closing its sessions takes the changes back
        self._sessions: set[int] = set()        # ... once the last of them is closed

    def _adopt_session(self, session) -> None:
        if self._guard is not None:
            self._guard.wrap(session)
        if self._bound:
            self._tie(session)

    def _tie(self, backend) -> None:
        with self._lock:
            if id(backend) in self._sessions:
                return
            self._sessions.add(id(backend))
        original = backend.disconnect

        def disconnect(*args, **kwargs):
            try:
                return original(*args, **kwargs)
            finally:
                with self._lock:
                    self._sessions.discard(id(backend))
                    last = not self._sessions
                if last:        # not while a reconnect's new session uses the way in
                    threading.Thread(target=self.release, name="vm-undo", daemon=True).start()

        try:
            backend.disconnect = disconnect
        except (AttributeError, TypeError):  # pragma: no cover - a backend with slots
            log.warning("VM access: the changes cannot be tied to this connection")

    # -- reporting ---------------------------------------------------------------------------
    def say(self, text: str) -> None:
        text = clean(text, 400)
        self.log.append(text)
        log.info("VM %s: %s", self.vm.hypervisor, text)       # (never a password: nothing secret is ever in a step text)
        if self.progress is not None:
            try:
                self.progress(text)
            except Exception:  # noqa: BLE001 - a broken listener must not stop the ladder
                log.debug("progress listener failed", exc_info=True)

    def did(self, text: str) -> None:
        """A magic step that was done: in the log and in the banner."""
        self.magic.append(text)
        self.say(text)

    def _check_cancel(self) -> None:
        if self.cancel.is_set():
            raise VmCancelled()

    # -- the journal -------------------------------------------------------------------------
    def _host_info(self) -> dict:
        return {"remote": self.host.is_remote, "label": self.host.label}

    def _journaled(self, kind: str, args: dict, undo: Callable[[], None], label: str) -> str:
        """Write the change down BEFORE it is made; *undo* takes it back."""
        entry = self.journal.record(kind, session=self.session, host=self._host_info(), vm=self.vm.key,
                                    args=args, label=label)
        with self._lock:
            self._undo.append((entry, undo))
        return entry

    def _undone(self, entry: str) -> None:
        with self._lock:
            self._undo = [(e, u) for e, u in self._undo if e != entry]
        with contextlib.suppress(OSError):
            self.journal.forget(entry)

    def _take_back(self, entry: str) -> None:
        """Take back one change now (a step that failed)."""
        with self._lock:
            undo = next((u for e, u in self._undo if e == entry), None)
        if undo is not None:
            try:
                undo()
            except Exception as exc:  # noqa: BLE001
                self.say(tr("A change could not be undone at once ({error}). It is noted and tried again later.").format(
                    error=type(exc).__name__))
                return
        self._undone(entry)

    def release(self) -> None:
        """Undo everything, newest first. Safe to call twice and from any thread; returns when the
        undos are done, also when another thread runs them."""
        with self._release_lock:
            with self._lock:
                if self._released:
                    return
                self._released = True
                pending = list(reversed(self._undo))
                self._undo = []
            for entry, undo in pending:
                try:
                    undo()
                except Exception as exc:  # noqa: BLE001 - the rest is still undone; the entry stays for the next start
                    log.warning("VM access: an undo failed (%s); it is kept in the journal", type(exc).__name__)
                    continue
                if entry:
                    with contextlib.suppress(OSError):
                        self.journal.forget(entry)
            if pending:
                log.info("VM access: %d change(s) taken back", len(pending))
            with _ACTIVE_LOCK:
                _ACTIVE.discard(self)

    # -- the ladder ---------------------------------------------------------------------------
    def open(self, want: str = "files") -> AccessResult:
        """Run the ladder; on failure everything done is taken back and AccessError says what each step found."""
        self._finished.clear()
        with _ACTIVE_LOCK:
            _ACTIVE.add(self)
        try:
            result = self._ladder(want)
            self._share_started_service(result)
            # The ladder's Cancel ends here: closing the dialog must not stop what is open now,
            # nor what takes its changes back.
            self.cancel = threading.Event()
            channel = getattr(result.backend, "channel", None)
            if channel is not None:
                channel.cancel = None
            if self.snapshot_before_write:
                self._guard = install_snapshot_guard(result.backend, self._take_snapshot)
                if want == "shell" and result.kind != GUEST_CHANNEL:
                    # a terminal writes past the file backend: the snapshot comes before it
                    try:
                        self._guard()
                    except OSError as exc:
                        drop_connection(self, result)
                        raise AccessError(str(exc)) from None
            if result.profile is not None:
                # a reconnect makes a new session: it gets the same guard and keeps the way in
                result.profile._session_hook = self._adopt_session
            result.log = list(self.log)
            result.magic = list(self.magic)
            self.result = result
            return result
        except BaseException:
            self.release()
            raise
        finally:
            self._finished.set()

    def _ladder(self, want: str) -> AccessResult:
        vm = self.vm
        notes: list[str] = []
        if vm.guest_os == BSD:
            self.say(tr("BSD virtual machine: only the network way (the hypervisor tools do not work with BSD)."))
        if self.host.is_remote:
            self.say(tr("The VM runs on {host}: from here only the direct network way is tried.").format(host=self.host.label))
        self._check_cancel()
        if not vm.ips:
            self._refresh_vm()
        # 1 direct network
        found = self._try_network(1, tr("direct network"), forwarded=None, notes=notes)
        if found:
            return found
        # 2 temporary port forward
        found = self._step_forward(notes)
        if found:
            return found
        # 4 start sshd in the guest (then 1 and 2 again)
        if not self.host.is_remote and vm.guest_os != BSD:
            started = self._step_start_service(notes)
            if started:
                found = self._try_network(1, tr("direct network, sshd runs now"), forwarded=None, notes=notes,
                                          wait=True)
                found = found or self._step_forward(notes, wait=True)
                if found:
                    return found
        # 5 the axross guest agent (phase 2)
        for hook in ([] if paranoid_refusal() else AGENT_STEPS):
            self._check_cancel()
            found = hook(self)
            if found:
                return found
        if not AGENT_STEPS:
            self.say(tr("step 5: this version of axross has no guest agent."))
        # 3 + 6 the guest channel
        found = self._step_guest_channel(notes)
        if found:
            return found
        said = tr("No way into {name}: {reasons}").format(name=clean(vm.name, 60), reasons="; ".join(notes))
        hint = remote_hint(vm) if self.host.is_remote else ""
        if hint:
            said = said.rstrip(". ") + ". " + hint
        raise AccessError(said)

    # -- helpers -----------------------------------------------------------------------------
    def _refresh_vm(self) -> None:
        from core.vm import discover

        probe = discover.PROBES.get(self.vm.hypervisor)
        if probe is None:
            return
        with contextlib.suppress(Exception):
            for fresh in probe(self.host, self.cancel).vms:
                if fresh.uuid == self.vm.uuid:
                    self.vm.ips = fresh.ips or self.vm.ips
                    self.vm.ref.update(fresh.ref)
                    self.vm.capabilities = fresh.capabilities or self.vm.capabilities
                    self.vm.tools = fresh.tools
                    break

    def _vm_name_on_host(self) -> str:
        """What a VM's host key and session are kept under: the VM, not the address or the port."""
        where = "" if self.vm.host == "local" else f"{self.vm.host}-"
        # one word without the characters known_hosts reads as patterns or separators
        return "vm-" + urllib.parse.quote(f"{where}{self.vm.hypervisor}-{self.vm.uuid}", safe="")

    def _not_dialled(self, ip: str) -> str:
        """Why the guest's address *ip* must not be dialled from this computer, or ""."""
        try:
            address = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return tr("not an address")
        if self.host.is_remote and not address.is_global:
            return tr("a private address of a VM on another computer: from here it may be a different machine")
        for number, nic in enumerate(self.vm.ref.get("nics", []), 1):
            mode = nic.get("mode", "") if isinstance(nic, dict) else str(nic)
            if mode in ("nat", "natnetwork", "user"):
                # the hypervisor's private network: VirtualBox 10.0.<nic+1>.0/24, QEMU user 10.0.2.0/24
                n = nic.get("n", 1) if isinstance(nic, dict) and mode == "nat" else 1
                if address.version == 4 and address in ipaddress.ip_network(f"10.0.{n + 1}.0/24"):
                    return tr("an address inside the NAT network of the VM: from here it is a different machine")
        return ""

    def _profile(self, kind: str, host: str, port: int):
        from core.profiles import ConnectionProfile

        entry_name = f"vm-{self.vm.hypervisor}-{self.vm.uuid[:8]}-{kind}"
        user = self.creds.username if self.creds else ""
        if kind == SSH:
            profile = ConnectionProfile(name=entry_name, protocol="sftp", host=host, port=port, username=user,
                                        auth_type="password", proxy_mode="custom", proxy_type="none")
        elif kind == SMB:
            profile = ConnectionProfile(name=entry_name, protocol="smb", host=host, port=port, username=user,
                                        smb_share="C$", proxy_mode="custom", proxy_type="none")
        else:
            profile = ConnectionProfile(name=entry_name, protocol="winrm", host=host, port=port, username=user,
                                        winrm_https=False, proxy_mode="custom", proxy_type="none")
        profile._host_key_alias = self._vm_name_on_host()
        return profile

    def _auth_attempts(self, kind: str) -> list[tuple[str, str]]:
        """(auth_type, password) to try, keys and the agent first for SSH."""
        password = self.creds.password if self.creds else ""
        attempts: list[tuple[str, str]] = []
        if kind == SSH and os.environ.get("SSH_AUTH_SOCK"):
            attempts.append(("agent", ""))
        if password:
            attempts.append(("password", password))
        return attempts

    def _connect_service(self, kind: str, host: str, port: int) -> tuple[object, object, str] | None:
        """Log in to one service; (backend, profile, password) or None (the reason is in the log)."""
        if not (self.creds and self.creds.username):
            self.say(tr("{kind} answered on port {port}, but no user name for the VM was given.").format(
                kind=kind.upper(), port=port))
            return None
        attempts = self._auth_attempts(kind)
        if not attempts:
            self.say(tr("{kind} answered on port {port}, but there is no password and no SSH agent.").format(
                kind=kind.upper(), port=port))
            return None
        for auth, password in attempts:
            self._check_cancel()
            profile = self._profile(kind, host, port)
            profile.auth_type = auth if kind == SSH else "password"
            try:
                backend = self.connector.connect(profile, password, self.cancel)
                return backend, profile, password
            except AuthRefused:
                if kind == SSH:
                    self._ssh_refused = True
                self.say((tr("{kind}: the login with the SSH agent was refused.") if auth == "agent"
                          else tr("{kind}: the password was refused.")).format(kind=kind.upper()))
            except VmCancelled:
                raise
            except Exception as exc:  # noqa: BLE001 - the next attempt / step decides
                self.say(tr("{kind}: the connection failed: {error}").format(
                    kind=kind.upper(), error=f"{type(exc).__name__}: {clean(str(exc), 120)}"))
                break
        return None

    def _try_network(self, step: int, title: str, *, forwarded, notes: list[str], wait: bool = False):
        vm = self.vm
        if forwarded is not None:
            targets = forwarded
        else:
            usable = []
            for ip in vm.ips:
                reason = self._not_dialled(ip)
                if reason:
                    self.say(tr("step {step} ({title}): {address} is not tried – {reason}").format(
                        step=step, title=title, address=ip, reason=reason))
                else:
                    usable.append(ip)
            targets = [(ip, kind, port) for ip in usable for kind, port in service_ports(vm)]
        if not targets:
            notes.append(tr("step {step}: no address of the VM can be reached from here").format(step=step))
            self.say(tr("step {step} ({title}): no usable address of the VM is known.").format(step=step, title=title))
            return None
        for ip, kind, port in targets:
            self._check_cancel()
            deadline = time.monotonic() + (SERVICE_WAIT if wait else 0)
            opened = self.connector.port_open(ip, port, PORT_TIMEOUT, self.cancel)
            while not opened and time.monotonic() < deadline:
                time.sleep(0.5)
                opened = self.connector.port_open(ip, port, PORT_TIMEOUT, self.cancel)
            if not opened:
                self.say(tr("step {step} ({title}): {kind} at {address} does not answer.").format(
                    step=step, title=title, kind=kind.upper(), address=f"{ip}:{port}"))
                continue
            self.say(tr("step {step} ({title}): {kind} at {address} answers.").format(
                step=step, title=title, kind=kind.upper(), address=f"{ip}:{port}"))
            got = self._connect_service(kind, ip, port)
            if got:
                backend, profile, password = got
                if forwarded is None:
                    desc = tr("via {kind} to {address}").format(kind=kind.upper(), address=ip)
                else:
                    desc = tr("via {kind} to {address} through temporary port forward {forward}").format(
                        kind=kind.upper(), address=vm.ips[0] if vm.ips else ip, forward=f"{ip}:{port}")
                return AccessResult(vm, kind, backend, desc, profile=profile, password=password)
        notes.append(tr("step {step}: no login to the VM worked").format(step=step))
        return None

    # -- step 2 --------------------------------------------------------------------------------
    def _step_forward(self, notes: list[str], wait: bool = False):
        vm = self.vm
        if self.host.is_remote:
            notes.append(tr("step 2: a port forward on another computer cannot be reached from here"))
            return None
        if self._ssh_refused:
            self.say(tr("step 2: skipped – SSH in the VM refused the login; a port forward would not help."))
            return None
        if not (self.creds and self.creds.username):
            self.say(tr("step 2: skipped – no user name for the VM to use through a port forward."))
            return None
        if vm.hypervisor == VMWARE:
            reason = tr("VMware NAT needs administrator rights to change its settings (vmnetnat.conf)")
            self.say(tr("step 2: skipped – {reason}").format(reason=reason))
            notes.append(tr("step 2: {reason}").format(reason=reason))
            return None
        if vm.hypervisor not in (VIRTUALBOX, LIBVIRT) or not vm.can(CAP_NATPF):
            self.say(tr("step 2: skipped – the VM does not use NAT."))
            return None
        refused = paranoid_refusal()
        if refused:
            self.say(tr("step 2: skipped – {reason}").format(reason=refused))
            notes.append(tr("step 2: {reason}").format(reason=refused))
            return None
        for kind, gport in service_ports(vm):
            if kind == SMB:
                continue
            self._check_cancel()
            hostport = self._free_port()
            entry = self._add_forward(hostport, gport)
            if entry is None:
                notes.append(tr("step 2: the hypervisor refused the port forward"))
                return None
            self.did(tr("temporary port forward 127.0.0.1:{port} -> guest port {guest}").format(port=hostport, guest=gport))
            time.sleep(0.2)
            found = self._try_network(2, tr("temporary port forward"), forwarded=[("127.0.0.1", kind, hostport)],
                                      notes=notes, wait=wait)
            if found:
                return found
            self._take_back(entry)
            self.say(tr("The port forward {port} was removed again.").format(port=hostport))
        return None

    def _add_forward(self, hostport: int, guest_port: int) -> str | None:
        vm, host = self.vm, self.host
        if vm.hypervisor == VIRTUALBOX:
            nic = next((n["n"] for n in vm.ref.get("nics", []) if n.get("mode") == "nat"), 1)
            rule = "axross-" + secrets.token_hex(3)
            kind, label = "vbox-natpf", tr("VirtualBox port forward {port}").format(port=hostport)
            args = {"uuid": vm.uuid, "nic": nic, "rule": rule, "hostport": hostport}
            add = ["VBoxManage", "controlvm", vm.uuid, f"natpf{nic}", f"{rule},tcp,127.0.0.1,{hostport},,{guest_port}"]
        else:
            uri = vm.ref.get("uri", "qemu:///system")
            kind, label = "libvirt-hostfwd", tr("libvirt port forward {port}").format(port=hostport)
            args = {"uri": uri, "uuid": vm.uuid, "hostport": hostport}
            add = ["virsh", "-c", uri, "qemu-monitor-command", vm.uuid, "--hmp",
                   f"hostfwd_add tcp:127.0.0.1:{hostport}-:{guest_port}"]
        entry = self._journaled_change(kind, args, label)
        out = host.run(add, timeout=20, cancel=self.cancel)
        if out.timed_out or out.truncated:       # it may have been made: take it back
            self.say(tr("step 2: the hypervisor did not answer; the port forward is removed again."))
            self._take_back(entry)
            return None
        if not out.ok or "error" in out.text.lower()[:200]:
            self.say(tr("step 2: the hypervisor refused the port forward: {error}").format(error=clean(out.err or out.text, 160)))
            self._undone(entry)         # nothing was changed
            return None
        return entry

    def _journaled_change(self, kind: str, args: dict, label: str) -> str:
        """:meth:`_journaled` for a change that :func:`_undo_entry` takes back - the same way in this
        session and after a crash."""
        entry = {"kind": kind, "args": dict(args), "label": label}
        host = self.host
        return self._journaled(kind, args, lambda: _undo_entry(entry, host), label)

    # -- step 4 --------------------------------------------------------------------------------
    def _step_start_service(self, notes: list[str]) -> bool:
        vm = self.vm
        if not vm.can(CAP_GUEST_EXEC) or vm.hypervisor == HYPERV and not is_windows(vm):
            return False
        channel = self._channel()
        if channel.supported_reason:
            self.say(tr("step 4: skipped – {reason}").format(reason=channel.supported_reason))
            return False
        refused = paranoid_refusal()        # before the first command in the guest
        if refused:
            self.say(tr("step 4: skipped – {reason}").format(reason=refused))
            notes.append(tr("step 4: {reason}").format(reason=refused))
            return False
        try:
            channel.check()
        except GuestError as exc:
            self.say(tr("step 4: skipped – the guest channel does not work ({error}).").format(error=clean(str(exc), 120)))
            notes.append(tr("step 4: {reason}").format(reason=clean(str(exc), 120)))
            return False
        windows = is_windows(vm)
        try:
            found = _ssh_state(channel.run_script(PS_PROBE_SSHD if windows else SH_PROBE_SSHD, timeout=60))
        except GuestError as exc:
            notes.append(tr("step 4: {reason}").format(reason=clean(str(exc), 120)))
            return False
        if found == "ACTIVE":
            if self.journal.used(kind="guest-service", vm=vm.key):
                self._hold_service("shared", windows)
            self.say(tr("step 4: sshd already runs in the VM."))
            return False
        if found == "NOSSHD":
            self.say(tr("step 4: the VM has no sshd."))
            notes.append(tr("step 4: the VM has no sshd"))
            return False
        if found != "INACTIVE":
            # whether it runs is unknown: starting and later stopping it could stop someone else's
            self.say(tr("step 4: it is not known whether sshd runs in the VM; it is left alone."))
            notes.append(tr("step 4: the state of sshd is unknown"))
            return False
        entry = self._hold_service("starting", windows)
        try:
            out = channel.run_script(PS_START_SSHD if windows else SH_START_SSHD, timeout=60)
        except GuestError as exc:
            self._take_back(entry)          # it may have been started: it did not run before
            notes.append(tr("step 4: {reason}").format(reason=clean(str(exc), 120)))
            return False
        text = out.out.decode("utf-8", "replace")
        if "STARTED" in text:
            how = text.split("STARTED", 1)[1].split()[:2]
            self.journal.update(entry, state="started", how=" ".join(how))
            self.did(tr("started sshd in the guest (it is stopped again on disconnect)"))
            return True
        self._undone(entry)             # nothing was changed
        self._holds_service = False
        if "ACTIVE" in text:
            self.say(tr("step 4: sshd already runs in the VM."))
        else:
            self.say(tr("step 4: sshd could not be started (the user may need administrator rights)."))
            notes.append(tr("step 4: sshd could not be started"))
        return False

    def _hold_service(self, state: str, windows: bool) -> str:
        """Note in the journal that this opening uses a sshd axross started (or is about to start)."""
        ref: dict = {}
        ref["id"] = self._journaled("guest-service", {"hypervisor": self.vm.hypervisor, "state": state,
                                                      "windows": windows},
                                    lambda: self._stop_service(ref["id"], windows), tr("sshd in the VM"))
        self._holds_service = True
        return ref["id"]

    def _share_started_service(self, result: AccessResult) -> None:
        """An opening that reaches the guest over the network while another opening of this VM
        has started its sshd uses that sshd too, and the service is stopped when the last user goes."""
        if self._holds_service or result.kind == GUEST_CHANNEL:
            return
        if self.journal.used(kind="guest-service", vm=self.vm.key):
            self._hold_service("shared", is_windows(self.vm))

    def _stop_service(self, entry: str, windows: bool) -> None:
        with _SERVICE_LOCK:
            if self.journal.leave(entry, kind="guest-service", vm=self.vm.key):
                return                      # another opening, maybe of another axross, still uses it
            # (never cancellable: this is an undo)
            channel = channel_for(self.host, self.vm, self.creds)
            out = channel.run_script(PS_STOP_SSHD if windows else SH_STOP_SSHD, timeout=60)
            if out.rc != 0:
                raise VmError(tr("sshd in the VM could not be stopped"))

    # -- steps 3 and 6 ---------------------------------------------------------------------------
    def _channel(self) -> GuestChannel:
        return channel_for(self.host, self.vm, self.creds, cancel=self.cancel)

    def _step_guest_channel(self, notes: list[str]):
        vm = self.vm
        if not vm.can(CAP_GUEST_EXEC):
            reason = {VIRTUALBOX: tr("the Guest Additions do not run in the VM"),
                      VMWARE: tr("VMware Tools do not run in the VM"),
                      LIBVIRT: tr("the QEMU guest agent does not answer"),
                      HYPERV: tr("the integration services of the VM are not available")}.get(
                          vm.hypervisor, tr("no guest tools"))
            self.say(tr("step 6: the guest channel is not available – {reason}").format(reason=reason))
            notes.append(tr("step 6: {reason}").format(reason=reason))
            return None
        channel = self._channel()
        if channel.supported_reason:
            self.say(tr("step 6: not available – {reason}").format(reason=channel.supported_reason))
            notes.append(tr("step 6: {reason}").format(reason=channel.supported_reason))
            return None
        refused = paranoid_refusal()        # every use of it is a command in the guest
        if refused:
            self.say(tr("step 6: not available – {reason}").format(reason=refused))
            notes.append(tr("step 6: {reason}").format(reason=refused))
            return None
        self._check_cancel()
        try:
            channel.check()
        except GuestAuthError as exc:
            self.say(tr("step 6: the VM refused the login (user name or password)."))
            notes.append(tr("step 6: the VM refused the login ({error})").format(error=clean(str(exc), 100)))
            return None
        except GuestError as exc:
            self.say(tr("step 6: the guest channel does not work: {error}").format(error=clean(str(exc), 120)))
            notes.append(tr("step 6: {reason}").format(reason=clean(str(exc), 120)))
            return None
        self.say(tr("step 6: the guest channel works (slow: every action is a command in the VM)."))
        self._step_shared_folder(channel)
        backend = VmGuestChannelBackend(channel, on_close=self.release, accelerator=self.accelerator)
        backend.prefetch_home()     # here, on the worker: the pane asks for it on the GUI thread
        desc = tr("through the hypervisor's guest channel (no network; files are slow, the shell is line mode)")
        return AccessResult(vm, GUEST_CHANNEL, backend, desc)

    def _step_shared_folder(self, channel: GuestChannel) -> None:
        vm, host = self.vm, self.host
        if vm.hypervisor not in (VIRTUALBOX, VMWARE) or not vm.can(CAP_SHARED_FOLDER):
            self.say(tr("step 3: no temporary shared folder with this hypervisor."))
            return
        if vm.hypervisor == VIRTUALBOX and vm.guest_os == "macos":
            return
        name = "axross-" + secrets.token_hex(4)
        folder = private_tempdir("share")
        # the private host folder goes first into the journal, so a crash cannot leave it
        dir_entry = self._journaled_change("host-tempdir", {"path": folder}, tr("private shared folder"))
        if vm.hypervisor == VIRTUALBOX:
            args = {"uuid": vm.uuid, "name": name}
            add = ["VBoxManage", "sharedfolder", "add", vm.uuid, "--name", name, "--hostpath", folder,
                   "--transient", "--automount"]
            kind = "vbox-sharedfolder"
            guest_dir = f"\\\\vboxsvr\\{name}" if vm.guest_os == WINDOWS else f"/media/sf_{name}"
        else:
            vmx, vtype = vm.ref.get("vmx", ""), vm.ref.get("type", "ws")
            args = {"vmx": vmx, "type": vtype, "name": name}
            # Shared folders the user switched off stay off (there is no asking vmrun what it was,
            # so it could not be put back): the guest then shows none, and the share is removed.
            add = ["vmrun", "-T", vtype, "addSharedFolder", vmx, name, folder]
            kind = "vmware-sharedfolder"
            guest_dir = f"\\\\vmware-host\\Shared Folders\\{name}" if vm.guest_os == WINDOWS else f"/mnt/hgfs/{name}"
        entry = self._journaled_change(kind, args, tr("{name} shared folder").format(name=vm.hypervisor_label))
        out = host.run(add, timeout=30, cancel=self.cancel)
        if not out.ok:
            self.say(tr("step 3: the shared folder was refused: {error}").format(error=clean(out.err or out.text, 120)))
            if out.timed_out or out.truncated:      # it may have been made: take it back
                self._take_back(entry)
            else:
                self._undone(entry)
            self._take_back(dir_entry)
            return
        guest_dir = _guest_share_path(self, channel, guest_dir)
        if guest_dir is None:
            self.say(tr("step 3: the VM does not show the shared folder (auto-mount is off); removed again."))
            self._take_back(entry)
            self._take_back(dir_entry)
            return
        self.accelerator = SharedFolderAccelerator(folder, guest_dir)
        self.did(tr("transient shared folder {name} for fast file transfer").format(name=name))

    # -- snapshot ---------------------------------------------------------------------------
    def _take_snapshot(self) -> str:
        vm, host = self.vm, self.host
        if paranoid_refusal():
            raise OSError(tr("Paranoid security mode takes no snapshot, so nothing was written. Untick the "
                             "safety snapshot for this virtual machine, or leave paranoid mode."))
        name = "axross-" + time.strftime("%Y%m%d-%H%M%S")
        if vm.hypervisor == VIRTUALBOX:
            argv = ["VBoxManage", "snapshot", vm.uuid, "take", name, "--live"]
        elif vm.hypervisor == VMWARE:
            # an operation of this computer's vmrun: no guest login, so none in its arguments
            argv = ["vmrun", "-T", vm.ref.get("type", "ws"), "snapshot", vm.ref.get("vmx", ""), name]
        elif vm.hypervisor == LIBVIRT:
            argv = ["virsh", "-c", vm.ref.get("uri", "qemu:///system"), "snapshot-create-as", vm.uuid, "--name", name]
        else:
            from core.vm.discover import powershell_argv

            argv = powershell_argv("$ErrorActionPreference = 'Stop'\n"
                                   f"$vm = Get-VM -Id ([guid]{guestops.ps_str(vm.uuid)})\n"
                                   f"Checkpoint-VM -VM $vm -SnapshotName {guestops.ps_str(name)}")
        out = host.run(argv, timeout=300, cancel=self.cancel)
        if not out.ok:
            raise OSError(tr("The safety snapshot could not be made, nothing was written: {error}").format(
                error=clean(out.err or out.text, 160)))
        self.did(tr("snapshot {name} taken before the first write (delete it yourself when you no longer need it)")
                 .format(name=name))
        return name


def _ssh_state(out) -> str:
    words = out.out.decode("utf-8", "replace").split()
    return words[0] if out.rc == 0 and words else "UNKNOWN"


def _guest_share_path(access: VmAccess, channel: GuestChannel, guest_dir: str) -> str | None:
    """The guest path of the shared folder, once the guest shows it (and lets us write); None when not."""
    for _ in range(4):
        access._check_cancel()
        try:
            if channel.windows:
                script = f"if (Test-Path -LiteralPath {guestops.ps_str(guest_dir)}) {{ 'yes' }}"
            else:
                script = f"test -d {shlex.quote(guest_dir)} && test -w {shlex.quote(guest_dir)} && echo yes"
            if b"yes" in channel.run_script(script, timeout=30).out:
                return guest_dir
        except GuestError:
            return None
        time.sleep(1.0)
    return None


def _free_local_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# -- the guest scripts of step 4 ---------------------------------------------------------------
SH_START_SSHD = r"""SUDO=""; [ "$(id -u)" = 0 ] || SUDO="sudo -n"
if command -v systemctl >/dev/null 2>&1; then
  for s in sshd ssh; do
    if systemctl cat "$s.service" >/dev/null 2>&1; then
      if systemctl is-active --quiet "$s"; then echo "ACTIVE $s"; exit 0; fi
      if $SUDO systemctl start "$s" >/dev/null 2>&1; then echo "STARTED systemctl $s"; exit 0; fi
      echo "FAILED $s"; exit 3
    fi
  done
fi
if command -v service >/dev/null 2>&1; then
  for s in sshd ssh; do
    if [ -e "/etc/init.d/$s" ] || [ -e "/etc/rc.d/$s" ]; then
      if $SUDO service "$s" status >/dev/null 2>&1; then echo "ACTIVE $s"; exit 0; fi
      if $SUDO service "$s" start >/dev/null 2>&1; then echo "STARTED service $s"; exit 0; fi
      echo "FAILED $s"; exit 3
    fi
  done
fi
if [ "$(uname -s)" = Darwin ] && [ -x /usr/sbin/systemsetup ]; then
  if $SUDO systemsetup -getremotelogin 2>/dev/null | grep -qi ': on'; then echo "ACTIVE sshd"; exit 0; fi
  if $SUDO systemsetup -setremotelogin on >/dev/null 2>&1; then echo "STARTED systemsetup sshd"; exit 0; fi
  echo "FAILED sshd"; exit 3
fi
echo NOSSHD; exit 4
"""
# Whether sshd runs, before anything is started: only what was stopped is started, and stopped later.
SH_PROBE_SSHD = r"""SUDO=""; [ "$(id -u)" = 0 ] || SUDO="sudo -n"
if command -v systemctl >/dev/null 2>&1; then
  for s in sshd ssh; do
    if systemctl cat "$s.service" >/dev/null 2>&1; then
      systemctl is-active --quiet "$s"; rc=$?
      case $rc in 0) echo ACTIVE ;; 3) echo INACTIVE ;; *) echo UNKNOWN ;; esac; exit 0
    fi
  done
fi
if command -v service >/dev/null 2>&1; then
  for s in sshd ssh; do
    if [ -e "/etc/init.d/$s" ] || [ -e "/etc/rc.d/$s" ]; then
      $SUDO service "$s" status >/dev/null 2>&1; rc=$?
      case $rc in 0) echo ACTIVE ;; 3) echo INACTIVE ;; *) echo UNKNOWN ;; esac; exit 0
    fi
  done
fi
if [ "$(uname -s)" = Darwin ] && [ -x /usr/sbin/systemsetup ]; then
  case $($SUDO systemsetup -getremotelogin 2>/dev/null) in
    *": On"*) echo ACTIVE ;; *": Off"*) echo INACTIVE ;; *) echo UNKNOWN ;;
  esac; exit 0
fi
echo NOSSHD
"""
SH_STOP_SSHD = r"""SUDO=""; [ "$(id -u)" = 0 ] || SUDO="sudo -n"
if [ "$(uname -s)" = Darwin ] && [ -x /usr/sbin/systemsetup ]; then $SUDO systemsetup -setremotelogin off >/dev/null 2>&1; exit 0; fi
if command -v systemctl >/dev/null 2>&1; then
  for s in sshd ssh; do systemctl cat "$s.service" >/dev/null 2>&1 && { $SUDO systemctl stop "$s"; exit $?; }; done
fi
for s in sshd ssh; do [ -e "/etc/init.d/$s" ] && { $SUDO service "$s" stop; exit $?; }; done
exit 0
"""
PS_START_SSHD = r"""$s = Get-Service -Name sshd -ErrorAction SilentlyContinue
if (-not $s) { 'NOSSHD'; $global:axrc = 4; return }
if ($s.Status -eq 'Running') { 'ACTIVE sshd'; return }
Start-Service -Name sshd
'STARTED Start-Service sshd'
"""
PS_PROBE_SSHD = r"""$s = Get-Service -Name sshd -ErrorAction SilentlyContinue
if (-not $s) { 'NOSSHD' } elseif ($s.Status -eq 'Running') { 'ACTIVE' } elseif ($s.Status -eq 'Stopped') { 'INACTIVE' }
else { 'UNKNOWN' }
"""
PS_STOP_SSHD = "Stop-Service -Name sshd -ErrorAction SilentlyContinue\n"


# ---------------------------------------------------------------------------------------------
# The snapshot before the first write
# ---------------------------------------------------------------------------------------------

#: Every method of the backends a VM is opened with that changes something, or runs what may. A test
#: holds each public method of those classes to be either here or known to change nothing.
_MUTATING = ("mkdir", "remove", "rename", "rename_no_replace", "rename_with_attributes", "open_write",
             "open_write_new", "chmod", "chown", "set_attributes", "set_modified", "symlink", "hardlink",
             "copy", "upload_small_files", "commit_small_files", "exec", "ps", "run_command",
             "open_sftp_channel", "interactive_shell")


class SnapshotGuard:
    """One snapshot before the first change, however many sessions an opening has. When it fails
    the change is refused, with the reason: the user asked for the safety net."""

    def __init__(self, take: Callable[[], str]) -> None:
        self._take = take
        self._done = False
        self._lock = threading.Lock()

    def __call__(self) -> None:
        with self._lock:
            if self._done:
                return
            self._take()                     # raises OSError: nothing is written
            self._done = True

    def wrap(self, backend) -> None:
        for method in _MUTATING:
            original = getattr(backend, method, None)
            if not callable(original):
                continue

            def wrapped(*args, __original=original, **kwargs):
                self()
                return __original(*args, **kwargs)

            try:
                setattr(backend, method, wrapped)
            except (AttributeError, TypeError):  # pragma: no cover - a backend with slots
                log.warning("snapshot guard: %s cannot be wrapped", method)


def install_snapshot_guard(backend, take: Callable[[], str]) -> SnapshotGuard:
    """Make the first change through *backend* take a snapshot first (once)."""
    guard = SnapshotGuard(take)
    guard.wrap(backend)
    return guard


# ---------------------------------------------------------------------------------------------
# Undo of what a crashed axross left (and the executors the journal entries stand for)
# ---------------------------------------------------------------------------------------------


#: What a hypervisor says when the thing to remove, or its VM, is not there any more.
_GONE = ("could not find", "does not exist", "not found", "no such", "failed to get domain",
         "domain is not running", "the virtual machine cannot be found")


def _removed(out) -> None:
    """Raise unless the removal *out* stands for is done (or there is nothing left to remove)."""
    if out.ok:
        return
    said = (out.err + out.text).lower()
    if not out.missing and not out.timed_out and any(word in said for word in _GONE):
        return
    raise VmError(clean(out.err or out.text, 160) or tr("the undo command failed"))


def _undo_entry(entry: dict, host: HostExec) -> str:
    """Take one change back (in its session, or left over from a crash); returns a note for the user
    ('' when nothing is worth saying). Raises when it is not done: the journal then keeps it."""
    kind, a = entry["kind"], entry.get("args", {})
    label = entry.get("label") or kind
    if kind == "vbox-natpf":
        out = host.run(["VBoxManage", "controlvm", a["uuid"], f"natpf{a['nic']}", "delete", a["rule"]], timeout=30)
        if not out.ok:      # a VM that is powered off: the rule is in its settings
            again = host.run(["VBoxManage", "modifyvm", a["uuid"], f"--natpf{a['nic']}", "delete", a["rule"]],
                             timeout=30)
            if not again.ok:
                _removed(out)
        return tr("removed the temporary VirtualBox port forward {port}").format(port=a.get("hostport", ""))
    if kind == "libvirt-hostfwd":
        _removed(host.run(["virsh", "-c", a["uri"], "qemu-monitor-command", a["uuid"], "--hmp",
                           f"hostfwd_remove tcp:127.0.0.1:{a['hostport']}"], timeout=30))
        return tr("removed the temporary libvirt port forward {port}").format(port=a.get("hostport", ""))
    if kind == "vbox-sharedfolder":
        _removed(host.run(["VBoxManage", "sharedfolder", "remove", a["uuid"], "--name", a["name"], "--transient"],
                          timeout=30))
        return tr("removed the temporary VirtualBox shared folder")
    if kind == "vmware-sharedfolder":
        # (a host-side operation: no guest login is needed, none is kept)
        _removed(host.run(["vmrun", "-T", a.get("type", "ws"), "removeSharedFolder", a["vmx"], a["name"]], timeout=30))
        return tr("removed the temporary VMware shared folder")
    if kind == "host-tempdir":
        path = a.get("path", "")
        if os.path.basename(path).startswith("axross-vm-") and os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path, ignore_errors=True)
        return ""
    if kind == "guest-service":
        if a.get("state") in ("starting", "started") or a.get("leaving"):
            return tr("axross started sshd in a VM and then ended unexpectedly. It may still run: stop it "
                      "in the VM if you do not want that.")
        return ""
    raise VmError(tr("unknown note: {label}").format(label=label))


def recover(journal: Journal | None = None, *, host_factory: Callable[[dict], HostExec | None] | None = None) -> list[str]:
    """Take back what an axross that crashed left. Returns notices for the user (one line each).

    Entries of an SSH host are kept (that host's session is not there): the notice says so."""
    journal = journal or Journal()
    notes: list[str] = []
    sweep_stale()           # password files and copies of a killed axross
    for entry in journal.stale():
        info = entry.get("host") or {}
        if host_factory is not None:
            host = host_factory(info)
        else:
            host = None if info.get("remote") else LocalHost()
        if host is None:
            if not (entry.get("args") or {}).get("notified"):
                notes.append(tr("axross left a change on {host} ({change}): open that computer and connect "
                                "again to take it back.").format(
                    host=clean(str(info.get("label", tr("another computer"))), 60),
                    change=clean(str(entry.get("label", entry["kind"])), 80)))
                with contextlib.suppress(OSError):
                    journal.update(entry["id"], notified=True)
            continue
        if entry.get("tried") == RUN_ID:
            continue
        if entry["kind"] == "guest-service" and journal.used(kind="guest-service", vm=entry.get("vm", "")):
            journal.forget(entry["id"])         # a running axross uses it and stops it
            continue
        try:
            note = _undo_entry(entry, host)
        except (VmError, OSError, KeyError) as exc:
            attempts = journal.bump(entry["id"])
            if attempts >= MAX_ATTEMPTS:
                notes.append(tr("Gave up undoing: {change} ({error})").format(
                    change=clean(str(entry.get("label", entry["kind"])), 80), error=clean(str(exc), 100)))
                journal.forget(entry["id"])
            continue
        journal.forget(entry["id"])
        if note:
            notes.append(tr("After axross ended unexpectedly: {note}").format(note=note))
    return notes


def host_from_session(session, label: str) -> HostExec:
    """The :class:`HostExec` of an SSH session axross has open."""
    return SshHost(session, label)
