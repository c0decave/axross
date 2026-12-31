"""The VM record, and the clean-up every string that comes from a hypervisor tool goes through."""

from __future__ import annotations

import hashlib

import re
from dataclasses import dataclass, field

VIRTUALBOX = "virtualbox"
VMWARE = "vmware"
LIBVIRT = "libvirt"
HYPERV = "hyperv"
HYPERVISORS: tuple[str, ...] = (VIRTUALBOX, VMWARE, LIBVIRT, HYPERV)

HYPERVISOR_LABELS = {
    VIRTUALBOX: "VirtualBox",
    VMWARE: "VMware",
    LIBVIRT: "QEMU/KVM (libvirt)",
    HYPERV: "Hyper-V",
}

LINUX = "linux"
WINDOWS = "windows"
MACOS = "macos"
BSD = "bsd"
UNKNOWN_OS = ""
OS_FAMILIES = (LINUX, WINDOWS, MACOS, BSD)
OS_LABELS = {LINUX: "Linux", WINDOWS: "Windows", MACOS: "macOS", BSD: "BSD", UNKNOWN_OS: "?"}

#: What a guest agent / tools state can be.
TOOLS_OK = "ok"
TOOLS_MISSING = "missing"
TOOLS_UNKNOWN = "unknown"

# What a probe says a VM offers (the ladder reads these).
CAP_GUEST_EXEC = "guest-exec"        # commands in the guest through the hypervisor
CAP_GUEST_COPY = "guest-copy"        # file copy through the hypervisor
CAP_NATPF = "natpf"                  # a temporary port forward on the host
CAP_SHARED_FOLDER = "shared-folder"  # a transient shared folder
CAP_SNAPSHOT = "snapshot"

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
#: C0/C1 controls, DEL, bidi controls and zero-width characters: never shown or passed on.
_BAD = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff\u00a0]")


def clean(text, limit: int = 200) -> str:
    """*text* as one safe line: ANSI sequences and control characters gone, cut at *limit*.

    A VM's name is chosen by whoever made the VM; it is shown in menus, logs and a banner and
    must never carry an escape sequence or a line break into any of them."""
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    text = _ANSI.sub("", str(text))
    text = _BAD.sub(" ", text)
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def guest_family(text: str) -> str:
    """The OS family a free-form OS name belongs to ("Ubuntu_64", "windows11-64", "Darwin" ...)."""
    low = (text or "").lower()
    if not low:
        return UNKNOWN_OS
    if any(k in low for k in ("darwin", "macos", "mac os", "osx", "os x", "mac_")):
        return MACOS
    if "windows" in low or low.startswith("win") or "microsoft" in low:
        return WINDOWS
    if any(k in low for k in ("bsd", "dragonfly")):
        return BSD
    if any(k in low for k in ("linux", "ubuntu", "debian", "fedora", "centos", "rhel", "red hat",
                              "redhat", "suse", "arch", "gentoo", "alpine", "oracle", "mint",
                              "kali", "rocky", "alma", "slackware", "mandriva", "turbolinux",
                              "xandros", "other_linux", "lfs", "linux_64", "mageia", "popos",
                              "nixos", "amazon")):
        return LINUX
    return UNKNOWN_OS


@dataclass
class VmRecord:
    hypervisor: str
    host: str                    # "local" or the label of the SSH session the probe ran through
    name: str
    uuid: str
    guest_os: str = UNKNOWN_OS   # one of OS_FAMILIES, or ""
    os_detail: str = ""
    ips: list[str] = field(default_factory=list)
    state: str = "running"
    tools: str = TOOLS_UNKNOWN
    capabilities: list[str] = field(default_factory=list)
    #: Hypervisor-specific handles the ladder needs (vmx path, libvirt URI, NIC modes ...).
    #: Never shown, never a secret.
    ref: dict = field(default_factory=dict)

    @property
    def place(self) -> str:
        """What tells a VM from a copy with the same UUID: for VMware the VM file (a UUID is what that file
        says it is), for libvirt the connection. "" where the hypervisor itself keeps the UUIDs unique."""
        where = self.ref.get({"vmware": "vmx", "libvirt": "uri"}.get(self.hypervisor, ""), "")
        return hashlib.sha256(str(where).encode("utf-8", "surrogateescape")).hexdigest()[:16] if where else ""

    @property
    def key(self) -> str:
        """The stable id of the VM (the settings and the journal use it): hypervisor plus UUID, for a VM
        of another computer with that computer's name before it - a UUID is what a VM file says it is,
        and whoever runs that computer can say any."""
        own = f"{self.hypervisor}:{self.uuid}" + (f"@{self.place}" if self.place else "")
        return own if self.host == "local" else f"{self.host}/{own}"

    @property
    def hypervisor_label(self) -> str:
        return HYPERVISOR_LABELS.get(self.hypervisor, self.hypervisor)

    @property
    def os_label(self) -> str:
        return OS_LABELS.get(self.guest_os, "?")

    def can(self, capability: str) -> bool:
        return capability in self.capabilities

    def to_dict(self) -> dict:
        return {
            "hypervisor": self.hypervisor,
            "host": self.host,
            "name": self.name,
            "uuid": self.uuid,
            "guest_os": self.guest_os,
            "os_detail": self.os_detail,
            "ips": list(self.ips),
            "state": self.state,
            "tools": self.tools,
            "capabilities": list(self.capabilities),
        }


@dataclass
class ProbeReport:
    """What one probe found: the VMs, or why it found none."""
    hypervisor: str
    host: str
    vms: list[VmRecord] = field(default_factory=list)
    #: "" when the probe ran; else why it did not ("VBoxManage is not installed", "timed out").
    problem: str = ""
    #: True when the tool is simply not there (not an error worth showing loudly).
    missing: bool = False
    #: A missing tool that is still worth saying.
    loud: bool = False

    def to_dict(self) -> dict:
        return {"hypervisor": self.hypervisor, "host": self.host, "problem": self.problem,
                "missing": self.missing, "vms": [v.to_dict() for v in self.vms]}


def usable_ip(text: str) -> bool:
    """Whether *text* is an address a connection could go to: IPv4 or IPv6, not loopback, not
    link-local, not unspecified, not a multicast one."""
    import ipaddress

    try:
        ip = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast)


def clean_ips(values) -> list[str]:
    seen: list[str] = []
    for value in values:
        value = clean(value, 64)
        if value and usable_ip(value) and value not in seen:
            seen.append(value)
    return seen[:8]
