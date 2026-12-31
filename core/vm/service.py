"""What the window, the command line and the tests share: the hosts, the discovery, finding one VM."""

from __future__ import annotations

import json

from core.i18n import tr
from core.vm import discover
from core.vm.hostexec import HostExec, LOCAL, LOCAL_BY_SSH, LocalHost, SshHost
from core.vm.model import HYPERVISOR_LABELS, HYPERVISORS, ProbeReport, VmRecord, clean

#: Spellings of a hypervisor accepted on the command line.
ALIASES = {
    "virtualbox": "virtualbox", "vbox": "virtualbox", "vb": "virtualbox",
    "vmware": "vmware", "vmrun": "vmware", "workstation": "vmware", "fusion": "vmware",
    "libvirt": "libvirt", "kvm": "libvirt", "qemu": "libvirt", "virsh": "libvirt",
    "hyperv": "hyperv", "hyper-v": "hyperv",
}


def local_host() -> LocalHost:
    return LocalHost()


def hosts_for(sessions=()) -> list[HostExec]:
    """This computer, then one host per SSH session ``(label, session)``."""
    hosts: list[HostExec] = [local_host()]
    seen = {LOCAL}
    for name, session in sessions:
        label = clean(name, 80) or "SSH"
        if label == LOCAL:              # a saved connection of that name is not this computer
            label = LOCAL_BY_SSH
        if label in seen:
            continue
        seen.add(label)
        hosts.append(SshHost(session, label))
    return hosts


def host_name(label: str) -> str:
    """The label of a host as a person reads it."""
    if label == LOCAL:
        return tr("local")
    return tr("local (SSH)") if label == LOCAL_BY_SSH else label


def find_vm(vms: list[VmRecord], spec: str) -> VmRecord:
    """The VM named by ``HYPERVISOR:NAME`` or ``HYPERVISOR:UUID`` (also a bare name or UUID when only one
    VM has it). Raises LookupError with a message for the user."""
    hv = ""
    text = spec.strip()
    head, sep, tail = text.partition(":")
    if sep and head.lower() in ALIASES:
        hv, text = ALIASES[head.lower()], tail
    candidates = [v for v in vms if (not hv or v.hypervisor == hv)
                  and (v.uuid.lower() == text.lower() or v.name == text)]
    if not candidates:
        candidates = [v for v in vms if (not hv or v.hypervisor == hv) and v.name.lower() == text.lower()]
    if not candidates:
        raise LookupError(f"no running VM matches {clean(spec, 80)!r}")
    if len(candidates) > 1:
        raise LookupError(f"{clean(spec, 80)!r} matches {len(candidates)} VMs; use HYPERVISOR:UUID")
    return candidates[0]


def table(vms: list[VmRecord]) -> str:
    rows = [("HOST", "HYPERVISOR", "NAME", "GUEST", "ADDRESS", "STATE", "TOOLS", "UUID")]
    for vm in vms:
        rows.append((vm.host, HYPERVISOR_LABELS.get(vm.hypervisor, vm.hypervisor), vm.name, vm.os_label,
                     ", ".join(vm.ips) or "-", vm.state, vm.tools, vm.uuid))
    widths = [min(max(len(r[i]) for r in rows), 40 if i == 2 else 28) for i in range(len(rows[0]))]
    lines = []
    for row in rows:
        cells = [(cell if len(cell) <= widths[i] else cell[: widths[i] - 1] + "…").ljust(widths[i])
                 for i, cell in enumerate(row[:-1])]
        lines.append("  ".join(cells + [row[-1]]).rstrip())
    return "\n".join(lines)


def problems(reports: list[ProbeReport]) -> list[str]:
    """One line per probe that failed or found its tool missing (the quiet 'not installed' ones apart)."""
    return [tr("{hypervisor} on {host}: {problem}").format(
                hypervisor=HYPERVISOR_LABELS.get(r.hypervisor, r.hypervisor), host=host_name(r.host), problem=r.problem)
            for r in reports if r.problem and (r.vms or r.loud or not r.missing)]


def to_json(reports: list[ProbeReport]) -> str:
    return json.dumps({"vms": [v.to_dict() for r in reports for v in r.vms],
                       "problems": problems(reports),
                       "hypervisors": list(HYPERVISORS)}, indent=2, ensure_ascii=False)


def discover_all(hosts, cancel=None) -> list[ProbeReport]:
    return discover.discover_all(hosts, cancel=cancel)
