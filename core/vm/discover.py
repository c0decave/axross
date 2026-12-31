"""One probe per hypervisor: the VMs that are running, found with the hypervisor's own tool.

Every probe runs through a :class:`core.vm.hostexec.HostExec` (this computer, or the exec
channel of an SSH session), with an argument list and a time limit per call and per probe.
Whatever a tool prints is untrusted: a VM's name is chosen by whoever made the VM, so the
parsers take names with quotes, line breaks, escape sequences and unicode as they come
(everything shown goes through :func:`core.vm.model.clean`), and a line they do not
understand is skipped, not an error - the output formats move between tool versions.

Formats read (recorded from the tools' documentation):

* VirtualBox 7.0 / 7.1: ``VBoxManage list runningvms``, ``showvminfo --machinereadable``,
  ``guestproperty enumerate``.
* VMware Workstation 17 / Fusion 13: ``vmrun -T ws|fusion list``, ``getGuestIPAddress``,
  ``checkToolsState``, and the ``.vmx`` file of the VM.
* libvirt 9 - 11: ``virsh -c qemu:///system|session list --state-running --uuid``,
  ``dominfo``, ``domifaddr --source agent|lease|arp``, ``qemu-agent-command`` (guest-ping,
  guest-get-osinfo), ``dumpxml``.
* Hyper-V: ``Get-VM`` / ``Get-VMNetworkAdapter`` through PowerShell (a Windows host).
"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import json
import logging
import re
import threading
import time
from collections.abc import Callable

from core.i18n import tr
from core.vm.hostexec import ExecOut, HostExec, VmCancelled
from core.vm.model import (
    CAP_GUEST_COPY,
    CAP_GUEST_EXEC,
    CAP_NATPF,
    CAP_SHARED_FOLDER,
    CAP_SNAPSHOT,
    HYPERV,
    LIBVIRT,
    LINUX,
    TOOLS_MISSING,
    TOOLS_OK,
    TOOLS_UNKNOWN,
    VIRTUALBOX,
    VMWARE,
    ProbeReport,
    VmRecord,
    clean,
    clean_ips,
    guest_family,
)

log = logging.getLogger(__name__)

#: Time limit of the call that lists the VMs, and of each call about one VM.
LIST_TIMEOUT = 12.0
VM_TIMEOUT = 8.0
#: What one probe may take in all, and the most VMs it looks at.
PROBE_BUDGET = 45.0
MAX_VMS = 64

_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


class _Budget:
    """The time one probe may still use."""

    def __init__(self, seconds: float, cancel: threading.Event | None) -> None:
        self.end = time.monotonic() + seconds
        self.cancel = cancel

    def left(self, want: float) -> float:
        if self.cancel is not None and self.cancel.is_set():
            raise VmCancelled()
        return max(0.5, min(want, self.end - time.monotonic()))

    @property
    def over(self) -> bool:
        return time.monotonic() >= self.end


def _problem(out: ExecOut, tool: str) -> str:
    """Why a tool call gave nothing, in a few words ('' when it did not fail)."""
    if out.missing:
        return tr("{tool} is not installed").format(tool=tool)
    if out.timed_out:
        return tr("{tool} did not answer in time").format(tool=tool)
    if out.returncode != 0:
        return clean(out.err or out.text, 160) or tr("{tool} failed (code {code})").format(tool=tool, code=out.returncode)
    if out.truncated:
        return tr("{tool} answered with too much text").format(tool=tool)
    return ""


# ---------------------------------------------------------------------------------------------
# VirtualBox
# ---------------------------------------------------------------------------------------------

_VBOX_LINE_END = re.compile(r'^(.*)\s+\{(' + _UUID.pattern + r')\}\s*$', re.S)


def parse_vbox_list(text: str) -> list[tuple[str, str]]:
    """``"name" {uuid}`` lines -> (name, uuid). A name may hold quotes, braces and, in a
    damaged listing, a line break: the entry ends at the line that ends with ``{uuid}``."""
    found: list[tuple[str, str]] = []
    pending = ""
    for line in text.replace("\r", "").split("\n"):
        if not pending and not line.lstrip().startswith('"'):
            continue  # an entry starts with the opening quote of its name
        pending = f"{pending} {line}" if pending else line
        match = _VBOX_LINE_END.match(pending)
        if match:
            name = match.group(1).strip()
            if len(name) >= 2 and name.startswith('"') and name.endswith('"'):
                name = name[1:-1]
            found.append((name, match.group(2).lower()))
            pending = ""
        elif len(pending) > 2000:  # not a listing line: do not grow without end
            pending = ""
    return found


def parse_vbox_machinereadable(text: str) -> dict[str, str]:
    """``key=value`` / ``key="value"`` lines of ``showvminfo --machinereadable``."""
    info: dict[str, str] = {}
    for line in text.replace("\r", "").split("\n"):
        key, sep, value = line.partition("=")
        if not sep or not key or len(key) > 80:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        info[key.strip()] = value
    return info


_VBOX_PROP = re.compile(r"^Name: (\S+), value: (.*), timestamp: (\d+), flags:\s*(.*)\Z")


def parse_vbox_guestproperties(text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in text.replace("\r", "").split("\n"):
        match = _VBOX_PROP.match(line)
        if match:
            props[match.group(1)] = match.group(2)
    return props


def _vbox_nics(info: dict[str, str]) -> list[dict]:
    nics = []
    for n in range(1, 9):
        mode = info.get(f"nic{n}", "none").lower()
        if mode and mode != "none":
            nics.append({"n": n, "mode": mode})
    return nics


def probe_virtualbox(host: HostExec, cancel: threading.Event | None = None) -> ProbeReport:
    report = ProbeReport(VIRTUALBOX, host.label)
    budget = _Budget(PROBE_BUDGET, cancel)
    out = host.run(["VBoxManage", "list", "runningvms"], timeout=budget.left(LIST_TIMEOUT), cancel=cancel)
    report.missing = out.missing
    report.problem = _problem(out, "VBoxManage")
    if report.problem:
        return report
    for name, uuid in parse_vbox_list(out.text)[:MAX_VMS]:
        vm = VmRecord(VIRTUALBOX, host.label, clean(name), uuid, state="running")
        vm.capabilities = [CAP_SNAPSHOT]
        info: dict[str, str] = {}
        if not budget.over:
            res = host.run(["VBoxManage", "showvminfo", uuid, "--machinereadable"],
                           timeout=budget.left(VM_TIMEOUT), cancel=cancel)
            if res.ok:
                info = parse_vbox_machinereadable(res.text)
        props: dict[str, str] = {}
        if not budget.over:
            res = host.run(["VBoxManage", "guestproperty", "enumerate", uuid],
                           timeout=budget.left(VM_TIMEOUT), cancel=cancel)
            if res.ok:
                props = parse_vbox_guestproperties(res.text)
        _fill_vbox(vm, info, props)
        report.vms.append(vm)
    return report


def _fill_vbox(vm: VmRecord, info: dict[str, str], props: dict[str, str]) -> None:
    if info.get("name"):
        vm.name = clean(info["name"])
    vm.state = clean(info.get("VMState", "running"), 30) or "running"
    product = props.get("/VirtualBox/GuestInfo/OS/Product", "")
    release = props.get("/VirtualBox/GuestInfo/OS/Release", "")
    ostype = info.get("ostype", "") or info.get("OSTypeId", "")
    vm.os_detail = clean(product or ostype, 80)
    vm.guest_os = guest_family(product) or guest_family(ostype) or guest_family(release)
    ips = []
    for key in sorted(props):
        if re.fullmatch(r"/VirtualBox/GuestInfo/Net/\d+/V[46]/IP", key):
            ips.append(props[key])
    vm.ips = clean_ips(ips)
    runlevel = info.get("GuestAdditionsRunLevel", "")
    version = info.get("GuestAdditionsVersion", "") or props.get("/VirtualBox/GuestAdd/Version", "")
    if runlevel.isdigit() and int(runlevel) >= 2:
        vm.tools = TOOLS_OK
    elif version or props.get("/VirtualBox/GuestInfo/OS/Product"):
        vm.tools = TOOLS_OK if runlevel in ("", "2", "3") else TOOLS_UNKNOWN
    else:
        vm.tools = TOOLS_MISSING if info else TOOLS_UNKNOWN
    nics = _vbox_nics(info)
    vm.ref = {"nics": nics, "ostype": clean(ostype, 60)}
    if any(n["mode"] == "nat" for n in nics):
        vm.capabilities.append(CAP_NATPF)
    if vm.tools == TOOLS_OK:
        vm.capabilities += [CAP_GUEST_EXEC, CAP_GUEST_COPY, CAP_SHARED_FOLDER]


# ---------------------------------------------------------------------------------------------
# VMware (vmrun)
# ---------------------------------------------------------------------------------------------


def parse_vmrun_list(text: str) -> list[str]:
    """The ``.vmx`` paths of ``vmrun list`` (the first line is ``Total running VMs: N``)."""
    paths = []
    for line in text.replace("\r", "").split("\n"):
        line = line.strip()
        if not line or line.lower().startswith("total running vms"):
            continue
        if line.lower().endswith(".vmx") and "\x00" not in line:
            paths.append(line)
    return paths


_VMX_LINE = re.compile(r'^\s*([A-Za-z0-9_.:\-]+)\s*=\s*"(.*)"\s*$')


def parse_vmx(text: str) -> dict[str, str]:
    """The ``key = "value"`` lines of a ``.vmx`` file (keys lower-cased)."""
    result: dict[str, str] = {}
    for line in text.replace("\r", "").split("\n")[:5000]:
        match = _VMX_LINE.match(line)
        if match:
            result[match.group(1).lower()] = match.group(2)
    return result


def _vmx_uuid(vmx: dict[str, str], path: str) -> str:
    raw = vmx.get("uuid.bios", "") or vmx.get("vc.uuid", "")
    hexed = re.sub(r"[^0-9a-fA-F]", "", raw)
    if len(hexed) == 32:
        h = hexed.lower()
        return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
    return hashlib.sha1(path.encode("utf-8", "replace")).hexdigest()[:32]  # noqa: S324 - an id, not security


def _vmrun_types(host: HostExec) -> list[str]:
    import sys

    if getattr(host, "is_remote", False):
        return ["ws", "fusion"]
    return ["fusion", "ws"] if sys.platform == "darwin" else ["ws", "fusion"]


def probe_vmware(host: HostExec, cancel: threading.Event | None = None) -> ProbeReport:
    report = ProbeReport(VMWARE, host.label)
    budget = _Budget(PROBE_BUDGET, cancel)
    seen: dict[str, str] = {}
    last: ExecOut | None = None
    for kind in _vmrun_types(host):
        out = host.run(["vmrun", "-T", kind, "list"], timeout=budget.left(LIST_TIMEOUT), cancel=cancel)
        last = out
        if out.missing:
            break
        if out.ok:
            for path in parse_vmrun_list(out.text):
                seen.setdefault(path, kind)
    if not seen:
        if last is not None:
            report.missing = last.missing
            report.problem = _problem(last, "vmrun")
            if not report.problem and last.ok:
                report.problem = ""
        return report
    for path, kind in list(seen.items())[:MAX_VMS]:
        vmx: dict[str, str] = {}
        if not budget.over:
            vmx = _read_vmx(host, path, budget, cancel)
        name = clean(vmx.get("displayname", "")) or clean(path.replace("\\", "/").rsplit("/", 1)[-1][:-4])
        vm = VmRecord(VMWARE, host.label, name, _vmx_uuid(vmx, path), state="running")
        vm.guest_os = guest_family(vmx.get("guestos", ""))
        vm.os_detail = clean(vmx.get("guestos", ""), 60)
        vm.capabilities = [CAP_SNAPSHOT]
        vm.ref = {"vmx": path, "type": kind}
        if not budget.over:
            res = host.run(["vmrun", "-T", kind, "checkToolsState", path], timeout=budget.left(VM_TIMEOUT),
                           cancel=cancel)
            state = clean(res.text, 30).lower() if res.ok else ""
            vm.tools = TOOLS_OK if state == "running" else (TOOLS_MISSING if state == "installed"
                                                            else TOOLS_UNKNOWN)
        if not budget.over:
            res = host.run(["vmrun", "-T", kind, "getGuestIPAddress", path],
                           timeout=budget.left(VM_TIMEOUT), cancel=cancel)
            if res.ok:
                vm.ips = clean_ips(res.text.split())
        if vm.tools == TOOLS_OK:
            vm.capabilities += [CAP_GUEST_EXEC, CAP_GUEST_COPY, CAP_SHARED_FOLDER]
        report.vms.append(vm)
    return report


def _read_vmx(host: HostExec, path: str, budget: _Budget, cancel) -> dict[str, str]:
    """The .vmx of a VM: read from disk when the host is this computer, else by ``cat``."""
    if not getattr(host, "is_remote", False):
        try:
            with open(path, "rb") as handle:
                return parse_vmx(handle.read(256 * 1024).decode("utf-8", "replace"))
        except OSError:
            return {}
    res = host.run(["cat", path], timeout=budget.left(VM_TIMEOUT), cancel=cancel, max_output=256 * 1024)
    return parse_vmx(res.text) if res.ok else {}


# ---------------------------------------------------------------------------------------------
# libvirt (virsh)
# ---------------------------------------------------------------------------------------------

LIBVIRT_URIS = ("qemu:///system", "qemu:///session")


def parse_virsh_uuids(text: str) -> list[str]:
    return [m.group(0).lower() for line in text.splitlines() if (m := _UUID.fullmatch(line.strip()))]


def parse_virsh_dominfo(text: str) -> dict[str, str]:
    info: dict[str, str] = {}
    for line in text.replace("\r", "").split("\n"):
        key, sep, value = line.partition(":")
        if sep and key and " " not in key.strip()[:1] and len(key) < 40:
            info.setdefault(key.strip(), value.strip())
    return info


def parse_domifaddr(text: str) -> list[str]:
    """The addresses of ``virsh domifaddr`` (the table: name, MAC, protocol, address/prefix)."""
    ips = []
    for line in text.replace("\r", "").split("\n"):
        parts = line.split()
        if len(parts) >= 4 and parts[2] in ("ipv4", "ipv6") and re.fullmatch(r"[0-9a-fA-F:]{11,17}|-", parts[1]):
            ips.append(parts[3].split("/")[0])
    return ips


def parse_agent_return(text: str):
    """The ``return`` of a qemu-guest-agent answer, or None."""
    try:
        data = json.loads(text.strip().splitlines()[-1] if text.strip() else "")
    except (ValueError, IndexError, RecursionError):
        return None
    return data.get("return") if isinstance(data, dict) else None


def libvirt_interfaces(xml: str) -> list[str]:
    """The types (``user``, ``network``, ``bridge`` ...) of the interfaces in a domain's XML.
    Read with a pattern, not an XML parser: the text is from the hypervisor, not trusted input
    for an entity-expanding parser."""
    return [m.lower() for m in re.findall(r"<interface\s+type=['\"]([A-Za-z]+)['\"]", xml)]


def _libvirt_os_hint(xml: str) -> str:
    match = re.search(r"<libosinfo:os\s+id=['\"]([^'\"]{1,200})['\"]", xml)
    return match.group(1) if match else ""


def probe_libvirt(host: HostExec, cancel: threading.Event | None = None) -> ProbeReport:
    report = ProbeReport(LIBVIRT, host.label)
    budget = _Budget(PROBE_BUDGET, cancel)
    problems = []
    ran = False
    for uri in LIBVIRT_URIS:
        out = host.run(["virsh", "-c", uri, "list", "--state-running", "--uuid"],
                       timeout=budget.left(LIST_TIMEOUT), cancel=cancel)
        if out.missing:
            report.missing = True
            report.problem = _problem(out, "virsh")
            return report
        problem = _problem(out, "virsh")
        if problem:
            problems.append(f"{uri}: {problem}")
            continue
        ran = True
        for uuid in parse_virsh_uuids(out.text)[:MAX_VMS]:
            if budget.over:
                break
            if any(v.uuid == uuid for v in report.vms):
                continue
            report.vms.append(_libvirt_vm(host, uri, uuid, budget, cancel))
    if not ran:
        report.problem = "; ".join(problems)[:300]
    return report


def _libvirt_vm(host: HostExec, uri: str, uuid: str, budget: _Budget, cancel) -> VmRecord:
    base = ["virsh", "-c", uri]
    vm = VmRecord(LIBVIRT, host.label, uuid, uuid, state="running")
    vm.capabilities = [CAP_SNAPSHOT]
    vm.ref = {"uri": uri}
    res = host.run([*base, "dominfo", uuid], timeout=budget.left(VM_TIMEOUT), cancel=cancel)
    if res.ok:
        info = parse_virsh_dominfo(res.text)
        if info.get("Name"):
            vm.name = clean(info["Name"])
        vm.state = clean(info.get("State", "running"), 30) or "running"
    xml = ""
    if not budget.over:
        res = host.run([*base, "dumpxml", uuid], timeout=budget.left(VM_TIMEOUT), cancel=cancel,
                       max_output=512 * 1024)
        if res.ok:
            xml = res.text
    nics = libvirt_interfaces(xml)
    vm.ref["nics"] = nics
    hint = _libvirt_os_hint(xml)
    vm.guest_os = guest_family(hint.replace("microsoft.com", "windows"))
    if "user" in nics:
        vm.capabilities.append(CAP_NATPF)
    # the guest agent
    agent_ok = False
    if not budget.over:
        res = host.run([*base, "qemu-agent-command", uuid, '{"execute":"guest-ping"}'],
                       timeout=budget.left(VM_TIMEOUT), cancel=cancel)
        agent_ok = res.ok and parse_agent_return(res.text) is not None
    vm.tools = TOOLS_OK if agent_ok else TOOLS_MISSING
    if agent_ok:
        vm.capabilities += [CAP_GUEST_EXEC, CAP_GUEST_COPY]
        res = host.run([*base, "qemu-agent-command", uuid, '{"execute":"guest-get-osinfo"}'],
                       timeout=budget.left(VM_TIMEOUT), cancel=cancel)
        osinfo = parse_agent_return(res.text) if res.ok else None
        if isinstance(osinfo, dict):
            text = " ".join(str(osinfo.get(k, "")) for k in ("id", "name", "pretty-name"))
            vm.guest_os = guest_family(text) or vm.guest_os or LINUX
            vm.os_detail = clean(osinfo.get("pretty-name") or osinfo.get("name") or "", 80)
    for source in (("agent",) if agent_ok else ()) + ("lease", "arp"):
        if budget.over:
            break
        res = host.run([*base, "domifaddr", uuid, "--source", source], timeout=budget.left(VM_TIMEOUT),
                       cancel=cancel)
        if res.ok:
            ips = clean_ips(parse_domifaddr(res.text))
            if ips:
                vm.ips = ips
                break
    return vm


# ---------------------------------------------------------------------------------------------
# Hyper-V (PowerShell, a Windows host)
# ---------------------------------------------------------------------------------------------

_HYPERV_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$list = @()
foreach ($vm in @(Get-VM | Where-Object { $_.State -eq 'Running' })) {
  $ips = @()
  foreach ($a in @(Get-VMNetworkAdapter -VM $vm)) { foreach ($ip in @($a.IPAddresses)) { $ips += [string]$ip } }
  $gsi = @(Get-VMIntegrationService -VM $vm | Where-Object { $_.Name -eq 'Guest Service Interface' })
  $list += [pscustomobject]@{ Name = [string]$vm.Name; Id = [string]$vm.Id; State = [string]$vm.State;
    IPs = $ips; GuestServices = [bool]($gsi.Count -gt 0 -and $gsi[0].Enabled) }
}
ConvertTo-Json -InputObject @($list) -Compress -Depth 4
"""


def encode_powershell(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def powershell_argv(script: str) -> list[str]:
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-EncodedCommand", encode_powershell(script)]


def parse_hyperv_json(text: str) -> list[dict]:
    """The VM objects of the probe's JSON (one object or a list; a leading BOM or noise tolerated)."""
    start = min([i for i in (text.find("["), text.find("{")) if i >= 0], default=-1)
    if start < 0:
        return []
    try:
        data = json.JSONDecoder().raw_decode(text[start:])[0]
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []


def probe_hyperv(host: HostExec, cancel: threading.Event | None = None) -> ProbeReport:
    report = ProbeReport(HYPERV, host.label)
    if not host.windows:
        report.missing = True
        report.loud = True
        report.problem = tr("Hyper-V is only searched on a Windows computer")
        return report
    out = host.run(powershell_argv(_HYPERV_SCRIPT), timeout=25.0, cancel=cancel)
    report.missing = out.missing
    report.problem = _problem(out, "PowerShell")
    if report.problem:
        low = out.err.lower()
        if "not recognized" in low or "get-vm" in low and "term" in low:
            report.missing = True
            report.problem = tr("Hyper-V is not installed (or axross runs without administrator rights)")
        return report
    for item in parse_hyperv_json(out.text)[:MAX_VMS]:
        name = clean(item.get("Name", ""))
        uuid = str(item.get("Id", "")).lower()
        if not name or not _UUID.fullmatch(uuid):
            continue
        ips = item.get("IPs") or []
        # Get-VM says nothing about the guest's system; a VM's name says nothing either.
        vm = VmRecord(HYPERV, host.label, name, uuid,
                      ips=clean_ips(ips if isinstance(ips, list) else [ips]),
                      state=clean(item.get("State", "Running"), 30) or "Running")
        vm.tools = TOOLS_OK if item.get("GuestServices") else TOOLS_UNKNOWN
        vm.capabilities = [CAP_SNAPSHOT, CAP_GUEST_EXEC, CAP_GUEST_COPY]
        report.vms.append(vm)
    return report


# ---------------------------------------------------------------------------------------------
# All of them
# ---------------------------------------------------------------------------------------------

PROBES: dict[str, Callable[..., ProbeReport]] = {
    VIRTUALBOX: probe_virtualbox,
    VMWARE: probe_vmware,
    LIBVIRT: probe_libvirt,
    HYPERV: probe_hyperv,
}


def discover_host(host: HostExec, *, hypervisors=None, cancel: threading.Event | None = None) -> list[ProbeReport]:
    """Run the probes of *hypervisors* (default all) on *host*, side by side (a hung tool does not
    hold the others up), and return one report each."""
    names = [h for h in (hypervisors or PROBES) if h in PROBES]
    reports: dict[str, ProbeReport] = {}

    def one(name: str) -> ProbeReport:
        try:
            return PROBES[name](host, cancel)
        except VmCancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - one broken probe must not hide the others
            log.warning("VM probe %s on %s failed: %s", name, host.label, type(exc).__name__)
            return ProbeReport(name, host.label, problem=clean(f"{type(exc).__name__}: {exc}", 160))

    with concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="vm-probe") as pool:
        futures = {pool.submit(one, n): n for n in names}
        for future in concurrent.futures.as_completed(futures):
            reports[futures[future]] = future.result()
    return [reports[n] for n in names]


def discover_all(hosts, *, hypervisors=None, cancel: threading.Event | None = None) -> list[ProbeReport]:
    """:func:`discover_host` for each of *hosts*, hosts side by side."""
    hosts = list(hosts)
    results: list[list[ProbeReport]] = [[] for _ in hosts]

    def run(index: int) -> None:
        results[index] = discover_host(hosts[index], hypervisors=hypervisors, cancel=cancel)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(4, len(hosts))),
                                               thread_name_prefix="vm-host") as pool:
        for future in [pool.submit(run, i) for i in range(len(hosts))]:
            future.result()
    return [report for reports in results for report in reports]


def all_vms(reports) -> list[VmRecord]:
    return [vm for report in reports for vm in report.vms]
