"""Recorded outputs of the hypervisor tools, as the documentation and the projects' own tests show
them: VirtualBox 7.0 / 7.1 (``VBoxManage``), VMware Workstation 17 / Fusion 13 (``vmrun``),
libvirt 9 - 11 (``virsh``), Hyper-V (``ConvertTo-Json`` of the probe script)."""
import json

U_UBUNTU = "5f0c3d4a-1b2c-4d5e-8f90-a1b2c3d4e5f6"
U_WIN = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
U_EVIL1 = "11111111-aaaa-4bbb-8ccc-222222222222"
U_EVIL2 = "33333333-aaaa-4bbb-8ccc-444444444444"
U_EVIL3 = "55555555-aaaa-4bbb-8ccc-666666666666"


def _info(name, uuid, ostype, nic1, extra=""):
    return f'''name="{name}"
groups="/"
ostype="{ostype}"
UUID="{uuid}"
CfgFile="~/VirtualBox VMs/{name}/{name}.vbox"
SnapFldr="~/VirtualBox VMs/{name}/Snapshots"
LogFldr="~/VirtualBox VMs/{name}/Logs"
hardwareuuid="{uuid}"
memory=4096
vram=16
cpus=2
VMState="running"
VMStateChangeTime="2024-01-12T10:00:00.000000000"
GuestAdditionsRunLevel=2
GuestAdditionsVersion="7.0.14 r161095"
GuestAdditionsFacilities="VirtualBox Base Driver=Active"
nic1="{nic1}"
nictype1="82540EM"
macaddress1="080027A1B2C3"
cableconnected1="on"
nic2="none"
nic3="none"
nic4="none"
{extra}'''


def _props(product, release, ips, version="7.0.14"):
    lines = ["Name: /VirtualBox/HostInfo/GUI/LanguageID, value: en_US, timestamp: 1705053600000000000, flags: ",
             f"Name: /VirtualBox/GuestInfo/OS/Product, value: {product}, timestamp: 1705053601000000000, flags: ",
             f"Name: /VirtualBox/GuestInfo/OS/Release, value: {release}, timestamp: 1705053601000000000, flags: ",
             "Name: /VirtualBox/GuestInfo/OS/ServicePack, value: , timestamp: 1705053601000000000, flags: ",
             f"Name: /VirtualBox/GuestAdd/Version, value: {version}, timestamp: 1705053601000000000, flags: "]
    for i, ip in enumerate(ips):
        lines.append(f"Name: /VirtualBox/GuestInfo/Net/{i}/V4/IP, value: {ip}, timestamp: 1705053602000000000, flags: ")
        lines.append(f"Name: /VirtualBox/GuestInfo/Net/{i}/V4/Broadcast, value: 10.0.2.255, timestamp: 1705053602000000000, flags: ")
    lines.append(f"Name: /VirtualBox/GuestInfo/Net/Count, value: {len(ips)}, timestamp: 1705053602000000000, flags: ")
    return "\n".join(lines) + "\n"


VBOX70 = {
    "list": f'"Ubuntu 22.04 LTS" {{{U_UBUNTU}}}\n"Win11 Test" {{{U_WIN}}}\n',
    "info": {
        U_UBUNTU: _info("Ubuntu 22.04 LTS", U_UBUNTU, "Ubuntu_64", "nat",
                        'Forwarding(0)="ssh,tcp,,2222,,22"\n'),
        U_WIN: _info("Win11 Test", U_WIN, "Windows11_64", "bridged", 'bridgeadapter1="eth0"\n'),
    },
    "props": {
        U_UBUNTU: _props("Linux", "5.15.0-91-generic", ["10.0.2.15"]),
        U_WIN: _props("Windows 11 Pro", "10.0.22631", ["192.168.1.44"]),
    },
}
# 7.1: the same formats; the guest additions string moved on.
VBOX71 = json.loads(json.dumps(VBOX70).replace("7.0.14", "7.1.4").replace("r161095", "r165100"))

_HOSTILE_NAMES = {
    U_EVIL1: 'evil "quoted" {not-a-uuid} name',
    U_EVIL2: "\x1b[31mred\x1b[0m\x1b]0;owned\x07 vm \u202egnp.exe",
    U_EVIL3: "ünïcödé テスト VM",
}
VBOX_HOSTILE = {
    "list": "".join(f'"{n}" {{{u}}}\n' for u, n in _HOSTILE_NAMES.items())
            + "garbage line that is not a vm\n"
            + '"split name\nsecond line" {77777777-aaaa-4bbb-8ccc-888888888888}\n',
    "info": {u: _info(n.replace("\n", " "), u, "Ubuntu_64", "nat") for u, n in _HOSTILE_NAMES.items()},
    "props": {u: _props("Linux", "6.1", ["10.0.2.15"]) for u in _HOSTILE_NAMES},
}
VBOX_EMPTY = {"list": "", "info": {}, "props": {}}
VBOX = {"vbox70": VBOX70, "vbox71": VBOX71, "hostile": VBOX_HOSTILE, "empty": VBOX_EMPTY,
        "error": VBOX_EMPTY, "hang": VBOX_EMPTY}

# --------------------------------------------------------------------------- vmrun
def vmx(name, guest, uuid_bios):
    return f'''.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
displayName = "{name}"
guestOS = "{guest}"
uuid.bios = "{uuid_bios}"
memsize = "4096"
ethernet0.connectionType = "nat"
'''


VMRUN = {
    "ws17": {
        "types": ["ws"],
        "list": "Total running VMs: 2\n@ROOT@/vm/Ubuntu 22/Ubuntu 22.vmx\n@ROOT@/vm/Win11/Win11.vmx\n",
        "ips": {"@ROOT@/vm/Ubuntu 22/Ubuntu 22.vmx": "192.168.150.128", "@ROOT@/vm/Win11/Win11.vmx": "192.168.150.130"},
        "tools": {"@ROOT@/vm/Ubuntu 22/Ubuntu 22.vmx": "running", "@ROOT@/vm/Win11/Win11.vmx": "installed"},
    },
    "fusion13": {
        "types": ["fusion"],
        "list": "Total running VMs: 1\n@ROOT@/Users/me/Virtual Machines.localized/macOS.vmwarevm/macOS.vmx\n",
        "ips": {"@ROOT@/Users/me/Virtual Machines.localized/macOS.vmwarevm/macOS.vmx": "172.16.30.5"},
        "tools": {"@ROOT@/Users/me/Virtual Machines.localized/macOS.vmwarevm/macOS.vmx": "running"},
    },
    "empty": {"types": ["ws", "fusion"], "list": "Total running VMs: 0\n", "ips": {}, "tools": {}},
    "error": {"types": [], "list": "", "ips": {}, "tools": {}},
    "hang": {"types": [], "list": "", "ips": {}, "tools": {}},
}
VMX_FILES = {
    "@ROOT@/vm/Ubuntu 22/Ubuntu 22.vmx": vmx("Ubuntu 22", "ubuntu-64", "56 4d 4e 5f 12 34 56 78-9a bc de f0 11 22 33 44"),
    "@ROOT@/vm/Win11/Win11.vmx": vmx("Win11", "windows11-64", "56 4d aa bb cc dd ee ff-00 11 22 33 44 55 66 77"),
    "@ROOT@/Users/me/Virtual Machines.localized/macOS.vmwarevm/macOS.vmx":
        vmx("macOS 14", "darwin23-64", "56 4d 01 02 03 04 05 06-07 08 09 0a 0b 0c 0d 0e"),
}

# --------------------------------------------------------------------------- virsh
DOMINFO = """Id:             3
Name:           %(name)s
UUID:           %(uuid)s
OS Type:        hvm
State:          running
CPU(s):         2
CPU time:       41.2s
Max memory:     4194304 KiB
Used memory:    4194304 KiB
Persistent:     yes
Autostart:      disable
Managed save:   no
Security model: apparmor
Security DOI:   0
Security label: libvirt-%(uuid)s (enforcing)
"""

IFADDR_TABLE = """ Name       MAC address          Protocol     Address
-------------------------------------------------------------------------------
{rows}
"""


def _ifaddr(rows):
    return IFADDR_TABLE.format(rows="\n".join(rows))


def _xml(name, uuid, nic, os_id):
    return f"""<domain type='kvm' id='3'>
  <name>{name}</name>
  <uuid>{uuid}</uuid>
  <metadata>
    <libosinfo:libosinfo xmlns:libosinfo="http://libosinfo.org/xmlns/libvirt/domain/1.0">
      <libosinfo:os id="{os_id}"/>
    </libosinfo:libosinfo>
  </metadata>
  <memory unit='KiB'>4194304</memory>
  <devices>
    <interface type='{nic}'>
      <mac address='52:54:00:aa:bb:cc'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>
"""


U_L1 = "7e4f0c8a-9b1d-4c3e-a2f5-6d7e8f9a0b1c"
U_L2 = "9a8b7c6d-5e4f-4321-bcde-0f1e2d3c4b5a"
U_L3 = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
VIRSH = {}
for _mode, _ver in (("libvirt9", 9), ("libvirt10", 10), ("libvirt11", 11)):
    VIRSH[_mode] = {"domains": {
        "qemu:///system": [
            {"uuid": U_L1, "name": "fedora-server", "agent": True,
             "xml": _xml("fedora-server", U_L1, "network", "http://fedoraproject.org/fedora/39"),
             "osinfo": {"id": "fedora", "name": "Fedora Linux", "pretty-name": "Fedora Linux 39 (Server Edition)",
                        "kernel-release": "6.5.6-300.fc39.x86_64", "version": "39"},
             "ifaddr": {"agent": _ifaddr([" lo         00:00:00:00:00:00    ipv4         127.0.0.1/8",
                                          " -          -                    ipv6         ::1/128",
                                          " enp1s0     52:54:00:aa:bb:cc    ipv4         192.168.122.45/24",
                                          " -          -                    ipv6         fe80::5054:ff:feaa:bbcc/64"]),
                        "lease": _ifaddr([" vnet3      52:54:00:aa:bb:cc    ipv4         192.168.122.45/24"]),
                        "arp": None}},
            {"uuid": U_L2, "name": "winsrv 2022", "agent": False,
             "xml": _xml("winsrv 2022", U_L2, "network", "http://microsoft.com/win/2k22"),
             "osinfo": {}, "ifaddr": {"agent": None, "lease": _ifaddr([" vnet4      52:54:00:11:22:33    ipv4         192.168.122.77/24"]),
                                      "arp": None}},
        ],
        "qemu:///session": [
            {"uuid": U_L3, "name": "user-vm", "agent": True,
             "xml": _xml("user-vm", U_L3, "user", "http://debian.org/debian/12"),
             "osinfo": {"id": "debian", "name": "Debian GNU/Linux", "pretty-name": "Debian GNU/Linux 12 (bookworm)"},
             "ifaddr": {"agent": _ifaddr([" enp0s2     52:54:00:12:34:56    ipv4         10.0.2.15/24"]),
                        "lease": None, "arp": None}},
        ]}}
VIRSH["empty"] = {"domains": {"qemu:///system": [], "qemu:///session": []}}
VIRSH["error"] = VIRSH["empty"]
VIRSH["hang"] = VIRSH["empty"]

# --------------------------------------------------------------------------- Hyper-V
HYPERV = {
    "hyperv": json.dumps([
        {"Name": "WS2022-Core", "Id": "c0ffee00-1111-4222-8333-444455556666", "State": "Running",
         "IPs": ["fe80::1234:abcd", "192.168.50.20"], "GuestServices": True},
        {"Name": 'bad "quote"\nname', "Id": "c0ffee00-1111-4222-8333-777788889999", "State": "Running",
         "IPs": [], "GuestServices": False},
    ]),
    "single": json.dumps({"Name": "OnlyOne", "Id": "c0ffee00-1111-4222-8333-000011112222", "State": "Running",
                          "IPs": ["10.1.1.5"], "GuestServices": True}),
    "bom": "\ufeff" + json.dumps([{"Name": "Bom", "Id": "c0ffee00-1111-4222-8333-aaaabbbbcccc",
                                    "State": "Running", "IPs": ["10.1.1.6"], "GuestServices": False}]),
    "empty": "[]",
}
