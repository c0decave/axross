"""``axross --vms [--on HOST]``, ``--vm-connect HYPERVISOR:NAME|UUID --vm-files PATH | --vm-run COMMAND``.

No window. Prints to stdout; says what failed on stderr; exit status 0 ok, 1 failed, 2 usage.

``--on HOST`` is the name of a saved SSH connection (File > Connection Manager): the hypervisor tools
are run there through its exec channel. Without it, this computer. A password asked for - the saved
connection's, a VM's guest login - is read from the terminal without echo (or from the system keyring when
remembered), never from the command line.
"""

from __future__ import annotations

import argparse
import getpass
import logging
import sys

from core.i18n import tr
from core.security_mode import is_paranoid
from core.vm import service
from core.vm.model import clean

log = logging.getLogger(__name__)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("Virtual machines")
    group.add_argument("--vms", action="store_true",
                       help="List the running virtual machines (VirtualBox, VMware, QEMU/KVM via libvirt, Hyper-V) "
                       "on this computer; no window")
    group.add_argument("--on", metavar="HOST", action="append", default=None,
                       help="With --vms / --vm-connect: also look on the host of this saved SSH connection, "
                       "through its exec channel; repeatable (this computer is always looked at)")
    group.add_argument("--vm-connect", metavar="HYPERVISOR:NAME|UUID", default=None,
                       help="Open a running VM by the ladder of docs/VM_ACCESS.md (network, temporary port "
                       "forward, guest channel) and do --vm-files or --vm-run; every change is undone on exit")
    group.add_argument("--vm-user", metavar="USER", default="", help="The guest login for --vm-connect")
    group.add_argument("--vm-files", metavar="PATH", default=None, help="With --vm-connect: list this folder of the guest")
    group.add_argument("--vm-run", metavar="COMMAND", default=None,
                       help="With --vm-connect: run this command in the guest and print its output")
    group.add_argument("--vm-format", choices=("text", "json"), default="text", help="Format of the --vms output")


def requested(args) -> bool:
    return bool(getattr(args, "vms", False) or getattr(args, "vm_connect", None))


def _connect_host(name: str, err):
    """An SSH session to the saved connection *name*; (label, session)."""
    from core.connection_manager import ConnectionManager
    from core.profiles import ProfileManager

    manager = ProfileManager()
    manager.load()
    profile = manager.get(name)
    if profile is None or profile.protocol not in ("sftp", "scp"):
        raise LookupError(f"{clean(name, 60)!r} is not a saved SSH connection")
    password = ""
    if profile.auth_type == "password":
        password = (profile.get_password() or "") if profile.store_password else ""
        if not password:
            if not sys.stdin.isatty():
                raise LookupError(f"{clean(name, 60)!r} needs a password and there is no terminal to ask on")
            password = getpass.getpass(f"Password for {profile.username}@{profile.host}: ", stream=err)

    def unknown_host(exc) -> bool:
        if not sys.stdin.isatty():
            return False
        err.write(f"The host key of {exc.host} is new ({exc.key_type} SHA256:{exc.fingerprint_sha256}).\n"
                  "Trust it? [y/N] ")
        err.flush()
        return sys.stdin.readline().strip().lower() in ("y", "yes")

    session = ConnectionManager().connect(profile, password=password, on_unknown_host=unknown_host)
    return name, session


def run(args, *, out=None, err=None, hosts=None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    if args.vm_connect and args.vm_run is not None and is_paranoid():
        print("axross: " + tr("Paranoid security mode runs no command in a virtual machine."), file=err)
        return 1
    try:
        if hosts is None:
            hosts = _hosts(args, err)
        reports = service.discover_all(hosts)
    except (LookupError, OSError) as exc:
        print(f"axross: {clean(str(exc), 300)}", file=err)
        return 1
    except KeyboardInterrupt:
        print("axross: interrupted", file=err)
        return 1
    vms = [vm for r in reports for vm in r.vms]
    if args.vm_connect:
        return _connect(args, vms, hosts, out, err)
    if args.vm_format == "json":
        print(service.to_json(reports), file=out)
        return 0
    if vms:
        print(service.table(vms), file=out)
    else:
        print("no running virtual machines found", file=out)
    for line in service.problems(reports):
        print(f"axross: {line}", file=err)
    return 0


def _hosts(args, err):
    """This computer, and the host of each saved SSH connection named by ``--on``."""
    sessions = [_connect_host(name, err) for name in (args.on or []) if name != "local"]
    return service.hosts_for(sessions)


def _connect(args, vms, hosts, out, err) -> int:
    from core.vm import access, settings
    from core.vm.guestchannel import GuestCredentials
    from core.vm.journal import Journal

    try:
        vm = service.find_vm(vms, args.vm_connect)
    except LookupError as exc:
        print(f"axross: {exc}", file=err)
        return 1
    host = next((h for h in hosts if h.label == vm.host), hosts[0])
    user = args.vm_user or settings.load(vm).get("user", "")
    creds = None
    password = ""
    try:
        password = settings.remembered_password(vm, user) or ""
        if not password and sys.stdin.isatty() and (user or vm.hypervisor != "libvirt"):
            user = user or input(f"Guest login of {clean(vm.name, 60)}: ")
            password = getpass.getpass("Password (empty: keys only): ", stream=err)
    except (EOFError, KeyboardInterrupt):
        print("axross: aborted", file=err)
        return 1
    if user:
        creds = GuestCredentials(user, password)

    def unknown(exc) -> bool:
        if not sys.stdin.isatty():
            return False
        err.write(f"The guest's SSH host key is new ({exc.key_type} SHA256:{exc.fingerprint_sha256}). Trust it? [y/N] ")
        err.flush()
        return sys.stdin.readline().strip().lower() in ("y", "yes")

    journal = Journal()
    for note in access.recover(journal):
        print(f"axross: {note}", file=err)
    opening = access.VmAccess(vm, host, creds=creds, connector=access.Connector(on_unknown_host=unknown),
                              journal=journal, progress=lambda text: print(f"axross: {text}", file=err),
                              snapshot_before_write=settings.load(vm)["snapshot_before_write"])
    try:
        result = opening.open("files")
        print(f"axross: {result.banner}", file=err)
        backend = result.backend
        if args.vm_files is not None:
            for item in sorted(backend.list_dir(args.vm_files or backend.home()), key=lambda i: (not i.is_dir, i.name)):
                print(f"{'d' if item.is_dir else '-'} {item.size:>12}  {clean(item.name, 200)}", file=out)
        if args.vm_run:
            status = _run_command(result, args.vm_run, out, err)
            if status:
                print(f"axross: the command ended with status {status}", file=err)
                return 1
        return 0
    except access.AccessError as exc:
        print(f"axross: {clean(str(exc), 600)}", file=err)
        return 1
    except OSError as exc:
        print(f"axross: {clean(str(exc), 300)}", file=err)
        return 1
    finally:
        opening.release()
        close = getattr(opening.result.backend, "close", None) if opening.result else None
        if callable(close):
            try:
                close()
            except Exception:  # noqa: BLE001 - the undo already ran
                pass


def _run_command(result, command: str, out, err) -> int:
    backend = result.backend
    if hasattr(backend, "run_command"):
        data, rc, _cwd = backend.run_command(command, None)
        out.write(data.decode("utf-8", "replace"))
        return rc
    elif hasattr(backend, "exec"):
        res = backend.exec(command)
        out.write(res.stdout.decode("utf-8", "replace"))
        err.write(res.stderr.decode("utf-8", "replace"))
        return getattr(res, "returncode", 0)
    else:
        raise OSError("this way in runs no commands")
