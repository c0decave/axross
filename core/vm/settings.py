"""What axross remembers about a VM, and where.

* The guest **password** only in the system keyring (core.credentials), under an entry named from the
  computer, the hypervisor, the VM's UUID and the user (``vm-guest:<host>:<hypervisor>:<uuid>:<user>``) -
  and only when the person ticked *Remember for this VM*, for VMs of this computer only. Never in a
  file, a log, a crash dump, the MCP server or scripting.
* The guest **user name** and the per-VM safety setting *Snapshot before the first write* (default off)
  in ``$XDG_CONFIG_HOME/axross/vm-access.json`` (0600). No secret is in that file.

Every keyring call may wait for the user to unlock it: call these from a worker, never from the GUI thread.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
from pathlib import Path

from core import credentials

log = logging.getLogger(__name__)

ENTRY_PREFIX = "vm-guest:"
MAX_BYTES = 1 << 20
_LOCK = threading.Lock()


def settings_path() -> Path:
    from core.xdg_dirs import base_dir

    return base_dir("XDG_CONFIG_HOME") / "axross" / "vm-access.json"


def keyring_entry(vm, user: str) -> str:
    """The keyring entry of one guest login: the computer that reported the VM, hypervisor, UUID, user."""
    place = f":{vm.place}" if vm.place else ""
    return f"{ENTRY_PREFIX}{vm.host}:{vm.hypervisor}:{vm.uuid}:{user}{place}"


def _drop_legacy(vm, user: str) -> None:
    """Remove the keyring entries axross itself made for this VM under an earlier name. They are not
    read: they do not say whose VM or which user they were for."""
    old = [f"{ENTRY_PREFIX}{vm.hypervisor}:{vm.uuid}"]
    if vm.place and user:
        old.append(f"{ENTRY_PREFIX}{vm.host}:{vm.hypervisor}:{vm.uuid}:{user}")
    for entry in old:
        if credentials.get_password(entry) is not None:
            credentials.delete_password(entry)


def _read(path: Path) -> dict:
    try:
        if path.stat().st_size > MAX_BYTES:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    vms = data.get("vms") if isinstance(data, dict) else None
    return vms if isinstance(vms, dict) else {}


def _write(path: Path, vms: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".vm-access-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "vms": vms}, handle, indent=1)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def get(vm_key: str, path: Path | None = None) -> dict:
    """{"user", "snapshot_before_write", "remembered"} of a VM (defaults when nothing is stored);
    *remembered* is the user whose password is in the keyring, or ""."""
    stored = _read(path or settings_path()).get(vm_key)
    stored = stored if isinstance(stored, dict) else {}
    return {"user": str(stored.get("user", ""))[:200], "snapshot_before_write": bool(stored.get("snapshot_before_write")),
            "remembered": str(stored.get("remembered", ""))[:200]}


def put(vm_key: str, *, path: Path | None = None, **changes) -> None:
    """Change ``user``, ``snapshot_before_write`` and / or ``remembered`` of a VM."""
    path = path or settings_path()
    with _LOCK:
        vms = _read(path)
        entry = dict(vms.get(vm_key) if isinstance(vms.get(vm_key), dict) else {})
        if "user" in changes:
            entry["user"] = str(changes["user"])[:200]
        if "remembered" in changes:
            who = str(changes["remembered"])[:200]
            entry["remembered"] = who
            known = entry.get("remembered_users")
            known = [u for u in known if u != who] if isinstance(known, list) else []
            entry["remembered_users"] = [*known, who][-50:] if who else []
        if "snapshot_before_write" in changes:
            entry["snapshot_before_write"] = bool(changes["snapshot_before_write"])
        vms[vm_key] = entry
        if len(vms) > 2000:
            vms = dict(list(vms.items())[-2000:])
        _write(path, vms)


def remembered_password(vm, user: str) -> str | None:
    """The stored password of *user* in *vm*. Never one for another computer's VM: what such a
    computer says about a VM (its UUID, its address) must not choose which password is sent where."""
    if vm.host != "local" or not user:
        return None
    _drop_legacy(vm, user)
    return credentials.get_password(keyring_entry(vm, user))


def remember_password(vm, user: str, password: str) -> bool:
    if vm.host != "local" or not user:
        return False
    _drop_legacy(vm, user)
    return credentials.store_password(keyring_entry(vm, user), password)


def forget_password(vm, user: str) -> bool:
    _drop_legacy(vm, user)
    return credentials.delete_password(keyring_entry(vm, user))


def forget_all(vm, *, path: Path | None = None) -> bool:
    """Forget the password of every user remembered for *vm*; False when the keyring refused one."""
    stored = _read(path or settings_path()).get(vm.key)
    stored = stored if isinstance(stored, dict) else {}
    known = stored.get("remembered_users")
    users = [str(u)[:200] for u in [*(known if isinstance(known, list) else []), stored.get("remembered")] if u]
    done = True
    for user in dict.fromkeys(users):
        if not forget_password(vm, user):
            done = False
    if done:
        put(vm.key, path=path, remembered="")
    return done


def load(vm, *, path: Path | None = None) -> dict:
    """:func:`get` for *vm*. A safety setting saved under the earlier key still holds (the user name and
    passwords saved there are not taken over)."""
    path = path or settings_path()
    stored = get(vm.key, path=path)
    vms = _read(path)
    old = vms.get(f"{vm.hypervisor}:{vm.uuid}")
    if vm.key not in vms and isinstance(old, dict):
        stored["snapshot_before_write"] = bool(old.get("snapshot_before_write"))
    return stored
