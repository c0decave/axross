"""Fake Android platform tools for the tests: ``fastboot`` and ``adb`` as
one Python program that answers like the real ones (their words on
stderr, their exit statuses), installed as executables in a folder put
first on PATH (or named by AXROSS_FASTBOOT / AXROSS_ADB).

The phones are a JSON file (:class:`Tools`): their mode, their getvar
variables, what was flashed, erased, unlocked. Every call's argv goes to
``argv.log`` (one JSON list a line), so a test sees exactly what axross
ran. ``delay`` slows a command down (``{"getvar": 2.0}``) for the tests
that the window keeps running meanwhile; a ``-s SERIAL`` the fake does not
know waits as fastboot does (``< waiting for SERIAL >``).
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

#: A Pixel 6 in the bootloader, A/B, locked.
PIXEL_VARS = {
    "version": "0.4", "product": "oriole", "serialno": "1A2B3C4D", "secure": "yes",
    "unlocked": "no", "current-slot": "a", "slot-count": "2", "is-userspace": "no",
    "version-bootloader": "slider-1.2-9152140", "version-baseband": "g5123b-116954-230511-B-10112789",
    "battery-voltage": "4170", "battery-soc-ok": "yes", "off-mode-charge": "1", "variant": "SM8350 UFS",
    "has-slot:boot": "yes", "has-slot:vendor_boot": "yes", "has-slot:abl": "yes",
    "has-slot:userdata": "no", "has-slot:misc": "no",
    "partition-size:boot_a": "0x4000000", "partition-size:boot_b": "0x4000000",
    "partition-type:boot_a": "raw", "partition-type:boot_b": "raw",
    "partition-size:vendor_boot_a": "0x4000000", "partition-size:vendor_boot_b": "0x4000000",
    "partition-size:abl_a": "0x200000", "partition-size:abl_b": "0x200000",
    "partition-size:userdata": "0x1A00000000", "partition-type:userdata": "f2fs",
    "partition-size:misc": "0x100000", "partition-type:misc": "raw",
}


class Tools:
    """The fake's state file and its folder."""

    def __init__(self, folder: Path) -> None:
        self.folder = Path(folder)
        self.state_path = self.folder / "state.json"
        self.log_path = self.folder / "argv.log"

    def load(self) -> dict:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def save(self, state: dict) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def update(self, **changes) -> dict:
        state = self.load()
        state.update(changes)
        self.save(state)
        return state

    def sigpipe_ignored(self) -> list[bool]:
        """For each run so far: whether it started with SIGPIPE ignored."""
        path = self.folder / "sigign.log"
        if not path.exists():
            return []
        return [bool(int(line.split()[1], 16) & (1 << 12))
                for line in path.read_text().splitlines() if line.startswith("SigIgn")]

    def pids(self) -> list[int]:
        path = self.folder / "pids.log"
        return [int(x) for x in path.read_text().split()] if path.exists() else []

    def calls(self) -> list[list[str]]:
        if not self.log_path.exists():
            return []
        return [json.loads(line) for line in self.log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()]


def install(folder: Path, devices: dict | None = None, adb: dict | None = None,
            delay: dict | None = None) -> Tools:
    """``fastboot`` and ``adb`` in *folder*, with the phones *devices*
    (serial: {"mode": "fastboot"|"fastbootd", "vars": {...}}; a phone
    may name its own "serial" and "usb" path - two phones with one serial,
    :func:`duplicate` - and :func:`replug` puts another phone in a phone's
    place) and *adb*
    (serial: {"state": "sideload"|"recovery"|"device"})."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    tools = Tools(folder)
    if devices is None:
        devices = {"1A2B3C4D": {"mode": "fastboot", "vars": dict(PIXEL_VARS)}}
    tools.save({"devices": devices, "adb": adb or {}, "delay": delay or {}, "flashed": {},
                "erased": [], "formatted": [], "booted": [], "sideloaded": []})
    for name in ("fastboot", "adb"):
        exe = folder / name
        # sigign.log: the signals the program was started with ignored
        # (/proc/PID/status SigIgn) - a write cut by axross quitting is a
        # SIGPIPE unless it is ignored.
        exe.write_text(f"#!/bin/sh\n"
                       f"grep -s '^SigIgn' /proc/$$/status >> {json.dumps(str(folder / 'sigign.log'))}\n"
                       f"exec {json.dumps(sys.executable)} {json.dumps(__file__)} "
                       f"{name} {json.dumps(str(folder))} \"$@\"\n", encoding="utf-8")
        exe.chmod(0o755)
    return tools


def replug(tools: Tools, key: str, **phone) -> None:
    """The phone *key* unplugged and another one plugged in its place: its
    mode, its variables (over the Pixel's), its serial and its USB path."""
    state = tools.load()
    old = state["devices"].get(key, {})
    vars_ = dict(PIXEL_VARS)
    vars_.update(phone.pop("vars", {}))
    state["devices"][key] = {"mode": phone.pop("mode", old.get("mode", "fastboot")), "vars": vars_,
                             **phone}
    tools.save(state)


def duplicate(tools: Tools, serial: str = "0123456789ABCDEF", count: int = 2) -> None:
    """*count* phones that all answer with *serial* (cheap MediaTek and
    Unisoc phones do), on usb:1-1, usb:1-2, …"""
    state = tools.load()
    state["devices"] = {f"phone{n}": {"mode": "fastboot", "serial": serial, "usb": f"usb:1-{n}",
                                      "vars": {**PIXEL_VARS, "serialno": serial,
                                               "unlocked": "yes"}}
                        for n in range(1, count + 1)}
    tools.save(state)


def _say(*lines: str) -> None:
    for line in lines:
        sys.stderr.write(line + "\n")
    sys.stderr.flush()


def _wait(state: dict, what: str) -> None:
    seconds = float(state.get("delay", {}).get(what, 0) or 0)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        time.sleep(0.02)


def _fastboot(tools: Tools, args: list[str]) -> int:
    state = tools.load()
    if args[:1] == ["devices"]:
        _wait(state, "devices")
        for n, (key, phone) in enumerate(state["devices"].items(), 1):
            line = f"{phone.get('serial', key)}\t fastboot"
            if "-l" in args:
                line += f" {phone.get('usb', f'usb:1-{n}')}"
            print(line)
        return 0
    if args[:1] != ["-s"] or len(args) < 3:
        _say("fastboot: usage: no command")
        return 1
    serial, args = args[1], args[2:]
    # Two phones with one serial: fastboot takes whichever it finds first.
    key = next((k for k, p in state["devices"].items() if p.get("serial", k) == serial), None)
    phone = state["devices"].get(key) if key is not None else None
    if phone is None:
        _say(f"< waiting for {serial} >")
        time.sleep(60)
        return 1
    vars_ = phone["vars"]
    locked = vars_.get("unlocked") != "yes"
    command = args[0]
    if command == "getvar":
        _wait(state, "getvar")
        if args[1:] == ["all"]:
            _say(*(f"(bootloader) {k}:{v}" for k, v in vars_.items()), "all:",
                 "Finished. Total time: 0.012s")
            return 0
        name = args[1]
        if name in vars_:
            _say(f"{name}: {vars_[name]}", "Finished. Total time: 0.001s")
            return 0
        _say(f"getvar:{name} FAILED (remote: 'GetVar Variable Not found')",
             "Finished. Total time: 0.001s")
        return 1
    if command == "reboot":
        target = args[1] if len(args) > 1 else "system"
        if target == "edl" and "edl" not in phone.get("supports", []):
            _say("Rebooting into edl", "FAILED (remote: 'Unknown reboot target')",
                 "fastboot: error: Command failed")
            return 1
        _say(f"Rebooting into {target}" if target != "system" else "Rebooting", "OKAY [  0.001s]",
             "Finished. Total time: 0.051s")
        if target == "fastboot":
            vars_["is-userspace"] = "yes"
        elif target == "bootloader":
            vars_["is-userspace"] = "no"
        else:
            del state["devices"][key]
        tools.save(state)
        return 0
    if command == "set_active":
        vars_["current-slot"] = args[1]
        _say(f"Setting current slot to '{args[1]}'", "OKAY [  0.020s]", "Finished.")
        tools.save(state)
        return 0
    if command in ("flash", "boot"):
        rest = args[1:]
        slot = ""
        if rest and rest[0].startswith("--slot="):
            slot = rest[0].split("=", 1)[1]
            rest = rest[1:]
        path = rest[-1]
        part = rest[0] if command == "flash" else "boot.img"
        if not os.path.isfile(path):
            _say(f"fastboot: error: cannot load '{path}': No such file or directory")
            return 1
        size = os.path.getsize(path)
        if command == "flash" and locked:
            _say(f"Sending '{part}' ({size // 1024} KB)", "OKAY [  0.100s]", f"Writing '{part}'",
                 "FAILED (remote: 'Flashing is not allowed in Lock State')",
                 "fastboot: error: Command failed")
            return 1
        target = part if command == "boot" or vars_.get(f"has-slot:{part}") != "yes" else \
            f"{part}_{slot or vars_.get('current-slot', 'a')}"
        _say(f"Sending '{target}' ({size // 1024} KB)")
        _wait(state, command)
        _say("OKAY [  0.300s]")
        if command == "boot":
            _say("Booting", "OKAY [  0.050s]", "Finished. Total time: 0.400s")
            state["booted"].append(os.path.basename(path))
            del state["devices"][key]
        else:
            _say(f"Writing '{target}'", "OKAY [  0.200s]", "Finished. Total time: 0.600s")
            state["flashed"][target] = size
        tools.save(state)
        return 0
    if command in ("erase", "format"):
        if locked:
            _say(f"Erasing '{args[1]}'", "FAILED (remote: 'Erase is not allowed in Lock State')")
            return 1
        _wait(state, command)
        _say(f"Erasing '{args[1]}'", "OKAY [  0.100s]", "Finished.")
        state["erased" if command == "erase" else "formatted"].append(args[1])
        tools.save(state)
        return 0
    if command in ("flashing", "oem"):
        sub = args[1]
        if sub == "get_unlock_ability":
            _say(f"(bootloader) get_unlock_ability: {phone.get('ability', '1')}", "OKAY", "Finished.")
            return 0
        if sub == "device-info":
            _say(f"(bootloader) Device unlocked: {'false' if locked else 'true'}", "OKAY", "Finished.")
            return 0
        if sub in ("unlock", "unlock_critical"):
            if phone.get("ability", "1") == "0":
                _say("FAILED (remote: 'Flashing Unlock is not allowed')",
                     "fastboot: error: Command failed")
                return 1
            _wait(state, "unlock")
            vars_["unlocked"] = "yes"
        elif sub in ("lock", "lock_critical"):
            _wait(state, "unlock")
            vars_["unlocked"] = "no"
        phone.setdefault("lock_log", []).append(f"{command} {sub}")
        _say("OKAY [  1.000s]", "Finished. Total time: 1.000s")
        tools.save(state)
        return 0
    _say(f"fastboot: usage: unknown command {command}")
    return 1


def _adb(tools: Tools, args: list[str]) -> int:
    state = tools.load()
    if args[:1] == ["start-server"]:
        state["server_started"] = state.get("server_started", 0) + 1
        tools.save(state)
        _say("* daemon not running; starting now at tcp:5037", "* daemon started successfully")
        return 0
    if args[:1] == ["devices"]:
        print("List of devices attached")
        for serial, phone in state["adb"].items():
            print(f"{serial}\t{phone['state']}")
        return 0
    if args[:1] != ["-s"] or len(args) < 3:
        _say("adb: usage")
        return 1
    serial, args = args[1], args[2:]
    phone = state["adb"].get(serial)
    if phone is None:
        _say(f"adb: device '{serial}' not found")
        return 1
    if args[0] == "sideload":
        if phone["state"] != "sideload":
            _say("adb: sideload connection failed: closed",
                 "adb: trying pre-KitKat sideload method...", "adb: pre-KitKat sideload connection failed: closed")
            return 1
        path = args[1]
        for percent in range(0, 101, 10):
            sys.stdout.write(f"serving: '{os.path.basename(path)}'  (~{percent}%)    \r")
            sys.stdout.flush()
            _wait(state, "sideload")
        sys.stdout.write("\nTotal xfer: 1.00x\n")
        state["sideloaded"].append(os.path.basename(path))
        tools.save(state)
        return 0
    if args[0] == "reboot":
        state["adb"].pop(serial)
        phone["rebooted"] = args[1] if len(args) > 1 else "system"
        tools.save(state)
        return 0
    _say("adb: unknown command")
    return 1


def main() -> int:  # pragma: no cover - runs as the fake programs
    name, folder, args = sys.argv[1], Path(sys.argv[2]), sys.argv[3:]
    tools = Tools(folder)
    with open(tools.log_path, "a", encoding="utf-8") as log:
        log.write(json.dumps([name, *args]) + "\n")
    with open(folder / "pids.log", "a", encoding="utf-8") as pids:
        pids.write(f"{os.getpid()}\n")
    return _fastboot(tools, args) if name == "fastboot" else _adb(tools, args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
