"""core.fastboot: finding the platform tools, reading what fastboot says,
checking an image before it is flashed, and running fastboot / adb against
the fake programs of tests/fake_platform_tools.py (real processes, real
argv, real exit statuses).

Every run has a deadline and ends when the phone leaves (fastboot's
``< waiting for ... >``) or the caller stops it - the time budgets below
hold the code to that.
"""

from __future__ import annotations

import os
import struct
import sys
import threading
import time
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import fastboot as F  # noqa: E402
from tests import fake_platform_tools as FP  # noqa: E402

pytestmark = pytest.mark.skipif(os.name != "posix", reason="the fake tools are sh scripts")


@pytest.fixture()
def tools(tmp_path):
    return FP.install(tmp_path / "pt")


def fb(tools, serial="1A2B3C4D", **kw) -> F.Fastboot:
    return F.Fastboot(str(tools.folder / "fastboot"), serial, **kw)


def unlock(tools, serial="1A2B3C4D"):
    state = tools.load()
    state["devices"][serial]["vars"]["unlocked"] = "yes"
    tools.save(state)


def image(path: Path, size: int, head: bytes = b"") -> Path:
    path.write_bytes(head + b"\0" * (size - len(head)))
    return path


def sparse(path: Path, blk_sz: int, total_blks: int) -> Path:
    header = struct.pack("<IHHHHIIII", F.SPARSE_MAGIC, 1, 0, 28, 12, blk_sz, total_blks, 1, 0)
    path.write_bytes(header + b"\0" * 4096)
    return path


# -- finding the programs ----------------------------------------------------------------------

def test_find_tool_explicit_path_then_path_then_sdk(tmp_path):
    exe = tmp_path / "bin" / "fastboot"
    exe.parent.mkdir()
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    assert F.find_tool("fastboot", {"AXROSS_FASTBOOT": str(exe), "PATH": ""}) == str(exe)
    # An explicit path that is no program: none, not a PATH fallback.
    assert F.find_tool("fastboot", {"AXROSS_FASTBOOT": str(tmp_path / "nope"),
                                    "PATH": str(exe.parent)}) is None
    assert F.find_tool("fastboot", {"PATH": str(exe.parent)}) == str(exe)
    sdk = tmp_path / "sdk" / "platform-tools"
    sdk.mkdir(parents=True)
    adb = sdk / "adb"
    adb.write_text("#!/bin/sh\n")
    adb.chmod(0o755)
    home = tmp_path / "home"
    assert F.find_tool("adb", {"PATH": "", "ANDROID_HOME": str(tmp_path / "sdk")},
                       home=str(home), platform="linux") == str(adb)
    assert F.find_tool("adb", {"PATH": "", "ANDROID_SDK_ROOT": str(tmp_path / "sdk")},
                       home=str(home), platform="linux") == str(adb)
    studio = home / "Android" / "Sdk" / "platform-tools"
    studio.mkdir(parents=True)
    (studio / "fastboot").write_text("#!/bin/sh\n")
    (studio / "fastboot").chmod(0o755)
    assert F.find_tool("fastboot", {"PATH": ""}, home=str(home), platform="linux") == \
        str(studio / "fastboot")
    assert F.find_tool("adb", {"PATH": ""}, home=str(home), platform="linux") is None
    with pytest.raises(ValueError):
        F.find_tool("sh")


def test_sdk_dirs_per_platform(tmp_path):
    win = F.sdk_dirs({"LOCALAPPDATA": r"C:\Users\a\AppData\Local"}, home=r"C:\Users\a",
                     platform="win32")
    assert any("Android" in d and d.endswith("platform-tools") for d in win)
    mac = F.sdk_dirs({}, home="/Users/a", platform="darwin")
    assert "/Users/a/Library/Android/sdk/platform-tools" in mac
    linux = F.sdk_dirs({"ANDROID_HOME": "/x"}, home="~", platform="linux")
    assert linux[0] == "/x/platform-tools" and "~/Android/Sdk/platform-tools" in linux


# -- what fastboot says --------------------------------------------------------------------------

def test_parse_devices_several_phones_and_no_permissions():
    text = ("1A2B3C4D         fastboot usb:1-1\n"
            "ZY22B7XQ\tfastboot usb:2-3\n"
            "tcp:192.168.1.5:5554 fastboot\n"
            "????????????\tno permissions (missing udev rules? user is in the plugdev group); see "
            "[http://developer.android.com/tools/device.html]\n"
            "< waiting for any device >\n"
            "bad;serial\tfastboot\n")
    devices = F.parse_devices(text)
    assert [d.serial for d in devices[:3]] == ["1A2B3C4D", "ZY22B7XQ", "tcp:192.168.1.5:5554"]
    assert devices[0].transport == "usb:1-1" and devices[0].usable
    assert devices[3].state == "no permissions" and not devices[3].usable
    assert not devices[4].usable  # a serial that may not go on a command line


def test_parse_getvar_keeps_the_partition_of_compound_keys():
    text = ("(bootloader) unlocked:no\n(bootloader) partition-size:boot_a: 0x4000000\n"
            "(bootloader) has-slot:boot:yes\n(bootloader) version-bootloader:abl-1.2:x\n"
            "(bootloader) \tcurrent-slot:b\nall:\nFinished. Total time: 0.010s\n")
    found = F.parse_getvar(text)
    assert found["unlocked"] == "no" and found["partition-size:boot_a"] == "0x4000000"
    assert found["has-slot:boot"] == "yes" and found["version-bootloader"] == "abl-1.2:x"
    assert found["current-slot"] == "b" and "all" not in found
    assert F.parse_getvar("unlocked: yes\nFinished. Total time: 0.001s\n") == {"unlocked": "yes"}
    # Control and bidi characters never reach a label.
    assert F.parse_getvar("(bootloader) product:ori\u202eole\x1b[31m\n")["product"] == "ori ole [31m"


def test_partitions_and_summary():
    parts = {p.name: p for p in F.partitions(FP.PIXEL_VARS)}
    assert parts["boot"].slotted and parts["boot"].sizes == {"boot_a": 0x4000000, "boot_b": 0x4000000}
    assert not parts["userdata"].slotted and parts["userdata"].type == "f2fs"
    s = F.summarize(FP.PIXEL_VARS)
    assert (s.product, s.unlocked, s.secure, s.current_slot, s.slot_count, s.userspace) == \
        ("oriole", False, True, "a", 2, False)
    assert s.mode == "fastboot" and F.summarize({"is-userspace": "yes"}).mode == "fastbootd"


def test_partition_names_and_firmware():
    for bad in ("-w", "../boot", "boot a", "", "x" * 65, "boot;reboot"):
        assert not F.valid_partition(bad)
    assert F.valid_partition("vendor_boot") and F.valid_partition("boot_a")
    assert F.is_firmware("abl_a") and F.is_firmware("xbl") and F.is_firmware("userdata")
    assert not F.is_firmware("boot") and not F.is_firmware("system")


# -- checking an image -----------------------------------------------------------------------------

def test_check_image_refuses_what_cannot_be_meant(tmp_path):
    boot = F.partitions(FP.PIXEL_VARS)[1]
    assert boot.name == "boot"
    assert not F.check_image(str(tmp_path / "missing.img"), "boot", boot).ok
    assert not F.check_image(str(tmp_path), "boot", boot).ok  # a folder
    assert "only 10 bytes" in F.check_image(str(image(tmp_path / "t.img", 10)), "boot",
                                            boot).problems[0]
    zipped = tmp_path / "factory.zip"
    with zipfile.ZipFile(zipped, "w") as archive:
        archive.writestr("boot.img", b"ANDROID!" + b"\0" * 2000)
    assert "zip" in F.check_image(str(zipped), "boot", boot).problems[0]
    big = image(tmp_path / "big.img", 0x4000000 + 1, b"ANDROID!")
    assert "larger than the partition" in F.check_image(str(big), "boot", boot, slot="a").problems[0]
    good = image(tmp_path / "boot.img", 4096, b"ANDROID!")
    check = F.check_image(str(good), "boot", boot, slot="b")
    assert check.ok and not check.warnings and check.kind == "boot" and check.target_size == 0x4000000
    odd = F.check_image(str(image(tmp_path / "odd.img", 4096, b"NOTBOOT")), "boot", boot)
    assert odd.ok and "boot image" in odd.warnings[0]


def test_check_image_sparse_counts_what_it_writes(tmp_path):
    misc = next(p for p in F.partitions(FP.PIXEL_VARS) if p.name == "misc")
    small = F.check_image(str(sparse(tmp_path / "a.img", 4096, 16)), "misc", misc)
    assert small.ok and small.kind == "sparse" and small.expanded == 65536
    large = F.check_image(str(sparse(tmp_path / "b.img", 4096, 1024)), "misc", misc)
    assert not large.ok and "larger" in large.problems[0]
    unknown = F.check_image(str(image(tmp_path / "c.img", 4096)), "system", None)
    assert unknown.ok and "does not say how large" in unknown.warnings[0]


def test_check_ota(tmp_path):
    ota = tmp_path / "ota.zip"
    with zipfile.ZipFile(ota, "w") as archive:
        archive.writestr("payload.bin", b"x" * 4096)
        archive.writestr("META-INF/com/android/metadata", "ota-type=AB\n")
    assert F.check_ota(str(ota)).ok and not F.check_ota(str(ota)).warnings
    other = tmp_path / "other.zip"
    with zipfile.ZipFile(other, "w") as archive:
        archive.writestr("readme.txt", "x" * 4096)
    assert F.check_ota(str(other)).ok and F.check_ota(str(other)).warnings
    assert not F.check_ota(str(image(tmp_path / "n.zip", 4096))).ok
    assert not F.check_ota(str(tmp_path / "none.zip")).ok


# -- running fastboot ------------------------------------------------------------------------------

def test_devices_and_getvar_against_the_fake(tools):
    state = tools.load()
    state["devices"]["ZY22B7XQ"] = {"mode": "fastboot", "vars": {"product": "sake", "serialno": "ZY22B7XQ"}}
    tools.save(state)
    devices = F.list_devices(str(tools.folder / "fastboot"))
    assert [d.serial for d in devices] == ["1A2B3C4D", "ZY22B7XQ"]
    assert fb(tools, "ZY22B7XQ").getvar_all()["product"] == "sake"
    assert fb(tools).getvar("unlocked") == "no"
    # Every call names its phone.
    assert all(c[1:3] == ["-s", "1A2B3C4D"] for c in tools.calls()[2:])


def test_a_locked_phone_refuses_and_the_refusal_is_the_message(tools, tmp_path):
    with pytest.raises(F.ToolError) as caught:
        fb(tools).flash("boot", str(image(tmp_path / "boot.img", 4096, b"ANDROID!")))
    assert caught.value.kind == "failed" and "Lock State" in str(caught.value)
    assert tools.load()["flashed"] == {}


def test_unlock_flash_slot_erase_reboot(tools, tmp_path):
    phone = fb(tools)
    phone.lock_command("flashing", "unlock")
    assert tools.load()["devices"]["1A2B3C4D"]["vars"]["unlocked"] == "yes"
    phone.flash("boot", str(image(tmp_path / "boot.img", 8192, b"ANDROID!")), slot="b")
    assert tools.load()["flashed"] == {"boot_b": 8192}
    assert ["fastboot", "-s", "1A2B3C4D", "flash", "--slot=b", "boot",
            str(tmp_path / "boot.img")] in tools.calls()
    phone.set_active("b")
    assert tools.load()["devices"]["1A2B3C4D"]["vars"]["current-slot"] == "b"
    phone.erase("misc")
    phone.format("userdata")
    assert tools.load()["erased"] == ["misc"] and tools.load()["formatted"] == ["userdata"]
    phone.reboot("fastbootd")
    assert phone.getvar("is-userspace") == "yes"
    with pytest.raises(F.ToolError) as caught:
        phone.reboot("edl")
    assert "Unknown reboot target" in str(caught.value)
    assert phone.unlock_ability() == "1"


def test_nothing_unchecked_goes_on_the_command_line(tools):
    with pytest.raises(F.ToolError):
        F.Fastboot(str(tools.folder / "fastboot"), "-w")
    phone = fb(tools)
    for call in (lambda: phone.erase("-w"), lambda: phone.flash("--force", "/x"),
                 lambda: phone.set_active("c"), lambda: phone.reboot("download"),
                 lambda: phone.lock_command("oem", "edl"),
                 lambda: phone.lock_command("shell", "unlock"),
                 lambda: phone.flash("boot", "/x", slot="c")):
        with pytest.raises(F.ToolError) as caught:
            call()
        assert caught.value.kind == "refused"
    assert tools.calls() == []


def test_a_phone_that_left_ends_the_call_at_once(tools):
    """fastboot waits for a phone that is not there for ever; axross ends it."""
    started = time.monotonic()
    with pytest.raises(F.ToolError) as caught:
        fb(tools, "GONE1234").getvar_all()
    assert caught.value.kind == "gone"
    assert time.monotonic() - started < 5.0


def test_ensure_unchanged_refuses_when_a_phone_came_or_left(tools):
    phone = fb(tools)
    phone.ensure_unchanged({"1A2B3C4D"})
    state = tools.load()
    state["devices"]["ZY22B7XQ"] = {"mode": "fastboot", "vars": {}}
    tools.save(state)
    with pytest.raises(F.ToolError) as caught:
        phone.ensure_unchanged({"1A2B3C4D"})
    assert caught.value.kind == "changed"
    with pytest.raises(F.ToolError) as caught:
        fb(tools, "OTHER123").ensure_unchanged({"1A2B3C4D", "ZY22B7XQ"})
    assert caught.value.kind == "changed"


def test_stop_ends_the_program_and_its_process(tools):
    tools.update(delay={"getvar": 30})
    stop = threading.Event()
    threading.Timer(0.5, stop.set).start()
    started = time.monotonic()
    with pytest.raises(F.ToolError) as caught:
        fb(tools, cancelled=stop.is_set).getvar_all()
    assert caught.value.kind == "cancelled"
    assert time.monotonic() - started < 5.0
    time.sleep(0.2)
    for pid in tools.pids():
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


def test_a_deadline_ends_a_hanging_program(tools):
    tools.update(delay={"getvar": 30})
    started = time.monotonic()
    with pytest.raises(F.ToolError) as caught:
        F.run_tool([str(tools.folder / "fastboot"), "-s", "1A2B3C4D", "getvar", "all"], timeout=0.8)
    assert caught.value.kind == "timeout" and time.monotonic() - started < 5.0


def test_output_is_capped_and_lines_are_cleaned(tmp_path):
    lines = []
    script = tmp_path / "noisy"
    script.write_text("#!/bin/sh\nprintf 'a\\033[31mb\\r'\nhead -c 300000 /dev/zero | tr '\\0' x\n")
    script.chmod(0o755)
    result = F.run_tool([str(script)], timeout=10, cap=1000, on_line=lines.append)
    assert len(result.output) == 1000 and lines[0] == "a [31mb"
    with pytest.raises(F.ToolError) as caught:
        F.run_tool([str(tmp_path / "missing")], timeout=5)
    assert caught.value.kind == "missing"


def test_flash_timeout_grows_with_the_image():
    assert F.flash_timeout(0) == 120.0
    assert F.flash_timeout(1024 ** 3) == 120.0 + 1024
    assert F.flash_timeout(10 ** 15) == 7200.0


# -- the platform tools' adb -----------------------------------------------------------------------

def test_adb_sideload_reports_progress(tmp_path):
    tools = FP.install(tmp_path / "pt", adb={"SIDE1": {"state": "sideload"}})
    ota = tmp_path / "ota.zip"
    ota.write_bytes(b"PK\x03\x04" + b"\0" * 4096)
    seen = []
    assert F.adb_sideload(str(tools.folder / "adb"), "SIDE1", str(ota),
                          on_percent=lambda p, _line: seen.append(p)) == "done"
    assert [p for p in seen if p >= 0][:3] == [0, 10, 20] and 100 in seen
    assert tools.load()["sideloaded"] == ["ota.zip"]
    F.adb_reboot(str(tools.folder / "adb"), "SIDE1", "bootloader")
    assert tools.calls()[-1] == ["adb", "-s", "SIDE1", "reboot", "bootloader"]
    with pytest.raises(F.ToolError):
        F.adb_reboot(str(tools.folder / "adb"), "SIDE1", "edl")
    with pytest.raises(F.ToolError):
        F.adb_sideload(str(tools.folder / "adb"), "-s", str(ota))


def test_adb_sideload_outside_sideload_mode_fails(tmp_path):
    tools = FP.install(tmp_path / "pt", adb={"REC1": {"state": "recovery"}})
    ota = tmp_path / "ota.zip"
    ota.write_bytes(b"PK\x03\x04" + b"\0" * 4096)
    with pytest.raises(F.ToolError) as caught:
        F.adb_sideload(str(tools.folder / "adb"), "REC1", str(ota))
    assert caught.value.kind == "failed" and "closed" in str(caught.value)
