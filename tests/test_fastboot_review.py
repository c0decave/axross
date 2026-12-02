"""The release review of 0.15.186 (fastboot, the Android Devices window):
each finding held by a test against the fake platform tools, which now
model two phones with one serial, a replug and a change of mode
(tests/fake_platform_tools.py).

* H1 - two phones in fastboot with one serial are refused (``-s`` would
  reach whichever fastboot finds first).
* H2 - after a replug or a restart into fastbootd the panel reads the
  phone again, its changes are off until then, and a change refuses a
  phone that is no longer what its question named.
* M1 - every change takes the "phones you chose from" before its
  question, with the hub's timer running.
* M5 - Stop and closing the window ask first while a change writes.
* M6 - every partition but the boot images and the system ones wants the
  typed serial (an allow-list).
* M8 - the platform adb does not start an adb server unasked.
* L7 / L9 - a change's result stays the note; an image replaced by
  another of the same size is not flashed.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")

from core import fastboot as F  # noqa: E402
from tests import fake_platform_tools as FP  # noqa: E402
from tests.test_fastboot_window import (  # noqa: E402,F401 - the fixtures
    APP,
    SERIAL,
    _pick,
    adb_list,
    asked,
    hub,
    panel_of,
    questions,
    ran,
    select_partition,
    tools,
    unlock,
    until,
    wait,
)
from ui import android_hub as H  # noqa: E402
from ui import fastboot_panel as P  # noqa: E402

pytestmark = pytest.mark.skipif(os.name != "posix", reason="the fake tools are sh scripts")
DUP = "0123456789ABCDEF"


def scanned(win, before: int | None = None) -> None:
    """One more look at the phones done."""
    count = win.scans if before is None else before
    win.refresh()
    until(lambda: win.scans > count)


# -- H1: one serial, two phones ---------------------------------------------------------------

def test_core_two_phones_with_one_serial_are_unusable_and_refused(tools):
    FP.duplicate(tools, DUP)
    devices = F.list_devices(str(tools.folder / "fastboot"))
    assert [(d.serial, d.transport, d.duplicate, d.usable) for d in devices] == [
        (DUP, "usb:1-1", True, False), (DUP, "usb:1-2", True, False)]
    phone = F.Fastboot(str(tools.folder / "fastboot"), DUP)
    with pytest.raises(F.ToolError) as caught:
        phone.ensure_unchanged((DUP, DUP))  # even with both in the snapshot
    assert caught.value.kind == "duplicate"
    with pytest.raises(F.ToolError) as caught:
        phone.ensure_unchanged({DUP})  # the old set-shaped snapshot
    assert caught.value.kind == "duplicate"
    assert tools.load()["erased"] == []


def test_the_hub_offers_neither_of_two_phones_with_one_serial(tools):
    FP.duplicate(tools, DUP)
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    try:
        win.show()
        until(lambda: win.scans >= 1)
        assert len({r.key for r in win.rows}) == len(win.rows) == 2
        assert all(r.duplicate for r in win.rows)
        assert "two phones with this serial" in win.table.item(0, 2).text()
        win.table.selectRow(0)
        page = win.stack.currentWidget()
        assert isinstance(page, H.HelpPage) and not isinstance(page, P.FastbootPanel)
        assert win.snapshot() == (DUP, DUP)
    finally:
        win.close()


def test_a_second_phone_with_the_serial_refuses_the_open_panels_change(hub, tools, asked):
    unlock(tools)
    panel = panel_of(hub)
    hub.timer.stop()  # the second phone comes between two looks
    state = tools.load()
    state["devices"]["twin"] = {"mode": "fastboot", "serial": SERIAL, "usb": "usb:1-9",
                                "vars": dict(FP.PIXEL_VARS)}
    tools.save(state)
    select_partition(panel, "misc")
    panel.wipe("erase")
    until(lambda: "two phones answer" in panel.note.text())
    assert tools.load()["erased"] == []


# -- H2: replug, restart, mode change ---------------------------------------------------------

def test_a_replugged_phone_is_read_again_and_shown(hub, tools):
    panel = panel_of(hub)
    assert panel.values["lock"].text() == "locked" and "oriole" in panel.header.text()
    FP.replug(tools, SERIAL, usb="usb:1-5", mode="fastbootd",
              vars={"product": "sake", "unlocked": "yes", "is-userspace": "yes"})
    until(lambda: panel.loaded and "sake" in panel.header.text(), 15.0)
    assert panel.values["lock"].text() == "unlocked"
    assert panel.values["mode"].text() == "fastbootd (userspace)"


def test_changes_stay_off_until_the_phone_is_read_again(hub, tools):
    panel = panel_of(hub)
    hub.timer.stop()
    tools.update(delay={"getvar": 3})
    panel.invalidate("again")
    assert not panel.loaded
    assert not any(b.isEnabled() for b in panel.change_buttons)
    select_partition(panel, "misc")
    panel.wipe("erase")
    assert "read again" in panel.note.text() and not ran(tools, "erase")
    tools.update(delay={})
    panel.refresh()
    until(lambda: panel.loaded)
    assert panel.part_buttons["erase"].isEnabled()


def test_lock_refuses_a_phone_that_is_no_longer_what_the_question_named(hub, tools, monkeypatch):
    """The review's repro: unplug the phone, plug in another with its serial -
    unlocked - while the question still says "locked"."""
    panel = panel_of(hub)
    hub.timer.stop()

    def confirm(*_a, **kw):
        assert "locked" in kw["partition"]
        FP.replug(tools, SERIAL, vars={"product": "sake", "unlocked": "yes"})
        return True

    monkeypatch.setattr(P, "confirm_danger", confirm)
    panel.lock_command("flashing", "unlock")
    until(lambda: "no longer what the question named" in panel.note.text())
    assert not ran(tools, "flashing")
    until(lambda: panel.loaded and "sake" in panel.header.text())  # and read again


def test_after_its_own_restart_into_fastbootd_the_panel_shows_fastbootd(hub, tools, asked):
    panel = panel_of(hub)
    assert panel.lock_buttons[("flashing", "unlock")].isEnabled()
    panel.reboot_target.setCurrentIndex(panel.reboot_target.findData("fastbootd"))
    panel.reboot()
    until(lambda: ran(tools, "reboot", "fastboot"))
    until(lambda: panel.loaded and panel.values["mode"].text() == "fastbootd (userspace)", 15.0)
    assert not panel.lock_buttons[("flashing", "unlock")].isEnabled()


# -- M1: the snapshot before the question, the timer running ------------------------------

def _arrives_while_asked(win, tools):
    """A confirm_danger that lets a phone arrive and the hub look again
    (as its timer does) while the question is open."""
    def confirm(*_a, **_k):
        state = tools.load()
        state["devices"]["ZY22B7XQ"] = {"mode": "fastboot", "vars": dict(FP.PIXEL_VARS,
                                                                         serialno="ZY22B7XQ")}
        tools.save(state)
        scanned(win)
        return True
    return confirm


@pytest.mark.parametrize("action", ["reboot", "set_active", "erase", "format", "unlock", "lock"])
def test_every_change_is_refused_when_the_phones_changed_during_its_question(
        hub, tools, monkeypatch, action):
    unlock(tools) if action == "lock" else None
    panel = panel_of(hub)
    assert hub.timer.isActive()
    monkeypatch.setattr(P, "confirm_danger", _arrives_while_asked(hub, tools))
    calls = len(tools.calls())
    if action == "reboot":
        panel.reboot()
    elif action == "set_active":
        panel.set_active()
    elif action in ("erase", "format"):
        select_partition(panel, "misc")
        panel.wipe(action)
    else:
        panel.lock_command("flashing", action)
    until(lambda: "changed since you chose" in panel.note.text(), 15.0)
    words = {"reboot": "reboot", "set_active": "set_active", "erase": "erase",
             "format": "format", "unlock": "flashing", "lock": "flashing"}[action]
    assert not any(call[3:4] == [words] for call in tools.calls()[calls:])
    assert SERIAL in tools.load()["devices"]


# -- M5: Stop and closing ask while a change writes ------------------------------------------

def gone(win) -> bool:
    from PyQt6 import sip

    return sip.isdeleted(win) or not win.isVisible()


def test_escape_during_a_flash_asks_and_keeps_waiting(tools, asked, tmp_path, monkeypatch,
                                                     questions):
    unlock(tools)
    hub = H.AndroidDevicesWindow(None, connections=lambda: [])
    hub.show()
    until(lambda: hub.scans >= 1)
    panel = panel_of(hub)
    img = tmp_path / "abl.img"
    img.write_bytes(b"\x7fELF" + b"\0" * 4096)
    _pick(monkeypatch, img)
    tools.update(delay={"flash": 30})
    select_partition(panel, "abl")
    panel.flash()
    until(lambda: ran(tools, "flash"))
    hub.reject()  # Escape
    APP.processEvents()
    assert len(questions.stop) == 1 and hub.isVisible() and panel.busy()
    hub.close()  # the window's [x]
    APP.processEvents()
    assert len(questions.stop) == 2 and hub.isVisible() and panel.busy()
    questions.stop_answer = True
    hub.close()
    APP.processEvents()
    assert gone(hub)


def test_a_read_still_ends_with_the_window_without_a_question(tools, questions):
    tools.update(delay={"getvar": 60})
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    win.show()
    until(lambda: win.scans >= 1)
    win.table.selectRow(0)
    until(lambda: len(tools.calls()) >= 2)
    win.close()
    APP.processEvents()
    assert questions.stop == [] and gone(win)


# -- M6: the typed serial for everything but the boot images and the system --------------

@pytest.mark.parametrize("name", [
    "bl1", "pbl", "bl2", "bl31", "tzsw", "gsa", "ldfw", "keystore", "storsec", "uefivarstore",
    "md1img", "boot_para", "logo", "uboot", "sml", "trustos", "l_modem", "l_fixnv1", "abl_b",
    "xbl", "preloader", "modem", "persist", "vbmeta", "a_name_nobody_listed"])
def test_partitions_outside_the_allow_list_want_the_serial(name):
    assert F.is_firmware(name)


@pytest.mark.parametrize("name", ["boot", "boot_a", "init_boot", "vendor_boot_b", "recovery",
                                  "dtbo", "system", "system_ext_a", "vendor_dlkm", "product"])
def test_the_boot_images_and_the_system_flash_without_it(name):
    assert not F.is_firmware(name)


def test_flashing_a_tensor_bootloader_part_asks_for_the_serial(hub, tools, asked, tmp_path,
                                                              monkeypatch):
    state = tools.load()
    state["devices"][SERIAL]["vars"].update({"unlocked": "yes", "has-slot:bl1": "yes",
                                             "partition-size:bl1_a": "0x100000",
                                             "partition-size:bl1_b": "0x100000"})
    tools.save(state)
    panel = panel_of(hub)
    img = tmp_path / "bl1.img"
    img.write_bytes(b"\0" * 8192)
    _pick(monkeypatch, img)
    select_partition(panel, "bl1")
    panel.flash()
    until(lambda: tools.load()["flashed"])
    assert asked[-1]["confirm_word"] == SERIAL


# -- M8: no adb server started unasked ------------------------------------------------------

def test_the_platform_adb_does_not_start_a_server_unasked(tools, questions, monkeypatch, asked):
    monkeypatch.setattr(H, "adb_discover", lambda: type("D", (), {
        "source": "usb", "note": "", "devices": (type("S", (), {
            "serial": "SIDE1", "state": "recovery", "model": "Pixel_6", "product": ""})(),)})())
    monkeypatch.setenv("ADB_SERVER_SOCKET", "tcp:127.0.0.1:1")  # nothing answers there
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    try:
        win.show()
        until(lambda: win.scans >= 1)
        win.table.selectRow([r.key for r in win.rows].index(("adb", "SIDE1")))
        side = win.panels[("adb", "SIDE1")]
        monkeypatch.setattr(P, "confirm_server_start", lambda parent: questions.server.append(1)
                            or False)
        side.reboot()
        assert questions.server == [1] and not side.busy()
        assert not any(c[0] == "adb" for c in tools.calls())
        monkeypatch.setattr(P, "confirm_server_start", lambda parent: questions.server.append(2)
                            or True)
        side.reboot()
        wait(side)
        assert tools.load().get("server_started") == 1
        assert ["adb", "start-server"] in tools.calls()
    finally:
        win.close()


def test_with_a_server_running_nothing_is_asked(tools, questions, monkeypatch):
    from core import adb_server

    monkeypatch.setattr(adb_server, "server_version", lambda *a, **k: 41)
    assert F.ensure_adb_server(str(tools.folder / "adb")) is False
    assert not any(c[:2] == ["adb", "start-server"] for c in tools.calls())


# -- L7 / L9 ------------------------------------------------------------------------------------

def test_a_changes_result_stays_the_note(hub, tools, asked):
    unlock(tools)
    panel = panel_of(hub)
    select_partition(panel, "misc")
    panel.wipe("erase")
    until(lambda: tools.load()["erased"] == ["misc"])
    wait(panel)
    assert "is done" in panel.note.text()


def test_an_image_replaced_by_one_of_the_same_size_is_not_flashed(hub, tools, tmp_path,
                                                                 monkeypatch):
    unlock(tools)
    panel = panel_of(hub)
    img = tmp_path / "boot.img"
    img.write_bytes(b"ANDROID!" + b"\0" * 8192)
    _pick(monkeypatch, img)

    def confirm(*_a, **_k):
        other = tmp_path / "other.img"
        other.write_bytes(b"ANDROID!" + b"\1" * 8192)
        os.replace(other, img)  # same size, another file
        return True

    monkeypatch.setattr(P, "confirm_danger", confirm)
    select_partition(panel, "boot")
    panel.flash()
    until(lambda: "image changed" in panel.note.text())
    assert tools.load()["flashed"] == {}
    time.sleep(0)
