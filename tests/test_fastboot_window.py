"""The Android Devices window (ui.android_hub), its fastboot and sideload
panels (ui.fastboot_panel), the Android Device window's Boot & Unlock tab
(ui.android_boot), the right-click Android submenu (ui.android_menu) and
the toolbar / Tools entry - offscreen, against the fake platform tools of
tests/fake_platform_tools.py.

Safety is what most of these hold: nothing changes a phone without a
confirmation naming the phone, the partition and the consequence; unlock,
lock, erase, format and a firmware flash want the serial typed; an image
that cannot be meant for the partition is refused; a change is refused
when the phones attached changed. And the GUI never waits: every command
runs on a worker (the heartbeat counts timer ticks while a slow fastboot
answers), and closing the window ends the program at once.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtCore import QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication, QDialog, QMenu, QMessageBox  # noqa: E402

from core import fastboot as F  # noqa: E402
from tests import fake_platform_tools as FP  # noqa: E402
from ui import android_hub as H  # noqa: E402
from ui import fastboot_panel as P  # noqa: E402

APP = QApplication.instance() or QApplication([])
SERIAL = "1A2B3C4D"

pytestmark = pytest.mark.skipif(os.name != "posix", reason="the fake tools are sh scripts")


def pump(seconds: float = 0.05) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.01)


def until(check, seconds: float = 10.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        APP.processEvents()
        if check():
            APP.processEvents()
            return
        time.sleep(0.01)
    raise AssertionError("never happened")


def adb_list(*devices):
    return lambda: SimpleNamespace(source="server", note="", devices=tuple(
        SimpleNamespace(serial=s, state=st, model=m, product="") for s, st, m in devices))


@pytest.fixture(autouse=True)
def questions(monkeypatch):
    """The two questions a test does not answer itself, recorded: may the
    platform adb start a server (yes), may a running change be stopped
    (no: Keep Waiting, the default)."""
    seen = SimpleNamespace(server=[], stop=[], stop_answer=False)
    monkeypatch.setattr(P, "confirm_server_start", lambda parent: seen.server.append(parent) or True,
                        raising=False)
    monkeypatch.setattr(P, "confirm_stop",
                        lambda parent: seen.stop.append(parent) or seen.stop_answer, raising=False)
    return seen


@pytest.fixture()
def tools(tmp_path, monkeypatch):
    t = FP.install(tmp_path / "pt", adb={"SIDE1": {"state": "sideload"}})
    monkeypatch.setenv("AXROSS_FASTBOOT", str(t.folder / "fastboot"))
    monkeypatch.setenv("AXROSS_ADB", str(t.folder / "adb"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))  # the change journals
    monkeypatch.setattr(H, "adb_discover", adb_list())
    return t


@pytest.fixture()
def asked(monkeypatch):
    """confirm_danger answers yes and records what it showed."""
    seen = []

    def confirm(_parent, title, action, **kw):
        seen.append({"title": title, "action": action, **kw})
        return True

    monkeypatch.setattr(P, "confirm_danger", confirm)
    return seen


@pytest.fixture()
def hub(tools):
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    win.show()
    until(lambda: win.scans >= 1)
    yield win
    win.close()
    pump()


def panel_of(hub, serial=SERIAL) -> P.FastbootPanel:
    keys = [r.key for r in hub.rows]
    hub.table.selectRow(keys.index(("fastboot", serial)))
    panel = hub.panels[("fastboot", serial)]
    until(lambda: panel.loaded and not panel.busy())
    # Read once more: the first read may have come before the test set the
    # phone up (a change refuses a phone that is not what its question showed).
    until(lambda: panel.refresh())
    until(lambda: panel.loaded and not panel.busy())
    return panel


def wait(panel) -> None:
    until(lambda: not panel.busy())


def select_partition(panel, name: str) -> None:
    panel.part_table.setCurrentCell([p.name for p in panel.parts].index(name), 0)


def unlock(tools, serial=SERIAL):
    state = tools.load()
    state["devices"][serial]["vars"]["unlocked"] = "yes"
    tools.save(state)


def ran(tools, *words) -> bool:
    return any(call[3:3 + len(words)] == list(words) for call in tools.calls())


# -- the list ------------------------------------------------------------------------------------

def test_the_window_lists_every_phone_and_reads_the_one_chosen(hub):
    assert [(r.kind, r.serial, r.state) for r in hub.rows] == [
        ("fastboot", SERIAL, "fastboot")]
    panel = panel_of(hub)
    assert panel.values["lock"].text() == "locked" and panel.values["slot"].text() == "A of 2"
    assert "oriole" in panel.header.text() and SERIAL in panel.header.text()
    assert hub.rows[0].name == "oriole"  # the product names the row once read
    assert [p.name for p in panel.parts] == ["abl", "boot", "misc", "userdata", "vendor_boot"]
    assert panel.var_table.rowCount() == len(FP.PIXEL_VARS)
    panel.var_filter.setText("slot")
    assert 0 < panel.var_table.rowCount() < len(FP.PIXEL_VARS)


def test_several_phones_each_by_its_serial(tools, monkeypatch):
    state = tools.load()
    state["devices"]["ZY22B7XQ"] = {"mode": "fastboot", "vars": {**FP.PIXEL_VARS, "product": "sake",
                                                                "serialno": "ZY22B7XQ"}}
    tools.save(state)
    monkeypatch.setattr(H, "adb_discover", adb_list(("SIDE1", "sideload", "Pixel_7"),
                                                    ("R58N", "device", "SM_G991B")))
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    try:
        win.show()
        until(lambda: win.scans >= 1)
        assert {(r.kind, r.serial) for r in win.rows} == {
            ("adb", "SIDE1"), ("adb", "R58N"), ("fastboot", SERIAL), ("fastboot", "ZY22B7XQ")}
        assert win.current_row() is None  # several: the user chooses
        assert win.stack.currentWidget() is win.help_page
        second = panel_of(win, "ZY22B7XQ")
        assert "sake" in second.header.text()
        assert all(c[1:3] == ["-s", "ZY22B7XQ"] for c in tools.calls() if "getvar" in c)
        win.table.selectRow([r.key for r in win.rows].index(("adb", "SIDE1")))
        side = win.panels[("adb", "SIDE1")]
        assert isinstance(side, P.AdbToolPanel) and side.sideload_button.isEnabled()
        win.table.selectRow([r.key for r in win.rows].index(("adb", "R58N")))
        assert win.panels[("adb", "R58N")].connect_button.isVisibleTo(win)
    finally:
        win.close()


def test_no_phone_and_no_tools_say_how(monkeypatch):
    monkeypatch.setattr(H, "adb_discover", adb_list())
    monkeypatch.setenv("AXROSS_FASTBOOT", "/nonexistent/fastboot")
    monkeypatch.setenv("AXROSS_ADB", "/nonexistent/adb")
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    try:
        win.show()
        until(lambda: win.scans >= 1)
        assert win.rows == [] and win.stack.currentWidget() is win.help_page
        assert win.help_title.text() == "No Android phone found."
        assert "USB debugging" in win.help_text.text() and "MTP" in win.help_text.text()
        assert "fastboot is not installed" in win.tools_label.text()
    finally:
        win.close()


def test_an_open_adb_connection_is_one_row_with_its_window(tools, monkeypatch):
    class AdbSession:
        _usb, _usb_serial, name = True, "R58N", "my phone"

    backend = AdbSession()
    monkeypatch.setattr(H, "adb_discover", adb_list(("R58N", "device", "SM_G991B")))
    opened = []
    monkeypatch.setattr("ui.android_device.open_for",
                        lambda b, parent=None, tab="": opened.append((b, tab)))
    win = H.AndroidDevicesWindow(None, connections=lambda: [backend],
                                 prefer=("connection", id(backend)))
    try:
        win.show()
        until(lambda: win.scans >= 1)
        assert [(r.kind, r.state) for r in win.rows if r.serial == "R58N"] == [("connection", "device")]
        page = win.stack.currentWidget()
        assert isinstance(page, H.ConnectionPage)
        page.boot_button.click()
        page.open_button.click()
        assert opened == [(backend, "boot"), (backend, "")]
    finally:
        win.close()


# -- never a frozen window -------------------------------------------------------------------------

def test_a_slow_phone_never_holds_the_window(tools):
    """fastboot answering in 1.5 s: the window opens at once and its event
    loop keeps running all the while (heartbeat)."""
    tools.update(delay={"devices": 1.5, "getvar": 1.5})
    started = time.monotonic()
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    win.show()
    try:
        assert time.monotonic() - started < 1.0
        ticks = []
        beat = QTimer()
        beat.timeout.connect(lambda: ticks.append(time.monotonic()))
        beat.start(20)
        until(lambda: win.scans >= 1)
        panel = panel_of(win)
        beat.stop()
        assert panel.loaded
        gaps = [b - a for a, b in zip(ticks, ticks[1:])]
        assert len(ticks) > 50 and max(gaps) < 0.5
    finally:
        win.close()


def test_closing_the_window_ends_a_running_command(tools):
    tools.update(delay={"getvar": 60})
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    win.show()
    until(lambda: win.scans >= 1)
    win.table.selectRow(0)
    panel = win.panels[("fastboot", SERIAL)]
    until(lambda: len(tools.calls()) >= 2)
    assert panel.busy()
    started = time.monotonic()
    win.close()
    pump(0.1)
    assert time.monotonic() - started < 1.0
    deadline = time.monotonic() + 5
    alive = list(tools.pids())
    while alive and time.monotonic() < deadline:
        alive = [p for p in alive if _alive(p)]
        time.sleep(0.05)
    assert alive == []


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:  # a zombie the reaper has not collected counts as gone
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().split()[2] != "Z"
    except OSError:
        return False


def test_stop_ends_a_slow_flash_and_says_what_it_means(hub, tools, asked, tmp_path, monkeypatch,
                                                       questions):
    unlock(tools)
    panel = panel_of(hub)
    panel.refresh()
    wait(panel)
    tools.update(delay={"flash": 30})
    img = tmp_path / "boot.img"
    img.write_bytes(b"ANDROID!" + b"\0" * 8192)
    monkeypatch.setattr(P.QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(img), "")))
    select_partition(panel, "boot")
    panel.flash()
    until(lambda: ran(tools, "flash"))
    assert panel.strip.cancel_button.isVisibleTo(panel)
    # Stop asks first while the flash writes; Keep Waiting keeps it going.
    panel.strip.cancel_button.click()
    assert len(questions.stop) == 1 and panel.busy() and not panel.job.cancelling
    questions.stop_answer = True
    panel.strip.cancel_button.click()
    wait(panel)
    assert len(questions.stop) == 2
    assert "may hold part of the image" in panel.note.text()


# -- confirmations ---------------------------------------------------------------------------------

def test_the_danger_dialog_wants_the_word_typed():
    dialog = P.DangerDialog(None, "Unlock", "Unlock?", device="oriole – serial 1A2B3C4D",
                            partition="bootloader", consequence="ERASES ALL DATA",
                            confirm_word=SERIAL, go_text="Unlock")
    try:
        assert not dialog.go.isEnabled()
        dialog.typed.setText("1A2B3C4")
        assert not dialog.go.isEnabled()
        dialog.accept()
        assert dialog.result() != QDialog.DialogCode.Accepted
        dialog.typed.setText(SERIAL)
        assert dialog.go.isEnabled()
        texts = " ".join(w.text() for w in dialog.findChildren(P.QLabel))
        assert "oriole" in texts and SERIAL in texts and "ERASES ALL DATA" in texts
        # Enter does not go ahead: Cancel is the default button.
        assert not dialog.go.isDefault()
    finally:
        dialog.deleteLater()


def test_unlock_asks_with_the_serial_and_wipes_only_after_the_yes(hub, tools, asked, monkeypatch):
    panel = panel_of(hub)
    monkeypatch.setattr(P, "confirm_danger", lambda *a, **k: asked.append(k) or False)
    panel.lock_command("flashing", "unlock")
    wait(panel)
    assert not ran(tools, "flashing") and asked[-1]["confirm_word"] == SERIAL
    assert "ERASES ALL DATA" in asked[-1]["consequence"]
    assert "locked" in asked[-1]["partition"]  # the state now
    assert "oriole" in asked[-1]["device"] and SERIAL in asked[-1]["device"]
    monkeypatch.setattr(P, "confirm_danger", lambda *a, **k: asked.append(k) or True)
    panel.lock_command("flashing", "unlock")
    until(lambda: ran(tools, "flashing", "unlock"))
    until(lambda: panel.values["lock"].text() == "unlocked")
    assert not panel.lock_buttons[("flashing", "unlock")].isEnabled()
    assert panel.lock_buttons[("flashing", "lock")].isEnabled()


def test_lock_names_the_brick_risk(hub, tools, asked):
    unlock(tools)
    panel = panel_of(hub)
    panel.lock_command("oem", "lock")
    until(lambda: ran(tools, "oem", "lock"))
    assert asked[-1]["confirm_word"] == SERIAL
    assert "original" in asked[-1]["consequence"] and "ERASES ALL DATA" in asked[-1]["consequence"]


def test_unlock_ability_is_read_without_asking(hub, tools, asked):
    panel = panel_of(hub)
    panel.ability_button.click()
    wait(panel)
    assert asked == [] and "Unlock ability: 1" in panel.note.text()


def test_fastbootd_has_no_lock_commands(hub, tools):
    state = tools.load()
    state["devices"][SERIAL]["vars"]["is-userspace"] = "yes"
    tools.save(state)
    panel = panel_of(hub)
    assert panel.values["mode"].text() == "fastbootd (userspace)"
    assert not any(b.isEnabled() for b in panel.lock_buttons.values())
    assert "fastbootd" in panel.lock_buttons[("flashing", "unlock")].toolTip()


# -- flashing --------------------------------------------------------------------------------------

def _pick(monkeypatch, path):
    monkeypatch.setattr(P.QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(path), "")))


def test_flash_a_boot_image_into_the_chosen_slot(hub, tools, asked, tmp_path, monkeypatch):
    unlock(tools)
    panel = panel_of(hub)
    img = tmp_path / "magisk_patched.img"
    img.write_bytes(b"ANDROID!" + b"\0" * 8192)
    _pick(monkeypatch, img)
    select_partition(panel, "boot")
    panel.flash_slot.setCurrentIndex(panel.flash_slot.findData("b"))
    panel.flash()
    until(lambda: tools.load()["flashed"] == {"boot_b": 8200})
    [question] = asked
    assert question["partition"] == "boot – slot B" and question["confirm_word"] == ""
    assert "magisk_patched.img" in question["file"] and "oriole" in question["device"]
    assert "unable to start" in question["consequence"]


def test_a_firmware_partition_wants_the_serial(hub, tools, asked, tmp_path, monkeypatch):
    unlock(tools)
    panel = panel_of(hub)
    img = tmp_path / "abl.img"
    img.write_bytes(b"\x7fELF" + b"\0" * 4096)
    _pick(monkeypatch, img)
    select_partition(panel, "abl")
    panel.flash()
    until(lambda: tools.load()["flashed"])
    assert asked[0]["confirm_word"] == SERIAL and "hard brick" in asked[0]["consequence"]


def test_an_image_that_cannot_fit_is_refused_before_any_question(hub, tools, asked, tmp_path,
                                                                 monkeypatch):
    unlock(tools)
    panel = panel_of(hub)
    shown = []
    monkeypatch.setattr(P.QMessageBox, "exec", lambda self: shown.append(self.text()) or 0)
    big = tmp_path / "big.img"
    big.write_bytes(b"\0" * (0x100000 + 1))
    _pick(monkeypatch, big)
    select_partition(panel, "misc")
    panel.flash()
    until(lambda: shown)
    assert "larger than the partition" in shown[0] and asked == []
    assert not ran(tools, "flash")


def test_a_changed_phone_list_refuses_the_flash(hub, tools, asked, tmp_path, monkeypatch):
    unlock(tools)
    panel = panel_of(hub)
    # (the hub's timer keeps looking meanwhile: the snapshot is the one
    # taken before the question)
    img = tmp_path / "boot.img"
    img.write_bytes(b"ANDROID!" + b"\0" * 8192)
    _pick(monkeypatch, img)
    select_partition(panel, "boot")
    # A second phone comes while the user confirms.
    def confirm(*_a, **_k):
        state = tools.load()
        state["devices"]["ZY22B7XQ"] = {"mode": "fastboot", "vars": {}}
        tools.save(state)
        return True

    monkeypatch.setattr(P, "confirm_danger", confirm)
    panel.flash()
    until(lambda: "changed" in panel.note.text())
    wait(panel)
    assert tools.load()["flashed"] == {} and not ran(tools, "flash")


def test_erase_and_format_always_want_the_serial(hub, tools, asked):
    unlock(tools)
    panel = panel_of(hub)
    select_partition(panel, "userdata")
    panel.wipe("format")
    until(lambda: tools.load()["formatted"] == ["userdata"])
    wait(panel)
    assert asked[-1]["confirm_word"] == SERIAL and "wipes the phone's data" in asked[-1]["consequence"]
    select_partition(panel, "misc")
    panel.wipe("erase")
    until(lambda: tools.load()["erased"] == ["misc"])
    wait(panel)
    assert asked[-1]["confirm_word"] == SERIAL
    select_partition(panel, "boot")
    panel.flash_slot.setCurrentIndex(panel.flash_slot.findData("all"))
    panel.wipe("erase")
    assert "one slot" in panel.note.text() and len(asked) == 2


def test_set_active_and_reboot(hub, tools, asked):
    panel = panel_of(hub)
    assert panel.slot_choice.currentData() == "b"  # the other slot is offered
    panel.set_active()
    until(lambda: tools.load()["devices"][SERIAL]["vars"]["current-slot"] == "b")
    assert "slot B" in asked[-1]["consequence"]
    wait(panel)
    panel.reboot_target.setCurrentIndex(panel.reboot_target.findData("recovery"))
    panel.reboot()
    until(lambda: SERIAL not in tools.load()["devices"])
    until(lambda: not panel.present)  # the list follows (refresh_soon)


def test_boot_image_once(hub, tools, asked, tmp_path, monkeypatch):
    unlock(tools)
    panel = panel_of(hub)
    img = tmp_path / "twrp.img"
    img.write_bytes(b"ANDROID!" + b"\0" * 8192)
    _pick(monkeypatch, img)
    panel.boot_image()
    until(lambda: tools.load()["booted"] == ["twrp.img"])
    assert "without writing it" in asked[-1]["consequence"]


def test_paranoid_mode_turns_every_change_off(tools, monkeypatch):
    from core import security_mode

    monkeypatch.setattr(security_mode, "_CURRENT", security_mode.PARANOID)
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    try:
        win.show()
        until(lambda: win.scans >= 1)
        panel = panel_of(win)
        assert not any(b.isEnabled() for b in panel.change_buttons)
        assert panel.ability_button.isEnabled() and panel.refresh_button.isEnabled()
        infos = []
        monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a: infos.append(a)))
        assert P.confirm_danger(None, "Erase", "Erase?", device="x", consequence="y") is False
        select_partition(panel, "misc")
        panel.wipe("erase")
        assert infos and not ran(tools, "erase")
    finally:
        win.close()


# -- sideload --------------------------------------------------------------------------------------

def test_sideload_with_progress(tools, asked, tmp_path, monkeypatch):
    import zipfile

    monkeypatch.setattr(H, "adb_discover", adb_list(("SIDE1", "sideload", "Pixel_6")))
    ota = tmp_path / "lineage.zip"
    with zipfile.ZipFile(ota, "w") as archive:
        archive.writestr("payload.bin", os.urandom(4096))
    _pick(monkeypatch, ota)
    tools.update(delay={"sideload": 0.1})
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    try:
        win.show()
        until(lambda: win.scans >= 1)
        win.table.selectRow([r.key for r in win.rows].index(("adb", "SIDE1")))
        side = win.panels[("adb", "SIDE1")]
        shown = []
        side.progress.valueChanged.connect(shown.append)
        side.sideload()
        until(lambda: tools.load()["sideloaded"] == ["lineage.zip"])
        wait(side)
        assert "Pixel 6" in asked[-1]["device"] and "SIDE1" in asked[-1]["device"]
        assert shown and max(shown) >= 50
        assert "Recovery shows" in side.note.text()
    finally:
        win.close()


# -- reaching it -----------------------------------------------------------------------------------

@pytest.fixture()
def main_window(tmp_path, tools):
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    win.show()
    win._active_pane.navigate(str(tmp_path))
    pump()
    yield win
    win._quit_with_transfers = True
    win.close()
    win.deleteLater()
    pump(0.3)


def test_the_toolbar_button_is_the_tools_entry_with_its_shortcut(main_window, monkeypatch):
    from ui.toolbar_order import TOOL_ID_PROPERTY

    action = main_window._android_devices_action
    tools_menu = next(a.menu() for a in main_window.menuBar().actions()
                      if a.menu() is not None and a.menu().objectName() == "axToolsMenu")
    assert action in tools_menu.actions()
    assert action.shortcut().toString() == "Ctrl+Alt+A"
    buttons = [a for bar in (main_window._main_toolbar, main_window._tools_toolbar)
               for a in bar.actions() if a.property(TOOL_ID_PROPERTY) == "android"]
    assert buttons == [action] and not action.icon().isNull() and action.isEnabled()
    assert "Ctrl+Alt+A" in action.toolTip()
    opened = []
    monkeypatch.setattr(H, "open_hub", lambda parent=None, **kw: opened.append(parent) or "hub")
    action.trigger()
    assert opened == [main_window]  # a local pane: every phone


def test_the_pane_menu_entry_says_why_it_is_off(main_window):
    main_window._sync_android_device_action()
    action = main_window._android_device_action
    assert not action.isEnabled() and "connect one over ADB" in action.toolTip()


def test_open_for_shows_the_tab_asked_for():
    from tests.test_adb_device import FakeShell
    from tests.test_android_device_window import AdbSession, rules
    from ui import android_device as D

    backend = AdbSession(FakeShell(rules()))
    win = D.open_for(backend, None, tab="logcat")
    try:
        assert win.tabs.currentWidget() is win.logcat_tab
        assert D.open_for(backend, None, tab="boot") is win
        assert win.tabs.currentWidget() is win.boot_tab
        assert win.show_tab("nothing") is False
    finally:
        win.close()
        pump()


def _boot_rules():
    from tests.test_adb_device import getprops
    from tests.test_android_device_window import rules

    props = {"ro.boot.verifiedbootstate": "orange", "ro.boot.flash.locked": "0",
             "sys.oem_unlock_allowed": "1", "ro.boot.slot_suffix": "_b", "ro.serialno": SERIAL}
    return rules(first=[(r"^getprop ro\.boot\.verifiedbootstate; echo", getprops(props)),
                        (r"^reboot", "")])


def test_boot_tab_shows_the_lock_and_reboots_into_fastboot(monkeypatch):
    from PyQt6.QtWidgets import QMessageBox as MB

    from tests.test_adb_device import FakeShell
    from tests.test_android_device_window import AdbSession
    from ui import android_device as D

    shell = FakeShell(_boot_rules())
    win = D.AndroidDeviceWindow(AdbSession(shell))
    win.countdown_s = 0.1
    try:
        win.show()
        win.show_tab("boot")
        tab = win.boot_tab
        until(lambda: tab.loaded and not tab.job.running)
        assert tab.values["ro.boot.verifiedbootstate"].text().startswith("orange")
        assert tab.values["ro.boot.flash.locked"].text() == "unlocked"
        assert tab.values["sys.oem_unlock_allowed"].text().startswith("allowed")
        assert tab.values["ro.boot.slot_suffix"].text() == "B"
        monkeypatch.setattr(MB, "question", staticmethod(lambda *a, **k: MB.StandardButton.Yes))
        monkeypatch.setattr(D.CountdownDialog, "exec", lambda self: QDialog.DialogCode.Accepted)
        hubs = []
        monkeypatch.setattr(H, "open_hub", lambda parent=None, prefer=None: hubs.append(prefer))
        tab.select_reboot("fastboot")
        tab.reboot()
        until(lambda: hubs)
        assert "reboot fastboot" in shell.commands and hubs == [("fastboot", SERIAL)]
    finally:
        win.close()
        pump()


def test_the_right_click_android_menu(monkeypatch):
    from core.local_fs import LocalFS
    from ui import android_menu as M

    class AdbSession(LocalFS):
        def exec(self, *a, **k):
            raise OSError("no device")

    class MtpSession(LocalFS):
        pass

    def submenu(label):
        return QMenu(label)

    opened = []
    monkeypatch.setattr("ui.android_device.open_for",
                        lambda b, parent=None, tab="": opened.append(tab))
    monkeypatch.setattr(M, "messages_window_exists", lambda: False)
    pane = SimpleNamespace(_backend=AdbSession(), window=lambda: None)
    menu = M.build_menu(pane, submenu)
    commands = [a.property("axCommand") for a in menu.actions() if not a.isSeparator()]
    assert commands == ["android-info", "android-apps", "android-sms", "android-logcat",
                        "android-screenshot", "android-boot", "android-fastboot"]
    assert all(a.toolTip() for a in menu.actions() if not a.isSeparator())
    for action in menu.actions()[:5]:
        action.trigger()
    menu.actions()[6].trigger()
    assert opened == ["info", "apps", "sms", "logcat", "screenshot", "boot"]
    # With the Messages window there, its entry follows SMS.
    monkeypatch.setattr(M, "messages_window_exists", lambda: True)
    shown = []
    monkeypatch.setattr(M, "open_messages", lambda p, b: shown.append(b))
    with_messages = M.build_menu(pane, submenu)
    entries = [a for a in with_messages.actions() if not a.isSeparator()]
    assert [a.property("axCommand") for a in entries][2:4] == ["android-sms", "android-messages"]
    entries[3].trigger()
    assert shown == [pane._backend]
    mtp = M.build_menu(SimpleNamespace(_backend=MtpSession(), window=lambda: None), submenu)
    [hint] = mtp.actions()
    assert hint.property("axCommand") == "android-mtp-hint" and "USB" in hint.text()
    assert M.build_menu(SimpleNamespace(_backend=LocalFS(), window=lambda: None), submenu) is None


def test_the_phone_pane_has_the_android_submenu_on_top(monkeypatch, tmp_path):
    from core.local_fs import LocalFS
    from ui.file_pane import FilePaneWidget

    class AdbSession(LocalFS):
        def exec(self, *a, **k):
            raise OSError("no device")

    pane = FilePaneWidget(AdbSession())
    plain = FilePaneWidget(LocalFS())
    try:
        for widget in (pane, plain):
            widget.navigate(str(tmp_path))
        pump()
        top = [a.property("axCommand") for a in pane._build_context_menu().actions()]
        assert "android-menu" in top
        assert "android-menu" not in [a.property("axCommand")
                                      for a in plain._build_context_menu().actions()]
    finally:
        for widget in (pane, plain):
            widget.close()
            widget.deleteLater()
        pump()


def test_every_text_has_a_german_translation():
    import ast
    import json
    import re

    root = Path(__file__).resolve().parents[1]
    german = json.loads((root / "resources" / "i18n" / "de.json").read_text(encoding="utf-8"))
    texts = set()
    for module in ("ui/android_hub.py", "ui/fastboot_panel.py", "ui/android_boot.py",
                   "ui/android_menu.py"):
        tree = ast.parse((root / module).read_text(encoding="utf-8"))
        texts |= {node.args[0].value for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "tr"
                  and node.args and isinstance(node.args[0], ast.Constant)}
        # Labels a loop hands to tr(): the str items of the tuples of the tables.
        for node in ast.walk(tree):
            rows = [node.iter] if isinstance(node, ast.For) else (
                [node.value] if isinstance(node, ast.Assign) and getattr(
                    node.targets[0], "id", "").isupper() else [])
            for row in (r for top in rows for r in ast.walk(top) if isinstance(r, ast.Tuple)):
                for elt in row.elts[1:]:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str) \
                            and re.search(r"[A-Z][a-z]", elt.value) and not elt.value.startswith("ro."):
                        texts.add(elt.value)
    # The image checks' sentences (core.fastboot.Note) are shown through tr() too.
    tree = ast.parse((root / "core" / "fastboot.py").read_text(encoding="utf-8"))
    notes = {node.args[0].value for node in ast.walk(tree)
             if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "Note"
             and node.args and isinstance(node.args[0], ast.Constant)}
    assert len(notes) >= 10
    texts |= notes
    texts |= {"Android Device…", "Boot && Unlock",
              "Android Device: the active pane's phone, or every phone over ADB and in fastboot "
              "(Ctrl+Alt+A)",
              "The active pane is not a phone: connect one over ADB first (Tools ▸ Android Device… "
              "lists every phone)"}
    texts -= {"Partition", "File"} - set(german)  # (both are in the catalogue already)
    missing = sorted(t for t in texts if t not in german)
    assert missing == []
    du = [german[t] for t in texts if re.search(r"\b(Sie|Ihre?n?|Ihnen)\b", german[t])]
    assert du == []
