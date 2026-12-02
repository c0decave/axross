"""The header of an ADB pane names its phone; a right click switches it.

The user, with several Android phones connected: right-clicking the pane's
"ADB USB" header should offer a choice, and the phone chosen should then
show its files. The header said only "ADB: USB <serial>" (or "USB first"):
two phones of one model looked alike, and switching meant a new connection
in the Connection Manager.

Now the header reads ``ADB: Pixel 7 (AAAA1111) · USB`` and says
"Right-click to switch device"; its menu lists every phone (the adb server's
list here, tests/fake_adb_server.py, with two tests/fake_adbd.py phones),
the pane's own checked, one not allowed yet greyed out with the reason.
Choosing a phone connects to it by its serial and the pane shows its files
in the same folder; the old connection is given back. The list is read off
the GUI thread: a timer keeps ticking while it takes its time.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

adb = pytest.importorskip("core.adb_client")
if not adb.ADB_SHELL_AVAILABLE:  # pragma: no cover - optional dependency
    pytest.skip("adb-shell not installed", allow_module_level=True)

from PyQt6.QtCore import QEvent, QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMenu  # noqa: E402

from core.profiles import ConnectionProfile  # noqa: E402
from tests.fake_adb_server import FakeAdbServer  # noqa: E402
from tests.fake_adbd import FakeAdbd, make_device_tree  # noqa: E402
from ui import adb_pane_switch as SW  # noqa: E402

APP = QApplication.instance() or QApplication([])
A, B, C = "AAAA1111", "BBBB2222", "CCCC3333"


def _wait(condition, timeout: float = 20.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        APP.processEvents()
        if condition():
            return
        time.sleep(0.01)
    raise AssertionError("timed out")


@pytest.fixture()
def phones(tmp_path, monkeypatch):
    """Two phones of one model at a (fake) adb server, and one not allowed yet."""
    devices = []
    for serial, name in ((A, "a"), (B, "b")):
        root = tmp_path / name
        make_device_tree(str(root))
        (root / "storage/emulated/0/Download" / f"only-on-{name}.txt").write_text(name)
        devices.append(FakeAdbd(str(root)))
    server = FakeAdbServer([
        (A, "device", devices[0], "usb:1-1 product:panther model:Pixel_7 device:panther"),
        (B, "device", devices[1], "usb:1-2 product:panther model:Pixel_7 device:panther"),
        (C, "unauthorized", None, "usb:1-3"),
    ])
    for key, value in server.env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(adb, "DEFAULT_ADB_KEY_PATH", str(tmp_path / "adbkey"))
    SW.forget_list()
    yield server, devices
    SW.forget_list()
    server.stop()
    for device in devices:
        device.stop()


@pytest.fixture()
def window(phones):
    from ui.main_window import MainWindow

    win = MainWindow()
    yield win
    win.close()
    win.deleteLater()
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def _phone_pane(window, serial: str):
    profile = ConnectionProfile(name=f"Phone {serial}", protocol="adb", adb_mode="usb",
                                adb_usb_serial=serial, port=5555)
    session = window._connection_manager.connect(profile)
    pane = window._add_connected_pane(session, profile, "", "", new_pane=True)
    _wait(lambda: pane.current_path == "/sdcard" and pane._model.rowCount() > 0)
    return pane, session, profile


def _menu(pane) -> tuple[QMenu, dict]:
    menu = QMenu()
    assert SW.add_device_menu(pane, menu)
    _wait(lambda: any(A in a.text() or "AAAA11" in a.text() for a in menu.actions()))
    return menu, {a.text(): a for a in menu.actions() if a.text()}


def test_happy_the_header_names_the_phone_and_says_how_to_switch(window):
    pane, session, _profile = _phone_pane(window, A)
    text = pane._header_label.text()
    assert "Pixel 7 (AAAA1111) · USB" in text
    assert "Right-click to switch device" in pane._header_label.toolTip()
    assert session.name == f"ADB: USB {A}"  # what bookmarks and tags key on stays


def test_happy_the_header_menu_lists_every_phone_its_own_checked(window):
    pane, _session, _profile = _phone_pane(window, A)
    menu, actions = _menu(pane)
    mine = actions["Pixel 7 (AAAA1111) · USB"]
    other = actions["Pixel 7 (BBBB2222) · USB"]
    waiting = next(a for t, a in actions.items() if t.startswith("CCCC3333"))
    assert mine.isChecked() and mine.isEnabled()
    assert not other.isChecked() and other.isEnabled()
    assert not waiting.isEnabled() and "unauthorized" in waiting.toolTip()
    assert "accept the USB debugging prompt" in waiting.toolTip()
    texts = [a.text() for a in menu.actions()]
    assert "Refresh Device List" in texts and "Open in a New Pane" in texts
    menu.deleteLater()


def test_happy_choosing_a_phone_switches_the_pane_and_gives_the_old_one_back(window):
    pane, old_session, _profile = _phone_pane(window, A)
    pane.navigate_async("/sdcard/Download")
    _wait(lambda: pane.current_path == "/sdcard/Download"
          and any(it.name == "only-on-a.txt" for it in pane._model._items))
    menu, actions = _menu(pane)
    actions["Pixel 7 (BBBB2222) · USB"].trigger()
    _wait(lambda: SW.current_serial(pane.backend) == B
          and any(it.name == "only-on-b.txt" for it in pane._model._items))
    assert pane.current_path == "/sdcard/Download"  # the same folder, the other phone
    assert not any(it.name == "only-on-a.txt" for it in pane._model._items)
    assert window._pane_profiles[pane].adb_usb_serial == B
    assert "BBBB2222" in pane._header_label.text()
    _wait(lambda: not old_session.connected)  # its last reference was given back
    menu.deleteLater()


def test_happy_open_in_a_new_pane_keeps_this_one(window):
    pane, session, _profile = _phone_pane(window, A)
    before = len(window._panes)
    menu, _actions = _menu(pane)
    more = next(a.menu() for a in menu.actions() if a.text() == "Open in a New Pane")
    next(a for a in more.actions() if "BBBB2222" in a.text()).trigger()
    _wait(lambda: len(window._panes) == before + 1)
    new = window._panes[-1]
    _wait(lambda: SW.current_serial(new.backend) == B)
    assert pane.backend is session and SW.current_serial(pane.backend) == A
    menu.deleteLater()


def test_edge_the_own_phone_and_a_waiting_one_start_nothing(window):
    pane, session, _profile = _phone_pane(window, A)
    assert not SW.switch_pane(pane, SW.Phone(A, "Pixel_7"))
    assert not SW.switch_pane(pane, SW.Phone(C, state="unauthorized", usable=False))
    assert pane.backend is session


def test_edge_other_panes_keep_their_header_menu(window):
    local_pane = window._panes[0]
    menu = QMenu()
    assert not SW.add_device_menu(local_pane, menu)
    assert menu.actions() == []
    assert "Right-click to switch device" not in local_pane._header_label.toolTip()


def test_happy_the_gui_ticks_on_while_the_phones_are_listed(window, monkeypatch):
    pane, _session, _profile = _phone_pane(window, A)
    from core import adb_server

    real = adb_server.discover

    def slow(*args, **kwargs):
        time.sleep(1.0)
        return real(*args, **kwargs)

    monkeypatch.setattr(adb_server, "discover", slow)
    SW.forget_list()
    ticks: list[float] = []
    timer = QTimer()
    timer.timeout.connect(lambda: ticks.append(time.monotonic()))
    timer.start(20)
    started = time.monotonic()
    menu = QMenu()
    SW.add_device_menu(pane, menu)
    assert time.monotonic() - started < 0.3  # the menu is there at once
    assert any(a.text() == "Looking for phones…" for a in menu.actions())
    _wait(lambda: any("BBBB2222" in a.text() for a in menu.actions()), timeout=15)
    timer.stop()
    gaps = [b - a for a, b in zip(ticks, ticks[1:])]
    assert ticks and max(gaps) < 0.5, max(gaps)
    menu.deleteLater()
