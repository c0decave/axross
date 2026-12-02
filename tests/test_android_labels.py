"""Two phones of one model from one production batch are told apart
(release review 0.15.186, M7): their serials share the head, so a label
shows head and tail (``3516…00AB``), two labels that would still read the
same show the full serials, and every entry's tooltip has the full serial
- in the pane header, its device switch menu and Install on ▸.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtWidgets import QApplication, QMenu  # noqa: E402

from ui import adb_pane_switch as S  # noqa: E402
from ui import apk_install as I  # noqa: E402

APP = QApplication.instance() or QApplication([])
ONE, TWO = "35161FDH2000AB", "35161FDH2000CD"


def test_a_long_serial_shows_head_and_tail():
    assert S.short_serial(ONE) == "3516…00AB" and S.short_serial("AAAA1111") == "AAAA1111"
    assert S.phone_label("Pixel_8", ONE, "USB") != S.phone_label("Pixel_8", TWO, "USB")
    assert S.phone_label("Pixel_8", ONE, "USB", full=True) == f"Pixel 8 ({ONE}) · USB"


def test_labels_that_still_read_the_same_get_the_full_serial():
    rows = [S.Phone("35161FDH1111AB", "Pixel_8"), S.Phone("35161FDH2111AB", "Pixel_8"),
            S.Phone("R58N", "SM_G991B")]
    names = S.labels(rows)
    assert names["35161FDH1111AB"] == "Pixel 8 (35161FDH1111AB) · USB"
    assert names["35161FDH2111AB"] == "Pixel 8 (35161FDH2111AB) · USB"
    assert names["R58N"] == "SM G991B (R58N) · USB"
    assert len(set(names.values())) == 3


def test_the_header_names_tell_them_apart():
    shown = {S.phone_label("Pixel_8", serial, "USB") for serial in (ONE, TWO)}
    assert len(shown) == 2


def test_the_switch_menu_tells_them_apart_and_shows_the_full_serial():
    pane = SimpleNamespace(backend=SimpleNamespace(_usb=True, _usb_serial=ONE))
    menu = QMenu()
    device = S.DeviceMenu.__new__(S.DeviceMenu)
    device.pane, device.menu, device.actions = pane, menu, []
    device.more = menu.addMenu("more")
    S.DeviceMenu._fill(device, [S.Phone(ONE, "Pixel_8"), S.Phone(TWO, "Pixel_8"),
                                S.Phone("OFF1", "Pixel_7", state="offline", usable=False,
                                        reason="offline – plug it in again")])
    entries = device.actions
    assert len({a.text() for a in entries}) == 3
    assert [a.toolTip() for a in entries] == [ONE, TWO, "OFF1 – offline – plug it in again"]


def test_install_on_tells_them_apart():
    targets = I.targets_from([S.Phone(ONE, "Pixel_8"), S.Phone(TWO, "Pixel_8")], [])
    assert len({t.label for t in targets}) == 2
    menu = QMenu()
    devices = SimpleNamespace(targets=targets, looking=False)
    I.fill_menu(menu, SimpleNamespace(), [("a.apk", "/x/a.apk")], devices)
    entries = [a for a in menu.actions() if not a.isSeparator()]
    assert [a.toolTip() for a in entries[:2]] == [ONE, TWO]
    assert entries[0].text() != entries[1].text()
