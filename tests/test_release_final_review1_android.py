"""Final release review 1 (Android, P2-M3 and the German catalogue).

* Building the Android Devices window looked fastboot and adb up on the GUI
  thread (shutil.which stats every PATH entry): with a hung PATH folder (a
  dead NFS or sshfs mount) opening the window took 6 s. The tools are now
  looked up in the window's first scan, on its worker, and the line at the
  top names them once that scan ends.
* A double-click on a file axross has no viewer of looked xdg-open up on
  the GUI thread the same way: now the warm-up's worker or the pane's probe
  worker does, and the answer is kept.
* German: texts whose source changed (or never reached the catalogue) are
  translated; "1 phones" / "1 lines" are singular, and long counts carry
  the thousands separator.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtWidgets import QApplication  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does
from core import fastboot as F  # noqa: E402
from core import i18n  # noqa: E402
from ui import android_hub as H  # noqa: E402

APP = QApplication.instance() or QApplication([])
#: How long the hung PATH lookup takes (each call).
HUNG_S = 3.0

pytestmark = pytest.mark.skipif(os.name != "posix", reason="the fake tools are sh scripts")


def until(check, seconds: float = 15.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        APP.processEvents()
        if check():
            APP.processEvents()
            return True
        time.sleep(0.01)
    return check()


def adb_list(*devices):
    return lambda: SimpleNamespace(source="server", note="", devices=tuple(
        SimpleNamespace(serial=s, state=st, model=m, product="") for s, st, m in devices))


@pytest.fixture
def german():
    i18n.install("de")
    yield
    i18n.install("en")


@pytest.fixture
def english():
    i18n.install("en")
    yield


@pytest.fixture
def fake_tools(tmp_path):
    """A fastboot and an adb that answer nothing (no phone)."""
    tools = {}
    for name in ("fastboot", "adb"):
        path = tmp_path / name
        path.write_text("#!/bin/sh\nexit 0\n")
        path.chmod(0o755)
        tools[name] = str(path)
    return tools


# -- P2-M3: the Android Devices window -------------------------------------------------------


def test_sad_a_hung_path_lookup_never_holds_opening_the_android_hub(monkeypatch, fake_tools,
                                                                     english):
    monkeypatch.delenv(F.FASTBOOT_ENV, raising=False)
    monkeypatch.delenv(F.ADB_ENV, raising=False)
    monkeypatch.setattr(H, "adb_discover", adb_list())
    gui = threading.current_thread()
    on_gui: list[str] = []

    def hung_which(name, *args, **kwargs):
        if threading.current_thread() is gui:
            on_gui.append(name)
        time.sleep(HUNG_S)  # a PATH folder on a dead mount
        return fake_tools.get(name)

    monkeypatch.setattr(F.shutil, "which", hung_which)
    started = time.monotonic()
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    took = time.monotonic() - started
    try:
        win.show()
        assert took < 0.2, f"opening the window took {took:.2f} s"
        assert on_gui == []
        assert until(lambda: win.scans >= 1, 2 * HUNG_S + 10)
        text = win.tools_label.text()
        assert f"fastboot: {fake_tools['fastboot']}" in text, text
        assert f"adb: {fake_tools['adb']}" in text, text
        assert win.fastboot_binary == fake_tools["fastboot"]
        assert win.adb_binary == fake_tools["adb"]
    finally:
        win.close()
        APP.processEvents()


def test_happy_one_phone_is_singular(monkeypatch, english):
    monkeypatch.setenv(F.FASTBOOT_ENV, "/nonexistent/fastboot")
    monkeypatch.setenv(F.ADB_ENV, "/nonexistent/adb")
    monkeypatch.setattr(H, "adb_discover", adb_list(("R58N", "device", "SM_G991B")))
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    try:
        win.show()
        assert until(lambda: win.scans >= 1)
        assert win.note.text().startswith("1 phone"), win.note.text()
        assert "1 phones" not in win.note.text()
    finally:
        win.close()
        APP.processEvents()


def test_happy_one_phone_in_german(monkeypatch, german):
    monkeypatch.setenv(F.FASTBOOT_ENV, "/nonexistent/fastboot")
    monkeypatch.setenv(F.ADB_ENV, "/nonexistent/adb")
    monkeypatch.setattr(H, "adb_discover", adb_list(("R58N", "device", "SM_G991B"),
                                                    ("SIDE1", "sideload", "Pixel_7")))
    win = H.AndroidDevicesWindow(None, connections=lambda: [])
    try:
        win.show()
        assert until(lambda: win.scans >= 1)
        assert win.note.text().startswith("2 Telefone"), win.note.text()
    finally:
        win.close()
        APP.processEvents()


# -- P2-M3: xdg-open on a double-click --------------------------------------------------------


def test_sad_the_xdg_open_lookup_is_not_on_the_gui_thread_on_a_double_click(tmp_path,
                                                                             monkeypatch):
    import shutil

    from core import desktop_open as DO
    from core.local_fs import LocalFS
    from ui import file_pane as FP

    # Nothing known yet (the warm-up has not run in this test).
    monkeypatch.setattr(DO, "_xdg_open", getattr(DO, "_UNKNOWN", None), raising=False)
    monkeypatch.setattr(FP, "_system_app_offered", lambda: True)
    gui = threading.current_thread()
    looked: list[bool] = []
    real_which = shutil.which

    def hung_which(name, *args, **kwargs):
        if name != "xdg-open":
            return real_which(name, *args, **kwargs)
        looked.append(threading.current_thread() is gui)
        time.sleep(1.0)  # a PATH folder on a dead mount
        return "/usr/bin/xdg-open"

    monkeypatch.setattr(shutil, "which", hung_which)
    doc = tmp_path / "letter.odt"
    doc.write_bytes(b"PK\x03\x04" + b"\0" * 64)
    pane = FP.FilePaneWidget(LocalFS())
    handed: list[str] = []
    monkeypatch.setattr(pane, "_open_in_system_app", lambda path, item: handed.append(path))
    try:
        pane.navigate(str(tmp_path))
        assert until(lambda: any(i.name == "letter.odt" for i in pane._model_items()))
        item = next(i for i in pane._model_items() if i.name == "letter.odt")
        started = time.monotonic()
        pane._open_system_default(str(doc), item)  # what the double-click's dispatch calls
        took = time.monotonic() - started
        assert until(lambda: handed, 10.0)
        assert looked and not any(looked), "xdg-open was looked up on the GUI thread"
        assert took < 0.5, took
        assert handed == [str(doc)]
        # Known now: the next double-click asks no worker.
        looked.clear()
        pane._open_system_default(str(doc), item)
        assert handed == [str(doc)] * 2 and looked == []
    finally:
        pane.deleteLater()
        APP.processEvents()


def test_happy_the_warm_up_looks_xdg_open_up(monkeypatch):
    from core import desktop_open as DO
    from ui import import_warmup as W

    monkeypatch.setattr(DO, "_xdg_open", getattr(DO, "_UNKNOWN", None), raising=False)
    monkeypatch.setattr(DO.shutil, "which",
                        lambda name, *a, **k: "/opt/x/xdg-open" if name == "xdg-open" else None)
    W.look_up_programs()
    assert DO.known_xdg_open() == (True, "/opt/x/xdg-open")


# -- the German catalogue ----------------------------------------------------------------------


def _source(relative: str) -> str:
    return (Path(__file__).resolve().parent.parent / relative).read_text(encoding="utf-8")


@pytest.mark.parametrize("text", [
    "Preview cut: only the beginning of the file is shown (at most {kib} KiB).",
    "no thread could be started for it (too many running?) – try again in a moment",
    "A/B updates",
    "Not found (a drive not mounted?)",
    "Not found (a drive not mounted?): kept in the list",
    "{count} phone",
    "{count} phones",
    "{count} line",
    "{count} lines",
    "{shown} of {count} line shown",
    "{shown} of {count} lines shown",
    "{count} matching line",
    "{count} matching lines",
])
def test_happy_the_reviewed_texts_are_german(text, german):
    assert i18n.active().known(text) is not None, f"no German for {text!r}"
    assert i18n.tr(text) != text


def test_happy_the_reviewed_texts_are_the_sources_own():
    flat = {
        "resources/extensions/markdown_preview.py":
            '"Preview cut: only the beginning of the file is shown "\n'
            '                          "(at most {kib} KiB)."',
        "ui/remote_fetch.py": '"running?) – try again in a moment"',
        "ui/android_boot.py": '"A/B updates"',
        "resources/extensions/media_player.py": "Not found (a drive not mounted?)",
    }
    for relative, snippet in flat.items():
        assert snippet in _source(relative), (relative, snippet)


def test_sad_the_old_preview_cut_key_is_gone():
    import json

    catalogue = json.loads(_source("resources/i18n/de.json"))
    assert not any(k.startswith("Preview cut: only the beginning of the file is shown (at most "
                                "{kib} KiB, and less") for k in catalogue)


def test_happy_logcat_counts_are_singular_and_grouped(german):
    from tests.test_adb_device import FakeShell
    from tests.test_android_device_window import AdbSession, rules
    from ui import android_device as D

    win = D.AndroidDeviceWindow(AdbSession(FakeShell(rules())))
    try:
        win.show()
        tab = win.logcat_tab
        win.tabs.setCurrentWidget(tab)
        until(lambda: False, 0.3)
        tab._show({"lines": ["11-22 10:00:00.000  1 1 I x: one"], "count": 1})
        assert until(lambda: tab.note.text() == "1 Zeile", 5.0), tab.note.text()
        lines = [f"11-22 10:00:00.000  1 1 I x: {n}" for n in range(1990)]
        tab._show({"lines": lines, "count": 1990})
        assert until(lambda: tab.note.text() == "1.990 Zeilen", 5.0), tab.note.text()
    finally:
        win.close()
        APP.processEvents()
