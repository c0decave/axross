"""Install on ▸ (ui.apk_install): the right-click submenu of APK files
lists the phones attached and installs on the one chosen - against the
fake adb server (tests/fake_adb_server.py) and its fake phones
(tests/fake_adbd.py), through core.adb_client.AdbSession and
core.adb_device.AndroidTools.install_app as a real install goes.

The submenu never waits for the device list (a worker looks, the menu
fills when it is there); a phone in fastboot is greyed out; with two or
more "All connected devices"; with none a greyed "No Android device
connected". An APK on another connection is fetched into a private spool
file first and removed afterwards.
"""

from __future__ import annotations

import io
import os
import re
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")
adb = pytest.importorskip("core.adb_client")
if not adb.ADB_SHELL_AVAILABLE:  # pragma: no cover - optional dependency
    pytest.skip("adb-shell not installed", allow_module_level=True)

from PyQt6.QtWidgets import QApplication, QMenu  # noqa: E402

from core.local_fs import LocalFS  # noqa: E402
from tests import fake_platform_tools as FP  # noqa: E402
from tests.fake_adb_server import FakeAdbServer  # noqa: E402
from tests.fake_adbd import FakeAdbd, make_device_tree  # noqa: E402
from ui import adb_pane_switch as S  # noqa: E402
from ui import apk_install as I  # noqa: E402

APP = QApplication.instance() or QApplication([])
APK = b"PK\x03\x04" + b"\0" * 4096
_TAG = re.compile(r"echo (__AXROSS_RC_[0-9a-f]+__) \$\?")


def until(check, seconds: float = 15.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        APP.processEvents()
        if check():
            APP.processEvents()
            return
        time.sleep(0.01)
    raise AssertionError("never happened")


def answering(answer: str = "Success"):
    """A phone's shell hook: ``pm install`` answers *answer*."""
    def hook(command: str):
        if "pm install" not in command:
            return None
        tag = _TAG.search(command)
        status = 0 if answer.startswith("Success") else 1
        return f"{answer}\n{tag.group(1)} {status}\n".encode() if tag else f"{answer}\n".encode()
    return hook


class Phone:
    def __init__(self, root: Path, answer: str = "Success") -> None:
        make_device_tree(str(root))
        self.adbd = FakeAdbd(str(root), shell_hook=answering(answer))

    @property
    def installs(self) -> list[str]:
        return [c for c in self.adbd.commands if "pm install" in c]


@pytest.fixture()
def phones(tmp_path, monkeypatch):
    """Two phones on the fake adb server, and no fastboot."""
    one, two = Phone(tmp_path / "p1"), Phone(tmp_path / "p2")
    server = FakeAdbServer([
        ("35A1B2C3", "device", one.adbd, "usb:1-1 product:shiba model:Pixel_8 device:shiba"),
        ("R58N", "device", two.adbd, "usb:1-2 product:o1s model:SM_G991B device:o1s"),
    ])
    for key, value in server.env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("AXROSS_FASTBOOT", "/nonexistent/fastboot")
    monkeypatch.setattr(I, "KEY_PATH", str(tmp_path / "adbkey"))
    monkeypatch.setattr(I, "_WATCH", None)
    S.forget_list()
    yield SimpleNamespace(one=one, two=two, server=server)
    S.forget_list()
    server.stop()
    for phone in (one, two):
        phone.adbd.stop()


@pytest.fixture()
def yes(monkeypatch):
    chosen = {"replace": True, "allow_downgrade": False}
    asked = []

    def ask(_parent, names, targets):
        asked.append((names, [t.label for t in targets]))
        return dict(chosen)

    monkeypatch.setattr(I, "ask", ask)
    return SimpleNamespace(options=chosen, asked=asked)


class Pane:
    """What the submenu needs of a file pane."""

    def __init__(self, backend, folder: Path) -> None:
        self._backend = backend
        self.folder = folder

    def _safe_item_path(self, item, warn=False):
        return str(self.folder / item.name)

    def window(self):
        return None


def item(name: str):
    return SimpleNamespace(name=name, is_dir=False)


def opened(menu: QMenu) -> list:
    """The entries once the list is read (the submenu opening)."""
    menu.aboutToShow.emit()
    until(lambda: not I.watch().looking)
    return [a for a in menu.actions() if not a.isSeparator()]


def wait_notice(notice) -> None:
    until(lambda: notice.finished_ok is not None, 30.0)


# -- the submenu ---------------------------------------------------------------------------------

def test_only_apks_get_the_submenu(tmp_path):
    pane = Pane(LocalFS(), tmp_path)
    assert I.build_menu(pane, QMenu, [item("notes.txt")]) is None
    assert I.build_menu(pane, QMenu, [item("a.apk"), item("b.txt")]) is None
    assert I.build_menu(pane, QMenu, [item("app.xapk")]) is None
    menu = I.build_menu(pane, QMenu, [item("a.apk"), item("B.APK")])
    assert menu is not None and menu.menuAction().property("axCommand") == "install-on"
    assert menu.actions()  # never empty: the right-click menu keeps it


def test_the_submenu_lists_every_phone_by_model_and_serial(phones, tmp_path):
    tools = FP.install(tmp_path / "pt")
    os.environ["AXROSS_FASTBOOT"] = str(tools.folder / "fastboot")
    menu = I.build_menu(Pane(LocalFS(), tmp_path), QMenu, [item("app.apk")])
    entries = opened(menu)
    labels = [a.text() for a in entries]
    assert labels == ["Pixel 8 (35A1B2C3) · USB", "SM G991B (R58N) · USB", "1A2B3C4D · USB",
                      "All connected devices"]
    fastboot = entries[2]
    assert not fastboot.isEnabled()
    assert fastboot.toolTip() == "1A2B3C4D – in bootloader – no app install"
    assert entries[0].toolTip() == "35A1B2C3"  # the full serial on every entry
    assert all(a.isEnabled() for a in entries[:2] + entries[3:])


def test_the_header_menus_last_list_shows_at_once(phones, tmp_path, monkeypatch):
    """The ADB panes' device list is one: the submenu shows its last list
    before its own look is done."""
    S._CACHE.update(at=time.monotonic(), rows=[S.Phone("CACHED1", "Pixel_9")])
    menu = I.build_menu(Pane(LocalFS(), tmp_path), QMenu, [item("app.apk")])
    menu.aboutToShow.emit()
    assert [a.text() for a in menu.actions() if not a.isSeparator()][0] == "Pixel 9 (CACHED1) · USB"
    until(lambda: not I.watch().looking)


def test_one_phone_is_named_and_there_is_no_all(phones, tmp_path):
    phones.server.devices = phones.server.devices[:1]
    entries = opened(I.build_menu(Pane(LocalFS(), tmp_path), QMenu, [item("app.apk")]))
    assert [a.text() for a in entries] == ["Pixel 8 (35A1B2C3) · USB"]


def test_no_phone_says_how_to_connect_one(tmp_path, monkeypatch):
    server = FakeAdbServer([])
    try:
        for key, value in server.env.items():
            monkeypatch.setenv(key, value)
        monkeypatch.setenv("AXROSS_FASTBOOT", "/nonexistent/fastboot")
        monkeypatch.setattr(I, "_WATCH", None)
        S.forget_list()
        [entry] = opened(I.build_menu(Pane(LocalFS(), tmp_path), QMenu, [item("app.apk")]))
        assert entry.text() == "No Android device connected" and not entry.isEnabled()
        assert "USB debugging" in entry.toolTip()
    finally:
        server.stop()


def test_the_menu_never_waits_for_the_list(tmp_path, monkeypatch):
    """A device list that takes 2 s: the submenu opens at once, says it is
    looking, and fills when the list is there."""
    def slow(cancelled=None):
        time.sleep(2.0)
        return [S.Phone("SLOW1", "Pixel_6")]

    monkeypatch.setattr(S, "list_phones", slow)
    monkeypatch.setattr(I, "_WATCH", None)
    S.forget_list()
    menu = I.build_menu(Pane(LocalFS(), tmp_path), QMenu, [item("app.apk")])
    started = time.monotonic()
    menu.aboutToShow.emit()
    assert time.monotonic() - started < 0.5
    assert [a.text() for a in menu.actions()] == ["Looking for devices…"]
    until(lambda: not I.watch().looking)
    assert [a.text() for a in menu.actions()] == ["Pixel 6 (SLOW1) · USB"]


# -- installing ----------------------------------------------------------------------------------

def test_install_reaches_pm_install_on_the_chosen_phone_only(phones, tmp_path, yes):
    (tmp_path / "notes.apk").write_bytes(APK)
    entries = opened(I.build_menu(Pane(LocalFS(), tmp_path), QMenu, [item("notes.apk")]))
    entries[1].trigger()  # the Samsung
    notice = next(w for w in APP.topLevelWidgets() if isinstance(w, I.InstallNotice)
                  and w.sources[0][0] == "notes.apk" and w.targets[0].serial == "R58N")
    wait_notice(notice)
    assert notice.finished_ok is True
    assert yes.asked == [(["notes.apk"], ["SM G991B (R58N) · USB"])]
    [line] = phones.two.installs
    assert re.search(r"pm install -r /data/local/tmp/axross-install-[0-9a-f]{16}\.apk", line)
    assert phones.one.installs == []
    assert notice.table.item(0, 2).text() == "installed"
    # The pushed APK is gone from the phone again.
    assert not list((tmp_path / "p2" / "data" / "local" / "tmp").glob("axross-install-*"))
    notice.close()


def test_all_connected_devices_with_downgrade(phones, tmp_path, yes):
    (tmp_path / "old.apk").write_bytes(APK)
    yes.options["allow_downgrade"] = True
    entries = opened(I.build_menu(Pane(LocalFS(), tmp_path), QMenu, [item("old.apk")]))
    entries[-1].trigger()
    notice = next(w for w in APP.topLevelWidgets() if isinstance(w, I.InstallNotice)
                  and w.sources[0][0] == "old.apk")
    wait_notice(notice)
    assert notice.finished_ok is True and notice.table.rowCount() == 2
    for phone in (phones.one, phones.two):
        [line] = phone.installs
        assert " -r " in line and " -d " in line
    notice.close()


def test_a_refusal_is_said_per_phone(tmp_path, monkeypatch, yes):
    good, bad = Phone(tmp_path / "g"), Phone(tmp_path / "b",
                                             "Failure [INSTALL_FAILED_VERSION_DOWNGRADE]")
    server = FakeAdbServer([("GOOD1", "device", good.adbd, "usb:1-1 model:Pixel_8"),
                            ("BAD1", "device", bad.adbd, "usb:1-2 model:Pixel_7")])
    try:
        for key, value in server.env.items():
            monkeypatch.setenv(key, value)
        monkeypatch.setenv("AXROSS_FASTBOOT", "/nonexistent/fastboot")
        monkeypatch.setattr(I, "KEY_PATH", str(tmp_path / "adbkey"))
        monkeypatch.setattr(I, "_WATCH", None)
        S.forget_list()
        (tmp_path / "x.apk").write_bytes(APK)
        targets = opened_targets(tmp_path)
        notice = I.start_install(Pane(LocalFS(), tmp_path), [("x.apk", str(tmp_path / "x.apk"))],
                                 targets)
        wait_notice(notice)
        assert notice.finished_ok is False
        results = {notice.table.item(r, 1).text(): notice.table.item(r, 2).text()
                   for r in range(notice.table.rowCount())}
        assert results["Pixel 8 (GOOD1) · USB"] == "installed"
        assert "INSTALL_FAILED_VERSION_DOWNGRADE" in results["Pixel 7 (BAD1) · USB"]
        assert "newer" in results["Pixel 7 (BAD1) · USB"]  # install_refusal's hint
        assert "Installed on 1 of 2" in notice.note.text()
        notice.close()
    finally:
        server.stop()
        good.adbd.stop()
        bad.adbd.stop()


def opened_targets(tmp_path):
    menu = I.build_menu(Pane(LocalFS(), tmp_path), QMenu, [item("x.apk")])
    opened(menu)
    return [t for t in I.watch().targets if t.installable]


class RemoteFS:
    """Another connection (an SFTP server, say): files by open_read only."""

    def __init__(self, files: dict) -> None:
        self.files = files
        self.reads = []

    def stat(self, path):
        return SimpleNamespace(size=len(self.files[path]))

    def open_read(self, path):
        self.reads.append(path)
        return io.BytesIO(self.files[path])


def test_a_remote_apk_is_fetched_first_and_removed_after(phones, tmp_path, yes, monkeypatch):
    from core import read_spool

    spool = tmp_path / "spool"
    spool.mkdir()
    monkeypatch.setattr(read_spool, "named_spool_dir", lambda: str(spool))
    remote = RemoteFS({"/srv/apps/notes.apk": APK})
    pane = Pane(remote, Path("/srv/apps"))
    entries = opened(I.build_menu(pane, QMenu, [item("notes.apk")]))
    entries[0].trigger()
    notice = next(w for w in APP.topLevelWidgets() if isinstance(w, I.InstallNotice)
                  and w.backend is remote)
    wait_notice(notice)
    assert notice.finished_ok is True and remote.reads == ["/srv/apps/notes.apk"]
    assert len(phones.one.installs) == 1
    assert list(spool.iterdir()) == []  # the spool file is gone
    notice.close()


def test_paranoid_mode_installs_nothing(phones, tmp_path, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox

    from core import security_mode

    monkeypatch.setattr(security_mode, "_CURRENT", security_mode.PARANOID)
    told = []
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a: told.append(a)))
    (tmp_path / "a.apk").write_bytes(APK)
    entries = opened(I.build_menu(Pane(LocalFS(), tmp_path), QMenu, [item("a.apk")]))
    entries[0].trigger()
    assert told and phones.one.installs == []


def test_the_confirmation_offers_replace_and_downgrade(tmp_path):
    target = I.Target(("adb", "S1"), "Pixel 8 (S1)", "S1", "device")
    dialog = I.InstallConfirm(None, ["a.apk"], [target])
    try:
        assert dialog.replace.isChecked() and not dialog.downgrade.isChecked()
        assert "-r" in dialog.replace.text() and "-d" in dialog.downgrade.text()
        dialog.downgrade.setChecked(True)
        assert dialog.options() == {"replace": True, "allow_downgrade": True}
    finally:
        dialog.deleteLater()


def test_the_file_pane_offers_it_on_apks(tmp_path):
    from ui.file_pane import FilePaneWidget

    (tmp_path / "app.apk").write_bytes(APK)
    (tmp_path / "notes.txt").write_text("x")
    pane = FilePaneWidget(LocalFS())
    try:
        pane.navigate(str(tmp_path))
        until(lambda: pane._table.model().rowCount() >= 2)

        def top_commands(name):
            from PyQt6.QtCore import QItemSelectionModel

            proxy = pane._table.model()
            selection = pane._table.selectionModel()
            selection.clearSelection()
            for row in range(proxy.rowCount()):
                if proxy.index(row, 0).data() == name:
                    selection.select(proxy.index(row, 0),
                                     QItemSelectionModel.SelectionFlag.Select
                                     | QItemSelectionModel.SelectionFlag.Rows)
            return [a.property("axCommand") for a in pane._build_context_menu().actions()]

        assert "install-on" in top_commands("app.apk")
        assert "install-on" not in top_commands("notes.txt")
    finally:
        pane.close()
        pane.deleteLater()
        APP.processEvents()


def test_every_text_has_a_german_translation():
    import ast
    import json

    root = Path(__file__).resolve().parents[1]
    german = json.loads((root / "resources" / "i18n" / "de.json").read_text(encoding="utf-8"))
    tree = ast.parse((root / "ui" / "apk_install.py").read_text(encoding="utf-8"))
    texts = {node.args[0].value for node in ast.walk(tree)
             if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "tr"
             and node.args and isinstance(node.args[0], ast.Constant)}
    texts |= {"File", "Phone", "Result"}
    assert sorted(t for t in texts if t not in german) == []
