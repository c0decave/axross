"""No path the window takes reads the keyring on the GUI thread (release
review 0.15.186, round 4; the class of N-H3 and N3-M1).

A locked keyring answers only once the user unlocks it - or never, when
its prompt is ignored or the daemon hangs: every read or write on the GUI
thread was a window frozen for that long. Here the keyring is one that records the
thread of every read; each path - opening a bookmark, a transfer onto a
bookmark, a placeholder's Reconnect, a terminal bookmark, a restored
session's remote pane, Quick Connect with a stored password, the Quick
Connect menu, choosing a profile in the Connection Manager, the "saved
in the keyring?" check after a connect, the writes of round 5, and (round
6) a task sent to the agent or analysis dock with its LLM API key and the
voice input's key - is taken, and none of the calls may have happened on
the main thread. The reads still happen (on a
worker): a test that read nothing at all would prove nothing.
"""

from __future__ import annotations

import os
import re
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")
keyring = pytest.importorskip("keyring")

from PyQt6.QtWidgets import QApplication  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does

APP = QApplication.instance() or QApplication([])


def pump(until, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until():
            return True
        time.sleep(0.01)
    return until()


class Keyring:
    """The keyring: every call - read, write, delete - noted with whether it
    ran on the main thread; *slow* seconds each; *refuse* makes writes fail."""

    def __init__(self) -> None:
        self.reads: list[tuple[str, bool]] = []
        self.calls: list[tuple[str, str, bool]] = []
        self.store: dict[tuple[str, str], str] = {}
        self.slow = 0.0
        self.refuse = False
        #: The next reads that fail (a locked keyring, a dismissed prompt).
        self.fail_reads = 0
        #: Entries whose writes are refused (one secret too long for the keyring).
        self.refuse_entries: set[str] = set()

    def _note(self, what: str, entry: str) -> None:
        main = threading.current_thread() is threading.main_thread()
        self.calls.append((what, entry, main))
        if what == "get":
            self.reads.append((entry, main))
        if self.slow:
            time.sleep(self.slow)

    def get_password(self, service, entry):
        self._note("get", entry)
        if self.fail_reads:
            self.fail_reads -= 1
            raise RuntimeError("the keyring is locked")
        if (service, entry) in self.store:
            return self.store[(service, entry)]
        return "pw" if entry.endswith(("box", "box2")) else None

    def get_credential(self, service, entry):
        self.get_password(service, entry)
        return None

    def set_password(self, service, entry, value):
        self._note("set", entry)
        if self.refuse or entry in self.refuse_entries:
            raise RuntimeError("the keyring is locked")
        self.store[(service, entry)] = value

    def delete_password(self, service, entry):
        self._note("delete", entry)
        self.store.pop((service, entry), None)

    def on_main_thread(self) -> list[str]:
        """Every keyring call made on the main thread (reads and writes)."""
        return [f"{what} {entry}" for what, entry, main in self.calls if main]


@pytest.fixture
def ring(monkeypatch, tmp_path):
    from core import credentials
    from core import profiles as P

    fake = Keyring()
    monkeypatch.setattr(credentials, "_ensure_non_interactive_keyring", lambda: None)
    monkeypatch.setattr(credentials, "_keyring_usable", True)
    # (never a modal prompt here: a test that waited for one would hang)
    from PyQt6.QtWidgets import QInputDialog, QMessageBox

    monkeypatch.setattr(QInputDialog, "getText", lambda *a, **k: ("", False))
    for kind in ("information", "warning", "critical"):
        monkeypatch.setattr(QMessageBox, kind, lambda *a, **k: QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.No)
    monkeypatch.setattr(keyring, "get_password", fake.get_password)
    monkeypatch.setattr(keyring, "get_credential", fake.get_credential)
    monkeypatch.setattr(keyring, "set_password", fake.set_password)
    monkeypatch.setattr(keyring, "delete_password", fake.delete_password)
    monkeypatch.setattr(P, "PROFILES_FILE", tmp_path / "profiles.json")
    return fake


@pytest.fixture
def window(ring, monkeypatch):
    from core.profiles import ConnectionProfile
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    manager = win._profile_manager
    for name, proto in (("box", "sftp"), ("box2", "ftp"), ("shell", "sftp")):
        profile = ConnectionProfile(name=name, protocol=proto, host="127.0.0.1", username="u",
                                    auth_type="password", store_password=True)
        manager._profiles[name] = profile
        manager._secrets_unread.add(name)  # (as loaded from the file: nothing read yet)
    connects = []
    monkeypatch.setattr(win, "_run_connect_async",
                        lambda profile, password, kp, ok, bad: connects.append((profile.name,
                                                                               password)))
    win.connects = connects
    yield win
    win.close()
    win.deleteLater()


def test_sad_a_bookmark_reads_the_keyring_off_the_gui_thread(window, ring):
    from core.bookmarks import Bookmark

    window._navigate_bookmark(Bookmark(name="b", path="/srv", backend_name="SFTP",
                                       profile_name="box"))
    assert pump(lambda: window.connects)
    assert window.connects[0] == ("box", "pw") and ring.reads
    assert ring.on_main_thread() == []


def test_sad_a_transfer_onto_a_bookmark_reads_the_keyring_off_the_gui_thread(window, ring):
    from core.bookmarks import Bookmark

    window._connect_then_transfer(window._active_pane, ["/x"],
                                  Bookmark(name="b", path="/srv", backend_name="FTP",
                                           profile_name="box2"), False)
    assert pump(lambda: window.connects)
    assert window.connects[0] == ("box2", "pw") and ring.on_main_thread() == []


def test_sad_a_reconnect_and_a_restored_remote_pane_read_the_keyring_off_the_gui_thread(
        window, ring):
    from ui.main_window import KIND_PANE

    placeholder = window._make_placeholder(window._root_splitter, KIND_PANE, "box", "/srv")
    window._reconnect_placeholder(placeholder)
    assert pump(lambda: window.connects)
    assert ring.on_main_thread() == []
    window.connects.clear()
    window._profile_manager._secrets_unread.add("box2")
    assert window._restore_pane(window._root_splitter, {
        "type": "pane", "profile": "box2", "path": "/srv"}) is None
    assert pump(lambda: window.connects, 10)
    # (connected in the background, as Quick Connect does: N4-H2)
    assert window.connects == [("box2", "pw")] and ring.on_main_thread() == []
    assert window._pane_placeholders[-1]._note.text().startswith("Connecting")


def test_sad_a_terminal_bookmark_and_a_profile_terminal_read_no_keyring_on_the_gui_thread(
        window, ring, monkeypatch):
    from core.bookmarks import KIND_TERMINAL, Bookmark

    window._open_terminal_bookmark(Bookmark(name="t", path="", backend_name="SFTP",
                                            profile_name="shell", kind=KIND_TERMINAL))
    pump(lambda: False, 0.5)
    assert ring.on_main_thread() == []


def test_sad_quick_connect_its_menu_and_the_saved_password_check_read_off_the_gui_thread(
        window, ring):
    menu = window._build_quick_connect_menu()
    assert ring.reads == []  # the list reads nothing at all
    window._quick_connect_profile(window._profile_manager.peek("box"))
    assert pump(lambda: window.connects)
    window._confirm_password_saved(window._profile_manager.peek("box"), "pw")
    pump(lambda: False, 0.3)
    assert ring.reads and ring.on_main_thread() == []
    menu.deleteLater()


def test_sad_choosing_a_profile_in_the_connection_manager_reads_off_the_gui_thread(ring):
    from core.profiles import ConnectionProfile, ProfileManager
    from ui.connection_dialog import ConnectionDialog

    manager = ProfileManager()
    profile = ConnectionProfile(name="box", protocol="sftp", host="127.0.0.1", username="u")
    manager._profiles["box"] = profile
    manager._secrets_unread.add("box")
    dialog = ConnectionDialog(manager)
    try:
        dialog._on_profile_selected("box")
        assert pump(lambda: dialog._loaded_profile_name == "box", 5)
        assert ring.reads and ring.on_main_thread() == []
    finally:
        dialog.deleteLater()



# -- writes (round 5): saves, deletes, imports, the settings pages ------------------------


def wait_tasks(seconds: float = 10.0) -> None:
    from ui import background_task as BT

    pump(lambda: not BT.RUNNING, seconds)
    pump(lambda: False, 0.05)


def test_sad_saving_and_deleting_a_profile_write_the_keyring_off_the_gui_thread(ring):
    from core.profiles import ProfileManager
    from ui.connection_dialog import ConnectionDialog

    manager = ProfileManager()
    dialog = ConnectionDialog(manager)
    try:
        dialog._profile_name.setText("newbox")
        dialog._host.setText("127.0.0.1")
        dialog._username.setText("u")
        dialog._password.setText("secret-1")
        dialog._store_password.setChecked(True)
        dialog._save_profile()
        wait_tasks()
        assert manager.peek("newbox") is not None
        assert ("set", "newbox", False) in ring.calls
        dialog._profile_combo.setCurrentText("newbox")
        from PyQt6.QtWidgets import QMessageBox

        with __import__("unittest.mock", fromlist=["mock"]).patch.object(
                QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes):
            dialog._delete_profile()
        wait_tasks()
        assert manager.peek("newbox") is None
        assert any(what == "delete" for what, _e, _m in ring.calls)
        assert ring.on_main_thread() == []
    finally:
        dialog.deleteLater()


def test_sad_a_save_then_a_connect_at_once_reads_the_new_secret(window, ring):
    # (ordering: the keyring's work runs on one worker, in the order handed in)
    from core import credentials

    ring.slow = 0.3  # a slow keyring: both go to the background
    from ui import background_task as BT

    BT.keyring_task(window, lambda: credentials.store_password("box", "new-pw"), write=True,
                    text="save")
    window._quick_connect_profile(window._profile_manager.peek("box"))
    assert pump(lambda: window.connects, 10)
    assert window.connects[0] == ("box", "new-pw")
    assert ring.on_main_thread() == []


def test_sad_a_write_that_fails_is_said_even_after_its_cancel(window, ring, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox, QPushButton

    from core import credentials
    from ui import background_task as BT

    said = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: said.append(a[2]))
    ring.slow, ring.refuse = 0.8, True

    def write():
        if not credentials.store_password("box", "x"):
            raise RuntimeError("the keyring is locked")

    task = BT.keyring_task(window, write, write=True, text="Saving box",
                           failed=lambda exc: QMessageBox.warning(window, "t", str(exc)))
    assert pump(lambda: task.dialog is not None, 3)
    task.dialog.findChild(QPushButton).click()  # Cancel: the note goes, the write does not
    assert not task.cancelled and task.detached
    assert pump(lambda: said, 10), "a failed write was lost without a word"
    assert "locked" in said[0] and ring.on_main_thread() == []


def test_sad_the_quick_connect_delete_and_the_ssh_import_write_off_the_gui_thread(
        window, ring, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox

    from core.ssh_config import SSHHostConfig

    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    window._delete_connection_config(window._profile_manager.peek("box2"))
    wait_tasks()
    assert window._profile_manager.peek("box2") is None
    window._import_ssh_hosts([SSHHostConfig(alias="imported", hostname="10.0.0.9")], "test")
    wait_tasks()
    assert window._profile_manager.peek("imported") is not None
    assert ring.calls and ring.on_main_thread() == []


def test_sad_the_proxy_and_llm_pages_use_the_keyring_off_the_gui_thread(ring, tmp_path):
    from core import llm_profiles as LP
    from ui.llm_settings_dialog import LLMProfilesPage
    from ui.network_proxy_dialog import NetworkProxyPage

    proxy = NetworkProxyPage(path=tmp_path / "proxy.json")
    try:
        defaults = proxy.collect()
        proxy._store_pw.setChecked(True)
        proxy._password.setText("proxy-pw")
        proxy.apply_settings()
        wait_tasks()
    finally:
        proxy.deleteLater()
    settings = LP.LLMSettings([LP.LLMProfile(name="cloud", provider="openai")], "cloud")
    settings.save(tmp_path / "llm.json")
    page = LLMProfilesPage(settings_path=tmp_path / "llm.json")
    try:
        wait_tasks()  # (the "key stored?" placeholder asked of the keyring)
        page._new_keys = {id(p): "sk-test" for p in page._settings.profiles}
        assert page.save()
        wait_tasks()
    finally:
        page.deleteLater()
    assert defaults is not None
    assert any(what == "set" for what, _e, _m in ring.calls)
    assert ring.on_main_thread() == []


def test_sad_the_mcp_settings_read_and_write_secrets_off_the_gui_thread(ring, tmp_path):
    from core import agent_settings as S
    from core import mcp_client as MC
    from ui.agent_settings_dialog import AgentSettingsDialog

    path = tmp_path / "agent.json"
    settings = S.AgentSettings()
    settings.sandbox = ""
    settings.mcp_servers.append(MC.McpServerConfig(
        name="srv", command=("true",), secret_env=("API_KEY",), bearer=False))
    settings.save(path)
    ring.store[(MC.keyring_service("srv"), "env:API_KEY")] = "old-secret"
    dialog = AgentSettingsDialog(settings_path=path)
    try:
        dialog.show_tab("mcp")
        dialog.server_list.setCurrentRow(0)
        dialog.server_name_edit.setText("renamed")  # its secret moves along on save
        dialog._store_server()
        dialog.test_server()  # (its secrets read on the test's thread)
        assert dialog.save()
        wait_tasks()
        pump(lambda: False, 0.5)
        assert any(what == "set" for what, _e, _m in ring.calls)
        assert ring.on_main_thread() == []
    finally:
        dialog.deleteLater()


# -- round 6: the LLM API key of the agent and analysis docks ----------------


def _llm_key(ring, name: str, value: str) -> str:
    from core import credentials
    from core import llm_profiles as LP

    entry = LP._key_entry(name)
    ring.store[(credentials.SERVICE_NAME, entry)] = value
    return entry


def _reads_of(ring, entry: str) -> list[bool]:
    return [main for what, e, main in ring.calls if what == "get" and e == entry]


def test_sad_the_agent_dock_reads_its_api_key_off_the_gui_thread_once(ring, tmp_path):
    from core import llm_profiles as LP
    from core.agent_session import SessionStore
    from tests.test_agent_loop import _Fake
    from ui.agent_dock import AgentDock

    entry = _llm_key(ring, "local", "sk-ring")
    server = _Fake([{"content": "one"}, {"content": "two"}])
    profile = LP.LLMProfile(name="local", provider="lmstudio", endpoint=server.url, model="tiny")
    settings = LP.LLMSettings([profile], "local")
    root = tmp_path / "work"
    root.mkdir()
    dock = AgentDock(  # (the keyring's own key lookup: no key_lookup given)
        settings_loader=lambda: settings, settings_saver=lambda s: None,
        confirm_remote=lambda p, h: True, confirm_call=lambda n, a: True,
        root_provider=lambda: str(root), session_store=SessionStore(tmp_path / "sessions"))
    try:
        ring.slow = 0.4  # (longer than the in-place wait: the busy note's case)
        for task, answer in (("first?", "one"), ("second?", "two")):
            dock.input.setPlainText(task)
            dock.send()
            assert pump(lambda answer=answer: answer in dock.transcript.toPlainText()), task
            pump(lambda: not dock.busy() and dock.send_button.isEnabled())
        auth = [h.get("Authorization") for h in server.headers]
        assert auth and all(a == "Bearer sk-ring" for a in auth), auth
        assert _reads_of(ring, entry) == [False]  # read once, on the worker, then kept
        # The voice input's key: resolved on the recognition's thread, not here.
        _profile, key = dock.voice_profile()
        assert callable(key)
        got: list[str] = []
        reader = threading.Thread(target=lambda: got.append(key()))
        reader.start()
        reader.join(5)
        assert got == ["sk-ring"]
        assert ring.on_main_thread() == []
    finally:
        server.close()
        dock.shutdown()
        dock.deleteLater()
        APP.processEvents()


def test_sad_the_analysis_dock_reads_its_api_key_off_the_gui_thread(ring, tmp_path):
    from core import llm_profiles as LP
    from tests.test_analysis_dock import _LLMAnalyzer, _t
    from ui import api_keys
    from ui.analysis_dock import AnalysisDock

    entry = _llm_key(ring, "local", "sk-ring")
    settings = LP.LLMSettings([LP.LLMProfile(name="local", model="demo:latest")], active="local")
    analyzer = _LLMAnalyzer()
    dock = AnalysisDock(analyzer_factory=lambda: analyzer, available=lambda: True,
                        settings_loader=lambda: settings, settings_saver=lambda s: None,
                        confirm_remote=lambda profile, host: (True, False))
    try:
        dock.analyse(_t("a.txt"))
        assert pump(lambda: "heuristic" in dock.body.toPlainText())
        ring.slow = 0.4
        dock.llm_button.click()
        assert pump(lambda: "model <says>" in dock.body.toPlainText())
        assert [r["api_key"] for r in analyzer.requests if r] == ["sk-ring"]
        assert _reads_of(ring, entry) == [False]
        # Saving the LLM profiles forgets the kept key: the next request reads anew.
        assert api_keys.cached("local") == "sk-ring"
        ring.slow = 0.0
        settings.save(tmp_path / "llm.json")
        from ui.llm_settings_dialog import LLMProfilesPage

        page = LLMProfilesPage(settings_path=tmp_path / "llm.json")
        try:
            wait_tasks()
            page.key_edit.setText("sk-new")  # (the one profile, shown)
            assert page.save()
            wait_tasks()
        finally:
            page.deleteLater()
        assert ("set", entry, False) in ring.calls
        assert api_keys.cached("local") is None
        dock.analyse(_t("b.txt"))
        assert pump(lambda: dock.title.text() == "b.txt" and "heuristic" in dock.body.toPlainText())
        dock.llm_button.click()
        assert pump(lambda: len([r for r in analyzer.requests if r]) == 2)
        assert [r["api_key"] for r in analyzer.requests if r] == ["sk-ring", "sk-new"]
        assert ring.on_main_thread() == []
    finally:
        dock.shutdown()
        dock.deleteLater()
        APP.processEvents()


def test_edge_a_file_chosen_while_the_key_is_read_is_not_sent(ring):
    from core import llm_profiles as LP
    from tests.test_analysis_dock import _LLMAnalyzer, _t
    from ui import background_task as BT
    from ui.analysis_dock import AnalysisDock

    _llm_key(ring, "local", "sk-ring")
    settings = LP.LLMSettings([LP.LLMProfile(name="local", model="demo:latest")], active="local")
    analyzer = _LLMAnalyzer()
    dock = AnalysisDock(analyzer_factory=lambda: analyzer, available=lambda: True,
                        settings_loader=lambda: settings, settings_saver=lambda s: None,
                        confirm_remote=lambda profile, host: (True, False))
    try:
        dock.analyse(_t("a.txt"))
        assert pump(lambda: "heuristic" in dock.body.toPlainText())
        ring.slow = 0.6
        dock.llm_button.click()  # (the read outlasts the in-place wait)
        dock.analyse(_t("b.txt"))  # another file, before the key is there
        wait_tasks()
        assert pump(lambda: dock.title.text() == "b.txt" and "heuristic" in dock.body.toPlainText())
        pump(lambda: False, 0.3)
        assert not BT.RUNNING
        assert [r for r in analyzer.requests if r] == []  # b.txt was never asked about
        assert ring.on_main_thread() == []
    finally:
        dock.shutdown()
        dock.deleteLater()
        APP.processEvents()


# -- round 7 (review 4): every menu action of the main window -----------------------------------

_SKIP = re.compile(
    r"quit|exit|delete|remove|shred|reboot|flash|format|wipe|trash|sudo|elevat|update|install|"
    r"restart|print|close|log ?out|lock|full ?screen|cut|paste|kill|shutdown|power|empty|"
    r"bluetooth|android|phone|messages|fastboot|adb|mtp|sqlite|record|camera|microphone|"
    r"screen ?shot|tour|reset|forget|clear|mount|eject|wake|system app|run |execute|sync|backup",
    re.I)


def _menu_actions(win):
    def walk(menu, path):
        for action in menu.actions():
            if action.isSeparator():
                continue
            text = action.text().replace("&", "")
            if action.menu() is not None:
                action.menu().aboutToShow.emit()
                yield from walk(action.menu(), path + [text])
                continue
            yield " > ".join(path + [text]), action

    for top in win.menuBar().actions():
        if top.menu() is not None:
            top.menu().aboutToShow.emit()
            yield from walk(top.menu(), [top.text().replace("&", "")])


def test_sad_no_menu_action_of_the_main_window_reads_the_keyring_on_the_gui_thread(
        window, ring, monkeypatch, tmp_path):
    from PyQt6.QtCore import QTimer
    from PyQt6.QtWidgets import QDialog, QFileDialog, QInputDialog, QMenu

    monkeypatch.setattr(QFileDialog, "getSaveFileName",
                        staticmethod(lambda *a, **k: (str(tmp_path / "export.json"), "")))
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: ("", "")))
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", staticmethod(lambda *a, **k: ""))
    monkeypatch.setattr(QInputDialog, "getItem", staticmethod(lambda *a, **k: ("", False)))
    window.resize(1280, 800)
    window.show()
    pump(lambda: False, 0.5)
    before = {id(w) for w in APP.topLevelWidgets()}

    def close_modal() -> None:
        modal = APP.activeModalWidget() or APP.activePopupWidget()
        if modal is not None:
            modal.reject() if isinstance(modal, QDialog) else modal.close()

    closer = QTimer()
    closer.setInterval(200)
    closer.timeout.connect(close_modal)
    closer.start()
    done, where = set(), {}
    try:
        while True:
            # (the menus walked anew each time: an action may replace the
            # panes the earlier entries were made for)
            todo = None
            for label, action in _menu_actions(window):
                if label not in done and not _SKIP.search(label):
                    done.add(label)
                    if action.isEnabled():
                        todo = (label, action)
                        break
            if todo is None:
                break
            label, action = todo
            mark = len(ring.calls)
            action.trigger()
            pump(lambda: False, 0.15)
            for w in APP.topLevelWidgets():
                if id(w) not in before and w is not window and w.isVisible() \
                        and not isinstance(w, QMenu):
                    w.close()
            wait_tasks(5)
            for what, entry, main in ring.calls[mark:]:
                if main:
                    where.setdefault(label, []).append(f"{what} {entry}")
    finally:
        closer.stop()
    assert len(done) > 60  # (the menus were walked: the reviewer's sweep took 127)
    assert where == {}
    assert (tmp_path / "export.json").is_file()  # (File > Export Profiles was among them)


def test_sad_view_and_export_all_profiles_read_no_secret(window, ring, monkeypatch, tmp_path):
    import json as _json

    from PyQt6.QtWidgets import QFileDialog

    monkeypatch.setattr(QFileDialog, "getSaveFileName",
                        staticmethod(lambda *a, **k: (str(tmp_path / "all.json"), "")))
    shown = []
    monkeypatch.setattr(window, "_show_text_dialog", lambda title, text, **k: shown.append(text))
    mark = len(ring.calls)
    window._view_all_profiles()
    window._export_profiles_json()
    assert ring.calls[mark:] == []  # (to_dict() shows no secret: none is read)
    exported = _json.loads((tmp_path / "all.json").read_text())
    assert set(exported) == {"box", "box2", "shell"} and "box" in shown[0]


# -- round 7 (review 4): a failed read is never kept; Quit with writes waiting; saves all or nothing


def test_sad_a_failed_api_key_read_is_not_kept_and_re_detect_forgets_the_key(window, ring):
    from ui import api_keys

    entry = _llm_key(ring, "local", "sk-ring")
    ring.fail_reads = 1  # (the first read: the keyring was locked)
    got: list[str] = []
    for n in range(3):
        api_keys.with_key(window, "local", got.append)
        assert pump(lambda n=n: len(got) > n, 5)
    assert got == ["", "sk-ring", "sk-ring"]
    assert _reads_of(ring, entry) == [False, False]  # read again after the failure, then kept
    window._recheck_keyring()
    wait_tasks()
    assert api_keys.cached("local") is None
    assert ring.on_main_thread() == []


def test_sad_quit_with_a_keyring_write_waiting_asks_and_waits(window, ring, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox

    from ui import background_task as BT

    ring.slow = 0.8
    gate = threading.Event()
    BT.keyring_task(window, lambda: gate.wait(5) and keyring.set_password("axross", "x", "y"),
                    write=True, text="Saving x in the keyring…")
    assert BT.pending_writes()
    asked = []

    def exec_box(box):
        asked.append(box.text())
        wait = next(b for b in box.buttons() if "Wait" in b.text().replace("&", ""))
        box.clickedButtonOverride = wait
        return 0

    monkeypatch.setattr(QMessageBox, "exec", exec_box)
    monkeypatch.setattr(QMessageBox, "clickedButton", lambda box: box.clickedButtonOverride)
    window.show()
    window.close()
    assert asked and "not written yet" in asked[0]
    assert window.isVisible()  # waits for the write ...
    gate.set()
    assert pump(lambda: not window.isVisible(), 10)  # ... then quits by itself
    assert ("set", "x", False) in ring.calls


def test_sad_a_connection_saved_while_the_keyring_refuses_its_password_is_not_said_saved(
        ring, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox

    from core.profiles import ProfileManager
    from ui.connection_dialog import ConnectionDialog

    said = []
    for kind in ("information", "warning"):
        monkeypatch.setattr(QMessageBox, kind, staticmethod(
            lambda *a, _k=kind, **kw: said.append((_k, a[1], a[2]))))
    manager = ProfileManager()
    dialog = ConnectionDialog(manager)
    try:
        dialog._profile_name.setText("box9")
        dialog._host.setText("127.0.0.1")
        dialog._username.setText("u")
        dialog._password.setText("typed-pw")
        dialog._store_password.setChecked(True)
        ring.refuse_entries.add("box9")  # (the keyring refuses the password)
        dialog._save_profile()
        wait_tasks()
        # "Profile 'box9' saved." was said, with the password lost
        assert not any(kind == "information" for kind, _t, _m in said), said
        assert said and said[-1][0] == "warning" and "not saved" in said[-1][2]
        assert manager.peek("box9") is None  # the file is as it was
        assert not any(entry == "box9" for (_s, entry) in ring.store)
    finally:
        dialog.deleteLater()


def test_sad_a_save_refused_partway_puts_the_old_secrets_back(ring):
    from core.credentials import SERVICE_NAME, secret_entry
    from core.profiles import ConnectionProfile, ProfileManager

    manager = ProfileManager()
    profile = ConnectionProfile(name="blob", protocol="azure_blob", host="h", username="u",
                                azure_connection_string="OLD-CONN")
    manager.add(profile)
    conn = secret_entry("blob", "azure_connection_string")
    assert ring.store[(SERVICE_NAME, conn)] == "OLD-CONN"
    before = manager.peek("blob").to_dict()
    changed = ConnectionProfile(name="blob", protocol="azure_blob", host="h2", username="u",
                                azure_connection_string="NEW-CONN", azure_sas_token="SAS")
    ring.refuse_entries.add(secret_entry("blob", "azure_sas_token"))
    with pytest.raises(RuntimeError, match="azure_sas_token"):
        manager.add(changed)
    # all or nothing: the new connection string is not left beside the old file
    assert ring.store[(SERVICE_NAME, conn)] == "OLD-CONN"
    assert (SERVICE_NAME, secret_entry("blob", "azure_sas_token")) not in ring.store
    assert manager.peek("blob").to_dict() == before
    # a file that cannot be written puts them back as well
    ring.refuse_entries.clear()
    from core.profiles import SaveResult

    manager.save = lambda report_failure=True: SaveResult(False, OSError("disk full"), "disk full")
    assert not manager.add(changed)
    assert ring.store[(SERVICE_NAME, conn)] == "OLD-CONN"
    assert (SERVICE_NAME, secret_entry("blob", "azure_sas_token")) not in ring.store


def test_sad_a_second_send_while_the_key_is_read_keeps_its_text(ring, tmp_path):
    from core import llm_profiles as LP
    from core.agent_session import SessionStore
    from tests.test_agent_loop import _Fake
    from ui.agent_dock import AgentDock

    _llm_key(ring, "local", "sk-ring")
    server = _Fake([{"content": "one"}])
    settings = LP.LLMSettings([LP.LLMProfile(name="local", provider="lmstudio",
                                             endpoint=server.url, model="tiny")], "local")
    root = tmp_path / "work"
    root.mkdir()
    dock = AgentDock(settings_loader=lambda: settings, settings_saver=lambda s: None,
                     confirm_remote=lambda p, h: True, confirm_call=lambda n, a: True,
                     root_provider=lambda: str(root), session_store=SessionStore(tmp_path / "s"))
    try:
        ring.slow = 0.6
        dock.input.setPlainText("first?")
        dock.send()
        assert dock.busy() and not dock.send_button.isEnabled()  # (the key is read)
        dock.input.setPlainText("second, different?")
        dock.send()  # (Enter: nothing is sent, nothing dropped)
        assert pump(lambda: "one" in dock.transcript.toPlainText())
        pump(lambda: not dock.busy(), 10)
        assert dock.input.toPlainText() == "second, different?"
        assert len(server.requests) == 1
        assert dock.send_button.isEnabled()
    finally:
        server.close()
        dock.shutdown()
        dock.deleteLater()
        APP.processEvents()
