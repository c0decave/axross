"""The Messages window (ui.messages_window), offscreen, against the fake
companion (tests/fake_companion.py) and the shell's fake phone: the lists,
the chat, sending (and its confirmations), what a read-only phone may do,
notifications, export and backup files, the companion's states, one window
per phone (two phones at once), the keyboard and the German texts.
"""

from __future__ import annotations

import ast
import json
import logging
import os
import re
import stat
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets")

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QDialog, QFileDialog, QMessageBox, QPushButton  # noqa: E402

from core import messages_adb as MA  # noqa: E402
from core import messages_model as M  # noqa: E402
from core import messages_transport as MT  # noqa: E402
from tests.fake_companion import FakePhone, serve_pair  # noqa: E402
from ui import messages_window as W  # noqa: E402

APP = QApplication.instance() or QApplication([])
ROOT = Path(__file__).resolve().parent.parent
ADA = "+4915112340001"
BEN = "+4917612340002"
PHONE_A = MT.PhoneTarget("adb", "adb:SERIAL-A", "Pixel 7 · SERIAL-A · USB")
PHONE_B = MT.PhoneTarget("adb", "adb:SERIAL-B", "Pixel 7 · SERIAL-B · USB")


def pump(seconds: float = 0.05) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.005)
    APP.processEvents()


def wait_for(condition, seconds: float = 10.0) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if condition():
            return
        time.sleep(0.01)
    APP.processEvents()
    assert condition(), "the window never got there"


def make_phone(name: str = "A") -> FakePhone:
    phone = FakePhone(model="Pixel 7", serial=f"SERIAL-{name}")
    phone.add_contact("Ada Lindqvist", ADA)
    phone.add_contact("Ben Okafor", BEN)
    phone.add_sms(ADA, f"Hello Ada from {name}")
    phone.add_sms(ADA, "See you at ten", box="sent", status="complete")
    phone.add_sms(BEN, "Invoice paid", read=False)
    return phone


def factory_for(phones: dict):
    def factory(target, cancel, fallback=False):
        phone = phones[target.key]
        transport = MA.CompanionTransport(None, open_stream=lambda: serve_pair(phone),
                                           start_service=phone.start_service)
        reason = W.read_only_reason(target)
        if reason:
            transport.set_read_only(reason)
        transport.open(cancel)
        return transport
    return factory


class Notes(W.Notifier):
    def notify(self, summary, body):
        self.sent.append((summary, body))


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch, caplog):
    from core import open_limits as OL

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    caplog.set_level(logging.DEBUG)
    from tests import markdown_heartbeat as HB

    HB.settle_collector()   # (earlier tests' leavings collected before, not inside, a test)
    yield
    for window in list(W._WINDOWS.values()):
        window.close()
    pump(0.05)
    for record in caplog.records:
        text = record.getMessage()
        for needle in (ADA, BEN, "Hello Ada", "Invoice paid", "Picnic"):
            assert needle not in text, f"{needle!r} was logged by {record.name}"


def open_window(target=PHONE_A, phone=None, **kw):
    phone = phone or make_phone()
    window = W.MessagesWindow(target, phones=lambda cancel: [PHONE_A, PHONE_B],
                              transport_factory=factory_for({target.key: phone}),
                              notifier=Notes(), **kw)
    window.resize(1000, 700)
    window.show()
    wait_for(lambda: window.stage == "connected" and window.threads_model.rowCount() == 2)
    # (the contacts too: a test that types a name needs them - answers come
    # to the window in slices, so they may follow the conversations)
    wait_for(lambda: len(window.book.contacts) >= len(phone.contacts))
    return window, phone


@pytest.fixture()
def yes(monkeypatch):
    asked = []

    def question(_parent, title, text, *_a, **_k):
        asked.append((title, text))
        return QMessageBox.StandardButton.Yes

    monkeypatch.setattr(QMessageBox, "question", staticmethod(question))
    monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: asked.append(a[1:3])))
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: asked.append(a[1:3])))
    return asked


def select_thread(window, address):
    row = next(n for n, t in enumerate(window.threads_model.shown) if t.addresses == (address,))
    window.thread_list.setCurrentIndex(window.threads_model.index(row))
    wait_for(lambda: window.chat_model.rowCount() > 0 and window.thread.addresses == (address,))


# ---------------------------------------------------------------------------


def test_happy_conversations_and_a_chat():
    window, _phone = open_window()
    names = [window.threads_model.name(t) for t in window.threads_model.shown]
    assert sorted(names) == ["Ada Lindqvist", "Ben Okafor"]
    select_thread(window, ADA)
    texts = [m.body for m in window.chat_model.items]
    assert texts == ["Hello Ada from A", "See you at ten"]   # oldest first
    acc = window.chat_model.data(window.chat_model.index(1), Qt.ItemDataRole.AccessibleTextRole)
    assert acc.startswith("Me, ") and acc.endswith("delivered")
    assert window.badge.text() == "companion connected"
    assert "Pixel 7 · SERIAL-A · USB" in window.windowTitle()


def test_happy_send_in_a_conversation_shows_its_state():
    window, phone = open_window()
    select_thread(window, ADA)
    window.compose.text.setPlainText("Picnic on Sunday?")
    assert "GSM-7" in window.compose.counter.text()
    QTest.mouseClick(window.compose.send_button, Qt.MouseButton.LeftButton)
    wait_for(lambda: phone.sent)
    assert phone.sent[0]["recipients"] == [ADA] and phone.sent[0]["text"] == "Picnic on Sunday?"
    assert phone.sent[0]["sub_id"] == 1     # the first SIM of the two is chosen
    wait_for(lambda: window.chat_model.items[-1].status == "delivered")
    assert window.compose.text.toPlainText() == ""


def test_happy_ctrl_enter_sends_and_enter_in_the_search_never_does():
    window, phone = open_window()
    select_thread(window, ADA)
    window.compose.text.setPlainText("Picnic?")
    window.search.setFocus()
    QTest.keyClick(window.search, Qt.Key.Key_Return)
    pump(0.3)
    assert phone.sent == []
    window.compose.text.setFocus()
    QTest.keyClick(window.compose.text, Qt.Key.Key_Return, Qt.KeyboardModifier.ControlModifier)
    wait_for(lambda: phone.sent)


def test_sad_several_recipients_ask_first(yes, monkeypatch):
    window, phone = open_window()
    QTest.keyClick(window, Qt.Key.Key_N, Qt.KeyboardModifier.ControlModifier)
    assert window.new_message and window.compose.recipients.hasFocus()
    window.compose.recipients.setText(f"Ada Lindqvist <{ADA}>, Ben Okafor")
    window.compose.text.setPlainText("Picnic for everyone")
    monkeypatch.setattr(QMessageBox, "question",
                        staticmethod(lambda *a, **k: yes.append(a[1:3]) or QMessageBox.StandardButton.No))
    window.send()
    pump(0.3)
    assert phone.sent == [] and "2 recipients" in yes[-1][1]
    assert "Ada Lindqvist" in yes[-1][1] and "Ben Okafor" in yes[-1][1]
    monkeypatch.setattr(QMessageBox, "question",
                        staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes))
    window.send()
    wait_for(lambda: phone.sent)
    assert phone.sent[0]["recipients"] == [ADA, BEN]


def test_sad_what_is_no_number_is_named_not_sent(yes):
    window, phone = open_window()
    window.start_new_message()
    window.compose.recipients.setText("Nobody Known")
    window.compose.text.setPlainText("hi")
    window.send()
    pump(0.2)
    assert phone.sent == [] and "Nobody Known" in yes[-1][1]


def test_happy_the_default_sms_app_is_offered_when_needed(monkeypatch):
    window, phone = open_window()
    assert not window.banner.isVisible()          # (not a permanent banner: M9)
    assert not window.can("delete") and not window.can("mark_read")
    shown = []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: shown.append(
        [b.text() for b in self.buttons()]) or 0)
    window.delete_thread(window.threads_model.threads[0])
    assert shown and "Open Default Apps on the Phone" in shown[0] and "Check Again" in shown[0]
    phone.default_sms_app = True
    window.connect()
    wait_for(lambda: window.stage == "connected" and window.can("delete"))


def test_sad_a_production_profile_reads_only(yes):
    target = MT.PhoneTarget("adb", "adb:SERIAL-P", "Prod phone", production=True)
    window, phone = open_window(target)
    select_thread(window, ADA)
    assert not window.compose.isVisible() and window.read_only_note.isVisible()
    assert "production" in window.read_only_note.text()
    assert not window.new_button.isEnabled() and window.badge.text() == "reads only"
    assert not window.act_install.isEnabled()
    window.send()
    assert phone.sent == []


def test_sad_the_paranoid_mode_reads_only(monkeypatch):
    from core import security_mode

    from dataclasses import replace

    paranoid = replace(security_mode.current_policy(), allow_remote_exec=False)
    monkeypatch.setattr(security_mode, "current_policy", lambda: paranoid)
    window, _phone = open_window()
    assert not window.can("send") and "paranoid" in window.banner.text.text()


def test_happy_a_new_message_is_told_and_notified():
    window, phone = open_window()
    select_thread(window, BEN)
    phone.receive(ADA, "Picnic is on")
    wait_for(lambda: window.notifier.sent)
    summary, body = window.notifier.sent[-1]
    assert summary == "New message from Ada Lindqvist" and "Picnic" not in body
    top = window.threads_model.shown[0]
    assert top.addresses == (ADA,) and top.snippet == "Picnic is on" and top.unread >= 1


def test_edge_the_notification_shows_the_text_only_when_set():
    from core import messages_settings as MS

    window, phone = open_window()
    window.act_notify_text.setChecked(True)
    assert MS.notify_text()
    phone.receive(ADA, "Picnic two")
    wait_for(lambda: window.notifier.sent)
    assert window.notifier.sent[-1][1] == "Picnic two"
    window.act_notify.setChecked(False)
    count = len(window.notifier.sent)
    phone.receive(ADA, "Picnic three")
    wait_for(lambda: window.threads_model.shown[0].snippet == "Picnic three")
    assert len(window.notifier.sent) == count


def test_happy_export_and_backup_are_private_files(tmp_path, monkeypatch):
    window, _phone = open_window()
    select_thread(window, ADA)
    out = tmp_path / "ada.html"
    monkeypatch.setattr(W.ExportDialog, "exec", lambda self: (
        self.format.setCurrentIndex(self.format.findData("html")), QDialog.DialogCode.Accepted)[1])
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(out), "")))
    window.export()
    wait_for(lambda: out.exists() and not window.worker.busy)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert "See you at ten" in out.read_text()
    backup = tmp_path / "all.jsonl"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(backup), "")))
    window.backup()
    wait_for(lambda: backup.exists() and not window.worker.busy)
    lines = backup.read_text().splitlines()
    head = json.loads(lines[0])
    assert head["format"] == "axross-sms-backup" and len(lines) == 4
    from core import messages_companion as MC
    assert head["device"]["model"] == "Pixel 7" and head["app_version"] == MC.COMPANION_VERSION
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600


def test_happy_one_window_per_phone_two_phones_at_once():
    first, phone_a = open_window(PHONE_A, make_phone("A"))
    second, phone_b = open_window(PHONE_B, make_phone("B"))
    assert W.window_for("adb:SERIAL-A") is first and W.window_for("adb:SERIAL-B") is second
    select_thread(first, ADA)
    select_thread(second, ADA)
    assert first.chat_model.items[0].body == "Hello Ada from A"
    assert second.chat_model.items[0].body == "Hello Ada from B"
    assert first.transport is not second.transport and first.book is not second.book
    second.compose.text.setPlainText("Only from B")
    second.send()
    wait_for(lambda: phone_b.sent)
    assert phone_a.sent == []
    again = W.open_messages(target=PHONE_A)
    assert again is first
    first.close()
    pump(0.1)
    assert W.window_for("adb:SERIAL-A") is None and W.window_for("adb:SERIAL-B") is second


def test_happy_the_picker_opens_another_phone_in_its_own_window(monkeypatch):
    window, _phone = open_window()
    wait_for(lambda: window.phone_box.count() == 2)
    opened = []
    monkeypatch.setattr(W, "open_messages", lambda parent=None, **kw: opened.append(kw["target"]))
    window._phone_chosen(1)
    assert opened == [PHONE_B] and window.target is PHONE_A


def test_happy_the_picker_binds_a_window_without_a_phone():
    phone = make_phone()
    window = W.MessagesWindow(None, phones=lambda cancel: [PHONE_A],
                              transport_factory=factory_for({PHONE_A.key: phone}), notifier=Notes())
    window.show()
    wait_for(lambda: window.phone_box.count() == 2)
    assert window.windowTitle() == "Messages" and window.target is None
    window._phone_chosen(1)
    wait_for(lambda: window.stage == "connected")
    assert window.target is PHONE_A and W.window_for(PHONE_A.key) is window


def test_sad_the_companion_missing_or_without_permissions_is_said():
    from core import messages_companion as MC

    def missing(target, cancel, fallback=False):
        raise W.ConnectNeeds("not-installed", MC.CompanionState(False))

    window = W.MessagesWindow(PHONE_A, phones=lambda c: [], transport_factory=missing)
    window.show()
    wait_for(lambda: window.stage == "companion-missing")
    assert "not installed" in window.banner.text.text()
    labels = [b.text() for b in window.banner.buttons if b.isVisible()]
    assert labels == ["Install Companion…", "Read Without It"]
    window.close()
    state = MC.CompanionState(True, granted={"READ_SMS": True}, sdk=34)

    def permissions(target, cancel, fallback=False):
        raise W.ConnectNeeds("needs-permissions", state)

    window = W.MessagesWindow(PHONE_B, phones=lambda c: [], transport_factory=permissions)
    window.show()
    wait_for(lambda: window.stage == "companion-permissions")
    assert "SEND_SMS" in window.banner.text.text() and window.badge.text() == "needs permissions"
    labels = [b.text() for b in window.banner.buttons if b.isVisible()]
    assert labels == ["Grant Permissions", "Open the App on the Phone", "Read Without It"]


def test_happy_without_the_companion_send_opens_the_phones_app(yes):
    from tests.test_messages_core import shell_rules
    from tests.test_adb_device import FakeShell

    shell = FakeShell(shell_rules())

    def fallback(target, cancel, fallback=False):
        transport = MA.ShellTransport(shell)
        transport.open(cancel)
        return transport

    window = W.MessagesWindow(PHONE_A, phones=lambda c: [], transport_factory=fallback)
    window.show()
    wait_for(lambda: window.threads_model.rowCount() == 2)
    select_thread(window, ADA)
    assert window.compose.send_button.text().replace("&", "") == "Open on the Phone"
    window.compose.text.setPlainText("Picnic?")
    window.send()
    wait_for(lambda: any("SENDTO" in c for c in shell.commands))
    assert "Open the phone's SMS app" in yes[-1][1]


def test_edge_the_window_closes_while_the_phone_answers():
    phone = make_phone()
    phone.delay = 0.5
    window = W.MessagesWindow(PHONE_A, phones=lambda c: [],
                              transport_factory=factory_for({PHONE_A.key: phone}))
    window.show()
    pump(0.1)
    window.close()
    pump(1.5)    # the answers come to a closed window: dropped, no error
    assert W.window_for(PHONE_A.key) is None


def test_happy_everything_has_a_name_for_a_screen_reader():
    window, _phone = open_window()
    for widget in (window.phone_box, window.search, window.thread_list, window.contact_list,
                   window.chat, window.compose.text, window.compose.recipients,
                   window.compose.sim, window.banner, window.busy.note, window.menu_button):
        assert widget.accessibleName(), type(widget).__name__
    for button in window.findChildren(QPushButton):
        if button.isVisible():
            assert button.text() or button.accessibleName()
        assert not button.autoDefault() and not button.isDefault()


# ---------------------------------------------------------------------------
# German
# ---------------------------------------------------------------------------

def _texts(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    texts = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("tr", "tr_n"):
            for arg in node.args[: 1 if node.func.id == "tr" else 3]:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    texts.add(arg.value)
        if isinstance(node, ast.Tuple) and len(node.elts) == 2 and all(
                isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts):
            pass
    return texts


def test_happy_every_text_has_a_german_translation_in_the_du_form():
    german = json.loads((ROOT / "resources" / "i18n" / "de.json").read_text(encoding="utf-8"))
    files = sorted((ROOT / "ui").glob("messages_*.py")) + sorted((ROOT / "core").glob("messages_*.py"))
    texts = set()
    for path in files:
        texts |= _texts(path)
    texts |= {"Text", "HTML page", "CSV table", "sending", "sent", "delivered", "failed", "draft",
              "Bluetooth", "USB", "ADB over the network", "Android phone"}
    missing = sorted(t for t in texts if t not in german)
    assert missing == []
    formal = [german[t] for t in texts if re.search(r"\b(Sie|Ihre?[nmrs]?|Ihnen)\b", german[t])]
    assert formal == []
    for text in texts:
        assert set(re.findall(r"\{(\w+)\}", text)) == set(re.findall(r"\{(\w+)\}", german[text])), text
