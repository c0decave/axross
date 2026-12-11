"""Host Key Changed (ui.host_key_dialog): what it shows, and that Cancel is
what Enter and Escape answer.

The replacement itself is tested in tests/test_host_key_replace.py; here:
the dialog names host, port, route, both fingerprints (``SHA256:...``) and
where the old key is stored; "Remove old key and trust the new one" is a
destructive, non-default button that opens only once "I checked the new
fingerprint" is ticked; the GUI's host-key questions (Connect, Test
Connection, Deploy Key, terminals) all route a changed key here, and the
worker bridge passes on nothing but REPLACE_HOST_KEY.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import Qt, QTimer  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from core.host_key_change import (  # noqa: E402
    REPLACE_HOST_KEY,
    StoredHostKey,
    asks_about_changed,
    asks_about_changed_host_keys,
)
from core.ssh_client import HostKeyMismatchError, UnknownHostKeyError  # noqa: E402
from ui.host_key_dialog import (  # noqa: E402
    ChangedHostKeyDialog,
    ask_changed_host_key,
    changed_key_details,
)


class _Bot:
    """The few pytest-qt calls these tests use, on QTest (no new dependency)."""

    def __init__(self) -> None:
        self.widgets: list = []

    def addWidget(self, widget) -> None:  # noqa: N802 - pytest-qt's name
        self.widgets.append(widget)

    @staticmethod
    def waitExposed(widget) -> None:  # noqa: N802
        QTest.qWaitForWindowExposed(widget)

    @staticmethod
    def mouseClick(widget, button) -> None:  # noqa: N802
        QTest.mouseClick(widget, button)

    @staticmethod
    def keyClick(widget, key) -> None:  # noqa: N802
        QTest.keyClick(widget, key)

    @staticmethod
    def waitUntil(predicate, timeout: int = 5000) -> None:  # noqa: N802
        deadline = time.monotonic() + timeout / 1000
        while not predicate():
            if time.monotonic() > deadline:
                raise AssertionError("timed out waiting")
            QApplication.processEvents()
            time.sleep(0.01)


#: Kept for the whole run: a QApplication dropped with a fixture took the
#: windows of later tests in this worker with it.
_APP = QApplication.instance() or QApplication(sys.argv)


@pytest.fixture
def qtbot():
    bot = _Bot()
    yield bot
    for widget in bot.widgets:
        widget.close()
        widget.deleteLater()
    QApplication.processEvents()


def _error(via: str = "") -> HostKeyMismatchError:
    old = StoredHostKey("/home/u/.ssh/known_hosts", 7, "ssh-ed25519",
                        "oldOLDoldOLDoldOLDoldOLDoldOLDoldOLDoldOLD12", b"old")
    return HostKeyMismatchError(
        "192.168.56.104", "ssh-ed25519", "newNEWnewNEWnewNEWnewNEWnewNEWnewNEWnewNEW34",
        hostname="192.168.56.104", port=22, via=via, old_keys=(old,), new_key=object(),
        known_hosts_path="/home/u/.ssh/known_hosts")


@pytest.fixture
def box(qtbot):
    dialog = ChangedHostKeyDialog(_error("ssh -J bastion.example -W %h:%p"))
    qtbot.addWidget(dialog)
    dialog.open()
    qtbot.waitExposed(dialog)
    return dialog


def test_happy_the_dialog_shows_host_route_both_fingerprints_and_the_file_line(box):
    text = box.text() + "\n" + box.informativeText()
    assert "192.168.56.104" in text and "port 22" in text
    assert "ssh -J bastion.example -W %h:%p" in text
    assert "ssh-ed25519 SHA256:oldOLDoldOLDoldOLDoldOLDoldOLDoldOLDoldOLD12" in text
    assert "ssh-ed25519 SHA256:newNEWnewNEWnewNEWnewNEWnewNEWnewNEWnewNEW34" in text
    assert "/home/u/.ssh/known_hosts, line 7" in text
    assert "reinstalled" in text and "administrator" in text
    assert box.textFormat() == Qt.TextFormat.PlainText


def test_edge_no_route_line_for_a_direct_connection():
    assert "Through" not in changed_key_details(_error())


def test_happy_the_buttons_cancel_default_replace_destructive(box):
    assert box.defaultButton() is box.cancel_button
    assert box.escapeButton() is box.cancel_button
    assert box.buttonRole(box.replace_button) == QMessageBox.ButtonRole.DestructiveRole
    assert box.replace_button.text() == "Remove old key and trust the new one"
    assert not box.replace_button.isDefault() and not box.replace_button.autoDefault()


def test_happy_tick_then_replace_answers_replace(box, qtbot):
    assert not box.replace_button.isEnabled()
    qtbot.mouseClick(box.replace_button, Qt.MouseButton.LeftButton)
    assert box.isVisible()  # (disabled: nothing happened)
    box.checked_box.setChecked(True)
    assert box.replace_button.isEnabled()
    qtbot.mouseClick(box.replace_button, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: not box.isVisible())
    assert box.answer() == REPLACE_HOST_KEY


@pytest.mark.parametrize("key", [Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Escape])
@pytest.mark.parametrize("ticked", [False, True])
def test_sad_enter_and_escape_cancel(box, qtbot, key, ticked):
    if ticked:
        box.checked_box.setChecked(True)
        box.checked_box.setFocus()
    target = QApplication.focusWidget() or box
    qtbot.keyClick(target, key)
    qtbot.waitUntil(lambda: not box.isVisible())
    assert box.clickedButton() is box.cancel_button
    assert box.answer() is False


def test_sad_ask_marks_a_cancel_declined():
    error = _error()

    def press_escape():
        modal = QApplication.activeModalWidget()
        if isinstance(modal, ChangedHostKeyDialog):
            modal.reject()
        else:
            QTimer.singleShot(20, press_escape)

    QTimer.singleShot(20, press_escape)
    assert ask_changed_host_key(None, error) is False
    assert error.declined is True


# -- the GUI's host-key questions ------------------------------------------------


@pytest.mark.parametrize("owner", ["ui.main_window.MainWindow",
                                   "ui.connection_dialog.ConnectionDialog"])
def test_happy_every_gui_question_routes_a_changed_key_here(owner, monkeypatch):
    import importlib

    module, cls = owner.rsplit(".", 1)
    method = getattr(importlib.import_module(module), cls)._confirm_unknown_host
    assert asks_about_changed(method)
    seen = []
    # (the unknown-key question must not open for it - nor hang the test)
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: pytest.fail("asked as an unknown key"))
    monkeypatch.setattr("ui.host_key_dialog.ask_changed_host_key",
                        lambda parent, err: seen.append(err) or REPLACE_HOST_KEY)
    error = _error()
    assert method(None, error) == REPLACE_HOST_KEY
    assert seen == [error]


def test_happy_the_unknown_key_question_is_unchanged(monkeypatch):
    from ui.main_window import MainWindow

    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: QMessageBox.StandardButton.Yes)
    monkeypatch.setattr("ui.host_key_dialog.ask_changed_host_key",
                        lambda *a: pytest.fail("asked about a changed key"))
    assert MainWindow._confirm_unknown_host(None, UnknownHostKeyError("h", "ssh-rsa", "x")) is True


# -- the worker bridge (core.connect_worker.HostKeyPrompt) -------------------------


def _ask_from_worker(qtbot, bridge, error):
    bridge.request.connect(bridge.handle_request, Qt.ConnectionType.QueuedConnection)
    out = {}
    thread = threading.Thread(target=lambda: out.setdefault("answer", bridge.ask(error)))
    thread.start()
    qtbot.waitUntil(lambda: "answer" in out, timeout=5000)
    thread.join()
    return out["answer"]


def test_happy_the_bridge_passes_replace_from_a_marked_prompt(qtbot):
    from core.connect_worker import HostKeyPrompt

    bridge = HostKeyPrompt()
    bridge.set_prompt(asks_about_changed_host_keys(lambda err: REPLACE_HOST_KEY))
    assert asks_about_changed(bridge.ask)
    assert _ask_from_worker(qtbot, bridge, _error()) == REPLACE_HOST_KEY


@pytest.mark.parametrize("marked", [True, False])
def test_sad_the_bridge_turns_a_plain_yes_into_no(qtbot, marked):
    from core.connect_worker import HostKeyPrompt

    asked = []
    prompt = lambda err: asked.append(err) or True  # noqa: E731
    bridge = HostKeyPrompt()
    bridge.set_prompt(asks_about_changed_host_keys(prompt) if marked else prompt)
    assert _ask_from_worker(qtbot, bridge, _error()) is False
    # An unmarked prompt (one written for unknown keys) is never shown it.
    assert len(asked) == (1 if marked else 0)


def test_edge_the_bridge_still_answers_unknown_keys(qtbot):
    from core.connect_worker import HostKeyPrompt

    bridge = HostKeyPrompt()
    bridge.set_prompt(lambda err: "yes")
    assert _ask_from_worker(qtbot, bridge, UnknownHostKeyError("h", "ssh-rsa", "x")) is True


# -- release review of 0.15.189: mutation survivors HK16, HK2 ----------------------------------------


def test_sad_the_replace_button_without_the_tick_answers_no(box, qtbot):
    """HK16: the button is disabled until the tick - and answer() checks the
    tick itself as well (a button enabled some other way replaces nothing)."""
    box.replace_button.setEnabled(True)
    assert not box.checked_box.isChecked()
    qtbot.mouseClick(box.replace_button, Qt.MouseButton.LeftButton)
    assert box.clickedButton() is box.replace_button
    assert box.answer() is False


def test_sad_the_bridge_itself_never_passes_replace_from_an_unmarked_prompt():
    """HK2: ask() keeps unmarked prompts from changed keys; handle_request
    holds the same line on its own (a question that reaches it another way)."""
    from core.connect_worker import HostKeyPrompt

    bridge = HostKeyPrompt()
    bridge.set_prompt(lambda err: REPLACE_HOST_KEY)  # (not marked)
    bridge.handle_request(_error())
    assert bridge._answer is False
    bridge.set_prompt(asks_about_changed_host_keys(lambda err: REPLACE_HOST_KEY))
    bridge.handle_request(_error())
    assert bridge._answer == REPLACE_HOST_KEY
