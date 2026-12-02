"""Release review 0.15.186, round 5: no wait eats input.

* N5-H1: the wait of ui.off_gui held input with an event filter that saw
  a real key or click first at the window (a QWidgetWindow) and ate it -
  the note's Cancel could not be clicked, typed keys were lost.
* N5-H2: a dialog opened during a wait (Deploy Key's "Trust Host Key?")
  got no input either.
* N5-M1: Cancel was an OSError to its callers; the text editor then
  skipped its conflict check and overwrote a file changed on the server.

Every click and key here goes the way the window system's does: to the
top-level QWindow (QTest on ``windowHandle()``), through Qt's own
delivery - never straight to a widget.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QPoint, Qt, QTimer  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import (  # noqa: E402
    QAbstractButton,
    QApplication,
    QLineEdit,
    QMessageBox,
    QProgressDialog,
    QWidget,
)

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does

APP = QApplication.instance() or QApplication([])


def pump(until, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until():
            return True
        time.sleep(0.005)
    return bool(until())


def window_click(widget: QWidget) -> None:
    """A real click: on the widget's top-level window (its QWindow), at the
    widget's place - Qt finds the widget, as for the window system's click."""
    top = widget.window()
    handle = top.windowHandle()
    assert handle is not None, "the window is not shown"
    at = widget.mapTo(top, widget.rect().center())
    QTest.mouseClick(handle, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                     QPoint(at.x(), at.y()))


def window_keys(widget: QWidget, text: str) -> None:
    """Real keys: to the widget's top-level window (its QWindow); they
    reach whatever has the focus there."""
    handle = widget.window().windowHandle()
    for char in text:
        QTest.keyClick(handle, Qt.Key(ord(char.upper())), Qt.KeyboardModifier.NoModifier)


def button(container: QWidget, text: str) -> QAbstractButton:
    for found in container.findChildren(QAbstractButton):
        if found.text().replace("&", "") == text and found.isVisible():
            return found
    raise AssertionError(f"no button {text!r} in {container!r}")


def shown(kind, title: str = ""):
    for widget in QApplication.topLevelWidgets():
        if isinstance(widget, kind) and widget.isVisible() and \
                (not title or widget.windowTitle() == title):
            return widget
    return None


@pytest.fixture
def typing_window():
    """Another window with a line edit, focused, beside the one waiting."""
    holder = QWidget()
    holder.setWindowTitle("other window")
    edit = QLineEdit(holder)
    holder.resize(300, 80)
    holder.show()
    holder.activateWindow()
    edit.setFocus()
    pump(lambda: False, 0.05)
    yield edit
    holder.close()
    holder.deleteLater()


# -- the wait itself (ui.off_gui) ------------------------------------------------------------


def test_sad_the_notes_cancel_takes_a_real_click_and_cancel_is_no_os_error():
    from ui import off_gui as OG

    owner = QWidget()
    owner.resize(400, 300)
    owner.show()
    never = threading.Event()

    def click_cancel() -> None:
        note = shown(QProgressDialog, "Please Wait")
        assert note is not None and note.isModal()
        window_click(button(note, "Cancel"))

    QTimer.singleShot(OG.MODAL_AFTER_MS + 300, click_cancel)
    began = time.monotonic()
    try:
        with pytest.raises(OG.Cancelled) as caught:
            OG.run_off_gui(lambda: never.wait(30), parent=owner, text="Waiting…", timeout=20)
        assert not isinstance(caught.value, OSError)  # (no caller takes it for an I/O error)
        assert time.monotonic() - began < 5
        assert shown(QProgressDialog, "Please Wait") is None
    finally:
        never.set()
        owner.close()
        owner.deleteLater()


def test_happy_other_windows_take_real_keys_while_a_wait_runs(typing_window):
    from ui import off_gui as OG

    owner = QWidget()
    owner.resize(300, 200)
    owner.show()
    typed: list[str] = []

    def type_there() -> None:
        typing_window.window().activateWindow()
        typing_window.setFocus()
        window_keys(typing_window, "abc")
        typed.append(typing_window.text())

    QTimer.singleShot(OG.MODAL_AFTER_MS + 300, type_there)
    try:
        assert OG.run_off_gui(lambda: time.sleep(1.2) or "done", parent=owner) == "done"
        # (the keys reached the other window during the wait - none eaten)
        assert typed == ["abc"]
    finally:
        owner.close()
        owner.deleteLater()


def test_sad_a_dialog_opened_during_a_wait_takes_real_clicks():
    from ui import off_gui as OG

    owner = QWidget()
    owner.resize(300, 200)
    owner.show()
    answers: list = []

    def ask() -> None:
        box = QMessageBox(QMessageBox.Icon.Question, "Trust Host Key?", "Trust it?",
                          QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        QTimer.singleShot(200, lambda: window_click(box.button(QMessageBox.StandardButton.Yes)))
        answers.append(box.exec())

    QTimer.singleShot(OG.MODAL_AFTER_MS + 200, ask)
    try:
        assert OG.run_off_gui(lambda: time.sleep(1.5) or 7, parent=owner) == 7
        assert answers == [QMessageBox.StandardButton.Yes]
    finally:
        owner.close()
        owner.deleteLater()


def test_edge_a_wait_that_cannot_be_cancelled_says_so_and_a_timeout_ends_any(monkeypatch):
    from ui import off_gui as OG

    owner = QWidget()
    owner.show()
    said: list[str] = []

    def click_cancel() -> None:
        note = shown(QProgressDialog, "Please Wait")
        window_click(button(note, "Cancel"))
        QTimer.singleShot(100, lambda: said.append(note.labelText()))

    QTimer.singleShot(OG.MODAL_AFTER_MS + 300, click_cancel)
    try:
        assert OG.run_off_gui(lambda: time.sleep(1.5) or "written", parent=owner,
                              text="Writing…", cancellable=False) == "written"
        assert said and "cannot be cancelled now" in said[0]
        never = threading.Event()
        with pytest.raises(OG.GaveUp):
            OG.run_off_gui(lambda: never.wait(30), parent=owner, timeout=0.8)
        never.set()
        assert not any(hasattr(OG, n) for n in ("_CloseHold", "_close_hold", "_INPUT"))
    finally:
        owner.close()
        owner.deleteLater()


# -- the text editor: the save in the background, Cancel never skips the check ---------------


class _SlowBackend:
    """A file on a 'server' whose reads wait for a gate (a stuck read)."""

    name = "slow"

    def __init__(self, data: bytes) -> None:
        self.files = {"/f.txt": data}
        self.gate = threading.Event()
        self.reads = 0

    def separator(self):
        return "/"

    def open_read(self, path):
        import io

        self.reads += 1
        if self.reads > 1:  # (the first read is the open; later ones the conflict check)
            self.gate.wait(30)
        return io.BytesIO(self.files[path])

    def stat(self, path):
        from types import SimpleNamespace

        return SimpleNamespace(size=len(self.files[path]), mtime=0, size_human="9 B")


def test_sad_cancelling_the_editors_conflict_check_saves_nothing(monkeypatch, typing_window):
    from ui import text_editor as TE

    backend = _SlowBackend(b"original\n")
    written: list = []
    monkeypatch.setattr(TE.TextEditorDialog, "_save_atomic",
                        lambda self, content: written.append(content))
    dialog = TE.TextEditorDialog(backend, "/f.txt", background=False)
    dialog.show()
    try:
        assert pump(lambda: dialog._loaded_once)
        backend.files["/f.txt"] = b"someone else's change\n"  # changed on the server meanwhile
        dialog._editor.setPlainText("my edit\n")
        dialog._save_file()
        # The window takes input meanwhile: keys typed elsewhere arrive at once.
        typing_window.window().activateWindow()
        typing_window.setFocus()
        window_keys(typing_window, "xy")
        assert typing_window.text() == "xy"
        assert dialog._editor.isReadOnly()  # (its own text is off while it saves)
        note = None
        assert pump(lambda: shown(QProgressDialog, "Save") is not None, 5)
        note = shown(QProgressDialog, "Save")
        window_click(button(note, "Cancel"))
        assert pump(lambda: not dialog._saving, 5)
        assert written == []  # nothing written: the check was not skipped
        assert "cancelled" in dialog._status_label.text()
        assert not dialog._editor.isReadOnly() and dialog._modified
    finally:
        backend.gate.set()
        dialog._modified = False
        dialog.close()
        dialog.deleteLater()


# -- Deploy Key: the host-key question during the deploy takes real input ------------------


def test_sad_deploy_key_to_a_new_server_answers_the_host_key_question(tmp_path, monkeypatch):
    from tests.test_deploy_key_off_gui import FakeSession
    from ui import connection_dialog as CD

    from core.profiles import ConnectionProfile, ProfileManager

    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_ed25519.pub").write_text("ssh-ed25519 AAAAtest me@host\n")
    monkeypatch.setattr(Path, "home", lambda: home)
    from types import SimpleNamespace

    class NewServer(FakeSession):
        def connect(self, password="", key_passphrase="", on_unknown_host=None):
            # (a server not in known_hosts: the question the real one asks)
            FakeSession.asked.append(on_unknown_host(SimpleNamespace(
                host="srv.example", key_type="ssh-ed25519", fingerprint_sha256="AAAA")))
            if not FakeSession.asked[-1]:
                raise OSError("host key rejected")

    monkeypatch.setattr(CD, "SSHSession", NewServer)
    written: dict = {}
    monkeypatch.setattr("core.atomic_io.atomic_write",
                        lambda session, path, data: written.__setitem__(path, data))
    FakeSession.files, FakeSession.threads, FakeSession.asked = {}, [], []
    from PyQt6.QtWidgets import QInputDialog

    monkeypatch.setattr(QInputDialog, "getItem", lambda *a, **k: ("id_ed25519.pub", True))
    infos: list[str] = []
    monkeypatch.setattr(QMessageBox, "information",
                        staticmethod(lambda parent, title, text, *a, **k: infos.append(text)))
    with mock.patch("core.profiles.CONFIG_DIR", tmp_path), \
            mock.patch("core.profiles.PROFILES_FILE", tmp_path / "profiles.json"):
        profile = ConnectionProfile(name="srv", protocol="sftp", host="srv.example", username="u")
        dialog = CD.ConnectionDialog(ProfileManager(), profile=profile)
        monkeypatch.setattr(dialog, "_validate", lambda: True)
        dialog.show()
        try:
            clicked: list[bool] = []

            def answer_yes() -> None:
                # (a timer: it runs inside the box's own event loop, as a user does)
                box = shown(QMessageBox, "Trust Host Key?")
                if box is not None and not clicked:
                    clicked.append(True)
                    window_click(box.button(QMessageBox.StandardButton.Yes))

            answerer = QTimer()
            answerer.setInterval(50)
            answerer.timeout.connect(answer_yes)
            answerer.start()
            dialog._deploy_ssh_key()
            assert not dialog._btn_deploy_key.isEnabled()  # (its button off while it runs)
            assert pump(lambda: dialog._btn_deploy_key.isEnabled(), 15)
            answerer.stop()
            assert clicked, "no host-key question came up"
            assert FakeSession.asked == [True]
            assert written == {"/home/u/.ssh/authorized_keys": b"ssh-ed25519 AAAAtest me@host\n"}
            assert infos and "Successfully deployed id_ed25519.pub" in infos[-1]
        finally:
            dialog.close()
            dialog.deleteLater()


# -- batch rename: it cannot be cancelled halfway, and says so -----------------------------


def test_edge_batch_rename_cannot_be_cancelled_halfway_and_says_so(tmp_path):
    from core.local_fs import LocalFS
    from ui import background_task as BT
    from ui.batch_rename_dialog import BatchRenameDialog

    for n in range(3):
        (tmp_path / f"a{n}.txt").write_text("x")
    backend = LocalFS()
    gate = threading.Event()
    real = BatchRenameDialog._rename_all

    def slow(self, *a, **k):
        gate.wait(10)
        return real(self, *a, **k)

    with mock.patch.object(BatchRenameDialog, "_rename_all", slow), \
            mock.patch.object(BT, "BUSY_AFTER_MS", 50):
        from models.file_item import FileItem

        dialog = BatchRenameDialog(backend, str(tmp_path),
                                   [FileItem(name=f"a{n}.txt") for n in range(3)])
        dialog._find_edit.setText("a")
        dialog._replace_edit.setText("b")
        dialog.show()
        try:
            dialog._apply()
            assert pump(lambda: shown(QProgressDialog, "Batch Rename") is not None, 5)
            note = shown(QProgressDialog, "Batch Rename")
            window_click(button(note, "Cancel"))
            assert pump(lambda: "cannot be cancelled now" in note.labelText(), 3)
            assert dialog._running
            gate.set()
            assert pump(lambda: not dialog._running, 10)
            assert sorted(p.name for p in tmp_path.iterdir()) == ["b0.txt", "b1.txt", "b2.txt"]
        finally:
            gate.set()
            dialog.deleteLater()
