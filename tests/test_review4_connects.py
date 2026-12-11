"""Release review 0.15.186, round 4, N4-H2: a connect never holds input.

A restored remote pane connected through ``connect_off_gui`` - a wait
that held every key, click and the window's close for the whole
connect: 10.6 s per hung server. It connects in the background now (the
Quick Connect worker), the placeholder says so and offers Cancel; a late
connection of a cancelled pane is given back. A profile terminal's
connect and an SSH shell's start went the same way.

The server here accepts and never answers (a hung sshd).
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")
pytest.importorskip("paramiko")

from PyQt6.QtCore import QEvent, Qt  # noqa: E402
from PyQt6.QtGui import QKeyEvent  # noqa: E402
from PyQt6.QtWidgets import QApplication, QInputDialog, QLineEdit, QMessageBox  # noqa: E402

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


class Silent:
    """A listener that accepts and never says a word."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.conns: list[socket.socket] = []
        self.closed = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self.closed:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(conn)

    def close(self) -> None:
        self.closed = True
        for conn in self.conns:
            conn.close()
        try:  # (wakes the accept() blocked on it: close alone does not on Linux)
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
@pytest.fixture
def silent():
    server = Silent()
    yield server
    server.close()


@pytest.fixture
def window(tmp_path, monkeypatch):
    from unittest import mock

    from core import profiles as P
    from ui import main_window as MW

    monkeypatch.setattr(P, "PROFILES_FILE", tmp_path / "profiles.json")
    monkeypatch.setattr(QInputDialog, "getText", staticmethod(lambda *a, **k: ("pw", True)))
    for kind in ("information", "warning", "critical"):
        monkeypatch.setattr(QMessageBox, kind, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    with mock.patch("pathlib.Path.home", return_value=tmp_path):
        win = MW.MainWindow()
    win._reconnect_timer.stop()
    win._quit_with_transfers = True
    win.show()
    yield win
    win.close()
    # (the connect workers end once the listener is gone: waited for)
    pump(lambda: all(t.thread is None or not t.thread.isRunning()
                     for t in getattr(win, "_connect_tasks", [])), 30)
    win.deleteLater()
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def _profile(window, port: int):
    from core.profiles import ConnectionProfile

    profile = ConnectionProfile(name="hung", protocol="sftp", host="127.0.0.1", port=port,
                                username="u", auth_type="password", store_password=False)
    window._profile_manager._profiles["hung"] = profile
    return profile


def _typed_within(seconds: float) -> bool:
    """A key posted to a line edit (as the window system would) arrives within *seconds*."""
    edit = QLineEdit()
    edit.show()
    try:
        QApplication.postEvent(edit, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_A,
                                               Qt.KeyboardModifier.NoModifier, "a"))
        return pump(lambda: edit.text() == "a", seconds)
    finally:
        edit.close()
        edit.deleteLater()


def test_sad_a_restored_pane_against_a_hung_server_holds_no_key_and_no_quit(window, silent):
    _profile(window, silent.port)
    assert window._restore_pane(window._root_splitter, {
        "type": "pane", "profile": "hung", "path": "/srv"}) is None
    placeholder = window._pane_placeholders[-1]
    # its keyring read, then the connect: under way, the placeholder says so
    assert pump(lambda: placeholder.connecting(), 5)
    assert placeholder._note.text().startswith("Connecting")
    assert silent.conns or pump(lambda: silent.conns, 5)  # (the server was reached)
    # a key typed meanwhile arrives at once - connect_off_gui held it 10 s
    assert _typed_within(0.2)
    # Cancel: the placeholder is free again, a late answer dropped
    placeholder.cancel_button.click()
    assert not placeholder.connecting() and "cancelled" in placeholder._note.text()
    assert placeholder in window._pane_placeholders
    # and Quit works while a connect runs
    assert window._restore_pane(window._root_splitter, {
        "type": "pane", "profile": "hung", "path": "/srv"}) is None
    assert pump(lambda: window._pane_placeholders[-1].connecting(), 5)
    began = time.monotonic()
    window.close()
    assert time.monotonic() - began < 0.5 and not window.isVisible()
    silent.close()


def test_sad_a_profile_terminal_against_a_hung_server_holds_no_key(window, silent):
    from ui.terminal_pane import TerminalPaneWidget

    profile = _profile(window, silent.port)
    began = time.monotonic()
    term = TerminalPaneWidget(label="hung", profile=profile,
                              connection_manager=window._connection_manager)
    try:
        assert time.monotonic() - began < 0.5  # (made at once: it connects in the background)
        assert pump(lambda: term._connecting and silent.conns, 5)
        assert "Connecting" in term._terminal.toPlainText()
        assert _typed_within(0.2)
        term.shutdown()  # (closed meanwhile: the late connection is given back)
        silent.close()
        assert pump(lambda: not term._connecting, 30)
    finally:
        term.deleteLater()

