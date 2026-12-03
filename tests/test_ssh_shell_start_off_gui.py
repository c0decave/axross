"""An SSH terminal opens its channel, pty and shell off the GUI thread.

Found by the second audit (feedback: no blocked windows): Start in the
terminal dock, Open Terminal Here on an SSH pane and a restored shell
pane opened the channel, asked for the pty and started the shell on the
GUI thread - three round trips, the window frozen for a slow server.
They run on a worker now - and since release review 0.15.186 (N4-H2)
start() returns at once: the wait held every key and click.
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

from PyQt6.QtCore import QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

APP = QApplication.instance() or QApplication([])

# TICKS_NOTE: a timer that ticked at all ran during the wait - a GUI thread
# held by the call gets none (the timer stops before the loop runs again).
# How often it ticked depends on the host's load, so only "at all" counts.


class Channel:
    def __init__(self, log) -> None:
        self.log, self.closed = log, False
        self.sent: list[bytes] = []

    def get_pty(self, **kw):
        self.log.append(("pty", threading.current_thread().name, kw))
        time.sleep(0.15)

    def invoke_shell(self):
        self.log.append(("shell", threading.current_thread().name, None))
        time.sleep(0.15)

    def sendall(self, data):
        self.sent.append(data)

    def recv_ready(self):
        return False

    def close(self):
        self.closed = True


class Transport:
    def __init__(self) -> None:
        self.log: list = []

    def open_session(self):
        self.log.append(("open", threading.current_thread().name, None))
        time.sleep(0.15)
        return Channel(self.log)

    def is_active(self):
        return True


def _started(backend, seconds: float = 5.0) -> None:
    """Pump and read until the shell is open (or failed): start() returns at once."""
    end = time.monotonic() + seconds
    while backend._starting and time.monotonic() < end:
        APP.processEvents()
        backend._take_started()  # (what the first read() does)
        time.sleep(0.01)


def test_happy_the_shell_starts_off_the_gui_thread_with_its_size():
    from ui import terminal_widget as TW

    transport = Transport()
    backend = TW.SSHTerminalSession(transport, rows=30, cols=100)
    backend.colours = True  # (not the settings of whoever runs the test)
    began = time.monotonic()
    backend.start()
    # (it returns at once: run_off_gui held every key and click for the
    # three round trips - release review 0.15.186, N4-H2)
    assert time.monotonic() - began < 0.1
    assert backend.is_active
    _started(backend)
    assert [step for step, _t, _kw in transport.log] == ["open", "pty", "shell"]
    assert all(thread != "MainThread" for _s, thread, _kw in transport.log)
    # (TERM: core.shell_start, "Colours as in my shell" - on unless switched off)
    assert transport.log[1][2] == {"term": "xterm-256color", "width": 100, "height": 30}
    assert backend.is_active and backend._channel is not None


def _backend_class():
    from ui import terminal_widget as TW

    return TW.SSHTerminalSession


def test_sad_a_read_timer_during_the_start_does_not_end_the_session():
    """Found by the review: the dock's 50 ms read timer ran during the
    wait, saw no channel yet and closed the new session - the remote shell
    stayed open with nobody reading it."""
    transport = Transport()
    backend = _backend_class()(transport)
    seen: list[bool] = []
    timer = QTimer()
    timer.setInterval(20)
    timer.timeout.connect(lambda: (seen.append(backend.is_active), backend.read()))
    timer.start()
    try:
        backend.start()
        _started(backend)
    finally:
        timer.stop()
    assert seen and all(seen)  # active all along
    assert backend.is_active and backend._channel is not None


def test_happy_input_typed_while_it_starts_reaches_the_shell():
    sent: list[bytes] = []

    class Taking(Channel):
        def send_ready(self):
            return True

        def send(self, data):
            sent.append(bytes(data))
            return len(data)

    class T(Transport):
        def open_session(self):
            time.sleep(0.15)
            return Taking(self.log)

    backend = _backend_class()(T(), suppress_history=False)
    backend.start()
    backend.write(b"ls\n")  # (before the shell is up: it waits in the queue)
    _started(backend)
    assert b"".join(sent) == b"ls\n"


def test_sad_a_failing_pty_closes_the_channel_it_opened_and_says_why():
    closed: list[bool] = []

    class Broken(Channel):
        def get_pty(self, **kw):
            raise OSError("no pty")

        def close(self):
            closed.append(True)

    class T(Transport):
        def open_session(self):
            return Broken(self.log)

    backend = _backend_class()(T())
    backend.start()
    _started(backend)
    assert closed == [True]
    said = backend.read()  # (the reason, once - then the session is over)
    assert b"no pty" in said
    assert not backend.is_active


def test_edge_closed_while_starting_closes_the_arriving_channel():
    transport = Transport()
    backend = _backend_class()(transport)
    backend.start()
    backend.close()
    _started(backend)
    assert backend._channel is None and not backend.is_active
