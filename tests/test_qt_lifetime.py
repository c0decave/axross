"""deleteLater() without the gap in which Python's cycle collector hollows an
object's slots (ui.qt_lifetime).

The crash (tests/test_toolbar_new_icons.py after other window tests,
SIGSEGV "line ??? in <lambda>" of ui/main_window.py): a test closed its
MainWindow with ``deleteLater()`` at the top level, where Qt does not run
the delete yet; PyQt had handed the window to C++. Its Python side was
dropped, a gen-2 collection cleared the lambdas still connected to it
(closure and globals NULL), and 1.5 s after the window was made its "left
phone changes" single-shot timer fired into its cleared lambda. Not the
dock-visibility lambda of _watch_dock_activity: those were not even
cleared, and disconnecting them changed nothing.
"""

from __future__ import annotations

import gc
import os
import subprocess
import sys
import textwrap
import weakref
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6 import sip  # noqa: E402
from PyQt6.QtCore import QCoreApplication, QEvent, QObject, QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication, QWidget  # noqa: E402

from ui import qt_lifetime as QL  # noqa: E402

APP = QApplication.instance() or QApplication([])
ROOT = Path(__file__).resolve().parent.parent


def _run_deferred_deletes() -> None:
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
    APP.processEvents()


# -- the crash, in a process of its own ----------------------------------------------------------

_WINDOW_SCRIPT = textwrap.dedent(
    """
    import faulthandler, gc, os, sys, tempfile, time, weakref
    from pathlib import Path
    from unittest import mock
    faulthandler.enable()
    sys.path.insert(0, sys.argv[1])
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PyQt6.QtWidgets import QApplication
    app = QApplication([])
    from ui.main_window import MainWindow
    home = Path(tempfile.mkdtemp())
    with mock.patch("pathlib.Path.home", return_value=home):
        win = MainWindow()
    win._reconnect_timer.stop()
    win.show(); app.processEvents()
    # (switching the view mode lets go of the one connection held from C++
    # alone, which kept the window's Python side reachable)
    win.thumbnail_view_action.trigger(); win.thumbnail_view_action.trigger()
    app.processEvents()
    win.close(); win.deleteLater(); app.processEvents()  # top level: not deleted yet
    del win
    gc.collect()
    end = time.monotonic() + 2.5  # past the window's 1.5 s single-shot timer
    while time.monotonic() < end:
        app.processEvents(); time.sleep(0.02)
    print("SURVIVED", flush=True)
    """
)


def test_regression_a_window_dropped_after_deletelater_survives_a_collection(tmp_path):
    """Crashed with SIGSEGV (exit -11) before: the window's timer fired into
    a lambda the collection had emptied."""
    script = tmp_path / "window_after_deletelater.py"
    script.write_text(_WINDOW_SCRIPT)
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen", HOME=str(tmp_path),
               XDG_CONFIG_HOME=str(tmp_path / "config"), XDG_DATA_HOME=str(tmp_path / "data"))
    proc = subprocess.run([sys.executable, "-X", "faulthandler", str(script), str(ROOT)],
                          capture_output=True, text=True, timeout=120, env=env, cwd=tmp_path)
    assert proc.returncode == 0 and "SURVIVED" in proc.stdout, (
        proc.returncode, proc.stdout[-500:], proc.stderr[-3000:])


# -- the helper ------------------------------------------------------------------------------------


class _Holder(QWidget):
    """A widget whose own lambda captures it - the cycle every pane has."""

    def __init__(self) -> None:
        super().__init__()
        self.fired = 0
        self.timer = QTimer(self)
        self.timer.timeout.connect(lambda: setattr(self, "fired", self.fired + 1))


def test_happy_kept_until_qt_deletes_it_then_let_go():
    holder = _Holder()
    QL.delete_later(holder)
    ref = weakref.ref(holder)
    del holder
    gc.collect()
    obj = ref()
    assert obj is not None and not sip.isdeleted(obj), "dropped before Qt deleted it"
    assert QL.is_kept(obj)
    obj.timer.timeout.emit()  # its lambda still whole
    assert obj.fired == 1
    del obj
    _run_deferred_deletes()
    _run_deferred_deletes()  # (the sweep runs on the next turn)
    gc.collect()
    assert ref() is None, "kept after Qt deleted it"
    assert not any(o is not None and QL.is_kept(o) for o in [ref()])


def test_edge_twice_and_already_deleted_are_harmless():
    holder = _Holder()
    before = QL.pending()
    QL.keep_until_destroyed(holder)
    QL.keep_until_destroyed(holder)
    assert QL.pending() == before + 1
    sip.delete(holder)  # deleted at once: destroyed fires, the entry goes
    APP.processEvents()
    assert QL.pending() == before
    QL.keep_until_destroyed(holder)  # a deleted object is not kept
    assert QL.pending() == before


def test_edge_a_plain_qobject_is_kept_too():
    obj = QObject()
    ref = weakref.ref(obj)
    QL.delete_later(obj)
    del obj
    gc.collect()
    assert ref() is not None
    _run_deferred_deletes()
    _run_deferred_deletes()
    gc.collect()
    assert ref() is None


# -- the classes closed with deleteLater keep their Python side -------------------------------------


def test_regression_a_closed_terminal_pane_keeps_its_python_side_until_deleted(monkeypatch):
    from ui.terminal_pane import TerminalPaneWidget

    monkeypatch.setenv("SHELL", "/bin/sh")
    term = TerminalPaneWidget(label="Local Shell", cwd=str(Path.home()))
    term.shutdown()
    term.setParent(None)
    term.deleteLater()
    ref = weakref.ref(term)
    del term
    gc.collect()
    assert ref() is not None and not sip.isdeleted(ref())
    _run_deferred_deletes()
    _run_deferred_deletes()
    gc.collect()
    assert ref() is None


def test_regression_a_placeholder_keeps_its_python_side_until_deleted():
    from ui.disconnected_pane import KIND_TERMINAL, DisconnectedPanePlaceholder

    holder = DisconnectedPanePlaceholder(KIND_TERMINAL, "lab", "/srv")
    holder.deleteLater()
    ref = weakref.ref(holder)
    del holder
    gc.collect()
    assert ref() is not None and QL.is_kept(ref())
    _run_deferred_deletes()
    _run_deferred_deletes()
    gc.collect()
    assert ref() is None
