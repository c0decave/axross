"""A wait of ui.off_gui uses Qt's own modality - no filter of ours holds a
close or eats input (release review 0.15.186, N5-H1, N5-H2).

Before: ``run_off_gui`` held every window's close with an application
event filter, and (from review 4) every key and click too - real input
was eaten at the window, the note's Cancel could not be clicked, dialogs
opened during the wait were dead. Now:

* for the first MODAL_AFTER_MS the GUI thread only waits for the call -
  nothing runs in between (no timer, no close);
* then a window-modal note blocks the owner window through Qt; dialogs
  and windows opened meanwhile work as usual, a close of a window runs as
  it comes (a close the window refuses stays refused), and the callers
  check ``sip.isdeleted`` after their waits;
* long or remote calls never wait here (the editor's save runs in the
  background: a close during it waits for the save, and no second save
  starts).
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

from PyQt6 import sip  # noqa: E402
from PyQt6.QtCore import QEvent, Qt, QTimer  # noqa: E402
from PyQt6.QtGui import QColor, QImage  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMessageBox, QWidget  # noqa: E402

from core import previews as P  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from tests.bg_wait import finished, wait_background  # noqa: E402
from ui.off_gui import run_off_gui  # noqa: E402

APP = QApplication.instance() or QApplication([])


def _pump(seconds: float = 0.2) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        time.sleep(0.005)


def _window() -> QWidget:
    w = QWidget()
    w.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    w.show()
    return w


def _slow(seconds: float, value="done"):
    def fn():
        time.sleep(seconds)
        return value
    return fn


def test_happy_a_short_wait_paints_defers_input_and_its_note_is_window_modal():
    from ui import off_gui as OG

    owner = _window()
    order: list[str] = []
    QTimer.singleShot(0, lambda: order.append("timer"))
    # (the window system's input waits in Qt's queue meanwhile - its
    # ExcludeUserInputEvents: deferred by Qt, never eaten by axross)
    assert run_off_gui(_slow(0.05), parent=owner) == "done"
    order.append("returned")
    _pump(0.05)
    assert order == ["timer", "returned"]  # (the windows go on - timers, painting)
    seen: dict = {}

    def look() -> None:
        note = QApplication.activeModalWidget()
        seen["note"] = note
        seen["modality"] = note.windowModality() if note is not None else None
        seen["parent"] = note.parentWidget() if note is not None else None

    QTimer.singleShot(OG.MODAL_AFTER_MS + 100, look)  # (in the note's loop)
    assert run_off_gui(_slow(OG.MODAL_AFTER_MS / 1000 + 0.6), parent=owner) == "done"
    assert seen["note"] is not None
    assert seen["modality"] == Qt.WindowModality.WindowModal and seen["parent"] is owner
    assert QApplication.activeModalWidget() is None  # (the note gone with the wait)
    assert not any(hasattr(OG, n) for n in ("_CloseHold", "_close_hold", "_INPUT", "_hold"))
    owner.close()
    _pump()


def test_edge_a_window_opened_during_a_wait_works_and_closes_as_usual():
    late: list[QWidget] = []
    closed: list[bool] = []

    def open_and_close_late():
        q = QWidget()
        q.show()
        late.append(q)
        closed.append(q.close())

    QTimer.singleShot(0, open_and_close_late)
    assert run_off_gui(_slow(0.8)) == "done"
    assert closed == [True] and not late[0].isVisible()
    late[0].deleteLater()


def test_sad_a_close_refused_by_the_window_is_not_forced():
    """A close that comes during the wait runs then - and a window that
    says no stays open: nothing forces or replays it."""

    class Keeper(QWidget):
        asked = 0

        def closeEvent(self, event):  # noqa: N802 - Qt
            Keeper.asked += 1
            event.ignore()

    w = Keeper()
    w.show()
    QTimer.singleShot(0, w.close)
    run_off_gui(_slow(0.8))
    _pump()
    assert Keeper.asked == 1 and w.isVisible()
    w.deleteLater()
    _pump(0.05)


# -- the image viewer ------------------------------------------------------------


def test_sad_closing_the_image_viewer_during_a_decode_breaks_nothing(tmp_path, monkeypatch):
    from ui import viewer_window as VW
    from ui.image_viewer import ImageViewerDialog

    paths = []
    for n in "ab":
        image = QImage(40, 40, QImage.Format.Format_RGB32)
        image.fill(QColor("red"))
        path = tmp_path / f"{n}.png"
        image.save(str(path))
        paths.append(str(path))
    viewer = ImageViewerDialog(LocalFS(), paths[0], paths)
    VW.show_independent(viewer)
    real = P.decode_image

    def slow(backend, path, **kw):
        time.sleep(0.4)
        return real(backend, path, **kw)

    monkeypatch.setattr(P, "decode_image", slow)
    QTimer.singleShot(100, viewer.close)
    viewer._next()  # the decode waits (its note's loop); the close comes meanwhile
    # (conftest fails the test on an exception escaping into Qt): the viewer
    # may be gone once the wait is over - nothing of it is used then
    _pump()
    assert sip.isdeleted(viewer)


# -- the editor ------------------------------------------------------------------


def test_sad_alt_f4_during_a_save_starts_no_second_save(tmp_path, monkeypatch):
    from ui.editor_window import EditorWindow

    path = tmp_path / "f.txt"
    path.write_text("hello\n")
    window = EditorWindow()
    window.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    window.show()
    tab = window.open_file(LocalFS(), str(path))
    tab.editor.setPlainText("changed\n")
    tab.mark_modified()
    real = tab.document.save
    calls: list[str] = []

    def slow(*a, **k):
        calls.append(threading.current_thread().name)
        time.sleep(0.4)
        return real(*a, **k)

    tab.document.save = slow
    asked: list = []
    monkeypatch.setattr(QMessageBox, "question", staticmethod(
        lambda *a, **k: (asked.append(a), QMessageBox.StandardButton.Save)[1]))
    QTimer.singleShot(100, window.close)
    # (the save runs in the background since N5-H1: the close during it
    # waits for it, and the window closes once it is saved)
    assert finished(window.save_tab, tab) is True
    assert len(calls) == 1  # no second save started by the close
    assert asked == []  # nothing unsaved was left to ask about
    _pump(0.5)
    assert sip.isdeleted(window)
    assert path.read_text() == "changed\n"


def test_edge_the_editor_survives_its_window_going_during_a_save(tmp_path):
    """The guard behind the hold: a window deleted another way while the
    save runs (here: the C++ object, as a parent's deletion would) is not
    used afterwards."""
    from ui.editor_window import EditorWindow

    path = tmp_path / "g.txt"
    path.write_text("x\n")
    window = EditorWindow()
    window.show()
    tab = window.open_file(LocalFS(), str(path))
    tab.editor.setPlainText("y\n")
    tab.mark_modified()
    real = tab.document.save

    def slow(*a, **k):
        time.sleep(0.3)
        return real(*a, **k)

    tab.document.save = slow
    QTimer.singleShot(50, lambda: sip.delete(window))
    with mock.patch.object(QMessageBox, "critical") as critical:
        # (in the background since N5-H1: started now, written while the
        # window goes; nothing left to update, nothing said)
        assert window.save_tab(tab) is None
        assert wait_background()
    critical.assert_not_called()
    assert path.read_text() == "y\n"
