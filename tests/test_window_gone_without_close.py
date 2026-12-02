"""A main window deleted without a close (no shutdown() of its transfers)
must not take its running transfer threads with it.

Found in the 0.15.186 release runs: an xdist worker died in
tests/test_markdown_preview_loads_no_resource.py's FIFO test - a test that
only waits for a child process - with "QThread: Destroyed while thread is
still running": an earlier test's window, deleted without a close, was
collected meanwhile, and with it its TransferManager's worker pool. The
manager now hands a pool it is collected with over (core.transfer_manager
_orphan_pool): the threads are told to stop and kept until they end.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

ROOT = Path(__file__).resolve().parents[1]

_CHILD = textwrap.dedent("""
    import gc, os, sys
    sys.path.insert(0, sys.argv[1])
    from PyQt6.QtCore import QCoreApplication, QEvent
    from PyQt6.QtWidgets import QApplication
    app = QApplication([sys.argv[0]])
    from ui.main_window import MainWindow
    win = MainWindow()
    win._reconnect_timer.stop()
    win.show()
    for _ in range(5):
        app.processEvents()
    assert all(thread.isRunning() for _w, thread in win._transfer_manager._pool)
    win.deleteLater()  # (no close(): its transfers are not shut down)
    del win
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
    gc.collect()
    for _ in range(5):
        app.processEvents()
    gc.collect()
    from core import transfer_manager as TM
    print("SURVIVED", len(TM._ORPHANED), flush=True)
    os._exit(0)
""")


def test_sad_a_window_deleted_without_a_close_keeps_its_transfer_threads_until_they_end():
    out = subprocess.run([sys.executable, "-c", _CHILD, str(ROOT)], cwd=ROOT,
                         capture_output=True, text=True, timeout=180,
                         env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
    # (before: SIGABRT, "QThread: Destroyed while thread '' is still running")
    assert "Destroyed while thread" not in out.stderr, out.stderr[-2000:]
    assert out.returncode == 0 and "SURVIVED" in out.stdout, (out.returncode, out.stderr[-2000:])
