"""The application ends cleanly while a worker still parses a guide.

Release review 0.15.186 (N7): under load the app child of
tests/test_extension_start_matrix.py died with SIGSEGV after "Cleanup
complete" (10 of 40 starts with every extension and a CPU hog beside it).
Its crash.log showed the import warm-up thread (ui.import_warmup) inside
QTextDocument.setMarkdown of the Handbook (ui.guide_view.prebuild) while the
main thread deleted the Qt objects at the exit (core.qt_exit). Now the end of
the event loop stops the warm-up and waits for the guide documents being
parsed (import_warmup.finish) before Qt is taken down; with that, 0 of 50
starts crashed under the same load.
"""

from __future__ import annotations

import importlib.util
import multiprocessing
import os
import sys
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CYCLES = 6


def _matrix():
    spec = importlib.util.spec_from_file_location("extension_matrix",
                                                  ROOT / "scripts" / "extension_matrix.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["extension_matrix"] = module
    spec.loader.exec_module(module)
    return module


def _usable_cpus() -> int:
    """The CPUs this process may run on (a container's share), not the
    host's: os.cpu_count() saw 64 in a 4-CPU sandbox - 128 hogs for 10
    minutes slowed every other test of a parallel run."""
    try:
        return len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return os.cpu_count() or 2


def _spin(end: float) -> None:
    while time.time() < end:
        pass


def test_sad_the_app_exits_cleanly_while_its_warm_up_parses_the_handbook_under_load():
    """N starts of the real app with every bundled extension (a long end:
    each is unloaded), quitting as soon as the window is shown, every CPU
    busy beside it: exit 0 each time. (The setting the review's run crashed
    in: before the fix a quarter of such starts ended with SIGSEGV.)"""
    XM = _matrix()
    app = [sys.executable, str(ROOT / "main.py")]
    ids = XM.bundled_ids()
    end = time.time() + 600
    hogs = [multiprocessing.Process(target=_spin, args=(end,), daemon=True)
            for _ in range(2 * max(2, _usable_cpus()))]
    for hog in hogs:
        hog.start()
    try:
        results = []
        for _cycle in range(CYCLES):
            result = XM.start(app, ids, extra_env={"PYTHONFAULTHANDLER": "1"})
            results.append((result.returncode, result.window, result.output[-1500:]))
    finally:
        for hog in hogs:
            hog.terminate()
        for hog in hogs:  # (reaped: no zombies left for the rest of the run)
            hog.join(5)
    assert all(code == 0 and window for code, window, _out in results), results


@pytest.fixture
def app():
    from PyQt6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


def test_happy_finish_waits_for_a_guide_being_parsed_and_starts_no_more(app, monkeypatch):
    from ui import guide_view as GV
    from ui import import_warmup as IW

    monkeypatch.setattr(GV, "_STOPPING", threading.Event())
    monkeypatch.setattr(GV, "_THREADS", [])
    monkeypatch.setattr(IW, "_stopping", threading.Event())
    monkeypatch.setattr(IW, "_started", [])
    entered, release = threading.Event(), threading.Event()
    real = GV.prebuild

    def slow(text):
        entered.set()
        release.wait(5)
        real(text)

    monkeypatch.setattr(GV, "prebuild", slow)
    thread = GV.start_prebuild("# a guide")
    assert thread is not None and entered.wait(5)
    threading.Timer(0.3, release.set).start()
    started = time.monotonic()
    assert IW.finish(timeout=10) is True
    assert time.monotonic() - started >= 0.25 and not thread.is_alive()
    # after the end: nothing new is begun
    assert GV.start_prebuild("# another") is None
    monkeypatch.setattr(GV, "prebuild", real)
    GV.prebuild("# late")
    assert GV.take_prebuilt("# late") is None


def test_edge_main_waits_for_the_workers_before_qt_is_taken_down():
    source = (ROOT / "main.py").read_text(encoding="utf-8")
    run = source[source.index("    status = app.exec()"):]
    assert run.index("import_warmup.finish()") < run.index("delete_python_owned_qobjects()")
