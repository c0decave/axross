"""The first right-click on a file pane never waits for fusepy's import.

Importing core.fuse_mount imports fusepy, whose library lookup runs
``ldconfig`` in a subprocess and waits for it: the context menu asked
whether to offer *Mount as FUSE* on the GUI thread (the review's GUI-thread
probe caught it). core.fuse_probe loads it on a thread; the menu offers
the entries once that is done.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from core import fuse_probe  # noqa: E402
from tests.test_terminal_panes_open_here import (  # noqa: E402,F401 - fixtures
    APP,
    home,
    pump,
    settings,
    until,
    window,
)


@pytest.fixture
def fresh_probe(monkeypatch):
    """core.fuse_probe as before its first use, with a slow load (ldconfig
    on a busy machine) that notes its thread."""
    monkeypatch.setattr(fuse_probe, "_ready", threading.Event())
    monkeypatch.setattr(fuse_probe, "_thread", None)
    monkeypatch.setattr(fuse_probe, "_module", None)
    threads: list[bool] = []
    fake = mock.Mock()
    fake.is_available.return_value = True

    def slow_load() -> None:
        threads.append(threading.current_thread() is threading.main_thread())
        time.sleep(1.0)
        fuse_probe._module = fake
        fuse_probe._ready.set()

    monkeypatch.setattr(fuse_probe, "_load", slow_load)
    return threads


def _fuse_entries(pane) -> list[str]:
    menu = pane._build_context_menu()
    found = []
    for action in menu.actions():
        sub = action.menu()
        for item in ([action] + (list(sub.actions()) if sub is not None else [])):
            if str(item.property("axCommand") or "").startswith("fuse-"):
                found.append(item.property("axCommand"))
    return found


def test_happy_the_first_right_click_never_waits_for_fuse(window, fresh_probe):
    pane = window._active_pane
    started = time.monotonic()
    assert _fuse_entries(pane) == []  # (not loaded yet: no entries, no wait)
    assert time.monotonic() - started < 0.5
    assert until(lambda: fuse_probe._ready.is_set(), 10)
    assert fresh_probe == [False]  # the load ran on a thread of its own
    assert "fuse-ro" in _fuse_entries(pane) and "fuse-rw" in _fuse_entries(pane)


def test_happy_no_subprocess_on_the_gui_thread_for_the_menu(window, fresh_probe):
    import subprocess

    on_gui = []
    real = subprocess.Popen.__init__

    def popen(self, *args, **kw):
        if threading.current_thread() is threading.main_thread():
            on_gui.append(args[0] if args else kw.get("args"))
        return real(self, *args, **kw)

    with mock.patch.object(subprocess.Popen, "__init__", popen):
        _fuse_entries(window._active_pane)
    assert on_gui == []
