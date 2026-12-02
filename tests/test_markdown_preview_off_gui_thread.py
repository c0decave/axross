"""Markdown Preview never lays the file out in axross' own process
(review round 3; release review 0.15.186, 3: drawn by a child).

Before: the file was read in the background, but ``setMarkdown`` ran on
the GUI thread, and its time grows much faster than the file: a
40,000-row table (320 KB) froze the window for 27.5 s, a crafted 160 KB
``*a*a...`` line for 13 s. Now the Markdown is converted to HTML on the
worker thread, only the first part that the GUI thread can lay out
quickly is kept (with a note), and the view gets it with ``setHtml``.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication  # noqa: E402
from tests import markdown_heartbeat as HB  # noqa: E402
from tests import markdown_timing as TB  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def _load():
    spec = importlib.util.spec_from_file_location(
        "md_preview_budget", ROOT / "resources" / "extensions" / "markdown_preview.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Api:
    """Runs the work on a real worker thread; the window's answer is then
    measured by a heartbeat while the page is drawn (by a child)."""

    def add_dock(self, title, widget, icon=None):
        self.widget = widget

    def on(self, event, callback):
        self.show = callback

    def run_in_background(self, work, on_done=None, on_error=None):
        box = {}
        worker = threading.Thread(target=lambda: box.update(value=work()))
        worker.start()
        worker.join(120)
        assert "value" in box, "the background work did not finish"
        on_done(box["value"])
        QApplication.processEvents()


class Files:
    def __init__(self, text: str):
        self.data = text.encode()

    def join(self, *parts):
        return "/".join(parts)

    def open_read(self, path):
        import io

        return io.BytesIO(self.data)


def _preview(text: str, width: int = 600):
    md = _load()
    api = Api()
    md.activate(api)
    api.widget.resize(width, 400)
    api.widget.show()
    api.heart = HB.Heartbeat()
    api.show(SimpleNamespace(backend=Files(text), folder="/r",
                             items=[SimpleNamespace(name="big.md", is_dir=False)]))
    end = time.monotonic() + 60
    while api.widget.state == "drawing" and time.monotonic() < end:
        QApplication.processEvents()
        time.sleep(0.01)
    api.gap = api.heart.stop()[1]
    return api


@pytest.mark.budgets
def test_sad_a_long_table_does_not_freeze_the_window(app):
    """8,000 table rows (64 KB) took about 11 s on the GUI thread."""
    api = _preview("|a|b|c|\n|-|-|-|\n" + "|x|y|z|\n" * 8000)
    try:
        TB.budget(api.gap < 1.0, f"the window did not answer for {api.gap:.1f} s")
        assert api.widget.state == "shown"
        assert api.widget.toPlainText().lstrip().startswith("a\nb\nc\nx\ny\nz")
        assert api.widget.cut  # (taller than a picture is drawn)
    finally:
        api.widget.shutdown()
        api.widget.close()


@pytest.mark.budgets
def test_sad_crafted_emphasis_does_not_freeze_the_window(app):
    """64 KB of ``*a*a...`` (one paragraph, 32,000 format runs) took 8 s."""
    api = _preview("*a" * 32000)
    try:
        TB.budget(api.gap < 1.0, f"the window did not answer for {api.gap:.1f} s")
        assert api.widget.state in ("shown", "too_costly")
    finally:
        api.widget.shutdown()
        api.widget.close()


@pytest.mark.budgets
@pytest.mark.parametrize("width", [300, 120])
def test_sad_one_long_line_does_not_freeze_the_window(app, width):
    """(release review 3: a 60 KB one-line file held the dock 1.4 s at 300 px,
    4.3-5.2 s at 120 px - laid out in this process)"""
    api = _preview("z" * 60000, width=width)
    try:
        TB.budget(api.gap < 1.0, f"the window did not answer for {api.gap:.1f} s")
        assert api.widget.state == "shown" and "zzz" in api.widget.toPlainText()
        heart = HB.Heartbeat()
        api.widget.resize(100, 400)  # (narrower still: drawn anew, in the child)
        end = time.monotonic() + 30
        while time.monotonic() < end and (api.widget._settle.isActive() or api.widget._job):
            QApplication.processEvents()
            time.sleep(0.01)
        _turn, gap = heart.stop()
        TB.budget(gap < 1.0, f"the window did not answer for {gap:.1f} s on a resize")
    finally:
        api.widget.shutdown()
        api.widget.close()


def test_happy_an_ordinary_file_is_shown_whole_without_a_note(app):
    text = "# Title\n\nSome *text* with a [link](https://example.org).\n\n" \
           "| k | v |\n|---|---|\n| 1 | 2 |\n\n- one\n- two\n\nThe end.\n"
    api = _preview(text)
    try:
        shown = api.widget.toPlainText()
        assert shown.startswith("Title") and shown.rstrip().endswith("The end.")
        assert "Preview cut" not in shown and not api.widget.cut
        assert [link[4] for link in api.widget.links] == ["https://example.org"]
    finally:
        api.widget.shutdown()
        api.widget.close()


def test_edge_a_file_past_the_read_limit_says_so(app):
    md = _load()
    api = _preview("word " * (md.MAX_BYTES // 5 + 100))
    try:
        assert "Preview cut" in api.widget.toPlainText() or api.widget.cut
    finally:
        api.widget.shutdown()
        api.widget.close()
