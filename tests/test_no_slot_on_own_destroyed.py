"""No Python slot on an object's own ``destroyed`` signal.

``destroyed`` is emitted inside the C++ destructor. A Python slot of the
dying object (``self.destroyed.connect(self.x)`` or a lambda that calls
into ``self``, or ``w.destroyed.connect(lambda: w.y())``) runs then - for an
object Python's garbage collector deletes, inside that deallocation - and
crashed axross once (ui/remote_fetch.py, the media viewer). The
five that were left (ui/rendered_page.py, ui/thumbnail_view.py,
ui/log_dock.py, ui/file_pane.py, ui/android_device.py) became finalizers over
plain data (weakref.finalize) or cleanups in close / teardown. This keeps new
ones out. Connecting *another* object's destroyed to a slot of a living one
(a dialog's destroyed to the window that keeps a reference to it) is fine.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = [*sorted((ROOT / "ui").glob("*.py")), *sorted((ROOT / "core").glob("*.py")),
           *sorted((ROOT / "resources" / "extensions").rglob("*.py"))]

#: file -> the source of an allowed connection, and why.
ALLOWED = {
    ("ui/markdown_viewer.py", "self.destroyed.connect(loop.quit)"):
        "a C++ slot (QEventLoop.quit): no Python runs in the destructor",
}


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def offenders(sources=SOURCES) -> list[str]:
    found = []
    for path in sources:
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        for call in ast.walk(ast.parse(text)):
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr == "connect" and call.args
                    and isinstance(call.func.value, ast.Attribute)
                    and call.func.value.attr == "destroyed"):
                continue
            owner = call.func.value.value
            slot = call.args[0]
            source = ast.get_source_segment(text, call) or ""
            if (rel, source) in ALLOWED:
                continue
            own = isinstance(owner, ast.Name) and owner.id == "self"
            # a slot that reaches the dying object: a lambda naming it, or
            # its own bound method
            reaches = isinstance(owner, ast.Name) and (
                isinstance(slot, ast.Lambda) and owner.id in _names(slot.body)
                or isinstance(slot, ast.Attribute) and isinstance(slot.value, ast.Name)
                and slot.value.id == owner.id)
            if own or reaches:
                found.append(f"{rel}:{call.lineno}: {source.splitlines()[0]}")
    return found


def test_sad_no_python_slot_on_an_object_s_own_destroyed_signal():
    assert offenders() == []


def test_happy_the_check_sees_what_it_must(tmp_path):
    bad = tmp_path / "bad.py"
    bad.write_text(
        "class A:\n"
        "    def __init__(self, w):\n"
        "        self.destroyed.connect(lambda *_: self.stop())\n"
        "        self.destroyed.connect(self.stop)\n"
        "        holder = {}\n"
        "        self.destroyed.connect(lambda *_: holder.clear())\n"
        "        w.destroyed.connect(lambda: w.close())\n"
        "        w.destroyed.connect(w.deleteLater)\n"
        "        w.destroyed.connect(lambda _o=None: self.forget(1))\n",
        encoding="utf-8")
    global ROOT
    old = ROOT
    try:
        ROOT = tmp_path
        found = offenders([bad])
    finally:
        ROOT = old
    assert [line.split(":")[1] for line in found] == ["3", "4", "6", "7", "8"]


# -- what the finalizers do --------------------------------------------------------------


def _delete_later_now(app) -> None:
    """Run the deferred deletes - the object's, then its slot proxies' - as
    the event loop would."""
    from PyQt6.QtCore import QCoreApplication, QEvent

    for _ in range(3):
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
        app.processEvents()


def _app():
    import os

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


def test_happy_a_collected_page_ends_its_child_and_its_decoder():
    import gc
    import time

    from ui import rendered_page as RP

    app = _app()
    page = RP.RenderedPage()
    page.set_text("markdown", "# A page\n\n" + "words " * 2000)
    holder, decoder = page._holder, page._decoder
    page.deleteLater()
    _delete_later_now(app)
    del page
    gc.collect()
    end = time.monotonic() + 10
    while time.monotonic() < end and not decoder.closed:
        app.processEvents()
        time.sleep(0.02)
    assert decoder.closed
    job = holder.get("job")
    assert job is None or job.get("stopped")


def test_happy_a_deleted_log_dock_leaves_no_live_handler():
    import gc
    import logging

    from ui.log_dock import LogDock

    app = _app()
    dock = LogDock()
    handler = dock._handler
    dock.deleteLater()
    _delete_later_now(app)
    logging.getLogger("axross.test").warning("after the dock")  # (no crash, no slot)
    assert handler._closed or handler not in logging.getLogger().handlers
    del dock
    gc.collect()
    assert handler not in logging.getLogger().handlers and handler._closed
