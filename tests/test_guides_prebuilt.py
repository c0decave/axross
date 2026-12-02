"""The Handbook and the scripting API reference open without parsing their
Markdown on the GUI thread (release review 0.15.186, N-L9: 0.33 to 0.82 s
per open, half of it Qt's Markdown parser). The import warm-up parses them
on its worker (ui.import_warmup.prebuild_guides, ui.guide_view.prebuild);
an open takes that document and has the next one made in the background.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtGui import QTextDocument  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

import ui  # noqa: E402,F401

APP = QApplication.instance() or QApplication([])


def test_happy_the_handbook_opens_from_a_document_parsed_on_a_worker(monkeypatch):
    from core import handbook as H
    from ui import guide_view
    from ui import import_warmup as IW
    from ui.handbook import HandbookDialog
    from ui.no_resources import NoResourceDocument

    plain = HandbookDialog()  # (parsed here: the reference text)
    expected = plain.view.toPlainText()
    plain.deleteLater()

    worker = threading.Thread(target=IW.prebuild_guides)
    worker.start()
    worker.join(60)
    on_gui = []
    real = QTextDocument.setMarkdown

    def set_markdown(self, *a, **k):
        on_gui.append(threading.current_thread() is threading.main_thread())
        return real(self, *a, **k)

    monkeypatch.setattr(QTextDocument, "setMarkdown", set_markdown)
    began = time.monotonic()
    dialog = HandbookDialog()
    took = time.monotonic() - began
    try:
        assert not any(on_gui), "the Handbook's Markdown was parsed on the GUI thread"
        assert isinstance(dialog.view.document(), NoResourceDocument)
        assert dialog.view.toPlainText() == expected and H.load().text
        assert took < 5
        # the next open's document is made again, in the background
        end = time.monotonic() + 30
        while time.monotonic() < end and hash(H.load().text) not in guide_view._PREBUILT:
            time.sleep(0.02)
        assert hash(H.load().text) in guide_view._PREBUILT
    finally:
        dialog.deleteLater()


def test_sad_without_a_prebuilt_document_the_guide_is_parsed_as_before():
    from ui import guide_view

    guide_view._PREBUILT.clear()
    view = guide_view.GuideBrowser()
    view.set_guide_markdown("# Title\n\ntext\n")
    assert view.toPlainText().startswith("Title") and view.refused_resources == set()
    view.deleteLater()
