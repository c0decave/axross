"""A PDF named like a picture is found by its first bytes, not by Qt's pdf image plugin.

Measured on Debian 13: a PDF saved as x.png got "cannot decode: ... Pillow could not
open file: cannot identify image file" instead of its first page. The content check
asked Qt which image format the bytes are, and Qt knows a PDF only through its pdf
image plugin - which Debian ships apart from QtPdf (qt6-image-formats-plugin-pdf, not
pulled in by python3-pyqt6.qtpdf). Without it the PDF went to Pillow. Here Qt is
made to know no PDF, as there.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6 import QtGui  # noqa: E402
from PyQt6.QtCore import QByteArray  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import previews as P  # noqa: E402
from tests.media_testkit import requires_qtpdf, write_pdf  # noqa: E402

APP = QApplication.instance() or QApplication([])


class _ReaderWithoutPdfPlugin(QtGui.QImageReader):
    """QImageReader as on a system without Qt's pdf image plugin."""

    def format(self):  # noqa: A003 - Qt's name
        found = super().format()
        return QByteArray() if bytes(found).lower() == b"pdf" else found


@pytest.fixture
def no_pdf_plugin(monkeypatch):
    monkeypatch.setattr(QtGui, "QImageReader", _ReaderWithoutPdfPlugin)
    monkeypatch.setattr(P, "ISOLATED", False)  # decode here, where the stand-in is


def _pdf_named_png(tmp_path) -> Path:
    pdf = write_pdf(tmp_path / "d.pdf", pages=1)
    picture = tmp_path / "x.png"
    picture.write_bytes(pdf.read_bytes())
    return picture


def _local():
    from core.local_fs import LocalFS

    return LocalFS()


def test_sad_without_the_plugin_a_pdf_named_png_is_still_a_pdf(tmp_path, no_pdf_plugin):
    picture = _pdf_named_png(tmp_path)
    with pytest.raises(P.PreviewIsPdf):
        P._raster_route(str(picture), allow_svg=True)
    with pytest.raises(P.PreviewIsPdf):
        P.thumbnail(_local(), str(picture), edge=64, use_cache=False)


def test_happy_a_real_png_still_goes_to_the_png_decoder(tmp_path, no_pdf_plugin):
    image = QtGui.QImage(8, 6, QtGui.QImage.Format.Format_RGB32)
    image.fill(0xFF2040)
    path = tmp_path / "real.png"
    assert image.save(str(path), "PNG")
    assert P._raster_route(str(path), allow_svg=True) == "png"


def test_edge_pdf_bytes_further_in_are_no_pdf(tmp_path, no_pdf_plugin):
    """Only the start counts, as for Qt's plugin: a text that mentions %PDF is no PDF."""
    path = tmp_path / "notes.png"
    path.write_bytes(b"see %PDF-1.7 for details\n")
    assert P._content_format(str(path)) != "pdf"


@requires_qtpdf
def test_happy_the_media_viewer_shows_its_first_page_without_the_plugin(tmp_path, no_pdf_plugin):
    from core import media_load as ML
    from core.local_fs import LocalFS
    from core.media_collect import IMAGE, MediaItem

    picture = _pdf_named_png(tmp_path)
    st = picture.stat()
    item = MediaItem(path=str(picture), name=picture.name, kind=IMAGE, size=st.st_size,
                     mtime=st.st_mtime, folder="")
    image = ML.thumbnail(LocalFS(), item, cancel=threading.Event(), edge=64)
    assert not image.isNull() and max(image.width(), image.height()) <= 64
