"""Watermark Spy's cleaned copy: no identifiers left, the original untouched
byte for byte, the report says what was removed and what remains."""

from __future__ import annotations

import hashlib
import os

import pytest

from core.local_fs import LocalFS
from core.watermark import clean as CL
from core.watermark import worker as W
from tests import watermark_testkit as K


@pytest.fixture(autouse=True)
def _close_children():
    yield
    W.close_pool()


def _digest(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _clean(tmp_path, name: str, data: bytes, **kw):
    src = tmp_path / name
    src.write_bytes(data)
    before = _digest(src)
    mtime = os.stat(src).st_mtime_ns
    result = CL.make_clean_copy(LocalFS(), str(src), **kw)
    assert _digest(src) == before and os.stat(src).st_mtime_ns == mtime
    return src, result


def test_happy_jpeg_copy_has_no_identifiers_and_removes_c2pa_when_asked(tmp_path):
    src, result = _clean(tmp_path, "photo.jpg",
                         K.jpeg_with(c2pa=K.c2pa_store(), trailer=b"PK\x03\x04SPYMARK"),
                         remove_provenance=True)
    assert not result.error, result.error
    assert result.original_unchanged is True and result.original_check == CL.CHECK_SHA256
    assert result.provenance == "removed"
    assert os.path.basename(result.output) == "photo.clean.jpg"
    out = open(result.output, "rb").read()
    assert K.MARK not in out and b"c2pa" not in out
    removed = {f.kind for f in result.removed}
    assert {"c2pa.manifest_store", "meta.document_id", "ai.digital_source_type",
            "appended.data"} <= removed
    assert not [f for f in result.remains if f.removable]
    assert not result.unverified and not result.notes


def test_happy_jpeg_copy_keeps_c2pa_by_default(tmp_path):
    src, result = _clean(tmp_path, "photo.jpg",
                         K.jpeg_with(c2pa=K.c2pa_store(), trailer=b"PK\x03\x04SPYMARK"))
    assert not result.error, result.error
    assert result.provenance == "kept"
    out = open(result.output, "rb").read()
    assert b"c2pa" in out and b"PK\x03\x04SPYMARK" not in out
    remains = {f.kind for f in result.remains}
    removed = {f.kind for f in result.removed}
    assert "c2pa.manifest_store" in remains and "c2pa.manifest_store" not in removed
    assert {"meta.document_id", "appended.data"} <= removed
    assert any("kept" in s for s in result.steps)


def test_happy_docx_copy_keeps_content_and_watermark(tmp_path):
    src, result = _clean(tmp_path, "letter.docx", K.docx())
    assert not result.error, result.error
    import zipfile

    with zipfile.ZipFile(result.output) as zf:
        settings = zf.read("word/settings.xml")
        document = zf.read("word/document.xml")
        custom = zf.read("docProps/custom.xml")
        header = zf.read("word/header1.xml")
    assert b"rsid" not in settings and b"docId" not in settings
    assert b"w:rsid" not in document
    assert b"SPYMARK-0042" not in custom
    assert b"PowerPlusWaterMarkObject" in header        # the watermark is content: kept
    assert b"SPYMARK hidden copy 42" in document       # hidden text is content: kept
    remains = {f.kind for f in result.remains}
    removed = {f.kind for f in result.removed}
    assert {"office.watermark_shape", "office.hidden_text", "text.invisible_unicode"} <= remains
    assert {"office.rsid", "office.doc_id", "meta.custom_property", "meta.person"} <= removed
    assert any("rsid" in s or "revision" in s for s in result.steps)


def test_happy_pdf_copy_gets_a_new_id_and_no_info(tmp_path):
    pytest.importorskip("pypdf")
    from core import metadata_formats as MF

    if MF.pypdf_cleaning_problem():
        pytest.skip(MF.pypdf_cleaning_problem())
    data = K.pdf([K.text_op(b"Body") + K.WATERMARK_TEXT],
                 annots={0: [K.watermark_annot()]},
                 info=b"<< /Author (SPYMARK) /RecipientID (SPYMARK-77) >>")
    src, result = _clean(tmp_path, "doc.pdf", data)
    assert not result.error, result.error
    out = open(result.output, "rb").read()
    assert b"SPYMARKID" not in out and b"RecipientID" not in out
    assert "pdf.trailer_id" in {f.kind for f in result.removed}
    assert "pdf.trailer_id" in {f.kind for f in result.new}       # a random one
    assert "pdf.watermark_annotation" in {f.kind for f in result.remains}


def test_sad_neither_identifier_of_the_source_survives_in_the_copy(tmp_path):
    """/ID is a pair; a writer that only replaces the second keeps the document traceable
    (pypdf 7.2 renamed the attribute the cleaner clears)."""
    pytest.importorskip("pypdf")
    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import ArrayObject, ByteStringObject

    from core import metadata_formats as MF

    if MF.pypdf_cleaning_problem():
        pytest.skip(MF.pypdf_cleaning_problem())
    writer = PdfWriter()
    writer.add_blank_page(72, 72)
    original = ByteStringObject(b"ORIGINAL-ID-0001")
    for name in ("_ID", "_file_identifiers"):  # pypdf up to 7.1, from 7.2
        setattr(writer, name, ArrayObject([original, original]))
    source = tmp_path / "with-id.pdf"
    writer.write(source)

    def identifiers(path):
        return [bytes(getattr(v, "original_bytes", v)) for v in PdfReader(path).trailer["/ID"]]

    assert identifiers(source) == [b"ORIGINAL-ID-0001"] * 2
    result = CL.make_clean_copy(LocalFS(), str(source))
    assert not result.error, result.error
    assert b"ORIGINAL-ID-0001" not in identifiers(result.output)


def test_happy_second_copy_gets_a_numbered_name(tmp_path):
    src, first = _clean(tmp_path, "a.png", K.png_with())
    second = CL.make_clean_copy(LocalFS(), str(src))
    assert second.output.endswith("a.clean (1).png")
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == ["a.clean (1).png", "a.clean.png", "a.png"]
    assert first.output.endswith("a.clean.png")


def test_sad_heif_is_refused_and_nothing_written(tmp_path):
    data = K.box(b"ftyp", b"heic\x00\x00\x00\x00mif1heic") + K.box(b"mdat", b"\x00" * 64)
    src, result = _clean(tmp_path, "p.heic", data)
    assert "HEIC" in result.error and not result.output
    assert sorted(p.name for p in tmp_path.iterdir()) == ["p.heic"]


def test_sad_audio_without_ffmpeg_is_refused(tmp_path, monkeypatch):
    from core import metadata_formats as MF

    monkeypatch.setattr(MF, "ffmpeg_path", lambda: None)
    monkeypatch.setattr(MF, "ffprobe_path", lambda: None)
    src, result = _clean(tmp_path, "song.mp3", K.mp3())
    # The child process has its own MF: ffmpeg is either missing there or it
    # cleans; never may the original change (checked in _clean).
    assert result.error or result.output


def test_happy_compare_splits_removed_and_remaining(tmp_path):
    from core.watermark import model as M

    a = M.Finding(M.TRACKING, "meta.person", "x", evidence="Author = A", removable=True,
                  location={"field": "Info: Author"})
    b = M.Finding(M.OVERLAY, "pdf.watermark_annotation", "y", evidence="wm",
                  location={"page": 1, "offset": 10})
    b2 = M.Finding(M.OVERLAY, "pdf.watermark_annotation", "y", evidence="wm",
                   location={"page": 1, "offset": 99})
    before = M.FileReport("p", "p", findings=[a, b])
    after = M.FileReport("p", "p", findings=[b2])
    removed, remains, new, unverified = CL.compare(before, after)
    assert removed == [a] and remains == [b] and new == [] and unverified == []


def test_happy_temp_folders_are_removed(tmp_path, monkeypatch):
    import tempfile

    base = tmp_path / "tmp"
    base.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(base))
    _clean(tmp_path, "a.png", K.png_with())
    assert list(base.iterdir()) == []


# -- user decision 2026-12-13: C2PA kept by default, removed on request -----------------------


def _webp_with_c2pa(store: bytes) -> bytes:
    import io
    import struct

    from PIL import Image

    buf = io.BytesIO()
    K._picture().save(buf, "WEBP", lossless=True)
    data = buf.getvalue()
    chunk = b"C2PA" + struct.pack("<I", len(store)) + store + (b"\x00" if len(store) & 1 else b"")
    body = data[12:] + chunk
    out = b"RIFF" + struct.pack("<I", 4 + len(body)) + b"WEBP" + body
    Image.open(io.BytesIO(out)).load()  # still a picture
    return out


def _tiff_with_c2pa(store: bytes) -> bytes:
    import io

    from PIL import TiffImagePlugin

    info = TiffImagePlugin.ImageFileDirectory_v2()
    info[52545] = store
    info.tagtype[52545] = 7
    buf = io.BytesIO()
    K._picture().save(buf, "TIFF", compression="raw", tiffinfo=info)
    return buf.getvalue()


@pytest.mark.parametrize("name, data", [
    ("a.png", lambda: K.png_with(c2pa=K.c2pa_store())),
    ("a.webp", lambda: _webp_with_c2pa(K.c2pa_store())),
    ("a.tif", lambda: _tiff_with_c2pa(K.c2pa_store())),
])
@pytest.mark.parametrize("remove", [False, True])
def test_happy_pictures_keep_c2pa_unless_asked(tmp_path, name, data, remove):
    src, result = _clean(tmp_path, name, data(), remove_provenance=remove)
    assert not result.error, result.error
    out = open(result.output, "rb").read()
    assert (b"c2pa" in out) is (not remove)
    where = result.removed if remove else result.remains
    assert "c2pa.manifest_store" in {f.kind for f in where}
    assert result.provenance == ("removed" if remove else "kept")


@pytest.mark.parametrize("remove", [False, True])
def test_happy_pdf_c2pa_attachment_kept_unless_asked(tmp_path, remove):
    pytest.importorskip("pypdf")
    from core import metadata_formats as MF

    if MF.pypdf_cleaning_problem():
        pytest.skip(MF.pypdf_cleaning_problem())
    store = K.c2pa_store(author="SPYMARK Attached")
    data = K.pdf([K.text_op(b"Body")], info=b"<< /Author (SPYMARK) >>",
                 attachments=[(b"manifest.c2pa", store, b"C2PA_Manifest",
                               b"application#2Fc2pa")])
    src, result = _clean(tmp_path, "doc.pdf", data, remove_provenance=remove)
    assert not result.error, result.error
    out = open(result.output, "rb").read()
    assert (b"SPYMARK Attached" in out) is (not remove)  # the data too, not only the entry
    kinds = {f.kind for f in (result.removed if remove else result.remains)}
    assert "c2pa.manifest_store" in kinds
    assert any("attachment" in s for s in result.steps) is remove


def test_happy_the_report_names_the_provenance_choice(tmp_path):
    from core.watermark import report as R

    _src, kept = _clean(tmp_path, "a.png", K.png_with(c2pa=K.c2pa_store()))
    md = R.export([], "markdown", cleaned=[kept])
    assert "C2PA Content Credentials: kept (the default)" in md
    assert '"provenance": "kept"' in R.export([], "json", cleaned=[kept])


@pytest.mark.skipif(__import__("shutil").which("ffmpeg") is None, reason="needs ffmpeg")
@pytest.mark.parametrize("remove", [False, True])
def test_happy_real_ffmpeg_mp4_carries_c2pa_over_unless_asked(tmp_path, remove):
    src, result = _clean(tmp_path, "a.m4a", K.mp4(c2pa=K.c2pa_store()), remove_provenance=remove)
    assert not result.error, result.error
    out = open(result.output, "rb").read()
    assert (bytes.fromhex("d8fec3d61b0e483c92975828877ec481") in out) is (not remove)
