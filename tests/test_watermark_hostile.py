"""Watermark Spy against hostile files: bounds, bombs, DTDs, hangs, crashes.

Every scan must come back with a report (an error or findings) and never
raise; a hang ends with the child killed, a crash with a report that says
so, Cancel within a second.
"""

from __future__ import annotations

import io
import os
import struct
import sys
import time
import zipfile

import pytest

from core.local_fs import LocalFS
from core.watermark import c2pa as C
from core.watermark import limits as L
from core.watermark import worker as W
from core.watermark.scan import scan_local
from tests import watermark_testkit as K


@pytest.fixture(autouse=True)
def _close_children():
    yield
    W.close_pool()


def _scan(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return scan_local(str(p), options={"external_tools": False})


@pytest.mark.parametrize("name,data", [
    ("t.jpg", b"\xff\xd8\xff\xe1\xff\xff" + b"\x00" * 100),
    ("t.png", b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 0x7FFFFFF0) + b"IHDR"),
    ("t.webp", b"RIFF\xff\xff\xff\x7fWEBPVP8X" + b"\xff" * 20),
    ("t.pdf", b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 99 0 R >> endobj\ntrailer << /Root 1 0 R >>"),
    ("t.docx", b"PK\x03\x04" + b"\x00" * 60),
    ("t.mp3", b"ID3\x04\x00\x40\x7f\x7f\x7f\x7f" + b"\xff" * 64),
    ("t.flac", b"fLaC\x84\xff\xff\xff" + b"\x00" * 30),
    ("t.ogg", b"OggS\x00\x02" + b"\x00" * 20 + b"\xff" + b"\x10" * 255),
    ("t.mp4", b"\x00\x00\x00\x01ftyp" + b"\xff" * 8 + b"\x00\x00\x00\x08moov"),
    ("t.mkv", b"\x1a\x45\xdf\xa3\x01\xff\xff\xff\xff\xff\xff\xff" + b"\x18\x53\x80\x67\xff" * 5),
    ("t.wav", b"RIFF\x00\x00\x00\x00WAVEfmt \xff\xff\xff\xff"),
    ("t.heic", b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic\x00\x00\x00\x01meta"),
])
def test_sad_truncated_and_lying_files_give_a_report(tmp_path, name, data):
    report = _scan(tmp_path, name, data)
    assert report.name == name
    assert isinstance(report.findings, list)


def test_sad_xml_with_a_dtd_is_refused(tmp_path):
    bomb = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
            '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>'
            '<w:document xmlns:w="x"><w:body>&lol2;</w:body></w:document>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", K.CT)
        zf.writestr("_rels/.rels", K.RELS)
        zf.writestr("word/document.xml", bomb)
    report = _scan(tmp_path, "bomb.docx", buf.getvalue())
    assert any("DTD" in s for s in report.skipped)
    assert "lol" not in " ".join(f.evidence for f in report.findings)


def test_sad_zip_bomb_member_is_not_inflated(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", K.CT)
        zf.writestr("_rels/.rels", K.RELS)
        zf.writestr("word/document.xml", b"<a>" + b" " * (40 * 1024 * 1024) + b"</a>")
    t = time.monotonic()
    report = _scan(tmp_path, "z.docx", buf.getvalue())
    assert time.monotonic() - t < 10
    assert any("compression ratio" in s for s in report.skipped)


def test_sad_deep_cbor_and_jumbf_are_bounded():
    deep = b"\x81" * 10_000 + b"\x00"
    with pytest.raises(C.C2paError):
        C.cbor_loads(deep)
    nested = K.box(b"jumd", b"\x00" * 17)
    for _ in range(40):
        nested = K.box(b"jumb", nested)
    with pytest.raises(C.C2paError):
        C.parse_jumbf(nested)
    huge = struct.pack(">I", 0xFFFFFFF0) + b"jumb"
    with pytest.raises(C.C2paError):
        C.parse_jumbf(huge)
    # a CBOR string that claims more bytes than there are
    with pytest.raises(C.C2paError):
        C.cbor_loads(b"\x5a\xff\xff\xff\xff")


def test_sad_damaged_c2pa_store_is_a_finding_not_a_crash(tmp_path):
    store = K.c2pa_store()
    broken = store[:40] + b"\xff\xff\xff\xff" + store[44:]
    report = _scan(tmp_path, "b.png", K.png_with(parameters=False, c2pa=broken))
    assert not report.error


def test_sad_huge_picture_header_is_not_decoded(tmp_path):
    ihdr = struct.pack(">IIBBBBB", 60000, 60000, 8, 2, 0, 0, 0)
    import zlib

    data = (b"\x89PNG\r\n\x1a\n" + K.png_chunk(b"IHDR", ihdr)
            + K.png_chunk(b"IDAT", zlib.compress(b"\x00" * 1000)) + K.png_chunk(b"IEND", b""))
    report = _scan(tmp_path, "big.png", data)
    assert any("megapixels" in s or "decode" in s for s in report.skipped)


def test_sad_hanging_child_is_killed_after_the_time_limit(tmp_path, monkeypatch):
    if not hasattr(os, "mkfifo"):
        pytest.skip("needs a FIFO")
    fifo = tmp_path / "hang.pdf"
    os.mkfifo(fifo)
    monkeypatch.setattr(L, "SCAN_SECONDS", 2.0)
    t = time.monotonic()
    report = W.scan_local_in_child(str(fifo), "hang.pdf", str(fifo), {})
    assert time.monotonic() - t < 8
    assert "longer than" in report.error


def test_sad_cancel_ends_a_hanging_scan_at_once(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("needs a FIFO")
    fifo = tmp_path / "hang.pdf"
    os.mkfifo(fifo)
    start = time.monotonic()
    report = W.scan_local_in_child(str(fifo), "hang.pdf", str(fifo), {},
                                   cancel=lambda: time.monotonic() - start > 0.5)
    assert time.monotonic() - start < 3
    assert report.error == "cancelled"


def test_sad_crashing_child_is_reported(tmp_path, monkeypatch):
    p = tmp_path / "a.png"
    p.write_bytes(K.png_with())
    W.close_pool()
    monkeypatch.setattr(W, "worker_argv", lambda seconds=None: [
        sys.executable, "-c", "import os; os._exit(3)"])
    report = W.scan_file(LocalFS(), str(p))
    assert "ended" in report.error or "exit" in report.error
    W.close_pool()


def test_sad_fifo_and_folders_are_refused_by_scan_file(tmp_path):
    if hasattr(os, "mkfifo"):
        os.mkfifo(tmp_path / "f.pdf")
        assert W.scan_file(LocalFS(), str(tmp_path / "f.pdf")).error == "not a regular file"
    assert "not a file type" in W.scan_file(LocalFS(), str(tmp_path / "notes.txt")).error


def test_sad_file_over_the_open_limit_is_not_read(tmp_path, monkeypatch):
    from core import open_limits as OL

    monkeypatch.setattr(OL, "max_open_bytes", lambda: 100)
    monkeypatch.setattr(W, "SCAN_LIMIT", 0)
    p = tmp_path / "a.png"
    p.write_bytes(K.png_with())
    report = W.scan_file(LocalFS(), str(p))
    assert "open-size limit" in report.error and not report.findings


def test_sad_fifo_never_blocks_the_quick_check_or_the_clean(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("needs a FIFO")
    from core.watermark import clean as CL
    from core.watermark import quick as Q

    fifo = tmp_path / "hang.png"
    os.mkfifo(fifo)
    t = time.monotonic()
    assert Q.flags(str(fifo)) == []
    result = CL.make_clean_copy(LocalFS(), str(fifo))
    assert result.error == "not a regular file" and not result.output
    assert time.monotonic() - t < 2


def test_sad_wav_with_many_tiny_chunks_is_bounded(tmp_path):
    chunks = b"junk\x00\x00\x00\x00" * 200_000
    data = b"RIFF" + struct.pack("<I", 4 + len(chunks)) + b"WAVE" + chunks
    t = time.monotonic()
    report = _scan(tmp_path, "many.wav", data)
    assert time.monotonic() - t < 10 and not report.error
