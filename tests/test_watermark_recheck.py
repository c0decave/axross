"""Watermark Spy, re-check (R-M1, R-L1, R-L5): no all-clear over a part the
scan did not read. External targets of ``.rels`` parts (Word's attached
template, linked workbooks), Excel's shared-workbook users, printer
settings, pictures outside ``*/media/`` and every other unread part are
reported; the cleaned copy drops the template path and the printer
settings. Large upright transparent text is not called a watermark; a file
at the per-kind finding limit still gets confirmed removals for the other
kinds. Fixtures are built here, each small."""

from __future__ import annotations

import io
import os
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core.local_fs import LocalFS  # noqa: E402
from core.watermark import clean as CL  # noqa: E402
from core.watermark import model as M  # noqa: E402
from core.watermark import office as OF  # noqa: E402
from core.watermark import scan as SC  # noqa: E402
from core.watermark import worker as W  # noqa: E402
from tests import watermark_testkit as K  # noqa: E402


@pytest.fixture(autouse=True)
def _close_children():
    yield
    W.close_pool()


def scan_bytes(tmp_path, name: str, data: bytes) -> M.FileReport:
    path = tmp_path / name
    path.write_bytes(data)
    return SC.scan_local(str(path), name, {"pixels": True, "external_tools": False})


def of(report, kind) -> list[M.Finding]:
    return [f for f in report.findings if f.kind == kind]


def _zip(parts: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in parts.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _clean(tmp_path, name: str, data: bytes):
    src = tmp_path / name
    src.write_bytes(data)
    result = CL.make_clean_copy(LocalFS(), str(src))
    assert not result.error, result.error
    with zipfile.ZipFile(result.output) as zf:
        assert zf.testzip() is None
        parts = {n: zf.read(n) for n in zf.namelist()}
    for n, d in parts.items():
        if n.endswith((".xml", ".rels")):
            ET.fromstring(d)  # still well-formed
    return result, parts


def _blob(parts: dict) -> bytes:
    return b"".join(parts.values())


R_NS = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
REL_T = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"


def _rels(*items: str) -> str:
    return ('<?xml version="1.0" encoding="UTF-8"?><Relationships '
            'xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(items) + "</Relationships>")


def _rel(rid: str, kind: str, target: str, external: bool = False) -> str:
    return (f'<Relationship Id="{rid}" Type="{REL_T}{kind}" Target="{target}"'
            + (' TargetMode="External"' if external else "") + "/>")


DOC = (f'<?xml version="1.0" encoding="UTF-8"?><w:document {K._W}><w:body><w:p><w:r>'
       "<w:t>Plain text.</w:t></w:r></w:p></w:body></w:document>")


def _docx(extra: dict) -> bytes:
    parts = {"[Content_Types].xml": K.CT, "_rels/.rels": K.RELS, "word/document.xml": DOC}
    parts.update(extra)
    return _zip(parts)


# -- R-M1: external targets -------------------------------------------------------------------

TEMPLATE = "file:///C:\\Users\\spymark.tmpl\\AppData\\Roaming\\Microsoft\\Templates\\Corp.dotm"


def _template_docx() -> bytes:
    settings = (f'<?xml version="1.0" encoding="UTF-8"?><w:settings {K._W} {R_NS}>'
                '<w:zoom w:percent="100"/><w:attachedTemplate r:id="rId1"/>'
                '<w:defaultTabStop w:val="708"/></w:settings>')
    return _docx({
        "word/settings.xml": settings,
        "word/_rels/settings.xml.rels": _rels(_rel("rId1", "attachedTemplate", TEMPLATE, True)),
        "word/_rels/document.xml.rels": _rels(
            _rel("rId1", "settings", "settings.xml"),
            _rel("rId2", "hyperlink", "https://example.com/page", True)),
    })


def test_sad_attached_template_in_the_users_folder_is_high_and_removed(tmp_path):
    data = _template_docx()
    report = scan_bytes(tmp_path, "tmpl.docx", data)
    found = of(report, "office.attached_template")
    assert found and found[0].severity == M.HIGH and "spymark.tmpl" in found[0].evidence
    assert found[0].location["part"] == "word/_rels/settings.xml.rels"
    assert not of(report, "office.external_link")  # a web hyperlink is content
    result, parts = _clean(tmp_path, "tmpl2.docx", data)
    assert b"spymark.tmpl" not in _blob(parts)
    assert b"attachedTemplate" not in parts["word/settings.xml"]
    assert b"defaultTabStop" in parts["word/settings.xml"]
    assert b"https://example.com/page" in parts["word/_rels/document.xml.rels"]
    assert "office.attached_template" in {f.kind for f in result.removed}
    assert any("template" in s for s in result.steps)
    assert result.summary() == "The rescan of the copy found nothing identifying."


def test_sad_external_workbook_in_the_users_folder_is_high_and_never_an_all_clear(tmp_path):
    data = _zip({
        "[Content_Types].xml": K.CT,
        "xl/workbook.xml": '<workbook><sheets><sheet name="S" sheetId="1"/></sheets></workbook>',
        "xl/externalLinks/externalLink1.xml": f'<externalLink {R_NS}><externalBook '
                                              'r:id="rId1"/></externalLink>',
        "xl/externalLinks/_rels/externalLink1.xml.rels": _rels(_rel(
            "rId1", "externalLinkPath", "file:///C:\\Users\\spymark.ext\\Budget.xlsx", True)),
    })
    found = of(scan_bytes(tmp_path, "ext.xlsx", data), "office.external_link")
    assert found and found[0].severity == M.HIGH and "spymark.ext" in found[0].evidence
    result, parts = _clean(tmp_path, "ext2.xlsx", data)
    assert b"spymark.ext" in _blob(parts)  # kept: the formulas need it
    assert "office.external_link" in {f.kind for f in result.remains}
    assert "nothing identifying" not in result.summary()


@pytest.mark.parametrize("target, what, severity", [
    ("file:///C:\\Users\\jane\\x.dotx", "path", M.HIGH),
    ("file:///C:/Users/jane/x.dotx", "path", M.HIGH),
    ("~/x.ott", "path", M.HIGH),
    ("\\\\fileserver\\share\\Budget.xlsx", "path", M.MEDIUM),
    ("D:\\Projects\\Budget.xlsx", "path", M.MEDIUM),
    ("Budget.xlsx", "path", M.LOW),
    ("https://corp-my.sharepoint.com/personal/jane_doe_corp_com/Documents/T.dotx", "web", M.HIGH),
    ("https://example.com/", "web", M.LOW),
])
def test_happy_external_targets_are_rated_by_what_they_name(target, what, severity):
    assert OF.external_target(target) == (what, severity)


# -- R-M1: shared workbook users ----------------------------------------------------------------

def test_sad_shared_workbook_user_names_are_found_and_replaced(tmp_path):
    ct = K.CT.replace("</Types>", '<Override PartName="/xl/revisions/userNames.xml" '
                      'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.'
                      'userNames+xml"/></Types>')
    data = _zip({
        "[Content_Types].xml": ct,
        "xl/workbook.xml": '<workbook><sheets><sheet name="S" sheetId="1"/></sheets></workbook>',
        "xl/revisions/userNames.xml": '<users count="1"><userInfo guid="{1}" '
                                      'name="SPYMARK Shared User" id="1"/></users>',
        "xl/revisions/revisionHeaders.xml": '<headers><header guid="{2}" '
                                            'userName="SPYMARK Header User"/></headers>',
    })
    found = of(scan_bytes(tmp_path, "shared.xlsx", data), "office.revision_author")
    evidence = " ".join(f.evidence for f in found)
    assert "SPYMARK Shared User" in evidence and "SPYMARK Header User" in evidence
    assert any("shared workbook" in f.title for f in found)
    _result, parts = _clean(tmp_path, "shared2.xlsx", data)
    assert b"SPYMARK" not in _blob(parts)
    assert b'name="Author"' in parts["xl/revisions/userNames.xml"]


# -- R-M1: printer settings ---------------------------------------------------------------------

PRINTER = "\\\\SPYMARK-PRN01\\HP floor 3".encode("utf-16-le") + b"\0" * 80
SHEET = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
         f'{R_NS}><sheetData/><pageSetup orientation="portrait" r:id="rId1"/></worksheet>')


def _printer_xlsx(sheet: str = SHEET) -> bytes:
    ct = K.CT.replace("</Types>", '<Default Extension="bin" ContentType="application/vnd.'
                      'openxmlformats-officedocument.spreadsheetml.printerSettings"/>'
                      '<Override PartName="/xl/printerSettings/printerSettings1.bin" '
                      'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.'
                      'printerSettings"/></Types>')
    return _zip({
        "[Content_Types].xml": ct,
        "xl/workbook.xml": '<workbook><sheets><sheet name="S" sheetId="1"/></sheets></workbook>',
        "xl/worksheets/sheet1.xml": sheet,
        "xl/worksheets/_rels/sheet1.xml.rels": _rels(_rel(
            "rId1", "printerSettings", "../printerSettings/printerSettings1.bin")),
        "xl/printerSettings/printerSettings1.bin": PRINTER,
    })


def test_sad_printer_settings_are_reported_and_dropped_with_their_references(tmp_path):
    data = _printer_xlsx()
    found = of(scan_bytes(tmp_path, "prn.xlsx", data), "office.printer_settings")
    assert found and found[0].severity == M.MEDIUM and "SPYMARK-PRN01" in found[0].evidence
    assert "may name a printer" in found[0].title
    result, parts = _clean(tmp_path, "prn2.xlsx", data)
    assert "xl/printerSettings/printerSettings1.bin" not in parts
    assert "SPYMARK".encode("utf-16-le") not in _blob(parts)
    assert b"printerSettings" not in parts["xl/worksheets/_rels/sheet1.xml.rels"]
    assert b"printerSettings1.bin" not in parts["[Content_Types].xml"]
    sheet = parts["xl/worksheets/sheet1.xml"]
    assert b'orientation="portrait"' in sheet and b"r:id" not in sheet
    assert "office.printer_settings" in {f.kind for f in result.removed}
    assert any("printer settings removed" in s for s in result.steps)


def test_edge_printer_settings_referenced_elsewhere_are_kept(tmp_path):
    sheet = SHEET.replace("<sheetData/>", '<sheetData/><drawing r:id="rId1"/>')
    result, parts = _clean(tmp_path, "prn3.xlsx", _printer_xlsx(sheet))
    assert "xl/printerSettings/printerSettings1.bin" in parts
    assert b"printerSettings" in parts["xl/worksheets/_rels/sheet1.xml.rels"]
    assert parts["xl/worksheets/sheet1.xml"].count(b'r:id="rId1"') == 2
    assert "office.printer_settings" in {f.kind for f in result.remains}


def test_sad_odf_printer_name_is_reported_and_emptied(tmp_path):
    settings = ('<?xml version="1.0" encoding="UTF-8"?><office:document-settings '
                'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
                'xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0">'
                '<office:settings><config:config-item-set config:name="ooo:configuration-settings">'
                '<config:config-item config:name="PrinterName" config:type="string">SPYMARK '
                'Printer</config:config-item><config:config-item config:name="PrinterSetup" '
                'config:type="base64Binary">U1BZTUFSSw==</config:config-item>'
                "</config:config-item-set></office:settings></office:document-settings>")
    data = _zip({"mimetype": "application/vnd.oasis.opendocument.text",
                 "content.xml": '<office:document-content xmlns:office="urn:oasis:names:'
                                'tc:opendocument:xmlns:office:1.0"/>',
                 "settings.xml": settings})
    found = of(scan_bytes(tmp_path, "prn.odt", data), "office.printer_settings")
    assert found and "SPYMARK Printer" in found[0].evidence
    _result, parts = _clean(tmp_path, "prn2.odt", data)
    assert b"SPYMARK" not in parts["settings.xml"] and b"U1BZTUFSSw" not in parts["settings.xml"]
    assert b'config:name="PrinterName"' in parts["settings.xml"]


# -- R-M1: pictures wherever they sit, and every unread part -----------------------------------

def test_sad_pictures_outside_media_are_read_and_cleaned(tmp_path):
    data = _docx({
        "word/images/photo.jpg": K.jpeg_with(xmp=True),
        "media/image1.jpg": K.jpeg_with(xmp=False, c2pa=K.c2pa_store(author="ROOT Author")),
    })
    report = scan_bytes(tmp_path, "pics.docx", data)
    meta = of(report, "office.embedded_picture_metadata")
    assert meta and meta[0].location["part"] == "word/images/photo.jpg"
    authors = of(report, "c2pa.author")
    assert authors and "media/image1.jpg" in authors[0].location["part"]
    assert not of(report, "office.embedded_object")
    result, parts = _clean(tmp_path, "pics2.docx", data)
    assert b"SPYMARK-DOC" not in parts["word/images/photo.jpg"]
    assert "office.embedded_picture_metadata" in {f.kind for f in result.removed}
    assert "nothing identifying" not in result.summary()  # the C2PA is kept


def test_sad_every_part_not_read_is_listed_and_blocks_the_all_clear(tmp_path):
    data = _docx({"word/fonts/font1.odttf": b"\x00\x01SPYMARK font",
                  "word/vbaProject.bin": b"\xd0\xcf\x11\xe0SPYMARK macro"})
    found = of(scan_bytes(tmp_path, "parts.docx", data), "office.embedded_object")
    assert found and found[0].severity == M.LOW
    assert "font1.odttf" in found[0].evidence and "vbaProject.bin" in found[0].evidence
    result, _parts = _clean(tmp_path, "parts2.docx", data)
    assert "nothing identifying" not in result.summary()


def test_happy_a_plain_document_with_a_clean_thumbnail_has_no_unread_part(tmp_path):
    data = _docx({"docProps/thumbnail.png": K.png_with(parameters=False),
                  "word/drawings/vmlDrawing1.vml": "<xml><v:shape/></xml>"})
    report = scan_bytes(tmp_path, "plain.docx", data)
    assert not of(report, "office.embedded_object")
    assert not of(report, "office.printer_settings")


# -- R-L1: upright transparent text is not called a watermark -----------------------------------

def test_happy_large_upright_transparent_text_is_not_called_a_watermark(tmp_path):
    page = (b"q /GS1 gs BT /F1 36 Tf 72 700 Td (Quarterly heading) Tj ET Q\n"
            + K.text_op(b"Body text of the page.", y=600))
    report = scan_bytes(tmp_path, "heading.pdf", K.pdf([page]))
    titles = [f.title for f in of(report, "pdf.repeated_text") if f.severity != M.INFO]
    assert titles and all(t.startswith("Large semi-transparent text") for t in titles)
    report = scan_bytes(tmp_path, "wm.pdf", K.pdf([K.WATERMARK_TEXT]))
    assert any(f.title.startswith("Watermark-like text") and f.severity == M.HIGH
               for f in of(report, "pdf.repeated_text"))


# -- R-L5: a capped kind does not hide the removal of the others --------------------------------

def test_happy_the_per_kind_limit_is_told_apart_from_a_stopped_scan():
    report = M.FileReport("x", "x")
    for n in range(M.MAX_PER_KIND + 5):
        report.add(M.Finding(M.OVERLAY, "flood", f"n{n}", severity=M.HIGH))
    assert report.truncated and report.capped == ["flood"] and not report.stopped
    again = M.FileReport.from_dict(report.to_dict())
    assert again.truncated and again.capped == ["flood"] and not again.stopped
    report.truncated = True  # a detector's own limit
    assert report.stopped
    assert M.FileReport.from_dict(report.to_dict()).stopped


def test_sad_a_capped_file_still_gets_confirmed_removals(tmp_path):
    pages = M.MAX_PER_KIND + 5
    note = b"<< /Type /Annot /Subtype /Text /Rect [10 10 30 30] /T (Bob Reviewer) >>"
    content = [K.WATERMARK_TEXT.replace(b"CONFIDENTIAL SPYMARK", b"Copy %04d" % n)
               for n in range(pages)]
    data = K.pdf(content, annots={n: [note] for n in range(pages)})
    report = scan_bytes(tmp_path, "serial.pdf", data)
    assert "pdf.repeated_text" in report.capped and not report.stopped
    src = tmp_path / "serial2.pdf"
    src.write_bytes(data)
    result = CL.make_clean_copy(LocalFS(), str(src))
    assert not result.error, result.error
    removed = {f.kind for f in result.removed}
    assert "pdf.annotation_author" in removed
    assert not any(f.kind == "pdf.annotation_author" for f in result.unverified)
    assert all(f.kind == "pdf.repeated_text" for f in result.unverified)
