"""Watermark Spy, confirmation review: per-page findings are grouped and
the finding limit never drops a high one; a diagonal transparent watermark
is high whatever else is on the page; the cleaner's own random /ID is not a
leftover; names in parts found by content type, Excel paths, ODF initials,
Word editing permissions, embedded pictures' C2PA and embedded objects
are reported. Fixtures are built here (testkit), each small."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core.local_fs import LocalFS  # noqa: E402
from core.watermark import clean as CL  # noqa: E402
from core.watermark import model as M  # noqa: E402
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


# -- C-M1: per-page findings and the finding limit ---------------------------------------------

NOTE = b"<< /Type /Annot /Subtype /Text /Rect [10 10 30 30] /T (Bob Reviewer) /Contents (ok) >>"
HIDDEN = b"BT 3 Tr /F1 10 Tf 72 100 Td (copy-id 4711) Tj ET\n"
ISSUED = K.WATERMARK_TEXT.replace(b"CONFIDENTIAL SPYMARK", b"Issued to alice@example.com")


def test_sad_annotation_authors_of_every_page_are_one_finding(tmp_path):
    report = scan_bytes(tmp_path, "ann40.pdf", K.pdf(
        [ISSUED + HIDDEN] * 40, annots={n: [NOTE] for n in range(40)}))
    authors = of(report, "pdf.annotation_author")
    assert len(authors) == 1
    assert "Bob Reviewer" in authors[0].evidence and "40" in authors[0].title
    assert of(report, "pdf.repeated_text") and of(report, "pdf.invisible_text")


def test_sad_a_long_reviewed_pdf_keeps_its_watermark_and_hidden_text(tmp_path):
    pages = 520
    report = scan_bytes(tmp_path, "ann520.pdf", K.pdf(
        [ISSUED + HIDDEN] * pages, annots={n: [NOTE] for n in range(pages)}))
    found = {f.kind for f in report.findings}
    assert {"pdf.repeated_text", "pdf.invisible_text", "pdf.annotation_author"} <= found
    assert len(of(report, "pdf.annotation_author")) == 1


def test_edge_the_finding_limit_drops_low_findings_before_high_ones():
    report = M.FileReport("x", "x")
    for n in range(M.MAX_FINDINGS + 50):
        report.add(M.Finding(M.TRACKING, f"k{n % 7}", "low", severity=M.LOW))
    report.add(M.Finding(M.OVERLAY, "pdf.repeated_text", "high", severity=M.HIGH))
    assert report.truncated
    assert len(report.findings) <= M.MAX_FINDINGS
    assert any(f.severity == M.HIGH for f in report.findings)


def test_edge_one_kind_cannot_fill_the_whole_limit():
    report = M.FileReport("x", "x")
    for n in range(M.MAX_FINDINGS * 2):
        report.add(M.Finding(M.TRACKING, "flood", f"n{n}", severity=M.MEDIUM))
    report.add(M.Finding(M.TRACKING, "other", "o", severity=M.LOW))
    assert len(of(report, "flood")) <= M.MAX_PER_KIND < M.MAX_FINDINGS
    assert of(report, "other") and report.truncated


# -- C-M2: diagonal transparent watermarks whatever else the page holds --------------------------


def _tiled() -> bytes:
    return b"".join(
        b"q /GS1 gs BT /F1 28 Tf 0.7071 0.7071 -0.7071 0.7071 %d %d Tm "
        b"(Issued to alice@example.com) Tj ET Q\n" % (40 + c * 200, 60 + r * 120)
        for r in range(6) for c in range(3))


def _marks(report):
    return [f for f in report.findings if f.kind == "pdf.repeated_text"
            and "Watermark-like" in f.title]


@pytest.mark.parametrize("name,pages", [
    ("scan.pdf", [b"q 0.9 g 0 0 612 792 re f Q\n" + ISSUED] * 4),
    ("single.pdf", [ISSUED]),
])
def test_sad_a_watermark_that_is_most_of_the_pages_text_is_high(tmp_path, name, pages):
    found = _marks(scan_bytes(tmp_path, name, K.pdf(pages)))
    assert found and found[0].severity == M.HIGH, [(f.severity, f.title) for f in found]
    assert "rotated" in found[0].title


def test_sad_a_tiled_watermark_does_not_make_the_title_the_watermark(tmp_path):
    page = K.text_op(b"Board minutes", size=30) + K.text_op(b"Short page.", y=600) + _tiled()
    report = scan_bytes(tmp_path, "tiled.pdf", K.pdf([page] * 4))
    found = _marks(report)
    assert len(found) == 1 and found[0].severity == M.HIGH
    assert "alice" in found[0].evidence
    turned = [f for f in report.findings if f.kind == "pdf.repeated_text"
              and ("Board" in f.evidence and "rotated" in f.title
                   or f.title.startswith("Turned or transparent"))]
    assert turned == []


def test_happy_a_landscape_page_drawn_turned_is_still_upright(tmp_path):
    turned = b"".join(b"BT /F1 12 Tf 0 1 -1 0 %d 72 Tm (Line %d of a landscape page body) Tj ET\n"
                      % (100 + 14 * i, i) for i in range(20))
    report = scan_bytes(tmp_path, "land.pdf", K.pdf([turned] * 4))
    assert _marks(report) == []


# -- C-M3: the cleaner's own random /ID ----------------------------------------------------------

DATA = Path(__file__).resolve().parent / "data" / "watermark"


def test_happy_the_cleaners_random_id_is_no_leftover(tmp_path):
    import shutil

    from ui import watermark_spy as UI

    src = tmp_path / "latex.pdf"
    shutil.copy(DATA / "n_latex.pdf", src)
    result = CL.make_clean_copy(LocalFS(), str(src))
    assert not result.error, result.error
    ids = [f for f in result.new if f.kind == "pdf.trailer_id"]
    assert ids and all(f.severity == M.INFO and "replaced by a random value" in f.title
                       for f in ids)
    assert result.left() == []
    assert result.summary() == "The rescan of the copy found nothing identifying."
    assert UI.summary_text(result) == UI.tr("The rescan of the copy found nothing identifying.")


def test_edge_the_summary_names_the_list_its_count_comes_from():
    result = CL.CleanResult(path="x")
    result.new = [M.Finding(M.TRACKING, "meta.person", "Author", severity=M.MEDIUM)]
    assert "\"New in the copy\"" in result.summary()
    assert "Remains" not in result.summary()
    result.remains = [M.Finding(M.TRACKING, "meta.serial", "Serial", severity=M.LOW)]
    assert "\"Remains in the copy\" and \"New in the copy\"" in result.summary()


# -- C-M4: names the scan did not look at ------------------------------------------------------

import io  # noqa: E402
import zipfile  # noqa: E402

XL_CT = ('<?xml version="1.0" encoding="UTF-8"?><Types '
         'xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         '<Default Extension="xml" ContentType="application/xml"/>'
         '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-'
         'officedocument.spreadsheetml.sheet.main+xml"/>'
         '<Override PartName="/xl/comments/comment1.xml" ContentType="application/vnd.'
         'openxmlformats-officedocument.spreadsheetml.comments+xml"/></Types>')
XL_BOOK = ('<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
           '<fileSharing userName="SPYMARK Share" readOnlyRecommended="1"/>'
           '<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-'
           'compatibility/2006"><mc:Choice Requires="x15"><x15ac:absPath '
           'url="C:\\Users\\spymark.jane\\Documents\\" xmlns:x15ac="http://schemas.microsoft.com/'
           'office/spreadsheetml/2010/11/ac"/></mc:Choice></mc:AlternateContent>'
           '<sheets><sheet name="Sheet" sheetId="1"/></sheets></workbook>')
XL_COMMENTS = ('<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
               "<authors><author>SPYMARK Jane</author>"
               "<author>tc={5A2B6C7D-1111-2222-3333-444455556666}</author></authors>"
               '<commentList><comment ref="A1" authorId="0"><text><t>legacy note</t></text>'
               "</comment></commentList></comments>")


def _zip(parts: dict, first: tuple | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if first:
            zf.writestr(first[0], first[1], compress_type=zipfile.ZIP_STORED)
        for name, data in parts.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _clean(tmp_path, name: str, data: bytes):
    src = tmp_path / name
    src.write_bytes(data)
    result = CL.make_clean_copy(LocalFS(), str(src))
    assert not result.error, result.error
    with zipfile.ZipFile(result.output) as zf:
        blob = b"".join(zf.read(n) for n in zf.namelist())
    return result, blob


def test_sad_excel_comments_by_content_type_saved_path_and_sharing_user(tmp_path):
    data = _zip({"[Content_Types].xml": XL_CT, "xl/workbook.xml": XL_BOOK,
                 "xl/comments/comment1.xml": XL_COMMENTS})
    report = scan_bytes(tmp_path, "c.xlsx", data)
    authors = of(report, "office.comment_author")
    assert authors and "SPYMARK Jane" in authors[0].evidence
    assert "tc=" not in authors[0].evidence
    path = of(report, "office.saved_path")
    assert path and path[0].severity == M.HIGH and "spymark.jane" in path[0].evidence
    assert "SPYMARK Share" in of(report, "office.file_sharing")[0].evidence
    result, blob = _clean(tmp_path, "c2.xlsx", data)
    for gone in (b"SPYMARK Jane", b"spymark.jane", b"SPYMARK Share"):
        assert gone not in blob
    assert b"tc={5A2B6C7D-1111-2222-3333-444455556666}" in blob
    removed = {f.kind for f in result.removed}
    assert {"office.comment_author", "office.saved_path", "office.file_sharing"} <= removed


def test_sad_odf_comment_initials_are_found_and_replaced(tmp_path):
    content = ('<?xml version="1.0" encoding="UTF-8"?><office:document-content '
               'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
               'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
               'xmlns:dc="http://purl.org/dc/elements/1.1/" '
               'xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" '
               'xmlns:loext="urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0">'
               "<office:body><office:text><text:p>Hello <office:annotation>"
               "<dc:creator>SPYMARK Jane</dc:creator><meta:creator-initials>SJQ"
               "</meta:creator-initials><loext:sender-initials>SJX</loext:sender-initials>"
               "<text:p>note</text:p></office:annotation>world</text:p></office:text>"
               "</office:body></office:document-content>")
    data = _zip({"content.xml": content, "META-INF/manifest.xml": "<manifest:manifest/>"},
                first=("mimetype", "application/vnd.oasis.opendocument.text"))
    found = of(scan_bytes(tmp_path, "c.odt", data), "office.revision_author")
    assert found and "SJQ" in found[0].evidence and "SJX" in found[0].evidence
    _result, blob = _clean(tmp_path, "c2.odt", data)
    assert b"SJQ" not in blob and b"SJX" not in blob and b"SPYMARK Jane" not in blob


def _docx_with(document: str, extra: dict | None = None) -> bytes:
    parts = {"[Content_Types].xml": K.CT, "_rels/.rels": K.RELS, "word/document.xml": document}
    parts.update(extra or {})
    return _zip(parts)


def test_sad_word_editing_permissions_name_users(tmp_path):
    doc = (f'<w:document {K._W}><w:body><w:p><w:permStart w:id="1" w:ed="ACME\\spymark.bob"/>'
           '<w:r><w:t>x</w:t></w:r><w:permEnd w:id="1"/></w:p></w:body></w:document>')
    found = of(scan_bytes(tmp_path, "perm.docx", _docx_with(doc)), "office.edit_permission")
    assert found and "spymark.bob" in found[0].evidence and found[0].rank > 0


def test_sad_c2pa_of_an_embedded_picture_and_unexamined_objects_are_no_all_clear(tmp_path):
    doc = f'<w:document {K._W}><w:body><w:p><w:r><w:t>x</w:t></w:r></w:p></w:body></w:document>'
    data = _docx_with(doc, {
        "word/media/photo.jpg": K.jpeg_with(xmp=False, c2pa=K.c2pa_store(author="EMB Author")),
        "word/media/drawing.svg": b'<svg xmlns="http://www.w3.org/2000/svg"><metadata>'
                                  b"SPYMARK</metadata></svg>",
        "word/embeddings/oleObject1.bin": b"\xd0\xcf\x11\xe0SPYMARK",
    })
    report = scan_bytes(tmp_path, "emb.docx", data)
    authors = of(report, "c2pa.author")
    assert authors and "EMB Author" in authors[0].evidence
    assert "word/media/photo.jpg" in authors[0].location["part"]
    objects = of(report, "office.embedded_object")
    assert objects and objects[0].severity != M.INFO
    assert "drawing.svg" in objects[0].evidence and "oleObject1.bin" in objects[0].evidence
    result, _blob = _clean(tmp_path, "emb2.docx", data)
    assert result.c2pa_present
    assert "nothing identifying" not in result.summary()


def test_happy_names_in_evidence_are_shown_decoded(tmp_path):
    doc = (f'<w:document {K._W}><w:body><w:p><w:ins w:author="SPYMARK O&apos;Neil &amp; Co" '
           'w:id="1"><w:r><w:t>x</w:t></w:r></w:ins></w:p></w:body></w:document>')
    found = of(scan_bytes(tmp_path, "ent.docx", _docx_with(doc)), "office.revision_author")
    assert found and "SPYMARK O'Neil & Co" in found[0].evidence


# -- C-L1: zero-width presence coding in CJK and dense Latin ------------------------------------

from core.watermark import textscan as T  # noqa: E402


@pytest.mark.parametrize("sentence", ["我们明天在会议室讨论预算问题。", "明日の会議で予算について話します。"])
def test_sad_zero_width_spaces_in_chinese_or_japanese_are_counted(sentence):
    text = "".join(ch + ("\u200b" if n % 3 == 0 else "") for n, ch in enumerate(sentence * 4))
    found = [f for f in T.invisible_findings(text, {}, "t") if f.kind == "text.invisible_unicode"]
    assert found and found[0].rank >= M._SEVERITY_RANK[M.MEDIUM]


def test_happy_thai_word_breaks_are_not_counted():
    text = "\u200b".join(["สวัสดี", "ครับ", "วันนี้", "อากาศ", "ดี"] * 10)
    assert not T.invisible_findings(text, {}, "t")


def test_sad_dense_single_zero_width_spaces_in_latin_text_are_high():
    words = [f"word{n}" for n in range(200)]
    text = " ".join(w + ("\u200b" if n % 4 == 0 else "") for n, w in enumerate(words))
    found = [f for f in T.invisible_findings(text, {}, "t") if f.kind == "text.invisible_unicode"]
    assert found and found[0].severity == M.HIGH and found[0].heuristic


# -- C-L2: white text over what does not hide it ------------------------------------------------

WHITE = b"1 g BT /F1 10 Tf 300 400 Td (SPYMARK white copy 42) Tj ET\n"


@pytest.mark.parametrize("ground", [
    b"q 0 0 50 50 re W n /Sh1 sh Q\n",  # a clipped shading (a logo in the corner)
    b"0.97 g 0 0 612 792 re f\n",  # a near-white page tint
    b"0 g 0 0 612 792 re 20 20 572 752 re f*\n",  # a frame drawn as one even-odd path
    b"q 0 0 10 10 re W n 0 g 0 0 612 792 re f Q\n",  # a fill clipped away
    b"0 g 0 0 612 792 re f 1 g 100 100 400 600 re f\n",  # a white box on a dark page
], ids=["shading", "tint", "frame", "clipped", "white-box"])
def test_sad_white_text_on_a_light_ground_is_found(tmp_path, ground):
    report = scan_bytes(tmp_path, "white.pdf", K.pdf([ground + WHITE]))
    assert of(report, "pdf.white_text")


def test_sad_stroked_white_text_is_found(tmp_path):
    page = b"1 G BT 1 Tr /F1 10 Tf 300 400 Td (SPYMARK white copy 42) Tj ET\n"
    assert of(scan_bytes(tmp_path, "stroke.pdf", K.pdf([page])), "pdf.white_text")


@pytest.mark.parametrize("ground", [
    b"0 g 0 0 612 792 re f\n",
    b"0.2 0.3 0.6 rg 0 0 612 792 re 20 20 572 752 re f\n",  # nonzero: one filled area
    b"/Sh1 sh\n",
], ids=["dark", "two-boxes", "page-shading"])
def test_happy_white_text_on_a_dark_ground_is_not_hidden(tmp_path, ground):
    report = scan_bytes(tmp_path, "dark.pdf", K.pdf([ground + WHITE]))
    assert not of(report, "pdf.white_text")


# -- C-L4: CDATA, comments and UTF-16 parts --------------------------------------------------------

from core.watermark import identities as ID  # noqa: E402


def test_edge_tag_like_text_in_cdata_or_a_comment_is_left_alone():
    data = (f'<w:document {K._W}><w:body><w:p><w:r><w:t><![CDATA[ <w:ins w:author="Text"> ]]>'
            '</w:t></w:r><!-- <w:del w:author="Note"/> --><w:ins w:author="SPYMARK Jane" '
            'w:id="1"/></w:p></w:body></w:document>').encode()
    assert ID.scan_part("word/document.xml", data).authors == ["SPYMARK Jane"]
    out = ID.strip_part("word/document.xml", data)
    assert b'<![CDATA[ <w:ins w:author="Text"> ]]>' in out
    assert b'<!-- <w:del w:author="Note"/> -->' in out
    assert b"SPYMARK Jane" not in out


def test_sad_a_utf16_part_is_read_and_rewritten_in_utf16():
    text = (f'<?xml version="1.0" encoding="UTF-16"?><w:comments {K._W}>'
            '<w:comment w:id="0" w:author="SPYMARK Jane" w:initials="SJ"/></w:comments>')
    data = "\ufeff".encode("utf-16-le") + text.encode("utf-16-le")
    found = ID.scan_part("word/comments.xml", data)
    assert found.authors == ["SPYMARK Jane"] and found.initials == ["SJ"]
    out = ID.strip_part("word/comments.xml", data)
    assert out.startswith(b"\xff\xfe")
    decoded = out[2:].decode("utf-16-le")
    assert "SPYMARK" not in decoded and 'w:author="Author"' in decoded


# -- C-L7: an unchecked signature is not "trusted" ------------------------------------------------

import base64  # noqa: E402

from core.watermark import online as ON  # noqa: E402
from tests.test_watermark_review2 import _claim, pki  # noqa: E402, F401


def test_sad_a_listed_signer_with_an_unchecked_signature_is_not_trusted(pki):  # noqa: F811
    claim = _claim(pki["ak"])
    claim["protected"] = base64.b64encode(K.cbor({1: -999})).decode()  # unknown algorithm
    for claims in ([claim], [{}]):
        report = M.FileReport("p", "p")
        report.extras["c2pa_chains"] = [[base64.b64encode(pki["good"]).decode()]]
        report.extras["c2pa_claims"] = claims
        report.extras["c2pa_roles"] = ["active"]
        result = ON.check_c2pa_trust(report, lambda url: pki["pem"] if url == ON.ANCHORS_URL
                                     else b"")
        assert result["trusted"] is False and result["signer_listed"] is True
        assert "signer name only, not verified" in result["result"]


# -- C-L8 / C-L9 / C-L10 ------------------------------------------------------------------------

from core.watermark import c2pa as C  # noqa: E402
from core.watermark import pdf as P  # noqa: E402


def test_happy_repeated_header_lines_come_in_the_same_order_every_run():
    decoded = {n: "Zeta line\nAlpha line\nMid line" for n in range(1, 5)}
    assert P._repeated_lines(decoded, 3) == ["Alpha line", "Mid line", "Zeta line"]


def test_edge_the_active_chain_is_kept_when_the_chain_limit_is_reached():
    report = M.FileReport("p", "p")
    report.extras["c2pa_chains"] = [["eA=="]] * 7
    report.extras["c2pa_roles"] = ["ingredient"] * 7
    report.extras["c2pa_claims"] = [{}] * 7
    der = K.self_signed_der("Active Signer")
    summary = {"manifests": [{"chain": [K.self_signed_der("Old")]}, {"chain": [der]}]}
    C.findings(summary, {}, "c2pa", report)
    assert report.extras["c2pa_chains"][-1] == [base64.b64encode(der).decode()]
    assert report.extras["c2pa_roles"][-1] == "active"
    assert len(report.extras["c2pa_chains"]) == 8


def test_sad_annotations_past_the_read_limit_are_noted(tmp_path):
    note = b"<< /Type /Annot /Subtype /Text /Rect [1 1 2 2] /T (SPYMARK R) >>"
    report = scan_bytes(tmp_path, "many.pdf", K.pdf([b""], annots={0: [note] * 501}))
    assert report.truncated
    assert any("annotations after the 500th" in s for s in report.skipped)


def test_sad_cancel_closes_the_abandoned_download(monkeypatch):
    import threading

    closed = threading.Event()

    class Response:
        def close(self):
            closed.set()

    def slow(url, max_bytes, cancel, box=None):
        box["response"] = Response()
        closed.wait(10)
        raise ON.OnlineError("cancelled")

    monkeypatch.setattr(ON, "_fetch", slow)
    with pytest.raises(ON.OnlineError, match="cancelled"):
        ON.fetch(ON.ANCHORS_URL, cancel=lambda: True)
    assert closed.wait(2)
