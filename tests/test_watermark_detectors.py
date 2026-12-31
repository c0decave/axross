"""Watermark Spy detectors on generated files: golden findings per format.

Each fixture is built in the test (tests/watermark_testkit.py); the golden
lists name the (category, kind) pairs a scan must report, and the
negatives the ones a clean file must not. The scans run in-process
(core.watermark.scan.scan_local) - the child process has its own tests.
"""

from __future__ import annotations

import pytest

from core.watermark import model as M
from core.watermark.scan import scan_local
from tests import watermark_testkit as K

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


def _scan(tmp_path, name: str, data: bytes, **options) -> M.FileReport:
    path = tmp_path / name
    path.write_bytes(data)
    report = scan_local(str(path), options={"external_tools": False, **options})
    assert not report.error, report.error
    return report


def _kinds(report: M.FileReport) -> set[tuple[str, str]]:
    return {(f.category, f.kind) for f in report.findings}


GOLDEN = {
    "jpeg": {(M.TRACKING, "meta.document_id"), (M.PROVENANCE, "ai.generator"),
             (M.PROVENANCE, "ai.digital_source_type"), (M.STEGO, "appended.data"),
             (M.PROVENANCE, "c2pa.manifest_store"), (M.PROVENANCE, "c2pa.ai_source"),
             (M.TRACKING, "c2pa.author"), (M.PROVENANCE, "c2pa.signer")},
    "png": {(M.PROVENANCE, "ai.parameters"), (M.PROVENANCE, "c2pa.manifest_store"),
            (M.PROVENANCE, "c2pa.ai_source")},
    "pdf": {(M.OVERLAY, "pdf.watermark_annotation"), (M.OVERLAY, "pdf.watermark_layer"),
            (M.OVERLAY, "pdf.repeated_text"), (M.TRACKING, "pdf.invisible_text"),
            (M.TRACKING, "pdf.trailer_id"), (M.TRACKING, "meta.custom_property"),
            (M.TRACKING, "pdf.open_action"), (M.PROVENANCE, "c2pa.manifest_store")},
    "docx": {(M.OVERLAY, "office.watermark_shape"), (M.TRACKING, "office.hidden_text"),
             (M.TRACKING, "office.white_text"), (M.TRACKING, "office.doc_id"),
             (M.TRACKING, "office.rsid"), (M.TRACKING, "text.invisible_unicode"),
             (M.TRACKING, "meta.custom_property"), (M.TRACKING, "meta.organisation"),
             (M.TRACKING, "meta.person")},
    "mp3": {(M.TRACKING, "media.private_frame"), (M.TRACKING, "media.unique_file_id"),
            (M.TRACKING, "meta.person")},
    "flac": {(M.TRACKING, "media.application_block"), (M.TRACKING, "meta.person")},
    "opus": {(M.STEGO, "appended.data"), (M.TRACKING, "meta.person")},
    "m4a": {(M.TRACKING, "media.store_id"), (M.PROVENANCE, "c2pa.manifest_store"),
            (M.STEGO, "appended.data")},
    "mkv": {(M.TRACKING, "meta.device_id"), (M.TRACKING, "meta.person"),
            (M.PROVENANCE, "meta.software")},
}


def _pdf() -> bytes:
    return K.pdf(
        [K.text_op(b"Hello") + K.WATERMARK_TEXT,
         K.text_op(b"Page two") + K.WATERMARK_TEXT
         + b"BT 3 Tr /F1 12 Tf 72 72 Td (SPYMARK invisible) Tj ET\n"],
        annots={0: [K.watermark_annot()]}, ocg_names=[b"Watermark"],
        info=b"<< /Author (SPYMARK) /RecipientID (SPYMARK-77) >>",
        attachments=[(b"manifest.c2pa", K.c2pa_store(), b"C2PA_Manifest", b"application#2Fc2pa")],
        open_action=b"<< /S /URI /URI (http://track.invalid/SPYMARK) >>")


FIXTURES = {
    "jpeg": ("a.jpg", lambda: K.jpeg_with(c2pa=K.c2pa_store(), trailer=b"PK\x03\x04hidden")),
    "png": ("b.png", lambda: K.png_with(c2pa=K.c2pa_store())),
    "pdf": ("c.pdf", _pdf),
    "docx": ("d.docx", K.docx),
    "mp3": ("g.mp3", K.mp3),
    "flac": ("h.flac", K.flac),
    "opus": ("i.opus", lambda: K.ogg_opus(trailer=b"SPYMARK extra")),
    "m4a": ("j.m4a", lambda: K.mp4(c2pa=K.c2pa_store(), trailer=b"extra data")),
    "mkv": ("k.mkv", K.mkv),
}


@pytest.mark.parametrize("fmt", sorted(GOLDEN))
def test_happy_golden_findings(tmp_path, fmt):
    pytest.importorskip("pypdf") if fmt == "pdf" else None
    name, build = FIXTURES[fmt]
    report = _scan(tmp_path, name, build())
    missing = GOLDEN[fmt] - _kinds(report)
    assert not missing, f"{fmt}: missing {missing}; got {sorted(_kinds(report))}"
    for f in report.findings:
        assert 0.0 <= f.confidence <= 1.0
        assert f.severity in M.SEVERITIES
        assert len(f.evidence) <= M.MAX_EVIDENCE + 1


def test_happy_c2pa_summary_names_generator_signer_and_ai_source(tmp_path):
    report = _scan(tmp_path, "a.png", K.png_with(parameters=False, c2pa=K.c2pa_store()))
    store = next(f for f in report.findings if f.kind == "c2pa.manifest_store")
    assert "SPYMARK Tool" in store.evidence and "CN=SPYMARK Signer" in store.evidence
    assert "not validated" in store.title
    ai = next(f for f in report.findings if f.kind == "c2pa.ai_source")
    assert ai.severity == M.HIGH and "trainedAlgorithmicMedia" in ai.evidence
    assert report.extras["c2pa_chains"] and report.extras["c2pa_chains"][0]


def test_happy_c2pa_without_ai_action_has_no_ai_finding(tmp_path):
    report = _scan(tmp_path, "a.png", K.png_with(parameters=False, c2pa=K.c2pa_store(ai=False)))
    assert "c2pa.manifest_store" in {f.kind for f in report.findings}
    assert "c2pa.ai_source" not in {f.kind for f in report.findings}


def test_happy_locations_point_at_pages_and_offsets(tmp_path):
    pytest.importorskip("pypdf")
    data = _pdf()
    report = _scan(tmp_path, "c.pdf", data)
    annot = next(f for f in report.findings if f.kind == "pdf.watermark_annotation")
    assert annot.location["page"] == 1
    assert data[annot.location["offset"]:].startswith(b"%d 0 obj" % int(
        data[annot.location["offset"]:].split(b" ", 1)[0]))
    hidden = next(f for f in report.findings if f.kind == "pdf.invisible_text")
    assert hidden.location["page"] == 2 and "SPYMARK invisible" in hidden.evidence
    jpeg = K.jpeg_with(c2pa=K.c2pa_store(), trailer=b"PK\x03\x04hidden")
    r = _scan(tmp_path, "a.jpg", jpeg)
    tail = next(f for f in r.findings if f.kind == "appended.data")
    assert jpeg[tail.location["offset"]:] == b"PK\x03\x04hidden"
    assert "ZIP" in tail.title


def test_happy_pdf_hidden_white_tiny_offpage_text(tmp_path):
    pytest.importorskip("pypdf")
    page = (K.text_op(b"Visible")
            + b"BT 1 1 1 rg /F1 12 Tf 72 600 Td (SPYMARK white) Tj ET\n"
            + b"BT /F1 0.5 Tf 72 500 Td (SPYMARK tiny) Tj ET\n"
            + b"BT /F1 12 Tf 5000 5000 Td (SPYMARK away) Tj ET\n")
    report = _scan(tmp_path, "h.pdf", K.pdf([page]))
    kinds = {f.kind: f for f in report.findings}
    assert "SPYMARK white" in kinds["pdf.white_text"].evidence
    assert "SPYMARK tiny" in kinds["pdf.tiny_text"].evidence
    assert "SPYMARK away" in kinds["pdf.offpage_text"].evidence


def test_happy_pdf_spacing_pattern_two_values(tmp_path):
    pytest.importorskip("pypdf")
    arr = b" ".join(b"(w%d) %d" % (i, -20 if i % 3 else -24) for i in range(120))
    page = b"BT /F1 12 Tf 72 700 Td [" + arr + b"] TJ ET\n"
    report = _scan(tmp_path, "s.pdf", K.pdf([page]))
    spacing = [f for f in report.findings if f.kind == "pdf.spacing_pattern"]
    assert spacing and spacing[0].heuristic


def test_edge_pdf_varied_kerning_is_no_spacing_pattern(tmp_path):
    pytest.importorskip("pypdf")
    arr = b" ".join(b"(w%d) %d" % (i, -(i * 7 % 90) - 5) for i in range(120))
    page = b"BT /F1 12 Tf 72 700 Td [" + arr + b"] TJ ET\n"
    report = _scan(tmp_path, "s.pdf", K.pdf([page]))
    assert not [f for f in report.findings if f.kind == "pdf.spacing_pattern"]


def test_happy_pdf_repeated_transparent_xobject(tmp_path):
    pytest.importorskip("pypdf")
    page = K.text_op(b"Body") + b"q /GS1 gs /X1 Do Q\n"
    report = _scan(tmp_path, "x.pdf", K.pdf([page, page, page], xobject=b"0 0 10 10 re f"))
    found = [f for f in report.findings if f.kind == "pdf.repeated_xobject"]
    assert found and found[0].severity == M.MEDIUM and "transparent" in found[0].title


def test_edge_plain_pdf_has_no_overlay_or_hidden_text(tmp_path):
    pytest.importorskip("pypdf")
    report = _scan(tmp_path, "p.pdf", K.pdf([K.text_op(b"Just a letter")], ids=None))
    assert not [f for f in report.findings if f.category in (M.OVERLAY, M.STEGO)]
    assert not [f for f in report.findings if f.kind.endswith("_text")]


def test_happy_xlsx_very_hidden_sheet(tmp_path):
    report = _scan(tmp_path, "e.xlsx", K.xlsx_hidden_sheet())
    sheet = next(f for f in report.findings if f.kind == "office.hidden_sheet")
    assert "very hidden" in sheet.title and "SPYMARK tracking" in sheet.evidence


def test_happy_odt_hidden_text_user_field_zero_width(tmp_path):
    report = _scan(tmp_path, "f.odt", K.odt())
    kinds = _kinds(report)
    assert {(M.TRACKING, "office.hidden_text"), (M.TRACKING, "meta.custom_property"),
            (M.TRACKING, "text.invisible_unicode")} <= kinds


def test_edge_docx_without_marks_reports_only_metadata(tmp_path):
    report = _scan(tmp_path, "d.docx", K.docx(hidden=False, zero_width=False, watermark=False))
    kinds = {f.kind for f in report.findings}
    assert not kinds & {"office.watermark_shape", "office.hidden_text", "text.invisible_unicode"}


def test_happy_lsb_payload_in_png_is_reported_clean_png_is_not(tmp_path):
    clean = _scan(tmp_path, "c.png", K.png_with(parameters=False, im=K.natural_picture()))
    assert not [f for f in clean.findings if f.category == M.STEGO]
    stego = _scan(tmp_path, "s.png", K.png_with(parameters=False,
                                                im=K.lsb_embed(K.natural_picture())))
    found = [f for f in stego.findings if f.kind == "stego.image_lsb"]
    assert found and found[0].heuristic and found[0].confidence >= 0.5


def test_happy_lsb_payload_at_a_third_of_the_pixels(tmp_path):
    report = _scan(tmp_path, "s.png", K.png_with(parameters=False,
                                                 im=K.lsb_embed(K.natural_picture(), 0.35)))
    assert [f for f in report.findings if f.kind == "stego.image_lsb"]


def test_edge_jpeg_skips_lsb_with_a_reason(tmp_path):
    report = _scan(tmp_path, "a.jpg", K.jpeg_with(xmp=False))
    assert any("lossy" in s for s in report.skipped)
    assert not [f for f in report.findings if f.kind == "stego.image_lsb"]


def test_happy_wav_lsb_in_silence_and_clean_wav(tmp_path):
    clean = _scan(tmp_path, "c.wav", K.wav(K.tone()))
    assert not [f for f in clean.findings if f.category == M.STEGO]
    stego = _scan(tmp_path, "s.wav", K.wav(K.lsb_samples(K.tone())))
    kinds = {f.kind for f in stego.findings}
    assert "stego.audio_silence_lsb" in kinds


def test_happy_wav_echo_hiding_needs_numpy(tmp_path):
    np = pytest.importorskip("numpy")
    rng = np.random.default_rng(1)
    x = np.convolve(rng.normal(0, 1, 44100 * 2), np.ones(5) / 5, "same") * 3000
    y = x.copy()
    y[44:] += 0.5 * x[:-44]

    def wav44(samples):
        data = K.wav([int(v) for v in np.clip(samples, -32768, 32767)], rate=44100, info=False)
        return data

    assert not [f for f in _scan(tmp_path, "n.wav", wav44(x)).findings
                if f.kind == "stego.audio_echo"]
    echo = [f for f in _scan(tmp_path, "e.wav", wav44(y)).findings if f.kind == "stego.audio_echo"]
    assert echo and "44 samples" in echo[0].evidence


def test_happy_printer_dots_on_a_scanned_page(tmp_path):
    from PIL import Image, ImageDraw

    def page(dots):
        im = Image.new("RGB", (1600, 2000), (250, 250, 248))
        d = ImageDraw.Draw(im)
        for y in range(100, 1900, 40):
            d.rectangle([100, y, 900, y + 14], fill=(20, 20, 20))
        if dots:
            for oy in range(0, 2000, 192):
                for ox in range(0, 1600, 192):
                    for i in range(15):
                        for j in range(8):
                            if (i * 7 + j * 3) % 5 < 2:
                                x, y = ox + i * 12, oy + j * 12
                                d.rectangle([x, y, x + 1, y + 1], fill=(255, 250, 190))
        return K.png_with(parameters=False, im=im)

    assert not [f for f in _scan(tmp_path, "p.png", page(False)).findings
                if f.kind == "image.printer_dots"]
    dots = [f for f in _scan(tmp_path, "d.png", page(True)).findings
            if f.kind == "image.printer_dots"]
    assert dots and dots[0].heuristic and dots[0].severity == M.HIGH


def test_happy_semi_transparent_layer(tmp_path):
    from PIL import Image

    im = Image.new("RGBA", (200, 200), (255, 255, 255, 60))
    report = _scan(tmp_path, "logo.png", K.png_with(parameters=False, im=im))
    assert [f for f in report.findings if f.kind == "image.semi_transparent_layer"]


def test_happy_heif_c2pa_in_a_uuid_box(tmp_path):
    data = K.box(b"ftyp", b"heic\x00\x00\x00\x00mif1heic") + K.box(
        b"uuid", bytes.fromhex("d8fec3d61b0e483c92975828877ec481")
        + b"\x00\x00\x00\x00manifest\x00" + b"\x00" * 8 + K.c2pa_store())
    report = _scan(tmp_path, "p.heic", data)
    assert "c2pa.manifest_store" in {f.kind for f in report.findings}
    assert any("HEIC" in s for s in report.skipped)


def test_happy_type_mismatch_is_reported(tmp_path):
    report = _scan(tmp_path, "letter.docx", K.png_with(parameters=False))
    assert report.kind == "image"
    assert "file.type_mismatch" in {f.kind for f in report.findings}
