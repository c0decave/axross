"""Watermark Spy, review 2: ordinary files are not rated as tracking, marked
ones are; reviewer names, account IDs and embedded-picture metadata are found
and removed; the online verdict is the active manifest's; the cleaned
copy's result never reads as an all-clear while something identifying
remains. Fixtures: tests/data/watermark (``n_*`` ordinary, ``p_*`` marked;
hand-built after what Word, pdfTeX, PDFMaker, Chromium, LAME / iTunes and
phones write - the names in them are invented)."""

from __future__ import annotations

import base64
import datetime
import io
import json
import os
import shutil
import sys
import time
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core.local_fs import LocalFS  # noqa: E402
from core.watermark import c2pa as C  # noqa: E402
from core.watermark import clean as CL  # noqa: E402
from core.watermark import identities as ID  # noqa: E402
from core.watermark import model as M  # noqa: E402
from core.watermark import online as ON  # noqa: E402
from core.watermark import quick  # noqa: E402
from core.watermark import report as R  # noqa: E402
from core.watermark import scan as SC  # noqa: E402
from core.watermark import textscan as T  # noqa: E402
from core.watermark import worker as W  # noqa: E402
from tests import watermark_testkit as K  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "watermark"
ORDINARY = sorted(p.name for p in DATA.glob("n_*"))
#: Kinds an ordinary file may still rate above low: real names, companies, a
#: phone video's position - they are what the file says, not a false alarm.
REAL = {"meta.person", "meta.organisation", "exif.gps"}


@pytest.fixture(autouse=True)
def _close_children():
    yield
    W.close_pool()


def scan(name_or_path) -> M.FileReport:
    path = Path(name_or_path)
    if not path.is_absolute():
        path = DATA / path
    return SC.scan_local(str(path), path.name, {"pixels": True, "external_tools": False})


def kinds(report) -> set[str]:
    return {f.kind for f in report.findings}


def of(report, kind) -> list[M.Finding]:
    return [f for f in report.findings if f.kind == kind]


# -- golden: ordinary files ------------------------------------------------------------------


def test_fixtures_are_small_and_present():
    assert len(ORDINARY) >= 19
    assert sum(p.stat().st_size for p in DATA.iterdir()) < 400 * 1024


@pytest.mark.parametrize("name", ORDINARY)
def test_happy_an_ordinary_files_worst_finding_is_at_most_low_apart_from_real_names(name):
    report = scan(name)
    assert not report.error, report.error
    loud = [(f.kind, f.severity, f.title) for f in report.findings
            if f.rank > M._SEVERITY_RANK[M.LOW] and f.kind not in REAL]
    assert loud == []


# -- N-M2: zero-width characters by context ---------------------------------------------------


@pytest.mark.parametrize("name", ["n_persian.docx", "n_hindi.docx", "n_emoji.docx"])
def test_happy_joiners_a_script_or_an_emoji_needs_are_not_fingerprints(name):
    assert "text.invisible_unicode" not in kinds(scan(name))


def test_happy_a_zero_width_bit_pattern_is_high_and_not_heuristic():
    found = of(scan("p_fingerprint.docx"), "text.invisible_unicode")
    assert found and all(f.severity == M.HIGH and not f.heuristic for f in found)
    assert "encoded bits" in found[0].title


def test_edge_single_zero_width_characters_in_latin_text_are_heuristic():
    text = "The plan\u200b for the next\u200b quarter is\u200b ready."
    found = T.invisible_findings(text, {}, "t")
    assert found and found[0].heuristic and found[0].severity == M.LOW
    assert found[0].confidence <= 0.6


def test_edge_linguistic_rules():
    assert T.linguistic(0x200C, "ی", "خ")      # Persian
    assert T.linguistic(0x200D, "्", "ष")      # Devanagari conjunct
    assert T.linguistic(0x200D, "\U0001F468", "\U0001F469")  # family emoji
    assert not T.linguistic(0x200D, "a", "b")
    assert not T.linguistic(0x200C, " ", "خ")


# -- N-M3, N-L2 ... N-L4: software, producer keys, tags ------------------------------------


@pytest.mark.parametrize("name", ["n_chrome.pdf", "n_latex.pdf", "n_pdfmaker.pdf", "n_spot.pdf",
                                  "n_word.pdf"])
def test_happy_the_pdf_creator_is_software_not_a_person(name):
    for f in scan(name).findings:
        if "Creator" in f.where():
            assert f.kind == "meta.software" and f.severity == M.INFO


def test_happy_tenc_with_a_program_is_software_without_one_a_low_heuristic_person():
    song = scan("n_song.mp3")
    tenc = [f for f in song.findings if "TENC" in f.where()]
    assert tenc and tenc[0].kind == "meta.software"
    from core import metadata_formats as MF
    from core.watermark import fields as FC

    person = FC.classify_one(MF.Field("ID3", "TENC:encodedby", "Jane Doe"))
    assert person[0].kind == "meta.person" and person[0].severity == M.LOW
    assert person[0].heuristic


def test_happy_public_database_ids_and_producer_keys_are_info():
    song = scan("n_song.mp3")
    ufid = of(song, "media.unique_file_id")
    assert ufid and ufid[0].severity == M.INFO
    assert ufid[0].evidence.startswith("http://musicbrainz.org: ") and "-" in ufid[0].evidence
    latex = scan("n_latex.pdf")
    assert all(f.severity == M.INFO for f in latex.findings if "PTEX" in f.where())
    corp = scan("n_corp.docx")
    template = [f for f in corp.findings if "Template" in f.where()]
    assert template and template[0].severity == M.INFO
    assert {f.severity for f in of(corp, "office.doc_id")} == {M.LOW}


def test_sad_a_customer_id_in_txxx_and_a_store_account_are_reported():
    mp3 = scan("p_song_purchase.mp3")
    custom = [f for f in mp3.findings if "CustomerID" in f.where()]
    assert custom and custom[0].severity == M.HIGH
    m4a = scan("p_itunes_purchase.m4a")
    assert any(f.kind == "media.store_id" and f.severity == M.HIGH for f in m4a.findings)


def test_sad_a_phone_videos_position_is_gps():
    assert of(scan("n_phone_video.mp4"), "exif.gps")


def test_happy_camera_owner_name_is_a_person_not_a_serial():
    from core import metadata_formats as MF
    from core.watermark import fields as FC

    found = FC.classify_one(MF.Field("EXIF", "CameraOwnerName", "Jane Example"))
    assert found[0].kind == "meta.person"


# -- N-M4: white text against what is behind it -------------------------------------------------


@pytest.mark.parametrize("name", ["n_slides.pdf", "n_word.pdf", "n_spot.pdf", "n_word.docx"])
def test_happy_white_text_on_a_dark_fill_or_a_spot_colour_is_not_hidden(name):
    assert not {"pdf.white_text", "office.white_text"} & kinds(scan(name))


def test_sad_white_text_on_white_paper_is_one_low_finding_with_its_pages(tmp_path):
    pages = [b"1 1 1 rg " + K.text_op(b"SPYMARK hidden %d" % i) for i in range(5)]
    p = tmp_path / "w.pdf"
    p.write_bytes(K.pdf(pages))
    found = of(scan(p), "pdf.white_text")
    assert len(found) == 1 and found[0].severity == M.LOW
    assert "1, 2, 3, 4, 5" in found[0].evidence


# -- N-M5: running headers and turned pages -------------------------------------------------------


def test_happy_chromium_print_gives_one_readable_header_finding():
    found = of(scan("n_chrome.pdf"), "pdf.repeated_text")
    assert len(found) <= 2
    assert all(f.severity == M.INFO and f.heuristic for f in found)
    assert all("<" not in f.evidence for f in found)


def test_happy_a_landscape_pages_header_is_not_a_watermark():
    found = of(scan("n_landscape.pdf"), "pdf.repeated_text")
    assert found and all(f.severity == M.INFO for f in found)


def test_sad_a_diagonal_transparent_watermark_stays_high():
    found = of(scan("p_recipient.pdf"), "pdf.repeated_text")
    assert any(f.severity == M.HIGH and "alice@example.com" in f.evidence for f in found)
    assert all(f.heuristic for f in found)


def test_happy_no_trailing_space_check_on_extracted_pdf_text():
    assert "text.trailing_whitespace" not in kinds(scan("n_latex.pdf"))


def test_happy_french_spacing_is_no_pattern():
    assert "text.mixed_spaces" not in kinds(scan("n_french.docx"))


# -- N-H1: reviewer identities ---------------------------------------------------------------------


def _exif_jpeg() -> bytes:
    from PIL import Image

    im = Image.new("RGB", (32, 24), (90, 120, 150))
    exif = Image.Exif()
    exif[0x013B] = "SPYMARK Artist"
    exif.get_ifd(0x8769)[0xA431] = "SPYMARK-SERIAL-77"
    gps = exif.get_ifd(0x8825)
    gps[1], gps[2] = "N", (52.0, 31.0, 12.0)
    buf = io.BytesIO()
    im.save(buf, "JPEG", exif=exif)
    return buf.getvalue()


W15 = 'xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml"'


def review_docx() -> bytes:
    body = ('<w:p><w:r><w:t>Text </w:t></w:r>'
            '<w:ins w:id="1" w:author="SPYMARK Jane" w:date="2026-11-01T09:00:00Z"><w:r>'
            '<w:t>inserted</w:t></w:r></w:ins>'
            '<w:del w:id="2" w:author="SPYMARK Bob" w:date="2026-11-02T09:00:00Z"><w:r>'
            '<w:delText>secret deleted clause</w:delText></w:r></w:del></w:p>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", K.CT)
        zf.writestr("_rels/.rels", K.RELS)
        zf.writestr("word/document.xml", '<?xml version="1.0"?><w:document '
                    f'{K._W}><w:body>{body}</w:body></w:document>')
        zf.writestr("word/comments.xml", f'<?xml version="1.0"?><w:comments {K._W}>'
                    '<w:comment w:id="0" w:author="SPYMARK Bob" w:initials="SB"><w:p><w:r>'
                    '<w:t>check this</w:t></w:r></w:p></w:comment></w:comments>')
        zf.writestr("word/people.xml", f'<?xml version="1.0"?><w15:people {W15}>'
                    '<w15:person w15:author="SPYMARK Bob"><w15:presenceInfo w15:providerId="AD" '
                    'w15:userId="S::spymark.bob@acme.example::3f1c2d4e-aaaa-bbbb-cccc-0123456789ab"/>'
                    '</w15:person></w15:people>')
        zf.writestr("docProps/thumbnail.jpeg", _exif_jpeg())
        zf.writestr("word/media/image1.jpeg", _exif_jpeg())
        zf.writestr("customXml/item1.xml", '<?xml version="1.0"?><p:properties xmlns:p='
                    '"http://schemas.microsoft.com/office/2006/metadata/properties">'
                    '<documentManagement><SharedWithUsers><UserInfo><DisplayName>SPYMARK Alice'
                    '</DisplayName><AccountId>42</AccountId></UserInfo></SharedWithUsers>'
                    '</documentManagement></p:properties>')
    return buf.getvalue()


def test_sad_reviewer_names_accounts_pictures_and_sharepoint_are_found(tmp_path):
    p = tmp_path / "review.docx"
    p.write_bytes(review_docx())
    report = scan(p)
    assert {"office.revision_author", "office.comment_author", "office.people",
            "office.embedded_picture_metadata", "office.custom_xml",
            "office.deleted_text", "office.comments"} <= kinds(report)
    people = of(report, "office.people")[0]
    assert people.severity == M.HIGH and "spymark.bob@acme.example" in people.evidence
    pictures = of(report, "office.embedded_picture_metadata")
    assert {f.location["part"] for f in pictures} == {"docProps/thumbnail.jpeg",
                                                      "word/media/image1.jpeg"}
    assert all(f.severity == M.HIGH for f in pictures)


def test_happy_the_cleaned_copy_drops_names_ids_and_picture_metadata_not_content(tmp_path):
    src = tmp_path / "review.docx"
    src.write_bytes(review_docx())
    result = CL.make_clean_copy(LocalFS(), str(src))
    assert not result.error, result.error
    removed = {f.kind for f in result.removed}
    assert {"office.revision_author", "office.comment_author", "office.people",
            "office.embedded_picture_metadata", "office.custom_xml"} <= removed
    remains = {f.kind for f in result.remains}
    assert {"office.deleted_text", "office.comments"} <= remains
    with zipfile.ZipFile(result.output) as zf:
        blob = b"".join(zf.read(i) for i in zf.infolist())
        assert b"secret deleted clause" in zf.read("word/document.xml")  # content stays
        assert b"check this" in zf.read("word/comments.xml")
    for secret in (b"SPYMARK Jane", b"SPYMARK Bob", b"spymark.bob", b"SPYMARK Alice",
                   b"SPYMARK-SERIAL", b"SPYMARK Artist", b'"SB"'):
        assert secret not in blob, secret
    # Not an all-clear: deleted text and comments remain.
    assert "still holds" in result.summary()
    assert any("Author" in s for s in result.steps)


def test_happy_an_identity_free_part_is_left_byte_identical():
    data = f'<w:document {K._W}><w:body><w:p><w:r><w:t>x</w:t></w:r></w:p></w:body></w:document>'
    assert ID.strip_part("word/document.xml", data.encode()) == data.encode()
    assert not ID.scan_part("word/document.xml", data.encode())


def test_edge_neutral_authors_are_not_reported_again():
    data = f'<w:document {K._W}><w:ins w:author="Author" w:id="1"/></w:document>'.encode()
    assert ID.scan_part("word/document.xml", data).authors == []


def test_sad_pdf_annotation_authors_and_form_values(tmp_path):
    report = scan("p_rich_c2pa.pdf")
    author = of(report, "pdf.annotation_author")
    assert author and "Bob Reviewer" in author[0].evidence and author[0].removable
    form = of(report, "pdf.form_value")
    assert form and "Alice Recipient" in form[0].evidence and not form[0].removable
    src = tmp_path / "rich.pdf"
    shutil.copy(DATA / "p_rich_c2pa.pdf", src)
    result = CL.make_clean_copy(LocalFS(), str(src))
    assert not result.error, result.error
    assert "pdf.annotation_author" in {f.kind for f in result.removed}
    assert "pdf.form_value" in {f.kind for f in result.remains}
    assert b"Bob Reviewer" not in Path(result.output).read_bytes()


# -- N-M6: the C2PA line of the result ------------------------------------------------------------


def test_happy_no_c2pa_line_for_a_file_without_c2pa(tmp_path):
    src = tmp_path / "word.docx"
    shutil.copy(DATA / "n_word.docx", src)
    result = CL.make_clean_copy(LocalFS(), str(src), remove_provenance=True)
    assert not result.error and not result.c2pa_present and result.c2pa_text() == ""
    assert not any("C2PA" in s for s in result.steps)
    md = R.export([], "markdown", cleaned=[result])
    assert "C2PA" not in md
    assert json.loads(R.export([], "json", cleaned=[result]))["cleaned_copies"][0][
        "provenance"] == "none"


def test_sad_kept_credentials_are_said_to_stop_validating(tmp_path):
    src = tmp_path / "a.png"
    src.write_bytes(K.png_with(c2pa=K.c2pa_store()))
    result = CL.make_clean_copy(LocalFS(), str(src))
    assert result.c2pa_present and result.provenance == "kept"
    assert "will report them as invalid" in result.c2pa_text()
    assert "will report them as invalid" in R.export([], "markdown", cleaned=[result])


# -- N-L9: the JSON export -----------------------------------------------------------------------


def test_sad_the_json_export_carries_no_claim_bytes_or_chains():
    report = M.FileReport("p", "p")
    C.findings(C.read_store(K.c2pa_store()), {}, "c2pa", report)
    assert report.extras.get("c2pa_chains")
    data = json.loads(R.export([report], "json"))
    assert "extras" not in data["files"][0]


# -- N-M1, N-L8: the online verdict --------------------------------------------------------------


def _cert(cn, key, issuer_cn, issuer_key, *, ca, ekus=("1.3.6.1.5.5.7.3.4",), days=365,
          start=None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID, ObjectIdentifier

    now = datetime.datetime.now(datetime.timezone.utc)
    start = start or now - datetime.timedelta(days=1)
    builder = (x509.CertificateBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
               .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if not ca and ekus:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ObjectIdentifier(e) for e in ekus]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _claim(key, payload=b"claim-bytes") -> dict:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    protected = K.cbor({1: -7})
    sig = key.sign(ON.sig_structure(protected, payload), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(sig)
    return {k: base64.b64encode(v).decode() for k, v in (
        ("protected", protected), ("claim", payload),
        ("signature", r.to_bytes(32, "big") + s.to_bytes(32, "big")))}


@pytest.fixture(scope="module")
def pki():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    rk, gk, ak, tk = (ec.generate_private_key(ec.SECP256R1()) for _ in range(4))
    root = _cert("Trusted Root", rk, "Trusted Root", rk, ca=True)
    der = lambda c: c.public_bytes(serialization.Encoding.DER)  # noqa: E731
    now = datetime.datetime.now(datetime.timezone.utc)
    return {
        "pem": root.public_bytes(serialization.Encoding.PEM),
        "good": der(_cert("Genuine Camera Co", gk, "Trusted Root", rk, ca=False)),
        "evil": der(_cert("Mallory self-signed", ak, "Mallory self-signed", ak, ca=False)),
        "tsa": der(_cert("Some TSA", tk, "Trusted Root", rk, ca=False,
                         ekus=("1.3.6.1.5.5.7.3.8",))),
        "old": der(_cert("Genuine 2023", gk, "Trusted Root", rk, ca=False, days=30,
                         start=now - datetime.timedelta(days=900))),
        "gk": gk, "ak": ak, "tk": tk,
    }


def test_sad_a_listed_ingredient_does_not_vouch_for_a_self_signed_active_manifest(pki):
    verdict = ON.check_chains([[pki["good"]], [pki["evil"]]], pki["pem"], b"",
                              [_claim(pki["gk"]), _claim(pki["ak"])],
                              roles=["ingredient", "active"])
    assert verdict["trusted"] is False
    assert "Mallory" in verdict["details"][0] and "Genuine" in verdict["ingredients"][0]
    # Without roles the last chain is the active one.
    assert ON.check_chains([[pki["good"]], [pki["evil"]]], pki["pem"], b"",
                           [_claim(pki["gk"]), _claim(pki["ak"])])["trusted"] is False


def test_happy_the_headline_names_the_active_manifest_and_lists_ingredients(pki):
    report = M.FileReport("p", "p")
    report.extras["c2pa_chains"] = [[base64.b64encode(pki["evil"]).decode()],
                                    [base64.b64encode(pki["good"]).decode()]]
    report.extras["c2pa_claims"] = [_claim(pki["ak"]), _claim(pki["gk"])]
    report.extras["c2pa_roles"] = ["ingredient", "active"]
    result = ON.check_c2pa_trust(report, lambda url: pki["pem"] if url == ON.ANCHORS_URL
                                 else b"")
    assert result["trusted"] is True
    assert result["result"].startswith("active manifest: signer on the C2PA trust list")
    assert "ingredients (earlier manifests" in result["result"]


def test_sad_an_unsigned_active_manifest_is_not_checked(pki):
    report = M.FileReport("p", "p")
    report.extras["c2pa_chains"] = [[base64.b64encode(pki["good"]).decode()]]
    report.extras["c2pa_roles"] = ["ingredient"]
    result = ON.check_c2pa_trust(report, lambda url: pki["pem"] if url == ON.ANCHORS_URL
                                 else b"")
    assert result["trusted"] is False and "carries no signer certificate" in result["result"]


def test_sad_roles_survive_the_child_report_and_the_active_is_the_last_manifest():
    report = M.FileReport("p", "p")
    C.findings(C.read_store(K.c2pa_store()), {}, "c2pa", report)
    assert report.extras["c2pa_roles"] == ["active"]
    back = M.FileReport.from_dict(report.to_dict())
    assert back.extras["c2pa_roles"] == ["active"]
    bad = report.to_dict()
    bad["extras"]["c2pa_roles"] = ["root!", 3]
    assert M.FileReport.from_dict(bad).extras["c2pa_roles"] == ["ingredient", "ingredient"]


def test_sad_a_time_stamping_certificate_is_no_claim_signer(pki):
    verdict = ON.check_chains([[pki["tsa"]]], pki["pem"], b"", [_claim(pki["tk"])])
    assert verdict["trusted"] is False and "extended key usage" in verdict["details"][0]


def test_sad_an_expired_signer_is_not_trusted_with_the_reason(pki):
    verdict = ON.check_chains([[pki["old"]]], pki["pem"], b"", [_claim(pki["gk"])])
    assert verdict["trusted"] is False and "not valid now" in verdict["details"][0]


# -- L10: Cancel ends the online check -----------------------------------------------------------


def test_sad_cancel_ends_a_download_at_once(monkeypatch):
    import threading

    started = threading.Event()

    def slow(url, max_bytes, cancel, box=None):
        started.set()
        time.sleep(30)
        return b""

    monkeypatch.setattr(ON, "_fetch", slow)
    flag = []
    t0 = time.monotonic()

    def cancel():
        return started.is_set() and (flag.append(1) or True)

    with pytest.raises(ON.OnlineError, match="cancelled"):
        ON.fetch(ON.ANCHORS_URL, cancel=cancel)
    assert time.monotonic() - t0 < 5


def test_sad_a_cancelled_check_records_nothing(pki):
    report = M.FileReport("p", "p")
    report.extras["c2pa_chains"] = [[base64.b64encode(pki["good"]).decode()]]
    with pytest.raises(ON.OnlineError, match="cancelled"):
        ON.check_c2pa_trust(report, lambda url: pki["pem"], cancel=lambda: True)
    assert report.online == []


# -- review 1 L7 (a): the child opens the chosen file -------------------------------------------


def test_sad_a_file_replaced_after_the_check_is_not_scanned(tmp_path):
    chosen = tmp_path / "a.pdf"
    chosen.write_bytes((DATA / "n_word.pdf").read_bytes())
    identity = SC.identity_of(os.stat(chosen))
    secret = tmp_path / "secret.pdf"
    secret.write_bytes((DATA / "p_recipient.pdf").read_bytes())
    os.replace(secret, chosen)  # swapped in after the parent's check
    report = SC.scan_local(str(chosen), "a.pdf", {"identity": identity})
    assert "replaced" in report.error and report.findings == []


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="Linux /proc")
def test_happy_the_pinned_file_is_read_whatever_is_linked_in_later(tmp_path):
    chosen = tmp_path / "a.pdf"
    chosen.write_bytes((DATA / "n_word.pdf").read_bytes())
    pinned = SC.Pinned(str(chosen), SC.identity_of(os.stat(chosen)))
    try:
        other = tmp_path / "b.pdf"
        other.write_bytes(b"%PDF-1.4 other")
        os.replace(other, chosen)
        assert pinned.path.startswith("/proc/self/fd/") and pinned.still_same()
        assert open(pinned.path, "rb").read() == (DATA / "n_word.pdf").read_bytes()
    finally:
        pinned.close()


def test_happy_scan_file_passes_the_identity_and_scans(tmp_path):
    p = tmp_path / "w.pdf"
    shutil.copy(DATA / "n_word.pdf", p)
    report = W.scan_file(LocalFS(), str(p))
    assert not report.error and report.kind == "pdf"


# -- N-L1, N-L14: limits and sniffing ------------------------------------------------------------


def test_happy_a_scan_reads_more_than_the_default_open_limit():
    assert W._limit_for("pdf") >= 256 * 1024**2


@pytest.mark.parametrize("name", ["n_voice.aac", "n_raw.mp3"])
def test_happy_adts_and_padded_mp3_are_read(name):
    report = scan(name)
    assert report.kind == "audio" and not report.error


def test_happy_a_chosen_file_without_extension_is_sniffed(tmp_path):
    p = tmp_path / "scan-0001"
    shutil.copy(DATA / "p_recipient.pdf", p)
    report = W.scan_file(LocalFS(), str(p))
    assert report.kind == "pdf" and not report.error
    assert any(f.severity == M.HIGH for f in report.findings)


# -- N-L12: the hover badge ----------------------------------------------------------------------


def test_sad_cabx_bytes_outside_a_png_chunk_are_no_badge():
    assert not quick._png_cabx(b"\xff\xd8\xff\xe0" + b"xxcaBXyy" * 4)
    png = K.png_with(c2pa=K.c2pa_store())
    assert quick._png_cabx(png[:4096])
    fake = b"\x89PNG\r\n\x1a\n" + K.png_chunk(b"tEXt", b"caBX in text") + b"\0" * 32
    assert not quick._png_cabx(fake)


# -- N-L10: scripting --------------------------------------------------------------------------


def test_sad_scripting_refuses_a_string_where_the_backend_goes():
    from core import scripting

    with pytest.raises(TypeError, match="backend"):
        scripting.watermark_scan("/a.docx", "x")
