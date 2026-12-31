"""Regression tests of the first security review of Watermark Spy
every High and Medium finding reproduced as it was reported, and the cheap
Lows. Each test failed on the code before the review fixes."""

from __future__ import annotations

import base64
import datetime
import json
import os
import struct
import sys
import time
import tracemalloc
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.local_fs import LocalFS  # noqa: E402
from core.watermark import c2pa as C  # noqa: E402
from core.watermark import clean as CL  # noqa: E402
from core.watermark import model as M  # noqa: E402
from core.watermark import online as ON  # noqa: E402
from core.watermark import scan as SC  # noqa: E402
from core.watermark import worker as W  # noqa: E402
from tests import watermark_testkit as K  # noqa: E402


@pytest.fixture(autouse=True)
def _close_children():
    yield
    W.close_pool()


def _kinds(report) -> set[str]:
    return {f.kind for f in report.findings}


def _timed_scan(path, seconds: float = 8.0, **options):
    started = time.monotonic()
    report = SC.scan_local(str(path), os.path.basename(str(path)), {"pixels": True, **options},
                           seconds=seconds)
    return report, time.monotonic() - started


# -- M1: tiny files that ran into the 60 s kill with no findings ----------------------------


def _pdf_objs(objs: list[bytes]) -> bytes:
    out = b"%PDF-1.4\n"
    offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offs:
        out += b"%010d 00000 n \n" % o
    out += (b"trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n"
            % (len(objs) + 1, x))
    return out


def _cyclic_pdf() -> bytes:
    return _pdf_objs([
        b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 4 0 R >> >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
        b"<< /Kids [4 0 R] >>",
        b"<< /Author (Alice Example) /RecipientID (cust-4711) >>"])


def test_sad_m1_pdf_whose_name_tree_points_at_itself(tmp_path):
    pytest.importorskip("pypdf")
    p = tmp_path / "cycle.pdf"
    p.write_bytes(_cyclic_pdf())
    report, took = _timed_scan(p)
    assert took < 5, f"{took:.1f} s"
    assert {"meta.person", "meta.custom_property"} <= _kinds(report)


def test_sad_m1_cyclic_pdf_end_to_end_through_the_child(tmp_path):
    pytest.importorskip("pypdf")
    p = tmp_path / "cycle.pdf"
    p.write_bytes(_cyclic_pdf())
    started = time.monotonic()
    report = W.scan_file(LocalFS(), str(p))
    assert time.monotonic() - started < 20
    assert not report.error and "meta.person" in _kinds(report)


def _docx_with(document: str, settings: str | None = None) -> bytes:
    buf = __import__("io").BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.'
                   'openxmlformats.org/package/2006/content-types"/>')
        z.writestr("word/document.xml", document)
        if settings is not None:
            z.writestr("word/settings.xml", settings)
    return buf.getvalue()


def test_sad_m1_a_long_run_of_blanks_is_linear(tmp_path):
    doc = ('<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/'
           'wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>hi\u200b\u200b\u200bthere</w:t>'
           '</w:r></w:p><w:p><w:r><w:t xml:space="preserve">' + " " * 300_000
           + 'x</w:t></w:r></w:p></w:body></w:document>')
    p = tmp_path / "spaces.docx"
    p.write_bytes(_docx_with(doc))
    report, took = _timed_scan(p)
    assert took < 5, f"{took:.1f} s"
    assert "text.invisible_unicode" in _kinds(report)


def test_sad_m1_unclosed_doc_id_tags_are_linear_to_scan_and_to_clean(tmp_path):
    import random

    rnd = random.Random(1)
    body = "".join("<w14:docId %04x " % rnd.getrandbits(16) for _ in range(40_000))
    settings = '<?xml version="1.0"?><w:settings xmlns:w="x">' + body + "</w:settings>"
    doc = ('<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/'
           'wordprocessingml/2006/main"><w:body/></w:document>')
    p = tmp_path / "redos.docx"
    p.write_bytes(_docx_with(doc, settings))
    report, took = _timed_scan(p, seconds=5.0)
    assert took < 4, f"{took:.1f} s"
    assert not report.error
    from core.watermark import office

    started = time.monotonic()
    office.strip_word_ids(settings.encode())
    assert time.monotonic() - started < 2


def _box(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I4s", 8 + len(body), kind) + body


def test_sad_m1_thirty_thousand_ilst_items_are_linear(tmp_path):
    items = b"".join(_box(b"\xa9nam", _box(b"data", b"\0\0\0\1\0\0\0\0" + b"t%d" % i))
                     for i in range(30_000))
    apid = _box(b"apID", _box(b"data", b"\0\0\0\1\0\0\0\0victim@example.org"))
    moov = _box(b"moov", _box(b"udta", _box(b"meta", b"\0\0\0\0" + _box(b"hdlr", b"\0" * 24)
                                             + _box(b"ilst", apid + items))))
    p = tmp_path / "ilst.mp4"
    p.write_bytes(_box(b"ftyp", b"isom\0\0\0\0isom") + moov)
    report, took = _timed_scan(p)
    assert took < 5, f"{took:.1f} s"
    assert "media.store_id" in _kinds(report)


# (pytest-timeout's signal method holds SIGALRM, and the product's timer net steps aside)
@pytest.mark.timeout(method="thread")
def test_sad_m1_a_detector_stuck_in_a_loop_is_stopped_and_the_others_report(tmp_path,
                                                                             monkeypatch):
    if not hasattr(__import__("signal"), "setitimer"):
        pytest.skip("the timer net needs setitimer (POSIX)")
    from core.watermark import images

    def forever(_im, _report):
        while True:
            pass

    monkeypatch.setattr(images, "_tiled_pattern", forever)
    p = tmp_path / "a.jpg"
    p.write_bytes(K.jpeg_with(c2pa=K.c2pa_store()))
    report, took = _timed_scan(p, seconds=3.0)
    assert took < 10, f"{took:.1f} s"
    assert "tiled-pattern" in report.incomplete
    assert {"c2pa.manifest_store", "meta.document_id"} <= _kinds(report)


# -- M2: one exception lost every other detector's findings ---------------------------------


def _jstore(assertion: bytes, label: str = "cawg.identity", claim: bytes = b"\xa0") -> bytes:
    def jbox(kind, body):
        return struct.pack(">I4s", 8 + len(body), kind) + body

    def jumb(lab, *children, uuid=b"\0" * 16):
        return jbox(b"jumb", jbox(b"jumd", uuid + b"\x03" + lab.encode() + b"\0")
                    + b"".join(children))

    man = jumb("urn:uuid:x", jumb("c2pa.claim", jbox(b"cbor", claim)),
               jumb("c2pa.assertions", jumb(label, jbox(b"cbor", assertion))))
    return jumb("c2pa", man, uuid=C.STORE_UUID)


@pytest.mark.parametrize("store", [
    _jstore(b"\xa1\x41k\x01"),                                   # a bytes map key
    _jstore(b"\x3f"),                                            # negative int, info 31
    _jstore(b"\xa1\x67actions\x05", "c2pa.actions"),             # actions is an int
    _jstore(b"\xa0", claim=b"\xa1\x68dc:title\xa1\x41k\x01"),    # title: map, bytes key
])
def test_sad_m2_the_c2pa_reader_raises_only_c2pa_error(store):
    try:
        C.read_store(store)
    except C.C2paError:
        pass


def test_sad_m2_a_hostile_cabx_chunk_leaves_the_other_picture_checks_on(tmp_path):
    import zlib

    def chunk(k, b):
        return struct.pack(">I", len(b)) + k + b + struct.pack(">I", zlib.crc32(k + b))

    raw = b"".join(b"\0" + bytes(64 * 4) for _ in range(64))
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 6, 0, 0, 0))
           + chunk(b"caBX", _jstore(b"\xa1\x41k\x01")) + chunk(b"IDAT", zlib.compress(raw))
           + chunk(b"IEND", b"") + b"PK\x03\x04 appended zip payload")
    p = tmp_path / "c.png"
    p.write_bytes(png)
    report, _took = _timed_scan(p)
    assert not report.error
    assert "appended.data" in _kinds(report)
    assert {"pixels", "stego:lsb", "printer-dots"} <= set(report.analysed)


def test_sad_m2_nested_matroska_segments_keep_the_segment_uid(tmp_path):
    ebml = bytes.fromhex("1a45dfa3") + b"\x80"
    seg = bytes.fromhex("18538067")
    info = bytes.fromhex("1549a966") + b"\x93" + bytes.fromhex("73a4") + b"\x90" + bytes(range(16))
    p = tmp_path / "nest.mkv"
    p.write_bytes(ebml + seg + b"\x01\xff\xff\xff\xff\xff\xff\xff" + info + (seg + b"\xff") * 1200)
    report, _took = _timed_scan(p)
    assert not report.error and "meta.device_id" in _kinds(report)


def test_sad_m2_a_uuid_box_too_short_for_its_uuid_keeps_the_mp4_tags(tmp_path):
    # size 8: the body length was 8 - 24 = -16, and read(-16) raised ValueError.
    uuid = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")
    p = tmp_path / "a.mp4"
    p.write_bytes(K.mp4() + struct.pack(">I4s", 8, b"uuid") + uuid + b"\0" * 8)
    report, _took = _timed_scan(p)
    assert not report.error, report.error
    assert {"media.store_id", "meta.software"} <= _kinds(report)


def test_sad_m3_a_23_byte_uuid_box_does_not_read_the_whole_file(tmp_path):
    head = (_box(b"ftyp", b"isom\0\0\0\0isom") + struct.pack(">I4s", 23, b"uuid")
            + bytes.fromhex("d8fec3d61b0e483c92975828877ec481"))
    p = tmp_path / "uuid.mp4"
    with open(p, "wb") as fh:
        fh.write(head)
        fh.truncate(200 * 1024 * 1024)  # sparse
    tracemalloc.start()
    try:
        report, _took = _timed_scan(p)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert not report.error
    assert peak < 32 * 1024 * 1024, f"{peak / 1024**2:.0f} MiB"


def _wav(channels: int, frames: int, info: bool = True) -> bytes:
    import random

    rnd = random.Random(4)
    # Values beyond the small-int cache: each one a Python object when unpacked.
    data = bytes(rnd.getrandbits(8) for _ in range(256)) * (channels * frames * 2 // 256 + 1)
    data = data[:channels * frames * 2]
    fmt = struct.pack("<HHIIHH", 1, channels, 8000, 8000 * 2 * channels, 2 * channels, 16)
    chunks = b"fmt " + struct.pack("<I", len(fmt)) + fmt
    if info:
        body = b"INFO" + b"IENG" + struct.pack("<I", 14) + b"SPYMARK Alice\x00"
        chunks += b"LIST" + struct.pack("<I", len(body)) + body
    chunks += b"data" + struct.pack("<I", len(data)) + data
    return b"RIFF" + struct.pack("<I", 4 + len(chunks)) + b"WAVE" + chunks


def test_sad_m2_a_multi_channel_wav_reads_only_its_first_channel(tmp_path):
    p = tmp_path / "multi.wav"
    p.write_bytes(_wav(16, 200_000))
    tracemalloc.start()
    try:
        report, _took = _timed_scan(p)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert not report.error and "stego:audio" in report.analysed
    assert peak < 48 * 1024 * 1024, f"{peak / 1024**2:.0f} MiB"


def test_sad_m2_tags_read_before_a_failure_are_still_reported(tmp_path, monkeypatch):
    from core.watermark import media

    def broken(*_a, **_k):
        raise MemoryError

    monkeypatch.setattr(media, "_pcm_findings", broken)
    p = tmp_path / "a.wav"
    p.write_bytes(_wav(1, 20_000))
    report, _took = _timed_scan(p)
    assert "meta.person" in _kinds(report)
    assert "stego:audio" in report.incomplete


# -- M4: the size limit goes by the content --------------------------------------------------


def test_sad_m4_a_pdf_named_mp4_is_held_to_the_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(W, "_limit_for", lambda kind: 1000)
    data = b"%PDF-1.4\n" + b"%" * 5000
    for name in ("holiday.mp4", "holiday.pdf"):
        p = tmp_path / name
        p.write_bytes(data)
        report = W.scan_file(LocalFS(), str(p))
        assert "open-size limit" in report.error, (name, report.error)


def test_happy_m4_a_large_mp4_named_pdf_is_still_streamed(tmp_path, monkeypatch):
    monkeypatch.setattr(W, "_limit_for", lambda kind: 1000)
    p = tmp_path / "a.pdf"
    p.write_bytes(K.mp4() + b"\0" * 4000)
    report = W.scan_file(LocalFS(), str(p))
    assert not report.error and "media.store_id" in _kinds(report)


# -- M5: "removed" only for what the rescan really looked at ------------------------------


def test_sad_m5_an_incomplete_rescan_never_says_removed():
    f = M.Finding(M.TRACKING, "meta.person", "Name", evidence="Author = Alice", removable=True,
                  location={"field": "PDF Info: Author"})
    before = M.FileReport("a.pdf", "a.pdf", findings=[f], analysed=["pdf"])
    after = M.FileReport("a.clean.pdf", "a.clean.pdf", truncated=True, analysed=["pdf"])
    removed, remains, new, unverified = CL.compare(before, after)
    assert removed == [] and unverified == [f]
    after = M.FileReport("x", "x", analysed=["pdf"], incomplete=["metadata"])
    assert CL.compare(before, after)[0] == []
    after = M.FileReport("x", "x", analysed=[])
    assert CL.compare(before, after)[0] == [] and CL.rescan_complete(before, after)


def test_happy_m5_a_changed_value_of_the_same_metadata_remains():
    a = M.Finding(M.TRACKING, "office.rsid", "rsid", evidence="12 distinct: …", removable=True,
                  location={"part": "word/*.xml"})
    b = M.Finding(M.TRACKING, "office.rsid", "rsid", evidence="2 distinct: …", removable=True,
                  location={"part": "word/*.xml"})
    removed, remains, new, unverified = CL.compare(M.FileReport("a", "a", findings=[a]),
                                                   M.FileReport("b", "b", findings=[b]))
    assert remains == [a] and removed == [] and new == [] and unverified == []


def test_sad_m5_cleaned_copy_with_a_stopped_rescan_lists_unverified(tmp_path, monkeypatch):
    p = tmp_path / "letter.docx"
    p.write_bytes(K.docx())
    real = W.scan_local_in_child

    def scan(path, name, display, options=None, cancel=None):
        report = real(path, name, display, options, cancel)
        if "cleaned" in os.path.basename(path):
            report.truncated = True
            report.findings = []
        return report

    monkeypatch.setattr(W, "scan_local_in_child", scan)
    result = CL.make_clean_copy(LocalFS(), str(p))
    assert not result.error, result.error
    assert result.removed == [] and result.unverified and result.notes


def test_sad_m5_remote_original_is_checked_by_checksum_or_said_weaker(tmp_path):
    class _Remote:
        """The local disk behind a backend that is not LocalFS (no cheap checksum)."""

        def __init__(self) -> None:
            self._fs = LocalFS()

        def __getattr__(self, name):
            return getattr(self._fs, name)

        def checksum(self, path, algorithm="sha256"):
            return ""

    p = tmp_path / "a.png"
    p.write_bytes(K.png_with())
    weak = CL.make_clean_copy(_Remote(), str(p))
    assert not weak.error, weak.error
    assert weak.original_check == CL.CHECK_SIZE_DATE and "size and date" in weak.original_text()
    remote = _Remote()
    remote.checksum = lambda path, algorithm="sha256": "sha256:" + __import__(
        "hashlib").sha256(open(path, "rb").read()).hexdigest()
    strong = CL.make_clean_copy(remote, str(p))
    assert strong.original_check == CL.CHECK_CHECKSUM and strong.original_unchanged is True


# -- M6: the proxy is resolved for contentcredentials.org ---------------------------------


def test_sad_m6_the_online_check_resolves_the_proxy_for_its_own_host(real_fetch_code, monkeypatch):
    from core import proxy_settings as PS

    asked = []

    def resolve(scope, profile, host, port, scheme):
        asked.append(host)
        raise PS.ProxyResolutionError("stop here")

    monkeypatch.setattr(PS, "resolve", resolve)
    with pytest.raises(ON.OnlineError, match="proxy"):
        ON.fetch(ON.ANCHORS_URL)
    assert asked == [ON.HOST]


# -- M7: chain validation and the claim's signature --------------------------------------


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


def _pki():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    rk, ik, lk, ek, ak = (ec.generate_private_key(ec.SECP256R1()) for _ in range(5))
    root = _cert("Trusted Root", rk, "Trusted Root", rk, ca=True)
    inter = _cert("Intermediate CA", ik, "Trusted Root", rk, ca=True)
    leaf = _cert("Good Signer", lk, "Intermediate CA", ik, ca=False)
    ee = _cert("Some Customer", ek, "Trusted Root", rk, ca=False)
    forged = _cert("Leica Camera AG", ak, "Some Customer", ek, ca=False)
    der = lambda c: c.public_bytes(serialization.Encoding.DER)  # noqa: E731
    return {"pem": root.public_bytes(serialization.Encoding.PEM), "root": root,
            "leaf": der(leaf), "inter": der(inter), "ee": der(ee), "forged": der(forged),
            "leaf_key": lk, "rk": rk, "ik": ik}


def test_sad_m7_a_leaf_issued_by_an_end_entity_is_not_trusted():
    pki = _pki()
    verdict = ON.check_chains([[pki["forged"], pki["ee"]]], pki["pem"], b"")
    assert verdict["trusted"] is False
    assert "not a CA" in verdict["details"][0]


def test_sad_m7_an_expired_intermediate_breaks_the_chain():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    pki = _pki()
    ik, lk = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    old = _cert("Old CA", ik, "Trusted Root", pki["rk"], ca=True, days=10,
                start=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=400))
    leaf = _cert("Signer", lk, "Old CA", ik, ca=False)
    der = [c.public_bytes(serialization.Encoding.DER) for c in (leaf, old)]
    assert ON.check_chains([der], pki["pem"], b"")["trusted"] is False


def _claims_of(store: bytes) -> tuple[list, list]:
    rep = M.FileReport("p", "p")
    C.findings(C.read_store(store), {}, "c2pa", rep)
    return ([[base64.b64decode(c) for c in ch] for ch in rep.extras["c2pa_chains"]],
            rep.extras.get("c2pa_claims", []))


def test_happy_m7_a_signed_claim_under_a_listed_chain_is_verified():
    pki = _pki()
    chains, claims = _claims_of(K.c2pa_store(chain=[pki["leaf"], pki["inter"]],
                                             key=pki["leaf_key"]))
    verdict = ON.check_chains(chains, pki["pem"], b"", claims)
    assert verdict["trusted"] is True and verdict["signature"] == "valid"


def test_sad_m7_a_copied_chain_with_a_changed_claim_is_not_trusted():
    pki = _pki()
    chains, claims = _claims_of(K.c2pa_store(chain=[pki["leaf"], pki["inter"]],
                                             key=pki["leaf_key"], tamper=True))
    verdict = ON.check_chains(chains, pki["pem"], b"", claims)
    assert verdict["trusted"] is False and verdict["signature"] == "invalid"


def test_sad_m7_without_a_signature_the_result_says_signer_name_only():
    pki = _pki()
    rep = M.FileReport("p", "p")
    rep.extras["c2pa_chains"] = [[base64.b64encode(pki["leaf"]).decode(),
                                  base64.b64encode(pki["inter"]).decode()]]
    result = ON.check_c2pa_trust(rep, lambda url: pki["pem"] if url == ON.ANCHORS_URL else b"")
    # Listed, but the signature was not checked: not "trusted" (confirmation C-L7).
    assert result["trusted"] is False and result["signer_listed"] is True
    assert result["signature"] == "not checked"
    assert "signer name only, not verified" in result["result"]
    from core.watermark import report as R

    assert "signer name only, not verified" in R.export([rep], "markdown")


# -- M8: audio / video cleaning through ffmpeg -------------------------------------------


def _fake_tools(tmp_path, *, sleep: bool = False) -> Path:
    if os.name != "posix":
        pytest.skip("fake ffmpeg is a shell script")
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    pidfile = tmp_path / "ffmpeg.pid"
    ffmpeg = bindir / "ffmpeg"
    ffmpeg.write_text(
        "#!/bin/sh\n"
        "for a; do last=$a; done\n"
        "out=${last#file:}\n"
        "prev=; for a; do [ \"$prev\" = -i ] && in=${a#file:}; prev=$a; done\n"
        # -n: an existing output is refused, as ffmpeg does
        "if [ -e \"$out\" ]; then echo \"File '$out' already exists. Exiting.\" >&2; exit 1; fi\n"
        + (f"echo $$ > '{pidfile}'\nexec sleep 120\n" if sleep else "")
        + "cp \"$in\" \"$out\"\n")
    probe = bindir / "ffprobe"
    probe.write_text("#!/bin/sh\necho '{\"format\": {\"format_name\": \"mp3\"}, "
                     "\"streams\": []}'\n")
    for tool in (ffmpeg, probe):
        tool.chmod(0o755)
    return bindir


def test_happy_m8_audio_cleaning_writes_through_ffmpeg_n(tmp_path, monkeypatch):
    bindir = _fake_tools(tmp_path)
    W.close_pool()
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    p = tmp_path / "song.mp3"
    p.write_bytes(K.mp3())
    result = CL.make_clean_copy(LocalFS(), str(p))
    assert not result.error, result.error
    assert result.output.endswith("song.clean.mp3")


def _alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            return fh.read().rsplit(b")", 1)[1].split()[0] not in (b"Z", b"X")
    except OSError:
        return False


def test_sad_m8_cancel_ends_ffmpeg_with_the_child(tmp_path, monkeypatch):
    if not sys.platform.startswith("linux"):
        pytest.skip("reads /proc")
    bindir = _fake_tools(tmp_path, sleep=True)
    W.close_pool()
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    p = tmp_path / "song.mp3"
    p.write_bytes(K.mp3())
    pidfile = tmp_path / "ffmpeg.pid"
    started = time.monotonic()

    def cancel() -> bool:
        return pidfile.exists() and time.monotonic() - started > 0.5

    result = CL.make_clean_copy(LocalFS(), str(p), cancel=cancel)
    assert result.error == "cancelled"
    pid = int(pidfile.read_text())
    deadline = time.monotonic() + 5
    while _alive(pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _alive(pid), "ffmpeg outlived the cancelled child"
    assert sorted(x.name for x in tmp_path.iterdir()) == ["fakebin", "ffmpeg.pid", "song.mp3"]


def test_edge_m8_cleaning_time_bounds_are_consistent():
    from core.watermark import limits as L

    assert W.CleanChild._default_seconds() == L.CLEAN_SECONDS > L.SCAN_SECONDS


# -- Lows ------------------------------------------------------------------------------------


def test_sad_l1_a_utf16_part_with_a_dtd_is_refused():
    from core import metadata_formats as MF
    from core.watermark import office

    xml = ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE d [<!ENTITY a "AAAA">]>'
           '<d>&a;</d>').encode("utf-16")
    with pytest.raises(MF.FormatError):
        list(office._iter(xml))
    with pytest.raises(MF.FormatError):
        MF.parse_xml(xml)


@pytest.mark.parametrize("data", [
    [],
    {"findings": [{"category": "stego", "kind": "x", "location": [1]}]},
    {"size": float("inf")},
    {"analysed": 5},
    {"findings": [{"category": "stego", "kind": "x", "location": {"offset": 1e999}}]},
])
def test_sad_l2_what_a_child_answers_never_escapes(data):
    try:
        report = M.FileReport.from_dict(json.loads(json.dumps(data)))
    except (TypeError, ValueError):
        return
    for f in report.findings:
        f.to_dict()


def test_sad_l2_online_results_are_not_taken_from_the_child():
    report = M.FileReport.from_dict({"online": [{"result": "made up"}], "kind": "evil",
                                     "findings": [{"category": "stego", "kind": "x",
                                                   "location": {"page": 10**30}}]})
    assert report.online == [] and report.kind is None
    assert report.findings[0].location["page"] == M.MAX_INT


def test_sad_l3_the_flac_decode_names_its_demuxer(monkeypatch):
    from core import metadata_formats as MF
    from core.watermark import media

    seen = []
    monkeypatch.setattr(MF, "ffmpeg_path", lambda: "/usr/bin/ffmpeg")
    monkeypatch.setattr(MF, "run_bounded", lambda argv, **k: seen.append((argv, k)) or (1, b"", b""))
    media._flac_samples("/x.flac", {"bits": 16, "rate": 44100}, M.FileReport("x", "x"),
                        {"external_tools": True})
    argv, kw = seen[0]
    assert argv[argv.index("-protocol_whitelist") + 1] == "file,pipe"
    assert argv[argv.index("-format_whitelist") + 1] == "flac"
    assert argv[argv.index("-f") + 1] == "flac" and kw.get("die_with_parent") is True


def test_sad_l4_stale_temp_folders_of_dead_processes_are_swept(tmp_path):
    import subprocess

    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    stale = tmp_path / f"axross-watermark-{dead.pid}-abc"
    stale.mkdir()
    (stale / "copy.pdf").write_bytes(b"secret")
    live = tmp_path / f"axross-watermark-clean-{os.getpid()}-def"
    live.mkdir()
    other = tmp_path / "axross-watermark-notapid"
    other.mkdir()
    removed = W.sweep_stale(str(tmp_path))
    if os.name == "posix":
        assert removed == [str(stale)] and not stale.exists()
    assert live.exists() and other.exists()


def test_sad_l5_the_copy_drops_setuid_and_sticky_bits(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX mode bits")
    p = tmp_path / "a.png"
    p.write_bytes(K.png_with())
    os.chmod(p, 0o4755 | 0o1000)
    result = CL.make_clean_copy(LocalFS(), str(p))
    assert not result.error, result.error
    assert os.stat(result.output).st_mode & 0o7000 == 0


def test_sad_l6_word_ids_by_namespace_fixed_times_and_body_text_kept(tmp_path):
    from core.watermark import office

    doc = ('<?xml version="1.0"?><x:document xmlns:x="http://schemas.openxmlformats.org/'
           'wordprocessingml/2006/main"><x:body><x:p x:rsidR="00AA11BB"><x:r><x:t>'
           'keep w:rsidR="00112233" here</x:t></x:r></x:p></x:body></x:document>').encode()
    assert office.word_ids(doc)[0] == {b"00AA11BB"}
    stripped = office.strip_word_ids(doc)
    assert b"00AA11BB" not in stripped and b'keep w:rsidR="00112233" here' in stripped
    p = tmp_path / "a.docx"
    buf = __import__("io").BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", doc)
        z.writestr("word/glossary/document.xml", doc)
    p.write_bytes(buf.getvalue())
    out = tmp_path / "out.docx"
    assert CL._clean_office_parts(str(p), str(out))["ids"] == 2
    with zipfile.ZipFile(out) as z:
        assert all(i.date_time == CL.ZIP_TIME for i in z.infolist())
        assert b"00AA11BB" not in z.read("word/glossary/document.xml")


def test_sad_l8_evidence_is_one_line():
    text = M.excerpt("a\nb\tc d\u0085e")
    assert text == "a b c d e"


def test_sad_l10_superscript_digit_in_an_odf_space_count(tmp_path):
    content = ('<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:'
               'tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:'
               'xmlns:text:1.0"><office:body><office:text><text:p>a<text:s text:c="²"/>'
               'b\u200b\u200b\u200bc</text:p></office:text></office:body>'
               '</office:document-content>')
    buf = __import__("io").BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("mimetype", "application/vnd.oasis.opendocument.text")
        z.writestr("content.xml", content)
    p = tmp_path / "a.odt"
    p.write_bytes(buf.getvalue())
    report, _took = _timed_scan(p)
    assert "text.invisible_unicode" in _kinds(report)
    assert not any("unreadable" in s for s in report.skipped)


def test_sad_l10_pillow_opens_only_the_sniffed_format(monkeypatch):
    from PIL import Image

    from core.watermark import images

    seen = []
    real = Image.open
    monkeypatch.setattr(Image, "open", lambda fp, *a, **k: seen.append(k.get("formats"))
                        or real(fp, *a, **k))
    images._open_pixels(K.png_with(), M.FileReport("x", "x"), "png")
    assert seen == [["PNG"]]


def test_sad_l9_the_hover_check_skips_placeholders_and_remote_mounts(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from core.watermark import quick

    assert quick.placeholder(SimpleNamespace(st_file_attributes=0x400000))
    assert quick.placeholder(SimpleNamespace(st_flags=0x40000000))
    assert not quick.placeholder(SimpleNamespace())
    p = tmp_path / "a.jpg"
    p.write_bytes(K.jpeg_with(c2pa=K.c2pa_store()))
    assert quick.flags(str(p))
    monkeypatch.setattr(quick, "_remote_mount", lambda path: True)
    opened = []
    real_open = os.open
    monkeypatch.setattr(os, "open", lambda *a, **k: opened.append(a[0]) or real_open(*a, **k))
    assert quick.flags(str(p)) == [] and opened == []
