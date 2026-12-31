"""Watermark Spy: export (golden JSON and Markdown), the quick check, the
online trust check (offline with a stand-in server; no test contacts the
real host, tests/conftest.py guards the download), and files on a remote backend."""

from __future__ import annotations

import base64
import json
import os
import time

import pytest

from core.watermark import model as M
from core.watermark import online as ON
from core.watermark import quick as Q
from core.watermark import report as R
from core.watermark import worker as W
from tests import watermark_testkit as K


@pytest.fixture(autouse=True)
def _close_children():
    yield
    W.close_pool()


def _golden_report() -> M.FileReport:
    rep = M.FileReport(path="/x/a.pdf", name="a.pdf", kind="pdf", size=10)
    rep.add(M.Finding(M.OVERLAY, "pdf.watermark_annotation", "Watermark annotation",
                      severity=M.HIGH, evidence="| [link](http://evil.invalid) <b>x</b>",
                      location={"page": 2, "offset": 16}, detector="pdf"))
    rep.add(M.Finding(M.STEGO, "stego.image_lsb", "LSB", severity=M.LOW, confidence=0.3,
                      heuristic=True, detector="stego"))
    rep.skipped.append("text checks: none")
    return rep


def test_happy_json_export_round_trips():
    text = R.export([_golden_report()], "json")
    data = json.loads(text)
    assert data["tool"] == "watermark-spy" and data["version"] == 1
    finding = data["files"][0]["findings"][0]
    assert finding == {
        "category": "overlay", "kind": "pdf.watermark_annotation",
        "title": "Watermark annotation", "severity": "high", "confidence": 1.0,
        "evidence": "| [link](http://evil.invalid) <b>x</b>",
        "location": {"page": 2, "offset": 16}, "where": "page 2, offset 16 (0x10)",
        "heuristic": False, "removable": False, "detector": "pdf"}
    back = M.FileReport.from_dict(data["files"][0])
    assert back.findings[0].key() == _golden_report().findings[0].key()


def test_happy_markdown_export_escapes_hostile_evidence():
    text = R.export([_golden_report()], "markdown")
    assert "## a\\.pdf" in text
    assert "### Visible watermarks and overlays" in text
    assert "### Hidden data (heuristic)" in text
    row = next(line for line in text.splitlines() if "Watermark annotation" in line)
    assert "[link](" not in row and "<b>" not in row and "\\|" in row
    assert row.count("|") - row.count("\\|") == 6
    assert "*(heuristic)*" in text
    assert "Not analysed: text checks: none" in text


def test_sad_unknown_export_format():
    with pytest.raises(ValueError):
        R.export([], "csv")


def test_happy_from_dict_drops_bad_values():
    bad = {"path": "p", "name": "n", "findings": [{"category": "nope"}, {
        "category": "tracking", "kind": "k", "title": "t", "severity": "low",
        "location": {"page": 1, "evil": "x", "part": {"a": 1}}}]}
    rep = M.FileReport.from_dict(bad)
    assert rep.truncated and len(rep.findings) == 1
    assert set(rep.findings[0].location) == {"page", "part"}


def test_happy_quick_flags(tmp_path):
    png = tmp_path / "a.png"
    png.write_bytes(K.png_with(c2pa=K.c2pa_store()))
    assert set(Q.flags(str(png))) >= {Q.C2PA, Q.AI_PARAMS, Q.AI_SOURCE}
    plain = tmp_path / "b.png"
    plain.write_bytes(K.png_with(parameters=False))
    assert Q.flags(str(plain)) == []
    pdf = tmp_path / "c.pdf"
    pdf.write_bytes(K.pdf([K.text_op(b"x")], annots={0: [K.watermark_annot()]}))
    assert Q.flags(str(pdf)) == [Q.PDF_WATERMARK]
    assert Q.flags(str(tmp_path / "missing.png")) == []
    assert Q.flags(str(tmp_path)) == []


def test_happy_quick_setting(tmp_path, monkeypatch):
    from core import open_limits as OL

    store = {}
    monkeypatch.setattr(OL, "read_setting", lambda k, d=None: store.get(k, d))
    monkeypatch.setattr(OL, "write_setting", lambda k, v: store.__setitem__(k, v))
    assert Q.enabled() is True
    Q.set_enabled(False)
    assert Q.enabled() is False
    with pytest.raises(TypeError):
        Q.set_enabled("no")


# -- online ----------------------------------------------------------------------------


def _ca_and_leaf():
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Anchor")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(1)
          .not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_key, hashes.SHA256()))
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Signer")]))
            .issuer_name(ca_name).public_key(leaf_key.public_key()).serial_number(2)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.EMAIL_PROTECTION]),
                           critical=False)
            .sign(ca_key, hashes.SHA256()))
    return (ca.public_bytes(serialization.Encoding.PEM),
            leaf.public_bytes(serialization.Encoding.DER))


def test_happy_trust_check_with_a_stand_in_list():
    anchors, leaf = _ca_and_leaf()
    rep = M.FileReport("p", "p")
    rep.extras["c2pa_chains"] = [[base64.b64encode(leaf).decode()]]
    asked = []

    def fetcher(url):
        asked.append(url)
        return anchors if url == ON.ANCHORS_URL else b"# empty\n"

    result = ON.check_c2pa_trust(rep, fetcher)
    assert asked == [ON.ANCHORS_URL, ON.ALLOWED_URL]
    # The signer is listed but its signature was not checked: not trusted.
    assert result["trusted"] is False and result["signer_listed"] is True
    assert result["host"] == ON.HOST
    assert "Test Anchor" in result["result"]
    assert "signer name only, not verified" in result["result"]  # no claim signature here
    assert rep.online == [result]


def test_sad_untrusted_signer_and_allow_list():
    anchors, _leaf = _ca_and_leaf()
    other = K.self_signed_der("Somebody")
    rep = M.FileReport("p", "p")
    rep.extras["c2pa_chains"] = [[base64.b64encode(other).decode()]]
    result = ON.check_c2pa_trust(rep, lambda url: anchors if url == ON.ANCHORS_URL else b"")
    assert result["trusted"] is False and "NOT" in result["result"]
    import hashlib

    allowed = base64.b64encode(hashlib.sha256(other).digest())
    rep.online.clear()
    result = ON.check_c2pa_trust(rep, lambda url: anchors if url == ON.ANCHORS_URL else allowed)
    assert result["signer_listed"] is True and "allow-list" in result["result"]
    assert result["trusted"] is False  # no claim signature to check


def test_sad_no_chain_and_foreign_hosts_are_refused(real_fetch_code):
    with pytest.raises(ON.OnlineError):
        ON.check_c2pa_trust(M.FileReport("p", "p"), lambda url: b"")
    for url in ("http://verify.contentauthenticity.org/trust/anchors.pem",
                "https://evil.invalid/trust/anchors.pem",
                "https://verify.contentauthenticity.org:8443/x"):
        with pytest.raises(ON.OnlineError):
            ON.fetch(url)


def test_happy_scan_makes_no_connection(tmp_path, monkeypatch):
    import socket

    def refuse(*_a, **_k):
        raise AssertionError("Watermark Spy connected to the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    from core.watermark.scan import scan_local

    p = tmp_path / "a.jpg"
    p.write_bytes(K.jpeg_with(c2pa=K.c2pa_store()))
    assert scan_local(str(p)).findings


def test_happy_the_real_fetch_reads_the_trust_list_through_the_opener(real_fetch_code, monkeypatch):
    import io

    from core import self_update

    anchors, _leaf = _ca_and_leaf()
    asked = []

    class Opener:
        def open(self, request, timeout):
            asked.append(request.full_url)
            return io.BytesIO(anchors)

    monkeypatch.setattr(self_update, "build_opener", lambda **kw: Opener())
    data = ON.fetch(ON.ANCHORS_URL)
    from cryptography import x509

    assert asked == [ON.ANCHORS_URL]
    assert x509.load_pem_x509_certificates(data)


@pytest.mark.parametrize("cancel", [None, lambda: False], ids=["direct", "on-its-thread"])
def test_sad_a_real_fetch_in_a_test_fails_at_once(cancel):
    started = time.monotonic()
    with pytest.raises(AssertionError, match="no test may contact"):
        ON.fetch(ON.ANCHORS_URL, cancel=cancel)
    assert time.monotonic() - started < 5


def test_happy_a_stand_in_replaces_the_guard_and_the_guard_comes_back(monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(ON, "_fetch", lambda *a: b"stand-in")
        assert ON.fetch(ON.ANCHORS_URL) == b"stand-in"
    with pytest.raises(AssertionError, match="no test may contact"):
        ON.fetch(ON.ANCHORS_URL)


def test_sad_the_real_fetch_code_under_test_cannot_open_either(real_fetch_code):
    with pytest.raises(AssertionError, match="no test may contact"):
        ON.fetch(ON.ANCHORS_URL)


# -- remote backends -------------------------------------------------------------------------


class _Remote:
    """A backend that is not the local file system (read through open_read)."""

    def __init__(self, root) -> None:
        self.root = root

    def basename(self, path):
        return os.path.basename(path)

    def stat(self, path):
        from types import SimpleNamespace

        st = os.stat(path)
        return SimpleNamespace(size=st.st_size, is_dir=False, is_link=False, modified=None)

    def open_read(self, path):
        return open(path, "rb")

    def exists(self, path):
        return os.path.exists(path)

    def parent(self, path):
        return os.path.dirname(path)

    def join(self, *parts):
        return os.path.join(*parts)

    def separator(self):
        return "/"


def test_happy_remote_file_is_copied_scanned_and_the_copy_removed(tmp_path, monkeypatch):
    import tempfile

    base = tmp_path / "tmp"
    base.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(base))
    p = tmp_path / "a.png"
    p.write_bytes(K.png_with(c2pa=K.c2pa_store()))
    report = W.scan_file(_Remote(tmp_path), str(p))
    assert not report.error, report.error
    assert "c2pa.manifest_store" in {f.kind for f in report.findings}
    assert report.path == str(p)
    assert any("temporary copy" in s for s in report.skipped)
    assert list(base.iterdir()) == []


def test_sad_remote_file_over_the_limit_is_not_downloaded(tmp_path, monkeypatch):
    from core import open_limits as OL

    monkeypatch.setattr(OL, "max_open_bytes", lambda: 100)
    monkeypatch.setattr(W, "SCAN_LIMIT", 0)
    p = tmp_path / "a.png"
    p.write_bytes(K.png_with())
    remote = _Remote(tmp_path)
    opened = []
    remote.open_read = lambda path: opened.append(path) or open(path, "rb")
    report = W.scan_file(remote, str(p))
    assert "open-size limit" in report.error and opened == []


# -- the lists moved (2026-12-30): contentcredentials.org answers 301 ------------------------


def test_the_lists_are_fetched_where_they_are_now_with_their_comment_lines(real_fetch_code, monkeypatch):
    """The old host answers 301 to verify.contentauthenticity.org, and a redirect is
    refused: the host is the new one. The allow-list starts with "##" lines and names
    each issuer in a "#" line."""
    import base64
    import email.message
    import io
    import urllib.error

    digest = bytes(range(32))
    allowed = ("## This interim trust list is now frozen.\n##\n\n# SOME ISSUER INC.\n"
               + base64.b64encode(digest).decode() + "\n").encode()
    asked = []

    class Opener:
        def open(self, request, timeout=None):
            url = request.full_url
            asked.append(url)
            host, path = url.split("://", 1)[1].split("/", 1)
            if host != "verify.contentauthenticity.org":
                headers = email.message.Message()
                headers["Location"] = f"https://verify.contentauthenticity.org/{path}"
                raise urllib.error.HTTPError(url, 301, "Moved Permanently", headers, None)
            return io.BytesIO(allowed)

    monkeypatch.setattr("core.self_update.build_opener", lambda **_kw: Opener())
    assert ON.HOST == "verify.contentauthenticity.org"
    assert ON.ALLOWED_URL == "https://verify.contentauthenticity.org/trust/allowed.sha256.txt"
    body = ON.fetch(ON.ALLOWED_URL)
    assert asked == [ON.ALLOWED_URL] and digest.hex() in ON._allowed(body)
    assert not any("issuer" in entry or "frozen" in entry for entry in ON._allowed(body))
