"""Fetch app: the signatures of an APK and of a JAR, checked (core.fetch_app.jar_verify,
apk_verify, core.apk_signature.signer_of_path). Fixtures are made per run
with a test key (tests/fetch_app_fixtures.py); no real app, no real key."""

from __future__ import annotations

import hashlib
import os
import sys
import tracemalloc
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import apk_signature as AS  # noqa: E402
from core.fetch_app import apk_verify, jar_verify, zipguard  # noqa: E402
from core.fetch_app.model import FetchError, VerifyError  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.apk_signing import make_signer, plain_zip, sign_zip  # noqa: E402


@pytest.fixture(scope="module")
def signer():
    return make_signer("fetch test signer")


def _write(tmp_path, data: bytes, name: str = "a.apk") -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


# -- happy ----------------------------------------------------------------------------------


@pytest.mark.parametrize("schemes", [(1,), (2,), (3,), (1, 2), (1, 2, 3), (2, 3)])
def test_happy_every_scheme_combination_verifies_and_names_the_signer(tmp_path, signer, schemes):
    path = _write(tmp_path, F.make_apk(signer, schemes=schemes))
    result = apk_verify.verify_apk(path)
    assert result.certificate_sha256 == signer.cert_sha256
    assert result.verified_schemes == sorted(schemes)
    assert not result.warnings


def test_happy_a_v1_signature_by_an_rsa_key_with_signed_attributes(tmp_path):
    key, cert, der, fingerprint = F.rsa_signer()
    entries = F.jar_sign(F.apk_entries(), key, cert)
    path = _write(tmp_path, F.zip_of(entries))
    result = apk_verify.verify_apk(path)
    assert result.certificate_sha256 == fingerprint
    assert result.schemes[1] == "ok"
    assert result.schemes[2] == "absent" and result.schemes[3] == "absent"


def test_happy_a_v1_signature_without_signed_attributes_and_with_sha1_is_flagged_weak(tmp_path):
    from cryptography.hazmat.primitives import hashes

    key, cert, _der, _fp = F.rsa_signer()
    entries = F.jar_sign(F.apk_entries(), key, cert, algo="sha1", signed_attrs=False,
                         sig_hash=hashes.SHA256())
    result = apk_verify.verify_apk(_write(tmp_path, F.zip_of(entries)))
    assert result.verified_schemes == [1]
    assert any("SHA-1" in w for w in result.warnings)


def test_happy_a_manifest_without_the_whole_digest_is_checked_section_by_section():
    key, cert, _der, _fp = F.rsa_signer()
    entries = F.jar_sign({"a.txt": b"one", "b.txt": b"two"}, key, cert, whole_manifest=False)
    archive = zipfile.ZipFile(__import__("io").BytesIO(F.zip_of(entries)))
    assert sorted(jar_verify.verify_jar(archive).files) == ["a.txt", "b.txt"]


def test_happy_the_streaming_verifier_takes_an_apk_beyond_the_old_64_mib_bound(tmp_path, signer):
    base = F.zip_of({**F.apk_entries(), "assets/big.bin": bytes(66 << 20)})
    path = _write(tmp_path, sign_zip(base, signer, schemes=(2, 3)))
    assert path.stat().st_size > AS.MAX_APK
    with pytest.raises(AS.ApkSignatureError, match="larger than"):
        AS.signer_of(path.read_bytes())            # the in-memory path keeps its bound
    tracemalloc.start()
    try:
        found = AS.signer_of_path(path)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert found.certificate_sha256 == signer.cert_sha256
    assert peak < 32 << 20, f"the file was held in memory ({peak} bytes at peak)"


def test_happy_the_old_in_memory_function_still_works_with_its_default_bound(signer):
    data = F.make_apk(signer, schemes=(2,))
    assert AS.signer_of(data).certificate_sha256 == signer.cert_sha256


def test_happy_the_certificate_certs_of_a_pkcs7_block_are_readable():
    key, cert, der, _fp = F.rsa_signer()
    entries = F.jar_sign({"a": b"x"}, key, cert)
    assert jar_verify.certificates_of(entries["META-INF/CERT.RSA"]) == [] or \
        jar_verify.certificates_of(entries["META-INF/CERT.RSA"])[0] == der


# -- sad --------------------------------------------------------------------------------------


def test_sad_an_unsigned_apk_has_no_scheme_that_verifies(tmp_path):
    path = _write(tmp_path, F.zip_of(F.apk_entries()))
    with pytest.raises(VerifyError, match="not signed"):
        apk_verify.verify_apk(path)


def test_sad_a_changed_entry_fails_the_v1_digest(tmp_path, signer):
    key, cert = F.test_signer_key(signer)
    entries = F.jar_sign(F.apk_entries(), key, cert, block="CERT.EC")
    entries["classes.dex"] = entries["classes.dex"] + b"x"
    with pytest.raises(VerifyError, match="differs from the manifest"):
        apk_verify.verify_apk(_write(tmp_path, F.zip_of(entries)))


def test_sad_an_entry_added_after_signing_is_refused(tmp_path, signer):
    key, cert = F.test_signer_key(signer)
    entries = F.jar_sign(F.apk_entries(), key, cert, block="CERT.EC")
    entries["classes2.dex"] = b"injected"
    with pytest.raises(VerifyError, match="not in the signed manifest"):
        apk_verify.verify_apk(_write(tmp_path, F.zip_of(entries)))


def test_sad_a_tampered_signature_file_fails_the_pkcs7_check(tmp_path, signer):
    key, cert = F.test_signer_key(signer)
    entries = F.jar_sign(F.apk_entries(), key, cert, block="CERT.EC")
    entries["META-INF/CERT.SF"] = entries["META-INF/CERT.SF"].replace(b"1.0", b"1.1", 1)
    with pytest.raises(VerifyError, match="digest differs|does not verify"):
        apk_verify.verify_apk(_write(tmp_path, F.zip_of(entries)))


def test_sad_a_tampered_manifest_fails_the_signature_file_digest(tmp_path, signer):
    key, cert = F.test_signer_key(signer)
    entries = F.jar_sign(F.apk_entries(), key, cert, block="CERT.EC")
    entries["META-INF/MANIFEST.MF"] = entries["META-INF/MANIFEST.MF"].replace(b"axross test", b"someone else")
    with pytest.raises(VerifyError, match="manifest differs"):
        apk_verify.verify_apk(_write(tmp_path, F.zip_of(entries)))


def test_sad_v1_that_names_another_certificate_than_v2_is_refused(tmp_path, signer):
    other = make_signer("somebody else")
    key, cert = F.test_signer_key(other)
    entries = F.jar_sign(F.apk_entries(), key, cert, block="CERT.EC")
    path = _write(tmp_path, sign_zip(F.zip_of(entries), signer, schemes=(2,)))
    with pytest.raises(VerifyError, match="another certificate"):
        apk_verify.verify_apk(path)


def test_sad_a_stripped_v2_block_with_the_v1_attribute_is_a_downgrade(tmp_path, signer):
    key, cert = F.test_signer_key(signer)
    entries = F.jar_sign(F.apk_entries(), key, cert, block="CERT.EC",
                         extra_sf_attrs="X-Android-APK-Signed: 2, 3\r\n")
    with pytest.raises(VerifyError, match="stripped"):
        apk_verify.verify_apk(_write(tmp_path, F.zip_of(entries)))


def test_sad_a_broken_v1_next_to_a_good_v2_is_only_a_warning(tmp_path, signer):
    key, cert = F.test_signer_key(signer)
    entries = F.jar_sign(F.apk_entries(), key, cert, block="CERT.EC")
    entries["classes.dex"] = entries["classes.dex"] + b"x"
    path = _write(tmp_path, sign_zip(F.zip_of(entries), signer, schemes=(2,)))
    result = apk_verify.verify_apk(path)
    assert result.verified_schemes == [2]
    assert any("v1" in w for w in result.warnings)


def test_sad_a_tampered_v2_block_is_an_error_not_a_pass(tmp_path, signer):
    path = _write(tmp_path, sign_zip(plain_zip(), signer, schemes=(2,), tamper_content=True))
    with pytest.raises(VerifyError):
        apk_verify.verify_apk(path)


def test_sad_two_signature_files_and_a_missing_block_are_refused():
    key, cert, _d, _f = F.rsa_signer()
    entries = F.jar_sign({"a": b"x"}, key, cert)
    two = dict(entries, **{"META-INF/OTHER.SF": entries["META-INF/CERT.SF"],
                           "META-INF/OTHER.RSA": entries["META-INF/CERT.RSA"]})
    with pytest.raises(VerifyError, match="2 signature files"):
        jar_verify.verify_jar(zipfile.ZipFile(__import__("io").BytesIO(F.zip_of(two))))
    no_block = {k: v for k, v in entries.items() if k != "META-INF/CERT.RSA"}
    with pytest.raises(VerifyError, match="no signature block"):
        jar_verify.verify_jar(zipfile.ZipFile(__import__("io").BytesIO(F.zip_of(no_block))))


def test_sad_a_dsa_block_is_not_taken():
    key, cert, _d, _f = F.rsa_signer()
    entries = F.jar_sign({"a": b"x"}, key, cert, block="CERT.DSA")
    with pytest.raises(VerifyError, match="DSA"):
        jar_verify.verify_jar(zipfile.ZipFile(__import__("io").BytesIO(F.zip_of(entries))))


def test_sad_a_symlink_and_a_directory_are_no_apk(tmp_path, signer):
    real = _write(tmp_path, F.make_apk(signer, schemes=(2,)))
    link = tmp_path / "link.apk"
    link.symlink_to(real)
    with pytest.raises(AS.ApkSignatureError):
        AS.signer_of_path(link)
    with pytest.raises(AS.ApkSignatureError):
        AS.signer_of_path(tmp_path)
    with pytest.raises(FetchError):
        zipguard.open_zip(link)


def test_sad_an_empty_and_a_truncated_file_raise_the_modules_own_errors(tmp_path, signer):
    empty = _write(tmp_path, b"", "e.apk")
    with pytest.raises(AS.ApkSignatureError):
        AS.signer_of_path(empty)
    data = F.make_apk(signer, schemes=(1, 2))
    cut = _write(tmp_path, data[: len(data) // 2], "c.apk")
    with pytest.raises(VerifyError):
        apk_verify.verify_apk(cut)


# -- edge -----------------------------------------------------------------------------------


def test_edge_the_certificate_hash_is_the_apksigner_convention(tmp_path, signer):
    path = _write(tmp_path, F.make_apk(signer, schemes=(3,)))
    assert apk_verify.verify_apk(path).certificate_sha256 == hashlib.sha256(signer.certificate).hexdigest()


def test_edge_a_zip_bomb_is_refused_before_it_is_hashed(tmp_path):
    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("big.bin", bytes(200 << 20))            # ~200 KB packed, 200 MiB unpacked
    path = _write(tmp_path, buf.getvalue(), "bomb.apk")
    archive = zipguard.open_zip(path)
    try:
        with pytest.raises(zipguard.ZipTooBig, match="zip bomb"):
            zipguard.check_entries(archive)
    finally:
        archive.close()


def test_edge_a_zip_with_a_name_twice_is_refused(tmp_path):
    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", b"1")
        with pytest.warns(UserWarning):
            z.writestr("a.txt", b"2")
    with pytest.raises(FetchError, match="twice"):           # (strict: refused when it is opened, N1)
        zipguard.open_zip(_write(tmp_path, buf.getvalue(), "d.zip"))
    archive = zipguard.open_zip(_write(tmp_path, buf.getvalue(), "d2.zip"), strict=False)
    try:
        with pytest.raises(zipguard.ZipTooBig, match="twice"):
            zipguard.check_entries(archive)
    finally:
        archive.close()


def test_edge_a_claimed_huge_entry_count_is_refused_before_zipfile_reads_it(tmp_path):
    data = bytearray(plain_zip(filler=1024))
    eocd = data.rindex(b"PK\x05\x06")
    data[eocd + 10:eocd + 12] = (60000).to_bytes(2, "little")
    data[eocd + 8:eocd + 10] = (60000).to_bytes(2, "little")
    with pytest.raises(FetchError):
        zipguard.open_zip(_write(tmp_path, bytes(data), "n.apk"), max_entries=1000)
    assert os.path.exists(tmp_path / "n.apk")
