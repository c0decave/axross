"""Fetch app: the signing-block shapes real tools write (apksigner / AGP), which an
over-strict verifier refused although Android installs them, and an opt-in run over
a folder of real APKs (AXROSS_APK_CORPUS=/path, each APK in its own subfolder).

The synthetic APKs copy the *structure* of axross-android-companion 0.4.1 (v2 + v3,
stripping-protection attribute 3, four zero bytes after the v2 attributes, v3 SDK
range 24..max, an AGP zero hole before the signing block); never a real APK or key.
"""

from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.fetch_app import apk_verify  # noqa: E402
from core.fetch_app.model import VerifyError  # noqa: E402
from tests.apk_signing import make_signer, plain_zip, sign_zip  # noqa: E402
from tests.zip_crafting import raw_zip  # noqa: E402

STRIP = 0xBEEFF00D


@pytest.fixture(scope="module")
def signer():
    return make_signer("real world shape")


def _companion_shape(signer, zip_bytes: bytes | None = None, **kw) -> bytes:
    return sign_zip(zip_bytes or plain_zip(filler=1 << 16), signer, schemes=(2, 3),
                    attrs={2: {STRIP: struct.pack("<I", 3)}},
                    trailers={2: b"\x00\x00\x00\x00"}, **kw)


def _verify(tmp_path, data: bytes):
    path = tmp_path / "a.apk"
    path.write_bytes(data)
    return apk_verify.verify_apk(path)


def test_happy_the_companion_shape_four_zero_bytes_after_the_v2_attributes(tmp_path, signer):
    result = _verify(tmp_path, _companion_shape(signer))
    assert result.verified_schemes == [2, 3]
    assert result.certificate_sha256 == signer.cert_sha256


def test_happy_trailing_bytes_inside_a_v3_signed_data_are_ignored_as_android_does(tmp_path, signer):
    data = sign_zip(plain_zip(filler=1 << 16), signer, schemes=(3,), trailers={3: b"\x00" * 8})
    assert _verify(tmp_path, data).verified_schemes == [3]


def test_sad_the_trailing_bytes_are_signed_so_changing_them_breaks_the_signature(tmp_path, signer):
    data = bytearray(_companion_shape(signer))
    # the four zero bytes are the last four of the first (v2) signed data: flip a
    # byte right behind the attribute 0xbeeff00d's value
    at = bytes(data).index(struct.pack("<II", 8, STRIP) + struct.pack("<I", 3)) + 12
    assert data[at:at + 4] == b"\x00\x00\x00\x00"
    data[at] = 1
    with pytest.raises(VerifyError, match="does not verify|differs"):
        _verify(tmp_path, bytes(data))


def test_sad_stripping_protection_still_refuses_a_v2_block_whose_v3_is_gone(tmp_path, signer):
    data = sign_zip(plain_zip(filler=1 << 16), signer, schemes=(2,),
                    attrs={2: {STRIP: struct.pack("<I", 3)}}, trailers={2: b"\x00" * 4})
    with pytest.raises(VerifyError, match="stripped"):
        _verify(tmp_path, data)


def _entries():
    return [("AndroidManifest.xml", b"\x03\x00manifest"), ("classes.dex", b"dex\n035\x00x"),
            ("res/a.bin", bytes(range(256)) * 8)]


def test_happy_a_zero_filled_hole_before_the_signing_block_and_between_entries(tmp_path, signer):
    # (AGP's zipflinger leaves zero holes where it replaced an entry)
    zipped = raw_zip(_entries(), gaps={1: b"\x00" * 33}, after_entries=b"\x00" * 1272)
    result = _verify(tmp_path, _companion_shape(signer, zipped))
    assert result.verified_schemes == [2, 3]


@pytest.mark.parametrize("kw", [{"gaps": {1: b"\x00\x00HIDDEN"}}, {"after_entries": b"\x00" * 9 + b"X"}])
def test_sad_a_hole_with_anything_but_zero_bytes_is_still_refused(tmp_path, signer, kw):
    with pytest.raises(VerifyError, match="gap|overlap|between"):
        _verify(tmp_path, _companion_shape(signer, raw_zip(_entries(), **kw)))


def test_sad_an_overlap_is_refused_whatever_the_gap_rule(tmp_path, signer):
    with pytest.raises(VerifyError, match="gap|overlap|local header"):
        _verify(tmp_path, raw_zip(_entries(), cd_offsets={1: 0}))


# -- opt-in: a folder of real APKs ------------------------------------------------------------

CORPUS = os.environ.get("AXROSS_APK_CORPUS", "")


@pytest.mark.skipif(not CORPUS, reason="set AXROSS_APK_CORPUS to a folder of real APKs")
def test_real_world_corpus_every_apk_verifies_and_is_analysed():
    from core.fetch_app.analyse.apk import analyse_apk, identify

    apks = sorted(Path(CORPUS).glob("*/*.apk"))
    assert apks, "no */*.apk below AXROSS_APK_CORPUS"
    for apk in apks:
        for verify in (apk_verify.verify_apk, apk_verify.verify_apk_isolated):
            result = verify(apk)
            assert result.verified_schemes, apk
            assert len(result.certificate_sha256) == 64, apk
        assert identify(apk)["package"], apk
        assert analyse_apk(apk, name=apk.name)["kind"], apk
