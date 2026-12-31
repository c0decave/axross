"""Signed test APKs, made per test run: an ECDSA P-256 key, a self-signed
certificate, and an APK Signature Scheme v2 / v3 block written here (the
layout of core.apk_signature's docstring) - never a real signing key.

:func:`signed_apk` builds the ZIP (AndroidManifest.xml, classes.dex and a
filler entry) and inserts the block between the entries and the Central
Directory, the Central Directory offset in the EOCD moved after it.
"""

from __future__ import annotations

import datetime
import hashlib
import io
import struct
import zipfile
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

V2, V3, V31 = 0x7109871A, 0xF05368C0, 0x1B93AD61
ECDSA_SHA256 = 0x0201


@dataclass
class TestSigner:
    key: ec.EllipticCurvePrivateKey
    certificate: bytes          # DER

    @property
    def cert_sha256(self) -> str:
        return hashlib.sha256(self.certificate).hexdigest()

    def public_key_der(self) -> bytes:
        return self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)


def make_signer(name: str = "axross test") -> TestSigner:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    return TestSigner(key, cert.public_bytes(serialization.Encoding.DER))


def plain_zip(version: str = "0.3.1", filler: int = 3 << 20) -> bytes:
    """An unsigned APK-shaped ZIP (bigger than one 1 MiB chunk by default)."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("AndroidManifest.xml", b"\x03\x00manifest " + version.encode())
        archive.writestr("classes.dex", b"dex\n035\x00" + version.encode())
        archive.writestr("res/raw/filler.bin", bytes(range(256)) * (filler // 256))
    return out.getvalue()


def _lp(data: bytes) -> bytes:
    return struct.pack("<I", len(data)) + data


def _split(apk: bytes) -> tuple[bytes, bytes, bytearray]:
    eocd = apk.rindex(b"PK\x05\x06")
    cd_size, cd_offset = struct.unpack_from("<II", apk, eocd + 12)
    return apk[:cd_offset], apk[cd_offset:cd_offset + cd_size], bytearray(apk[eocd:])


def _chunked(sections, block_start: int) -> bytes:
    entries, cd, eocd = sections
    eocd = bytearray(eocd)
    struct.pack_into("<I", eocd, 16, block_start)
    digests = []
    for section in (entries, cd, bytes(eocd)):
        for at in range(0, len(section), 1 << 20):
            chunk = section[at:at + (1 << 20)]
            digests.append(hashlib.sha256(b"\xa5" + struct.pack("<I", len(chunk)) + chunk).digest())
    return hashlib.sha256(b"\x5a" + struct.pack("<I", len(digests)) + b"".join(digests)).digest()


def _attributes(attrs: dict | None) -> bytes:
    """The additional attributes of a signed data: length-prefixed (ID, value) pairs."""
    return _lp(b"".join(_lp(struct.pack("<I", ident) + value) for ident, value in (attrs or {}).items()))


def _signer_value(signer: TestSigner, scheme: int, digest: bytes, *, tamper_signature=False,
                  other_cert: bytes | None = None, attrs: dict | None = None,
                  trailer: bytes = b"") -> bytes:
    digests = _lp(_lp(struct.pack("<I", ECDSA_SHA256) + _lp(digest)))
    certs = _lp(_lp(other_cert or signer.certificate))
    sdk = struct.pack("<II", 24, 0x7FFFFFFF)
    signed_data = digests + certs + (sdk if scheme == 3 else b"") + _attributes(attrs) + trailer
    signature = signer.key.sign(signed_data, ec.ECDSA(hashes.SHA256()))
    if tamper_signature:   # (another attribute list than the one signed)
        signed_data = digests + certs + (sdk if scheme == 3 else b"") + _lp(b"\x00")
    signatures = _lp(_lp(struct.pack("<I", ECDSA_SHA256) + _lp(signature)))
    return _lp(signed_data) + (sdk if scheme == 3 else b"") + signatures + _lp(signer.public_key_der())


def signed_apk(signer: TestSigner, *, version: str = "0.3.1", schemes=(2,), signers=1,
               tamper_signature=False, tamper_content=False, other_cert: bytes | None = None,
               extra_blocks=(), filler: int = 3 << 20) -> bytes:
    """A ZIP signed with *signer* in each scheme of *schemes* (2, 3; 31 adds
    a v3.1 block). *signers* > 1 lists the signer that many times;
    *tamper_content* changes a byte of the entries after signing;
    *other_cert* puts that certificate in place of the signer's own."""
    return sign_zip(plain_zip(version, filler), signer, schemes=schemes, signers=signers,
                    tamper_signature=tamper_signature, tamper_content=tamper_content,
                    other_cert=other_cert, extra_blocks=extra_blocks)


def sign_zip(zip_bytes: bytes, signer: TestSigner, *, schemes=(2,), signers=1,
             tamper_signature=False, tamper_content=False, other_cert: bytes | None = None,
             extra_blocks=(), attrs: dict | None = None,
             trailers: dict | None = None) -> bytes:
    """The ZIP *zip_bytes* with an APK Signing Block (see :func:`signed_apk`).
    *attrs* is {scheme: {attribute id: value bytes}} of additional signed attributes;
    *trailers* {scheme: bytes} puts bytes after the attributes inside the signed data
    (apksigner / AGP write 4 zero bytes there in a v2 signed data)."""
    entries, cd, eocd = _split(zip_bytes)
    digest = _chunked((entries, cd, eocd), len(entries))
    pairs = b""
    for scheme in schemes:
        ident = {2: V2, 3: V3, 31: V31}[scheme]
        one = _lp(_signer_value(signer, 3 if scheme == 31 else scheme, digest,
                                tamper_signature=tamper_signature, other_cert=other_cert,
                                attrs=(attrs or {}).get(scheme),
                                trailer=(trailers or {}).get(scheme, b"")))
        value = _lp(one * signers)
        pairs += struct.pack("<QI", len(value) + 4, ident) + value
    for ident, value in extra_blocks:
        pairs += struct.pack("<QI", len(value) + 4, ident) + value
    size = len(pairs) + 8 + 16
    block = struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + b"APK Sig Block 42"
    struct.pack_into("<I", eocd, 16, len(entries) + len(block))
    if tamper_content:
        entries = bytearray(entries)
        entries[-10] ^= 0x01
        entries = bytes(entries)
    return entries + block + cd + bytes(eocd)
