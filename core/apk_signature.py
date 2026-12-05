"""The signer of an APK: its APK Signature Scheme v2 / v3 block, checked.

Android installs an APK only when the signature block it chooses verifies:
on Android 9 and newer the v3 block (ID ``0xf05368c0``), before that the
v2 block (``0x7109871a``); an APK with neither (JAR signing, "v1", only) is
not taken here at all. :func:`signer_of` repeats what ``apksigner verify``
does for those blocks, bounded at every step:

* the ZIP's End of Central Directory (EOCD, no ZIP64, no multi-disk), the
  Central Directory right before it, and the APK Signing Block right before
  that (its size at both ends, the magic ``APK Sig Block 42``);
* the block's ID-value pairs (an ID twice is refused); a v3.1 block
  (``0x1b93ad61``, key rotation for Android 13 and newer: there Android
  takes another certificate than v3's) is refused rather than guessed at;
* exactly one signer per scheme; its signatures over its signed data with
  its public key (RSASSA-PSS and RSASSA-PKCS1-v1_5 with SHA-256 / SHA-512,
  ECDSA with SHA-256 / SHA-512 - every signature of a supported algorithm
  must verify, at least one must be there; DSA and the verity algorithms
  are skipped as apksigner skips what it does not know);
* the signed data's digest algorithms equal the signatures' algorithms;
  for v3 the signer's SDK range equals the signed data's;
* the first certificate's public key is the signer's public key;
* the content digests: the ZIP entries, the Central Directory and the EOCD
  (its Central Directory offset replaced by the signing block's offset) in
  1 MiB chunks, ``H(0xa5 || len || chunk)`` per chunk and
  ``H(0x5a || count || chunk digests)`` over them - equal to the signed
  digest of every verified algorithm;
* where both v2 and v3 are present, both verify and name the same
  certificate.

The result is the SHA-256 of the first certificate's DER bytes - what
``apksigner verify --print-certs`` calls the certificate's SHA-256 digest.
Not checked: v1 (JAR) signatures, the v4 / verity files, the proof-of-
rotation lineage of v3 (its certificate is the one Android uses), the v2
block's stripping-protection attribute, and the certificate's own validity
(Android does not check it either).
"""

from __future__ import annotations

import hashlib
import os
import stat
import struct
from dataclasses import dataclass

V2_BLOCK_ID = 0x7109871A
V3_BLOCK_ID = 0xF05368C0
V31_BLOCK_ID = 0x1B93AD61
MAGIC = b"APK Sig Block 42"
EOCD_SIG = b"PK\x05\x06"
EOCD_SIZE = 22
#: The largest APK read (the companion's bound too).
MAX_APK = 64 * 1024 * 1024
#: ID-value pairs, signers, signatures, certificates and digests read at most.
MAX_PAIRS = 256
MAX_ITEMS = 64
CHUNK = 1 << 20

#: Signature algorithm ID -> (kind, hash name). The content digest of the
#: SHA-256 ones is chunked SHA-256, of the SHA-512 ones chunked SHA-512.
ALGORITHMS = {
    0x0101: ("pss", "sha256"),
    0x0102: ("pss", "sha512"),
    0x0103: ("pkcs1", "sha256"),
    0x0104: ("pkcs1", "sha512"),
    0x0201: ("ecdsa", "sha256"),
    0x0202: ("ecdsa", "sha512"),
}


class ApkSignatureError(ValueError):
    """The APK has no signer that verifies; the text says why."""


@dataclass(frozen=True)
class ApkSigner:
    scheme: int                 # 3 or 2: the block Android uses on a current phone
    certificate_sha256: str     # hex, of the first certificate's DER bytes
    certificate: bytes


def read_apk(path, max_bytes: int = MAX_APK) -> bytes:
    """The bytes of the regular file *path* (no symbolic link followed), at
    most *max_bytes*; ApkSignatureError otherwise."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ApkSignatureError(f"the APK cannot be read: {exc.strerror or exc}") from None
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ApkSignatureError("the APK is no regular file")
        if st.st_size > max_bytes:
            raise ApkSignatureError(f"the APK is larger than {max_bytes} bytes")
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ApkSignatureError(f"the APK is larger than {max_bytes} bytes")
    return data


class _Reader:
    """Little-endian, length-prefixed fields of a signing block value."""

    def __init__(self, data: memoryview, what: str) -> None:
        self.data, self.pos, self.what = data, 0, what

    def left(self) -> int:
        return len(self.data) - self.pos

    def u32(self) -> int:
        if self.left() < 4:
            raise ApkSignatureError(f"{self.what}: cut short")
        value = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return value

    def prefixed(self) -> memoryview:
        size = self.u32()
        if size > self.left():
            raise ApkSignatureError(f"{self.what}: a field runs past its end")
        value = self.data[self.pos:self.pos + size]
        self.pos += size
        return value

    def sequence(self) -> list[memoryview]:
        inner = _Reader(self.prefixed(), self.what)
        items = []
        while inner.left():
            if len(items) >= MAX_ITEMS:
                raise ApkSignatureError(f"{self.what}: too many entries")
            items.append(inner.prefixed())
        return items


def _zip_sections(data: bytes) -> tuple[int, int, int]:
    """(central directory offset, its size, EOCD offset)."""
    if len(data) < EOCD_SIZE:
        raise ApkSignatureError("the file is no ZIP archive (too short)")
    low = max(0, len(data) - EOCD_SIZE - 0xFFFF)
    at = len(data) - EOCD_SIZE
    while at >= low:
        if data[at:at + 4] == EOCD_SIG and \
                struct.unpack_from("<H", data, at + 20)[0] == len(data) - at - EOCD_SIZE:
            break
        at -= 1
    else:
        raise ApkSignatureError("the file is no ZIP archive (no end of central directory)")
    disk, cd_disk, here, total, cd_size, cd_offset = struct.unpack_from("<HHHHII", data, at + 4)
    if disk or cd_disk or here != total:
        raise ApkSignatureError("a ZIP archive of several disks is no APK")
    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        raise ApkSignatureError("a ZIP64 archive is not taken")
    if cd_offset + cd_size != at:
        raise ApkSignatureError("the central directory does not end where the archive's end "
                                "record begins")
    return cd_offset, cd_size, at


def _signing_block(data: bytes, cd_offset: int) -> tuple[int, dict[int, memoryview]]:
    """(the block's offset, its pairs ID -> value)."""
    if cd_offset < 32 or data[cd_offset - 16:cd_offset] != MAGIC:
        raise ApkSignatureError("the APK has no APK Signing Block (signed with v1 only, or "
                                "not signed): no v2 / v3 signature")
    size = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    if size < 24 or size > cd_offset - 8:
        raise ApkSignatureError("the APK Signing Block's size is wrong")
    start = cd_offset - size - 8
    if struct.unpack_from("<Q", data, start)[0] != size:
        raise ApkSignatureError("the APK Signing Block's two sizes differ")
    view = memoryview(data)[start + 8:cd_offset - 24]
    pairs: dict[int, memoryview] = {}
    pos = 0
    while pos < len(view):
        if len(pairs) >= MAX_PAIRS or len(view) - pos < 12:
            raise ApkSignatureError("the APK Signing Block's entries are malformed")
        length = struct.unpack_from("<Q", view, pos)[0]
        if length < 4 or length > len(view) - pos - 8:
            raise ApkSignatureError("an entry of the APK Signing Block runs past its end")
        ident = struct.unpack_from("<I", view, pos + 8)[0]
        if ident in pairs and ident in (V2_BLOCK_ID, V3_BLOCK_ID, V31_BLOCK_ID):
            raise ApkSignatureError("the APK Signing Block holds a signature scheme twice")
        pairs.setdefault(ident, view[pos + 12:pos + 8 + length])
        pos += 8 + length
    return start, pairs


def _content_digest(data: bytes, hash_name: str, block_start: int, cd_offset: int,
                    eocd: int) -> bytes:
    eocd_bytes = bytearray(data[eocd:])
    struct.pack_into("<I", eocd_bytes, 16, block_start)
    view = memoryview(data)
    sections = (view[:block_start], view[cd_offset:eocd], memoryview(bytes(eocd_bytes)))
    digests = []
    for section in sections:
        for at in range(0, len(section), CHUNK):
            chunk = section[at:at + CHUNK]
            h = hashlib.new(hash_name)
            h.update(b"\xa5" + struct.pack("<I", len(chunk)))
            h.update(chunk)
            digests.append(h.digest())
    top = hashlib.new(hash_name)
    top.update(b"\x5a" + struct.pack("<I", len(digests)))
    for digest in digests:
        top.update(digest)
    return top.digest()


def _verify_signature(kind: str, hash_name: str, public_key, signature: bytes,
                      signed: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    algorithm = hashes.SHA256() if hash_name == "sha256" else hashes.SHA512()
    try:
        if kind == "ecdsa":
            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                return False
            public_key.verify(signature, signed, ec.ECDSA(algorithm))
        else:
            if not isinstance(public_key, rsa.RSAPublicKey):
                return False
            pad = padding.PKCS1v15() if kind == "pkcs1" else \
                padding.PSS(mgf=padding.MGF1(algorithm), salt_length=algorithm.digest_size)
            public_key.verify(signature, signed, pad, algorithm)
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        return False
    return True


def _signer(value: memoryview, scheme: int, data: bytes, block_start: int, cd_offset: int,
            eocd: int) -> ApkSigner:
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization

    what = f"the v{scheme} signature"
    signers = _Reader(value, what).sequence()
    if len(signers) != 1:
        raise ApkSignatureError(f"{what} has {len(signers)} signers; exactly one is taken")
    signer = _Reader(signers[0], what)
    signed_data = bytes(signer.prefixed())
    sdk_range = (signer.u32(), signer.u32()) if scheme == 3 else None
    signatures = []
    for raw in signer.sequence():
        entry = _Reader(raw, what)
        signatures.append((entry.u32(), bytes(entry.prefixed())))
    spki = bytes(signer.prefixed())
    signed = _Reader(memoryview(signed_data), what)
    digests = {}
    for raw in signed.sequence():
        entry = _Reader(raw, what)
        algorithm = entry.u32()
        digests[algorithm] = bytes(entry.prefixed())
    certificates = [bytes(c) for c in signed.sequence()]
    if scheme == 3 and (signed.u32(), signed.u32()) != sdk_range:
        raise ApkSignatureError(f"{what}: the signer's SDK range differs from its signed data's")
    if not certificates:
        raise ApkSignatureError(f"{what} carries no certificate")
    if sorted(a for a, _ in signatures) != sorted(digests):
        raise ApkSignatureError(f"{what}: the digests' algorithms differ from the signatures'")
    try:
        public_key = serialization.load_der_public_key(spki)
        certificate = x509.load_der_x509_certificate(certificates[0])
        cert_key = certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        own_key = public_key.public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise ApkSignatureError(f"{what}: its key or certificate cannot be read ({exc})") from None
    if cert_key != own_key:
        raise ApkSignatureError(f"{what}: the certificate's key is not the signer's key")
    verified = 0
    for algorithm, signature in signatures:
        known = ALGORITHMS.get(algorithm)
        if known is None:
            continue
        kind, hash_name = known
        if not _verify_signature(kind, hash_name, public_key, signature, signed_data):
            raise ApkSignatureError(f"{what} does not verify (algorithm {algorithm:#06x})")
        if _content_digest(data, hash_name, block_start, cd_offset, eocd) != digests[algorithm]:
            raise ApkSignatureError(f"{what}: the APK's content differs from what was signed")
        verified += 1
    if not verified:
        raise ApkSignatureError(f"{what} uses no signature algorithm checked here")
    return ApkSigner(scheme, hashlib.sha256(certificates[0]).hexdigest(), certificates[0])


def signer_of(data: bytes) -> ApkSigner:
    """The verified signer of the APK *data* (see the module):
    ApkSignatureError when there is none."""
    if len(data) > MAX_APK:
        raise ApkSignatureError(f"the APK is larger than {MAX_APK} bytes")
    cd_offset, _cd_size, eocd = _zip_sections(data)
    block_start, pairs = _signing_block(data, cd_offset)
    if V31_BLOCK_ID in pairs:
        raise ApkSignatureError("the APK carries a v3.1 signature (key rotation): not taken")
    found = [(scheme, pairs[ident]) for scheme, ident in ((3, V3_BLOCK_ID), (2, V2_BLOCK_ID))
             if ident in pairs]
    if not found:
        raise ApkSignatureError("the APK Signing Block has no v2 or v3 signature (v1 only)")
    signers = [_signer(value, scheme, data, block_start, cd_offset, eocd)
               for scheme, value in found]
    if len({s.certificate_sha256 for s in signers}) != 1:
        raise ApkSignatureError("the APK's v2 and v3 signatures name different certificates")
    return signers[0]


def certificate_sha256(data: bytes) -> str:
    """The SHA-256 (hex) of the verified signer's certificate of *data*."""
    return signer_of(data).certificate_sha256


__all__ = ["ApkSignatureError", "ApkSigner", "MAX_APK", "certificate_sha256", "read_apk",
           "signer_of"]
