"""The signer of an APK: its APK Signature Scheme v2 / v3 block, checked.

Android installs an APK only when the signature block it chooses verifies:
on Android 9 and newer the v3 block (ID ``0xf05368c0``), before that the
v2 block (``0x7109871a``); an APK with neither (JAR signing, "v1", only) is
not taken here at all. :func:`signer_of` repeats what ``apksigner verify``
does for those blocks, bounded at every step:

* the ZIP's End of Central Directory (EOCD, no ZIP64, no multi-disk; one
  parser, core.zip_layout), the Central Directory right before it, and the
  APK Signing Block right before that (its size at both ends, the magic
  ``APK Sig Block 42``);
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
* the v2 signed data's stripping-protection attribute (``0xbeeff00d``): a
  v2 block that says "a v3 block was there" without one is refused;
* the ZIP structure itself is read by core.zip_layout, the one parser: the
  signing block must sit after the last entry (zero bytes may lie between),
  no byte of the file is outside what the digest covers.
* like Android's verifier, bytes after the attributes inside a signed data
  are ignored (they are signed): apksigner / AGP write 4 zero bytes there in
  a v2 signed data.

Refused rather than guessed at (with a text that says so): a v3 block with
a proof-of-rotation lineage (key rotation), a v3.1 block, several signers.
Not checked here: v1 (JAR) signatures (core.fetch_app.jar_verify and
core.fetch_app.apk_verify do that), the v4 / verity files, and the
certificate's own validity (Android does not check it either).
"""

from __future__ import annotations

import hashlib
import mmap
import os
import stat
import struct
from dataclasses import dataclass

from core import zip_layout

V2_BLOCK_ID = 0x7109871A
V3_BLOCK_ID = 0xF05368C0
V31_BLOCK_ID = 0x1B93AD61
#: v2 signed data: the attribute that names the schemes that must also be present.
STRIPPING_PROTECTION_ID = 0xBEEFF00D
#: v3 signed data: the proof-of-rotation lineage.
LINEAGE_ID = 0x3BA06F8C
MAGIC = zip_layout.MAGIC
EOCD_SIG = zip_layout.EOCD_SIG
EOCD_SIZE = zip_layout.EOCD_SIZE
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


class NoSigningBlock(ApkSignatureError):
    """The APK has no APK Signing Block, or none with a v2 / v3 signature
    (signed with v1 only, or not signed)."""


@dataclass(frozen=True)
class ApkSigner:
    scheme: int                 # 3 or 2: the block Android uses on a current phone
    certificate_sha256: str     # hex, of the first certificate's DER bytes
    certificate: bytes
    #: every scheme whose block verified (3 and / or 2)
    schemes: tuple = ()
    #: the schemes the v2 signed data's stripping-protection attribute names
    protects: tuple = ()


def read_apk(path, max_bytes: int = MAX_APK) -> bytes:
    """The bytes of the regular file *path* (no symbolic link followed), at
    most *max_bytes*; ApkSignatureError otherwise."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ApkSignatureError(f"the APK cannot be read: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ApkSignatureError("the APK is no regular file")
        handle = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with handle:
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


def layout_of(data, max_entries: int = zip_layout.MAX_ENTRIES) -> zip_layout.ZipLayout:
    """The strict :class:`core.zip_layout.ZipLayout` of *data*; ApkSignatureError
    when the archive is not one every reader reads the same way."""
    try:
        return zip_layout.parse(data, max_entries=max_entries)
    except zip_layout.ZipLayoutError as exc:
        raise ApkSignatureError(str(exc)) from None


def _signing_block(data, layout: zip_layout.ZipLayout) -> tuple[int, dict[int, memoryview]]:
    """(the block's offset, its pairs ID -> value)."""
    start = layout.signing_block_start
    if start is None:
        raise NoSigningBlock("the APK has no APK Signing Block (signed with v1 only, or "
                             "not signed): no v2 / v3 signature")
    cd_offset = layout.cd_offset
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


def _attributes(raw_sequence: list[memoryview], what: str) -> dict[int, bytes]:
    """The additional attributes (ID -> value) of a signed data."""
    out: dict[int, bytes] = {}
    for raw in raw_sequence:
        entry = _Reader(raw, what)
        ident = entry.u32()
        out.setdefault(ident, bytes(entry.data[entry.pos:]))
    return out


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


def _signer(value: memoryview, scheme: int, data, block_start: int, cd_offset: int,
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
    except (ValueError, TypeError, UnsupportedAlgorithm, x509.InvalidVersion) as exc:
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
    # (the attributes are read after the signature over them verified)
    attributes = _attributes(signed.sequence(), what)
    # Bytes after the attributes are signed (covered above) and ignored, as
    # Android's verifier ignores them: apksigner / AGP write one more empty
    # length-prefixed element (4 zero bytes) after a v2 signed data's attributes.
    protects: tuple = ()
    if scheme == 3 and LINEAGE_ID in attributes:
        raise ApkSignatureError(
            "the v3 signature carries a proof-of-rotation lineage (the signing key was rotated): "
            "this is not supported here, the signer cannot be established, the APK is refused")
    if scheme == 2 and STRIPPING_PROTECTION_ID in attributes:
        raw_value = attributes[STRIPPING_PROTECTION_ID]
        if len(raw_value) % 4 or not raw_value:
            raise ApkSignatureError(f"{what}: its stripping-protection attribute is malformed")
        protects = struct.unpack(f"<{len(raw_value) // 4}I", raw_value)
    return ApkSigner(scheme, hashlib.sha256(certificates[0]).hexdigest(), certificates[0],
                     (scheme,), protects)


def signer_of(data, max_bytes: int = MAX_APK,
              layout: zip_layout.ZipLayout | None = None) -> ApkSigner:
    """The verified signer of the APK *data* (see the module):
    ApkSignatureError when there is none. *data* is any buffer that slices
    to bytes - bytes, or the mmap of :func:`signer_of_path`. *layout* is the
    :func:`layout_of` of *data* when the caller already read it (the one
    parser)."""
    if len(data) > max_bytes:
        raise ApkSignatureError(f"the APK is larger than {max_bytes} bytes")
    if layout is None:
        layout = layout_of(data)
    cd_offset, eocd = layout.cd_offset, layout.eocd_offset
    block_start, pairs = _signing_block(data, layout)
    if V31_BLOCK_ID in pairs:
        raise ApkSignatureError("the APK carries a v3.1 signature (key rotation for Android 13 "
                                "and newer): this is not supported here, the APK is refused")
    found = [(scheme, pairs[ident]) for scheme, ident in ((3, V3_BLOCK_ID), (2, V2_BLOCK_ID))
             if ident in pairs]
    if not found:
        raise NoSigningBlock("the APK Signing Block has no v2 or v3 signature (v1 only)")
    signers = [_signer(value, scheme, data, block_start, cd_offset, eocd)
               for scheme, value in found]
    if len({s.certificate_sha256 for s in signers}) != 1:
        raise ApkSignatureError("the APK's v2 and v3 signatures name different certificates")
    present = {s.scheme for s in signers}
    for signer in signers:
        for wanted in signer.protects:
            if wanted == 3 and 3 not in present:
                raise ApkSignatureError(
                    "the v2 signature says the APK was also signed with v3, but its v3 block "
                    "is gone: a stripped signature (downgrade)")
            if wanted not in (2, 3):
                raise ApkSignatureError(
                    f"the v2 signature's stripping protection names scheme {wanted}, which "
                    "is not known here")
    first = signers[0]
    return ApkSigner(first.scheme, first.certificate_sha256, first.certificate,
                     tuple(sorted(present, reverse=True)), first.protects)


def signer_of_handle(handle, size: int, max_bytes: int = 4 << 30,
                     layout: zip_layout.ZipLayout | None = None) -> ApkSigner:
    """:func:`signer_of` of the open regular file *handle* (*size* bytes),
    read through a memory map: the file is never held in memory, so the
    64 MiB bound of :func:`read_apk` does not apply (*max_bytes*, 4 GiB by
    default: a ZIP without ZIP64). *layout* as for :func:`signer_of`."""
    if size > max_bytes:
        raise ApkSignatureError(f"the APK is larger than {max_bytes} bytes")
    if size < EOCD_SIZE:
        raise ApkSignatureError("the file is no ZIP archive (too short)")
    try:
        mapped = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
    except (OSError, ValueError) as exc:
        raise ApkSignatureError(f"the APK cannot be read: {exc}") from None
    try:
        return signer_of(mapped, max_bytes, layout)
    finally:
        try:
            mapped.close()
        except BufferError:   # a traceback still holds a slice: freed with it
            pass


def signer_of_path(path, max_bytes: int = 4 << 30) -> ApkSigner:
    """:func:`signer_of` of the regular file *path* (no symbolic link
    followed), see :func:`signer_of_handle`."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) \
        | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ApkSignatureError(f"the APK cannot be read: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ApkSignatureError("the APK is no regular file")
        handle = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with handle:
        return signer_of_handle(handle, st.st_size, max_bytes)


def certificate_sha256(data: bytes) -> str:
    """The SHA-256 (hex) of the verified signer's certificate of *data*."""
    return signer_of(data).certificate_sha256


__all__ = ["ApkSignatureError", "ApkSigner", "MAX_APK", "NoSigningBlock", "certificate_sha256",
           "layout_of", "read_apk", "signer_of", "signer_of_handle", "signer_of_path"]
