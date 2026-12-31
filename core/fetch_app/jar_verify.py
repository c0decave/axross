"""JAR signatures ("v1" of an APK, and F-Droid's ``entry.jar``), checked.

A signed JAR holds ``META-INF/MANIFEST.MF`` (a digest per entry),
``META-INF/<X>.SF`` (a digest of the manifest and of each manifest section)
and ``META-INF/<X>.RSA`` / ``.DSA`` / ``.EC`` (a PKCS#7 SignedData over the
.SF). :func:`verify_jar` repeats what ``jarsigner -verify`` and Android do:

* the PKCS#7 block is read by a small DER reader of ours (no pyasn1, no
  OpenSSL call) and its signature verified with ``cryptography`` against
  the certificate named by the signer info; signed attributes (their
  message digest equals the digest of the .SF) are honoured;
* the .SF digests the manifest as a whole (or, without that, every
  section the manifest has), the manifest digests every entry of the ZIP
  (the strongest digest present, SHA-1 only when nothing better is there:
  flagged weak); the entries' bytes are hashed in pieces, never held;
* every entry that is no directory and no signature file must be listed;
  an entry that is listed twice, a manifest that names an absent entry,
  or two signers are refused.

Not taken: DSA and RSASSA-PSS signatures, several signers, a signer that
the .SF names by anything but issuer + serial or subject key identifier.
The certificate is not checked for validity or chain: the caller pins its
SHA-256 (F-Droid's repository fingerprint), as Android does for APKs.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import zipfile
from dataclasses import dataclass, field

from core.fetch_app import consts, zipguard
from core.fetch_app.model import FetchError, VerifyError

MANIFEST = "META-INF/MANIFEST.MF"
BLOCK_EXTENSIONS = (".RSA", ".DSA", ".EC")
MAX_MANIFEST = 32 << 20
MAX_SF = 32 << 20
MAX_BLOCK = 1 << 20

_OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
_OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
_OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
_DIGEST_OIDS = {
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.4": "sha224",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
#: signature algorithm OID -> (kind, hash or "" = the signer info's digest)
_SIG_OIDS = {
    "1.2.840.113549.1.1.1": ("rsa", ""),
    "1.2.840.113549.1.1.5": ("rsa", "sha1"),
    "1.2.840.113549.1.1.14": ("rsa", "sha224"),
    "1.2.840.113549.1.1.11": ("rsa", "sha256"),
    "1.2.840.113549.1.1.12": ("rsa", "sha384"),
    "1.2.840.113549.1.1.13": ("rsa", "sha512"),
    "1.2.840.10045.2.1": ("ec", ""),
    "1.2.840.10045.4.1": ("ec", "sha1"),
    "1.2.840.10045.4.3.1": ("ec", "sha224"),
    "1.2.840.10045.4.3.2": ("ec", "sha256"),
    "1.2.840.10045.4.3.3": ("ec", "sha384"),
    "1.2.840.10045.4.3.4": ("ec", "sha512"),
}
_MANIFEST_DIGESTS = (("SHA-512", "sha512"), ("SHA-384", "sha384"), ("SHA-256", "sha256"),
                     ("SHA1", "sha1"), ("SHA-1", "sha1"))


@dataclass
class JarSignature:
    certificate: bytes
    certificate_sha256: str                 # lower-case hex
    signature_algorithm: str
    digest_algorithm: str
    block_name: str
    files: list[str] = field(default_factory=list)        # verified entries
    warnings: list[str] = field(default_factory=list)
    signed_schemes: str = ""                # the .SF's X-Android-APK-Signed


# -- DER ------------------------------------------------------------------------------------


class _Der:
    """The few DER shapes of a PKCS#7 SignedData, bounds-checked."""

    __slots__ = ("data",)

    def __init__(self, data: bytes) -> None:
        self.data = data

    def tlv(self, pos: int, end: int) -> tuple[int, int, int, int]:
        """(tag, content start, content end, next position)."""
        if pos + 2 > end:
            raise VerifyError("the signature block is cut short")
        tag = self.data[pos]
        if tag & 0x1F == 0x1F:
            raise VerifyError("the signature block uses a long tag")
        first = self.data[pos + 1]
        at = pos + 2
        if first < 0x80:
            length = first
        elif first == 0x80 or first > 0x84:
            raise VerifyError("the signature block uses an unsupported length")
        else:
            n = first & 0x7F
            if at + n > end:
                raise VerifyError("the signature block is cut short")
            length = int.from_bytes(self.data[at:at + n], "big")
            at += n
        if at + length > end:
            raise VerifyError("the signature block's field runs past its end")
        return tag, at, at + length, at + length

    def children(self, start: int, end: int, limit: int = 4096) -> list[tuple[int, int, int, int]]:
        out = []
        pos = start
        while pos < end:
            if len(out) >= limit:
                raise VerifyError("the signature block has too many fields")
            item = self.tlv(pos, end)
            out.append((item[0], item[1], item[2], pos))
            pos = item[3]
        return out

    def oid(self, start: int, end: int) -> str:
        raw = self.data[start:end]
        if not raw:
            raise VerifyError("an empty object identifier")
        arcs: list[int] = []
        value = 0
        for byte in raw:
            value = (value << 7) | (byte & 0x7F)
            if value > 1 << 64:
                raise VerifyError("an object identifier is too large")
            if not byte & 0x80:
                arcs.append(value)
                value = 0
        first = arcs[0]
        head = [first // 40, first % 40] if first < 80 else [2, first - 80]
        return ".".join(str(a) for a in head + arcs[1:])


def _signer_info(der: _Der) -> tuple:
    """(certificates, signer info fields) of the PKCS#7 in *der*."""
    outer = der.children(0, len(der.data))
    if len(outer) != 1 or outer[0][0] != 0x30:
        raise VerifyError("the signature block is no PKCS#7 structure")
    info = der.children(outer[0][1], outer[0][2])
    if len(info) < 2 or info[0][0] != 0x06 or der.oid(info[0][1], info[0][2]) != _OID_SIGNED_DATA:
        raise VerifyError("the signature block is no PKCS#7 SignedData")
    if info[1][0] != 0xA0:
        raise VerifyError("the PKCS#7 SignedData is missing")
    wrap = der.children(info[1][1], info[1][2])
    if not wrap or wrap[0][0] != 0x30:
        raise VerifyError("the PKCS#7 SignedData is malformed")
    parts = der.children(wrap[0][1], wrap[0][2])
    certs: list[bytes] = []
    signer_infos = None
    for tag, start, end, begin in parts[3:]:
        if tag == 0xA0:
            for ctag, cs, ce, cb in der.children(start, end, 64):
                if ctag == 0x30:
                    certs.append(der.data[cb:ce])
        elif tag == 0x31:
            signer_infos = (start, end)
    if signer_infos is None:
        raise VerifyError("the PKCS#7 block has no signer")
    infos = der.children(*signer_infos)
    if len(infos) != 1:
        raise VerifyError(f"the PKCS#7 block has {len(infos)} signers; exactly one is taken")
    return certs, infos[0]


def _verify_block(block: bytes, sf: bytes) -> tuple[bytes, str, str, list[str]]:
    """(certificate DER, signature algorithm, digest algorithm, warnings) of
    the PKCS#7 *block*, whose signature over *sf* verifies - else VerifyError."""
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    der = _Der(block)
    certs, (tag, s_start, s_end, _begin) = _signer_info(der)
    if tag != 0x30:
        raise VerifyError("the signer info is malformed")
    fields = der.children(s_start, s_end)
    if len(fields) < 5:
        raise VerifyError("the signer info is malformed")
    sid_tag, ss, se, sb = fields[1]
    digest_oid = der.oid(*_alg_oid(der, fields[2]))
    digest_name = _DIGEST_OIDS.get(digest_oid)
    if digest_name is None:
        raise VerifyError(f"the signer's digest algorithm {digest_oid} is not taken")
    index = 3
    signed_attrs = None
    if fields[index][0] == 0xA0:
        signed_attrs = fields[index]
        index += 1
    if len(fields) < index + 2:
        raise VerifyError("the signer info is malformed")
    sig_oid = der.oid(*_alg_oid(der, fields[index]))
    kind, sig_hash = _SIG_OIDS.get(sig_oid, ("", ""))
    if not kind:
        raise VerifyError(f"the signature algorithm {sig_oid} is not taken (RSA and ECDSA are)")
    if fields[index + 1][0] != 0x04:
        raise VerifyError("the signer info has no signature")
    signature = der.data[fields[index + 1][1]:fields[index + 1][2]]
    hash_name = sig_hash or digest_name
    warnings: list[str] = []
    if "sha1" in (hash_name, digest_name):
        warnings.append("the signature uses SHA-1")

    # the certificate the signer info names
    certificate = None
    if sid_tag == 0x30:
        sid = der.children(ss, se)
        if len(sid) != 2 or sid[1][0] != 0x02:
            raise VerifyError("the signer's certificate reference is malformed")
        issuer_der = der.data[sid[0][3]:sid[0][2]]
        serial = int.from_bytes(der.data[sid[1][1]:sid[1][2]], "big", signed=True)
        for raw in certs:
            try:
                cert = x509.load_der_x509_certificate(raw)
            except (ValueError, x509.InvalidVersion):
                continue
            if cert.serial_number == serial and cert.issuer.public_bytes() == issuer_der:
                certificate = (cert, raw)
                break
    elif sid_tag == 0x80:
        wanted = der.data[ss:se]
        for raw in certs:
            try:
                cert = x509.load_der_x509_certificate(raw)
                ext = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
            except (ValueError, x509.ExtensionNotFound, x509.InvalidVersion):
                continue
            if ext.value.digest == wanted:
                certificate = (cert, raw)
                break
    if certificate is None:
        raise VerifyError("the signer's certificate is not in the signature block")
    cert, cert_der = certificate

    if signed_attrs is not None:
        attrs = der.children(signed_attrs[1], signed_attrs[2])
        found: dict[str, bytes] = {}
        for atag, a_start, a_end, _ab in attrs:
            if atag != 0x30:
                raise VerifyError("a signed attribute is malformed")
            pair = der.children(a_start, a_end)
            if len(pair) != 2 or pair[0][0] != 0x06 or pair[1][0] != 0x31:
                raise VerifyError("a signed attribute is malformed")
            name = der.oid(pair[0][1], pair[0][2])
            if name in found:
                raise VerifyError("a signed attribute occurs twice")
            value = der.children(pair[1][1], pair[1][2])
            if len(value) == 1:
                found[name] = der.data[value[0][1]:value[0][2]]
        wanted_digest = found.get(_OID_MESSAGE_DIGEST)
        if wanted_digest is None or _OID_CONTENT_TYPE not in found:
            raise VerifyError("the signed attributes lack the message digest")
        if not hmac.compare_digest(wanted_digest, hashlib.new(digest_name, sf).digest()):
            raise VerifyError("the signature file's digest differs from the signed one")
        signed = b"\x31" + der.data[signed_attrs[3] + 1:signed_attrs[2]]
    else:
        signed = sf
    algorithm = {"sha1": hashes.SHA1, "sha224": hashes.SHA224, "sha256": hashes.SHA256,
                 "sha384": hashes.SHA384, "sha512": hashes.SHA512}[hash_name]()
    key = cert.public_key()
    try:
        if kind == "rsa":
            if not isinstance(key, rsa.RSAPublicKey):
                raise VerifyError("the certificate's key is no RSA key")
            key.verify(signature, signed, padding.PKCS1v15(), algorithm)
        else:
            if not isinstance(key, ec.EllipticCurvePublicKey):
                raise VerifyError("the certificate's key is no EC key")
            key.verify(signature, signed, ec.ECDSA(algorithm))
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        raise VerifyError("the signature over the signature file does not verify") from None
    return cert_der, f"{kind}-{hash_name}", digest_name, warnings


def _alg_oid(der: _Der, field_: tuple) -> tuple[int, int]:
    if field_[0] != 0x30:
        raise VerifyError("an algorithm identifier is malformed")
    inner = der.children(field_[1], field_[2])
    if not inner or inner[0][0] != 0x06:
        raise VerifyError("an algorithm identifier is malformed")
    return inner[0][1], inner[0][2]


# -- manifest and signature file ------------------------------------------------------------

_CONT = re.compile(rb"\r?\n ")


def _sections(raw: bytes) -> tuple[dict[str, str], list[tuple[str, dict[str, str], bytes]]]:
    """(main attributes, [(Name, attributes, the section's raw bytes with its
    blank line)]) of a manifest or signature file."""
    sections: list[tuple[dict[str, str], bytes]] = []
    pos = 0
    n = len(raw)
    while pos < n:
        end = pos
        while end < n:
            nl = raw.find(b"\n", end)
            if nl < 0:
                end = n
                break
            line = raw[end:nl].rstrip(b"\r")
            end = nl + 1
            if line == b"":
                break
        chunk = raw[pos:end]
        pos = end
        if chunk.strip(b"\r\n") == b"":
            continue
        attrs: dict[str, str] = {}
        text = _CONT.sub(b"", chunk)
        for line in text.splitlines():
            if not line:
                continue
            name, sep, value = line.partition(b":")
            if not sep:
                raise VerifyError("a manifest line has no colon")
            key = name.decode("utf-8", "replace").strip().lower()
            if key in attrs:
                raise VerifyError(f"a manifest attribute {key!r} occurs twice in a section")
            attrs[key] = value.decode("utf-8", "replace").strip()
        sections.append((attrs, chunk))
    if not sections:
        return {}, []
    main = sections[0][0]
    named = []
    names: set[str] = set()
    for attrs, chunk in sections[1:]:
        name = attrs.get("name")
        if name is None:
            raise VerifyError("a manifest section has no Name")
        if name in names:
            raise VerifyError(f"the manifest lists {name!r} twice")
        names.add(name)
        named.append((name, attrs, chunk))
    return main, named


def _b64(text: str, what: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise VerifyError(f"{what}: a digest is no base64") from None


def _strongest(attrs: dict[str, str], suffix: str) -> tuple[str, str] | None:
    for label, hash_name in _MANIFEST_DIGESTS:
        value = attrs.get(f"{label}{suffix}".lower())
        if value is not None:
            return hash_name, value
    return None


def _signature_files(archive: zipfile.ZipFile) -> list[tuple[str, str]]:
    """[(.SF name, block name)] of the archive's signature files."""
    names = {i.filename for i in archive.infolist()}
    out = []
    for name in sorted(names):
        up = name.upper()
        if up.startswith("META-INF/") and up.endswith(".SF") and "/" not in name[9:]:
            stem = name[:-3]
            blocks = [stem + ext for ext in BLOCK_EXTENSIONS if stem + ext in names]
            blocks += [stem + ext.lower() for ext in BLOCK_EXTENSIONS if stem + ext.lower() in names]
            out.append((name, blocks[0] if blocks else ""))
    return out


def has_jar_signature(archive: zipfile.ZipFile) -> bool:
    return bool(_signature_files(archive))


def verify_jar(archive: zipfile.ZipFile, *, require_all_entries: bool = True) -> JarSignature:
    """The verified signer of the JAR *archive* (see the module); VerifyError
    when it has none or any check fails. With *require_all_entries* False
    only the entries the manifest names are hashed (and must match): an
    unlisted entry is then not refused - never used for an APK."""
    files = _signature_files(archive)
    if not files:
        raise VerifyError("the archive has no JAR signature (META-INF/*.SF)")
    if len(files) != 1:
        raise VerifyError(f"the archive has {len(files)} signature files; exactly one is taken")
    sf_name, block_name = files[0]
    if not block_name:
        raise VerifyError(f"{sf_name} has no signature block (.RSA, .DSA or .EC)")
    try:
        manifest = zipguard.read_entry(archive, MANIFEST, MAX_MANIFEST)
        sf = zipguard.read_entry(archive, sf_name, MAX_SF)
        block = zipguard.read_entry(archive, block_name, MAX_BLOCK)
    except FetchError as exc:
        raise VerifyError(str(exc)) from None
    if block_name.upper().endswith(".DSA"):
        raise VerifyError("a DSA signature is not taken")
    from cryptography.exceptions import UnsupportedAlgorithm

    try:
        cert_der, sig_alg, digest_alg, warnings = _verify_block(block, sf)
    except VerifyError:
        raise
    except (ValueError, TypeError, IndexError, OverflowError, KeyError, AttributeError,
            UnsupportedAlgorithm):
        raise VerifyError("the signature block is malformed") from None

    _main_m, m_sections = _sections(manifest)
    sf_main, sf_sections = _sections(sf)
    sf_by_name = {name: (attrs, chunk) for name, attrs, chunk in sf_sections}
    whole = None
    for label, hash_name in _MANIFEST_DIGESTS:
        value = sf_main.get(f"{label}-digest-manifest".lower())
        if value is not None:
            whole = (hash_name, value)
            break
    if whole is not None:
        if not hmac.compare_digest(hashlib.new(whole[0], manifest).digest(),
                                   _b64(whole[1], "the signature file")):
            raise VerifyError("the manifest differs from what the signature file digests")
        if whole[0] == "sha1":
            warnings.append("the manifest is digested with SHA-1")
    else:
        # no whole-manifest digest: every manifest section needs its own
        for name, _attrs, chunk in m_sections:
            entry = sf_by_name.get(name)
            digest = _strongest(entry[0], "-digest") if entry else None
            if digest is None:
                raise VerifyError(f"the signature file does not cover {name!r}")
            if not hmac.compare_digest(hashlib.new(digest[0], chunk).digest(),
                                       _b64(digest[1], "the signature file")):
                raise VerifyError(f"the manifest section of {name!r} differs from the "
                                  f"signature file's digest")

    listed = {name: attrs for name, attrs, _c in m_sections}
    infos = zipguard.check_entries(archive)
    by_name = {i.filename: i for i in infos}
    skip = {MANIFEST}
    for name in by_name:
        up = name.upper()
        if up.startswith("META-INF/") and "/" not in name[9:] and \
                (up.endswith(".SF") or up.endswith(BLOCK_EXTENSIONS)):
            skip.add(name)
    verified: list[str] = []
    for name, attrs in listed.items():
        info = by_name.get(name)
        if info is None:
            if name.endswith("/"):
                continue
            raise VerifyError(f"the manifest names {name!r}, which the archive does not hold")
        digest = _strongest(attrs, "-digest")
        if digest is None:
            raise VerifyError(f"the manifest has no digest for {name!r}")
        if digest[0] == "sha1" and "an entry is digested with SHA-1" not in warnings:
            warnings.append("an entry is digested with SHA-1")
        h = hashlib.new(digest[0])
        try:
            for chunk in zipguard.iter_entry(archive, info):
                h.update(chunk)
        except FetchError as exc:
            raise VerifyError(str(exc)) from None
        if not hmac.compare_digest(h.digest(), _b64(digest[1], MANIFEST)):
            raise VerifyError(f"{name!r} differs from the manifest's digest")
        verified.append(name)
    if require_all_entries:
        for name, info in by_name.items():
            if info.is_dir() or name in skip or name in listed:
                continue
            raise VerifyError(f"{name!r} is in the archive but not in the signed manifest")
    return JarSignature(
        certificate=cert_der, certificate_sha256=hashlib.sha256(cert_der).hexdigest(),
        signature_algorithm=sig_alg, digest_algorithm=digest_alg, block_name=block_name,
        files=verified, warnings=warnings,
        signed_schemes=sf_main.get("x-android-apk-signed", ""))


def verified_entry(path, name: str, limit: int = consts.MAX_ENTRY_JSON,
                   *, max_size: int = consts.MAX_ENTRY_JAR) -> tuple[bytes, JarSignature]:
    """The bytes of entry *name* of the signed JAR at *path* and its
    signature; the entry is one of the verified ones."""
    archive = zipguard.open_zip(path, max_size=max_size, max_entries=64, signing_block=False)
    try:
        signature = verify_jar(archive, require_all_entries=True)
        if name not in signature.files:
            raise VerifyError(f"{name!r} is not covered by the JAR signature")
        return zipguard.read_entry(archive, name, limit), signature
    except FetchError as exc:
        if isinstance(exc, VerifyError):
            raise
        raise VerifyError(str(exc)) from None
    finally:
        archive.close()


def certificates_of(block: bytes, limit: int = 16) -> list[bytes]:
    """The DER certificates of a PKCS#7 / CMS SignedData *block* (no signature
    is checked here; for reading a signer out of a code signature)."""
    try:
        return _certificates_of(block, limit)
    except VerifyError:
        raise
    except (ValueError, TypeError, IndexError, OverflowError):
        raise VerifyError("the block is malformed") from None


def _certificates_of(block: bytes, limit: int) -> list[bytes]:
    der = _Der(block)
    outer = der.children(0, len(der.data))
    if len(outer) != 1 or outer[0][0] != 0x30:
        raise VerifyError("the block is no PKCS#7 structure")
    info = der.children(outer[0][1], outer[0][2])
    if len(info) < 2 or info[1][0] != 0xA0:
        raise VerifyError("the block is no PKCS#7 SignedData")
    wrap = der.children(info[1][1], info[1][2])
    if not wrap or wrap[0][0] != 0x30:
        raise VerifyError("the PKCS#7 SignedData is malformed")
    certs: list[bytes] = []
    for tag, start, end, _begin in der.children(wrap[0][1], wrap[0][2])[3:]:
        if tag == 0xA0:
            for ctag, _cs, ce, cb in der.children(start, end, limit):
                if ctag == 0x30:
                    certs.append(der.data[cb:ce])
    return certs
