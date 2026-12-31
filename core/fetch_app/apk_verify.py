"""Every signature scheme of an APK, checked, from the file on disk.

One parser reads the archive (:mod:`core.zip_layout`); every step below sees
the entries it found and nothing else:

* the structure: the file begins with the first local file header (no DEX or
  other prefix: a "Janus" polyglot is refused), every local header equals its
  central directory record, the entries follow each other with no gap or
  overlap, nothing follows the end record's comment; the only bytes between
  the last entry and the central directory are an APK Signing Block;
* v2 / v3: :func:`core.apk_signature.signer_of_handle` (memory-mapped: no
  64 MiB bound, the file is never held in memory);
* v1 (JAR): :func:`core.fetch_app.jar_verify.verify_jar` - the manifest and
  the digests of every entry, streamed, of the very entries v2 digested.

Android's rule, followed here: a signing block that is present must hold a
valid v2 / v3 signature, else the APK is invalid - there is **no fallback to
v1** (a tampered, unsupported - v3.1, key rotation - or empty block is an
error, not a warning). With a valid block a v1 signature that does not verify
is only a warning (Android does not look at it on API 24 and newer) and one
that verifies must name the same certificate. A ``.SF`` that lists v2 / v3
in ``X-Android-APK-Signed`` (stripping protection) requires that scheme's
block to be there and valid; a v2 block's own stripping-protection attribute
does the same for v3 (core.apk_signature).
"""

from __future__ import annotations

import base64
import threading
from dataclasses import dataclass, field

from core import apk_signature as AS
from core.fetch_app import consts, jar_verify, zipguard
from core.fetch_app.model import FetchError, VerifyError


@dataclass
class ApkVerification:
    #: Scheme number -> "ok" | "absent" | an error text.
    schemes: dict[int, str] = field(default_factory=dict)
    certificate_sha256: str = ""            # lower-case hex of the signer's certificate
    certificate: bytes = b""
    warnings: list[str] = field(default_factory=list)

    @property
    def verified_schemes(self) -> list[int]:
        return [n for n, state in sorted(self.schemes.items()) if state == "ok"]

    @property
    def scheme_text(self) -> str:
        """The verified schemes as text: ``v2 + v3``."""
        return " + ".join(f"v{n}" for n in self.verified_schemes) or "none"

    def as_dict(self) -> dict:
        return {"schemes": {str(n): s for n, s in sorted(self.schemes.items())},
                "certificate_sha256": self.certificate_sha256, "warnings": list(self.warnings)}

    def to_wire(self) -> dict:
        """JSON-safe form for the verifying child process."""
        return {**self.as_dict(), "certificate": base64.b64encode(self.certificate).decode()}

    @classmethod
    def from_wire(cls, data: dict) -> ApkVerification:
        schemes = data.get("schemes")
        cert = data.get("certificate")
        if not isinstance(schemes, dict) or not isinstance(cert, str):
            raise VerifyError("the verifying process sent an answer that cannot be read")
        try:
            result = cls(schemes={int(k): str(v) for k, v in schemes.items()},
                         certificate_sha256=str(data.get("certificate_sha256", "")),
                         certificate=base64.b64decode(cert, validate=True),
                         warnings=[str(w)[:300] for w in data.get("warnings", [])[:50]])
        except (ValueError, TypeError):
            raise VerifyError("the verifying process sent an answer that cannot be read") from None
        return result


def _signed_schemes(text: str) -> set[int]:
    """The scheme numbers of a ``.SF``'s X-Android-APK-Signed value."""
    out: set[int] = set()
    for token in text.split(","):
        token = token.strip()
        if not token:
            continue
        if not token.isdigit() or len(token) > 3:
            raise VerifyError("the APK's X-Android-APK-Signed attribute is malformed")
        out.add(int(token))
    return out


def verify_apk(path, *, max_bytes: int = consts.MAX_APK_VERIFY) -> ApkVerification:
    """Verify the APK at *path* (see the module); VerifyError when no
    scheme verifies, a present signing block is invalid, the structure is
    one readers could read differently, or the signers disagree."""
    handle, size = _open(path)
    try:
        return _verify(handle, size, max_bytes)
    finally:
        handle.close()


def _open(path):
    try:
        return zipguard.open_regular(path)
    except FetchError as exc:
        raise VerifyError(str(exc)) from None


def _verify(handle, size: int, max_bytes: int) -> ApkVerification:
    if size > max_bytes:
        raise VerifyError(f"the file is larger than {max_bytes} bytes")
    try:
        layout = zipguard.read_layout(handle, size, strict=True)
    except FetchError as exc:
        raise VerifyError(str(exc)) from None
    if not layout.entries:
        raise VerifyError("the archive has no entries: it is no APK")
    result = ApkVerification()
    block_signer = None
    result.schemes[2] = result.schemes[3] = "absent"
    if layout.signing_block_start is not None:
        try:
            block_signer = AS.signer_of_handle(handle, size, max_bytes, layout)
        except AS.NoSigningBlock:
            raise VerifyError("the APK has an APK Signing Block without a v2 / v3 signature: "
                              "the APK is invalid") from None
        except AS.ApkSignatureError as exc:
            raise VerifyError(f"the APK's v2 / v3 signing block does not verify, so the APK "
                              f"is invalid (there is no fallback to v1): {exc}") from None
        for n in block_signer.schemes:
            result.schemes[n] = "ok"
    try:
        archive = zipguard.archive_of(handle, layout, signing_block=True)
    except FetchError as exc:
        raise VerifyError(str(exc)) from None
    jar = None
    try:
        if jar_verify.has_jar_signature(archive):
            try:
                jar = jar_verify.verify_jar(archive)
                result.schemes[1] = "ok"
            except FetchError as exc:
                result.schemes[1] = str(exc)
        else:
            result.schemes[1] = "absent"
    finally:
        archive.close()

    if block_signer is None and jar is None:
        problem = result.schemes[1] if result.schemes[1] != "absent" else ""
        raise VerifyError("the APK has no signature that verifies"
                          + (f": {problem}" if problem else " (it is not signed)"))
    if jar is not None:
        # stripping protection of v1: the .SF lists the block schemes it was signed with
        listed = _signed_schemes(jar.signed_schemes)
        have = set(block_signer.schemes) if block_signer is not None else set()
        for wanted in sorted(listed & {2, 3}):
            if wanted not in have:
                raise VerifyError(f"the APK says it was signed with v{wanted}, but that "
                                  "signature is gone: a stripped signature (downgrade to an "
                                  "older scheme)")
    if block_signer is not None:
        result.certificate_sha256 = block_signer.certificate_sha256
        result.certificate = block_signer.certificate
        if jar is not None and jar.certificate_sha256 != block_signer.certificate_sha256:
            raise VerifyError("the APK's v1 signature names another certificate than its "
                              "v2 / v3 signature")
        if result.schemes[1] not in ("ok", "absent"):
            result.warnings.append(f"the v1 (JAR) signature does not verify: {result.schemes[1]}")
    else:
        assert jar is not None
        result.certificate_sha256 = jar.certificate_sha256
        result.certificate = jar.certificate
    if jar is not None:
        result.warnings.extend(jar.warnings)
    return result


def verify_apk_isolated(path, *, cancel: threading.Event | None = None,
                        timeout: float = consts.WORKER_WALL_SECONDS) -> ApkVerification:
    """:func:`verify_apk` in the limited child process (:mod:`.worker`): a
    hostile APK is parsed there, not in the caller, and *cancel* stops it.
    VerifyError when it does not verify or cannot be checked within the
    child's limits."""
    from core.fetch_app import worker
    from core.fetch_app.model import AnalyseError

    try:
        reply = worker.run("verify", {"path": str(path)}, cancel=cancel, timeout=timeout)
    except AnalyseError as exc:
        raise VerifyError(f"the APK could not be verified: {exc}") from None
    if not reply.get("verified"):
        raise VerifyError(str(reply.get("error", "the APK does not verify"))[:500])
    return ApkVerification.from_wire(reply)
