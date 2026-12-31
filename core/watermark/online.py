"""The one online check: is a C2PA signer certificate on a trust list? (no Qt)

Runs only when the user said yes for this file in the window's question,
which names :data:`HOST`. Fetched: the public trust anchors and the
allow-list of the C2PA interim trust list (both public files, https only,
through the proxy the user set for :data:`HOST`, no redirects, at most
:data:`MAX_BYTES` each). Nothing from the file is sent. Then, offline:

* the signer's chain (as the manifest carries it) is validated against
  the anchors: each certificate signed by the next, every issuer a CA
  (basic constraints, key usage, path length) and valid now, the signer
  itself no CA and with a signing extended key usage - or the signer's
  certificate is on the allow-list;
* the claim's COSE signature is verified with the signer's key, when the
  manifest carried the claim and the signature.

Not checked: revocation (OCSP), the time stamp and the hash bindings -
whether the manifest belongs to *this* file's content. The result says so;
"trusted" means "a listed signer signed this claim", not "the file is
genuine".
"""

from __future__ import annotations

import base64
import hashlib
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

HOST = "verify.contentauthenticity.org"
ANCHORS_URL = f"https://{HOST}/trust/anchors.pem"
ALLOWED_URL = f"https://{HOST}/trust/allowed.sha256.txt"
MAX_BYTES = 4 * 1024 * 1024
TIMEOUT = 20.0
#: Seconds one download may take in all (a slow sender cannot hold the job).
TOTAL_TIMEOUT = 60.0
#: Extended key usages a C2PA claim signer certificate may carry (C2PA 2.x, 14.5.1):
#: time stamping and OCSP signing are for those roles only, not for claims.
SIGNING_EKUS = {
    "1.3.6.1.5.5.7.3.4",      # id-kp-emailProtection
    "1.3.6.1.5.5.7.3.36",     # id-kp-documentSigning
    "1.3.6.1.4.1.62558.2.1",  # c2pa-kp-claimSigning
}
#: What a "trusted" result does not say.
NOT_CHECKED = ("not checked: whether the manifest belongs to this file's content (hash "
               "binding), revocation, the time stamp")

class OnlineError(Exception):
    pass


def what_is_sent() -> str:
    return (f"Two public files are downloaded from {HOST} ({ANCHORS_URL} and {ALLOWED_URL}). "
            "Nothing from the file is sent; the server sees your address and the time.")


def fetch(url: str, max_bytes: int = MAX_BYTES, cancel=None) -> bytes:
    """GET *url* (https, :data:`HOST` only, no redirects) through the proxy
    Settings > Network & Proxy chooses for :data:`HOST` (fails closed).
    *cancel* (a callable): when it turns true the call returns at once with
    :class:`OnlineError` ("cancelled") - the download runs on its own thread,
    which stops at its next read."""
    if cancel is None:
        return _fetch(url, max_bytes, None)
    box: dict = {}

    def run() -> None:
        try:
            box["data"] = _fetch(url, max_bytes, cancel, box)
        except BaseException as exc:  # noqa: BLE001 - handed to the caller
            box["error"] = exc

    thread = threading.Thread(target=run, name="watermark-online", daemon=True)
    thread.start()
    while thread.is_alive():
        thread.join(0.1)
        if cancel():
            # The abandoned download ends now, not at its read timeout.
            response = box.get("response")
            if response is not None:
                try:
                    response.close()
                except Exception:  # noqa: BLE001 - it is being dropped anyway
                    pass
            raise OnlineError("cancelled")
    if "error" in box:
        raise box["error"]
    return box["data"]


def _fetch(url: str, max_bytes: int, cancel, box: dict | None = None) -> bytes:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or (parts.hostname or "").lower() != HOST or parts.port not in (
            None, 443):
        raise OnlineError(f"refused {url[:120]!r}: only https://{HOST}/ is fetched")
    from core.client_identity import HTTP_USER_AGENT

    from core.self_update import UpdateError, build_opener

    try:
        # The proxy decision for this host, not the update checker's (a
        # bypass entry or a PAC rule for GitHub must not send this direct).
        opener = build_opener(host=HOST)
    except Exception as exc:  # noqa: BLE001 - a proxy that cannot be used: no connection
        raise OnlineError(f"the default proxy cannot be used: {exc}") from None
    request = urllib.request.Request(url, headers={"User-Agent": HTTP_USER_AGENT,
                                                   "Accept": "*/*"})
    deadline = time.monotonic() + TOTAL_TIMEOUT
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            if box is not None:
                box["response"] = response  # fetch() closes it on cancel
            chunks, got = [], 0
            while got <= max_bytes:
                if time.monotonic() > deadline:
                    raise OnlineError(f"{HOST} sent too slowly (over {TOTAL_TIMEOUT:g} s)")
                if cancel is not None and cancel():
                    raise OnlineError("cancelled")
                chunk = response.read(min(65536, max_bytes + 1 - got))
                if not chunk:
                    break
                chunks.append(chunk)
                got += len(chunk)
            data = b"".join(chunks)
    except urllib.error.HTTPError as exc:
        raise OnlineError(f"{HOST} answered HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError, UpdateError, ValueError, AttributeError) as exc:
        if cancel is not None and cancel():
            raise OnlineError("cancelled") from None
        raise OnlineError(f"cannot reach {HOST}: {getattr(exc, 'reason', exc)}") from None
    if len(data) > max_bytes:
        raise OnlineError(f"{url} is larger than {max_bytes} bytes")
    return data


def _allowed(text: bytes) -> set[str]:
    out = set()
    for line in text.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        out.add(line.lower())
        try:
            out.add(base64.b64decode(line, validate=True).hex())
        except ValueError:
            pass
    return out


def _issuer_problem(cert, now, below: int) -> str:
    """Why *cert* may not issue the certificate under it ("" when it may);
    *below*: the CA certificates between it and the signer."""
    from cryptography import x509

    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return "an issuer is not marked as a CA (no basic constraints)"
    if not bc.ca:
        return "an issuer is not a CA (basic constraints CA:FALSE)"
    if bc.path_length is not None and below > bc.path_length:
        return "an issuer's path length is exceeded"
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.key_cert_sign:
            return "an issuer may not sign certificates (key usage)"
    except x509.ExtensionNotFound:
        pass
    return ""


def _valid_at(cert, now) -> bool:
    before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(
        tzinfo=timezone.utc)
    after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(
        tzinfo=timezone.utc)
    return before <= now <= after


def _signer_problem(leaf) -> str:
    from cryptography import x509

    try:
        if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return "the signer certificate is a CA certificate"
    except x509.ExtensionNotFound:
        pass
    try:
        ekus = {e.dotted_string for e in
                leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value}
    except x509.ExtensionNotFound:
        return "the signer certificate has no extended key usage for signing"
    if not ekus & SIGNING_EKUS:
        return "the signer certificate's extended key usage does not allow signing"
    return ""


def validate_chain(certs, anchors, now) -> tuple[object | None, str]:
    """``(anchor, "")`` when *certs* (signer first) chain to one of
    *anchors* with every issuer a valid CA; ``(None, why)`` otherwise."""
    problem = _signer_problem(certs[0])
    if problem:
        return None, problem
    for n, (child, parent) in enumerate(zip(certs, certs[1:])):
        try:
            child.verify_directly_issued_by(parent)
        except Exception:  # noqa: BLE001 - any failure breaks the chain
            return None, "its chain does not link up"
        problem = _issuer_problem(parent, now, n)
        if problem:
            return None, problem
    last = certs[-1]
    for anchor in anchors:
        if last.subject == anchor.subject and last.public_bytes(_der()) == anchor.public_bytes(
                _der()):
            if len(certs) == 1:
                return None, "the signer certificate is itself an anchor"
            return anchor, ""  # the chain carries the anchor itself (checked above)
        if last.issuer != anchor.subject:
            continue
        try:
            last.verify_directly_issued_by(anchor)
        except Exception:  # noqa: BLE001
            continue
        problem = _issuer_problem(anchor, now, len(certs) - 1)
        if problem:
            return None, problem
        return anchor, ""
    return None, ""


# COSE algorithm id: (hash, scheme)
_COSE_ALGS = {-7: ("SHA256", "ec"), -35: ("SHA384", "ec"), -36: ("SHA512", "ec"),
              -37: ("SHA256", "pss"), -38: ("SHA384", "pss"), -39: ("SHA512", "pss"),
              -8: (None, "ed")}


def _cbor_bstr(data: bytes) -> bytes:
    n = len(data)
    if n < 24:
        head = bytes([0x40 | n])
    elif n < 256:
        head = bytes([0x58, n])
    elif n < 65536:
        head = b"\x59" + n.to_bytes(2, "big")
    else:
        head = b"\x5a" + n.to_bytes(4, "big")
    return head + data


def sig_structure(protected: bytes, payload: bytes) -> bytes:
    """The COSE ``Sig_structure`` of a COSE_Sign1 with a detached payload
    (RFC 9052 4.4): ["Signature1", protected, h'', payload]."""
    return b"\x84" + b"\x6aSignature1" + _cbor_bstr(protected) + b"\x40" + _cbor_bstr(payload)


def verify_claim(leaf, claim: dict) -> str:
    """"valid", "invalid" or "not checked" for the COSE signature of a
    claim (*claim*: protected header, signature, claim bytes) under the
    signer certificate *leaf*."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils

    from core.watermark import c2pa as C

    try:
        protected = base64.b64decode(claim["protected"], validate=True)
        signature = base64.b64decode(claim["signature"], validate=True)
        payload = base64.b64decode(claim["claim"], validate=True)
        header = C._untag(C.cbor_loads(protected)) if protected else {}
        alg = header.get(1) if isinstance(header, dict) else None
    except (KeyError, ValueError, TypeError, C.C2paError):
        return "not checked"
    if alg not in _COSE_ALGS:
        return "not checked"
    hash_name, scheme = _COSE_ALGS[alg]
    message = sig_structure(protected, payload)
    key = leaf.public_key()
    try:
        if scheme == "ec" and isinstance(key, ec.EllipticCurvePublicKey):
            half = len(signature) // 2
            der = utils.encode_dss_signature(int.from_bytes(signature[:half], "big"),
                                             int.from_bytes(signature[half:], "big"))
            key.verify(der, message, ec.ECDSA(getattr(hashes, hash_name)()))
        elif scheme == "pss" and isinstance(key, rsa.RSAPublicKey):
            h = getattr(hashes, hash_name)()
            key.verify(signature, message,
                       padding.PSS(mgf=padding.MGF1(h), salt_length=h.digest_size), h)
        elif scheme == "ed" and isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, message)
        else:
            return "invalid"  # the key does not match the algorithm
    except InvalidSignature:
        return "invalid"
    except (ValueError, TypeError):
        return "invalid"
    return "valid"


def _active_index(count: int, roles) -> int | None:
    """Which of *count* chains belongs to the active manifest (the last one
    of the store): by *roles* when given, else the last chain."""
    if not roles:
        return count - 1 if count else None
    active = [n for n, r in enumerate(roles[:count]) if r == "active"]
    return active[-1] if active else None


def check_chains(chains: list[list[bytes]], anchors_pem: bytes, allowed: bytes,
                 claims: list[dict] | None = None, now: datetime | None = None,
                 roles: list[str] | None = None) -> dict:
    """Offline part: ``{"trusted": bool, "signature": "valid" / "invalid" /
    "not checked", "active": bool, "details": [...], "ingredients": [...]}``
    for DER *chains*; *claims* (aligned with *chains*) carry what the claim
    signature check needs, *roles* ("active" / "ingredient") which chain is
    the active manifest's. The verdict is the **active** manifest's alone
    ("trusted": a listed signer and no failed signature); the ingredients'
    signers (earlier manifests an edited file carries) are listed apart."""
    from cryptography import x509

    from core.watermark.model import excerpt

    try:
        anchors = x509.load_pem_x509_certificates(anchors_pem)
    except ValueError as exc:
        raise OnlineError(f"the trust anchors could not be read: {exc}") from None
    allowed_hashes = _allowed(allowed)
    claims = list(claims or [])
    now = now or datetime.now(timezone.utc)
    active_at = _active_index(len(chains), roles)
    details: list[str] = []
    ingredients: list[str] = []
    trusted = False
    signature_of_active = "not checked"
    for n, chain in enumerate(chains):
        is_active = n == active_at
        target = details if is_active else ingredients
        try:
            certs = [x509.load_der_x509_certificate(der) for der in chain]
        except ValueError as exc:
            target.append(excerpt(f"unreadable certificate: {exc}", 200))
            continue
        if not certs:
            continue
        leaf = certs[0]
        subject = excerpt(leaf.subject.rfc4514_string(), 200)
        claim = claims[n] if n < len(claims) and isinstance(claims[n], dict) else {}
        signature = verify_claim(leaf, claim) if claim else "not checked"
        digest = hashlib.sha256(chain[0]).hexdigest()
        anchor = None
        if digest in allowed_hashes:
            listed, why = True, "on the allow-list"
        else:
            anchor, problem = validate_chain(certs, anchors, now)
            listed = anchor is not None
            why = (f"chains to the trust anchor {excerpt(anchor.subject.rfc4514_string(), 200)}"
                   if listed else "not on the trust list" + (f" ({problem})" if problem else ""))
        # Expiry, the same for the signer and its issuers: not trusted, with
        # the reason (the time stamp that could show it was valid when the
        # claim was signed is not checked).
        expired = ""
        if listed and not all(_valid_at(c, now) for c in
                              (certs if anchor is not None else certs[:1]) + (
                                  [anchor] if anchor is not None else [])):
            listed = False
            expired = (", but a certificate of its chain is not valid now (the time stamp "
                       "that could show it was valid when signed is not checked)")
        sig_text = {"valid": "claim signature valid",
                    "invalid": "claim signature INVALID",
                    "not checked": "claim signature not checked"}[signature]
        target.append(f"{subject}: {why}{expired}; {sig_text}")
        if is_active:
            signature_of_active = signature
            trusted = listed and signature != "invalid"
    return {"trusted": trusted, "signature": signature_of_active,
            "active": active_at is not None and bool(details), "details": details,
            "ingredients": ingredients}


def _der():
    from cryptography.hazmat.primitives.serialization import Encoding

    return Encoding.DER


def check_c2pa_trust(report, fetcher=fetch, cancel=None) -> dict:
    """Fetch the lists and check *report*'s C2PA signer chains; the result
    is also appended to ``report.online``. Raises :class:`OnlineError`
    (also "cancelled" once *cancel* turns true: nothing is recorded)."""
    def get(url: str) -> bytes:
        if cancel is not None and cancel():
            raise OnlineError("cancelled")
        return fetcher(url, cancel=cancel) if fetcher is fetch else fetcher(url)

    chains_b64 = report.extras.get("c2pa_chains") or []
    if not chains_b64:
        raise OnlineError("the file's C2PA manifest carries no signer certificate")
    chains = [[base64.b64decode(c) for c in chain] for chain in chains_b64]
    anchors = get(ANCHORS_URL)
    allowed = get(ALLOWED_URL)
    verdict = check_chains(chains, anchors, allowed, report.extras.get("c2pa_claims") or [],
                           roles=report.extras.get("c2pa_roles") or None)
    if not verdict["active"]:
        head = ("the active manifest (the one that describes this file) carries no signer "
                "certificate: nothing to check")
    elif verdict["trusted"] and verdict["signature"] == "valid":
        head = ("active manifest: signer on the C2PA trust list and its signature valid - this "
                "does not show the file is genuine; " + NOT_CHECKED)
    elif verdict["trusted"]:
        head = ("active manifest: signer name only, not verified: the certificate named in the "
                "manifest is on the C2PA trust list, but its signature was not checked - this "
                "does not show the file is genuine")
    else:
        head = "active manifest: signer NOT on the C2PA trust list, or its signature invalid"
    tail = "; ".join(verdict["details"])
    if verdict["ingredients"]:
        tail += ("; " if tail else "") + (
            "ingredients (earlier manifests carried along; they do not vouch for this file): "
            + "; ".join(verdict["ingredients"]))
    result = {
        "check": "c2pa-trust",
        "host": HOST,
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        # Trusted only with a checked signature; a listed signer whose
        # signature was not checked is "signer_listed" (the headline says so).
        "trusted": verdict["trusted"] and verdict["signature"] == "valid",
        "signer_listed": verdict["trusted"],
        "signature": verdict["signature"],
        "result": head + ("; " + tail if tail else ""),
    }
    if cancel is not None and cancel():
        raise OnlineError("cancelled")
    report.online.append(result)
    return result
