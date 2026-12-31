"""A certificate as a few report fields."""

from __future__ import annotations

import hashlib

from core.fetch_app.analyse.limits import clean


def describe(der: bytes) -> dict:
    """Subject, issuer, validity, algorithms and SHA-256 of the certificate
    *der*; ``{"error": ...}`` when it cannot be read."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    try:
        cert = x509.load_der_x509_certificate(der)
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            key_text = f"RSA {key.key_size}"
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key_text = f"EC {key.curve.name}"
        else:
            key_text = type(key).__name__
        try:
            sig_alg = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""
        except Exception:  # noqa: BLE001
            sig_alg = ""
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        subject = cert.subject.rfc4514_string()
        return {
            "sha256": hashlib.sha256(der).hexdigest(),
            "sha1": hashlib.sha1(der, usedforsecurity=False).hexdigest(),
            "subject": clean(subject, 300),
            "issuer": clean(cert.issuer.rfc4514_string(), 300),
            "serial": hex(cert.serial_number),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "key": key_text,
            "signature_hash": sig_alg,
            "self_signed": cert.issuer == cert.subject,
            "debug": "android debug" in subject.lower(),
        }
    except Exception as exc:  # noqa: BLE001 - hostile DER
        return {"sha256": hashlib.sha256(der).hexdigest(),
                "error": f"the certificate cannot be read ({type(exc).__name__})"}
