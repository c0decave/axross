"""C2PA Content Credentials: a small JUMBF + CBOR reader, detection only.

Why not the official c2pa-python bindings: they are a large native
library (Rust, with its own TLS / HTTP stack for remote manifests and
OCSP) for what is here a read of a few boxes; axross only reports what a
manifest *says* and leaves validation to an explicit online check
(core.watermark.online). This reader:

* walks JUMBF boxes (ISO/IEC 19566-5) - bounded depth, count and size;
* decodes CBOR (RFC 8949) - bounded depth and item count, no tags but
  18 (COSE_Sign1) and 24 (embedded CBOR) interpreted;
* reads the claim (generator, title, format), the assertions (actions with
  their digitalSourceType, CreativeWork authors, identity assertions,
  ingredients) and the signer's certificate chain (COSE ``x5chain``).

Where the manifest store sits in each container is :func:`from_jpeg_app11`,
:func:`from_isobmff_uuid` and the format readers in core.watermark.images,
media and pdf. Nothing here is validated: not the signature, not the hash
bindings, not the trust of the certificate.
"""

from __future__ import annotations

import base64
import json
import struct

from core.watermark import model as M
from core.watermark import textscan as T

#: The UUID of a C2PA manifest store superbox ("c2pa" + the ISO suffix).
STORE_UUID = bytes.fromhex("6332706100110010800000aa00389b71")
#: The UUID of an ISOBMFF ``uuid`` box carrying a C2PA manifest.
ISOBMFF_UUID = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")
#: The UUID of the XMP ``uuid`` box in ISOBMFF.
XMP_UUID = bytes.fromhex("be7acfcb97a942e89c71999491e3afac")

MAX_DEPTH = 16
MAX_BOXES = 5000
MAX_CBOR_ITEMS = 200_000
MAX_CBOR_DEPTH = 48
MAX_STORE = 64 * 1024**2


class C2paError(ValueError):
    pass


# -- JUMBF ---------------------------------------------------------------------


class Box:
    __slots__ = ("kind", "data", "offset", "children", "label", "uuid")

    def __init__(self, kind: bytes, data: bytes, offset: int) -> None:
        self.kind, self.data, self.offset = kind, data, offset
        self.children: list[Box] = []
        self.label = ""
        self.uuid = b""


def _boxes(data: bytes, start: int, end: int, base: int, depth: int, budget: list) -> list[Box]:
    out = []
    pos = start
    while pos + 8 <= end:
        budget[0] += 1
        if budget[0] > MAX_BOXES:
            raise C2paError("too many JUMBF boxes")
        size, kind = struct.unpack(">I4s", data[pos:pos + 8])
        head = 8
        if size == 1:
            if pos + 16 > end:
                break
            size = struct.unpack(">Q", data[pos + 8:pos + 16])[0]
            head = 16
        elif size == 0:
            size = end - pos
        if size < head or pos + size > end:
            raise C2paError(f"JUMBF box {kind!r} at {base + pos} runs past its parent")
        kind = bytes(kind)
        # A superbox keeps no copy of its body (its children are read from
        # the one buffer): 16 levels of 64 MiB were 1 GiB of copies.
        box = Box(kind, b"" if kind == b"jumb" else bytes(data[pos + head:pos + size]),
                  base + pos)
        if kind == b"jumb":
            if depth >= MAX_DEPTH:
                raise C2paError("JUMBF nested too deep")
            box.children = _boxes(data, pos + head, pos + size, base, depth + 1, budget)
            if box.children and box.children[0].kind == b"jumd":
                _description(box, box.children[0].data)
        out.append(box)
        pos += size
    return out


def _description(box: Box, d: bytes) -> None:
    if len(d) < 17:
        return
    box.uuid = d[:16]
    toggles = d[16]
    if toggles & 0x02:
        end = d.find(b"\x00", 17)
        if end > 0:
            box.label = d[17:end].decode("utf-8", errors="replace")


def parse_jumbf(data: bytes, base: int = 0) -> list[Box]:
    """The top-level boxes of *data* (a JUMBF byte string)."""
    if len(data) > MAX_STORE:
        raise C2paError(f"manifest store too large ({len(data)} bytes)")
    return _boxes(memoryview(data), 0, len(data), base, 0, [0])


def _content(box: Box, kind: bytes) -> bytes | None:
    for child in box.children[1:]:
        if child.kind == kind:
            return child.data
    return None


def _child(box: Box, prefix: str) -> list[Box]:
    return [c for c in box.children if c.kind == b"jumb" and c.label.startswith(prefix)]


# -- CBOR ----------------------------------------------------------------------


class Tagged:
    __slots__ = ("tag", "value")

    def __init__(self, tag: int, value) -> None:
        self.tag, self.value = tag, value


class _Cbor:
    def __init__(self, data: bytes) -> None:
        self.data, self.pos, self.items = data, 0, 0

    def _take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise C2paError("CBOR runs past its end")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def _arg(self, info: int) -> int | None:
        if info < 24:
            return info
        if info == 24:
            return self._take(1)[0]
        if info == 25:
            return struct.unpack(">H", self._take(2))[0]
        if info == 26:
            return struct.unpack(">I", self._take(4))[0]
        if info == 27:
            return struct.unpack(">Q", self._take(8))[0]
        if info == 31:
            return None  # indefinite length
        raise C2paError("malformed CBOR")

    def item(self, depth: int = 0):
        self.items += 1
        if self.items > MAX_CBOR_ITEMS or depth > MAX_CBOR_DEPTH:
            raise C2paError("CBOR too large or too deep")
        first = self._take(1)[0]
        major, info = first >> 5, first & 0x1F
        if major == 7:
            if info == 20:
                return False
            if info == 21:
                return True
            if info in (22, 23):
                return None
            if info == 25:
                return _half(self._take(2))
            if info == 26:
                return struct.unpack(">f", self._take(4))[0]
            if info == 27:
                return struct.unpack(">d", self._take(8))[0]
            if info == 31:
                return _BREAK
            return None
        arg = self._arg(info)
        if arg is None and major in (0, 1, 6):
            raise C2paError("malformed CBOR (an indefinite number)")
        if major == 0:
            return arg
        if major == 1:
            return -1 - arg
        if major in (2, 3):
            if arg is None:
                parts = []
                while True:
                    part = self.item(depth + 1)
                    if part is _BREAK:
                        break
                    parts.append(part if isinstance(part, (bytes, str)) else b"")
                raw = b"".join(p if isinstance(p, bytes) else p.encode() for p in parts)
            else:
                raw = self._take(arg)
            return raw if major == 2 else raw.decode("utf-8", errors="replace")
        if major == 4:
            out = []
            while arg is None or len(out) < arg:
                value = self.item(depth + 1)
                if value is _BREAK:
                    if arg is None:
                        break
                    raise C2paError("malformed CBOR")
                out.append(value)
            return out
        if major == 5:
            out = {}
            n = 0
            while arg is None or n < arg:
                key = self.item(depth + 1)
                if key is _BREAK:
                    if arg is None:
                        break
                    raise C2paError("malformed CBOR")
                value = self.item(depth + 1)
                if isinstance(key, (list, dict, Tagged)):
                    key = repr(type(key))
                out[key] = value
                n += 1
            return out
        if major == 6:
            return Tagged(arg, self.item(depth + 1))
        raise C2paError("malformed CBOR")


_BREAK = object()


def _half(raw: bytes) -> float:
    h = struct.unpack(">H", raw)[0]
    exp, frac = (h >> 10) & 0x1F, h & 0x3FF
    sign = -1.0 if h & 0x8000 else 1.0
    if exp == 0:
        return sign * frac * 2.0 ** -24
    if exp == 31:
        return sign * float("inf") if frac == 0 else float("nan")
    return sign * (1 + frac / 1024) * 2.0 ** (exp - 15)


def cbor_loads(data: bytes):
    return _Cbor(data).item()


def _untag(value):
    while isinstance(value, Tagged):
        value = value.value
    return value


# -- reading a manifest store -------------------------------------------------------


def _assertion_value(box: Box):
    raw = _content(box, b"cbor")
    if raw is not None:
        return _untag(cbor_loads(raw))
    raw = _content(box, b"json")
    if raw is not None and len(raw) <= 4 * 1024**2:
        try:
            return json.loads(raw.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError):
            return None
    return None


def _plain(value, depth: int = 0):
    """*value* with only JSON types: map keys as text, bytes as hex (a bytes
    key made json.dumps raise TypeError)."""
    if depth > 8:
        return "…"
    value = _untag(value)
    if isinstance(value, dict):
        return {str(k)[:200]: _plain(v, depth + 1) for k, v in list(value.items())[:200]}
    if isinstance(value, list):
        return [_plain(v, depth + 1) for v in value[:200]]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value[:64]).hex()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)[:200]


def _text(value, limit: int = 200) -> str:
    if isinstance(value, (str, bytes)):
        return M.excerpt(value, limit)
    try:
        return M.excerpt(json.dumps(_plain(value))[:2000], limit)
    except (TypeError, ValueError, OverflowError):
        return M.excerpt(repr(type(value)), limit)


def _cose_parts(sign_value) -> dict | None:
    """The protected header (bytes) and the signature of a COSE_Sign1."""
    value = _untag(sign_value)
    if not isinstance(value, list) or len(value) < 4:
        return None
    protected, signature = value[0], value[3]
    if not isinstance(protected, bytes) or not isinstance(signature, bytes) \
            or len(protected) > 256 * 1024 or len(signature) > 16 * 1024:
        return None
    return {"protected": protected, "signature": signature}


def _certs_of(sign_value) -> list[bytes]:
    value = _untag(sign_value)
    if not isinstance(value, list) or len(value) < 4:
        return []
    headers = []
    if isinstance(value[0], bytes) and value[0]:
        try:
            headers.append(_untag(cbor_loads(value[0])))
        except C2paError:
            pass
    headers.append(value[1])
    for h in headers:
        if not isinstance(h, dict):
            continue
        chain = h.get(33, h.get("x5chain"))
        if isinstance(chain, bytes):
            return [chain]
        if isinstance(chain, list):
            return [c for c in chain if isinstance(c, bytes)][:8]
    return []


def cert_summary(der: bytes) -> dict:
    """Subject, issuer, validity and SHA-256 of a DER certificate (read,
    not validated)."""
    import hashlib

    out = {"sha256": hashlib.sha256(der).hexdigest()}
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
        out["subject"] = M.excerpt(cert.subject.rfc4514_string(), 300)
        out["issuer"] = M.excerpt(cert.issuer.rfc4514_string(), 300)
        before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
        after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        out["not_before"] = before.isoformat()
        out["not_after"] = after.isoformat()
    except Exception as exc:  # noqa: BLE001 - a broken certificate is reported as such
        out["error"] = M.excerpt(f"unreadable certificate: {exc}", 200)
    return out


def _manifest(box: Box) -> dict:
    info: dict = {"label": M.excerpt(box.label, 200), "actions": [], "authors": [],
                  "identities": [], "ingredients": 0, "assertions": []}
    claim_box = next(iter(_child(box, "c2pa.claim")), None)
    if claim_box is not None:
        raw_claim = _content(claim_box, b"cbor")
        if raw_claim is not None and len(raw_claim) <= 1024 * 1024:
            info["claim_bytes"] = raw_claim
        claim = _assertion_value(claim_box)
        if isinstance(claim, dict):
            gen = claim.get("claim_generator")
            gen_info = claim.get("claim_generator_info")
            if isinstance(gen_info, dict):
                gen_info = [gen_info]
            if not gen and isinstance(gen_info, list):
                gen = " ".join(
                    f"{g.get('name', '')} {g.get('version', '')}".strip()
                    for g in gen_info if isinstance(g, dict))
            info["generator"] = _text(gen or "")
            info["title"] = _text(claim.get("dc:title", ""))
            info["format"] = _text(claim.get("dc:format", ""))
            info["instance_id"] = _text(claim.get("instanceID", ""))
            info["alg"] = _text(claim.get("alg", ""))
    for store in _child(box, "c2pa.assertions"):
        for assertion in store.children[1:]:
            if assertion.kind != b"jumb":
                continue
            label = assertion.label
            info["assertions"].append(M.excerpt(label, 80))
            if len(info["assertions"]) > 200:
                break
            base = label.split(".v")[0] if label.startswith("c2pa.actions") else label
            if base.startswith("c2pa.ingredient"):
                info["ingredients"] += 1
                continue
            if base not in ("c2pa.actions", "stds.schema-org.CreativeWork", "cawg.identity",
                            "c2pa.training-mining", "cawg.training-mining"):
                continue
            try:
                value = _assertion_value(assertion)
            except C2paError:
                continue
            actions = value.get("actions") if isinstance(value, dict) else None
            if base == "c2pa.actions" and isinstance(actions, list):
                for act in actions[:100]:
                    if isinstance(act, dict):
                        agent = act.get("softwareAgent")
                        if isinstance(agent, dict):
                            agent = agent.get("name", "")
                        info["actions"].append({
                            "action": _text(act.get("action", ""), 80),
                            "digitalSourceType": _text(act.get("digitalSourceType", ""), 160),
                            "softwareAgent": _text(agent or "", 120),
                        })
            elif base == "stds.schema-org.CreativeWork" and isinstance(value, dict):
                authors = value.get("author") or []
                if isinstance(authors, dict):
                    authors = [authors]
                for a in authors[:20] if isinstance(authors, list) else []:
                    if isinstance(a, dict):
                        info["authors"].append(_text(a.get("name") or a.get("@id") or a, 120))
            elif base == "cawg.identity":
                info["identities"].append(_text(value if value is not None else label, 160))
    signature = next(iter(_child(box, "c2pa.signature")), None)
    if signature is not None:
        raw = _content(signature, b"cbor")
        if raw is not None:
            try:
                sign1 = cbor_loads(raw)
                info["chain"] = _certs_of(sign1)
                cose = _cose_parts(sign1)
                if cose is not None and "claim_bytes" in info:
                    info["cose"] = {**cose, "claim": info["claim_bytes"]}
            except C2paError:
                info["chain"] = []
            if info["chain"]:
                info["signer"] = cert_summary(info["chain"][0])
    return info


def read_store(data: bytes, base: int = 0) -> dict | None:
    """A summary of the manifest store in *data* (JUMBF), None when *data*
    holds none. Raises :class:`C2paError` for a damaged store - for any
    shape the reader did not expect, too (never a TypeError & co.)."""
    try:
        return _read_store(data, base)
    except C2paError:
        raise
    except (TypeError, KeyError, IndexError, AttributeError, ValueError, OverflowError,
            RecursionError, struct.error, UnicodeError) as exc:
        raise C2paError(f"unexpected manifest content ({type(exc).__name__})") from None


def _read_store(data: bytes, base: int = 0) -> dict | None:
    boxes = parse_jumbf(data, base)
    store = next((b for b in boxes if b.kind == b"jumb"
                  and (b.uuid == STORE_UUID or b.label == "c2pa")), None)
    if store is None:
        return None
    manifests = [_manifest(m) for m in store.children[1:] if m.kind == b"jumb"][:50]
    return {"offset": store.offset, "manifests": manifests}


def findings(summary: dict, where: dict, detector: str, report: M.FileReport) -> None:
    """Add the findings of a :func:`read_store` summary to *report*."""
    manifests = summary.get("manifests") or []
    active = manifests[-1] if manifests else {}
    signer = active.get("signer") or {}
    parts = []
    if active.get("generator"):
        parts.append(f"generator: {active['generator']}")
    if active.get("title"):
        parts.append(f"title: {active['title']}")
    if signer.get("subject"):
        parts.append(f"signed by: {signer['subject']}")
    loc = {**where, "offset": summary.get("offset", 0)}
    report.add(M.Finding(
        M.PROVENANCE, "c2pa.manifest_store",
        f"C2PA Content Credentials ({len(manifests)} manifest(s), not validated)",
        severity=M.MEDIUM, confidence=1.0, evidence="; ".join(parts) or "manifest store present",
        location=loc, removable=True, detector=detector))
    seen = set()
    for manifest in manifests:
        for act in manifest.get("actions", []):
            source = T.digital_source(act.get("digitalSourceType", ""))
            if source is None or source[1] == M.INFO:
                continue
            key = (act.get("action"), act.get("digitalSourceType"))
            if key in seen:
                continue
            seen.add(key)
            report.add(M.Finding(
                M.PROVENANCE, "c2pa.ai_source",
                f"C2PA action says: {source[0]}",
                severity=source[1], confidence=0.95,
                evidence=f"{act.get('action')} {act.get('digitalSourceType')} "
                f"{act.get('softwareAgent', '')}".strip(),
                location=loc, removable=True, detector=detector))
        for author in manifest.get("authors", []):
            report.add(M.Finding(
                M.TRACKING, "c2pa.author", "Author named in the C2PA manifest",
                severity=M.MEDIUM, confidence=0.9, evidence=author, location=loc,
                removable=True, detector=detector))
        for identity in manifest.get("identities", []):
            report.add(M.Finding(
                M.TRACKING, "c2pa.identity", "Identity assertion in the C2PA manifest",
                severity=M.MEDIUM, confidence=0.9, evidence=identity, location=loc,
                removable=True, detector=detector))
        if manifest.get("signer"):
            s = manifest["signer"]
            report.add(M.Finding(
                M.PROVENANCE, "c2pa.signer", "C2PA signer certificate (read, not validated)",
                severity=M.INFO, confidence=1.0,
                evidence=f"subject: {s.get('subject', '?')}; issuer: {s.get('issuer', '?')}; "
                f"valid {s.get('not_before', '?')} – {s.get('not_after', '?')}",
                location=loc, removable=True, detector=detector))
    # The active manifest is the last one; the others are ingredients (an
    # edited file keeps its original's manifest). The active one is always
    # kept when there are more than 8.
    signed = [m for m in manifests if m.get("chain")][-8:]
    chains = [[base64.b64encode(c).decode() for c in m.get("chain", []) if len(c) <= 49152]
              for m in signed]
    if manifests and not manifests[-1].get("chain"):
        report.extras["c2pa_active_unsigned"] = True
    if chains:
        room = 8 - len(report.extras.get("c2pa_chains", []))

        def last(items: list) -> list:  # the active manifest is the last: kept
            return items[len(items) - room:] if room > 0 else []

        report.extras.setdefault("c2pa_chains", []).extend(last(chains))
        report.extras.setdefault("c2pa_roles", []).extend(
            last(["active" if m is manifests[-1] else "ingredient" for m in signed]))
        # What the online check needs to verify the claim's signature,
        # aligned with the chains (an empty entry: not available).
        report.extras.setdefault("c2pa_claims", []).extend(
            last([{k: base64.b64encode(v).decode() for k, v in (m.get("cose") or {}).items()}
                  for m in signed]))


# -- where the store sits --------------------------------------------------------------


def from_jpeg_app11(segments: list[bytes]) -> bytes:
    """The JUMBF bytes of a JPEG's APP11 ``JP`` segments (payloads after
    the marker and length), joined in packet order per box instance."""
    boxes: dict[int, list[tuple[int, bytes]]] = {}
    for seg in segments:
        if len(seg) < 16 or seg[:2] != b"JP":
            continue
        instance = struct.unpack(">H", seg[2:4])[0]
        seq = struct.unpack(">I", seg[4:8])[0]
        boxes.setdefault(instance, []).append((seq, seg[8:]))
    out = b""
    for _instance, packets in sorted(boxes.items()):
        packets.sort(key=lambda p: p[0])
        joined = bytearray()
        for n, (_seq, body) in enumerate(packets):
            joined += body if n == 0 else body[8:]
            if len(joined) > MAX_STORE:
                raise C2paError("manifest store too large")
        if b"c2pa" in joined[:64]:
            out += bytes(joined)
    return out


def from_isobmff_uuid(payload: bytes) -> bytes | None:
    """The JUMBF of a C2PA ``uuid`` box *payload* (after the 16-byte UUID)."""
    if len(payload) < 5:
        return None
    pos = 4  # version and flags
    end = payload.find(b"\x00", pos)
    if end < 0:
        return None
    purpose = payload[pos:end]
    pos = end + 1
    if purpose == b"manifest":
        pos += 8  # offset of the first auxiliary uuid box
    elif purpose != b"original":
        return None
    return payload[pos:]


def scan_raw(data: bytes, base: int = 0) -> list[int]:
    """Offsets of what looks like a C2PA ``jumd`` description (a sidecar,
    an unknown container) in *data*."""
    out = []
    pos = data.find(b"jumd")
    while pos >= 0 and len(out) < 20:
        if data[pos + 4:pos + 20] == STORE_UUID:
            out.append(base + pos - 4)
        pos = data.find(b"jumd", pos + 4)
    return out
