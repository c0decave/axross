"""The weak Ed25519 keys (0.15.189, the release spec, R6).

With a public key that is a point of small order, or a non-canonical
encoding of one, anyone forges a signature without the private key: ``R`` a
small-order point, ``S`` = 0. OpenSSL - and so Python's ``cryptography`` -
accepts such forgeries, and core.ed25519_pure's cofactorless check accepted
some of them too. Every verifier of axross now skips such a key when it
loads the pins and refuses it again when it verifies:

- core.ed25519_pure (``weak_key``, ``verify``) - axross-markdown's own
  verifier, exported with it;
- core.self_update (``_public_keys``, ``verify_signature``, the updater's
  ``_signed_sums``: the release's SHA256SUMS.sig) and core.packs on top of it;
- core.messages_companion_update (``verify_sums``: COMPANION_RELEASE_KEYS);
- core.markdown_update (``_keys``, ``verify_signature``, ``signed_sums``);
- the signers: scripts/sign_release.py, the axross-markdown repository's
  scripts/sign_release.py, scripts/export_standalone.py and
  scripts/assemble_release.py refuse a tree that pins one;
- core.mail_dns: a DKIM key that is weak is a permerror, never a pass.

The vectors are the release spec's (tests/data/release-spec/vectors.json, a
byte-identical copy of the spec's vectors.json, pinned by its SHA-256).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402

import assemble_release as AR  # noqa: E402
import sign_release  # noqa: E402
from core import ed25519_pure as ED  # noqa: E402
from core import mail_dns as D  # noqa: E402
from core import markdown_update as MU  # noqa: E402
from core import messages_companion as MC  # noqa: E402
from core import messages_companion_update as CU  # noqa: E402
from core import packs as P  # noqa: E402
from core import self_update as SU  # noqa: E402
from core.mail_message import parse_eml  # noqa: E402

VECTORS = ROOT / "tests" / "data" / "release-spec" / "vectors.json"
#: SHA-256 of the release spec's vectors.json: the copy is that file.
VECTORS_SHA256 = "bbec6afb258ef32e77fb5dfdebcbcdc82d764937e61c572147793d650705327d"

#: The reviewed list, as amp 0.17.3 and buddy 0.2.1 hold it: the 8 small-order points (canonical
#: encodings) and the 6 non-canonical encodings of small-order points.
FOURTEEN = (
    # small order, canonical
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    # non-canonical
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
)
WEAK = tuple(bytes.fromhex(h) for h in FOURTEEN)
#: A forged signature for any weak key: R one of the fourteen, S = 0 (each R in turn below).
FORGED = tuple(r + bytes(32) for r in WEAK)
SUMS = (f"{SU.RELEASE_LINE_PREFIX}9.9.9\n"
        f"{'0' * 64}  axross-9.9.9-linux-x86_64\n").encode()


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _vectors() -> dict:
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def _key(vectors: dict, name: str) -> bytes:
    return base64.b64decode(vectors["keys"][name])


def _weak_cases():
    """The release spec's forgeries: (id, key names, sums, sig, expect)."""
    vectors = _vectors()
    cases = [c for c in vectors["sums_cases"] if c["id"].startswith(("sig-weak-", "sig-zero-"))]
    assert len(cases) >= 25
    return [(c["id"], c["keys"], base64.b64decode(c["sums"]), base64.b64decode(c["sig"]), c["expect"])
            for c in cases]


def _openssl_accepts(key: bytes, data: bytes, sig: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(sig, data)
    except (InvalidSignature, ValueError):
        return False
    return True


# -- the copy of the vectors ----------------------------------------------------------------------------------


def test_edge_the_vectors_are_the_release_spec_s_byte_for_byte():
    """The copy is pinned by its SHA-256: an edit, a line-end conversion or another version of the spec's
    vectors fails here."""
    assert hashlib.sha256(VECTORS.read_bytes()).hexdigest() == VECTORS_SHA256


def test_edge_the_fourteen_are_every_vector_weak_key_and_the_spec_s_list():
    vectors = _vectors()
    named = {name: _key(vectors, name) for name in vectors["keys"]}
    weak = {name for name in named if name == "zero" or name.startswith("weak-")}
    # every weak key of the vectors that is a small-order point (canonical or not) is one of the fourteen;
    # the one that is not (y = 2^255 - 1, non-canonical but of large order) is weak all the same
    assert {n for n in weak if named[n] not in WEAK} == {"weak-noncanon-max"}
    assert set(ED.SMALL_ORDER) <= set(WEAK) and len(set(WEAK)) == 14
    # SPEC.md lists the five encodings with the sign bit cleared (the libsodium list)
    assert {k.hex()[:8] for k in ED.SMALL_ORDER} == {"00000000", "01000000", "ecffffff", "26e8958f", "c7176a70"}


# -- core.ed25519_pure: weak_key and verify -------------------------------------------------------------------


def test_sad_every_weak_encoding_is_weak_and_the_real_and_test_keys_are_not():
    for key in WEAK:
        assert ED.weak_key(key), key.hex()
    vectors = _vectors()
    for name in vectors["keys"]:
        assert ED.weak_key(_key(vectors, name)) == (name == "zero" or name.startswith("weak-")), name
    # every y >= p, either sign bit
    for low in range(0xED, 0x100):
        for top in (0x7F, 0xFF):
            assert ED.weak_key(bytes([low]) + b"\xff" * 30 + bytes([top]))
    # y = p - 20, not of small order: usable
    assert not ED.weak_key(b"\xd9" + b"\xff" * 30 + b"\x7f")
    # not 32 bytes, not bytes
    for odd in (b"", bytes(31), bytes(33), None, "a" * 32):
        assert ED.weak_key(odd)
    for pinned in SU.TRUSTED_KEYS + MU.TRUSTED_KEYS + MC.COMPANION_RELEASE_KEYS:
        assert not ED.weak_key(base64.b64decode(pinned)), pinned


def test_sad_ed25519_pure_refuses_every_forgery_for_every_weak_key():
    """Before: the pure verifier accepted R = small-order, S = 0 for several weak keys - the test
    proves it still would without the weak-key check (a forgery it refuses on its own forges
    nothing)."""
    fooled = 0
    for key in WEAK:
        for sig in FORGED:
            assert not ED.verify(key, SUMS, sig), key.hex()
            point_a, point_r = ED._decompress(key), ED._decompress(sig[:32])
            if point_a is not None and point_r is not None:
                k = ED._hash_int(sig[:32], key, SUMS) % ED.L
                fooled += ED._equal(ED._mul(0, ED._G), ED._add(point_r, ED._mul(k, point_a)))
    assert fooled, "no forgery would have verified: the test forges nothing real"
    for case_id, names, sums, sig, _expect in _weak_cases():
        vectors = _vectors()
        for name in names:
            key = _key(vectors, name)
            if ED.weak_key(key):
                assert not ED.verify(key, sums, sig), case_id


def test_happy_ed25519_pure_still_verifies_the_rfc_8032_cases():
    for case in _vectors()["ed25519_cases"]:
        got = ED.verify(bytes.fromhex(case["public"]), bytes.fromhex(case["msg"]), bytes.fromhex(case["sig"]))
        assert got == case["valid"], case


# -- core.self_update: loading the pins, verifying, the updater ----------------------------------------------


def test_sad_self_update_loads_no_weak_pin():
    for key in WEAK:
        assert SU._public_keys((b64(key),)) == [], key.hex()
    vectors = _vectors()
    test = b64(_key(vectors, "test"))
    assert len(SU._public_keys(tuple(b64(k) for k in WEAK) + (test,))) == 1


def test_happy_the_real_pins_load_and_are_no_test_key():
    vectors = _vectors()
    test_keys = {b64(_key(vectors, name)) for name in ("test", "other")}
    for keys in (SU.TRUSTED_KEYS, sign_release.FIELD_KEYS, MC.COMPANION_RELEASE_KEYS):
        assert keys and len(SU._public_keys(keys)) == len(keys)
        assert not set(keys) & test_keys
    assert len(MU._keys(MU.TRUSTED_KEYS)) == len(MU.TRUSTED_KEYS) and not set(MU.TRUSTED_KEYS) & test_keys
    assert sign_release.weak_pins(SU.TRUSTED_KEYS + sign_release.FIELD_KEYS + MC.COMPANION_RELEASE_KEYS
                                  + MU.TRUSTED_KEYS) == []
    assert AR.companion_key_problem() == ""


@pytest.mark.parametrize("case", _weak_cases(), ids=lambda c: c[0])
def test_sad_the_vectors_forgeries_are_refused_by_every_verifier(case, monkeypatch):
    case_id, names, sums, sig, expect = case
    vectors = _vectors()
    keys = tuple(b64(_key(vectors, name)) for name in names)
    if expect == "ok":  # (the zero key beside the real key that signed: skipped, the signature verifies)
        SU.verify_signature(sums, sig, keys=keys)
        MU.verify_signature(sums, sig, keys)
        return
    message = "no usable release key" if expect == "no-usable-key" else "not signed"
    with pytest.raises(SU.SignatureError, match=message):
        SU.verify_signature(sums, sig, keys=keys)
    # the default pins (TRUSTED_KEYS), as the updater calls it
    monkeypatch.setattr(SU, "TRUSTED_KEYS", keys)
    with pytest.raises(SU.SignatureError, match=message):
        SU.verify_signature(sums, sig)
    # the companion's keys (COMPANION_RELEASE_KEYS)
    monkeypatch.setattr(MC, "COMPANION_RELEASE_KEYS", keys)
    with pytest.raises(CU.CompanionUpdateError):
        CU.verify_sums(sums, sig)
    with pytest.raises(CU.CompanionUpdateError):
        CU.verify_sums(sums, sig, keys)
    # axross-markdown's
    monkeypatch.setattr(MU, "TRUSTED_KEYS", keys)
    with pytest.raises(MU.SignatureError, match="no usable" if expect == "no-usable-key" else "is not signed"):
        MU.verify_signature(sums, sig)
    # and OpenSSL would have taken the forgery for the weak key alone (most of them: the test forges for real)
    if expect == "no-usable-key":
        assert _openssl_accepts(_key(vectors, names[0]), sums, sig) or names[0] == "weak-noncanon-max"


def test_sad_a_forgery_for_each_of_the_fourteen_is_refused_alone_and_beside_a_real_key(monkeypatch):
    vectors = _vectors()
    real = b64(_key(vectors, "test"))
    openssl_fooled = 0
    for key in WEAK:
        for sig in FORGED:
            openssl_fooled += _openssl_accepts(key, SUMS, sig)
            for keys, message in (((b64(key),), "no usable"), ((b64(key), real), "not signed")):
                with pytest.raises(SU.SignatureError, match=message):
                    SU.verify_signature(SUMS, sig, keys=keys)
                with pytest.raises(CU.CompanionUpdateError):
                    CU.verify_sums(SUMS, sig, keys)
                with pytest.raises(MU.SignatureError):
                    MU.verify_signature(SUMS, sig, keys)
    assert openssl_fooled, "OpenSSL refused every forgery: the test forges nothing real"


def test_sad_with_only_weak_companion_pins_nothing_is_asked_or_trusted(monkeypatch):
    """Review of 0.15.189, L4: the companion update check counts the usable pins, not the raw ones - with
    only weak pins the daily check is not allowed, a check asks GitHub nothing, the cache trusts nothing."""
    asked = []

    def opener_fails(*args, **kwargs):
        asked.append(args)
        raise AssertionError("GitHub was asked")

    monkeypatch.setattr(SU, "start_check_allowed", lambda environ=None: (True, ""))  # (the pins decide alone)
    for key in WEAK:
        monkeypatch.setattr(MC, "COMPANION_RELEASE_KEYS", (b64(key), b64(WEAK[0])))
        assert CU.release_keys() and not CU.has_usable_key()
        allowed, why = CU.auto_check_allowed(environ={}, now=0.0)
        assert allowed is False and "no usable companion release key" in why
        assert CU.cached_releases() == []
        with pytest.raises(CU.CompanionUpdateError, match="pins no companion release key"):
            CU.check(opener=types.SimpleNamespace(open=opener_fails))
    assert asked == []
    monkeypatch.undo()
    assert CU.has_usable_key()


class _Assets:
    def __init__(self, files: dict):
        self.files = files

    def fetch(self, url, *args, **kwargs):
        return self.files[url]


def test_sad_the_updater_refuses_a_forged_sha256sums_sig_for_a_weak_pin(monkeypatch):
    """core.self_update._signed_sums (the self-update) and core.packs (the packs) fetch SHA256SUMS and
    SHA256SUMS.sig and verify with TRUSTED_KEYS: a weak pin verifies nothing."""
    base = "https://github.com/c0decave/axross/releases/download/v9.9.9/"
    for key in WEAK:
        sig = WEAK[0] + bytes(32)
        files = _Assets({base + SU.SUMS_NAME: SUMS, base + SU.SIG_NAME: sig})
        release = SU.Release("9.9.9", "v9.9.9", "", "", (
            SU.Asset(SU.SUMS_NAME, base + SU.SUMS_NAME, len(SUMS)),
            SU.Asset(SU.SIG_NAME, base + SU.SIG_NAME, len(sig))))
        monkeypatch.setattr(SU, "TRUSTED_KEYS", (b64(key),))
        monkeypatch.setattr(SU, "fetch", files.fetch)
        with pytest.raises(SU.SignatureError, match="no usable release key"):
            SU._signed_sums(release, opener=None)
        with pytest.raises(SU.SignatureError, match="no usable release key"):
            P.signed_manifest(release, lambda url, size: files.files[url])


def test_sad_the_markdown_updater_refuses_a_forged_sha256sums_sig_for_a_weak_pin(monkeypatch):
    base = "https://github.com/c0decave/axross-markdown/releases/download/v9.9.9/"
    sums = f"{'0' * 64}  axross-markdown-9.9.9-linux-x86_64\n".encode()
    for key in WEAK:
        for r in WEAK:
            sig = r + bytes(32)
            files = {base + MU.SUMS_NAME: sums, base + MU.SIG_NAME: sig}
            release = MU.Release("9.9.9", "v9.9.9", {
                MU.SUMS_NAME: MU.Asset(MU.SUMS_NAME, base + MU.SUMS_NAME, len(sums)),
                MU.SIG_NAME: MU.Asset(MU.SIG_NAME, base + MU.SIG_NAME, len(sig))})
            monkeypatch.setattr(MU, "TRUSTED_KEYS", (b64(key),))
            monkeypatch.setattr(MU, "fetch", lambda url, fetcher, size, **kw: files[url])
            with pytest.raises(MU.SignatureError, match="no usable release key"):
                MU.signed_sums(release, None)
        assert MU._keys((b64(key),)) == []


# -- the signers: a tree that pins a weak key is refused ------------------------------------------------------


def test_sad_sign_release_refuses_a_tree_that_pins_a_weak_key(monkeypatch, tmp_path):
    for key in WEAK:
        assert sign_release.weak_pins((b64(key),)) == [b64(key)]
        monkeypatch.setattr(SU, "TRUSTED_KEYS", SU.TRUSTED_KEYS + (b64(key),))
        with pytest.raises(sign_release.Refused, match="weak or malformed"):
            sign_release.sign_release(tmp_path / "never-read.pem", tmp_path / "SHA256SUMS")
        monkeypatch.undo()
    assert sign_release.weak_pins(("not base64!",)) == ["not base64!"]


def test_sad_assemble_release_refuses_a_weak_companion_pin(monkeypatch):
    for key in WEAK:
        monkeypatch.setattr(MC, "COMPANION_RELEASE_KEYS", (b64(key),))
        assert "no usable Ed25519 public key" in AR.companion_key_problem()


def _markdown_signer():
    path = ROOT / "scripts" / "standalone_repo" / "axross-markdown" / "scripts" / "sign_release.py"
    module = types.ModuleType("markdown_sign_release")  # (read, not imported: no __pycache__ in the repo's files)
    module.__file__ = str(path)
    exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), module.__dict__)
    return module


def _pins_file(tmp_path: Path, keys) -> Path:
    path = tmp_path / "markdown_update.py"
    path.write_text("TRUSTED_KEYS: tuple[str, ...] = (\n" + "".join(f'    "{k}",\n' for k in keys) + ")\n",
                    encoding="utf-8")
    return path


def test_sad_the_markdown_signer_and_export_refuse_a_weak_pin(tmp_path):
    import export_standalone as export

    script = _markdown_signer()
    vectors = _vectors()
    for name in vectors["keys"]:  # its own copy of the check is ed25519_pure's
        key = _key(vectors, name)
        assert script.weak_key(key) == ED.weak_key(key), name
    for key in WEAK:
        assert script.weak_key(key)
        path = _pins_file(tmp_path, (MU.TRUSTED_KEYS[0], b64(key)))
        with pytest.raises(SystemExit, match="weak Ed25519 key"):
            script.pinned_keys(path)
        with pytest.raises(SystemExit, match="weak Ed25519 key"):
            export.release_keys(path)
    real = _pins_file(tmp_path, MU.TRUSTED_KEYS)
    assert script.pinned_keys(real) == [base64.b64decode(k) for k in MU.TRUSTED_KEYS]
    assert export.release_keys(real) == list(MU.TRUSTED_KEYS)


# -- core.mail_dns: a DKIM key that is weak ---------------------------------------------------------------------


def test_sad_a_weak_dkim_key_is_a_permerror_never_a_pass():
    fixture = ROOT / "tests" / "fixtures" / "mail" / "rfc8463-signed.eml"
    raw = fixture.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    head, sep, body = raw.partition(b"\r\n\r\n")
    # the ed25519 signature's b= (folded over two lines) replaced by a forgery: R = identity, S = 0
    forged = b64(WEAK[0] + bytes(32)).encode()
    head = re.sub(rb"(a=ed25519-sha256;.*?\bb=)[^;]*?(\r\n[^ \t])", lambda m: m.group(1) + forged + m.group(2),
                  head, count=1, flags=re.DOTALL)
    msg = parse_eml(head + sep + body)
    sig = next(s for s in msg.header_all("DKIM-Signature") if "a=ed25519-sha256" in s.replace(" ", ""))
    assert forged.decode() in re.sub(r"\s+", "", sig)
    for key in WEAK:
        record = {"brisbane._domainkey.football.example.com": f'"v=DKIM1; k=ed25519; p={b64(key)}"'}

        def lookup(name, rtype, record=record):
            return [record[name]] if rtype == "TXT" and name in record else []
        result, _domain, why = D.dkim_verify(msg.raw, sig, lookup)
        assert result == "permerror" and "weak" in why, (key.hex(), result, why)
    # a key of another length (an RSA key's DER under a=ed25519-sha256) is invalid, not weak
    for odd in (bytes(31), bytes(33), b"\x30\x82" + bytes(160)):
        record = {"brisbane._domainkey.football.example.com": f'"v=DKIM1; k=ed25519; p={b64(odd)}"'}
        result, _domain, why = D.dkim_verify(msg.raw, sig, lambda name, rtype, record=record:
                                             [record[name]] if rtype == "TXT" and name in record else [])
        assert result == "permerror" and "invalid" in why and "weak" not in why, why
