"""Synthetic fixtures of the Fetch app tests, made per run - no real app, no
real key, no download: binary XML manifests, DEX files, APKs signed with v1
(JAR), v2 and v3, signed F-Droid index files, IPA-like archives with
property lists, Mach-O headers and code signatures, a fake HTTPS opener and
hostile variants of all of them.
"""

from __future__ import annotations

import base64
import datetime
import email.message
import hashlib
import io
import json
import plistlib
import struct
import urllib.error
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from tests.apk_signing import TestSigner, make_signer, sign_zip


# ---------------------------------------------------------------- binary XML
def _pool_utf16(strings: list[str]) -> bytes:
    body = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(body))
        raw = s.encode("utf-16-le")
        body += struct.pack("<H", len(s)) + raw + b"\x00\x00"
    while len(body) % 4:
        body += b"\x00"
    header = 28
    offs = b"".join(struct.pack("<I", o) for o in offsets)
    strings_start = header + len(offs)
    size = strings_start + len(body)
    return struct.pack("<HHIIIIII", 1, header, size, len(strings), 0, 0, strings_start, 0) + offs + bytes(body)


def _pool_utf8(strings: list[str]) -> bytes:
    body = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(body))
        raw = s.encode("utf-8")
        body += bytes([len(s) & 0x7F, len(raw) & 0x7F]) + raw + b"\x00"
    while len(body) % 4:
        body += b"\x00"
    header = 28
    offs = b"".join(struct.pack("<I", o) for o in offsets)
    strings_start = header + len(offs)
    size = strings_start + len(body)
    return struct.pack("<HHIIIIII", 1, header, size, len(strings), 0, 0x100, strings_start, 0) + offs + bytes(body)


ATTR_IDS = {"name": 0x01010003, "exported": 0x01010010, "versionCode": 0x0101021B,
            "versionName": 0x0101021C, "minSdkVersion": 0x0101020C, "targetSdkVersion": 0x01010270,
            "debuggable": 0x0101000F, "allowBackup": 0x01010280, "usesCleartextTraffic": 0x010104EC,
            "permission": 0x01010006, "scheme": 0x01010027, "host": 0x01010028}


def make_axml(root, *, utf8: bool = False, strip_names: bool = False) -> bytes:
    """Compile (tag, {attrs}, [children]) to binary XML. Attribute values:
    str, bool, int, or ("ref", id)."""
    names: list[str] = []
    for attr in ATTR_IDS:
        names.append(attr)
    strings = list(names)

    def idx(text: str) -> int:
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    def blank(i: int) -> None:
        pass

    elements = bytearray()

    def emit(node):
        tag, attrs, children = node
        a = bytearray()
        for key, val in attrs.items():
            ni = idx(key)
            if isinstance(val, bool):
                raw, vtype, data = 0xFFFFFFFF, 0x12, 0xFFFFFFFF if val else 0
            elif isinstance(val, int):
                raw, vtype, data = 0xFFFFFFFF, 0x10, val & 0xFFFFFFFF
            elif isinstance(val, tuple):
                raw, vtype, data = 0xFFFFFFFF, 0x01, val[1]
            else:
                si = idx(val)
                raw, vtype, data = si, 0x03, si
            a += struct.pack("<IIIHBBI", 0xFFFFFFFF, ni, raw, 8, 0, vtype, data)
        size = 36 + len(a)
        elements.extend(struct.pack("<HHIII", 0x102, 16, size, 1, 0xFFFFFFFF))
        elements.extend(struct.pack("<IIHHHHHH", 0xFFFFFFFF, idx(tag), 0x14, 0x14, len(attrs), 0, 0, 0))
        elements.extend(a)
        for child in children:
            emit(child)
        elements.extend(struct.pack("<HHIIIII", 0x103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, idx(tag)))

    emit(root)
    pool_strings = ["" if (strip_names and s in ATTR_IDS) else s for s in strings]
    pool = (_pool_utf8 if utf8 else _pool_utf16)(pool_strings)
    resmap_ids = [ATTR_IDS[s] for s in names]
    resmap = struct.pack("<HHI", 0x180, 8, 8 + 4 * len(resmap_ids)) + b"".join(
        struct.pack("<I", r) for r in resmap_ids)
    body = pool + resmap + bytes(elements)
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


def manifest_tree(package="com.example.app", version_name="1.2.3", version_code=12, *,
                  debuggable=False, cleartext=None, backup=None, permissions=(), exported_no_perm=True,
                  target_sdk=33):
    app_attrs: dict = {"debuggable": debuggable}
    if cleartext is not None:
        app_attrs["usesCleartextTraffic"] = cleartext
    if backup is not None:
        app_attrs["allowBackup"] = backup
    comps = [
        ("activity", {"name": ".Main", "exported": True}, [
            ("intent-filter", {}, [("action", {"name": "android.intent.action.MAIN"}, []),
                                   ("category", {"name": "android.intent.category.LAUNCHER"}, [])])]),
        ("activity", {"name": ".Link", "exported": True}, [
            ("intent-filter", {}, [("action", {"name": "android.intent.action.VIEW"}, []),
                                   ("category", {"name": "android.intent.category.BROWSABLE"}, []),
                                   ("data", {"scheme": "https", "host": "example.com"}, [])])]),
        ("service", {"name": ".Sync", "exported": exported_no_perm}, []),
        ("receiver", {"name": ".Boot", "exported": True, "permission": "android.permission.BROADCAST"}, []),
        ("provider", {"name": ".Files", "exported": False, "authorities": "com.example.files"}, []),
    ]
    uses = [("uses-permission", {"name": p}, []) for p in permissions]
    return ("manifest", {"package": package, "versionName": version_name, "versionCode": version_code},
            [("uses-sdk", {"minSdkVersion": 21, "targetSdkVersion": target_sdk}, []), *uses,
             ("application", app_attrs, comps)])


# ----------------------------------------------------------------------- DEX
def make_dex(strings: list[str], classes: list[str] | None = None) -> bytes:
    classes = classes or []
    all_strings = list(strings)
    for c in classes:
        d = f"L{c.replace('.', '/')};"
        if d not in all_strings:
            all_strings.append(d)
    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(all_strings)
    data_off = type_ids_off + 4 * len(classes)
    blob = bytearray()
    offsets = []
    for s in all_strings:
        offsets.append(data_off + len(blob))
        raw = s.encode("utf-8")
        blob += bytes([len(s) & 0x7F]) + raw + b"\x00"
    type_ids = [all_strings.index(f"L{c.replace('.', '/')};") for c in classes]
    out = bytearray(header_size)
    out[0:8] = b"dex\n035\x00"
    total = data_off + len(blob)
    struct.pack_into("<IIIIIIIIII", out, 32, total, header_size, 0x12345678, 0, 0, 0,
                     len(all_strings), string_ids_off, len(classes), type_ids_off)
    struct.pack_into("<II", out, 96, len(classes), 0)
    out += b"".join(struct.pack("<I", o) for o in offsets)
    out += b"".join(struct.pack("<I", t) for t in type_ids)
    out += blob
    return bytes(out)


# -------------------------------------------------------------- JAR signing
_RSA = None


def rsa_signer(name: str = "axross fetch test") -> tuple:
    """(private key, certificate, DER, sha256 hex) of a per-run RSA key."""
    global _RSA
    if _RSA is None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(1234567)
                .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
                .sign(key, hashes.SHA256()))
        der = cert.public_bytes(serialization.Encoding.DER)
        _RSA = (key, cert, der, hashlib.sha256(der).hexdigest())
    return _RSA


def test_signer_key(signer: TestSigner):
    cert = x509.load_der_x509_certificate(signer.certificate)
    return signer.key, cert


def _b64(digest: bytes) -> str:
    return base64.b64encode(digest).decode()


def _manifest_text(entries: dict[str, bytes], algo: str = "sha256", tamper: str | None = None):
    label = {"sha256": "SHA-256", "sha1": "SHA1", "sha512": "SHA-512"}[algo]
    out = b"Manifest-Version: 1.0\r\nCreated-By: axross test\r\n\r\n"
    sections: dict[str, bytes] = {}
    for name, data in entries.items():
        if name.endswith("/") or name.startswith("META-INF/"):
            continue
        d = hashlib.new(algo, data).digest()
        sec = f"Name: {name}\r\n{label}-Digest: {_b64(d)}\r\n\r\n".encode()
        sections[name] = sec
        out += sec
    return out, sections, label


def jar_sign(entries: dict[str, bytes], key, cert, *, algo: str = "sha256", whole_manifest: bool = True,
             signed_attrs: bool = True, block: str = "CERT.RSA", sig_hash=None,
             extra_sf_attrs: str = "") -> dict[str, bytes]:
    """*entries* plus META-INF/MANIFEST.MF, CERT.SF and the PKCS#7 block."""
    manifest, sections, label = _manifest_text(entries, algo)
    sf = f"Signature-Version: 1.0\r\nCreated-By: axross test\r\n{extra_sf_attrs}"
    if whole_manifest:
        sf += f"{label}-Digest-Manifest: {_b64(hashlib.new(algo, manifest).digest())}\r\n"
    sf += "\r\n"
    sf_bytes = sf.encode()
    for name, sec in sections.items():
        sf_bytes += f"Name: {name}\r\n{label}-Digest: {_b64(hashlib.new(algo, sec).digest())}\r\n\r\n".encode()
    builder = pkcs7.PKCS7SignatureBuilder().set_data(sf_bytes).add_signer(
        cert, key, sig_hash or hashes.SHA256())
    options = [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.NoCerts] \
        if False else [pkcs7.PKCS7Options.DetachedSignature]
    if not signed_attrs:
        options.append(pkcs7.PKCS7Options.NoAttributes)
    der = builder.sign(serialization.Encoding.DER, options)
    out = dict(entries)
    out["META-INF/MANIFEST.MF"] = manifest
    out["META-INF/CERT.SF"] = sf_bytes
    out["META-INF/" + block] = der
    return out


def zip_of(entries: dict[str, bytes], *, deflate: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


# ----------------------------------------------------------------------- APK
def apk_entries(*, package="com.example.app", version_name="1.2.3", version_code=12, strings=(),
                classes=("com.example.app.Main", "com.google.firebase.analytics.FirebaseAnalytics"),
                libs=(("arm64-v8a", "libfoo.so"),), **manifest_kw) -> dict[str, bytes]:
    manifest = make_axml(manifest_tree(package, version_name, version_code, **manifest_kw))
    entries = {"AndroidManifest.xml": manifest,
               "classes.dex": make_dex(list(strings) or ["hello"], list(classes)),
               "res/raw/note.txt": b"see https://assets.example.org/x and 10.1.2.3\n"}
    for abi, name in libs:
        entries[f"lib/{abi}/{name}"] = b"\x7fELF" + bytes(60)
    return entries


def make_apk(signer: TestSigner, *, schemes=(1, 2, 3), entries=None, **kw) -> bytes:
    """An APK signed with *signer* in each of *schemes* (1 = JAR, 2, 3)."""
    entries = dict(entries or apk_entries(**kw))
    if 1 in schemes:
        key, cert = test_signer_key(signer)
        extra = ""
        block_schemes = [str(s) for s in schemes if s in (2, 3)]
        if block_schemes:
            extra = f"X-Android-APK-Signed: {', '.join(block_schemes)}\r\n"
        entries = jar_sign(entries, key, cert, block="CERT.EC", extra_sf_attrs=extra)
    base = zip_of(entries)
    blocks = tuple(s for s in schemes if s in (2, 3))
    return sign_zip(base, signer, schemes=blocks) if blocks else base


# ------------------------------------------------------------------- F-Droid
def entry_jar(entry: dict, key, cert, **kw) -> bytes:
    entries = jar_sign({"entry.json": json.dumps(entry).encode()}, key, cert, block="CERT.RSA", **kw)
    return zip_of(entries, deflate=True)


def fdroid_index(packages: dict, timestamp: int) -> bytes:
    return json.dumps({"repo": {"timestamp": timestamp, "name": {"en-US": "Test repo"}},
                       "packages": packages}).encode()


def fdroid_package(package_id: str, name: str, versions: list[dict]) -> dict:
    """versions: dicts with name, code, apk (bytes), signers (list), nativecode (list)."""
    out = {"metadata": {"name": {"en-US": name}, "summary": {"en-US": f"{name} summary"}},
           "versions": {}}
    for v in versions:
        data = v["apk"]
        out["versions"][hashlib.sha256(data).hexdigest()[:16]] = {
            "file": {"name": f"/{package_id}_{v['code']}.apk", "sha256": hashlib.sha256(data).hexdigest(),
                     "size": len(data)},
            "manifest": {"versionName": v["name"], "versionCode": v["code"],
                         "usesSdk": {"minSdkVersion": 21, "targetSdkVersion": 33},
                         "signer": {"sha256": v["signers"]}, "nativecode": v.get("nativecode", [])},
        }
    return out


class FakeResponse:
    def __init__(self, body: bytes, headers: dict | None = None) -> None:
        self._io = io.BytesIO(body)
        self.headers = email.message.Message()
        self.headers["Content-Length"] = str(len(body))
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def read1(self, n=-1):
        return self._io.read(n)

    read = read1

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass


class FakeOpener:
    """A urllib-opener look-alike over a dict url -> bytes (or an Exception /
    callable for the stalls). Records the requested URLs."""

    def __init__(self, routes: dict) -> None:
        self.routes = routes
        self.requested: list[str] = []

    def open(self, request, timeout=None):
        url = request.full_url
        self.requested.append(url)
        route = self.routes.get(url)
        if route is None:
            raise urllib.error.HTTPError(url, 404, "not found", email.message.Message(), None)
        if callable(route):
            route = route()
        if isinstance(route, Exception):
            raise route
        if isinstance(route, tuple):                     # (status, location)
            msg = email.message.Message()
            msg["Location"] = route[1]
            raise urllib.error.HTTPError(url, route[0], "redirect", msg, None)
        return FakeResponse(route)


# ----------------------------------------------------------------------- IPA
def _lc(cmd: int, payload: bytes) -> bytes:
    size = 8 + len(payload)
    pad = (-size) % 8
    return struct.pack("<II", cmd, size + pad) + payload + bytes(pad)


def code_signature(identifier: str, team: str, entitlements: dict | None, key=None, cert=None) -> bytes:
    """A big-endian SuperBlob: CodeDirectory, entitlements XML, CMS wrapper."""
    ident = identifier.encode() + b"\x00"
    team_b = team.encode() + b"\x00"
    ident_off = 52
    team_off = ident_off + len(ident)
    hash_off = team_off + len(team_b)
    cd_len = hash_off + 32
    cd = struct.pack(">IIIIIIIIIBBBB", 0xFADE0C02, cd_len, 0x20200, 0x0, hash_off, ident_off, 0, 1,
                     4096, 32, 2, 0, 12)
    cd += struct.pack(">III", 0, 0, team_off) + ident + team_b + hashlib.sha256(b"page").digest()
    blobs = [(0, cd)]
    if entitlements is not None:
        xml = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)
        blobs.append((5, struct.pack(">II", 0xFADE7171, 8 + len(xml)) + xml))
    if key is not None:
        cms = pkcs7.PKCS7SignatureBuilder().set_data(cd).add_signer(cert, key, hashes.SHA256()).sign(
            serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
        blobs.append((0x10000, struct.pack(">II", 0xFADE0B01, 8 + len(cms)) + cms))
    head = 12 + 8 * len(blobs)
    index, body = b"", b""
    for slot, blob in blobs:
        index += struct.pack(">II", slot, head + len(body))
        body += blob
    return struct.pack(">III", 0xFADE0CC0, head + len(body), len(blobs)) + index + body


def macho(*, cryptid: int = 0, dylibs=("/usr/lib/libSystem.B.dylib",), signature: bytes | None = None,
          size: int = 0x4000, cpu: int = 0x0100000C, filetype: int = 2) -> bytes:
    """A 64-bit Mach-O: header, load commands, a filler and the code signature."""
    cmds = [_lc(0x1B, bytes(range(16))), _lc(0x32, struct.pack("<IIII", 2, 15 << 16, 17 << 16, 0))]
    for d in dylibs:
        name = d.encode() + b"\x00"
        cmds.append(_lc(0xC, struct.pack("<IIII", 24, 0, 0x10000, 0x10000) + name))
    cmds.append(_lc(0x2C, struct.pack("<IIII", 0x4000, 0x1000, cryptid, 0)))
    sig_off = size - (len(signature) if signature else 0)
    if signature is not None:
        cmds.append(_lc(0x1D, struct.pack("<II", sig_off, len(signature))))
    body = b"".join(cmds)
    head = struct.pack("<IiiIIII", 0xFEEDFACF, cpu - (1 << 32) if cpu >= 1 << 31 else cpu, 0, filetype,
                       len(cmds), len(body), 0) + b"\x00" * 4
    out = head + body
    out = out.ljust(sig_off if signature is not None else size, b"\x00")
    return out + (signature or b"")


def fat(*slices: bytes) -> bytes:
    off = 0x1000
    head = struct.pack(">II", 0xCAFEBABE, len(slices))
    parts = []
    for i, s in enumerate(slices):
        head += struct.pack(">iiIII", 0x0100000C if i == 0 else 7, 0, off, len(s), 14)
        parts.append((off, s))
        off += (len(s) + 0xFFF) & ~0xFFF
    out = bytearray(head.ljust(0x1000, b"\x00"))
    for o, s in parts:
        out = out.ljust(o, b"\x00") + s
    return bytes(out)


def ipa_entries(*, app="Demo", bundle_id="com.example.demo", encrypted=True, arbitrary_loads=False,
                signer=None, extra_frameworks=("FirebaseAnalytics",), privacy=True) -> dict[str, bytes]:
    root = f"Payload/{app}.app/"
    info = {"CFBundleIdentifier": bundle_id, "CFBundleName": app, "CFBundleExecutable": app,
            "CFBundleShortVersionString": "2.0", "CFBundleVersion": "20", "MinimumOSVersion": "15.0",
            "UIDeviceFamily": [1, 2],
            "NSCameraUsageDescription": "To scan codes",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": arbitrary_loads,
                                       "NSExceptionDomains": {"old.example.com": {
                                           "NSExceptionAllowsInsecureHTTPLoads": True,
                                           "NSIncludesSubdomains": True}}},
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demoapp"]}],
            "UIBackgroundModes": ["fetch"], "SupportUrl": "https://support.example.net/help"}
    key = cert = None
    if signer is not None:
        key, cert = test_signer_key(signer)
    ents = {"application-identifier": f"ABCDE12345.{bundle_id}", "get-task-allow": False,
            "com.apple.developer.associated-domains": ["applinks:example.com"]}
    sig = code_signature(bundle_id, "ABCDE12345", ents, key, cert)
    entries = {
        root + "Info.plist": plistlib.dumps(info, fmt=plistlib.FMT_BINARY),
        root + app: fat(macho(cryptid=1 if encrypted else 0, signature=sig,
                              dylibs=("/usr/lib/libSystem.B.dylib",
                                      "@rpath/FirebaseAnalytics.framework/FirebaseAnalytics")),
                        macho(cpu=7, cryptid=1 if encrypted else 0)),
        root + "SC_Info/Demo.sinf": b"sinf",
        root + "embedded.mobileprovision": b"\x30\x80junk" + plistlib.dumps(
            {"Name": "Demo profile", "TeamIdentifier": ["ABCDE12345"], "ProvisionsAllDevices": True,
             "ExpirationDate": datetime.datetime(2027, 1, 1), "Entitlements": ents}) + b"tail",
        "iTunesMetadata.plist": plistlib.dumps({"itemName": "Demo", "artistName": "Example Inc",
                                                "apple-id": "someone@example.com",
                                                "com.apple.iTunesStore.downloadInfo": {
                                                    "accountInfo": {"AppleID": "someone@example.com"}}}),
        root + "strings.json": b'{"api": "https://api.example.com/v1"}',
    }
    for fw in extra_frameworks:
        entries[f"{root}Frameworks/{fw}.framework/Info.plist"] = plistlib.dumps(
            {"CFBundleIdentifier": f"com.example.{fw}", "CFBundleExecutable": fw,
             "CFBundleShortVersionString": "9.9"})
        entries[f"{root}Frameworks/{fw}.framework/{fw}"] = macho(filetype=6, size=0x2000)
        if privacy:
            entries[f"{root}Frameworks/{fw}.framework/PrivacyInfo.xcprivacy"] = plistlib.dumps(
                {"NSPrivacyTracking": True, "NSPrivacyTrackingDomains": ["track.example.com"],
                 "NSPrivacyCollectedDataTypes": [{"NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeDeviceID",
                                                  "NSPrivacyCollectedDataTypeLinked": True}],
                 "NSPrivacyAccessedAPITypes": [{"NSPrivacyAccessedAPIType":
                                                "NSPrivacyAccessedAPICategoryUserDefaults",
                                                "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]}]},
                fmt=plistlib.FMT_XML)
    return entries
