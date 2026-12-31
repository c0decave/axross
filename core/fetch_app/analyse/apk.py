"""The Analyse view of an APK.

Read with our own parsers (nothing is installed, executed or rendered):

* ``AndroidManifest.xml`` (binary XML, :mod:`.axml`): package, versions,
  SDK levels, the flags that matter (debuggable, allowBackup, cleartext),
  permissions with a danger class, components with their ``exported`` state
  and intent filters, deep links, features, queries;
* the network security config (``res/xml``) when it is there;
* the signature: schemes v1 / v2 / v3 (:mod:`core.fetch_app.apk_verify`) and
  the signer certificate;
* the native libraries, the DEX files (class names and strings, bounded),
  ``resources.arsc`` strings and small text assets: URLs, hosts, IP
  addresses and secret-like strings (masked), and our own tracker list.
"""

from __future__ import annotations

import hashlib
import re
import zipfile

from core.fetch_app import apk_verify, consts, zipguard
from core.fetch_app.analyse import axml, dex_strings, trackers
from core.fetch_app.analyse.certs import describe
from core.fetch_app.analyse.limits import Budget, clean
from core.fetch_app.analyse.urls import Collector
from core.fetch_app.model import AnalyseError, FetchError

MAX_MANIFEST = 16 << 20
MAX_DEX = 96 << 20
MAX_COMPONENTS = 2000

DANGEROUS = frozenset({
    "READ_CALENDAR", "WRITE_CALENDAR", "CAMERA", "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
    "RECORD_AUDIO", "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE", "ANSWER_PHONE_CALLS",
    "READ_CALL_LOG", "WRITE_CALL_LOG", "ADD_VOICEMAIL", "USE_SIP", "PROCESS_OUTGOING_CALLS",
    "BODY_SENSORS", "BODY_SENSORS_BACKGROUND", "SEND_SMS", "RECEIVE_SMS", "READ_SMS",
    "RECEIVE_WAP_PUSH", "RECEIVE_MMS", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "ACTIVITY_RECOGNITION",
    "POST_NOTIFICATIONS", "NEARBY_WIFI_DEVICES", "BLUETOOTH_CONNECT", "BLUETOOTH_SCAN",
    "BLUETOOTH_ADVERTISE", "UWB_RANGING", "READ_MEDIA_VISUAL_USER_SELECTED",
})
SPECIAL = frozenset({
    "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE", "WRITE_SETTINGS",
    "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "PACKAGE_USAGE_STATS",
    "QUERY_ALL_PACKAGES", "SCHEDULE_EXACT_ALARM", "USE_EXACT_ALARM", "BIND_NOTIFICATION_LISTENER_SERVICE",
    "READ_LOGS", "INSTALL_PACKAGES", "DELETE_PACKAGES", "RECEIVE_BOOT_COMPLETED",
    "FOREGROUND_SERVICE", "REQUEST_DELETE_PACKAGES", "USE_FULL_SCREEN_INTENT", "BIND_VPN_SERVICE",
})
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
TEXT_ASSETS = (".json", ".xml", ".txt", ".html", ".js", ".properties", ".cfg", ".conf", ".yaml",
               ".yml", ".ini", ".plist", ".csv", ".config")


def _bool(value, default=None):
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    return default


def _text(value, limit=200) -> str:
    return clean(value, limit) if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""


def permission_class(name: str) -> str:
    short = name.rsplit(".", 1)[-1]
    if name.startswith("android.permission.") or name.startswith("com.android."):
        if short in DANGEROUS:
            return "dangerous"
        if short in SPECIAL:
            return "special"
        return "normal"
    return "other"


def manifest_report(root: axml.Element) -> dict:
    """The report fields of the parsed manifest."""
    if root.tag != "manifest":
        raise AnalyseError("the manifest's root element is not <manifest>")
    attrs = root.attrs
    app = next(root.find_all("application"), None)
    sdk = next(root.find_all("uses-sdk"), None)
    sdk_attrs = sdk.attrs if sdk else {}
    app_attrs = app.attrs if app else {}
    target = sdk_attrs.get("targetSdkVersion")
    target_sdk = target if isinstance(target, int) else 0
    perms, custom = [], []
    for child in root.children:
        if child.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            name = _text(child.attrs.get("name"), 200)
            if name:
                row = {"name": name, "class": permission_class(name)}
                if child.attrs.get("maxSdkVersion") is not None:
                    row["max_sdk"] = child.attrs.get("maxSdkVersion")
                if child.tag != "uses-permission":
                    row["only"] = "API 23+"
                perms.append(row)
        elif child.tag == "permission":
            custom.append({"name": _text(child.attrs.get("name"), 200),
                           "protection": _text(child.attrs.get("protectionLevel"), 40)})
    components: list[dict] = []
    deep_links: list[dict] = []
    if app is not None:
        for comp in app.children:
            if comp.tag not in COMPONENT_TAGS or len(components) >= MAX_COMPONENTS:
                continue
            filters, actions = [], []
            for f in comp.find_all("intent-filter"):
                fa = [_text(a.attrs.get("name"), 160) for a in f.find_all("action")]
                cats = [_text(c.attrs.get("name"), 120) for c in f.find_all("category")]
                data = [{k: _text(d.attrs.get(k), 200) for k in ("scheme", "host", "port", "path",
                                                                  "pathPrefix", "pathPattern",
                                                                  "mimeType") if d.attrs.get(k) is not None}
                        for d in f.find_all("data")]
                filters.append({"actions": fa[:20], "categories": cats[:20], "data": data[:20]})
                actions += fa
                if any(c.endswith("BROWSABLE") for c in cats):
                    for d in data:
                        if d.get("scheme"):
                            deep_links.append({"component": _text(comp.attrs.get("name"), 160), **d})
            explicit = _bool(comp.attrs.get("exported"))
            if explicit is not None:
                effective = explicit
            elif comp.tag == "provider":
                effective = target_sdk and target_sdk < 17
            else:
                effective = bool(filters) and not (target_sdk >= 31)
            components.append({
                "type": comp.tag, "name": _text(comp.attrs.get("name"), 200),
                "exported": explicit, "exported_effective": bool(effective),
                "permission": _text(comp.attrs.get("permission"), 200),
                "enabled": _bool(comp.attrs.get("enabled"), True),
                "authorities": _text(comp.attrs.get("authorities"), 200)
                if comp.tag == "provider" else "",
                "grant_uri_permissions": _bool(comp.attrs.get("grantUriPermissions")),
                "intent_filters": filters[:10],
            })
    features = [{"name": _text(f.attrs.get("name"), 120) or _text(f.attrs.get("glEsVersion"), 20),
                 "required": _bool(f.attrs.get("required"), True)}
                for f in root.find_all("uses-feature")][:100]
    libraries = [{"name": _text(f.attrs.get("name"), 120), "required": _bool(f.attrs.get("required"), True)}
                 for f in (app.find_all("uses-library") if app else [])][:100]
    queries = []
    for q in root.find_all("queries"):
        for item in q.children[:200]:
            queries.append({"kind": item.tag, "name": _text(item.attrs.get("name"), 160)})
    meta = [{"name": _text(m.attrs.get("name"), 160),
             "value": _text(m.attrs.get("value") if m.attrs.get("value") is not None
                            else m.attrs.get("resource"), 160)}
            for m in (app.find_all("meta-data") if app else [])][:100]
    return {
        "package": _text(attrs.get("package")),
        "version_name": _text(attrs.get("versionName")),
        "version_code": attrs.get("versionCode") if isinstance(attrs.get("versionCode"), int) else None,
        "shared_user_id": _text(attrs.get("sharedUserId")),
        "min_sdk": sdk_attrs.get("minSdkVersion"), "target_sdk": sdk_attrs.get("targetSdkVersion"),
        "max_sdk": sdk_attrs.get("maxSdkVersion"),
        "compile_sdk": attrs.get("compileSdkVersion"),
        "application": {
            "name": _text(app_attrs.get("name")), "label": _text(app_attrs.get("label")),
            "debuggable": _bool(app_attrs.get("debuggable"), False),
            "allow_backup": _bool(app_attrs.get("allowBackup"), True),
            "allow_backup_explicit": "allowBackup" in app_attrs,
            "uses_cleartext_traffic": _bool(app_attrs.get("usesCleartextTraffic")),
            "network_security_config": _text(app_attrs.get("networkSecurityConfig"), 60),
            "test_only": _bool(attrs.get("testOnly"), False) or _bool(app_attrs.get("testOnly"), False),
            "request_legacy_external_storage": _bool(app_attrs.get("requestLegacyExternalStorage")),
            "extract_native_libs": _bool(app_attrs.get("extractNativeLibs")),
        },
        "permissions": perms[:500], "custom_permissions": custom[:100],
        "components": components, "deep_links": deep_links[:200],
        "features": features, "libraries": libraries, "queries": queries, "meta_data": meta,
    }


def network_security_report(root: axml.Element) -> dict:
    """The parts of a network_security_config that weaken or pin TLS."""
    def anchors(el) -> list[str]:
        out = []
        for ta in el.find_all("trust-anchors"):
            for c in ta.find_all("certificates"):
                out.append(_text(c.attrs.get("src"), 60))
        return out

    base = next(root.find_all("base-config"), None)
    result = {"base_cleartext": _bool(base.attrs.get("cleartextTrafficPermitted")) if base else None,
              "base_trust_anchors": anchors(base) if base else [], "domains": []}
    for dc in root.find_all("domain-config"):
        domains = [_text(d.attrs.get("name"), 200) for d in dc.find_all("domain")]
        pins = [p for ps in dc.find_all("pin-set") for p in ps.children]
        result["domains"].append({
            "domains": domains[:30], "cleartext": _bool(dc.attrs.get("cleartextTrafficPermitted")),
            "trust_anchors": anchors(dc), "pins": len(pins)})
    result["debug_overrides"] = any(True for _ in root.find_all("debug-overrides"))
    return result


def analyse_apk(path, *, name: str = "") -> dict:
    """The report of the APK at *path*."""
    try:
        archive = zipguard.open_zip(path, max_size=consts.MAX_APK_VERIFY, signing_block=True)
    except FetchError as exc:
        raise AnalyseError(str(exc)) from None
    try:
        return _analyse(archive, path, name)
    except zipguard.ZipTooBig as exc:
        raise AnalyseError(f"hostile or oversized archive: {exc}") from None
    except FetchError as exc:
        raise AnalyseError(str(exc)) from None
    finally:
        archive.close()


def identify(path) -> dict:
    """Package name and version of the APK at *path* (manifest only)."""
    try:
        archive = zipguard.open_zip(path, max_size=consts.MAX_APK_VERIFY, signing_block=True)
    except FetchError as exc:
        raise AnalyseError(str(exc)) from None
    try:
        root = axml.parse(zipguard.read_entry(archive, "AndroidManifest.xml", MAX_MANIFEST))
        a = root.attrs
        return {"package": _text(a.get("package")), "versionName": _text(a.get("versionName")),
                "versionCode": a.get("versionCode") if isinstance(a.get("versionCode"), int) else 0}
    except (FetchError, axml.AxmlError) as exc:
        raise AnalyseError(f"the manifest cannot be read: {exc}") from None
    finally:
        archive.close()


def _analyse(archive: zipfile.ZipFile, path, file_name: str) -> dict:
    infos = zipguard.check_entries(archive)
    by_name = {i.filename: i for i in infos}
    budget = Budget(dex=256 << 20, text=32 << 20, hash=512 << 20, files=2000,
                    dex_scan=dex_strings.SCAN_BUDGET, dex_names=dex_strings.NAMES_BUDGET)
    warnings: list[str] = []
    if "AndroidManifest.xml" not in by_name:
        raise AnalyseError("the archive has no AndroidManifest.xml: it is no APK")
    try:
        manifest_root = axml.parse(zipguard.read_entry(archive, "AndroidManifest.xml", MAX_MANIFEST))
        manifest = manifest_report(manifest_root)
    except axml.AxmlError as exc:
        raise AnalyseError(f"the manifest cannot be read: {exc}") from None
    collector = Collector()
    collector.add_all(_manifest_strings(manifest_root), "AndroidManifest.xml")

    # network security config
    nsc = None
    candidates = [n for n in by_name if n.startswith("res/") and n.lower().endswith(".xml")
                  and "network" in n.lower() and "security" in n.lower()][:3]
    for n in candidates:
        try:
            nsc = network_security_report(axml.parse(zipguard.read_entry(archive, n, 1 << 20)))
            nsc["file"] = clean(n, 100)
            break
        except (axml.AxmlError, FetchError):
            continue

    # signature
    signature: dict
    cert_info = None
    try:
        verification = apk_verify.verify_apk(path)
        signature = {"verified": True, **verification.as_dict()}
        cert_info = describe(verification.certificate)
        signature["certificate"] = cert_info
    except FetchError as exc:
        signature = {"verified": False, "error": clean(str(exc), 300), "schemes": {}}

    # native libs
    libs = []
    abis: set[str] = set()
    for n, info in sorted(by_name.items()):
        m = re.fullmatch(r"^lib/([^/]+)/([^/]+\.so)$", n)
        if not m or info.is_dir():
            continue
        abis.add(clean(m.group(1), 30))
        row = {"abi": clean(m.group(1), 30), "name": clean(m.group(2), 100), "size": info.file_size}
        if len(libs) < 500 and budget.take("hash", info.file_size):
            h = hashlib.sha256()
            for chunk in zipguard.iter_entry(archive, info):
                h.update(chunk)
            row["sha256"] = h.hexdigest()
        libs.append(row)

    # dex
    dex_report, class_prefixes, all_classes = [], {}, []
    for n in sorted(by_name):
        if not re.fullmatch(r"classes\d*\.dex", n):
            continue
        info = by_name[n]
        if info.file_size > MAX_DEX or not budget.take("dex", info.file_size):
            warnings.append(f"{n} is too large to read ({info.file_size} bytes)")
            continue
        data = zipguard.read_entry(archive, n, MAX_DEX)
        try:
            hdr = dex_strings.header(data)
            names = dex_strings.class_names(data, hdr, budget)
            collector.add_all(dex_strings.iter_strings(data, hdr, budget), n)
        except dex_strings.DexError as exc:
            warnings.append(f"{n}: {exc}")
            continue
        all_classes += names
        dex_report.append({"name": n, "version": hdr["version"], "strings": hdr["strings"],
                           "classes": hdr["classes"], "size": info.file_size})
        for cls in names:
            prefix = ".".join(cls.split(".")[:3])
            class_prefixes[prefix] = class_prefixes.get(prefix, 0) + 1
    top_prefixes = sorted(class_prefixes.items(), key=lambda kv: -kv[1])[:30]

    # resources.arsc and small assets
    if "resources.arsc" in by_name and by_name["resources.arsc"].file_size <= (64 << 20) \
            and budget.take("text", by_name["resources.arsc"].file_size):
        try:
            table = axml.string_pool_of_table(zipguard.read_entry(archive, "resources.arsc", 64 << 20))
            collector.add_all(table, "resources.arsc")
        except axml.AxmlError as exc:
            warnings.append(f"resources.arsc: {exc}")
    for n, info in sorted(by_name.items()):
        low = n.lower()
        if info.is_dir() or not (n.startswith(("assets/", "res/raw/")) and low.endswith(TEXT_ASSETS)):
            continue
        if info.file_size > (1 << 20) or not budget.take("files") or not budget.take("text", info.file_size):
            continue
        data = zipguard.read_entry(archive, n, 1 << 20)
        collector.add_all((line[:2048] for line in data.decode("utf-8", "replace").splitlines()[:20000]), n)

    # trackers
    hits = trackers.match_classes(all_classes)
    for tracker, hosts in trackers.match_hosts(collector.hosts()).items():
        hits.setdefault(tracker, []).extend(hosts)
    tracker_rows = [{"name": t, "category": trackers.category_of(t),
                     "evidence": [clean(e, 120) for e in ev[:5]]} for t, ev in sorted(hits.items())]

    apk_size = path_size(path)
    findings = _findings(manifest, nsc, signature, cert_info, tracker_rows, collector)
    return {
        "kind": "apk", "file": {"name": clean(file_name, 200), "size": apk_size},
        "summary": {k: manifest[k] for k in ("package", "version_name", "version_code", "min_sdk",
                                              "target_sdk", "compile_sdk", "shared_user_id")},
        "application": manifest["application"], "network_security_config": nsc,
        "permissions": manifest["permissions"], "custom_permissions": manifest["custom_permissions"],
        "components": manifest["components"], "deep_links": manifest["deep_links"],
        "features": manifest["features"], "libraries": manifest["libraries"],
        "queries": manifest["queries"], "meta_data": manifest["meta_data"],
        "signature": signature,
        "native_libraries": {"abis": sorted(abis), "files": libs},
        "dex": {"files": dex_report, "top_packages": [{"prefix": clean(p, 120), "classes": c}
                                                       for p, c in top_prefixes]},
        "network": collector.report(), "trackers": tracker_rows, "tracker_list": trackers.LIST_NAME,
        "findings": findings, "warnings": warnings, "limits": sorted(budget.exhausted),
        "archive": {"entries": len(infos), "unpacked_bytes": sum(i.file_size for i in infos)},
    }


def path_size(path) -> int:
    import os

    try:
        return os.stat(path).st_size
    except OSError:
        return 0


def _manifest_strings(root: axml.Element):
    yield from (v for v in root.attrs.values() if isinstance(v, str))
    for child in root.children:
        yield from _manifest_strings(child)


def _findings(manifest, nsc, signature, cert, tracker_rows, collector) -> list[dict]:
    out: list[dict] = []

    def add(level, text):
        out.append({"level": level, "text": text})

    app = manifest["application"]
    if app["debuggable"]:
        add("high", "The app is debuggable (android:debuggable=true).")
    if app["test_only"]:
        add("medium", "The app is marked testOnly.")
    if app["uses_cleartext_traffic"]:
        add("medium", "The app allows cleartext (HTTP) traffic (usesCleartextTraffic=true).")
    if nsc and nsc.get("base_cleartext"):
        add("medium", "The network security config permits cleartext traffic by default.")
    if nsc and any("user" in a for a in nsc.get("base_trust_anchors", [])):
        add("medium", "The network security config trusts user-installed certificates.")
    if app["allow_backup"]:
        add("info", "Backups are allowed (android:allowBackup is true"
                    + ("" if app["allow_backup_explicit"] else ", the default") + ").")
    unguarded = [c for c in manifest["components"]
                 if c["exported_effective"] and not c["permission"] and c["enabled"]
                 and not any("MAIN" in a for f in c["intent_filters"] for a in f["actions"])]
    if unguarded:
        add("medium", f"{len(unguarded)} exported component(s) without a permission.")
    dangerous = [p for p in manifest["permissions"] if p["class"] == "dangerous"]
    special = [p for p in manifest["permissions"] if p["class"] == "special"]
    if dangerous:
        add("info", f"{len(dangerous)} dangerous (runtime) permission(s) requested.")
    if special:
        add("medium", f"{len(special)} special / sensitive permission(s) requested "
                      "(for example overlay, install packages, all-files access).")
    if not signature.get("verified"):
        add("high", "The APK has no signature that verifies: " + str(signature.get("error", "")))
    else:
        schemes = signature.get("schemes", {})
        if schemes.get("1") == "ok" and schemes.get("2") != "ok" and schemes.get("3") != "ok":
            add("medium", "Signed with the v1 (JAR) scheme only: weaker on Android 5-7 (Janus).")
        if cert and cert.get("debug"):
            add("high", "The signing certificate is an Android debug certificate.")
        if cert and cert.get("signature_hash") in ("sha1", "md5"):
            add("medium", f"The certificate itself uses {cert['signature_hash']}.")
    if tracker_rows:
        add("medium", f"{len(tracker_rows)} known tracker / ad SDK(s) are present.")
    if collector.secrets:
        add("high", f"{len(collector.secrets)} secret-like string(s) found (shown masked).")
    return out
