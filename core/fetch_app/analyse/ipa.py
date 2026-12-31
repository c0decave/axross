"""The Analyse view of an IPA (an iOS app archive).

Read without a decrypting step: an App Store IPA keeps its Mach-O
executables FairPlay-encrypted (``cryptid`` 1), but the zip around them,
every property list and each binary's code signature stay readable. What is
read:

* ``Info.plist`` (binary or XML): identity, versions, device family, minimum
  OS, URL schemes, permission strings, ATS, background modes;
* every Mach-O of the app (main executable, frameworks, extensions, dylibs):
  architectures, ``cryptid``, linked libraries, and the embedded code
  signature - CodeDirectory (identifier, team id, hash type, cdhash),
  entitlements, the signer's certificates;
* privacy manifests (``PrivacyInfo.xcprivacy``), ``embedded.mobileprovision``
  where present, the names in ``SC_Info`` (listed, never touched) and a few
  harmless fields of ``iTunesMetadata.plist`` (never an account field).

An encrypted binary is never decrypted and its code is not analysed; the
report says so. Strings come only from the property lists, ``.strings`` and
JSON resources and from Mach-O files that are not encrypted.
"""

from __future__ import annotations

import json
import re
import zipfile

from core.fetch_app import consts, zipguard
from core.fetch_app.analyse import macho, plist, trackers
from core.fetch_app.analyse.certs import describe
from core.fetch_app.analyse.limits import Budget, clean, jsonable
from core.fetch_app.analyse.urls import Collector
from core.fetch_app.model import AnalyseError, FetchError

MAX_BINARIES = 64
MAX_PRIVACY = 64
TEXT_EXT = (".strings", ".json", ".plist", ".txt", ".xml", ".js", ".html", ".yaml", ".yml", ".cfg")
KEY_ENTITLEMENTS = (
    "get-task-allow", "application-identifier", "com.apple.developer.team-identifier",
    "com.apple.developer.associated-domains", "com.apple.security.application-groups",
    "keychain-access-groups", "aps-environment", "com.apple.developer.icloud-services",
    "com.apple.developer.networking.networkextension", "com.apple.developer.healthkit",
    "com.apple.developer.in-app-payments", "com.apple.developer.applesignin",
    "com.apple.developer.nfc.readersession.formats", "com.apple.developer.networking.vpn.api",
    "com.apple.developer.devicecheck.appattest-environment", "beta-reports-active",
)


def read_ranges(archive, info, ranges: list[tuple[int, int]], budget: Budget) -> list[bytes]:
    """The byte *ranges* of the unpacked entry *info* in one pass."""
    out = [bytearray() for _ in ranges]
    wanted = [(max(0, o), max(0, n)) for o, n in ranges]
    stop = max((o + n for o, n in wanted), default=0)
    pos = 0
    for chunk in zipguard.iter_entry(archive, info):
        if not budget.take("unpacked", len(chunk)):
            raise AnalyseError("too many bytes would be unpacked; the app is not read further")
        end = pos + len(chunk)
        for i, (off, length) in enumerate(wanted):
            lo, hi = max(off, pos), min(off + length, end)
            if lo < hi:
                out[i] += chunk[lo - pos:hi - pos]
        pos = end
        if pos >= stop:
            break
    return [bytes(b) for b in out]


def analyse_macho(archive, info, budget: Budget, *, keep_dylibs: bool = False) -> dict:
    """The report of one Mach-O entry."""
    (head,) = read_ranges(archive, info, [(0, macho.HEAD_READ)], budget)
    try:
        archs = macho.fat_archs(head)
        slices = []
        if archs is None:
            slices.append((0, len(head), head))
        else:
            ranges = [(a["offset"], min(macho.HEAD_READ, a["size"])) for a in archs]
            for a, data in zip(archs, read_ranges(archive, info, ranges, budget), strict=True):
                slices.append((a["offset"], a["size"], data))
        parsed = []
        for offset, size, data in slices:
            parsed.append((offset, macho.parse_slice(data)))
        sig_ranges = []
        for offset, sl in parsed:
            cs = sl["codesig"]
            sig_ranges.append((offset + cs["offset"], min(cs["size"], macho.MAX_SIGNATURE))
                              if cs and cs["size"] > 8 else (0, 0))
        blobs = read_ranges(archive, info, sig_ranges, budget) if any(n for _o, n in sig_ranges) \
            else [b""] * len(parsed)
    except macho.MachOError as exc:
        return {"error": clean(str(exc), 200), "archs": []}
    out_archs = []
    for (offset, sl), blob in zip(parsed, blobs, strict=True):
        entry = {
            "cpu": sl["cpu"], "bits": sl["bits"], "filetype": sl["filetype"],
            "platform": sl["platform"], "min_os": sl["min_os"], "sdk": sl["sdk"],
            "uuid": sl["uuid"], "dylib_count": len(sl["dylibs"]),
            "rpaths": [clean(r, 200) for r in sl["rpaths"][:20]],
            "encrypted": bool(sl["encryption"] and sl["encryption"]["cryptid"]),
            "cryptid": sl["encryption"]["cryptid"] if sl["encryption"] else None,
            "signature": None,
        }
        if keep_dylibs:
            entry["dylibs"] = [clean(d, 200) for d in sl["dylibs"][:300]]
        if blob:
            entry["signature"] = _signature_report(blob)
        out_archs.append(entry)
        entry["_dylibs"] = sl["dylibs"][:300]
    return {"archs": out_archs}


def _signature_report(blob: bytes) -> dict:
    from core.fetch_app import jar_verify

    try:
        sig = macho.parse_signature(blob)
    except macho.MachOError as exc:
        return {"error": clean(str(exc), 200)}
    result: dict = {"code_directory": sig["code_directory"], "entitlements": None,
                    "entitlements_der": sig["entitlements_der"], "signer_certificates": [],
                    "blobs": len(sig["blobs"]), "has_requirements": sig["requirements"],
                    "chain_verified": False}
    if sig["entitlements_xml"]:
        try:
            result["entitlements"] = jsonable(plist.load(bytes(sig["entitlements_xml"])))
        except plist.PlistError as exc:
            result["entitlements_error"] = clean(str(exc), 200)
    if sig["cms"]:
        try:
            for der in jar_verify.certificates_of(bytes(sig["cms"]))[:6]:
                result["signer_certificates"].append(describe(der))
        except FetchError as exc:
            result["signer_error"] = clean(str(exc), 200)
    return result


def _plist_at(archive, name: str, limit: int = 4 << 20):
    value = plist.load(zipguard.read_entry(archive, name, limit))
    if not isinstance(value, dict):
        raise plist.PlistError("not a dictionary")
    return value


def _str(value, limit: int = 200) -> str:
    if hasattr(value, "isoformat"):
        return clean(value.isoformat(), limit)
    return clean(value, limit) if isinstance(value, (str, int, float)) else ""


def _info_summary(info: dict) -> dict:
    families = {1: "iPhone", 2: "iPad", 3: "Apple TV", 4: "Apple Watch", 6: "Mac Catalyst"}
    fam = info.get("UIDeviceFamily")
    schemes = []
    for entry in info.get("CFBundleURLTypes") or []:
        if isinstance(entry, dict):
            schemes += [clean(s, 100) for s in (entry.get("CFBundleURLSchemes") or [])
                        if isinstance(s, str)]
    usage = {clean(k, 120): clean(v, 400) for k, v in info.items()
             if isinstance(k, str) and k.startswith("NS") and k.endswith("UsageDescription")
             and isinstance(v, str)}
    return {
        "bundle_id": _str(info.get("CFBundleIdentifier")),
        "name": _str(info.get("CFBundleDisplayName") or info.get("CFBundleName")),
        "executable": _str(info.get("CFBundleExecutable")),
        "version": _str(info.get("CFBundleShortVersionString")),
        "build": _str(info.get("CFBundleVersion")),
        "minimum_os": _str(info.get("MinimumOSVersion")),
        "platform": _str(info.get("DTPlatformName")),
        "sdk": _str(info.get("DTSDKName")),
        "xcode": _str(info.get("DTXcode")),
        "device_family": [families.get(f, str(f)) for f in fam if isinstance(f, int)][:6]
        if isinstance(fam, list) else [],
        "required_capabilities": [clean(c, 60) for c in info.get("UIRequiredDeviceCapabilities", [])
                                  if isinstance(c, str)][:40]
        if isinstance(info.get("UIRequiredDeviceCapabilities"), list) else [],
        "background_modes": [clean(c, 60) for c in info.get("UIBackgroundModes", [])
                             if isinstance(c, str)][:30]
        if isinstance(info.get("UIBackgroundModes"), list) else [],
        "url_schemes": schemes[:100],
        "queried_schemes": [clean(c, 60) for c in info.get("LSApplicationQueriesSchemes", [])
                            if isinstance(c, str)][:200]
        if isinstance(info.get("LSApplicationQueriesSchemes"), list) else [],
        "permission_strings": usage,
        "bonjour_services": [clean(c, 80) for c in info.get("NSBonjourServices", [])
                             if isinstance(c, str)][:50]
        if isinstance(info.get("NSBonjourServices"), list) else [],
    }


def _ats(info: dict) -> dict:
    ats = info.get("NSAppTransportSecurity")
    if not isinstance(ats, dict):
        return {"configured": False, "arbitrary_loads": False, "exceptions": []}
    exceptions = []
    domains = ats.get("NSExceptionDomains")
    if isinstance(domains, dict):
        for domain, cfg in list(domains.items())[:200]:
            cfg = cfg if isinstance(cfg, dict) else {}
            exceptions.append({
                "domain": clean(domain, 200),
                "includes_subdomains": bool(cfg.get("NSIncludesSubdomains")),
                "allows_insecure_http": bool(cfg.get("NSExceptionAllowsInsecureHTTPLoads")),
                "minimum_tls": _str(cfg.get("NSExceptionMinimumTLSVersion")),
                "requires_forward_secrecy": jsonable(cfg.get("NSExceptionRequiresForwardSecrecy", True)),
            })
    return {"configured": True, "arbitrary_loads": bool(ats.get("NSAllowsArbitraryLoads")),
            "arbitrary_loads_in_web_content": bool(ats.get("NSAllowsArbitraryLoadsInWebContent")),
            "arbitrary_loads_for_media": bool(ats.get("NSAllowsArbitraryLoadsForMedia")),
            "local_networking": bool(ats.get("NSAllowsLocalNetworking")), "exceptions": exceptions}


def _privacy(archive, name: str) -> dict:
    try:
        data = _plist_at(archive, name, 2 << 20)
    except (FetchError, plist.PlistError) as exc:
        return {"path": clean(name, 200), "error": clean(str(exc), 120)}
    types = []
    if isinstance(data.get("NSPrivacyCollectedDataTypes"), list):
        for item in data["NSPrivacyCollectedDataTypes"][:100]:
            if isinstance(item, dict):
                types.append({"type": _str(item.get("NSPrivacyCollectedDataType"), 120),
                              "linked": bool(item.get("NSPrivacyCollectedDataTypeLinked")),
                              "tracking": bool(item.get("NSPrivacyCollectedDataTypeTracking")),
                              "purposes": [clean(p, 120) for p in
                                           item.get("NSPrivacyCollectedDataTypePurposes", [])
                                           if isinstance(p, str)][:10]
                              if isinstance(item.get("NSPrivacyCollectedDataTypePurposes"), list) else []})
    apis = []
    if isinstance(data.get("NSPrivacyAccessedAPITypes"), list):
        for item in data["NSPrivacyAccessedAPITypes"][:100]:
            if isinstance(item, dict):
                apis.append({"type": _str(item.get("NSPrivacyAccessedAPIType"), 120),
                             "reasons": [clean(r, 40) for r in
                                         item.get("NSPrivacyAccessedAPITypeReasons", [])
                                         if isinstance(r, str)][:10]
                             if isinstance(item.get("NSPrivacyAccessedAPITypeReasons"), list) else []})
    return {"path": clean(name, 200), "tracking": bool(data.get("NSPrivacyTracking")),
            "tracking_domains": [clean(d, 200) for d in data.get("NSPrivacyTrackingDomains", [])
                                 if isinstance(d, str)][:100]
            if isinstance(data.get("NSPrivacyTrackingDomains"), list) else [],
            "collected_data": types, "accessed_apis": apis}


def _profile(archive, name: str) -> dict:
    try:
        data = plist.load_embedded(zipguard.read_entry(archive, name, 2 << 20))
    except (FetchError, plist.PlistError) as exc:
        return {"error": clean(str(exc), 120)}
    ents = data.get("Entitlements") if isinstance(data.get("Entitlements"), dict) else {}
    devices = data.get("ProvisionedDevices")
    return {
        "name": _str(data.get("Name")), "team_ids": [clean(t, 20) for t in
                                                     data.get("TeamIdentifier", []) if isinstance(t, str)][:5]
        if isinstance(data.get("TeamIdentifier"), list) else [],
        "team_name": _str(data.get("TeamName")),
        "creation": _str(data.get("CreationDate")), "expiration": _str(data.get("ExpirationDate")),
        "provisions_all_devices": bool(data.get("ProvisionsAllDevices")),
        "provisioned_devices": len(devices) if isinstance(devices, list) else 0,
        "get_task_allow": jsonable(ents.get("get-task-allow")),
        "kind": ("enterprise" if data.get("ProvisionsAllDevices") else
                 "development / ad hoc" if isinstance(devices, list) else "distribution"),
        "entitlement_keys": sorted(clean(k, 100) for k in ents)[:100],
    }


def _itunes(archive, name: str) -> dict:
    # a fixed whitelist: the file also holds the buyer's account, which is never read out
    try:
        data = _plist_at(archive, name, 2 << 20)
    except (FetchError, plist.PlistError):
        return {}
    keep = ("itemName", "artistName", "genre", "softwareVersionBundleId", "bundleShortVersionString",
            "releaseDate", "itemId", "kind", "softwareVersionExternalIdentifier")
    return {k: _str(data[k]) for k in keep if k in data}


def analyse_ipa(path, *, name: str = "") -> dict:
    """The report of the IPA at *path*."""
    try:
        archive = zipguard.open_zip(path, max_size=consts.MAX_APK_VERIFY, strict=False)
    except FetchError as exc:
        raise AnalyseError(str(exc)) from None
    try:
        return _analyse(archive, name)
    except zipguard.ZipTooBig as exc:
        raise AnalyseError(f"hostile or oversized archive: {exc}") from None
    except FetchError as exc:
        raise AnalyseError(str(exc)) from None
    finally:
        archive.close()


def _analyse(archive: zipfile.ZipFile, file_name: str) -> dict:
    infos = zipguard.check_entries(archive)
    by_name = {i.filename: i for i in infos}
    budget = Budget(unpacked=1 << 30, text=24 << 20, binaries=MAX_BINARIES, strings=16 << 20)
    apps = sorted({n.split("/")[1] for n in by_name if n.startswith("Payload/")
                   and n.count("/") >= 2 and n.split("/")[1].endswith(".app")})
    if not apps:
        raise AnalyseError("the archive holds no Payload/*.app: it is no IPA")
    warnings: list[str] = []
    if len(apps) > 1:
        warnings.append(f"the archive holds {len(apps)} apps; the first ({clean(apps[0], 80)}) is read")
    root = f"Payload/{apps[0]}/"
    try:
        info = _plist_at(archive, root + "Info.plist")
    except (FetchError, plist.PlistError) as exc:
        raise AnalyseError(f"Info.plist cannot be read: {exc}") from None
    summary = _info_summary(info)
    collector = Collector()
    collector.add_all(_walk_strings(jsonable(info)), "Info.plist")

    # -- the parts of the bundle
    frameworks, plugins, dylibs, privacy_files, sc_info = [], [], [], [], []
    for n in sorted(by_name):
        if not n.startswith(root):
            continue
        rel = n[len(root):]
        parts = rel.split("/")
        if parts[0] == "Frameworks" and len(parts) >= 3 and parts[1].endswith(".framework") \
                and len(parts) == 3 and parts[2] == "Info.plist":
            frameworks.append(parts[1])
        elif parts[0] == "Frameworks" and len(parts) == 2 and parts[1].endswith(".dylib"):
            dylibs.append(parts[1])
        elif parts[0] == "PlugIns" and len(parts) == 3 and parts[1].endswith(".appex") \
                and parts[2] == "Info.plist":
            plugins.append(parts[1])
        if parts[-1] == "PrivacyInfo.xcprivacy" and len(privacy_files) < MAX_PRIVACY:
            privacy_files.append(n)
        if parts[0] == "SC_Info":
            sc_info.append(clean(parts[-1], 80))

    binaries = []
    main_exec = summary["executable"]
    jobs: list[tuple[str, str, str]] = []
    if main_exec:
        jobs.append(("main executable", main_exec, root + main_exec))
    framework_rows = []
    for fw in frameworks[:200]:
        row = {"name": clean(fw, 100)}
        exe = fw[:-len(".framework")]
        try:
            fi = _plist_at(archive, f"{root}Frameworks/{fw}/Info.plist", 1 << 20)
            row.update({"bundle_id": _str(fi.get("CFBundleIdentifier")),
                        "version": _str(fi.get("CFBundleShortVersionString") or fi.get("CFBundleVersion")),
                        "minimum_os": _str(fi.get("MinimumOSVersion"))})
            exe = fi.get("CFBundleExecutable") if isinstance(fi.get("CFBundleExecutable"), str) else exe
        except (FetchError, plist.PlistError):
            row["error"] = "Info.plist unreadable"
        row["privacy_manifest"] = f"{root}Frameworks/{fw}/PrivacyInfo.xcprivacy" in by_name
        framework_rows.append(row)
        jobs.append(("framework", f"{fw}/{exe}", f"{root}Frameworks/{fw}/{exe}"))
    plugin_rows = []
    for pl in plugins[:50]:
        row = {"name": clean(pl, 100)}
        exe = pl[:-len(".appex")]
        try:
            pi = _plist_at(archive, f"{root}PlugIns/{pl}/Info.plist", 1 << 20)
            ext = pi.get("NSExtension") if isinstance(pi.get("NSExtension"), dict) else {}
            row.update({"bundle_id": _str(pi.get("CFBundleIdentifier")),
                        "extension_point": _str(ext.get("NSExtensionPointIdentifier")),
                        "version": _str(pi.get("CFBundleShortVersionString"))})
            exe = pi.get("CFBundleExecutable") if isinstance(pi.get("CFBundleExecutable"), str) else exe
        except (FetchError, plist.PlistError):
            row["error"] = "Info.plist unreadable"
        plugin_rows.append(row)
        jobs.append(("extension", f"{pl}/{exe}", f"{root}PlugIns/{pl}/{exe}"))
    for d in dylibs[:100]:
        jobs.append(("dylib", d, f"{root}Frameworks/{d}"))

    unencrypted_binaries = 0
    skipped = 0
    for role, label, entry in jobs:
        member = by_name.get(entry)
        if member is None or member.is_dir():
            continue
        if not budget.take("binaries"):
            skipped += 1
            continue
        try:
            report = analyse_macho(archive, member, budget, keep_dylibs=role == "main executable")
        except AnalyseError as exc:
            warnings.append(f"{clean(label, 80)}: {exc}")
            break
        for a in report.get("archs", []):
            if not a["encrypted"]:
                unencrypted_binaries += 1
        row = {"path": clean(entry[len(root):], 200), "role": role, "size": member.file_size, **report}
        binaries.append(row)
    if skipped:
        warnings.append(f"{skipped} more binaries were not read (limit {MAX_BINARIES})")

    # -- strings of unencrypted pieces only
    for n in sorted(by_name):
        if not n.startswith(root) or not n.lower().endswith(TEXT_EXT) or n.endswith("/"):
            continue
        member = by_name[n]
        if member.file_size > (1 << 20) or not budget.take("text", member.file_size):
            continue
        data = zipguard.read_entry(archive, n, 1 << 20)
        collector.add_all(_text_strings(data), clean(n[len(root):], 120))
    for row, member_name in ((b, root + b["path"]) for b in binaries):
        member = by_name.get(member_name)
        archs = row.get("archs") or []
        if member is None or not archs or any(a["encrypted"] for a in archs):
            continue
        if member.file_size > (96 << 20) or not budget.take("strings", member.file_size):
            continue
        _scan_binary_strings(archive, member, collector, row["path"], budget)

    # -- entitlements, signing, profile
    main = next((b for b in binaries if b["role"] == "main executable"), None)
    main_arch = None
    if main and main.get("archs"):
        main_arch = next((a for a in main["archs"] if a["cpu"] == "arm64"), main["archs"][0])
    entitlements = None
    signing = None
    if main_arch and main_arch.get("signature"):
        sig = main_arch["signature"]
        entitlements = sig.get("entitlements")
        cd = sig.get("code_directory") or {}
        certs = sig.get("signer_certificates") or []
        signing = {"identifier": cd.get("identifier", ""), "team_id": cd.get("team_id", ""),
                   "hash_type": cd.get("hash_type", ""), "adhoc": cd.get("adhoc", False),
                   "cdhash": cd.get("cdhash", ""), "certificates": certs,
                   "note": "the certificate chain is shown, not checked against Apple's roots"}
    profile = _profile(archive, root + "embedded.mobileprovision") \
        if root + "embedded.mobileprovision" in by_name else None
    privacy = [_privacy(archive, n) for n in privacy_files]
    metadata = _itunes(archive, "iTunesMetadata.plist") if "iTunesMetadata.plist" in by_name else {}

    # -- trackers
    ios_names = [f[:-len(".framework")] for f in frameworks]
    for b in binaries:
        for a in b.get("archs", []):
            for d in a.get("_dylibs", []):
                ios_names.append(d.rsplit("/", 1)[-1])
    hits = trackers.match_ios(ios_names)
    for tracker, hosts in trackers.match_hosts(collector.hosts()).items():
        hits.setdefault(tracker, []).extend(hosts)
    tracker_rows = [{"name": t, "category": trackers.category_of(t), "evidence": [clean(e, 100) for e in ev[:5]]}
                    for t, ev in sorted(hits.items())]
    for b in binaries:
        for a in b.get("archs", []):
            a.pop("_dylibs", None)

    encrypted = [b["path"] for b in binaries if any(a["encrypted"] for a in b.get("archs", []))]
    ats = _ats(info)
    findings = _findings(summary, ats, entitlements, profile, encrypted, privacy, tracker_rows,
                         signing, main is None)
    return {
        "kind": "ipa", "file": {"name": clean(file_name, 200)},
        "summary": summary, "ats": ats, "entitlements": entitlements, "signing": signing,
        "provisioning_profile": profile, "binaries": binaries,
        "frameworks": framework_rows, "extensions": plugin_rows, "dylibs": [clean(d, 100) for d in dylibs],
        "privacy_manifests": privacy, "store_metadata": metadata,
        "fairplay": {"encrypted_binaries": [clean(e, 120) for e in encrypted],
                     "unencrypted_binary_slices": unencrypted_binaries,
                     "sinf_files": sc_info[:20],
                     "note": "Encrypted (FairPlay) executables are not decrypted; their code is "
                             "not analysed."},
        "network": collector.report(), "trackers": tracker_rows,
        "tracker_list": trackers.LIST_NAME, "findings": findings, "warnings": warnings,
        "limits": sorted(budget.exhausted),
        "archive": {"entries": len(infos), "unpacked_bytes": sum(i.file_size for i in infos)},
    }


def _findings(summary, ats, entitlements, profile, encrypted, privacy, trackers_found, signing,
              no_main) -> list[dict]:
    out = []

    def add(level, text):
        out.append({"level": level, "text": text})

    if no_main:
        add("info", "The main executable named by Info.plist was not found in the archive.")
    if ats.get("arbitrary_loads"):
        add("high", "App Transport Security allows arbitrary insecure loads (NSAllowsArbitraryLoads).")
    for exc in ats.get("exceptions", []):
        if exc["allows_insecure_http"]:
            add("medium", f"ATS exception: plain HTTP allowed for {exc['domain']}.")
    if isinstance(entitlements, dict) and entitlements.get("get-task-allow") is True:
        add("high", "The app is signed with get-task-allow: a debuggable development build.")
    if profile and profile.get("provisions_all_devices"):
        add("info", "The embedded provisioning profile is an enterprise one (all devices).")
    if signing and signing.get("adhoc"):
        add("medium", "The code signature is ad hoc (no certificate).")
    if encrypted:
        add("info", f"{len(encrypted)} executable(s) are FairPlay-encrypted; their code was not read.")
    if any(p.get("tracking") for p in privacy):
        add("medium", "A privacy manifest declares tracking.")
    if trackers_found:
        add("medium", f"{len(trackers_found)} known tracker / ad SDK(s) are present.")
    perms = summary.get("permission_strings") or {}
    if perms:
        add("info", f"The app asks for {len(perms)} permission(s) with a usage text.")
    return out


def _walk_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _walk_strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _walk_strings(v)


def _text_strings(data: bytes):
    """Strings out of a resource file: a plist's strings, a JSON's strings,
    else the lines of the (UTF-8 / UTF-16) text."""
    try:
        if data[:6] == b"bplist" or data.lstrip()[:5] == b"<?xml":
            yield from _walk_strings(jsonable(plist.load(data)))
            return
    except plist.PlistError:
        pass
    text = None
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace")
    else:
        text = data.decode("utf-8", "replace")
    if text.lstrip()[:1] in ("{", "["):
        try:
            yield from _walk_strings(json.loads(text))
            return
        except (ValueError, RecursionError):
            pass
    for line in text.splitlines()[:20000]:
        yield line[:2048]


_ASCII_URL = re.compile(rb"(?i)(?:https?|wss?|ftp)://[\x21-\x7e]{4,300}")
_ASCII_AIZA = re.compile(rb"AIza[0-9A-Za-z_-]{35}")


def _scan_binary_strings(archive, member, collector: Collector, label: str, budget: Budget) -> None:
    tail = b""
    for chunk in zipguard.iter_entry(archive, member):
        data = tail + chunk
        found = [m.group(0).decode("ascii", "replace") for m in _ASCII_URL.finditer(data)]
        found += [m.group(0).decode("ascii", "replace") for m in _ASCII_AIZA.finditer(data)]
        collector.add_all(found[:5000], label)
        tail = data[-512:]
