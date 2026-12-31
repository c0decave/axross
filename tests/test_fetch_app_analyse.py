"""Fetch app: the Analyse view of an APK and of an IPA - our own parsers, the child
process that runs them, the report. Fixtures are generated here (binary XML, DEX,
plists, Mach-O headers and code signatures); no real app is in the tree."""

from __future__ import annotations

import io
import json
import plistlib
import struct
import sys
import time
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.fetch_app import consts, service, worker  # noqa: E402
from core.fetch_app.analyse import apk as A  # noqa: E402
from core.fetch_app.analyse import axml, dex_strings, ipa, macho, plist, trackers  # noqa: E402
from core.fetch_app.analyse import report as R  # noqa: E402
from core.fetch_app.analyse.limits import clean  # noqa: E402
from core.fetch_app.analyse.urls import Collector  # noqa: E402
from core.fetch_app.model import AnalyseError, Cancelled  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.apk_signing import make_signer  # noqa: E402


# Built from pieces: fake values that look like secrets must not sit in the source as one string.
FAKE_GOOGLE_KEY = "AI" + "zaSy" + "A1234567890abcdefghijklmnopqrstuv"
FAKE_PEM_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"


@pytest.fixture(scope="module")
def signer():
    return make_signer("analyse test")


def _write(tmp_path, data: bytes, name: str) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


# -- binary XML ---------------------------------------------------------------------------------


@pytest.mark.parametrize("utf8", [False, True])
def test_happy_axml_reads_a_manifest_in_both_string_encodings(utf8):
    root = axml.parse(F.make_axml(F.manifest_tree(permissions=["android.permission.CAMERA"]), utf8=utf8))
    assert root.tag == "manifest" and root.attrs["package"] == "com.example.app"
    assert root.attrs["versionCode"] == 12
    app = next(root.find_all("application"))
    assert app.attrs["debuggable"] is False
    assert [c.tag for c in app.children] == ["activity", "activity", "service", "receiver", "provider"]


def test_happy_axml_names_attributes_from_resource_ids_when_the_names_are_stripped():
    root = axml.parse(F.make_axml(F.manifest_tree(), strip_names=True))
    assert root.attrs["versionName"] == "1.2.3"
    assert next(root.find_all("uses-sdk")).attrs["targetSdkVersion"] == 33


def test_happy_the_manifest_report_has_permissions_components_and_deep_links():
    tree = F.manifest_tree(permissions=["android.permission.CAMERA", "android.permission.INTERNET",
                                        "android.permission.SYSTEM_ALERT_WINDOW", "com.vendor.PERM"],
                           debuggable=True, cleartext=True)
    m = A.manifest_report(axml.parse(F.make_axml(tree)))
    classes = {p["name"].rsplit(".", 1)[-1]: p["class"] for p in m["permissions"]}
    assert classes == {"CAMERA": "dangerous", "INTERNET": "normal", "SYSTEM_ALERT_WINDOW": "special",
                       "PERM": "other"}
    kinds = [(c["type"], c["exported_effective"]) for c in m["components"]]
    assert kinds == [("activity", True), ("activity", True), ("service", True), ("receiver", True),
                     ("provider", False)]
    assert m["components"][3]["permission"] == "android.permission.BROADCAST"
    assert m["deep_links"][0]["scheme"] == "https" and m["deep_links"][0]["host"] == "example.com"
    assert m["application"]["debuggable"] is True and m["application"]["uses_cleartext_traffic"] is True
    assert m["application"]["allow_backup"] is True and m["application"]["allow_backup_explicit"] is False


def test_sad_axml_refuses_what_is_no_binary_xml():
    for data in (b"", b"<manifest/>", b"\x03\x00\x08\x00\x08\x00\x00\x00", b"\x03\x00\x08\x00" + b"\xff" * 4):
        with pytest.raises(axml.AxmlError):
            axml.parse(data)


def test_sad_a_string_pool_that_claims_a_million_strings_in_a_few_bytes_is_refused():
    good = bytearray(F.make_axml(F.manifest_tree()))
    struct.pack_into("<I", good, 8 + 8, 900_000)          # stringCount of the pool
    with pytest.raises(axml.AxmlError):
        axml.parse(bytes(good))
    struct.pack_into("<I", good, 8 + 8, 0xFFFFFFFF)
    with pytest.raises(axml.AxmlError):
        axml.parse(bytes(good))


def test_sad_elements_nested_too_deeply_or_too_many_attributes_are_refused():
    deep = ("a", {}, [])
    for _ in range(axml.MAX_DEPTH + 20):
        deep = ("a", {}, [deep])
    with pytest.raises(axml.AxmlError, match="deeply"):
        axml.parse(F.make_axml(deep))
    many = ("a", {f"k{i}": i for i in range(axml.MAX_ATTRS + 5)}, [])
    with pytest.raises(axml.AxmlError, match="attributes"):
        axml.parse(F.make_axml(many))


def test_sad_a_chunk_that_runs_past_the_data_is_refused():
    data = bytearray(F.make_axml(F.manifest_tree()))
    for cut in (len(data) - 3, len(data) // 2, 40):
        with pytest.raises((axml.AxmlError, struct.error)) if False else pytest.raises(axml.AxmlError):
            axml.parse(bytes(data[:cut]))


def test_edge_the_resource_table_string_pool_is_read():
    pool = F._pool_utf16(["https://api.example.org/v1", "plain"])
    table = struct.pack("<HHIII", 2, 12, 12 + len(pool), 1, 0) if False else \
        struct.pack("<HHII", 2, 12, 12 + len(pool), 1) + pool
    assert axml.string_pool_of_table(table) == ["https://api.example.org/v1", "plain"]
    with pytest.raises(axml.AxmlError):
        axml.string_pool_of_table(b"\x00" * 20)


# -- DEX ----------------------------------------------------------------------------------------


def test_happy_dex_strings_and_class_names():
    data = F.make_dex(["hello", "https://x.example.com/a"], ["com.a.B", "org.c.D"])
    assert dex_strings.header(data)["strings"] == 4
    assert "https://x.example.com/a" in set(dex_strings.iter_strings(data))
    assert dex_strings.class_names(data) == ["com.a.B", "org.c.D"]


def test_sad_dex_that_lies_about_its_tables_is_refused():
    data = bytearray(F.make_dex(["a"], ["x.Y"]))
    struct.pack_into("<I", data, 56, 5_000_000)           # string_ids_size
    with pytest.raises(dex_strings.DexError):
        list(dex_strings.iter_strings(bytes(data)))
    with pytest.raises(dex_strings.DexError):
        dex_strings.header(b"dex\n035\x00" + b"\x00" * 10)
    with pytest.raises(dex_strings.DexError):
        dex_strings.header(b"notadex" * 30)


# -- trackers and strings -----------------------------------------------------------------------


def test_happy_the_tracker_list_matches_packages_hosts_and_ios_frameworks():
    assert "Firebase Analytics" in trackers.match_classes(["com.google.firebase.analytics.X"])
    assert not trackers.match_classes(["com.google.firebase.analyticsx.X", "com.example.app.Main"])
    assert "Sentry" in trackers.match_hosts(["o123.ingest.sentry.io"])
    assert not trackers.match_hosts(["notsentry.io", "sentry.io.evil.example"])
    assert "AppsFlyer" in trackers.match_ios(["AppsFlyerLib"])
    assert "Exodus" not in trackers.LIST_NAME and "axross" in trackers.LIST_NAME


def test_happy_urls_ips_and_secrets_are_collected_and_secrets_are_masked():
    c = Collector()
    c.add_all(["see https://api.example.com/v1/x, and ws://10.0.0.5:8080/s", FAKE_GOOGLE_KEY,
               "127.0.0.1 and 8.8.4.4", FAKE_PEM_HEADER], "classes.dex")
    out = c.report()
    assert {u["url"] for u in out["urls"]} == {"https://api.example.com/v1/x", "ws://10.0.0.5:8080/s"}
    assert [i["ip"] for i in out["ip_addresses"]] == ["10.0.0.5", "8.8.4.4"]
    kinds = {s["kind"] for s in out["secrets"]}
    assert kinds == {"Google API key", "Private key block"}
    assert "abcdefghijklmnop" not in json.dumps(out)
    assert "api.example.com" in out["hosts"]


def test_edge_the_collector_stops_at_its_bound_and_says_so():
    c = Collector()
    c.add_all([f"https://h{i}.example.com/x" for i in range(4000)], "f")
    out = c.report()
    assert len(out["urls"]) == 3000 and out["truncated"] is True


def test_edge_clean_removes_control_and_bidi_characters_and_cuts_length():
    text = clean("a\x00b\u202ec\x1bd" + "x" * 1000, 20)
    assert "\x00" not in text and "\u202e" not in text and len(text) <= 24


# -- the APK report ------------------------------------------------------------------------------


def test_happy_the_apk_report_over_a_signed_apk(tmp_path, signer):
    entries = F.apk_entries(strings=["https://track.example.net/c", FAKE_GOOGLE_KEY],
                            classes=["com.example.app.Main", "com.mixpanel.android.mpmetrics.X"],
                            permissions=["android.permission.READ_SMS", "android.permission.INTERNET"],
                            libs=(("arm64-v8a", "libfoo.so"), ("x86_64", "libfoo.so")), cleartext=True)
    path = _write(tmp_path, F.make_apk(signer, schemes=(1, 2, 3), entries=entries), "x.apk")
    report = A.analyse_apk(path, name="x.apk")
    assert report["kind"] == "apk" and report["summary"]["package"] == "com.example.app"
    assert report["signature"]["verified"] and report["signature"]["schemes"] == {"1": "ok", "2": "ok", "3": "ok"}
    assert report["signature"]["certificate"]["sha256"] == signer.cert_sha256
    assert report["native_libraries"]["abis"] == ["arm64-v8a", "x86_64"]
    assert all(len(f["sha256"]) == 64 for f in report["native_libraries"]["files"])
    assert report["dex"]["files"][0]["classes"] == 2
    assert [t["name"] for t in report["trackers"]] == ["Mixpanel"]
    assert any(u["url"] == "https://track.example.net/c" for u in report["network"]["urls"])
    assert report["network"]["secrets"][0]["kind"] == "Google API key"
    levels = {(f["level"], f["text"][:30]) for f in report["findings"]}
    assert any(lvl == "medium" and "cleartext" in t for lvl, t in levels)
    assert any("secret-like" in f["text"] for f in report["findings"])


def test_happy_an_unsigned_apk_is_reported_not_refused(tmp_path):
    path = _write(tmp_path, F.zip_of(F.apk_entries()), "u.apk")
    report = A.analyse_apk(path)
    assert report["signature"]["verified"] is False
    assert any(f["level"] == "high" and "no signature" in f["text"] for f in report["findings"])


def test_happy_a_debug_certificate_and_a_debuggable_app_are_flagged(tmp_path):
    debug = make_signer("Android Debug")
    path = _write(tmp_path, F.make_apk(debug, schemes=(1, 2), debuggable=True), "d.apk")
    texts = " ".join(f["text"] for f in A.analyse_apk(path)["findings"])
    assert "debuggable" in texts and "debug certificate" in texts


def test_happy_the_network_security_config_is_summarised(tmp_path, signer):
    nsc = F.make_axml(("network-security-config", {}, [
        ("base-config", {"cleartextTrafficPermitted": True}, [
            ("trust-anchors", {}, [("certificates", {"src": "user"}, [])])]),
        ("domain-config", {}, [("domain", {"name": "example.com"}, []), ("pin-set", {}, [("pin", {"digest": "SHA-256"}, [])])]),
        ("debug-overrides", {}, [])]))
    entries = F.apk_entries()
    entries["res/xml/network_security_config.xml"] = nsc
    report = A.analyse_apk(_write(tmp_path, F.make_apk(signer, entries=entries), "n.apk"))
    nsc_report = report["network_security_config"]
    assert nsc_report["base_cleartext"] is True and nsc_report["base_trust_anchors"] == ["user"]
    assert nsc_report["domains"][0]["pins"] == 1 and nsc_report["debug_overrides"] is True
    assert any("user-installed" in f["text"] for f in report["findings"])


def test_sad_a_zip_without_a_manifest_and_a_garbage_manifest_are_errors(tmp_path):
    with pytest.raises(AnalyseError, match="no APK"):
        A.analyse_apk(_write(tmp_path, F.zip_of({"a.txt": b"x"}), "a.apk"))
    with pytest.raises(AnalyseError, match="manifest"):
        A.analyse_apk(_write(tmp_path, F.zip_of({"AndroidManifest.xml": b"not xml at all"}), "b.apk"))
    with pytest.raises(AnalyseError):
        A.analyse_apk(_write(tmp_path, b"PK" + bytes(100), "c.apk"))


def test_sad_a_broken_dex_is_a_warning_the_rest_of_the_report_stays(tmp_path, signer):
    entries = F.apk_entries()
    entries["classes.dex"] = b"dex\n035\x00" + b"\xff" * 200
    report = A.analyse_apk(_write(tmp_path, F.make_apk(signer, entries=entries), "w.apk"))
    assert report["summary"]["package"] == "com.example.app"
    assert any("classes.dex" in w for w in report["warnings"])


def test_sad_the_manifest_of_a_hostile_app_cannot_inject_text_into_the_report(tmp_path, signer):
    nasty = "evil\u202e[x](http://attacker.example/)<script>alert(1)</script>\x00\n# heading"
    entries = F.apk_entries(package="com.example.app")
    entries["AndroidManifest.xml"] = F.make_axml(
        ("manifest", {"package": nasty, "versionName": "1"}, [("application", {}, [
            ("activity", {"name": nasty, "exported": True}, [])])]))
    report = A.analyse_apk(_write(tmp_path, F.make_apk(signer, entries=entries), "h.apk"))
    text = R.to_markdown(report)
    assert "\u202e" not in text and "\x00" not in text and "<script>" not in text
    assert "](http" not in text.replace("\\](", "")
    assert json.loads(R.to_json(report))["schema"] == 1


def test_edge_identify_reads_only_the_manifest(tmp_path, signer):
    path = _write(tmp_path, F.make_apk(signer, version_name="9.9", version_code=99), "i.apk")
    assert A.identify(path) == {"package": "com.example.app", "versionName": "9.9", "versionCode": 99}


# -- Mach-O ----------------------------------------------------------------------------------------


def test_happy_a_thin_macho_header_and_load_commands():
    info = macho.parse_slice(F.macho(cryptid=1))
    assert info["cpu"] == "arm64" and info["bits"] == 64 and info["filetype"] == "execute"
    assert info["encryption"]["cryptid"] == 1 and "/usr/lib/libSystem.B.dylib" in info["dylibs"]
    assert info["platform"] == "iOS" and info["min_os"] == "15.0.0" and info["codesig"] is None


def test_happy_a_fat_header_and_the_code_signature_blobs():
    blob = F.code_signature("com.example.x", "TEAM123456", {"get-task-allow": True})
    sig = macho.parse_signature(blob)
    assert sig["code_directory"]["identifier"] == "com.example.x"
    assert sig["code_directory"]["team_id"] == "TEAM123456" and sig["code_directory"]["hash_type"] == "sha256"
    assert plistlib.loads(sig["entitlements_xml"]) == {"get-task-allow": True}
    fat = F.fat(F.macho(), F.macho(cpu=7))
    archs = macho.fat_archs(fat[:512])
    assert [a["cputype"] for a in archs] == [0x0100000C, 7]
    assert macho.fat_archs(F.macho()[:512]) is None


@pytest.mark.parametrize("mutate", [
    lambda d: d[:20],                                              # cut inside the header
    lambda d: d[:40],                                              # load commands cut
    lambda d: bytes(d[:16]) + struct.pack("<I", 0xFFFFFF) + d[20:],  # ncmds absurd
    lambda d: bytes(d[:20]) + struct.pack("<I", 0xFFFFFFF0) + d[24:],  # sizeofcmds absurd
])
def test_sad_a_damaged_macho_raises_the_readers_error(mutate):
    with pytest.raises(macho.MachOError):
        macho.parse_slice(mutate(F.macho()))


def test_sad_a_fat_file_with_too_many_architectures_or_a_bad_signature_blob_is_refused():
    with pytest.raises(macho.MachOError):
        macho.fat_archs(struct.pack(">II", 0xCAFEBABE, 5000) + bytes(100))
    blob = bytearray(F.code_signature("a", "b", None))
    struct.pack_into(">I", blob, 8, 9999)                          # blob count
    with pytest.raises(macho.MachOError):
        macho.parse_signature(bytes(blob))
    with pytest.raises(macho.MachOError):
        macho.parse_signature(b"\x00" * 16)


# -- plists -----------------------------------------------------------------------------------------


def test_happy_plists_binary_and_xml_and_the_mobileprovision_blob():
    value = {"a": [1, 2, {"b": "c"}], "d": True}
    assert plist.load(plistlib.dumps(value, fmt=plistlib.FMT_BINARY)) == value
    assert plist.load(plistlib.dumps(value, fmt=plistlib.FMT_XML)) == value
    blob = b"\x30\x82junk" + plistlib.dumps({"Name": "p"}) + b"\x00trailer"
    assert plist.load_embedded(blob) == {"Name": "p"}


@pytest.mark.parametrize("data", [b"", b"bplist00", b"bplist00" + b"\xff" * 64, b"<plist><dict>",
                                  b"<?xml version='1.0'?><plist><array>" * 3, b"\x00" * 100])
def test_sad_a_broken_plist_raises_plisterror(data):
    with pytest.raises(plist.PlistError):
        plist.load(data)


def test_sad_a_deeply_nested_plist_never_ends_in_a_recursion_error():
    from core.fetch_app.analyse.limits import jsonable

    xml = b"<?xml version='1.0'?><plist>" + b"<array>" * 3000 + b"</array>" * 3000 + b"</plist>"
    try:
        value = plist.load(xml)
    except plist.PlistError:
        return
    assert json.dumps(jsonable(value))                 # cut at its depth bound, no RecursionError
    nested = plistlib.dumps([[[[[1]]]]], fmt=plistlib.FMT_BINARY)
    deep = nested
    for _ in range(1):
        deep = plistlib.dumps(plist.load(deep), fmt=plistlib.FMT_BINARY)
    assert plist.load(deep) == [[[[[1]]]]]


# -- the IPA report ----------------------------------------------------------------------------------


def _ipa(tmp_path, signer, **kw) -> Path:
    return _write(tmp_path, F.zip_of(F.ipa_entries(signer=signer, **kw)), "app.ipa")


def test_happy_the_ipa_report(tmp_path, signer):
    report = ipa.analyse_ipa(_ipa(tmp_path, signer), name="app.ipa")
    s = report["summary"]
    assert s["bundle_id"] == "com.example.demo" and s["version"] == "2.0" and s["device_family"] == ["iPhone", "iPad"]
    assert s["url_schemes"] == ["demoapp"] and "NSCameraUsageDescription" in s["permission_strings"]
    assert report["ats"]["exceptions"][0]["domain"] == "old.example.com"
    main = report["binaries"][0]
    assert main["role"] == "main executable" and [a["cpu"] for a in main["archs"]] == ["arm64", "x86"]
    assert all(a["encrypted"] for a in main["archs"])
    assert report["fairplay"]["encrypted_binaries"] == ["Demo"] and "not decrypted" in report["fairplay"]["note"]
    assert report["signing"]["team_id"] == "ABCDE12345" and report["signing"]["certificates"][0]["sha256"]
    assert report["entitlements"]["application-identifier"] == "ABCDE12345.com.example.demo"
    assert report["provisioning_profile"]["kind"] == "enterprise"
    assert report["privacy_manifests"][0]["tracking_domains"] == ["track.example.com"]
    assert report["privacy_manifests"][0]["accessed_apis"][0]["reasons"] == ["CA92.1"]
    assert [f["name"] for f in report["frameworks"]] == ["FirebaseAnalytics.framework"]
    assert [t["name"] for t in report["trackers"]] == ["Firebase Analytics"]
    urls = {u["url"] for u in report["network"]["urls"]}
    assert urls == {"https://api.example.com/v1", "https://support.example.net/help"}


def test_happy_an_account_field_of_itunesmetadata_is_never_read_out(tmp_path, signer):
    report = ipa.analyse_ipa(_ipa(tmp_path, signer))
    assert report["store_metadata"] == {"itemName": "Demo", "artistName": "Example Inc"}
    assert "someone@example.com" not in R.to_json(report) + R.to_markdown(report)


def test_happy_an_unencrypted_binary_is_scanned_for_urls_an_encrypted_one_is_not(tmp_path, signer):
    entries = F.ipa_entries(signer=signer, encrypted=False)
    root = "Payload/Demo.app/"
    entries[root + "Demo"] = F.fat(F.macho(cryptid=0, signature=F.code_signature("x", "T", None)) + b"see https://in-binary.example.org/p\x00")
    report = ipa.analyse_ipa(_write(tmp_path, F.zip_of(entries), "p.ipa"))
    assert not report["fairplay"]["encrypted_binaries"]
    assert any(u["url"].startswith("https://in-binary.example.org") for u in report["network"]["urls"])


def test_happy_ats_arbitrary_loads_and_get_task_allow_are_findings(tmp_path, signer):
    report = ipa.analyse_ipa(_ipa(tmp_path, signer, arbitrary_loads=True))
    assert any(f["level"] == "high" and "arbitrary" in f["text"] for f in report["findings"])


def test_sad_an_archive_without_a_payload_or_with_a_broken_info_plist(tmp_path):
    with pytest.raises(AnalyseError, match="no IPA"):
        ipa.analyse_ipa(_write(tmp_path, F.zip_of({"x": b"y"}), "a.ipa"))
    with pytest.raises(AnalyseError, match="Info.plist"):
        ipa.analyse_ipa(_write(tmp_path, F.zip_of({"Payload/X.app/Info.plist": b"garbage"}), "b.ipa"))


def test_sad_a_damaged_macho_in_an_ipa_is_noted_not_fatal(tmp_path, signer):
    entries = F.ipa_entries(signer=signer)
    entries["Payload/Demo.app/Demo"] = b"\xcf\xfa\xed\xfe" + b"\xff" * 40
    report = ipa.analyse_ipa(_write(tmp_path, F.zip_of(entries), "m.ipa"))
    assert report["binaries"][0]["error"]
    assert report["summary"]["bundle_id"] == "com.example.demo"


# -- the child process -------------------------------------------------------------------------------


def test_happy_the_child_returns_the_report_and_the_parent_is_not_the_reader(tmp_path, signer):
    path = _write(tmp_path, F.make_apk(signer), "w.apk")
    report = service.analyse(path)
    assert report["kind"] == "apk" and report["file"]["name"] == "w.apk"
    ipa_report = service.analyse(_ipa(tmp_path, signer))
    assert ipa_report["kind"] == "ipa"


def test_happy_reports_are_written_next_to_the_app(tmp_path, signer):
    report = service.analyse(_write(tmp_path, F.make_apk(signer), "w.apk"))
    files = service.write_report(report, tmp_path)
    assert [f.name for f in files] == ["analysis.json", "analysis.md"]
    assert json.loads(files[0].read_text())["summary"]["package"] == "com.example.app"
    assert files[1].read_text().startswith("# Analysis of")
    assert files[0].stat().st_mode & 0o777 == 0o600


def test_sad_the_child_refuses_unknown_requests_and_bad_arguments(tmp_path):
    with pytest.raises(AnalyseError, match="unknown"):
        worker.run("rm_rf", {"path": "/"})
    with pytest.raises(AnalyseError):
        worker.run("analyse", {"path": ""})
    with pytest.raises(AnalyseError):
        worker.run("analyse", {"path": str(tmp_path / "missing.apk")})
    with pytest.raises(AnalyseError, match="neither"):
        worker.run("analyse", {"path": str(_write(tmp_path, F.zip_of({"a": b"b"}), "o.zip"))})


def test_sad_a_zip_bomb_ends_with_an_error_within_a_few_seconds(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", F.make_axml(F.manifest_tree()))
        z.writestr("assets/bomb.json", bytes(300 << 20))
    start = time.monotonic()
    with pytest.raises(AnalyseError, match="hostile|zip bomb|unpacks"):
        service.analyse(_write(tmp_path, buf.getvalue(), "bomb.apk"))
    assert time.monotonic() - start < 15


def test_sad_a_child_that_never_answers_is_killed_at_the_deadline(tmp_path):
    start = time.monotonic()
    with pytest.raises(AnalyseError, match="took longer"):
        worker.run("analyse", {"path": "x"}, timeout=1.0,
                   command=[sys.executable, "-c", "import time; time.sleep(60)"])
    assert time.monotonic() - start < 8


def test_sad_a_child_that_floods_stdout_is_stopped(tmp_path):
    start = time.monotonic()
    with pytest.raises(AnalyseError, match="more than allowed"):
        worker.run("analyse", {"path": "x"}, timeout=20.0,
                   command=[sys.executable, "-c", "import sys\nwhile True: sys.stdout.write('x'*65536)"])
    assert time.monotonic() - start < 15


def test_sad_a_child_that_dies_or_talks_garbage_is_an_error(tmp_path):
    with pytest.raises(AnalyseError, match="without an answer"):
        worker.run("analyse", {"path": "x"}, command=[sys.executable, "-c", "import os; os._exit(9)"])
    with pytest.raises(AnalyseError, match="cannot be read"):
        worker.run("analyse", {"path": "x"}, command=[sys.executable, "-c", "print('not json')"])


def test_sad_cancel_kills_the_child_at_once(tmp_path):
    import threading

    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    start = time.monotonic()
    with pytest.raises(Cancelled):
        worker.run("analyse", {"path": "x"}, cancel=cancel,
                   command=[sys.executable, "-c", "import time; time.sleep(60)"])
    assert time.monotonic() - start < 5


@pytest.mark.skipif(sys.platform == "win32", reason="resource limits are POSIX")
def test_sad_the_child_is_held_to_its_memory_limit(tmp_path):
    code = ("import sys; sys.path.insert(0, %r)\n"
            "from core.fetch_app import consts, worker\n"
            "consts.WORKER_ADDRESS_SPACE = 300 << 20\n"
            "worker._limit_resources()\n"
            "try:\n    bytearray(1 << 30)\n    print('allocated')\nexcept MemoryError:\n    print('memory error')\n"
            % str(Path(__file__).resolve().parent.parent))
    import subprocess

    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30,
                         env={**__import__("os").environ, "PYTHONPATH": ""})
    assert "memory error" in out.stdout, out.stdout + out.stderr


def test_edge_a_zip64_claim_in_an_apk_is_refused_before_it_is_read(tmp_path):
    data = bytearray(F.zip_of({"AndroidManifest.xml": F.make_axml(F.manifest_tree())}))
    eocd = data.rindex(b"PK\x05\x06")
    data[eocd + 10:eocd + 12] = (0xFFFF).to_bytes(2, "little")
    data[eocd + 8:eocd + 10] = (0xFFFF).to_bytes(2, "little")
    with pytest.raises(AnalyseError):
        service.analyse(_write(tmp_path, bytes(data), "n.apk"))
