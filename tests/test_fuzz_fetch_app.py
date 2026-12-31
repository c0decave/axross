"""Fetch app: the parsers of untrusted files, fed mutated fixtures.

The contract of every parser (as in the hostile-server suites): it returns data or raises
its own error class - never IndexError, KeyError, struct.error, RecursionError, a
UnicodeError or any other "programming error" - and it ends within a deadline, however
the bytes were cut, flipped, duplicated or filled with absurd counts. ``AXROSS_FUZZ_ITERATIONS``
raises the number of mutants per fixture.
"""

from __future__ import annotations

import io
import json
import plistlib
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.fetch_app import apk_verify, fdroid, fdroid_index, jar_verify  # noqa: E402
from core.fetch_app.analyse import apk as A  # noqa: E402
from core.fetch_app.analyse import axml, dex_strings, ipa, macho, plist  # noqa: E402
from core.fetch_app.model import AnalyseError, FetchError  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.apk_signing import make_signer  # noqa: E402
from tests.fuzz_testkit import check_contract, iterations, mutants  # noqa: E402

N = iterations(150)
DEADLINE = 10.0


@pytest.fixture(scope="module")
def signer():
    return make_signer("fuzz")


def test_edge_axml_mutants_raise_only_axmlerror():
    corpus = [F.make_axml(F.manifest_tree(permissions=["android.permission.CAMERA"])),
              F.make_axml(F.manifest_tree(), utf8=True), F.make_axml(F.manifest_tree(), strip_names=True)]
    for data in mutants(corpus, 1, N):
        check_contract(lambda d=data: axml.parse(d), (axml.AxmlError,), DEADLINE, "axml")


def test_edge_resource_table_pool_mutants_raise_only_axmlerror():
    pool = F._pool_utf16(["a", "https://x.example.org", "b" * 300])
    import struct
    table = struct.pack("<HHII", 2, 12, 12 + len(pool), 1) + pool
    for data in mutants([table], 2, N):
        check_contract(lambda d=data: axml.string_pool_of_table(d), (axml.AxmlError,), DEADLINE, "arsc")


def test_edge_dex_mutants_raise_only_dexerror():
    corpus = [F.make_dex(["a", "https://x.example.com"], ["com.a.B", "org.c.D"])]
    for data in mutants(corpus, 3, N * 3):
        def run(d=data):
            info = dex_strings.header(d)
            list(dex_strings.iter_strings(d, info))
            return dex_strings.class_names(d, info)

        check_contract(run, (dex_strings.DexError,), DEADLINE, "dex")


def test_edge_plist_mutants_raise_only_plisterror():
    value = {"a": [1, 2.5, "x", {"b": b"\x00\x01"}], "c": True}
    corpus = [plistlib.dumps(value, fmt=plistlib.FMT_BINARY), plistlib.dumps(value, fmt=plistlib.FMT_XML)]
    for data in mutants(corpus, 4, N * 2):
        check_contract(lambda d=data: plist.load(d), (plist.PlistError,), DEADLINE, "plist")


def test_edge_macho_and_signature_mutants_raise_only_macho_error():
    sig = F.code_signature("com.example.x", "TEAM123456", {"get-task-allow": False})
    thin = F.macho(cryptid=1, signature=sig)
    for data in mutants([thin[:600], F.fat(thin, F.macho(cpu=7))[:600]], 5, N * 3):
        def run(d=data):
            if macho.fat_archs(d) is None:
                return macho.parse_slice(d)
            return None

        check_contract(run, (macho.MachOError,), DEADLINE, "macho")
    for data in mutants([sig], 6, N * 3):
        check_contract(lambda d=data: macho.parse_signature(d), (macho.MachOError,), DEADLINE, "sig")


def test_edge_jar_signature_mutants_raise_only_fetch_errors(signer):
    key, cert, _d, _f = F.rsa_signer()
    entries = F.jar_sign({"a.txt": b"one", "b.bin": bytes(range(200))}, key, cert)
    for name in ("META-INF/CERT.RSA", "META-INF/CERT.SF", "META-INF/MANIFEST.MF"):
        for data in mutants([entries[name]], 7, N):
            changed = dict(entries)
            changed[name] = data
            blob = F.zip_of(changed)

            def run(b=blob):
                return jar_verify.verify_jar(zipfile.ZipFile(io.BytesIO(b)))

            check_contract(run, (FetchError,), DEADLINE, name)


def test_edge_certificates_of_mutants_raise_only_fetch_errors():
    key, cert, _d, _f = F.rsa_signer()
    block = F.jar_sign({"a": b"x"}, key, cert)["META-INF/CERT.RSA"]
    for data in mutants([block], 8, N * 2):
        check_contract(lambda d=data: jar_verify.certificates_of(d), (FetchError,), DEADLINE, "cms")


def test_edge_entry_json_mutants_raise_only_verifyerror():
    entry = json.dumps({"timestamp": 1_800_000_000_000, "version": 30000, "maxAge": 14,
                        "index": {"name": "/index-v2.json", "sha256": "a" * 64, "size": 99},
                        "diffs": {"1": {"name": "/diff/1.json", "sha256": "b" * 64, "size": 5}}}).encode()
    for data in mutants([entry], 9, N * 3):
        check_contract(lambda d=data: fdroid.parse_entry(d, now_ms=1_800_000_000_000),
                       (FetchError,), DEADLINE, "entry.json")


def test_edge_index_mutants_raise_only_analyseerror(tmp_path):
    index = F.fdroid_index({"org.a": F.fdroid_package("org.a", "A", [
        {"name": "1", "code": 1, "apk": b"x", "signers": ["a" * 64]}]), "org.b": {"metadata": {}}}, 1)
    path = tmp_path / "i.json"
    for data in mutants([index], 10, N * 2):
        path.write_bytes(data)

        def run():
            return fdroid_index.search(str(path), [], "a", "https://r.example.org")

        check_contract(run, (AnalyseError,), DEADLINE, "index")


def test_edge_apk_mutants_raise_only_the_modules_errors(tmp_path, signer):
    apk = F.make_apk(signer, schemes=(1, 2, 3))
    path = tmp_path / "m.apk"
    for data in mutants([apk], 11, max(N // 2, 30)):
        path.write_bytes(data)
        check_contract(lambda: A.analyse_apk(path), (AnalyseError,), DEADLINE, "analyse apk")
        check_contract(lambda: apk_verify.verify_apk(path), (FetchError,), DEADLINE, "verify apk")


def test_edge_apk_mutants_with_a_valid_zip_around_a_hostile_manifest_and_dex(tmp_path):
    good = F.apk_entries()
    path = tmp_path / "z.apk"
    for name in ("AndroidManifest.xml", "classes.dex", "res/raw/note.txt"):
        for data in mutants([good[name]], 12, max(N // 2, 30)):
            path.write_bytes(F.zip_of({**good, name: data}))
            check_contract(lambda: A.analyse_apk(path), (AnalyseError,), DEADLINE, name)


def test_edge_ipa_mutants_raise_only_analyseerror(tmp_path, signer):
    entries = F.ipa_entries(signer=signer)
    path = tmp_path / "m.ipa"
    for name in ("Payload/Demo.app/Info.plist", "Payload/Demo.app/Demo", "Payload/Demo.app/embedded.mobileprovision",
                 "Payload/Demo.app/Frameworks/FirebaseAnalytics.framework/PrivacyInfo.xcprivacy",
                 "iTunesMetadata.plist", "Payload/Demo.app/strings.json"):
        for data in mutants([entries[name]], 13, max(N // 3, 20)):
            path.write_bytes(F.zip_of({**entries, name: data}))
            check_contract(lambda: ipa.analyse_ipa(path), (AnalyseError,), DEADLINE, name)
    for data in mutants([F.zip_of(entries)], 14, max(N // 3, 20)):
        path.write_bytes(data)
        check_contract(lambda: ipa.analyse_ipa(path), (AnalyseError,), DEADLINE, "ipa zip")
