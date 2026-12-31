"""Fetch app: the fixes of the independent review (H1, M1-M8, L1-L9) - Janus
polyglots, an invalid v2 / v3 block beside a valid v1, the one ZIP parser,
amplification files, the child's watchdog and environment, the pin file."""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import sys
import threading
import tracemalloc
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import apk_signature as AS  # noqa: E402
from core import zip_layout  # noqa: E402
from core.fetch_app import apk_verify as AV  # noqa: E402
from core.fetch_app import fdroid, layout, releases, rss, service, settings, worker, zipguard  # noqa: E402
from core.fetch_app.analyse import axml, dex_strings  # noqa: E402
from core.fetch_app.analyse.limits import Budget  # noqa: E402
from core.fetch_app.model import AnalyseError, Cancelled, FetchError, VerifyError  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.apk_signing import make_signer, sign_zip  # noqa: E402
from tests.zip_crafting import raw_zip  # noqa: E402

@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    """No test here reads or writes the real settings, cache or home."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(settings, "CONFIG_DIR", tmp_path / "cfg0")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))


DEV = make_signer("review developer")
DEV_FP = hashlib.sha256(DEV.certificate).hexdigest()
DEX = b"dex\n035\x00" + bytes(100)


def _v1(signer=DEV, attr: str = "") -> list[tuple[str, bytes]]:
    key, cert = F.test_signer_key(signer)
    return list(F.jar_sign(F.apk_entries(), key, cert, block="CERT.EC", extra_sf_attrs=attr).items())


def _verify(tmp_path, data: bytes) -> AV.ApkVerification:
    path = tmp_path / "t.apk"
    path.write_bytes(data)
    return AV.verify_apk(path)


# -- H1: Janus and every other byte outside what v1 digests ---------------------------------------


def test_happy_a_well_formed_v1_apk_verifies_in_every_layout_variant(tmp_path):
    for kw in ({}, {"descriptor": True}, {"deflate": True}, {"descriptor": True, "deflate": True}):
        result = _verify(tmp_path, raw_zip(_v1(), **kw))
        assert result.verified_schemes == [1] and result.certificate_sha256 == DEV_FP, kw


@pytest.mark.parametrize("absolute", [True, False])
def test_sad_janus_a_dex_in_front_of_a_v1_only_apk_is_refused(tmp_path, absolute):
    data = raw_zip(_v1(), prefix=DEX, absolute=absolute)
    with pytest.raises(VerifyError, match="polyglot|begin|central directory"):
        _verify(tmp_path, data)


def test_sad_janus_a_prefix_before_a_v1_v2_apk_whose_sf_lacks_the_attribute_is_refused(tmp_path):
    base = sign_zip(raw_zip(_v1()), DEV, schemes=(2,))
    assert _verify(tmp_path, base).verified_schemes == [1, 2]          # (the genuine one is fine)
    for data in (DEX + base, DEX + base[:0] + raw_zip(_v1(), prefix=DEX, absolute=True)):
        with pytest.raises(VerifyError):
            _verify(tmp_path, data)


def test_sad_the_prefix_is_named_when_the_offsets_are_absolute(tmp_path):
    with pytest.raises(VerifyError, match=r"PK\\x03\\x04"):
        _verify(tmp_path, raw_zip(_v1(), prefix=DEX, absolute=True))


def test_sad_a_gap_between_entries_is_refused(tmp_path):
    with pytest.raises(VerifyError, match="gap|overlap|between"):
        _verify(tmp_path, raw_zip(_v1(), gaps={2: b"HIDDEN-PAYLOAD"}))


def test_sad_bytes_between_the_last_entry_and_the_central_directory_are_refused(tmp_path):
    with pytest.raises(VerifyError, match="gap|overlap|between|signing block"):
        _verify(tmp_path, raw_zip(_v1(), after_entries=b"HIDDEN"))


def test_sad_two_central_records_pointing_at_one_entry_overlap(tmp_path):
    items = _v1()
    with pytest.raises(VerifyError, match="gap|overlap|local header"):
        _verify(tmp_path, raw_zip(items, cd_offsets={1: 0}))


def test_sad_bytes_after_the_end_record_are_refused(tmp_path):
    with pytest.raises(VerifyError, match="does not end the file"):
        _verify(tmp_path, raw_zip(_v1(), trailing=b"APPENDED"))


@pytest.mark.parametrize("kw", [{"lfh_names": {1: "x.bin"}}, {"lfh_sizes": {0: 3}}])
def test_sad_a_local_header_that_differs_from_its_central_record_is_refused(tmp_path, kw):
    with pytest.raises(VerifyError, match="local header"):
        _verify(tmp_path, raw_zip(_v1(), **kw))


def test_sad_a_central_directory_that_lies_about_its_count_is_refused(tmp_path):
    for total in (len(_v1()) - 1, len(_v1()) + 1):
        with pytest.raises(VerifyError):
            _verify(tmp_path, raw_zip(_v1(), cd_total=total))


def test_sad_an_apk_that_is_a_dex_and_a_zip_is_no_apk(tmp_path):
    # the DEX header sits where the first local header must be
    data = bytearray(raw_zip(_v1()))
    data[:8] = b"dex\n035\x00"
    with pytest.raises(VerifyError, match=r"PK\\x03\\x04|local file header"):
        _verify(tmp_path, bytes(data))


def test_sad_the_v2_signature_check_alone_refuses_a_prefixed_file_too():
    signed = sign_zip(raw_zip(_v1()), DEV, schemes=(2,))
    assert AS.signer_of(signed).certificate_sha256 == DEV_FP
    with pytest.raises(AS.ApkSignatureError):
        AS.signer_of(DEX + signed)


# -- M1: no fallback to v1 --------------------------------------------------------------------------


@pytest.mark.parametrize("sign_kw, why", [
    ({"schemes": (2,), "tamper_signature": True}, "does not verify"),
    ({"schemes": (2,), "tamper_content": True}, "differs from what was signed"),
    ({"schemes": (3, 31)}, "v3.1"),
    ({"schemes": (3,), "signers": 2}, "exactly one"),
    ({"schemes": (), "extra_blocks": ((0x42726577, b"padding"),)}, "without a v2"),
])
def test_sad_an_invalid_v2_or_v3_block_next_to_a_valid_v1_makes_the_apk_invalid(tmp_path, sign_kw, why):
    # (the v1 signature is good and its .SF has no X-Android-APK-Signed: the old code accepted it)
    data = sign_zip(raw_zip(_v1()), DEV, **sign_kw)
    with pytest.raises(VerifyError, match=why) as err:
        _verify(tmp_path, data)
    assert "v1" in str(err.value) or "without a v2" in str(err.value)


def test_happy_a_valid_v2_block_with_a_broken_v1_is_only_a_warning(tmp_path):
    items = _v1()
    items = [(n, d if n != "classes.dex" else d + b"x") for n, d in items]      # v1 digest broken
    result = _verify(tmp_path, sign_zip(raw_zip(items), DEV, schemes=(2,)))
    assert result.verified_schemes == [2] and any("v1" in w for w in result.warnings)


# -- M2: one ZIP parser ---------------------------------------------------------------------------------


def test_sad_the_eocd_differential_a_second_end_record_in_the_comment_is_refused():
    plain = raw_zip(_v1())
    fake = b"PK\x05\x06" + bytes(16) + struct.pack("<H", 99)   # an end record with a wrong comment length
    tricky = raw_zip(_v1(), comment=b"x" + fake)
    # the readers disagreed: zipfile takes the last signature, the signature code the consistent one
    assert len(zipfile.ZipFile(io.BytesIO(plain)).namelist()) > 0
    assert len(zipfile.ZipFile(io.BytesIO(tricky)).namelist()) == 0
    with pytest.raises(zip_layout.ZipLayoutError, match="comment|end of central"):
        zip_layout.parse(tricky)
    with pytest.raises(AS.ApkSignatureError):
        AS.signer_of(sign_zip(tricky, DEV, schemes=(2,)))


def test_sad_a_comment_that_holds_a_consistent_end_record_is_refused(tmp_path):
    inner = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 0, 0, 0, 0, 0)
    with pytest.raises(VerifyError):
        _verify(tmp_path, raw_zip(_v1(), comment=b"abc" + inner))


def test_sad_a_zip64_locator_is_refused():
    data = raw_zip(_v1())
    eocd = data.rindex(b"PK\x05\x06")
    locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, eocd, 1)
    with pytest.raises(zip_layout.ZipLayoutError, match="ZIP64"):
        zip_layout.parse(data[:eocd] + locator + data[eocd:])


def test_happy_zipfile_and_the_layout_read_the_same_entries(tmp_path):
    path = tmp_path / "a.apk"
    path.write_bytes(sign_zip(raw_zip(_v1()), DEV, schemes=(2, 3)))
    archive = zipguard.open_zip(path, signing_block=True)
    try:
        assert [i.filename for i in archive.infolist()] == [e.name for e in archive.layout.entries]
    finally:
        archive.close()


def test_sad_an_archive_the_two_readers_would_read_differently_is_not_opened(tmp_path, monkeypatch):
    path = tmp_path / "a.apk"
    path.write_bytes(raw_zip(_v1()))
    real = zip_layout.parse

    def lying(data, **kw):
        layout_ = real(data, **kw)
        entry = layout_.entries[0]
        layout_.entries[0] = type(entry)(entry.name_raw, entry.flags, entry.method, entry.crc,
                                         entry.compressed + 1, entry.size, entry.offset)
        return layout_

    monkeypatch.setattr(zip_layout, "parse", lying)
    with pytest.raises(FetchError, match="disagree"):
        zipguard.open_zip(path)


def test_sad_an_apk_signing_block_in_a_jar_that_has_none_is_refused(tmp_path):
    path = tmp_path / "e.jar"
    path.write_bytes(sign_zip(raw_zip(_v1()), DEV, schemes=(2,)))
    with pytest.raises(FetchError, match="Signing Block"):
        zipguard.open_zip(path, signing_block=False)
    with pytest.raises(FetchError, match="Signing Block"):                 # (a JAR signed as entry.jar is)
        from core.fetch_app import jar_verify
        jar_verify.verified_entry(path, "classes.dex")


# -- M3: amplification files ---------------------------------------------------------------------------


def _pool(offsets: list[int], strings_utf16: bytes) -> bytes:
    """A UTF-16 string pool chunk whose offsets are *offsets* (into *strings_utf16*)."""
    header = 28
    table = struct.pack(f"<{len(offsets)}I", *offsets)
    strings_start = header + len(table)
    size = strings_start + len(strings_utf16)
    return struct.pack("<HHIIIIII", axml.RES_STRING_POOL, header, size, len(offsets), 0, 0,
                       strings_start, 0) + table + strings_utf16


def _long_string(chars: int) -> bytes:
    return struct.pack("<HH", 0x8000 | (chars >> 16), chars & 0xFFFF) + b"A\x00" * chars + b"\x00\x00"


def test_edge_20000_offsets_to_one_65535_char_string_cost_no_memory():
    data = _pool([0] * 20_000, _long_string(65_535))
    tracemalloc.start()
    try:
        strings = axml.read_string_pool(data, 0, len(data))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert len(strings) == 20_000 and len({id(s) for s in strings}) == 1
    assert len(strings[0]) <= axml.MAX_STRING_CHARS
    assert peak < 8 << 20, f"{peak >> 20} MiB (the review's file took 640 MB)"


def test_sad_100000_offsets_do_not_grow_memory_either():
    data = _pool([0] * 100_000, _long_string(65_535))
    tracemalloc.start()
    try:
        axml.read_string_pool(data, 0, len(data))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 16 << 20


def test_sad_distinct_overlapping_offsets_end_at_the_character_budget():
    # every offset decodes another (overlapping) 4096-char string: the pool aborts early
    body = _long_string(65_535)
    offsets = [4 + 2 * i for i in range(30_000)]
    data = _pool(offsets, body)
    with pytest.raises(axml.AxmlError, match="more than"):
        axml.read_string_pool(data, 0, len(data), max_chars=1 << 20)


def _dex_with_types(n_types: int, string: bytes, *, methods: int = 0) -> bytes:
    """A DEX header whose *n_types* type ids all name the one string 0."""
    header = bytearray(0x70)
    header[0:8] = b"dex\n035\x00"
    strings_off = 0x70
    types_off = strings_off + 4
    data_off = types_off + 4 * n_types
    struct.pack_into("<IIIIIIIIII", header, 32, 0, 0x70, 0x12345678, 0, 0, 0, 1, strings_off, n_types, types_off)
    struct.pack_into("<I", header, 88, methods)
    body = struct.pack("<I", data_off) + struct.pack(f"<{n_types}I", *([0] * n_types))
    return bytes(header) + body + b"\x81\x20" + string + b"\x00"


def test_sad_500000_type_ids_are_refused_at_the_header():
    data = _dex_with_types(500_000, b"L" + b"a" * 4000 + b";")
    with pytest.raises(dex_strings.DexError, match="types"):
        dex_strings.header(data)


def test_sad_type_ids_that_share_one_4k_string_end_at_the_budget_with_small_memory():
    data = _dex_with_types(65_536, b"L" + b"a" * 4094 + b";")
    info = dex_strings.header(data)
    budget = dex_strings.new_budget()
    tracemalloc.start()
    try:
        names = dex_strings.class_names(data, info, budget)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert "dex_names" in budget.exhausted and len(names) < 65_536
    assert peak < 16 << 20, f"{peak >> 20} MiB (the review's file held 1.96 GB)"


def test_sad_many_dex_files_share_one_budget_for_their_class_names():
    data = _dex_with_types(60_000, b"L" + b"a" * 3000 + b";")
    info = dex_strings.header(data)
    budget = Budget(dex_scan=dex_strings.SCAN_BUDGET, dex_names=20 << 20)
    kept = 0
    for _ in range(40):                                    # (an APK with 40 such DEX files)
        kept += len(dex_strings.class_names(data, info, budget))
    assert "dex_names" in budget.exhausted
    assert kept * 3000 < 25 << 20


def test_sad_a_dex_that_claims_too_many_methods_is_refused():
    data = _dex_with_types(1, b"La;", methods=1_000_000)
    with pytest.raises(dex_strings.DexError, match="methods"):
        dex_strings.header(data)


# -- M4: the parent watches the child's memory ----------------------------------------------------------

LINUX = sys.platform.startswith("linux")


@pytest.mark.skipif(not LINUX, reason="/proc is the watchdog's source here; mac / Windows use ctypes")
def test_happy_the_parents_view_of_a_childs_memory_works_on_linux():
    assert rss.available()
    import subprocess

    child = subprocess.Popen([sys.executable, "-c", "x = bytearray(80 << 20); import time; time.sleep(5)"],
                             start_new_session=True)
    try:
        import time

        deadline = time.monotonic() + 10
        used = 0
        while time.monotonic() < deadline and used < 60 << 20:
            time.sleep(0.1)
            used = rss.group_bytes(child.pid) or 0
        assert used >= 60 << 20
    finally:
        child.kill()
        child.wait()


@pytest.mark.skipif(not LINUX, reason="/proc")
def test_sad_a_child_over_its_memory_budget_is_killed_by_the_parent(tmp_path):
    import time

    script = ("import time, sys\nx = bytearray(300 << 20)\nfor i in range(0, len(x), 4096): x[i] = 1\n"
              "time.sleep(60)\n")
    started = time.monotonic()
    with pytest.raises(AnalyseError, match="more than 120 MiB"):
        worker.run("analyse", {"path": "x"}, command=[sys.executable, "-c", script],
                   rss_limit=120 << 20, timeout=60)
    assert time.monotonic() - started < 20


def test_happy_a_child_without_a_memory_reading_still_ends_by_its_deadline():
    with pytest.raises(AnalyseError, match="took longer"):
        worker.run("analyse", {"path": "x"}, command=[sys.executable, "-c", "import time; time.sleep(30)"],
                   timeout=1, rss_limit=1 << 40)


def test_happy_the_childs_unset_limits_are_said_in_the_report(tmp_path, monkeypatch):
    # (a child that reports no OS limit: the report's "limits" says the parent watched)
    script = ("import json,sys\nsys.stdin.readline()\nprint(json.dumps({'ok': True, 'result': "
              "{'limits': []}, 'limits_unset': ['RLIMIT_AS']}))\n")
    result = worker.run("analyse", {"path": "x"}, command=[sys.executable, "-c", script])
    assert any("no OS memory limit" in n for n in result["limits"])


# -- L5: a minimal environment for the child ------------------------------------------------------------


def test_happy_the_child_gets_no_proxy_token_or_credential(monkeypatch):
    for name, value in (("HTTPS_PROXY", "http://user:pw@proxy:3128"), ("http_proxy", "x"),
                        ("GITHUB_TOKEN", "t"), ("AWS_SECRET_ACCESS_KEY", "k"),
                        ("MY_PASSWORD", "p"), ("SSH_AUTH_SOCK", "/s"), ("HOMEBREW_NOTHING", "1")):
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("PATH", "/usr/bin")
    env = worker.child_env()
    assert env["PATH"] == "/usr/bin"
    assert not [k for k in env if k.upper() in ("HTTPS_PROXY", "HTTP_PROXY", "GITHUB_TOKEN",
                                                 "AWS_SECRET_ACCESS_KEY", "MY_PASSWORD",
                                                 "SSH_AUTH_SOCK", "HOMEBREW_NOTHING")]
    assert env["HOME"] != os.path.expanduser("~") and env["PYTHONNOUSERSITE"] == "1"


def test_happy_a_real_child_sees_only_that_environment(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "super-secret")
    monkeypatch.setenv("ALL_PROXY", "socks5://x")
    script = ("import json, os, sys\nsys.stdin.readline()\n"
              "print(json.dumps({'ok': True, 'result': {'names': sorted(os.environ)}}))\n")
    names = worker.run("analyse", {"path": "x"}, command=[sys.executable, "-c", script])["names"]
    assert "GITHUB_TOKEN" not in names and "ALL_PROXY" not in names and "PATH" in names


def test_happy_bubblewrap_is_only_used_when_a_probe_with_the_same_arguments_works(monkeypatch):
    monkeypatch.setattr(worker, "_BWRAP", None)
    monkeypatch.setattr(worker.shutil, "which", lambda name: "/nonexistent/bwrap")
    assert worker._sandbox_prefix(["python"]) == []


# -- L6: the signature check in the child, cancellable --------------------------------------------------


def test_happy_verify_runs_in_the_child_and_returns_the_same_result(tmp_path):
    path = tmp_path / "a.apk"
    path.write_bytes(sign_zip(raw_zip(_v1()), DEV, schemes=(2, 3)))
    direct = AV.verify_apk(path)
    isolated = AV.verify_apk_isolated(path)
    assert isolated.as_dict() == direct.as_dict() and isolated.certificate == direct.certificate


def test_sad_the_child_reports_a_failed_verification_as_verifyerror(tmp_path):
    path = tmp_path / "a.apk"
    path.write_bytes(DEX + raw_zip(_v1()))
    with pytest.raises(VerifyError, match="polyglot|begin|central"):
        AV.verify_apk_isolated(path)


def test_sad_a_verification_can_be_cancelled(tmp_path, monkeypatch):
    path = tmp_path / "a.apk"
    path.write_bytes(raw_zip(_v1()))
    monkeypatch.setattr(worker, "worker_argv", lambda: [sys.executable, "-c", "import time; time.sleep(60)"])
    monkeypatch.setattr(worker, "_sandbox_prefix", lambda argv: [])
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    with pytest.raises(Cancelled):
        AV.verify_apk_isolated(path, cancel=cancel)


# -- M5 / M6 / M8: the listed project, what is verified, the pins ---------------------------------------


def _release_routes(owner_repo: str, signer, name="a.apk", tag="v1", with_id=None):
    data = F.make_apk(signer, schemes=(1, 2), package="org.demo.app", version_name="1.0", version_code=1)
    url = f"https://github.com/{owner_repo}/releases/download/{tag}/{name}"
    api = f"https://api.github.com/repos/{owner_repo}/releases?per_page=30"
    release = [{"tag_name": tag, "name": tag, "assets": [
        {"name": name, "size": len(data), "browser_download_url": url,
         "digest": "sha256:" + hashlib.sha256(data).hexdigest()}]}]
    routes = {api: json.dumps(release).encode(), url: data}
    if with_id is not None:
        routes[f"https://api.github.com/repos/{owner_repo}"] = json.dumps({"id": with_id}).encode()
    return routes


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "CONFIG_DIR", tmp_path / "cfg")
    return settings.FetchSettings(output_dir=str(tmp_path / "out"))


def _fetch(project, cfg, routes, tmp_path, **kw):
    return service.fetch_release(project, None, tmp_path / "out", cfg, opener=F.FakeOpener(routes), **kw)


def test_sad_the_first_use_of_a_signer_is_refused_with_its_fingerprint_until_it_is_accepted(tmp_path, cfg):
    routes = _release_routes("owner/proj", DEV)
    with pytest.raises(releases.SignerUnknown) as err:
        _fetch("github:owner/proj", cfg, routes, tmp_path)
    assert err.value.fingerprint == DEV_FP and DEV_FP.upper() in str(err.value)
    assert "v1" in err.value.schemes and cfg.pins == {}
    assert not [p for p in (tmp_path / "out").rglob("*") if p.is_file()]
    with pytest.raises(releases.SignerUnknown):                     # another fingerprint is no consent
        _fetch("github:owner/proj", cfg, routes, tmp_path, accept_signer="ab" * 32)
    folder = _fetch("github:owner/proj", cfg, routes, tmp_path, accept_signer=DEV_FP.upper())
    assert cfg.pins["github:owner/proj"] == DEV_FP
    text = service.describe_fetch(folder)
    assert "first use: you accepted this signer" in text and DEV_FP.upper() in text
    assert "v1 + v2" in text and "hash published with the release" in text


def test_happy_a_later_fetch_says_the_signer_matches_the_pin(tmp_path, cfg):
    routes = _release_routes("owner/proj", DEV)
    _fetch("github:owner/proj", cfg, routes, tmp_path, accept_signer=DEV_FP)
    other = tmp_path / "second"
    folder = service.fetch_release("github:owner/proj", None, other, cfg, opener=F.FakeOpener(routes))
    assert "matches the pin" in service.describe_fetch(folder)
    assert "first use" not in service.describe_fetch(folder)


def test_sad_without_a_published_hash_the_message_says_so(tmp_path, cfg):
    routes = _release_routes("owner/proj", DEV)
    api = "https://api.github.com/repos/owner/proj/releases?per_page=30"
    release = json.loads(routes[api])
    del release[0]["assets"][0]["digest"]
    routes[api] = json.dumps(release).encode()
    folder = _fetch("github:owner/proj", cfg, routes, tmp_path, accept_signer=DEV_FP)
    assert "NO published hash" in service.describe_fetch(folder)


def test_sad_the_listed_project_is_what_is_downloaded_not_another_one(tmp_path, cfg):
    # the listing of evil/app names an asset of evil/app; asking for victim/app with it is refused
    evil = _release_routes("evil/app", make_signer("attacker"))
    app = service.release_versions("github:evil/app", opener=F.FakeOpener(evil))
    victim = releases.parse_project("github:victim/app")
    with pytest.raises(FetchError, match="does not belong to victim/app"):
        service.fetch_release(victim, app.versions[0], tmp_path / "out", cfg,
                              opener=F.FakeOpener(evil), accept_signer=DEV_FP)
    assert "github:victim/app" not in cfg.pins


def test_sad_a_repository_that_changed_its_numeric_id_is_refused(tmp_path, cfg):
    routes = _release_routes("owner/proj", DEV, with_id=111)
    _fetch("github:owner/proj", cfg, routes, tmp_path, accept_signer=DEV_FP)
    assert cfg.repo_ids["github:owner/proj"] == 111
    routes = _release_routes("owner/proj", DEV, with_id=222)       # the name was re-registered
    with pytest.raises(releases.SignerChanged, match="numeric id"):
        service.fetch_release("github:owner/proj", None, tmp_path / "o2", cfg, opener=F.FakeOpener(routes),
                              accept_signer=DEV_FP)


def test_sad_a_damaged_settings_file_keeps_a_copy_never_resets_the_pins_and_stops_the_fetch(tmp_path, cfg):
    path = settings.settings_path()
    path.parent.mkdir(parents=True)
    path.write_text('{"pins": {"github:owner/proj": "' + DEV_FP + '"}, "broken": ')      # truncated
    loaded = settings.load()
    assert loaded.damaged and "not valid JSON" in loaded.damaged
    copies = list(path.parent.glob("fetch_app.json.bad-*"))
    assert len(copies) == 1 and copies[0].read_text() == path.read_text()
    with pytest.raises(FetchError, match="damaged"):
        settings.save(loaded)
    assert path.read_text().startswith('{"pins"')                                  # not overwritten
    with pytest.raises(FetchError, match="damaged"):
        service.fetch_release("github:owner/proj", None, tmp_path / "out", loaded,
                              opener=F.FakeOpener(_release_routes("owner/proj", DEV)),
                              accept_signer=DEV_FP)


@pytest.mark.parametrize("content", [b"[1, 2]", b'{"pins": []}', b'{"pins": {"github:o/r": "nothex"}}',
                                     b"\xff\xfe"])
def test_sad_every_unreadable_shape_of_the_file_is_flagged(tmp_path, cfg, content):
    path = settings.settings_path()
    path.parent.mkdir(parents=True)
    path.write_bytes(content)
    assert settings.load().damaged


def test_sad_an_oversized_settings_file_is_flagged(tmp_path, cfg):
    path = settings.settings_path()
    path.parent.mkdir(parents=True)
    path.write_bytes(b" " * (settings.MAX_FILE + 1))
    assert "larger" in settings.load().damaged


def test_happy_pins_written_meanwhile_are_not_lost_when_a_stale_copy_saves(cfg):
    window = settings.load()                       # a dialog opened long ago
    cli = settings.load()
    settings.add_pin(cli, "github:a/one", "11" * 32)
    settings.add_pin(window, "github:b/two", "22" * 32)         # the dialog pins another project
    window.output_dir = "/somewhere"
    settings.save(window)                          # ... and saves on close
    final = settings.load()
    assert final.pins == {"github:a/one": "11" * 32, "github:b/two": "22" * 32}
    assert final.output_dir == "/somewhere" and not final.damaged
    assert window.pins == final.pins


def test_happy_concurrent_pin_writers_lose_nothing(cfg):
    errors = []

    def writer(n):
        try:
            mine = settings.load()
            settings.add_pin(mine, f"github:o/r{n}", f"{n:064x}")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(1, 13)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors and len(settings.load().pins) == 12


def test_edge_a_repaired_file_is_taken_again_and_the_flag_clears(cfg):
    path = settings.settings_path()
    path.parent.mkdir(parents=True)
    path.write_text("{")
    damaged = settings.load()
    assert damaged.damaged
    path.write_text("{}")
    settings.save(damaged)
    assert not damaged.damaged and not settings.load().damaged


# -- M7: stripping protection, lineage ---------------------------------------------------------------------


def _signed(schemes, **kw):
    return sign_zip(raw_zip(_v1()), DEV, schemes=schemes, **kw)


def test_sad_a_v2_block_that_says_v3_was_there_without_one_is_a_stripped_signature():
    attrs = {2: {AS.STRIPPING_PROTECTION_ID: struct.pack("<I", 3)}}
    with pytest.raises(AS.ApkSignatureError, match="stripped"):
        AS.signer_of(_signed((2,), attrs=attrs))
    both = AS.signer_of(_signed((2, 3), attrs=attrs))
    assert both.scheme == 3 and both.schemes == (3, 2)


def test_sad_a_stripping_attribute_that_is_malformed_or_names_an_unknown_scheme_is_refused():
    for value in (b"\x03\x00", struct.pack("<I", 4)):
        with pytest.raises(AS.ApkSignatureError):
            AS.signer_of(_signed((2, 3), attrs={2: {AS.STRIPPING_PROTECTION_ID: value}}))


def test_sad_a_v3_block_with_a_rotation_lineage_is_refused_with_a_clear_message(tmp_path):
    attrs = {3: {AS.LINEAGE_ID: b"\x00" * 16}}
    with pytest.raises(AS.ApkSignatureError, match="proof-of-rotation lineage"):
        AS.signer_of(_signed((3,), attrs=attrs))
    with pytest.raises(VerifyError, match="no fallback to v1"):
        _verify(tmp_path, _signed((3,), attrs=attrs))


def test_sad_the_v1_signature_files_stripping_attribute_needs_the_block_it_names(tmp_path):
    attr_v2 = _v1(attr="X-Android-APK-Signed: 2\r\n")
    with pytest.raises(VerifyError, match="stripped"):
        _verify(tmp_path, raw_zip(attr_v2))                                    # no block at all
    with pytest.raises(VerifyError, match="stripped"):
        _verify(tmp_path, sign_zip(raw_zip(attr_v2), DEV, schemes=(3,)))        # v3 only, v2 named
    ok = _verify(tmp_path, sign_zip(raw_zip(_v1(attr="X-Android-APK-Signed: 2, 3\r\n")), DEV,
                                    schemes=(2, 3)))
    assert ok.verified_schemes == [1, 2, 3]
    with pytest.raises(VerifyError, match="malformed"):
        _verify(tmp_path, sign_zip(raw_zip(_v1(attr="X-Android-APK-Signed: two\r\n")), DEV, schemes=(2,)))


# -- L1 - L9 ---------------------------------------------------------------------------------------------------

VERSIONS = [
    {"version_name": "2.0", "version_code": 20, "abis": ["arm64-v8a"], "signers": ["aa" * 32], "n": "a64"},
    {"version_name": "2.0", "version_code": 20, "abis": ["x86_64"], "signers": ["aa" * 32], "n": "x64"},
    {"version_name": "2.0", "version_code": 20, "abis": [], "signers": ["bb" * 32], "n": "uni"},
    {"version_name": "1.0", "version_code": 10, "abis": [], "signers": ["aa" * 32], "n": "old"},
]


def test_happy_the_f_droid_version_is_chosen_by_name_abi_and_signer():
    pick = fdroid.pick_version
    assert pick(VERSIONS, "x86_64")["n"] == "x64"                    # the row of that ABI, not the first
    assert pick(VERSIONS, "arm64-v8a")["n"] == "a64"
    assert pick(VERSIONS, name="1.0")["n"] == "old"
    assert pick(VERSIONS, code=20, signer="BB" * 32)["n"] == "uni"
    assert pick(VERSIONS)["n"] == "uni"                              # newest, a universal build first


def test_sad_a_version_that_is_not_there_is_an_error_never_the_latest():
    for kw in ({"name": "9.9"}, {"code": 99}, {"signer": "cc" * 32}):
        with pytest.raises(FetchError):
            fdroid.pick_version(VERSIONS, **kw)
    with pytest.raises(FetchError, match="runs on"):
        fdroid.pick_version(VERSIONS[:2], "riscv64", name="2.0")


def test_sad_the_cli_refuses_an_f_droid_version_the_repository_does_not_have(tmp_path):
    from tests.test_fetch_app_cli import _run  # noqa: PLC0415 - the CLI helpers
    from tests.test_fetch_app_fdroid import Repo  # noqa: PLC0415

    repo = Repo(DEV)
    opener = repo.publish()
    rc, _out, err = _run("--fetch-app", "fdroid:org.example.one@9.9.9", "--fetch-output", str(tmp_path / "o"),
                         "--fetch-repo", repo.repo.url, "--fetch-fingerprint", repo.fingerprint, opener=opener)
    assert rc == 1 and "no version named" in err
    assert not (tmp_path / "o").exists() or not [p for p in (tmp_path / "o").rglob("*") if p.is_file()]


def test_sad_remote_strings_never_reach_a_terminal_with_their_escape_sequences():
    from core.fetch_app import cli
    from core.fetch_app.model import AppRef, VersionInfo

    evil = "x\x1b]0;owned\x07\x1b[2J\r\ny\tz"
    out = io.StringIO()
    app = AppRef("github", "o/r", versions=[VersionInfo(evil, 1, "u", variant=evil, abis=[evil])])
    args = type("A", (), {"app_format": "text"})()
    cli._print_versions(app, args, out)
    text = out.getvalue()
    assert "\x1b" not in text and "\r" not in text and "\x07" not in text and text.count("\n") == 1
    err = io.StringIO()
    rc = cli.run(type("Args", (), {"analyse_app": "/nonexistent\x1b[31m", "fetch_search": None,
                                   "fetch_list": None, "fetch_app": None, "app_format": "text"})(),
                 out=io.StringIO(), err=err)
    assert rc == 1 and "\x1b" not in err.getvalue()


def test_sad_index_text_is_cleaned_where_it_is_read():
    from core.fetch_app import fdroid_index

    assert "\x1b" not in fdroid_index.localized({"en-US": "a\x1b[31mb"})
    pkg = {"versions": {"h": {"file": {"name": "/a.apk", "sha256": "0" * 64, "size": 1},
                              "manifest": {"versionName": "1\x1b[2J", "versionCode": 1}}}}
    assert "\x1b" not in fdroid_index.versions_of("p", pkg, "https://r")[0]["version_name"]


@pytest.mark.parametrize("name, kept", [
    ("latest-release.apk", True), ("contest.apk", True), ("app-release.apk", True),
    ("app-debug.apk", False), ("app_test.apk", False), ("app-unsigned.apk", False),
    ("app-androidTest.apk", False), ("Tests.apk", False), ("notes.txt", False)])
def test_happy_asset_names_are_judged_by_whole_words(name, kept):
    assert (releases.score_asset(name) >= 0) is kept


def test_happy_prereleases_are_not_the_default_unless_asked(tmp_path):
    def asset(tag, pre):
        v = releases.VersionInfo(tag, 0, "u", file_name=f"{tag}.apk", release=tag, score=15, prerelease=pre)
        return v
    app = releases.AppRef("github", "o/r", versions=[asset("v3-rc", True), asset("v2", False), asset("v1", False)])
    assert releases.pick_asset(app).release == "v2"
    assert releases.pick_asset(app, release="v3-rc").release == "v3-rc"
    only = releases.AppRef("github", "o/r", versions=[asset("v3-rc", True)])
    assert releases.pick_asset(only).release == "v3-rc"


def test_happy_a_one_line_checksum_file_belongs_to_exactly_its_asset():
    assert releases._checksum_file_of("https://h/x/app.apk.sha256") == "app.apk"
    assert releases._checksum_file_of("https://h/x/myapp.apk.sha256") == "myapp.apk"
    assert releases._checksum_file_of("https://h/x/app.apk.sha256") != "myapp.apk"
    assert releases._checksum_file_of("https://h/x/notes.txt") == ""


def test_happy_stale_staging_folders_are_swept_and_fresh_ones_kept(tmp_path):
    source = tmp_path / "out" / "fdroid"
    old, new = source / ".fetch-aaaa", source / ".fetch-bbbb"
    for folder in (old, new):
        folder.mkdir(parents=True)
        (folder / "base.apk").write_bytes(b"x" * 100)
    os.utime(old, (1, 1))
    assert layout.sweep_all(tmp_path / "out") == 1
    assert not old.exists() and new.exists()
    layout.ensure_output(tmp_path / "out", "fdroid")          # the next start sweeps by itself
    os.utime(new, (1, 1))
    layout.ensure_output(tmp_path / "out", "fdroid")
    assert not new.exists()


def test_sad_an_already_fetched_folder_whose_file_is_gone_or_changed_is_not_reported_as_done(tmp_path):
    source = tmp_path / "fdroid"
    folder = source / "p-1"
    folder.mkdir(parents=True)
    data = b"apk bytes"
    sha = hashlib.sha256(data).hexdigest()
    (folder / "base.apk").write_bytes(data)
    (folder / "info.json").write_text(json.dumps({"files": [{"name": "base.apk", "sha256": sha,
                                                              "size": len(data)}]}))
    assert layout.existing_match(source, "p", "1", sha) == folder
    (folder / "base.apk").write_bytes(b"tampered!")
    assert layout.existing_match(source, "p", "1", sha) is None
    (folder / "base.apk").unlink()
    assert layout.existing_match(source, "p", "1", sha) is None


def test_edge_a_trailing_dot_or_space_in_a_version_does_not_alias_another_folder():
    assert layout.safe_name("pkg-1.") == layout.safe_name("pkg-1") == "pkg-1"
    assert layout.safe_name("v1..") == "v1"
    assert layout.safe_name("...") == "app"


def test_sad_the_rollback_mark_survives_deleting_the_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "CONFIG_DIR", tmp_path / "cfg")
    repo = settings.OFFICIAL
    fdroid._remember(repo, 5000, None)
    assert fdroid._seen(repo, None) == 5000
    fdroid._remember(repo, 4000, None)                 # an older one never lowers it
    assert fdroid._seen(repo, None) == 5000
    assert (tmp_path / "cfg" / "fetch_app_seen.json").is_file()


def test_happy_a_repository_cannot_ask_for_a_longer_max_age_than_the_cap():
    now = 10_000_000_000_000
    ts = now - 100 * 24 * 3600 * 1000                      # 100 days old, maxAge says 3650
    raw = json.dumps({"timestamp": ts, "maxAge": 3650,
                      "index": {"name": "/index-v2.json", "sha256": "0" * 64, "size": 10}}).encode()
    with pytest.raises(VerifyError, match="maxAge of 60 days"):
        fdroid.parse_entry(raw, now_ms=now)


# -- the one ZIP parser under mutation ------------------------------------------------------------------------

from tests.fuzz_testkit import check_contract, iterations, mutants  # noqa: E402


def test_edge_layout_mutants_raise_only_ziplayouterror():
    corpus = [raw_zip(_v1()), raw_zip(_v1(), descriptor=True, deflate=True),
              sign_zip(raw_zip(_v1()), DEV, schemes=(2, 3))]
    for data in mutants([c[:4000] if len(c) > 4000 else c for c in corpus], 11, iterations(150)):
        check_contract(lambda d=data: zip_layout.parse(d), (zip_layout.ZipLayoutError,), 10.0, "layout")
        check_contract(lambda d=data: zip_layout.parse(d, strict=False), (zip_layout.ZipLayoutError,),
                       10.0, "layout-loose")


def test_edge_apk_signature_mutants_raise_only_apksignatureerror():
    signed = sign_zip(raw_zip(_v1()), DEV, schemes=(2, 3))
    for data in mutants([signed], 12, iterations(150)):
        check_contract(lambda d=data: AS.signer_of(d), (AS.ApkSignatureError,), 10.0, "signer_of")
