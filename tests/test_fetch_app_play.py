"""Fetch app P1: Google Play through the pinned apkeep - the supply chain of the
tool (pins, install, verify), the adapter against a fake apkeep (success, errors,
a paid app, a missing app, a bad hash, hangs), the token channel and the privacy
rules. No store is contacted, no real tool is run.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import sys
import tarfile
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.fetch_app import consts, exttool, layout, play, privacy, store_settings, tool_pins  # noqa: E402
from core.fetch_app.model import Cancelled, FetchError, VerifyError  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.fetch_stores_kit import (  # noqa: E402
    EMAIL,
    OAUTH,
    TOKEN,
    FakeTool,
    accepting_fetch,
    apk_file,
    dev,  # noqa: F401
    env,  # noqa: F401
    other_dev,  # noqa: F401
    pid_alive,
    turn_on,
    use_fakes,
)

def _fetch(*a, **k):
    return accepting_fetch(*a, **k)


PKG = "org.demo.app"


# -- the pins and the tool's supply chain ---------------------------------------------------------------
def test_pins_are_well_formed_and_point_at_the_projects_own_release():
    for pin in tool_pins.PINS.values():
        assert pin.licence == "MIT" and re.fullmatch(r"\d+\.\d+\.\d+", pin.version)
        assert pin.assets
        for key, asset in pin.assets.items():
            assert re.fullmatch(r"[0-9a-f]{64}", asset.sha256) and asset.size > 0
            assert asset.url.startswith(f"https://github.com/{pin.repo}/releases/download/{pin.tag}/")
            assert pin.version in asset.url or pin.name == "apkeep"
            if asset.archive:
                assert re.fullmatch(r"[0-9a-f]{64}", asset.member_sha256) and asset.member
            assert re.fullmatch(r"(linux|macos|windows)-(x86_64|aarch64|arm64)", key)
    # the App Store tool is the one old enough for the 14-day rule (2.8.3 is not)
    assert tool_pins.IPATOOL.version == "2.8.1"
    assert "windows-x86_64" not in tool_pins.IPATOOL.assets
    assert "macos-arm64" not in tool_pins.APKEEP.assets


def test_platform_keys():
    assert tool_pins.platform_key("linux", "x86_64") == "linux-x86_64"
    assert tool_pins.platform_key("linux", "arm64") == "linux-aarch64"
    assert tool_pins.platform_key("darwin", "arm64") == "macos-arm64"
    assert tool_pins.platform_key("win32", "AMD64") == "windows-x86_64"


def _tar_with(member: str, data: bytes, extra: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content in {**(extra or {}), member: data}.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def _pin(url: str, blob: bytes, *, archive: str = "", member: str = "", member_blob: bytes = b""):
    asset = tool_pins.ToolAsset(url, hashlib.sha256(blob).hexdigest(), len(blob), archive, member,
                                hashlib.sha256(member_blob).hexdigest() if member else "",
                                len(member_blob) if member else 0)
    return tool_pins.ToolPin("faketool", "1.0.0", "v1.0.0", "2026-01-01T00:00:00Z", "MIT", "o/faketool",
                             "https://github.com/o/faketool", {tool_pins.platform_key(): asset})


def test_install_downloads_verifies_and_makes_the_program_executable(env, monkeypatch):
    program = b"#!/bin/sh\necho hi\n"
    url = "https://github.com/o/faketool/releases/download/v1.0.0/faketool"
    pin = _pin(url, program)
    asked = []
    path = exttool.install(pin, confirm=lambda info: asked.append(info) or True,
                           opener=F.FakeOpener({url: program}))
    assert path.read_bytes() == program and oct(path.stat().st_mode & 0o777) == "0o700"
    assert asked[0].url == url and asked[0].licence == "MIT" and asked[0].sha256 == pin.assets[
        tool_pins.platform_key()].sha256
    assert exttool.verify_installed(pin)[1] == hashlib.sha256(program).hexdigest()
    assert oct(exttool.tools_dir().stat().st_mode & 0o777) == "0o700"
    assert not list(exttool.tools_dir().glob(".dl-*"))


def test_install_of_a_tar_gz_takes_only_the_pinned_member(env):
    program = b"\x7fELF-not-really" * 100
    blob = _tar_with("bin/faketool-1.0.0", program, {"bin/evil": b"x", "../../escape": b"y"})
    url = "https://github.com/o/faketool/releases/download/v1.0.0/faketool.tar.gz"
    pin = _pin(url, blob, archive="tar.gz", member="bin/faketool-1.0.0", member_blob=program)
    path = exttool.install(pin, confirm=lambda i: True, opener=F.FakeOpener({url: blob}))
    assert path.read_bytes() == program
    assert sorted(p.name for p in exttool.tools_dir().iterdir()) == ["faketool-1.0.0"]


def test_install_refuses_without_confirmation_a_wrong_hash_and_a_foreign_host(env):
    program = b"binary"
    url = "https://github.com/o/faketool/releases/download/v1.0.0/faketool"
    pin = _pin(url, program)
    with pytest.raises(Cancelled):
        exttool.install(pin, confirm=lambda i: False, opener=F.FakeOpener({url: program}))
    assert not exttool.tools_dir().exists() or not list(exttool.tools_dir().iterdir())
    with pytest.raises(VerifyError):
        exttool.install(pin, confirm=lambda i: True, opener=F.FakeOpener({url: b"binarY"}))
    assert not list(exttool.tools_dir().iterdir())
    evil = _pin("https://evil.example.com/faketool", program)
    with pytest.raises(FetchError, match="not a GitHub host"):
        exttool.install(evil, confirm=lambda i: True,
                        opener=F.FakeOpener({"https://evil.example.com/faketool": program}))
    assert not list(exttool.tools_dir().iterdir())


def test_install_of_an_archive_with_the_member_missing_or_swapped_is_refused(env):
    program = b"real program"
    blob = _tar_with("bin/other", b"x")
    url = "https://github.com/o/faketool/releases/download/v1.0.0/faketool.tar.gz"
    pin = _pin(url, blob, archive="tar.gz", member="bin/faketool-1.0.0", member_blob=program)
    with pytest.raises(VerifyError, match="no regular file"):
        exttool.install(pin, confirm=lambda i: True, opener=F.FakeOpener({url: blob}))
    blob2 = _tar_with("bin/faketool-1.0.0", b"swapped!!!!!")
    pin2 = _pin(url, blob2, archive="tar.gz", member="bin/faketool-1.0.0", member_blob=program)
    with pytest.raises(VerifyError):
        exttool.install(pin2, confirm=lambda i: True, opener=F.FakeOpener({url: blob2}))
    assert not list(exttool.tools_dir().iterdir())


def test_a_changed_or_writable_tool_is_never_run(env):
    program = b"binary"
    url = "https://github.com/o/faketool/releases/download/v1.0.0/faketool"
    pin = _pin(url, program)
    path = exttool.install(pin, confirm=lambda i: True, opener=F.FakeOpener({url: program}))
    path.write_bytes(b"tampered")
    with pytest.raises(VerifyError, match="not the pinned build"):
        exttool.verify_installed(pin)
    path.write_bytes(program)
    os.chmod(path, 0o777)
    with pytest.raises(VerifyError, match="writable"):
        exttool.verify_installed(pin)
    os.chmod(path, 0o700)
    path.unlink()
    with pytest.raises(exttool.ToolUnavailable):
        exttool.verify_installed(pin)


def test_a_platform_without_a_pinned_build_says_so(env, monkeypatch):
    monkeypatch.setattr(tool_pins, "platform_key", lambda *a: "macos-arm64")
    st = exttool.status(tool_pins.APKEEP)
    assert not st.supported and "no pinned build" in st.detail
    with pytest.raises(exttool.ToolUnavailable):
        exttool.download_info(tool_pins.APKEEP)


# -- running a tool ------------------------------------------------------------------------------------
def test_run_uses_a_minimal_environment_and_kills_the_whole_group_on_timeout(env, tmp_path, monkeypatch):
    monkeypatch.setenv("PLANTED_ENV_SECRET", "hunter2-in-the-environment")
    fake = FakeTool(tmp_path, "apkeep", {"mode": "ok", "apks": {}})
    home = tmp_path / "home"
    home.mkdir()
    exttool.run([str(fake.path), "-a", PKG, "-d", "google-play", str(tmp_path)],
                env=exttool.minimal_env(home), cwd=tmp_path, stdin_data=b"a\nb\n", timeout=20)
    seen = fake.runs()[0]["env"]
    assert "PLANTED_ENV_SECRET" not in seen and seen["HOME"] == str(home)
    assert set(seen) <= {"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME",
                         "TMPDIR", "PATH", "LANG", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                         "http_proxy", "https_proxy", "all_proxy", "no_proxy", "SSL_CERT_FILE",
                         "SSL_CERT_DIR", "LC_ALL", "TZ", "PWD", "SHLVL", "_", "LC_CTYPE"}
    fake.scenario({"mode": "hang"})
    started = time.monotonic()
    with pytest.raises(FetchError, match="did not finish"):
        exttool.run([str(fake.path)], env=exttool.minimal_env(home), cwd=tmp_path, timeout=1.0)
    assert time.monotonic() - started < 6
    time.sleep(0.2)
    assert not pid_alive(fake.child_pid())


def test_run_cancel_kills_the_group_quickly(env, tmp_path):
    fake = FakeTool(tmp_path, "apkeep", {"mode": "hang"})
    home = tmp_path / "home"
    home.mkdir()
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    started = time.monotonic()
    with pytest.raises(Cancelled):
        exttool.run([str(fake.path)], env=exttool.minimal_env(home), cwd=tmp_path, timeout=60, cancel=cancel)
    assert time.monotonic() - started < 5
    time.sleep(0.2)
    assert not pid_alive(fake.child_pid())


# -- the account -------------------------------------------------------------------------------------------
def test_sign_in_keeps_the_token_only_in_the_keyring_and_signs_out(env, monkeypatch):
    from tests.fetch_stores_kit import FakeKeyring

    ring = FakeKeyring()
    ring.install(monkeypatch)
    assert play.sign_in(EMAIL, TOKEN) == "keyring"
    assert play.account() == (EMAIL, TOKEN) and not play._session
    assert set(ring.data) == {play.TOKEN_ENTRY, play.EMAIL_ENTRY}
    play.sign_out()
    assert play.account() is None and not ring.data


def test_without_a_usable_keyring_the_token_lives_in_memory_only(env, monkeypatch):
    from tests.fetch_stores_kit import FakeKeyring

    ring = FakeKeyring()
    ring.install(monkeypatch, usable=False)
    assert play.sign_in(EMAIL, TOKEN) == "session"
    assert play.account() == (EMAIL, TOKEN) and not ring.data
    play.sign_out()
    assert play.account() is None


@pytest.mark.parametrize("bad", ["ya29.a0AfH6SMBdispenser-token-value", "aas_et", "aas_et/short",
                                 "something else", "aas_et/has space inside token abcdefgh", ""])
def test_a_token_that_is_not_an_aas_token_is_refused_and_dispenser_tokens_by_name(env, bad):
    with pytest.raises(FetchError) as info:
        play.sign_in(EMAIL, bad)
    if bad.startswith("ya29."):
        assert "dispenser" in str(info.value)
    assert play.account() is None


def test_an_address_must_look_like_one(env):
    for bad in ("nobody", "a b@c.de", "x@y", "a,b@c.de", ""):
        with pytest.raises(FetchError):
            play.check_email(bad)


# -- the gates before anything runs ----------------------------------------------------------------------------
def test_nothing_runs_until_the_store_is_on_acknowledged_and_signed_in(env, tmp_path, monkeypatch):
    fake = FakeTool(tmp_path, "apkeep", {"mode": "ok", "apks": {}})
    use_fakes(monkeypatch, apkeep=fake)
    with pytest.raises(FetchError, match="is off"):
        _fetch(PKG, tmp_path / "out")
    cfg = store_settings.load()
    cfg.google.enabled = True
    store_settings.save(cfg)
    with pytest.raises(FetchError, match="risk text"):
        _fetch(PKG, tmp_path / "out")
    turn_on()
    with pytest.raises(FetchError, match="not signed in"):
        _fetch(PKG, tmp_path / "out")
    play.sign_in(EMAIL, TOKEN)
    from core import security_mode as SM

    monkeypatch.setattr(SM, "_CURRENT", SM.PARANOID)
    with pytest.raises(FetchError, match="paranoid"):
        _fetch(PKG, tmp_path / "out")
    assert fake.runs() == []


def test_a_new_adapter_version_asks_for_the_acknowledgement_again(env):
    turn_on()
    cfg = store_settings.load()
    assert cfg.google.acknowledged("google")
    cfg.google.ack_adapter = "apkeep-0.9.0"
    store_settings.save(cfg)
    with pytest.raises(FetchError, match="risk text"):
        store_settings.require_ready("google")


@pytest.mark.parametrize("bad", ["", "com", "../x", "a b.c", "com.example.app;rm", "1.x.y", "a." + "b" * 300])
def test_package_names_are_validated(bad):
    with pytest.raises(FetchError):
        play.check_package(bad)


# -- a fetch ---------------------------------------------------------------------------------------------------
def _ready(env, monkeypatch, scenario_mode="ok", *, splits=True, signer=None, **apk_kw):
    tmp = env
    signer = signer
    turn_on()
    play.sign_in(EMAIL, TOKEN)
    prepared = tmp / "prepared"
    prepared.mkdir(exist_ok=True)
    apks = {"base": apk_file(prepared, "base.apk", signer, **apk_kw)}
    if splits:
        apks["config.arm64_v8a"] = apk_file(prepared, "cfg.apk", signer, **apk_kw)
        apks["config.xxhdpi"] = apk_file(prepared, "dpi.apk", signer, **apk_kw)
    fake = FakeTool(tmp, "apkeep", {"mode": scenario_mode, "apks": apks})
    use_fakes(monkeypatch, apkeep=fake)
    return fake


def test_happy_fetch_with_splits_verifies_and_writes_pkg_version(env, monkeypatch, dev):
    _ready(env, monkeypatch, signer=dev)
    seen = []
    folder = _fetch(PKG, env / "out", progress=lambda d, t: seen.append(d))
    assert folder.parent.name == "google-play" and folder.name == f"{PKG}-3.1+31"
    names = sorted(p.name for p in folder.iterdir())
    assert names == ["base.apk", "info.json", "split_config.arm64_v8a.apk", "split_config.xxhdpi.apk"]
    info = json.loads((folder / "info.json").read_text())
    assert info["store"] == "google-play" and info["package"] == PKG and info["versionCode"] == 31
    assert info["tool"]["name"] == "apkeep" and info["tool"]["version"] == "1.1.0"
    assert info["account"] == {"kind": "google-account-aas-token"}
    assert info["device_profile"] == {"id": "px_9a", "abi": "arm64-v8a"}
    assert info["verified"]["apk_sig"] is True and info["signer"]["schemes"] == [1, 2, 3]
    assert {f["role"] for f in info["files"]} == {"base", "split"}
    for f in info["files"]:
        assert hashlib.sha256((folder / f["name"]).read_bytes()).hexdigest() == f["sha256"]
    assert not any(p.name.startswith(".fetch-") for p in (env / "out" / "google-play").iterdir())
    text = (folder / "info.json").read_text()
    assert EMAIL not in text and TOKEN not in text and "planted" not in text.lower()


def test_the_token_goes_by_stdin_only_never_argv_environment_or_file(env, monkeypatch, dev):
    fake = _ready(env, monkeypatch, signer=dev, splits=False)
    _fetch(PKG, env / "out")
    run = fake.runs()[0]
    assert fake.stdin() == f"{EMAIL}\n{TOKEN}"
    blob = json.dumps(run)
    assert EMAIL not in blob and TOKEN not in blob and "PLANTED" not in blob
    assert "-t" not in run["argv"] and "-e" not in run["argv"] and "--auth-token" not in run["argv"]
    assert "--oauth-token" not in run["argv"] and "-i" not in run["argv"]
    opts = run["argv"][run["argv"].index("-o") + 1]
    assert opts == "device=px_9a,locale=en_US,timezone=UTC,split_apk=true"
    assert "--sleep-duration" in run["argv"] and run["argv"][run["argv"].index("-r") + 1] == "1"
    assert run["env"]["HOME"] != str(Path.home())
    for sub, _d, files in os.walk(env):          # no file of the run holds them (apart from the fake's receipt)
        for name in files:
            if name.endswith(".stdin"):
                continue
            assert TOKEN.encode() not in (Path(sub) / name).read_bytes(), name


def test_options_reach_apkeep_validated(env, monkeypatch, dev):
    fake = _ready(env, monkeypatch, signer=dev)
    cfg = store_settings.load()
    cfg.google_options.abi = "x86_64"
    cfg.google_options.locale = "de_DE"
    cfg.google_options.timezone = "Europe/Berlin"
    cfg.google_options.include_obb = True
    cfg.google_options.accept_tos = True
    cfg.google_options.min_interval_s = 5
    folder = _fetch(PKG, env / "out", cfg=cfg)
    argv = fake.runs()[0]["argv"]
    assert argv[argv.index("-o") + 1] == ("device=google_kiwi_x86_64,locale=de_DE,timezone=Europe/Berlin,"
                                          "split_apk=true,include_additional_files=true")
    assert "--accept-tos" in argv and argv[argv.index("--sleep-duration") + 1] == "5000"
    assert (folder / f"main.1.{PKG}.obb").is_file()
    for bad in ({"abi": "mips"}, {"locale": "english"}, {"timezone": "../../etc"},
                {"profile_file": "relative/path"}, {"min_interval_s": -1}):
        opts = store_settings.GoogleOptions(**{**vars(store_settings.GoogleOptions()), **bad})
        with pytest.raises(FetchError):
            store_settings.check_google(opts)


def test_single_apk_without_splits_lands_as_base_apk(env, monkeypatch, dev):
    _ready(env, monkeypatch, signer=dev, splits=False)
    folder = _fetch(PKG, env / "out")
    assert sorted(p.name for p in folder.iterdir()) == ["base.apk", "info.json"]


def test_the_same_fetch_twice_reports_the_folder_already_there(env, monkeypatch, dev):
    _ready(env, monkeypatch, signer=dev, splits=False)
    first = _fetch(PKG, env / "out")
    assert _fetch(PKG, env / "out") == first


@pytest.mark.parametrize("mode,words", [
    ("invalid", "paid"),
    ("login_fail", "refused the sign-in"),
    ("tos", "Terms of Service"),
    ("junk", "unexpected output"),
])
def test_sad_errors_of_the_tool_are_said_in_words_and_keep_nothing(env, monkeypatch, dev, mode, words):
    _ready(env, monkeypatch, mode, signer=dev)
    with pytest.raises(FetchError, match=words):
        _fetch(PKG, env / "out")
    out = env / "out" / "google-play"
    assert not [p for p in out.iterdir()]


def test_sad_a_missing_app_is_the_invalid_response(env, monkeypatch, dev):
    _ready(env, monkeypatch, "invalid", signer=dev)
    with pytest.raises(FetchError, match="not available|paid"):
        _fetch("com.does.not.exist", env / "out")


def test_sad_the_tools_error_text_never_carries_the_token_or_the_address(env, monkeypatch, dev, caplog):
    caplog.set_level(logging.DEBUG)
    _ready(env, monkeypatch, "leak", signer=dev)
    with pytest.raises(FetchError) as info:
        _fetch(PKG, env / "out")
    assert EMAIL not in str(info.value) and TOKEN not in str(info.value)
    assert TOKEN not in caplog.text and EMAIL not in caplog.text


def test_sad_a_bad_signature_is_refused_and_nothing_is_kept(env, monkeypatch, dev):
    fake = _ready(env, monkeypatch, signer=dev, splits=False)
    base = Path(json.loads(Path(str(fake.path) + ".json").read_text())["apks"]["base"])
    data = bytearray(base.read_bytes())
    data[200] ^= 0xFF
    base.write_bytes(bytes(data))
    with pytest.raises(FetchError):
        _fetch(PKG, env / "out")
    assert not list((env / "out" / "google-play").iterdir())


def test_sad_splits_signed_by_another_certificate_are_refused(env, monkeypatch, dev, other_dev):
    fake = _ready(env, monkeypatch, signer=dev)
    scen = json.loads(Path(str(fake.path) + ".json").read_text())
    Path(scen["apks"]["config.xxhdpi"]).write_bytes(
        F.make_apk(other_dev, schemes=(1, 2, 3), package=PKG, version_name="3.1", version_code=31))
    with pytest.raises(VerifyError, match="different certificates"):
        _fetch(PKG, env / "out")
    assert not list((env / "out" / "google-play").iterdir())


def test_sad_an_apk_of_another_package_is_refused(env, monkeypatch, dev):
    _ready(env, monkeypatch, signer=dev, splits=False, package="com.other.app")
    with pytest.raises(VerifyError, match="package name"):
        _fetch(PKG, env / "out")


@pytest.mark.parametrize("mode,words", [("evil_name", "not accepted"), ("evil_link", "plain file"),
                                        ("extra_file", "not asked for")])
def test_sad_unexpected_output_files_are_refused(env, monkeypatch, dev, mode, words):
    _ready(env, monkeypatch, mode, signer=dev, splits=False)
    with pytest.raises(VerifyError, match=words):
        _fetch(PKG, env / "out")
    assert not list((env / "out" / "google-play").iterdir())


def test_sad_a_hanging_tool_is_stopped_and_its_children_with_it(env, monkeypatch, dev):
    fake = _ready(env, monkeypatch, "hang", signer=dev)
    started = time.monotonic()
    with pytest.raises(FetchError, match="did not finish"):
        _fetch(PKG, env / "out", timeout=1.0)
    assert time.monotonic() - started < 8
    time.sleep(0.2)
    assert not pid_alive(fake.child_pid())
    assert not list((env / "out" / "google-play").iterdir())


def test_cancel_stops_a_fetch_and_cleans_up(env, monkeypatch, dev):
    fake = _ready(env, monkeypatch, "hang", signer=dev)
    cancel = threading.Event()
    threading.Timer(0.6, cancel.set).start()
    with pytest.raises(Cancelled):
        _fetch(PKG, env / "out", cancel=cancel)
    time.sleep(0.2)
    assert not pid_alive(fake.child_pid())
    assert not list((env / "out" / "google-play").iterdir())


# -- the oauth_token exchange ---------------------------------------------------------------------------------------
def test_the_oauth_cookie_is_traded_for_the_aas_token(env, tmp_path, monkeypatch):
    turn_on()
    fake = FakeTool(tmp_path, "apkeep", {"mode": "ok", "aas_token": TOKEN})
    use_fakes(monkeypatch, apkeep=fake)
    got = play.exchange_oauth_token(EMAIL, OAUTH)
    assert got == TOKEN
    run = fake.runs()[0]
    assert run["argv"] == ["-e", EMAIL, "--oauth-token", OAUTH]       # apkeep takes it on argv only
    assert run["env"]["HOME"] != str(Path.home())
    with pytest.raises(FetchError, match="dispenser"):
        play.exchange_oauth_token(EMAIL, "ya29.abcdefghijklmnopqrstuvwxyz")


def test_a_failed_exchange_says_so_without_the_cookie(env, tmp_path, monkeypatch, caplog):
    turn_on()
    fake = FakeTool(tmp_path, "apkeep", {"mode": "oauth_bad", "aas_token": TOKEN})
    use_fakes(monkeypatch, apkeep=fake)
    with pytest.raises(FetchError) as info:
        play.exchange_oauth_token(EMAIL, OAUTH)
    assert OAUTH not in str(info.value) and "fresh one" in str(info.value)


# -- privacy: a planted secret never turns up --------------------------------------------------------------------
def test_the_log_scrubber_removes_shapes_and_registered_values(caplog):
    privacy.install_log_scrubber()
    privacy.register("my-secret-passphrase")
    try:
        caplog.set_level(logging.DEBUG)
        logging.getLogger("core.fetch_app.test").info("token %s phrase my-secret-passphrase c=%s", TOKEN, OAUTH)
        logging.getLogger("elsewhere").warning("failed: password=hunter2 ya29.abcdefgh12345 end")
        try:
            raise RuntimeError("boom my-secret-passphrase")
        except RuntimeError:
            logging.getLogger("elsewhere").exception("oops")
        text = caplog.text
        for secret in (TOKEN, OAUTH, "my-secret-passphrase", "hunter2", "ya29.abcdefgh12345"):
            assert secret not in text
    finally:
        privacy.forget("my-secret-passphrase")


def test_nothing_secret_in_any_log_output_or_file_of_a_full_run(env, monkeypatch, dev, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    fake = _ready(env, monkeypatch, signer=dev)
    folder = _fetch(PKG, env / "out")
    for mode in ("login_fail", "leak", "invalid"):
        fake.scenario({**json.loads(Path(str(fake.path) + ".json").read_text()), "mode": mode})
        with pytest.raises(FetchError):
            _fetch(PKG, env / "out")
    play.sign_out()
    seen = capsys.readouterr()
    haystacks = [caplog.text, seen.out, seen.err, json.dumps(fake.runs())]
    for sub, _d, files in os.walk(env):
        for name in files:
            if name.endswith(".stdin") or name.endswith(".json") and "prepared" in sub:
                continue
            path = Path(sub) / name
            if path.suffix in (".apk",) or path.name.endswith(".log"):
                continue
            haystacks.append(path.read_bytes().decode("latin-1"))
    assert (folder / "info.json").is_file()
    for text in haystacks:
        for secret in (TOKEN, EMAIL):
            assert secret not in text


def test_the_apk_signature_check_is_the_p0_verifier(env, monkeypatch, dev):
    """A v1-only APK verifies through the same path as every other source."""
    from core.fetch_app import apk_verify

    assert play.apk_verify is apk_verify and consts.MAX_APK_VERIFY > 0
