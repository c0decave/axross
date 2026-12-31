"""The command-line modes of Google Play and the App Store (core.fetch_app.cli_stores),
through main.py's real parser, with fake tools and a scripted terminal."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.fetch_app import appstore, cli, cli_stores, exttool, play, store_settings, tool_pins  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.fetch_stores_kit import (  # noqa: E402
    APPLE_ID,
    CODE,
    EMAIL,
    OAUTH,
    PASSWORD,
    TOKEN,
    FakeTool,
    apk_file,
    dev,  # noqa: F401
    env,  # noqa: F401
    turn_on,
    use_fakes,
)


class ScriptedTerminal:
    def __init__(self, tty=True, asks=(), secrets=()) -> None:
        self.tty, self.asks, self.secrets, self.prompts = tty, list(asks), list(secrets), []

    def interactive(self) -> bool:
        return self.tty

    def ask(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.asks.pop(0)

    def secret(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.secrets.pop(0)


def _args(*argv):
    import main

    return main.build_parser().parse_args(list(argv))


def run(*argv, term=None, monkeypatch=None):
    out, err = io.StringIO(), io.StringIO()
    if term is not None:
        monkeypatch.setattr(cli_stores, "TERMINAL", term)
    rc = cli.run(_args(*argv), out=out, err=err)
    return rc, out.getvalue(), err.getvalue()


def test_status_lists_tools_and_stores_without_secrets(env, monkeypatch):
    play.sign_in(EMAIL, TOKEN)
    rc, out, err = run("--fetch-status")
    assert rc == 0 and "apkeep 1.1.0 (MIT)" in out and "ipatool 2.8.1 (MIT)" in out
    assert "google: off" in out and "google account: signed in" in out
    assert EMAIL not in out + err and TOKEN not in out + err


def test_enable_prints_the_risk_text_and_needs_a_yes(env, monkeypatch):
    rc, out, err = run("--fetch-enable", "google", term=ScriptedTerminal(asks=["n"]), monkeypatch=monkeypatch)
    assert rc == 1 and "breaks the terms of service" in out and "separate account" in out
    assert not store_settings.load().google.enabled
    rc, out, err = run("--fetch-enable", "google", term=ScriptedTerminal(asks=["yes"]), monkeypatch=monkeypatch)
    assert rc == 0 and store_settings.load().google.acknowledged("google")
    rc, _o, err = run("--fetch-enable", "apple", term=ScriptedTerminal(tty=False), monkeypatch=monkeypatch)
    assert rc == 1 and "terminal" in err
    # F13: --fetch-yes does not stand in for the risk acknowledgement
    rc, out, err = run("--fetch-enable", "apple", "--fetch-yes", term=ScriptedTerminal(tty=False),
                       monkeypatch=monkeypatch)
    assert rc == 1 and not store_settings.load().apple.enabled and "EXPERIMENTAL" in out
    rc, out, _e = run("--fetch-enable", "apple", term=ScriptedTerminal(asks=["y"]), monkeypatch=monkeypatch)
    assert rc == 0 and store_settings.load().apple.enabled
    run("--fetch-disable", "apple")
    assert not store_settings.load().apple.enabled


def test_a_store_that_is_off_refuses(env, monkeypatch):
    rc, out, err = run("--fetch-app", "google-play:org.demo.app")
    assert rc == 1 and "is off" in err
    rc, out, err = run("--fetch-app", "app-store:com.example.demo")
    assert rc == 1 and "is off" in err


def test_google_login_reads_the_secrets_on_the_terminal_only(env, monkeypatch, tmp_path):
    turn_on()
    fake = FakeTool(tmp_path, "apkeep", {"mode": "ok", "aas_token": TOKEN, "apks": {}})
    use_fakes(monkeypatch, apkeep=fake)
    term = ScriptedTerminal(asks=[EMAIL], secrets=[OAUTH])
    rc, out, err = run("--fetch-login", "google", term=term, monkeypatch=monkeypatch)
    assert rc == 0 and play.account() == (EMAIL, TOKEN)
    assert EMAIL not in out + err and TOKEN not in out + err and OAUTH not in out + err
    assert "keyring" in out
    rc, out, err = run("--fetch-login", "google", term=ScriptedTerminal(tty=False), monkeypatch=monkeypatch)
    assert rc == 1 and "terminal" in err
    run("--fetch-logout", "google")
    assert play.account() is None
    # there is no option that takes a token or a password
    import main

    with pytest.raises(SystemExit):
        main.build_parser().parse_args(["--fetch-login", "google", "--fetch-token", TOKEN])


def test_google_list_and_fetch_through_the_cli(env, monkeypatch, tmp_path, dev):
    turn_on()
    play.sign_in(EMAIL, TOKEN)
    prepared = tmp_path / "prepared"
    prepared.mkdir()
    fake = FakeTool(tmp_path, "apkeep", {"mode": "ok", "apks": {"base": apk_file(prepared, "b.apk", dev)}})
    use_fakes(monkeypatch, apkeep=fake)
    rc, out, err = run("--fetch-list", "google-play:org.demo.app")
    assert rc == 0 and "no older versions" in out
    rc, out, err = run("--fetch-app", "google-play:org.demo.app", "--fetch-output", str(tmp_path / "out"),
                       "--fetch-obb", "--fetch-locale", "de_DE")
    assert rc == 1 and "confirmation" in err and not fake.runs()          # F3: asked before the first acquire
    assert "ADDED TO THIS GOOGLE ACCOUNT'S LIBRARY" not in out
    rc, out, err = run("--fetch-app", "google-play:org.demo.app", "--fetch-output", str(tmp_path / "out"),
                       "--fetch-obb", "--fetch-locale", "de_DE", "--fetch-yes")
    assert rc == 1 and "--fetch-trust-signer" in err        # first use of the signer: refused, shown
    fingerprint = err.split("--fetch-trust-signer ")[1].split()[0]
    rc, out, err = run("--fetch-app", "google-play:org.demo.app", "--fetch-output", str(tmp_path / "out"),
                       "--fetch-obb", "--fetch-locale", "de_DE", "--fetch-yes",
                       "--fetch-trust-signer", fingerprint)
    assert rc == 0, err
    folder = Path(out.strip())
    assert folder.name == "org.demo.app-3.1+31" and (folder / "base.apk").is_file()
    argv = fake.runs()[0]["argv"]
    assert "include_additional_files=true" in argv[argv.index("-o") + 1] and "locale=de_DE" in argv[argv.index("-o") + 1]
    rc, out, err = run("--fetch-app", "google-play:../bad", "--fetch-output", str(tmp_path / "out"))
    assert rc == 1 and "package name" in err


def test_tool_install_asks_and_names_url_and_hash(env, monkeypatch, tmp_path):
    seen = []

    def fake_install(pin, *, confirm, opener=None, cancel=None, progress=None):
        info = exttool.download_info(pin)
        seen.append(info)
        if not confirm(info):
            raise cli_stores.Cancelled("no")
        return Path("/nowhere")

    monkeypatch.setattr(exttool, "install", fake_install)
    rc, out, err = run("--fetch-tool-install", "ipatool", term=ScriptedTerminal(asks=["n"]), monkeypatch=monkeypatch)
    assert rc == 1 and "cancelled" in err
    key = tool_pins.platform_key()
    asset = tool_pins.IPATOOL.assets.get(key)
    if asset:
        assert asset.url in out and asset.sha256 in out and "MIT" in out
    rc, out, err = run("--fetch-tool-install", "ipatool", "--fetch-yes")
    assert rc == 0 and len(seen) == 2


@pytest.mark.skipif(not appstore.supported(), reason="needs a pty")
def test_apple_fetch_logs_in_on_the_terminal_buys_the_licence_after_yes_and_leaves_nothing(env, monkeypatch, tmp_path, dev):
    turn_on("apple")
    ipa = tmp_path / "x.ipa"
    ipa.write_bytes(F.zip_of(F.ipa_entries(signer=dev)))
    fake = FakeTool(tmp_path, "ipatool", {"mode": "licence", "ipas": {"Demo_2.0.ipa": str(ipa)}, "apps": [
        {"id": 123456789, "bundleID": "com.example.demo", "name": "Demo", "version": "2.0", "price": 0}]})
    use_fakes(monkeypatch, ipatool=fake)
    term = ScriptedTerminal(asks=[APPLE_ID, "y"], secrets=[PASSWORD])
    rc, out, err = run("--fetch-app", "app-store:com.example.demo", "--fetch-output", str(tmp_path / "out"),
                       term=term, monkeypatch=monkeypatch)
    assert rc == 0, err
    folder = Path(out.strip())
    assert (folder / "app.ipa").is_file()
    assert any("licence" in p for p in term.prompts)
    assert PASSWORD not in out + err and APPLE_ID not in out + err and CODE not in out
    assert not [p for p in tmp_path.rglob("keychain.json")]            # the session folder is gone
    runs = fake.runs()
    assert any("purchase" in r["argv"] for r in runs) and not any(PASSWORD in json.dumps(r) for r in runs)


@pytest.mark.skipif(not appstore.supported(), reason="needs a pty")
def test_apple_without_a_terminal_refuses_before_any_prompt(env, monkeypatch, tmp_path):
    turn_on("apple")
    fake = FakeTool(tmp_path, "ipatool", {"mode": "ok", "apps": []})
    use_fakes(monkeypatch, ipatool=fake)
    rc, out, err = run("--fetch-app", "app-store:com.example.demo", term=ScriptedTerminal(tty=False),
                       monkeypatch=monkeypatch)
    assert rc == 1 and "terminal" in err and fake.runs() == []


def test_the_apple_login_is_not_available_on_windows(env, monkeypatch, tmp_path):
    turn_on("apple")
    monkeypatch.setattr(appstore, "supported", lambda: False)
    rc, out, err = run("--fetch-app", "app-store:com.example.demo",
                       term=ScriptedTerminal(asks=[APPLE_ID], secrets=[PASSWORD]), monkeypatch=monkeypatch)
    assert rc == 1 and "not available on Windows" in err


def test_the_p0_modes_still_work_beside_the_new_ones(env, monkeypatch, tmp_path):
    rc, out, err = run("--fetch-list", "fdroid:../x")
    assert rc == 1 and "package name" in err


@pytest.mark.skipif(not appstore.supported(), reason="needs a pty")
def test_app_store_search_through_the_cli_lists_bundle_name_version_and_price(env, monkeypatch, tmp_path):
    turn_on("apple")
    fake = FakeTool(tmp_path, "ipatool", {"mode": "ok", "apps": [
        {"id": 1, "bundleID": "com.example.demo", "name": "Demo", "version": "2.0", "price": 0},
        {"id": 2, "bundleID": "com.example.paid", "name": "Paid", "version": "1.0", "price": 3.5}]})
    use_fakes(monkeypatch, ipatool=fake)
    rc, out, err = run("--fetch-search", "demo", "--fetch-store", "app-store",
                       term=ScriptedTerminal(asks=[APPLE_ID], secrets=[PASSWORD]), monkeypatch=monkeypatch)
    assert rc == 0, err
    assert out.splitlines() == ["com.example.demo\tDemo\t2.0\tfree", "com.example.paid\tPaid\t1.0\t3.5"]
    assert PASSWORD not in out + err
