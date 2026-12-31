"""Fetch app P2: the App Store through the pinned ipatool - the pty feeding of the
Apple ID, the password, the 2FA code and the keychain passphrase (Linux), the private
state folder and its wipe, search, purchase of a free app after confirmation, download
and the IPA analysis (never decrypted), errors and hangs, and the privacy rules.
Against a fake ipatool that insists on a terminal; no store, no real tool.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.fetch_app import appstore, privacy  # noqa: E402
from core.fetch_app.model import Cancelled, FetchError  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.fetch_stores_kit import (  # noqa: E402
    APPLE_ID,
    CODE,
    PASSWORD,
    FakeTool,
    dev,  # noqa: F401
    env,  # noqa: F401
    pid_alive,
    turn_on,
    use_fakes,
)

pytestmark = pytest.mark.skipif(not appstore.supported(), reason="needs a pty (Linux, macOS)")

APP = {"id": 123456789, "bundleID": "com.example.demo", "name": "Demo", "version": "2.0", "price": 0}


def _ipa(folder: Path, signer, encrypted=True) -> str:
    entries = F.ipa_entries(signer=signer, encrypted=encrypted)
    path = folder / "built.ipa"
    path.write_bytes(F.zip_of(entries))
    return str(path)


def _session(env, monkeypatch, dev, mode="ok", apps=None):
    turn_on("apple")
    ipa = _ipa(env, dev)
    fake = FakeTool(env, "ipatool", {"mode": mode, "apps": apps if apps is not None else [APP],
                                     "ipas": {"Demo_2.0.ipa": ipa}})
    use_fakes(monkeypatch, ipatool=fake)
    session = appstore.AppleSession(runtime_root=env)
    return session, fake


def _code(calls):
    def ask(wrong: bool):
        calls.append(wrong)
        return CODE

    return ask


# -- login through the pty --------------------------------------------------------------------------------
def test_login_feeds_the_id_password_and_passphrase_through_a_pty_and_nowhere_else(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    assert session.signed_in
    run = fake.runs()[0]
    assert run["tty"] is True                                    # stdin was the pty, not a pipe
    blob = json.dumps(fake.runs())
    assert PASSWORD not in blob and APPLE_ID not in blob         # not in argv, not in the environment
    answers = fake.stdin().splitlines()
    assert answers[0] == APPLE_ID and answers[1] == PASSWORD and len(answers) == 3   # + the passphrase
    assert answers[2] not in (PASSWORD, APPLE_ID) and len(answers[2]) >= 32
    assert run["argv"][:2] == ["--format", "json"] and "--password" not in run["argv"]
    assert "--keychain-passphrase" not in run["argv"]
    session.close()


def test_the_environment_of_the_tool_is_private_and_has_no_secret_service(env, monkeypatch, dev):
    monkeypatch.setenv("PLANTED_ENV_SECRET", "in-the-users-environment")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    seen = fake.runs()[0]["env"]
    home = seen["HOME"]
    assert "PLANTED_ENV_SECRET" not in seen and home.startswith(str(env))
    assert oct(os.stat(home).st_mode & 0o777) == "0o700"
    if sys.platform != "darwin":
        assert seen["DBUS_SESSION_BUS_ADDRESS"].startswith("unix:path=/nonexistent")
    assert seen["XDG_STATE_HOME"].startswith(home)
    assert (Path(home) / ".local" / "state" / "ipatool" / "keychain.json").is_file()
    session.close()


def test_the_2fa_code_is_asked_once_and_again_when_wrong(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev, "2fa")
    calls = []
    session.login(APPLE_ID, PASSWORD, _code(calls))
    assert calls == [False] and session.signed_in
    session.close()
    session, fake = _session(env, monkeypatch, dev, "bad_code")
    answers = iter(["000000", "111111", "222222"])
    calls = []
    with pytest.raises(FetchError, match="refused the Apple ID"):
        session.login(APPLE_ID, PASSWORD, lambda wrong: calls.append(wrong) or next(answers))
    assert calls == [False, True, True] and not session.signed_in
    session.close()


def test_cancelling_the_code_dialog_ends_the_tool(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev, "2fa")
    with pytest.raises(Cancelled):
        session.login(APPLE_ID, PASSWORD, lambda wrong: None)
    assert not session.signed_in
    session.close()


def test_a_wrong_password_is_said_without_the_password(env, monkeypatch, dev, caplog):
    caplog.set_level(logging.DEBUG)
    session, fake = _session(env, monkeypatch, dev, "bad_password")
    with pytest.raises(FetchError) as info:
        session.login(APPLE_ID, PASSWORD, _code([]))
    assert "refused the Apple ID" in str(info.value)
    assert PASSWORD not in str(info.value) + caplog.text and APPLE_ID not in str(info.value) + caplog.text
    session.close()


def test_input_that_could_break_the_prompts_is_refused(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    for email, password in (("", "x"), ("a@b.c", ""), ("a@b.c\nevil", "x"), ("a@b.c", "p\nq")):
        with pytest.raises(FetchError):
            session.login(email, password, _code([]))
    assert fake.runs() == []


# -- gates ---------------------------------------------------------------------------------------------------
def test_nothing_runs_until_the_store_is_on_and_acknowledged(env, monkeypatch, dev):
    fake = FakeTool(env, "ipatool", {"mode": "ok", "apps": []})
    use_fakes(monkeypatch, ipatool=fake)
    session = appstore.AppleSession(runtime_root=env)
    with pytest.raises(FetchError, match="is off"):
        session.login(APPLE_ID, PASSWORD, _code([]))
    assert fake.runs() == []
    session.close()


def test_windows_gets_a_clear_message_and_nothing_runs(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    monkeypatch.setattr(appstore, "supported", lambda: False)
    with pytest.raises(FetchError, match="not available on Windows"):
        session.login(APPLE_ID, PASSWORD, _code([]))
    assert fake.runs() == []
    session.close()


def test_search_and_download_need_a_login(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    with pytest.raises(appstore.SessionExpired, match="not signed in"):
        session.search("demo")
    with pytest.raises(appstore.SessionExpired):
        session.download(appstore.parse_apps([APP])[0], env / "out")
    session.close()


# -- search, purchase, download ------------------------------------------------------------------------------------
def test_search_parses_strictly(env, monkeypatch, dev):
    junk = [APP, {"id": "x"}, {"id": 5, "bundleID": "../evil", "name": "n", "version": "1", "price": 0},
            {"id": 6, "bundleID": "com.paid", "name": "Paid", "version": "1", "price": 1.99}, "str", 7]
    session, fake = _session(env, monkeypatch, dev, apps=junk)
    session.login(APPLE_ID, PASSWORD, _code([]))
    apps = session.search("demo", "ipad")
    assert [a.bundle_id for a in apps] == ["com.example.demo", "com.paid"]
    assert apps[0].free and not apps[1].free
    argv = [r["argv"] for r in fake.runs() if "search" in r["argv"]][0]
    assert argv[-2:] == ["--platform", "ipad"] and argv[2] == "search"
    for bad in ("", "-rf", "a" * 101):
        with pytest.raises(FetchError):
            session.search(bad)
    session.close()


def test_happy_download_writes_the_folder_analyses_and_never_decrypts(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    app = session.search("demo")[0]
    seen = []
    folder = session.download(app, env / "out", progress=lambda d, t: seen.append(d))
    assert folder.parent.name == "app-store" and folder.name == "com.example.demo-2.0+20"
    assert sorted(p.name for p in folder.iterdir()) == ["analysis.json", "analysis.md", "app.ipa", "info.json"]
    info = json.loads((folder / "info.json").read_text())
    assert info["store"] == "app-store" and info["package"] == "com.example.demo"
    assert info["fairplay_encrypted"] is True and info["account"] == {"kind": "apple-id-session"}
    assert info["tool"]["name"] == "ipatool" and info["tool"]["version"] == "2.8.1"
    assert info["price_paid"] == 0 and info["files"][0]["role"] == "ipa"
    report = json.loads((folder / "analysis.json").read_text())
    assert report["fairplay"]["encrypted_binaries"]
    download = [r["argv"] for r in fake.runs() if "download" in r["argv"]][0]
    assert "--purchase" not in download and download[download.index("--platform") + 1] == "iphone"
    session.close()


def test_the_apple_id_inside_the_ipa_never_reaches_the_report_or_info(env, monkeypatch, dev):
    """ipatool's IPAs carry the purchaser's Apple ID in iTunesMetadata.plist."""
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    folder = session.download(session.search("demo")[0], env / "out")
    for name in ("info.json", "analysis.json", "analysis.md"):
        text = (folder / name).read_text()
        assert "someone@example.com" not in text and APPLE_ID not in text, name
    session.close()


def test_a_licence_is_bought_only_for_a_free_app_and_only_after_confirmation(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev, "licence")
    session.login(APPLE_ID, PASSWORD, _code([]))
    app = session.search("demo")[0]
    asked = []
    with pytest.raises(Cancelled):
        session.download(app, env / "out", confirm_purchase=lambda a: asked.append(a.name) and False)
    assert asked == ["Demo"] and not [r for r in fake.runs() if "purchase" in r["argv"]]
    assert not [p for p in (env / "out" / "app-store").iterdir()]
    with pytest.raises(Cancelled):                              # no callback at all: not confirmed
        session.download(app, env / "out")
    folder = session.download(app, env / "out", confirm_purchase=lambda a: True)
    assert [r for r in fake.runs() if "purchase" in r["argv"]] and (folder / "app.ipa").is_file()
    session.close()


def test_a_paid_app_is_never_bought(env, monkeypatch, dev):
    paid = {**APP, "price": 2.99}
    session, fake = _session(env, monkeypatch, dev, "licence", apps=[paid])
    session.login(APPLE_ID, PASSWORD, _code([]))
    app = session.search("demo")[0]
    asked = []
    with pytest.raises(FetchError, match="not free"):
        session.download(app, env / "out", confirm_purchase=lambda a: asked.append(1) or True)
    assert not asked and not [r for r in fake.runs() if "purchase" in r["argv"]]
    with pytest.raises(FetchError, match="not free"):
        session.purchase(app)
    session.close()


def test_a_missing_app_and_an_expired_session_are_said_in_words(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev, "notfound")
    session.login(APPLE_ID, PASSWORD, _code([]))
    with pytest.raises(FetchError, match="no such app"):
        session.download(session.search("demo")[0], env / "out")
    fake.scenario({**json.loads(Path(str(fake.path) + ".json").read_text()), "mode": "expired"})
    with pytest.raises(appstore.SessionExpired, match="sign in again"):
        session.search("demo")
    assert not session.signed_in
    session.close()


def test_an_ipa_that_is_not_exactly_one_file_is_refused(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    scen = json.loads(Path(str(fake.path) + ".json").read_text())
    scen["ipas"]["second.ipa"] = scen["ipas"]["Demo_2.0.ipa"]
    fake.scenario(scen)
    session.login(APPLE_ID, PASSWORD, _code([]))
    with pytest.raises(FetchError, match="exactly one IPA"):
        session.download(session.search("demo")[0], env / "out")
    assert not list((env / "out" / "app-store").iterdir())
    session.close()


def test_an_ipa_of_another_bundle_is_refused(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev, apps=[{**APP, "bundleID": "com.other.thing"}])
    session.login(APPLE_ID, PASSWORD, _code([]))
    with pytest.raises(FetchError, match="bundle identifier"):
        session.download(session.search("demo")[0], env / "out")
    session.close()


# -- hangs and cancel -------------------------------------------------------------------------------------------------
def test_a_hanging_tool_is_killed_with_its_children_on_cancel_and_timeout(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev, "hang")
    cancel = threading.Event()
    threading.Timer(0.7, cancel.set).start()
    started = time.monotonic()
    with pytest.raises(Cancelled):
        session.login(APPLE_ID, PASSWORD, _code([]), cancel=cancel)
    assert time.monotonic() - started < 6
    time.sleep(0.2)
    assert not pid_alive(fake.child_pid())
    with pytest.raises(FetchError, match="did not finish"):
        session.login(APPLE_ID, PASSWORD, _code([]), timeout=1.0)
    time.sleep(0.2)
    assert not pid_alive(fake.child_pid())
    session.close()


# -- nothing persists ---------------------------------------------------------------------------------------------------
def test_sign_out_revokes_and_wipes_the_private_folder(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    home = session._home
    keychain = home / ".local" / "state" / "ipatool" / "keychain.json"
    assert PASSWORD in keychain.read_text()                     # the tool does keep it - in here only
    session.sign_out()
    assert not home.exists() and not session.signed_in
    assert any(r["argv"][2:4] == ["auth", "revoke"] for r in fake.runs())
    assert not [p for p in env.rglob("keychain.json")]
    assert not [p for p in env.rglob("*") if p.is_file() and PASSWORD.encode() in p.read_bytes()
                and not p.name.endswith(".stdin")]


def test_close_wipes_even_without_sign_out_and_a_new_session_asks_again(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    home = session._home
    session.close()
    assert not home.exists()
    with pytest.raises(appstore.SessionExpired):
        session.search("demo")


def test_the_wipe_overwrites_before_it_removes(env, tmp_path):
    folder = tmp_path / "w"
    folder.mkdir()
    secret = folder / "s"
    secret.write_bytes(b"password-material")
    kept = {}
    real = open

    def spy(path, mode="r", *a, **k):
        handle = real(path, mode, *a, **k)
        if "r+b" == mode:
            kept["path"] = path
        return handle

    import builtins

    builtins.open, saved = spy, builtins.open
    try:
        appstore.wipe_tree(folder)
    finally:
        builtins.open = saved
    assert kept["path"] == os.path.join(str(folder), "s") and not folder.exists()


# -- privacy ----------------------------------------------------------------------------------------------------------------
def test_nothing_secret_in_any_log_output_or_file_of_a_full_run(env, monkeypatch, dev, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    session, fake = _session(env, monkeypatch, dev, "2fa")
    session.login(APPLE_ID, PASSWORD, _code([]))
    folder = session.download(session.search("demo")[0], env / "out")
    session.sign_out()
    seen = capsys.readouterr()
    texts = [caplog.text, seen.out, seen.err, json.dumps(fake.runs())]
    for sub, _d, files in os.walk(env):
        for name in files:
            path = Path(sub) / name
            if name.endswith((".stdin", ".log", ".json")) and sub == str(env) or name == "ipatool" \
                    or path.suffix in (".ipa",):
                continue
            texts.append(path.read_bytes().decode("latin-1"))
    assert (folder / "info.json").is_file()
    for text in texts:
        for secret in (PASSWORD, APPLE_ID):
            assert secret not in text, secret
        assert not re.search(rf"(?<![0-9A-Za-z]){CODE}(?![0-9A-Za-z])", text)


def test_the_scrubber_forgets_the_secrets_at_sign_out(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    assert privacy.scrub(f"id {APPLE_ID}") == "id [redacted]"
    session.sign_out()
    assert privacy.scrub(f"id {APPLE_ID}") == f"id {APPLE_ID}"
