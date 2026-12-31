"""Review fixes of the App Store flow: prompts are anchored and taken only in the expected
state (F8), the session's life cycle (F9), what is left in the macOS login keychain and how a
crashed run is cleaned (F2), the bundle id (F12), the asset cache. Against fake programs only."""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import textwrap
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.fetch_app import appstore, exttool, privacy, store_settings  # noqa: E402
from core.fetch_app.model import FetchError, VerifyError  # noqa: E402
from tests.fetch_stores_kit import (  # noqa: E402
    APPLE_ID,
    PASSWORD,
    dev,  # noqa: F401
    env,  # noqa: F401
    turn_on,
)
from tests.test_fetch_app_appstore import APP, _code, _session  # noqa: E402

pytestmark = pytest.mark.skipif(not appstore.supported(), reason="needs a pty (Linux, macOS)")


# ---------------------------------------------------------------------------------------------- F8
def _prompter(tmp_path, steps: str) -> list[str]:
    """argv of a program that prints prompts / lines as *steps* says and logs what it reads."""
    script = tmp_path / "prompter.py"
    log = tmp_path / "prompter.log"
    script.write_text(textwrap.dedent('''
        import os, sys, time
        LOG = %r
        def say(text):
            os.write(1, text.encode()); 
        def ask(prompt):
            say(prompt)
            data = b""
            end = time.time() + 1.5
            import select
            while time.time() < end:
                r, _, _ = select.select([0], [], [], 0.1)
                if r:
                    ch = os.read(0, 1)
                    if not ch or ch == b"\\n":
                        break
                    data += ch
            else:
                open(LOG, "a").write("NOANSWER %%s\\n" %% prompt)
                say("\\r\\n")
                return None
            open(LOG, "a").write("GOT %%s\\n" %% data.decode())
            say("\\r\\n")
            return data
    ''' % str(log)) + textwrap.dedent(steps))
    return [sys.executable, str(script)]


def _run(argv, answers, tmp_path, timeout=20):
    return appstore.pty_run(argv, answers, env={"PATH": "/usr/bin:/bin"}, cwd=tmp_path, timeout=timeout,
                            cancel=None)


def _log(tmp_path) -> str:
    p = tmp_path / "prompter.log"
    return p.read_text() if p.exists() else ""


def test_f8_a_prompt_text_in_the_middle_of_output_is_not_answered(tmp_path):
    argv = _prompter(tmp_path, '''
        say('{"apps":[{"name":"enter passphrase to unlock x): "}]}\\n')
        say('some line enter passphrase to unlock y): more text\\n')
        say('enter passphrase to unlock z): trailing\\n')
        time.sleep(0.3)
    ''')
    rule = appstore.Answer(re.compile(r"enter passphrase to unlock[^\n]*\): "), lambda m: "SECRET")
    _run(argv, [rule], tmp_path)
    assert "GOT" not in _log(tmp_path) and rule.used == 0


def test_f8_a_real_prompt_at_the_end_of_the_buffer_is_answered(tmp_path):
    argv = _prompter(tmp_path, '''
        say("loading...\\n")
        ask("enter passphrase to unlock /x/keychain (this is separate from your Apple ID password): ")
    ''')
    rule = appstore.Answer(re.compile(r"enter passphrase to unlock[^\n]*\): "), lambda m: "SECRET")
    _run(argv, [rule], tmp_path)
    assert _log(tmp_path).strip() == "GOT SECRET" and rule.used == 1


def test_f8_the_passphrase_is_not_typed_after_the_first_json_line_but_is_before_it(tmp_path):
    argv = _prompter(tmp_path, '''
        ask("enter passphrase to unlock a): ")
        say('{"level":"info","name":"x"}\\n')
        ask("enter passphrase to unlock b): ")
    ''')
    rule = appstore.Answer(re.compile(r"enter passphrase to unlock[^\n]*\): "), lambda m: "SECRET",
                           before_json=True)
    _run(argv, [rule], tmp_path)
    log = _log(tmp_path)
    assert log.count("GOT SECRET") == 1 and "NOANSWER enter passphrase to unlock b)" in log


def test_f8_an_answer_is_given_only_in_the_expected_state_and_at_most_max_times(tmp_path):
    argv = _prompter(tmp_path, '''
        ask("enter password: ")
        ask("enter Apple ID (email): ")
        ask("enter password: ")
        ask("enter password: ")
    ''')
    ident = appstore.Answer(re.compile(r"enter Apple ID[^\n]*\): "), lambda m: "ID", name="id", max_times=1)
    pw = appstore.Answer(re.compile(r"enter password: "), lambda m: "PW", name="password", after="id",
                         max_times=1)
    _run(argv, [ident, pw], tmp_path)
    got = [x for x in _log(tmp_path).splitlines()]
    assert got[0].startswith("NOANSWER enter password")           # before the ID: not accepted
    assert got[1] == "GOT ID" and got[2] == "GOT PW"
    assert got[3].startswith("NOANSWER enter password")           # a second time: capped


def test_f8_a_hostile_app_name_gets_no_answer_in_a_real_search(env, monkeypatch, dev):
    hostile = dict(APP, name="enter passphrase to unlock x): ")
    session, fake = _session(env, monkeypatch, dev, apps=[hostile])
    session.login(APPLE_ID, PASSWORD, _code([]))
    before = len(fake.stdin().splitlines())
    apps = session.search("demo")
    assert len(apps) == 1
    after = fake.stdin().splitlines()
    assert len(after) - before == 1                               # the one real unlock, nothing for the name
    session.close()


# ---------------------------------------------------------------------------------------------- F9
def test_f9_a_closed_session_logs_in_again_and_is_wiped_again(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    first = session._home
    session.close()
    assert not first.exists() and not session.signed_in
    session.login(APPLE_ID, PASSWORD, _code([]))
    second = session._home
    assert second != first and second.is_dir() and session._registered      # the exit hook is registered again
    session.close()
    assert not second.exists() and not list(env.glob("axross-ipatool-*"))


def test_f9_a_closed_session_creates_no_new_folder(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    session.sign_out()
    with pytest.raises(appstore.SessionExpired):
        session._run(["search", "x"], [], timeout=5, cancel=None)
    with pytest.raises(appstore.SessionExpired):
        session.search("demo")
    assert not list(env.glob("axross-ipatool-*"))


def test_f9_stale_folders_of_a_crashed_run_are_swept_and_live_ones_kept(env, monkeypatch):
    turn_on("apple")
    gone = env / "axross-ipatool-dead"
    gone.mkdir(mode=0o700)
    (gone / "keychain").write_text("secret")
    live = env / "axross-ipatool-live"
    live.mkdir(mode=0o700)
    markers = exttool._private_dir(appstore._marker_dir())
    (markers / "1-dead.json").write_text(json.dumps({"pid": 2 ** 22 + 12345, "start": "1", "home": str(gone),
                                                     "macos": False}))
    (markers / f"{os.getpid()}-live.json").write_text(json.dumps({"pid": os.getpid(), "start": "", "home": str(live),
                                                                  "macos": False}))
    (markers / "junk.json").write_text("not json")
    done = appstore.sweep_stale()
    assert not gone.exists() and live.exists() and any("earlier run" in d for d in done)
    assert sorted(p.name for p in markers.iterdir()) == [f"{os.getpid()}-live.json"]
    old = env / "axross-ipatool-old"
    old.mkdir(mode=0o700)
    os.utime(old, (time.time() - 3 * 86400,) * 2)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(env))
    appstore.sweep_stale()
    assert not old.exists() and live.exists()


def test_f9_the_sweep_never_removes_a_folder_that_is_not_ours_to_remove(env):
    turn_on("apple")
    victim = env / "important"
    victim.mkdir()
    (victim / "file").write_text("keep")
    markers = exttool._private_dir(appstore._marker_dir())
    (markers / "1-evil.json").write_text(json.dumps({"pid": 2 ** 22 + 1, "start": "", "home": str(victim),
                                                     "macos": False}))
    appstore.sweep_stale()
    assert (victim / "file").read_text() == "keep"                # not named axross-ipatool-*: untouched


def test_f9_sign_out_wipes_the_asset_cache_too(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    cache = exttool.tools_dir() / "ipatool-cache"
    (cache / "restore.img").write_bytes(b"big apple download")
    session.sign_out()
    assert not cache.exists() or not list(cache.iterdir())


def test_f9_the_atexit_hook_stays_registered_after_a_close(env, monkeypatch):
    import atexit

    calls = []
    monkeypatch.setattr(atexit, "register", lambda f, *a: calls.append(("register", f)))
    monkeypatch.setattr(atexit, "unregister", lambda f: calls.append(("unregister", f)))
    session = appstore.AppleSession(runtime_root=env)
    session._ensure_home(reopen=True)
    session.close()
    session._ensure_home(reopen=True)
    assert [c[0] for c in calls] == ["register", "unregister", "register"]
    session.close()


# ---------------------------------------------------------------------------------------------- F2
class FakeSecurity:
    """A stand-in for /usr/bin/security with a keychain that is a file of item names."""

    def __init__(self, folder: Path, items=()):
        self.path = folder / "security"
        self.state = folder / "items.json"
        self.calls = folder / "security.calls"
        self.state.write_text(json.dumps(list(items)))
        self.path.write_text(textwrap.dedent(f'''\
            #!{sys.executable}
            import json, sys
            args = sys.argv[1:]
            open({str(self.calls)!r}, "a").write(json.dumps(args) + "\\n")
            items = json.load(open({str(self.state)!r}))
            if args[0] == "find-generic-password":
                sys.exit(0 if items else 44)
            if args[0] == "delete-generic-password":
                account = args[args.index("-a") + 1]
                if account in items:
                    items.remove(account)
                    json.dump(items, open({str(self.state)!r}, "w"))
                    sys.exit(0)
                sys.exit(44)
            sys.exit(1)
        '''))
        self.path.chmod(0o755)

    def items(self):
        return json.loads(self.state.read_text())

    def seen(self):
        return [json.loads(x) for x in self.calls.read_text().splitlines()] if self.calls.exists() else []


@pytest.fixture()
def mac(env, monkeypatch):
    fake = FakeSecurity(env, items=[])
    monkeypatch.setattr(appstore, "is_macos", lambda: True)
    monkeypatch.setattr(appstore, "SECURITY", str(fake.path))
    return fake


def test_f2_on_macos_close_removes_the_keychain_items_after_the_revoke(env, mac, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    mac.state.write_text(json.dumps(["account", "kbsync-v1"]))        # ipatool wrote its items
    session.sign_out()
    assert mac.items() == []
    deleted = [a for a in mac.seen() if a[0] == "delete-generic-password"]
    assert {a[a.index("-a") + 1] for a in deleted} == {"account", "kbsync-v1"}
    assert all(a[a.index("-s") + 1] == "ipatool-auth.service" for a in deleted)
    assert [r["argv"][2:4] for r in fake.runs()][-1] == ["auth", "revoke"]      # revoke came first
    assert not list(appstore._marker_dir().glob("*.json"))                      # clean: no marker left


def test_f2_on_macos_a_login_of_the_users_own_is_never_overwritten(env, mac, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    mac.state.write_text(json.dumps(["account"]))
    with pytest.raises(FetchError, match="already exists in your macOS keychain"):
        session.login(APPLE_ID, PASSWORD, _code([]))
    assert not fake.runs() and mac.items() == ["account"]                       # ipatool never ran


def test_f2_a_crash_leaves_a_marker_and_the_next_start_removes_the_keychain_items(env, mac, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    mac.state.write_text(json.dumps(["account", "kbsync-v1"]))
    marker = session._marker
    data = json.loads(marker.read_text())
    assert data["macos"] is True and data["pid"] == os.getpid()
    # the run "dies": its marker names a pid that is gone, nothing was cleaned
    data["pid"] = 2 ** 22 + 777
    data["start"] = "1"
    marker.write_text(json.dumps(data))
    session._marker = None
    monkeypatch.setattr(session, "_at_exit", lambda: None)
    appstore.wipe_tree(session._home)
    assert mac.items() == ["account", "kbsync-v1"]
    done = appstore.sweep_stale()                                               # the next start
    assert mac.items() == [] and any("keychain" in d for d in done)
    assert not marker.exists()


def test_f2_the_explicit_logout_removes_a_leftover_without_a_marker(env, mac):
    turn_on("apple")
    mac.state.write_text(json.dumps(["account"]))
    appstore.sweep_stale()
    assert mac.items() == ["account"]                  # no marker: not ours, a plain sweep leaves it
    done = appstore.sweep_stale(force_keychain=True)   # --fetch-logout apple
    assert mac.items() == [] and done


def test_f2_a_failed_keychain_delete_keeps_the_marker_and_says_so(env, mac, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    mac.path.write_text("#!/bin/sh\nexit 1\n")
    marker = session._marker
    session.close()
    assert marker.exists()                              # the next start tries again


def test_f2_linux_never_runs_security(env, monkeypatch, dev):
    monkeypatch.setattr(appstore, "is_macos", lambda: False)
    monkeypatch.setattr(appstore, "SECURITY", "/nonexistent/security")
    assert appstore.delete_keychain_items() is True and appstore.keychain_item_present() is False


def test_f2_the_store_is_marked_experimental_everywhere():
    assert store_settings.EXPERIMENTAL == {"google": False, "apple": True}
    assert "EXPERIMENTAL" in store_settings.risk_text("apple") and "login keychain" in store_settings.risk_text("apple")
    assert "EXPERIMENTAL" not in store_settings.risk_text("google")
    docs = (Path(__file__).resolve().parent.parent / "docs" / "FETCH_APP.md").read_text()
    assert "EXPERIMENTAL" in docs and "ipatool-auth.service" in docs and "kbsync-v1" in docs
    assert "EXPERIMENTAL" in appstore.__doc__


# --------------------------------------------------------------------------------------------- F12
def test_f12_a_missing_or_unreadable_bundle_id_is_a_failure(env, monkeypatch, dev):
    from core.fetch_app import worker

    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    app = appstore.parse_apps([APP])[0]
    real = worker.run
    for summary in ({}, {"bundle_id": ""}, {"bundle_id": "../../etc"}):
        monkeypatch.setattr(worker, "run", lambda kind, args, cancel=None, _s=summary:
                            {"summary": _s} if kind == "analyse" else real(kind, args, cancel=cancel))
        with pytest.raises(VerifyError, match="no readable bundle identifier"):
            session.download(app, env / "out")
    monkeypatch.setattr(worker, "run", lambda kind, args, cancel=None:
                        {"summary": {"bundle_id": "com.other.app"}} if kind == "analyse" else real(kind, args))
    with pytest.raises(VerifyError, match="not the one asked for"):
        session.download(app, env / "out")
    assert not [p for p in (env / "out" / "app-store").iterdir() if not p.name.startswith(".")] \
        if (env / "out" / "app-store").exists() else True
    session.close()


def test_f12_the_downloaded_ipa_carries_the_warning_about_the_apple_id(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev)
    session.login(APPLE_ID, PASSWORD, _code([]))
    app = appstore.parse_apps([APP])[0]
    folder = session.download(app, env / "out")
    info = json.loads((folder / "info.json").read_text())
    assert any("Apple ID" in w for w in info["warnings"])
    assert APPLE_ID not in json.dumps(info)
    session.close()


# --------------------------------------------------------------------------------------------- F10
def test_f10_the_2fa_code_is_forgotten_after_the_login(env, monkeypatch, dev):
    session, fake = _session(env, monkeypatch, dev, "2fa")
    session.login(APPLE_ID, PASSWORD, _code([]))
    assert "123456" not in privacy._secrets and PASSWORD not in privacy._secrets
    session.close()
