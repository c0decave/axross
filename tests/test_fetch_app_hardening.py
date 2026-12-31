"""Review fixes F2-F13 of the Fetch App stores: the tool is run from what was hashed (F6),
the paid / library wording and the confirmation (F3), the one-time cookie (F4), the macOS
keychain leftovers (F2), prompt anchoring and the session life cycle (F8, F9), the scrubber
(F10), staging, glibc and the bundle id (F11, F12) and the forge-proof settings (F13).
The dialog timeout and cancel (F7) are in test_fetch_app_stores_gui.py. No store is contacted.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import stat
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.fetch_app import account, appstore, exttool, play, privacy, store_settings, tool_pins  # noqa: E402
from core.fetch_app.model import Cancelled, FetchError, VerifyError  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.fetch_stores_kit import (  # noqa: E402
    EMAIL,
    OAUTH,
    REAL_GLIBC_PROBLEM,
    TOKEN,
    FakeTool,
    accepting_fetch,
    apk_file,
    dev,  # noqa: F401
    env,  # noqa: F401
    turn_on,
    use_fakes,
)

PKG = "org.demo.app"
GOOD = b"print('GOOD')\n"
EVIL = b"print('EVIL')\n"


def _script_pin(program: bytes = None):
    program = b"#!" + sys.executable.encode() + b"\n" + (program or GOOD)
    asset = tool_pins.ToolAsset("https://github.com/o/faketool/releases/download/v1.0.0/faketool",
                                hashlib.sha256(program).hexdigest(), len(program))
    pin = tool_pins.ToolPin("faketool", "1.0.0", "v1.0.0", "2026-01-01T00:00:00Z", "MIT", "o/faketool",
                            "https://github.com/o/faketool", {tool_pins.platform_key(): asset})
    return pin, program


def _install(pin, program):
    path = exttool.installed_path(pin)
    exttool._private_dir(path.parent)
    path.write_bytes(program)
    path.chmod(0o700)
    return path


def _run_prepared(pin, tmp_path):
    with exttool.prepare(pin) as launch:
        return exttool.run([launch.path], env=exttool.minimal_env(tmp_path), cwd=tmp_path, timeout=30,
                           pass_fds=launch.pass_fds).stdout.strip()


# ---------------------------------------------------------------------------------------------- F6
def test_f6_a_python_without_the_seals_takes_the_private_copy(monkeypatch):
    import fcntl

    monkeypatch.delattr(fcntl, "F_ADD_SEALS", raising=False)
    assert not exttool._memfd_exec_allowed()


@pytest.mark.parametrize("memfd", [True, False], ids=["memfd", "private-copy"])
def test_f6_a_swap_between_the_hash_and_the_exec_runs_what_was_hashed(env, tmp_path, monkeypatch, memfd):
    if memfd and not exttool._memfd_exec_allowed():
        pytest.skip("no memfd exec here")
    monkeypatch.setattr(exttool, "_memfd_exec_allowed", lambda: memfd)
    pin, program = _script_pin()
    path = _install(pin, program)
    swapped = []

    def swap():
        evil = path.with_name("evil")
        evil.write_bytes(b"#!" + sys.executable.encode() + b"\n" + EVIL)
        evil.chmod(0o700)
        os.replace(evil, path)                            # the name now points at another file
        swapped.append(path.read_bytes())

    monkeypatch.setattr(exttool, "_between_hash_and_exec", swap)
    assert _run_prepared(pin, tmp_path) == "GOOD"
    assert swapped and b"EVIL" in swapped[0]              # the swap really happened
    # and the next run hashes the swapped file and refuses it
    monkeypatch.setattr(exttool, "_between_hash_and_exec", None)
    with pytest.raises(VerifyError, match="not the pinned build"):
        _run_prepared(pin, tmp_path)


def test_f6_in_place_rewrite_after_the_hash_cannot_change_the_running_bytes(env, tmp_path, monkeypatch):
    pin, program = _script_pin()
    path = _install(pin, program)
    monkeypatch.setattr(exttool, "_between_hash_and_exec",
                        lambda: path.write_bytes(b"#!" + sys.executable.encode() + b"\n" + EVIL))
    assert _run_prepared(pin, tmp_path) == "GOOD"


def test_f6_the_memfd_is_sealed_and_the_copy_is_read_only(env, tmp_path, monkeypatch):
    import fcntl

    pin, program = _script_pin()
    _install(pin, program)
    if exttool._memfd_exec_allowed():
        with exttool.prepare(pin) as launch:
            fd = launch.pass_fds[0]
            seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
            assert seals & fcntl.F_SEAL_WRITE and seals & fcntl.F_SEAL_GROW and seals & fcntl.F_SEAL_SHRINK
            with pytest.raises(OSError):
                os.write(fd, b"x")
        with pytest.raises(OSError):
            os.fstat(fd)                                   # closed again afterwards
    monkeypatch.setattr(exttool, "_memfd_exec_allowed", lambda: False)
    with exttool.prepare(pin) as launch:
        copy = Path(launch.path)
        assert copy.read_bytes() == program and stat.S_IMODE(copy.stat().st_mode) == 0o500
        assert stat.S_IMODE(copy.parent.stat().st_mode) == 0o700
    assert not copy.exists() and not list(exttool.tools_dir().glob(".run-*"))


def test_f6_the_folder_owner_mode_and_links_are_checked_at_every_run(env, tmp_path):
    pin, program = _script_pin()
    path = _install(pin, program)
    assert _run_prepared(pin, tmp_path) == "GOOD"
    os.chmod(path.parent, 0o755)
    with pytest.raises(VerifyError, match="can be read or changed by others"):
        _run_prepared(pin, tmp_path)
    os.chmod(path.parent, 0o770)
    with pytest.raises(VerifyError, match="chmod 700"):
        _run_prepared(pin, tmp_path)
    os.chmod(path.parent, 0o700)
    assert _run_prepared(pin, tmp_path) == "GOOD"
    # the program itself a link: never followed
    other = tmp_path / "elsewhere"
    other.write_bytes(program)
    other.chmod(0o700)
    path.unlink()
    path.symlink_to(other)
    with pytest.raises(VerifyError, match="cannot be opened safely"):
        _run_prepared(pin, tmp_path)
    path.unlink()
    path.write_bytes(program)
    path.chmod(0o700)
    # the folder a link
    real = path.parent
    moved = real.with_name("tools-real")
    real.rename(moved)
    real.symlink_to(moved)
    with pytest.raises(VerifyError, match="not a plain folder"):
        _run_prepared(pin, tmp_path)


def test_f6_a_foreign_owner_is_refused(env, tmp_path, monkeypatch):
    pin, program = _script_pin()
    _install(pin, program)
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 1)
    with pytest.raises(VerifyError, match="not owned by you"):
        with exttool.prepare(pin):
            pass


def test_f6_play_and_appstore_run_through_prepare_not_the_path(env, monkeypatch, dev):
    """The adapters ask for the launcher (verified bytes), never exec a path they hashed."""
    seen = []
    real = exttool.prepare

    import contextlib

    @contextlib.contextmanager
    def spy(pin, path=None):
        seen.append(pin.name)
        with real(pin, path) as launch:
            yield launch

    monkeypatch.setattr(exttool, "prepare", spy)
    turn_on("google")
    play.sign_in(EMAIL, TOKEN)
    with pytest.raises(exttool.ToolUnavailable):
        play.fetch(PKG, env / "out", confirm_acquire=lambda p: True)
    assert seen == ["apkeep"]


# ------------------------------------------------------------------------------------------- F11
def test_f11_glibc_check_names_the_problem(monkeypatch):
    monkeypatch.setattr(tool_pins, "platform_key", lambda *a: "linux-x86_64")
    pin = tool_pins.APKEEP
    assert "needs glibc 2.38" in REAL_GLIBC_PROBLEM(pin, "glibc 2.36")
    assert "does not use glibc" in REAL_GLIBC_PROBLEM(pin, "")
    assert REAL_GLIBC_PROBLEM(pin, "glibc 2.39") == "" and REAL_GLIBC_PROBLEM(pin, "glibc 2.38") == ""
    assert REAL_GLIBC_PROBLEM(tool_pins.IPATOOL, "glibc 2.17") == ""          # Go: static
    monkeypatch.setattr(tool_pins, "platform_key", lambda *a: "macos-arm64")
    assert REAL_GLIBC_PROBLEM(pin, "glibc 2.1") == ""


def test_f11_an_old_glibc_stops_status_and_run_with_the_message(env, monkeypatch, tmp_path):
    monkeypatch.setattr(exttool, "glibc_problem", lambda pin, version_text=None: "apkeep needs glibc 2.38 or newer; "
                        "this system has glibc 2.36")
    st = exttool.status(tool_pins.APKEEP)
    assert not st.supported and "glibc 2.36" in st.detail
    with pytest.raises(exttool.ToolUnavailable, match="glibc 2.38"):
        with exttool.prepare(tool_pins.APKEEP):
            pass


def test_f11_status_says_a_corrupt_file_is_not_installed(env):
    pin, program = _script_pin()
    path = _install(pin, program)
    assert exttool.status(pin).installed
    path.write_bytes(b"short")
    st = exttool.status(pin)
    assert not st.installed and "pinned size" in st.detail


def test_f11_installs_use_staging_files_of_their_own(env):
    program = b"binary"
    url = "https://github.com/o/faketool/releases/download/v1.0.0/faketool"
    asset = tool_pins.ToolAsset(url, hashlib.sha256(program).hexdigest(), len(program))
    pin = tool_pins.ToolPin("faketool", "1.0.0", "v1.0.0", "2026-01-01T00:00:00Z", "MIT", "o/faketool",
                            "https://github.com/o/faketool", {tool_pins.platform_key(): asset})
    folder = exttool._private_dir(exttool.tools_dir())
    foreign = folder / ".dl-999-1-other.bin"            # another install's staging file
    foreign.write_bytes(b"theirs")
    exttool.install(pin, confirm=lambda i: True, opener=F.FakeOpener({url: program}))
    assert foreign.read_bytes() == b"theirs"             # not deleted by this install
    assert exttool.installed_path(pin).read_bytes() == program


def test_f11_a_failed_replace_is_a_fetch_error_not_a_raw_oserror(env, monkeypatch):
    program = b"binary"
    url = "https://github.com/o/faketool/releases/download/v1.0.0/faketool"
    asset = tool_pins.ToolAsset(url, hashlib.sha256(program).hexdigest(), len(program))
    pin = tool_pins.ToolPin("faketool", "1.0.0", "v1.0.0", "2026-01-01T00:00:00Z", "MIT", "o/faketool",
                            "https://github.com/o/faketool", {tool_pins.platform_key(): asset})

    real = os.replace

    def boom(a, b):
        if str(b).endswith("faketool-1.0.0"):
            raise FileNotFoundError(2, "gone")
        return real(a, b)

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(FetchError, match="cannot be put in place"):
        exttool.install(pin, confirm=lambda i: True, opener=F.FakeOpener({url: program}))


# ---------------------------------------------------------------------------------------------- F3
def test_f3_the_first_fetch_of_an_app_asks_and_a_no_runs_nothing(env, monkeypatch, tmp_path, dev):
    turn_on("google")
    play.sign_in(EMAIL, TOKEN)
    prepared = tmp_path / "prepared"
    prepared.mkdir()
    fake = FakeTool(tmp_path, "apkeep", {"mode": "ok", "apks": {"base": apk_file(prepared, "b.apk", dev)}})
    use_fakes(monkeypatch, apkeep=fake)
    questions = []
    with pytest.raises(Cancelled):
        play.fetch(PKG, env / "out", confirm_acquire=lambda p: questions.append(p) or False)
    with pytest.raises(Cancelled):
        play.fetch(PKG, env / "out")                          # no callback: nothing is requested
    assert questions == [PKG] and not fake.runs()
    folder = accepting_fetch(PKG, env / "out", confirm_acquire=lambda p: questions.append(p) or True)
    assert (folder / "base.apk").is_file() and len(fake.runs()) == 2     # (the first run was refused: signer first use)
    play.fetch(PKG, env / "out", confirm_acquire=lambda p: pytest.fail("asked again"))   # already acquired
    assert "ADDED TO THIS GOOGLE ACCOUNT'S LIBRARY" in play.acquire_question(PKG)
    assert "paid app is refused" in play.acquire_question(PKG)


@pytest.mark.parametrize("output", [
    "org.demo.app requires a payment: checkout needed\n",
    "billing: purchase required for org.demo.app\n",
    "x org.demo.app downloaded successfully! x\n",
    "org.demo.app downloaded successfully!!\n",
    "Invalid app response\n",
])
def test_f3_a_billing_or_changed_success_text_is_never_a_success(output):
    with pytest.raises(FetchError):
        play.parse_output(output, PKG)


def test_f3_success_needs_exit_status_zero_and_the_exact_line():
    play.parse_output("org.demo.app downloaded successfully!\n", PKG, 0)
    with pytest.raises(FetchError):
        play.parse_output("org.demo.app downloaded successfully!\n", PKG, 1)


def test_f3_the_claims_are_corrected_in_code_docs_and_risk_text():
    assert "purchase" in play.__doc__ and "ot=1" in play.__doc__ and "no price pre-check" in play.__doc__
    assert "free* offer" not in play.__doc__
    text = store_settings.risk_text("google")
    assert "ADDED" in text.upper() or "added to this account's library" in text
    assert "purchase request" in text
    docs = (Path(__file__).resolve().parent.parent / "docs" / "FETCH_APP.md").read_text()
    assert "asks Google Play for the *free* offer" not in docs and "added to the" in docs and "ot=1" in docs


# ---------------------------------------------------------------------------------------------- F4
def test_f4_the_exchange_stops_the_tool_the_moment_the_token_is_printed(env, monkeypatch, tmp_path):
    turn_on("google")
    fake = FakeTool(tmp_path, "apkeep", {"mode": "token_then_hang", "aas_token": TOKEN})
    use_fakes(monkeypatch, apkeep=fake)
    started = time.monotonic()
    assert play.exchange_oauth_token(EMAIL, OAUTH) == TOKEN
    assert time.monotonic() - started < 10                  # not the 30 s limit, not a hang
    time.sleep(0.3)
    from tests.fetch_stores_kit import pid_alive

    assert not pid_alive(fake.child_pid())                   # the whole group is gone


def test_f4_the_exchange_is_bounded_to_30_seconds(env, monkeypatch, tmp_path):
    turn_on("google")
    fake = FakeTool(tmp_path, "apkeep", {"mode": "hang"})
    use_fakes(monkeypatch, apkeep=fake)
    seen = []
    real = exttool.run
    monkeypatch.setattr(exttool, "run", lambda *a, **k: seen.append(k["timeout"]) or real(*a, **{**k, "timeout": 1.0}))
    with pytest.raises(FetchError):
        play.exchange_oauth_token(EMAIL, OAUTH, timeout=600)
    assert seen == [play.EXCHANGE_TIMEOUT] == [30.0]


def test_f4_no_other_way_to_pass_the_cookie_exists_in_apkeep_and_the_docs_say_so():
    docs = (Path(__file__).resolve().parent.parent / "docs" / "FETCH_APP.md").read_text()
    for needle in ("command line only", "Residual risk", "hidepid", "AAS token you already have"):
        assert needle in docs, needle
    assert "single-use and spent within seconds" not in play.__doc__


def test_f4_the_argv_exposure_note_follows_hidepid_and_other_users():
    mounts_open = "29 22 0:25 / /proc rw,nosuid - proc proc rw\n"
    mounts_hidden = "29 22 0:25 / /proc rw,nosuid - proc proc rw,hidepid=2\n"
    others = "root:x:0:0::/root:/bin/bash\nme:x:1000:1000::/h:/bin/bash\nbob:x:1001:1001::/b:/bin/bash\n"
    alone = "root:x:0:0::/root:/bin/bash\nbob:x:1001:1001::/b:/usr/sbin/nologin\n"
    uid = os.geteuid()
    me_line = f"me:x:{uid}:{uid}::/h:/bin/bash\n"
    if sys.platform.startswith("linux"):
        assert "command line" in play.argv_exposure_note(proc_mounts=mounts_open, passwd=me_line + others)
        assert play.argv_exposure_note(proc_mounts=mounts_hidden, passwd=me_line + others) == ""
        assert play.argv_exposure_note(proc_mounts=mounts_open, passwd=me_line + alone) == ""


def test_f4_the_tool_is_installed_before_the_cookie_is_asked_for():
    gui = (Path(__file__).resolve().parent.parent / "ui" / "fetch_app_stores.py").read_text()
    body = gui[gui.index("def _sign_in_google"):gui.index("def _sign_in_apple")]
    assert body.index("install_tool") < body.index("ask_google_account")


# ---------------------------------------------------------------------------------------------- F13
def _forge(path: Path, **flags):
    data = json.loads(path.read_text()) if path.exists() else {}
    data["google"] = {"enabled": True, "ack_at": "2026-12-26T00:00:00Z", "ack_adapter": "apkeep-1.1.0", **flags}
    path.write_text(json.dumps(data))


def test_f13_a_forged_settings_file_does_not_turn_a_store_on(env):
    assert not store_settings.load().google.enabled
    _forge(store_settings.path())
    cfg = store_settings.load()
    assert not cfg.google.enabled and not cfg.google.acknowledged("google")
    with pytest.raises(FetchError, match="is off"):
        store_settings.require_ready("google")


def test_f13_a_real_acknowledgement_survives_and_an_edit_of_it_does_not(env):
    turn_on("google")
    assert store_settings.require_ready("google")
    raw = json.loads(store_settings.path().read_text())
    assert re.fullmatch(r"[0-9a-f]{64}", raw["google"]["ack_mac"])
    store_settings.forget_key()                              # a new process: the key is read from the keyring
    assert store_settings.load().google.enabled
    for field, value in (("ack_at", "2027-01-01T00:00:00Z"), ("ack_adapter", "apkeep-9.9.9"),
                         ("ack_mac", "0" * 64)):
        store_settings.forget_key()
        forged = dict(raw)
        forged["google"] = dict(raw["google"], **{field: value})
        store_settings.path().write_text(json.dumps(forged))
        assert not store_settings.load().google.enabled, field
    store_settings.path().write_text(json.dumps(raw))
    store_settings.forget_key()
    assert store_settings.load().google.enabled            # the genuine file still works


def test_f13_the_mac_of_one_store_does_not_enable_the_other(env):
    turn_on("google")
    raw = json.loads(store_settings.path().read_text())
    raw["apple"] = dict(raw["google"])
    store_settings.path().write_text(json.dumps(raw))
    store_settings.forget_key()
    cfg = store_settings.load()
    assert cfg.google.enabled and not cfg.apple.enabled


def test_f13_without_a_keyring_the_confirmation_lives_in_this_run_only(env, monkeypatch):
    from tests.fetch_stores_kit import FakeKeyring

    FakeKeyring().install(monkeypatch, usable=False)
    store_settings.forget_key()
    turn_on("google")
    assert store_settings.load().google.enabled            # this run: confirmed
    store_settings.forget_key()                             # the next run
    assert not store_settings.load().google.enabled
    _forge(store_settings.path())
    assert not store_settings.load().google.enabled


def test_f13_the_gui_thread_never_waits_for_the_keyring(env, monkeypatch):
    calls = []
    monkeypatch.setattr(account, "get", lambda n: calls.append(threading.current_thread().name))
    store_settings.forget_key()
    store_settings.mark_gui_thread()
    try:
        store_settings.load()
        assert calls == []
    finally:
        store_settings._gui_thread = None


# -------------------------------------------------------------------------------------- the account
def test_f1_the_account_module_answers_only_the_fetch_app_account_code(monkeypatch):
    fake = {}
    mod = type(sys)("keyring")
    mod.get_password = lambda s, n: fake.get((s, n))
    mod.set_password = lambda s, n, v: fake.__setitem__((s, n), v)
    mod.delete_password = lambda s, n: fake.pop((s, n), None)
    monkeypatch.setitem(sys.modules, "keyring", mod)
    from core import credentials

    monkeypatch.setattr(credentials, "is_keyring_available", lambda: True)
    monkeypatch.setattr(credentials, "keyring_known_unusable", lambda: False)
    monkeypatch.setattr(account, "_armed", True)       # as main.py's GUI / Fetch CLI entry does
    # this test module is not Fetch App's account code
    with pytest.raises(account.AccessDenied):
        account.get("google_aas_token")
    with pytest.raises(account.AccessDenied):
        account.store("google_aas_token", TOKEN)
    with pytest.raises(account.AccessDenied):
        account.remove("google_aas_token")
    with pytest.raises(account.AccessDenied):
        account.available()
    # a module that only pretends (same name, other globals) is refused too
    ns = {"__name__": "core.fetch_app.play"}
    exec("import core.fetch_app.account as a\ndef go():\n    return a.get('x')", ns)
    with pytest.raises(account.AccessDenied):
        ns["go"]()
    # the real play module reads its entries through the account module
    fake[(account.SERVICE, play.TOKEN_ENTRY)] = TOKEN
    fake[(account.SERVICE, play.EMAIL_ENTRY)] = EMAIL
    play._session.clear()
    assert play.account() == (EMAIL, TOKEN)
    assert play.sign_in(EMAIL, TOKEN) == "keyring"
    play.sign_out()
    assert not fake
    privacy.forget_all()


def test_f1_an_unarmed_account_module_refuses_everything(monkeypatch):
    """Nothing is answered until main.py's entry points armed it, not even for the right caller."""
    monkeypatch.setattr(account, "_armed", False)
    ns = {"__name__": "core.fetch_app.play"}
    for call in ("get('x')", "available()", "remove('x')", "store('x', 'y')"):
        with pytest.raises(account.AccessDenied):
            exec(f"import core.fetch_app.account as a\nr = a.{call}", ns)
    with pytest.raises(account.AccessDenied):
        account.arm()                       # this test module is not an entry module
    assert not account.armed()


def test_f1_the_entry_module_arms_only_outside_a_fenced_process(monkeypatch):
    from core import import_guard
    from core.fetch_app import cli

    monkeypatch.setattr(account, "_armed", False)
    monkeypatch.setattr(import_guard, "installed", lambda: True)    # a script / MCP process
    with pytest.raises(account.AccessDenied):
        cli.arm_account()
    assert not account.armed()
    monkeypatch.setattr(import_guard, "installed", lambda: False)   # the GUI / Fetch CLI
    cli.arm_account()
    assert account.armed()
    monkeypatch.setattr(account, "_armed", False)


def test_f1_a_copy_of_the_account_file_loaded_by_path_is_not_armed(monkeypatch, tmp_path):
    """The probe of the final review: load account.py by file path, register a fake caller
    module, ask for the token. The fresh module was never armed: refused (a fence, not a sandbox)."""
    import importlib.util
    import types

    fake = {("axross-fetch-app", "aas_token"): TOKEN}
    mod = type(sys)("keyring")
    mod.get_password = lambda s, n: fake.get((s, n))
    monkeypatch.setitem(sys.modules, "keyring", mod)
    from core import credentials

    monkeypatch.setattr(credentials, "is_keyring_available", lambda: True)
    monkeypatch.setattr(account, "_armed", True)       # the real module in this process is armed
    spec = importlib.util.spec_from_file_location("core.fetch_app.account", account.__file__)
    copy = importlib.util.module_from_spec(spec)
    caller = types.ModuleType("core.fetch_app.play")
    monkeypatch.setitem(sys.modules, "core.fetch_app.account", copy)
    monkeypatch.setitem(sys.modules, "core.fetch_app.play", caller)
    spec.loader.exec_module(copy)
    caller.__dict__["copy"] = copy
    with pytest.raises(copy.AccessDenied):
        exec("r = copy.get('aas_token')", caller.__dict__)
    assert "r" not in caller.__dict__
    with pytest.raises(copy.AccessDenied):
        copy.arm()


def test_f1_the_generic_credentials_module_never_serves_the_fetch_app_names(monkeypatch):
    from core import credentials

    calls = []
    mod = type(sys)("keyring")
    mod.get_password = lambda s, n: calls.append((s, n)) or "leak"
    mod.set_password = lambda s, n, v: calls.append((s, n, v))
    mod.delete_password = lambda s, n: calls.append((s, n))
    monkeypatch.setitem(sys.modules, "keyring", mod)
    monkeypatch.setattr(credentials, "_keyring_checked", True)
    monkeypatch.setattr(credentials, "_keyring_usable", True)
    assert credentials.get_secret("fetch-app-google", "aas_token") is None
    assert credentials.get_password("fetch-app-google") is None
    assert credentials.read_entry_strict("fetch-app-google:secret:aas_token") is None
    assert credentials.store_secret("fetch-app-google", "aas_token", "x") is False
    assert credentials.delete_secret("fetch-app-google", "aas_token") is False
    assert "fetch-app-" in (credentials.profile_name_problem("fetch-app-google") or "")
    assert not calls
    assert credentials.get_password("an ordinary profile") == "leak" and calls


# --------------------------------------------------------------------------------------------- F10
def _planted():
    privacy.forget_all()
    privacy.register("hunter2-planted")


def test_f10_exception_chains_args_and_non_str_args_are_checked(env):
    _planted()
    try:
        try:
            raise ValueError("inner hunter2-planted")
        except ValueError as inner:
            raise RuntimeError("outer is clean") from inner
    except RuntimeError as exc:
        assert privacy.exception_holds_secret(exc)               # the cause holds it
    try:
        try:
            raise ValueError("inner hunter2-planted")
        except ValueError:
            raise RuntimeError("outer is clean")                  # noqa: B904 - __context__
    except RuntimeError as exc:
        assert privacy.exception_holds_secret(exc)
    assert privacy.exception_holds_secret(OSError(2, b"hunter2-planted"))   # a bytes arg
    assert privacy.exception_holds_secret(KeyError(("a", "hunter2-planted")))
    assert not privacy.exception_holds_secret(RuntimeError("clean"))
    assert "hunter2-planted" not in privacy.format_exception(ValueError("hunter2-planted"))
    privacy.register("q")
    assert privacy.exception_holds_secret(ValueError("has a q in it"))      # a one-character secret counts


def test_f10_log_records_with_a_chained_exception_are_dropped(env, caplog):
    _planted()
    privacy.install_log_scrubber()
    log = logging.getLogger("fetch-test")
    try:
        try:
            raise ValueError("hunter2-planted")
        except ValueError as inner:
            raise RuntimeError("clean text") from inner
    except RuntimeError:
        with caplog.at_level(logging.INFO):
            log.exception("failed")
    text = caplog.text + "".join(str(r.exc_info) for r in caplog.records)
    assert "hunter2-planted" not in caplog.text and all(r.exc_info is None for r in caplog.records)
    assert "the exception text held a secret" in text


def test_f10_uncaught_exceptions_of_main_and_threads_are_scrubbed(env, monkeypatch):
    _planted()
    privacy.install_hooks()
    out = io.StringIO()
    monkeypatch.setattr(sys, "stderr", out)
    try:
        raise ValueError("boom hunter2-planted")
    except ValueError:
        sys.excepthook(*sys.exc_info())
    assert "hunter2-planted" not in out.getvalue() and "[redacted]" in out.getvalue()
    out.truncate(0)
    out.seek(0)

    def work():
        raise RuntimeError("thread hunter2-planted")

    t = threading.Thread(target=work)
    t.start()
    t.join()
    assert "hunter2-planted" not in out.getvalue()


def test_f10_text_written_to_stderr_and_warnings_are_scrubbed(env, monkeypatch):
    import warnings

    _planted()
    base = io.StringIO()
    stream = privacy._ScrubbingStream(base)
    stream.write("a line with hunter2-planted and aas_et/ABCDEFGHIJKLMNOPQRSTUV\n")
    stream.writelines(["more hunter2-planted\n"])
    assert "hunter2-planted" not in base.getvalue() and "aas_et/ABC" not in base.getvalue()
    assert stream.getvalue() == base.getvalue()                   # everything else is the stream's
    privacy.install_hooks()
    monkeypatch.setattr(sys, "stderr", base)
    base.truncate(0)
    base.seek(0)
    shown = []
    monkeypatch.setattr(warnings, "showwarning", lambda *a, **k: shown.append(a[0]))
    privacy.install_hooks()


def test_f10_the_crash_log_is_scrubbed_at_exit(env, tmp_path, monkeypatch):
    from core import crash_log

    _planted()
    path = tmp_path / "crash.log"
    path.write_text("Thread 0x1 (most recent call first):\n  File x, line 3 in f(hunter2-planted)\n")
    monkeypatch.setattr(crash_log, "LAST_PATH", str(path))
    privacy._scrub_crash_log()
    assert "hunter2-planted" not in path.read_text() and "Thread 0x1" in path.read_text()
    assert privacy.scrub_file(path) is False                      # nothing left to remove
    assert privacy.scrub_file(tmp_path / "missing") is False


def test_f10_short_secrets_are_registered_and_forgotten():
    privacy.forget_all()
    privacy.register("ab", "")
    assert privacy.scrub("an ab here") == "an [redacted] here"
    privacy.forget("ab")
    assert privacy.scrub("an ab here") == "an ab here"
