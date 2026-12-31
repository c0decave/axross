"""Fetch App's account stores in the window: the risk dialog, the tool download
question, Google sign-in, the App Store login with its 2FA question from a worker
thread, progress and Cancel - and the rule that the window never freezes (a 20 ms
heartbeat on the GUI thread, a hanging tool, Cancel within a budget). Fake tools only.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core.fetch_app import appstore, exttool, play, tool_pins  # noqa: E402
from core.fetch_app.model import Cancelled  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.fetch_stores_kit import (  # noqa: E402
    APPLE_ID,
    CODE,
    EMAIL,
    PASSWORD,
    TOKEN,
    FakeTool,
    apk_file,
    dev,  # noqa: F401
    env,  # noqa: F401
    pid_alive,
    use_fakes,
)
from tests.test_fetch_app_gui import Heartbeat, pump, wait_for  # noqa: E402
from ui import fetch_app_dialog as D  # noqa: E402
from ui import fetch_app_stores as S  # noqa: E402

QAPP = QApplication.instance() or QApplication([])
PKG = "org.demo.app"
APP = {"id": 123456789, "bundleID": "com.example.demo", "name": "Demo", "version": "2.0", "price": 0}


@pytest.fixture()
def win(env, monkeypatch):
    """Dialogs answered by the test, the tools 'installed', a clean App Store session."""
    answers = {"risk": True, "google": (EMAIL, TOKEN, False), "apple": (APPLE_ID, PASSWORD),
               "code": CODE, "tool": True, "purchase": True, "acquire": True,
               "signer": True, "changed": True}
    asked: list[str] = []

    def rec(name, key):
        def f(*args, **kw):
            asked.append(name)
            value = answers[key]
            return value(*args) if callable(value) else value

        return f

    monkeypatch.setattr(S, "ask_risk", rec("risk", "risk"))
    monkeypatch.setattr(S, "ask_google_account", rec("google", "google"))
    monkeypatch.setattr(S, "ask_apple_login", rec("apple", "apple"))
    monkeypatch.setattr(S, "ask_code", rec("code", "code"))
    monkeypatch.setattr(S, "ask_tool_download", rec("tool", "tool"))
    monkeypatch.setattr(S, "ask_purchase", rec("purchase", "purchase"))
    monkeypatch.setattr(S, "ask_acquire", rec("acquire", "acquire"))
    monkeypatch.setattr(S, "ask_signer_first", rec("signer", "signer"))
    monkeypatch.setattr(S, "ask_signer_changed", rec("changed", "changed"))
    monkeypatch.setattr(appstore, "_session", None)
    yield answers, asked
    appstore.end_session()


def mark_installed(*pins) -> None:
    for pin in pins:
        path = exttool.installed_path(pin)
        path.parent.mkdir(parents=True, exist_ok=True)
        asset = tool_pins.asset_for(pin)
        with open(path, "wb") as handle:          # the pinned size (a sparse file): "installed"
            handle.truncate(asset.member_size if asset.archive else asset.size)


def make_dialog(tmp_path, source: int):
    dialog = D.FetchAppDialog(opener=F.FakeOpener({}), cache_root=tmp_path / "cache")
    dialog.dest.setText(str(tmp_path / "out"))
    dialog.show()
    dialog.source.setCurrentIndex(source)
    pump()
    return dialog


def idle(dialog) -> bool:
    return not dialog._busy


# -- Google Play -------------------------------------------------------------------------------------------------
def _google_tool(env, monkeypatch, dev, mode="ok"):
    prepared = env / "prepared"
    prepared.mkdir(exist_ok=True)
    apks = {"base": apk_file(prepared, "b.apk", dev), "config.arm64_v8a": apk_file(prepared, "c.apk", dev)}
    fake = FakeTool(env, "apkeep", {"mode": mode, "apks": apks})
    use_fakes(monkeypatch, apkeep=fake)
    mark_installed(tool_pins.APKEEP)
    return fake


def test_happy_google_risk_signin_download_and_analyse_without_freezing(env, win, monkeypatch, dev):
    answers, asked = win
    fake = _google_tool(env, monkeypatch, dev)
    dialog = make_dialog(env, D.SOURCE_GOOGLE)
    assert dialog.stores.box.isVisible() and "off" in dialog.stores.info.text()
    assert "separate account" in dialog.stores.banner.text()
    dialog.analyse_after.setChecked(True)
    dialog.query.setText(PKG)
    with Heartbeat() as beat:
        dialog.search()                       # risk text first, then the package row
        wait_for(lambda: dialog.versions.count() == 1)
        assert asked == ["risk"]
        dialog.download()                     # not signed in: asks for the token, then goes on
        wait_for(lambda: dialog.last_folder is not None, 40)
    assert asked == ["risk", "google", "acquire", "signer"]      # (first use of the signer: asked)
    assert beat.longest < 0.5, f"the window stood still for {beat.longest:.2f} s"
    folder = dialog.last_folder
    assert (folder / "base.apk").is_file() and (folder / "analysis.json").is_file()
    info = json.loads((folder / "info.json").read_text())
    assert info["store"] == "google-play" and info["tool"]["name"] == "apkeep"
    assert "APK signature" in dialog.status.text() and "pinned now" in dialog.status.text()
    for label in (dialog.status.text(), dialog.stores.info.text(), dialog.stores.banner.text()):
        assert TOKEN not in label and EMAIL not in label
    assert fake.stdin() == f"{EMAIL}\n{TOKEN}"
    dialog.close()


def test_declining_the_risk_text_turns_nothing_on_and_runs_nothing(env, win, monkeypatch, dev):
    answers, asked = win
    answers["risk"] = False
    fake = _google_tool(env, monkeypatch, dev)
    dialog = make_dialog(env, D.SOURCE_GOOGLE)
    dialog.query.setText(PKG)
    dialog.search()
    pump(0.2)
    assert asked == ["risk"] and dialog.versions.count() == 0 and fake.runs() == []
    from core.fetch_app import store_settings

    assert not store_settings.load().google.enabled
    dialog.close()


def test_the_tool_is_downloaded_only_after_the_question_and_only_when_confirmed(env, win, monkeypatch, dev):
    answers, asked = win
    installed = []

    def fake_install(pin, *, confirm, opener=None, cancel=None, progress=None):
        installed.append(pin.name)
        mark_installed(pin)
        return exttool.installed_path(pin)

    monkeypatch.setattr(exttool, "install", fake_install)
    answers["tool"] = False
    dialog = make_dialog(env, D.SOURCE_GOOGLE)
    dialog.stores.ensure_ready()
    dialog.stores.install_tool()
    pump(0.2)
    assert asked == ["risk", "tool"] and installed == []
    answers["tool"] = True
    dialog.stores.install_tool()
    wait_for(lambda: installed and idle(dialog))
    assert installed == ["apkeep"] and "installed and verified" in dialog.status.text()
    dialog.close()


def test_sad_google_failure_is_said_in_the_window_and_the_window_is_free_again(env, win, monkeypatch, dev):
    answers, asked = win
    _google_tool(env, monkeypatch, dev, "invalid")
    dialog = make_dialog(env, D.SOURCE_GOOGLE)
    dialog.query.setText(PKG)
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 1)
    dialog.download()
    wait_for(lambda: "Failed" in dialog.status.text() and idle(dialog), 40)
    assert "paid" in dialog.status.text() and dialog.last_folder is None
    assert dialog.go.isEnabled()
    dialog.close()


def test_google_sign_in_with_the_cookie_exchanges_it_and_keeps_only_the_token(env, win, monkeypatch, dev):
    answers, asked = win
    from tests.fetch_stores_kit import OAUTH

    prepared = env / "prepared"
    prepared.mkdir(exist_ok=True)
    fake = FakeTool(env, "apkeep", {"mode": "ok", "aas_token": TOKEN, "apks": {}})
    use_fakes(monkeypatch, apkeep=fake)
    mark_installed(tool_pins.APKEEP)
    answers["google"] = (EMAIL, OAUTH, True)
    dialog = make_dialog(env, D.SOURCE_GOOGLE)
    dialog.stores.sign_in()
    wait_for(lambda: dialog.stores.google_account is True and idle(dialog))
    assert play.account() == (EMAIL, TOKEN)
    assert OAUTH not in dialog.status.text() + dialog.stores.info.text()
    dialog.stores.sign_out()
    wait_for(lambda: dialog.stores.google_account is False)
    assert play.account() is None
    dialog.close()


def test_freeze_a_hanging_google_tool_keeps_the_window_alive_and_cancel_returns_fast(env, win, monkeypatch, dev):
    answers, asked = win
    fake = _google_tool(env, monkeypatch, dev, "hang")
    play.sign_in(EMAIL, TOKEN)
    dialog = make_dialog(env, D.SOURCE_GOOGLE)
    dialog.stores.google_account = True
    dialog.query.setText(PKG)
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 1)
    with Heartbeat() as beat:
        dialog.download()
        wait_for(lambda: dialog._busy)
        pump(1.2)
        assert dialog._busy and dialog.cancel_button.isEnabled()
        started = time.monotonic()
        dialog.cancel()
        wait_for(lambda: idle(dialog), 5)
        assert time.monotonic() - started < 3
    assert beat.longest < 0.5, f"the window stood still for {beat.longest:.2f} s"
    assert dialog.status.text() == "Cancelled."
    wait_for(lambda: Path(str(fake.path) + ".child").exists(), 5)
    time.sleep(0.4)
    assert not pid_alive(fake.child_pid())
    dialog.close()


# -- the App Store -----------------------------------------------------------------------------------------------------
def _apple_tool(env, monkeypatch, dev, mode="ok", apps=None):
    prepared = env / "prepared"
    prepared.mkdir(exist_ok=True)
    ipa = prepared / "x.ipa"
    ipa.write_bytes(F.zip_of(F.ipa_entries(signer=dev, encrypted=True)))
    fake = FakeTool(env, "ipatool", {"mode": mode, "apps": apps or [APP], "ipas": {"Demo_2.0.ipa": str(ipa)}})
    use_fakes(monkeypatch, ipatool=fake)
    mark_installed(tool_pins.IPATOOL)
    return fake


@pytest.mark.skipif(not appstore.supported(), reason="needs a pty")
def test_happy_apple_login_with_2fa_from_the_worker_thread_search_licence_download_sign_out(
        env, win, monkeypatch, dev):
    answers, asked = win
    fake = _apple_tool(env, monkeypatch, dev, "licence")
    fake.scenario({**json.loads(Path(str(fake.path) + ".json").read_text()), "mode": "licence"})
    dialog = make_dialog(env, D.SOURCE_APPLE)
    dialog.query.setText("demo")
    # the login of this fake needs the 2FA code only in mode "2fa": use it for the first login
    scen = json.loads(Path(str(fake.path) + ".json").read_text())
    fake.scenario({**scen, "mode": "2fa"})
    with Heartbeat() as beat:
        dialog.search()                       # risk -> login dialog -> 2FA question (worker) -> search
        wait_for(lambda: dialog.apps.count() == 1 and idle(dialog), 40)
        assert asked[:3] == ["risk", "apple", "code"]
        fake.scenario({**scen, "mode": "licence"})
        wait_for(lambda: dialog.versions.count() == 1)
        dialog.download()
        wait_for(lambda: dialog.last_folder is not None, 40)
    assert beat.longest < 0.5, f"the window stood still for {beat.longest:.2f} s"
    assert "purchase" in asked
    folder = dialog.last_folder
    info = json.loads((folder / "info.json").read_text())
    assert info["store"] == "app-store" and info["fairplay_encrypted"] is True
    for label in (dialog.status.text(), dialog.stores.info.text()):
        assert PASSWORD not in label and APPLE_ID not in label
    home = appstore.session()._home
    assert home is not None and home.exists()
    dialog.stores.sign_out()
    wait_for(lambda: not home.exists() and idle(dialog), 20)
    assert not appstore.session().signed_in
    dialog.close()


@pytest.mark.skipif(not appstore.supported(), reason="needs a pty")
def test_a_paid_app_cannot_be_downloaded_from_the_window(env, win, monkeypatch, dev):
    answers, asked = win
    _apple_tool(env, monkeypatch, dev, apps=[{**APP, "price": 4.99}])
    dialog = make_dialog(env, D.SOURCE_APPLE)
    dialog.query.setText("demo")
    dialog.search()
    wait_for(lambda: dialog.apps.count() == 1 and idle(dialog), 40)
    wait_for(lambda: dialog.versions.count() == 1)
    assert "does not buy" in dialog.versions.item(0).text() and not dialog.download_button.isEnabled()
    dialog.close()


@pytest.mark.skipif(not appstore.supported(), reason="needs a pty")
def test_cancelling_the_2fa_question_ends_the_login_and_frees_the_window(env, win, monkeypatch, dev):
    answers, asked = win
    answers["code"] = None
    _apple_tool(env, monkeypatch, dev, "2fa")
    dialog = make_dialog(env, D.SOURCE_APPLE)
    dialog.query.setText("demo")
    dialog.search()
    wait_for(lambda: "code" in asked and idle(dialog), 40)
    assert "Cancelled" in dialog.status.text() and not appstore.session().signed_in
    assert dialog.go.isEnabled()
    dialog.close()


@pytest.mark.skipif(not appstore.supported(), reason="needs a pty")
def test_freeze_a_hanging_login_keeps_the_window_alive_and_cancel_kills_the_tool(env, win, monkeypatch, dev):
    answers, asked = win
    fake = _apple_tool(env, monkeypatch, dev, "hang")
    dialog = make_dialog(env, D.SOURCE_APPLE)
    dialog.query.setText("demo")
    with Heartbeat() as beat:
        dialog.search()
        wait_for(lambda: dialog._busy, 10)
        pump(1.2)
        assert dialog._busy
        dialog.cancel()
        wait_for(lambda: idle(dialog), 8)
    assert beat.longest < 0.5, f"the window stood still for {beat.longest:.2f} s"
    wait_for(lambda: Path(str(fake.path) + ".child").exists(), 5)
    time.sleep(0.4)
    assert not pid_alive(fake.child_pid())
    dialog.close()


def test_closing_the_window_while_the_2fa_question_waits_does_not_hang(env, win, monkeypatch, dev):
    if not appstore.supported():
        pytest.skip("needs a pty")
    answers, asked = win
    blocker = {}

    def never(parent, wrong):
        blocker["asked"] = True
        time.sleep(0.2)
        return None

    monkeypatch.setattr(S, "ask_code", never)
    _apple_tool(env, monkeypatch, dev, "2fa")
    dialog = make_dialog(env, D.SOURCE_APPLE)
    dialog.query.setText("demo")
    dialog.search()
    wait_for(lambda: blocker.get("asked"), 30)
    dialog.close()
    pump(0.5)


def test_windows_says_not_available_and_starts_nothing(env, win, monkeypatch, dev):
    answers, asked = win
    fake = _apple_tool(env, monkeypatch, dev)
    monkeypatch.setattr(appstore, "supported", lambda: False)
    dialog = make_dialog(env, D.SOURCE_APPLE)
    assert "not available on Windows" in dialog.stores.info.text()
    assert not dialog.stores.sign_in_button.isEnabled() and not dialog.stores.enable_button.isEnabled()
    dialog.query.setText("demo")
    dialog.search()
    pump(0.2)
    assert fake.runs() == [] and "ipatool" not in dialog.status.text()
    dialog.close()


def test_nothing_secret_reaches_the_log_during_a_window_run(env, win, monkeypatch, dev, caplog):
    caplog.set_level(logging.DEBUG)
    answers, asked = win
    _google_tool(env, monkeypatch, dev, "leak")
    play.sign_in(EMAIL, TOKEN)
    dialog = make_dialog(env, D.SOURCE_GOOGLE)
    dialog.stores.google_account = True
    dialog.query.setText(PKG)
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 1)
    dialog.download()
    wait_for(lambda: "Failed" in dialog.status.text() and idle(dialog), 40)
    assert TOKEN not in caplog.text + dialog.status.text() and EMAIL not in caplog.text + dialog.status.text()
    dialog.close()


# -- F7: the questions time out and close with Cancel ---------------------------------------------------------------
def _ask_in_a_thread(asker, func, cancel, *args, timeout=None):
    box = {}

    def go():
        box["answer"] = asker.ask(func, cancel, *args, **({} if timeout is None else {"timeout": timeout}))
        box["done"] = time.monotonic()

    t = threading.Thread(target=go, daemon=True)
    box["start"] = time.monotonic()
    t.start()
    return box


def _record_dialogs(monkeypatch):
    """Every dialog S._exec shows, with how its exec() ended (an exec() blocks the event loop
    that called it: the test waits for the worker's answer, not for the dialog)."""
    shown = []
    real = S._exec

    def spy(dlg):
        shown.append(dlg)
        code = real(dlg)
        shown.append(code)
        return code

    monkeypatch.setattr(S, "_exec", spy)
    return shown


def test_f7_a_2fa_dialog_nobody_answers_closes_by_itself_after_the_timeout(env, monkeypatch):
    from PyQt6.QtWidgets import QDialog, QWidget

    shown = _record_dialogs(monkeypatch)
    owner = QWidget()
    asker = S.Asker(owner)
    box = _ask_in_a_thread(asker, S.ask_code, threading.Event(), False, timeout=1.0)
    wait_for(lambda: "done" in box and len(shown) == 2, 15)
    assert box["answer"] is None and 0.9 < box["done"] - box["start"] < 8
    assert shown[0].objectName() == "axFetchCodeDialog" and shown[1] == QDialog.DialogCode.Rejected
    assert not S._open_dialogs                                # closed, not left on screen
    owner.close()


def test_f7_cancel_closes_the_open_dialogs_at_once(env, monkeypatch):
    from PyQt6.QtWidgets import QDialog, QWidget

    shown = _record_dialogs(monkeypatch)
    owner = QWidget()
    asker = S.Asker(owner)
    for func, args in ((S.ask_code, (False,)), (S.ask_purchase, (appstore.parse_apps([APP])[0],)),
                       (S.ask_acquire, (PKG,))):
        del shown[:]
        cancel = threading.Event()
        box = _ask_in_a_thread(asker, func, cancel, *args, timeout=60)
        threading.Timer(0.5, cancel.set).start()             # Cancel in the Fetch window
        wait_for(lambda: "done" in box and len(shown) == 2, 15)
        assert box["answer"] is None and box["done"] - box["start"] < 6, func.__name__
        assert shown[1] in (QDialog.DialogCode.Rejected, 0) or shown[1] == 0, func.__name__
        assert not S._open_dialogs
    owner.close()


def test_f7_an_answered_question_still_returns_its_answer_and_leaves_no_dialog(env, monkeypatch):
    from PyQt6.QtWidgets import QWidget

    owner = QWidget()
    asker = S.Asker(owner)
    monkeypatch.setattr(S, "ask_code", lambda parent, wrong: "424242")
    box = _ask_in_a_thread(asker, S.ask_code, threading.Event(), False)
    wait_for(lambda: "done" in box, 10)
    assert box["answer"] == "424242" and not S._open_dialogs
    owner.close()


def test_f7_the_dialog_timeout_is_three_minutes_and_the_window_closes_its_dialogs():
    assert S.DIALOG_TIMEOUT == 180.0
    import inspect

    assert "close_open_dialogs()" in inspect.getsource(S.StoreController.close)


def test_f7_the_apple_login_has_a_whole_login_timeout_that_a_handler_cannot_outlive(tmp_path):
    """pty_run checks the deadline and Cancel again when a blocked handler returns."""
    import re as _re
    import sys as _sys

    prog = tmp_path / "p.py"
    prog.write_text("import os,time\nos.write(1,b'enter 2FA code: ')\ntime.sleep(30)\n")
    cancel = threading.Event()

    def handler(m):
        time.sleep(1.5)
        cancel.set()                                         # Cancel pressed while the dialog was open
        return "123456"

    rule = appstore.Answer(_re.compile(r"enter 2FA code: "), handler)
    started = time.monotonic()
    with pytest.raises(Cancelled):
        appstore.pty_run([_sys.executable, str(prog)], [rule], env={"PATH": "/usr/bin:/bin"}, cwd=tmp_path,
                         timeout=60, cancel=cancel)
    assert time.monotonic() - started < 10
