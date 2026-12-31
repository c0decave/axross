"""The last round before 0.15.191: the update switch governs axross's own check only, an open
question obeys what forbids by the click, reconnects of chats are logged, a ProxyCommand's
arguments are shown nowhere."""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest import mock

import pytest
from PyQt6.QtWidgets import QPushButton

from core import background_app
from core import background_net as BN
from core import open_limits as OL
from core import operation_journal as OJ
from core import security_mode
from core import self_update as SU
from tests.test_background_net_ui import _settings, app, cards, gate, until, window  # noqa: F401

SECRET = "hunter2"
COMMAND = f"connect-proxy -S bastion:1080 --proxy-auth bob:{SECRET} %h %p"


# -- the switch of Settings > Updates -----------------------------------------------------

@pytest.mark.parametrize("how", ["switch", "log window"])
def test_switching_the_update_check_off_is_about_that_check_only(how):
    if how == "switch":
        SU.set_check_at_start(False)
    else:
        background_app.gate().set_policy("update_check", BN.NEVER)
    g = background_app.gate()
    assert g.policy("update_check") == BN.NEVER
    assert g.policy("companion_check") == BN.ASK and g.policy("packs_check") == BN.ASK


def test_an_old_off_still_means_never_for_all_after_the_switch_is_used():
    OL.write_setting(SU.SETTING_CHECK, False)
    SU.set_check_at_start(False)
    g = background_app.gate()
    assert [g.policy(p) for p in ("update_check", "companion_check", "packs_check")] == [BN.NEVER] * 3


def test_the_page_says_what_is_still_allowed_and_stops_it_all(app):
    from ui.update_ui import UpdatesPage

    g = background_app.gate()
    g.set_policy("companion_check", BN.ALLOW)
    g.set_policy("update_check", BN.ALLOW)
    page = UpdatesPage(None)
    assert page.other_checks.text() and page.connections_button.text()
    assert page.still_allowed.isHidden()
    page.check_box.setChecked(False)
    assert not page.still_allowed.isHidden()
    assert "companion" in page.still_allowed_label.text()
    page.stop_all_button.click()
    assert g.policy("companion_check") == BN.NEVER and g.policy("packs_check") == BN.NEVER
    assert page.still_allowed.isHidden()


# -- what forbids by the time of the click ------------------------------------------------

@pytest.mark.parametrize("forbid", ["never", "paranoid", "environment", "distribution"])
@pytest.mark.parametrize("button", [BN.ALWAYS, BN.ONCE])
def test_an_open_card_obeys_what_forbids_by_then(app, window, monkeypatch, forbid, button):
    ran = []
    gate().request("update_check", lambda: ran.append(1), window=window)
    app.processEvents()
    card = cards(window)[0]
    if forbid == "never":  # another process stored it
        OL.write_setting(BN.SETTING, {"update_check": BN.NEVER})
    elif forbid == "paranoid":
        monkeypatch.setattr(security_mode, "is_paranoid", lambda: True)
    elif forbid == "environment":
        monkeypatch.setenv(SU.NO_CHECK_ENV, "1")
    else:
        monkeypatch.setattr(SU, "packaged_by_distribution", lambda marker=None: True)
    card.buttons[button].click()
    app.processEvents()
    assert ran == []
    assert (OL.read_setting(BN.SETTING, {}) or {}).get("update_check") != BN.ALLOW


def test_the_card_goes_away_when_it_is_forbidden(app, window, monkeypatch):
    gate().request("update_check", lambda: None, window=window)
    app.processEvents()
    assert cards(window)
    monkeypatch.setattr(security_mode, "is_paranoid", lambda: True)
    until(app, lambda: not cards(window), 5.0)


def test_the_card_is_named_for_a_screen_reader(app, window):
    gate().request("update_check", lambda: None, window=window)
    app.processEvents()
    card = cards(window)[0]
    assert "api.github.com" in card.accessibleName()
    assert card.accessibleDescription()
    for button in card.buttons.values():
        assert isinstance(button, QPushButton) and button.accessibleDescription()


# -- chat reconnects ----------------------------------------------------------------------

def test_a_chat_reconnect_is_logged_once():
    from core import chat as C

    for _ in range(3):
        C.note_reconnect("irc.example.org", 6697)
    lines = [e for e in background_app.gate().log.entries() if e["purpose"] == "reconnect"]
    assert [(e["host"], e["port"]) for e in lines] == [("irc.example.org", 6697)]


@pytest.mark.parametrize("module", ["chat_irc", "chat_xmpp", "chat_matrix"])
def test_every_chat_protocol_notes_its_reconnect(module):
    from pathlib import Path

    text = (Path(__file__).resolve().parent.parent / "core" / f"{module}.py").read_text("utf-8")
    assert "C.note_reconnect(" in text


# -- a ProxyCommand's arguments -----------------------------------------------------------

def _profile(command):
    from core.profiles import ConnectionProfile

    return ConnectionProfile(name="box", protocol="sftp", host="10.0.0.5", port=22,
                             username="alice", proxy_command=command)


@pytest.mark.parametrize("command,program", [
    (COMMAND, "connect-proxy"), (f"TOKEN={SECRET} /usr/bin/corkscrew p 8080 %h %p", "corkscrew"),
    (f"'{SECRET}", ""), (f"bob:{SECRET}@gw %h", ""), ("", "")])
def test_only_the_program_of_a_proxy_command_is_named(command, program):
    from core.ssh_config import proxy_command_route

    text = proxy_command_route(command)
    assert SECRET not in text and "ProxyCommand" in text and program in text


def test_no_sentence_about_a_connection_holds_the_command():
    from core import ssh_client
    from core.ssh_config import require_confirmed_proxy_command

    profile = _profile(COMMAND)
    assert SECRET not in OJ.describe_connection(SimpleNamespace(_axross_profile=profile))
    assert SECRET not in ssh_client._route_of(profile)
    profile.proxy_command_confirmed = False
    with pytest.raises(PermissionError) as refused:
        require_confirmed_proxy_command(profile)
    assert SECRET not in str(refused.value)


def test_a_failing_proxy_command_does_not_quote_itself(monkeypatch):
    import paramiko

    from core.ssh_client import CleanEnvProxyCommand

    proxy = CleanEnvProxyCommand(f"true --password {SECRET}")
    try:
        proxy.process.wait(5)
        proxy.process.stdin.close()
        with mock.patch.object(proxy.process, "stdin") as stdin:
            stdin.write.side_effect = BrokenPipeError(32, "Broken pipe")
            with pytest.raises(paramiko.ssh_exception.ProxyCommandFailure) as failed:
                proxy.send(b"x")
        assert SECRET not in str(failed.value) and SECRET not in repr(failed.value)
    finally:
        proxy.process.kill()


# -- two panes of one name in the Duplicate Finder ----------------------------------------

def test_rows_of_the_second_same_named_pane_are_acted_on_by_it(app):
    from tests.test_index_machine import _Machine
    from ui.cas_dialog import CasDuplicatesDialog

    first, second = _Machine("a", vm=False), _Machine("b", vm=False)
    dialog = CasDuplicatesDialog(SimpleNamespace(backend=first, current_path="/"),
                                 backends=[first, second])
    bid = "_Machine:alice@127.0.0.1"
    rows = [SimpleNamespace(backend_id=bid, connection=OJ.connection_key(second))]
    assert dialog._backends_for(rows)[bid] is second
    assert dialog._backends_for([])[bid] is first
    dialog.deleteLater()
