"""What the user set up runs without a question, and is logged (core.background_net)."""
from __future__ import annotations

import types

import pytest
from PyQt6.QtWidgets import QApplication

from core import background_app
from core import open_limits as OL


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def _settings(tmp_path, monkeypatch):
    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    monkeypatch.setenv("HOME", str(tmp_path))
    background_app.reset()


def logged():
    return [(e["purpose"], e["host"], e["port"], e["result"]) for e in background_app.gate().log.entries()]


@pytest.fixture
def window(app):
    from ui.main_window import MainWindow

    w = MainWindow()
    yield w
    w.close()
    w.deleteLater()


@pytest.mark.parametrize("fails", [False, True])
def test_an_auto_reconnect_is_logged(window, monkeypatch, fails):
    def run_connect(_manager, _profile, *, on_success, on_failure, **_kw):
        if fails:
            on_failure(OSError("/home/me/key: refused"))
            on_failure(OSError("again"))
        else:
            on_success(types.SimpleNamespace(name="s", transport=None))
        return types.SimpleNamespace(thread=None, abandon=lambda: None)

    monkeypatch.setattr("core.connect_worker.run_connect", run_connect)
    profile = types.SimpleNamespace(host="server.example", port=2222, protocol="sftp", name="p", username="u")
    monkeypatch.setattr(window._connection_manager, "release", lambda _p: None)
    window._start_auto_reconnect(window._panes[0], profile, object())
    result = "failed: OSError" if fails else "ok"
    assert logged() == [("reconnect", "server.example", 2222, result)]


def test_a_chat_that_connects_at_start_is_logged(app):
    from ui.chat_panel import ChatPanel

    connected = []

    def client(autoconnect, **settings):
        account = types.SimpleNamespace(autoconnect=autoconnect, settings=settings, protocol="irc")
        return types.SimpleNamespace(account=account, connect_account=lambda: connected.append(settings))

    panel = types.SimpleNamespace(clients={
        "a": client(True, server="irc.example", port=6697),
        "b": client(False, server="other.example"),
        "c": client(True, jid="me@xmpp.example"),
        "d": client(True, homeserver="https://matrix.example:8448/path", user="secretname")})
    ChatPanel.connect_autostart(panel)
    assert len(connected) == 3
    assert logged() == [("chat_autoconnect", "irc.example", 6697, "started"),
                        ("chat_autoconnect", "xmpp.example", 0, "started"),
                        ("chat_autoconnect", "matrix.example", 8448, "started")]


def test_a_job_the_schedule_starts_is_logged_and_run_now_is_not(window, monkeypatch):
    from ui import main_window as MW

    job = types.SimpleNamespace(job_id="j1", name="/home/me/secret job")
    monkeypatch.setattr(window, "_scheduler_jobs", [], raising=False)
    MW._note_job_result(window, "j1", True)
    assert logged() == []
    window._scheduler_unattended = {job.job_id}
    MW._note_job_result(window, "j1", False)
    MW._note_job_result(window, "j1", True)   # (the same job run by hand afterwards)
    assert logged() == [("scheduled_job", "", 0, "failed")]


def test_the_mail_docks_timer_is_logged_and_the_button_is_not(app, monkeypatch):
    from core import mail_dock as MD
    from ui import mail_docks as UD

    class Profiles:
        def peek(self, name):
            return types.SimpleNamespace(host="imap.example", port=993) if name == "box" else None

    monkeypatch.setattr("core.profiles.ProfileManager", Profiles)
    runner = lambda dock, **kw: types.SimpleNamespace(dock=dock, run_once=lambda: "", close=lambda: None)  # noqa: E731
    panel = UD.MailDockPanel(MD.MailDockConfig(name="work", mailbox_profile="box", enabled=True),
                             runner_factory=runner)
    monkeypatch.setattr(panel, "run_now", lambda: None)
    panel._tick()
    assert logged() == [("mail_timer", "imap.example", 993, "started")]
    panel.run_now()
    assert len(logged()) == 1
    panel.shutdown()


@pytest.mark.parametrize("endpoint,when,want", [
    ("https://llm.example/v1", "stale", [("llm_check", "llm.example", 443, "ok")]),
    ("https://llm.example:8443/v1", "always", []),
    ("http://127.0.0.1:11434", "changed", []),
])
def test_the_lamps_own_check_of_a_remote_llm_is_logged(app, endpoint, when, want):
    from ui.agent_dock import note_link_check

    profile = types.SimpleNamespace(resolved_endpoint=lambda: endpoint, needs_consent=lambda: False)
    note_link_check(profile, when, True)
    assert logged() == want


def test_a_check_without_consent_sends_nothing_and_logs_nothing(app):
    from ui.agent_dock import note_link_check

    profile = types.SimpleNamespace(resolved_endpoint=lambda: "https://llm.example", needs_consent=lambda: True)
    note_link_check(profile, "stale", False)
    assert logged() == []
