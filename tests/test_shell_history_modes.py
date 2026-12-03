"""A terminal's shell history: Off, Session only, Full (core.shell_history).

Asked for: a choice when a terminal starts so that the shell's history is
not switched off - Up / Ctrl+R in the shell - while nothing is written to
disk. Off is what axross always sent (HISTSIZE=0, set +o history: Up recalled
nothing); Session only keeps the history in the shell and no file; Full
sends nothing. The default is per kind, and since 0.15.187 Full for both: a
shell behaves as one opened in a terminal or with ``ssh host`` ("cursor up /
down and Ctrl+R still do not work by default"); 0.15.186 gave a remote
shell Session only. The start menu's choice wins over both and a profile's
field over that.
"""

from __future__ import annotations

import os
import shutil
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core import shell_history as SH  # noqa: E402
from core.profiles import ConnectionProfile  # noqa: E402


@pytest.fixture
def settings(tmp_path, monkeypatch):
    from core import open_limits as OL

    path = tmp_path / "settings.json"
    monkeypatch.setattr(OL, "SETTINGS_FILE", path, raising=False)
    monkeypatch.setattr(OL, "_settings_path", lambda: path, raising=False)
    store: dict = {}
    monkeypatch.setattr(OL, "read_setting", lambda key, default=None: store.get(key, default))
    monkeypatch.setattr(OL, "write_setting", lambda key, value: store.__setitem__(key, value))
    return store


# -- the scripts ---------------------------------------------------------------------------


@pytest.mark.parametrize("shell", ["/bin/bash", "/usr/bin/zsh", "/usr/bin/fish", None])
def test_happy_full_sends_nothing(shell):
    assert SH.script(SH.FULL, shell) == b""


def test_happy_off_is_what_was_always_sent():
    from ui import terminal_widget as TW

    off = SH.script(SH.OFF)
    assert TW._SHELL_HISTORY_SUPPRESSION_SCRIPT == off
    assert off.startswith(b"unset HISTFILE")
    for knob in (b"HISTFILE=/dev/null", b"HISTSIZE=0", b"HISTFILESIZE=0", b"set +o history",
                 b"LESSHISTFILE=/dev/null"):
        assert knob in off
    assert SH.script(SH.OFF, "/bin/bash") == off


def test_happy_session_keeps_the_history_in_the_shell_and_no_file():
    for shell in ("/bin/bash", None, "/bin/sh", "/bin/dash", "/bin/busybox"):
        text = SH.script(SH.SESSION, shell)
        assert text.startswith(b"unset HISTFILE") and b"HISTFILE=/dev/null" in text
        assert b"LESSHISTFILE=/dev/null" in text and b"SAVEHIST=0" in text
        assert b"HISTSIZE=0" not in text and b"set +o history" not in text
        assert b"HISTSIZE=1000" in text  # (a sane size when there was none)
        assert text.endswith(b"\n")


def test_happy_zsh_fish_and_powershell_get_their_own():
    zsh_session = SH.script(SH.SESSION, "/usr/bin/zsh")
    assert b"fc -p" in zsh_session and b"SAVEHIST=0" in zsh_session
    assert b"unset HISTFILE" in zsh_session and b"HISTSIZE=0" not in zsh_session
    zsh_off = SH.script(SH.OFF, "/bin/zsh")
    assert b"SAVEHIST=0" in zsh_off and b"HISTSIZE=1" in zsh_off
    fish_session = SH.script(SH.SESSION, "/usr/bin/fish")
    assert b"set -g fish_history ''" in fish_session and b"export" not in fish_session
    assert b"fish_private_mode" in SH.script(SH.OFF, "fish")
    pwsh = SH.script(SH.SESSION, "C:/Program Files/PowerShell/7/pwsh.exe")
    assert b"SaveNothing" in pwsh and b"MaximumHistoryCount" not in pwsh
    assert b"MaximumHistoryCount" in SH.script(SH.OFF, "powershell")


def test_edge_a_mode_not_known_is_off():
    assert SH.script("nonsense", "/bin/bash") == SH.script(SH.OFF, "/bin/bash")
    assert SH.shell_kind("/opt/x/unknown-shell") == "posix"


# -- the default and the profile -----------------------------------------------------------


def test_happy_the_defaults_are_per_kind_and_are_stored(settings):
    assert SH.default_mode(remote=False) == SH.FULL
    assert SH.default_mode(remote=True) == SH.FULL  # (0.15.186: Session only)
    SH.set_kind_defaults(SH.OFF, SH.FULL)
    assert settings[SH.SETTING_LOCAL] == SH.OFF and settings[SH.SETTING_REMOTE] == SH.FULL
    assert SH.default_mode(remote=False) == SH.OFF and SH.default_mode(remote=True) == SH.FULL
    settings[SH.SETTING_LOCAL] = "garbage"  # (hand-edited)
    settings[SH.SETTING_REMOTE] = 7
    assert SH.default_mode(remote=False) == SH.FULL
    assert SH.default_mode(remote=True) == SH.FULL
    with pytest.raises(ValueError):
        SH.set_kind_defaults("all", SH.FULL)


def test_edge_a_default_not_given_is_not_written(settings):
    """Saving one box of Settings > Terminal writes that one: the other
    stays unset and follows axross's default (a remote default written by
    0.15.186 as it was shown, Session only, would have stuck)."""
    SH.set_kind_defaults(SH.OFF, None)
    assert settings[SH.SETTING_LOCAL] == SH.OFF and SH.SETTING_REMOTE not in settings
    assert SH.default_mode(remote=True) == SH.FULL
    SH.set_kind_defaults(None, SH.SESSION)
    assert settings[SH.SETTING_LOCAL] == SH.OFF and settings[SH.SETTING_REMOTE] == SH.SESSION


def test_happy_the_start_menu_choice_wins_over_both_defaults(settings):
    SH.set_kind_defaults(SH.OFF, SH.OFF)
    SH.set_override(SH.SESSION)
    assert SH.default_mode(remote=False) == SH.SESSION
    assert SH.default_mode(remote=True) == SH.SESSION
    SH.set_override("")  # "Default": the two defaults again
    assert SH.default_mode(remote=False) == SH.OFF
    SH.set_override(SH.FULL)
    SH.set_kind_defaults(SH.SESSION, SH.OFF)  # saving Settings clears it
    assert SH.override_mode() == ""
    assert SH.default_mode(remote=False) == SH.SESSION and SH.default_mode(remote=True) == SH.OFF
    with pytest.raises(ValueError):
        SH.set_override("all")


def test_happy_an_earlier_single_default_counts_for_both_kinds(settings):
    settings[SH.SETTING] = SH.OFF  # (what an earlier 0.15.186 build stored)
    assert SH.default_mode(remote=False) == SH.OFF and SH.default_mode(remote=True) == SH.OFF


def test_happy_a_profile_overrides_the_default_and_the_old_key_still_counts(settings):
    plain = ConnectionProfile(name="a", protocol="sftp", host="h")
    assert SH.mode_for(plain, remote=True) == SH.FULL  # (follows the default)
    assert SH.mode_for(None) == SH.FULL  # (a local shell)
    assert SH.mode_for(ConnectionProfile(name="b", protocol="sftp", host="h",
                                         shell_history="off"), remote=True) == SH.OFF
    SH.set_override(SH.FULL)  # (the profile still wins over the start menu)
    assert SH.mode_for(ConnectionProfile(name="b", protocol="sftp", host="h",
                                         shell_history="off"), remote=True) == SH.OFF
    SH.set_override("")
    old_full = ConnectionProfile.from_dict({"name": "c", "protocol": "sftp", "host": "h",
                                            "suppress_shell_history": False})
    assert old_full.shell_history == SH.FULL and SH.mode_for(old_full, remote=True) == SH.FULL
    old_off = ConnectionProfile.from_dict({"name": "d", "protocol": "sftp", "host": "h",
                                           "suppress_shell_history": True})
    assert SH.mode_for(old_off, remote=True) == SH.OFF
    unset = ConnectionProfile.from_dict({"name": "e", "protocol": "sftp", "host": "h"})
    assert unset.shell_history == "" and SH.mode_for(unset, remote=True) == SH.FULL
    again = ConnectionProfile.from_dict(
        ConnectionProfile(name="f", protocol="sftp", host="h", shell_history="full").to_dict())
    assert again.shell_history == SH.FULL
    bad = ConnectionProfile.from_dict({"name": "g", "protocol": "sftp", "host": "h",
                                       "shell_history": "everything"})
    assert bad.shell_history == ""


def test_happy_an_ssh_shell_sends_the_mode_s_posix_script(settings):
    from ui.terminal_widget import SSHTerminalSession

    class Channel:
        def __init__(self):
            self.sent = []

        def sendall(self, data):
            self.sent.append(data)

    for mode, expected in ((SH.OFF, SH.script(SH.OFF)), (SH.SESSION, SH.script(SH.SESSION)),
                           (SH.FULL, b"")):
        session = SSHTerminalSession(object(), history=mode)
        session._channel = Channel()
        session._after_start()
        assert (session._channel.sent[:1] or [b""])[0] == expected, mode
        assert session.history_mode == mode
    # the older argument: False is Full, True the default
    assert SSHTerminalSession(object(), suppress_history=False).history_mode == SH.FULL
    legacy = SSHTerminalSession(object())
    legacy._channel = Channel()
    legacy._after_start()
    assert legacy.history_mode == SH.FULL and legacy._channel.sent == []  # (the default)
    SH.set_kind_defaults(None, SH.SESSION)
    chosen = SSHTerminalSession(object())
    chosen._channel = Channel()
    chosen._after_start()
    assert chosen.history_mode == SH.SESSION and chosen._channel.sent[0] == SH.script(SH.SESSION)
    SH.set_kind_defaults(None, SH.FULL)
    # the start menu's choice reaches an SSH shell as well
    SH.set_override(SH.OFF)
    chosen = SSHTerminalSession(object())
    chosen._channel = Channel()
    chosen._after_start()
    assert chosen.history_mode == SH.OFF and chosen._channel.sent[0] == SH.script(SH.OFF)


# -- a real local bash ---------------------------------------------------------------------

BASH = shutil.which("bash")


def _shell(tmp_path, monkeypatch, mode):
    from ui.terminal_widget import LocalTerminalSession

    home = tmp_path / "home"
    home.mkdir()
    # A bash of its own: no start files of the user, a history file of its own.
    (home / ".bashrc").write_text("HISTSIZE=500\nHISTFILE=$HOME/.bash_history\n"
                                  "PS1='$ '\n")
    (home / ".bash_history").write_text("echo from-an-earlier-session\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("SHELL", BASH)
    session = LocalTerminalSession(cwd=str(home), history=mode)
    session.start()
    return session, home


def _read_until(session, needle: bytes, seconds: float = 15.0) -> bytes:
    out = b""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        data = session.read()
        if data:
            out += data
            if needle in out:
                return out
        else:
            time.sleep(0.02)
    return out


def _recall(session) -> bytes:
    """Type a command, then Up and Enter: what the shell runs again."""
    _read_until(session, b"$ ", 10)
    _read_until(session, b"\n", 1)  # (the history script's echo, where one was sent)
    session.write(b"echo mark-$((40+2))\r")
    out = _read_until(session, b"mark-42", 10)
    out += _read_until(session, b"$ ", 3)
    session.write(b"\x1b[A")  # Up: the command comes back on the line, or nothing
    out += _read_until(session, b"echo mark", 3)
    session.write(b"\r")
    session.write(b"echo done-$((1+1))\r")
    return out + _read_until(session, b"done-2", 10)


@pytest.mark.skipif(BASH is None or sys.platform == "win32", reason="needs bash and a pty")
def test_happy_session_only_recalls_the_last_command_and_writes_no_file(tmp_path, monkeypatch):
    session, home = _shell(tmp_path, monkeypatch, SH.SESSION)
    try:
        out = _recall(session)
        assert out.count(b"mark-42") >= 2, out[-600:]  # Up brought it back
        session.write(b"exit\r")
        end = time.monotonic() + 10
        while session.is_active and time.monotonic() < end:
            session.read()
            time.sleep(0.05)
    finally:
        session.close()
    # the history file is as it was: nothing of this session in it
    assert (home / ".bash_history").read_text() == "echo from-an-earlier-session\n"
    assert not (home / ".lesshst").exists()


@pytest.mark.skipif(BASH is None or sys.platform == "win32", reason="needs bash and a pty")
def test_sad_off_recalls_nothing(tmp_path, monkeypatch):
    session, home = _shell(tmp_path, monkeypatch, SH.OFF)
    try:
        out = _recall(session)
        assert out.count(b"mark-42") == 1, out[-600:]  # Up found no history
        assert b"from-an-earlier-session" not in out
    finally:
        session.close()
    assert (home / ".bash_history").read_text() == "echo from-an-earlier-session\n"


@pytest.mark.skipif(BASH is None or sys.platform == "win32", reason="needs bash and a pty")
def test_edge_full_keeps_the_shell_s_own_history(tmp_path, monkeypatch):
    session, home = _shell(tmp_path, monkeypatch, SH.FULL)
    try:
        out = _recall(session)
        assert out.count(b"mark-42") >= 2, out[-600:]
        session.write(b"exit\r")
        end = time.monotonic() + 10
        while session.is_active and time.monotonic() < end:
            session.read()
            time.sleep(0.05)
    finally:
        session.close()
    assert "mark-$((40+2))" in (home / ".bash_history").read_text()


# -- where it is chosen --------------------------------------------------------------------


@pytest.fixture(scope="module")
def app():
    from PyQt6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


def test_happy_the_menu_sets_the_default_and_shows_it(app, settings):
    from PyQt6.QtWidgets import QMenu

    from ui.shell_history_menu import add_history_menu

    menu = QMenu()
    sub = add_history_menu(menu)
    entries = {a.data(): a for a in sub.actions() if a.isCheckable()}
    assert set(entries) == {""} | set(SH.MODES) and entries[""].isChecked()
    entries[SH.FULL].trigger()
    assert SH.default_mode(remote=False) == SH.FULL and SH.default_mode(remote=True) == SH.FULL
    sub.aboutToShow.emit()
    assert entries[SH.FULL].isChecked() and not entries[""].isChecked()
    entries[""].trigger()
    assert SH.override_mode() == "" and SH.default_mode(remote=True) == SH.FULL
    menu.deleteLater()


def test_happy_the_terminal_s_right_click_and_the_settings_page_offer_it(app, settings):
    from ui.settings_dialog import TerminalPage
    from ui.terminal_widget import TerminalEmulator

    term = TerminalEmulator()
    menu = term._context_menu()
    assert any(a.menu() is not None and a.menu().objectName() == "axShellHistoryMenu"
               for a in menu.actions())
    page = TerminalPage(None)
    assert page.history_combo.currentData() == SH.FULL  # Local shells
    assert page.remote_history_combo.currentData() == SH.FULL  # Remote shells
    page.history_combo.setCurrentIndex(SH.MODES.index(SH.OFF))
    page.remote_history_combo.setCurrentIndex(SH.MODES.index(SH.SESSION))
    SH.set_override(SH.FULL)  # (a start menu choice: saving the page clears it)
    assert page.is_dirty() and page.save()
    assert SH.default_mode(remote=False) == SH.OFF and SH.default_mode(remote=True) == SH.SESSION
    page.deleteLater()
    menu.deleteLater()
    term.deleteLater()


def test_happy_a_local_shell_defaults_to_full_and_sends_nothing(settings):
    from ui.terminal_widget import LocalTerminalSession

    class Sink(LocalTerminalSession):
        sent: list = []

        def write(self, data):
            self.sent.append(data)

    session = Sink()
    session.sent = []
    session._send_history_script("/bin/bash")
    assert session.history_mode == SH.FULL and session.sent == []
    SH.set_kind_defaults(SH.SESSION, SH.SESSION)
    again = Sink()
    again.sent = []
    again._send_history_script("/bin/bash")
    assert again.history_mode == SH.SESSION and again.sent == [SH.script(SH.SESSION, "/bin/bash")]
