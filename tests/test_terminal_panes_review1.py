"""Independent review of "Terminals open as panes among the files" (release
0.15.186, review round 1): tests that try to break it.

* An SFTP / SCP pane whose connection is down never gets a local shell in
  its place (the commands meant for the server ran on this computer).
* Ten and more terminals never push the window past its size; closing them
  in any order leaves the workspace as it was.
* No folder name injects anything into a local or a remote shell; a
  Windows server's cmd.exe operators are not sent; a cd that is not sent
  is said in the terminal.
* The reasons are in the user's language.
* Layout restore with folders that are gone; keyboard focus after a close.
"""

from __future__ import annotations

import os
import random
import shutil
import subprocess
from pathlib import Path
from unittest import mock

import pytest
from PyQt6.QtCore import QCoreApplication, QEvent, Qt  # noqa: F401
from PyQt6.QtWidgets import QApplication, QMessageBox, QSplitter

from core import terminal_here as TH
from core.profiles import ConnectionProfile
from core.ram_fs import RamFsSession
from tests.test_terminal_panes_open_here import (  # noqa: F401 - fixtures
    APP,
    HAS_PROC,
    FakeTransport,
    SshLikeRam,
    _ssh_pane,
    cwd_of,
    folders,
    home,
    needs_proc,
    pump,
    settings,
    until,
    window,
)


class DeadTransport(FakeTransport):
    """A transport whose connection went down."""

    def is_active(self) -> bool:
        return False


class DisconnectedSsh(RamFsSession):
    """An SSH session after its link dropped: no transport at all."""

    @property
    def transport(self):
        return None


def _focus(window, pane) -> None:
    window._set_active_pane(pane)
    pane._table.setFocus()
    pump(0.05)


# -- a disconnected SSH pane gets no local shell ----------------------------------------------------


@pytest.mark.parametrize("backend_kind", ["dead transport", "no transport"])
def test_security_open_terminal_on_a_disconnected_ssh_pane_opens_no_local_shell(
        window, backend_kind, monkeypatch):
    """Before: a local shell at home opened beside the SFTP pane - what the
    user typed for the server ran on this computer."""
    if backend_kind == "dead transport":
        backend = SshLikeRam(DeadTransport())
    else:
        from core import ssh_client

        backend = DisconnectedSsh()
        # (stands in for an SSHSession whose link dropped)
        monkeypatch.setattr(ssh_client, "SSHSession", DisconnectedSsh)
    pane = window._add_pane_to_splitter(window._root_splitter, backend)
    pump(0.1)
    _focus(window, pane)
    term = window._open_terminal_for_focus()
    pump(0.1)
    assert term is None
    assert window._terminal_panes == []
    assert "reconnect" in window.statusBar().currentMessage().lower()


def test_sad_open_terminal_here_when_the_link_dropped_after_the_menu_says_so(window, monkeypatch):
    """The menu was built while the link was up; it went down before the
    click: a message, not silence and not a local shell."""
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv/data")
    told = []
    monkeypatch.setattr(QMessageBox, "information",
                        lambda *args, **kw: told.append(args[2]))
    monkeypatch.setattr(TH, "ssh_transport",
                        lambda backend: None)  # gone between shell_kind and the pane
    monkeypatch.setattr(TH, "shell_kind", lambda backend: TH.SSH)
    window._open_terminal_here(pane, "/srv/data")
    pump(0.1)
    assert window._terminal_panes == []
    assert told and "reconnect" in told[0].lower()


def test_happy_a_pane_without_any_shell_still_gets_a_local_shell_at_home(window, home):
    """(the design kept: S3, WebDAV … have no shell at all)"""
    pane = window._add_pane_to_splitter(window._root_splitter, RamFsSession())
    pump(0.1)
    _focus(window, pane)
    term = window._open_terminal_for_focus()
    assert term is not None and term.is_local


def test_happy_the_reasons_are_in_german(window):
    from core import i18n as I18N

    I18N.install("de")
    try:
        down = TH.no_shell_reason(SshLikeRam(DeadTransport()))
        none = TH.no_shell_reason(RamFsSession())
    finally:
        I18N.install("en")
    assert "neu verbinden" in down
    assert "keine Shell" in none and "RamFsSession" not in none  # (a protocol, never a class)


# -- many terminals ------------------------------------------------------------------------------------


def _tree(widget) -> str:
    if isinstance(widget, QSplitter):
        kind = "H" if widget.orientation() == Qt.Orientation.Horizontal else "V"
        return kind + "[" + ",".join(_tree(widget.widget(i)) for i in range(widget.count())) + "]"
    return type(widget).__name__[:4]


@pytest.mark.parametrize("order", ["oldest first", "newest first", "shuffled"])
def test_edge_twelve_terminals_never_push_the_window_past_its_size(window, home, order):
    """Before: each terminal pane wants 220 px, the row grew without end -
    ten shells made a 1,400 px window 2,900 px wide, past the screen."""
    pane = window._active_pane
    width = window.width()
    terms = []
    for _ in range(12):
        terms.append(window._open_terminal_pane_at(pane, str(home)))
        pump(0.05)
    pump(0.2)
    assert len(window._terminal_panes) == 12
    assert window.width() <= width + 4, (window.width(), _tree(window._root_splitter))
    assert window.minimumSizeHint().width() <= width + 4
    assert all(t.isVisible() and window.workspace_of(t) is window.current_workspace()
               for t in terms)
    # Closed in any order, the workspace is the file pane alone again.
    if order == "newest first":
        terms.reverse()
    elif order == "shuffled":
        random.Random(7).shuffle(terms)
    for term in terms:
        window._close_terminal_pane(term)
        pump(0.05)
    pump(0.2)
    assert window._terminal_panes == []
    assert _tree(window._root_splitter) in ("H[File]", "V[File]"), _tree(window._root_splitter)
    assert pane.isVisible()


def test_edge_closing_the_file_pane_between_its_terminals(window, home):
    """The terminals opened beside a pane outlive it; the layout holds."""
    first = window._active_pane
    other = window._add_pane_to_splitter(window._root_splitter, RamFsSession())
    pump(0.1)
    for _ in range(3):
        window._open_terminal_pane_at(first, str(home))
        pump(0.05)
    window._close_pane(first)
    pump(0.3)
    assert len(window._terminal_panes) == 3
    assert all(t.isVisible() for t in window._terminal_panes)
    assert other.isVisible()
    for term in list(window._terminal_panes):
        window._close_terminal_pane(term)
    pump(0.2)
    assert _tree(window._root_splitter) in ("H[File]", "V[File]")


# -- folder names that try to break a shell -----------------------------------------------------------

#: Folder names a server (or another user) may have made.
NASTY = [
    "it's here",
    'say "hi"',
    "$(touch PWNED)",
    "`touch PWNED`",
    "-rf",
    "--help",
    "a;touch PWNED;b",
    "x' ; touch PWNED ; '",
    "back\\slash",
    "trail\\",
    "ünïcødé ✓",
    "rlo\u202efdp.exe",
    "~not-home",
    "*",
    "${HOME}",
    "a\u2028b",
]


@needs_proc
@pytest.mark.parametrize("name", NASTY)
def test_security_a_local_shell_enters_any_folder_name_and_runs_nothing(tmp_path, name):
    from ui.terminal_widget import LocalTerminalSession

    folder = tmp_path / name
    folder.mkdir()
    session = LocalTerminalSession(cwd=str(folder), history="off")
    with mock.patch.dict(os.environ, {"SHELL": "/bin/sh"}):
        session.start()
    try:
        assert until(lambda: os.readlink(f"/proc/{session._pid}/cwd") == str(folder), 5)
    finally:
        session.close()
    assert not any(tmp_path.rglob("PWNED")), "a folder name ran a command"


@pytest.mark.parametrize("shell", ["sh", "bash", "dash"])
@pytest.mark.parametrize("name", [n for n in NASTY if not n.endswith("\\")])
def test_security_the_remote_cd_line_enters_any_folder_name_and_runs_nothing(
        tmp_path, shell, name):
    """The very line sent to a remote shell, run by real POSIX shells."""
    program = shutil.which(shell)
    if program is None:
        pytest.skip(f"no {shell} here")
    folder = tmp_path / "srv" / name
    folder.mkdir(parents=True)
    line = TH.remote_cd_command(str(folder)).decode()
    proc = subprocess.run([program, "-c", line + "pwd"], capture_output=True, text=True,
                          cwd=tmp_path, timeout=10,
                          env={"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "")})
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.rstrip("\n") == str(folder)
    assert not any(tmp_path.rglob("PWNED")), "a folder name ran a command"


@pytest.mark.parametrize("path", [
    "/C:/Users/bob/x & calc & rem",
    "/C:/Users/bob/50%PATH%",
    "/D:/a^b",
    "/C:/x | y",
    "C:\\Users\\bob\\x&y",
    "/c:/data/a!b!",
])
def test_security_a_windows_server_folder_with_a_cmd_operator_is_not_sent(path):
    """cmd.exe, the default shell of Windows' OpenSSH, knows no single
    quotes: "cd -- '/C:/x & calc & rem'" ran calc."""
    with pytest.raises(ValueError):
        TH.remote_cd_command(path)


def test_edge_a_telnet_like_transport_is_no_ssh_session():
    """(a transport without open_session - telnet's - has no SSH shell)"""

    class TelnetLike(RamFsSession):
        @property
        def transport(self):
            return object()

    assert not TH.ssh_session_like(TelnetLike())
    assert "no shell" in TH.no_shell_reason(TelnetLike())


@pytest.mark.parametrize("path", ["/srv/trail\\", "/srv/it\\'s", "/srv/a\\'b\\'c"])
def test_security_a_backslash_that_fish_reads_as_an_escape_is_not_sent(path):
    """fish takes \\' inside single quotes as an escaped quote, so the
    quoting would end where shlex did not mean it to."""
    with pytest.raises(ValueError):
        TH.remote_cd_command(path)


@pytest.mark.parametrize("path", [
    "/srv/back\\slash",     # a backslash elsewhere is fine for fish too
    "/home/me & you",       # a POSIX server: quoted, sent
    "/srv/50% off",
    "/C:/Users/bob/plain dir",
    "/Cx:/not-a-drive & still-posix",
])
def test_happy_other_folders_with_those_characters_are_still_sent(path):
    assert TH.remote_cd_command(path).startswith(b" cd -- ")


def test_sad_a_cd_that_is_not_sent_is_said_in_the_terminal():
    """Before: logged only - the shell sat in the login folder and the user
    believed it was where they had asked."""
    from ui.terminal_widget import SSHTerminalSession

    transport = FakeTransport()
    session = SSHTerminalSession(transport, initial_dir="/C:/x & calc & rem", history="off")
    session.start()
    assert session.wait_started(5)
    said = b""
    for _ in range(5):
        said += session.read()
    assert b"login folder" in said
    assert not any(b"calc" in data for data in transport.channels[-1].sent)
    session.close()


# -- layout restore with folders that are gone -----------------------------------------------------


@needs_proc
def test_sad_a_restored_local_terminal_whose_folder_is_gone_starts_at_home(window, home):
    holder = QSplitter()
    window._restore_terminal(holder, {"type": "terminal", "local": True,
                                      "cwd": str(home / "deleted" / "long ago")},
                             connect_remote=True)
    (term,) = [t for t in window._terminal_panes if t.parent() is holder]
    assert until(lambda: cwd_of(term) == str(Path.home()) or cwd_of(term) == str(home), 5)
    window._close_terminal_pane(term)
    holder.deleteLater()


def test_sad_a_restored_remote_terminal_of_a_deleted_profile_keeps_its_folder(window):
    holder = QSplitter()
    window._restore_terminal(holder, {"type": "terminal", "profile": "gone", "cwd": "/srv/x"},
                             connect_remote=True)
    (placeholder,) = [p for p in window._pane_placeholders if p.parent() is holder]
    assert placeholder.serialize() == {"type": "terminal", "profile": "gone", "cwd": "/srv/x"}
    window._reconnect_placeholder(placeholder)  # the profile is gone: it says so
    assert "no longer exists" in window.statusBar().currentMessage()
    assert not any(t.parent() is holder for t in window._terminal_panes)
    holder.deleteLater()


@pytest.mark.parametrize("cwd", [123, None, "", "relative/path", ["/x"]])
def test_edge_a_hand_edited_terminal_folder_never_breaks_a_restore(window, cwd):
    holder = QSplitter()
    window._restore_terminal(holder, {"type": "terminal", "local": True, "cwd": cwd},
                             connect_remote=True)
    (term,) = [t for t in window._terminal_panes if t.parent() is holder]
    assert term.start_directory and os.path.isabs(term.start_directory)
    window._close_terminal_pane(term)
    holder.deleteLater()


# -- the remote shell on a connection that went down -------------------------------------------------


def test_sad_a_remote_terminal_opened_again_after_its_link_dropped_reconnects(window, monkeypatch):
    """Opened again (Ctrl+Shift+T in it) after the link went down: it
    connects its profile again - never a local shell."""
    profile = ConnectionProfile(name="lab", protocol="sftp", host="10.0.0.5", username="al")
    transport = FakeTransport()
    pane = _ssh_pane(window, transport, "/srv/data", profile)
    first = window._open_terminal_pane_at(pane, "/srv/data")
    pump(0.1)
    transport.is_active = lambda: False
    fresh = FakeTransport()

    class Live:
        transport = fresh

    monkeypatch.setattr(window._connection_manager, "get_session", lambda _p: Live())
    monkeypatch.setattr(window._connection_manager, "acquire", lambda _p: True)
    monkeypatch.setattr(window._connection_manager, "release", lambda _p: None)
    second = window._reopen_terminal_pane(first)
    assert not second.is_local and second.profile is profile
    assert until(lambda: fresh.channels
                 and TH.remote_cd_command("/srv/data") in fresh.channels[-1].sent, 5)


# -- keyboard focus --------------------------------------------------------------------------------


def test_edge_after_closing_the_focused_terminal_the_keyboard_is_in_a_pane(window, home):
    first = window._open_terminal_pane_at(window._active_pane, str(home))
    second = window._open_terminal_pane_at(window._active_pane, str(home))
    window.activateWindow()
    second.focus_terminal()
    pump(0.1)
    if QApplication.focusWidget() is not second._terminal:
        pytest.skip("this platform plugin gives no window the focus")
    window._close_terminal_pane(second)
    pump(0.2)
    focus = QApplication.focusWidget()
    assert focus is not None and window.isAncestorOf(focus), focus
    assert window._focused_pane_widget() in (first, window._active_pane)


# -- the docs ---------------------------------------------------------------------------------------

_DOCS = Path(__file__).resolve().parent.parent / "docs"


@pytest.mark.parametrize("name, connection, start_menu", [
    ("USAGE.md", "saved connection's own choice", "else the start menu's"),
    ("USAGE_de.md", "die eigene Wahl einer\n  gespeicherten Verbindung", "sonst die im Startmenü"),
    ("USAGE_es.md", "la propia de una conexión guardada", "si no la del menú de inicio"),
])
def test_docs_say_the_history_order_the_code_follows(name, connection, start_menu):
    """core.shell_history.mode_for: a profile's own mode wins over the start
    menu's (the Terminals among the panes section said it the other way)."""
    text = (_DOCS / name).read_text(encoding="utf-8")
    assert connection in text and start_menu in text
    assert text.index(connection) < text.index(start_menu)
