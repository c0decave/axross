"""Final release review 1: local terminals.

P2-M1 - every local shell held the pty masters of the shells opened before
it (the master fd was inheritable, the child closed nothing before exec).
Closing any terminal but the newest sent no hangup (another shell still
held its master); the close then sent SIGTERM (an interactive shell ignores
it), slept 0.5 s on the GUI thread, SIGKILLed - losing that shell's history
- and waited for it without a limit. A newer shell could read and write the
older panes' terminals.

P2-M2 - Open Terminal Here, a local terminal bookmark, Open External
Terminal Here and the dock's local shell asked ``os.path.isdir`` on the GUI
thread: a folder on a hung NFS / sshfs mount froze the window.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")
pytest.importorskip("pty", reason="needs a POSIX pty")

from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import terminal_here as TH  # noqa: E402
from core.bookmarks import KIND_TERMINAL, Bookmark  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from ui import file_pane as FP  # noqa: E402
from ui.file_pane import FilePaneWidget  # noqa: E402
from ui.terminal_widget import LocalTerminalSession, TerminalDock  # noqa: E402

APP = QApplication.instance() or QApplication([])
HAS_PROC = Path("/proc/self/fd").is_dir()
BASH = shutil.which("bash")
#: The longest an entry point may take on the GUI thread with a hung folder.
GUI_BUDGET_S = 0.2
#: How long the faked hung mount takes to answer.
HANG_S = 3.0


def _pump(seconds: float = 0.05) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.01)


def _until(predicate, timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        APP.processEvents()
        if predicate():
            return True
        time.sleep(0.02)
    return bool(predicate())


def _alive(pid: int) -> bool:
    """*pid* still has a process table entry (a zombie counts)."""
    return Path(f"/proc/{pid}").exists() if HAS_PROC else True


def _ptmx_fds(pid: int) -> list[str]:
    found = []
    try:
        names = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return found
    for name in names:
        try:
            target = os.readlink(f"/proc/{pid}/fd/{name}")
        except OSError:
            continue
        if "ptmx" in target:
            found.append(f"{name} -> {target}")
    return found


@pytest.fixture()
def sessions():
    made: list[LocalTerminalSession] = []
    yield made
    for session in made:
        session.close()


def _start(made, **kw) -> LocalTerminalSession:
    session = LocalTerminalSession(**kw)
    session.start()
    made.append(session)
    return session


def _stubborn_shell(tmp_path: Path) -> str:
    """A shell that ignores both the hangup and SIGTERM."""
    script = tmp_path / "stubborn.sh"
    script.write_text("#!/bin/sh\ntrap '' HUP TERM\nwhile :; do sleep 1; done\n")
    script.chmod(0o755)
    return str(script)


# --------------------------------------------------------------------------
# P2-M1: one shell never holds another one's pty
# --------------------------------------------------------------------------


@pytest.mark.skipif(not HAS_PROC, reason="needs /proc to list a process' fds")
def test_sad_a_local_shell_holds_no_other_shells_pty_master(sessions, tmp_path, monkeypatch):
    monkeypatch.setenv("SHELL", "/bin/sh")
    first = _start(sessions, cwd=str(tmp_path), history="off")
    second = _start(sessions, cwd=str(tmp_path), history="off")
    third = _start(sessions, cwd=str(tmp_path), history="off")
    for session in (first, second, third):
        assert not os.get_inheritable(session._master_fd)
    # (the child closes them right before exec: give it the time to get there)
    _pump(0.5)
    for session in (first, second, third):
        assert _ptmx_fds(session._pid) == [], (
            f"shell {session._pid} holds a pty master: {_ptmx_fds(session._pid)}")


def test_sad_closing_an_older_pane_never_waits_on_the_gui_thread(sessions, tmp_path, monkeypatch):
    # A shell that ignores the hangup and SIGTERM: the close used to sleep
    # 0.5 s on the GUI thread and then wait for the SIGKILLed child there.
    monkeypatch.setenv("SHELL", _stubborn_shell(tmp_path))
    older = _start(sessions, cwd=str(tmp_path), history="off")
    _start(sessions, cwd=str(tmp_path), history="off")
    _pump(0.3)
    pid = older._pid
    started = time.monotonic()
    older.close()
    took = time.monotonic() - started
    assert took < 0.1, f"close() held the GUI thread {took:.3f} s"
    if HAS_PROC:
        # ... and the shell is still ended and reaped, off the GUI thread.
        assert _until(lambda: not _alive(pid), timeout=10.0), f"shell {pid} never reaped"


@pytest.mark.skipif(BASH is None, reason="needs bash")
def test_happy_closing_an_older_full_history_pane_saves_its_history(sessions, tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".bashrc").write_text("PS1='$ '\n")
    histfile = home / "hist"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HISTFILE", str(histfile))
    monkeypatch.setenv("SHELL", BASH)
    older = _start(sessions, cwd=str(home), history="full")
    newer = _start(sessions, cwd=str(home), history="full")
    assert older.history_mode == "full"
    seen = bytearray()

    def echoed() -> bool:
        seen.extend(older.read_ready())
        newer.read_ready()
        return seen.count(b"marker_older_pane") >= 2

    _pump(0.5)
    older.write(b"echo marker_older_pane\n")
    assert _until(echoed, timeout=10.0), seen[-300:]
    older.close()  # the newer shell stays open
    assert _until(
        lambda: histfile.exists() and "marker_older_pane" in histfile.read_text(errors="replace"),
        timeout=10.0,
    ), "the older shell's history was lost"


# --------------------------------------------------------------------------
# P2-M2: a hung folder never holds the window
# --------------------------------------------------------------------------


def _hang_folder(monkeypatch, hung: str) -> None:
    """Every isdir / isfile under *hung* takes HANG_S, as on a dead mount."""
    real_isdir, real_isfile = os.path.isdir, os.path.isfile

    def slow(real):
        def probe(path):
            try:
                text = os.fspath(path)
            except TypeError:
                return real(path)
            if isinstance(text, str) and text.startswith(hung):
                time.sleep(HANG_S)
            return real(path)
        return probe

    monkeypatch.setattr(os.path, "isdir", slow(real_isdir))
    monkeypatch.setattr(os.path, "isfile", slow(real_isfile))


def _timed(fn):
    started = time.monotonic()
    result = fn()
    return result, time.monotonic() - started


@pytest.fixture()
def pane(tmp_path):
    widget = FilePaneWidget(LocalFS())
    widget.resize(600, 400)
    widget.show()
    APP.processEvents()
    widget.navigate(str(tmp_path))
    _pump(0.2)
    try:
        yield widget
    finally:
        widget.close()
        widget.deleteLater()
        APP.processEvents()


def test_sad_open_terminal_here_on_a_hung_folder_returns_at_once(pane, tmp_path, monkeypatch):
    seen = []
    pane.open_terminal_requested.connect(seen.append)
    monkeypatch.setattr(pane, "terminal_directory", lambda: str(tmp_path))
    _hang_folder(monkeypatch, str(tmp_path))
    with mock.patch.object(FP.QMessageBox, "warning") as warn:
        _result, took = _timed(pane.open_terminal_here)
    assert took < GUI_BUDGET_S, f"Open Terminal Here held the GUI thread {took:.3f} s"
    # (the shell enters the folder itself, or starts at home with a line)
    assert seen == [str(tmp_path)]
    assert warn.call_count == 0


def test_sad_open_external_terminal_here_on_a_hung_folder_returns_at_once(
        pane, tmp_path, monkeypatch):
    calls = []

    class FakePopen:
        def __init__(self, argv, **kwargs) -> None:
            calls.append((list(argv), kwargs))

        def wait(self, timeout=None) -> int:
            return 0

    class Sub:
        Popen = FakePopen

        def __getattr__(self, name):
            return getattr(subprocess, name)

    monkeypatch.setattr(TH, "subprocess", Sub())
    monkeypatch.setattr(TH.shutil, "which", lambda name: "/usr/bin/xterm" if name == "xterm" else None)
    monkeypatch.delenv("TERMINAL", raising=False)
    monkeypatch.setattr(pane, "terminal_directory", lambda: str(tmp_path))
    _hang_folder(monkeypatch, str(tmp_path))
    with mock.patch.object(FP.QMessageBox, "warning") as warn:
        _result, took = _timed(pane.open_external_terminal_here)
        assert took < GUI_BUDGET_S, f"Open External Terminal Here held the GUI thread {took:.3f} s"
        # ... and it is still started, once the folder answered.
        assert _until(lambda: calls, timeout=HANG_S * 3)
    assert calls[0][1]["cwd"] == str(tmp_path)
    assert warn.call_count == 0


def test_sad_a_local_terminal_bookmark_on_a_hung_folder_returns_at_once(tmp_path, monkeypatch):
    from ui.main_window import MainWindow

    made = []
    window = SimpleNamespace(
        _preset_make_terminal_pane=lambda name, cwd=None: made.append((name, cwd)) or "pane",
        _place_terminal_pane=lambda term, pane: None,
        _active_pane=None,
    )
    bookmark = Bookmark("hung", str(tmp_path), profile_name="local", kind=KIND_TERMINAL)
    _hang_folder(monkeypatch, str(tmp_path))
    with mock.patch("ui.main_window.QMessageBox.warning") as warn:
        result, took = _timed(lambda: MainWindow._open_terminal_bookmark(window, bookmark))
    assert took < GUI_BUDGET_S, f"the terminal bookmark held the GUI thread {took:.3f} s"
    assert result == "pane" and made == [("local", str(tmp_path))]
    assert warn.call_count == 0


def test_sad_a_local_terminal_bookmark_on_a_gone_folder_still_says_so(tmp_path):
    from ui.main_window import MainWindow

    made = []
    window = SimpleNamespace(
        _preset_make_terminal_pane=lambda name, cwd=None: made.append((name, cwd)) or "pane",
        _place_terminal_pane=lambda term, pane: None,
        _active_pane=None,
    )
    gone = tmp_path / "gone"
    bookmark = Bookmark("gone", str(gone), profile_name="local", kind=KIND_TERMINAL)
    with mock.patch("ui.main_window.QMessageBox.warning") as warn:
        assert MainWindow._open_terminal_bookmark(window, bookmark) is None
    assert warn.call_count == 1 and str(gone) in warn.call_args.args[2]
    assert made == []


def test_sad_the_docks_local_shell_on_a_hung_folder_returns_at_once(tmp_path, monkeypatch):
    monkeypatch.setenv("SHELL", "/bin/sh")
    dock = TerminalDock()
    try:
        _hang_folder(monkeypatch, str(tmp_path))
        label, took = _timed(lambda: dock.open_local_shell_at(str(tmp_path)))
        assert took < GUI_BUDGET_S, f"the dock held the GUI thread {took:.3f} s"
        assert label and dock._tabs[label].session is not None
    finally:
        dock.shutdown()
        dock.deleteLater()
        APP.processEvents()


def test_edge_the_folder_probe_answers_true_false_or_unknown(tmp_path, monkeypatch):
    assert TH.local_folder_state(str(tmp_path)) is True
    assert TH.local_folder_state(str(tmp_path / "gone")) is False
    (tmp_path / "f").write_text("x")
    assert TH.local_folder_state(str(tmp_path / "f")) is False
    _hang_folder(monkeypatch, str(tmp_path))
    state, took = _timed(lambda: TH.local_folder_state(str(tmp_path)))
    assert state is None and took < GUI_BUDGET_S
