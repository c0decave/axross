"""Start Notepad Here and Open With ▸ axross-notepad (core.notepad).

The program started is always a fake one: a script that writes down its
arguments, its current directory and the loader variables it got.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")
if not sys.platform.startswith("linux"):  # (the fake program is a script)
    pytest.skip("needs a POSIX script as the fake program", allow_module_level=True)

from PyQt6.QtCore import QEvent, QItemSelectionModel  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMenu  # noqa: E402

from core import notepad as NP  # noqa: E402
from ui import file_pane as FP  # noqa: E402

APP = QApplication.instance() or QApplication([])

ODD_NAMES = ["plain.txt", "with space.txt", "üñí ☃.txt", "-rf", "--debug"]


def _until(predicate, timeout: float = 10.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        APP.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    return bool(predicate())


def _fake(folder: Path, record: Path, tag: str = "fake") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "axross-notepad"
    program.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "data = {'tag': %r, 'args': sys.argv[1:], 'cwd': os.getcwd(), 'sid': os.getsid(0),\n"
        "        'env': {k: v for k, v in os.environ.items() if k.startswith(('LD_', 'QT_'))}}\n"
        "with open(%r + '.tmp', 'w') as fh:\n"
        "    json.dump(data, fh)\n"
        "os.replace(%r + '.tmp', %r)\n" % (tag, str(record), str(record), str(record)))
    program.chmod(0o755)
    return program


@pytest.fixture(autouse=True)
def _no_modal(monkeypatch):
    """A question nobody expects fails the test instead of waiting for ever."""
    def unexpected(*args, **_kwargs):
        raise AssertionError(f"unexpected dialog: {args[1:3]}")

    for name in ("warning", "information", "question", "critical"):
        monkeypatch.setattr(FP.QMessageBox, name, unexpected)


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A fake notepad on a PATH of its own, nothing else to find."""
    record = tmp_path / "record.json"
    bindir = tmp_path / "bin"
    _fake(bindir, record)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CARGO_HOME", raising=False)
    monkeypatch.setenv("PATH", str(bindir))
    NP.forget()
    NP.set_configured_path("")

    class Env:
        pass

    e = Env()
    e.bin, e.home, e.record, e.tmp = bindir, home, record, tmp_path

    def recorded() -> dict:
        assert _until(record.exists), "the program did not run"
        data = json.loads(record.read_text())
        record.unlink()
        return data

    e.recorded = recorded
    yield e
    NP.set_configured_path("")
    NP.forget()


@pytest.fixture
def window(tmp_path, env):
    from ui.main_window import MainWindow

    folder = tmp_path / "data"
    (folder / "sub dir").mkdir(parents=True)
    for name in ODD_NAMES:
        (folder / name).write_text("x")
    win = MainWindow()
    win._reconnect_timer.stop()
    win.show()
    win._active_pane.navigate(str(folder))
    assert _until(lambda: win._active_pane._table.model().rowCount() >= len(ODD_NAMES))
    win.folder = folder
    yield win
    win.close()
    win.deleteLater()
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def _select(pane, *names) -> None:
    proxy = pane._table.model()
    sel = pane._table.selectionModel()
    sel.clearSelection()
    for row in range(proxy.rowCount()):
        if proxy.index(row, 0).data() in names:
            sel.select(proxy.index(row, 0), QItemSelectionModel.SelectionFlag.Select
                       | QItemSelectionModel.SelectionFlag.Rows)
    assert len(pane.selected_file_items()) == len(names), [
        proxy.index(r, 0).data() for r in range(proxy.rowCount())]


def _actions(menu: QMenu) -> dict:
    found = {}
    for action in menu.actions():
        if action.property("axCommand"):
            found[action.property("axCommand")] = (action, menu)
        if action.menu() is not None:
            found.update(_actions(action.menu()))
    return found


def _remote(pane, monkeypatch) -> None:
    from core import terminal_here as TH

    monkeypatch.setattr(TH, "shell_kind", lambda backend: TH.SSH)
    monkeypatch.setattr(NP, "is_own_disk", lambda backend: False)


# --- the menus -----------------------------------------------------------------------------------


def test_folder_and_background_menus_offer_start_here_beside_the_terminal(window):
    pane = window._active_pane
    _select(pane, "plain.txt")
    assert "notepad-here" not in _actions(pane._build_context_menu())
    for names in ((), ("sub dir",)):
        _select(pane, *names)
        menu = pane._build_context_menu()
        commands = [a.property("axCommand") for a in menu.actions()]
        assert commands.index("notepad-here") == commands.index("terminal") + 1, commands
        action = _actions(menu)["notepad-here"][0]
        assert action.isEnabled() and not action.icon().isNull()
        assert action.property("axIcon") == "notepad"


def test_open_with_offers_notepad_for_one_and_several_files(window):
    pane = window._active_pane
    for names in (("plain.txt",), ("plain.txt", "with space.txt"), ("plain.txt", "sub dir")):
        _select(pane, *names)
        menu = pane._build_context_menu()
        action, parent = _actions(menu)["open-notepad"]
        assert parent is not menu and parent.title().replace("&", "") == "Open With"
        assert action.text().replace("&", "") == "axross-notepad"
    for names in ((), ("sub dir",)):
        _select(pane, *names)
        assert "open-notepad" not in _actions(pane._build_context_menu())


def test_a_remote_pane_offers_neither(window, monkeypatch):
    pane = window._active_pane
    _remote(pane, monkeypatch)
    for names in ((), ("plain.txt",), ("plain.txt", "with space.txt"), ("sub dir",)):
        _select(pane, *names)
        found = _actions(pane._build_context_menu())
        assert "notepad-here" not in found and "open-notepad" not in found, names
    window._sync_notepad_action()
    action = window._notepad_action
    assert not action.isEnabled() and "local" in action.toolTip()
    with mock.patch.object(NP, "launch") as launch:
        pane.start_notepad_here()
        pane.open_in_notepad()
    assert launch.call_count == 0


def test_a_security_mode_without_external_viewers_offers_neither(window):
    pane = window._active_pane
    _select(pane, "plain.txt")
    with mock.patch("core.security_mode.current_policy") as policy:
        policy.return_value.allow_external_viewer = False
        assert not pane._notepad_offered()


def test_the_pane_menu_has_the_entry_with_the_icon(window):
    action = window._notepad_action
    menus = [a.menu() for a in window.menuBar().actions() if a.menu() is not None]
    assert any(action in menu.actions() for menu in menus)
    window._sync_notepad_action()
    assert action.isEnabled() and not action.icon().isNull()


# --- what is started -----------------------------------------------------------------------------


def test_start_here_passes_the_folder_after_the_end_of_options(window, env):
    pane = window._active_pane
    _select(pane)
    pane.start_notepad_here()
    got = env.recorded()
    assert got["args"] == ["--", str(window.folder) + os.sep]
    assert got["cwd"] == str(env.home)
    assert got["sid"] != os.getsid(0), "detached"
    _select(pane, "sub dir")
    pane.start_notepad_here()
    assert env.recorded()["args"] == ["--", str(window.folder / "sub dir") + os.sep]


def test_the_menu_bar_entry_starts_it(window, env):
    window._notepad_action.trigger()
    assert env.recorded()["args"] == ["--", str(window.folder) + os.sep]


def test_odd_names_reach_the_program_unchanged(window, env):
    pane = window._active_pane
    _select(pane, *ODD_NAMES, "sub dir")
    _actions(pane._build_context_menu())["open-notepad"][0].trigger()
    args = env.recorded()["args"]
    assert args[0] == "--"
    want = {str(window.folder / n) for n in ODD_NAMES} | {str(window.folder / "sub dir") + os.sep}
    assert set(args[1:]) == want
    assert all(os.path.isabs(a) for a in args[1:])


def test_a_newline_in_a_name_is_one_argument(env):
    path = str(env.tmp / "new\nline.txt")
    NP.launch([path])
    assert env.recorded()["args"] == ["--", path]


def test_the_pane_refuses_a_name_with_a_newline_as_it_does_everywhere(window, env):
    (window.folder / "new\nline.txt").write_text("x")
    pane = window._active_pane
    pane.refresh()
    assert _until(lambda: any(i.name == "new\nline.txt" for i in pane._model._items))
    _select(pane, "new\ufffdline.txt")
    assert "open-notepad" not in _actions(pane._build_context_menu())
    with mock.patch.object(FP.QMessageBox, "warning") as warn:
        pane.open_in_notepad()
    assert warn.call_count == 1 and not env.record.exists()


def test_relative_paths_are_never_passed_on():
    with pytest.raises(ValueError):
        NP.command("/usr/bin/axross-notepad", ["-rf"])
    with pytest.raises(ValueError):
        NP.command("/usr/bin/axross-notepad", [])


def test_the_bundles_loader_variables_are_not_handed_on(env, monkeypatch):
    monkeypatch.setenv("LD_LIBRARY_PATH", "/bundle/_MEI1")
    monkeypatch.setenv("LD_PRELOAD", "/bundle/_MEI1/x.so")
    monkeypatch.delenv("LD_LIBRARY_PATH_ORIG", raising=False)
    monkeypatch.delenv("LD_PRELOAD_ORIG", raising=False)
    NP.launch([str(env.tmp)])
    got = env.recorded()["env"]
    assert "LD_LIBRARY_PATH" not in got and "LD_PRELOAD" not in got, got
    monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/the/users/own")
    NP.launch([str(env.tmp)])
    assert env.recorded()["env"]["LD_LIBRARY_PATH"] == "/the/users/own"


# --- which program -------------------------------------------------------------------------------


@pytest.mark.parametrize("path_entry", ["", ".", "data", "ABSOLUTE-CWD"])
def test_a_planted_program_in_the_browsed_or_current_folder_is_not_run(
        window, env, monkeypatch, path_entry):
    planted = env.tmp / "planted.json"
    _fake(window.folder, planted, "planted")
    monkeypatch.chdir(window.folder if path_entry != "data" else env.tmp)
    entry = str(window.folder) if path_entry == "ABSOLUTE-CWD" else path_entry
    monkeypatch.setenv("PATH", entry + os.pathsep + str(env.bin))
    NP.forget()
    window._active_pane.start_notepad_here()
    assert env.recorded()["tag"] == "fake"
    assert not planted.exists()


def test_a_browsed_folder_that_is_not_on_the_path_is_never_searched(window, env, monkeypatch):
    planted = env.tmp / "planted.json"
    _fake(window.folder, planted, "planted")
    monkeypatch.setenv("PATH", str(env.tmp / "empty"))
    NP.forget()
    with mock.patch.object(FP.QMessageBox, "information") as info:
        window._active_pane.start_notepad_here()
        assert _until(lambda: info.call_count)
    time.sleep(0.3)
    assert not planted.exists() and not env.record.exists()


def test_the_setting_wins_then_the_path_then_the_install_places(env, monkeypatch):
    assert NP.find_notepad() == str(env.bin / "axross-notepad")
    own = _fake(env.tmp / "own", env.record, "own")
    NP.set_configured_path(str(own))
    assert NP.find_notepad() == str(own)
    NP.set_configured_path("relative/axross-notepad")
    with pytest.raises(NP.NotepadMissing) as raised:
        NP.find_notepad()
    assert raised.value.configured == "relative/axross-notepad"
    NP.set_configured_path("")
    monkeypatch.setenv("PATH", str(env.tmp / "empty"))
    cargo = _fake(env.home / ".cargo" / "bin", env.record, "cargo")
    assert NP.find_notepad() == str(cargo)


def test_the_answer_is_kept_until_the_program_is_gone(env):
    first = NP.find_notepad()
    with mock.patch.object(NP, "_search", side_effect=AssertionError("looked again")):
        assert NP.find_notepad() == first
    os.unlink(first)
    with pytest.raises(NP.NotepadMissing):
        NP.find_notepad()


# --- not installed, not startable ----------------------------------------------------------------


def test_not_installed_is_one_dialog_with_the_project_page(window, env, monkeypatch):
    monkeypatch.setenv("PATH", str(env.tmp / "empty"))
    NP.forget()
    pane = window._active_pane
    _select(pane)
    assert "notepad-here" in _actions(pane._build_context_menu())
    with mock.patch.object(FP.QMessageBox, "information") as info:
        pane.start_notepad_here()
        assert _until(lambda: info.call_count)
        _until(lambda: False, timeout=0.2)
    assert info.call_count == 1
    text = info.call_args.args[2]
    assert NP.PROJECT_URL in text and "not installed" in text
    assert "no release to download yet" in text


def test_a_wrong_configured_path_is_named(window, env):
    NP.set_configured_path(str(env.tmp / "nothing-here"))
    with mock.patch.object(FP.QMessageBox, "information") as info:
        window._active_pane.start_notepad_here()
        assert _until(lambda: info.call_count)
    assert "nothing-here" in info.call_args.args[2]


def test_a_program_that_cannot_be_started_is_reported(window, env):
    (env.bin / "axross-notepad").write_text("#!/nowhere/at/all\n")
    with mock.patch.object(FP.QMessageBox, "warning") as warn:
        window._active_pane.start_notepad_here()
        assert _until(lambda: warn.call_count)
    assert "could not be started" in warn.call_args.args[2]


def test_the_gui_thread_never_waits_for_the_search(window, env):
    release = threading.Event()
    threads = []
    real = NP.find_notepad

    def slow(*args, **kwargs):
        threads.append(threading.current_thread())
        release.wait(10)
        return real()

    with mock.patch.object(NP, "find_notepad", slow):
        began = time.monotonic()
        window._active_pane.start_notepad_here()
        window._active_pane._build_context_menu()
        took = time.monotonic() - began
        assert took < 1.0, took
        assert _until(lambda: threads)
        assert threads[0] is not threading.main_thread() and not env.record.exists()
        release.set()
        env.recorded()


def test_the_path_is_set_in_the_settings(window, env):
    from ui.settings_dialog import FilesPage

    page = FilesPage(window)
    assert page.notepad_edit.text() == ""
    before = page._values()
    page.notepad_edit.setText(f"  {env.bin / 'axross-notepad'}  ")
    changed = {k: v for k, v in page._values().items() if before[k] != v}
    assert list(changed) == ["notepad_path"]
    page._store(changed)
    assert NP.configured_path() == str(env.bin / "axross-notepad")
    page.deleteLater()


def test_the_icon_reads_at_16_px_in_light_and_dark():
    from ui import icon_provider as IP
    from ui import notepad_icon  # noqa: F401
    from ui.themes import contrast_ratio

    for tint in (None, "#00ff41"):
        IP.set_tint(tint)
        try:
            image = IP.icon("notepad").pixmap(16, 16).toImage()
        finally:
            IP.set_tint(None)
        for back in ("#ffffff", "#1e1e2e"):
            clear = 0
            for x in range(image.width()):
                for y in range(image.height()):
                    c = image.pixelColor(x, y)
                    if c.alpha() > 200 and contrast_ratio(c.name(), back) >= 3.0:
                        clear += 1
            assert clear >= image.width() * image.height() * 0.2, (tint, back, clear)


# --- Windows: no batch file ------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["wrapper.cmd", "wrapper.BAT", "wrapper.bat.", "wrapper.ps1", "wrapper"])
def test_windows_refuses_a_batch_file_as_the_notepad(env, name):
    program = env.tmp / name
    program.write_text("@echo off\n")
    program.chmod(0o755)
    NP.set_configured_path(str(program))
    with pytest.raises(NP.NotepadMissing) as raised:
        NP.find_notepad(platform="win32")
    assert raised.value.batch and raised.value.configured == str(program)


def test_windows_takes_an_exe_and_other_systems_any_program(env):
    program = _fake(env.tmp / "own", env.record).rename(env.tmp / "own" / "notepad.EXE")
    NP.set_configured_path(str(program))
    assert NP.find_notepad(platform="win32") == str(program)
    assert not NP.refused_on_windows(str(env.tmp / "x.sh"), "linux")


def test_a_batch_file_is_never_started_and_the_refusal_is_said(window, env, monkeypatch):
    script = env.tmp / "wrapper.cmd"
    script.write_text("x")
    script.chmod(0o755)
    NP.set_configured_path(str(script))
    monkeypatch.setattr(sys, "platform", "win32")
    with mock.patch("core.process_launcher.popen") as popen, pytest.raises(NP.NotepadMissing):
        NP.launch([str(env.tmp / "a&calc.txt")])
    popen.assert_not_called()
    monkeypatch.undo()
    from ui import notepad_launch

    with mock.patch.object(FP.QMessageBox, "warning") as warn:
        notepad_launch.explain_missing(window, str(script), batch=True)
    assert "command interpreter" in warn.call_args.args[2]


def test_the_settings_do_not_take_a_batch_file_on_windows(window, env, monkeypatch):
    from ui import settings_dialog as SD

    page = SD.FilesPage(window)
    monkeypatch.setattr(sys, "platform", "win32")
    with mock.patch.object(SD.QMessageBox, "warning") as warn:
        page.notepad_edit.setText("C:\\tools\\np.bat")
        page._store({"notepad_path": "C:\\tools\\np.bat"})
    assert warn.call_count == 1 and "command interpreter" in warn.call_args.args[2]
    assert NP.configured_path() == "" and page.notepad_edit.text() == ""
    page.deleteLater()


# --- what is found and how it ends -----------------------------------------------------------------


def test_a_relative_configured_path_is_refused_even_where_it_exists(env, monkeypatch):
    _fake(env.tmp / "rel", env.record)
    monkeypatch.chdir(env.tmp)
    NP.set_configured_path("rel/axross-notepad")
    assert os.access("rel/axross-notepad", os.X_OK)
    with pytest.raises(NP.NotepadMissing):
        NP.find_notepad()


def test_a_folder_everyone_can_write_to_is_not_searched(env, monkeypatch, caplog):
    open_bin = env.tmp / "open"
    _fake(open_bin, env.record, "planted")
    monkeypatch.setenv("PATH", str(open_bin) + os.pathsep + str(env.bin))
    for mode in (0o777, 0o1777):
        open_bin.chmod(mode)
        NP.forget()
        assert NP.find_notepad() == str(env.bin / "axross-notepad"), oct(mode)
    assert "every user can write" in caplog.text
    open_bin.chmod(0o755)
    NP.forget()
    assert NP.find_notepad() == str(open_bin / "axross-notepad")


def test_the_program_is_reaped_and_a_bad_end_is_logged(env, caplog):
    import logging

    (env.bin / "axross-notepad").write_text("#!/bin/sh\nexit 3\n")
    caplog.set_level(logging.WARNING, logger="core.notepad")
    started = []
    real = NP.process_launcher.popen

    def popen(*args, **kwargs):
        started.append(real(*args, **kwargs))
        return started[-1]

    with mock.patch.object(NP.process_launcher, "popen", popen):
        NP.launch([str(env.tmp)])
    assert _until(lambda: started[0].returncode is not None, 5), "not reaped"
    assert _until(lambda: "ended with status 3" in caplog.text, 5)


def test_cancel_before_the_program_is_found_starts_nothing(window, env):
    from ui import background_task

    release, seen = threading.Event(), threading.Event()
    real = NP.find_notepad

    def slow(*args, **kwargs):
        seen.set()
        release.wait(10)
        return real()

    with mock.patch.object(NP, "find_notepad", slow), \
            mock.patch.object(NP.process_launcher, "popen") as popen:
        window._active_pane.start_notepad_here()
        assert _until(seen.is_set)
        task = background_task.RUNNING[-1]
        task.cancel()
        release.set()
        _until(lambda: False, 0.5)
    popen.assert_not_called()


def test_very_many_files_are_asked_about(window, env, monkeypatch):
    from ui import notepad_launch

    monkeypatch.setattr(notepad_launch, "ASK_ABOVE_FILES", 2)
    pane = window._active_pane
    _select(pane, "plain.txt", "with space.txt", "-rf")
    with mock.patch.object(FP.QMessageBox, "question",
                           return_value=FP.QMessageBox.StandardButton.No) as asked:
        pane.open_in_notepad()
        _until(lambda: False, 0.3)
    assert "3 files" in asked.call_args.args[2] and not env.record.exists()
    with mock.patch.object(FP.QMessageBox, "question",
                           return_value=FP.QMessageBox.StandardButton.Yes):
        pane.open_in_notepad()
        assert len(env.recorded()["args"]) == 4
    _select(pane, "plain.txt", "-rf")
    pane.open_in_notepad()  # (at the limit: no question, _no_modal would fail)
    assert len(env.recorded()["args"]) == 3


def test_a_position_goes_before_the_end_of_options():
    path = "/x/+9"
    assert NP.command("/n", [path], (3, 7)) == ["/n", "+3:7", "--", path]
    assert NP.command("/n", [path], (0, -1)) == ["/n", "+1:1", "--", path]
    assert NP.command("/n", [path]) == ["/n", "--", path]


def test_only_the_plain_local_disk_is_handed_over(window):
    from core.local_fs import LocalFS
    from core.mtp_client import MtpSession

    assert NP.is_own_disk(LocalFS())
    phone = object.__new__(MtpSession)
    assert not NP.is_own_disk(phone)
    pane = window._active_pane
    with mock.patch.object(pane, "_backend", phone):
        assert not pane._notepad_offered()
    assert pane._notepad_offered()


def test_a_spooled_copy_is_temporary_wherever_the_spool_is(tmp_path, monkeypatch):
    from core import read_spool
    from ui import notepad_launch

    monkeypatch.setattr("tempfile.tempdir", str(tmp_path / "elsewhere"))
    copy = tmp_path / "cache" / "axross" / "spool" / (read_spool.spool_name_prefix("open") + "a1b2.txt")
    assert notepad_launch.is_temporary_copy(str(copy), resolve=False)
    assert notepad_launch.is_temporary_copy(str(copy / "a.txt"))
    assert not notepad_launch.is_temporary_copy(str(tmp_path / "cache" / "a.txt"))


@pytest.mark.parametrize("entry", ["open_in_notepad", "start_notepad_here"])
def test_the_pane_never_hands_over_a_temporary_copy(window, env, monkeypatch, entry):
    temp = env.tmp / "temp"
    (temp / "axross-archive-x1" / "d").mkdir(parents=True)
    (temp / "axross-archive-x1" / "a.txt").write_text("x")
    monkeypatch.setattr("tempfile.tempdir", str(temp))
    pane = window._active_pane
    pane.navigate(str(temp / "axross-archive-x1"))
    assert _until(lambda: any(i.name == "a.txt" for i in pane._model_items()))
    _select(pane, *(["a.txt"] if entry == "open_in_notepad" else []))
    with mock.patch.object(NP, "launch") as launch, \
            mock.patch("ui.notepad_launch.QMessageBox.information") as said:
        getattr(pane, entry)()
        assert _until(lambda: said.call_count)
    assert "temporary copy" in said.call_args.args[2] and not launch.called


def test_a_quoted_exe_path_is_taken_and_the_refusal_asks_for_an_exe(env):
    program = _fake(env.tmp / "own", env.record).rename(env.tmp / "own" / "notepad.EXE")
    assert not NP.refused_on_windows(f'"{program}"', "win32")
    NP.set_configured_path(f'  "{program}" ')
    assert NP.configured_path() == str(program)
    assert NP.find_notepad(platform="win32") == str(program)
    # (one saved with its quotes by an older version reads the same)
    from core import open_limits as OL

    OL.write_setting(NP.PATH_SETTING, f'"{program}"')
    assert NP.configured_path() == str(program)
    assert NP.refused_on_windows('"C:\\x\\np.bat"', "win32")
    from ui import notepad_launch

    text = notepad_launch.batch_text("C:\\tools")
    assert "ending in .exe" in text
