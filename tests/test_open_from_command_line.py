"""``axross PATH ...`` and ``axross --profile=NAME -- PATH``: a path given
on the command line is shown in a pane (axross-files-matrix's "Open in
axross" starts axross so). The path is taken literally - ``--`` ends the
options, a name starting with '-' is a path, nothing is expanded - and
nothing is connected for a name that is no saved profile.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def _parser():
    import main

    return main.build_parser()


def test_paths_are_literal_and_double_dash_ends_the_options():
    args = _parser().parse_args(["--", "-x", "--help", "~/a*"])
    assert args.paths == ["-x", "--help", "~/a*"]
    args = _parser().parse_args(["--profile=-box", "--", "/srv/a b"])
    assert args.profile == "-box"
    assert args.paths == ["/srv/a b"]
    assert _parser().parse_args([]).paths == []


def test_paths_with_a_mode_that_opens_no_window_are_refused():
    import main

    for argv in (["--mcp-server", "/x"], ["--mcp-list-tools", "--profile=p"]):
        args = _parser().parse_args(argv)
        assert main.command_line_targets_problem(args)
    assert main.command_line_targets_problem(_parser().parse_args(["--profile= "]))
    assert main.command_line_targets_problem(_parser().parse_args(["/x"])) is None
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    out = subprocess.run([sys.executable, "-m", "axross", "--mcp-server", "--", "/x"],
                         cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode == 2
    assert "PATH" in out.stderr


def test_help_names_the_path_and_the_profile():
    # (axross-files-matrix probes for this before it offers "Open in axross")
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    out = subprocess.run([sys.executable, "-m", "axross", "--help"], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0
    assert "--profile" in out.stdout and "PATH" in out.stdout


pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QEvent  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

APP = QApplication.instance() or QApplication([])


def _pump(until, seconds: float = 10.0) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        APP.processEvents()
        if until():
            return True
        time.sleep(0.01)
    return False


@pytest.fixture
def window(monkeypatch):
    from ui import main_window as MW
    from ui.main_window import MainWindow

    # (a screen as wide as the panes need: the small screen has its own test)
    monkeypatch.setattr(MW, "COMMAND_LINE_PANE_WIDTH", 1, raising=False)
    win = MainWindow()
    win._reconnect_timer.stop()
    yield win
    win.close()
    win.deleteLater()
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def test_a_local_path_is_shown_selected_in_its_folder(window, tmp_path):
    folder = tmp_path / "data"
    folder.mkdir()
    (folder / "-x.txt").write_text("x")
    (folder / "other.txt").write_text("y")
    panes = window.open_from_command_line([str(folder / "-x.txt")])
    assert len(panes) == 1
    pane = panes[0]
    assert _pump(lambda: pane._current_path == str(folder) and str(folder / "-x.txt") in pane.selected_items())
    assert window._active_pane is pane


def test_several_paths_open_several_panes(window, tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    panes = window.open_from_command_line([str(tmp_path / "a"), str(tmp_path / "b")])
    assert _pump(lambda: len(panes) == 2) and panes[0] is not panes[1]  # (one per event-loop pass)
    assert _pump(lambda: panes[1]._current_path == str(tmp_path) and str(tmp_path / "b") in panes[1].selected_items())


def test_a_profile_that_is_not_saved_connects_nothing(window, monkeypatch):
    called = []
    monkeypatch.setattr(window, "_quick_connect_profile", lambda *a, **k: called.append(a))
    assert window.open_from_command_line(["/srv/x"], "no-such-profile") == []
    assert called == []
    assert "no-such-profile" in window.statusBar().currentMessage()


def test_a_saved_profile_connects_and_shows_the_remote_path(window, monkeypatch):
    from core.profiles import ConnectionProfile

    profile = ConnectionProfile(name="box", protocol="sftp", host="localhost")
    monkeypatch.setattr(window._profile_manager, "get", lambda name: profile if name == "box" else None)
    monkeypatch.setattr(window._profile_manager, "peek", lambda name: profile if name == "box" else None)
    calls = []
    monkeypatch.setattr(window, "_quick_connect_profile",
                        lambda prof, **k: calls.append((prof, k)))
    window.open_from_command_line(["/srv/data/report.pdf"], "box")
    assert _pump(lambda: calls) and len(calls) == 1 and calls[0][0] is profile  # (read on a worker)
    revealed = []

    class Pane:
        class backend:  # noqa: N801 - a stand-in for a remote backend
            @staticmethod
            def parent(path):
                return path.rsplit("/", 1)[0] or "/"

        def reveal_path(self, path):
            revealed.append(path)

        def navigate_async(self, path):
            revealed.append(("nav", path))

    calls[0][1]["post_connect"](Pane())
    assert revealed == ["/srv/data/report.pdf"]


def test_the_connection_manager_opens_from_the_command_line(window, monkeypatch):
    # (axross-files-matrix offers it for a system that needs unlocking)
    from core.profiles import ConnectionProfile

    args = _parser().parse_args(["--connection-manager=box"])
    assert args.connection_manager == "box"
    assert _parser().parse_args(["--connection-manager"]).connection_manager == ""
    assert _parser().parse_args([]).connection_manager is None
    import main

    assert main.command_line_targets_problem(
        _parser().parse_args(["--mcp-server", "--connection-manager"]))
    profile = ConnectionProfile(name="box", protocol="sftp", host="localhost")
    monkeypatch.setattr(window._profile_manager, "get", lambda name: profile if name == "box" else None)
    monkeypatch.setattr(window._profile_manager, "peek", lambda name: profile if name == "box" else None)
    shown = []
    monkeypatch.setattr(window, "_on_connect", lambda *a, profile=None: shown.append(profile))
    assert window.open_connection_manager("box") is True
    assert _pump(lambda: shown == [profile])  # (once the keyring answered, on a worker)
    assert window.open_connection_manager("") is True
    assert shown[-1] is None
    assert window.open_connection_manager("nope") is False
    assert shown[-1] is None
    assert "nope" in window.statusBar().currentMessage()


def test_help_names_the_connection_manager():
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    out = subprocess.run([sys.executable, "-m", "axross", "--help"], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=60)
    assert "--connection-manager" in out.stdout


def test_axross_mcp_set_with_a_path_is_refused():
    import main

    args = _parser().parse_args(["/x"])
    assert main.command_line_targets_problem(args, {"AXROSS_MCP": "1"})
    assert "AXROSS_MCP" in main.command_line_targets_problem(args, {"AXROSS_MCP": "yes"})
    assert main.command_line_targets_problem(args, {"AXROSS_MCP": "0"}) is None


def test_a_missing_profile_or_path_ends_with_exit_code_two(tmp_path):
    # (the matrix's "Open in axross" learns from the exit code that it failed)
    env = dict(os.environ, PYTHONPATH=str(ROOT), HOME=str(tmp_path), QT_QPA_PLATFORM="offscreen", AXROSS_LANG="en")
    env.pop("AXROSS_MCP", None)
    out = subprocess.run([sys.executable, "-m", "axross", "--profile=nope", "--", "/srv/x"],
                         cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode == 2 and "no saved connection named 'nope'" in out.stderr
    out = subprocess.run([sys.executable, "-m", "axross", "--", str(tmp_path / "gone.txt")],
                         cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode == 2 and "no such file or folder" in out.stderr
    out = subprocess.run([sys.executable, "-m", "axross", "--connection-manager=nope"],
                         cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode == 2


def test_sad_a_path_that_does_not_answer_never_holds_the_start(monkeypatch):
    import main

    real = os.path.lexists

    def hung(path):
        if "dead-mount" in str(path):
            time.sleep(5)
        return real(path)

    monkeypatch.setattr(os.path, "lexists", hung)
    args = main.build_parser().parse_args(["/dead-mount/x"])
    t0 = time.monotonic()
    assert main.command_line_targets_missing(args) is None
    assert time.monotonic() - t0 < 2.5, "looked at for a second at most"


def test_sad_many_paths_that_do_not_answer_share_one_second(monkeypatch):
    import main

    real = os.path.lexists

    def hung(path):
        if "dead-mount" in str(path):
            time.sleep(5)
        return real(path)

    monkeypatch.setattr(os.path, "lexists", hung)
    args = main.build_parser().parse_args([f"/dead-mount/x{k}" for k in range(20)])
    t0 = time.monotonic()
    assert main.command_line_targets_missing(args) is None
    assert time.monotonic() - t0 < 2.5, "twenty paths looked at together, within a second"
    # and a missing one among hung ones is still said
    args = main.build_parser().parse_args(["/dead-mount/a", "/no/such/thing-at-all"])
    said = main.command_line_targets_missing(args)
    assert said is not None and "thing-at-all" in said


def test_sad_a_missing_path_is_said_with_its_control_characters_escaped():
    import main

    args = main.build_parser().parse_args(["/no/such\x1b[2Jthing"])
    said = main.command_line_targets_missing(args)
    assert said is not None and "\x1b" not in said and "\\x1b" in said


# -- release review 0.15.186: H1 (Qt's own options), H2 (many paths), L16 --------------------


#: main() with the smoke hook telling what Qt made of the command line.
_QT_DRIVER = r"""
import sys
import main

real = main._arm_gui_smoke


def arm(app, ms):
    print("direction=" + ("rtl" if app.isRightToLeft() else "ltr"),
          "evil=" + str("background: red" in app.styleSheet()), "platform=" + app.platformName(),
          flush=True)
    real(app, ms)


main._arm_gui_smoke = arm
sys.argv = ["axross", "--"] + sys.argv[1:]
raise SystemExit(main.main())
"""


def _smoke_env(tmp_path):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("AXROSS_")}
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
               XDG_DATA_HOME=str(home / "share"), XDG_STATE_HOME=str(home / "state"),
               QT_QPA_PLATFORM="offscreen", PYTHONPATH=str(ROOT), AXROSS_SMOKE_GUI_MS="50",
               PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring")
    return env


def test_sad_qt_options_after_double_dash_are_paths_qt_never_acts_on(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "evil.qss").write_text("QWidget { background: red; }")
    for name in ("-reverse", "-stylesheet=evil.qss", "-platform", "minimal"):
        (work / name).write_text("")  # files named so: the existence check passes
    out = subprocess.run([sys.executable, "-c", _QT_DRIVER, "-reverse", "-stylesheet=evil.qss",
                          "-platform", "minimal"], cwd=work, env=_smoke_env(tmp_path),
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-2000:]
    assert "direction=ltr" in out.stdout, out.stdout
    assert "evil=False" in out.stdout, out.stdout
    assert "platform=offscreen" in out.stdout, out.stdout


def test_happy_qt_is_given_the_program_name_only():
    import main

    assert main.qt_argv(["/usr/bin/axross", "--", "-platformpluginpath", "/tmp/x"]) == ["/usr/bin/axross"]
    assert main.qt_argv([]) == ["axross"]


def test_sad_a_tool_window_gives_qt_no_option_either(monkeypatch):
    # (ui.standalone_app: the Markdown, Media Player, amp windows of their own)
    import ui.standalone_app as SA

    seen = []

    class Stop(Exception):
        pass

    class FakeApp:
        def __init__(self, argv):
            seen.append(list(argv))
            raise Stop

    import PyQt6.QtWidgets as W

    monkeypatch.setattr(W, "QApplication", FakeApp)
    monkeypatch.setattr(SA, "bundle_check", lambda argv: None)
    monkeypatch.setattr(SA, "prepare_process", lambda **k: None)
    monkeypatch.setattr(SA, "install_excepthook", lambda title: None)
    with pytest.raises(Stop):
        SA.run("axross-markdown", "Markdown", "markdown", lambda app, args: None,
               ["axross-markdown", "-stylesheet=x.qss", "-platform", "minimal", "notes.md"])
    assert seen == [["axross-markdown"]]


def test_sad_thousands_of_paths_on_a_hung_mount_answer_within_the_budget(monkeypatch):
    import threading

    import main

    real = os.path.lexists

    def hung(path):
        if str(path).startswith("/hung/"):
            time.sleep(5)
        return real(path)

    monkeypatch.setattr(os.path, "lexists", hung)
    before = threading.active_count()
    paths = [f"/hung/f{k}" for k in range(900)] + ["/no/such/thing-at-all"]
    args = main.build_parser().parse_args(["--", *paths])
    t0 = time.monotonic()
    main.command_line_targets_missing(args)  # (the last one unknown or said: either is fine)
    assert time.monotonic() - t0 < 2.5
    assert threading.active_count() - before <= getattr(main, "PATH_CHECK_THREADS", 16)  # (900 before)
    # many that answer: all looked at, quickly, by the few workers
    there = main._lexists_within(["/"] * 900 + ["/no/such/thing-at-all"], 1.0)
    assert there[:900] == [True] * 900 and there[900] is False


def test_sad_a_path_check_whose_threads_cannot_start_does_not_raise(monkeypatch):
    import threading

    import main

    def refuse(self):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", refuse)
    assert main._lexists_within(["/etc", "/x"], 0.2) == [None, None]


def test_sad_more_paths_than_the_command_line_takes_end_with_exit_code_two(tmp_path):
    import main

    many = [f"/p{k}" for k in range(main.MAX_COMMAND_LINE_PATHS + 1)]
    said = main.command_line_targets_problem(main.build_parser().parse_args(["--", *many]))
    assert said is not None and "name their folder" in said
    assert main.command_line_targets_problem(
        main.build_parser().parse_args(["--", *many[:main.MAX_COMMAND_LINE_PATHS]])) is None
    env = dict(_smoke_env(tmp_path), AXROSS_LANG="en")
    out = subprocess.run([sys.executable, "-m", "axross", "--", *[f"/hung/f{k}" for k in range(5000)]],
                         cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 2, out.stderr[-2000:]
    assert "Traceback" not in out.stderr and "name their folder" in out.stderr


def test_happy_many_paths_of_one_folder_open_one_pane_with_all_selected(window, tmp_path):
    from ui import main_window as MW

    folder = tmp_path / "many"
    folder.mkdir()
    names = [f"f{k:03}" for k in range(50)]
    for name in names:
        (folder / name).write_text("x")
    heart = HB_heartbeat()
    panes = window.open_from_command_line([str(folder / n) for n in names])
    assert _pump(lambda: len(panes) == 1 and len(panes[0].selected_items()) == 50)
    _turn, gap = heart.stop()
    assert gap < 1.5, f"the window did not answer for {gap:.1f} s"
    groups, left = MW.command_line_groups([f"/d{k}/x" for k in range(12)])
    assert len(groups) == MW.COMMAND_LINE_PANES and left == 12 - MW.COMMAND_LINE_PANES


def test_happy_the_panes_of_many_paths_come_one_per_event_loop_pass(window, tmp_path):
    from ui import main_window as MW

    folders = []
    for k in range(MW.COMMAND_LINE_PANES):
        (tmp_path / f"d{k}").mkdir()
        (tmp_path / f"d{k}" / "x").write_text("x")
        folders.append(str(tmp_path / f"d{k}" / "x"))
    heart = HB_heartbeat()
    panes = window.open_from_command_line(folders)
    assert len(panes) == 1  # the first at once, the others on later passes
    assert _pump(lambda: len(panes) == MW.COMMAND_LINE_PANES)
    _turn, gap = heart.stop()
    assert gap < 1.5, f"the window did not answer for {gap:.1f} s"


def test_sad_more_folders_than_panes_are_said_not_dropped_silently(window, tmp_path):
    from ui import main_window as MW

    paths = []
    for k in range(MW.COMMAND_LINE_PANES + 3):
        (tmp_path / f"d{k}").mkdir()
        (tmp_path / f"d{k}" / "x").write_text("x")
        paths.append(str(tmp_path / f"d{k}" / "x"))
    panes = window.open_from_command_line(paths)
    assert "3 paths in other folders were not opened" in window.statusBar().currentMessage()
    assert _pump(lambda: len(panes) == MW.COMMAND_LINE_PANES)


def test_sad_the_first_path_gets_a_pane_of_its_own(window, tmp_path):
    # (L16: it reused the restored active pane and took it to another folder)
    from core.local_fs import LocalFS

    restored = window._active_pane
    assert restored is not None and isinstance(restored.backend, LocalFS)
    shown_before = restored._current_path
    (tmp_path / "a.txt").write_text("x")
    panes = window.open_from_command_line([str(tmp_path / "a.txt")])
    assert panes[0] is not restored
    assert restored._current_path == shown_before


def HB_heartbeat():
    from tests import markdown_heartbeat as HB

    return HB.Heartbeat()


def test_sad_the_profiles_of_the_command_line_read_their_secrets_off_the_gui_thread(window, monkeypatch):
    # (L15: --profile / --connection-manager read the keyring on the GUI
    # thread at the start - a locked keyring is the "needs unlocking" case)
    import threading

    from core.profiles import ConnectionProfile

    profile = ConnectionProfile(name="box", protocol="sftp", host="localhost")
    threads = []

    def get(name):
        threads.append(threading.current_thread() is threading.main_thread())
        return profile if name == "box" else None

    monkeypatch.setattr(window._profile_manager, "get", get)
    monkeypatch.setattr(window._profile_manager, "peek", lambda name: profile if name == "box" else None)
    monkeypatch.setattr(window, "_on_connect", lambda *a, profile=None: None)
    monkeypatch.setattr(window, "_quick_connect_profile", lambda prof, **k: None)
    assert window.open_connection_manager("box") is True
    window.open_from_command_line(["/srv/x"], "box")
    assert _pump(lambda: len(threads) == 2)
    assert threads == [False, False], "the keyring was read on the GUI thread"
    assert window.open_connection_manager("nope") is False
    assert threads == [False, False]  # (no secret read for a name that is no profile)


def test_sad_a_keyring_that_does_not_answer_holds_no_input_and_can_be_cancelled(window, monkeypatch):
    # (N-H3: --profile / --connection-manager held every key and click for as long as
    # the keyring took - a locked one whose unlock prompt is ignored: for ever)
    import threading

    from PyQt6.QtWidgets import QPushButton

    from core.profiles import ConnectionProfile
    from ui import background_task as BT

    profile = ConnectionProfile(name="box", protocol="sftp", host="localhost")
    release = threading.Event()
    monkeypatch.setattr(window._profile_manager, "peek", lambda name: profile if name == "box" else None)
    monkeypatch.setattr(window._profile_manager, "get",
                        lambda name: (release.wait(30), profile)[1])
    connected = []
    monkeypatch.setattr(window, "_quick_connect_profile", lambda prof, **k: connected.append(prof))
    earlier = set(map(id, BT.RUNNING))
    began = time.monotonic()
    window.open_from_command_line(["/srv/x"], "box")
    assert time.monotonic() - began < 0.3, "the call waited for the keyring"
    task = next(t for t in BT.RUNNING if "box" in t.text and id(t) not in earlier)
    assert _pump(lambda: task.dialog is not None and task.dialog.isVisible(), 3), "no busy note"
    task.dialog.findChild(QPushButton).click()  # Cancel
    release.set()  # the keyring answers late: dropped
    _pump(lambda: False, 0.5)
    assert task.cancelled and connected == []


def test_sad_the_command_line_adds_no_more_panes_than_fit_the_screen(window, tmp_path, monkeypatch):
    # (H2 rest: 8 paths in other folders gave 9 panes and a 2218 px window on an 800 px screen)
    from ui import main_window as MW

    monkeypatch.setattr(MW, "COMMAND_LINE_PANE_WIDTH", 300, raising=False)
    width = (window.screen() or APP.primaryScreen()).availableGeometry().width()
    before = len(window._panes)
    paths = []
    for k in range(8):
        (tmp_path / f"d{k}").mkdir()
        (tmp_path / f"d{k}" / "x").write_text("x")
        paths.append(str(tmp_path / f"d{k}" / "x"))
    panes = window.open_from_command_line(paths)
    _pump(lambda: False, 1.0)
    room = max(1, min(MW.COMMAND_LINE_PANES, width // 300 - before))
    assert len(panes) == room
    assert len(window._panes) <= max(before + 1, width // 300)
    assert "not opened" in window.statusBar().currentMessage()
