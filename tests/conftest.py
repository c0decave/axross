"""Every test run gets a home of its own, before any test module is imported.

Modules take their paths from Path.home() at import time
(core.i18n.SETTINGS_FILE and others), and a test window saves its session on
close. Without this, a run wrote the user's real ~/.config/axross and could
reach the user's keyring. The user site (where PyQt6 may live) is kept for
child processes by pinning PYTHONUSERBASE to where it was.
"""

from __future__ import annotations

import atexit
import os
import shutil
import site
import sys
import tempfile

#: The pytest-xdist worker this process is ("" without -n). A worker inherits
#: the controller's environment, home included: under -n every worker shared
#: one home, and two test files writing bookmarks.json or the profiles at the
#: same time saw each other's entries (tests/test_terminal_bookmarks.py and
#: tests/test_terminal_host_bookmarks.py failed together, never alone). Each
#: worker makes a home of its own; a child process of a test keeps its own.
_WORKER = os.environ.get("PYTEST_XDIST_WORKER", "")

if (not os.environ.get("AXROSS_TEST_HOME")
        or os.environ.get("AXROSS_TEST_HOME_WORKER", "") != _WORKER):
    os.environ.setdefault("PYTHONUSERBASE", site.getuserbase())
    _home = tempfile.mkdtemp(prefix=f"axross-test-home-{_WORKER or 'main'}-")
    atexit.register(shutil.rmtree, _home, ignore_errors=True)
    os.environ["AXROSS_TEST_HOME"] = _home
    os.environ["AXROSS_TEST_HOME_WORKER"] = _WORKER
    os.environ["HOME"] = _home
    for _name, _sub in (
        ("XDG_CONFIG_HOME", ".config"),
        ("XDG_DATA_HOME", ".local/share"),
        ("XDG_CACHE_HOME", ".cache"),
        ("XDG_STATE_HOME", ".local/state"),
    ):
        os.environ[_name] = os.path.join(_home, _sub)
    os.environ["PYTHON_KEYRING_BACKEND"] = "keyring.backends.null.Keyring"

# The GUI-stall watchdog (core.gui_watchdog) is off in tests and in the
# programs they start: a test that wants it starts one itself.
os.environ["AXROSS_GUI_WATCHDOG_SECONDS"] = "0"


# -- a network that accepts every connection --------------------------------
#
# The lab tests decide whether the podman lab is up by connecting to it
# (``socket.create_connection((LAB_HOST, port), timeout=0.5)``). Behind a
# proxy that accepts every connection (a sandbox that relays or holds each
# one until it is allowed), that connect always succeeds: the lab tests
# then ran against a lab that is not there - an SMB login hung on its
# error box and an xdist worker aborted, taking ~5000 tests with it.
# 192.0.2.1 (TEST-NET-1, RFC 5737) can never answer on a real network; if
# a connect to it succeeds, the lab subnet counts as unreachable for the
# run: connections into it are refused, as they would be without the
# proxy. AXROSS_TEST_LAB=1 says the lab is really there all the same.
import ipaddress  # noqa: E402
import socket  # noqa: E402

#: The podman lab's subnet (the addresses the lab tests probe, e.g. tests/test_remote_sweep.py).
LAB_NETWORK = ipaddress.ip_network("10.99.0.0/16")


def _network_accepts_everything() -> bool:
    known = os.environ.get("AXROSS_TEST_ACCEPT_ALL_NET")
    if known in ("0", "1"):
        return known == "1"
    try:
        with socket.create_connection(("192.0.2.1", 9), timeout=0.3):
            found = True
    except OSError:
        found = False
    os.environ["AXROSS_TEST_ACCEPT_ALL_NET"] = "1" if found else "0"  # workers inherit it
    return found


def _in_lab(address) -> bool:
    try:
        return ipaddress.ip_address(str(address[0])) in LAB_NETWORK
    except (ValueError, TypeError, IndexError):
        return False


if os.environ.get("AXROSS_TEST_LAB") != "1" and _network_accepts_everything():
    _create_connection = socket.create_connection
    _socket_connect = socket.socket.connect
    _socket_connect_ex = socket.socket.connect_ex

    def _refuse(address):
        return ConnectionRefusedError(
            111, f"{address[0]}: the lab counts as unreachable - this network accepts "
                 "every connection (set AXROSS_TEST_LAB=1 if the lab is really up)")

    def _lab_aware_create_connection(address, *args, **kwargs):
        if _in_lab(address):
            raise _refuse(address)
        return _create_connection(address, *args, **kwargs)

    def _lab_aware_connect(self, address):
        if _in_lab(address):
            raise _refuse(address)
        return _socket_connect(self, address)

    def _lab_aware_connect_ex(self, address):
        if _in_lab(address):
            return 111
        return _socket_connect_ex(self, address)

    socket.create_connection = _lab_aware_create_connection
    socket.socket.connect = _lab_aware_connect
    socket.socket.connect_ex = _lab_aware_connect_ex


# A build without network (a Linux distribution's buildd, PACKAGING.md "Tests"):
# AXROSS_TEST_OFFLINE=1 refuses every connection that would leave the machine
# at once and resolves no name but localhost - as a buildd's empty network
# namespace does, but without waiting for a timeout - and skips the tests
# marked ``network`` (they need the internet). Loopback, Unix sockets and
# binding stay as they are: the suite's own servers listen on 127.0.0.1.
OFFLINE = os.environ.get("AXROSS_TEST_OFFLINE") == "1"
_LOCAL_NAMES = ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback")


def _offline_allowed(host) -> bool:
    if host is None or host in ("", b""):
        return True
    host = host.decode() if isinstance(host, bytes) else str(host)
    host = host.strip("[]").split("%", 1)[0].lower()
    if host in _LOCAL_NAMES or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


if OFFLINE:
    import errno as _errno

    _off_create_connection = socket.create_connection
    _off_connect = socket.socket.connect
    _off_connect_ex = socket.socket.connect_ex
    _off_getaddrinfo = socket.getaddrinfo

    def _offline_error(host):
        return OSError(_errno.ENETUNREACH, f"{host}: no network in this test run (AXROSS_TEST_OFFLINE=1)")

    def _offline_inet(self, address) -> bool:
        return (self.family in (socket.AF_INET, socket.AF_INET6) and isinstance(address, tuple)
                and not _offline_allowed(address[0]))

    def _offline_create_connection(address, *args, **kwargs):
        if not _offline_allowed(address[0]):
            raise _offline_error(address[0])
        return _off_create_connection(address, *args, **kwargs)

    def _offline_connect(self, address):
        if _offline_inet(self, address):
            raise _offline_error(address[0])
        return _off_connect(self, address)

    def _offline_connect_ex(self, address):
        if _offline_inet(self, address):
            return _errno.ENETUNREACH
        return _off_connect_ex(self, address)

    def _offline_getaddrinfo(host, *args, **kwargs):
        if not _offline_allowed(host):
            try:  # a numeric address needs no resolver: the connect decides
                ipaddress.ip_address(str(host.decode() if isinstance(host, bytes) else host).strip("[]"))
            except ValueError:
                raise socket.gaierror(socket.EAI_NONAME, f"{host}: no name resolution in this test run "
                                                         "(AXROSS_TEST_OFFLINE=1)") from None
        return _off_getaddrinfo(host, *args, **kwargs)

    socket.create_connection = _offline_create_connection
    socket.socket.connect = _offline_connect
    socket.socket.connect_ex = _offline_connect_ex
    socket.getaddrinfo = _offline_getaddrinfo


import pytest  # noqa: E402
import unittest  # noqa: E402
import unittest.case  # noqa: E402


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item):
    """A Markdown window's stress test whose heartbeat froze (tests/markdown_heartbeat.py's Frozen) is run
    once more before it fails: its budget is a few tenths of a second, which a second pytest beside it can
    take now and then - a freeze of the window's own fails both times. And no heartbeat a test stopped saw
    a turn of the GUI thread over the gate (gate_turns: CPU time, whatever the machine's load - it fails in
    every job)."""
    heartbeat = sys.modules.get("tests.markdown_heartbeat")
    mark = len(heartbeat.STOPPED) if heartbeat is not None else 0
    result = None
    try:
        result = yield
    except AssertionError as error:
        heartbeat = sys.modules.get("tests.markdown_heartbeat")
        if heartbeat is None:
            raise
        mark = heartbeat.after_failure(item, error) or mark
    heartbeat = sys.modules.get("tests.markdown_heartbeat")
    if heartbeat is not None:
        heartbeat.gate_turns(item, mark)
    return result


def pytest_configure(config):
    """core.cloud_http pauses before it retries a 429 / 5xx answer (seconds,
    up to the server's Retry-After): every test of a fake cloud service that
    answers errors would wait. Set once for the run, without a fixture;
    tests that look at the pauses patch ``cloud_http._sleep`` themselves."""
    from core import cloud_http

    cloud_http._sleep = lambda _seconds: None
    from tests.markdown_timing import configure

    configure(config)  # (the markers timing and budgets; under -m "not timing" a budget missed is a warning)


#: True when the tree under test is a distribution's: its build switched core.build_config on.
DISTRIBUTION_TREE = False


def _as_our_releases() -> None:
    """A distribution switches ``core.build_config.DISTRIBUTION_BUILD`` on before it builds
    (PACKAGING.md, "Update check") and then runs these tests on that tree. The tests are of the
    program as it is written - the update checks on, pip named for a missing library - so the run
    puts the switch back for this process (41 tests of the documented command failed with it on);
    the tests of the switch set it themselves. The same for the marker files a distribution's package
    installs (/etc/axross/no-update-check, /etc/axross-markdown/no-update-check): the run reads them at a
    path that is never made - the tests of the marker make their own."""
    global DISTRIBUTION_TREE
    from core import build_config, markdown_update, self_update

    DISTRIBUTION_TREE = DISTRIBUTION_TREE or build_config.DISTRIBUTION_BUILD is True
    build_config.DISTRIBUTION_BUILD = False
    for module in (self_update, markdown_update):
        module.DISTRIBUTION_MARKER = os.path.join(_NO_MARKER_DIR, os.path.basename(
            os.path.dirname(module.DISTRIBUTION_MARKER)) + "-no-update-check")


#: A folder of the run's own, never written to: the markers read in it do not exist.
_NO_MARKER_DIR = os.path.join(tempfile.gettempdir(), f"axross-tests-{os.getpid()}-no-marker", "absent")


def pytest_sessionstart(session):
    _as_our_releases()


def pytest_runtest_setup(item):
    """AXROSS_TEST_OFFLINE=1: a test that needs the internet (marker ``network``) is skipped."""
    if OFFLINE and item.get_closest_marker("network") is not None:
        pytest.skip("needs the internet (AXROSS_TEST_OFFLINE=1)")


def pytest_collection_modifyitems(config, items):
    """The Markdown reader's tests that pass or fail by elapsed time only get the marker ``timing``, those
    that assert their content and a duration (budget()) ``budgets`` (tests/markdown_timing.py): ``-m "not
    timing"`` leaves the first out where a slow runner would fail them without a bug, and makes a budget
    missed a warning. Locally the whole suite runs, at full strictness."""
    from tests.markdown_timing import mark

    mark(items)


#: subTest parameter values execnet can send from an xdist worker as they are.
_PLAIN = (str, int, float, bool, type(None))
_original_sub_test = unittest.TestCase.subTest


def _sub_test_with_plain_params(self, msg=unittest.case._subtest_msg_sentinel, **params):
    """unittest's subTest, with every parameter that is not a plain value
    passed as its repr: under ``pytest -n`` the subtest report travels
    through execnet, which refuses an enum or an exception ("DumpError:
    can't serialize") and fails a test that passes in one process."""
    plain = {k: v if isinstance(v, _PLAIN) else repr(v) for k, v in params.items()}
    return _original_sub_test(self, msg, **plain)


unittest.TestCase.subTest = _sub_test_with_plain_params


# -- exceptions that escape into Qt -----------------------------------------
#
# An exception raised in a Python slot or event handler (changeEvent, a
# lambda on a signal) goes to sys.excepthook; with Python's own hook in place
# PyQt6 calls qFatal() and the process aborts. axross installs its own hook
# (main.py), the test run did not: one stray exception - often from a widget
# an earlier test left behind, met by the next app-wide restyle - aborted an
# xdist worker and every test still scheduled on it never ran. Recorded
# here instead, and the test it happened in fails with the traceback.
import traceback  # noqa: E402

_escaped: list[str] = []


def _record_escaped(exc_type, exc, tb) -> None:
    text = "".join(traceback.format_exception(exc_type, exc, tb))
    _escaped.append(text)
    sys.__stderr__.write("exception escaped into Qt:\n" + text)


if sys.excepthook is sys.__excepthook__:
    sys.excepthook = _record_escaped


@pytest.fixture(autouse=True)
def _markdown_collector_settled(request):
    """Before a test of the Markdown window: the windows the tests before it closed are deleted
    (tests/markdown_heartbeat.py's settle_collector) - its turns and gaps are the window's own."""
    if getattr(request.module, "__name__", "").rsplit(".", 1)[-1].startswith("test_markdown"):
        from tests.markdown_heartbeat import settle_collector

        settle_collector()
    yield


@pytest.fixture(autouse=True)
def _fetch_account_armed():
    """main.py arms the Fetch App account in the GUI / Fetch CLI process; tests that open the
    Fetch windows stand for that process (the tests of the un-armed state set it False)."""
    from core.fetch_app import account

    was = account._armed
    account._armed = True
    yield
    account._armed = was


@pytest.fixture(autouse=True)
def _api_keys_forgotten():
    """The LLM API keys the docks kept after a keyring read (ui.api_keys) gone after a test:
    one test's keyring is no later test's."""
    yield
    module = sys.modules.get("ui.api_keys")
    if module is not None:
        module.forget()


@pytest.fixture(autouse=True)
def _background_tasks_dropped():
    """The background tasks a test left running (ui.background_task: a save, a rename, a
    check) dropped after it: their results - a box among them - never reach a later test,
    whose patches are not theirs. A test that needs a result waits for it itself."""
    yield
    module = sys.modules.get("ui.background_task")
    if module is None:
        return
    for task in list(module.RUNNING):
        try:
            task._finish()  # noqa: SLF001 - its result dropped, its note closed
        except RuntimeError:  # (its Qt side gone with the test's application objects)
            if task in module.RUNNING:
                module.RUNNING.remove(task)


@pytest.fixture(autouse=True)
def _markdown_update_checks_stopped():
    """The Markdown reader's update controller (ui.markdown_update_ui.controller(), one a process) stopped
    after a test that started it (ui.markdown_app.build: a first check 5 s later, then hourly): its check ran
    in a later test, with the environment the test had set back - where the network reaches GitHub (the
    distro-native CI) it found the newer release and left "axross-markdown 0.17.5 is available (this is
    0.15.186)" up in a test of its own (run 47069218656)."""
    yield
    from tests.markdown_update_guard import stop_markdown_update_checks

    stop_markdown_update_checks()


@pytest.fixture(autouse=True)
def _save_failure_listeners_reset():
    """The save-failure listeners (core.json_store) back to what they were before the test: every
    MainWindow registers its "Not saved" box there for good (one window a process in the program), so
    a window an earlier test left alive opened that box in a later test that only simulated a full disk
    (test_scripting_bookmark_calls, test_new_features: "the test left a message box up" in the full
    suite, never alone)."""
    module = sys.modules.get("core.json_store")
    before = list(module._SAVE_FAILURE_LISTENERS) if module is not None else []
    yield
    module = sys.modules.get("core.json_store")
    if module is not None:
        module._SAVE_FAILURE_LISTENERS[:] = before


@pytest.fixture(autouse=True)
def _no_message_box_left():
    """A test that ends with a message box still up - shown, modal, never answered - fails here,
    and the box is closed: left open, it was the active modal widget of every later test of the
    same worker (release review 0.15.186, N7-L10: two off_gui tests failed on another test's
    box)."""
    yield
    module = sys.modules.get("PyQt6.QtWidgets")
    if module is None:
        return
    app = module.QApplication.instance()
    if app is None:
        return
    left = []
    try:
        for widget in app.topLevelWidgets():
            if isinstance(widget, module.QMessageBox) and widget.isVisible():
                left.append(f"{widget.windowTitle()!r}: {widget.text()[:120]!r}")
                widget.done(0)
                widget.hide()
    except RuntimeError:  # (deleted with the test's application objects)
        return
    if left:
        pytest.fail("the test left a message box up: " + "; ".join(left), pytrace=False)


@pytest.fixture(autouse=True)
def _markdown_theme_reset():
    """The Markdown reader's page theme (ui.markdown_theme_ui's ThemeHub, one a process) back to "auto"
    after a test, and what it kept in axross's settings gone: one test's View > Theme is no later test's."""
    yield
    module = sys.modules.get("ui.markdown_theme_ui")
    if module is None or not module._HUB:
        return
    import time

    hub = module._HUB[0]
    try:
        hub._timer.stop()
    except RuntimeError:  # (deleted with its application)
        module._HUB.clear()
        return
    hub._pending, hub._theme, hub._applied, hub.clock = None, "auto", float("-inf"), time.monotonic
    try:
        from core import open_limits

        if open_limits.read_setting(module.AXROSS_SETTING) is not None:
            open_limits.write_setting(module.AXROSS_SETTING, "auto")
    except Exception:  # noqa: BLE001 - an unreadable settings file: nothing kept to undo
        pass


@pytest.fixture(autouse=True, scope="module")
def _application_theme_restored():
    """The application's look back to Qt's own after a test module: no style sheet, Fusion (the
    offscreen platform's style) and its standard palette. A main window applies its theme to the whole
    application (MainWindow._apply_theme: app.setStyleSheet / setStyle / setPalette - by design, one
    window a process), and nothing undid it when the window went: the Markdown reader of a later test
    took the dark palette for "auto" and drew links in Dark's colour (release review 1 of 0.15.189:
    test_markdown_md4c_bugs29 and test_markdown_full_bugs29 failed after test_settings_matrix or
    test_open_from_command_line in the same process). Per module, not per test: a module's own window
    (a module-scoped fixture) keeps its theme for all of its tests; this runs after that fixture's end."""
    yield
    module = sys.modules.get("PyQt6.QtWidgets")
    if module is None:
        return
    app = module.QApplication.instance()
    if not isinstance(app, module.QApplication):  # (none, or a QCoreApplication: no look)
        return
    try:
        if app.styleSheet():
            app.setStyleSheet("")
        if app.style().name().lower() != "fusion":
            app.setStyle("Fusion")
        standard = app.style().standardPalette()
        if app.palette() != standard:
            app.setPalette(standard)
    except RuntimeError:  # (deleted with the test's application objects)
        return


@pytest.fixture(autouse=True)
def _no_exception_escaped_into_qt():
    del _escaped[:]
    yield
    if _escaped:
        found = list(_escaped)
        del _escaped[:]
        pytest.fail("an exception escaped into a Qt slot or event handler during this "
                    "test:\n\n" + "\n".join(found), pytrace=False)


@pytest.fixture(autouse=True)
def _temp_directory_unchanged():
    """Fail the test that moves the process-wide temp directory, and put it
    back (see tests/tempdir_guard.py)."""
    import tempfile

    from tests.tempdir_guard import restore_tempdir

    saved = tempfile.tempdir
    yield
    moved = restore_tempdir(saved)
    if moved is not None:
        pytest.fail(
            f"this test moved tempfile.tempdir to {moved!r}; later tests would "
            "write their temp files there",
            pytrace=False,
        )


@pytest.fixture(autouse=True)
def _isolation_env_unchanged():
    """Fail the test that changes HOME, an XDG directory or the keyring
    backend without restoring it, and put it back (tests/env_guard.py)."""
    from tests.env_guard import restore_isolation_env, snapshot_isolation_env

    saved = snapshot_isolation_env()
    yield
    changed = restore_isolation_env(saved)
    if changed:
        pytest.fail(
            f"this test left {sorted(changed)} changed; later tests would leave "
            "the run's private home",
            pytrace=False,
        )


@pytest.fixture(autouse=True)
def _axross_runtime_env_restored():
    """Take back what axross set for itself during the test (the audio
    backend, the CA bundle, no GPU probing - tests/env_guard.py)."""
    from tests.env_guard import restore_runtime_env, snapshot_runtime_env

    saved = snapshot_runtime_env()
    yield
    restore_runtime_env(saved)


def _icon_state(module) -> tuple:
    return (module._monochrome, module._tint, module._backdrop, dict(module._ICON_COLORS))


@pytest.fixture(autouse=True)
def _icon_provider_restored():
    """Put ui.icon_provider's process-wide look back after the test:
    monochrome, the theme's tint and backdrop and the icon colours. A test
    that applied a theme or a setting left them set, and a later test's
    icons were drawn in them - test_window_icons' monochrome switch then
    changed nothing and failed, depending on which tests ran before it.
    The module is not imported here (a test without Qt never loads it)."""
    module = sys.modules.get("ui.icon_provider")
    saved = _icon_state(module) if module is not None else None
    yield
    module = sys.modules.get("ui.icon_provider")
    if module is None:
        return
    if saved is None:  # loaded during the test: back to the module's defaults
        saved = (False, None, None, None)
    if _icon_state(module)[:3] == saved[:3] and (
            saved[3] is None or _icon_state(module)[3] == saved[3]):
        return
    if saved[3] is not None:
        module._ICON_COLORS.clear()
        module._ICON_COLORS.update(saved[3])
    module._monochrome, module._tint, module._backdrop = saved[:3]
    module._render_icon.cache_clear()


@pytest.fixture(autouse=True)
def _shared_audio_settings_restored():
    """Put axross's audio settings back after the test: the run's home's
    ~/.config/axross/audio.json and core.audio_route's copy of it. They
    outlive a test: the Media Player's equalizer row saves its bands there
    and every later panel takes them, so a band one test moved re-tuned a
    later test's track (tests/test_media_player_controls.py's restored
    position read a ramp 6% high - "2.655 s for 2.5 s" - after the
    equalizer-slider test, in 5 of 8 runs)."""
    path = os.path.join(os.environ["AXROSS_TEST_HOME"], ".config", "axross", "audio.json")
    try:
        with open(path, "rb") as fh:
            before = fh.read()
    except FileNotFoundError:
        before = None
    yield
    try:
        with open(path, "rb") as fh:
            after = fh.read()
    except FileNotFoundError:
        after = None
    if after != before:
        if before is None:
            os.unlink(path)
        else:
            with open(path, "wb") as fh:
                fh.write(before)
            os.chmod(path, 0o600)
    route = sys.modules.get("core.audio_route")
    if route is not None:
        route.forget()  # its copy is read from the file again


@pytest.fixture(autouse=True)
def _no_held_mouse_buttons():
    """Release any mouse button a test left held (tests/qt_modifier_guard.py):
    under the offscreen platform QTest.mouseDClick leaves it held, and the
    docks are not fitted while a button is down."""
    yield
    import sys

    if "PyQt6.QtWidgets" not in sys.modules:
        return
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QApplication

    app = QApplication.instance()
    # a QCoreApplication (a test of core code made one) has no mouse or keyboard
    if not isinstance(app, QApplication) or app.mouseButtons() == Qt.MouseButton.NoButton:
        return
    from tests.qt_modifier_guard import release_held_mouse_buttons

    held = release_held_mouse_buttons(app)
    if app.mouseButtons() != Qt.MouseButton.NoButton:
        pytest.fail(
            f"this test left {held} held and releasing it did not take; "
            "later tests would see it pressed",
            pytrace=False,
        )


@pytest.fixture(autouse=True)
def _no_held_modifier_keys():
    """Release any keyboard modifier a test left held.

    QApplication keeps the last key event's modifiers process-wide; a
    leaked Shift turned every later selectRow() into a Shift-range
    selection that selected nothing (see tests/qt_modifier_guard.py).
    Under the offscreen platform every QTest event with a modifier
    leaves it held, so a held modifier is not the test's fault - only a
    release that does not take is an error.
    """
    yield
    import sys

    if "PyQt6.QtWidgets" not in sys.modules:
        return
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QApplication

    app = QApplication.instance()
    # a QCoreApplication (a test of core code made one) has no mouse or keyboard
    if not isinstance(app, QApplication) or app.keyboardModifiers() == Qt.KeyboardModifier.NoModifier:
        return
    from tests.qt_modifier_guard import release_held_modifiers

    held = release_held_modifiers(app)
    if app.keyboardModifiers() != Qt.KeyboardModifier.NoModifier:
        pytest.fail(
            f"this test left {held} held and releasing it did not take; "
            "later tests would see it pressed",
            pytrace=False,
        )


# --------------------------------------------------------------------------
# Reports with undecodable names reach the xdist controller
# --------------------------------------------------------------------------
# A test about a non-UTF-8 name (a surrogate such as "\udce9") logs that
# name; its captured log travels in the report, and execnet cannot encode a
# surrogate: the worker died with UnicodeEncodeError and every test still
# scheduled on it was silently dropped (about 500 in one run). The report is
# made serialisable here, with surrogates shown as \udcXX escapes.


def _plain_report_value(value):
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return value.encode("utf-8", "backslashreplace").decode("utf-8")
        return value
    if isinstance(value, dict):
        return {_plain_report_value(k): _plain_report_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(_plain_report_value(v) for v in value)
    return value


@pytest.hookimpl(hookwrapper=True)
def pytest_report_to_serializable(report):
    outcome = yield
    data = outcome.get_result()
    if data is not None:
        outcome.force_result(_plain_report_value(data))


# -- the credentials fence (core.import_guard) -------------------------------
@pytest.fixture(autouse=True)
def _no_import_fence_left_behind():
    """A test that runs ``main`` / the MCP entry in this process installs the import fence of
    the script and MCP processes; it must not fence the tests after it."""
    yield
    guard = sys.modules.get("core.import_guard")
    if guard is not None and guard.installed():
        guard.uninstall()


# -- Watermark Spy: its one online check never runs for real in a test -------
class RealFetchInTest(AssertionError):
    """A test reached the real download of the C2PA trust lists."""


def _refuse_real_fetch(*_a, **_k):
    raise RealFetchInTest("no test may contact verify.contentauthenticity.org: replace "
                          "core.watermark.online.fetch or ._fetch in the test")


@pytest.fixture(autouse=True, scope="session")
def _no_real_trust_list_fetch():
    """``core.watermark.online._fetch`` (the download) replaced for the whole run; a test's own
    monkeypatch puts its stand-in over this and restores this, not the download, so a job thread
    that outlives its test meets the guard too. Yields the real function."""
    try:
        from core.watermark import online
    except ImportError:  # a tree without Watermark Spy (a standalone export)
        yield None
        return
    real, online._fetch = online._fetch, _refuse_real_fetch
    yield real  # not put back: a late thread must not find the download again


@pytest.fixture
def real_fetch_code(monkeypatch, _no_real_trust_list_fetch):
    """The real ``_fetch`` for a test of its own checks, with urllib unable to open anything."""
    import urllib.request

    from core.watermark import online

    monkeypatch.setattr(online, "_fetch", _no_real_trust_list_fetch)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", _refuse_real_fetch)


@pytest.fixture(autouse=True)
def _background_gate_reset():
    """The gate for background connections (core.background_app, one a process) new for each test: a
    window's asker, a question left unanswered and "said once" do not reach the next test."""
    yield
    module = sys.modules.get("core.background_app")
    if module is not None:
        module.reset()
    module = sys.modules.get("core.markdown_update")
    if module is not None:
        module.reset_background_gate()
