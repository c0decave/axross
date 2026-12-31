"""Fetch app in the window: the dialog, Analyse App in the file pane's menu, and the rule
that the window never freezes - every wait (the index, the download, the signature
check, the analysis of a hostile file) is off the GUI thread or in a killable child, and
a 20 ms heartbeat holds the window to it (as tests/test_logcat_search_freeze.py)."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtCore import QItemSelectionModel, QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from core.fetch_app import service, settings, worker  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.apk_signing import make_signer  # noqa: E402
from tests.menu_walk import all_actions  # noqa: E402
from tests.settings_testkit import app as APP  # noqa: E402,F401
from tests.settings_testkit import isolate  # noqa: E402
from tests.test_fetch_app_fdroid import REPO_URL, Repo  # noqa: E402
from ui import fetch_app_dialog as D  # noqa: E402
from ui import fetch_app_report as RP  # noqa: E402

QAPP = QApplication.instance() or QApplication([])


def pump(seconds: float = 0.05) -> None:
    end = time.time() + seconds
    while time.time() < end:
        QAPP.processEvents()
        time.sleep(0.005)


def wait_for(cond, seconds: float = 15.0) -> None:
    end = time.time() + seconds
    while time.time() < end:
        QAPP.processEvents()
        if cond():
            return
        time.sleep(0.005)
    raise AssertionError("condition not reached")


class Heartbeat:
    """The longest gap between two ticks of a 20 ms timer on the GUI thread."""

    def __init__(self) -> None:
        self.last = time.monotonic()
        self.longest = 0.0
        self.timer = QTimer()
        self.timer.setInterval(20)
        self.timer.timeout.connect(self.tick)

    def tick(self) -> None:
        now = time.monotonic()
        self.longest = max(self.longest, now - self.last)
        self.last = now

    def __enter__(self):
        self.last = time.monotonic()
        self.timer.start()
        return self

    def __exit__(self, *exc):
        self.timer.stop()


@pytest.fixture(scope="module")
def dev():
    return make_signer("gui developer")


@pytest.fixture()
def home(tmp_path, monkeypatch):
    stores = isolate(tmp_path, monkeypatch)
    monkeypatch.setattr(settings, "CONFIG_DIR", settings._DEFAULT_CONFIG_DIR)
    yield stores
    stores.close_windows()
    stores.restore()


@pytest.fixture()
def repo(dev):
    return Repo(dev)


def _dialog(home, opener, tmp_path, repo=None):
    dialog = D.FetchAppDialog(opener=opener, cache_root=tmp_path / "cache")
    dialog.dest.setText(str(tmp_path / "out"))
    if repo is not None:
        dialog.settings.repos.append(repo.repo)
        dialog.repo.addItem("test", repo.repo.url)
        dialog.repo.setCurrentIndex(dialog.repo.count() - 1)
    dialog.show()
    return dialog


# -- Fetch App… from F-Droid ------------------------------------------------------------------------


def test_happy_search_choose_a_version_download_and_analyse_without_touching_the_gui_thread(home, tmp_path, repo):
    opener = repo.publish()
    dialog = _dialog(home, opener, tmp_path, repo)
    dialog.analyse_after.setChecked(True)
    dialog.query.setText("org.example.one")
    with Heartbeat() as beat:
        dialog.search()
        wait_for(lambda: dialog.apps.count() == 1)
        wait_for(lambda: dialog.versions.count() == 2 and not dialog._busy)
        assert dialog.download_button.isEnabled()
        dialog.download()
        wait_for(lambda: dialog.last_folder is not None, 30)
    assert beat.longest < 0.5, f"the window stood still for {beat.longest:.2f} s"
    folder = dialog.last_folder
    assert (folder / "base.apk").is_file() and (folder / "info.json").is_file()
    assert (folder / "analysis.json").is_file() and (folder / "analysis.md").is_file()
    assert json.loads((folder / "analysis.json").read_text())["kind"] == "apk"
    assert "signed index" in dialog.status.text() and "APK signature" in dialog.status.text()
    dialog.close()


def test_happy_releases_of_a_github_project_are_listed_and_downloaded(home, tmp_path, dev, monkeypatch):

    data = F.make_apk(dev, schemes=(1, 2, 3), package="org.demo.app", version_name="1.0", version_code=1)
    url = "https://github.com/owner/proj/releases/download/v1/app-release.apk"
    api = "https://api.github.com/repos/owner/proj/releases?per_page=30"
    release = [{"tag_name": "v1", "name": "v1", "draft": False, "assets": [
        {"name": "app-release.apk", "size": len(data), "browser_download_url": url,
         "digest": "sha256:" + hashlib.sha256(data).hexdigest()}]}]
    opener = F.FakeOpener({api: json.dumps(release).encode(), url: data})
    dialog = _dialog(home, opener, tmp_path)
    dialog.source.setCurrentIndex(D.SOURCE_RELEASES)
    assert not dialog.repo.isVisible()
    dialog.query.setText("https://github.com/owner/proj")
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 1 and not dialog._busy)
    asked = []

    def yes(*a, **k):
        asked.append(a[2])
        return QMessageBox.StandardButton.Yes

    monkeypatch.setattr(QMessageBox, "warning", yes)
    dialog.download()
    wait_for(lambda: dialog.last_folder is not None, 30)
    # the first use of a signer is shown with its fingerprint and confirmed, not silent
    assert asked and hashlib.sha256(dev.certificate).hexdigest().upper() in asked[0]
    assert json.loads((dialog.last_folder / "info.json").read_text())["store"] == "github"
    assert "first use: you accepted this signer" in dialog.status.text()
    dialog.close()


def test_sad_a_failed_verification_is_said_in_the_window_and_keeps_no_file(home, tmp_path, repo):
    opener = repo.publish()
    data = bytearray(opener.routes[f"{REPO_URL}/org.example.one_2.apk"])
    data[300] ^= 1
    opener.routes[f"{REPO_URL}/org.example.one_2.apk"] = bytes(data)
    dialog = _dialog(home, opener, tmp_path, repo)
    dialog.query.setText("org.example.one")
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 2 and not dialog._busy)
    dialog.download()
    wait_for(lambda: not dialog._busy and "Failed" in dialog.status.text(), 30)
    assert "SHA-256" in dialog.status.text()
    assert not [p for p in (tmp_path / "out").rglob("*") if p.is_file()]
    dialog.close()


def test_sad_a_changed_signer_of_a_release_asks_before_it_is_trusted(home, tmp_path, dev, monkeypatch):
    import hashlib

    data = F.make_apk(dev, schemes=(1, 2), package="org.demo.app", version_name="1.0", version_code=1)
    url = "https://github.com/owner/proj/releases/download/v1/a.apk"
    api = "https://api.github.com/repos/owner/proj/releases?per_page=30"
    release = [{"tag_name": "v1", "name": "v1", "assets": [
        {"name": "a.apk", "size": len(data), "browser_download_url": url,
         "digest": "sha256:" + hashlib.sha256(data).hexdigest()}]}]
    opener = F.FakeOpener({api: json.dumps(release).encode(), url: data})
    dialog = _dialog(home, opener, tmp_path)
    dialog.settings.pins["github:owner/proj"] = "0" * 64
    dialog.source.setCurrentIndex(D.SOURCE_RELEASES)
    asked = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: asked.append(a[2]) or QMessageBox.StandardButton.No)
    dialog.query.setText("github:owner/proj")
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 1 and not dialog._busy)
    dialog.download()
    wait_for(lambda: asked, 20)
    assert "another certificate" in asked[0] and dialog.last_folder is None
    dialog.close()


def test_sad_an_added_repository_needs_https_and_a_real_fingerprint(home, tmp_path, monkeypatch):
    from PyQt6.QtWidgets import QInputDialog

    dialog = _dialog(home, F.FakeOpener({}), tmp_path)
    warned = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: warned.append(a[2]))
    answers = iter([("http://repo.example.org/r", True), ("ab", True)])
    monkeypatch.setattr(QInputDialog, "getText", lambda *a, **k: next(answers))
    dialog._add_repo()
    assert warned and dialog.repo.count() == 1
    answers = iter([("https://repo.example.org/r", True), ("ab" * 32, True)])
    monkeypatch.setattr(QInputDialog, "getText", lambda *a, **k: next(answers))
    dialog._add_repo()
    assert dialog.repo.count() == 2
    assert settings.load().repos[0].fingerprint == ("AB" * 32)
    dialog.close()


# -- the window never freezes -------------------------------------------------------------------------


class _Stalled:
    """An opener whose open() blocks until released: a server that accepts and says nothing."""

    def __init__(self) -> None:
        self.release = threading.Event()
        self.opened = threading.Event()

    def open(self, request, timeout=None):
        self.opened.set()
        self.release.wait(60)
        raise OSError("released")


def test_sad_a_server_that_never_answers_never_freezes_the_window_and_cancel_returns_at_once(home, tmp_path, repo):
    stalled = _Stalled()
    dialog = _dialog(home, stalled, tmp_path, repo)
    dialog.query.setText("one")
    try:
        with Heartbeat() as beat:
            dialog.search()
            wait_for(stalled.opened.is_set, 5)
            pump(1.0)
            assert dialog._busy and not dialog.go.isEnabled()
            start = time.monotonic()
            dialog.cancel()
            wait_for(lambda: not dialog._busy, 3)
            assert time.monotonic() - start < 1.0
        assert beat.longest < 0.5, f"the window stood still for {beat.longest:.2f} s"
        assert dialog.status.text() == "Cancelled." and dialog.go.isEnabled()
    finally:
        stalled.release.set()
        dialog.close()


class _Trickle:
    """An opener whose body arrives a few bytes at a time, slowly."""

    def __init__(self, body: bytes) -> None:
        self.body = body

    def open(self, request, timeout=None):
        outer = self

        class Resp(F.FakeResponse):
            def read1(self, n=-1):
                time.sleep(0.05)
                return self._io.read(16)

        return Resp(outer.body)


def test_sad_a_slowly_trickling_download_keeps_the_window_alive_and_can_be_cancelled(home, tmp_path, repo):
    opener = repo.publish()
    big = F.FakeOpener({u: _Trickle(b) if u.endswith(".apk") else b for u, b in opener.routes.items()})

    class Mixed:
        def open(self, request, timeout=None):
            route = big.routes.get(request.full_url)
            if isinstance(route, _Trickle):
                return route.open(request)
            return opener.open(request, timeout)

    dialog = _dialog(home, Mixed(), tmp_path, repo)
    dialog.query.setText("org.example.one")
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 2 and not dialog._busy)
    with Heartbeat() as beat:
        dialog.download()
        pump(1.0)
        assert dialog._busy
        dialog.cancel()
        wait_for(lambda: not dialog._busy, 3)
    assert beat.longest < 0.5
    assert dialog.last_folder is None
    dialog.close()


def test_sad_the_analysis_of_a_zip_bomb_answers_with_an_error_and_the_window_keeps_ticking(home, tmp_path):
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", F.make_axml(F.manifest_tree()))
        z.writestr("assets/bomb.json", bytes(400 << 20))
    path = tmp_path / "bomb.apk"
    path.write_bytes(buf.getvalue())
    with Heartbeat() as beat:
        dialog = RP.AnalysisDialog(None, str(path))
        dialog.show()
        start = time.monotonic()
        wait_for(lambda: "cannot be analysed" in dialog.status.text(), 20)
        assert time.monotonic() - start < 15
    assert beat.longest < 0.5, f"the window stood still for {beat.longest:.2f} s"
    assert dialog.report is None and not dialog.export_json.isEnabled()
    dialog.close()


def test_sad_an_analysis_that_hangs_is_killed_when_the_window_is_closed(home, tmp_path, monkeypatch):
    path = tmp_path / "x.apk"
    path.write_bytes(b"PK")
    monkeypatch.setattr(worker, "worker_argv", lambda: [sys.executable, "-c", "import time; time.sleep(120)"])
    with Heartbeat() as beat:
        dialog = RP.AnalysisDialog(None, str(path))
        dialog.show()
        pump(1.0)
        start = time.monotonic()
        dialog.close()
        pump(0.5)
        assert time.monotonic() - start < 3
    assert beat.longest < 0.5
    assert dialog._cancel.is_set()


def test_edge_analyse_app_reports_in_the_window_and_exports_json_and_markdown(home, tmp_path, dev, monkeypatch):
    path = tmp_path / "ok.apk"
    path.write_bytes(F.make_apk(dev))
    dialog = RP.AnalysisDialog(None, str(path))
    dialog.show()
    wait_for(lambda: dialog.report is not None, 20)
    assert "com.example.app" in dialog.view.toPlainText()
    assert dialog.export_json.isEnabled() and dialog.export_md.isEnabled()
    from PyQt6.QtWidgets import QFileDialog

    target = tmp_path / "r.json"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(target), ""))
    dialog._export("json")
    assert json.loads(target.read_text())["summary"]["package"] == "com.example.app"
    target = tmp_path / "r.md"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(target), ""))
    dialog._export("md")
    assert target.read_text().startswith("# Analysis of ok.apk")
    dialog.close()


# -- the main window ----------------------------------------------------------------------------------


@pytest.fixture()
def win(home, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "app.apk").write_bytes(F.make_apk(make_signer("pane")))
    (data / "other.apk").write_bytes(b"PK")
    (data / "game.ipa").write_bytes(F.zip_of(F.ipa_entries()))
    (data / "notes.txt").write_text("x")
    window = home.make_window()
    window.show()
    window._active_pane.navigate(str(data))
    pump()
    yield window


def _select(pane, names) -> None:
    proxy = pane._table.model()
    sel = pane._table.selectionModel()
    sel.clearSelection()
    for row in range(proxy.rowCount()):
        if proxy.index(row, 0).data() in names:
            sel.select(proxy.index(row, 0), QItemSelectionModel.SelectionFlag.Select
                       | QItemSelectionModel.SelectionFlag.Rows)
    pump()


def _commands(pane) -> dict:
    menu = pane._build_context_menu()
    pane._kept_menu = menu
    return {str(a.property("axCommand")): a for a in all_actions(menu) if a.property("axCommand")}


def test_happy_the_context_menu_offers_analyse_app_for_one_apk_or_ipa_only(win):
    pane = win._active_pane
    for name in ("app.apk", "game.ipa"):
        _select(pane, [name])
        assert "analyse-app" in _commands(pane), name
    _select(pane, ["notes.txt"])
    assert "analyse-app" not in _commands(pane)
    _select(pane, ["app.apk", "other.apk"])
    assert "analyse-app" not in _commands(pane)


def test_happy_analyse_app_from_the_menu_opens_the_report_window(win):
    pane = win._active_pane
    _select(pane, ["app.apk"])
    _commands(pane)["analyse-app"].trigger()
    wait_for(lambda: getattr(pane, "_app_analysis", None) is not None and pane._app_analysis.report is not None, 20)
    assert pane._app_analysis.report["summary"]["package"] == "com.example.app"
    pane._app_analysis.close()


def test_happy_tools_menu_has_fetch_app_and_it_opens_one_window(win):
    tools = next(a.menu() for a in win.menuBar().actions() if a.text().replace("&", "") == "Tools")
    entry = next(a for a in tools.actions() if a.text().replace("&", "") == "Fetch App…")
    entry.trigger()
    dialog = win._fetch_app_dialog
    assert dialog is not None and dialog.isVisible()
    entry.trigger()
    assert win._fetch_app_dialog is dialog
    dialog.close()


def test_sad_the_paranoid_mode_blocks_fetch_app_but_not_analyse_app(win, monkeypatch):
    from core import security_mode

    told = []
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **k: told.append(a[2]))
    security_mode.set_policy("paranoid")
    try:
        win._show_fetch_app()
        assert told and "paranoid" in told[0] and getattr(win, "_fetch_app_dialog", None) is None
        _select(win._active_pane, ["app.apk"])
        assert "analyse-app" in _commands(win._active_pane)
    finally:
        security_mode.set_policy("normal")


def test_edge_the_service_layer_refuses_network_work_in_paranoid_mode_even_when_called_directly(home):
    from core import security_mode
    from core.fetch_app.model import FetchError

    security_mode.set_policy("paranoid")
    try:
        with pytest.raises(FetchError):
            service.require_network()
    finally:
        security_mode.set_policy("normal")


# -- the review's fixes: the listed project, what the dialog says, the pins ----------------------------------


def _github_routes(owner_repo, signer, name="a.apk"):
    data = F.make_apk(signer, schemes=(1, 2), package="org.demo.app", version_name="1.0", version_code=1)
    url = f"https://github.com/{owner_repo}/releases/download/v1/{name}"
    api = f"https://api.github.com/repos/{owner_repo}/releases?per_page=30"
    release = [{"tag_name": "v1", "name": "v1", "assets": [
        {"name": name, "size": len(data), "browser_download_url": url,
         "digest": "sha256:" + hashlib.sha256(data).hexdigest()}]}]
    return {api: json.dumps(release).encode(), url: data}


def test_sad_editing_the_address_after_listing_ends_the_listing_so_no_pin_goes_to_another_project(
        home, tmp_path, dev, monkeypatch):
    attacker = make_signer("attacker")
    opener = F.FakeOpener(_github_routes("evil/app", attacker))
    dialog = _dialog(home, opener, tmp_path)
    dialog.source.setCurrentIndex(D.SOURCE_RELEASES)
    dialog.query.setText("github:evil/app")
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 1 and not dialog._busy)
    assert dialog._project is not None and dialog._project.path == "evil/app"
    asked = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: asked.append(a[2]) or QMessageBox.StandardButton.Yes)
    dialog.query.setText("github:victim/app")                       # the poisoning attempt
    assert dialog.versions.count() == 0 and dialog._project is None
    assert not dialog.download_button.isEnabled()
    dialog.download()                                                # (even a direct call)
    assert not asked and dialog.last_folder is None
    assert "victim/app" not in "".join(dialog.settings.pins) and not dialog.settings.pins
    assert "list" in dialog.status.text().lower()
    dialog.close()


def test_sad_the_download_uses_the_listed_project_even_if_the_box_is_edited_during_the_work(
        home, tmp_path, dev, monkeypatch):
    seen = []
    monkeypatch.setattr(service, "fetch_release", lambda project, *a, **k: seen.append(project) or tmp_path)
    opener = F.FakeOpener(_github_routes("owner/proj", dev))
    dialog = _dialog(home, opener, tmp_path)
    dialog.source.setCurrentIndex(D.SOURCE_RELEASES)
    dialog.query.setText("github:owner/proj")
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 1 and not dialog._busy)
    listed = dialog._project
    dialog.download()
    wait_for(lambda: seen, 10)
    assert seen[0] == listed and seen[0].path == "owner/proj"
    dialog.close()


def test_sad_declining_the_first_use_of_a_signer_pins_and_keeps_nothing(home, tmp_path, dev, monkeypatch):
    opener = F.FakeOpener(_github_routes("owner/proj", dev))
    dialog = _dialog(home, opener, tmp_path)
    dialog.source.setCurrentIndex(D.SOURCE_RELEASES)
    dialog.query.setText("github:owner/proj")
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 1 and not dialog._busy)
    shown = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: shown.append(a[2]) or QMessageBox.StandardButton.No)
    dialog.download()
    wait_for(lambda: shown, 20)
    wait_for(lambda: not dialog._busy)
    fp = hashlib.sha256(dev.certificate).hexdigest().upper()
    assert fp in shown[0] and "first fetch" in shown[0].lower() or fp in shown[0]
    assert dialog.last_folder is None and not dialog.settings.pins
    assert not [p for p in (tmp_path / "out").rglob("*") if p.is_file()]
    dialog.close()


def test_edge_the_success_text_names_exactly_what_was_checked(home, tmp_path, dev, monkeypatch):
    routes = _github_routes("owner/proj", dev)
    api = "https://api.github.com/repos/owner/proj/releases?per_page=30"
    release = json.loads(routes[api])
    del release[0]["assets"][0]["digest"]                              # no published hash
    routes[api] = json.dumps(release).encode()
    dialog = _dialog(home, F.FakeOpener(routes), tmp_path)
    dialog.source.setCurrentIndex(D.SOURCE_RELEASES)
    dialog.query.setText("github:owner/proj")
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 1 and not dialog._busy)
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: QMessageBox.StandardButton.Yes)
    dialog.download()
    wait_for(lambda: dialog.last_folder is not None, 30)
    text = dialog.status.text()
    assert "NO published hash" in text and "v1 + v2" in text and "hash and the signature were verified" not in text
    dialog.close()


def test_sad_a_damaged_settings_file_is_said_in_the_window_and_stops_a_release_fetch(home, tmp_path, dev):
    path = settings.settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{ not json")
    dialog = _dialog(home, F.FakeOpener(_github_routes("owner/proj", dev)), tmp_path)
    assert "damaged" in dialog.status.text()
    dialog.source.setCurrentIndex(D.SOURCE_RELEASES)
    dialog.query.setText("github:owner/proj")
    dialog.search()
    wait_for(lambda: dialog.versions.count() == 1 and not dialog._busy)
    dialog.download()
    wait_for(lambda: not dialog._busy and "Failed" in dialog.status.text(), 20)
    assert "damaged" in dialog.status.text() and dialog.last_folder is None
    dialog.close()
    assert path.read_text() == "{ not json"                           # closing did not reset the pins


def test_happy_closing_the_dialog_keeps_pins_written_meanwhile(home, tmp_path, dev):
    dialog = _dialog(home, F.FakeOpener({}), tmp_path)
    other = settings.load()
    settings.add_pin(other, "github:cli/pinned", "ab" * 32)
    dialog.close()
    assert settings.load().pins == {"github:cli/pinned": "ab" * 32}


def test_sad_the_row_chosen_is_the_file_downloaded_when_abi_builds_share_a_version_code(home, tmp_path, monkeypatch):
    from core.fetch_app import fdroid
    from core.fetch_app.model import AppRef

    raw = [{"version_name": "5.0", "version_code": 5, "abis": ["arm64-v8a"], "apk_url": "u1", "file_name": "/a64.apk"},
           {"version_name": "5.0", "version_code": 5, "abis": ["x86_64"], "apk_url": "u2", "file_name": "/x64.apk"}]
    app = AppRef("fdroid", "org.split", versions=[fdroid.version_from_dict(r) for r in raw])
    app.raw_versions = raw
    got = []
    monkeypatch.setattr(fdroid, "download_version", lambda repo, package, version, *a, **k: got.append(version) or tmp_path)
    dialog = _dialog(home, F.FakeOpener({}), tmp_path)
    dialog._app = app
    dialog._fill_versions(app.versions, abi_known=True)
    dialog.versions.setCurrentRow(1)
    dialog.download()
    wait_for(lambda: got, 10)
    assert got[0]["file_name"] == "/x64.apk"
    dialog.close()


def test_happy_prereleases_are_not_preselected(home, tmp_path):
    from core.fetch_app.model import VersionInfo

    dialog = _dialog(home, F.FakeOpener({}), tmp_path)
    dialog._fill_versions([VersionInfo("3-rc", 0, "u", prerelease=True), VersionInfo("2", 0, "u")],
                          abi_known=False)
    assert dialog.versions.currentRow() == 1
    dialog.close()
