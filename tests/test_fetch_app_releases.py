"""Fetch app: GitHub and GitLab releases - asset choice, hash, signature, signer pin.
Recorded API answers (JSON built here) and APKs signed with a test key, served by a
fake opener; no live network."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.fetch_app import releases, service, settings  # noqa: E402
from core.fetch_app.model import FetchError, VerifyError  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.apk_signing import make_signer  # noqa: E402

GH = "https://api.github.com/repos/owner/proj/releases?per_page=30"
GL = "https://gitlab.com/api/v4/projects/group%2Fsub%2Fproj/releases?per_page=30"


DEV = make_signer("developer")
DEV_FP = hashlib.sha256(DEV.certificate).hexdigest()


@pytest.fixture(scope="module")
def dev():
    return DEV


def _apk(signer, name="1.0", code=1, **kw):
    return F.make_apk(signer, schemes=(1, 2, 3), package="org.demo.app", version_name=name,
                      version_code=code, **kw)


def _github(assets_by_release: dict, extra_routes: dict | None = None):
    releases_json, routes = [], dict(extra_routes or {})
    for tag, assets in assets_by_release.items():
        listed = []
        for name, data, digest in assets:
            url = f"https://github.com/owner/proj/releases/download/{tag}/{name}"
            routes[url] = data
            item = {"name": name, "size": len(data), "browser_download_url": url}
            if digest:
                item["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()
            listed.append(item)
        releases_json.append({"tag_name": tag, "name": f"Release {tag}", "draft": False,
                              "prerelease": False, "published_at": "2026-12-01T10:00:00Z",
                              "assets": listed})
    routes[GH] = json.dumps(releases_json).encode()
    return F.FakeOpener(routes)


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "CONFIG_DIR", tmp_path / "cfg")
    return settings.FetchSettings(output_dir=str(tmp_path / "out"))


# -- addresses -------------------------------------------------------------------------------------


@pytest.mark.parametrize("text, host, path", [
    ("https://github.com/owner/proj", "github", "owner/proj"),
    ("https://github.com/owner/proj/releases/tag/v1", "github", "owner/proj"),
    ("https://github.com/owner/proj.git", "github", "owner/proj"),
    ("github:owner/proj", "github", "owner/proj"),
    ("https://gitlab.com/group/sub/proj", "gitlab", "group/sub/proj"),
    ("https://gitlab.com/group/proj/-/releases", "gitlab", "group/proj"),
    ("gitlab:group/proj", "gitlab", "group/proj"),
])
def test_happy_a_repository_address_is_understood(text, host, path):
    project = releases.parse_project(text)
    assert (project.host, project.path) == (host, path)


@pytest.mark.parametrize("text", [
    "", "http://github.com/o/r", "https://example.com/o/r", "https://github.com/o", "https://github.com/../r",
    "https://u:p@github.com/o/r", "github:o/r/extra", "https://github.com:8443/o/r", "gitlab:onlyone",
    "https://github.com/o/r%00", "ftp://github.com/o/r", "github:o/..", "https://github.com//r",
])
def test_sad_a_hostile_or_foreign_address_is_refused(text):
    with pytest.raises(FetchError):
        releases.parse_project(text)


def test_happy_source_specs_for_the_command_line():
    assert service.parse_source("fdroid:org.example.app@42") == ("fdroid", "org.example.app", "42")
    assert service.parse_source("github:owner/proj@v1.2") == ("github", "owner/proj", "v1.2")
    assert service.parse_source("https://gitlab.com/g/p") == ("gitlab", "g/p", "")
    for bad in ("fdroid:", "fdroid:../x", "fdroid:a b", "nonsense"):
        with pytest.raises(FetchError):
            service.parse_source(bad)


# -- the asset choice --------------------------------------------------------------------------------


def test_happy_assets_are_scored_by_abi_and_debug_or_unsigned_builds_are_dropped(dev):
    opener = _github({"v2.0": [("app-arm64-v8a-release.apk", b"1", True),
                               ("app-x86_64-release.apk", b"2", True),
                               ("app-universal-release.apk", b"3", True),
                               ("app-debug.apk", b"4", True), ("app-unsigned.apk", b"5", True),
                               ("app.aab", b"6", True), ("notes.txt", b"7", True)]})
    app = releases.list_versions(releases.parse_project("github:owner/proj"), opener=opener)
    names = [v.file_name for v in app.versions]
    assert names == ["app-arm64-v8a-release.apk", "app-x86_64-release.apk", "app-universal-release.apk"]
    assert releases.pick_asset(app, "arm64-v8a").file_name == "app-arm64-v8a-release.apk"
    assert releases.pick_asset(app, "x86_64").file_name == "app-x86_64-release.apk"
    assert releases.pick_asset(app).file_name == "app-universal-release.apk"
    assert app.versions[0].abis == ["arm64-v8a"] and app.versions[0].sha256


def test_happy_guess_abis_does_not_confuse_x86_with_x86_64():
    assert releases.guess_abis("app-x86_64.apk") == ["x86_64"]
    assert releases.guess_abis("app-x86.apk") == ["x86"]
    assert releases.guess_abis("app-armeabi-v7a.apk") == ["armeabi-v7a"]
    assert releases.guess_abis("app.apk") == []


def test_happy_drafts_are_skipped_and_prereleases_are_marked(dev):
    data = _apk(dev)
    opener = _github({"v1": [("a.apk", data, True)]})
    raw = json.loads(opener.routes[GH])
    raw.append({**raw[0], "tag_name": "v0-draft", "draft": True})
    raw.append({**raw[0], "tag_name": "v3-rc", "prerelease": True})
    opener.routes[GH] = json.dumps(raw).encode()
    app = releases.list_versions(releases.parse_project("github:owner/proj"), opener=opener)
    assert [v.version_name for v in app.versions] == ["1", "3-rc"]
    assert "pre-release" in app.versions[1].release


def test_sad_an_asset_url_on_a_foreign_host_is_dropped(dev):
    opener = _github({"v1": [("a.apk", b"x", True)]})
    raw = json.loads(opener.routes[GH])
    raw[0]["assets"][0]["browser_download_url"] = "https://evil.example.com/a.apk"
    opener.routes[GH] = json.dumps(raw).encode()
    app = releases.list_versions(releases.parse_project("github:owner/proj"), opener=opener)
    assert app.versions == []
    with pytest.raises(FetchError, match="no APK"):
        releases.pick_asset(app)


def test_sad_the_api_answers_junk_or_the_rate_limit(dev):
    for body in (b"not json", b'{"message": "x"}', b"[1, 2]"):
        opener = F.FakeOpener({GH: body})
        try:
            app = releases.list_versions(releases.parse_project("github:owner/proj"), opener=opener)
        except FetchError:
            continue
        assert app.versions == []
    import email.message
    import urllib.error

    headers = email.message.Message()
    headers["X-RateLimit-Remaining"] = "0"
    headers["X-RateLimit-Reset"] = "1999999999"
    opener = F.FakeOpener({GH: urllib.error.HTTPError(GH, 403, "forbidden", headers, None)})
    with pytest.raises(FetchError, match="rate limit"):
        releases.list_versions(releases.parse_project("github:owner/proj"), opener=opener)


# -- download and verify ---------------------------------------------------------------------------


def _fetch(cfg, opener, tmp_path, **kw):
    # (first use is explicit: these tests accept the developer's fingerprint, as a user would)
    kw.setdefault("accept_signer", DEV_FP)
    return service.fetch_release("github:owner/proj", None, tmp_path / "out", cfg, opener=opener,
                                 save=False, **kw)


def test_happy_a_release_is_downloaded_verified_and_filed(tmp_path, cfg, dev):
    data = _apk(dev, "2.5", 25)
    opener = _github({"v2.5": [("app-release.apk", data, True)]})
    folder = _fetch(cfg, opener, tmp_path)
    assert folder.parent.name == "github" and folder.name == "org.demo.app-2.5"
    info = json.loads((folder / "info.json").read_text())
    assert info["store"] == "github" and info["versionCode"] == 25
    assert info["signer"]["sha256"] == hashlib.sha256(dev.certificate).hexdigest()
    assert info["signer"]["schemes"] == [1, 2, 3]
    assert info["verified"]["file_hash"] is True and info["verified"]["apk_signature"] is True
    assert info["files"][0]["original_name"] == "app-release.apk"
    assert (folder / "base.apk").read_bytes() == data
    assert cfg.pins["github:owner/proj"] == info["signer"]["sha256"]       # trust on first use


def test_happy_without_a_digest_a_checksum_file_of_the_release_is_used(tmp_path, cfg, dev):
    data = _apk(dev)
    sums = f"{hashlib.sha256(data).hexdigest()}  app-release.apk\n".encode()
    url = "https://github.com/owner/proj/releases/download/v1/SHA256SUMS"
    opener = _github({"v1": [("app-release.apk", data, False), ("SHA256SUMS", sums, False)]},
                     {url: sums})
    folder = _fetch(cfg, opener, tmp_path)
    assert json.loads((folder / "info.json").read_text())["verified"]["file_hash"] is True


def test_happy_with_no_published_hash_the_signature_alone_is_checked_and_the_report_says_so(tmp_path, cfg, dev):
    folder = _fetch(cfg, _github({"v1": [("a.apk", _apk(dev), False)]}), tmp_path)
    info = json.loads((folder / "info.json").read_text())
    assert info["verified"]["file_hash"] is False
    assert any("no hash" in w for w in info["warnings"])


def test_sad_a_digest_that_does_not_match_the_download_is_refused(tmp_path, cfg, dev):
    data = _apk(dev)
    opener = _github({"v1": [("a.apk", data, True)]})
    raw = json.loads(opener.routes[GH])
    raw[0]["assets"][0]["digest"] = "sha256:" + "0" * 64
    opener.routes[GH] = json.dumps(raw).encode()
    with pytest.raises(VerifyError, match="SHA-256"):
        _fetch(cfg, opener, tmp_path)
    assert not [p for p in (tmp_path / "out").rglob("*") if p.is_file()]


def test_sad_an_unsigned_or_tampered_apk_is_refused_even_with_a_matching_hash(tmp_path, cfg, dev):
    unsigned = F.zip_of(F.apk_entries())
    with pytest.raises(VerifyError, match="no signature"):
        _fetch(cfg, _github({"v1": [("a.apk", unsigned, True)]}), tmp_path)
    assert not [p for p in (tmp_path / "out").rglob("*") if p.is_file()]


def test_sad_a_release_signed_with_another_key_than_the_pinned_one_is_refused(tmp_path, cfg, dev):
    folder = _fetch(cfg, _github({"v1": [("a.apk", _apk(dev, "1.0", 1), True)]}), tmp_path)
    cfg.pins["github:owner/proj"] = hashlib.sha256(dev.certificate).hexdigest()
    hijacker = make_signer("hijacker")
    evil = F.make_apk(hijacker, schemes=(1, 2), package="org.demo.app", version_name="2.0", version_code=2)
    opener = _github({"v2": [("a.apk", evil, True)]})
    with pytest.raises(releases.SignerChanged, match="another certificate"):
        _fetch(cfg, opener, tmp_path)
    assert folder.exists() and not (tmp_path / "out" / "github" / "org.demo.app-2.0").exists()
    again = _fetch(cfg, opener, tmp_path, accept_signer_change=True)
    info = json.loads((again / "info.json").read_text())
    assert any("signer changed" in w for w in info["warnings"])
    assert cfg.pins["github:owner/proj"] == hashlib.sha256(hijacker.certificate).hexdigest()


def test_edge_the_pin_is_saved_to_the_settings_file_with_mode_0600(tmp_path, monkeypatch, dev):
    monkeypatch.setattr(settings, "CONFIG_DIR", tmp_path / "cfg")
    cfg = settings.FetchSettings(output_dir=str(tmp_path / "out"))
    service.fetch_release("github:owner/proj", None, tmp_path / "out", cfg, accept_signer=DEV_FP,
                          opener=_github({"v1": [("a.apk", _apk(dev), True)]}))
    path = settings.settings_path()
    assert path.stat().st_mode & 0o777 == 0o600
    assert settings.load().pins["github:owner/proj"] == hashlib.sha256(dev.certificate).hexdigest()


def test_sad_a_hostile_asset_name_never_becomes_a_path(tmp_path, cfg, dev):
    data = _apk(dev)
    opener = _github({"v1": [("../../../etc/evil.apk", data, True)]})
    folder = _fetch(cfg, opener, tmp_path)
    assert folder.resolve().is_relative_to((tmp_path / "out").resolve())
    assert sorted(p.name for p in folder.iterdir()) == ["base.apk", "info.json"]


# -- GitLab ----------------------------------------------------------------------------------------


def test_happy_gitlab_releases_list_the_apk_links_and_download_from_gitlab_com(tmp_path, cfg, dev):
    data = _apk(dev, "3.0", 30)
    url = "https://gitlab.com/-/project/9/uploads/abc/app-release.apk"
    release = [{"tag_name": "v3.0", "name": "3.0", "released_at": "2026-12-01T00:00:00Z",
                "assets": {"links": [{"name": "app-release.apk", "direct_asset_url": url},
                                     {"name": "x.apk", "url": "https://evil.example.com/x.apk"},
                                     {"name": "readme", "url": "https://gitlab.com/readme"}],
                           "sources": []}}]
    opener = F.FakeOpener({GL: json.dumps(release).encode(), url: data})
    app = service.release_versions("https://gitlab.com/group/sub/proj", opener=opener)
    assert [v.file_name for v in app.versions] == ["app-release.apk"]
    folder = service.fetch_release("https://gitlab.com/group/sub/proj", None, tmp_path / "out", cfg,
                                   opener=opener, save=False, accept_signer=DEV_FP)
    info = json.loads((folder / "info.json").read_text())
    assert info["store"] == "gitlab" and info["versionName"] == "3.0"
    assert info["verified"]["file_hash"] is False


def test_sad_paranoid_mode_blocks_release_fetches(monkeypatch):
    from core import security_mode

    security_mode.set_policy("paranoid")
    try:
        with pytest.raises(FetchError, match="paranoid"):
            service.release_versions("github:owner/proj", opener=F.FakeOpener({}))
    finally:
        security_mode.set_policy("normal")
