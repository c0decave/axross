"""Fetch app: F-Droid. A repository is made per run (a signed entry.jar, an
index-v2.json, diffs, APKs) and served by a fake opener - no live network.

The trust chain: entry.jar signature -> pinned fingerprint -> entry.json ->
index SHA-256 -> the APK's SHA-256 -> the APK's signature -> the signer the
index names.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
import urllib.error
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.fetch_app import consts, fdroid, fdroid_index, service, settings  # noqa: E402
from core.fetch_app.model import Cancelled, FetchError, VerifyError  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.apk_signing import make_signer  # noqa: E402

REPO_URL = "https://repo.example.org/fdroid/repo"
NOW_MS = int(time.time() * 1000)


@pytest.fixture(scope="module")
def apk_signer():
    return make_signer("app developer")


class Repo:
    """A fake repository with a signed entry.jar."""

    def __init__(self, apk_signer, *, timestamp=NOW_MS, max_age=14, packages=None, key=None, cert=None):
        rkey, rcert, _der, fingerprint = F.rsa_signer()
        self.key, self.cert = key or rkey, cert or rcert
        self.fingerprint = fingerprint.upper()
        self.timestamp = timestamp
        self.max_age = max_age
        self.apk_signer = apk_signer
        self.apks = {
            "org.example.one": [self.apk("org.example.one", 1, "1.0"), self.apk("org.example.one", 2, "2.0")],
            "org.example.two": [self.apk("org.example.two", 7, "0.7", libs=(("x86_64", "libx.so"),))],
        }
        self.index = packages or self.build_packages()
        self.diffs: dict[str, dict] = {}
        self.routes: dict = {}

    def apk(self, package, code, name, libs=(("arm64-v8a", "libfoo.so"),)):
        return F.make_apk(self.apk_signer, schemes=(1, 2), package=package, version_name=name,
                          version_code=code, libs=libs)

    def build_packages(self):
        out = {}
        sig = [hashlib.sha256(self.apk_signer.certificate).hexdigest()]
        for pid, apks in self.apks.items():
            versions = []
            for i, data in enumerate(apks):
                nat = ["x86_64"] if pid.endswith("two") else ["arm64-v8a"]
                versions.append({"name": f"{i + 1}.0", "code": int(__import__("re").search(r"\d+", f"{i + 1}").group()) if pid.endswith("one") else 7,
                                 "apk": data, "signers": sig, "nativecode": nat})
            out[pid] = F.fdroid_package(pid, pid.split(".")[-1].title() + " App", versions)
        return out

    def publish(self, *, tamper_index=False, wrong_entry_sha=False):
        index = F.fdroid_index(self.index, self.timestamp)
        entry = {"timestamp": self.timestamp, "version": 30000, "maxAge": self.max_age,
                 "index": {"name": "/index-v2.json", "sha256": ("0" * 64 if wrong_entry_sha else
                                                               hashlib.sha256(index).hexdigest()),
                           "size": len(index), "numPackages": len(self.index)},
                 "diffs": self.diffs}
        routes = {f"{REPO_URL}/entry.jar": F.entry_jar(entry, self.key, self.cert),
                  f"{REPO_URL}/index-v2.json": (index[:-1] + b" ") if tamper_index else index,
                  }
        for pid, apks in self.apks.items():
            for data in apks:
                routes.update({f"{REPO_URL}/{pid}_{self._code(pid, data)}.apk": data})
        for ts, body in getattr(self, "diff_bodies", {}).items():
            routes[f"{REPO_URL}/diff/{ts}.json"] = body
        self.routes = routes
        return F.FakeOpener(routes)

    def _code(self, pid, data):
        for v in self.index[pid]["versions"].values():
            if v["file"]["sha256"] == hashlib.sha256(data).hexdigest():
                return v["manifest"]["versionCode"]

    @property
    def repo(self):
        return settings.Repo("test", REPO_URL, self.fingerprint)


@pytest.fixture()
def repo(apk_signer):
    return Repo(apk_signer)


# -- the pinned fingerprint ---------------------------------------------------------------------


def test_happy_the_official_fingerprint_is_pinned_to_the_value_read_from_fdroids_client_data():
    # gitlab.com/fdroid/fdroidclient app/src/main/assets/default_repos.json, 2026-12-26: the SHA-256
    # of the "certificate" of "F-Droid" (https://f-droid.org/repo) - and of the live entry.jar's signer.
    assert consts.FDROID_FINGERPRINT == "43238D512C1E5EB2D6569F4A3AFBF5523418B82E0A3ED1552770ABB9A9C9CCAB"
    assert settings.OFFICIAL.fingerprint == consts.FDROID_FINGERPRINT
    assert settings.OFFICIAL.url == "https://f-droid.org/repo"
    assert settings.normalize_fingerprint(consts.FDROID_FINGERPRINT.lower()) == consts.FDROID_FINGERPRINT


def test_sad_an_index_signed_by_another_key_is_refused_for_the_official_repository(tmp_path, repo):
    opener = repo.publish()
    official = settings.Repo("F-Droid", repo.repo.url, consts.FDROID_FINGERPRINT)
    with pytest.raises(VerifyError, match="pinned fingerprint"):
        fdroid.update_index(official, tmp_path, opener=opener)
    assert not list((tmp_path / "fdroid").rglob("index-v2.json"))


# -- the signed index ----------------------------------------------------------------------------


def test_happy_the_index_is_fetched_verified_and_cached(tmp_path, repo):
    opener = repo.publish()
    view = fdroid.update_index(repo.repo, tmp_path, opener=opener)
    assert Path(view.base).is_file() and view.diffs == []
    assert view.timestamp == repo.timestamp
    again = fdroid.update_index(repo.repo, tmp_path, opener=opener)
    assert again.base == view.base
    assert opener.requested.count(f"{REPO_URL}/index-v2.json") == 1   # the second call used the cache


def test_sad_an_index_that_does_not_match_the_signed_hash_is_refused_and_not_kept(tmp_path, repo):
    opener = repo.publish(tamper_index=True)
    with pytest.raises(VerifyError, match="SHA-256"):
        fdroid.update_index(repo.repo, tmp_path, opener=opener)
    folder = fdroid.cache_dir(repo.repo, tmp_path)
    assert not (folder / "index-v2.json").exists()
    assert not list(folder.glob("*.part*"))


def test_sad_an_index_longer_than_the_signed_size_is_cut_off_and_refused(tmp_path, repo):
    opener = repo.publish()
    opener.routes[f"{REPO_URL}/index-v2.json"] += b" " * 10
    with pytest.raises(FetchError, match="larger than"):
        fdroid.update_index(repo.repo, tmp_path, opener=opener)


def test_sad_a_wrong_hash_in_entry_json_is_refused(tmp_path, repo):
    with pytest.raises(VerifyError, match="SHA-256"):
        fdroid.update_index(repo.repo, tmp_path, opener=repo.publish(wrong_entry_sha=True))


def test_sad_an_entry_jar_whose_content_was_changed_after_signing_is_refused(tmp_path, repo):
    import io
    import zipfile

    opener = repo.publish()
    original = zipfile.ZipFile(io.BytesIO(opener.routes[f"{REPO_URL}/entry.jar"]))
    entries = {i.filename: original.read(i) for i in original.infolist()}
    entries["entry.json"] = entries["entry.json"].replace(b'"maxAge": 14', b'"maxAge": 99')
    assert b'"maxAge": 99' in entries["entry.json"]
    opener.routes[f"{REPO_URL}/entry.jar"] = F.zip_of(entries, deflate=True)
    with pytest.raises((VerifyError, FetchError)):
        fdroid.update_index(repo.repo, tmp_path, opener=opener)


def test_sad_a_stale_index_is_refused_as_a_replay(tmp_path, apk_signer):
    old = Repo(apk_signer, timestamp=NOW_MS - 40 * 24 * 3600 * 1000, max_age=14)
    with pytest.raises(VerifyError, match="maxAge"):
        fdroid.update_index(old.repo, tmp_path, opener=old.publish())


def test_sad_a_future_timestamp_is_refused(tmp_path, apk_signer):
    future = Repo(apk_signer, timestamp=NOW_MS + 30 * 24 * 3600 * 1000)
    with pytest.raises(VerifyError, match="future"):
        fdroid.update_index(future.repo, tmp_path, opener=future.publish())


def test_sad_an_older_index_than_the_one_seen_before_is_a_rollback(tmp_path, apk_signer):
    new = Repo(apk_signer, timestamp=NOW_MS)
    fdroid.update_index(new.repo, tmp_path, opener=new.publish())
    older = Repo(apk_signer, timestamp=NOW_MS - 3600_000)
    with pytest.raises(VerifyError, match="rollback"):
        fdroid.update_index(older.repo, tmp_path, opener=older.publish())


@pytest.mark.parametrize("name", ["/../etc/passwd", "index.json", "/a/../b.json", "http://x/y.json",
                                  "/" + "a" * 300 + ".json"])
def test_sad_a_hostile_file_name_in_entry_json_is_refused(name):
    entry = {"timestamp": NOW_MS, "index": {"name": name, "sha256": "a" * 64, "size": 10}}
    with pytest.raises(VerifyError):
        fdroid.parse_entry(json.dumps(entry).encode())


def test_sad_entry_json_with_the_wrong_types_is_refused():
    for bad in (b"not json", b"[]", b'{"timestamp": "x"}', b'{"timestamp": 1, "index": 5}',
                json.dumps({"timestamp": NOW_MS, "index": {"name": "/i.json", "sha256": "z", "size": 1}}).encode(),
                json.dumps({"timestamp": NOW_MS, "index": {"name": "/i.json", "sha256": "a" * 64,
                                                           "size": consts.MAX_INDEX + 1}}).encode()):
        with pytest.raises(VerifyError):
            fdroid.parse_entry(bad)


def test_edge_a_custom_repository_must_be_https_without_credentials_or_a_port():
    assert settings.check_repo_url("https://Repo.Example.org/fdroid/repo/") == REPO_URL
    for bad in ("http://repo.example.org/r", "https://u:p@repo.example.org/r", "https://repo.example.org:8443/r",
                "https://repo.example.org/r?x=1", "file:///etc", "https://repo.example.org/../r", ""):
        with pytest.raises(FetchError):
            settings.check_repo_url(bad)
    with pytest.raises(FetchError):
        settings.normalize_fingerprint("abc")


# -- diffs ----------------------------------------------------------------------------------------


def _next_generation(repo, apk_signer):
    """A newer index with a diff from the old timestamp: one app changed, one removed, one added."""
    old_ts = repo.timestamp
    new_apk = repo.apk("org.example.three", 3, "3.0")
    sig = [hashlib.sha256(apk_signer.certificate).hexdigest()]
    three = F.fdroid_package("org.example.three", "Three App",
                             [{"name": "3.0", "code": 3, "apk": new_apk, "signers": sig}])
    repo.apks["org.example.three"] = [new_apk]
    del repo.apks["org.example.two"]
    patch = {"repo": {"timestamp": old_ts + 1000}, "packages": {"org.example.three": three,
                                                                "org.example.two": None}}
    body = json.dumps(patch).encode()
    repo.timestamp = old_ts + 1000
    repo.index = {k: v for k, v in repo.index.items() if k != "org.example.two"}
    repo.index["org.example.three"] = three
    repo.diff_bodies = {str(old_ts): body}
    repo.diffs = {str(old_ts): {"name": f"/diff/{old_ts}.json", "sha256": hashlib.sha256(body).hexdigest(),
                                "size": len(body)}}
    return old_ts


def test_happy_a_cached_index_is_brought_up_to_date_with_a_diff_not_the_whole_index(tmp_path, repo, apk_signer):
    fdroid.update_index(repo.repo, tmp_path, opener=repo.publish())
    old_ts = _next_generation(repo, apk_signer)
    opener = repo.publish()
    view = fdroid.update_index(repo.repo, tmp_path, opener=opener)
    assert view.diffs and view.timestamp == repo.timestamp
    assert f"{REPO_URL}/diff/{old_ts}.json" in opener.requested
    assert f"{REPO_URL}/index-v2.json" not in opener.requested
    found = {r["package"] for r in fdroid_index.search(view.base, view.diffs, "app", REPO_URL)}
    assert found == {"org.example.one", "org.example.three"}      # two removed, three added by the diff


def test_sad_a_diff_with_the_wrong_hash_is_refused_and_the_old_state_stays(tmp_path, repo, apk_signer):
    fdroid.update_index(repo.repo, tmp_path, opener=repo.publish())
    old_ts = _next_generation(repo, apk_signer)
    repo.diffs[str(old_ts)]["sha256"] = "0" * 64
    with pytest.raises(VerifyError):
        fdroid.update_index(repo.repo, tmp_path, opener=repo.publish())
    state = fdroid._load_state(fdroid.cache_dir(repo.repo, tmp_path))
    assert state["current"] == old_ts and state["diffs"] == []


def test_edge_a_state_not_listed_in_the_diffs_fetches_the_whole_index(tmp_path, repo, apk_signer):
    fdroid.update_index(repo.repo, tmp_path, opener=repo.publish())
    _next_generation(repo, apk_signer)
    repo.diffs = {}
    opener = repo.publish()
    view = fdroid.update_index(repo.repo, tmp_path, opener=opener)
    assert view.diffs == [] and f"{REPO_URL}/index-v2.json" in opener.requested


# -- the streaming index reader ----------------------------------------------------------------------


def test_happy_the_index_is_read_as_a_stream_one_package_at_a_time(tmp_path):
    packages = {f"org.example.p{i}": {"metadata": {"name": {"en-US": f"P{i}"}}, "versions": {}}
                for i in range(300)}
    path = tmp_path / "index.json"
    path.write_bytes(F.fdroid_index(packages, 1))
    seen = [pid for kind, pid, _v in fdroid_index.iter_index(path) if kind == "pkg"]
    assert len(seen) == 300
    tops = [k for kind, k, _v in fdroid_index.iter_index(path) if kind == "top"]
    assert tops == ["repo"]


def test_edge_a_package_larger_than_the_read_buffer_is_still_read(tmp_path):
    big = {"metadata": {"name": {"en-US": "Big"}}, "versions": {}, "blob": "x" * (3 << 20)}
    path = tmp_path / "index.json"
    path.write_bytes(F.fdroid_index({"org.big": big, "org.small": {"metadata": {}}}, 1))
    assert [p for k, p, _ in fdroid_index.iter_index(path) if k == "pkg"] == ["org.big", "org.small"]


@pytest.mark.parametrize("body", [b"", b"{", b'{"packages": {"a": ', b'{"packages": [1]}',
                                  b'{"packages": {"a": {"x": 1}', b"\xff\xfe\x00",
                                  b'{"packages": {1: 2}}', b"[" * 5000, b'{"repo": ' + b"[" * 5000])
def test_sad_a_malformed_index_ends_with_the_readers_error_not_a_crash(tmp_path, body):
    path = tmp_path / "index.json"
    path.write_bytes(body)
    from core.fetch_app.model import AnalyseError
    with pytest.raises(AnalyseError):
        list(fdroid_index.iter_index(path))


def test_happy_merge_patch_follows_rfc_7386():
    assert fdroid_index.merge_patch({"a": {"b": 1, "c": 2}}, {"a": {"b": None, "d": 3}}) == \
        {"a": {"c": 2, "d": 3}}
    assert fdroid_index.merge_patch({"a": 1}, {"a": [1]}) == {"a": [1]}
    assert fdroid_index.merge_patch(None, {"a": {"x": None, "y": 1}}) == {"a": {"y": 1}}


# -- search, versions, download ---------------------------------------------------------------------


def test_happy_search_finds_by_package_name_and_summary_best_first(tmp_path, repo):
    opener = repo.publish()
    found = service.search_fdroid("org.example.one", repo.repo, cache_root=tmp_path, opener=opener)
    assert [a.package for a in found][0] == "org.example.one"
    found = service.search_fdroid("two app", repo.repo, cache_root=tmp_path, opener=opener)
    assert [a.package for a in found] == ["org.example.two"]
    assert service.search_fdroid("zzzz-nothing", repo.repo, cache_root=tmp_path, opener=opener) == []


def test_happy_versions_come_newest_first_with_abis_and_the_abi_picks_the_version(tmp_path, repo):
    app, _ts = service.fdroid_versions("org.example.one", repo.repo, cache_root=tmp_path,
                                       opener=repo.publish())
    assert [v.version_code for v in app.versions] == [2, 1]
    assert app.versions[0].abis == ["arm64-v8a"]
    assert fdroid.pick_version(app.raw_versions, "arm64-v8a")["version_code"] == 2
    assert fdroid.pick_version(app.raw_versions, "", 1)["version_code"] == 1
    with pytest.raises(FetchError, match="x86"):
        fdroid.pick_version(app.raw_versions, "x86")
    with pytest.raises(FetchError, match="no version"):
        fdroid.pick_version(app.raw_versions, "", 99)


def test_happy_download_verifies_hash_and_signature_and_writes_the_layout(tmp_path, repo):
    folder = service.fetch_fdroid("org.example.one", tmp_path / "out", repo=repo.repo, abi="arm64-v8a",
                                  cache_root=tmp_path / "cache", opener=repo.publish())
    assert folder.parent.name == "fdroid" and folder.name == "org.example.one-2.0"
    assert (folder / "base.apk").is_file()
    info = json.loads((folder / "info.json").read_text())
    assert info["schema"] == 1 and info["store"] == "fdroid" and info["package"] == "org.example.one"
    assert info["versionCode"] == 2 and info["versionName"] == "2.0"
    assert info["files"][0]["sha256"] == hashlib.sha256((folder / "base.apk").read_bytes()).hexdigest()
    assert info["signer"]["sha256"] == hashlib.sha256(repo.apk_signer.certificate).hexdigest()
    assert info["signer"]["schemes"] == [1, 2]
    assert info["verified"] == {"index_signature": True, "file_hash": True, "apk_signature": True,
                                "signer_in_index": True}
    assert info["repo_fingerprint"] == repo.fingerprint
    assert info["fetched_at"].endswith("Z") and "T" in info["fetched_at"]
    assert info["source_url"] == f"{REPO_URL}/org.example.one_2.apk"
    assert not [p for p in (tmp_path / "out").rglob("*") if ".part" in p.name or ".fetch-" in p.name]


def test_happy_fetching_the_same_file_again_reuses_the_folder(tmp_path, repo):
    a = service.fetch_fdroid("org.example.one", tmp_path / "out", repo=repo.repo,
                             cache_root=tmp_path / "c", opener=repo.publish())
    b = service.fetch_fdroid("org.example.one", tmp_path / "out", repo=repo.repo,
                             cache_root=tmp_path / "c", opener=repo.publish())
    assert a == b


def test_sad_an_apk_whose_bytes_differ_from_the_index_hash_is_deleted_not_kept(tmp_path, repo):
    opener = repo.publish()
    key = f"{REPO_URL}/org.example.one_2.apk"
    data = bytearray(opener.routes[key])
    data[200] ^= 0x01
    opener.routes[key] = bytes(data)
    with pytest.raises(VerifyError, match="SHA-256"):
        service.fetch_fdroid("org.example.one", tmp_path / "out", repo=repo.repo,
                             cache_root=tmp_path / "c", opener=opener)
    assert not [p for p in (tmp_path / "out").rglob("*") if p.is_file()]


def test_sad_an_apk_signed_by_a_key_the_index_does_not_name_is_refused(tmp_path, apk_signer):
    impostor = make_signer("impostor")
    r = Repo(apk_signer)
    evil = F.make_apk(impostor, schemes=(1, 2), package="org.example.one", version_code=2, version_name="2.0")
    r.apks["org.example.one"][1] = evil
    r.index = r.build_packages()
    # the index names the real developer's certificate, as a real index would
    for v in r.index["org.example.one"]["versions"].values():
        v["manifest"]["signer"]["sha256"] = [hashlib.sha256(apk_signer.certificate).hexdigest()]
    with pytest.raises(VerifyError, match="certificate is not one the index names"):
        service.fetch_fdroid("org.example.one", tmp_path / "out", repo=r.repo, abi="arm64-v8a",
                             cache_root=tmp_path / "c", opener=r.publish())
    assert not [p for p in (tmp_path / "out").rglob("*") if p.is_file()]


def test_sad_an_unsigned_apk_with_a_good_hash_is_refused(tmp_path, apk_signer):
    r = Repo(apk_signer)
    unsigned = F.zip_of(F.apk_entries(package="org.example.one", version_code=2, version_name="2.0"))
    r.apks["org.example.one"][1] = unsigned
    r.index = r.build_packages()
    with pytest.raises(VerifyError, match="no signature"):
        service.fetch_fdroid("org.example.one", tmp_path / "out", repo=r.repo, abi="arm64-v8a",
                             cache_root=tmp_path / "c", opener=r.publish())


def test_sad_an_index_without_hash_signer_or_with_a_hostile_file_name_is_refused(tmp_path, repo):
    version = {"file_name": "/ok.apk", "sha256": "", "size": 5, "signers": ["a" * 64], "version_name": "1",
               "version_code": 1}
    for change in ({"sha256": ""}, {"signers": []}, {"file_name": "/../x.apk", "sha256": "a" * 64},
                   {"file_name": "x.apk", "sha256": "a" * 64}, {"size": 0, "sha256": "a" * 64}):
        with pytest.raises(VerifyError):
            fdroid.download_version(repo.repo, "org.example.one", {**version, **change}, tmp_path,
                                    opener=repo.publish())


def test_sad_a_package_that_is_not_in_the_repository(tmp_path, repo):
    with pytest.raises(FetchError, match="not in the repository"):
        service.fdroid_versions("org.nothing", repo.repo, cache_root=tmp_path, opener=repo.publish())


def test_sad_a_404_a_redirect_to_another_host_and_a_stalled_download_are_errors_not_hangs(tmp_path, repo):
    opener = repo.publish()
    del opener.routes[f"{REPO_URL}/entry.jar"]
    with pytest.raises(FetchError, match="HTTP 404"):
        fdroid.update_index(repo.repo, tmp_path, opener=opener)
    opener = repo.publish()
    opener.routes[f"{REPO_URL}/entry.jar"] = (302, "https://evil.example.com/entry.jar")
    with pytest.raises(FetchError, match="not a GitHub host|refused"):
        fdroid.update_index(repo.repo, tmp_path, opener=opener)
    opener = repo.publish()
    opener.routes[f"{REPO_URL}/entry.jar"] = urllib.error.URLError(TimeoutError("timed out"))
    with pytest.raises(FetchError, match="no answer"):
        fdroid.update_index(repo.repo, tmp_path, opener=opener)


def test_sad_cancel_stops_a_download_between_chunks(tmp_path, repo):
    import threading

    cancel = threading.Event()
    cancel.set()
    with pytest.raises(Cancelled):
        service.fetch_fdroid("org.example.one", tmp_path / "out", repo=repo.repo,
                             cache_root=tmp_path / "c", opener=repo.publish(), cancel=cancel)


def test_sad_the_paranoid_security_mode_blocks_fetching(tmp_path, repo, monkeypatch):
    monkeypatch.setenv("AXROSS_SECURITY_MODE", "paranoid")
    from core import security_mode
    security_mode.set_policy("paranoid")
    try:
        with pytest.raises(FetchError, match="paranoid"):
            service.search_fdroid("x", repo.repo, cache_root=tmp_path, opener=repo.publish())
    finally:
        security_mode.set_policy("normal")
