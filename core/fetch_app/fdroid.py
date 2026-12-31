"""F-Droid repositories: the signed index, search, and a verified download.

The trust chain, step by step (every step fails closed):

1. ``<repo>/entry.jar`` is fetched and its JAR signature checked
   (:mod:`core.fetch_app.jar_verify`); the signer's certificate SHA-256 must
   equal the repository's **pinned fingerprint** - for the official
   repository the one in :mod:`core.fetch_app.consts`, for a repository the
   user added the one typed with it. An index signed by anyone else is refused.
2. ``entry.json`` (covered by that signature) names ``index-v2.json`` and the
   diffs with their SHA-256 and size. An entry older than the one seen last,
   or older than its own ``maxAge`` days, is refused (replay).
3. The index (or one diff, when the cached state is one of the ``diffs``
   keys) is downloaded and its SHA-256 and size compared with entry.json;
   only then is it kept in the cache.
4. The index lists, per version, the APK's file name, SHA-256 and size and
   the SHA-256 of the signing certificate. The APK is downloaded, hashed
   against the index, then its own signature (v1 / v2 / v3) is verified and
   its certificate must be one of the index's.

Searching and reading the (large) index is done by the child process
(:mod:`core.fetch_app.worker`); this module's network and verification work
runs on a worker thread of the GUI or in the CLI.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from core.fetch_app import apk_verify, consts, jar_verify, layout, net
from core.fetch_app.model import FetchError, VerifyError, VersionInfo
from core.fetch_app.settings import Repo

_INDEX_NAME = re.compile(r"^/[A-Za-z0-9._-]{1,100}(?:/[A-Za-z0-9._-]{1,100}){0,3}\.json$")
_APK_NAME = re.compile(r"^/[A-Za-z0-9._+-]{1,200}\.apk$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_CLOCK_SKEW_MS = 2 * 24 * 3600 * 1000


@dataclass
class Entry:
    timestamp: int
    max_age_days: int
    index: dict
    diffs: dict[str, dict]
    signer_sha256: str = ""
    warnings: list[str] = field(default_factory=list)


@dataclass
class IndexView:
    """What the child reads: the base index file and the diffs to apply."""
    repo: Repo
    base: str
    diffs: list[str]
    timestamp: int
    entry: Entry | None = None

    def as_request(self) -> dict:
        return {"base": self.base, "diffs": list(self.diffs), "repo_url": self.repo.url}


def repo_hosts(repo: Repo) -> frozenset[str]:
    return frozenset({(urlsplit(repo.url).hostname or "").lower()})


def cache_dir(repo: Repo, root=None) -> Path:
    base = Path(root) if root is not None else Path.home() / ".cache" / "axross" / "fetch_app"
    import hashlib

    key = hashlib.sha256(repo.url.encode()).hexdigest()[:16]
    return base / "fdroid" / key


def _entry_file(entry: dict, what: str) -> dict:
    if not isinstance(entry, dict):
        raise VerifyError(f"entry.json: {what} is malformed")
    name, sha, size = entry.get("name"), entry.get("sha256"), entry.get("size")
    if not isinstance(name, str) or not _INDEX_NAME.fullmatch(name) or ".." in name:
        raise VerifyError(f"entry.json: the name of {what} is not accepted")
    if not isinstance(sha, str) or not _HEX64.fullmatch(sha.lower()):
        raise VerifyError(f"entry.json: the SHA-256 of {what} is malformed")
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise VerifyError(f"entry.json: the size of {what} is malformed")
    return {"name": name, "sha256": sha.lower(), "size": size}


def parse_entry(raw: bytes, *, now_ms: int | None = None) -> Entry:
    """The checked content of entry.json (see the module)."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise VerifyError("entry.json is no JSON") from None
    if not isinstance(data, dict):
        raise VerifyError("entry.json is malformed")
    ts = data.get("timestamp")
    if not isinstance(ts, int) or isinstance(ts, bool) or ts <= 0:
        raise VerifyError("entry.json has no timestamp")
    age = data.get("maxAge", consts.DEFAULT_MAX_AGE_DAYS)
    if not isinstance(age, int) or isinstance(age, bool) or not 0 < age <= 3650:
        age = consts.DEFAULT_MAX_AGE_DAYS
    age = min(age, consts.MAX_AGE_CAP_DAYS)
    now = int(time.time() * 1000) if now_ms is None else now_ms
    if now - ts > age * 24 * 3600 * 1000:
        raise VerifyError(f"the index is older than its own maxAge of {age} days "
                          f"(a replayed index?)")
    if ts - now > _CLOCK_SKEW_MS:
        raise VerifyError("the index's timestamp lies in the future")
    index = _entry_file(data.get("index"), "the index")
    if index["size"] > consts.MAX_INDEX:
        raise VerifyError("the index is larger than allowed")
    diffs: dict[str, dict] = {}
    raw_diffs = data.get("diffs")
    if isinstance(raw_diffs, dict):
        for key, value in list(raw_diffs.items())[:200]:
            if isinstance(key, str) and key.isdigit():
                try:
                    diffs[key] = _entry_file(value, "a diff")
                except VerifyError:
                    continue
    return Entry(ts, age, index, diffs)


def fetch_entry(repo: Repo, work_dir, *, opener=None, cancel=None, now_ms: int | None = None) -> Entry:
    """Fetch and verify entry.jar of *repo*; the checked Entry."""
    work = Path(work_dir)
    work.mkdir(parents=True, exist_ok=True)
    data = net.get(f"{repo.url}/entry.jar", repo_hosts(repo), max_bytes=consts.MAX_ENTRY_JAR,
                   opener=opener, cancel=cancel, accept="application/java-archive")
    jar = work / "entry.jar"
    layout.write_private(jar, data)
    raw, signature = jar_verify.verified_entry(jar, "entry.json")
    if signature.certificate_sha256.upper() != repo.fingerprint.upper():
        raise VerifyError(
            f"the repository {repo.url} is signed with a certificate "
            f"({signature.certificate_sha256.upper()[:16]}...) that is not the pinned "
            f"fingerprint ({repo.fingerprint.upper()[:16]}...): refused")
    entry = parse_entry(raw, now_ms=now_ms)
    entry.signer_sha256 = signature.certificate_sha256
    entry.warnings = list(signature.warnings)
    return entry


def update_index(repo: Repo, cache_root=None, *, opener=None, cancel=None, progress=None,
                 now_ms: int | None = None) -> IndexView:
    """Bring the cached index of *repo* up to date (a diff when the cached
    state is listed in entry.json, else the whole index); the IndexView."""
    folder = cache_dir(repo, cache_root)
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    entry = fetch_entry(repo, folder, opener=opener, cancel=cancel, now_ms=now_ms)
    state = _load_state(folder)
    hosts = repo_hosts(repo)
    seen = max(state["current"] if state else 0, _seen(repo, cache_root))
    if seen > entry.timestamp:
        raise VerifyError("the repository's index is older than the one seen before "
                          "(a rollback): refused")
    _remember(repo, entry.timestamp, cache_root)
    if state and state["current"] == entry.timestamp and (folder / "index-v2.json").is_file():
        return _view(repo, folder, state, entry)
    use_diff = bool(state) and str(state["current"]) in entry.diffs and \
        len(state["diffs"]) < consts.MAX_DIFFS_CHAINED and (folder / "index-v2.json").is_file()
    if use_diff:
        spec = entry.diffs[str(state["current"])]
        target = folder / f"diff-{state['current']}.json"
        net.download(repo.url + spec["name"], hosts, target, max_bytes=min(
            spec["size"], consts.MAX_DIFF), expect_sha256=spec["sha256"],
            expect_size=spec["size"], opener=opener, cancel=cancel, progress=progress)
        state = {"base": state["base"], "current": entry.timestamp,
                 "diffs": [*state["diffs"], state["current"]]}
    else:
        spec = entry.index
        target = folder / "index-v2.json"
        (folder / "state.json").unlink(missing_ok=True)   # none, until the new index is whole
        net.download(repo.url + spec["name"], hosts, target, max_bytes=spec["size"],
                     expect_sha256=spec["sha256"], expect_size=spec["size"], opener=opener,
                     cancel=cancel, progress=progress)
        for old in folder.glob("diff-*.json"):
            old.unlink(missing_ok=True)
        state = {"base": entry.timestamp, "current": entry.timestamp, "diffs": []}
    _save_state(folder, state)
    return _view(repo, folder, state, entry)


def _seen_path(cache_root) -> Path:
    """The file of the newest index timestamps seen per repository. It is not
    in the cache folder (deleting the cache must not forget it): under the
    settings folder, or, for a given *cache_root* (tests), beside it."""
    if cache_root is not None:
        return Path(cache_root) / "seen.json"
    from core.fetch_app import settings as S

    return S.settings_path().with_name("fetch_app_seen.json")


def _seen(repo: Repo, cache_root) -> int:
    try:
        data = json.loads(_seen_path(cache_root).read_text("utf-8"))
        value = data.get(repo.url)
        return value if isinstance(value, int) and not isinstance(value, bool) else 0
    except (OSError, ValueError, AttributeError, RecursionError):
        return 0


def _remember(repo: Repo, timestamp: int, cache_root) -> None:
    path = _seen_path(cache_root)
    try:
        try:
            data = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError, RecursionError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        if data.get(repo.url, 0) < timestamp:
            data[repo.url] = timestamp
            path.parent.mkdir(parents=True, exist_ok=True)
            layout.write_private(path, json.dumps(data).encode())
    except OSError:
        pass


def _view(repo: Repo, folder: Path, state: dict, entry: Entry) -> IndexView:
    diffs = [str(folder / f"diff-{ts}.json") for ts in state["diffs"]]
    return IndexView(repo, str(folder / "index-v2.json"), diffs, state["current"], entry)


def _load_state(folder: Path) -> dict | None:
    try:
        data = json.loads((folder / "state.json").read_text("utf-8"))
        if isinstance(data.get("current"), int) and isinstance(data.get("base"), int) \
                and isinstance(data.get("diffs"), list) \
                and all(isinstance(t, int) for t in data["diffs"]):
            return {"base": data["base"], "current": data["current"], "diffs": data["diffs"]}
    except (OSError, ValueError, AttributeError, RecursionError):
        pass
    return None


def _save_state(folder: Path, state: dict) -> None:
    layout.write_private(folder / "state.json", json.dumps(state).encode())


def version_from_dict(raw: dict) -> VersionInfo:
    return VersionInfo(
        version_name=raw["version_name"], version_code=raw["version_code"],
        apk_url=raw["apk_url"], size=raw.get("size", 0), sha256=raw.get("sha256", ""),
        signers=list(raw.get("signers", [])), abis=list(raw.get("abis", [])),
        file_name=raw.get("file_name", ""), min_sdk=raw.get("min_sdk", 0),
        target_sdk=raw.get("target_sdk", 0), variant=raw.get("file_name", "").lstrip("/"),
        anti_features=list(raw.get("anti_features", [])))


def pick_version(versions: list[dict], abi: str = "", code: int = 0, *, name: str = "",
                 signer: str = "") -> dict:
    """The version to fetch: *code* or *name* (the versionName) if given -
    an error when there is none, never a silent "latest" - else the highest
    version code. Among the files of that version the one that runs on *abi*
    (a build without native code runs everywhere; ABI-split builds share a
    version code) and is signed by *signer* (a certificate SHA-256 the index
    lists). A named ABI that fits none is an error."""
    pool = list(versions)
    if signer:
        wanted = signer.lower().replace(":", "")
        pool = [v for v in pool if wanted in v.get("signers", [])]
        if not pool:
            raise FetchError("no version is signed by that certificate")
    if code:
        pool = [v for v in pool if v["version_code"] == code]
        if not pool:
            raise FetchError(f"the repository has no version with the code {code}")
    if name:
        pool = [v for v in pool if v["version_name"] == name]
        if not pool:
            raise FetchError(f"the repository has no version named {name!r}")
    if not pool:
        raise FetchError("the repository lists no version of this app")
    target = max(v["version_code"] for v in pool)
    pool = [v for v in pool if v["version_code"] == target]
    if abi:
        fit = [v for v in pool if not v["abis"] or abi in v["abis"]]
        if not fit:
            # (no build of the newest version runs there: an older one may)
            older = [v for v in versions if not v["abis"] or abi in v["abis"]]
            if (code or name) or not older:
                raise FetchError(f"no version of this app runs on {abi}")
            return older[0]
        specific = [v for v in fit if abi in v["abis"]]
        return (specific or fit)[0]
    universal = [v for v in pool if not v["abis"]]
    return (universal or pool)[0]


def download_version(repo: Repo, package: str, version: dict, output_dir, *, opener=None,
                     cancel=None, progress=None, source_name: str = "fdroid",
                     index_timestamp: int = 0, verify=None) -> Path:
    """Download and verify one version; the finished ``PKG-VERSION`` folder.
    VerifyError (and nothing kept) when the hash or a signature fails."""
    name = version.get("file_name", "")
    if not isinstance(name, str) or not _APK_NAME.fullmatch(name):
        raise VerifyError("the index names an APK file that is not accepted")
    sha, size = version.get("sha256", ""), int(version.get("size") or 0)
    if not _HEX64.fullmatch(sha):
        raise VerifyError("the index has no SHA-256 for this APK: refused")
    if not version.get("signers"):
        raise VerifyError("the index names no signing certificate for this APK: refused")
    if size <= 0 or size > consts.MAX_APK_DOWNLOAD:
        raise VerifyError("the index's size for this APK is not accepted")
    out = layout.ensure_output(output_dir, source_name)
    already = layout.existing_match(out, package, version["version_name"], sha)
    if already is not None:
        return already
    staging = layout.stage(out)
    try:
        apk = staging.file("base.apk")
        url = repo.url + name
        got_sha, got_size = net.download(url, repo_hosts(repo), apk, max_bytes=size,
                                         expect_sha256=sha, expect_size=size, opener=opener,
                                         cancel=cancel, progress=progress)
        verification = (verify or (lambda p: apk_verify.verify_apk_isolated(p, cancel=cancel)))(apk)
        if verification.certificate_sha256.lower() not in version["signers"]:
            raise VerifyError("the APK's signing certificate is not one the index names: "
                              f"{verification.certificate_sha256}")
        info = layout.info_json(
            source="fdroid", package=package, version_name=version["version_name"],
            version_code=version["version_code"], source_url=url,
            files=[{"name": "base.apk", "role": "base", "size": got_size, "sha256": got_sha,
                    "original_name": name.lstrip("/")}],
            signer_sha256=verification.certificate_sha256,
            schemes=verification.verified_schemes,
            verified={"index_signature": True, "file_hash": True, "apk_signature": True,
                      "signer_in_index": True},
            abis=version.get("abis", []), repo=repo.url,
            warnings=verification.warnings + (["the repository is not the official F-Droid"]
                                              if not repo.official else []),
            timestamps={"index": index_timestamp},
            extra={"repo_fingerprint": repo.fingerprint,
                   "anti_features": version.get("anti_features", [])})
        return layout.commit(out, staging, package, version["version_name"],
                             [("base.apk", "base.apk")], info)
    finally:
        staging.discard()
