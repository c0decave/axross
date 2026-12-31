"""GitHub and GitLab releases: find the APKs, download one, verify it.

* The release list comes from the project's API (GitHub: ``api.github.com``;
  GitLab: ``gitlab.com/api/v4``), every asset URL must be https on a host of
  the project's own list (the redirect targets of the downloads included).
* The hash: GitHub's asset ``digest`` (``sha256:...``), else a checksum file
  that sits in the same release (``<asset>.sha256``, ``SHA256SUMS``...); with
  none the download is still checked by its own signature, and the result says
  that no published hash was there.
* The APK's signature (v1 / v2 / v3) must verify. The signer is pinned on
  first use (TOFU, :mod:`core.fetch_app.settings`): a later release signed
  with another certificate is refused until the user accepts the change.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit

from core import self_update as SU
from core.fetch_app import apk_verify, consts, layout, net
from core.fetch_app import settings as S
from core.fetch_app.analyse.limits import clean
from core.fetch_app.model import AppRef, FetchError, VerifyError, VersionInfo
from core.fetch_app.settings import FetchSettings

_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_GROUP = re.compile(r"^[A-Za-z0-9_.-]{1,100}(?:/[A-Za-z0-9_.-]{1,100}){1,8}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ABI_WORDS = (
    ("arm64-v8a", ("arm64-v8a", "arm64", "aarch64")),
    ("armeabi-v7a", ("armeabi-v7a", "armv7", "armeabi", "arm32")),
    ("x86_64", ("x86_64", "x86-64", "amd64", "x64")),
    ("x86", ("x86", "i386", "i686")),
)
#: Words (whole tokens of the asset name, split at every non-alphanumeric)
#: that mark a build that is not for users: ``app-debug.apk`` and
#: ``app-test.apk`` are refused, ``latest-release.apk`` and ``contest.apk`` are not.
_REJECT_TOKENS = frozenset({"debug", "unsigned", "test", "tests", "androidtest", "instrumented"})
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
_CHECKSUM_FILES = re.compile(r"(sha256sums?(\.txt)?|checksums?(\.txt)?|sha256(sum)?\.txt)\Z", re.I)


@dataclass
class Project:
    host: str            # github | gitlab
    path: str            # owner/repo (GitLab: group/sub/project)

    @property
    def key(self) -> str:
        return f"{self.host}:{self.path.lower()}"


def parse_project(text: str) -> Project:
    """A repository from its address (``https://github.com/o/r``, also with a
    trailing ``/releases``) or ``github:o/r`` / ``gitlab:g/p``."""
    text = (text or "").strip()
    if re.match(r"^(github|gitlab):", text, re.I):
        host, _, path = text.partition(":")
        host = host.lower()
        path = path.strip("/")
    else:
        try:
            parts = urlsplit(text)
            hostname = (parts.hostname or "").lower()
            port = parts.port
        except ValueError:
            raise FetchError("the repository address is malformed") from None
        if parts.scheme != "https" or port not in (None, 443) or parts.username:
            raise FetchError("a repository address must be https://github.com/... or "
                             "https://gitlab.com/...")
        host = {"github.com": "github", "www.github.com": "github", "gitlab.com": "gitlab"}.get(hostname, "")
        if not host:
            raise FetchError("only github.com and gitlab.com repositories are taken")
        path = parts.path.strip("/")
        segments = path.split("/")
        if "-" in segments:                      # gitlab: group/p/-/releases
            segments = segments[:segments.index("-")]
        elif host == "github":
            segments = segments[:2]
        path = "/".join(segments)
    path = re.sub(r"\.git$", "", path)
    if host == "github":
        owner, _, repo = path.partition("/")
        if not (_NAME.fullmatch(owner) and _NAME.fullmatch(repo)) or "/" in repo:
            raise FetchError("a GitHub repository is owner/repo")
    elif host == "gitlab":
        if not _GROUP.fullmatch(path):
            raise FetchError("a GitLab repository is group/project")
    else:
        raise FetchError("only github.com and gitlab.com repositories are taken")
    if any(seg in (".", "..") for seg in path.split("/")):
        raise FetchError("the repository path is not accepted")
    return Project(host, path)


def hosts_of(project: Project) -> frozenset[str]:
    return SU.ALLOWED_HOSTS if project.host == "github" else consts.GITLAB_HOSTS


def guess_abis(name: str) -> list[str]:
    low = name.lower()
    found = []
    for abi, words in _ABI_WORDS:
        if any(re.search(rf"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])", low) for w in words):
            found.append(abi)
    if "x86_64" in found and "x86" in found:
        found.remove("x86")
    return found


def score_asset(name: str) -> int:
    """Higher is the better default; negative = refused."""
    low = name.lower()
    if not low.endswith(".apk"):
        return -1
    if _REJECT_TOKENS & set(_TOKEN_SPLIT.split(low[:-4])):
        return -1
    score = 10
    if "universal" in low or not guess_abis(low):
        score += 5
    if "release" in low:
        score += 1
    return score


def _http_url(url: str, project: Project) -> str:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        raise FetchError("an asset address is malformed") from None
    if parts.scheme != "https" or host not in hosts_of(project) or port not in (None, 443) \
            or parts.username:
        raise FetchError(f"an asset address ({host or '?'}) is not on a host of this "
                         f"{project.host} project: refused")
    return url


def _api_json(url: str, project: Project, opener, cancel):
    data = net.get(url, hosts_of(project), max_bytes=consts.MAX_API_JSON, opener=opener,
                   cancel=cancel, accept="application/vnd.github+json" if project.host == "github"
                   else "application/json")
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        raise FetchError("the API's answer is no JSON") from None


def list_versions(project: Project, *, opener=None, cancel=None, limit: int = 30) -> AppRef:
    """The APK assets of the project's latest *limit* releases."""
    if project.host == "github":
        url = f"{consts.GITHUB_API}/repos/{project.path}/releases?per_page={limit}"
    else:
        url = f"{consts.GITLAB_API}/projects/{quote(project.path, safe='')}/releases?per_page={limit}"
    releases = _api_json(url, project, opener, cancel)
    if not isinstance(releases, list):
        raise FetchError("the API's answer is not a list of releases")
    app = AppRef(source=project.host, package=project.path, name=project.path.rsplit("/", 1)[-1])
    for release in releases[:limit]:
        if not isinstance(release, dict) or release.get("draft"):
            continue
        tag = clean(release.get("tag_name") or "", 100)
        title = clean(release.get("name") or tag, 200)
        when = clean(release.get("published_at") or release.get("released_at") or "", 40)
        pre = bool(release.get("prerelease") or release.get("upcoming_release"))
        assets = _assets_of(project, release)
        sums = [a for a in assets if _CHECKSUM_FILES.search(a["name"]) or
                a["name"].lower().endswith((".sha256", ".sha256sum"))]
        for asset in assets:
            quality = score_asset(asset["name"])
            if quality < 0:
                continue
            try:
                _http_url(asset["url"], project)
            except FetchError:
                continue
            version = VersionInfo(
                version_name=tag.lstrip("vV") or title, version_code=0, apk_url=asset["url"],
                size=asset["size"], sha256=asset["sha256"], abis=guess_abis(asset["name"]),
                file_name=asset["name"], variant=asset["name"], release=title, published=when)
            version.checksum_urls = [s["url"] for s in sums]
            version.score = quality
            version.prerelease = pre
            if pre:
                version.release = f"{title} (pre-release)"
            app.versions.append(version)
    return app


def _assets_of(project: Project, release: dict) -> list[dict]:
    out = []
    if project.host == "github":
        raw = release.get("assets") if isinstance(release.get("assets"), list) else []
        for a in raw[:200]:
            if not isinstance(a, dict) or not isinstance(a.get("name"), str):
                continue
            digest = a.get("digest")
            sha = ""
            if isinstance(digest, str) and digest.lower().startswith("sha256:") \
                    and _HEX64.fullmatch(digest[7:].lower()):
                sha = digest[7:].lower()
            size = a.get("size")
            out.append({"name": clean(a["name"], 200), "url": str(a.get("browser_download_url") or ""),
                        "size": size if isinstance(size, int) and not isinstance(size, bool) else 0,
                        "sha256": sha})
    else:
        links = (release.get("assets") or {}).get("links") if isinstance(release.get("assets"), dict) else []
        for a in (links if isinstance(links, list) else [])[:200]:
            if not isinstance(a, dict) or not isinstance(a.get("name"), str):
                continue
            url = str(a.get("direct_asset_url") or a.get("url") or "")
            out.append({"name": clean(a["name"], 200), "url": url, "size": 0, "sha256": ""})
    return out


def pick_asset(app: AppRef, abi: str = "", release: str = "") -> VersionInfo:
    """The default asset: the newest release's best-scored APK for *abi*.
    Pre-releases are only taken when nothing else is listed or when *release*
    (a tag or title) names one."""
    candidates = [v for v in app.versions if not release or release in (v.version_name, v.release)]
    if not release:
        stable = [v for v in candidates if not v.prerelease]
        candidates = stable or candidates
    if not candidates:
        raise FetchError("the project has no APK in its releases")
    first_release = candidates[0].release
    pool = [v for v in candidates if v.release == first_release]
    if abi:
        fit = [v for v in pool if not v.abis or abi in v.abis]
        pool = fit or pool
    return max(pool, key=lambda v: (bool(abi) and abi in v.abis, v.score, -pool.index(v)))


def published_hash(version: VersionInfo, project: Project, opener, cancel) -> str:
    """The SHA-256 the release publishes for *version* ("" when none)."""
    if version.sha256:
        return version.sha256
    for url in version.checksum_urls[:4]:
        try:
            body = net.get(_http_url(url, project), hosts_of(project), max_bytes=consts.MAX_SUMS,
                           opener=opener, cancel=cancel).decode("utf-8", "replace")
        except FetchError:
            continue
        lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
        for line in lines:
            m = re.fullmatch(r"^([0-9A-Fa-f]{64})\s+\*?(.+)$", line)
            if m and m.group(2).strip().split("/")[-1] == version.file_name:
                return m.group(1).lower()
        if len(lines) == 1:
            m = re.match(r"^([0-9A-Fa-f]{64})(\s|$)", lines[0])
            if m and _checksum_file_of(url) == version.file_name:
                return m.group(1).lower()
    return ""


def _checksum_file_of(url: str) -> str:
    """The asset a one-line checksum file named by *url* belongs to:
    ``app.apk.sha256`` -> ``app.apk`` (exactly, not a substring of another name)."""
    from urllib.parse import unquote

    leaf = unquote(urlsplit(url).path.rsplit("/", 1)[-1])
    for suffix in (".sha256sum", ".sha256"):
        if leaf.lower().endswith(suffix):
            return leaf[:-len(suffix)]
    return ""


class SignerChanged(VerifyError):
    """The release is signed with another certificate than the pinned one."""

    def __init__(self, text: str, fingerprint: str = "", pinned: str = "") -> None:
        super().__init__(text)
        self.fingerprint, self.pinned = fingerprint, pinned


class RepoIdChanged(SignerChanged):
    """The pinned name is another repository now (its numeric id differs). Not
    answered by "download anyway": the pin is forgotten (``--fetch-forget-pin``
    / the dialog's "Forget pin") and the next fetch is a first use again."""


class SignerUnknown(VerifyError):
    """First use: the project has no pin yet. Nothing is pinned until the user
    has seen the signer's fingerprint and accepted it (``accept_signer``)."""

    def __init__(self, text: str, fingerprint: str = "", schemes: str = "") -> None:
        super().__init__(text)
        self.fingerprint, self.schemes = fingerprint, schemes


def _repo_info(project: Project, opener, cancel) -> tuple[int, str]:
    """(the numeric id, the canonical path) of the project (one API call);
    (0, "") when it cannot be read."""
    if project.host == "github":
        url = f"{consts.GITHUB_API}/repos/{project.path}"
    else:
        url = f"{consts.GITLAB_API}/projects/{quote(project.path, safe='')}"
    try:
        data = _api_json(url, project, opener, cancel)
    except FetchError as exc:
        from core.fetch_app.model import Cancelled
        if isinstance(exc, Cancelled):
            raise
        return 0, ""
    if not isinstance(data, dict):
        return 0, ""
    ident = data.get("id")
    ident = ident if isinstance(ident, int) and not isinstance(ident, bool) and ident > 0 else 0
    name = data.get("full_name") if project.host == "github" else data.get("path_with_namespace")
    name = name if isinstance(name, str) and _GROUP.fullmatch(name) else ""
    return ident, name


def _repo_id(project: Project, opener, cancel) -> int:
    """The numeric id of the project (one API call), 0 when it cannot be read."""
    return _repo_info(project, opener, cancel)[0]


def _check_asset_url(url: str, project: Project, canonical: str = "") -> list[str]:
    """Refuse a GitHub asset that is not under the listed project's own path
    (the listing and the download must name the same project); the warnings
    for a GitLab asset that lies outside it."""
    parts = urlsplit(url)
    inside = any(parts.path.lower().startswith(f"/{name.lower()}/")
                 for name in (project.path, canonical) if name)
    if project.host == "github":
        if (parts.hostname or "").lower() != "github.com" or not inside:
            raise FetchError(f"the asset address does not belong to {project.path}: refused")
        return []
    return [] if inside else ["the asset is hosted outside this GitLab project's own path"]


def download_version(project: Project, version: VersionInfo, output_dir, settings: FetchSettings,
                     identify, *, opener=None, cancel=None, progress=None,
                     accept_signer_change: bool = False, accept_signer: str = "",
                     save_settings=None, verify=None) -> Path:
    """Download, verify and file one release asset; the ``PKG-VERSION`` folder.

    *identify(path)* returns {"package", "versionName", "versionCode"} of the
    APK (read by the child process); *verify(path)* is the signature check
    (default: :func:`core.fetch_app.apk_verify.verify_apk_isolated`, in the
    child, cancellable); *save_settings* stores the new pin.

    Trust on first use is explicit: a project without a pin is refused with
    :class:`SignerUnknown` (carrying the signer's fingerprint) unless
    *accept_signer* is exactly that fingerprint - what the user saw and
    confirmed. A changed signer is refused with :class:`SignerChanged` unless
    *accept_signer* is the new fingerprint or *accept_signer_change* is set.
    A damaged settings file (the pins cannot be trusted) refuses the fetch."""
    if settings.damaged:
        raise FetchError("the pins file is damaged, so a signer cannot be checked against "
                         f"what was trusted before: {settings.damaged}. Repair or remove it "
                         "(a copy was kept); nothing is fetched from a trust-on-first-use "
                         "source until then.")
    url = _http_url(version.apk_url, project)
    # (a renamed project: the API names the new path the asset URLs now carry)
    repo_id, canonical = _repo_info(project, opener, cancel)
    url_warnings = _check_asset_url(url, project, canonical)
    out = layout.ensure_output(output_dir, project.host)
    staging = layout.stage(out)
    try:
        sha = published_hash(version, project, opener, cancel)
        apk = staging.file("base.apk")
        got_sha, got_size = net.download(
            url, hosts_of(project), apk, max_bytes=min(consts.MAX_APK_DOWNLOAD,
                                                       version.size or consts.MAX_APK_DOWNLOAD),
            expect_sha256=sha, expect_size=version.size if sha else 0, opener=opener,
            cancel=cancel, progress=progress)
        verification = (verify or (lambda p: apk_verify.verify_apk_isolated(p, cancel=cancel)))(apk)
        ident = identify(apk)
        package = ident.get("package") or project.path.replace("/", "_")
        vname = ident.get("versionName") or version.version_name
        vcode = int(ident.get("versionCode") or 0)
        warnings = list(verification.warnings) + url_warnings
        if not sha:
            warnings.append("the release publishes no hash for this file; only the APK's "
                            "own signature was checked")
        fingerprint = verification.certificate_sha256.lower()
        accepted = (accept_signer or "").strip().lower()
        pinned = settings.pins.get(project.key)
        known_id = settings.repo_ids.get(project.key, 0)
        new_pin, changed = False, False
        if pinned and known_id and repo_id != known_id:
            raise RepoIdChanged(
                f"{project.path} is now another repository than the one pinned (its numeric id "
                f"{'could not be read' if not repo_id else 'changed'}): the name may have been "
                "re-registered by someone else after a rename or transfer. Refused. If you "
                "know the project moved, forget its pin (--fetch-forget-pin " + project.key +
                ") and fetch again to confirm the signer's fingerprint.",
                fingerprint, pinned)
        if pinned and pinned != fingerprint:
            if not (accept_signer_change or accepted == fingerprint):
                raise SignerChanged(
                    f"{project.path} was signed with another certificate before "
                    f"({pinned[:16]}...) than this release ({fingerprint[:16]}...): refused. "
                    "A changed signer can mean a hijacked release.", fingerprint, pinned)
            warnings.append("the signer changed since the last fetch and was accepted")
            new_pin = changed = True
        elif not pinned:
            if accepted != fingerprint:
                raise SignerUnknown(
                    f"first fetch from {project.path}: its signing certificate has the "
                    f"SHA-256 fingerprint {fingerprint.upper()}. Nothing proves it is the "
                    "developer's; accept it only if you can check it elsewhere.",
                    fingerprint, verification.scheme_text)
            new_pin = True
        elif not known_id and repo_id:
            new_pin = True              # (an older pin: remember the repository id too)
        def store_pin() -> None:
            if not new_pin:
                return
            S.set_pin(settings, project.key, fingerprint, repo_id)
            if save_settings is not None:
                save_settings(settings)

        already = layout.existing_match(out, package, vname, got_sha)
        if already is not None:
            store_pin()
            return already
        info = layout.info_json(
            source=project.host, package=package, version_name=vname, version_code=vcode,
            source_url=url,
            files=[{"name": "base.apk", "role": "base", "size": got_size, "sha256": got_sha,
                    "original_name": version.file_name}],
            signer_sha256=verification.certificate_sha256, schemes=verification.verified_schemes,
            verified={"index_signature": None, "file_hash": bool(sha), "apk_signature": True,
                      "signer_pinned": bool(pinned) and not changed,
                      "signer_first_use_accepted": not pinned,
                      "signer_change_accepted": changed},
            abis=version.abis, variant=version.variant, repo=f"{project.host}:{project.path}",
            warnings=warnings, timestamps={"release": version.published},
            extra={"release": version.release})
        folder = layout.commit(out, staging, package, vname, [("base.apk", "base.apk")], info)
        store_pin()
        return folder
    finally:
        staging.discard()
