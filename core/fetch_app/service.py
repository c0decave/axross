"""The calls the dialog, the CLI, the scripting API and the MCP group make:
search, list versions, fetch, analyse. Blocking - run them on a worker
thread (ui.background_task) or in the CLI. Nothing here imports Qt.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from pathlib import Path

from core.fetch_app import fdroid, layout, releases, settings, worker
from core.fetch_app.model import AppRef, FetchError, VersionInfo
from core.fetch_app.settings import FetchSettings, Repo

Progress = Callable[[int, int], None]


def require_network() -> None:
    """Fetching reaches the network: the paranoid security mode forbids it
    (analysing a local file does not)."""
    from core.security_mode import is_paranoid

    if is_paranoid():
        raise FetchError("the security mode 'paranoid' blocks fetching apps from the network")


def parse_source(text: str) -> tuple[str, str, str]:
    """``(source, id, version)`` of a spec: ``fdroid:PKG[@CODE]``, ``github:o/r[@TAG]``,
    ``gitlab:g/p[@TAG]`` or a github.com / gitlab.com address."""
    text = (text or "").strip()
    version = ""
    if "@" in text and not text.lower().startswith("https://"):
        text, _, version = text.rpartition("@")
    if text.lower().startswith("fdroid:"):
        package = text[7:].strip()
        if not package or not all(c.isalnum() or c in "._" for c in package) or len(package) > 200:
            raise FetchError("an F-Droid package name has letters, digits, dots and underscores")
        return "fdroid", package, version
    project = releases.parse_project(text)
    return project.host, project.path, version


def find_repo(cfg: FetchSettings, url: str = "") -> Repo:
    """The configured repository named by *url* (empty: the official one)."""
    if not url:
        return settings.OFFICIAL
    url = settings.check_repo_url(url)
    for repo in cfg.all_repos():
        if repo.url == url:
            return repo
    raise FetchError("this repository is not known; add it with its fingerprint first")


def search_fdroid(query: str, repo: Repo = settings.OFFICIAL, *, cache_root=None, opener=None,
                  cancel: threading.Event | None = None, progress: Progress | None = None) -> list[AppRef]:
    require_network()
    view = fdroid.update_index(repo, cache_root, opener=opener, cancel=cancel, progress=progress)
    result = worker.run("fdroid_search", {**view.as_request(), "query": query}, cancel=cancel)
    return [AppRef(source="fdroid", package=r["package"], name=r["name"], summary=r["summary"],
                   repo=r["repo"]) for r in result["results"]]


def fdroid_versions(package: str, repo: Repo = settings.OFFICIAL, *, cache_root=None, opener=None,
                    cancel: threading.Event | None = None,
                    progress: Progress | None = None) -> tuple[AppRef, int]:
    """(the app with its versions, the index timestamp)."""
    require_network()
    view = fdroid.update_index(repo, cache_root, opener=opener, cancel=cancel, progress=progress)
    result = worker.run("fdroid_package", {**view.as_request(), "package": package}, cancel=cancel)
    pkg = result.get("package")
    if not pkg:
        raise FetchError(f"{package} is not in the repository {repo.url}")
    app = AppRef(source="fdroid", package=pkg["package"], name=pkg["name"], summary=pkg["summary"],
                 repo=repo.url, versions=[fdroid.version_from_dict(v) for v in pkg["versions"]])
    app.raw_versions = pkg["versions"]       # type: ignore[attr-defined]
    return app, view.timestamp


def fetch_fdroid(package: str, output_dir, *, repo: Repo = settings.OFFICIAL, abi: str = "",
                 version_code: int = 0, version_name: str = "", signer: str = "", cache_root=None,
                 opener=None, cancel: threading.Event | None = None,
                 progress: Progress | None = None) -> Path:
    """Fetch *package* from *repo*; the version by *version_code* or
    *version_name* (never "the latest" when one is named and absent), the
    variant by *abi* and *signer* (a certificate SHA-256 the index lists)."""
    app, timestamp = fdroid_versions(package, repo, cache_root=cache_root, opener=opener,
                                     cancel=cancel, progress=progress)
    chosen = fdroid.pick_version(app.raw_versions, abi, version_code,   # type: ignore[attr-defined]
                                 name=version_name, signer=signer)
    return fdroid.download_version(repo, package, chosen, output_dir, opener=opener, cancel=cancel,
                                   progress=progress, index_timestamp=timestamp)


def release_versions(text, *, opener=None, cancel: threading.Event | None = None) -> AppRef:
    """The APK assets of the project *text* (an address, ``github:o/r``, or a
    :class:`~core.fetch_app.releases.Project`)."""
    require_network()
    project = text if isinstance(text, releases.Project) else releases.parse_project(text)
    return releases.list_versions(project, opener=opener, cancel=cancel)


def fetch_release(text, version: VersionInfo | None, output_dir, cfg: FetchSettings, *,
                  abi: str = "", tag: str = "", opener=None, cancel: threading.Event | None = None,
                  progress: Progress | None = None, accept_signer_change: bool = False,
                  accept_signer: str = "", save: bool = True, verify=None) -> Path:
    """Fetch a release asset of the project *text* (a string or the
    :class:`~core.fetch_app.releases.Project` that was listed: the dialog passes
    that one, never the text of its box). *accept_signer* is the fingerprint the
    user confirmed on first use (or after a change)."""
    require_network()
    project = text if isinstance(text, releases.Project) else releases.parse_project(text)
    if version is None:
        app = releases.list_versions(project, opener=opener, cancel=cancel)
        version = releases.pick_asset(app, abi, tag)
    return releases.download_version(
        project, version, output_dir, cfg, identify=lambda p: worker.run("identify", {"path": str(p)},
                                                                        cancel=cancel),
        opener=opener, cancel=cancel, progress=progress, accept_signer_change=accept_signer_change,
        accept_signer=accept_signer, save_settings=settings.save if save else None, verify=verify)


def analyse(path, *, cancel: threading.Event | None = None, timeout: float | None = None) -> dict:
    """The analysis dict of the local APK or IPA *path* (a child process)."""
    kwargs = {"timeout": timeout} if timeout else {}
    return worker.run("analyse", {"path": str(path), "name": Path(str(path)).name}, cancel=cancel,
                      **kwargs)


def write_report(report: dict, folder, *, markdown: bool = True) -> list[Path]:
    """analysis.json (and analysis.md) next to a fetched app."""
    from core.fetch_app.analyse import report as R

    out = [Path(folder) / "analysis.json"]
    layout.write_private(out[0], R.to_json(report).encode("ascii"))
    if markdown:
        out.append(Path(folder) / "analysis.md")
        layout.write_private(out[1], R.to_markdown(report).encode("utf-8"))
    return out


def describe_fetch(folder) -> str:
    """What was verified for the fetched *folder*, in words, from its
    info.json - exactly the checks that ran, never a blanket "verified"."""
    import json

    try:
        info = json.loads((Path(folder) / "info.json").read_text("utf-8"))
        flags = info["verified"]
        signer = info["signer"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return "The fetched files could not be described (info.json is unreadable)."
    from core.fetch_app.analyse.limits import clean

    schemes = " + ".join(f"v{n}" for n in signer.get("schemes", []) if isinstance(n, int)) or "none"
    fingerprint = clean(str(signer.get("sha256", "")), 64).upper()
    parts = []
    if flags.get("index_signature"):
        parts.append("the repository index's signature was verified against the pinned "
                     "repository fingerprint")
    if flags.get("file_hash"):
        parts.append("the file's SHA-256 matches the " + ("signed index" if
                     flags.get("index_signature") else "hash published with the release"))
    else:
        parts.append("NO published hash was available: the file is checked only by its own signature")
    parts.append(f"APK signature {schemes}, signer SHA-256 {fingerprint}")
    if flags.get("signer_in_index"):
        parts.append("the signer is one the signed index lists")
    if flags.get("signer_pinned"):
        parts.append("the signer matches the pin from an earlier fetch")
    elif flags.get("signer_change_accepted"):
        parts.append("the signer CHANGED since the pin and you accepted the new one")
    elif flags.get("signer_first_use_accepted"):
        parts.append("first use: you accepted this signer and it is pinned now")
    return "; ".join(parts) + "."


def pin_key(spec: str) -> str:
    """The pin key of a GitHub / GitLab project (``github:o/r``, an address) or a
    Google Play app (``google-play:PACKAGE``)."""
    text = (spec or "").strip()
    head, _, rest = text.partition(":")
    if head.lower() in ("google-play", "play", "google") and rest:
        return f"google-play:{rest.strip().lower()}"
    return releases.parse_project(text).key


def forget_pin(spec: str, cfg: FetchSettings) -> tuple[str, bool]:
    """Forget the signer pin of *spec*; (its key, whether a pin existed)."""
    key = pin_key(spec)
    return key, settings.forget_pin(cfg, key)
