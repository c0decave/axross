#!/usr/bin/env python3
"""The supply-chain gate for binary tools: the programs Fetch app downloads on
demand (apkeep, ipatool), pinned by version and SHA-256 in
``core/fetch_app/tool_pins.py`` - the same principles as the Python and Rust
gates (docs/SUPPLY_CHAIN_GATE.md), for a pre-built binary.

``check`` fails on any problem; for every pin and platform:

1. **Pin shape**: every asset URL is the project's own GitHub release
   download URL (``https://github.com/<repo>/releases/download/<tag>/<file>``),
   the tag carries the version, the hashes are SHA-256 hex, the licence is
   one the project accepts (MIT, Apache-2.0, BSD).
2. **Release**: it exists on GitHub (the API), is neither a draft nor a
   pre-release, and was published when the pin says.
3. **Age**: published at least ``MIN_AGE_DAYS`` ago (``published_at``),
   unless ``build/young-release-exceptions.txt`` names the tool.
4. **Assets**: the release has the pinned file, and GitHub's ``digest`` of it
   (``sha256:...``) and its size equal the pin. ``--download`` fetches every
   asset, hashes it itself and, for an archive, the program inside it.
5. **Baseline** (``security/supply_chain_tools.json``): the version was
   recorded - licence, upstream URLs, release date, the digests seen - and
   the pin still equals what was recorded. A bump without a new entry fails.
6. **Dependency audit**: the lock of the tool (Cargo.lock of apkeep, go.sum of
   ipatool) reviewed against OSV before a release uses the pin; an entry that
   says ``pending`` is a notice (it fails with ``--strict``, as the release
   gate runs it).

    check   [--download] [--strict] [--offline]
    status

``--offline`` runs the checks that need no network (1 and 5).
Exit codes: 0 clean, 1 a problem, 2 the gate could not run.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http.client
import io
import json
import re
import sys
import tarfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.fetch_app import tool_pins  # noqa: E402

MIN_AGE_DAYS = 14
BASELINE = ROOT / "security" / "supply_chain_tools.json"
YOUNG_FILE = ROOT / "build" / "young-release-exceptions.txt"
ACCEPTED_LICENCES = ("MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause")
USER_AGENT = "axross-supply-chain-gate/1 (tools)"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX_ASSET = 256 << 20


class ToolGateError(Exception):
    """The gate could not run (network, a malformed answer)."""


@dataclass
class Problem:
    tool: str
    check: str
    message: str
    notice: bool = False

    def __str__(self) -> str:
        return f"{self.tool} [{self.check}] {self.message}"


def _open(request: urllib.request.Request, timeout: float, limit: int) -> bytes:
    """The body of *request*; three tries (GitHub resets connections now and then)."""
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:     # noqa: S310 - https
                return response.read(limit)
        except urllib.error.HTTPError:
            raise
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
            if attempt == 2:
                raise ToolGateError(f"{request.full_url}: {exc}") from exc
            time.sleep(2 * (attempt + 1))
    raise ToolGateError(request.full_url)


def github_release(repo: str, tag: str) -> dict:
    """The release *tag* of *repo* from GitHub's API."""
    url = f"https://api.github.com/repos/{repo}/releases/tags/{tag}"
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                                   "Accept": "application/vnd.github+json"})
    try:
        return json.loads(_open(request, 60, 8 << 20))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {}
        raise ToolGateError(f"{url}: HTTP {exc.code}") from exc
    except ValueError as exc:
        raise ToolGateError(f"{url}: not JSON") from exc


def download_bytes(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        data = _open(request, 300, MAX_ASSET + 1)
    except urllib.error.HTTPError as exc:
        raise ToolGateError(f"{url}: HTTP {exc.code}") from exc
    if len(data) > MAX_ASSET:
        raise ToolGateError(f"{url}: larger than {MAX_ASSET >> 20} MiB")
    return data


def _young_exceptions() -> set[str]:
    out: set[str] = set()
    try:
        for line in YOUNG_FILE.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            # a binary tool is "NAME==VERSION ..." - the exception covers that version only
            if parts and "==" in parts[0] and not line.startswith("#"):
                out.add(parts[0].lower())
    except OSError:
        pass
    return out


def load_baseline(path: Path = BASELINE) -> dict:
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return {}


def _parse_time(text: str) -> dt.datetime | None:
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def check_shape(pin: tool_pins.ToolPin) -> list[Problem]:
    out: list[Problem] = []

    def bad(check: str, message: str) -> None:
        out.append(Problem(pin.name, check, message))

    if pin.licence not in ACCEPTED_LICENCES:
        bad("licence", f"the licence {pin.licence!r} is not one the project accepts")
    if pin.version not in pin.tag:
        bad("pin", f"the tag {pin.tag!r} does not carry the version {pin.version}")
    if not pin.assets:
        bad("pin", "no asset is pinned")
    prefix = f"https://github.com/{pin.repo}/releases/download/{pin.tag}/"
    for key, asset in pin.assets.items():
        if not asset.url.startswith(prefix) or "/" in asset.url[len(prefix):] or "?" in asset.url:
            bad("pin", f"{key}: the URL is not the project's own release download URL")
        if not _HEX64.match(asset.sha256):
            bad("pin", f"{key}: the SHA-256 is not 64 lower-case hex digits")
        if asset.size <= 0:
            bad("pin", f"{key}: no size")
        if asset.archive:
            if asset.archive != "tar.gz" or not asset.member or not _HEX64.match(asset.member_sha256):
                bad("pin", f"{key}: the archive member is not pinned")
        elif asset.member or asset.member_sha256:
            bad("pin", f"{key}: a member is pinned for a file that is no archive")
    if _parse_time(pin.released) is None:
        bad("pin", "the release date is not an ISO time")
    return out


def check_baseline(pin: tool_pins.ToolPin, baseline: dict, *, strict: bool) -> list[Problem]:
    entry = (baseline.get(pin.name) or {}).get(pin.version)
    if not isinstance(entry, dict):
        return [Problem(pin.name, "baseline", f"{pin.name} {pin.version} was never recorded in "
                        "security/supply_chain_tools.json")]
    out: list[Problem] = []
    expect = {"licence": pin.licence, "upstream": pin.homepage, "released": pin.released,
              "release_url": pin.release_url}
    for field, value in expect.items():
        if entry.get(field) != value:
            out.append(Problem(pin.name, "baseline", f"the recorded {field} is {entry.get(field)!r}, "
                               f"the pin says {value!r}"))
    recorded = entry.get("digests") or {}
    wanted = {key: a.sha256 for key, a in pin.assets.items()}
    if recorded != wanted:
        out.append(Problem(pin.name, "baseline", "the pinned SHA-256 values differ from the recorded "
                           "ones: review the bump and record it"))
    members = {key: a.member_sha256 for key, a in pin.assets.items() if a.archive}
    if (entry.get("members") or {}) != members:
        out.append(Problem(pin.name, "baseline", "the pinned program hashes inside the archives differ "
                           "from the recorded ones"))
    status = entry.get("dependency_audit", "pending")
    if status == "pending":
        out.append(Problem(pin.name, "dependency-audit",
                           f"the lock file ({entry.get('lock', 'lock')}) is not reviewed against OSV yet",
                           notice=not strict))
    elif status == "reviewed":
        out.extend(_check_audit(pin, entry))
    else:
        out.append(Problem(pin.name, "dependency-audit", f"unknown audit state {status!r}"))
    return out


def _check_audit(pin: tool_pins.ToolPin, entry: dict) -> list[Problem]:
    """A 'reviewed' audit names its OSV result file, which must exist, carry as many
    advisories as recorded and have an assessment that says what was concluded."""
    audit = entry.get("audit")
    if not isinstance(audit, dict) or not audit.get("date") or len(str(audit.get("assessment", ""))) < 40:
        return [Problem(pin.name, "dependency-audit", "'reviewed' needs an audit record with a date and "
                        "an assessment")]
    try:
        data = json.loads((ROOT / str(audit.get("osv_file", ""))).read_text("utf-8"))
    except (OSError, ValueError):
        return [Problem(pin.name, "dependency-audit", f"the OSV result {audit.get('osv_file')!r} is missing")]
    if len(data.get("findings", [])) != audit.get("advisories"):
        return [Problem(pin.name, "dependency-audit", "the recorded advisory count differs from the OSV file")]
    return []


def check_release(pin: tool_pins.ToolPin, release: dict, now: dt.datetime, *, download: bool,
                  fetch: Callable[[str], bytes], young: set[str], strict: bool = False) -> list[Problem]:
    out: list[Problem] = []

    def bad(check: str, message: str) -> None:
        out.append(Problem(pin.name, check, message))

    if not release:
        return [Problem(pin.name, "release", f"the release {pin.tag} does not exist on GitHub "
                        f"({pin.repo})")]
    if release.get("draft") or release.get("prerelease"):
        bad("release", "the release is a draft or a pre-release")
    published = _parse_time(release.get("published_at", ""))
    if published is None:
        bad("release", "GitHub names no publication time")
    else:
        if release.get("published_at") != pin.released:
            bad("release", f"published {release.get('published_at')}, the pin says {pin.released}")
        age = (now - published).total_seconds() / 86400
        if age < MIN_AGE_DAYS and f"{pin.name}=={pin.version}".lower() not in young:
            bad("age", f"published {age:.1f} days ago; the minimum is {MIN_AGE_DAYS}")
    assets = {a.get("name"): a for a in release.get("assets", []) if isinstance(a, dict)}
    for key, pinned in pin.assets.items():
        name = pinned.url.rsplit("/", 1)[-1]
        found = assets.get(name)
        if found is None:
            bad("asset", f"{key}: the release has no file {name}")
            continue
        if found.get("browser_download_url") != pinned.url:
            bad("asset", f"{key}: the release's URL for {name} is not the pinned one")
        if found.get("size") != pinned.size:
            bad("asset", f"{key}: the size is {found.get('size')}, the pin says {pinned.size}")
        digest = str(found.get("digest") or "")
        if digest:
            if digest != f"sha256:{pinned.sha256}":
                bad("asset", f"{key}: GitHub's digest {digest} differs from the pinned SHA-256")
        elif not download:
            bad("asset", f"{key}: GitHub publishes no digest for {name}; run with --download")
        if download:
            out.extend(_check_download(pin, key, pinned, fetch))
    if not download:
        out.append(Problem(pin.name, "download", "the assets were not downloaded and hashed here: the "
                           "release gate runs 'check --download --strict'", notice=not strict))
    return out


def _check_download(pin, key, pinned, fetch) -> list[Problem]:
    try:
        data = fetch(pinned.url)
    except ToolGateError as exc:
        return [Problem(pin.name, "download", f"{key}: {exc}")]
    out = []
    if hashlib.sha256(data).hexdigest() != pinned.sha256:
        out.append(Problem(pin.name, "download", f"{key}: the downloaded file's SHA-256 differs from the pin"))
        return out
    if pinned.archive:
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
                member = next((m for m in tar if m.name == pinned.member), None)
                body = tar.extractfile(member).read() if member is not None and member.isreg() else None
        except (tarfile.TarError, OSError, EOFError) as exc:
            return [Problem(pin.name, "download", f"{key}: the archive cannot be read: {exc}")]
        if body is None:
            out.append(Problem(pin.name, "download", f"{key}: the archive has no {pinned.member}"))
        elif hashlib.sha256(body).hexdigest() != pinned.member_sha256:
            out.append(Problem(pin.name, "download", f"{key}: the program inside the archive differs from the pin"))
    return out


def run_check(pins: dict[str, tool_pins.ToolPin] | None = None, *, baseline: dict | None = None,
              fetch_release: Callable[[str, str], dict] = github_release,
              fetch: Callable[[str], bytes] = download_bytes, now: dt.datetime | None = None,
              download: bool = False, strict: bool = False, offline: bool = False) -> list[Problem]:
    pins = tool_pins.PINS if pins is None else pins
    baseline = load_baseline() if baseline is None else baseline
    now = now or dt.datetime.now(dt.timezone.utc)
    young = _young_exceptions()
    problems: list[Problem] = []
    for pin in pins.values():
        problems += check_shape(pin)
        problems += check_baseline(pin, baseline, strict=strict)
        if not offline:
            problems += check_release(pin, fetch_release(pin.repo, pin.tag), now, download=download,
                                      fetch=fetch, young=young, strict=strict)
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check")
    c.add_argument("--download", action="store_true", help="fetch every asset and hash it here")
    c.add_argument("--strict", action="store_true", help="notices (a pending dependency audit) fail")
    c.add_argument("--offline", action="store_true", help="only the checks that need no network")
    sub.add_parser("status")
    args = parser.parse_args(argv)
    if args.command == "status":
        baseline = load_baseline()
        for pin in tool_pins.PINS.values():
            entry = (baseline.get(pin.name) or {}).get(pin.version, {})
            print(f"{pin.name} {pin.version} {pin.licence} released {pin.released} "
                  f"audit={entry.get('dependency_audit', 'not recorded')}")
        return 0
    try:
        problems = run_check(download=args.download, strict=args.strict, offline=args.offline)
    except ToolGateError as exc:
        print(f"binary-tools gate could not run: {exc}", file=sys.stderr)
        return 2
    for problem in problems:
        print(("notice  " if problem.notice else "PROBLEM ") + str(problem))
    failed = [p for p in problems if not p.notice]
    print(f"binary tools: {len(tool_pins.PINS)} pinned, {len(failed)} problem(s), "
          f"{len(problems) - len(failed)} notice(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
