"""Fetch app's small settings file: ``~/.config/axross/fetch_app.json`` (0600).

Holds the destination folder, the extra F-Droid repositories the user
added (name, URL, pinned fingerprint) and the signer pins of GitHub /
GitLab projects (trust on first use: the first fetch stores the signer's
certificate SHA-256, a later change is refused until the user confirms).
No token and no password is ever written here.

Pins are what a first-use trust decision leaves behind, so they are handled
with care: a file that cannot be read whole (too large, not JSON, not an
object, an invalid pin) is **never** treated as "no pins" - a copy is kept
next to it (``fetch_app.json.bad-<hash>``), :attr:`FetchSettings.damaged`
says why, :func:`save` refuses to overwrite it, and fetching from a
trust-on-first-use source is refused until the user repairs or removes the
file. Writes are atomic and merged: :func:`save` and :func:`add_pin` take a
lock, read the file as it is on disk and add to it, so a pin written meanwhile
by the command line or a second window is kept. The file is plain JSON under
mode 0600: malware running as the same user can edit the pins, which no
pinning scheme in a user-owned file can prevent.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from core.fetch_app import consts
from core.fetch_app.layout import write_private
from core.fetch_app.model import FetchError

log = logging.getLogger(__name__)

CONFIG_DIR = Path.home() / ".config" / "axross"
_DEFAULT_CONFIG_DIR = CONFIG_DIR
MAX_FILE = 1 << 20
_HEX64 = re.compile(r"^[0-9A-Fa-f]{64}$")


def settings_path() -> Path:
    base = CONFIG_DIR if CONFIG_DIR != _DEFAULT_CONFIG_DIR else Path.home() / ".config" / "axross"
    return base / "fetch_app.json"


@dataclass
class Repo:
    name: str
    url: str
    fingerprint: str                      # SHA-256 hex, upper case

    @property
    def official(self) -> bool:
        return self.url == consts.FDROID_URL


OFFICIAL = Repo("F-Droid", consts.FDROID_URL, consts.FDROID_FINGERPRINT)


def normalize_fingerprint(text: str) -> str:
    """A fingerprint as hex (colons and spaces dropped), upper case; FetchError
    when it is no SHA-256."""
    cleaned = re.sub(r"[\s:]", "", text or "")
    if not _HEX64.fullmatch(cleaned):
        raise FetchError("a repository fingerprint is 64 hex digits (the SHA-256 of its "
                         "signing certificate)")
    return cleaned.upper()


def check_repo_url(url: str) -> str:
    """The repository URL, https only, no credentials, no query; no trailing slash."""
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise FetchError("the repository address is malformed") from None
    if parts.scheme != "https" or not host:
        raise FetchError("a repository address must be an https:// address")
    if parts.username or parts.password or parts.query or parts.fragment or port not in (None, 443):
        raise FetchError("a repository address has no credentials, port, query or fragment")
    path = parts.path.rstrip("/")
    if ".." in path.split("/") or not re.fullmatch(r"[A-Za-z0-9._~/%+-]*", path):
        raise FetchError("the repository path has characters that are not taken")
    return f"https://{host.lower()}{path}"


@dataclass
class FetchSettings:
    output_dir: str = str(Path.home() / "Downloads" / "axross-fetch")
    repos: list[Repo] = field(default_factory=list)
    pins: dict[str, str] = field(default_factory=dict)   # "github:o/r" -> cert sha256
    #: "github:o/r" -> the repository's numeric id when it was pinned (a renamed
    #: or re-registered name has another id)
    repo_ids: dict[str, int] = field(default_factory=dict)
    #: key -> when (epoch seconds) the pin was set; the newer decision wins a merge
    pin_times: dict[str, float] = field(default_factory=dict)
    #: key -> when the pin was forgotten (a tombstone: a stale window cannot bring it back)
    forgotten: dict[str, float] = field(default_factory=dict)
    #: Why the file could not be read whole ("" = it could, or there is none).
    damaged: str = ""

    def all_repos(self) -> list[Repo]:
        return [OFFICIAL, *self.repos]


_LOCK = threading.RLock()


def _read(path: Path) -> tuple[FetchSettings, str]:
    """(the settings as the file holds them, why it is damaged or "")."""
    result = FetchSettings()
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return result, ""
    except OSError as exc:
        return result, f"the settings file cannot be read: {exc.strerror or exc}"
    if size > MAX_FILE:
        return result, "the settings file is larger than allowed"
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError, RecursionError):
        return result, "the settings file is not valid JSON"
    if not isinstance(data, dict):
        return result, "the settings file is not a JSON object"
    problems = []
    out = data.get("output_dir")
    if isinstance(out, str) and out:
        result.output_dir = out
    raw_repos = data.get("repos", [])
    for raw in raw_repos[:50] if isinstance(raw_repos, list) else []:
        try:
            result.repos.append(Repo(str(raw["name"])[:80], check_repo_url(raw["url"]),
                                     normalize_fingerprint(raw["fingerprint"])))
        except (KeyError, TypeError, FetchError):
            log.warning("fetch app: a saved repository entry is invalid and skipped")
    pins = data.get("pins", {})
    if not isinstance(pins, dict):
        problems.append("its pins are not an object")
    else:
        for key, value in list(pins.items())[:1000]:
            if isinstance(key, str) and isinstance(value, str) and _HEX64.fullmatch(value):
                result.pins[key] = value.lower()
            else:
                problems.append("a pin is invalid")
        if len(pins) > 1000:
            problems.append("more pins than allowed")
    for name, target in (("pin_times", result.pin_times), ("forgotten", result.forgotten)):
        raw_times = data.get(name, {})
        if isinstance(raw_times, dict):
            for key, value in list(raw_times.items())[:2000]:
                if isinstance(key, str) and isinstance(value, (int, float)) \
                        and not isinstance(value, bool) and value == value:
                    target[key] = float(value)
    ids = data.get("repo_ids", {})
    if isinstance(ids, dict):
        for key, value in ids.items():
            if isinstance(key, str) and isinstance(value, int) and not isinstance(value, bool):
                result.repo_ids[key] = value
    return result, "; ".join(dict.fromkeys(problems))


def _keep_copy(path: Path) -> str:
    """Keep a copy of the damaged file *path*; its name ("" when it failed)."""
    try:
        raw = path.read_bytes()[:MAX_FILE + 1]
        copy = path.with_name(f"{path.name}.bad-{hashlib.sha256(raw).hexdigest()[:12]}")
        if not copy.exists():
            write_private(copy, raw)
        return copy.name
    except OSError:
        return ""


def load() -> FetchSettings:
    """The settings; a damaged file is kept as a copy and flagged in
    :attr:`FetchSettings.damaged`, never silently replaced by empty ones."""
    path = settings_path()
    result, why = _read(path)
    if why:
        copy = _keep_copy(path) if path.exists() else ""
        result.damaged = why + (f" (a copy was kept as {copy})" if copy else "")
        log.warning("fetch app: %s", result.damaged)
    return result


def _write(path: Path, settings: FetchSettings) -> None:
    data = {
        "output_dir": settings.output_dir,
        "repos": [{"name": r.name, "url": r.url, "fingerprint": r.fingerprint}
                  for r in settings.repos],
        "pins": settings.pins,
        "repo_ids": settings.repo_ids,
        "pin_times": settings.pin_times,
        "forgotten": settings.forgotten,
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        write_private(path, (json.dumps(data, indent=2, sort_keys=True) + "\n").encode())
        os.chmod(path, 0o600)
    except OSError as exc:
        raise FetchError(f"the settings cannot be saved: {exc.strerror or exc}") from None


class _FileLock:
    """An advisory lock on ``<settings>.lock`` shared by every process."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.handle = None

    def __enter__(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.handle = open(self.path, "a+b")
            if os.name == "posix":
                import fcntl

                fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX)
            else:  # pragma: no cover - Windows
                import msvcrt

                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_LOCK, 1)
        except (OSError, ImportError):
            pass                    # (no lock available: the atomic replace still holds)
        return self

    def __exit__(self, *exc) -> None:
        if self.handle is not None:
            try:
                self.handle.close()     # (closing releases the lock)
            except OSError:
                pass


def _merged(path: Path, mine: FetchSettings) -> FetchSettings:
    """*mine* merged over what the file holds now: pins and repositories of
    both (mine win for the same key), my output folder."""
    disk, why = _read(path)
    if why:
        raise FetchError(f"the settings file is damaged ({why}); it was not overwritten - "
                         "repair or remove it first")
    pins, ids, times, gone = {}, {}, {}, {}
    for key in set(disk.pins) | set(mine.pins) | set(disk.forgotten) | set(mine.forgotten):
        # the newest decision wins: a pin (set_pin) or a tombstone (forget_pin);
        # on a tie mine, for a legacy pin without a time (0) too
        cands = []
        for side, rank in ((disk, 0), (mine, 1)):
            if key in side.pins:
                cands.append((side.pin_times.get(key, 0.0), rank, "pin", side))
            if key in side.forgotten:
                cands.append((side.forgotten[key], rank, "gone", side))
        when, _rank, kind, side = max(cands, key=lambda c: (c[0], c[2] == "gone", c[1]))
        if kind == "pin":
            pins[key] = side.pins[key]
            times[key] = when
            other = disk if side is mine else mine
            rid = side.repo_ids.get(key) or (other.repo_ids.get(key, 0)
                                             if other.pins.get(key) == side.pins[key] else 0)
            if rid:
                ids[key] = rid
        else:
            gone[key] = when
    repos = {r.url: r for r in disk.repos}
    repos.update({r.url: r for r in mine.repos})
    return FetchSettings(output_dir=mine.output_dir, repos=list(repos.values()), pins=pins,
                         repo_ids=ids, pin_times=times, forgotten=gone)


def save(settings: FetchSettings) -> None:
    """Write *settings* merged with the file as it is now (under a lock, by an
    atomic replace); *settings* itself takes the merged pins. FetchError when
    the file is damaged (it is not overwritten) or cannot be written."""
    path = settings_path()
    with _LOCK, _FileLock(path.with_name(path.name + ".lock")):
        merged = _merged(path, settings) if path.exists() else settings
        _write(path, merged)
        settings.damaged = ""           # (the file is whole now, or was repaired)
        for name in ("pins", "repo_ids", "pin_times", "forgotten"):
            target = getattr(settings, name)
            fresh = dict(getattr(merged, name))         # (merged may be *settings* itself)
            target.clear()
            target.update(fresh)
        known = {r.url for r in settings.repos}
        settings.repos.extend(r for r in merged.repos if r.url not in known)


def set_pin(settings: FetchSettings, key: str, fingerprint: str, repo_id: int = 0) -> None:
    """Pin *key* in memory with the time of this decision (see :func:`save`)."""
    settings.pins[key] = fingerprint.lower()
    settings.pin_times[key] = max(time.time(), settings.forgotten.get(key, 0.0) + 1e-3)
    settings.forgotten.pop(key, None)
    if repo_id:
        settings.repo_ids[key] = repo_id
    else:
        settings.repo_ids.pop(key, None)


def add_pin(settings: FetchSettings, key: str, fingerprint: str, repo_id: int = 0) -> None:
    """Pin *key* (``github:o/r``) to the signer *fingerprint* on disk and in
    *settings* (merged, atomic, locked); a pin an older copy holds never
    overwrites it."""
    with _LOCK:
        set_pin(settings, key, fingerprint, repo_id)
        save(settings)


def forget_pin(settings: FetchSettings, key: str) -> bool:
    """Forget the pin of *key* on disk and in *settings*, so the next fetch is a
    first use again (explicit acceptance of the signer shown). A tombstone with
    the time keeps a stale window from restoring it. True when a pin existed
    (on disk or in *settings*)."""
    with _LOCK:
        existed = key in settings.pins
        settings.pins.pop(key, None)
        settings.pin_times.pop(key, None)
        settings.repo_ids.pop(key, None)
        settings.forgotten[key] = time.time()
        path = settings_path()
        if path.exists():
            disk, _why = _read(path)
            existed = existed or key in disk.pins
        save(settings)
        return existed
