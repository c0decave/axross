"""The output of a fetch: ``<output>/<source>/PKG-VERSION/`` with the APK
(``base.apk``) and ``info.json``.

Names are made here from characters of a short whitelist - nothing a server
or an APK says becomes a path. A folder that exists is never overwritten:
the same file (same SHA-256 in its info.json) is reported as already
fetched, anything else gets a ``-2`` / ``-3`` suffix.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from core.fetch_app.model import FetchError

SCHEMA = 1
_SAFE = re.compile(r"[^A-Za-z0-9._+-]")


def safe_name(text: str, fallback: str = "app", limit: int = 80) -> str:
    """*text* reduced to ``[A-Za-z0-9._+-]``: no separator, no leading dot."""
    # (Windows drops a trailing dot or space: "pkg-1." and "pkg-1" would be one folder)
    cleaned = _SAFE.sub("_", str(text)).lstrip(".")[:limit].rstrip(". ")
    return cleaned or fallback


def write_private(path, data: bytes) -> None:
    """Write *data* to *path* through a ``.part`` file (0600), fsync, rename."""
    path = os.fspath(path)
    part = f"{path}.part-{secrets.token_hex(4)}"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(part, path)
    except BaseException:
        try:
            os.unlink(part)
        except OSError:
            pass
        raise


@dataclass
class Staging:
    """A private folder in the output folder where a download is built."""
    path: Path

    def file(self, name: str) -> Path:
        return self.path / name

    def discard(self) -> None:
        import shutil

        shutil.rmtree(self.path, ignore_errors=True)


#: A ``.fetch-*`` staging folder this old was left by a killed run.
STALE_STAGING_SECONDS = 24 * 3600


def sweep_staging(source_dir, max_age: float = STALE_STAGING_SECONDS, *, now: float | None = None) -> int:
    """Remove the ``.fetch-*`` staging folders of *source_dir* (and stray
    ``.part-*`` files) that were not touched for *max_age* seconds - what a
    SIGKILL or a power loss leaves behind, up to 2 GiB each. The count removed."""
    import shutil
    import time

    removed = 0
    now = time.time() if now is None else now
    try:
        entries = list(os.scandir(source_dir))
    except OSError:
        return 0
    for entry in entries:
        if not entry.name.startswith(".fetch-") or entry.is_symlink():
            continue
        try:
            if entry.is_dir(follow_symlinks=False) and now - entry.stat(follow_symlinks=False).st_mtime > max_age:
                shutil.rmtree(entry.path, ignore_errors=True)
                removed += 1
        except OSError:
            continue
    return removed


def sweep_all(output_dir) -> int:
    """:func:`sweep_staging` of every source folder under *output_dir*."""
    base = Path(os.path.expanduser(os.fspath(output_dir)))
    return sum(sweep_staging(base / name) for name in ("fdroid", "github", "gitlab"))


def ensure_output(output_dir, source: str) -> Path:
    base = Path(os.path.expanduser(os.fspath(output_dir)))
    target = base / safe_name(source, "src")
    try:
        target.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise FetchError(f"the destination folder cannot be made: {exc.strerror or exc}") from None
    sweep_staging(target)
    return target


def stage(source_dir: Path) -> Staging:
    folder = source_dir / f".fetch-{secrets.token_hex(6)}"
    try:
        folder.mkdir(mode=0o700)
    except OSError as exc:
        raise FetchError(f"the destination folder is not writable: {exc.strerror or exc}") from None
    return Staging(folder)


def existing_match(source_dir: Path, package: str, version: str, sha256: str) -> Path | None:
    """The folder of this package and version that already holds a file with
    *sha256*, if any."""
    stem = f"{safe_name(package)}-{safe_name(version, 'v')}"
    for n in range(1, 50):
        folder = source_dir / (stem if n == 1 else f"{stem}-{n}")
        info = folder / "info.json"
        if not folder.is_dir():
            return None
        try:
            data = json.loads(info.read_text("utf-8"))
        except (OSError, ValueError, RecursionError):
            continue
        for f in data.get("files", []) if isinstance(data, dict) else []:
            if isinstance(f, dict) and f.get("sha256") == sha256 and _file_matches(folder, f):
                return folder
    return None


def _file_matches(folder: Path, record: dict) -> bool:
    """Whether the file info.json describes is really there: a regular file of
    the recorded size, and (up to 256 MiB) with the recorded SHA-256."""
    import hashlib

    name = record.get("name")
    if not isinstance(name, str) or name != safe_name(name, "file"):
        return False
    path = folder / name
    try:
        if path.is_symlink() or not path.is_file():
            return False
        size = path.stat().st_size
        if isinstance(record.get("size"), int) and size != record["size"]:
            return False
        if size > 256 << 20:
            return True
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest() == record.get("sha256")
    except OSError:
        return False


def commit(source_dir: Path, staging: Staging, package: str, version: str,
           files: list[tuple[str, str]], info: dict) -> Path:
    """Move the staged *files* ((staged name, final name)) into a new
    ``PKG-VERSION`` folder and write info.json; the folder."""
    stem = f"{safe_name(package)}-{safe_name(version, 'v')}"
    final = None
    for n in range(1, 100):
        candidate = source_dir / (stem if n == 1 else f"{stem}-{n}")
        try:
            candidate.mkdir(mode=0o755)
        except FileExistsError:
            continue
        except OSError as exc:
            raise FetchError(f"the folder {candidate} cannot be made: {exc.strerror or exc}") \
                from None
        final = candidate
        break
    if final is None:
        raise FetchError("too many folders of this app and version exist")
    try:
        for staged, name in files:
            os.replace(staging.file(staged), final / safe_name(name, "file"))
        write_private(final / "info.json",
                      (json.dumps(info, indent=2, sort_keys=True, ensure_ascii=True) + "\n")
                      .encode("ascii"))
        os.chmod(final / "info.json", 0o644)
    except BaseException:
        import shutil

        shutil.rmtree(final, ignore_errors=True)
        raise
    finally:
        staging.discard()
    return final


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def info_json(*, source: str, package: str, version_name: str, version_code: int,
              source_url: str, files: list[dict], signer_sha256: str, schemes: list[int],
              verified: dict, abis: list[str] | None = None, variant: str = "",
              repo: str = "", warnings: list[str] | None = None,
              timestamps: dict | None = None, extra: dict | None = None) -> dict:
    """The info.json document (schema 1): what was fetched, from where, and
    what was verified. No token, cookie or address of a person is in it."""
    data = {
        "schema": SCHEMA,
        "store": source,
        "package": package,
        "versionName": version_name,
        "versionCode": version_code,
        "fetched_at": now_utc(),
        "source_url": _without_secrets(source_url),
        "repo": repo,
        "files": files,
        "signer": {"sha256": signer_sha256, "schemes": schemes},
        "verified": verified,
        "abi": abis or [],
        "variant": variant,
        "timestamps": timestamps or {},
        "warnings": warnings or [],
        "tool": {"name": "axross fetch app", "phase": "P0"},
    }
    if extra:
        data.update(extra)
    return data


def _without_secrets(url: str) -> str:
    from urllib.parse import urlsplit, urlunsplit

    try:
        parts = urlsplit(url)
        return urlunsplit((parts.scheme, parts.hostname or "", parts.path, "", ""))
    except ValueError:
        return ""
