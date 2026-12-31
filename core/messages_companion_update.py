"""Companion updates delivered from the computer: a newer release of
axross-android-companion, fetched from GitHub here, checked, and installed
on the phone over ADB. The companion itself has no internet permission.

**Which release.** One unauthenticated request lists the repository's
releases (:data:`RELEASES_URL`, the 20 newest); drafts are skipped and only
tags that are exactly ``vX.Y.Z`` count - GitHub's pre-release flag is no
reason to skip one (older companion releases carry it; the trust comes from
the signature). The highest version is taken; its files only by their plain
names and the release's own download URLs. The requests go through
core.self_update's fetch: https only, GitHub's release hosts only, every
redirect checked, sizes bounded, the default proxy of Settings > Network &
Proxy.

**When it is trusted** - all of these, or it is neither offered nor
installed:

* ``SHA256SUMS.sig`` (exactly 64 bytes) is an Ed25519 signature of the exact
  bytes of ``SHA256SUMS`` by a key of
  core.messages_companion.COMPANION_RELEASE_KEYS (none pinned: no update is
  ever checked);
* ``SHA256SUMS`` is well formed (:func:`parse_sums`): ``<sha256>  <name>``
  or ``<sha256> *<name>`` lines of plain names, each name once, other ``#``
  lines ignored, and exactly one version line
  ``# axross-android-companion X.Y.Z`` (:data:`VERSION_LINE_PREFIX`) naming
  the release's own version (its tag without the ``v``) - an older signed
  file under a new tag is refused;
* it lists ``axross-android-companion-<version>.apk``; the download has
  exactly the size the release states, its SHA-256 equals that entry and
  GitHub's ``digest`` of the asset where it gives one;
* the APK's v2 / v3 signing certificate (core.apk_signature, verified) is
  core.messages_companion.COMPANION_APK_CERT_SHA256.

A verified release is kept in the companion's private cache folder
(``releases/<version>/``: SHA256SUMS, SHA256SUMS.sig and the APK, 0700 /
0600), the newest :data:`MAX_CACHED`. Nothing in it is trusted as it lies:
:func:`cached_releases` checks the signature, the version line and the APK
(its SHA-256 and certificate) again on every load. Its APK's SHA-256 counts
as the companion from then on (:func:`verified_digests`, part of
core.messages_companion.trusted_digests): a phone updated to it is not
refused by Messages. The pinned APKs of core.messages_companion stay
trusted beside it.

**Installing it on a phone** (:func:`prepare_update`, :func:`install_update`):
only the release package (not the debug build); the installed version must
be a plain X.Y.Z and strictly older (never a downgrade, never the same);
the installed app's certificate (its base.apk pulled, at most 64 MiB) must
be the pinned one - otherwise a reinstall is needed (uninstall, then
install), which axross never does by itself (:class:`ReinstallNeeded`).
Then ``pm install -r`` (never ``-d``) through core.messages_companion.install.

**When it is asked.** *Check for Companion Updates* in the Messages window
asks at once; the automatic check (a phone connected in Messages) at most
once a day (:func:`auto_check_allowed`) and only where the self-update's
check at start may run (core.self_update.start_check_allowed:
``AXROSS_NO_UPDATE_CHECK``, a distribution package, Settings > Updates, the
paranoid security mode).
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from core import messages_companion as MC
from core.i18n import tr

log = logging.getLogger(__name__)

RELEASES_URL = f"https://api.github.com/repos/{MC.REPOSITORY}/releases?per_page=20"
#: The version line of a companion release's SHA256SUMS (axross's own is
#: ``# axross-release X.Y.Z``). A line starting with its first word
#: (``# axross-android-companion``) must be exactly this and a version.
VERSION_LINE_PREFIX = "# axross-android-companion "
SUMS_NAME = "SHA256SUMS"
SIG_NAME = "SHA256SUMS.sig"
SIG_BYTES = 64
MAX_SUMS_BYTES = 64 << 10
#: Releases of the listing looked at, at most.
MAX_RELEASES = 100
#: Verified releases kept in the cache (the newest).
MAX_CACHED = 5
#: The automatic check runs at most this often (s).
CHECK_INTERVAL_S = 24 * 3600

_TAG = re.compile(r"v([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})", re.ASCII)
_VERSION = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", re.ASCII)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", re.ASCII)
_LINE = re.compile(r"([0-9a-f]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._-]{0,199})", re.ASCII)
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)


class CompanionUpdateError(MC.CompanionInstallError):
    """No update: the check, the release or the phone refused; the text
    says why."""


class ReinstallNeeded(CompanionUpdateError):
    """The app on the phone is signed by another key than the companion's
    releases: Android takes no update over it - it must be uninstalled and
    the companion installed anew (axross never uninstalls by itself)."""


@dataclass(frozen=True)
class Asset:
    name: str
    url: str
    size: int
    digest: str = ""


@dataclass(frozen=True)
class Candidate:
    """The newest companion release GitHub lists (not yet checked)."""

    version: str
    tag: str
    assets: tuple[Asset, ...]

    def asset(self, name: str) -> Asset | None:
        return next((a for a in self.assets if a.name == name), None)


@dataclass(frozen=True)
class Verified:
    """A companion release whose files were checked (see the module)."""

    version: str
    apk_path: str
    apk_sha256: str


@dataclass(frozen=True)
class CheckResult:
    latest: str                 # the newest release GitHub lists ("" for none)
    release: Verified | None    # the newest verified release (new or cached)
    message: str


# -- versions -------------------------------------------------------------------------


def parse_version(text) -> tuple[int, int, int] | None:
    """``(x, y, z)`` of a plain ``"x.y.z"`` (no ``v``, no suffix); None else."""
    if not isinstance(text, str) or not _VERSION.fullmatch(text):
        return None
    major, minor, patch = (int(p) for p in text.split("."))
    return major, minor, patch


def is_newer(candidate, current) -> bool:
    new, old = parse_version(candidate), parse_version(current)
    return new is not None and old is not None and new > old


def apk_name(version: str) -> str:
    return f"axross-android-companion-{version}.apk"


# -- SHA256SUMS and its signature --------------------------------------------------------


def parse_sums(data: bytes) -> tuple[str, dict[str, str]]:
    """``(version, {name: sha256})`` of a companion release's SHA256SUMS;
    CompanionUpdateError for anything else (see the module)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise CompanionUpdateError(tr("The companion release's SHA256SUMS is not text.")) from None
    version = None
    entries: dict[str, str] = {}
    head = VERSION_LINE_PREFIX.rstrip()
    for line in text.split("\n"):
        if not line:
            continue
        if line.startswith(head):
            value = line[len(VERSION_LINE_PREFIX):] if line.startswith(VERSION_LINE_PREFIX) else ""
            if version is not None:
                raise CompanionUpdateError(tr("The companion release's SHA256SUMS names its "
                                              "version twice."))
            if parse_version(value) is None:
                raise CompanionUpdateError(tr("The companion release's SHA256SUMS has a "
                                              "malformed version line."))
            version = value
            continue
        if line.startswith("#"):
            continue
        match = _LINE.fullmatch(line)
        if match is None:
            raise CompanionUpdateError(tr("The companion release's SHA256SUMS has a malformed "
                                          "line."))
        if match.group(2) in entries:
            raise CompanionUpdateError(tr("The companion release's SHA256SUMS lists a file "
                                          "twice."))
        entries[match.group(2)] = match.group(1)
    if version is None:
        raise CompanionUpdateError(tr("The companion release's SHA256SUMS names no companion "
                                      "version – an older release's checksums under a new tag?"))
    if not entries:
        raise CompanionUpdateError(tr("The companion release's SHA256SUMS lists no file."))
    return version, entries


def release_keys() -> tuple[str, ...]:
    """The pinned companion release keys (tests replace them)."""
    return tuple(MC.COMPANION_RELEASE_KEYS)


def has_usable_key() -> bool:
    """Whether a pinned companion release key can verify anything: a pin
    that is no Ed25519 key, or a weak one (core.ed25519_pure.weak_key), is
    none - with only such pins nothing is asked of GitHub or trusted from
    the cache, as with no pin at all."""
    from core import self_update as SU

    return bool(SU._public_keys(release_keys()))


def verify_sums(sums: bytes, signature: bytes, keys=None) -> tuple[str, dict[str, str]]:
    """:func:`parse_sums` of *sums*, after *signature* verified it with one
    of *keys* (default: the pinned ones) - nothing of it is read before."""
    from cryptography.exceptions import InvalidSignature

    from core import self_update as SU

    keys = release_keys() if keys is None else tuple(keys)
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIG_BYTES:
        raise CompanionUpdateError(tr("The companion release's signature is not 64 bytes; it is "
                                      "refused."))
    public_keys = SU._public_keys(keys)
    if not public_keys:
        raise CompanionUpdateError(tr("This axross pins no companion release key: companion "
                                      "updates cannot be checked."))
    for key in public_keys:
        try:
            key.verify(bytes(signature), bytes(sums))
        except InvalidSignature:
            continue
        return parse_sums(bytes(sums))
    raise CompanionUpdateError(tr("The companion release's SHA256SUMS is not signed with the "
                                  "companion release key; it is refused."))


# -- the release listing -------------------------------------------------------------------


def _asset(raw, tag: str) -> Asset | None:
    if not isinstance(raw, dict):
        return None
    name, size, url = raw.get("name"), raw.get("size"), raw.get("browser_download_url")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        return None
    if type(size) is not int or size <= 0 or url != f"{MC.DOWNLOAD_PREFIX}{tag}/{name}":
        return None
    digest = raw.get("digest")
    hexdigest = ""
    if isinstance(digest, str) and digest.startswith("sha256:") and \
            _HEX64.fullmatch(digest[7:].lower()):
        hexdigest = digest[7:].lower()
    return Asset(name, url, size, hexdigest)


def newest_release(data) -> Candidate | None:
    """The newest release of GitHub's listing *data*: not a draft, its tag
    exactly ``vX.Y.Z`` (pre-releases count); None when there is none."""
    if not isinstance(data, list):
        raise CompanionUpdateError(tr("GitHub's answer is no list of companion releases."))
    best = None
    for raw in data[:MAX_RELEASES]:
        if not isinstance(raw, dict) or raw.get("draft") is not False:
            continue
        tag = raw.get("tag_name")
        match = _TAG.fullmatch(tag) if isinstance(tag, str) else None
        if match is None:
            continue
        key = tuple(int(p) for p in match.groups())
        if best is None or key > best[0]:
            best = (key, tag, raw)
    if best is None:
        return None
    key, tag, raw = best
    assets: dict[str, Asset] = {}
    for entry in (raw.get("assets") if isinstance(raw.get("assets"), list) else [])[:500]:
        asset = _asset(entry, tag)
        if asset is not None:
            assets.setdefault(asset.name, asset)
    return Candidate("%d.%d.%d" % key, tag, tuple(assets.values()))


# -- the cache ----------------------------------------------------------------------------


def releases_dir() -> Path:
    return MC.cache_dir() / "releases"


def _private(folder: Path, create: bool) -> None:
    from core import self_update as SU

    if create:
        problem = SU.private_dir_problem(folder.parent) or SU.private_dir_problem(folder)
    else:
        problem = SU.private_dir_problem(folder, create=False)
    if problem:
        raise CompanionUpdateError(problem)


def _read_small(path: Path, limit: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError(f"{path.name} is no regular file")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise OSError(f"{path.name} is larger than {limit} bytes")
    return data


#: (apk path, inode, size, mtime_ns, ctime_ns, expected digest, pinned cert)
#: -> True: the APK's SHA-256 and certificate were checked for these bytes
#: in this run (the signature is checked again on every load).
_APK_CHECKED: dict[tuple, bool] = {}
_APK_LOCK = threading.Lock()


def _check_apk_file(path: Path, expected: str) -> None:
    """The cached APK *path* is the file *expected* names, signed with the
    pinned certificate; CompanionUpdateError otherwise."""
    from core import apk_signature as AS

    try:
        st = os.lstat(path)
    except OSError:
        raise CompanionUpdateError(tr("The companion release's APK is missing from the "
                                      "cache.")) from None
    key = (str(path), st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, expected,
           MC.COMPANION_APK_CERT_SHA256)
    with _APK_LOCK:
        if _APK_CHECKED.get(key):
            return
    try:
        data = AS.read_apk(path, MC.MAX_APK)
    except AS.ApkSignatureError as exc:
        raise CompanionUpdateError(str(exc)) from None
    if hashlib.sha256(data).hexdigest() != expected:
        raise CompanionUpdateError(tr("The companion APK's checksum is not the one its signed "
                                      "SHA256SUMS lists; it is refused."))
    check_certificate(data)
    with _APK_LOCK:
        if len(_APK_CHECKED) > 64:
            _APK_CHECKED.clear()
        _APK_CHECKED[key] = True


def check_certificate(data: bytes) -> str:
    """The APK *data*'s verified signing certificate must be the pinned one
    (COMPANION_APK_CERT_SHA256); returns it."""
    from core import apk_signature as AS

    try:
        cert = AS.signer_of(data).certificate_sha256
    except AS.ApkSignatureError as exc:
        raise CompanionUpdateError(tr("The companion APK's signature does not verify: "
                                      "{reason}").format(reason=str(exc))) from None
    if cert != MC.COMPANION_APK_CERT_SHA256:
        raise CompanionUpdateError(tr("The companion APK is signed with another key than the "
                                      "companion's; it is refused."))
    return cert


def load_cached(folder: Path) -> Verified:
    """The verified release in *folder* (``releases/<version>``), checked
    again from its files: signature, version line, APK."""
    version = folder.name
    if parse_version(version) is None:
        raise CompanionUpdateError(tr("Not a companion release folder."))
    _private(folder, create=False)
    try:
        sums = _read_small(folder / SUMS_NAME, MAX_SUMS_BYTES)
        signature = _read_small(folder / SIG_NAME, SIG_BYTES)
    except OSError as exc:
        raise CompanionUpdateError(str(exc)) from None
    named, entries = verify_sums(sums, signature)
    if named != version:
        raise CompanionUpdateError(tr("The cached companion release names another version."))
    name = apk_name(version)
    expected = entries.get(name)
    if expected is None:
        raise CompanionUpdateError(tr("The companion release's SHA256SUMS lists no APK."))
    _check_apk_file(folder / name, expected)
    return Verified(version, str(folder / name), expected)


def cached_releases() -> list[Verified]:
    """Every verified release in the cache, oldest first - each checked
    again (see the module); one that fails is left out (and logged)."""
    if not has_usable_key():
        return []
    folder = releases_dir()
    try:
        if not folder.is_dir():
            return []
        names = sorted((n for n in os.listdir(folder) if parse_version(n) is not None),
                       key=parse_version)[-50:]
    except OSError:
        return []
    try:
        _private(folder, create=False)
    except CompanionUpdateError as exc:
        log.warning("Messages: the companion release cache is not used: %s", exc)
        return []
    out = []
    for name in names:
        try:
            out.append(load_cached(folder / name))
        except CompanionUpdateError as exc:
            log.warning("Messages: the cached companion release %s is not trusted: %s", name, exc)
    return out


def newest_cached() -> Verified | None:
    found = cached_releases()
    return found[-1] if found else None


def verified_digests() -> frozenset:
    """The APK digests of the verified cached releases (checked again)."""
    try:
        return frozenset(r.apk_sha256 for r in cached_releases())
    except (OSError, ValueError):
        return frozenset()


def _prune() -> None:
    keep = max(1, MAX_CACHED)
    folder = releases_dir()
    try:
        names = sorted((n for n in os.listdir(folder) if parse_version(n) is not None),
                       key=parse_version)
    except OSError:
        return
    for name in names[:-keep] if len(names) > keep else []:
        shutil.rmtree(folder / name, ignore_errors=True)


# -- fetching -----------------------------------------------------------------------------


def _get(url: str, opener, max_bytes: int) -> bytes:
    from core import self_update as SU

    return SU.fetch(url, opener=opener, max_bytes=max_bytes, timeout=SU.API_TIMEOUT,
                    deadline=time.monotonic() + SU.API_TIMEOUT)


def _download(candidate: Candidate, opener, cancel=None, progress=None) -> Verified:
    """Fetch and check *candidate* (see the module), and keep it in the cache."""
    from core import self_update as SU

    sums_asset, sig_asset = candidate.asset(SUMS_NAME), candidate.asset(SIG_NAME)
    if sums_asset is None or sums_asset.size > MAX_SUMS_BYTES:
        raise CompanionUpdateError(tr("Companion release {version} has no SHA256SUMS; it is not "
                                      "taken.").format(version=candidate.version))
    if sig_asset is None or sig_asset.size > SIG_BYTES:
        raise CompanionUpdateError(tr("Companion release {version} is not signed; it is not "
                                      "taken.").format(version=candidate.version))
    sums = _get(sums_asset.url, opener, sums_asset.size)
    signature = _get(sig_asset.url, opener, sig_asset.size)
    for asset, data in ((sums_asset, sums), (sig_asset, signature)):
        if asset.digest and hashlib.sha256(data).hexdigest() != asset.digest:
            raise CompanionUpdateError(tr("A file of companion release {version} differs from "
                                          "GitHub's digest of it; it is refused.").format(
                                              version=candidate.version))
    version, entries = verify_sums(sums, signature)
    if version != candidate.version:
        raise CompanionUpdateError(tr("The signed SHA256SUMS is for companion {named}, the "
                                      "release is {version}; it is refused.").format(
                                          named=version, version=candidate.version))
    name = apk_name(version)
    expected = entries.get(name)
    apk = candidate.asset(name)
    if expected is None or apk is None:
        raise CompanionUpdateError(tr("Companion release {version} has no APK; it is not "
                                      "taken.").format(version=version))
    if apk.size > MC.MAX_APK:
        raise CompanionUpdateError(tr("The APK is larger than a companion app can be."))
    if apk.digest and apk.digest != expected:
        raise CompanionUpdateError(tr("GitHub's digest of the companion APK differs from the "
                                      "signed SHA256SUMS; it is refused."))
    folder = releases_dir()
    _private(folder, create=True)
    part = Path(tempfile.mkdtemp(prefix=".download-", dir=folder))
    stop = threading.Event()
    try:
        os.chmod(part, 0o700)
        digest = hashlib.sha256()
        target = part / name
        with open(target, "xb") as handle:
            def sink(chunk: bytes) -> None:
                if cancel is not None and cancel():
                    stop.set()
                digest.update(chunk)
                handle.write(chunk)

            got = SU.fetch(apk.url, opener=opener, max_bytes=apk.size, sink=sink,
                           progress=progress, total=apk.size, cancel=stop)
        os.chmod(target, 0o600)
        if got != apk.size or digest.hexdigest() != expected:
            raise CompanionUpdateError(tr("The downloaded companion APK's checksum is wrong; it "
                                          "is refused."))
        MC.check_apk(str(target))
        from core import apk_signature as AS

        try:
            check_certificate(AS.read_apk(target, MC.MAX_APK))
        except AS.ApkSignatureError as exc:
            raise CompanionUpdateError(str(exc)) from None
        for file_name, data in ((SUMS_NAME, sums), (SIG_NAME, signature)):
            with open(part / file_name, "xb") as handle:
                handle.write(data)
            os.chmod(part / file_name, 0o600)
        final = folder / version
        if os.path.lexists(final):
            shutil.rmtree(final)
        os.rename(part, final)
    except BaseException:
        shutil.rmtree(part, ignore_errors=True)
        raise
    log.info("Messages: companion release %s downloaded and verified", version)
    return load_cached(final)


def check(*, opener=None, cancel=None, progress=None, installed: str = "") -> CheckResult:
    """Ask GitHub for the newest companion release and, when it is newer
    than every cached one and than the pinned one, fetch and verify it
    (blocking: a worker thread's). *installed*, the version on the phone
    (when known): a phone older than the pin lowers that floor to its own
    version - the pinned release (or a newer one) is fetched and verified
    the same way, so the update offers it (an axross that pins a newer
    companion than the phone has). CompanionUpdateError when the check or
    the release fails."""
    from core import self_update as SU

    if not has_usable_key():
        raise CompanionUpdateError(tr("This axross pins no companion release key: companion "
                                      "updates cannot be checked."))
    try:
        opener = opener if opener is not None else SU.build_opener()
        body = SU.fetch(RELEASES_URL, opener=opener, max_bytes=SU.MAX_API_BYTES,
                        timeout=SU.API_TIMEOUT, deadline=time.monotonic() + SU.API_TIMEOUT,
                        accept="application/vnd.github+json")
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            raise CompanionUpdateError(tr("GitHub's answer is no list of companion "
                                          "releases.")) from None
        candidate = newest_release(data)
        have = newest_cached()
        if candidate is None:
            return CheckResult("", have, tr("GitHub lists no companion release."))
        pinned = MC.COMPANION_VERSION
        if parse_version(installed) is not None and is_newer(pinned, installed):
            pinned = installed
        floor = max(pinned, have.version if have else "0.0.0", key=parse_version)
        if not is_newer(candidate.version, floor):
            return CheckResult(candidate.version, have, tr(
                "The newest companion release is {version}; nothing new.").format(
                    version=candidate.version))
        verified = _download(candidate, opener, cancel, progress)
        _prune()
        return CheckResult(candidate.version, verified, tr(
            "Companion {version} was downloaded and verified.").format(version=verified.version))
    except SU.Cancelled:
        raise CompanionUpdateError(tr("Stopped.")) from None
    except SU.UpdateError as exc:
        raise CompanionUpdateError(str(exc)) from None


# -- when to ask --------------------------------------------------------------------------


def last_check() -> tuple[float | None, str]:
    from core import messages_settings as MS
    from core import open_limits as OL

    value = OL.read_setting(MS.COMPANION_UPDATE_CHECK)
    if not isinstance(value, dict):
        return None, ""
    when, text = value.get("time"), value.get("text")
    if type(when) not in (int, float) or not math.isfinite(when) or when <= 0:
        return None, ""
    return float(when), text[:300] if isinstance(text, str) else ""


def record_check(text: str, when: float | None = None) -> None:
    from core import messages_settings as MS
    from core import open_limits as OL
    from core.mcp_catalog import clean_text

    OL.write_setting(MS.COMPANION_UPDATE_CHECK, {
        "time": float(time.time() if when is None else when), "text": clean_text(text, 300)})


def auto_check_allowed(now: float | None = None, environ=None) -> tuple[bool, str]:
    """Whether the automatic check may ask GitHub now (or ask the user
    whether it may), and why not: what forbids the self-update's check at
    start (core.self_update.blocked_reason), the purpose set to "never", a
    pinned key, and at most once a day."""
    from core import background_app
    from core import self_update as SU

    why = SU.blocked_reason(environ)
    if why:
        return False, why
    if background_app.gate().policy("companion_check") == "never":
        return False, "switched off (background connections)"
    if not has_usable_key():
        return False, "no usable companion release key is pinned"
    when, _text = last_check()
    now = time.time() if now is None else now
    if when is not None and 0 <= now - when < CHECK_INTERVAL_S:
        return False, "checked less than a day ago"
    return True, ""


# -- the phone ----------------------------------------------------------------------------


class _Capped:
    def __init__(self, limit: int) -> None:
        self.parts: list[bytes] = []
        self.size, self.limit = 0, limit

    def write(self, data) -> int:
        self.size += len(data)
        if self.size > self.limit:
            raise OSError("the installed companion's APK is larger than a companion app can be")
        self.parts.append(bytes(data))
        return len(data)


def installed_certificate(session, state, cancel=None) -> str:
    """The verified signing certificate (SHA-256) of the companion app
    installed on *session*'s phone: its base.apk pulled into memory (at
    most MAX_APK) and parsed (core.apk_signature)."""
    from core import apk_signature as AS

    base = MC.apk_path(session, state, cancel)
    if not base:
        raise CompanionUpdateError(tr("The companion app's APK was not found on the phone."))
    sink = _Capped(MC.MAX_APK)
    try:
        session.pull_stream(base, sink, MC.MAX_APK)
    except OSError as exc:
        raise CompanionUpdateError(tr("The companion app's APK could not be read from the phone "
                                      "({kind}).").format(kind=type(exc).__name__)) from None
    try:
        return AS.signer_of(b"".join(sink.parts)).certificate_sha256
    except AS.ApkSignatureError as exc:
        raise ReinstallNeeded(reinstall_text(str(exc))) from None


def reinstall_text(reason: str = "") -> str:
    text = tr("The companion app on the phone is signed with another key than the companion's "
              "releases, so Android takes no update over it. Uninstall it on the phone, then "
              "install the companion again (Install Companion…); axross does not uninstall it "
              "by itself.")
    return f"{text} ({reason})" if reason else text


def prepare_update(session, state, release: Verified, cancel=None) -> None:
    """Whether *release* may replace the companion of *state* on the phone
    (blocking; see the module). CompanionUpdateError / ReinstallNeeded."""
    if not state.installed:
        raise CompanionUpdateError(tr("The companion app is not installed; install it first."))
    if state.package != MC.PACKAGE:
        raise CompanionUpdateError(tr("The phone runs the companion's debug build; a release "
                                      "does not update it."))
    if parse_version(state.version) is None:
        raise CompanionUpdateError(tr("The installed companion's version ({version}) cannot be "
                                      "read; it is not updated.").format(version=state.version))
    if not is_newer(release.version, state.version):
        raise CompanionUpdateError(tr("Companion {new} is not newer than the installed "
                                      "{old}; it is not installed (never a downgrade).").format(
                                          new=release.version, old=state.version))
    if installed_certificate(session, state, cancel) != MC.COMPANION_APK_CERT_SHA256:
        raise ReinstallNeeded(reinstall_text())


def install_update(session, state, release: Verified, cancel=None):
    """Install *release* over the companion of *state* (checked by
    :func:`prepare_update` again, and the cached files again): ``pm install
    -r`` without ``-d``. Returns ``(state after, refused permissions)``."""
    prepare_update(session, state, release, cancel)
    again = load_cached(Path(release.apk_path).parent)
    if again.apk_sha256 != release.apk_sha256:
        raise CompanionUpdateError(tr("The cached companion release changed; it is not "
                                      "installed."))
    MC.install(session, again.apk_path, cancel, where="update")
    after = MC.probe(session, cancel)
    if after.version != release.version:
        raise CompanionUpdateError(tr("After the install the phone reports companion {version}."
                                      ).format(version=after.version or "?"))
    refused = MC.grant(session, after, cancel)   # (checks the installed app first)
    log.info("Messages: the companion was updated to %s", release.version)
    return MC.probe(session, cancel), refused


__all__ = ["CHECK_INTERVAL_S", "CheckResult", "CompanionUpdateError", "RELEASES_URL",
           "ReinstallNeeded", "VERSION_LINE_PREFIX", "Verified", "auto_check_allowed",
           "cached_releases", "check", "check_certificate", "install_update",
           "installed_certificate", "is_newer", "last_check", "newest_cached", "newest_release",
           "parse_sums", "parse_version", "prepare_update", "record_check", "reinstall_text",
           "verified_digests", "verify_sums"]
