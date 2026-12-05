"""The companion app on a phone: is it there, may it work, is it running -
and installing, updating and starting it over ADB (the companion's
docs/PROTOCOL.md, section 9).

The states the Messages window shows (:attr:`CompanionState.stage`):

* ``not-installed`` - offer *Install Companion…*;
* ``needs-permissions`` - installed, a runtime permission is not granted:
  axross grants what ADB may (``pm grant``); what the phone refuses (some
  vendors' "USB debugging (security settings)") the user grants in the app,
  which axross opens on the phone;
* ``ready`` - installed with its permissions: the service is started
  (``am start-foreground-service``) and the window connects.

Where the APK comes from (:func:`find_apk`):

* the setting ``messages_companion_apk`` (a local file, for development);
* else the companion release this axross is pinned to
  (:data:`COMPANION_VERSION` of c0decave/axross-android-companion on
  GitHub - by its tag, never "latest", so a new or a pre-release does not
  change what is installed): its APK and ``SHA256SUMS`` downloaded over
  https from GitHub's hosts only (core.self_update's fetch, its proxy
  rules), the APK's SHA-256 checked against the pin built into axross
  (:data:`COMPANION_APK_SHA256`), against ``SHA256SUMS`` and against the
  digest GitHub's API gives - every source must agree with the pin. The
  pin fixes the APK's exact bytes, so its signing certificate too. The APK
  is kept in a private cache folder (0700) and checked again before each
  use.

A newer companion release than the pinned one is fetched and checked by
core.messages_companion_update (its signed SHA256SUMS, the release key in
:data:`COMPANION_RELEASE_KEYS`, the APK certificate in
:data:`COMPANION_APK_CERT_SHA256`); its APK's SHA-256 counts as the
companion beside the pins (:func:`trusted_digests`).

These are the only network uses of the Messages feature: the install when
the user asks for it, and the companion update check (asked by the user, or
at most once a day where the self-update's check at start may run);
messages and contacts never leave the computer.
Android itself checks the APK's signature, and an update must be signed by
the same key as the installed app.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from core import adb_device as A
from core.i18n import tr

log = logging.getLogger(__name__)

PACKAGE = "io.github.c0decave.axross.companion"
DEBUG_PACKAGE = PACKAGE + ".debug"
#: The classes keep the release's names in the debug build too (its package
#: is PACKAGE + ".debug"): the components are named in full.
SERVICE = "io.github.c0decave.axross.companion.CompanionService"
ACTIVITY = "io.github.c0decave.axross.companion.MainActivity"
#: The companion's start from the shell where Android refuses the service's
#: (0.1.2 on): an activity exported to holders of DUMP only, without a
#: screen. The launcher's MainActivity takes no token (any app may start it).
SHELL_START = "io.github.c0decave.axross.companion.ShellStartActivity"
#: The first version code with SHELL_START (0.1.2).
SHELL_START_CODE = 102
PERMISSIONS = ("READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "READ_PHONE_STATE",
               "POST_NOTIFICATIONS")
#: POST_NOTIFICATIONS exists from Android 13 (SDK 33).
NOTIFICATIONS_SDK = 33

REPOSITORY = "c0decave/axross-android-companion"
#: The companion release this axross installs, and its APK's SHA-256 (the
#: release's SHA256SUMS). A new companion release is taken by changing
#: these with an axross release.
COMPANION_VERSION = "0.3.0"
COMPANION_APK_SHA256 = "4c045e0b84cd19efa99c5774bac26ad33abd76992affb894cca6b5891d092a96"
#: Earlier pinned companion APKs that this axross still speaks to (their
#: SHA-256): a phone updated later is not refused meanwhile. Only exact
#: APKs count - never "signed with the right key": the certificate in an
#: APK's signing block proves nothing unless Android's own choice of block
#: and its signature check are repeated, and an impostor can carry the
#: companion's certificate in a block Android never looks at (N-H1).
PREVIOUS_APK_SHA256 = frozenset({
    "19469d969201beece1a0611c6bd9596fa9ac1eb631019d6de7b41c2f498fa582",   # 0.1.1
    "4f71cf5d99f28029d3097103f6ad6494d2864764752518fee98999e09416c03d",   # 0.1.2
    "e8c52d166c996033ddad355e4a9ff7f029a6a4a8fb3ac1cc862f614815177812",   # 0.1.3
    "37f2b3c3f44d72d987f307e29465ec3ea1e5f2191e0ef6461212b9417cd992f9",   # 0.2.0
    "d66ccee8439594c6f1ec503477e4c537f3869d1104ef8c3bc04b8f55d8bd40f0",   # 0.2.1
})
#: The companion release key(s): companion updates from GitHub
#: (core.messages_companion_update) trust a newer companion release only
#: when its SHA256SUMS.sig - the raw 64-byte Ed25519 signature of
#: SHA256SUMS - verifies with one of these keys: the raw 32-byte public key
#: in base64, one string per key (more than one only while a key is
#: rotated). The same keys are in the companion repository's
#: security/release-keys.txt (``python3 scripts/sign_release.py pubkey
#: --key <the companion release key>`` prints the line). Empty: no update
#: is checked or offered (the pins still install), and
#: scripts/assemble_release.py --require-all refuses to assemble a release.
COMPANION_RELEASE_KEYS: tuple[str, ...] = (
    "jfmDbzqo13iUeawcYcjjApMkEsEdRgEWpuVbPldNyJw=",   # companion-release-signing (2026-12-05)
)
#: The SHA-256 of the certificate the companion's APKs are signed with (its
#: APK Signature Scheme v2 / v3 block, core.apk_signature; ``apksigner
#: verify --print-certs``). An update is installed only when the release's
#: APK and the app installed on the phone both carry it.
COMPANION_APK_CERT_SHA256 = "fa7336c9bd014dc7f9e88f01d28cd7c0b928f9f5f2e2af3edf7d6315187b110d"
#: By its tag: GitHub's releases/latest never answers a pre-release, and a
#: newer release must not change what this axross installs.
RELEASE_URL = f"https://api.github.com/repos/{REPOSITORY}/releases/tags/v{COMPANION_VERSION}"
DOWNLOAD_PREFIX = f"https://github.com/{REPOSITORY}/releases/download/"
APK_NAME = re.compile(r"axross-android-companion-([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6})\.apk",
                      re.ASCII)
SUMS_NAME = "SHA256SUMS"
#: The largest companion APK taken.
MAX_APK = 64 * 1024 * 1024
APK_SETTING = "messages_companion_apk"
#: The debug build (PACKAGE + ".debug", signed with a debug key) is taken
#: only with this setting on: a development phone.
DEBUG_SETTING = "messages_companion_debug"


class CompanionNotTrusted(OSError):
    """The app installed under the companion's name is not signed with the
    companion's key: it is not given permissions, started or spoken to."""


class CompanionInstallError(OSError):
    """Finding, checking or installing the APK failed; the text says why."""


@dataclass
class CompanionState:
    installed: bool = False
    package: str = PACKAGE
    version: str = ""
    version_code: int = 0
    #: permission name (without android.permission.) -> granted
    granted: dict = field(default_factory=dict)
    sdk: int = 0
    note: str = ""

    @property
    def missing(self) -> tuple[str, ...]:
        wanted = [p for p in PERMISSIONS if p != "POST_NOTIFICATIONS" or self.sdk >= NOTIFICATIONS_SDK]
        return tuple(p for p in wanted if not self.granted.get(p, False))

    @property
    def stage(self) -> str:
        if not self.installed:
            return "not-installed"
        if self.missing:
            return "needs-permissions"
        return "ready"


def probe(session, cancel=None) -> CompanionState:
    """What the companion is on *session*'s phone (blocking)."""
    tools = A.AndroidTools(session, cancelled=cancel, deadline=time.monotonic() + 60)
    sdk = 0
    try:
        sdk = int(tools.getprops(["ro.build.version.sdk"]).get("ro.build.version.sdk") or 0)
    except (OSError, ValueError):
        pass
    for package in (PACKAGE, DEBUG_PACKAGE) if debug_allowed() else (PACKAGE,):
        try:
            info = tools.app_info({"package": package})
        except A.DeviceRefused:
            continue
        granted = {}
        for entry in info.get("runtime_permissions", []) + info.get("install_permissions", []):
            name = str(entry.get("name", ""))
            if name.startswith("android.permission."):
                granted[name[len("android.permission."):]] = bool(entry.get("granted"))
        code = info.get("version_code")
        return CompanionState(True, package, str(info.get("version_name") or ""),
                              code if type(code) is int else 0, granted, sdk)
    return CompanionState(False, PACKAGE, sdk=sdk)


def grant(session, state: CompanionState, cancel=None, *, verified: bool = False) -> dict[str, str]:
    """``pm grant`` every missing permission; permission -> "" (granted) or
    why the phone refused. The app is checked first (:func:`verify`) unless
    *verified* says it was just now: SMS permissions go to the companion
    only, never to an app that merely bears its name."""
    if not verified:
        verify(session, state, cancel)
    tools = A.AndroidTools(session, cancelled=cancel)
    out = {}
    for name in state.missing:
        try:
            tools.grant_permission({"package": state.package,
                                    "permission": f"android.permission.{name}"})
            out[name] = ""
        except A.DeviceRefused as exc:
            out[name] = A.clean(str(exc), 300)
    log.info("Messages: %d of %d companion permissions granted by ADB",
             sum(1 for v in out.values() if not v), len(out))
    return out


def start_service(session, package: str = PACKAGE, cancel=None, *, token: str = "",
                  version_code: int = 0) -> None:
    """Start the companion's service (it listens then; it stops by itself
    five minutes after the last client left), telling it *token* - the
    secret the companion proves itself with in its hello (protocol 2). The
    service is exported only to holders of DUMP: the shell can start it, an
    app cannot. (Companion 0.1.1's launcher activity also passed a token on,
    so there any app could push axross's token out - a denial of service
    only, which the client survives by giving it again; 0.1.2 takes tokens
    from the shell only, N-L3.)"""
    tools = A.AndroidTools(session, cancelled=cancel)
    component = f"{package}/{SERVICE}"
    extra = ["--es", "token", token] if token else []
    _status, out = tools.run("am", "start-foreground-service", "-n", component, *extra,
                             timeout=30.0, cap=64 * 1024)
    if "Unknown command" in out or "unknown command" in out:   # Android before 8
        _status, out = tools.run("am", "startservice", "-n", component, *extra, timeout=30.0,
                                 cap=64 * 1024)
    if "Error" in out or "Exception" in out or "not found" in out.lower():
        # Where Android refuses the service's start from the shell, the
        # companion's DUMP-guarded start activity starts it (its
        # docs/PROTOCOL.md, section 9).
        # Companion 0.1.1 (version code 101) has no such activity: its own
        # screen took the token then (N3-L7).
        legacy = 0 < version_code < SHELL_START_CODE
        if legacy:
            _status, again = tools.run("am", "start", "-n", f"{package}/{ACTIVITY}", "--ez",
                                       "listen", "true", *extra, timeout=30.0, cap=64 * 1024)
        else:
            _status, again = tools.run("am", "start", "-n", f"{package}/{SHELL_START}", *extra,
                                       timeout=30.0, cap=64 * 1024)
        if "Error" in again or "Exception" in again:
            raise CompanionInstallError(tr("The phone did not start the companion's service: "
                                           "{reason}").format(reason=A.clean(out, 200).strip()))


def open_app(session, package: str = PACKAGE, cancel=None) -> None:
    """Open the companion on the phone (its user grants there what ADB may not)."""
    A.AndroidTools(session, cancelled=cancel).start_app({"package": package, "activity": ACTIVITY})


def open_default_apps(session, cancel=None) -> None:
    """Open the phone's *Default apps* settings, where its user makes the
    companion the default SMS app (mark read, delete and restore need it -
    Android's rule; only a tap on the phone does it) and later their own
    messaging app again."""
    tools = A.AndroidTools(session, cancelled=cancel)
    _status, out = tools.run("am", "start", "-a", "android.settings.MANAGE_DEFAULT_APPS_SETTINGS",
                             timeout=30.0, cap=64 * 1024)
    if "Error" in out or "Exception" in out:
        raise CompanionInstallError(tr("The phone did not open its default apps settings."))


def install(session, apk: str, cancel=None, *, where: str = "release") -> dict:
    """``adb install -r`` *apk*, checked first (:func:`check_apk`): an APK of
    the release must be the pinned one (:data:`COMPANION_APK_SHA256`) - the
    file in the cache is checked again here, not only when it was
    downloaded; *where* ``setting`` is the developer's own APK, ``update``
    a newer release whose signed SHA256SUMS lists it (checked again from
    the cache: core.messages_companion_update.verified_digests). Never
    ``-d``: Android refuses a downgrade."""
    digest = check_apk(apk)
    if where == "update":
        from core import messages_companion_update as CU

        if digest not in CU.verified_digests():
            raise CompanionInstallError(tr("The companion APK is not one of a verified companion "
                                           "release; it is not installed."))
    elif where != "setting" and digest != COMPANION_APK_SHA256:
        raise CompanionInstallError(tr("The companion APK is not the one this axross is pinned "
                                       "to; it is not installed."))
    tools = A.AndroidTools(session, cancelled=cancel)
    try:
        result = tools.install_app({"replace": True}, apk, one_name=False)
    except A.DeviceRefused as exc:
        raise CompanionInstallError(str(exc)) from exc
    log.info("Messages: the companion app was installed")
    return result


# ---------------------------------------------------------------------------
# The APK
# ---------------------------------------------------------------------------


def debug_allowed() -> bool:
    """Whether the debug build may be taken (the setting; off by default)."""
    from core import open_limits as OL

    return OL.read_setting(DEBUG_SETTING, False) is True


def trusted_digests() -> frozenset:
    """The APK digests that count as the companion: the pinned release's,
    the earlier pinned ones, the newer releases verified by their signed
    SHA256SUMS (core.messages_companion_update: re-verified from the cache
    on every call) and the developer's own APK (the setting)."""
    out = {COMPANION_APK_SHA256, *PREVIOUS_APK_SHA256}
    from core import messages_companion_update as CU

    out |= CU.verified_digests()
    local = local_apk()
    if local:
        try:
            out.add(check_apk(local))
        except CompanionInstallError:
            pass
    return frozenset(out)


def apk_path(session, state: CompanionState, cancel=None) -> str:
    """Where the installed companion's base.apk lies ("" when nowhere) -
    cheap; it changes when the app is installed anew (N3-L8)."""
    tools = A.AndroidTools(session, cancelled=cancel, deadline=time.monotonic() + 30)
    _status, out = tools.run("pm", "path", "--user", "0", state.package, cap=64 * 1024)
    paths = [m.group(0) for m in A.APK_PATH_RE.finditer(out)]
    if not paths:   # (an Android whose pm takes no --user)
        _status, out = tools.run("pm", "path", state.package, cap=64 * 1024)
        paths = [m.group(0) for m in A.APK_PATH_RE.finditer(out)]
    return next((p for p in paths if p.endswith("/base.apk")), paths[0] if paths else "")


def verify(session, state: CompanionState, cancel=None) -> str:
    """That the app installed as the companion is the companion: its
    base.apk is byte for byte one of :func:`trusted_digests` - the pinned
    release (or an earlier pinned one, or the developer's own APK under the
    setting). ``sha256sum`` on the phone tells it fast; where the phone has
    none, the APK is pulled and hashed here. Anything else - another APK
    under the companion's name, whoever signed it - is CompanionNotTrusted:
    no permission, no start, no token, no connection (H7, N-H1). Returns
    the digest; checked before axross grants it permissions, starts it or
    gives it a token."""
    import tempfile

    tools = A.AndroidTools(session, cancelled=cancel, deadline=time.monotonic() + 120)
    base = apk_path(session, state, cancel)
    if not base:
        raise CompanionNotTrusted(tr("The companion app's APK was not found on the phone."))
    trusted = trusted_digests()
    _status, out = tools.run("sha256sum", base, cap=64 * 1024)
    found = re.match(r"([0-9a-f]{64})\s", out.strip() + " ")
    digest = found.group(1) if found else ""
    if not digest:
        folder = tempfile.mkdtemp(prefix="axross-companion-check-")
        try:
            os.chmod(folder, 0o700)
            local_copy = os.path.join(folder, "base.apk")
            with open(local_copy, "wb") as sink:
                session.pull_stream(base, sink, MAX_APK)
            digest = sha256_of(local_copy)
        except OSError as exc:
            raise CompanionNotTrusted(tr("The companion app's APK could not be read from the "
                                         "phone ({kind}).").format(kind=type(exc).__name__)
                                      ) from None
        finally:
            import shutil

            shutil.rmtree(folder, ignore_errors=True)
    if digest in trusted:
        log.info("Messages: the companion's APK is a pinned one")
        return digest
    log.warning("Messages: the app installed as the companion is not a pinned companion APK")
    raise CompanionNotTrusted(tr(
        "The app installed on the phone under the companion's name ({package}) is not the "
        "companion release this axross knows. axross gives it no permission and does not "
        "connect to it. Install the companion from axross (Install Companion…): it replaces "
        "the app, or uninstall it on the phone first.").format(package=state.package))


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_apk(path: str) -> str:
    """The SHA-256 of *path* when it is an APK one may install (a regular
    file of at most :data:`MAX_APK`, a ZIP holding AndroidManifest.xml and a
    signature block); CompanionInstallError otherwise."""
    try:
        st = os.stat(path)
    except OSError as exc:
        raise CompanionInstallError(tr("The APK cannot be read: {reason}").format(
            reason=exc.strerror or type(exc).__name__)) from None
    import stat as _stat

    if not _stat.S_ISREG(st.st_mode):
        raise CompanionInstallError(tr("The APK is no regular file."))
    if st.st_size > MAX_APK:
        raise CompanionInstallError(tr("The APK is larger than a companion app can be."))
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
    except (zipfile.BadZipFile, OSError):
        raise CompanionInstallError(tr("The file is no APK (not a ZIP archive).")) from None
    if "AndroidManifest.xml" not in names:
        raise CompanionInstallError(tr("The file is no APK (it has no AndroidManifest.xml)."))
    return sha256_of(path)


def local_apk() -> str:
    """The setting's APK path ("" for none)."""
    from core import open_limits as OL

    value = OL.read_setting(APK_SETTING, "")
    return os.path.expanduser(value) if isinstance(value, str) else ""


def set_local_apk(path: str) -> None:
    from core import open_limits as OL

    if not isinstance(path, str):
        raise ValueError("the APK path must be text")
    OL.write_setting(APK_SETTING, path)


def cache_dir() -> Path:
    from core.xdg_dirs import base_dir

    return base_dir("XDG_CACHE_HOME") / "axross" / "companion"


@dataclass(frozen=True)
class Release:
    version: str
    apk_name: str
    apk_url: str
    apk_size: int
    apk_digest: str     # the API's sha256, "" when it gives none
    sums_url: str


def parse_release(data) -> Release:
    """The companion APK of a GitHub release answer (CompanionInstallError
    when it has none)."""
    if not isinstance(data, dict) or not isinstance(data.get("assets"), list):
        raise CompanionInstallError(tr("GitHub's answer is no release of the companion app."))
    tag = data.get("tag_name")
    if not isinstance(tag, str) or not re.fullmatch(r"v?[0-9.]{1,20}", tag, re.ASCII):
        raise CompanionInstallError(tr("GitHub's answer is no release of the companion app."))
    apk = sums = None
    for raw in data["assets"][:200]:
        if not isinstance(raw, dict):
            continue
        name, url, size = raw.get("name"), raw.get("browser_download_url"), raw.get("size")
        if not isinstance(name, str) or url != f"{DOWNLOAD_PREFIX}{tag}/{name}" or \
                type(size) is not int or size <= 0:
            continue
        if APK_NAME.fullmatch(name) and size <= MAX_APK and apk is None:
            digest = raw.get("digest") if isinstance(raw.get("digest"), str) else ""
            digest = digest[7:].lower() if digest.startswith("sha256:") else ""
            apk = (name, url, size, digest if re.fullmatch(r"[0-9a-f]{64}", digest) else "")
        elif name == SUMS_NAME and size <= 1 << 20:
            sums = url
    if apk is None:
        raise CompanionInstallError(tr("The newest release of the companion app has no APK."))
    version = APK_NAME.fullmatch(apk[0]).group(1)
    return Release(version, apk[0], apk[1], apk[2], apk[3], sums or "")


def download(cancel=None, progress=None, *, opener=None) -> tuple[str, Release]:
    """The pinned companion APK from GitHub, checked (see the module):
    ``(path, release)``. Raises CompanionInstallError."""
    import json
    import tempfile
    import threading

    from core import self_update as U

    stop = threading.Event()
    if cancel is not None and cancel():
        stop.set()
    try:
        opener = opener if opener is not None else U.build_opener()
        body = U.fetch(RELEASE_URL, opener=opener, max_bytes=U.MAX_API_BYTES, timeout=U.API_TIMEOUT,
                       deadline=time.monotonic() + U.API_TIMEOUT,
                       accept="application/vnd.github+json")
        try:
            release = parse_release(json.loads(body))
        except (ValueError, RecursionError):
            raise CompanionInstallError(tr("GitHub's answer is no release of the companion app.")) \
                from None
        if release.version != COMPANION_VERSION:
            raise CompanionInstallError(tr("GitHub's answer is no release of the companion app."))
        expected = {"axross": COMPANION_APK_SHA256}
        if release.sums_url:
            text = U.fetch(release.sums_url, opener=opener, max_bytes=1 << 20,
                           timeout=U.API_TIMEOUT).decode("utf-8", "replace")
            listed = U.parse_sums(text).get(release.apk_name)
            if listed:
                expected["SHA256SUMS"] = listed
        if release.apk_digest:
            expected["GitHub"] = release.apk_digest
        if len(expected) == 1:
            raise CompanionInstallError(tr("The release gives no checksum of the APK; it is not "
                                           "installed."))
        if len(set(expected.values())) != 1:
            raise CompanionInstallError(tr("The release's checksums of the APK disagree; it is not "
                                           "installed."))
        folder = cache_dir()
        problem = U.private_dir_problem(folder)
        if problem:
            raise CompanionInstallError(problem)
        fd, part = tempfile.mkstemp(prefix=".companion-", suffix=".part", dir=folder)
        digest = hashlib.sha256()
        try:
            with os.fdopen(fd, "wb") as handle:
                def sink(chunk: bytes) -> None:
                    if cancel is not None and cancel():
                        stop.set()
                    digest.update(chunk)
                    handle.write(chunk)

                U.fetch(release.apk_url, opener=opener, max_bytes=MAX_APK, sink=sink,
                        progress=progress, total=release.apk_size, cancel=stop)
            got = digest.hexdigest()
            if got != next(iter(expected.values())):
                raise CompanionInstallError(tr("The downloaded APK's checksum is wrong; it is not "
                                               "installed."))
            final = folder / release.apk_name
            os.replace(part, final)
            os.chmod(final, 0o600)
        except BaseException:
            try:
                os.unlink(part)
            except OSError:
                pass
            raise
        log.info("Messages: companion %s downloaded and checked", release.version)
        return str(final), release
    except U.Cancelled:
        raise CompanionInstallError(tr("Stopped.")) from None
    except U.UpdateError as exc:
        raise CompanionInstallError(str(exc)) from None


def find_apk(cancel=None, progress=None, *, opener=None) -> tuple[str, str]:
    """``(path, where)``: the setting's APK when there is one (``"setting"``),
    else the release's (``"release"``, downloaded and checked)."""
    path = local_apk()
    if path:
        check_apk(path)
        return path, "setting"
    got, _release = download(cancel, progress, opener=opener)
    return got, "release"


def older_than_pin(state: CompanionState) -> bool:
    """Whether the installed companion is older than the one this axross
    brings (its version name; an unreadable one counts as not older)."""
    def version(text: str) -> tuple:
        parts = (text or "").split(".")[:3]
        return tuple(int(p) if p.isdigit() else -1 for p in parts)

    have = version(state.version)
    return bool(state.installed and have and -1 not in have
                and have < version(COMPANION_VERSION))


__all__ = ["APK_SETTING", "COMPANION_APK_CERT_SHA256", "COMPANION_APK_SHA256",
           "COMPANION_RELEASE_KEYS", "CompanionNotTrusted", "DEBUG_SETTING",
           "apk_path", "older_than_pin", "trusted_digests", "PREVIOUS_APK_SHA256", "debug_allowed", "verify", "COMPANION_VERSION", "CompanionInstallError", "CompanionState", "PACKAGE", "PERMISSIONS",
           "Release", "check_apk", "download", "find_apk", "grant", "install", "local_apk",
           "open_app", "open_default_apps", "parse_release", "probe", "set_local_apk",
           "start_service"]
