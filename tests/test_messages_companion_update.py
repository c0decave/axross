"""Companion updates delivered from the computer (core.messages_companion_update,
core.apk_signature, the Messages window's part): a fake GitHub
(tests/fake_github.py, its listing of the companion repository), companion
releases signed with an Ed25519 key made per test run, APKs signed with an
ECDSA key and self-signed certificate made per run (tests/apk_signing.py),
and a fake phone shell. The pinned key and certificate are replaced only
by monkeypatch here - nothing in the product reads them from elsewhere.

No test reaches a network or a phone.
"""

from __future__ import annotations

import hashlib
import io
import os
import random
import stat
import sys
import time
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from core import apk_signature as AS  # noqa: E402
from core import background_app  # noqa: E402
from core import background_net as BN  # noqa: E402
from core import messages_companion as MC  # noqa: E402
from core import messages_companion_update as CU  # noqa: E402
from core import self_update as SU  # noqa: E402
from tests import apk_signing as S  # noqa: E402
from tests.fake_github import FakeGitHub, FakeHttpsHandler, FakeRelease, public_key_b64  # noqa: E402

NEW = "0.3.1"
COMPANION_KEY = Ed25519PrivateKey.generate()
SIGNER = S.make_signer("companion test")
OTHER_SIGNER = S.make_signer("someone else")
#: Small APKs, but more than one 1 MiB chunk of the content digest.
FILLER = (1 << 20) + 4096
_APKS: dict = {}
REAL_BUILD_OPENER = SU.build_opener


def apk(version: str = NEW, signer=SIGNER, **kw) -> bytes:
    key = (version, id(signer), tuple(sorted(kw.items())))
    if key not in _APKS:
        _APKS[key] = S.signed_apk(signer, version=version, filler=FILLER, **kw)
    return _APKS[key]


def release(version: str = NEW, data: bytes | None = None, **kw) -> FakeRelease:
    files = {CU.apk_name(version): apk(version) if data is None else data}
    kw.setdefault("signing_key", COMPANION_KEY)
    return FakeRelease(version, files=files, repo=MC.REPOSITORY,
                       line_prefix=CU.VERSION_LINE_PREFIX, notes="", **kw)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    from core import open_limits as OL

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    monkeypatch.setattr(MC, "cache_dir", lambda: tmp_path / "cache" / "companion")
    monkeypatch.setattr(MC, "COMPANION_RELEASE_KEYS", (public_key_b64(COMPANION_KEY),))
    monkeypatch.setattr(MC, "COMPANION_APK_CERT_SHA256", SIGNER.cert_sha256)
    monkeypatch.delenv(SU.NO_CHECK_ENV, raising=False)
    CU._APK_CHECKED.clear()
    yield
    CU._APK_CHECKED.clear()


@pytest.fixture()
def github(monkeypatch):
    """The fake GitHub, listing the companion's releases; every opener of
    the product reaches it (never the real one)."""
    server = FakeGitHub(repo=MC.REPOSITORY)
    server.listing = []
    monkeypatch.setattr(SU, "build_opener",
                        lambda **kw: REAL_BUILD_OPENER(handlers=[FakeHttpsHandler(server.port)]))
    yield server
    server.close()


def cached_versions() -> list[str]:
    return [r.version for r in CU.cached_releases()]


# ---------------------------------------------------------------------------
# core.apk_signature
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("schemes,scheme", [((2,), 2), ((3,), 3), ((2, 3), 3)])
def test_happy_the_signer_of_a_v2_v3_apk_is_verified(schemes, scheme):
    signer = AS.signer_of(apk(schemes=schemes))
    assert signer.scheme == scheme and signer.certificate_sha256 == SIGNER.cert_sha256
    assert signer.certificate == SIGNER.certificate
    with zipfile.ZipFile(io.BytesIO(apk(schemes=schemes))) as archive:   # (still a ZIP)
        assert "AndroidManifest.xml" in archive.namelist()


@pytest.mark.parametrize("kw,why", [
    ({"tamper_signature": True}, "does not verify"),
    ({"tamper_content": True}, "content differs"),
    ({"other_cert": OTHER_SIGNER.certificate}, "not the signer's key"),
    ({"signers": 2}, "exactly one"),
    ({"schemes": ()}, "v1 only"),
    ({"schemes": (3, 31)}, "v3.1"),
])
def test_sad_a_bad_signing_block_is_refused(kw, why):
    with pytest.raises(AS.ApkSignatureError) as err:
        AS.signer_of(apk(**kw))
    assert why in str(err.value)


def test_sad_a_v1_only_or_unsigned_apk_has_no_signer():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
        archive.writestr("META-INF/CERT.RSA", SIGNER.certificate)
        archive.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n")
    with pytest.raises(AS.ApkSignatureError) as err:
        AS.signer_of(out.getvalue())
    assert "v1" in str(err.value)
    for junk in (b"", b"PK", b"not a zip at all" * 10):
        with pytest.raises(AS.ApkSignatureError):
            AS.signer_of(junk)


def test_edge_mutated_apks_fail_cleanly_never_with_another_error():
    """Bytes flipped anywhere: a clean refusal (or, outside what is signed
    and checked, the same signer) - never an exception of another kind."""
    good = apk(schemes=(2, 3))
    rng = random.Random(4711)
    end = len(good)
    for _ in range(60):
        data = bytearray(good)
        at = rng.choice([rng.randrange(end), rng.randrange(end - 4096, end)])
        data[at] ^= 1 << rng.randrange(8)
        try:
            signer = AS.signer_of(bytes(data))
        except AS.ApkSignatureError:
            continue
        assert signer.certificate_sha256 == SIGNER.cert_sha256


def test_sad_read_apk_is_bounded_and_follows_no_link(tmp_path):
    path = tmp_path / "a.apk"
    path.write_bytes(apk())
    assert AS.read_apk(path) == apk()
    with pytest.raises(AS.ApkSignatureError):
        AS.read_apk(path, max_bytes=1000)
    (tmp_path / "link.apk").symlink_to(path)
    with pytest.raises(AS.ApkSignatureError):
        AS.read_apk(tmp_path / "link.apk")


# ---------------------------------------------------------------------------
# SHA256SUMS
# ---------------------------------------------------------------------------


def sums_of(*lines: str) -> bytes:
    return ("\n".join(lines) + "\n").encode()


def test_happy_sums_with_the_version_line_comments_and_binary_marks():
    digest = "ab" * 32
    version, entries = CU.parse_sums(sums_of(
        "# axross-android-companion 0.3.1", "# built by CI", "",
        f"{digest}  axross-android-companion-0.3.1.apk", f"{'cd' * 32} *axross-adb-audio-0.3.1.jar"))
    assert version == "0.3.1"
    assert entries == {"axross-android-companion-0.3.1.apk": digest,
                       "axross-adb-audio-0.3.1.jar": "cd" * 32}


@pytest.mark.parametrize("lines,why", [
    ((f"{'ab' * 32}  x.apk",), "names no companion version"),
    (("# axross-android-companion 0.3.1", "# axross-android-companion 0.3.1", f"{'ab' * 32}  x.apk"),
     "twice"),
    (("# axross-android-companion 0.3.1-rc1", f"{'ab' * 32}  x.apk"), "malformed version"),
    (("# axross-android-companionX 0.3.1", f"{'ab' * 32}  x.apk"), "malformed version"),
    (("# axross-android-companion 0.3.1", f"{'AB' * 32}  x.apk"), "malformed line"),
    (("# axross-android-companion 0.3.1", f"{'ab' * 32} x.apk"), "malformed line"),
    (("# axross-android-companion 0.3.1", f"{'ab' * 32}  ../x.apk"), "malformed line"),
    (("# axross-android-companion 0.3.1", f"{'ab' * 32}  x.apk", f"{'cd' * 32}  x.apk"), "twice"),
    (("# axross-android-companion 0.3.1",), "lists no file"),
])
def test_sad_malformed_sums_are_refused(lines, why):
    with pytest.raises(CU.CompanionUpdateError) as err:
        CU.parse_sums(sums_of(*lines))
    assert why in str(err.value)


def test_sad_the_signature_comes_first():
    data = sums_of("# axross-android-companion 0.3.1", f"{'ab' * 32}  x.apk")
    assert CU.verify_sums(data, COMPANION_KEY.sign(data))[0] == "0.3.1"
    for signature in (Ed25519PrivateKey.generate().sign(data), COMPANION_KEY.sign(data)[:63],
                      COMPANION_KEY.sign(data + b"\n")):
        with pytest.raises(CU.CompanionUpdateError):
            CU.verify_sums(data, signature)
    garbage = b"garbage that is not even parsed"
    with pytest.raises(CU.CompanionUpdateError) as err:
        CU.verify_sums(garbage, Ed25519PrivateKey.generate().sign(garbage))
    assert "not signed with the companion release key" in str(err.value)


# ---------------------------------------------------------------------------
# The listing and the check
# ---------------------------------------------------------------------------


def test_happy_the_newest_strict_tag_wins_drafts_and_suffixes_do_not_prerelease_counts():
    def entry(tag, draft=False, prerelease=False):
        return {"tag_name": tag, "draft": draft, "prerelease": prerelease, "assets": []}

    data = [entry("v0.9.0", draft=True), entry("v0.4.0-rc1"), entry("0.5.0"), entry("v0.3.1",
            prerelease=True), entry("v0.3.0"), entry("latest"), {"tag_name": "v0.8.0"}]
    found = CU.newest_release(data)
    assert (found.version, found.tag) == ("0.3.1", "v0.3.1")
    assert CU.newest_release([entry("v1.0.0", draft=True)]) is None


def test_happy_a_newer_signed_release_is_verified_cached_and_trusted(github):
    github.listing = [release(NEW, prerelease=True), release("0.3.0")]
    result = CU.check()
    assert result.latest == NEW and result.release.version == NEW
    digest = hashlib.sha256(apk()).hexdigest()
    assert result.release.apk_sha256 == digest
    folder = CU.releases_dir() / NEW
    assert sorted(p.name for p in folder.iterdir()) == sorted(
        [CU.apk_name(NEW), "SHA256SUMS", "SHA256SUMS.sig"])
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in folder.iterdir())
    assert set(github.hosts()) <= SU.ALLOWED_HOSTS
    assert github.requests[0][1].startswith(f"/repos/{MC.REPOSITORY}/releases?per_page=20")
    # its digest is the companion's for Messages now - and the pins stay
    assert digest in MC.trusted_digests()
    assert {MC.COMPANION_APK_SHA256, *MC.PREVIOUS_APK_SHA256} <= MC.trusted_digests()
    # asked again: nothing new, nothing fetched
    before = len(github.requests)
    again = CU.check()
    assert again.release.version == NEW and len(github.requests) == before + 1


def test_happy_jars_are_ignored_and_the_sums_may_list_them(github):
    rel = release(NEW)
    rel.files["axross-adb-audio-0.3.1.jar"] = b"jar"
    github.listing = [rel]
    assert CU.check().release.version == NEW


@pytest.mark.parametrize("change,why", [
    ({"signing_key": Ed25519PrivateKey.generate()}, "not signed with the companion release key"),
    ({"sig_override": b"\x00" * 63}, "not 64 bytes"),
    ({"without_sig": True}, "not signed"),
    ({"signed_sums": b"# axross-android-companion 0.3.1\n"}, "not signed with"),
    ({"release_line": ""}, "names no companion version"),
    ({"release_line": "0.3.0"}, "is for companion 0.3.0"),
    ({"extra_lines": [CU.VERSION_LINE_PREFIX + NEW]}, "twice"),
    ({"sums_override": {CU.apk_name(NEW): "ab" * 32}}, "GitHub's digest"),
    ({"sums_override": {CU.apk_name(NEW): "ab" * 32}, "digest_override": {CU.apk_name(NEW): ""}},
     "checksum is wrong"),
    ({"sums_override": {CU.apk_name(NEW): ""}}, "lists no file"),
    ({"sums_override": {CU.apk_name(NEW): ""}, "extra_lines": [f"{'ab' * 32}  other.jar"]},
     "has no APK"),
    ({"digest_override": {CU.apk_name(NEW): "ab" * 32}}, "GitHub's digest"),
    ({"without_sums": True}, "has no SHA256SUMS"),
])
def test_sad_a_release_that_does_not_verify_is_refused_and_leaves_nothing(github, change, why):
    github.listing = [release(NEW, **change)]
    with pytest.raises(CU.CompanionUpdateError) as err:
        CU.check()
    assert why in str(err.value)
    assert cached_versions() == []
    assert not list(CU.releases_dir().glob("*")) if CU.releases_dir().exists() else True


def test_sad_bytes_unlike_the_signed_sums_are_refused(github):
    github.listing = [release(NEW)]
    flipped = bytearray(apk(NEW))
    flipped[100] ^= 1   # (same size: the checksum, not the size, refuses it)
    github.served_override[CU.apk_name(NEW)] = bytes(flipped)
    with pytest.raises(CU.CompanionUpdateError) as err:
        CU.check()
    assert "checksum is wrong" in str(err.value)
    assert cached_versions() == []


def test_sad_an_apk_signed_by_another_android_key_is_refused(github):
    github.listing = [release(NEW, data=apk(NEW, signer=OTHER_SIGNER))]
    with pytest.raises(CU.CompanionUpdateError) as err:
        CU.check()
    assert "another key" in str(err.value)
    assert cached_versions() == []


def test_edge_a_release_not_newer_than_the_pin_is_not_fetched(github):
    github.listing = [release(MC.COMPANION_VERSION)]
    result = CU.check()
    assert result.release is None and "nothing new" in result.message
    assert [h for h, _ in github.requests] == ["api.github.com"]


def test_sad_network_failures_are_said(github, monkeypatch):
    github.listing = [release(NEW)]
    dead = FakeGitHub(repo=MC.REPOSITORY)
    port = dead.port
    dead.close()
    with pytest.raises(CU.CompanionUpdateError) as err:
        CU.check(opener=REAL_BUILD_OPENER(handlers=[FakeHttpsHandler(port)]))
    assert "cannot reach" in str(err.value)
    monkeypatch.setattr(SU, "API_TIMEOUT", 0.3)
    github.api_delay = 1.0
    with pytest.raises(CU.CompanionUpdateError) as err:
        CU.check()
    assert "no answer" in str(err.value) or "in time" in str(err.value)
    github.api_delay = 0
    github.api_status = 403
    github.api_headers = {"X-RateLimit-Remaining": "0"}
    with pytest.raises(CU.CompanionUpdateError) as err:
        CU.check()
    assert "rate limit" in str(err.value)
    assert cached_versions() == []


def test_sad_without_a_pinned_key_nothing_is_asked_or_trusted(github, monkeypatch):
    github.listing = [release(NEW)]
    CU.check()
    monkeypatch.setattr(MC, "COMPANION_RELEASE_KEYS", ())
    before = len(github.requests)
    with pytest.raises(CU.CompanionUpdateError) as err:
        CU.check()
    assert "pins no companion release key" in str(err.value)
    assert len(github.requests) == before
    assert CU.verified_digests() == frozenset()
    assert hashlib.sha256(apk()).hexdigest() not in MC.trusted_digests()
    assert CU.auto_check_allowed()[0] is False


# ---------------------------------------------------------------------------
# The cache is checked again on every load
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tamper", ["sums", "sig", "apk", "apk-missing", "rename", "mode"])
def test_sad_a_tampered_cache_is_not_trusted(github, tamper):
    github.listing = [release(NEW)]
    CU.check()
    assert cached_versions() == [NEW]   # (and its APK's check remembered)
    folder = CU.releases_dir() / NEW
    if tamper == "sums":
        path = folder / "SHA256SUMS"
        path.write_bytes(path.read_bytes() + b"# appended\n")
    elif tamper == "sig":
        (folder / "SHA256SUMS.sig").write_bytes(Ed25519PrivateKey.generate().sign(b"x"))
    elif tamper == "apk":
        path = folder / CU.apk_name(NEW)
        time.sleep(0.01)
        path.write_bytes(apk(NEW, tamper_content=True))
    elif tamper == "apk-missing":
        (folder / CU.apk_name(NEW)).unlink()
    elif tamper == "rename":
        folder.rename(CU.releases_dir() / "0.4.0")
    elif tamper == "mode":
        folder.chmod(0o777)
    assert cached_versions() == []
    assert hashlib.sha256(apk()).hexdigest() not in MC.trusted_digests()


def test_edge_only_the_newest_releases_stay_cached(github, monkeypatch):
    monkeypatch.setattr(CU, "MAX_CACHED", 2)
    for version in ("0.3.1", "0.3.2", "0.3.3"):
        github.listing = [release(version)]
        CU.check()
    assert cached_versions() == ["0.3.2", "0.3.3"]


# ---------------------------------------------------------------------------
# When the automatic check may ask
# ---------------------------------------------------------------------------


def test_happy_the_automatic_check_follows_the_self_updates_rules_and_a_day(monkeypatch):
    assert CU.auto_check_allowed(environ={}) == (True, "")
    assert CU.auto_check_allowed(environ={SU.NO_CHECK_ENV: "1"})[0] is False
    # "Check for updates at start" is about axross's own check: the companion's is its own
    # purpose (core.background_app), and "Never" there stops it.
    SU.set_check_at_start(False)
    assert CU.auto_check_allowed(environ={})[0] is True
    SU.set_check_at_start(True)
    gate = background_app.gate()
    gate.set_policy("companion_check", BN.NEVER)
    assert CU.auto_check_allowed(environ={}) == (False, "switched off (background connections)")
    gate.set_policy("companion_check", BN.ASK)
    from core import security_mode as SM

    with monkeypatch.context() as m:
        m.setattr(SM, "_CURRENT", SM.policy_from_name("paranoid"))
        allowed, why = CU.auto_check_allowed(environ={})
        assert allowed is False and "paranoid" in why
    CU.record_check("checked", when=time.time() - 3600)
    assert CU.auto_check_allowed(environ={})[0] is False
    CU.record_check("checked", when=time.time() - CU.CHECK_INTERVAL_S - 1)
    assert CU.auto_check_allowed(environ={})[0] is True


# ---------------------------------------------------------------------------
# The phone
# ---------------------------------------------------------------------------


def dumpsys(version: str, package: str = MC.PACKAGE) -> str:
    from tests.test_messages_core import COMPANION_DUMPSYS

    return COMPANION_DUMPSYS.replace("versionName=0.1.0", f"versionName={version}") \
        .replace(MC.PACKAGE, package)


class PhoneShell:
    """A phone's shell with the companion installed: its base.apk (what
    sha256sum and pull_stream give), its version, ``pm install``."""

    def __init__(self, base: bytes, version: str, *, package: str = MC.PACKAGE,
                 pull_delay: float = 0.0) -> None:
        from tests.test_adb_device import FakeShell, getprops

        self.base, self.version, self.pull_delay = base, version, pull_delay
        self.installs: list[str] = []
        self.pushed = b""
        dotted = package.replace(".", "[.]")
        self.fake = FakeShell([
            (r"getprop", getprops({"ro.build.version.sdk": "34"})),
            (rf"^pm path (--user 0 )?{dotted}$", "package:/data/app/x/base.apk\n"),
            (rf"^dumpsys package {dotted}$", lambda _c: dumpsys(self.version, package)),
            (r"^sha256sum ", lambda _c: f"{hashlib.sha256(self.base).hexdigest()}  "
                                        "/data/app/x/base.apk\n"),
            (r"^pm install ", self._install),
            (r"^pm path", ""), (r"^pm grant", ""), (r"^rm ", ""),
        ])
        self.commands = self.fake.commands

    def exec(self, *a, **k):
        return self.fake.exec(*a, **k)

    def pull_stream(self, remote, sink, max_bytes):
        time.sleep(self.pull_delay)
        if len(self.base) > max_bytes:
            raise OSError("too big")
        sink.write(self.base)

    def push_stream(self, source, remote):
        self.pushed = source.read()

    def _install(self, command: str) -> str:
        self.installs.append(command)
        with zipfile.ZipFile(io.BytesIO(self.pushed)) as archive:
            self.version = archive.read("AndroidManifest.xml").split()[-1].decode()
        self.base = self.pushed
        return "Success\n"


def state_of(shell) -> MC.CompanionState:
    return MC.probe(shell)


@pytest.fixture()
def verified(github):
    github.listing = [release(NEW)]
    return CU.check().release


def test_happy_the_update_is_installed_with_r_never_d_and_then_trusted(verified):
    shell = PhoneShell(apk(MC.COMPANION_VERSION), MC.COMPANION_VERSION)
    state, refused = CU.install_update(shell, state_of(shell), verified)
    assert state.version == NEW and refused == {"SEND_SMS": "", "POST_NOTIFICATIONS": ""}
    assert len(shell.installs) == 1
    words = shell.installs[0].split()
    assert "-r" in words and "-d" not in words
    assert shell.base == apk(NEW)
    # the phone now runs 0.3.1: Messages trusts it (its digest is a verified release's)
    assert MC.verify(shell, state) == hashlib.sha256(apk(NEW)).hexdigest()


def test_sad_without_the_cache_the_updated_phone_is_not_trusted(verified):
    shell = PhoneShell(apk(NEW), NEW)
    assert MC.verify(shell, state_of(shell))
    import shutil

    shutil.rmtree(CU.releases_dir())
    with pytest.raises(MC.CompanionNotTrusted):
        MC.verify(shell, state_of(shell))


def test_happy_the_old_pins_stay_trusted(verified):
    shell = PhoneShell(b"", MC.COMPANION_VERSION)
    shell.fake.rules.insert(0, (__import__("re").compile(r"^sha256sum "),
                                f"{MC.COMPANION_APK_SHA256}  /data/app/x/base.apk\n"))
    assert MC.verify(shell, state_of(shell)) == MC.COMPANION_APK_SHA256
    assert MC.PREVIOUS_APK_SHA256 <= MC.trusted_digests()


@pytest.mark.parametrize("installed,why", [
    (NEW, "not newer"),
    ("0.3.2", "not newer"),
    ("0.3.1-debug", "cannot be read"),
    ("", "cannot be read"),
])
def test_sad_never_a_downgrade_the_same_version_or_an_unknown_one(verified, installed, why):
    shell = PhoneShell(apk(MC.COMPANION_VERSION), installed)
    with pytest.raises(CU.CompanionUpdateError) as err:
        CU.install_update(shell, state_of(shell), verified)
    assert why in str(err.value)
    assert shell.installs == []


def test_sad_the_debug_build_is_not_updated_by_a_release(verified, monkeypatch):
    monkeypatch.setattr(MC, "debug_allowed", lambda: True)
    shell = PhoneShell(apk(MC.COMPANION_VERSION), MC.COMPANION_VERSION, package=MC.DEBUG_PACKAGE)
    with pytest.raises(CU.CompanionUpdateError) as err:
        CU.prepare_update(shell, state_of(shell), verified)
    assert "debug build" in str(err.value)


@pytest.mark.parametrize("base", ["other-key", "unsigned"])
def test_sad_an_app_signed_by_another_key_needs_a_reinstall(verified, base):
    data = apk(MC.COMPANION_VERSION, signer=OTHER_SIGNER) if base == "other-key" else \
        S.plain_zip(MC.COMPANION_VERSION, filler=1024)
    shell = PhoneShell(data, MC.COMPANION_VERSION)
    with pytest.raises(CU.ReinstallNeeded) as err:
        CU.install_update(shell, state_of(shell), verified)
    assert "Uninstall it on the phone" in str(err.value)
    assert shell.installs == []
    assert not any("uninstall" in c for c in shell.commands)


def test_sad_install_update_refuses_an_apk_no_release_verified(tmp_path, verified):
    other = tmp_path / "x.apk"
    other.write_bytes(apk("0.3.2"))
    with pytest.raises(MC.CompanionInstallError) as err:
        MC.install(object(), str(other), where="update")
    assert "verified" in str(err.value)


def test_sad_the_cached_apk_changed_before_the_install(verified):
    shell = PhoneShell(apk(MC.COMPANION_VERSION), MC.COMPANION_VERSION)
    Path(verified.apk_path).write_bytes(apk(NEW, tamper_content=True))
    with pytest.raises(CU.CompanionUpdateError):
        CU.install_update(shell, state_of(shell), verified)
    assert shell.installs == []


# ---------------------------------------------------------------------------
# The Messages window
# ---------------------------------------------------------------------------


def _window_setup():
    pytest.importorskip("PyQt6.QtWidgets")
    from PyQt6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


def _pump(app, seconds=0.05):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        app.processEvents()
        time.sleep(0.005)


def _wait(app, condition, seconds=15.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        app.processEvents()
        if condition():
            return
        time.sleep(0.01)
    assert condition(), "the window never got there"


@pytest.fixture()
def window_env(monkeypatch):
    app = _window_setup()
    from ui import messages_window as W

    monkeypatch.setattr(W, "COMPANION_IDLE_MS", 50)
    from core import background_app

    # (the automatic check is asked for - these tests are of what follows a yes;
    # the question itself: the tests at the end)
    background_app.gate().set_policy("companion_check", "allow")
    yield app, W
    for window in list(W._WINDOWS.values()):
        window.close()
    _pump(app, 0.1)


def open_window(W, app, shell, *, wait=True):
    from core import messages_adb as MA
    from core import messages_transport as MT
    from tests.fake_companion import FakePhone, serve_pair

    phone = FakePhone(model="Pixel 7", serial="SERIAL-U")
    phone.add_sms("+4915112340001", "Hello")
    target = MT.PhoneTarget("adb", "adb:SERIAL-U", "Pixel 7 · SERIAL-U · USB", handle=shell)

    def factory(target, cancel, fallback=False):
        transport = MA.CompanionTransport(None, open_stream=lambda: serve_pair(phone),
                                          start_service=phone.start_service)
        transport.open(cancel)
        transport.companion_state = MC.CompanionState(
            True, MC.PACKAGE, shell.version, granted={p: True for p in MC.PERMISSIONS}, sdk=34)
        return transport

    window = W.MessagesWindow(target, phones=lambda cancel: [target], transport_factory=factory,
                              notifier=W.Notifier(bus=False))
    window.resize(900, 600)
    window.show()
    if wait:
        _wait(app, lambda: window.stage == "connected")
    return window


def test_happy_auto_off_offers_the_update_and_installs_nothing(window_env, verified):
    app, W = window_env
    CU.record_check("checked")   # (no automatic look at GitHub in this test)
    shell = PhoneShell(apk(MC.COMPANION_VERSION), MC.COMPANION_VERSION)
    window = open_window(W, app, shell)
    _wait(app, lambda: window.companion_update is not None)
    assert "Update available" in window.banner.text.text()
    assert f"{MC.COMPANION_VERSION} → {NEW}" in window.banner.text.text()
    assert window.act_companion_update.isVisible()
    _pump(app, 0.4)
    assert shell.installs == []


def test_happy_auto_mode_updates_an_idle_window_and_says_so(window_env, verified):
    from core import messages_settings as MS

    app, W = window_env
    CU.record_check("checked")
    MS.set_companion_auto_update(True)
    shell = PhoneShell(apk(MC.COMPANION_VERSION), MC.COMPANION_VERSION)
    window = open_window(W, app, shell)
    _wait(app, lambda: shell.installs and window.stage == "connected"
          and "updated automatically" in window.banner.text.text())
    assert shell.version == NEW and len(shell.installs) == 1
    assert window.companion_update is None
    _pump(app, 0.3)
    assert len(shell.installs) == 1   # (not again after the reconnect)


def test_happy_auto_mode_waits_for_a_live_session_then_updates(window_env, verified):
    """Something typed (a message being written) and a request under way:
    the update waits - the session is never cut - and runs once idle."""
    from core import messages_settings as MS

    app, W = window_env
    CU.record_check("checked")
    MS.set_companion_auto_update(True)
    shell = PhoneShell(apk(MC.COMPANION_VERSION), MC.COMPANION_VERSION)
    window = open_window(W, app, shell, wait=False)
    window.compose.text.setPlainText("half a message")
    _wait(app, lambda: window.stage == "connected" and window.companion_update is not None)
    _pump(app, 0.5)
    assert shell.installs == [] and window.stage == "connected"
    import threading

    gate = threading.Event()
    window.worker.run(lambda cancel: gate.wait(5), label="a long read")
    window.compose.text.setPlainText("")
    _pump(app, 0.4)
    assert shell.installs == [] and window.stage == "connected"
    gate.set()
    _wait(app, lambda: shell.installs and window.stage == "connected")
    assert shell.version == NEW


def test_sad_a_phone_needing_a_reinstall_is_told_never_uninstalled(window_env, verified):
    from core import messages_settings as MS

    app, W = window_env
    CU.record_check("checked")
    MS.set_companion_auto_update(True)
    shell = PhoneShell(apk(MC.COMPANION_VERSION, signer=OTHER_SIGNER), MC.COMPANION_VERSION)
    window = open_window(W, app, shell)
    _wait(app, lambda: "Uninstall it on the phone" in window.banner.text.text())
    assert shell.installs == [] and window.stage == "connected"
    assert not any("uninstall" in c for c in shell.commands)


def test_happy_the_manual_check_runs_off_the_gui_thread(window_env, github, monkeypatch):
    """Check for Companion Updates against a slow GitHub, the phone's APK
    pulled slowly: the window's heartbeat never stops (tests/markdown_heartbeat.py)."""
    from tests import markdown_heartbeat as HB

    app, W = window_env
    github.listing = [release(NEW)]
    CU.record_check("checked")
    shell = PhoneShell(apk(MC.COMPANION_VERSION), MC.COMPANION_VERSION, pull_delay=0.8)
    window = open_window(W, app, shell)
    github.api_delay = 0.8
    monkeypatch.setattr(W.QMessageBox, "question",
                        staticmethod(lambda *a, **k: W.QMessageBox.StandardButton.Yes))
    _pump(app, 0.05)
    beat = HB.Heartbeat()
    window.act_companion_check.trigger()
    _wait(app, lambda: window.companion_update is not None)
    assert "Update available" in window.banner.text.text()
    window.act_companion_update.trigger()
    _wait(app, lambda: shell.installs and window.stage == "connected"
          and "was updated" in window.banner.text.text())
    turn, gap = beat.stop()
    HB.assert_turn(turn, "companion update")
    HB.assert_responsive(gap, "companion update")
    assert shell.version == NEW


def test_happy_the_manual_check_says_up_to_date_and_failures(window_env, github):
    app, W = window_env
    CU.record_check("checked")
    shell = PhoneShell(apk(MC.COMPANION_VERSION), MC.COMPANION_VERSION)
    window = open_window(W, app, shell)
    github.listing = [release(MC.COMPANION_VERSION)]
    window.act_companion_check.trigger()
    _wait(app, lambda: "up to date" in window.banner.text.text())
    github.api_status = 403
    github.api_headers = {"X-RateLimit-Remaining": "0"}
    window.act_companion_check.trigger()
    _wait(app, lambda: "rate limit" in window.banner.text.text())
    assert CU.last_check()[1]


def test_sad_auto_check_respects_the_opt_out(window_env, github, monkeypatch):
    app, W = window_env
    github.listing = [release(NEW)]
    monkeypatch.setenv(SU.NO_CHECK_ENV, "1")
    shell = PhoneShell(apk(MC.COMPANION_VERSION), MC.COMPANION_VERSION)
    window = open_window(W, app, shell)
    _pump(app, 0.5)
    assert github.requests == [] and window.companion_update is None
    monkeypatch.delenv(SU.NO_CHECK_ENV)
    window.close()
    _pump(app, 0.1)
    window = open_window(W, app, shell)
    _wait(app, lambda: window.companion_update is not None)
    assert github.api_requests() == 1


# -- a phone older than the companion this axross pins (0.15.188: 0.2.1 phones, pin 0.3.0) --


OLDER = "0.2.1"


def test_happy_a_phone_older_than_the_pin_gets_the_pinned_release_verified(github):
    """The pinned release is GitHub's newest: for a phone that is older, it
    is fetched and verified as any update (signed SHA256SUMS, certificate),
    so the update can offer it; for a phone with it (or none known),
    nothing is fetched."""
    github.listing = [release(MC.COMPANION_VERSION), release(OLDER)]
    result = CU.check()
    assert result.release is None and "nothing new" in result.message
    assert CU.check(installed=MC.COMPANION_VERSION).release is None
    assert CU.check(installed="not a version").release is None
    result = CU.check(installed=OLDER)
    assert result.release is not None and result.release.version == MC.COMPANION_VERSION
    assert CU.newest_cached().version == MC.COMPANION_VERSION
    before = len(github.requests)
    assert CU.check(installed=OLDER).release.version == MC.COMPANION_VERSION
    assert len(github.requests) == before + 1   # (cached: only the listing asked)


def test_happy_the_window_offers_the_pinned_companion_to_an_older_phone(window_env, github,
                                                                        monkeypatch):
    app, W = window_env
    github.listing = [release(MC.COMPANION_VERSION)]
    shell = PhoneShell(apk(OLDER), OLDER)
    window = open_window(W, app, shell)
    _wait(app, lambda: window.companion_update is not None)
    assert f"{OLDER} → {MC.COMPANION_VERSION}" in window.banner.text.text()
    monkeypatch.setattr(W.QMessageBox, "question",
                        staticmethod(lambda *a, **k: W.QMessageBox.StandardButton.Yes))
    window.act_companion_update.trigger()
    _wait(app, lambda: shell.installs and window.stage == "connected"
          and "was updated" in window.banner.text.text())
    assert shell.version == MC.COMPANION_VERSION


def test_sad_an_older_phone_is_never_called_up_to_date(window_env, github):
    """GitHub lists nothing newer than the phone's (a release taken down):
    the manual check does not call a phone older than the pin up to date -
    it offers the pinned install."""
    app, W = window_env
    CU.record_check("checked")
    github.listing = [release(OLDER)]
    shell = PhoneShell(apk(OLDER), OLDER)
    window = open_window(W, app, shell)
    window.act_companion_check.trigger()
    _wait(app, lambda: "older than the one this axross brings" in window.banner.text.text())
    assert "up to date" not in window.banner.text.text()
    assert window.companion_update is None and shell.installs == []


# -- the automatic check is asked for first (core.background_net) ----------------------------


def cards_of(window):
    from ui import background_net_ui as UI

    return [c for c in window.findChildren(UI.Card) if c.isVisibleTo(window)]


def test_the_automatic_check_waits_for_the_answer_in_the_window(window_env, github):
    from core import background_app
    from core import background_net as BN
    from ui import background_net_ui as UI

    app, W = window_env
    github.listing = [release(NEW)]
    background_app.gate().set_policy("companion_check", "ask")
    background_app.gate().set_asker(UI.ask)
    shell = PhoneShell(apk(MC.COMPANION_VERSION), MC.COMPANION_VERSION)
    window = open_window(W, app, shell)
    _wait(app, lambda: cards_of(window))
    _pump(app, 0.4)
    assert github.requests == [] and window.companion_update is None
    assert [c.pid for c in cards_of(window)] == ["companion_check"]
    cards_of(window)[0].buttons[BN.ONCE].click()
    _wait(app, lambda: window.companion_update is not None)
    assert github.api_requests() == 1 and cards_of(window) == []
    entries = background_app.gate().log.entries()
    assert {e["purpose"] for e in entries} == {"companion_check"}
    assert sum(e["bytes"] for e in entries) > 0 and all(e["result"] == "ok" for e in entries)


@pytest.mark.parametrize("answer", ["no", "window closed", "never"])
def test_without_a_yes_github_is_not_asked(window_env, github, answer):
    from core import background_app
    from core import background_net as BN
    from ui import background_net_ui as UI

    app, W = window_env
    github.listing = [release(NEW)]
    background_app.gate().set_policy("companion_check", "ask")
    gate = background_app.gate()
    gate.set_asker(UI.ask)
    if answer == "never":
        gate.set_policy("companion_check", BN.NEVER)
    shell = PhoneShell(apk(MC.COMPANION_VERSION), MC.COMPANION_VERSION)
    window = open_window(W, app, shell)
    if answer == "no":
        _wait(app, lambda: cards_of(window))
        cards_of(window)[0].buttons[BN.NO].click()
    elif answer == "window closed":
        _wait(app, lambda: cards_of(window))
        window.close()
    _pump(app, 0.5)
    assert github.requests == []
    assert gate.log.entries()[-1]["result"].startswith("refused: ")
