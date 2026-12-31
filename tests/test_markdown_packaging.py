"""axross-markdown's release packaging (scripts/standalone_repo/axross-markdown/packaging) - the twenty-seventh
review's P1 to P6: the Linux one-file program carried 94 of the build machine's libraries (libcups.so.2, libgtk-3,
gnutls among them; 48 loaded by nothing that stays in it) without a licence text or a source pointer; the sdist
held none of what THIRD_PARTY_LICENSES.txt said it holds, and was not reproducible; CI tested the source tree,
never the wheel; the release published tests.yml's supply-chain report as assets.

Each test here failed before.
"""

from __future__ import annotations

import base64
import gzip
import io
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGING = ROOT / "scripts" / "standalone_repo" / "axross-markdown" / "packaging"
WORKFLOW = ROOT / "scripts" / "standalone_repo" / "axross-markdown" / ".github" / "workflows" / "release.yml"
sys.path.insert(0, str(PACKAGING))
sys.dont_write_bytecode, _WROTE = True, sys.dont_write_bytecode  # (no __pycache__ in the exported repo's files)

import reproducible_sdist as RS  # noqa: E402
import reproducible_wheel as RW  # noqa: E402
import entry as ENTRY  # noqa: E402
import system_libraries as SL  # noqa: E402

sys.dont_write_bytecode = _WROTE

LINUX = sys.platform.startswith("linux")


def _qt() -> Path:
    pytest.importorskip("PyQt6")
    import PyQt6

    folder = Path(PyQt6.__file__).parent / "Qt6"
    if not (folder / "lib" / "libQt6Gui.so.6").is_file():
        pytest.skip("no Linux Qt of PyQt6's wheel")
    return folder


def _system(name: str) -> str:
    for folder in ("/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib"):
        path = os.path.join(folder, name)
        if os.path.exists(path):
            return path
    pytest.skip(f"no {name} on this system")


@pytest.mark.skipif(not LINUX, reason="ELF")
def test_happy_the_elf_reader_reads_what_a_qt_library_needs():
    qt = _qt()
    gui = SL.needed(qt / "lib" / "libQt6Gui.so.6")
    assert "libQt6Core.so.6" in gui and "libc.so.6" in gui
    assert "libcups.so.2" in SL.needed(qt / "plugins" / "printsupport" / "libcupsprintersupport.so")
    assert SL.needed(__file__) == []


@pytest.mark.skipif(not LINUX, reason="ELF")
def test_sad_a_system_library_only_a_dropped_plugin_needs_is_left_out():
    """The CUPS print plugin and the GTK theme are dropped by the spec, but PyInstaller had put in the system
    libraries they need: libcups.so.2, libgtk-3. Only the closure of what stays is kept now."""
    qt = _qt()
    cups, gtk, z = _system("libcups.so.2"), _system("libgtk-3.so.0"), _system("libz.so.1")
    fontconfig = _system("libfontconfig.so.1")
    toc = [("libQt6Gui.so.6", str(qt / "lib" / "libQt6Gui.so.6"), "BINARY"),
           ("libQt6Core.so.6", str(qt / "lib" / "libQt6Core.so.6"), "BINARY"),
           ("libcups.so.2", cups, "BINARY"), ("libgtk-3.so.0", gtk, "BINARY"),
           ("libz.so.1", z, "BINARY"), ("libfontconfig.so.1", fontconfig, "BINARY")]
    assert all(SL.is_system(source) for _name, source, _kind in toc[2:])
    assert not SL.is_system(toc[0][1])
    kept, gone = SL.pruned(toc)
    names = {name for name, _source, _kind in kept}
    assert {"libQt6Gui.so.6", "libQt6Core.so.6", "libz.so.1", "libfontconfig.so.1"} <= names
    assert {name for name, _source, _kind in gone} == {"libcups.so.2", "libgtk-3.so.0"}


@pytest.mark.skipif(not LINUX or shutil.which("dpkg") is None, reason="a Debian or Ubuntu system")
def test_sad_every_bundled_system_library_comes_with_its_licence_and_source(tmp_path):
    """No licence text or source pointer for any of them: now each package's copyright file and an index of
    the library, its package, version and source package."""
    toc = [("libz.so.1", _system("libz.so.1"), "BINARY"), ("libfontconfig.so.1", _system("libfontconfig.so.1"),
                                                            "BINARY")]
    datas = SL.notices(toc, tmp_path / "system")
    names = {name for name, _source, _kind in datas}
    assert "licenses/system/INDEX.txt" in names and "licenses/system/zlib1g.copyright" in names
    index = (tmp_path / "system" / "INDEX.txt").read_text(encoding="utf-8")
    assert "libz.so.1" in index and "package zlib1g" in index and "source  zlib " in index
    assert "licences: licenses/system/zlib1g.copyright" in index
    assert ("snapshot.debian.org/package/zlib/" in index) or ("launchpad.net/ubuntu/+source/zlib/" in index)
    assert "Copyright" in (tmp_path / "system" / "zlib1g.copyright").read_text(encoding="utf-8", errors="replace")


@pytest.mark.skipif(not LINUX or shutil.which("dpkg") is None, reason="a Debian or Ubuntu system")
def test_sad_a_library_without_its_package_stops_the_build(tmp_path):
    stray = tmp_path / "lib" / "libstray.so.1"
    stray.parent.mkdir()
    stray.write_bytes(b"\x7fELF")
    original = SL.is_system
    try:
        SL.is_system = lambda source: True
        with pytest.raises(SystemExit) as stopped:
            SL.notices([("libstray.so.1", str(stray), "BINARY")], tmp_path / "out")
    finally:
        SL.is_system = original
    assert "without its licence" in str(stopped.value)


def test_sad_the_spec_prunes_the_system_libraries_and_stops_with_libcups_in():
    spec = (PACKAGING / "axross-markdown.spec").read_text(encoding="utf-8")
    assert "system_libraries.pruned(kept)" in spec and "system_libraries.notices(" in spec
    assert 'startswith("libcups.so")' in spec
    check = (PACKAGING / "licences_check.py").read_text(encoding="utf-8")
    assert "INDEX.txt" in check and "libcups.so" in check


def _sdist(folder: Path, mtime: float, order) -> bytes:
    out = io.BytesIO()
    with gzip.GzipFile(filename="x.tar", mode="wb", fileobj=out, mtime=mtime) as packed, \
            tarfile.open(fileobj=packed, mode="w") as target:
        for name in order:
            data = (folder / name).read_bytes() if (folder / name).is_file() else None
            info = tarfile.TarInfo(f"axross_markdown-1.0/{name}")
            info.mtime, info.uid, info.uname = mtime, 1000, "builder"
            if data is None:
                info.type, info.mode = tarfile.DIRTYPE, 0o775
                target.addfile(info)
            else:
                info.size, info.mode = len(data), 0o664
                target.addfile(info, io.BytesIO(data))
    return out.getvalue()


def test_sad_the_sdist_is_the_same_bytes_for_the_same_commit(tmp_path):
    """Two builds of one commit gave two sdists (the build's times, its order, the gzip header's time)."""
    (tmp_path / "packaging").mkdir()
    (tmp_path / "PKG-INFO").write_text("Name: axross-markdown\n")
    (tmp_path / "packaging" / "a.py").write_text("print(1)\n")
    first = _sdist(tmp_path, time.time() - 1000, ["packaging", "packaging/a.py", "PKG-INFO"])
    second = _sdist(tmp_path, time.time(), ["PKG-INFO", "packaging", "packaging/a.py"])
    assert first != second
    one, two = RS.rewritten(first, 1700000000), RS.rewritten(second, 1700000000)
    assert one == two
    with tarfile.open(fileobj=io.BytesIO(one), mode="r:gz") as packed:
        assert packed.getnames() == sorted(packed.getnames())
        assert {member.mtime for member in packed.getmembers()} == {1700000000}
        assert packed.extractfile("axross_markdown-1.0/packaging/a.py").read() == b"print(1)\n"


def test_sad_an_sdist_without_the_build_s_scripts_and_locks_is_refused(tmp_path):
    (tmp_path / "PKG-INFO").write_text("x\n")
    lacking = RS.missing(_sdist(tmp_path, 0, ["PKG-INFO"]))
    assert ".github/workflows/release.yml" in lacking and "requirements.lock.txt" in lacking
    path = tmp_path / "x.tar.gz"
    path.write_bytes(_sdist(tmp_path, 0, ["PKG-INFO"]))
    out = subprocess.run([sys.executable, str(PACKAGING / "reproducible_sdist.py"), "--check", str(path)],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 1 and "lacks" in out.stdout


def test_sad_the_export_s_sdist_holds_the_build_and_the_tests(tmp_path):
    """No MANIFEST.in: the published sdist (151 entries) held no workflow, no packaging/, no lock."""
    sys.path.insert(0, str(ROOT / "scripts"))
    import export_standalone as ES

    for line in ("graft .github", "graft packaging", "graft tests", "include requirements.lock.txt"):
        assert line in ES.MANIFEST
    exported = (ROOT / "scripts" / "export_standalone.py").read_text(encoding="utf-8")
    assert '(out / "MANIFEST.in").write_text(MANIFEST' in exported
    licences = (ROOT / "scripts" / "standalone_licences.py").read_text(encoding="utf-8")
    assert "on PyPI and on the " not in licences and "reproducible_sdist.py --check" in licences


def test_sad_the_release_tests_the_wheel_it_built_and_publishes_its_own_assets_only():
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert "pip install --no-deps release/*.whl" in workflow
    assert 'AXROSS_MARKDOWN_TEST_INSTALLED: "1"' in workflow
    assert "pip install --no-build-isolation --no-deps .\n          python -m pip install --require-hashes -r " \
           "packaging/requirements-test.txt" not in workflow
    assert 'pattern: "{python,binaries-*}"' in workflow and "merge-multiple: true" in workflow
    assert "reproducible_sdist.py release/*.tar.gz" in workflow and "SOURCE_DATE_EPOCH" in workflow
    assert "SYSTEM-LIBRARIES-${{ matrix.suffix }}.txt" in workflow
    sys.path.insert(0, str(ROOT / "scripts"))
    import export_standalone as ES

    assert "AXROSS_MARKDOWN_TEST_INSTALLED" in ES.TESTS_CONFTEST


def test_sad_the_release_notes_count_no_text_as_a_binary(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    import release_notes as RN

    (tmp_path / "SHA256SUMS").write_text("".join(f"{'0' * 64}  {name}\n" for name in (
        "axross_markdown-1.0.tar.gz", "THIRD_PARTY_LICENSES.txt", "SYSTEM-LIBRARIES-linux-x86_64.txt",
        "SUPPLY-CHAIN.json", "SUPPLY-CHAIN.md")))
    monkeypatch.setattr(RN, "section", lambda text, version: "notes")
    assert RN.main(["release_notes.py", "1.0", str(tmp_path)]) == 0
    assert "not notarized" not in capsys.readouterr().out  # (no binary among them)


# -- signing a release (scripts/sign_release.py) and the Windows program's Qt plugins ------------------------

SIGN_RELEASE = ROOT / "scripts" / "standalone_repo" / "axross-markdown" / "scripts" / "sign_release.py"
REPO = "c0decave/axross-markdown"


def _sign_release():
    import types

    module = types.ModuleType("sign_release")  # (read, not imported: no __pycache__ in the repo's files)
    module.__file__ = str(SIGN_RELEASE)
    exec(compile(SIGN_RELEASE.read_text(encoding="utf-8"), str(SIGN_RELEASE), "exec"), module.__dict__)
    return module


def _updater():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from core import markdown_update as MU

    return MU


def _key(tmp_path: Path, encryption=None):
    """A throwaway Ed25519 key in *tmp_path* (mode 600), and a file pinning its public half as the updater
    pins its keys."""
    pytest.importorskip("cryptography")
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    path = tmp_path / "release-key.pem"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       encryption or serialization.NoEncryption()))
    path.chmod(0o600)
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pinned = tmp_path / "markdown_update.py"
    pinned.write_text(f'TRUSTED_KEYS: tuple[str, ...] = (\n    "{base64.b64encode(raw).decode()}",\n)\n')
    return path, pinned, raw


def _sha(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


class _Draft:
    """gh as sign_release.py runs it, against a draft release: its files, the digests GitHub holds an
    attestation of (what the release workflow built and attested), what was uploaded."""

    def __init__(self, files: dict[str, bytes], sums: bytes | None = None, attested=None):
        self.files = dict(files)
        self.files["SHA256SUMS"] = sums if sums is not None else "".join(
            f"{_sha(data)}  {name}\n" for name, data in files.items()).encode()
        self.attested = {_sha(data) for data in self.files.values()} if attested is None else set(attested)
        self.verified: list[tuple[str, ...]] = []
        self.uploaded: list[str] = []

    def __call__(self, *args, capture=False):
        if args[:2] == ("release", "download"):
            name, folder = args[args.index("--pattern") + 1], Path(args[args.index("--dir") + 1])
            (folder / name).write_bytes(self.files[name])
            return ""
        if args[:2] == ("release", "view"):
            return "".join(f"{name}\n" for name in self.files)
        if args[:2] == ("attestation", "verify"):
            self.verified.append(args)
            if _sha(Path(args[2]).read_bytes()) not in self.attested:
                raise subprocess.CalledProcessError(1, ["gh", *args])
            return ""
        if args[:2] == ("release", "upload"):
            self.uploaded.append(Path(args[3]).name)
            return ""
        raise AssertionError(f"gh {args} not expected")


def _release_files(version: str = "9.9.9") -> dict[str, bytes]:
    names = [f"axross-markdown-{version}-linux-x86_64", f"axross-markdown-{version}-x86_64.AppImage",
             f"axross-markdown-{version}-macos-arm64", f"axross-markdown-{version}-windows-x64.exe",
             f"axross-mdcat-{version}-windows-x64.exe", f"axross_markdown-{version}-py3-none-any.whl"]
    return {name: f"the program {name}\n".encode() for name in names}


def _run_release(script, draft: _Draft, key: Path, pinned: Path, tag: str = "v9.9.9") -> None:
    script.gh = draft
    script.main(["release", tag, "--key", str(key), "--pinned-from", str(pinned)])


def test_sad_sign_release_signs_no_file_the_release_workflow_did_not_attest(tmp_path):
    """The maintainer signed whatever the GitHub draft held: a program swapped in the draft, with its line of
    SHA256SUMS rewritten to match, was signed and so taken by every updater. Every file and SHA256SUMS itself
    must now carry the release workflow's attestation for the tag (gh attestation verify)."""
    script = _sign_release()
    key, pinned, _raw = _key(tmp_path)
    draft = _Draft(_release_files())
    _run_release(script, draft, key, pinned)
    assert draft.uploaded == ["SHA256SUMS.sig"]
    checked = {Path(args[2]).name for args in draft.verified}
    assert checked == set(draft.files)  # (every file of the draft, SHA256SUMS too)
    for args in draft.verified:
        assert args[args.index("--repo") + 1] == REPO
        assert args[args.index("--signer-workflow") + 1] == f"{REPO}/.github/workflows/release.yml"
        assert args[args.index("--source-ref") + 1] == "refs/tags/v9.9.9"
        assert "--deny-self-hosted-runners" in args

    built = _release_files()
    swapped = dict(built, **{"axross-markdown-9.9.9-linux-x86_64": b"another program\n"})
    attested = {_sha(data) for data in built.values()} | {_sha(_Draft(built).files["SHA256SUMS"])}
    draft = _Draft(swapped, attested=attested)
    with pytest.raises(SystemExit, match="no attestation"):
        _run_release(script, draft, key, pinned)
    assert draft.uploaded == []

    # (the release workflow makes those attestations: every asset, SHA256SUMS written, before the draft)
    yaml = pytest.importorskip("yaml")
    job = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["release"]
    assert job["permissions"] == {"contents": "write", "id-token": "write", "attestations": "write"}
    steps = job["steps"]
    at = next(i for i, step in enumerate(steps) if str(step.get("uses", "")).startswith(
        "actions/attest-build-provenance@"))
    assert steps[at]["with"] == {"subject-path": "assets/*"}
    sums = next(i for i, step in enumerate(steps) if "sha256sum" in str(step.get("run", "")))
    create = next(i for i, step in enumerate(steps) if "gh release create" in str(step.get("run", "")))
    assert sums < at < create


def test_sad_sign_release_wants_every_file_the_updater_fetches(tmp_path):
    """One of the five files the updater fetches was enough: a draft without the Windows axross-mdcat.exe
    was signed, and every axross-mdcat.exe was left without its update."""
    MU = _updater()
    script = _sign_release()
    installs = [MU.Install("binary", "linux"), MU.Install("appimage", "linux"), MU.Install("binary", "macos"),
                MU.Install("binary", "windows", MU.PROGRAM), MU.Install("binary", "windows", MU.TERMINAL_PROGRAM)]
    assert sorted(script.updater_files("1.2.3")) == sorted(MU.asset_name(i, "1.2.3") for i in installs)
    key, pinned, _raw = _key(tmp_path)
    files = _release_files()
    del files["axross-mdcat-9.9.9-windows-x64.exe"]
    draft = _Draft(files)
    with pytest.raises(SystemExit, match="axross-mdcat-9.9.9-windows-x64.exe"):
        _run_release(script, draft, key, pinned)
    assert draft.uploaded == []


@pytest.mark.parametrize("sums", [
    "{a}  axross-markdown-9.9.9-linux-x86_64\n{b}  axross-markdown-9.9.9-linux-x86_64\n",  # (a name twice)
    "{a}  ../axross-markdown-9.9.9-linux-x86_64\n",
    "{a}  bin/axross-markdown-9.9.9-linux-x86_64\n",
    "{a}  ..\n",
    "{a}  .hidden\n",
    "{a}  a\\b\n",
    "".join(f"{{a}}  x{number}\n" for number in range(501)),
], ids=["twice", "dotdot-path", "slash", "dotdot", "leading-dot", "backslash", "too-many-lines"])
def test_sad_sign_release_refuses_a_sha256sums_the_updater_refuses(tmp_path, sums):
    """A SHA256SUMS that named a file twice was signed - and every updater then refused the release. The
    script refuses what core.markdown_update.parse_sums refuses: a name twice, a path, '..'."""
    MU = _updater()
    script = _sign_release()
    key, _pinned, raw = _key(tmp_path)
    data = sums.format(a="a" * 64, b="b" * 64).encode()
    with pytest.raises(MU.UpdateError):
        MU.parse_sums(data.decode())
    loaded = script.load_key(key)
    with pytest.raises(SystemExit):
        script.sign(data, loaded, [raw])
    good = f"{'a' * 64}  axross-markdown-9.9.9-linux-x86_64\n{'b' * 64} *SHA256SUMS-other\n".encode()
    assert MU.parse_sums(good.decode()) == script.parse_sums(good)
    assert len(script.sign(good, loaded, [raw])) == 64


def test_sad_sign_release_opens_an_encrypted_key(tmp_path, monkeypatch):
    """The key had to lie unencrypted on disk: password=None gave a TypeError for an encrypted PEM. Its
    passphrase is asked for now (getpass), or taken from AXROSS_MARKDOWN_KEY_PASSPHRASE."""
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization

    script = _sign_release()
    key, _pinned, raw = _key(tmp_path, serialization.BestAvailableEncryption(b"correct horse"))
    assert b"ENCRYPTED PRIVATE KEY" in key.read_bytes()
    monkeypatch.delenv("AXROSS_MARKDOWN_KEY_PASSPHRASE", raising=False)
    asked = []
    monkeypatch.setattr("getpass.getpass", lambda prompt="": asked.append(prompt) or "correct horse")
    assert script.public_raw(script.load_key(key)) == raw
    assert asked and str(key) in asked[0]
    monkeypatch.setattr("getpass.getpass", lambda prompt="": pytest.fail("asked with the variable set"))
    monkeypatch.setenv("AXROSS_MARKDOWN_KEY_PASSPHRASE", "correct horse")
    assert script.public_raw(script.load_key(key)) == raw
    monkeypatch.setenv("AXROSS_MARKDOWN_KEY_PASSPHRASE", "wrong")
    with pytest.raises(SystemExit, match="passphrase"):
        script.load_key(key)


def _spec_dropped():
    """The spec's dropped() with its constants (the spec itself runs inside PyInstaller only)."""
    import ast

    source = (PACKAGING / "axross-markdown.spec").read_text(encoding="utf-8")
    tree = ast.parse(source)
    kept = [node for node in tree.body
            if (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id.startswith("DROPPED"))
            or (isinstance(node, ast.FunctionDef) and node.name == "dropped")]
    scope: dict = {}
    exec(compile(ast.Module(body=kept, type_ignores=[]), "axross-markdown.spec", "exec"), scope)
    return scope["dropped"]


def test_sad_the_windows_and_macos_programs_leave_the_minimal_platform_out():
    """The Windows binary kept qminimal.dll (the spec dropped only Linux's libqminimal.so); nothing starts
    on it - the window runs on windows or cocoa, the children and the self-test on offscreen."""
    dropped = _spec_dropped()
    assert dropped("PyQt6\\Qt6\\plugins\\platforms\\qminimal.dll")
    assert dropped("PyQt6/Qt6/plugins/platforms/libqminimal.dylib")
    assert dropped("PyQt6/Qt6/plugins/platforms/libqminimal.so")
    for kept in ("PyQt6\\Qt6\\plugins\\platforms\\qwindows.dll", "PyQt6\\Qt6\\plugins\\platforms\\qoffscreen.dll",
                 "PyQt6/Qt6/plugins/platforms/libqcocoa.dylib", "PyQt6/Qt6/plugins/platforms/libqoffscreen.dylib",
                 "PyQt6/Qt6/plugins/platforms/libqxcb.so", "PyQt6/Qt6/plugins/platforms/libqoffscreen.so"):
        assert not dropped(kept), kept


# -- sign_release.py: the passphrase stays with it, and only the pinned repository's release is signed --------

def test_sad_the_key_s_passphrase_reaches_no_gh_child(monkeypatch):
    """Before: every gh child inherited AXROSS_MARKDOWN_KEY_PASSPHRASE with the rest of the environment."""
    sign = _sign_release()
    monkeypatch.setenv(sign.PASSPHRASE_ENV, "a passphrase")
    monkeypatch.setenv("GH_TOKEN", "kept")
    seen = {}

    def fake(command, **more):
        seen.update(env=more.get("env"), command=command)
        return type("Done", (), {"stdout": "ok"})()

    monkeypatch.setattr(sign.subprocess, "run", fake)
    assert sign.gh("release", "view", "v1", capture=True) == "ok"
    assert seen["command"][:1] == ["gh"] and seen["env"] is not None
    assert sign.PASSPHRASE_ENV not in seen["env"] and seen["env"].get("GH_TOKEN") == "kept"

    def missing(*_args, **_more):
        raise FileNotFoundError("gh")

    monkeypatch.setattr(sign.subprocess, "run", missing)
    with pytest.raises(SystemExit) as stopped:  # (no gh: said - it was a traceback; nothing signed either way)
        sign.gh("release", "view", "v1")
    assert "gh" in str(stopped.value) and "not installed" in str(stopped.value)


def test_sad_a_release_of_another_repository_is_not_signed_with_the_pinned_key(tmp_path, monkeypatch, capsys):
    """Before: "--repo evil/fork" checked the fork's files against the fork's own workflow and would then
    have signed them with the pinned key. Refused - before the key is opened - unless the long option that
    names a test is given, which says so loudly."""
    sign = _sign_release()
    key, pinned, _raw = _key(tmp_path)
    called = []
    monkeypatch.setattr(sign, "release", lambda *args, **more: called.append(args))
    monkeypatch.setattr(sign, "load_key", lambda *args, **more: called.append("key") or object())
    monkeypatch.setattr(sign, "pinned_keys", lambda *args, **more: [])
    with pytest.raises(SystemExit) as stopped:
        sign.main(["release", "v1.0.0", "--key", str(key), "--repo", "evil/fork", "--pinned-from", str(pinned)])
    assert "evil/fork" in str(stopped.value) and sign.REPO in str(stopped.value) and called == []
    assert sign.main(["release", "v1.0.0", "--key", str(key), "--pinned-from", str(pinned)]) == 0
    assert called[-1][-2] == sign.REPO
    called.clear()
    assert sign.main(["release", "v1.0.0", "--key", str(key), "--repo", "mine/test", "--pinned-from", str(pinned),
                      "--sign-for-a-repo-that-is-not-the-pinned-one"]) == 0
    assert called[-1][-2] == "mine/test" and "WARNING" in capsys.readouterr().err

    def no_terminal(*_args, **_more):
        raise EOFError

    monkeypatch.setattr(sign, "load_key", no_terminal)
    with pytest.raises(SystemExit) as stopped:  # (no terminal to ask the passphrase on: said)
        sign.main(["pubkey", "--key", str(key)])
    assert sign.PASSPHRASE_ENV in str(stopped.value)


def test_sad_the_release_workflow_names_its_runners_and_checks_the_package_s_version():
    """By the workflow's text: the tag was checked against pyproject.toml, not against the package's own
    version; started by hand on a tag it left a second set of attestations; every checkout drops its
    credentials. (The runners' names stay axross's own build's - tests/test_export_standalone.py holds the
    two workflows to one list.)"""
    text = (ROOT / "scripts" / "standalone_repo" / "axross-markdown" / ".github" / "workflows"
            / "release.yml").read_text(encoding="utf-8")
    assert "src/axross_markdown/__init__.py" in text and "the package $own" in text
    attest = text[text.index("- name: Build provenance of every asset"):]
    assert attest.split("uses:")[0].strip().endswith("if: github.event_name == 'push'")
    checkouts = text.count("actions/checkout@")
    assert checkouts and text.count("persist-credentials: false") == checkouts


# -- the wheel, the same bytes for the same commit ------------------------------------------------------


def _wheel(files: dict[str, bytes], order: list[str], mode: int, when: tuple, folders: bool = False) -> bytes:
    """A wheel as a build writes it: *files* in *order* with the builder's *mode* and time."""
    import zipfile

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as packed:
        if folders:
            packed.writestr(zipfile.ZipInfo("axross_markdown/", date_time=when), b"")
        for name in order:
            info = zipfile.ZipInfo(name, date_time=when)
            info.external_attr = (0o100000 | mode | (0o111 if name.endswith(".sh") else 0)) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            packed.writestr(info, files[name])
    return out.getvalue()


def _wheel_files() -> dict[str, bytes]:
    import hashlib

    files = {"axross_markdown/__init__.py": b'__version__ = "1.0"\n', "axross_markdown/_ax/core/a.py": b"A = 1\n",
             "axross_markdown/run.sh": b"#!/bin/sh\n", "axross_markdown-1.0.dist-info/METADATA": b"Name: x\n",
             "axross_markdown-1.0.dist-info/WHEEL": b"Wheel-Version: 1.0\n"}
    record = "".join(
        f"{name},sha256={base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()},{len(data)}\n"
        for name, data in files.items()) + "axross_markdown-1.0.dist-info/RECORD,,\n"
    files["axross_markdown-1.0.dist-info/RECORD"] = record.encode()
    return files


def test_sad_the_wheel_is_the_same_bytes_whatever_the_builder_s_umask_and_order(tmp_path):
    """release.yml said "the wheel is reproducible already": its entries' modes were the build's own files'
    (0644, 0600, 0664 - the builder's umask and checkout), so two builds of one commit and the released
    wheel were three different files of the same contents. packaging/reproducible_wheel.py writes it
    again: modes 0644 / 0755, the commit's time, a fixed order, RECORD the last."""
    import zipfile

    files = _wheel_files()
    names = list(files)
    first = _wheel(files, names, 0o644, (2026, 11, 20, 10, 0, 0))
    second = _wheel(files, list(reversed(names)), 0o600, (2026, 11, 21, 23, 59, 58), folders=True)
    third = _wheel(files, sorted(names), 0o664, (2026, 11, 20, 10, 0, 0))
    assert len({first, second, third}) == 3
    one, two, three = (RW.rewritten(data, 1700000000) for data in (first, second, third))
    assert one == two == three
    assert RW.rewritten(one, 1700000000) == one  # (written again: the same)
    with zipfile.ZipFile(io.BytesIO(one)) as packed:
        infos = packed.infolist()
        assert [info.filename for info in infos][-1] == "axross_markdown-1.0.dist-info/RECORD"
        assert [info.filename for info in infos][:3] == ["axross_markdown/__init__.py",
                                                         "axross_markdown/_ax/core/a.py", "axross_markdown/run.sh"]
        assert {info.filename: oct(info.external_attr >> 16) for info in infos}["axross_markdown/run.sh"] == "0o100755"
        assert {oct(info.external_attr >> 16) for info in infos} == {"0o100644", "0o100755"}
        assert {info.date_time for info in infos} == {(2023, 11, 14, 22, 13, 20)}
        assert {info.filename: packed.read(info) for info in infos} == files  # (no content touched)
    assert RW.problems(one) == []
    assert any("modes" in problem for problem in RW.problems(second))
    assert any("order" in problem for problem in RW.problems(second))
    assert RW.rewritten(first, 0) == RW.rewritten(first, 315532800)  # (no time before a zip's 1980)


def test_sad_a_wheel_whose_file_is_not_the_one_record_names_is_refused(tmp_path):
    """--check (the release runs it): a file changed after RECORD was written, one RECORD does not name,
    one it names that is missing."""
    files = _wheel_files()
    changed = {**files, "axross_markdown/_ax/core/a.py": b"A = 2\n"}
    extra = {**files, "axross_markdown/planted.py": b"import os\n"}
    fewer = {name: data for name, data in files.items() if not name.endswith("/a.py")}
    when = (2026, 1, 1, 0, 0, 0)
    assert any("a.py is not the file RECORD names" in p for p in RW.problems(RW.rewritten(
        _wheel(changed, list(changed), 0o644, when), 1700000000)))
    assert any("planted.py is not in RECORD" in p for p in RW.problems(RW.rewritten(
        _wheel(extra, list(extra), 0o644, when), 1700000000)))
    assert any("a.py of RECORD is missing" in p for p in RW.problems(RW.rewritten(
        _wheel(fewer, list(fewer), 0o644, when), 1700000000)))
    good, bad = tmp_path / "good.whl", tmp_path / "bad.whl"
    good.write_bytes(_wheel(files, list(files), 0o600, when))
    bad.write_bytes(_wheel(changed, list(changed), 0o644, when))
    script = str(PACKAGING / "reproducible_wheel.py")
    env = dict(os.environ, SOURCE_DATE_EPOCH="1700000000")
    assert subprocess.run([sys.executable, script, "--check", str(good)], capture_output=True, timeout=60,
                          env=env).returncode == 1  # (not written again yet: the build's modes)
    assert subprocess.run([sys.executable, script, str(good), str(bad)], capture_output=True, timeout=60,
                          env=env).returncode == 0
    assert subprocess.run([sys.executable, script, "--check", str(good)], capture_output=True, timeout=60,
                          env=env).returncode == 0
    out = subprocess.run([sys.executable, script, "--check", str(bad)], capture_output=True, text=True, timeout=60,
                         env=env)
    assert out.returncode == 1 and "::error::bad.whl" in out.stdout


def test_sad_the_release_writes_the_wheel_again_and_checks_it():
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert "the wheel is reproducible already" not in workflow
    build = workflow.index("python -m build --no-isolation --outdir release/")
    again = workflow.index("python packaging/reproducible_wheel.py release/*.whl")
    check = workflow.index("python packaging/reproducible_wheel.py --check release/*.whl")
    tested = workflow.index("pip install --no-deps release/*.whl")
    assert build < again < check < tested  # (the wheel tested and released is the one written again)
    assert "SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) python packaging/reproducible_wheel.py" in workflow
    assert workflow.index("umask 022") < build


@pytest.mark.skipif(os.name != "posix", reason="umask, TZ")
def test_sad_two_builds_of_the_export_under_other_umasks_give_one_wheel(tmp_path):
    """The real thing: the export built twice with ``python -m build --no-isolation`` as the release
    builds it - under umask 022, and under umask 077 with another time zone, locale and its files' times
    and modes changed - then written again: one SHA-256 (the builds themselves differ)."""
    import hashlib

    pytest.importorskip("build")
    setuptools = pytest.importorskip("setuptools")
    if int(setuptools.__version__.split(".")[0]) < 77:
        pytest.skip("the export's build needs setuptools 77")
    sys.path.insert(0, str(ROOT / "scripts"))
    import export_standalone as ES

    if not ES.lock_path("markdown").is_file():
        pytest.skip("no lock of the markdown export here (build/ is not in an sdist)")
    first = ES.export("markdown", tmp_path / "one")
    second = tmp_path / "two"
    shutil.copytree(first, second)
    for path in second.rglob("*"):
        if path.is_file():
            path.chmod(0o600)
            os.utime(path, (1577836800, 1577836800))
    wheels = []
    for folder, mask, extra in ((first, 0o022, {}), (second, 0o077, {"TZ": "Asia/Tokyo", "LC_ALL": "C"})):
        env = {**os.environ, "SOURCE_DATE_EPOCH": "1700000000", **extra}
        env.pop("PYTHONPATH", None)
        out = subprocess.run([sys.executable, "-m", "build", "--no-isolation", "--wheel", "--outdir",
                              str(folder / "dist"), str(folder)], capture_output=True, text=True, timeout=600,
                             env=env, cwd=str(folder), preexec_fn=lambda mask=mask: os.umask(mask))
        if out.returncode and "No module named" in out.stderr:
            pytest.skip("no build backend here")
        assert out.returncode == 0, out.stderr[-2000:]
        (wheel,) = (folder / "dist").glob("*.whl")
        wheels.append(wheel)
    built = [hashlib.sha256(wheel.read_bytes()).hexdigest() for wheel in wheels]
    assert built[0] != built[1], "the two builds were the same already: the test no longer shows the defect"
    script = str(first / "packaging" / "reproducible_wheel.py")
    env = dict(os.environ, SOURCE_DATE_EPOCH="1700000000")
    for wheel in wheels:
        assert subprocess.run([sys.executable, script, str(wheel)], capture_output=True, timeout=120,
                              env=env).returncode == 0
        assert subprocess.run([sys.executable, script, "--check", str(wheel)], capture_output=True, timeout=120,
                              env=env).returncode == 0
    again = [hashlib.sha256(wheel.read_bytes()).hexdigest() for wheel in wheels]
    assert again[0] == again[1]
    import zipfile

    with zipfile.ZipFile(wheels[0]) as packed:  # (what the wheel carries: three small catalogues, no empty ones)
        names = packed.namelist()
        catalogues = [name for name in names if "/resources/i18n/" in name and name.endswith(".json")]
        assert catalogues == [f"axross_markdown/_ax/resources/i18n/{lang}.json" for lang in ("de", "es", "pl")]
        assert all(packed.getinfo(name).file_size < 60_000 for name in catalogues)
        assert not [name for name in names if name.startswith("tests/") or name.endswith(".pyc")]


# -- sign_release.py as the maintainer runs it ----------------------------------------------------------


_FAKE_GH = '''#!{python}
"""A stand-in for the GitHub CLI: one draft release in a folder; what it was asked, kept."""
import json, os, shutil, sys
from pathlib import Path

release, state = Path({release!r}), Path({state!r})
args = sys.argv[1:]
with open(state / "calls.jsonl", "a") as log:
    log.write(json.dumps(args) + "\\n")


def option(name):
    return args[args.index(name) + 1]


if args[:2] == ["release", "download"]:
    shutil.copyfile(release / option("--pattern"), Path(option("--dir")) / option("--pattern"))
elif args[:2] == ["release", "view"]:
    print("\\n".join(sorted(path.name for path in release.iterdir())))
elif args[:2] == ["attestation", "verify"]:
    refused = (state / "unattested").read_text().split() if (state / "unattested").exists() else []
    if Path(args[2]).name in refused:
        sys.exit(1)
elif args[:2] == ["release", "upload"]:
    shutil.copyfile(args[3], release / Path(args[3]).name)
elif args[:2] == ["release", "edit"]:
    (state / "published").write_text(" ".join(args))
else:
    sys.exit("gh: not expected: " + " ".join(args))
'''


@pytest.mark.skipif(os.name != "posix", reason="a gh of its own on PATH, the key's mode")
def test_happy_sign_release_run_as_a_program_against_a_draft_signs_what_the_updater_and_openssl_accept(tmp_path):
    """The whole run, as the maintainer makes it (``sign_release.py release vX.Y.Z --key KEY --publish``; the
    other tests call its functions): the script as a program, a ``gh`` of its own on PATH that serves a
    draft from a folder, a key made here. Every file's attestation is asked for this repository, this
    workflow and this tag before anything is signed; SHA256SUMS.sig is uploaded, then the release
    published; the signature is one the updater takes (core.markdown_update.signed_sums) and one the
    README's OpenSSL command verifies. A file without its attestation, a key others may read, a key not
    pinned: nothing is uploaded."""
    import json

    pytest.importorskip("cryptography")
    key, pinned, raw = _key(tmp_path)
    release, state, tools = tmp_path / "release", tmp_path / "state", tmp_path / "bin"
    for folder in (release, state, tools):
        folder.mkdir()
    files = {**_release_files(), "LICENSE": b"Apache\n"}
    for name, data in files.items():
        (release / name).write_bytes(data)
    (release / "SHA256SUMS").write_text("".join(f"{_sha(data)}  {name}\n" for name, data in sorted(files.items())))
    gh = tools / "gh"
    gh.write_text(_FAKE_GH.format(python=sys.executable, release=str(release), state=str(state)))
    gh.chmod(0o755)
    script = ROOT / "scripts" / "standalone_repo" / "axross-markdown" / "scripts" / "sign_release.py"
    env = dict(os.environ, PATH=f"{tools}{os.pathsep}{os.environ['PATH']}")
    env.pop("AXROSS_MARKDOWN_KEY_PASSPHRASE", None)

    def run(*extra: str, pinned_from=pinned):
        return subprocess.run([sys.executable, str(script), "release", "v9.9.9", "--key", str(key),
                               "--pinned-from", str(pinned_from), *extra], capture_output=True, text=True,
                              timeout=120, env=env)

    # a file the workflow did not attest: nothing signed, nothing uploaded, not published
    (state / "unattested").write_text("axross-mdcat-9.9.9-windows-x64.exe\n")
    out = run("--publish")
    assert out.returncode == 1 and "no attestation" in out.stderr and "axross-mdcat-9.9.9-windows-x64.exe" in out.stderr
    assert not (release / "SHA256SUMS.sig").exists() and not (state / "published").exists()
    (state / "unattested").unlink()
    # a key others may read; a key the updater does not pin
    key.chmod(0o644)
    out = run()
    assert out.returncode == 1 and "others may read the release key" in out.stderr
    key.chmod(0o600)
    other = tmp_path / "other.py"
    other.write_text('TRUSTED_KEYS: tuple[str, ...] = (\n    "' + base64.b64encode(bytes(range(1, 33))).decode() + '",\n)\n')
    out = run(pinned_from=other)
    assert out.returncode == 1 and "not pinned in the updater" in out.stderr
    assert not (release / "SHA256SUMS.sig").exists()
    # the release as built: signed, uploaded, published
    (state / "calls.jsonl").unlink()
    out = run("--publish")
    assert out.returncode == 0, out.stderr
    assert "SHA256SUMS.sig uploaded" in out.stdout and "v9.9.9 published" in out.stdout
    calls = [json.loads(line) for line in (state / "calls.jsonl").read_text().splitlines()]
    verified = [call for call in calls if call[:2] == ["attestation", "verify"]]
    assert sorted(Path(call[2]).name for call in verified) == sorted([*files, "SHA256SUMS"])
    for call in verified:
        assert call[call.index("--repo") + 1] == "c0decave/axross-markdown"
        assert call[call.index("--signer-workflow") + 1] == "c0decave/axross-markdown/.github/workflows/release.yml"
        assert call[call.index("--source-ref") + 1] == "refs/tags/v9.9.9" and "--deny-self-hosted-runners" in call
    kinds = [tuple(call[:2]) for call in calls]
    assert kinds.index(("release", "upload")) > max(i for i, kind in enumerate(kinds) if kind == ("attestation", "verify"))
    assert kinds[-1] == ("release", "edit") and "--draft=false" in calls[-1] and "--latest" in calls[-1]
    signature, sums = (release / "SHA256SUMS.sig").read_bytes(), (release / "SHA256SUMS").read_bytes()
    assert len(signature) == 64
    from core import markdown_update as MU

    MU.verify_signature(sums, signature, keys=(base64.b64encode(raw).decode(),))  # (as the updater checks it)
    assert set(MU.parse_sums(sums.decode("utf-8"))) == set(files)
    with pytest.raises(MU.UpdateError):
        MU.verify_signature(sums + b"\n", signature, keys=(base64.b64encode(raw).decode(),))
    with pytest.raises(MU.UpdateError):  # (and not by the key the program pins: this one was made here)
        MU.verify_signature(sums, signature)
    if shutil.which("openssl"):  # (the README's own check: scripts/export_standalone.py release_key_check)
        pem = tmp_path / "key.pub.pem"
        pem.write_text("-----BEGIN PUBLIC KEY-----\n"
                       + base64.b64encode(bytes.fromhex("302a300506032b6570032100") + raw).decode()
                       + "\n-----END PUBLIC KEY-----\n")
        checked = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pem), "-rawin", "-in",
                                  "SHA256SUMS", "-sigfile", "SHA256SUMS.sig"], capture_output=True, text=True,
                                 timeout=60, cwd=str(release))
        if "rawin" not in checked.stderr or checked.returncode == 0:  # (an OpenSSL before 3.0 has no -rawin)
            assert checked.returncode == 0 and "Signature Verified Successfully" in checked.stdout, checked.stderr


# --- the host's fontconfig, not the build machine's old copy ---------------------------------------------

_NEW_CONF = """<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <reset-dirs />
  <dir>/usr/share/fonts</dir>
  <match target="pattern"><test name="family"><const>monospace</const></test>
    <edit name="family"><string>x</string></edit></match>
  <match target="pattern"><test name="lang" compare="not_eq"><string>zz</string></test>
    <edit name="lang"><string xsi:nil="true"/></edit></match>
</fontconfig>
"""
_PROBE = (
    "import os, sys\nos.environ['QT_QPA_PLATFORM']='offscreen'\n"
    "from PyQt6.QtGui import QGuiApplication, QFontDatabase\n"
    "app = QGuiApplication(sys.argv)\nprint(len(QFontDatabase.families()))\n"
)


def _fontconfig_run(conf: Path, tmp_path: Path):
    import subprocess

    env = dict(os.environ, FONTCONFIG_FILE=str(conf), XDG_CACHE_HOME=str(tmp_path / "cache"))
    return subprocess.run([sys.executable, "-I", "-c", _PROBE], env=env, capture_output=True, text=True,
                          timeout=120)


@pytest.mark.skipif(not LINUX, reason="fontconfig")
def test_sad_a_fontconfig_older_than_the_configuration_warns_and_the_fallback_configuration_does_not(tmp_path):
    _qt()
    system_conf = tmp_path / "system.conf"
    system_conf.write_text(_NEW_CONF, encoding="utf-8")
    fallback_conf = PACKAGING / "fonts-fallback.conf"
    old = _fontconfig_run(system_conf, tmp_path)
    new = _fontconfig_run(fallback_conf, tmp_path)
    assert new.returncode == 0, new.stderr
    assert "Fontconfig" not in new.stderr, new.stderr
    assert int(new.stdout.split()[-1]) > 0, new.stdout
    if _fc_version() and _fc_version() < (2, 17):
        assert "Fontconfig" in old.stderr  # (the bug: an old library on a newer configuration)


def _fc_version():
    import re
    import subprocess

    try:
        out = subprocess.run(["fc-list", "--version"], capture_output=True, text=True).stdout
    except OSError:
        return None
    found = re.search(r"(\d+)\.(\d+)", out)
    return (int(found.group(1)), int(found.group(2))) if found else None


def test_sad_the_font_stack_leaves_the_program_and_a_copy_rides_along_for_a_system_without():
    entries = [("libfontconfig.so.1", "/usr/lib/x86_64-linux-gnu/libfontconfig.so.1", "BINARY"),
               ("libfreetype.so.6", "/usr/lib/x86_64-linux-gnu/libfreetype.so.6", "BINARY"),
               ("libpng16.so.16", "/usr/lib/x86_64-linux-gnu/libpng16.so.16", "BINARY"),
               ("PyQt6/Qt6/lib/libQt6Gui.so.6", "/x/libQt6Gui.so.6", "BINARY")]
    kept, fonts = SL.split_font_stack(entries)
    assert [e[0] for e in fonts] == ["libfontconfig.so.1", "libfreetype.so.6"]
    assert [e[0] for e in kept] == ["libpng16.so.16", "PyQt6/Qt6/lib/libQt6Gui.so.6"]
    extra = SL.fallback(fonts, fonts, kept)
    assert [e[0] for e in extra] == ["fontconfig-fallback/libfontconfig.so.1",
                                     "fontconfig-fallback/libfreetype.so.6"]
    spec = (PACKAGING / "axross-markdown.spec").read_text(encoding="utf-8")
    assert "split_font_stack(a.binaries)" in spec and "libfontconfig.so" in (PACKAGING / "licences_check.py").read_text() and "fonts-fallback.conf" in spec
    assert "reset-dirs" not in (PACKAGING / "fonts-fallback.conf").read_text(encoding="utf-8")


def test_sad_a_system_with_fontconfig_keeps_its_own_and_one_without_gets_the_copy(tmp_path):
    folder = tmp_path / "fontconfig-fallback"
    folder.mkdir()
    for name in ("libfontconfig.so.1", "libfreetype.so.6", "fonts.conf"):
        (folder / name).write_text("x")
    loaded, env = [], {}

    def host_has(name):
        loaded.append(name)

    assert ENTRY.font_fallback(str(tmp_path), env, host_has, "linux") is False
    assert loaded == ["libfontconfig.so.1"] and env == {}

    def host_lacks(name):
        if not os.path.isabs(name):
            raise OSError("not found")
        loaded.append(os.path.basename(name))

    loaded.clear()
    assert ENTRY.font_fallback(str(tmp_path), env, host_lacks, "linux") is True
    assert loaded == ["libfontconfig.so.1", "libfreetype.so.6"]
    assert env == {"FONTCONFIG_FILE": str(folder / "fonts.conf")}
    assert ENTRY.font_fallback(str(tmp_path), {}, host_lacks, "win32") is False
    assert ENTRY.font_fallback(str(tmp_path / "none"), {}, host_lacks, "linux") is False
