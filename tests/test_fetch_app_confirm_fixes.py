"""Fetch app: the fixes of the confirmation review (N1-N7) and the Google Play signer
pin (trust on first use per package, verified in the limited child process)."""

from __future__ import annotations

import hashlib
import io
import json
import mmap
import os
import sys
import threading
import time
import warnings
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import zip_layout  # noqa: E402
from core.fetch_app import apk_verify as AV  # noqa: E402
from core.fetch_app import cli, play, releases, rss, service, settings, worker  # noqa: E402
from core.fetch_app.model import FetchError, VerifyError  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.apk_signing import make_signer, sign_zip  # noqa: E402
from tests.fetch_stores_kit import (  # noqa: E402,F401
    EMAIL,
    TOKEN,
    FakeTool,
    accepting_fetch,
    apk_file,
    dev,
    env,
    other_dev,
    turn_on,
    use_fakes,
)

PKG = "org.demo.app"


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "CONFIG_DIR", tmp_path / "cfg")
    monkeypatch.setenv("HOME", str(tmp_path))
    return settings.FetchSettings(output_dir=str(tmp_path / "out"))


def _fp(signer) -> str:
    return hashlib.sha256(signer.certificate).hexdigest()


# -- N1: duplicate entry names ---------------------------------------------------------------------
def _dup_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", b"first")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            z.writestr("AndroidManifest.xml", b"second")
    return buf.getvalue()


@pytest.mark.parametrize("schemes", [(), (2,), (3,)])
def test_n1_duplicate_entry_names_are_refused_for_every_apk(tmp_path, schemes):
    data = _dup_zip()
    signer = make_signer("dup")
    if schemes:
        data = sign_zip(data, signer, schemes=schemes)
    path = tmp_path / "d.apk"
    path.write_bytes(data)
    with pytest.raises(VerifyError, match="twice|name"):
        AV.verify_apk(path)
    with pytest.raises(zip_layout.ZipLayoutError, match="twice"):
        zip_layout.parse(data)
    assert zip_layout.parse(data, strict=False).entries      # (the lax parse, as for an IPA, is unchanged)


# -- N2: the watchdog counts anonymous memory only -------------------------------------------------
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="/proc")
def test_n2_mapped_file_pages_are_not_counted(tmp_path):
    big = tmp_path / "big.bin"
    size = 96 << 20
    with open(big, "wb") as handle:
        handle.truncate(size)
        handle.write(b"x")
    with open(big, "rb") as handle:
        before_anon = rss._anon_of(os.getpid())
        with open(f"/proc/{os.getpid()}/statm") as st:
            before_res = int(st.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            for off in range(0, size, 4096):
                mapped[off]                                   # every page becomes resident
            after_anon = rss._anon_of(os.getpid())
            with open(f"/proc/{os.getpid()}/statm") as st:
                after_res = int(st.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    assert after_res - before_res > 64 << 20                  # the resident set grew with the file
    assert after_anon - before_anon < 24 << 20                # the anonymous memory did not


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="/proc")
def test_n2_a_child_that_maps_a_big_file_is_not_killed_but_one_that_allocates_is(tmp_path):
    big = tmp_path / "big.bin"
    with open(big, "wb") as handle:
        handle.truncate(160 << 20)
    code_map = ("import mmap,sys,time\nf=open(sys.argv[1],'rb')\nm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)\n"
                "s=0\nfor o in range(0,len(m),4096): s+=m[o]\ntime.sleep(0.6)\nprint('{\"ok\": true, \"result\": {}}')\n")
    code_heap = ("import time\nb=bytearray(200<<20)\nfor o in range(0,len(b),4096): b[o]=1\ntime.sleep(2)\n"
                 "print('{\"ok\": true, \"result\": {}}')\n")
    limit = 100 << 20
    assert worker.run("x", {}, command=[sys.executable, "-c", code_map, str(big)], rss_limit=limit) == {}
    with pytest.raises(Exception, match="memory"):
        worker.run("x", {}, command=[sys.executable, "-c", code_heap], rss_limit=limit)


# -- N3: the bubblewrap probe is locked ------------------------------------------------------------
def test_n3_no_call_runs_unsandboxed_while_the_probe_runs(monkeypatch):
    import subprocess

    monkeypatch.setattr(worker, "_BWRAP", None)
    monkeypatch.setattr(worker.sys, "platform", "linux")
    monkeypatch.setattr(worker.shutil, "which", lambda name: "/fake/bwrap")
    calls = []

    def slow(*a, **k):
        calls.append(1)
        time.sleep(0.6)
        return subprocess.CompletedProcess(a, 0)

    monkeypatch.setattr(worker.subprocess, "run", slow)
    results = []
    threads = [threading.Thread(target=lambda: results.append(worker._sandbox_prefix(["x"]))) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(calls) == 1                                     # probed once
    assert len(results) == 4 and all(r and r[0] == "/fake/bwrap" for r in results)


# -- N5: forget / re-pin ---------------------------------------------------------------------------
def _release_routes(owner_repo, signer, *, repo_id=None, full_name=None, asset_repo=None):
    data = F.make_apk(signer, schemes=(1, 2), package=PKG, version_name="1.0", version_code=1)
    url = f"https://github.com/{asset_repo or owner_repo}/releases/download/v1/a.apk"
    api = f"https://api.github.com/repos/{owner_repo}/releases?per_page=30"
    release = [{"tag_name": "v1", "name": "v1", "assets": [
        {"name": "a.apk", "size": len(data), "browser_download_url": url,
         "digest": "sha256:" + hashlib.sha256(data).hexdigest()}]}]
    routes = {api: json.dumps(release).encode(), url: data}
    info = {}
    if repo_id is not None:
        info["id"] = repo_id
    if full_name:
        info["full_name"] = full_name
    if info:
        routes[f"https://api.github.com/repos/{owner_repo}"] = json.dumps(info).encode()
    return routes


def _fetch(cfg, routes, tmp_path, **kw):
    return service.fetch_release("github:owner/proj", None, tmp_path / "out", cfg,
                                 opener=F.FakeOpener(routes), **kw)


def test_n5_a_repo_id_change_is_its_own_error_and_forgetting_the_pin_ends_the_dead_end(tmp_path, cfg):
    a = make_signer("first owner")
    b = make_signer("second owner")
    _fetch(cfg, _release_routes("owner/proj", a, repo_id=1), tmp_path, accept_signer=_fp(a))
    routes = _release_routes("owner/proj", b, repo_id=2)
    with pytest.raises(releases.RepoIdChanged, match="forget its pin"):
        _fetch(cfg, routes, tmp_path, accept_signer=_fp(b))
    with pytest.raises(releases.RepoIdChanged):                    # "accept" does not get past it
        _fetch(cfg, routes, tmp_path, accept_signer=_fp(b), accept_signer_change=True)
    assert service.forget_pin("github:owner/proj", cfg) == ("github:owner/proj", True)
    assert "github:owner/proj" not in settings.load().pins
    with pytest.raises(releases.SignerUnknown) as err:             # a first use again: the fingerprint is shown
        _fetch(cfg, routes, tmp_path)
    assert err.value.fingerprint == _fp(b)
    _fetch(cfg, routes, tmp_path, accept_signer=_fp(b))
    assert settings.load().pins["github:owner/proj"] == _fp(b)
    assert settings.load().repo_ids["github:owner/proj"] == 2


def test_n5_a_renamed_repository_whose_assets_carry_the_new_path_is_taken(tmp_path, cfg):
    a = make_signer("owner")
    routes = _release_routes("owner/proj", a, repo_id=7, full_name="owner/renamed", asset_repo="owner/renamed")
    _fetch(cfg, routes, tmp_path, accept_signer=_fp(a))
    other = _release_routes("owner/proj", a, repo_id=7, full_name="owner/proj", asset_repo="evil/app")
    with pytest.raises(FetchError, match="does not belong"):
        _fetch(cfg, other, tmp_path / "x", accept_signer=_fp(a))


def test_n5_the_cli_forgets_a_pin(tmp_path, cfg, capsys):
    settings.add_pin(cfg, "github:owner/proj", "ab" * 32, 5)
    import main

    out, err = io.StringIO(), io.StringIO()
    args = main.build_parser().parse_args(["--fetch-forget-pin", "https://github.com/Owner/Proj"])
    assert cli.requested(args) and cli.run(args, out=out, err=err) == 0
    assert "forgot the pin of github:owner/proj" in err.getvalue()
    assert settings.load().pins == {}
    args = main.build_parser().parse_args(["--fetch-forget-pin", "github:owner/proj"])
    assert cli.run(args, out=out, err=err) == 0 and "there was no pin" in err.getvalue()


# -- N6: a stale copy never overwrites a newer pin --------------------------------------------------
def test_n6_a_stale_window_does_not_overwrite_a_newer_pin_and_a_forgotten_pin_stays_forgotten(tmp_path, cfg):
    old, new = "aa" * 32, "bb" * 32
    settings.add_pin(cfg, "github:o/r", old, 1)
    stale = settings.load()                                        # a second window, opened now
    other = settings.load()                                        # the command line repins
    time.sleep(0.01)
    settings.add_pin(other, "github:o/r", new, 1)
    settings.add_pin(stale, "github:o/p", "cc" * 32)               # the stale window saves something else
    on_disk = settings.load()
    assert on_disk.pins["github:o/r"] == new and on_disk.pins["github:o/p"] == "cc" * 32
    assert stale.pins["github:o/r"] == new                         # and learned the newer one
    window = settings.load()
    time.sleep(0.01)
    settings.forget_pin(other, "github:o/r")
    settings.save(window)                                          # the old window saves again
    assert "github:o/r" not in settings.load().pins
    time.sleep(0.01)
    settings.add_pin(window, "github:o/r", old)                    # an explicit new decision wins
    assert settings.load().pins["github:o/r"] == old


# -- N7: Ctrl-D ------------------------------------------------------------------------------------
def test_n7_end_of_input_at_the_prompt_is_a_clean_abort(tmp_path, cfg, monkeypatch):
    import main

    a = make_signer("owner")
    routes = _release_routes("owner/proj", a, repo_id=1)

    class Tty(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setattr(sys, "stdin", Tty())

    def eof(prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", eof)
    out, err = io.StringIO(), io.StringIO()
    args = main.build_parser().parse_args(["--fetch-app", "github:owner/proj", "--fetch-output", str(tmp_path / "out")])
    assert cli.run(args, opener=F.FakeOpener(routes), out=out, err=err) == 1
    assert "nothing was fetched" in err.getvalue() and "Traceback" not in err.getvalue()
    assert settings.load().pins == {}


# -- Google Play: the signer pin ------------------------------------------------------------------
def _play_env(env, monkeypatch, tmp_path, signer):
    turn_on("google")
    play.sign_in(EMAIL, TOKEN)
    prepared = tmp_path / "prepared"
    prepared.mkdir(exist_ok=True)
    fake = FakeTool(tmp_path, "apkeep", {"mode": "ok", "apks": {"base": apk_file(prepared, "b.apk", signer)}})
    use_fakes(monkeypatch, apkeep=fake)
    return fake


def test_play_first_use_is_refused_with_the_fingerprint_then_pinned_on_explicit_acceptance(env, monkeypatch, tmp_path, dev):
    fake = _play_env(env, monkeypatch, tmp_path, dev)
    with pytest.raises(releases.SignerUnknown) as err:
        play.fetch(PKG, env / "out", confirm_acquire=lambda p: True)
    assert err.value.fingerprint == _fp(dev) and "v" in err.value.schemes
    assert settings.load().pins == {}
    assert not list((env / "out").rglob("base.apk"))             # nothing was filed
    with pytest.raises(releases.SignerUnknown):                  # another fingerprint is no consent
        play.fetch(PKG, env / "out", accept_signer="ab" * 32, acquired=True)
    folder = play.fetch(PKG, env / "out", accept_signer=_fp(dev).upper(), acquired=True)
    assert settings.load().pins[f"google-play:{PKG}"] == _fp(dev)
    info = json.loads((folder / "info.json").read_text())
    assert info["verified"]["signer_first_use_accepted"] is True
    # the next fetch needs no consent: the pin matches
    folder2 = play.fetch(PKG, env / "out", confirm_acquire=lambda p: pytest.fail("asked again"))
    assert folder2 == folder
    assert fake.runs()


def test_play_a_changed_signer_is_refused_until_accepted_and_is_then_repinned(env, monkeypatch, tmp_path, dev, other_dev):
    _play_env(env, monkeypatch, tmp_path, dev)
    accepting_fetch(PKG, env / "out")
    assert settings.load().pins[f"google-play:{PKG}"] == _fp(dev)
    prepared = tmp_path / "p2"
    prepared.mkdir()
    fake2 = FakeTool(tmp_path / "p2", "apkeep", {"mode": "ok", "apks": {"base": apk_file(prepared, "b.apk", other_dev, version_name="4.0", version_code=40)}})
    use_fakes(monkeypatch, apkeep=fake2)
    with pytest.raises(releases.SignerChanged) as err:
        play.fetch(PKG, env / "out", confirm_acquire=lambda p: True)
    assert err.value.fingerprint == _fp(other_dev) and err.value.pinned == _fp(dev)
    assert settings.load().pins[f"google-play:{PKG}"] == _fp(dev)
    play.fetch(PKG, env / "out", accept_signer=_fp(other_dev), acquired=True)
    assert settings.load().pins[f"google-play:{PKG}"] == _fp(other_dev)


def test_play_verifies_in_the_child_and_forget_pin_resets_it(env, monkeypatch, tmp_path, dev):
    _play_env(env, monkeypatch, tmp_path, dev)
    seen = []
    real = AV.verify_apk_isolated
    monkeypatch.setattr(AV, "verify_apk_isolated", lambda p, **k: seen.append(str(p)) or real(p, **k))
    accepting_fetch(PKG, env / "out")
    assert seen                                                  # every APK went through the isolated verifier
    key, existed = service.forget_pin(f"google-play:{PKG}", settings.load())
    assert (key, existed) == (f"google-play:{PKG}", True)
    with pytest.raises(releases.SignerUnknown):
        play.fetch(PKG, env / "out2", confirm_acquire=lambda p: True)


def test_play_a_damaged_pin_file_refuses_the_fetch(env, monkeypatch, tmp_path, dev):
    _play_env(env, monkeypatch, tmp_path, dev)
    settings.settings_path().parent.mkdir(parents=True, exist_ok=True)
    settings.settings_path().write_text("{not json")
    with pytest.raises(FetchError, match="damaged"):
        play.fetch(PKG, env / "out", confirm_acquire=lambda p: True, accept_signer=_fp(dev))


def test_play_cli_ctrl_d_at_the_signer_question_aborts_cleanly(env, monkeypatch, tmp_path, dev):
    from core.fetch_app import cli_stores
    from tests.test_fetch_app_stores_cli import ScriptedTerminal, run

    _play_env(env, monkeypatch, tmp_path, dev)

    class EofTerminal(ScriptedTerminal):
        def ask(self, prompt):
            raise EOFError

    rc, out, err = run("--fetch-app", f"google-play:{PKG}", "--fetch-output", str(tmp_path / "out"), "--fetch-yes",
                       term=EofTerminal(), monkeypatch=monkeypatch)
    assert rc == 1 and "not accepted" in err and settings.load().pins == {}
    assert cli_stores.TERMINAL is not None
