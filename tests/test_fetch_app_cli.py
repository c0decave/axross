"""Fetch app on the command line: --analyse-app, --fetch-search, --fetch-list, --fetch-app.
The calls go through the real parser of main.py and core.fetch_app.cli with a fake
opener (no network); one test starts a real axross process."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.fetch_app import cli, settings  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from tests.apk_signing import make_signer  # noqa: E402
from tests.test_fetch_app_fdroid import Repo  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def dev():
    return make_signer("cli developer")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(settings, "CONFIG_DIR", settings._DEFAULT_CONFIG_DIR)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    return tmp_path


def _args(*argv):
    import main

    return main.build_parser().parse_args(list(argv))


def _run(*argv, opener=None):
    out, err = io.StringIO(), io.StringIO()
    rc = cli.run(_args(*argv), opener=opener, out=out, err=err)
    return rc, out.getvalue(), err.getvalue()


def test_happy_the_parser_knows_the_fetch_options_and_marks_the_mode():
    import main

    args = _args("--analyse-app", "x.apk", "--app-format", "json")
    args.fetch_cli = cli.requested(args)
    assert args.fetch_cli and args.analyse_app == "x.apk" and args.app_format == "json"
    assert not cli.requested(_args())
    detach = main.should_detach(args, {}, (sys.stdout, sys.stderr), platform="posix", system="linux")
    assert detach is False        # a command-line mode keeps the terminal


def test_happy_analyse_app_prints_markdown_and_json(tmp_path, dev):
    path = tmp_path / "a.apk"
    path.write_bytes(F.make_apk(dev))
    rc, out, err = _run("--analyse-app", str(path))
    assert rc == 0 and out.startswith("# Analysis of a.apk") and err == ""
    rc, out, _err = _run("--analyse-app", str(path), "--app-format", "json")
    assert json.loads(out)["summary"]["package"] == "com.example.app"


def test_sad_analyse_app_of_a_missing_or_hostile_file_exits_1_with_a_sentence(tmp_path):
    rc, out, err = _run("--analyse-app", str(tmp_path / "missing.apk"))
    assert rc == 1 and out == "" and err.startswith("axross: ") and "Traceback" not in err
    bad = tmp_path / "b.apk"
    bad.write_bytes(b"PK\x03\x04" + os.urandom(300))
    rc, _out, err = _run("--analyse-app", str(bad))
    assert rc == 1 and "Traceback" not in err


def test_happy_search_list_and_fetch_from_fdroid(tmp_path, dev, home):
    repo = Repo(dev)
    opener = repo.publish()
    base = ("--fetch-repo", repo.repo.url, "--fetch-fingerprint", repo.fingerprint)
    rc, out, _ = _run("--fetch-search", "example", *base, opener=opener)
    assert rc == 0 and "org.example.one" in out and "org.example.two" in out
    rc, out, _ = _run("--fetch-list", "fdroid:org.example.one", "--app-format", "json", *base, opener=opener)
    versions = json.loads(out)["versions"]
    assert [v["version_code"] for v in versions] == [2, 1]
    dest = tmp_path / "dl"
    rc, out, err = _run("--fetch-app", "fdroid:org.example.one", "--fetch-output", str(dest),
                        "--fetch-analyse", *base, opener=opener)
    assert rc == 0, err
    folder = Path(out.strip())
    assert folder == dest / "fdroid" / "org.example.one-2.0"
    assert (folder / "analysis.json").is_file() and (folder / "info.json").is_file()
    info = json.loads((folder / "info.json").read_text())
    assert info["verified"]["apk_signature"] is True
    rc, out, _ = _run("--fetch-app", "fdroid:org.example.one@1", "--fetch-output", str(dest), *base,
                      opener=opener)
    assert Path(out.strip()).name == "org.example.one-1.0"


def test_sad_a_wrong_fingerprint_a_bad_spec_and_a_custom_repo_without_fingerprint(tmp_path, dev):
    repo = Repo(dev)
    opener = repo.publish()
    rc, _o, err = _run("--fetch-search", "x", "--fetch-repo", repo.repo.url, "--fetch-fingerprint", "ab" * 32,
                       opener=opener)
    assert rc == 1 and "pinned fingerprint" in err
    rc, _o, err = _run("--fetch-app", "fdroid:../x", opener=opener)
    assert rc == 1 and "package name" in err
    rc, _o, err = _run("--fetch-search", "x", "--fetch-repo", repo.repo.url, opener=opener)
    assert rc == 1 and "--fetch-fingerprint" in err


def test_happy_fetch_from_github_and_the_signer_is_pinned_then_a_change_is_refused(tmp_path, dev):
    data = F.make_apk(dev, schemes=(1, 2), package="org.demo.app", version_name="1.0", version_code=1)
    url = "https://github.com/o/p/releases/download/v1/a.apk"
    api = "https://api.github.com/repos/o/p/releases?per_page=30"
    release = [{"tag_name": "v1", "name": "v1", "assets": [
        {"name": "a.apk", "size": len(data), "browser_download_url": url,
         "digest": "sha256:" + hashlib.sha256(data).hexdigest()}]}]
    opener = F.FakeOpener({api: json.dumps(release).encode(), url: data})
    # first use is explicit: without the fingerprint (and without a terminal) nothing is pinned
    fp = hashlib.sha256(dev.certificate).hexdigest()
    rc, _o, err = _run("--fetch-app", "github:o/p", "--fetch-output", str(tmp_path / "dl"), opener=opener)
    assert rc == 1 and fp.upper() in err and "--fetch-trust-signer" in err
    assert "github:o/p" not in settings.load().pins
    rc, out, err = _run("--fetch-app", "github:o/p", "--fetch-trust-signer", fp,
                        "--fetch-output", str(tmp_path / "dl"), opener=opener)
    assert rc == 0, err
    assert "first use: you accepted this signer" in err
    assert settings.load().pins["github:o/p"] == hashlib.sha256(dev.certificate).hexdigest()
    evil = F.make_apk(make_signer("evil"), schemes=(1, 2), package="org.demo.app", version_name="2.0",
                      version_code=2)
    release[0]["tag_name"] = "v2"
    release[0]["assets"][0].update(size=len(evil), digest="sha256:" + hashlib.sha256(evil).hexdigest(),
                                   browser_download_url=url.replace("v1", "v2"))
    opener = F.FakeOpener({api: json.dumps(release).encode(), url.replace("v1", "v2"): evil})
    rc, _o, err = _run("--fetch-app", "github:o/p", "--fetch-output", str(tmp_path / "dl"), opener=opener)
    assert rc == 1 and "another certificate" in err
    rc, _o, err = _run("--fetch-app", "github:o/p", "--fetch-accept-signer-change",
                       "--fetch-output", str(tmp_path / "dl"), opener=opener)
    assert rc == 0, err


def test_happy_a_real_axross_process_analyses_a_file_without_a_window(tmp_path, dev):
    path = tmp_path / "p.apk"
    path.write_bytes(F.make_apk(dev))
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "HOME": str(tmp_path)}
    done = subprocess.run([sys.executable, str(ROOT / "main.py"), "--analyse-app", str(path),
                           "--app-format", "json"], capture_output=True, text=True, timeout=120,
                          env=env, cwd=str(ROOT))
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["kind"] == "apk"


def test_sad_a_path_with_a_fetch_mode_is_a_usage_error(tmp_path):
    import main

    args = _args("--analyse-app", "x.apk", "somewhere")
    args.fetch_cli = True
    assert "run without a window" in main.command_line_targets_problem(args)
