"""The supply-chain gate's *binary tools* category (security/supply_chain_tools.py):
the pins of core/fetch_app/tool_pins.py against a (fake) GitHub release - age,
existence, digests, URLs, the baseline - offline; nothing here reaches GitHub."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import sys
import tarfile
from dataclasses import replace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.fetch_app import tool_pins as T  # noqa: E402
from security import supply_chain_tools as G  # noqa: E402

NOW = dt.datetime(2026, 12, 26, tzinfo=dt.timezone.utc)


def release_of(pin: T.ToolPin, **over) -> dict:
    data = {"tag_name": pin.tag, "draft": False, "prerelease": False, "published_at": pin.released,
            "assets": [{"name": a.url.rsplit("/", 1)[-1], "size": a.size, "digest": f"sha256:{a.sha256}",
                        "browser_download_url": a.url} for a in pin.assets.values()]}
    data.update(over)
    return data


def run(pin, release, *, baseline=None, **kw):
    pins = {pin.name: pin}
    return G.run_check(pins, baseline=baseline if baseline is not None else G.load_baseline(),
                       fetch_release=lambda repo, tag: release, now=NOW, **kw)


def bad(problems):
    return [p for p in problems if not p.notice]


@pytest.mark.parametrize("pin", list(T.PINS.values()), ids=lambda p: p.name)
def test_happy_the_committed_pins_are_clean_against_a_matching_release(pin):
    assert bad(run(pin, release_of(pin))) == []


def test_happy_offline_the_repository_pins_and_baseline_agree():
    problems = G.run_check(offline=True)
    assert bad(problems) == [] and {p.check for p in problems} <= {"dependency-audit"}


def _pending_baseline(pin):
    base = json.loads(json.dumps(G.load_baseline()))
    base[pin.name][pin.version]["dependency_audit"] = "pending"
    return base


def test_the_pending_dependency_audit_is_a_notice_and_fails_when_strict():
    pin = T.APKEEP
    base = _pending_baseline(pin)
    assert "dependency-audit" in [p.check for p in run(pin, release_of(pin), baseline=base) if p.notice]
    assert "dependency-audit" in [p.check for p in bad(run(pin, release_of(pin), baseline=base, strict=True))]


def test_both_pins_have_a_reviewed_dependency_audit_with_an_osv_record():
    """F5: no 'pending' is left; the audit names its OSV result and says what was concluded."""
    base = G.load_baseline()
    for pin in T.PINS.values():
        entry = base[pin.name][pin.version]
        assert entry["dependency_audit"] == "reviewed" and entry["audit"]["date"]
        assert not [p for p in G.check_baseline(pin, base, strict=True)], pin.name
        osv = json.loads((G.ROOT / entry["audit"]["osv_file"]).read_text())
        assert osv["packages"] > 50 and len(osv["findings"]) == entry["audit"]["advisories"]


def test_a_reviewed_audit_without_its_record_or_assessment_fails():
    pin = T.APKEEP
    base = json.loads(json.dumps(G.load_baseline()))
    base[pin.name][pin.version]["audit"]["osv_file"] = "security/osv/nope.json"
    assert any(p.check == "dependency-audit" for p in G.check_baseline(pin, base, strict=False))
    base[pin.name][pin.version]["audit"] = {}
    assert any("needs an audit record" in p.message for p in G.check_baseline(pin, base, strict=False))


def test_a_changed_member_hash_is_not_the_recorded_one():
    pin = T.IPATOOL
    base = json.loads(json.dumps(G.load_baseline()))
    base[pin.name][pin.version]["members"]["linux-x86_64"] = "0" * 64
    assert any("inside the archives" in p.message for p in G.check_baseline(pin, base, strict=False))


def test_the_download_check_is_a_notice_that_strict_turns_into_a_failure():
    pin = T.APKEEP
    assert "download" in [p.check for p in run(pin, release_of(pin)) if p.notice]
    assert "download" in [p.check for p in bad(run(pin, release_of(pin), strict=True))]


def test_the_baseline_records_licence_upstream_and_release():
    base = G.load_baseline()
    for pin in T.PINS.values():
        entry = base[pin.name][pin.version]
        assert entry["licence"] == "MIT" and entry["upstream"] == f"https://github.com/{pin.repo}"
        assert entry["released"] == pin.released and entry["digests"].keys() == pin.assets.keys()


def test_sad_a_release_younger_than_14_days_fails_unless_excepted(monkeypatch):
    pin = replace(T.IPATOOL, released="2026-12-21T17:44:50Z")
    base = json.loads(json.dumps(G.load_baseline()))
    base[pin.name][pin.version]["released"] = pin.released
    problems = bad(run(pin, release_of(pin), baseline=base))
    assert [p.check for p in problems] == ["age"] and "4.3 days" in problems[0].message
    # an exception is for one VERSION: "ipatool==2.8.0" and a bare name do not cover 2.8.1
    monkeypatch.setattr(G, "_young_exceptions", lambda: {"ipatool==2.8.0", "ipatool"})
    assert [p.check for p in bad(run(pin, release_of(pin), baseline=base))] == ["age"]
    monkeypatch.setattr(G, "_young_exceptions", lambda: {f"ipatool=={pin.version}"})
    assert bad(run(pin, release_of(pin), baseline=base)) == []


def test_the_exception_file_is_read_by_name_and_version(tmp_path, monkeypatch):
    f = tmp_path / "young.txt"
    f.write_text("# c\nipatool==2.8.3 reason\npyasn1 2026-10-28T00:00:00Z 0.6.5 reason\nIPATOOL 2.8.1 x y\n")
    monkeypatch.setattr(G, "YOUNG_FILE", f)
    assert G._young_exceptions() == {"ipatool==2.8.3"}


def test_sad_the_ipatool_that_would_fail_the_age_rule_is_not_the_pinned_one():
    assert T.IPATOOL.version == "2.8.1"
    released = G._parse_time(T.IPATOOL.released)
    assert (NOW - released).days >= G.MIN_AGE_DAYS


def test_sad_a_missing_release_a_draft_and_a_changed_date():
    pin = T.APKEEP
    assert [p.check for p in bad(run(pin, {}))] == ["release"]
    assert "draft" in bad(run(pin, release_of(pin, draft=True)))[0].message
    problems = bad(run(pin, release_of(pin, published_at="2026-10-02T00:00:00Z")))
    assert problems and "pin says" in problems[0].message


def test_sad_a_digest_that_differs_from_the_pin_fails():
    pin = T.APKEEP
    rel = release_of(pin)
    rel["assets"][0]["digest"] = "sha256:" + "0" * 64
    problems = bad(run(pin, rel))
    assert problems and "differs from the pinned SHA-256" in problems[0].message


def test_sad_a_changed_size_a_missing_file_and_another_url():
    pin = T.APKEEP
    rel = release_of(pin)
    rel["assets"][0]["size"] += 1
    rel["assets"][1]["browser_download_url"] = "https://evil.example/x"
    del rel["assets"][2]
    messages = " ".join(p.message for p in bad(run(pin, rel)))
    assert "size is" in messages and "not the pinned one" in messages and "no file" in messages


def test_sad_a_release_without_digest_needs_the_download_check():
    pin = T.APKEEP
    rel = release_of(pin)
    for asset in rel["assets"]:
        asset.pop("digest")
    assert any("publishes no digest" in p.message for p in bad(run(pin, rel)))
    program = b"binary"
    one = T.ToolPin("t", "1.0.0", "v1.0.0", T.APKEEP.released, "MIT", "o/t", "https://github.com/o/t", {
        "linux-x86_64": T.ToolAsset("https://github.com/o/t/releases/download/v1.0.0/t",
                                    hashlib.sha256(program).hexdigest(), len(program))})
    base = {"t": {"1.0.0": {"licence": "MIT", "upstream": one.homepage, "released": one.released,
                            "release_url": one.release_url,
                            "digests": {"linux-x86_64": hashlib.sha256(program).hexdigest()},
                            "dependency_audit": "pending"}}}
    rel = release_of(one)
    rel["assets"][0].pop("digest")
    ok = G.run_check({"t": one}, baseline=base, fetch_release=lambda r, t: rel, now=NOW, download=True,
                     fetch=lambda url: program)
    assert bad(ok) == []
    wrong = G.run_check({"t": one}, baseline=base, fetch_release=lambda r, t: rel, now=NOW, download=True,
                        fetch=lambda url: b"other")
    assert any(p.check == "download" for p in bad(wrong))


def test_download_check_reads_the_member_of_an_archive():
    program = b"the program"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("bin/t")
        info.size = len(program)
        tar.addfile(info, io.BytesIO(program))
    blob = buf.getvalue()
    asset = T.ToolAsset("https://github.com/o/t/releases/download/v1.0.0/t.tar.gz",
                        hashlib.sha256(blob).hexdigest(), len(blob), "tar.gz", "bin/t",
                        hashlib.sha256(program).hexdigest(), len(program))
    assert G._check_download(T.APKEEP, "k", asset, lambda url: blob) == []
    wrong = replace(asset, member_sha256="1" * 64)
    assert "inside the archive" in G._check_download(T.APKEEP, "k", wrong, lambda url: blob)[0].message


def test_sad_a_pin_that_is_not_the_projects_own_release_url_or_has_a_bad_shape():
    pin = T.APKEEP
    evil = replace(pin, assets={**pin.assets, "linux-x86_64": replace(
        pin.assets["linux-x86_64"], url="https://example.com/apkeep", sha256="XYZ")})
    messages = " ".join(p.message for p in G.check_shape(evil))
    assert "own release download URL" in messages and "64 lower-case hex" in messages
    assert any(p.check == "licence" for p in G.check_shape(replace(pin, licence="GPL-3.0")))
    assert any(p.check == "pin" for p in G.check_shape(replace(pin, tag="9.9.9")))


def test_sad_a_bump_without_a_baseline_entry_or_with_changed_hashes_fails():
    pin = replace(T.APKEEP, version="1.2.0", tag="1.2.0")
    assert any(p.check == "baseline" and "never recorded" in p.message
               for p in G.check_baseline(pin, G.load_baseline(), strict=False))
    changed = replace(T.APKEEP, assets={**T.APKEEP.assets, "linux-x86_64": replace(
        T.APKEEP.assets["linux-x86_64"], sha256="a" * 64)})
    assert any("differ from the recorded" in p.message
               for p in G.check_baseline(changed, G.load_baseline(), strict=False))


def test_the_command_line_runs_offline_and_reports(capsys):
    assert G.main(["check", "--offline"]) == 0
    assert "2 pinned" in capsys.readouterr().out
    assert G.main(["check", "--offline", "--strict"]) == 0          # reviewed: nothing pending any more
    assert G.main(["status"]) == 0
