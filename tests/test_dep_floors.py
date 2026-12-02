"""core.dep_floors: the advisory floors - the first releases free of the known advisories - are what pip
installs cannot go below: pyproject.toml declares exactly them (the published metadata), the one-file builds'
lock input asks for them, and an installed library below one is named at start (never a distribution's own).

A Linux distribution lowers pyproject's floors for its packages only (the distro-native patch
upstream-patches/axross-0003-distro-floors.patch of c0decave/axross-packaging); security.dep_floor_audit
audits the floors.
"""

from __future__ import annotations

import logging
import re
import sys
import tomllib
from importlib import metadata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import dep_floors as DF  # noqa: E402
from security import dep_floor_audit as AUDIT  # noqa: E402


class FakeDist:
    def __init__(self, version, where="/home/u/venv/lib/python3.13/site-packages"):
        self.version = version
        self._where = where

    def locate_file(self, path):
        return self._where


def getter(**installed):
    """A get_dist that knows *installed* (name -> FakeDist | version | exception)."""
    def get(name):
        value = installed.get(name.replace("-", "_"))
        if value is None:
            raise metadata.PackageNotFoundError(name)
        if isinstance(value, Exception):
            raise value
        return FakeDist(value) if isinstance(value, str) else value
    return get


# -- versions ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("installed, floor, older", [
    ("3.5.1", "5.0", True),
    ("5.0", "5.0", False),
    ("5.0.0", "5.0", False),
    ("5", "5.0.1", True),
    ("10.0", "9.9.9", False),            # numeric, not alphabetic
    ("2.18.0", "2.20.0", True),
    ("13.0.0rc1", "13.0.0", False),      # a pre-release counts as its release: a floor is a release
    ("43.0.0-3+deb13u1", "50.0.0", True),   # a distribution's version, as one may read it
    ("1!2.0", "1.5", False),             # a PEP 440 epoch
    ("unknown", "1.0", False),           # unreadable: not "older"
    ("", "1.0", False),
    ("1.0", "bad", False),
])
def test_edge_is_older(installed, floor, older):
    assert DF.is_older(installed, floor) is older


def test_edge_version_tuple():
    assert DF.version_tuple("5.0.1rc2") == (5, 0, 1)
    assert DF.version_tuple("v1.2") == ()
    assert DF.version_tuple("1!3.4") == (3, 4)


def test_edge_normalise():
    assert DF.normalise("Pillow") == "pillow" and DF.normalise("a_b.c") == "a-b-c"


# -- findings --------------------------------------------------------------------------------------------

def test_happy_a_pip_install_below_the_floor_is_named():
    found = DF.findings(packaged=False, floors={"paramiko": "5.0", "pillow": "13.0.0"},
                        get_dist=getter(paramiko="3.5.1", pillow="13.0.0"))
    assert [(f.name, f.installed, f.floor) for f in found] == [("paramiko", "3.5.1", "5.0")]
    assert "pip install -U paramiko" in found[0].describe()


def test_happy_a_distributions_own_library_is_never_named():
    """Debian's python3-pil 11.1.0-5+deb13u3 carries the fixes of a newer Pillow."""
    system = FakeDist("11.1.0", "/usr/lib/python3/dist-packages")
    fedora = FakeDist("43.0.0", "/usr/lib64/python3.14/site-packages")
    floors = {"pillow": "13.0.0", "cryptography": "50.0.0"}
    assert DF.findings(packaged=True, floors=floors, get_dist=getter(pillow=system, cryptography=fedora)) == []
    # the same libraries when axross is not a distribution package: named
    assert len(DF.findings(packaged=False, floors=floors, get_dist=getter(pillow=system, cryptography=fedora))) == 2


def test_sad_a_pip_library_beside_a_distribution_package_is_still_named():
    """/usr/local is pip's (and so are a venv and ~/.local), even on a system that packaged axross."""
    local = FakeDist("3.5.1", "/usr/local/lib/python3.13/dist-packages")
    venv = FakeDist("2.18.0", "/home/u/.venv/lib/python3.13/site-packages")
    found = DF.findings(packaged=True, floors={"paramiko": "5.0", "pygments": "2.20.0"},
                        get_dist=getter(paramiko=local, pygments=venv))
    assert {f.name for f in found} == {"paramiko", "pygments"}


def test_edge_missing_broken_and_unreadable_libraries_are_no_finding():
    class Odd:
        version = None

        def locate_file(self, path):
            raise OSError("gone")

    floors = {"paramiko": "5.0", "pillow": "13.0.0", "pygments": "2.20.0", "cryptography": "50.0.0"}
    assert DF.findings(packaged=False, floors=floors,
                       get_dist=getter(pillow=Odd(), pygments=ValueError("bad metadata"),
                                       cryptography=OSError("io"))) == []
    # not distribution-managed when the location cannot be read: named
    assert [f.name for f in DF.findings(packaged=True, floors={"pillow": "13.0.0"},
                                        get_dist=getter(pillow=FakeDist("11.0", None)))] == ["pillow"]


def test_happy_packaged_defaults_to_the_distribution_marker(monkeypatch, tmp_path):
    from core import self_update

    marker = tmp_path / "no-update-check"
    monkeypatch.setattr(self_update, "DISTRIBUTION_MARKER", str(marker))
    system = FakeDist("3.5.1", "/usr/lib/python3/dist-packages")
    get = getter(paramiko=system)
    assert len(DF.findings(floors={"paramiko": "5.0"}, get_dist=get)) == 1
    marker.write_text("")
    assert DF.findings(floors={"paramiko": "5.0"}, get_dist=get) == []


def test_happy_the_real_installation_is_checked_without_an_error():
    found = DF.findings(packaged=False)
    assert all(isinstance(f, DF.Finding) and DF.is_older(f.installed, f.floor) for f in found)


# -- the log at start --------------------------------------------------------------------------------------

def test_happy_log_findings_warns_once_per_library(monkeypatch, caplog):
    monkeypatch.setattr(DF, "findings", lambda **_: [DF.Finding("paramiko", "3.5.1", "5.0"),
                                                      DF.Finding("pillow", "11.1.0", "13.0.0")])
    with caplog.at_level(logging.WARNING, logger="core.dep_floors"):
        found = DF.log_findings()
    assert len(found) == 2
    texts = [r.getMessage() for r in caplog.records]
    assert any(t.startswith("paramiko 3.5.1 is older than 5.0") for t in texts) and len(texts) == 2


def test_edge_log_findings_never_raises_and_skips_a_frozen_build(monkeypatch, caplog):
    def boom(**_):
        raise RuntimeError("broken metadata")

    monkeypatch.setattr(DF, "findings", boom)
    assert DF.log_findings() == []
    monkeypatch.setattr(DF, "findings", lambda **_: [DF.Finding("paramiko", "3.5.1", "5.0")])
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert DF.log_findings() == []          # a one-file build carries the locked releases


def test_happy_main_prints_a_table_and_exits_1_below(monkeypatch, capsys):
    monkeypatch.setattr(DF, "findings", lambda **_: [DF.Finding("paramiko", "3.5.1", "5.0")])
    assert DF.main() == 1
    out = capsys.readouterr().out
    assert "paramiko" in out and "BELOW" in out and "installed by a distribution package" in out
    monkeypatch.setattr(DF, "findings", lambda **_: [])
    assert DF.main() == 0


# -- the policy: the published floors are the advisory floors; a distribution lowers them in its own patch --

#: The advisory floors of the final review of 0.15.186 (finding A1, every advisory checked on OSV): the
#: first release free of the advisories that an earlier 0.15.186 build's distribution floors had made
#: installable again, and how many advisories lay between that floor and this one. A floor of pyproject.toml or of
#: ADVISORY_FLOORS below one of these would re-open them for pip users.
REVIEWED_ADVISORY_FLOORS = {
    "pillow": ("13.0.0", 57),          # heap out-of-bounds writes in PSD, JPEG, TIFF, openjp2 decoding
    "pypdf": ("6.21.4", 67),           # CPU / memory exhaustion on crafted PDFs
    "urllib3": ("2.8.0", 8),           # decompression / chunk DoS (the dulwich pool)
    "cryptography": ("50.0.0", 7),
    "pymongo": ("4.18.3", 5),          # BSON regex over-read (GHSA-98qm-wvgf-w4cf)
    "dulwich": ("1.2.9", 5),           # endless loop on a crafted pack
    "requests": ("2.33.0", 2),         # .netrc leak, temp-file reuse
    "dnspython": ("2.9.2", 2),         # GHSA-45c3-73f7-pv4m (2.9.0), GHSA-vvf4-9x63-8xvv (2.9.2)
    "pygments": ("2.20.0", 1),         # AdlLexer ReDoS
    "paramiko": ("5.0", 1),            # rsakey SHA-1
}
#: The build tools: setuptools 84.1.0 (2 advisories since 78.1.1) and wheel 0.46.2 (CVE-2026-24049).
REVIEWED_BUILD_FLOORS = {"setuptools": "84.1.0", "wheel": "0.46.2"}


def _pyproject():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _declared_floors(project) -> dict[str, list[tuple[str, str]]]:
    """name -> [(where, floor)] for every requirement with a floor: the dependencies and every extra, so a
    library named in several extras (requests in webdav, onedrive and all) is held in each of them."""
    out: dict[str, list[tuple[str, str]]] = {}
    places = [("dependencies", project["dependencies"])]
    places += [(f"[{extra}]", specs) for extra, specs in project["optional-dependencies"].items()]
    for where, specs in places:
        for spec in specs:
            name, floor = AUDIT.parse_requirement(spec)
            if floor is not None:
                out.setdefault(name, []).append((where, floor))
    return out


def _same_release(a: str, b: str) -> bool:
    return not DF.is_older(a, b) and not DF.is_older(b, a)


def test_security_the_advisory_floors_are_the_reviewed_ones():
    """The table the runtime check and the audit use is never below what the review checked on OSV."""
    assert set(DF.ADVISORY_FLOORS) >= set(REVIEWED_ADVISORY_FLOORS) | {"py7zr"}
    for name, (floor, _count) in REVIEWED_ADVISORY_FLOORS.items():
        assert not DF.is_older(DF.ADVISORY_FLOORS[name], floor), f"{name}: {DF.ADVISORY_FLOORS[name]} < {floor}"


def test_security_the_published_floors_are_the_advisory_floors():
    """The PyPI / wheel metadata (pyproject.toml) declares, wherever it names such a library, exactly its
    advisory floor: an earlier 0.15.186 build had lowered them to what Debian 13 and Fedora 44/45 ship,
    which made about 150 fixed advisories installable again for pip users (review finding A1)."""
    declared = _declared_floors(_pyproject()["project"])
    for name, advisory in DF.ADVISORY_FLOORS.items():
        assert name in declared, f"{name} is no dependency of pyproject.toml"
        for where, floor in declared[name]:
            assert _same_release(floor, advisory), f"{name}>={floor} in {where}, the advisory floor is {advisory}"


def test_security_the_build_tools_floors_are_the_advisory_ones():
    """An sdist is built with [build-system]'s tools: no setuptools or wheel with a known advisory."""
    build = {AUDIT.parse_requirement(spec)[0]: AUDIT.parse_requirement(spec)[1]
             for spec in _pyproject()["build-system"]["requires"]}
    for name, floor in REVIEWED_BUILD_FLOORS.items():
        assert name in build and not DF.is_older(build[name], floor), f"[build-system] {name}>={build.get(name)}"


def test_security_the_features_window_installs_the_advisory_floors():
    """Help > Features installs an extra with core.features.EXTRAS: the same floors as pyproject."""
    from core import features

    for extra, specs in features.EXTRAS.items():
        for spec in specs:
            name, floor = AUDIT.parse_requirement(spec)
            if name in DF.ADVISORY_FLOORS:
                assert _same_release(floor, DF.ADVISORY_FLOORS[name]), f"EXTRAS[{extra!r}]: {spec}"


def test_happy_a_pip_install_at_the_published_floors_has_no_finding():
    """What pip can install from the metadata - every library at the oldest release its floor allows, in a
    venv - is never named at start: the status-bar warning is for libraries pip did not install for axross
    (and for a distribution's package, whose own libraries are never named)."""
    declared = _declared_floors(_pyproject()["project"])
    oldest = {name.replace("-", "_"): FakeDist(min((floor for _w, floor in places), key=DF.version_tuple))
              for name, places in declared.items()}
    assert DF.findings(packaged=False, get_dist=getter(**oldest)) == []
    # one release below a floor is named (the check is not simply off)
    below = dict(oldest, pillow=FakeDist("12.3.0"))
    assert [f.name for f in DF.findings(packaged=False, get_dist=getter(**below))] == ["pillow"]


def test_happy_the_one_file_builds_keep_the_advisory_floors():
    """build/requirements-bundle.in is the input of the lock the releases are built from: it asks for the
    advisory floors (the lock itself pins newer releases, tests/test_bundle_lock.py)."""
    path = ROOT / "build" / "requirements-bundle.in"
    if not path.is_file():
        pytest.skip("build/ is not in this tree (an sdist)")
    text = path.read_text(encoding="utf-8")
    given = {}
    for line in text.splitlines():
        line = line.split("#")[0].split(";")[0].strip()
        match = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*>=\s*([0-9][^,\s]*)", line)
        if match:
            given[AUDIT._normalise(match.group(1))] = match.group(2)
    for name, advisory in DF.ADVISORY_FLOORS.items():
        assert name in given, f"{name} is not in build/requirements-bundle.in"
        assert not DF.is_older(given[name], advisory), f"{name}: lock input {given[name]} < advisory {advisory}"


def test_happy_the_audit_asks_about_the_advisory_floor_not_the_functional_one():
    metadata_ = {"dependencies": ["paramiko>=3.5,<6.0", "PySocks>=1.7", "Pillow>=11.1"],
                 "optional-dependencies": {"x": ["cryptography>=43.0; python_version >= '3.11'",
                                                  "requests", "dulwich>=2.0"]}}
    out = AUDIT.with_advisory_floors(metadata_, {"paramiko": "5.0", "pillow": "13.0.0", "cryptography": "50.0.0",
                                                 "requests": "2.33.0", "dulwich": "1.2.9"})
    assert out["dependencies"] == ["paramiko>=5.0,<6.0", "PySocks>=1.7", "Pillow>=13.0.0"]
    assert out["optional-dependencies"]["x"] == ["cryptography>=50.0.0; python_version >= '3.11'",
                                                 "requests>=2.33.0", "dulwich>=2.0"]
    assert metadata_["dependencies"][0] == "paramiko>=3.5,<6.0"      # the input is not changed
    asked = []
    AUDIT.audit_floors(out, query=lambda name, floor: asked.append((name, floor)) or [])
    assert ("paramiko", "5.0") in asked and ("pillow", "13.0.0") in asked


def test_happy_the_audit_main_uses_the_advisory_floors_unless_declared(monkeypatch, tmp_path, capsys):
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\nname="x"\nversion="1"\ndependencies=["paramiko>=3.5"]\n', encoding="utf-8")
    asked = []
    monkeypatch.setattr(AUDIT, "osv_query", lambda name, floor, **kw: asked.append((name, floor)) or [])
    assert AUDIT.main(["--pyproject", str(pyproject)]) == 0
    assert asked == [("paramiko", DF.ADVISORY_FLOORS["paramiko"])]
    asked.clear()
    assert AUDIT.main(["--pyproject", str(pyproject), "--declared"]) == 0
    assert asked == [("paramiko", "3.5")]
    assert "declared floor" in capsys.readouterr().out
