"""packaging/linux/: the desktop entry, AppStream metadata and icon a distribution's package installs
(axross, and axross-markdown's in scripts/standalone_repo/axross-markdown/packaging/linux). The tools that
validate them (desktop-file-validate, appstreamcli) are not here; what a distribution's review trips on first is."""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from axross._version import __version__  # noqa: E402

APPS = {
    "axross": (ROOT / "packaging" / "linux", "io.github.c0decave.axross", "axross"),
    "axross-markdown": (ROOT / "scripts" / "standalone_repo" / "axross-markdown" / "packaging" / "linux",
                        "io.github.c0decave.axross-markdown", "axross-markdown"),
}


def _desktop(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    assert text.startswith("[Desktop Entry]\n")
    return dict(line.split("=", 1) for line in text.splitlines()[1:] if "=" in line)


@pytest.fixture(params=sorted(APPS))
def app(request):
    folder, app_id, command = APPS[request.param]
    if not folder.is_dir():
        pytest.skip(f"{folder} is not in this tree")
    return request.param, folder, app_id, command


def test_happy_the_desktop_entry_starts_the_command_with_the_icon_of_the_id(app):
    _name, folder, app_id, command = app
    entry = _desktop(folder / f"{app_id}.desktop")
    assert entry["Type"] == "Application" and entry["Name"] and entry["Comment"]
    assert entry["Exec"].split()[0] == command and re.fullmatch(rf"{command} %[UuFf]", entry["Exec"])
    assert entry["Icon"] == app_id                       # a theme icon name, installed as <id>.svg / <id>.png
    assert entry["Categories"].endswith(";") and entry["Keywords"].endswith(";")
    assert entry["Terminal"] == "false"


def test_happy_the_metainfo_names_the_same_id_launchable_and_binary(app):
    _name, folder, app_id, command = app
    tree = ET.parse(folder / f"{app_id}.metainfo.xml").getroot()
    assert tree.tag == "component" and tree.get("type") == "desktop-application"
    assert tree.findtext("id") == app_id
    assert tree.findtext("launchable") == f"{app_id}.desktop"
    assert command in [b.text for b in tree.findall("provides/binary")]
    assert tree.findtext("metadata_license") == "CC0-1.0" and tree.findtext("project_license") == "Apache-2.0"
    assert tree.findtext("name") and tree.findtext("summary") and tree.find("description/p") is not None
    assert tree.find("content_rating") is not None


def test_happy_the_release_list_is_not_ahead_of_the_version_and_its_urls_name_a_tag(app):
    """A release entry for a version that does not exist yet would send a software centre to a missing tag."""
    name, folder, app_id, _command = app
    tree = ET.parse(folder / f"{app_id}.metainfo.xml").getroot()
    releases = tree.findall("releases/release")
    assert releases
    if name == "axross":
        newest = tuple(int(n) for n in releases[0].get("version").split("."))
        assert newest <= tuple(int(n) for n in __version__.split("."))
    for release in releases:
        assert re.fullmatch(r"\d+\.\d+\.\d+", release.get("version")) and re.fullmatch(r"\d{4}-\d\d-\d\d", release.get("date"))
    shots = [i.text for i in tree.findall("screenshots/screenshot/image")]
    assert shots and all(s.startswith("https://raw.githubusercontent.com/c0decave/") and f"/v{releases[0].get('version')}/" in s
                         for s in shots)


def test_happy_the_icon_is_a_valid_svg_where_the_app_ships_one():
    folder, app_id, _command = APPS["axross"]
    icon = folder / f"{app_id}.svg"
    if not icon.is_file():
        pytest.skip("no icon in this tree")
    root = ET.parse(icon).getroot()
    assert root.tag.endswith("}svg") and root.get("viewBox")
    text = icon.read_text(encoding="utf-8")
    assert "<script" not in text and "href=" not in text.replace("xmlns:xlink", "")   # nothing the icon loads or runs


def test_happy_the_sdist_carries_them():
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "packaging/linux/*.desktop" in manifest and "packaging/linux/*.metainfo.xml" in manifest
    assert "packaging/linux/*.svg" in manifest
