"""core.build_config: the build-time switch a Linux distribution's package sets (PACKAGING.md,
"Update check"). Our releases keep DISTRIBUTION_BUILD False; the documented sed line turns it on, and
then axross behaves as with the marker file /etc/axross/no-update-check."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import build_config  # noqa: E402
from core import self_update as SU  # noqa: E402

SED = (r"^DISTRIBUTION_BUILD = False$", "DISTRIBUTION_BUILD = True")


def test_happy_our_releases_are_no_distribution_build():
    assert build_config.DISTRIBUTION_BUILD is False


def test_happy_the_documented_sed_line_switches_it_on():
    """PACKAGING.md and the module's docstring give one sed line; it must match exactly one line."""
    text = (ROOT / "core" / "build_config.py").read_text(encoding="utf-8")
    switched, count = re.subn(SED[0], SED[1], text, flags=re.M)
    assert count == 1
    namespace: dict = {}
    exec(compile(switched, "build_config.py", "exec"), namespace)
    assert namespace["DISTRIBUTION_BUILD"] is True
    sed = "sed -i 's/^DISTRIBUTION_BUILD = False$/DISTRIBUTION_BUILD = True/'"
    assert sed in text
    assert sed in (ROOT / "PACKAGING.md").read_text(encoding="utf-8")


def test_happy_a_distribution_build_counts_as_the_marker(monkeypatch, tmp_path):
    monkeypatch.setattr(SU, "DISTRIBUTION_MARKER", str(tmp_path / "no-such-marker"))
    monkeypatch.delenv(SU.NO_CHECK_ENV, raising=False)
    assert SU.packaged_by_distribution() is False
    monkeypatch.setattr(build_config, "DISTRIBUTION_BUILD", True)
    assert SU.packaged_by_distribution() is True
    allowed, why = SU.start_check_allowed({})
    assert allowed is False and "distribution build" in why
    # an explicit marker path asks the file only (the tests of the marker itself)
    assert SU.packaged_by_distribution(str(tmp_path / "absent")) is False
    # a one-file program is not the package's: it checks on its own
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert "distribution" not in SU.start_check_allowed({})[1]
