"""core.build_config: the build-time switch a Linux distribution's package sets (PACKAGING.md,
"Update check"). Our releases keep DISTRIBUTION_BUILD False; the documented sed line turns it on, and
then axross behaves as with the marker file /etc/axross/no-update-check."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import build_config  # noqa: E402
from core import self_update as SU  # noqa: E402

SED = (r"^DISTRIBUTION_BUILD = False$", "DISTRIBUTION_BUILD = True")


def _source() -> tuple[str, bool]:
    """core/build_config.py as our releases have it, and whether this tree is a distribution's (its
    build ran the sed line already - PACKAGING.md - before it runs the tests)."""
    text = (ROOT / "core" / "build_config.py").read_text(encoding="utf-8")
    ours, switched = re.subn(r"^DISTRIBUTION_BUILD = True$", "DISTRIBUTION_BUILD = False", text, flags=re.M)
    return ours, bool(switched)


def test_happy_our_releases_are_no_distribution_build():
    text, distribution = _source()
    if distribution:
        import pytest

        pytest.skip("a distribution's tree: its build switched core.build_config on")
    namespace: dict = {}
    exec(compile(text, "build_config.py", "exec"), namespace)
    assert namespace["DISTRIBUTION_BUILD"] is False


def test_happy_the_tests_run_as_our_releases_whatever_the_tree():
    """(tests/conftest.py puts the switch back for the run: the suite tests the update checks)"""
    assert build_config.DISTRIBUTION_BUILD is False


def test_bug_the_documented_test_command_passes_on_a_switched_tree(tmp_path):
    """PACKAGING.md: the sed line before the build, then the tests. With the switch on, every test
    that expects an update check or pip's name failed (41 of the documented command). A child run
    with the switch on from its first import (as the tree's file would have it)."""
    import os
    import subprocess

    (tmp_path / "sitecustomize.py").write_text(
        "from core import build_config\nbuild_config.DISTRIBUTION_BUILD = True\n", encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(tmp_path), str(ROOT)]), QT_QPA_PLATFORM="offscreen")
    for name in [n for n in env if n.startswith("PYTEST_")]:
        del env[name]
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:xdist",
         "tests/test_build_config.py::test_happy_the_tests_run_as_our_releases_whatever_the_tree",
         "tests/test_build_config.py::test_happy_a_distribution_build_counts_as_the_marker",
         "tests/test_self_update.py::test_happy_start_check_allowed_by_default",
         "tests/test_distro_packages.py::test_happy_a_pip_install_keeps_pip_everywhere"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert run.returncode == 0 and "4 passed" in run.stdout, run.stdout[-3000:] + run.stderr[-1000:]


def test_bug_the_tests_pass_beside_an_installed_marker(tmp_path):
    """A distribution's package of 0.15.189 installs /etc/axross/no-update-check (and axross-markdown's
    /etc/axross-markdown/no-update-check); its tests run on that machine. conftest.py put the build switch
    back but read the marker files where they are, so the tests of the update window and of the install
    hints failed there (the official packages' autopkgtest needed a plugin). A child run whose markers
    exist from its first import."""
    import os
    import subprocess

    marker = tmp_path / "no-update-check"
    marker.write_text("", encoding="utf-8")
    (tmp_path / "sitecustomize.py").write_text(
        "from core import markdown_update, self_update\n"
        f"self_update.DISTRIBUTION_MARKER = markdown_update.DISTRIBUTION_MARKER = {str(marker)!r}\n",
        encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(tmp_path), str(ROOT)]), QT_QPA_PLATFORM="offscreen")
    for name in [n for n in env if n.startswith("PYTEST_")]:
        del env[name]
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:xdist",
         "tests/test_self_update.py::test_happy_start_check_allowed_by_default",
         "tests/test_markdown_settings_bugs29.py::"
         "test_sad_the_scheduler_and_the_controller_do_nothing_for_a_file_in_doubt",
         "tests/test_build_config.py::test_happy_the_test_run_reads_no_marker_of_the_machine"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert run.returncode == 0 and "3 passed" in run.stdout, run.stdout[-3000:] + run.stderr[-1000:]


def test_happy_the_test_run_reads_no_marker_of_the_machine():
    from core import markdown_update

    for module in (SU, markdown_update):
        assert not os.path.exists(module.DISTRIBUTION_MARKER), module.DISTRIBUTION_MARKER
        assert module.DISTRIBUTION_MARKER not in ("/etc/axross/no-update-check",
                                                  "/etc/axross-markdown/no-update-check")
    assert SU.packaged_by_distribution() is False


def test_happy_the_documented_sed_line_switches_it_on():
    """PACKAGING.md and the module's docstring give one sed line; it must match exactly one line."""
    text, _distribution = _source()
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
