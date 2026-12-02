"""tools/distro-test.sh and tools/distro_check.py: what the distro-native CI job of c0decave/axross-packaging
runs in Debian and Fedora containers. The containers are not here; what can be held here is that the
scripts parse, that the list of test files names files that exist (and none the public mirror leaves out),
and the parts of distro_check.py that only read metadata.
"""

from __future__ import annotations

import importlib.util
import py_compile
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
LIST = TOOLS / "distro-tests.txt"

pytestmark = pytest.mark.skipif(not (TOOLS / "distro-test.sh").is_file(), reason="tools/ is not in this tree")


def _check_module():
    spec = importlib.util.spec_from_file_location("distro_check", TOOLS / "distro_check.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["distro_check"] = module
    spec.loader.exec_module(module)
    return module


def _listed() -> list[str]:
    return [line.strip() for line in LIST.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def test_happy_the_scripts_parse():
    py_compile.compile(str(TOOLS / "distro_check.py"), doraise=True, cfile=str(ROOT / ".distro_check.pyc"))
    (ROOT / ".distro_check.pyc").unlink(missing_ok=True)
    for shell in ("sh", "bash"):
        if shutil.which(shell):
            done = subprocess.run([shell, "-n", str(TOOLS / "distro-test.sh")], capture_output=True, text=True)
            assert done.returncode == 0, done.stderr


@pytest.mark.skipif(not shutil.which("shellcheck"), reason="shellcheck is not installed")
def test_happy_shellcheck_is_clean():
    done = subprocess.run(["shellcheck", "-S", "warning", str(TOOLS / "distro-test.sh")],
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stdout


def test_happy_the_help_is_the_header():
    done = subprocess.run(["sh", str(TOOLS / "distro-test.sh"), "--help"], capture_output=True, text=True)
    assert done.returncode == 0 and "--profile P" in done.stdout and "set -eu" not in done.stdout


def test_sad_it_refuses_what_it_does_not_know(tmp_path):
    done = subprocess.run(["sh", str(TOOLS / "distro-test.sh"), "--no-such-option"], capture_output=True, text=True)
    assert done.returncode == 2 and "unknown option" in done.stderr
    done = subprocess.run(["sh", str(TOOLS / "distro-test.sh"), "--profile", "everything"],
                          capture_output=True, text=True)
    assert done.returncode == 2
    done = subprocess.run(["sh", str(TOOLS / "distro-test.sh"), "--source", str(tmp_path)],
                          capture_output=True, text=True)
    assert done.returncode == 2 and "no pyproject.toml" in done.stderr


def test_sad_a_test_user_that_is_no_user_name_is_refused():
    for bad in ("", "-root", "a b", "x;id"):
        done = subprocess.run(["sh", str(TOOLS / "distro-test.sh"), "--test-user", bad],
                              capture_output=True, text=True)
        assert done.returncode == 2 and "--test-user" in done.stderr, (bad, done.stderr)


def test_happy_the_tests_run_as_the_unprivileged_user_by_default():
    """Measured in the distro-native CI: the tests ran as root in the container, where a folder
    of mode 000 reads fine and rsyncd serves a module as "nobody" - 12 to 18 failures per job
    that no user of axross meets. Every pytest of the script now runs through as_tester, in a
    copy owned by that user; --test-user root keeps the old way."""
    text = (TOOLS / "distro-test.sh").read_text(encoding="utf-8")
    assert 'TEST_USER="axross-test"' in text
    pytest_lines = [line for line in text.splitlines() if "-m pytest" in line]
    assert len(pytest_lines) == 2
    for line in text.splitlines():
        if line.strip().startswith(("env QT_QPA_PLATFORM", "as_tester env QT_QPA_PLATFORM")):
            assert line.strip().startswith("as_tester "), line
    assert 'runuser -u "$TEST_USER"' in text and 'chown -R "$TEST_USER:"' in text
    assert 'cd "$TEST_SRC"' in text and 'cd "$TEST_MD"' in text


def test_happy_no_listed_test_is_one_the_public_mirror_leaves_out():
    """The CI job runs the public repository: a test of the private tree only would be "not found" there."""
    export = ROOT / "scripts" / "export-public.py"
    if not export.is_file():
        pytest.skip("this is the public tree: the list was held against the mirror's exclusions before")
    spec = importlib.util.spec_from_file_location("export_public_for_distro_list", export)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    left_out = [name for name in _listed()
                if any(name == e or name.startswith(e) for e in module.MIRROR_EXCLUDE_PREFIXES)]
    assert left_out == []


def test_happy_the_test_list_names_existing_files():
    names = _listed()
    assert names, "tools/distro-tests.txt is empty"
    assert len(names) == len(set(names)), "a test file is listed twice"
    missing = [name for name in names if not (ROOT / name).is_file()]
    assert missing == []
    assert all(name.startswith("tests/test_") and name.endswith(".py") for name in names)


def test_happy_the_test_list_has_what_a_distribution_is_about():
    names = set(_listed())
    for needed in ("tests/test_self_update.py", "tests/test_dep_floors.py", "tests/test_distro_packages.py",
                   "tests/test_pypi_packaging.py", "tests/test_declared_dependencies.py"):
        assert needed in names, needed


def test_happy_distro_check_knows_its_optional_only_modules():
    module = _check_module()
    for name, needs in module.OPTIONAL_ONLY.items():
        # (a module the tree may not have yet - core.adb_wire is newer than some releases)
        assert re.fullmatch(r"[a-z_]+(\.[a-z_0-9]+)+", name), name
        assert needs and all(isinstance(n, str) for n in needs)


def test_happy_distro_check_reads_the_installed_requirements(monkeypatch, capsys):
    """`requirements` on a fake installation: an installed library inside its floor passes, below it fails,
    a missing one fails, an extra only reports."""
    pytest.importorskip("packaging")
    module = _check_module()
    monkeypatch.setattr(module.md, "version", lambda name: "1.0" if name == "demo" else "9.9")
    monkeypatch.setattr(module.md, "requires", lambda name: [
        "ok-lib>=1.0", "low-lib>=3.0", "gone-lib>=1", "extra-lib>=1; extra == 'x'",
        "py7-lib>=1; python_version < '3.0'", "all-lib>=1; extra == 'all'"])
    versions = {"ok-lib": "2.0", "low-lib": "2.0", "extra-lib": "0.1"}
    monkeypatch.setattr(module, "installed_version", lambda name: versions.get(name))
    module.FAILURES.clear()
    module.cmd_requirements(["demo"])
    out = capsys.readouterr().out
    assert [f.split(":")[1].strip().split(">")[0] for f in module.FAILURES] == ["low-lib", "gone-lib"]
    assert "[x] extra-lib>=1: installed 0.1  below the floor" in out
    assert "py7-lib" not in out and "all-lib" not in out
    module.FAILURES.clear()


def test_happy_distro_check_finds_what_is_not_the_distributions(monkeypatch, capsys, tmp_path):
    module = _check_module()

    class Dist:
        def __init__(self, name, where):
            self.metadata = {"Name": name}
            self.version = "1"
            self._where = where

        def locate_file(self, path):
            return self._where

    monkeypatch.setattr(module.md, "distributions", lambda: [
        Dist("axross", "/usr/local/lib/python3.13/dist-packages"),
        Dist("PyQt6", "/usr/lib/python3/dist-packages"),
        Dist("python3-fedora-thing", "/usr/lib64/python3.14/site-packages"),
        Dist("pip-extra", "/usr/local/lib/python3.13/dist-packages"),
        Dist("user-thing", str(tmp_path / ".local")),
    ])
    module.FAILURES.clear()
    module.cmd_only_distro(["axross"])
    failures = list(module.FAILURES)
    module.FAILURES.clear()
    assert len(failures) == 2 and "pip-extra" in failures[0] and "user-thing" in failures[1]
    assert "PyQt6" not in " ".join(failures)


def _copy_harness(tmp_path: Path, home: Path, src: Path) -> subprocess.CompletedProcess:
    """The script's own copy step (from ``# The copies go`` / ``tester_copy() {`` of the --test-user
    branch to its closing brace), run with chown and fail stubbed: what it does to the folders."""
    text = (TOOLS / "distro-test.sh").read_text(encoding="utf-8")
    branch = text[text.index('TEST_HOME="$(getent passwd'):]
    start = branch.index("tester_copy() {")
    end = branch.index("\n    }\n", start) + len("\n    }\n")
    setup = branch[branch.index("\n", branch.index("as_tester() {")):start]
    setup = setup[setup.index("    }\n") + len("    }\n"):]  # (after as_tester's body)
    script = (
        "set -eu\n"
        'chown() { :; }\nfail() { echo "FAILED: $*" >&2; exit 1; }\n'
        f'TEST_USER=nobody\nTEST_HOME="{home}"\nexport TMPDIR="{tmp_path / "tmp"}"\n'
        + setup + branch[start:end]
        + f'TEST_SRC="$(tester_copy "{src}")" || fail "copy"\nprintf "%s\\n" "$TEST_SRC"\n'
        + f'TEST_SRC2="$(tester_copy "{src}")" || fail "copy"\nprintf "%s\\n" "$TEST_SRC2"\n'
    )
    (tmp_path / "tmp").mkdir(exist_ok=True)
    harness = tmp_path / "harness.sh"
    harness.write_text(script, encoding="utf-8")
    return subprocess.run(["sh", str(harness)], capture_output=True, text=True, timeout=60)


@pytest.mark.skipif(shutil.which("tar") is None, reason="no tar here")
@pytest.mark.parametrize("layout", ["checkout in the home", "home is /"])
def test_security_test_user_never_deletes_inside_an_existing_accounts_home(tmp_path, layout):
    """--test-user with an existing account copied into "$HOME/<name of the tree>" after an
    rm -rf of it: run from ~/axross as that user (sudo ... --test-user "$USER"), the checkout
    and its .git were deleted; Fedora's nobody has the home /, so "/src" - the documented bind
    mount of the host's checkout - was emptied. The copies now go to a fresh folder of the run."""
    if layout == "checkout in the home":
        home = tmp_path / "home" / "alice"
        src = home / "axross"
    else:  # (the home stands for "/": the tree lies directly in it)
        home = tmp_path / "root"
        src = home / "src"
    (src / ".git").mkdir(parents=True)
    (src / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    (src / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (src / "uncommitted.py").write_text("work = 1\n", encoding="utf-8")
    done = _copy_harness(tmp_path, home, src)
    assert done.returncode == 0, done.stderr
    assert (src / "uncommitted.py").read_text(encoding="utf-8") == "work = 1\n"
    assert (src / ".git" / "HEAD").is_file()
    copies = [Path(line) for line in done.stdout.splitlines()]
    assert len(copies) == 2 and copies[0] != copies[1]
    for copy in copies:
        assert (copy / "uncommitted.py").is_file()
        assert home not in copy.parents and copy != src
