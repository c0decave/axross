"""scripts/export_standalone.py: the Media Player and System Information as
projects of their own - only the modules they run on, every import
rewritten, nothing left that reaches into the rest of axross, and the
exported program starts. The headless MCP server (``mcp`` -> axross-headless-mcp)
keeps its module names, carries nothing of ui/ and no module that imports
PyQt6 when it is imported, and answers over stdio and HTTP.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("export_standalone", ROOT / "scripts" / "export_standalone.py")
EXP = importlib.util.module_from_spec(_spec)
sys.modules["export_standalone"] = EXP
_spec.loader.exec_module(EXP)


@pytest.fixture(scope="module", params=sorted(EXP.APPS))
def exported(request, tmp_path_factory):
    out = tmp_path_factory.mktemp(request.param) / "project"
    EXP.export(request.param, out)
    return request.param, out


def test_happy_the_project_has_its_command_and_only_what_the_tool_needs(exported):
    name, out = exported
    app = EXP.APPS[name]
    ax = out / "src" / app.package / "_ax"
    assert (out / "pyproject.toml").read_text().count(f'{app.dist} = "{app.package}.__main__:main"') == 1
    assert (ax / "resources" / "i18n" / "de.json").is_file()
    files = {p.relative_to(ax).as_posix() for p in ax.rglob("*.py")}
    assert app.start in files
    if name == "mcp":
        # The server's groups need the scripting API and the agent; never the GUI.
        assert not [f for f in files if f.startswith("ui/")]
        assert "main.py" not in files
        # Named in strings only (the backend registry): they came along.
        assert {"core/ssh_client.py", "core/s3_client.py", "core/agent_worker.py"} <= files
        # (287 with Watermark Spy's detectors, Fetch App's and VM access' modules)
        assert len([f for f in files if not f.startswith("resources/")]) < 300
        return
    # axross-amp carries the Bluetooth connector on purpose; nothing else of
    # axross's file manager, scripting or voice comes along with any tool.
    heavy = ["ui/main_window.py", "ui/file_pane.py", "core/scripting.py", "ui/voice.py",
             "core/analysis_worker.py", "core/agent.py"]
    if name != "amp":
        heavy.append("core/bluetooth.py")
    for module in heavy:
        assert module not in files, module
    # (markdown: 64 - its SVGs are drawn through core.svg_gate and core.svg_worker's child; 72 - the
    # editor's highlighting child, core.lex_worker, runs on core.image_worker's pool of children; 80 -
    # 0.17.0's themes, their menu, the settings file, the updater, its Ed25519 and its menu: six more;
    # 84 - the editor's saves in the background, ui.background_task, and the children's secrets out of
    # /proc, core.env_scrub: two more; 87 - its crash.log and the GUI-stall watchdog, core.crash_log
    # and core.gui_watchdog: two more; 88 - core.build_config, a distribution build's update switch)
    assert len(files) < {"amp": 77, "markdown": 100}.get(name, 47), len(files)

def test_happy_the_markdown_export_carries_nothing_of_the_notepad(tmp_path):
    """Open in Notepad is axross's: not its code, texts, log names or logo."""
    out = tmp_path / "project"
    EXP.export("markdown", out)
    found = [p.relative_to(out).as_posix() for p in out.rglob("*")
             if "notepad" in p.name.lower()
             or (p.is_file() and b"notepad" in p.read_bytes().lower().replace(b"spiral_notepad", b""))]  # (an emoji's name)
    assert found == []


def test_happy_no_exported_module_imports_axross_directly(exported):
    name, out = exported
    app = EXP.APPS[name]
    if app.layout == "path":
        pytest.skip("the MCP server keeps its module names (layout 'path')")
    for path in (out / "src").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            module = node.module if isinstance(node, ast.ImportFrom) else None
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [module or ""]
            for n in names:
                assert n.split(".")[0] not in EXP.PACKAGES, f"{path}: {n}"
    probe = out / "src" / app.package / "_ax" / "core" / "multimedia_probe.py"
    if name in ("media-player", "amp"):
        # The probe starts itself as a child: by its new module name.
        assert f'"-m", "{app.package}._ax.core.multimedia_probe"' in probe.read_text()
    else:
        # No sound: nothing of Qt Multimedia comes along (nor gets bundled).
        assert not probe.exists()


def test_happy_the_exported_program_starts_and_ends_cleanly(exported, tmp_path):
    name, out = exported
    app = EXP.APPS[name]
    if app.kind == "mcp":
        # Its own smoke tests: stdio and HTTP with every group, a read_file,
        # the manifest - and PyQt6 never imported.
        result = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                                 str(out / "tests")], cwd=out, capture_output=True, text=True,
                                timeout=600)
        assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-2000:]
        return
    pytest.importorskip("PyQt6.QtWidgets")
    env = dict(os.environ, HOME=str(tmp_path), QT_QPA_PLATFORM="offscreen", AXROSS_SMOKE_MS="1500",
               PYTHONPATH=str(out / "src"))
    # -I keeps the axross checkout off the path: the export must stand alone.
    result = subprocess.run([sys.executable, "-I", "-c",
                             f"import sys; sys.path.insert(0, {str(out / 'src')!r}); "
                             f"from {app.package}.__main__ import main; sys.exit(main())"],
                            env=env, cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr[-2000:]
    assert "Unhandled exception" not in result.stderr


def test_sad_an_unguarded_import_of_a_module_left_behind_stops_the_export():
    text = "def f():\n    from axross_media_player._ax.ui.main_window import MainWindow\n"
    problems = EXP.check_exported("ui/x.py", text, "axross_media_player", {"ui/x.py"})
    assert problems and "not guarded" in problems[0]
    guarded = ("def f():\n    try:\n        from axross_media_player._ax.ui.main_window import M\n"
               "    except ImportError:\n        M = None\n")
    assert EXP.check_exported("ui/x.py", guarded, "axross_media_player", {"ui/x.py"}) == []


def test_sad_an_import_left_unrewritten_stops_the_export():
    problems = EXP.check_exported("ui/x.py", "from core import i18n\n", "p", {"ui/x.py"})
    assert problems and "not rewritten" in problems[0]


def test_edge_imports_are_rewritten_and_a_plain_import_is_refused():
    text = "from core.i18n import tr\n    import ui.themes as T\nfrom ui import title_bar\nimport json\n"
    out = EXP.rewrite_imports(text, "pkg")
    assert "from pkg._ax.core.i18n import tr" in out and "import pkg._ax.ui.themes as T" in out
    assert "from pkg._ax.ui import title_bar" in out and "import json" in out
    with pytest.raises(SystemExit):
        EXP.rewrite_imports("import core.i18n\n", "pkg")


def test_sad_an_unknown_tool_or_a_full_folder_is_refused(tmp_path):
    with pytest.raises(SystemExit):
        EXP.export("nope", tmp_path / "a")
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "x").write_text("")
    with pytest.raises(SystemExit):
        EXP.export("system-info", tmp_path / "b")


# --- the headless MCP server (axross-headless-mcp) ------------------------------------------


def test_happy_the_mcp_package_has_no_qt_and_names_its_registry_entry(tmp_path):
    out = EXP.export("mcp", tmp_path / "mcp")
    pyproject = (out / "pyproject.toml").read_text()
    assert "PyQt6" not in pyproject and "gui-scripts" not in pyproject
    assert '"jsonschema>=4.21"' in pyproject and '"cryptography>=50.0.0"' in pyproject
    # The official MCP registry checks the PyPI description for this line.
    assert (out / "README.md").read_text().startswith(
        "<!-- mcp-name: io.github.c0decave/axross-headless-mcp -->\n")
    main = (out / "src" / "axross_headless_mcp" / "__main__.py").read_text()
    assert "from core.mcp_cli import main as run" in main
    ax = out / "src" / "axross_headless_mcp" / "_ax"
    for path in ax.rglob("*.py"):
        if "resources" in path.relative_to(ax).parts:
            continue  # example scripts and GUI extensions: data, never imported here
        assert EXP.import_time_imports(path.read_text(encoding="utf-8"), ("PyQt6",)) == [], path
    # The real axross package (lazy scripting API), not the tools' stub.
    assert "def __getattr__" in (ax / "axross" / "__init__.py").read_text()
    # The directory listings' files (Glama, Cline, the logo) come with every export,
    # so a re-export never drops them.
    import json
    import struct

    assert json.loads((out / "glama.json").read_text())["maintainers"] == ["c0decave"]
    guide = (out / "llms-install.md").read_text()
    assert "uvx axross-headless-mcp" in guide and "--mcp-root" in guide
    logo = (out / "docs" / "assets" / "logo.png").read_bytes()
    assert logo[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", logo[16:24]) == (400, 400)
    server = json.loads((EXP.ROOT / "server.json").read_text())
    assert server["name"] == "io.github.c0decave/axross-headless-mcp"
    assert server["repository"]["url"] == "https://github.com/c0decave/axross-headless-mcp"


@pytest.mark.parametrize("name", ["markdown", "mcp"])
def test_happy_the_readme_is_a_short_front_page_and_the_full_text_is_beside_it(tmp_path, name):
    """The README (GitHub's front page and PyPI's description): the ten
    punchlines, the contents with the extended README first, screenshots that
    the export carries - by absolute URLs, which PyPI needs - and no wall of
    text; the full text is docs/README-extended.md."""
    import re

    app = EXP.APPS[name]
    out = EXP.export(name, tmp_path / name)
    readme = (out / "README.md").read_text(encoding="utf-8")
    assert len(app.pitch) == 10 and all(line in readme for line in app.pitch)
    assert readme.index(app.pitch[-1]) < readme.index("## Contents")
    if len(app.shots) > 1:  # (the first is the hero, over the punchlines; the others under the contents)
        assert readme.index("## Contents") < readme.index("## Screenshots")
    contents = readme.split("## Contents", 1)[1].split("\n## ", 1)[0]
    first = contents.strip().splitlines()[0]
    assert f"{app.repo}/blob/main/{EXP.EXTENDED}" in first
    raw = f"https://raw.githubusercontent.com/{app.repo.removeprefix('https://github.com/')}/main/"
    images = re.findall(r"!\[[^\]]*\]\(([^)\s]+)\)", readme)
    assert images and all(url.startswith(raw) for url in images)
    for url in images:
        assert (out / url.removeprefix(raw)).is_file(), url
    assert len(readme.splitlines()) <= 100
    extended = (out / EXP.EXTENDED).read_text(encoding="utf-8")
    # (what names the release - its version, its wheel - filled in: release_filled)


    # (the release's own names filled in: its version, its wheel - EXP.release_filled)
    assert EXP.release_filled(app, app.readme) in extended and "](../README.md)" in extended


def test_happy_the_readme_is_title_tagline_hero_punchlines_contents_then_the_other_screenshots(tmp_path):
    """The user's README rule: the title, a one-line tagline, the hero
    screenshot, the ten punchlines, the contents, then the other screenshots;
    the details in docs/README-extended.md, which the contents link - its
    sections too (keys, export, themes, the terminal, security, limits,
    install)."""
    app = EXP.APPS["markdown"]
    out = EXP.export("markdown", tmp_path / "md")
    readme = (out / "README.md").read_text(encoding="utf-8")
    lines = [line for line in readme.splitlines() if line.strip()]
    assert lines[0] == f"# {app.dist}" and lines[1] == f"*{app.tagline}*"
    assert lines[2].startswith("![") and app.shots[0][0] in lines[2]
    assert lines[3:13] == list(app.pitch) and lines[13] == "## Contents"
    assert readme.index("## Contents") < readme.index("## Screenshots") < readme.index(app.shots[1][0])
    extended = (out / EXP.EXTENDED).read_text(encoding="utf-8")
    contents = readme.split("## Contents", 1)[1].split("\n## ", 1)[0]
    for section in ("The window: keys", "Export and print", "Themes", "In the terminal: axross-mdcat",
                    "The security model", "Limits", "Install options"):
        assert f"## {section}\n" in extended and f"[{section}]({app.repo}/blob/main/{EXP.EXTENDED}#" in contents
    assert "Ctrl+F" in extended and "--watch" in extended and "settings.json" in extended


def test_happy_markdown_ships_the_readers_own_tests_their_imports_as_the_codes(tmp_path):
    import re

    app = EXP.APPS["markdown"]
    out = EXP.export("markdown", tmp_path / "md")
    tests = out / "tests"
    assert len(app.tests) >= 20 and all((tests / name).is_file() for name in app.tests)
    assert (tests / "conftest.py").is_file() and (tests / "golden" / "markdown" / "golden.json").is_file()
    for name in app.tests:
        text = (tests / name).read_text(encoding="utf-8")
        assert not re.search(r"^[ \t]*(?:from|import)[ \t]+(?:core|ui)\b", text, re.M), name
    assert "from axross_markdown._ax.core import markdown_doc" in (tests / "test_markdown_reader_bugs19.py").read_text()


def test_sad_a_helper_a_test_imports_from_tests_is_exported_with_it(tmp_path):
    """test_markdown_editor_bugs29.py imports tests/bg_wait.py, which App.tests did not name:
    the exported test failed to import. Every module of tests/ a shipped test imports - in any form, at any
    depth, and the helpers' own imports in turn - comes along; one that is not there stops the export."""
    folder = tmp_path / "tests"
    folder.mkdir()
    (folder / "test_a.py").write_text(
        "from tests import helper_one as H\n"
        "from tests.helper_two import x\n"
        "import tests.helper_three\n"
        "def test_x():\n"
        "    from .helper_four import y\n"
        "    from . import helper_five\n", encoding="utf-8")
    for name in ("helper_one", "helper_two", "helper_four", "helper_five"):
        (folder / f"{name}.py").write_text("", encoding="utf-8")
    (folder / "helper_three.py").write_text("from tests import helper_six\n", encoding="utf-8")
    (folder / "helper_six.py").write_text("import os\nfrom core import x\n", encoding="utf-8")
    app = EXP.App(dist="t", package="t", start="core/x.py", title="t", summary="t", requires=(), lazy=(),
                  tests=("test_a.py",))
    public = lambda rel: True  # noqa: E731
    assert EXP.exported_tests(app, folder, public) == ["test_a.py", "helper_one.py", "helper_two.py",
                                                       "helper_three.py", "helper_four.py", "helper_five.py",
                                                       "helper_six.py"]
    (folder / "helper_six.py").unlink()
    with pytest.raises(EXP.ExportError, match="helper_six.py is not there"):
        EXP.exported_tests(app, folder, public)
    # a helper the public mirror does not publish stops the export (the predicate is asked per file)
    (folder / "helper_six.py").write_text("", encoding="utf-8")
    with pytest.raises(EXP.ExportError, match="tests/helper_three.py is not published"):
        EXP.exported_tests(app, folder, lambda rel: rel != "tests/helper_three.py")
    # the markdown reader's: bugs29's editor test and its helper
    assert "bg_wait.py" in EXP.exported_tests(EXP.APPS["markdown"])


@pytest.mark.skipif(not (ROOT / "scripts" / "export-public.py").is_file(),
                    reason="the public tree has no private files to keep out")
def test_sad_a_test_that_imports_a_helper_the_mirror_keeps_private_stops_the_export(tmp_path):
    """Review of 0.15.189, L1: with the mirror's own rules (export-public.py), a shipped test's import of an
    operator-only file of tests/ (one of MIRROR_EXCLUDE_PREFIXES, a prefix among them) stops the
    export instead of publishing it in a standalone repository the mirror's leak gate never reads."""
    folder = tmp_path / "tests"
    folder.mkdir()
    app = EXP.App(dist="t", package="t", start="core/x.py", title="t", summary="t", requires=(), lazy=(),
                  tests=("test_a.py",))
    EXP.mirror_publishes("tests/bg_wait.py")  # (loads the mirror's rules)
    # (the private files are the mirror's own list: a published file names none of them)
    prefixes = [e[len("tests/"):] for e in EXP._MIRROR_RULES[0].MIRROR_EXCLUDE_PREFIXES if e.startswith("tests/")]
    assert len(prefixes) >= 10
    for prefix in prefixes:
        private = prefix[:-3] if prefix.endswith(".py") else prefix + "x"
        (folder / "test_a.py").write_text(f"from tests.{private} import helper\n", encoding="utf-8")
        (folder / f"{private}.py").write_text("helper = 1\n", encoding="utf-8")
        with pytest.raises(EXP.ExportError, match=f"tests/{private}.py is not published"):
            EXP.exported_tests(app, folder)
        assert not EXP.mirror_publishes(f"tests/{private}.py")
    assert EXP.mirror_publishes("tests/bg_wait.py") and EXP.mirror_publishes("tests/test_markdown_update.py")
    # every file every tool exports today is one the mirror publishes
    for app in EXP.APPS.values():
        assert all(EXP.mirror_publishes(f"tests/{name}") for name in EXP.exported_tests(app))


def test_happy_every_exported_test_s_local_imports_are_in_the_export(tmp_path):
    out = EXP.export("markdown", tmp_path / "md")
    tests = out / "tests"
    assert (tests / "bg_wait.py").is_file()
    for path in tests.glob("*.py"):
        for module in EXP._local_test_imports(path.read_text(encoding="utf-8"), tests):
            assert (tests / module).is_file(), (path.name, module)


def test_sad_the_exported_tests_name_no_axross_module_in_their_strings(tmp_path):
    """Review 19: seven shipped tests ran axross's modules in a child or patched them by name
    ("import core.markdown_cli as C", "from ui.markdown_app import main", "import ui",
    monkeypatch.setattr("core.x.f")) - the export has none of them: they failed in a fresh venv."""
    import io
    import re
    import tokenize

    out = EXP.export("markdown", tmp_path / "md")
    pattern = re.compile(r"(?:^[\"']|\\n|[;\s\"'(])(?:from (?:core|ui)[. ]|(?<!_ax )import (?:core|ui)\b)|^[\"'](?:core|ui)\.\w")
    for name in EXP.APPS["markdown"].tests:
        text = (out / "tests" / name).read_text(encoding="utf-8")
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.STRING and not token.string.startswith(('"""', "'''")):
                assert not pattern.search(token.string), (name, token.start, token.string[:120])
    assert EXP.rewrite_string_imports('c = "import core.qt_exit\\nprint(core.qt_exit.x)"', "P") == \
        'c = "import P._ax.core.qt_exit; from P._ax import core\\nprint(core.qt_exit.x)"'
    assert EXP.rewrite_string_imports('f("import ui", "core.a.b", "from ui import v")', "P") == \
        'f("from P._ax import ui", "P._ax.core.a.b", "from P._ax.ui import v")'
    assert EXP.rewrite_string_imports('"""from core we import ui things"""', "P") == \
        '"""from core we import ui things"""'


def test_sad_the_release_svg_check_runs_against_the_exported_package(tmp_path):
    """packaging/svg_check.py imported core.svg_worker - there is no such module in the export."""
    import subprocess

    out = EXP.export("markdown", tmp_path / "md")
    check = out / "packaging" / "svg_check.py"
    assert "axross_markdown._ax.core.svg_worker" in check.read_text(encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env.update(PYTHONPATH=str(out / "src"), QT_QPA_PLATFORM="offscreen")
    result = subprocess.run([sys.executable, str(check)], cwd=tmp_path, env=env, capture_output=True, text=True,
                            timeout=120)
    assert result.returncode == 0 and "svg drawn" in result.stdout, result.stderr[-2000:]


def test_happy_the_readme_screenshots_are_made_by_a_script_and_show_the_programs_window(tmp_path):
    """Review 19: the README's screenshots were older than the Open… and View buttons, and nothing
    made them. scripts/markdown_screenshots.py makes them offscreen, in the program's own windows."""
    pytest.importorskip("PyQt6.QtWidgets")
    import subprocess

    script = EXP.ROOT / "scripts" / "markdown_screenshots.py"
    result = subprocess.run([sys.executable, str(script), str(tmp_path)], capture_output=True, text=True,
                            timeout=300, env={**os.environ, "QT_QPA_PLATFORM": "offscreen"})
    assert result.returncode == 0, result.stderr[-2000:]
    from PyQt6.QtGui import QImage

    shots = EXP.ROOT / "scripts" / "standalone_repo" / "axross-markdown" / "docs" / "screenshots"
    for name in ("viewer-light.png", "viewer-dark.png", "viewer-math.png"):
        made, shipped = QImage(str(tmp_path / name)), QImage(str(shots / name))
        assert not made.isNull() and made.size() == shipped.size(), name
    light = QImage(str(tmp_path / "viewer-light.png"))
    dark = QImage(str(tmp_path / "viewer-dark.png"))
    assert light.pixelColor(600, 400).lightness() > 200 and dark.pixelColor(300, 300).lightness() < 80


def test_sad_the_windows_program_opens_no_console_window_and_mdcat_is_one_of_its_own():
    """Review 19: console=True opened a console window beside the viewer on Windows. The window program
    is windowed there, the terminal view a console program of its own (axross-mdcat.exe)."""
    packaging = EXP.ROOT / "scripts" / "standalone_repo" / "axross-markdown" / "packaging"
    spec = (packaging / "axross-markdown.spec").read_text(encoding="utf-8")
    assert "console=not WINDOWS" in spec and 'name="axross-mdcat"' in spec and "entry_mdcat.py" in spec
    assert "from axross_markdown._ax.core.markdown_cli import main" in (packaging / "entry_mdcat.py").read_text()
    workflow = (EXP.ROOT / "scripts" / "standalone_repo" / "axross-markdown" / ".github" / "workflows"
                / "release.yml").read_text(encoding="utf-8")
    assert 'cp build/dist/axross-mdcat.exe "release/axross-mdcat-' in workflow
    assert "axross-mdcat.exe wrote no heading" in workflow


def test_sad_the_windowed_program_writes_to_the_console_it_was_started_from(monkeypatch):
    import types

    path = EXP.ROOT / "scripts" / "standalone_repo" / "axross-markdown" / "packaging" / "entry.py"
    entry = types.ModuleType("ax_md_entry")  # (read, not imported: no __pycache__ in the repo's files)
    exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), entry.__dict__)

    class Kernel:
        def __init__(self, handle=0, console=True):
            self.handle, self.console, self.attached = handle, console, False

        def GetStdHandle(self, which):  # noqa: N802 - Windows' name
            return self.handle

        def AttachConsole(self, pid):  # noqa: N802
            self.attached = pid == -1 and self.console
            return self.attached

    opened = []
    monkeypatch.setattr(entry, "open", lambda name, *a, **kw: opened.append(name) or object(), raising=False)
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    monkeypatch.setattr(sys, "stdin", None)
    assert not entry.attach_console(["x", "README.md"], "win32", Kernel())  # (the window: no console)
    assert not entry.attach_console(["x", "--term", "a.md"], "linux", Kernel())
    kernel = Kernel()
    assert entry.attach_console(["x", "--term", "a.md"], "win32", kernel) and kernel.attached
    assert opened == ["CONOUT$", "CONOUT$"]
    monkeypatch.setattr(sys, "stdout", None)
    kernel = Kernel()
    assert not entry.attach_console(["x", "--svg-worker", "1"], "win32", kernel) and not kernel.attached
    monkeypatch.setattr(entry, "_handed_on", lambda k, which, mode: f"handed {which}")
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stdin", None)
    assert entry.attach_console(["x", "--svg-worker", "1"], "win32", Kernel())
    assert sys.stdout == "handed -11" and sys.stdin == "handed -10"


def test_sad_the_release_smoke_test_checks_every_child_and_coloured_code(tmp_path):
    """Review 20 (M4): the release checked only --svg-worker. It checks --lex-worker (a YAML and a
    Python block, their colours) and --image-worker (a PNG) inside the binary, and that the terminal
    view - axross-mdcat.exe on Windows - colours a YAML block through its own lexing child."""
    import subprocess

    workflow = (EXP.ROOT / "scripts" / "standalone_repo" / "axross-markdown" / ".github" / "workflows"
                / "release.yml").read_text(encoding="utf-8")
    smoke = workflow.split("- name: Smoke tests", 1)[1].split("\n    - name:", 1)[0]
    assert 'AXROSS_BUNDLE_SMOKE=1 "$bin" --script packaging/children_check.py' in smoke
    assert '"release/axross-mdcat-${{ matrix.suffix }}" --no-pager --color truecolor yaml.md' in smoke
    assert '"$bin" --term --no-pager --color truecolor yaml.md' in smoke and "YAML not coloured" in smoke
    out = EXP.export("markdown", tmp_path / "md")
    check = out / "packaging" / "children_check.py"
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env.update(PYTHONPATH=str(out / "src"), QT_QPA_PLATFORM="offscreen")
    result = subprocess.run([sys.executable, str(check)], cwd=tmp_path, env=env, capture_output=True, text=True,
                            timeout=180)
    assert result.returncode == 0 and "children checked" in result.stdout, result.stderr[-2000:]


def test_sad_the_extended_readme_says_one_thing_and_lists_what_it_holds(tmp_path):
    """Review 20 (L4): the extended README said both that the theme is kept in axross-markdown's own
    settings and that its settings are axross's; it repeated the README's Install, Tests and Licence,
    none of them in its contents; its Limits left out the guards; "a remote image is a box naming its
    address" - the window shows its alt text."""
    import re

    out = EXP.export("markdown", tmp_path / "md")
    extended = (out / EXP.EXTENDED).read_text(encoding="utf-8")
    assert "so both share the language, the theme" not in extended
    assert "~/.config/axross-markdown/settings.json" in extended.split("## Where it comes from", 1)[1]
    for repeated in ("## Install and run", "## Tests", "## Licence"):
        assert repeated not in extended, repeated
    headings = re.findall(r"^## (.+)$", extended, re.M)
    contents = extended.split("## The window: keys", 1)[0]
    for heading in headings:
        assert f"]({EXP._anchor(heading)})" in contents, heading
    limits = extended.split("## Limits", 1)[1].split("\n## ", 1)[0]
    assert "100,000" in limits and "2,000 characters" in limits
    assert "a remote image is a box with its alt text" in extended


def test_sad_a_readme_without_ten_one_line_punchlines_stops_the_export():
    import dataclasses

    app = dataclasses.replace(EXP.APPS["markdown"], pitch=EXP.APPS["markdown"].pitch[:9])
    with pytest.raises(EXP.ExportError, match="ten one-line punchlines"):
        EXP.short_readme(app)


def test_happy_the_mcp_extras_mirror_axross():
    extras = dict(EXP.project_extras(EXP.APPS["mcp"]))
    known = EXP.axross_extras()
    assert extras["smb"] == tuple(known["smb"]) and extras["images"] == ("Pillow>=13.0.0",)
    # "all" leaves out what axross's own "all" leaves out.
    assert "impacket>=0.11" not in extras["all"] and "Pillow>=13.0.0" in extras["all"]
    assert set(extras["all"]) - {"Pillow>=13.0.0"} <= set(known["all"])


def test_sad_a_qt_import_at_import_time_stops_the_export():
    text = "from PyQt6.QtCore import QObject\n\nclass W(QObject):\n    pass\n"
    problems = EXP.check_exported("core/x.py", text, "p", {"core/x.py"}, rewritten=False,
                                  forbid=("PyQt6",))
    assert problems and "imports PyQt6.QtCore when it is imported" in problems[0]


def test_edge_guarded_lazy_and_type_checking_qt_imports_are_allowed():
    text = ("from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n    from PyQt6.QtCore import QObject\n"
            "try:\n    from PyQt6 import sip\nexcept ImportError:\n    sip = None\n"
            "def f():\n    from PyQt6.QtGui import QImage\n    return QImage\n")
    assert EXP.import_time_imports(text, ("PyQt6",)) == []
    assert EXP.check_exported("core/x.py", text, "p", {"core/x.py"}, rewritten=False,
                              forbid=("PyQt6",)) == []


def test_happy_markdown_ships_its_reviewed_lock_and_runs_the_gate_on_it(tmp_path):
    """axross locks axross-markdown's dependencies (one of the supply-chain
    gate's locks); the export carries that lock, installs from it by hash in
    its CI and runs axross's gate on it there."""
    import tomllib

    out = EXP.export("markdown", tmp_path / "md")
    lock = (out / "requirements.lock.txt").read_text()
    assert lock == EXP.lock_path("markdown").read_text()
    pins = {line.split("==")[0] for line in lock.splitlines() if "==" in line and not line.startswith("#")}
    assert {"pyqt6", "markdown-it-py", "mdit-py-plugins", "pygments", "pillow", "linkify-it-py"} <= pins
    config = tomllib.loads((out / "supply-chain-gate.toml").read_text())
    assert config["locks"] == ["requirements.lock.txt", "packaging/requirements-pyinstaller.txt"]
    assert config["baseline_dir"] == ".axross/security/supply_chain_baseline"
    workflow = (out / ".github" / "workflows" / "tests.yml").read_text()
    assert "--require-hashes --only-binary=:all: -r requirements.lock.txt" in workflow and "--no-deps ." in workflow
    # (the build backend from the lock as well: nothing unpinned fetched for the build)
    assert "--no-build-isolation --no-deps ." in workflow and "setuptools" in pins
    # (a failure's pytest summary as annotations, readable through the API - v0.16.7's ci / test)
    # (0.17.1: the blocking job leaves the timing tests to the job timing - test_sad_the_timing_tests_...)
    assert "-rfE -m \"not timing\" tests 2>&1 | tee \"$RUNNER_TEMP/tests.log\"" in workflow \
        and "set -o pipefail" in workflow
    assert "if: failure()\n        run: python packaging/ci_log_tail.py \"$RUNNER_TEMP/tests.log\" tests 150" \
        in workflow and (out / "packaging" / "ci_log_tail.py").is_file()
    assert "supply_chain_gate.py --config supply-chain-gate.toml check" in workflow
    assert "--scan-python" in workflow and "verify-env" in workflow
    assert "requirements.lock.txt" in (out / "README.md").read_text()


def test_sad_the_markdown_release_builds_its_sdist_and_wheel_with_hashed_tools_only(tmp_path):
    """0.16.8's release ran "pip install build twine" and an isolated "python -m build": build, twine and the
    backend (setuptools>=77) came from PyPI unpinned and unhashed, past the lock and the gate. Now build and
    twine come from packaging/requirements-build.txt (every pin hashed, written by lock_standalone_deps.sh),
    and the build is --no-isolation: setuptools from requirements.lock.txt."""
    import re

    text = (STANDALONE_REPO / "axross-markdown" / ".github" / "workflows" / "release.yml").read_text()
    step = next(step for step in _workflow("axross-markdown")["jobs"]["python"]["steps"]
                if step.get("name") == "sdist and wheel")["run"]
    assert "pip install --require-hashes --only-binary=:all: -r packaging/requirements-build.txt" in step
    assert "python -m build --no-isolation --outdir release/" in step
    assert "pip install build" not in text and not re.search(r"python -m build(?! --no-isolation)", text)
    lock = (STANDALONE_REPO / "axross-markdown" / "packaging" / "requirements-build.txt").read_text()
    pins = re.findall(r"^([a-z0-9-]+)==\S+((?:\s*;[^\\\n]*)?) \\\n((?:    --hash=sha256:[0-9a-f]{64}(?: \\)?\n)+)",
                      lock, re.MULTILINE)
    names = {name for name, _marker, _hashes in pins}
    assert {"build", "twine", "pyproject-hooks", "packaging"} <= names
    assert len(pins) == len(re.findall(r"^[a-z0-9-]+==", lock, re.MULTILINE))  # (every pin with its hashes)
    build = re.search(r"^build==\S+", lock, re.MULTILINE).group(0)
    assert re.search(rf"^{re.escape(build)} ", (EXP.ROOT / "build" / "requirements-dist-tools.txt").read_text(),
                     re.MULTILINE)  # (axross's reviewed build)
    script = (EXP.ROOT / "scripts" / "lock_standalone_deps.sh").read_text()
    assert "packaging/requirements-build.txt" in script and "--generate-hashes" in script
    out = EXP.export("markdown", tmp_path / "md")
    assert (out / "packaging" / "requirements-build.txt").read_text() == lock
    workflow = (out / ".github" / "workflows" / "tests.yml").read_text()
    assert "pip install --require-hashes --only-binary=:all: -r packaging/requirements-build.txt && " \
           "python -m build --no-isolation" \
        in workflow and "pip install build" not in workflow


def test_sad_the_markdown_release_and_ci_install_pytest_hashed_and_build_before_it(tmp_path):
    """0.16.9's release ran "pip install pytest" (no version, no hash) in the job and interpreter that then
    built the sdist and wheel with --no-isolation - pytest, pluggy and iniconfig unverified from PyPI in the
    build environment (review 23's N10); the exported tests.yml likewise. pytest and its dependencies come
    from packaging/requirements-test.txt now (every pin hashed, written by lock_standalone_deps.sh), and the
    release builds the sdist and wheel before any test tool is installed."""
    import re

    text = (STANDALONE_REPO / "axross-markdown" / ".github" / "workflows" / "release.yml").read_text()
    assert not re.search(r"pip install (?:[^\n]* )?pytest\b", text), "pytest unpinned in release.yml"
    steps = _workflow("axross-markdown")["jobs"]["python"]["steps"]
    names = [step.get("name") for step in steps]
    build, tests = names.index("sdist and wheel"), names.index("Tests of the built wheel against the locked dependencies")
    assert build < tests  # (built first: nothing of the tests' tools in its environment)
    assert "pip install --require-hashes --only-binary=:all: -r packaging/requirements-test.txt" in steps[tests]["run"]
    assert "pip install --require-hashes --only-binary=:all: -r requirements.lock.txt" in steps[build]["run"]
    lock = (STANDALONE_REPO / "axross-markdown" / "packaging" / "requirements-test.txt").read_text()
    pins = re.findall(r"^([a-z0-9-]+)==\S+((?:\s*;[^\\\n]*)?) \\\n((?:    --hash=sha256:[0-9a-f]{64}(?: \\)?\n)+)",
                      lock, re.MULTILINE)
    assert {"pytest", "pluggy", "iniconfig", "packaging"} <= {name for name, _m, _h in pins}
    assert len(pins) == len(re.findall(r"^[a-z0-9-]+==", lock, re.MULTILINE))  # (every pin with its hashes)
    runtime = (EXP.ROOT / "build" / "requirements-standalone-markdown.txt").read_text()
    for name, version in re.findall(r"^([a-z0-9-]+)==(\S+)", lock, re.MULTILINE):  # (the program's own kept)
        found = re.search(rf"^{re.escape(name)}==(\S+)", runtime, re.MULTILINE)
        assert found is None or found.group(1) == version, (name, version)
    script = (EXP.ROOT / "scripts" / "lock_standalone_deps.sh").read_text()
    assert "packaging/requirements-test.txt" in script or "requirements-test.txt" in script
    out = EXP.export("markdown", tmp_path / "md")
    assert (out / "packaging" / "requirements-test.txt").read_text() == lock
    workflow = (out / ".github" / "workflows" / "tests.yml").read_text()
    assert "pip install --require-hashes --only-binary=:all: -r packaging/requirements-test.txt" in workflow
    assert not re.search(r"pip install (?:[^\n]* )?pytest\b", workflow), "pytest unpinned in tests.yml"
    assert (out / "tests" / "markdown_heartbeat.py").is_file()  # (the stress tests' heartbeat goes with them)


def test_sad_the_markdown_program_does_not_count_backends_at_every_start(tmp_path):
    """"Backend registry initialized: 40 backends" on stderr at every start of a Markdown viewer: said at
    DEBUG in the export (axross's own log keeps it)."""
    out = EXP.export("markdown", tmp_path / "md")
    registry = (out / "src" / "axross_markdown" / "_ax" / "core" / "backend_registry.py").read_text()
    assert 'log.debug("Backend registry initialized: %d backends"' in registry
    assert 'log.info("Backend registry initialized' not in registry
    assert 'log.info("Backend registry initialized: %d backends"' in \
        (EXP.ROOT / "core" / "backend_registry.py").read_text()


def test_sad_a_lock_made_for_other_requirements_stops_the_export(tmp_path, monkeypatch):
    stale = tmp_path / "requirements-standalone-markdown.txt"
    stale.write_text("# input sha256 " + "0" * 64 + " - stale\n")
    monkeypatch.setattr(EXP, "lock_path", lambda name: stale)
    with pytest.raises(EXP.ExportError, match="lock_standalone_deps.sh markdown"):
        EXP.export("markdown", tmp_path / "md")


def test_happy_tools_without_a_lock_export_as_before(tmp_path):
    out = EXP.export("system-info", tmp_path / "si")
    assert not (out / "requirements.lock.txt").exists()
    assert "supply-chain" not in (out / ".github" / "workflows" / "tests.yml").read_text()


# -- the spin-off repositories' GitHub releases (scripts/standalone_repo/) ------------------

STANDALONE_REPO = EXP.ROOT / "scripts" / "standalone_repo"
_SHA_PIN = __import__("re").compile(r"uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d")


def _workflow(name: str) -> dict:
    yaml = pytest.importorskip("yaml")
    return yaml.safe_load((STANDALONE_REPO / name / ".github" / "workflows" / "release.yml")
                          .read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", ["axross-markdown", "axross-headless-mcp"])
def test_happy_the_release_workflow_pins_every_action_and_writes_only_in_its_release_job(name):
    text = (STANDALONE_REPO / name / ".github" / "workflows" / "release.yml").read_text()
    uses = [line.strip() for line in text.splitlines() if "uses:" in line and "uses: ./.github/" not in line]
    assert uses and all(_SHA_PIN.search(line) for line in uses), uses
    workflow = _workflow(name)
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow[True]["push"]["tags"] == ["v*.*.*"]  # YAML's "on" reads as True
    writers = [job for job, spec in workflow["jobs"].items() if spec.get("permissions")]
    assert writers == ["release"]
    # (axross-markdown: id-token and attestations as well - the build provenance of its assets)
    attest = {"id-token": "write", "attestations": "write"} if name == "axross-markdown" else {}
    assert workflow["jobs"]["release"]["permissions"] == {"contents": "write", **attest}
    assert "gh release create" in text and "SHA256SUMS" in text and "${{ github.token }}" in text


def test_sad_the_markdown_release_builds_nothing_before_the_gate_and_the_tests(tmp_path):
    """The release built and published without waiting for the supply-chain gate, which ran in tests.yml
    only; and the gate took axross's default branch - at v0.16.6 an older release with an older baseline,
    so the gate failed. The release calls tests.yml (workflow_call) and every job needs it; in tests.yml
    the tests need the gate, and the gate's axross is pinned to a commit (v0.15.180's)."""
    import re

    yaml = pytest.importorskip("yaml")
    jobs = _workflow("axross-markdown")["jobs"]
    assert jobs["ci"] == {"uses": "./.github/workflows/tests.yml", "with": {"blocking_only": True}}

    def needs(job: str) -> set:
        direct = jobs[job].get("needs", [])
        direct = [direct] if isinstance(direct, str) else direct
        return set(direct).union(*(needs(other) for other in direct))

    for job in jobs:
        if job != "ci":
            assert "ci" in needs(job), job
    out = EXP.export("markdown", tmp_path / "md")
    tests = yaml.safe_load((out / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8"))
    assert "workflow_call" in tests[True]
    assert tests["jobs"]["test"]["needs"] == "supply-chain"
    gate = [step for step in tests["jobs"]["supply-chain"]["steps"]
            if step.get("with", {}).get("repository") == "c0decave/axross"]
    assert len(gate) == 1 and gate[0]["with"]["ref"] == EXP.GATE_AXROSS_COMMIT
    assert re.fullmatch(r"[0-9a-f]{40}", EXP.GATE_AXROSS_COMMIT)
    assert EXP.GATE_AXROSS_COMMIT.startswith("37373f7f")  # (axross v0.15.180)


@pytest.mark.parametrize("name, app", [("axross-markdown", "markdown"),
                                       ("axross-headless-mcp", "mcp")])
def test_happy_the_changelog_has_the_exported_version(name, app):
    version = EXP.APPS[app].version or EXP._version()
    text = (STANDALONE_REPO / name / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"\n## {version} - " in text


def test_happy_both_release_notes_scripts_are_one():
    a = (STANDALONE_REPO / "axross-markdown" / "packaging" / "release_notes.py").read_bytes()
    b = (STANDALONE_REPO / "axross-headless-mcp" / "packaging" / "release_notes.py").read_bytes()
    assert a == b


def test_happy_the_markdown_binaries_follow_axross_s_build():
    """The same Qt plugin drops, the same hashed PyInstaller, the same pinned
    appimagetool and runtime as axross's own binaries."""
    import re

    def constants(path: Path) -> dict:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        return {node.targets[0].id: ast.literal_eval(node.value) for node in tree.body
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id in ("DROPPED", "DROPPED_FOLDERS")}

    packaging = STANDALONE_REPO / "axross-markdown" / "packaging"
    scope = constants(packaging / "axross-markdown.spec")
    bundle_options = constants(EXP.ROOT / "scripts" / "bundle_options.py")
    assert scope == bundle_options and set(scope) == {"DROPPED", "DROPPED_FOLDERS"}
    assert (packaging / "fetch_appimagetool.sh").read_bytes() == \
        (EXP.ROOT / "scripts" / "fetch_appimagetool.sh").read_bytes()
    pins = (packaging / "requirements-pyinstaller.txt").read_text(encoding="utf-8")
    locks = ((EXP.ROOT / "build" / "requirements-bundle.txt").read_text(encoding="utf-8")
             + (EXP.ROOT / "build" / "requirements-bootstrap.txt").read_text(encoding="utf-8"))
    for pin in re.findall(r"^([a-z0-9-]+==[^ ;]+)", pins, re.MULTILINE):
        assert re.search(rf"^{re.escape(pin)}\b", locks, re.MULTILINE), pin
    for digest in re.findall(r"sha256:([0-9a-f]{64})", pins):
        assert digest in locks
    workflow = _workflow("axross-markdown")
    oses = [entry["os"] for entry in workflow["jobs"]["binaries"]["strategy"]["matrix"]["include"]]
    assert oses == ["ubuntu-22.04", "macos-latest", "windows-latest"]
    text = (STANDALONE_REPO / "axross-markdown" / ".github" / "workflows" / "release.yml").read_text()
    for needle in ("--version", "--html smoke.md", "--term --no-pager", "AXROSS_SMOKE_MS",
                   "packaging/build_appimage.sh", "packaging/build_macos_dmg.sh",
                   "--require-hashes --only-binary=:all: -r requirements.lock.txt -r packaging/requirements-pyinstaller.txt"):
        assert needle in text, needle


def test_happy_the_repo_files_hold_no_invisible_characters():
    """The push check flags invisible Unicode (format characters, odd spaces)."""
    import unicodedata

    for path in STANDALONE_REPO.rglob("*"):
        if not path.is_file() or path.suffix in (".png",):
            continue
        text = path.read_text(encoding="utf-8")
        odd = {c for c in text if c not in "\n\t" and (unicodedata.category(c) in ("Cf", "Zl", "Zp")
               or (unicodedata.category(c) == "Zs" and c != " ") or unicodedata.category(c) == "Cc")}
        assert not odd, (path, sorted(map(hex, map(ord, odd))))


@pytest.mark.parametrize("app, files", [
    ("markdown", ("CHANGELOG.md", ".github/workflows/release.yml", ".github/workflows/tests.yml",
                  "packaging/axross-markdown.spec", "packaging/build_appimage.sh",
                  "packaging/build_macos_dmg.sh", "packaging/release_notes.py",
                  "packaging/icons/axross-logo-512.png")),
    ("mcp", ("CHANGELOG.md", ".github/workflows/release.yml", ".github/workflows/tests.yml",
             "packaging/release_notes.py", "glama.json")),
])
def test_happy_an_export_carries_its_release_files(tmp_path, app, files):
    out = EXP.export(app, tmp_path / app)
    for name in files:
        assert (out / name).is_file(), name


@pytest.mark.parametrize("name", ["axross-markdown", "axross-headless-mcp"])
def test_happy_every_job_shows_the_end_of_its_log_on_failure(name):
    """The log storage may be out of reach (a sandboxed maintainer): every
    job tees its heavy steps and turns the last lines into annotations."""
    workflow = _workflow(name)
    for job, spec in workflow["jobs"].items():
        if "uses" in spec:  # (a reusable workflow called - tests.yml: its jobs are its own)
            continue
        tails = [s for s in spec["steps"] if "ci_log_tail.py" in s.get("run", "")]
        assert len(tails) == 1 and tails[0]["if"] == "failure()", job
        assert any('tee -a "$RUNNER_TEMP/job.log"' in s.get("run", "") for s in spec["steps"]), job
    text = (STANDALONE_REPO / name / ".github" / "workflows" / "release.yml").read_text()
    # pytest's own dependencies: never installed with --no-deps (v0.16.0's first run)
    assert not __import__("re").search(r"--no-deps[^\n]*pytest", text)


def test_happy_ci_log_tail_escapes_and_splits(tmp_path):
    a = (STANDALONE_REPO / "axross-markdown" / "packaging" / "ci_log_tail.py").read_bytes()
    assert a == (STANDALONE_REPO / "axross-headless-mcp" / "packaging" / "ci_log_tail.py").read_bytes()
    log = tmp_path / "job.log"
    log.write_text("".join(f"line {i}: 100% done, ok\r\n" for i in range(70)))
    out = subprocess.run([sys.executable, "-I", str(STANDALONE_REPO / "axross-markdown" / "packaging"
                                                     / "ci_log_tail.py"), str(log), "a: b, c"],
                         capture_output=True, text=True, check=True).stdout.splitlines()
    assert len(out) == 3 and all(line.startswith("::error title=a%3A b%2C c (") for line in out)
    assert "line 10:" in out[0] and "line 69:" in out[2] and "line 9:" not in "".join(out)
    assert "100%25 done" in out[0] and "\r" not in "".join(out) and "%0A" in out[0]
    more = subprocess.run([sys.executable, "-I", str(STANDALONE_REPO / "axross-markdown" / "packaging"
                                                      / "ci_log_tail.py"), str(log), "t", "45"],
                          capture_output=True, text=True, check=True).stdout.splitlines()
    assert len(more) == 3 and "line 25:" in more[0] and "line 24:" not in "".join(more)
    missing = subprocess.run([sys.executable, "-I", str(STANDALONE_REPO / "axross-markdown" /
                                                        "packaging" / "ci_log_tail.py"),
                              str(tmp_path / "none")], capture_output=True, text=True)
    assert missing.returncode == 0 and missing.stdout.startswith("::error title=")


def test_happy_the_appimage_script_works_with_relative_paths():
    """v0.16.0's first run: the image was read back from another folder
    through a relative path (exit 127)."""
    text = (STANDALONE_REPO / "axross-markdown" / "packaging" / "build_appimage.sh").read_text()
    assert 'OUT="$(cd "$(dirname -- "$OUT")" && pwd)/$(basename -- "$OUT")"' in text
    assert 'ELF="$(cd "$(dirname -- "$ELF")" && pwd)/$(basename -- "$ELF")"' in text
    assert text.index('OUT="$(cd') < text.index('(cd "$WORK/check" && "$OUT" --appimage-extract')


# -- the licences of axross-markdown's one-file programs (review 25's P1) -------------------------------------

_LICENCES_SPEC = importlib.util.spec_from_file_location("standalone_licences",
                                                        ROOT / "scripts" / "standalone_licences.py")
LIC = importlib.util.module_from_spec(_LICENCES_SPEC)
_LICENCES_SPEC.loader.exec_module(LIC)


def _lock_pins() -> dict[str, str]:
    return {pin: version for pin, version, _h in LIC.pins(EXP.lock_path("markdown").read_text())}


def test_sad_the_markdown_export_writes_the_licences_its_binaries_need(tmp_path):
    """0.16.11's one-file programs carried PyQt6 (GPL-3.0) and Qt (LGPL-3.0) - and markdown-it-py, Pygments,
    Pillow, ... - but not one licence text; the README said Apache-2.0 only, axross's NOTICE and
    THIRD_PARTY_LICENSES.md stayed behind. The export writes THIRD_PARTY_LICENSES.txt (every package of the
    lock the programs carry, with its licence text, the GPL-3.0 and LGPL-3.0 among them; the programs a GPL-3.0
    combined work; where the source code is, PyQt6's and Qt's of the very versions) and a NOTICE - at the
    root and in the package (package data: the program and the binaries carry it)."""
    out = EXP.export("markdown", tmp_path / "md")
    text = (out / EXP.LICENCES).read_text(encoding="utf-8")
    assert (out / "src" / "axross_markdown" / EXP.LICENCES).read_text(encoding="utf-8") == text
    assert "GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007" in text
    assert "GNU LESSER GENERAL PUBLIC LICENSE" in text and "Version 3, 29 June 2007" in text
    assert "Apache License\n                           Version 2.0, January 2004" in text  # (its own, LICENSE)
    flat = " ".join(text.split())
    assert "each such program is a combined work and is distributed under the terms of the GPL-3.0" in flat
    pins = _lock_pins()
    pyqt, qt = pins["pyqt6"], pins["pyqt6-qt6"]
    minor = ".".join(qt.split(".")[:2])
    assert f"https://pypi.org/project/PyQt6/{pyqt}/#files" in flat
    assert f"https://download.qt.io/official_releases/qt/{minor}/{qt}/src/" in flat
    assert f"{EXP.APPS['markdown'].repo} (git tag v{EXP.APPS['markdown'].version})" in flat
    listed = text.split("What the programs contain")[1].split("Licence texts")[0]
    for pin, version in pins.items():
        if pin in LIC.BUILD_ONLY:  # (setuptools builds the sdist and wheel: not in the programs)
            assert pin not in listed.lower(), pin
            continue
        assert re.search(rf"^{re.escape(pin)} {re.escape(version)} ", listed.lower().replace("_", "-"), re.M), pin
        assert re.search(rf"^\S+ {re.escape(version)}: ", text, re.M), (pin, "no licence text")
    notice = (out / "NOTICE").read_text(encoding="utf-8")
    assert "Copyright 2026 Marco Lux" in notice and "GPL-3.0" in notice and EXP.LICENCES in notice
    assert notice.strip() in text  # (the NOTICE at the end of the licences as well)
    pyproject = (out / "pyproject.toml").read_text()
    assert 'license-files = ["LICENSE", "NOTICE"]' in pyproject
    assert f'"*" = ["*.json", "{EXP.LICENCES}"]' in pyproject
    readme = (out / "README.md").read_text()
    licence = readme.split("## Licence")[1]
    assert "**GPL-3.0**" in licence and EXP.LICENCES in licence and "Help → About" in licence
    # (the other tools carry no PyQt6 binaries of their own: nothing new there)
    assert not EXP.APPS["media-player"].third_party and not EXP.APPS["mcp"].third_party


def test_sad_a_lock_pin_without_its_licence_texts_stops_the_export():
    """A new pin (scripts/lock_standalone_deps.sh) without the texts of its version: the export stops, saying
    to take them (scripts/standalone_licences.py markdown --refresh) - the binaries never go out with the
    texts of another version."""
    lock = EXP.lock_path("markdown").read_text()
    pyqt = _lock_pins()["pyqt6"]
    with pytest.raises(LIC.LicenceError, match="standalone_licences.py markdown --refresh"):
        LIC.bundled("markdown", lock.replace(f"pyqt6=={pyqt} ", "pyqt6==6.99.0 "))
    packages = {p["pin"]: p for p in LIC.bundled("markdown", lock)}
    assert set(packages) == set(_lock_pins()) - LIC.BUILD_ONLY
    assert all(p["texts"] for p in packages.values())


def test_sad_the_markdown_binaries_carry_the_licences_or_are_not_built():
    """packaging/axross-markdown.spec: THIRD_PARTY_LICENSES.txt (package data of axross_markdown) in the
    window program and in axross-mdcat.exe, the interpreter's LICENSE.txt beside it - the build stops when
    either is missing."""
    import ast

    text = (STANDALONE_REPO / "axross-markdown" / "packaging" / "axross-markdown.spec").read_text()
    assert text.count('datas=with_licences(collect_data_files("axross_markdown")),') == 2
    assert "datas=collect_data_files(" not in text
    tree = ast.parse(text)
    keep = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "with_licences"
            or isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "LICENCES" for t in node.targets)]
    space = {"os": os, "sys": sys}
    exec(compile(ast.Module(body=keep, type_ignores=[]), "spec", "exec"), space)  # noqa: S102 - the spec's own code
    assert space["LICENCES"] == EXP.LICENCES
    with pytest.raises(SystemExit, match="THIRD_PARTY_LICENSES.txt"):
        space["with_licences"]([("/x/axross_markdown/_ax/resources/i18n/de.json", "axross_markdown/_ax/resources/i18n")])
    datas = [(f"/site/axross_markdown/{EXP.LICENCES}", "axross_markdown")]
    found = space["with_licences"](datas)
    assert found[0] == datas[0] and found[1][1] == "licenses/python" and found[1][0].endswith("LICENSE.txt")


def test_sad_the_markdown_release_puts_the_licences_beside_the_binaries(tmp_path):
    """The release page carried the binaries without a word of their licence: LICENSE, NOTICE and
    THIRD_PARTY_LICENSES.txt go up with them (and into SHA256SUMS), and each binary is checked to carry its
    licences (packaging/licences_check.py, inside it) - the check passes against the export's package."""
    steps = _workflow("axross-markdown")["jobs"]["release"]["steps"]
    run = next(step["run"] for step in steps if step.get("name") == "SHA256SUMS and the notes")
    copy = "cp LICENSE NOTICE THIRD_PARTY_LICENSES.txt assets/"
    assert copy in run and run.index(copy) < run.index("sha256sum")
    assert "assets/*" in next(step["run"] for step in steps if step.get("name") == "The GitHub release")
    smoke = next(step["run"] for step in _workflow("axross-markdown")["jobs"]["binaries"]["steps"]
                 if str(step.get("name", "")).startswith("Smoke tests"))
    assert 'AXROSS_BUNDLE_SMOKE=1 "$bin" --script packaging/licences_check.py' in smoke
    out = EXP.export("markdown", tmp_path / "md")
    for name in ("LICENSE", "NOTICE", EXP.LICENCES):
        assert (out / name).is_file(), name
    pytest.importorskip("PyQt6.QtWidgets")
    result = subprocess.run([sys.executable, "-I", "-c",
                             f"import sys, runpy; sys.path.insert(0, {str(out / 'src')!r}); "
                             f"runpy.run_path({str(out / 'packaging' / 'licences_check.py')!r})"],
                            env=dict(os.environ, QT_QPA_PLATFORM="offscreen", HOME=str(tmp_path)),
                            cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0 and "licences carried" in result.stdout, result.stderr[-2000:]
    notes = (STANDALONE_REPO / "axross-markdown" / "packaging" / "release_notes.py").read_text()
    assert '"THIRD_PARTY_LICENSES.txt" in names' in notes


def test_happy_help_about_shows_the_name_version_and_the_licences_in_the_export(tmp_path):
    """Help > About axross-markdown… in the exported program: its name and version, the licence statement and
    THIRD_PARTY_LICENSES.txt (from its package), read-only."""
    pytest.importorskip("PyQt6.QtWidgets")
    out = EXP.export("markdown", tmp_path / "md")
    script = f"""
import sys
sys.path.insert(0, {str(out / 'src')!r})
from PyQt6.QtWidgets import QApplication, QPlainTextEdit
app = QApplication([])
from axross_markdown._ax.ui.markdown_about import AboutDialog
from axross_markdown._ax.ui.markdown_app import MarkdownApp
viewer = MarkdownApp().open_paths([""])[0]
assert viewer.help_button is not None and viewer.help_button.text() == "&Help"
action = viewer.help_button.menu().actions()[-1]  # (0.17.0: the updates first, About last)
assert action.text() == "About axross-markdown…", action.text()
action.trigger()
about = [w for w in app.topLevelWidgets() if isinstance(w, AboutDialog) and w.isVisible()]
assert len(about) == 1, about
about = about[0]
assert about.parentWidget() is viewer
text = about.findChild(QPlainTextEdit, "licences")
assert text.isReadOnly()
print(about.windowTitle())
print(about.title.text())
print(about.statement.text())
print(text.toPlainText() == open({str(out / EXP.LICENCES)!r}, encoding="utf-8").read())
"""
    result = subprocess.run([sys.executable, "-I", "-c", script],
                            env=dict(os.environ, QT_QPA_PLATFORM="offscreen", HOME=str(tmp_path)),
                            cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr[-3000:]
    title, name, statement, same = result.stdout.splitlines()[-4:]
    assert title == "About axross-markdown"
    assert name == f"axross-markdown {EXP.APPS['markdown'].version}"
    assert "Apache License 2.0" in statement and "GPL-3.0" in statement and "LGPL-3.0" in statement
    assert same == "True"


def test_sad_the_version_from_a_source_checkout_is_the_programs_own(tmp_path):
    """``python -m axross_markdown --version`` from the export's src/ said axross's version (0.15.183):
    program_version() fell back to axross's _version.py when the package was not installed. The export
    writes the program's own __version__ into its package, and program_version takes it first."""
    out = EXP.export("markdown", tmp_path / "md")
    version = EXP.APPS["markdown"].version
    assert version != EXP._version()  # (else this would not tell the two apart)
    assert f'__version__ = "{version}"' in (out / "src" / "axross_markdown" / "__init__.py").read_text()
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env.update(PYTHONPATH=str(out / "src"), HOME=str(tmp_path))
    for module, said in (("axross_markdown", "axross-markdown"), ("axross_markdown._ax.core.markdown_cli",
                                                                  "axross-mdcat")):
        result = subprocess.run([sys.executable, "-m", module, "--version"], env=env, cwd=out / "src",
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stderr[-2000:]
        assert result.stdout.strip().splitlines()[-1] == f"{said} {version}", result.stdout


def test_sad_the_golden_image_tests_get_numpy_from_the_test_lock():
    """tests/test_markdown_golden.py compares pictures with numpy (importorskip): numpy was in neither lock,
    and the golden-image tests always skipped in the export's CI. packaging/requirements-test.txt pins it, with
    every hash, for the CI's Python (3.12: axross's reviewed version) and for 3.11."""
    lock = (STANDALONE_REPO / "axross-markdown" / "packaging" / "requirements-test.txt").read_text()
    found = re.findall(r"^numpy==(\S+) ; (python_full_version [<>=]+ '3\.12') \\\n((?:    --hash=sha256:[0-9a-f]{64}"
                       r"(?: \\)?\n)+)", lock, re.MULTILINE)
    assert {marker for _v, marker, _h in found} == {"python_full_version < '3.12'", "python_full_version >= '3.12'"}
    for version, marker, hashes in found:
        assert hashes.count("--hash=") >= 10, version
    ci = next(v for v, marker, _h in found if ">=" in marker)
    bundle = (EXP.ROOT / "build" / "requirements-bundle.txt").read_text()
    assert re.search(rf"^numpy=={re.escape(ci)} ", bundle, re.MULTILINE), ci
    assert "printf 'pytest\\nnumpy\\n'" in (EXP.ROOT / "scripts" / "lock_standalone_deps.sh").read_text()
    for name in ("tests.yml", "release.yml"):
        path = STANDALONE_REPO / "axross-markdown" / ".github" / "workflows" / name
        text = path.read_text() if path.is_file() else EXP._workflow(EXP.APPS["markdown"], True)
        assert 'python-version: "3.12"' in text, name


def test_sad_the_timing_tests_run_on_their_own_and_block_no_release(tmp_path):
    """0.17.0's CI: 133 tests failed on a runner about twice as slow - heartbeats, turn budgets, waits as
    assertions - without a bug. The tests that pass or fail by elapsed time (the marker timing,
    tests/markdown_timing.py) run in a job of their own with continue-on-error, their summary as warnings;
    the blocking job and the release's own tests run the rest; the release calls tests.yml with
    blocking_only and so never waits for the timing job. Actions pinned, installs hashed in both."""
    yaml = pytest.importorskip("yaml")
    out = EXP.export("markdown", tmp_path / "md")
    text = (out / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    tests = yaml.safe_load(text)
    jobs = tests["jobs"]
    assert tests[True]["workflow_call"]["inputs"]["blocking_only"]["type"] == "boolean"
    blocking = next(s["run"] for s in jobs["test"]["steps"] if "pytest" in str(s.get("run", "")))
    assert '-m "not timing"' in blocking and "continue-on-error" not in jobs["test"]
    timing = jobs["timing"]
    assert timing["continue-on-error"] is True and timing["if"] == "${{ !inputs.blocking_only }}"
    assert timing["needs"] == "supply-chain"
    runs = [str(s.get("run", "")) for s in timing["steps"]]
    assert any('-m "timing or budgets" tests' in r for r in runs)  # (0.17.3: the budgets strictly too)
    assert any("ci_log_tail.py --warning" in r for r in runs)
    install = next(r for r in runs if "requirements.lock.txt" in r)
    assert install.count("--require-hashes") == 2  # (the lock and pytest's: hashed, as the blocking job's)
    uses = [line.strip() for line in text.splitlines() if "uses:" in line]
    assert uses and all(_SHA_PIN.search(line) for line in uses)
    release = _workflow("axross-markdown")
    assert release["jobs"]["ci"]["with"] == {"blocking_only": True}
    python = next(s["run"] for s in release["jobs"]["python"]["steps"] if "pytest" in str(s.get("run", "")))
    assert '-m "not timing"' in python
    assert (out / "tests" / "markdown_timing.py").is_file() and (out / "tests" / "test_markdown_timing_marks.py").is_file()
    readme = (out / "README.md").read_text(encoding="utf-8")
    assert '-m "timing or budgets"' in readme and "full strictness" in readme
    assert "a duration over its budget is a warning" in readme


def test_sad_a_release_waits_for_the_turn_gate(tmp_path):
    """Before: no test of the window's answering blocked a release - the freeze sweep and the stress grids
    ran in the job that blocks nothing, and a heartbeat over its budget was a warning in the blocking one.
    A turn is the GUI thread's own CPU time, whatever the runner's load: the job turns runs the timing tests
    for it alone (their wall-clock assertions warnings), is never skipped and never continue-on-error; the
    exported conftest judges every heartbeat's turns after each test."""
    yaml = pytest.importorskip("yaml")
    out = EXP.export("markdown", tmp_path / "md")
    jobs = yaml.safe_load((out / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8"))["jobs"]
    turns = jobs["turns"]
    assert "if" not in turns and "continue-on-error" not in turns and turns["needs"] == jobs["test"]["needs"]
    runs = [str(step.get("run", "")) for step in turns["steps"]]
    assert any("AXROSS_TIMING_BUDGETS=gate python -m pytest" in run and "-m timing tests" in run for run in runs)
    assert next(run for run in runs if "requirements.lock.txt" in run).count("--require-hashes") == 2
    assert _workflow("axross-markdown")["jobs"]["python"]["needs"] == "ci"  # (all of tests.yml: turns too)
    conftest = (out / "tests" / "conftest.py").read_text(encoding="utf-8")
    assert "heartbeat.gate_turns(item, mark)" in conftest and "heartbeat.after_failure(item, error)" in conftest
    heartbeat = (out / "tests" / "markdown_heartbeat.py").read_text(encoding="utf-8")
    assert "TURN_GATE = 0.25" in heartbeat and "def gate_turns" in heartbeat
    sweep = (out / "tests" / "test_markdown_freeze_sweep.py").read_text(encoding="utf-8")
    assert "def test_sad_no_text_of_the_sweep_holds_a_turn" in sweep and "a raw HTML table of 50,000 rows" in sweep
    readme = (out / "README.md").read_text(encoding="utf-8")
    assert "AXROSS_TIMING_BUDGETS=gate" in readme and "a release waits for it" in readme



def _pip_installs(text: str) -> list[str]:
    """The pip install commands of a workflow, a command continued over lines with "\\" joined."""
    joined = re.sub(r"\\\n\s*", " ", text)
    return [part.strip() for line in joined.splitlines() for part in line.split("&&") if "pip" in part
            and " install " in part]


def test_sad_every_install_from_a_hashed_lock_takes_wheels_only(tmp_path):
    """No install had --only-binary=:all:: a pin whose wheel was missing (a new platform, a yanked wheel) was
    built from its sdist, with build dependencies pip fetched unhashed. Every pin the locks hold for Python
    3.12 on the release's runners has a hashed wheel (PyPI, measured for this change)."""
    out = EXP.export("markdown", tmp_path / "md")
    for path in (STANDALONE_REPO / "axross-markdown" / ".github" / "workflows" / "release.yml",
                 out / ".github" / "workflows" / "tests.yml"):
        installs = _pip_installs(path.read_text(encoding="utf-8"))
        locked = [cmd for cmd in installs if " -r " in cmd]
        assert locked, path
        for cmd in locked:
            assert "--require-hashes" in cmd and "--only-binary=:all:" in cmd, (path.name, cmd)
        # (what is not from a lock: this project, built with the lock's setuptools, and the wheel just built)
        assert all("--no-deps" in cmd for cmd in installs if cmd not in locked), (path.name, installs)


def test_sad_the_gate_checks_every_lock_the_builds_install_from_or_says_why_not(tmp_path):
    """The gate checked requirements.lock.txt only: PyInstaller's lock, which goes into every binary, was never
    checked. Each hashed lock a workflow installs from is now one of the gate's - or one of
    GATE_UNREVIEWED_LOCKS, whose pins axross's baseline has not reviewed - and each of the gate's has every
    pin reviewed in axross's baseline (else the gate would stop every run)."""
    import json
    import tomllib

    out = EXP.export("markdown", tmp_path / "md")
    config = tomllib.loads((out / "supply-chain-gate.toml").read_text(encoding="utf-8"))
    assert config["locks"] == ["requirements.lock.txt", "packaging/requirements-pyinstaller.txt"]
    assert ".github/workflows/release.yml" in config["index_config"]
    installed = set()
    for path in (out / ".github" / "workflows" / "release.yml", out / ".github" / "workflows" / "tests.yml"):
        for cmd in _pip_installs(path.read_text(encoding="utf-8")):
            installed |= set(re.findall(r"-r (\S+)", cmd))
    installed.discard("reduced/requirements-scan-tools.txt")  # (the gate's scanners: axross's lock, checked)
    assert installed == {"requirements.lock.txt", "packaging/requirements-pyinstaller.txt",
                         "packaging/requirements-build.txt", "packaging/requirements-test.txt"}
    assert installed - set(config["locks"]) == set(EXP.GATE_UNREVIEWED_LOCKS)
    # Each lock left out has pins the baseline has not reviewed - named here; with none left it belongs to
    # the gate (GATE_REPO_LOCKS), and this fails until it is moved.
    for rel in EXP.GATE_UNREVIEWED_LOCKS:
        unreviewed = EXP.gate_unreviewed((out / rel).read_text(encoding="utf-8"))
        assert unreviewed, f"every pin of {rel} is reviewed: move it to GATE_REPO_LOCKS"
    build = EXP.gate_unreviewed((out / "packaging/requirements-build.txt").read_text(encoding="utf-8"))
    assert {pin.split("==")[0] for pin in build} >= {"twine", "readme-renderer", "nh3", "docutils"}
    for rel in config["locks"]:
        assert EXP.gate_unreviewed((out / rel).read_text(encoding="utf-8")) == [], rel
    baseline = EXP.ROOT / "security" / "supply_chain_baseline"
    for rel in config["locks"]:
        for name, version in re.findall(r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)", (out / rel).read_text(), re.MULTILINE):
            entry = baseline / f"{re.sub(r'[-_.]+', '-', name).lower()}.json"
            assert entry.is_file() and version in json.loads(entry.read_text())["versions"], (rel, name, version)


def test_sad_the_readme_says_how_to_check_sha256sums_sig_and_the_command_works(tmp_path):
    """SHA256SUMS.sig had no documented way to be checked. The extended README has the pinned key as PEM
    and an OpenSSL command; run here as written, with a throwaway key, it accepts the signature and refuses
    a changed SHA256SUMS."""
    import base64
    import hashlib
    import shutil

    out = EXP.export("markdown", tmp_path / "md")
    readme = (out / "docs" / "README-extended.md").read_text(encoding="utf-8")
    assert "### Checking a download by hand" in readme
    for key in EXP.release_keys():  # (the key the updater pins, as PEM)
        body = base64.b64encode(bytes.fromhex("302a300506032b6570032100") + base64.b64decode(key)).decode()
        assert f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----" in readme
    assert EXP.release_key_check() in readme
    pytest.importorskip("cryptography")
    if shutil.which("openssl") is None or shutil.which("sha256sum") is None:
        pytest.skip("no openssl or sha256sum")
    version = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout
    if not re.match(r"OpenSSL [3-9]\.", version):
        pytest.skip(f"-rawin needs OpenSSL 3: {version.strip()}")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    commands = EXP.release_key_check([base64.b64encode(raw).decode()]).split("```sh\n", 1)[1].split("```", 1)[0]
    folder = tmp_path / "downloads"
    folder.mkdir()
    (folder / "axross-markdown-9.9.9-linux-x86_64").write_bytes(b"the program\n")
    sums = f"{hashlib.sha256(b'the program' + bytes([10])).hexdigest()}  axross-markdown-9.9.9-linux-x86_64\n"
    (folder / "SHA256SUMS").write_text(sums)
    (folder / "SHA256SUMS.sig").write_bytes(key.sign(sums.encode()))
    run = subprocess.run(["bash", "-e", "-c", commands], cwd=folder, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "Signature Verified Successfully" in run.stdout and "linux-x86_64: OK" in run.stdout
    (folder / "SHA256SUMS").write_text(sums.replace("9.9.9", "9.9.8"))
    run = subprocess.run(["bash", "-e", "-c", commands], cwd=folder, capture_output=True, text=True, timeout=60)
    assert run.returncode != 0 and "Signature Verified Successfully" not in run.stdout


# -- the catalogue of translations a tool carries -----------------------------------------------------------


def _tr_literals(package: Path) -> set[str]:
    """Every text an exported package's modules hand to tr(), tr_n() or Translator.known() as a literal."""
    found = set()
    for path in package.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", getattr(node.func, "attr", ""))
            args = node.args[1:3] if name == "tr_n" else node.args[:1] if name in ("tr", "known") else []
            found |= {arg.value for arg in args if isinstance(arg, ast.Constant) and isinstance(arg.value, str)}
    return found


@pytest.fixture(scope="module")
def markdown_export(tmp_path_factory):
    return EXP.export("markdown", tmp_path_factory.mktemp("md-catalogue") / "md")


def test_sad_the_markdown_export_carries_only_the_translations_it_uses(markdown_export):
    """The wheel carried all of axross's German catalogue - 485 KB of its 841 KB, 5,149 of 5,376 keys no
    module of the package uses - and five empty catalogues of 3 bytes. Now de.json and es.json hold the
    texts the package's modules name (every string constant of theirs that is a key: what tr() is called
    with, also through a name or a helper) and Qt's own button texts ui.qt_translations answers; an empty
    catalogue is not exported. Spanish is complete like German, so it is cut down the same way and stays
    above the floor of core.i18n (a part-translated one used to stop the export)."""
    import json

    package = markdown_export / "src" / "axross_markdown"
    folder = package / "_ax" / "resources" / "i18n"
    # the complete languages (de, es, pl); an empty catalogue (fr, sv, nb) is not exported
    assert sorted(path.name for path in folder.glob("*.json")) == ["de.json", "es.json", "pl.json"]
    literals = _tr_literals(package)
    assert len(literals) > 200
    constants = EXP.catalogue_texts({str(path.relative_to(package)): path.read_text(encoding="utf-8")
                                     for path in package.rglob("*.py")})
    cut = {}
    for language, limit in (("de", 60_000), ("es", 90_000), ("pl", 90_000)):
        whole = json.loads((ROOT / "resources" / "i18n" / f"{language}.json").read_text(encoding="utf-8"))
        slim = cut[language] = json.loads((folder / f"{language}.json").read_text(encoding="utf-8"))
        assert (folder / f"{language}.json").stat().st_size < limit and len(slim) < len(whole) // 5
        assert len(slim) >= EXP._catalogue_floor()
        assert all(whole[key] == value for key, value in slim.items())
        # every tr() literal of the exported package that axross translates is in the exported catalogue
        lost = sorted(text for text in literals if text in whole and text not in slim)
        assert not lost, lost
        untranslated = sorted(text for text in literals if text not in whole)
        assert not untranslated, untranslated  # (and axross translates every one of them)
        # texts that reach tr() through a name or a helper, and the About dialog's
        for text in ("not a text file (it holds binary data) – not shown", "About {name}…", "About {name}",
                     "standard input is closed: nothing to read", "&Close Tab", "Open Markdown files"):
            assert text in slim, text
        # every string constant of the package that axross translates: the superset the export promises
        assert {key for key in whole if key in constants} <= set(slim)
    # the same texts in all three: none is cut shorter than the others
    assert set(cut["de"]) == set(cut["es"]) == set(cut["pl"])


def test_sad_qt_s_own_button_texts_stay_in_the_cut_down_catalogue(markdown_export):
    """Qt asks ui.qt_translations for its standard buttons' texts at run time (no module names "Cancel" or
    "&Yes"): cut down by the modules' texts alone, a German dialog said "Cancel" again. Each text Qt asks
    for here - recorded from Qt itself - that axross translates is in the exported catalogue."""
    import json

    pytest.importorskip("PyQt6.QtWidgets")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt6.QtCore import QTranslator
    from PyQt6.QtWidgets import QApplication, QDialogButtonBox, QKeySequenceEdit, QMessageBox, QTabWidget, QWidget

    from ui.qt_translations import CONTEXTS

    app = QApplication.instance() or QApplication([])
    asked = set()

    class Recorder(QTranslator):
        def translate(self, context, source, disambiguation=None, n=-1):  # noqa: N802 - Qt API
            if context in CONTEXTS and source:
                asked.add(source)
            return None

        def isEmpty(self) -> bool:  # noqa: N802 - Qt API
            return False

    recorder = Recorder()
    app.installTranslator(recorder)
    try:
        box = QDialogButtonBox()
        for button in QDialogButtonBox.StandardButton:
            if button.value:
                box.addButton(button)
        message = QMessageBox()
        message.setDetailedText("details")
        tabs = QTabWidget()
        tabs.setTabsClosable(True)
        tabs.addTab(QWidget(), "one")
        keys = QKeySequenceEdit()
        for widget in (box, message, tabs, keys):
            widget.show()
        app.processEvents()
        for widget in (box, message, tabs, keys):
            widget.close()
    finally:
        app.removeTranslator(recorder)
    assert {"Cancel", "&Yes", "Apply", "Close Tab"} <= asked
    for language, cancel, yes in (("de", "Abbrechen", "&Ja"), ("es", "Cancelar", "&Sí")):
        whole = json.loads((ROOT / "resources" / "i18n" / f"{language}.json").read_text(encoding="utf-8"))
        slim = json.loads((markdown_export / "src" / "axross_markdown" / "_ax" / "resources" / "i18n"
                           / f"{language}.json").read_text(encoding="utf-8"))
        lost = sorted(text for text in asked if text in whole and text not in slim)
        assert not lost, lost
        assert slim["Cancel"] == cancel and slim["&Yes"] == yes


def test_sad_the_exported_package_finds_german_and_spanish_and_no_other(markdown_export, tmp_path):
    """Without the empty catalogues the language detection of the exported package works as before:
    German for a German locale, Spanish for a Spanish one, English for a French one (no catalogue: not
    offered), the window's and the terminal program's texts translated."""
    code = (
        "import json, sys\n"
        "from axross_markdown._ax.core import i18n\n"
        "from axross_markdown._ax.core import markdown_cli as C\n"
        "out = {'available': sorted(i18n.available_languages()),\n"
        "       'de': i18n.detect_language(env={'LANG': 'de_DE.UTF-8'}),\n"
        "       'fr': i18n.detect_language(env={'LANG': 'fr_FR.UTF-8'}),\n"
        "       'es': i18n.detect_language(configured='es', env={}),\n"
        "       'es_text': i18n.Translator('es').tr('Open Markdown files'),\n"
        "       'size': i18n.catalogue_size('de'), 'floor': i18n.MIN_CATALOGUE_ENTRIES}\n"
        "restore = C._language({'LANG': 'de_DE.UTF-8'})\n"
        "out['about'] = i18n.tr('About {name}…'); out['binary'] = i18n.tr(C.BINARY)\n"
        "out['menu'] = i18n.tr('Open Markdown files')\n"
        "restore()\n"
        "print(json.dumps(out))\n")
    import json

    env = dict(os.environ, PYTHONPATH=str(markdown_export / "src"), HOME=str(tmp_path),
               XDG_CONFIG_HOME=str(tmp_path / ".config"))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, env=env,
                         cwd=str(tmp_path))
    assert out.returncode == 0, out.stderr
    got = json.loads(out.stdout)
    assert got["available"] == ["de", "en", "es", "pl"]
    assert got["de"] == "de" and got["fr"] == "de" and got["es"] == "es"
    assert got["es_text"] == "Abrir archivos Markdown"
    assert got["size"] >= got["floor"]
    assert got["about"] == "Über {name}…" and got["menu"] == "Markdown-Dateien öffnen"
    assert got["binary"].startswith("keine Textdatei")


def test_sad_a_catalogue_cut_below_what_i18n_offers_stops_the_export(tmp_path):
    """core.i18n offers a language only with MIN_CATALOGUE_ENTRIES texts: a cut-down catalogue under that
    would lose German without a word - the export stops instead. An empty catalogue is left out."""
    import json

    source = tmp_path / "de.json"
    source.write_text(json.dumps({f"text {i}": f"Text {i}" for i in range(500)}), encoding="utf-8")
    kept = json.loads(EXP.slim_catalogue(source, {f"text {i}" for i in range(300)} | {"not in it"}))
    assert len(kept) == 300 and kept["text 7"] == "Text 7"
    with pytest.raises(EXP.ExportError, match="fewer than"):
        EXP.slim_catalogue(source, {f"text {i}" for i in range(20)})
    empty = tmp_path / "fr.json"
    empty.write_text("{}\n", encoding="utf-8")
    assert EXP.slim_catalogue(empty, {"text 1"}) == ""
    assert EXP.catalogue_texts({"ui/a.py": "LABELS = ('One', 'Two')\ndef f():\n    return tr('Three' ' more')\n",
                                "data/x.json": "{}"}) >= {"One", "Two", "Three more"}
    assert "Cancel" not in EXP.catalogue_texts({"ui/a.py": "x = 1\n"})
    assert "Cancel" in EXP.catalogue_texts({"ui/qt_translations.py": "x = 1\n"})
    for name in ("media-player", "mcp"):  # (the other tools: their catalogues as they were)
        assert not EXP.APPS[name].slim_catalogues


def test_sad_the_readme_s_install_section_names_the_release_s_wheel_and_says_pypi_may_lag(tmp_path, monkeypatch):
    """``pip install axross-markdown``, the README's first install line, gave 0.16.8: PyPI lagged behind
    the releases and the README named no other way. Both install sections now say so and give the wheel
    of the release - its address made from the version the export writes, never a number typed into the
    text - with the SHA256SUMS check."""
    import dataclasses

    out = EXP.export("markdown", tmp_path / "md")
    version = EXP.APPS["markdown"].version
    wheel = f"axross_markdown-{version}-py3-none-any.whl"
    url = f"https://github.com/c0decave/axross-markdown/releases/download/v{version}/{wheel}"
    for path in (out / "README.md", out / "docs" / "README-extended.md"):
        text = path.read_text(encoding="utf-8")
        assert "PyPI may lag behind the releases" in text, path.name
        assert f"pip install {url}" in text, path.name
        assert f"pip install ./{wheel}" in text and "SHA256SUMS.sig" in text, path.name
        assert "{version}" not in text and "{wheel" not in text, path.name
        assert "pip install axross-markdown " in text  # (PyPI's line stays)
    assert "#checking-a-download-by-hand" in (out / "README.md").read_text(encoding="utf-8")
    assert "### Checking a download by hand" in (out / "docs" / "README-extended.md").read_text(encoding="utf-8")
    assert f'version = "{version}"' in (out / "pyproject.toml").read_text(encoding="utf-8")
    # the next release: the same texts, its number
    app = EXP.APPS["markdown"]
    assert version not in app.readme_short and f"v{version}/" not in app.readme
    later = dataclasses.replace(app, version="9.8.7")
    assert "releases/download/v9.8.7/axross_markdown-9.8.7-py3-none-any.whl" in EXP.short_readme(later)
    assert "axross_markdown-9.8.7-py3-none-any.whl" in EXP.release_filled(later, app.readme)
    assert version not in EXP.release_filled(later, app.readme_short)
