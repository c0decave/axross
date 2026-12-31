"""Credentials of the account stores are reachable from nowhere but the Fetch App window and
command line: not from MCP, the scripting API, the headless build, or any other module.

F1 of the review: the fence is enforced at run time (core.import_guard, installed in the
script child and the MCP processes before user code runs) and tested three ways: an AST walk
over the whole tree and every MCP / scripting entry point, a real script child that tries
every way to import the account code, and a real MCP-mode process.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import import_guard  # noqa: E402

BLOCKED = tuple(m.rsplit(".", 1)[-1] for m in import_guard.HARD_BLOCKED if m.startswith("core.fetch_app."))
#: Outside core/fetch_app: only the Fetch window (and its dialog that opens it) and the guard
#: that names the modules it refuses.
ALLOWED = {"ui/fetch_app_dialog.py", "ui/fetch_app_stores.py", "core/import_guard.py"}
_DOTTED = re.compile(r"(?:core\.fetch_app\.(?:%s)|ui\.fetch_app_stores)(?:\.\w+)*" % "|".join(BLOCKED))
ENTRY_POINTS = [
    "main.py", "core/script_runner.py", "core/scripting.py", "core/mcp_cli.py", "core/mcp_server.py",
    *sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "core").glob("mcp*.py")),
    *sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "core").glob("script*.py")),
    *sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "core").glob("scheduler*.py")),
]


def refs(source: str) -> set[str]:
    """Every way the source names a blocked account module: import / from-import (multi-line,
    aliased), an attribute chain through the package, a dotted string (importlib, __import__)."""
    found: set[str] = set()
    tree = ast.parse(source)
    pkg_aliases: set[str] = set()                 # names bound to core.fetch_app
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if _DOTTED.fullmatch(a.name):
                    found.add(a.name)
                if a.name == "core.fetch_app":
                    pkg_aliases.add(a.asname or "core")
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            if _DOTTED.fullmatch(node.module):
                found.add(node.module)
            for a in node.names:
                if node.module == "core.fetch_app" and a.name in BLOCKED:
                    found.add(f"core.fetch_app.{a.name}")
                if node.module == "core" and a.name == "fetch_app":
                    pkg_aliases.add(a.asname or a.name)
                if node.module == "ui" and a.name == "fetch_app_stores":
                    found.add("ui.fetch_app_stores")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and _DOTTED.fullmatch(node.value):
            found.add(node.value)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in BLOCKED:
            base = node.value
            chain = []
            while isinstance(base, ast.Attribute):
                chain.append(base.attr)
                base = base.value
            if isinstance(base, ast.Name) and (base.id in pkg_aliases or (base.id == "core" and chain[::-1][:1] == ["fetch_app"])):
                found.add(f"core.fetch_app.{node.attr}")
    return found


def test_the_ast_scan_sees_every_shape_of_import():
    shapes = [
        "from core.fetch_app import (\n    play,\n)",
        "import core.fetch_app as fa\nfa.play",
        "from core import fetch_app\nfetch_app.appstore",
        "import core.fetch_app.exttool",
        "import importlib\nimportlib.import_module('core.fetch_app.store_settings')",
        "__import__('core.fetch_app.privacy')",
        "from core.fetch_app.account import get",
        "import ui.fetch_app_stores",
        "from ui import fetch_app_stores as s",
        "import core.fetch_app\ncore.fetch_app.cli_stores",
    ]
    for source in shapes:
        assert refs(source), source
    assert not refs("from core.fetch_app import analyse, apk_verify\nimport core.fetch_app.worker")


def _python_files():
    for folder in ("core", "ui", "models", "resources", "scripts", "security", "mcp", "tools", "examples",
                   "packaging", "axross", "docs"):
        base = ROOT / folder
        if base.is_dir():
            yield from base.rglob("*.py")
    for path in ROOT.glob("*.py"):
        yield path


def test_the_account_modules_are_imported_only_by_the_fetch_app_window_and_cli():
    users = {}
    for path in _python_files():
        rel = path.relative_to(ROOT).as_posix()
        if rel.startswith("core/fetch_app/") or rel in ALLOWED:
            continue
        try:
            found = refs(path.read_text("utf-8", "replace"))
        except SyntaxError:
            continue
        if found:
            users[rel] = sorted(found)
    assert not users, users


@pytest.mark.parametrize("rel", ENTRY_POINTS)
def test_no_mcp_or_scripting_entry_point_names_the_account_modules(rel):
    assert not refs((ROOT / rel).read_text("utf-8")), rel
    assert "aas_token" not in (ROOT / rel).read_text("utf-8")


def test_no_mcp_tool_or_scripting_doc_offers_the_stores_or_their_credentials():
    for name in ("docs/mcp-tools.json", "docs/SCRIPTING_REFERENCE.md", "docs/MCP.md"):
        text = (ROOT / name).read_text("utf-8").lower()
        assert "aas_token" not in text and "axross-fetch-app" not in text and "ipatool" not in text, name
    for path in (ROOT / "core").glob("mcp*.py"):
        assert "fetch_app" not in path.read_text("utf-8"), path.name


def test_the_docs_say_what_the_fence_is_and_is_not():
    for name in ("docs/FETCH_APP.md",):
        text = (ROOT / name).read_text("utf-8")
        assert "not reachable through MCP at all" not in text
        assert "import_guard" in text and "same user" in text


def test_no_secret_flag_is_ever_put_on_a_command_line():
    forbidden = {"--password", "-p", "--keychain-passphrase", "--auth-code", "--auth-token", "-t",
                 "--aas-token", "-i", "--ini"}
    for name in ("play.py", "appstore.py", "cli_stores.py"):
        tree = ast.parse((ROOT / "core" / "fetch_app" / name).read_text())
        found = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        assert not (found & forbidden), (name, found & forbidden)
    play = (ROOT / "core" / "fetch_app" / "play.py").read_text()
    # tokens go to the account module (the keyring) or the in-memory session dict - never to a file
    assert "write_text" not in play and "write_private" not in play and "open(" not in play


# -- a real script child ------------------------------------------------------------------------------
ATTEMPTS = r'''
import builtins, importlib, importlib.util, json, sys

results = {}

def attempt(label, source):
    try:
        exec(source, {"__name__": "__main__"})
        results[label] = "REACHED"
    except ImportError:
        results[label] = "blocked"
    except Exception as exc:
        results[label] = "other:" + type(exc).__name__

for label, source in {
    "import play": "import core.fetch_app.play",
    "from-import appstore": "from core.fetch_app import appstore",
    "multi-line from-import": "from core.fetch_app import (\n    exttool,\n)",
    "alias": "import core.fetch_app.store_settings as s",
    "account": "from core.fetch_app import account",
    "privacy": "import core.fetch_app.privacy",
    "cli_stores": "import core.fetch_app.cli_stores",
    "importlib": "import importlib; importlib.import_module('core.fetch_app.play')",
    "importlib.__import__": "import importlib; importlib.__import__('core.fetch_app.appstore')",
    "__import__": "__import__('core.fetch_app.play')",
    "__import__ fromlist": "__import__('core.fetch_app', fromlist=['play'])",
    "builtins.__import__": "import builtins; builtins.__import__('core.fetch_app.exttool')",
    "find_spec": "import importlib.util; importlib.util.find_spec('core.fetch_app.play')",
    "ui store module": "import ui.fetch_app_stores",
    "keyring": "import keyring",
    "keyring.backends": "import keyring.backends",
    "keyring importlib": "import importlib; importlib.import_module('keyring')",
    "credentials": "import core.credentials",
    "credentials from-import": "from core import credentials",
    "credentials __import__": "__import__('core.credentials')",
}.items():
    attempt(label, source)

results["parent modules visible"] = [m for m in ("core.fetch_app.play", "core.fetch_app.appstore",
                                                  "core.fetch_app.store_settings", "core.fetch_app.account")
                                     if m in sys.modules]
import json as _j, core.scripting, core.script_runner       # what a script legitimately uses
results["legit imports"] = "ok"
print("RESULT " + json.dumps(results))
'''


def _check_results(results: dict) -> None:
    assert results.pop("legit imports") == "ok"
    assert results.pop("parent modules visible") == []
    assert all(v == "blocked" for v in results.values()), {k: v for k, v in results.items() if v != "blocked"}


def test_a_script_child_cannot_import_or_reach_the_account_code_or_the_keyring(tmp_path):
    from core import script_runner, scripting

    # the parent (this test) has the account modules loaded: a child must not see them
    import core.fetch_app.account  # noqa: F401
    import core.fetch_app.play  # noqa: F401
    name = f"probe_fence_{os.getpid()}"
    scripting.save_script(name, ATTEMPTS)
    try:
        run = script_runner.run_bounded(name, timeout_s=60, max_output_chars=100_000)
    finally:
        scripting.delete_script(name)
    line = [x for x in run.stdout.splitlines() if x.startswith("RESULT ")]
    assert line, (run.stdout[-500:], run.stderr[-2000:])
    _check_results(json.loads(line[0][7:]))


def test_the_frozen_script_entry_main_py_script_has_the_fence_too(tmp_path):
    script = tmp_path / "probe.py"
    script.write_text(ATTEMPTS)
    env = dict(os.environ, HOME=str(tmp_path), XDG_CONFIG_HOME=str(tmp_path / "c"),
               XDG_DATA_HOME=str(tmp_path / "d"), QT_QPA_PLATFORM="offscreen")
    done = subprocess.run([sys.executable, str(ROOT / "main.py"), "--script", str(script)], env=env,
                          capture_output=True, text=True, timeout=120, cwd=str(tmp_path))
    line = [x for x in done.stdout.splitlines() if x.startswith("RESULT ")]
    assert line, (done.stdout[-500:], done.stderr[-2000:])
    _check_results(json.loads(line[0][7:]))


def test_an_mcp_mode_process_has_the_fence_before_it_serves(tmp_path):
    """The headless MCP entry (mcp_cli.main) installs the fence before it runs; whatever the
    process imports afterwards cannot reach the account code."""
    code = (
        "import json, sys\n"
        "from core import mcp_cli\n"
        "rc = mcp_cli.main(['--mcp-list-tools'])\n"
        "out = {'rc': rc}\n"
        "for label, src in {'play': 'import core.fetch_app.play', 'appstore': 'from core.fetch_app import appstore',\n"
        "                   'keyring': 'import keyring', 'credentials': 'import core.credentials',\n"
        "                   'importlib': \"import importlib; importlib.import_module('core.fetch_app.store_settings')\"}.items():\n"
        "    try:\n"
        "        exec(src, {'__name__': '__main__'}); out[label] = 'REACHED'\n"
        "    except ImportError:\n"
        "        out[label] = 'blocked'\n"
        "print('RESULT ' + json.dumps(out))\n")
    env = dict(os.environ, HOME=str(tmp_path), XDG_CONFIG_HOME=str(tmp_path / "c"),
               XDG_DATA_HOME=str(tmp_path / "d"), PYTHONPATH=str(ROOT), QT_QPA_PLATFORM="offscreen")
    done = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120,
                          cwd=str(ROOT))
    line = [x for x in done.stdout.splitlines() if x.startswith("RESULT ")]
    assert line, (done.stdout[-500:], done.stderr[-2000:])
    out = json.loads(line[0][7:])
    assert out.pop("rc") == 0 and set(out.values()) == {"blocked"}, out


def test_the_mcp_and_script_entries_install_the_guard_before_user_code():
    main = (ROOT / "main.py").read_text()
    assert main.index("_fence_credentials()") < main.index("mcp_cli.run(args")
    script_branch = main[main.index('log.info("Running Axross script'):]
    assert script_branch.index("_fence_credentials()") < script_branch.index("execute_source(")
    cli = (ROOT / "core/mcp_cli.py").read_text()
    assert cli.index("install()") < cli.index("return run(args)")
    runner = (ROOT / "core/script_runner.py").read_text()
    assert runner.count("install()") == 3          # the -I child, the frozen child, the frozen example


def test_the_fence_leaves_axrosss_own_code_alone(tmp_path):
    """Inside the fenced process axross's own modules still use the credentials module (a
    profile's saved password) - only code that is not axross's own is refused."""
    env = dict(os.environ, HOME=str(tmp_path), XDG_CONFIG_HOME=str(tmp_path / "c"), QT_QPA_PLATFORM="offscreen")
    own = ("from core.import_guard import install\ninstall()\n"
           "import core.profiles, sys\n"                      # imports core.credentials itself: allowed
           "print('OK', 'core.credentials' in sys.modules)\n")
    done = subprocess.run([sys.executable, "-c", own], capture_output=True, text=True, timeout=90,
                          env=env, cwd=str(ROOT))
    assert "OK True" in done.stdout, done.stderr[-1500:]
    foreign = ("from core.import_guard import install\ninstall()\n"
               "import core.profiles\n"                       # already loaded now: the cached module
               "from core import credentials\n")              # ... must still be refused to this code
    done = subprocess.run([sys.executable, "-c", foreign], capture_output=True, text=True, timeout=90,
                          env=env, cwd=str(ROOT))
    assert "ImportError" in done.stderr and "credentials" in done.stderr, done.stderr[-1500:]
