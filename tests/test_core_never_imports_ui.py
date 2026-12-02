"""No module of the core package imports the ui package.

core is what the headless and the standalone MCP exports ship
(tests/test_export_standalone.py); ui is the PyQt window. An import of
ui from core - even one inside a function, run only on some path - made
core.adb_client pull ui.adb_pane_switch (and with it ui.android_device and
PyQt6 widgets) into an export that has no ui package, and is a layering
error in itself: core.adb_labels now holds the phone names both use.

The test reads every core module's syntax tree, so an import anywhere in a
module counts, at the top, in a function or under TYPE_CHECKING.
"""

from __future__ import annotations

import ast
from pathlib import Path

CORE = Path(__file__).resolve().parent.parent / "core"


def _ui_imports(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module]
        else:
            continue
        for name in names:
            if name == "ui" or name.startswith("ui."):
                found.append(f"{path.relative_to(CORE.parent)}:{node.lineno}: {name}")
    return found


def test_no_core_module_imports_ui():
    problems = [hit for path in sorted(CORE.rglob("*.py")) for hit in _ui_imports(path)]
    assert problems == [], "core must not import ui:\n" + "\n".join(problems)


def test_the_check_sees_an_import_inside_a_function(tmp_path):
    sample = tmp_path / "core" / "x.py"
    sample.parent.mkdir()
    sample.write_text("def f():\n    from ui.adb_pane_switch import phone_label\n")
    global CORE
    saved, CORE = CORE, sample.parent
    try:
        assert _ui_imports(sample) == ["core/x.py:2: ui.adb_pane_switch"]
    finally:
        CORE = saved
