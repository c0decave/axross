"""Scan the source for tr()/tr_n() call sites with literal text.

Used by the catalogue tests and by the translation tooling:
``python scripts/i18n_scan.py`` lists keys used in code but missing in de.json.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {"tests", "build", ".git", "venv", "node_modules", "packaging"}


def _name(func: ast.AST) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _literal(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def scan_source(root: Path = ROOT) -> tuple[set[str], set[tuple[str, str]]]:
    """(keys of tr(), (singular, plural) pairs of tr_n()) with literal text."""
    keys: set[str] = set()
    pairs: set[tuple[str, str]] = set()
    for path in root.rglob("*.py"):
        rel = path.relative_to(root).parts
        if rel[0] in SKIP_DIRS or any(p.startswith(".") for p in rel):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError, OSError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _name(node.func)
            if name == "tr" and node.args:
                text = _literal(node.args[0])
                if text:
                    keys.add(text)
            elif name == "tr_n" and len(node.args) >= 3:
                one, many = _literal(node.args[1]), _literal(node.args[2])
                if one and many:
                    pairs.add((one, many))
                    keys.update((one, many))
    return keys, pairs


def scan_dynamic(root: Path = ROOT) -> tuple[list[str], list[str]]:
    """``tr()`` / ``tr_n()`` calls whose text is not a plain literal.

    Returns ``(fstrings, others)`` as ``path:line`` lists. An f-string can never
    match a catalogue key (its text changes with the value): that is an error.
    A name, a call or a concatenation may be fine (the text is a catalogue key
    defined elsewhere) but cannot be scanned: it is listed.
    """
    fstrings: list[str] = []
    others: list[str] = []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root)
        if rel.parts[0] in SKIP_DIRS or any(p.startswith(".") for p in rel.parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError, OSError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or _name(node.func) not in ("tr", "tr_n") or not node.args:
                continue
            if _name(node.func) == "tr_n":
                args = node.args[1:3]
            else:
                args = node.args[:1]
            for arg in args:
                if _literal(arg) is not None:
                    continue
                where = f"{rel}:{node.lineno}"
                if isinstance(arg, ast.JoinedStr):
                    fstrings.append(where)
                else:
                    others.append(where)
    return fstrings, others


def main() -> int:
    keys, pairs = scan_source()
    catalogue = json.loads((ROOT / "resources/i18n/de.json").read_text("utf-8"))
    missing = sorted(k for k in keys if k not in catalogue)
    print(f"{len(keys)} literal keys, {len(pairs)} tr_n pairs, {len(missing)} missing in de.json")
    for key in missing:
        print(repr(key))
    fstrings, others = scan_dynamic()
    print(f"{len(fstrings)} tr(f\"...\") calls (errors), {len(others)} calls with a non-literal text")
    for where in fstrings:
        print("  f-string:", where)
    for where in others:
        print("  dynamic:", where)
    return 1 if fstrings else 0


if __name__ == "__main__":
    sys.exit(main())
