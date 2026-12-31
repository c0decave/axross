"""Wrap literal argparse help/description/epilog strings in tr().

One-off codemod: ``python scripts/i18n_wrap_help.py FILE...`` (idempotent).
"""
import ast
import sys

KW = {"help", "description", "epilog"}


def wrap(path: str) -> int:
    src = open(path, encoding="utf-8").read()
    tree = ast.parse(src)
    lines = src.splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line.encode("utf-8")))
    raw = src.encode("utf-8")
    edits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                v = kw.value
                if kw.arg in KW and isinstance(v, ast.Constant) and isinstance(v.value, str) \
                        and v.value != "==SUPPRESS==" and v.value.strip():
                    a = starts[v.lineno - 1] + v.col_offset
                    b = starts[v.end_lineno - 1] + v.end_col_offset
                    edits.append((a, b))
    for a, b in sorted(edits, reverse=True):
        raw = raw[:a] + b"tr(" + raw[a:b] + b")" + raw[b:]
    if edits:
        out = raw.decode("utf-8")
        if "import tr" not in out and "i18n import" not in out:
            print(f"{path}: needs a tr import", file=sys.stderr)
        open(path, "w", encoding="utf-8").write(out)
    return len(edits)


if __name__ == "__main__":
    for f in sys.argv[1:]:
        print(f, wrap(f))
