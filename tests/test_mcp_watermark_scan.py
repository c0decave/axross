"""MCP ``scan_watermarks`` (internal watermark_scan, group metadata): read-only,
confined to the root, folder caps, heuristic flags in the result."""

from __future__ import annotations

import pytest

from core.watermark import worker as W
from tests import mcp_group_testkit as T
from tests import watermark_testkit as K


@pytest.fixture(autouse=True)
def _close_children():
    yield
    W.close_pool()


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "a.png").write_bytes(K.png_with(c2pa=K.c2pa_store()))
    (root / "sub").mkdir()
    (root / "sub" / "b.docx").write_bytes(K.docx())
    (root / "notes.txt").write_text("plain")
    outside = tmp_path / "outside.png"
    outside.write_bytes(K.png_with())
    return root, outside


def _tools(root, write=False):
    return T.build(root, {"metadata"}, allow_write=write)


def test_happy_tool_is_read_only_and_in_the_metadata_group(tree):
    root, _ = tree
    tools = _tools(root)
    assert "watermark_scan" in tools
    assert tools["watermark_scan"].write is False
    assert tools["watermark_scan"].group == "metadata"


def test_happy_one_file(tree):
    root, _ = tree
    out = T.call(_tools(root), "watermark_scan", {"path": str(root / "a.png")})
    assert out["is_dir"] is False and len(out["files"]) == 1
    kinds = {f["kind"] for f in out["files"][0]["findings"]}
    assert {"c2pa.manifest_store", "ai.parameters"} <= kinds
    assert "extras" not in out["files"][0]


def test_happy_folder_flat_then_recursive_and_capped(tree):
    root, _ = tree
    flat = T.call(_tools(root), "watermark_scan", {"path": str(root)})
    assert [f["name"] for f in flat["files"]] == ["a.png"]
    deep = T.call(_tools(root), "watermark_scan", {"path": str(root), "recursive": True})
    assert sorted(f["name"] for f in deep["files"]) == ["a.png", "b.docx"]
    capped = T.call(_tools(root), "watermark_scan",
                    {"path": str(root), "recursive": True, "max_files": 1})
    assert len(capped["files"]) == 1 and capped["truncated"] is True


def test_sad_outside_the_root_is_refused(tree):
    root, outside = tree
    with pytest.raises(Exception):
        T.call(_tools(root), "watermark_scan", {"path": str(outside)})
    with pytest.raises(Exception):
        T.call(_tools(root), "watermark_scan", {"path": str(root / ".." / "outside.png")})


def test_sad_missing_file(tree):
    root, _ = tree
    with pytest.raises(Exception):
        T.call(_tools(root), "watermark_scan", {"path": str(root / "nope.png")})


def test_edge_unsupported_file_is_a_report_with_error(tree):
    root, _ = tree
    out = T.call(_tools(root), "watermark_scan", {"path": str(root / "notes.txt")})
    assert out["files"][0]["error"]


def test_sad_one_call_returns_at_most_its_findings_budget(tree, monkeypatch):
    # Review 1, L7: 2000 files of 500 findings could pass the result limit.
    from core import mcp_groups

    root, _ = tree
    monkeypatch.setattr(mcp_groups, "WATERMARK_MAX_FINDINGS", 3)
    out = T.call(_tools(root), "watermark_scan", {"path": str(root), "recursive": True})
    assert sum(len(f["findings"]) for f in out["files"]) == 3
    assert out["truncated"] is True and any(f["truncated"] for f in out["files"])


def test_sad_once_the_budget_is_spent_no_further_file_is_scanned(tree, monkeypatch):
    # Review 2, N-L13: the rest was scanned (up to 60 s each) for nothing.
    from core import mcp_groups

    root, _ = tree
    monkeypatch.setattr(mcp_groups, "WATERMARK_MAX_FINDINGS", 1)
    scanned = []
    real = W.scan_file
    monkeypatch.setattr(W, "scan_file", lambda *a, **k: scanned.append(a[1]) or real(*a, **k))
    out = T.call(_tools(root), "watermark_scan", {"path": str(root), "recursive": True})
    assert out["truncated"] is True
    assert len(scanned) == 1 and len(out["files"]) == 1
