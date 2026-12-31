"""Watermark Spy in the scripting API: axross.watermark_scan and
axross.watermark_clean (scan and cleaned copy without a dialog; the
original is never written; C2PA kept unless asked)."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import axross  # noqa: E402
from core import open_limits as OL  # noqa: E402
from core.watermark import worker as W  # noqa: E402
from tests import watermark_testkit as K  # noqa: E402


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "ops.jsonl"))
    yield
    W.close_pool()


def test_happy_scan_a_local_path_and_a_backend_path(tmp_path):
    p = tmp_path / "photo.jpg"
    p.write_bytes(K.jpeg_with(c2pa=K.c2pa_store()))
    report = axross.watermark_scan(str(p))
    assert "c2pa.manifest_store" in {f.kind for f in report.findings}
    again = axross.watermark_scan(axross.localfs(), str(p), pixels=False)
    assert "pixels" not in again.analysed and again.to_dict()["name"] == "photo.jpg"


def test_happy_scan_a_folder_gives_one_report_per_file(tmp_path):
    (tmp_path / "a.jpg").write_bytes(K.jpeg_with())
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.docx").write_bytes(K.docx())
    (tmp_path / "notes.txt").write_text("x")
    flat = axross.watermark_scan(axross.localfs(), str(tmp_path))
    assert [r.name for r in flat] == ["a.jpg"]
    deep = axross.watermark_scan(axross.localfs(), str(tmp_path), recursive=True)
    assert sorted(r.name for r in deep) == ["a.jpg", "b.docx"]


def test_sad_scan_a_missing_file_raises_and_bad_arguments_too(tmp_path):
    with pytest.raises(FileNotFoundError):
        axross.watermark_scan(str(tmp_path / "nope.pdf"))
    with pytest.raises(TypeError):
        axross.watermark_scan(object())


def test_happy_clean_keeps_c2pa_by_default_and_never_touches_the_original(tmp_path):
    p = tmp_path / "photo.jpg"
    p.write_bytes(K.jpeg_with(c2pa=K.c2pa_store()))
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    kept = axross.watermark_clean(str(p))
    assert not kept.error, kept.error
    assert kept.provenance == "kept" and kept.output.endswith("photo.clean.jpg")
    assert b"c2pa" in Path(kept.output).read_bytes()
    removed = axross.watermark_clean(axross.localfs(), str(p), remove_provenance=True)
    assert removed.provenance == "removed" and removed.output.endswith("photo.clean (1).jpg")
    assert b"c2pa" not in Path(removed.output).read_bytes()
    assert "c2pa.manifest_store" in {f.kind for f in removed.removed}
    assert hashlib.sha256(p.read_bytes()).hexdigest() == digest
    assert removed.original_unchanged is True and removed.original_check == "sha256"


def test_sad_clean_refuses_folders_and_missing_files(tmp_path):
    with pytest.raises(IsADirectoryError):
        axross.watermark_clean(str(tmp_path))
    with pytest.raises(FileNotFoundError):
        axross.watermark_clean(str(tmp_path / "gone.png"))


def test_edge_names_are_public_grouped_documented_and_marked():
    from core import scripting as s

    for name, mutates in (("watermark_scan", False), ("watermark_clean", True)):
        assert name in s.__all__
        assert any(name in names for _g, names in s._HELP_GROUPS)
        assert f"axross.{name}" in s.docs(name)
        entry = next(f for f in s.api_schema([name])["functions"] if f["name"] == name)
        assert entry["mutates"] is mutates and entry["prompts"] is mutates  # production gate
    root = Path(__file__).resolve().parent.parent / "docs"
    assert "axross.watermark_clean" in (root / "SCRIPTING_REFERENCE.md").read_text("utf-8")
    for doc in ("SCRIPTING.md", "SCRIPTING_de.md", "SCRIPTING_es.md", "LLM_GUIDE.md"):
        text = (root / doc).read_text("utf-8")
        assert "watermark_scan" in text and "watermark_clean" in text, doc
        assert "remove_provenance" in text, doc
