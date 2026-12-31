"""Watermark Spy with the scripting API: scan a file, write a cleaned copy."""

from __future__ import annotations

import io
import os
import tempfile
from pathlib import Path

COVERS = (
    "watermark_scan",
    "watermark_clean",
)


def _png_with_ai_parameters() -> bytes:
    """A small PNG whose text chunk says how an AI generator made it."""
    from PIL import Image, PngImagePlugin

    info = PngImagePlugin.PngInfo()
    info.add_text("parameters", "a lighthouse at dusk, Steps: 20, Sampler: Euler a")
    info.add_text("Author", "Example Author")
    buf = io.BytesIO()
    Image.new("RGB", (32, 32), (20, 120, 220)).save(buf, "PNG", pnginfo=info)
    return buf.getvalue()


def run(base_dir: str | os.PathLike[str] | None = None) -> dict:
    """Scan one picture, then clean it as a copy (the original stays)."""
    import axross

    tmp_ctx = None
    if base_dir is None:
        tmp_ctx = tempfile.TemporaryDirectory()
        root = Path(tmp_ctx.name)
    else:
        root = Path(base_dir)
        root.mkdir(parents=True, exist_ok=True)
    try:
        picture = root / "picture.png"
        picture.write_bytes(_png_with_ai_parameters())

        report = axross.watermark_scan(str(picture))
        kinds = sorted({f.kind for f in report.findings})

        # A copy without identifying metadata; C2PA would be kept unless
        # remove_provenance=True. The rescan says what went and what stayed.
        result = axross.watermark_clean(axross.localfs(), str(picture))
        return {
            "kinds": kinds,
            "output": os.path.basename(result.output),
            "removed": sorted({f.kind for f in result.removed}),
            "original_unchanged": result.original_unchanged,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    print(run())
