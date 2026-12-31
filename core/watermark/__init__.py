"""Watermark Spy: watermarks, tracking fingerprints, provenance / AI marks and
signs of hidden data in PDFs, pictures, Office files and audio / video.

Design, detectors, limits and the cleaning rules: docs/WATERMARK-SPY.md.

* :func:`scan_file` / :func:`scan_targets` - reports (each file parsed in a
  killable child process, core.watermark.worker);
* :func:`make_clean_copy` - a copy without identifying metadata, next to
  the original, which is never changed (core.watermark.clean);
* :func:`export` - JSON or Markdown (core.watermark.report);
* :mod:`core.watermark.quick` - the info card's cheap check;
* :mod:`core.watermark.online` - the consented C2PA trust check.

No Qt in this package.
"""

from __future__ import annotations

from core.watermark.clean import CleanResult, make_clean_copy
from core.watermark.model import CATEGORIES, CATEGORY_TITLES, FileReport, Finding
from core.watermark.report import EXPORT_FORMATS, export
from core.watermark.scan import kind_of
from core.watermark.worker import scan_file, scan_targets

__all__ = [
    "CATEGORIES", "CATEGORY_TITLES", "CleanResult", "EXPORT_FORMATS", "FileReport", "Finding",
    "export", "kind_of", "make_clean_copy", "scan_file", "scan_targets",
]
