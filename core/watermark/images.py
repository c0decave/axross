"""Watermark Spy for pictures: JPEG, PNG, WebP, TIFF, GIF, HEIC / AVIF (no Qt).

Metadata through core.metadata_formats' readers (classified by
core.watermark.fields); C2PA where each container keeps it; data after
the end of the picture; and on the decoded pixels (Pillow, bounded): a
semi-transparent layer, a tiled pattern (numpy), LSB statistics
(lossless pictures only) and printer tracking dots.
"""

from __future__ import annotations

import io
import struct
import warnings

from core import metadata_formats as MF
from core.watermark import c2pa as C
from core.watermark import fields as FC
from core.watermark import isobmff as ISO
from core.watermark import model as M
from core.watermark import stego as S
from core.watermark import yellowdots as YD
from core.watermark.limits import RS_SAMPLE_SIDE, Budget, isolate

#: RS estimates from this share on are reported (clean, smooth pictures stay well below;
#: strong sensor noise can reach about 0.5 - still under this threshold only by a margin).
RS_THRESHOLD = 0.12
#: Pixels decoded at most for the pixel checks.
MAX_ANALYSE_PIXELS = 40_000_000
_SIGNATURES = ((b"PK\x03\x04", "a ZIP archive"), (b"%PDF", "a PDF"), (b"7z\xbc\xaf", "a 7z archive"),
               (b"Rar!", "a RAR archive"), (b"\x89PNG", "a PNG"), (b"\xff\xd8\xff", "a JPEG"),
               (b"\x1f\x8b", "gzip data"), (b"-----BEGIN PGP", "PGP data"))
HEIF_BRANDS = {b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis"}


def sniff(data: bytes) -> str | None:
    fmt = MF.sniff_image(data)
    if fmt is not None:
        return fmt
    if data[4:8] == b"ftyp" and data[8:12] in HEIF_BRANDS:
        return "heif"
    return None


def appended(report: M.FileReport, data: bytes, end: int, what: str, detector: str) -> None:
    """A finding for bytes after offset *end* (the format's end marker)."""
    extra = data[end:]
    if not extra or not extra.strip(b"\x00\r\n \t"):
        return
    label = next((name for sig, name in _SIGNATURES if extra.lstrip(b"\x00")[:len(sig)] == sig), "")
    report.add(M.Finding(
        M.STEGO, "appended.data",
        f"{len(extra)} bytes after the end of the {what}" + (f" ({label})" if label else ""),
        severity=M.HIGH if label else M.MEDIUM, confidence=0.9 if label else 0.7,
        evidence=extra[:48].hex(" "), location={"offset": end}, removable=True,
        detector=detector))


def _c2pa(report, jumbf: bytes, base: int, where: dict, detector: str) -> None:
    if not jumbf:
        return
    try:
        summary = C.read_store(jumbf, base)
    except Exception as exc:  # noqa: BLE001 - C2paError, or anything else a store does
        report.add(M.Finding(M.PROVENANCE, "c2pa.damaged", "Damaged C2PA manifest store",
                             severity=M.MEDIUM, confidence=0.7, evidence=str(exc),
                             location={**where, "offset": base}, removable=True,
                             detector=detector))
        return
    if summary is not None:
        C.findings(summary, where, detector, report)


def _jpeg(data: bytes, report: M.FileReport) -> None:
    app11, first = [], None
    try:
        for marker, start, end in MF._jpeg_segments(data):
            if marker == 0xD9:
                appended(report, data, end, "JPEG", "jpeg")
                break
            if marker == 0xEB:
                if first is None:
                    first = start
                app11.append(data[start:end])
    except MF.FormatError as exc:
        report.skipped.append(f"JPEG structure: {exc}")
    try:
        _c2pa(report, C.from_jpeg_app11(app11), first or 0, {"part": "APP11"}, "c2pa")
    except C.C2paError as exc:
        report.skipped.append(f"C2PA: {exc}")


def _png(data: bytes, report: M.FileReport) -> None:
    try:
        for kind, s, e, _cs, ce in MF._png_chunks(data):
            if kind == b"caBX":
                _c2pa(report, data[s:e], s, {"part": "caBX chunk"}, "c2pa")
            if kind == b"IEND":
                appended(report, data, ce, "PNG", "png")
    except MF.FormatError as exc:
        report.skipped.append(f"PNG structure: {exc}")


def _webp(data: bytes, report: M.FileReport) -> bool:
    lossless = False
    try:
        for kind, s, e in MF._webp_chunks(data):
            if kind == b"C2PA":
                _c2pa(report, data[s:e], s, {"part": "C2PA chunk"}, "c2pa")
            if kind == b"VP8L":
                lossless = True
        riff_end = 8 + struct.unpack_from("<I", data, 4)[0]
        if riff_end < len(data):
            appended(report, data, riff_end, "WebP", "webp")
    except (MF.FormatError, struct.error) as exc:
        report.skipped.append(f"WebP structure: {exc}")
    return lossless


def _tiff(data: bytes, report: M.FileReport) -> None:
    try:
        order = "<" if data[:2] == b"II" else ">"
        (first,) = struct.unpack_from(order + "I", data, 4)
        ifd, _next = MF._read_ifd(data, first)
        entry = ifd.get(52545)
        if entry is not None:
            raw = entry[2] if isinstance(entry[2], (bytes, bytearray)) else b""
            _c2pa(report, bytes(raw), 0, {"part": "TIFF tag 52545"}, "c2pa")
    except (struct.error, MF.FormatError, ValueError, IndexError, TypeError) as exc:
        report.skipped.append(f"TIFF structure: {exc}")


def _heif(path: str, size: int, report: M.FileReport, budget: Budget) -> None:
    with open(path, "rb") as fh:
        walked: list = []

        def structure(sub: Budget) -> None:
            boxes, last, error = ISO.walk(fh, size, sub.check)
            if error:
                report.skipped.append(f"HEIF structure: {error}")
            walked.extend((boxes, last))

        if not isolate(report, "heif", budget, structure):
            return
        boxes, last = walked
        isolate(report, "heif-boxes", budget,
                lambda _sub: _heif_boxes(fh, size, boxes, last, report))


def _heif_boxes(fh, size: int, boxes, last: int, report: M.FileReport) -> None:
    for box in boxes:
        if box.kind == b"uuid" and box.depth == 0:
            uuid = ISO.uuid_of(fh, box)
            if uuid == C.ISOBMFF_UUID:
                jumbf = C.from_isobmff_uuid(ISO.read_body(fh, box))
                _c2pa(report, jumbf or b"", box.body, {"part": "uuid box"}, "c2pa")
    meta = next((b for b in boxes if b.kind == b"meta" and b.depth == 0), None)
    fields = MF._Fields()
    try:
        if meta is not None:
            for item in ISO.heif_items(fh, meta, boxes):
                if not item["extents"] or sum(n for _o, n in item["extents"]) > 4 * 1024**2:
                    continue
                blob = b"".join(ISO._read(fh, o, n) for o, n in item["extents"])
                if item["type"] == "Exif" and len(blob) > 4:
                    skip = struct.unpack(">I", blob[:4])[0]
                    MF.exif_fields(blob[4 + skip:], fields)
                elif item["type"] == "mime" and "xml" in item["content_type"]:
                    MF.xmp_fields(blob, fields)
    finally:
        # What was read is reported whatever happens after it.
        FC.classify(fields, report, "heif")
    if last < size:
        with_tail = ISO._read(fh, last, 4096)
        appended(report, with_tail, 0, "HEIF file", "heif")
        if report.findings and report.findings[-1].kind == "appended.data":
            report.findings[-1].location["offset"] = last


_PIL_FORMATS = {"jpeg": "JPEG", "png": "PNG", "webp": "WEBP", "tiff": "TIFF", "gif": "GIF"}


def _open_pixels(data: bytes, report: M.FileReport, fmt: str = ""):
    from PIL import Image

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            # Only the sniffed format's plugin: no other Pillow reader is tried.
            formats = [_PIL_FORMATS[fmt]] if fmt in _PIL_FORMATS else None
            im = Image.open(io.BytesIO(data), formats=formats)
            w, h = im.size
            if w * h > MAX_ANALYSE_PIXELS:
                report.skipped.append(f"pixel checks: {w} x {h} is more than "
                                      f"{MAX_ANALYSE_PIXELS // 1_000_000} megapixels")
                return None
            im.load()
            return im
    except Exception as exc:  # noqa: BLE001 - a picture Pillow cannot decode
        report.skipped.append(f"pixel checks: cannot decode ({type(exc).__name__})")
        return None


def _alpha_overlay(im, report: M.FileReport) -> None:
    if im.mode not in ("RGBA", "LA", "PA"):
        return
    hist = im.getchannel("A").histogram()
    total = sum(hist) or 1
    partial = sum(hist[1:255]) / total
    clear = hist[0] / total
    if partial >= 0.05:
        report.add(M.Finding(
            M.OVERLAY, "image.semi_transparent_layer",
            "Semi-transparent layer (a watermark overlay or a logo cut-out)",
            severity=M.LOW, confidence=0.4 if clear > 0.3 else 0.3,
            evidence=f"{partial:.0%} of the pixels partly transparent, {clear:.0%} clear",
            heuristic=True, detector="pixels"))


def _tiled_pattern(im, report: M.FileReport) -> None:
    try:
        import numpy as np
    except ImportError:
        report.skipped.append("tiled-pattern check: needs numpy (axross[media])")
        return
    from PIL import ImageFilter

    g = im.convert("L")
    g.thumbnail((512, 512))
    if min(g.size) < 64:
        return
    blur = g.filter(ImageFilter.GaussianBlur(4))
    a = np.asarray(g, dtype=np.float64) - np.asarray(blur, dtype=np.float64)
    a -= a.mean()
    var = float((a * a).sum())
    if var <= 1e-6:
        return
    f = np.fft.fft2(a)
    ac = np.fft.ifft2(f * np.conj(f)).real / var
    h, w = ac.shape
    ac[:8, :8] = ac[:8, -8:] = ac[-8:, :8] = ac[-8:, -8:] = 0
    ac[0, :] = ac[:, 0] = 0
    half = ac[: h // 2, : w // 2]
    peak = float(half.max())
    if peak < 0.3:
        return
    y, x = np.unravel_index(int(half.argmax()), half.shape)
    again = ac[min(h - 1, 2 * y) % h, min(w - 1, 2 * x) % w]
    if again < peak * 0.5:
        return
    # A period along one axis only: lines of text, ruled paper, table rows -
    # what every text page and screen shot has.
    rows_only = min(int(x), int(y)) <= 3
    report.add(M.Finding(
        M.OVERLAY, "image.tiled_pattern",
        "Repeated pattern across the picture (a tiled watermark, or a regular texture)"
        + (" - along one direction only, as lines of text are" if rows_only else ""),
        severity=M.INFO if rows_only else M.LOW,
        confidence=round(min(0.35 if rows_only else 0.6, peak), 2),
        evidence=f"autocorrelation {peak:.2f} at a shift of ({x}, {y}) px of a {w} x {h} view",
        heuristic=True, detector="pixels"))


def _lsb(im, report: M.FileReport) -> None:
    from PIL import Image

    if im.mode not in ("L", "RGB", "RGBA"):
        report.skipped.append(f"LSB checks: mode {im.mode} is not 8 bits per channel")
        return
    bands = im.getbands()[:3]
    best = None
    for n, band in enumerate(bands):
        channel = im.getchannel(band)
        p, pairs = S.chi_square_lsb(channel.histogram())
        sample = channel
        w, h = channel.size
        side = RS_SAMPLE_SIDE
        if w > side or h > side:
            left, top = max(0, (w - side) // 2), max(0, (h - side) // 2)
            sample = channel.crop((left, top, left + min(w, side), top + min(h, side)))
        try:
            import numpy as np

            rs = S.rs_estimate(array=np.asarray(sample))
        except ImportError:
            small = sample.resize((min(256, sample.width), min(256, sample.height)),
                                  Image.Resampling.NEAREST) if sample.width > 256 else sample
            rows = [list(small.crop((0, y, small.width, y + 1)).getdata())
                    for y in range(small.height)]
            rs = S.rs_estimate(rows=rows)
        rs = None if rs is None else float(rs)
        score = max(float(p) if p >= 0.95 else 0.0, rs if rs is not None and rs >= RS_THRESHOLD else 0.0)
        if score and (best is None or score > best[0]):
            best = (score, band, float(p), pairs, rs)
    if best is None:
        return
    _score, band, p, pairs, rs = best
    confidence = 0.25
    if rs is not None and rs >= RS_THRESHOLD:
        confidence = min(0.8, 0.3 + rs)
    if p >= 0.99:
        confidence = max(confidence, 0.55)
    report.add(M.Finding(
        M.STEGO, "stego.image_lsb",
        "Lowest bits look like hidden data (heuristic; noise and editing can cause this)",
        severity=M.MEDIUM if confidence >= 0.5 else M.LOW, confidence=confidence,
        evidence=f"chi-square p={p:.3f} over {pairs} pairs; RS estimate="
        + ("n/a" if rs is None else f"{rs:.2f}"),
        location={"channel": band}, heuristic=True, detector="stego"))


def scan(path: str, size: int, report: M.FileReport, budget: Budget, options: dict) -> None:
    with open(path, "rb") as fh:
        head = fh.read(64)
    fmt = sniff(head)
    if fmt is None:
        report.error = "not a picture axross can read (JPEG, PNG, WebP, TIFF, GIF, HEIC, AVIF)"
        return
    report.analysed.append(f"image:{fmt}")
    if fmt == "heif":
        _heif(path, size, report, budget)
        report.skipped.append("pixel checks: HEIC / AVIF pictures are not decoded")
        return
    with open(path, "rb") as fh:
        data = fh.read()

    # Each detector on its own (limits.isolate): one that fails or runs out
    # of time leaves the others' findings in the report.
    def metadata(_sub: Budget) -> None:
        fields, error, truncated = MF.image_fields(data)
        if error:
            report.skipped.append(f"metadata: {error}")
        if truncated:
            report.truncated = True
        FC.classify(fields, report, "metadata")

    isolate(report, "metadata", budget, metadata)
    lossless = [fmt in ("png", "tiff")]

    def container(_sub: Budget) -> None:
        if fmt == "jpeg":
            _jpeg(data, report)
        elif fmt == "png":
            _png(data, report)
        elif fmt == "webp":
            lossless[0] = _webp(data, report)
        elif fmt == "tiff":
            _tiff(data, report)

    isolate(report, "container", budget, container)
    if not options.get("pixels", True):
        return
    decoded = []
    isolate(report, "pixels", budget,
            lambda _sub: decoded.append(_open_pixels(data, report, fmt)))
    im = decoded[0] if decoded else None
    if im is None:
        return
    report.analysed.append("pixels")
    isolate(report, "overlay", budget, lambda _sub: _alpha_overlay(im, report))
    isolate(report, "tiled-pattern", budget, lambda _sub: _tiled_pattern(im, report))
    if lossless[0] and fmt != "gif":
        if isolate(report, "stego:lsb", budget, lambda _sub: _lsb(im, report)):
            report.analysed.append("stego:lsb")
    else:
        report.skipped.append(
            "LSB checks: a lossy picture's pixel bits say nothing; DCT-domain hiding "
            "(JSteg, F5, OutGuess) is not analysed")

    def dots(_sub: Budget) -> None:
        found = YD.analyse(im)
        report.analysed.append("printer-dots")
        if found:
            report.add(M.Finding(
                M.TRACKING, "image.printer_dots",
                "Printer tracking dots (yellow dot grid) – heuristic, not decoded",
                severity=M.HIGH, confidence=found["confidence"],
                evidence=f"{found['dots']} yellow specks; period {found['period_x']} x "
                f"{found['period_y']} px (correlation {found['corr_x']} / {found['corr_y']})",
                heuristic=True, detector="printer-dots"))

    isolate(report, "printer-dots", budget, dots)
