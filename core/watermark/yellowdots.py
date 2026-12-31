"""Printer tracking dots (machine identification code) - a heuristic (no Qt).

Many colour laser printers add a faint grid of yellow dots to every page
that encodes the printer's serial number and the print time. In a scan or
photo of such a page at 300 dpi or more the dots are small, isolated,
yellow specks on the light paper whose rows and columns repeat with a
fixed period. This module looks for exactly that: it does not decode the
code, and yellow paper, yellow ink in the picture, a JPEG's colour
subsampling (which smears and weakens the dots) and low resolutions make
it miss or see dots that are not there.
"""

from __future__ import annotations

#: Pixels analysed at most (the picture is cropped to its centre beyond).
MAX_PIXELS = 24_000_000


def _autocorr_peak(profile: list[float], lo: int, hi: int) -> tuple[int, float]:
    n = len(profile)
    if n < hi * 2:
        hi = n // 2
    if hi <= lo:
        return 0, 0.0
    mean = sum(profile) / n
    x = [v - mean for v in profile]
    var = sum(v * v for v in x)
    if var <= 0:
        return 0, 0.0
    best, best_lag = 0.0, 0
    for lag in range(lo, hi):
        s = 0.0
        for i in range(n - lag):
            s += x[i] * x[i + lag]
        r = s / var * n / (n - lag)
        if r > best:
            best, best_lag = r, lag
    return best_lag, best


def analyse(im) -> dict | None:
    """``{"dots", "share", "period_x", "period_y", "corr_x", "corr_y",
    "confidence"}`` when *im* (a Pillow image) looks like a page with
    tracking dots, else None."""
    from PIL import Image, ImageChops, ImageFilter

    if im.mode not in ("RGB", "RGBA", "P", "CMYK"):
        return None
    rgb = im.convert("RGB")
    w, h = rgb.size
    if w * h > MAX_PIXELS:
        scale = (MAX_PIXELS / (w * h)) ** 0.5
        cw, ch = int(w * scale), int(h * scale)
        left, top = (w - cw) // 2, (h - ch) // 2
        rgb = rgb.crop((left, top, left + cw, top + ch))
        w, h = rgb.size
    if w < 300 or h < 300:
        return None
    r, g, b = rgb.split()
    lum_hist = rgb.convert("L").histogram()
    light = sum(lum_hist[200:]) / float(w * h)
    if light < 0.55:
        return None  # not a page on light paper
    rg = ImageChops.darker(r, g)
    yellow = ImageChops.subtract(rg, b).point(lambda v: 255 if v >= 22 else 0)
    bright = rg.point(lambda v: 255 if v >= 170 else 0)
    mask = ImageChops.multiply(yellow, bright)
    count = mask.histogram()[255]
    share = count / float(w * h)
    if count < 40 or share > 0.02:
        return None
    big = mask.filter(ImageFilter.MinFilter(5)).histogram()[255]
    if big > count * 0.05:
        return None  # yellow areas, not specks
    rows = list(mask.resize((1, h), Image.Resampling.BOX).getdata())
    cols = list(mask.resize((w, 1), Image.Resampling.BOX).getdata())
    rows = [float(v) for v in rows[:4000]]
    cols = [float(v) for v in cols[:4000]]
    py, cy = _autocorr_peak(rows, 6, 400)
    px, cx = _autocorr_peak(cols, 6, 400)
    if min(cx, cy) < 0.25:
        return None
    confidence = round(min(0.75, 0.25 + 0.5 * min(cx, cy)), 2)
    return {"dots": count, "share": share, "period_x": px, "period_y": py,
            "corr_x": round(cx, 2), "corr_y": round(cy, 2), "confidence": confidence}
