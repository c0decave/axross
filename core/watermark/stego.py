"""Statistical steganography heuristics (no Qt). All results are heuristic.

* :func:`chi_square_lsb` - Westfeld & Pfitzmann's "pairs of values" test:
  embedding a message in the lowest bit equalises the counts of 2k and
  2k+1. Returns the probability that the counts were equalised.
* :func:`rs_estimate` - Fridrich, Goljan & Du's RS analysis: the share of
  pixels whose lowest bit was overwritten, from how flipping the LSBs of
  pixel groups changes their smoothness.
* :func:`echo_delay` - echo hiding puts a short echo (about 0.5-3 ms) into
  audio; the cepstrum of short frames then peaks at the same delay in most
  frames. numpy only.

None of them extracts anything. Natural noise, editing, resampling and
synthetic pictures move these statistics too: the callers report a
confidence and the caveat with every finding.
"""

from __future__ import annotations

import math

#: Minimum expected count of a value pair that enters the chi-square sum.
MIN_EXPECTED = 5.0


def _gammainc_lower_regularized(a: float, x: float) -> float:
    """P(a, x), the regularised lower incomplete gamma function."""
    if x <= 0:
        return 0.0
    if x < a + 1:
        term = total = 1.0 / a
        n = a
        for _ in range(10000):
            n += 1
            term *= x / n
            total += term
            if abs(term) < abs(total) * 1e-12:
                break
        return min(1.0, total * math.exp(-x + a * math.log(x) - math.lgamma(a)))
    # Continued fraction for Q(a, x) (Lentz).
    tiny = 1e-300
    b = x + 1 - a
    c = 1 / tiny
    d = 1 / b
    h = d
    for i in range(1, 10000):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = tiny if abs(d) < tiny else d
        c = b + an / c
        c = tiny if abs(c) < tiny else c
        d = 1 / d
        delta = d * c
        h *= delta
        if abs(delta - 1) < 1e-12:
            break
    q = math.exp(-x + a * math.log(x) - math.lgamma(a)) * h
    return max(0.0, 1.0 - q)


def _chi(histogram, start: int) -> tuple[float, int]:
    chi = 0.0
    pairs = 0
    for k in range(start, len(histogram) - 1, 2):
        a, b = histogram[k], histogram[k + 1]
        expected = (a + b) / 2.0
        if expected < MIN_EXPECTED:
            continue
        chi += (a - expected) ** 2 / expected
        pairs += 1
    return chi, pairs


def chi_square_lsb(histogram) -> tuple[float, int]:
    """``(p, pairs)``: the probability that the value pairs of *histogram*
    (counts per value, any length) were equalised by LSB embedding, and
    how many pairs entered the test. ``(0.0, 0)`` when too few did.

    A smooth histogram has nearly equal neighbours anyway; so the pairs
    (2k, 2k+1) must also be much more alike than the shifted pairs
    (2k+1, 2k+2), which embedding leaves as they were - else p is 0."""
    chi, pairs = _chi(histogram, 0)
    if pairs < 8:
        return 0.0, pairs
    shifted, shifted_pairs = _chi(histogram, 1)
    if shifted_pairs < 8 or shifted / shifted_pairs < 2.0 * max(chi / pairs, 0.5):
        return 0.0, pairs
    df = pairs - 1
    p = 1.0 - _gammainc_lower_regularized(df / 2.0, chi / 2.0)
    return float(p), pairs


# -- RS analysis -------------------------------------------------------------------

_MASK = (0, 1, 1, 0)


def _flip(x: int) -> int:
    return x ^ 1


def _flip_neg(x: int) -> int:
    # F-1: -1 <-> 0, 1 <-> 2, 3 <-> 4 ...
    return ((x + 1) ^ 1) - 1


def _smoothness(group) -> int:
    return sum(abs(group[i + 1] - group[i]) for i in range(len(group) - 1))


def _rs_counts(rows, flip_all: bool) -> tuple[float, float, float, float]:
    """Relative counts R_M, S_M, R_-M, S_-M over 4-pixel groups."""
    rm = sm = rn = sn = 0
    total = 0
    for row in rows:
        if flip_all:
            row = [x ^ 1 for x in row]
        for i in range(0, len(row) - 3, 4):
            g = row[i:i + 4]
            f0 = _smoothness(g)
            gp = [(_flip(x) if m else x) for x, m in zip(g, _MASK)]
            gn = [(_flip_neg(x) if m else x) for x, m in zip(g, _MASK)]
            fp, fn = _smoothness(gp), _smoothness(gn)
            rm += fp > f0
            sm += fp < f0
            rn += fn > f0
            sn += fn < f0
            total += 1
    if not total:
        return 0.0, 0.0, 0.0, 0.0
    return rm / total, sm / total, rn / total, sn / total


def _rs_counts_numpy(arr, flip_all: bool):
    import numpy as np

    a = arr.astype(np.int32)
    if flip_all:
        a = a ^ 1
    w = (a.shape[1] // 4) * 4
    g = a[:, :w].reshape(-1, 4)
    mask = np.array(_MASK, dtype=bool)

    def smooth(x):
        return np.abs(np.diff(x, axis=1)).sum(axis=1)

    f0 = smooth(g)
    gp = np.where(mask, g ^ 1, g)
    gn = np.where(mask, ((g + 1) ^ 1) - 1, g)
    fp, fn = smooth(gp), smooth(gn)
    n = float(len(g)) or 1.0
    return ((fp > f0).sum() / n, (fp < f0).sum() / n, (fn > f0).sum() / n, (fn < f0).sum() / n)


def rs_estimate(rows=None, array=None) -> float | None:
    """The estimated share of overwritten LSBs (0-1) of one 8-bit channel,
    given as *rows* (lists of ints) or a 2-D numpy *array*; None when the
    equation has no real root or the sample is too small."""
    if array is not None:
        if array.size < 4096:
            return None
        rm, sm, rn, sn = _rs_counts_numpy(array, False)
        rm1, sm1, rn1, sn1 = _rs_counts_numpy(array, True)
    else:
        rows = [list(r) for r in rows]
        if sum(len(r) for r in rows) < 4096:
            return None
        rm, sm, rn, sn = _rs_counts(rows, False)
        rm1, sm1, rn1, sn1 = _rs_counts(rows, True)
    d0, d1 = rm - sm, rm1 - sm1
    dn0, dn1 = rn - sn, rn1 - sn1
    a = 2 * (d1 + d0)
    b = dn0 - dn1 - d1 - 3 * d0
    c = d0 - dn0
    if abs(a) < 1e-12:
        if abs(b) < 1e-12:
            return None
        x = -c / b
    else:
        disc = b * b - 4 * a * c
        if disc < 0:
            return None
        r1 = (-b + math.sqrt(disc)) / (2 * a)
        r2 = (-b - math.sqrt(disc)) / (2 * a)
        x = r1 if abs(r1) < abs(r2) else r2
    if abs(x - 0.5) < 1e-12:
        return None
    p = x / (x - 0.5)
    return max(0.0, min(1.0, p))


# -- audio -----------------------------------------------------------------------------


def sample_histogram(samples, span: int = 4096) -> list[int]:
    """Counts of the sample values in [-span/2, span/2) (the busy middle
    of 16-bit audio), indexed from -span/2."""
    half = span // 2
    hist = [0] * span
    for s in samples:
        if -half <= s < half:
            hist[s + half] += 1
    return hist


def echo_delay(samples, rate: int, frame: int = 2048) -> tuple[int, float, float] | None:
    """``(delay in samples, share of frames that peak there, peak height
    over its neighbours)`` of the most common cepstral peak between 0.5 and
    4 ms, or None (no numpy, too short)."""
    try:
        import numpy as np
    except ImportError:
        return None
    x = np.asarray(samples, dtype=np.float64)
    if len(x) < frame * 8:
        return None
    lo = max(8, int(rate * 0.0005))
    hi = min(frame // 2 - 1, int(rate * 0.004))
    if hi <= lo + 2:
        return None
    count = min(len(x) // frame, 400)
    frames = x[: count * frame].reshape(count, frame)
    energy = (frames ** 2).mean(axis=1)
    frames = frames[energy > max(1e-9, float(np.median(energy)) * 0.1)]
    if len(frames) < 8:
        return None
    window = np.hanning(frame)
    spec = np.abs(np.fft.rfft(frames * window, axis=1)) + 1e-9
    ceps = np.fft.irfft(np.log(spec), axis=1)[:, lo:hi]
    peaks = ceps.argmax(axis=1)
    values, counts = np.unique(peaks, return_counts=True)
    best = int(values[counts.argmax()])
    near = np.abs(peaks - best) <= 1
    share = float(near.mean())
    # A sharp spike, not the slope of the spectral envelope: the peak over
    # its neighbours 2 to 6 samples away.
    mean = ceps.mean(axis=0)
    around = [i for i in range(best - 6, best + 7) if abs(i - best) >= 2 and 0 <= i < len(mean)]
    base = float(np.abs(mean[around]).mean()) if around else 0.0
    height = float(mean[best] / (base + 1e-12))
    return best + lo, share, height


def silence_lsb(samples, window: int = 1024) -> tuple[int, int, float] | None:
    """LSB replacement over digital silence: windows whose samples are all 0
    in a clean recording hold only 0 and 1 (or -1 and 0) about half and
    half once their lowest bits carry data - dither noise has both signs.
    ``(silent windows, such windows, share of odd samples in them)``."""
    silent = 0
    hits = 0
    odd = total = 0
    for start in range(0, len(samples) - window + 1, window):
        chunk = samples[start:start + window]
        lo, hi = min(chunk), max(chunk)
        if lo < -1 or hi > 1:
            continue
        silent += 1
        if (lo, hi) in ((0, 1), (-1, 0)):
            n = sum(s & 1 for s in chunk)
            if 0.3 <= n / window <= 0.7:
                hits += 1
                odd += n
                total += window
    if not silent:
        return None
    return silent, hits, (odd / total if total else 0.0)
