#!/usr/bin/env python3
"""Draw the README figure from measured backtest results, in light and dark themes.

Usage: scripts/figure.py DEV.json HOLDOUT.json OUT_DIR

Every mark is a number from the two backtest files: one square per case (outcome) and one dot per package pair
(median wall time). Fonts are the bundled WOFF2 files, embedded as data URIs; every label's width is measured with
the font's own advance widths and must leave at least 8 % headroom inside its slot (the script fails otherwise).
Run with: uv run --no-project --with 'fonttools[woff]==4.69.1' python scripts/figure.py ...
"""

import base64
import json
import math
import sys
from pathlib import Path

from fontTools.ttLib import TTFont

ROOT = Path(__file__).resolve().parent.parent
FONTS = {
    "mono": ROOT / "assets/fonts/ibm-plex-mono-latin-400-normal.woff2",
    "mono-b": ROOT / "assets/fonts/ibm-plex-mono-latin-600-normal.woff2",
    "sans": ROOT / "assets/fonts/inter-tight-latin-400-normal.woff2",
    "sans-b": ROOT / "assets/fonts/inter-tight-latin-600-normal.woff2",
}
THEMES = {
    "light": {"bg": "#EDEBE6", "ink": "#1B1B22", "muted": "#5C5B63", "rule": "#C9C6BE", "data": "#1F3FA8", "alert": "#D8432A"},
    "dark": {"bg": "#0A1834", "ink": "#E9E6DD", "muted": "#A9A79F", "rule": "#2B3B5E", "data": "#8FB0FF", "alert": "#EE5C40"},
}
W, H = 1200, 560


class Measure:
    def __init__(self):
        self.fonts = {k: TTFont(v) for k, v in FONTS.items()}

    def width(self, font: str, size: float, text: str) -> float:
        f = self.fonts[font]
        cmap = f.getBestCmap()
        hmtx = f["hmtx"]
        upm = f["head"].unitsPerEm
        total = 0
        for ch in text:
            g = cmap.get(ord(ch))
            total += hmtx[g][0] if g else upm * 0.6
        return total * size / upm


M = Measure()
CHECKS: list[str] = []


def text(x, y, s, font, size, fill, anchor="start", slot=None):
    if slot is not None:
        w = M.width(font, size, s)
        if w > slot * 0.92:
            raise SystemExit(f"label {s!r} is {w:.0f}px wide, more than 92% of its {slot}px slot")
        CHECKS.append(f"{s!r}: {w:.0f}/{slot}px")
    fam = {"mono": "Plex", "mono-b": "PlexB", "sans": "Inter", "sans-b": "InterB"}[font]
    esc = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f'<text x="{x:.1f}" y="{y:.1f}" font-family="{fam}" font-size="{size}" fill="{fill}" text-anchor="{anchor}">{esc}</text>'


def font_faces() -> str:
    out = []
    for key, fam in (("mono", "Plex"), ("mono-b", "PlexB"), ("sans", "Inter"), ("sans-b", "InterB")):
        b64 = base64.b64encode(FONTS[key].read_bytes()).decode()
        out.append(f"@font-face{{font-family:{fam};src:url(data:font/woff2;base64,{b64}) format('woff2');}}")
    return "".join(out)


def strip(rows, x0, y0, cols, cell, t):
    order = {"caught": 0, "flagged": 1, "indeterminate": 2, "missed": 3}
    rows = sorted(rows, key=lambda r: (order[r["outcome"]], r["ecosystem"], r["id"]))
    parts = []
    for i, r in enumerate(rows):
        cx = x0 + (i % cols) * cell
        cy = y0 + (i // cols) * cell
        s = cell - 4
        o = r["outcome"]
        if o == "caught":
            parts.append(f'<rect x="{cx}" y="{cy}" width="{s}" height="{s}" fill="{t["data"]}"/>')
        elif o == "flagged":
            parts.append(f'<rect x="{cx + 1}" y="{cy + 1}" width="{s - 2}" height="{s - 2}" fill="none" stroke="{t["data"]}" stroke-width="2"/>')
        elif o == "indeterminate":
            parts.append(f'<rect x="{cx + 1}" y="{cy + 1}" width="{s - 2}" height="{s - 2}" fill="none" stroke="{t["muted"]}" stroke-width="2" stroke-dasharray="3 2"/>')
        else:
            parts.append(f'<rect x="{cx}" y="{cy}" width="{s}" height="{s}" fill="{t["alert"]}"/>')
    return "".join(parts)


def latency(rows, x0, y0, w, t):
    vals = sorted(r["median_seconds"] * 1000 for r in rows if r.get("median_seconds"))
    lo, hi = 1.0, 30000.0
    def X(ms):
        return x0 + w * (math.log10(max(lo, min(hi, ms))) - math.log10(lo)) / (math.log10(hi) - math.log10(lo))
    parts = [f'<line x1="{x0}" y1="{y0}" x2="{x0 + w}" y2="{y0}" stroke="{t["rule"]}" stroke-width="1"/>']
    for tick in (1, 10, 100, 1000, 10000):
        parts.append(f'<line x1="{X(tick):.1f}" y1="{y0 - 4}" x2="{X(tick):.1f}" y2="{y0 + 4}" stroke="{t["muted"]}"/>')
        label = f"{tick} ms" if tick < 1000 else f"{tick // 1000} s"
        parts.append(text(X(tick), y0 + 22, label, "mono", 12, t["muted"], "middle", slot=70))
    parts.append(f'<line x1="{X(500):.1f}" y1="{y0 - 34}" x2="{X(500):.1f}" y2="{y0 + 6}" stroke="{t["alert"]}" stroke-dasharray="4 3"/>')
    parts.append(text(X(500) + 6, y0 - 38, "500 ms", "mono", 12, t["alert"], slot=70))
    for i, v in enumerate(vals):
        jitter = (i % 5) * 5 - 10
        parts.append(f'<circle cx="{X(v):.1f}" cy="{y0 - 14 + jitter * 0.6:.1f}" r="3.2" fill="{t["data"]}" fill-opacity="0.85"/>')
    n = len(vals)
    p50 = vals[max(0, math.ceil(0.5 * n) - 1)]
    p95 = vals[max(0, math.ceil(0.95 * n) - 1)]
    return "".join(parts), p50, p95, n


def main():
    dev = json.loads(Path(sys.argv[1]).read_text())
    hold = json.loads(Path(sys.argv[2]).read_text())
    out = Path(sys.argv[3])
    out.mkdir(parents=True, exist_ok=True)
    faces = font_faces()
    for name, t in THEMES.items():
        CHECKS.clear()
        dr, hr = dev["rows"], hold["rows"]
        dc = sum(r["outcome"] == "caught" for r in dr)
        hc = sum(r["outcome"] == "caught" for r in hr)
        lat_rows = dr + hr
        loads = [x["host"][k] for x in (dev, hold) for k in ("load_1min_before", "load_1min_after")]
        load_lo, load_hi = min(loads), max(loads)
        tvals = [x["host"].get(k) for x in (dev, hold) for k in ("nvme_temp_c_before", "nvme_temp_c_after")]
        tvals = [v for v in tvals if v is not None]
        temps = f", NVMe {min(tvals)}-{max(tvals)} °C" if tvals else ""
        lat, p50, p95, n = latency(lat_rows, 80, 470, 1040, t)
        body = [
            f'<rect width="{W}" height="{H}" fill="{t["bg"]}"/>',
            text(80, 64, "semver-poly-guard: backtest on real releases", "sans-b", 26, t["ink"], slot=760),
            text(80, 92, "Each square is one historical minor or patch release with a verified breaking change.", "sans", 15, t["muted"], slot=760),
            f'<line x1="80" y1="112" x2="1120" y2="112" stroke="{t["rule"]}"/>',
            text(80, 146, f"Development corpus (non-blind): {dc} of {len(dr)} caught", "sans-b", 16, t["ink"], slot=520),
            strip(dr, 80, 162, 18, 26, t),
            text(640, 146, f"Holdout (rules frozen first): {hc} of {len(hr)} caught", "sans-b", 16, t["ink"], slot=480),
            strip(hr, 640, 162, 18, 26, t),
            f'<rect x="80" y="280" width="12" height="12" fill="{t["data"]}"/>',
            text(100, 291, "caught", "mono", 12, t["ink"], slot=90),
            f'<rect x="200" y="280" width="12" height="12" fill="none" stroke="{t["data"]}" stroke-width="2"/>',
            text(220, 291, "flagged for review", "mono", 12, t["ink"], slot=170),
            f'<rect x="400" y="280" width="12" height="12" fill="none" stroke="{t["muted"]}" stroke-width="2" stroke-dasharray="3 2"/>',
            text(420, 291, "indeterminate", "mono", 12, t["ink"], slot=130),
            f'<rect x="570" y="280" width="12" height="12" fill="{t["alert"]}"/>',
            text(590, 291, "missed", "mono", 12, t["ink"], slot=90),
            f'<line x1="80" y1="330" x2="1120" y2="330" stroke="{t["rule"]}"/>',
            text(80, 364, f"Wall time per pair, archive bytes to verdict (median of 5 runs, n = {n})", "sans-b", 16, t["ink"], slot=760),
            text(80, 388, f"p50 {p50:.0f} ms · p95 {p95:.0f} ms · log scale", "mono", 13, t["muted"], slot=520),
            lat,
            text(1120, 540, f"Release build, one process per pair, shared 16-CPU host, 1-min load {load_lo:.0f}-{load_hi:.0f}{temps}.", "mono", 11, t["muted"], "end", slot=760),
        ]
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
            f'aria-label="Backtest: {dc} of {len(dr)} development cases and {hc} of {len(hr)} holdout cases caught; '
            f'median wall time {p50:.0f} ms, p95 {p95:.0f} ms">'
            f"<style>{faces}</style>" + "".join(body) + "</svg>\n"
        )
        (out / f"backtest-{name}.svg").write_text(svg)
        print(f"{name}: {len(CHECKS)} labels fit with >= 8% headroom")


if __name__ == "__main__":
    main()
