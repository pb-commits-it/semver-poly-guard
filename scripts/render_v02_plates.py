#!/usr/bin/env python3
"""Render deterministic light and dark SVG plates for semver-poly-guard v0.2.0 benchmarks.

Usage:
    python3 -I -B scripts/render_v02_plates.py <BENCH.json> <OUT_DIR>

Uses Python 3 standard library only (zero external packages, zero assert statements).
Embeds the four bundled SIL OFL 1.1 WOFF2 fonts from assets/fonts/ as base64 data URIs
and enforces conservative 92%-slot text width checks before writing byte-deterministic SVG.
"""

import base64
import json
import math
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FONTS = (
    ("mono", "Plex", ROOT / "assets/fonts/ibm-plex-mono-latin-400-normal.woff2"),
    ("mono-b", "PlexB", ROOT / "assets/fonts/ibm-plex-mono-latin-600-normal.woff2"),
    ("sans", "Inter", ROOT / "assets/fonts/inter-tight-latin-400-normal.woff2"),
    ("sans-b", "InterB", ROOT / "assets/fonts/inter-tight-latin-600-normal.woff2"),
)

THEMES = {
    "light": {
        "bg": "#EDEBE6",
        "panel": "#E4E1DA",
        "ink": "#1B1B22",
        "muted": "#5C5B63",
        "rule": "#C9C6BE",
        "data": "#1F3FA8",
        "alert": "#D8432A",
    },
    "dark": {
        "bg": "#0A1834",
        "panel": "#102247",
        "ink": "#E9E6DD",
        "muted": "#A9A79F",
        "rule": "#2B3B5E",
        "data": "#8FB0FF",
        "alert": "#EE5C40",
    },
}

W, H = 1200, 560


def escape_xml(s: str) -> str:
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def estimate_width(font_key: str, size: float, text: str) -> float:
    """Conservative advance-width estimate in px for Inter Tight and IBM Plex Mono."""
    if font_key.startswith("mono"):
        factor = 0.62 if font_key.endswith("-b") else 0.60
        return len(text) * size * factor
    wide = set("MW@#%&")
    narrow = set("ilIjtf1.,:;!|()[]' ")
    base = 0.56 if font_key.endswith("-b") else 0.53
    total = 0.0
    for ch in text:
        if ch in narrow:
            total += size * 0.30
        elif ch in wide:
            total += size * 0.80
        elif ch.isupper():
            total += size * (base + 0.08)
        else:
            total += size * base
    return total


def svg_text(
    x: float,
    y: float,
    s: str,
    font_key: str,
    size: float,
    fill: str,
    anchor: str = "start",
    slot: float | None = None,
) -> str:
    if slot is not None:
        w = estimate_width(font_key, size, s)
        if w > slot * 0.92:
            raise SystemExit(
                f"ERROR: label {s!r} estimated width {w:.1f}px exceeds 92% of {slot:.1f}px slot"
            )
    fam = {"mono": "Plex", "mono-b": "PlexB", "sans": "Inter", "sans-b": "InterB"}[font_key]
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-family="{fam}" font-size="{size:.1f}" '
        f'fill="{fill}" text-anchor="{anchor}">{escape_xml(s)}</text>'
    )


def build_font_faces() -> str:
    rules = []
    for _key, fam, path in FONTS:
        if not path.is_file():
            raise SystemExit(f"ERROR: missing bundled font {path}")
        b64 = base64.b64encode(path.read_bytes()).decode("ascii")
        rules.append(
            f"@font-face{{font-family:{fam};src:url(data:font/woff2;base64,{b64}) format('woff2');}}"
        )
    return "".join(rules)


def validate_bench(data: dict) -> tuple[list[dict], list[dict]]:
    diamonds = data.get("diamonds")
    fixtures = data.get("fixtures")
    if not isinstance(diamonds, list) or len(diamonds) < 5:
        raise SystemExit("ERROR: bench JSON must contain at least 5 diamond rows")
    if not isinstance(fixtures, list) or len(fixtures) < 5:
        raise SystemExit("ERROR: bench JSON must contain at least 5 fixture rows")
    range_ops = data.get("range_ops_per_sec")
    if not isinstance(range_ops, (int, float)) or range_ops <= 0:
        raise SystemExit("ERROR: bench JSON has invalid range_ops_per_sec")
    diamonds_sorted = sorted(diamonds, key=lambda r: int(r["depth"]))
    fixtures_sorted = sorted(fixtures, key=lambda r: str(r["fixture"]))
    return diamonds_sorted, fixtures_sorted


def render_theme(theme_name: str, data: dict, faces_css: str) -> str:
    t = THEMES[theme_name]
    diamonds, fixtures = validate_bench(data)

    ops_per_sec = float(data["range_ops_per_sec"])
    us_per_op = float(data["range_median_us_per_op"])
    host = data.get("host", {})
    arch = str(host.get("arch", "x86_64"))
    os_name = str(host.get("os", "linux"))
    cpus = int(host.get("logical_cpus", 1))
    dmax = diamonds[-1]

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">',
        f"<style>{faces_css}</style>",
        f'<rect x="0" y="0" width="{W}" height="{H}" fill="{t["bg"]}"/>',
    ]

    # Header
    parts.append(
        svg_text(
            48.0,
            52.0,
            "semver-poly-guard v0.2.0 — Solver Scaling, Range Algebra & Snapshot Diffs",
            "sans-b",
            22.0,
            t["ink"],
            slot=1100.0,
        )
    )
    parts.append(
        svg_text(
            48.0,
            78.0,
            f"CPU-only release benchmark ({os_name}/{arch}, {cpus} logical CPUs, median of 5 runs after warm-up)",
            "sans",
            13.0,
            t["muted"],
            slot=1100.0,
        )
    )
    parts.append(f'<line x1="48" y1="94" x2="1152" y2="94" stroke="{t["rule"]}" stroke-width="1"/>')

    # Top KPI strip (3 cards)
    cards = [
        (
            "RANGE ALGEBRA",
            f"{ops_per_sec / 1000.0:.1f}k ops/s",
            f"{us_per_op:.1f} us/op (semver + cargo + pep440)",
        ),
        (
            f"CDCL DIAMOND D={int(dmax['depth'])}",
            f"{int(dmax['conflicts'])} conflicts",
            f"{float(dmax['median_ms']):.2f} ms solve, {int(dmax['decisions'])} decisions (2^{int(dmax['depth'])} states)",
        ),
        (
            f"1-MINIMAL MUS D={int(dmax['depth'])}",
            f"{float(dmax['mus_ms']):.2f} ms",
            f"|W| = {int(dmax['mus_size'])} verified minimal constraints",
        ),
    ]
    card_w = 352.0
    for idx, (label, big, sub) in enumerate(cards):
        cx = 48.0 + idx * (card_w + 24.0)
        parts.append(
            f'<rect x="{cx:.1f}" y="112" width="{card_w:.1f}" height="82" rx="6" fill="{t["panel"]}" stroke="{t["rule"]}" stroke-width="1"/>'
        )
        parts.append(svg_text(cx + 16.0, 134.0, label, "mono-b", 11.0, t["muted"], slot=card_w - 32.0))
        parts.append(svg_text(cx + 16.0, 162.0, big, "mono-b", 22.0, t["data"], slot=card_w - 32.0))
        parts.append(svg_text(cx + 16.0, 182.0, sub, "sans", 11.5, t["muted"], slot=card_w - 32.0))

    # Left panel: Chained degenerate_diamond(D, unsat=true) scaling chart
    lx, ly, lw, lh = 48.0, 224.0, 560.0, 290.0
    parts.append(
        f'<rect x="{lx:.1f}" y="{ly:.1f}" width="{lw:.1f}" height="{lh:.1f}" rx="6" fill="{t["panel"]}" stroke="{t["rule"]}" stroke-width="1"/>'
    )
    parts.append(
        svg_text(
            lx + 18.0,
            ly + 28.0,
            "Chained Degenerate-Diamond CDCL Scaling (UNSAT)",
            "sans-b",
            14.5,
            t["ink"],
            slot=lw - 36.0,
        )
    )
    parts.append(
        svg_text(
            lx + 18.0,
            ly + 46.0,
            "Conflicts (solid) vs 4D theoretical bound (dashed) across 2^D search space",
            "sans",
            11.5,
            t["muted"],
            slot=lw - 36.0,
        )
    )

    px0, py0, pw, ph = lx + 64.0, ly + 72.0, lw - 92.0, lh - 120.0
    max_d = max(int(r["depth"]) for r in diamonds)
    max_y = max(4 * max_d, max(int(r["conflicts"]) for r in diamonds), 1)
    y_ceil = math.ceil(max_y / 40.0) * 40.0

    def map_x(d_val: float) -> float:
        return px0 + (d_val / float(max_d)) * pw

    def map_y(c_val: float) -> float:
        return py0 + ph - (c_val / y_ceil) * ph

    # Grid lines and y ticks
    for step in range(5):
        yv = (y_ceil / 4.0) * step
        yy = map_y(yv)
        parts.append(
            f'<line x1="{px0:.1f}" y1="{yy:.1f}" x2="{px0 + pw:.1f}" y2="{yy:.1f}" stroke="{t["rule"]}" stroke-width="1"/>'
        )
        parts.append(
            svg_text(px0 - 8.0, yy + 4.0, f"{int(round(yv))}", "mono", 10.5, t["muted"], anchor="end", slot=52.0)
        )

    # 4*D dashed bound line
    parts.append(
        f'<line x1="{map_x(0.0):.1f}" y1="{map_y(0.0):.1f}" x2="{map_x(float(max_d)):.1f}" y2="{map_y(4.0 * max_d):.1f}" '
        f'stroke="{t["alert"]}" stroke-width="1.5" stroke-dasharray="5 4"/>'
    )
    parts.append(
        svg_text(
            map_x(float(max_d)) - 4.0,
            map_y(4.0 * max_d) - 6.0,
            "4D bound",
            "mono",
            10.5,
            t["alert"],
            anchor="end",
            slot=100.0,
        )
    )

    # Measured conflicts polyline & dots
    pts = " ".join(f"{map_x(float(r['depth'])):.1f},{map_y(float(r['conflicts'])):.1f}" for r in diamonds)
    parts.append(f'<polyline points="{pts}" fill="none" stroke="{t["data"]}" stroke-width="2.5"/>')
    for r in diamonds:
        dx = map_x(float(r["depth"]))
        dy = map_y(float(r["conflicts"]))
        parts.append(f'<circle cx="{dx:.1f}" cy="{dy:.1f}" r="4.5" fill="{t["data"]}"/>')
        parts.append(
            svg_text(
                dx,
                py0 + ph + 18.0,
                f"D={int(r['depth'])}",
                "mono",
                10.5,
                t["muted"],
                anchor="middle",
                slot=64.0,
            )
        )
        parts.append(
            svg_text(
                dx,
                dy - 9.0,
                f"{int(r['conflicts'])}",
                "mono-b",
                10.0,
                t["ink"],
                anchor="middle",
                slot=48.0,
            )
        )

    # Right panel: Snapshot + SHA-256 + Diff fixture timings (horizontal bars)
    rx, ry, rw, rh = 632.0, 224.0, 520.0, 290.0
    parts.append(
        f'<rect x="{rx:.1f}" y="{ry:.1f}" width="{rw:.1f}" height="{rh:.1f}" rx="6" fill="{t["panel"]}" stroke="{t["rule"]}" stroke-width="1"/>'
    )
    parts.append(
        svg_text(
            rx + 18.0,
            ry + 28.0,
            "Snapshot Verify + Diff Latency (Built-in Fixtures)",
            "sans-b",
            14.5,
            t["ink"],
            slot=rw - 36.0,
        )
    )
    parts.append(
        svg_text(
            rx + 18.0,
            ry + 46.0,
            "Median ms: SHA-256 snapshot save/verify (solid) + pinned diff (outline)",
            "sans",
            11.5,
            t["muted"],
            slot=rw - 36.0,
        )
    )

    max_ms = max(
        (float(r["snapshot_verify_ms"]) + float(r["diff_median_ms"]) for r in fixtures),
        default=1.0,
    )
    bar_max_ms = max(max_ms * 1.15, 1.0)
    bar_x0 = rx + 116.0
    bar_w = rw - 236.0
    row_h = 38.0
    for idx, r in enumerate(fixtures):
        y_top = ry + 76.0 + idx * row_h
        name = str(r["fixture"])
        s_ms = float(r["snapshot_verify_ms"])
        d_ms = float(r["diff_median_ms"])
        tot_ms = s_ms + d_ms
        sw = max(2.0, (s_ms / bar_max_ms) * bar_w)
        dw = max(2.0, (d_ms / bar_max_ms) * bar_w)

        parts.append(
            svg_text(bar_x0 - 12.0, y_top + 16.0, name, "mono-b", 11.5, t["ink"], anchor="end", slot=96.0)
        )
        parts.append(
            f'<rect x="{bar_x0:.1f}" y="{y_top + 3.0:.1f}" width="{sw:.1f}" height="18.0" rx="2" fill="{t["data"]}"/>'
        )
        parts.append(
            f'<rect x="{bar_x0 + sw + 2.0:.1f}" y="{y_top + 3.0:.1f}" width="{dw:.1f}" height="18.0" rx="2" '
            f'fill="none" stroke="{t["alert"]}" stroke-width="1.8"/>'
        )
        parts.append(
            svg_text(
                bar_x0 + bar_w + 14.0,
                y_top + 16.0,
                f"{tot_ms:.2f} ms",
                "mono",
                11.0,
                t["muted"],
                slot=96.0,
            )
        )

    # Footer
    parts.append(
        svg_text(
            48.0,
            540.0,
            "Generated offline by scripts/render_v02_plates.py from release examples/solver_bench --json",
            "mono",
            10.5,
            t["muted"],
            slot=1100.0,
        )
    )
    parts.append("</svg>\n")
    return "".join(parts)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        sys.stderr.write("Usage: render_v02_plates.py <BENCH.json> <OUT_DIR>\n")
        return 2
    bench_path = pathlib.Path(argv[1])
    out_dir = pathlib.Path(argv[2])
    if not bench_path.is_file():
        sys.stderr.write(f"ERROR: benchmark JSON not found: {bench_path}\n")
        return 2
    data = json.loads(bench_path.read_text(encoding="utf-8"))
    out_dir.mkdir(parents=True, exist_ok=True)
    faces_css = build_font_faces()
    for theme in ("light", "dark"):
        svg = render_theme(theme, data, faces_css)
        (out_dir / f"v02-solver-{theme}.svg").write_text(svg, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
