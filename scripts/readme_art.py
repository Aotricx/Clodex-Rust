#!/usr/bin/env python3
"""Generates the README graphics (hero, stat tiles, benchmark charts) as SVG.

Standard library only. Every graphic is written twice, for GitHub's light and
dark themes, and the README picks one with <picture> + prefers-color-scheme.

    python3 scripts/readme_art.py rust docs/assets
    python3 scripts/readme_art.py go   ../Clodex/docs/assets

Benchmark numbers come from tests/load.rs (loopback fake upstream, macOS arm64,
release builds) and are recorded in docs/BENCHMARKS.md.
"""

import base64
import os
import sys
from html import escape

FONT = 'system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif'

# Reference palette (validated categorical slots 1 and 2, chrome and ink).
THEMES = {
    "light": {
        "surface": "#ffffff",
        "plane": "#f6f8fa",
        "ink": "#191919",
        "ink2": "#666666",
        "grid": "#e7e7e7",
        "axis": "#c2c2c2",
        "border": "rgba(11,11,11,0.10)",
        "rust": "#257de0",
        "go": "#f47230",
        "glow1": "#cce3fd",
        "glow2": "#ffe4d4",
        "node": "#ffffff",
    },
    "dark": {
        "surface": "#0d1117",
        "plane": "#161b22",
        "ink": "#efefef",
        "ink2": "#9c9c9c",
        "grid": "#262c36",
        "axis": "#474747",
        "border": "rgba(255,255,255,0.10)",
        "rust": "#338ced",
        "go": "#e76624",
        "glow1": "#0f2a4d",
        "glow2": "#3a1d0e",
        "node": "#161b22",
    },
}

# --- Measurements (see docs/BENCHMARKS.md) --------------------------------
BENCH = [
    # title, unit, rust, go, lower_is_better, decimals
    ("Release binary size", "MB", 3.8, 22.2, True, 1),
    ("Peak memory, 30-min soak", "MiB", 11.1, 43.8, True, 1),
    ("Warm startup", "ms", 12.6, 24.0, True, 1),
    ("Added latency p50, 240 clients", "ms", 31.7, 30.9, True, 1),
    ("Added latency p99, 240 clients", "ms", 42.7, 40.5, True, 1),
    ("Throughput, 240 clients", "req/s", 699.8, 704.6, False, 0),
]
SOAK_MINUTES = [0, 0.5, 5, 10, 15, 20, 25, 30]
SOAK_RUST = [15744, 11376, 10400, 10480, 10496, 10560, 10608, 10656]  # KiB
SOAK_GO = [35728, 43600, 42528, 43616, 44144, 44208, 44288, 44304]  # KiB


def svg(width, height, body, title):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{escape(title)}">\n'
        f"<title>{escape(title)}</title>\n{body}\n</svg>\n"
    )


def text(x, y, s, size, fill, weight=400, anchor="start", extra=""):
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-family=\'{FONT}\' font-size="{size}" '
        f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}"{extra}>{escape(s)}</text>'
    )


def hbar(x, y, w, h, fill, r=4):
    """Horizontal bar: square at the baseline (left), 4px rounded data end."""
    if w <= 0:
        return ""
    r = min(r, w, h / 2)
    return (
        f'<path d="M{x:.1f},{y:.1f} h{w - r:.1f} a{r},{r} 0 0 1 {r},{r} v{h - 2 * r:.1f} '
        f'a{r},{r} 0 0 1 -{r},{r} h-{w - r:.1f} z" fill="{fill}"/>'
    )


def fmt(v, decimals):
    return f"{v:,.{decimals}f}"


# --- Hero -----------------------------------------------------------------
def hero(t, edition, logo_b64):
    w, h = 880, 300
    lang = "Rust" if edition == "rust" else "Go"
    tagline = "Run OpenAI's GPT models inside Claude Code on your ChatGPT plan"
    sub = (
        "One std-only Rust binary · zero crates · in-house TLS, HTTP, JSON & tokenizer"
        if edition == "rust"
        else "One static Go binary · no API keys · no multi-provider router"
    )
    accent = t["rust"] if edition == "rust" else t["go"]
    b = [
        "<defs>",
        f'<radialGradient id="g1" cx="12%" cy="0%" r="70%"><stop offset="0" stop-color="{t["glow1"]}"/>'
        f'<stop offset="1" stop-color="{t["surface"]}" stop-opacity="0"/></radialGradient>',
        f'<radialGradient id="g2" cx="95%" cy="100%" r="65%"><stop offset="0" stop-color="{t["glow2"]}"/>'
        f'<stop offset="1" stop-color="{t["surface"]}" stop-opacity="0"/></radialGradient>',
        '<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
        f'<path d="M0,0 L10,5 L0,10 z" fill="{t["ink2"]}"/></marker>',
        "</defs>",
        f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="16" fill="{t["surface"]}" stroke="{t["border"]}"/>',
        f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="16" fill="url(#g1)"/>',
        f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="16" fill="url(#g2)"/>',
        f'<image x="40" y="34" width="84" height="84" href="data:image/png;base64,{logo_b64}"/>',
        text(140, 92, "Clodex", 56, t["ink"], 700, extra=' letter-spacing="-1.5"'),
        f'<rect x="{140 + 212}" y="56" width="{26 + 7.9 * len(lang + " edition"):.0f}" height="30" rx="15" fill="{accent}"/>',
        text(140 + 212 + 12, 77, f"{lang} edition", 15, "#ffffff", 600),
        text(42, 150, tagline, 20, t["ink"], 500),
        text(42, 176, sub, 14, t["ink2"]),
    ]
    # Flow diagram.
    nodes = [
        (42, "Claude Code", "Anthropic Messages API"),
        (322, "Clodex", "127.0.0.1:8484"),
        (602, "ChatGPT Codex", "Responses backend"),
    ]
    y, nw, nh = 206, 236, 64
    for i, (x, name, detail) in enumerate(nodes):
        stroke = accent if name == "Clodex" else t["border"]
        sw = 2 if name == "Clodex" else 1
        b.append(
            f'<rect x="{x}" y="{y}" width="{nw}" height="{nh}" rx="12" fill="{t["node"]}" '
            f'stroke="{stroke}" stroke-width="{sw}"/>'
        )
        b.append(text(x + nw / 2, y + 28, name, 17, t["ink"], 650, "middle"))
        b.append(text(x + nw / 2, y + 48, detail, 12.5, t["ink2"], 400, "middle"))
        if i < 2:
            x1, x2 = x + nw + 6, x + 280 - 6
            b.append(
                f'<line x1="{x1}" y1="{y + 24}" x2="{x2}" y2="{y + 24}" stroke="{t["ink2"]}" '
                f'stroke-width="1.5" marker-end="url(#arrow)"/>'
            )
            b.append(
                f'<line x1="{x2}" y1="{y + 42}" x2="{x1}" y2="{y + 42}" stroke="{t["ink2"]}" '
                f'stroke-width="1.5" stroke-dasharray="4 3" marker-end="url(#arrow)"/>'
            )
    b.append(text(w / 2, h - 12, "requests →   ⇠ streamed replies, tool calls, usage & errors", 11.5, t["ink2"], 400, "middle"))
    return svg(w, h, "\n".join(b), f"Clodex {lang} edition: Claude Code to Clodex to ChatGPT Codex")


# --- Stat tiles -----------------------------------------------------------
def tiles(t, edition):
    if edition == "rust":
        items = [
            ("0", "third-party crates"),
            ("3.8 MB", "release binary"),
            ("6", "native release targets"),
            ("785", "tests on 5 CI platforms"),
        ]
    else:
        items = [
            ("1", "static binary, CGO off"),
            ("0", "API keys needed"),
            ("6", "release targets"),
            ("0", "errors in 102,875 soak requests"),
        ]
    w, h, gap = 880, 112, 16
    tw = (w - gap * 3) / 4
    b = []
    for i, (value, label) in enumerate(items):
        x = i * (tw + gap)
        b.append(
            f'<rect x="{x + 0.5:.1f}" y="0.5" width="{tw - 1:.1f}" height="{h - 1}" rx="12" '
            f'fill="{t["plane"]}" stroke="{t["border"]}"/>'
        )
        b.append(text(x + 20, 58, value, 36, t["ink"], 650, extra=' letter-spacing="-0.5"'))
        b.append(text(x + 20, 86, label, 14, t["ink2"]))
    return svg(w, h, "\n".join(b), "; ".join(f"{v} {l}" for v, l in items))


# --- Benchmark small multiples ---------------------------------------------
def bench(t):
    w, cols, rows = 880, 3, 2
    top, pw, ph, gx, gy = 56, 280, 132, 20, 18
    h = top + rows * ph + (rows - 1) * gy + 30
    b = [f'<rect width="{w}" height="{h}" rx="12" fill="{t["surface"]}"/>']
    # Legend (two series).
    lx = 0
    for name, key in (("Rust edition", "rust"), ("Go edition", "go")):
        b.append(f'<rect x="{lx + 2}" y="12" width="12" height="12" rx="3" fill="{t[key]}"/>')
        b.append(text(lx + 20, 23, name, 13, t["ink2"]))
        lx += 120
    b.append(text(w, 23, "same requests, same fake upstream, release builds", 12, t["ink2"], anchor="end"))
    for i, (title, unit, rv, gv, lower, dec) in enumerate(BENCH):
        c, r = i % cols, i // cols
        x0, y0 = c * (pw + gx), top + r * (ph + gy)
        b.append(
            f'<rect x="{x0 + 0.5}" y="{y0 + 0.5}" width="{pw - 1}" height="{ph - 1}" rx="10" '
            f'fill="{t["plane"]}" stroke="{t["border"]}"/>'
        )
        b.append(text(x0 + 14, y0 + 24, title, 13.5, t["ink"], 600))
        b.append(text(x0 + 14, y0 + 42, ("lower" if lower else "higher") + f" is better · {unit}", 11.5, t["ink2"]))
        label_w, bx = 40, x0 + 14 + 40
        span = pw - 28 - label_w - 64
        scale = span / max(rv, gv)
        for j, (name, key, v) in enumerate((("Rust", "rust", rv), ("Go", "go", gv))):
            by = y0 + 60 + j * 32
            b.append(text(x0 + 14, by + 14.5, name, 12.5, t["ink2"]))
            b.append(hbar(bx, by, v * scale, 20, t[key]))
            b.append(text(bx + v * scale + 8, by + 15, fmt(v, dec), 13, t["ink"], 600))
        # Baseline.
        b.append(f'<line x1="{bx}" y1="{y0 + 56}" x2="{bx}" y2="{y0 + 116}" stroke="{t["axis"]}" stroke-width="1"/>')
    b.append(
        text(0, h - 8, "macOS arm64 · loopback · 200 streaming + 40 buffered clients, 300 ms fake upstream "
             "(latency = time added on top) · details in docs/BENCHMARKS.md", 11, t["ink2"])
    )
    return svg(w, h, "\n".join(b), "Benchmarks, Rust edition vs Go edition")


# --- Soak line chart --------------------------------------------------------
def soak(t, edition):
    w, h = 880, 300
    left, right, top, bottom = 52, 130, 64, 40
    pw, ph = w - left - right, h - top - bottom
    ymax = 50.0

    def X(m):
        return left + m / 30 * pw

    def Y(v):
        return top + ph - v / ymax * ph

    series = [("Go edition", "go", SOAK_GO)]
    if edition == "rust":
        series.insert(0, ("Rust edition", "rust", SOAK_RUST))
    b = [f'<rect width="{w}" height="{h}" rx="12" fill="{t["surface"]}"/>']
    title = "Resident memory during a 30-minute soak" if edition == "rust" else "Memory stays flat across a 30-minute soak"
    b.append(text(0, 20, title, 15, t["ink"], 600))
    b.append(text(0, 38, "MiB, sampled every 30 s · 6 clients alternating streaming and buffered · zero errors", 12, t["ink2"]))
    for v in range(0, 51, 10):
        b.append(f'<line x1="{left}" y1="{Y(v):.1f}" x2="{left + pw}" y2="{Y(v):.1f}" '
                 f'stroke="{t["grid"] if v else t["axis"]}" stroke-width="1"/>')
        b.append(text(left - 8, Y(v) + 4, str(v), 11.5, t["ink2"], anchor="end", extra=' font-variant-numeric="tabular-nums"'))
    for m in (0, 5, 10, 15, 20, 25, 30):
        b.append(text(X(m), top + ph + 18, f"{m} min", 11.5, t["ink2"], anchor="middle"))
    for name, key, kib in series:
        pts = [(X(m), Y(k / 1024)) for m, k in zip(SOAK_MINUTES, kib)]
        d = "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in pts)
        if len(series) == 1:
            # A single series gets the 10% wash; two would overlap into mud.
            area = d + f" L{pts[-1][0]:.1f},{Y(0):.1f} L{pts[0][0]:.1f},{Y(0):.1f} z"
            b.append(f'<path d="{area}" fill="{t[key]}" fill-opacity="0.10"/>')
        b.append(f'<path d="{d}" fill="none" stroke="{t[key]}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>')
        ex, ey = pts[-1]
        b.append(f'<circle cx="{ex:.1f}" cy="{ey:.1f}" r="4.5" fill="{t[key]}" stroke="{t["surface"]}" stroke-width="2"/>')
        b.append(text(ex + 12, ey - 2, name, 12.5, t["ink2"]))
        b.append(text(ex + 12, ey + 15, f"{kib[-1] / 1024:.1f} MiB", 13, t["ink"], 600))
    return svg(w, h, "\n".join(b), title)


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("rust", "go"):
        sys.exit(__doc__)
    edition, out = sys.argv[1], sys.argv[2]
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "docs", "assets", "blue-claude.png"), "rb") as f:
        logo = base64.b64encode(f.read()).decode()
    os.makedirs(out, exist_ok=True)
    for mode, t in THEMES.items():
        files = {
            f"hero-{mode}.svg": hero(t, edition, logo),
            f"stats-{mode}.svg": tiles(t, edition),
            f"soak-{mode}.svg": soak(t, edition),
        }
        if edition == "rust":
            files[f"bench-{mode}.svg"] = bench(t)
        for name, content in files.items():
            with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            print(os.path.join(out, name))


if __name__ == "__main__":
    main()
