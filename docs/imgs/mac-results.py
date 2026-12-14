#!/usr/bin/env python3
"""Generate docs/imgs/mac-results.svg: Ed25519 vs. MACs on a 50-validator Constantinople testnet."""
from pathlib import Path

# (metric, unit note, Ed25519, MACs, value format, change is a win)
ROWS = [
    ("Throughput", "tps", 224_709, 217_473, "{:,.0f}", False),
    ("Latency", "ms per view", 153, 158, "{:.0f}", False),
    ("Outbound", "bytes per tx per validator", 444, 257, "{:.0f}", True),
    ("Avg CPU", "per validator", 19.0, 9.7, "{:.1f}%", True),
]

GRAY = "#c4c4c4"
BLUE = "#2424d4"
GREEN = "#0e8f3e"

# Monospace advance width as a fraction of the font size (Menlo, DejaVu Sans Mono).
MONO_ADVANCE = 0.602


def change(ed, mac, minus="\u2212"):
    pct = 100.0 * (mac - ed) / ed
    sign = "+" if pct >= 0 else minus
    return f"{sign}{abs(pct):.1f}%"


def main():
    W = 800
    X0, X1 = 20, 780
    BAR_X, BAR_MAX = 270, 330
    HEAD_Y = 110
    ROW_H = 78
    H = HEAD_Y + ROW_H * len(ROWS) + 20

    desc = "; ".join(
        f"{m} ({u}): Ed25519 {fmt.format(ed)}, MACs {fmt.format(mac)}, change {change(ed, mac, '-')}"
        for m, u, ed, mac, fmt, _ in ROWS
    )

    lines = []
    lines.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img" aria-labelledby="title description">')
    lines.append('  <title id="title">Ed25519 vs. MACs at Peak Throughput</title>')
    lines.append(f'  <desc id="description">Paired bars comparing Ed25519 and MACs on a 50-validator Constantinople testnet. {desc}.</desc>')
    lines.append(f'  <rect width="{W}" height="{H}" fill="#fff"/>')
    lines.append(f'''  <style>
    text {{ font-family: monospace; }}
    .title {{ font-size: 20px; font-weight: 700; fill: #111; }}
    .legend {{ font-size: 14px; font-weight: 700; }}
    .head {{ font-size: 13px; fill: #888; }}
    .metric {{ font-size: 16px; font-weight: 700; fill: #111; }}
    .unit {{ font-size: 13px; fill: #888; }}
    .ed-value {{ font-size: 14px; fill: #777; }}
    .mac-value {{ font-size: 14px; font-weight: 700; fill: #111; }}
    .delta {{ font-size: 14px; text-anchor: middle; }}
    .delta-win {{ font-weight: 700; fill: {GREEN}; }}
    .delta-flat {{ fill: #555; }}
    .rule {{ stroke: #222; stroke-width: 1; }}
    .sep {{ stroke: #e6e6e6; stroke-width: 1; }}
  </style>''')

    lines.append(f'  <text class="title" x="{X0}" y="34">Ed25519 vs. MACs at Peak Throughput</text>')

    # Legend
    lines.append(f'  <rect x="{X0}" y="53" width="12" height="12" fill="{GRAY}"/>')
    lines.append(f'  <text class="legend" x="{X0 + 18}" y="64" fill="#777">Ed25519</text>')
    lines.append(f'  <rect x="{X0 + 110}" y="53" width="12" height="12" fill="{BLUE}"/>')
    lines.append(f'  <text class="legend" x="{X0 + 128}" y="64" fill="{BLUE}">MACs</text>')

    # Header
    lines.append(f'  <text class="head" x="{X0}" y="{HEAD_Y - 10}">Metric</text>')
    lines.append(f'  <text class="head" x="{X1}" y="{HEAD_Y - 10}" text-anchor="end">Change</text>')
    lines.append(f'  <line class="rule" x1="{X0}" y1="{HEAD_Y}" x2="{X1}" y2="{HEAD_Y}"/>')

    for i, (metric, unit, ed, mac, fmt, win) in enumerate(ROWS):
        top = HEAD_Y + i * ROW_H
        mid = top + ROW_H / 2
        scale = BAR_MAX / max(ed, mac)

        lines.append(f'  <text class="metric" x="{X0}" y="{mid - 3:.1f}">{metric}</text>')
        lines.append(f'  <text class="unit" x="{X0}" y="{mid + 17:.1f}">{unit}</text>')

        for value, y, fill, cls in [
            (ed, mid - 17, GRAY, "ed-value"),
            (mac, mid + 5, BLUE, "mac-value"),
        ]:
            w = value * scale
            lines.append(f'  <rect x="{BAR_X}" y="{y:.1f}" width="{w:.1f}" height="12" rx="1" fill="{fill}"/>')
            lines.append(f'  <text class="{cls}" x="{BAR_X + w + 10:.1f}" y="{y + 11:.1f}">{fmt.format(value)}</text>')

        delta = change(ed, mac)
        badge_w = len(delta) * 14 * MONO_ADVANCE + 16
        bx = X1 - badge_w
        fill = "#e9f5ec" if win else "#eceef2"
        cls = "delta-win" if win else "delta-flat"
        lines.append(f'  <rect x="{bx:.1f}" y="{mid - 12:.1f}" width="{badge_w:.1f}" height="24" rx="3" fill="{fill}"/>')
        lines.append(f'  <text class="delta {cls}" x="{bx + badge_w / 2:.1f}" y="{mid + 5:.1f}">{delta}</text>')

        if i < len(ROWS) - 1:
            lines.append(f'  <line class="sep" x1="{X0}" y1="{top + ROW_H}" x2="{X1}" y2="{top + ROW_H}"/>')

    bottom = HEAD_Y + ROW_H * len(ROWS)
    lines.append(f'  <line class="rule" x1="{X0}" y1="{bottom}" x2="{X1}" y2="{bottom}"/>')
    lines.append('</svg>')

    out = Path(__file__).with_suffix(".svg")
    out.write_text("\n".join(lines) + "\n")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
