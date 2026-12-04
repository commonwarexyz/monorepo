#!/usr/bin/env python3
"""Generate docs/imgs/mac-column-slicing.svg: minimal tag matrix and column slicing."""
import xml.etree.ElementTree as ET
from pathlib import Path


def main():
    W, H = 960, 290

    COLS = [
        ("#2424d4", "#dce6ff", "1"),  # p1: blue
        ("#0e8f3e", "#dcf3e3", "2"),  # p2: green
        ("#b45f06", "#fcebd6", "3"),  # p3: amber
        ("#7a3db8", "#eee0fa", "4"),  # p4: purple
    ]
    MARKERS = ["ah-blue", "ah-green", "ah-amber", "ah-purple"]
    SUBS = ["1", "2", "3", "4"]

    lines = []
    lines.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img" aria-labelledby="title">')
    lines.append('  <title id="title">Users submit rows of tags and the proposer sends each validator only its column alongside the unsigned block.</title>')
    lines.append(f'  <rect width="{W}" height="{H}" fill="#fff"/>')
    lines.append('''  <style>
    text { font-family: monospace; }
    .head { font-size: 15px; font-weight: 700; fill: #666; text-anchor: middle; }
    .lbl { font-size: 14px; font-weight: 700; }
    .ink { fill: #111; }
    .muted { font-size: 14px; fill: #666; }
    .sub { font-size: 10px; }
    .tx { fill: #fff; stroke: #222; stroke-width: 1.4; }
    .blk { fill: #fafafa; stroke: #222; stroke-width: 1.8; }
    .arrow { stroke: #444; stroke-width: 1.8; fill: none; }
  </style>''')

    lines.append('''  <defs>
    <marker id="ah-dark" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" markerUnits="userSpaceOnUse" orient="auto">
      <path d="M0 0 L10 5 L0 10 z" fill="#444"/>
    </marker>
    <marker id="ah-blue" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" markerUnits="userSpaceOnUse" orient="auto">
      <path d="M0 0 L10 5 L0 10 z" fill="#2424d4"/>
    </marker>
    <marker id="ah-green" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" markerUnits="userSpaceOnUse" orient="auto">
      <path d="M0 0 L10 5 L0 10 z" fill="#0e8f3e"/>
    </marker>
    <marker id="ah-amber" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" markerUnits="userSpaceOnUse" orient="auto">
      <path d="M0 0 L10 5 L0 10 z" fill="#b45f06"/>
    </marker>
    <marker id="ah-purple" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" markerUnits="userSpaceOnUse" orient="auto">
      <path d="M0 0 L10 5 L0 10 z" fill="#7a3db8"/>
    </marker>
  </defs>''')

    # Top column headers (minimal: just Users, Proposer, Validators)
    lines.append('  <text class="head" x="148" y="30">Users</text>')
    lines.append('  <text class="head" x="488" y="30">Proposer</text>')
    lines.append('  <text class="head" x="815" y="30">Validators</text>')

    # ---- LEFT: 4 submission rows ----
    tx_x = 30
    tx_w = 56
    tag_x0 = 96
    cell = 34
    cell_gap = 6
    row_y0 = 78
    row_step = 48

    for c_idx, (stroke, fill, num) in enumerate(COLS):
        cx = tag_x0 + c_idx * (cell + cell_gap) + cell / 2
        lines.append(f'  <text class="lbl" x="{cx:.1f}" y="66" text-anchor="middle" fill="{stroke}">p<tspan class="sub" dy="3">{num}</tspan></text>')

    for r_idx, sub in enumerate(SUBS):
        ry = row_y0 + r_idx * row_step
        lines.append(f'  <rect class="tx" x="{tx_x}" y="{ry}" width="{tx_w}" height="{cell}" rx="2"/>')
        lines.append(f'  <text class="lbl ink" x="{tx_x + tx_w/2:.1f}" y="{ry + 21}" text-anchor="middle">tr<tspan class="sub" dy="3">{sub}</tspan></text>')
        lines.append(f'  <line x1="{tx_x + tx_w}" y1="{ry + cell/2:.1f}" x2="{tag_x0}" y2="{ry + cell/2:.1f}" stroke="#bbb" stroke-width="1.4"/>')
        for c_idx, (stroke, fill, num) in enumerate(COLS):
            cx = tag_x0 + c_idx * (cell + cell_gap)
            lines.append(f'  <rect x="{cx}" y="{ry}" width="{cell}" height="{cell}" rx="2" fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>')

    # Arrow: Users -> Proposer
    lines.append('  <line class="arrow" x1="274" y1="167" x2="334" y2="167" marker-end="url(#ah-dark)"/>')

    # ---- CENTER: Unsigned block b + 4 sliced columns ----
    bx = 352
    bw = 82
    by = 74
    bh = 186
    lines.append(f'  <text class="lbl ink" x="{bx + bw/2:.1f}" y="64" text-anchor="middle">b</text>')
    lines.append(f'  <rect class="blk" x="{bx}" y="{by}" width="{bw}" height="{bh}" rx="3"/>')
    for r_idx, sub in enumerate(SUBS):
        ty = by + 10 + r_idx * 43
        lines.append(f'  <rect class="tx" x="{bx + 12}" y="{ty}" width="{bw - 24}" height="34" rx="2"/>')
        lines.append(f'  <text class="lbl ink" x="{bx + bw/2:.1f}" y="{ty + 21}" text-anchor="middle">tr<tspan class="sub" dy="3">{sub}</tspan></text>')

    col_x0 = 462
    col_w = 34
    col_gap = 12
    for c_idx, (stroke, fill, num) in enumerate(COLS):
        cx = col_x0 + c_idx * (col_w + col_gap)
        lines.append(f'  <text class="lbl" x="{cx + col_w/2:.1f}" y="64" text-anchor="middle" fill="{stroke}">&#947;<tspan class="sub" dy="3">{num}</tspan></text>')
        lines.append(f'  <rect x="{cx - 4}" y="{by}" width="{col_w + 8}" height="{bh}" rx="3" fill="none" stroke="{stroke}" stroke-width="1.4" stroke-dasharray="4 3"/>')
        for r_idx in range(4):
            ty = by + 10 + r_idx * 43
            lines.append(f'  <rect x="{cx}" y="{ty}" width="{col_w}" height="34" rx="2" fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>')

    # ---- RIGHT: 4 Validators receiving (b, gamma_j) ----
    vx = 720
    v_y0 = 78
    v_step = 48
    for c_idx, (stroke, fill, num) in enumerate(COLS):
        vy = v_y0 + c_idx * v_step
        ymid = vy + cell / 2
        lines.append(f'  <line x1="652" y1="{ymid:.1f}" x2="708" y2="{ymid:.1f}" stroke="{stroke}" stroke-width="1.8" marker-end="url(#{MARKERS[c_idx]})"/>')
        lines.append(f'  <text class="lbl" x="{vx}" y="{vy + 21}" fill="{stroke}">p<tspan class="sub" dy="3">{num}</tspan></text>')
        # Mini block b
        lines.append(f'  <rect class="blk" x="{vx + 36}" y="{vy}" width="54" height="{cell}" rx="2"/>')
        lines.append(f'  <text class="lbl ink" x="{vx + 63}" y="{vy + 22}" text-anchor="middle">b</text>')
        lines.append(f'  <text class="muted" x="{vx + 106}" y="{vy + 22}" text-anchor="middle">+</text>')
        # Mini column gamma_j
        lines.append(f'  <rect x="{vx + 122}" y="{vy}" width="54" height="{cell}" rx="2" fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>')
        lines.append(f'  <text class="lbl" x="{vx + 149}" y="{vy + 21}" text-anchor="middle" fill="{stroke}">&#947;<tspan class="sub" dy="3">{num}</tspan></text>')

    lines.append('</svg>')

    out = Path(__file__).with_suffix(".svg")
    svg_text = "\n".join(lines) + "\n"
    ET.fromstring(svg_text)
    out.write_text(svg_text)
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
