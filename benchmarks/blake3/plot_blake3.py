#!/usr/bin/env python3
"""Render Commonware BLAKE3 benchmark summary (c8a Zen 5 + c8g Graviton4) in Commonware blog style."""
import argparse
import json
from pathlib import Path

# Commonware blog palette (matching docs/imgs/mac-results.py & docs/style.css)
BG = "#ffffff"
INK = "#111111"
MUTED = "#5e646e"
SUBTLE = "#808690"
RULE = "#222222"
SEP = "#e8e8ec"
GRID = "#f0f0f3"
REF_LINE = "#b0b5be"
BLUE = "#2424d4"        # Commonware blue
GRAY_REF = "#c4c4c4"    # blake3 1.8.9 (C/ASM)
GRAY_SRV = "#8a919e"    # blake3-servil 0.19.0 (C/ASM)
GREEN = "#0e8f3e"
GREEN_BG = "#e9f5ec"
FLAT = "#555555"
FLAT_BG = "#eceef2"

# Exact glyph paths from docs/imgs/rustdoc_logo.svg (1000x1000 viewBox)
LOGO_PATHS = [
    "M223.31 143.654L241.505 156.006C233.481 174.346 225.596 186.885 217.853 193.623C210.109 200.266 202.131 203.589 193.92 203.589C180.858 202.84 169.055 196.055 158.512 183.236C148.062 170.322 140.691 161.199 136.399 155.865C132.107 150.438 126.556 147.771 119.745 147.865C112.56 147.865 107.102 151.28 103.37 158.111C99.6379 164.848 95.7192 173.457 91.6139 183.937L73 173.27C78.4116 155.959 85.4092 143.186 93.9931 134.951C102.577 126.717 111.207 122.599 119.885 122.599C135.653 122.412 149.741 131.77 162.151 150.672C174.653 169.574 185.244 179.025 193.92 179.025C201.292 179.025 207.309 175.001 211.974 166.954C216.64 158.813 220.418 151.046 223.31 143.654Z",
    "M344.651 88.3513V150.532H406.931V174.253H344.651V236.433H321.139V174.253H258.999V150.532H321.139V88.3513H344.651Z",
    "M430.862 152.075H579.214V175.797H430.862V152.075Z",
    "M754.296 131.442L692.158 165.129L754.296 198.956L744.5 216.08L685.999 180.85V246.258H665.986V180.85L607.485 216.08L597.688 198.956L659.968 165.129L597.688 131.442L607.485 114.178L665.986 149.409V84H685.999V149.409L744.5 114.178L754.296 131.442Z",
    "M175.027 369.402V656.863H150.955V369.402H175.027Z",
    "M565.079 581.068C558.174 585.091 551.037 588.086 543.666 590.051C536.388 592.109 528.924 593.139 521.273 593.139C497.014 593.139 478.027 585.84 464.312 571.242C450.69 556.644 443.879 536.432 443.879 510.606C443.879 484.779 450.69 464.567 464.312 449.97C478.027 435.372 497.014 428.074 521.273 428.074C528.831 428.074 536.201 429.056 543.385 431.02C550.571 432.986 557.801 436.027 565.079 440.145V467.234C558.268 461.152 551.41 456.754 544.506 454.04C537.695 451.327 529.951 449.97 521.273 449.97C505.132 449.97 492.722 455.21 484.045 465.69C475.369 476.17 471.03 491.142 471.03 510.606C471.03 529.976 475.369 544.948 484.045 555.522C492.816 566.002 505.225 571.242 521.273 571.242C530.231 571.242 538.254 569.886 545.346 567.172C552.437 564.365 559.014 560.06 565.079 554.259V581.068Z",
    "M862.761 423.722V485.903H925.041V509.623H862.761V571.804H839.248V509.623H777.109V485.903H839.248V423.722H862.761Z",
    "M171.947 759.093V821.274H234.227V844.994H171.947V907.175H148.435V844.994H86.2954V821.274H148.435V759.093H171.947Z",
    "M396.014 814.395L414.208 826.748C406.184 845.088 398.3 857.627 390.556 864.365C382.811 871.008 374.835 874.33 366.624 874.33C353.561 873.582 341.759 866.797 331.215 853.977C320.765 841.065 313.395 831.941 309.103 826.607C304.811 821.18 299.259 818.513 292.448 818.606C285.264 818.606 279.805 822.022 276.074 828.853C272.341 835.59 268.422 844.199 264.317 854.679L245.704 844.012C251.115 826.701 258.113 813.928 266.696 805.694C275.28 797.458 283.911 793.341 292.588 793.341C308.356 793.154 322.445 802.511 334.854 821.413C347.357 840.316 357.946 849.766 366.624 849.766C373.994 849.766 380.013 845.743 384.678 837.695C389.343 829.555 393.122 821.788 396.014 814.395Z",
    "M690.057 759.093V821.274H752.337V844.994H690.057V907.175H666.545V844.994H604.405V821.274H666.545V759.093H690.057Z",
    "M927 802.184L864.86 835.871L927 869.698L917.203 886.822L858.703 851.592V917H838.689V851.592L780.188 886.822L770.391 869.698L832.67 835.871L770.391 802.184L780.188 784.919L838.689 820.15V754.742H858.703V820.15L917.203 784.919L927 802.184Z",
]


def fmt_time(us, show_gbps=None):
    if us < 1.0:
        t = f"{us * 1000:.1f} ns"
    elif us < 10.0:
        t = f"{us:.2f} us"
    elif us < 100.0:
        t = f"{us:.1f} us"
    elif us < 1000.0:
        t = f"{us:.0f} us"
    else:
        t = f"{us / 1000:.2f} ms"
    if show_gbps is not None:
        return f"{t} ({show_gbps:.1f} GB/s)"
    return t


def fmt_pct(cw, ref):
    pct = 100.0 * (cw - ref) / ref
    if abs(pct) < 9.95:
        return f"{pct:+.1f}%", pct < 0.0
    return f"{pct:+.0f}%", pct < 0.0


def load_arch_sections(single_path, parallel_path):
    s = json.loads(Path(single_path).read_text())
    p = json.loads(Path(parallel_path).read_text())

    by_len = {r["len"]: r for r in s["single_shot"]}
    by_qmdb = {r["shape"]: r for r in s["qmdb_parts"]}
    by_many = {r["len"]: r for r in s["hash_many_64"]}
    by_par = {r["len"]: r for r in p["parallel_hash_across"]}

    def par_ref(row):
        return row["ref_rayon_us"] if "ref_rayon_us" in row else row["ref_us"]

    def par_srv(row):
        vals = [row[k] for k in ("servil_slice_us", "servil_blk_us", "servil_us") if k in row and row[k] is not None]
        return min(vals) if vals else None

    sec1 = [
        ("32 B", by_len[32]["cw_us"], by_len[32]["ref_us"], by_len[32]["servil_us"], None),
        ("64 B", by_len[64]["cw_us"], by_len[64]["ref_us"], by_len[64]["servil_us"], None),
        ("BMT Leaf (36 B)", by_qmdb["bmt_leaf_36"]["cw_us"], by_qmdb["bmt_leaf_36"]["ref_us"], by_qmdb["bmt_leaf_36"]["servil_us"], None),
        ("MMR Leaf (40 B)", by_qmdb["mmr_leaf_40"]["cw_us"], by_qmdb["mmr_leaf_40"]["ref_us"], by_qmdb["mmr_leaf_40"]["servil_us"], None),
        ("BMT Node (64 B)", by_qmdb["bmt_node_64"]["cw_us"], by_qmdb["bmt_node_64"]["ref_us"], by_qmdb["bmt_node_64"]["servil_us"], None),
        ("MMR Node (72 B)", by_qmdb["mmr_node_72"]["cw_us"], by_qmdb["mmr_node_72"]["ref_us"], by_qmdb["mmr_node_72"]["servil_us"], None),
    ]
    sec2 = [
        ("8 KB", by_len[8192]["cw_us"], by_len[8192]["ref_us"], by_len[8192]["servil_us"], by_len[8192]["cw_gbps"]),
        ("32 KB", by_len[32768]["cw_us"], by_len[32768]["ref_us"], by_len[32768]["servil_us"], by_len[32768]["cw_gbps"]),
        ("256 KB", by_len[262144]["cw_us"], by_len[262144]["ref_us"], by_len[262144]["servil_us"], by_len[262144]["cw_gbps"]),
        ("16 MB", by_len[16777216]["cw_us"], by_len[16777216]["ref_us"], by_len[16777216]["servil_us"], by_len[16777216]["cw_gbps"]),
        ("XOF 16 KB", s["xof_16k"]["cw_us"], s["xof_16k"]["ref_us"], s["xof_16k"]["servil_us"], s["xof_16k"]["cw_gbps"]),
    ]
    sec3 = [
        ("Batch 64x32 B", by_many[32]["cw_us"], by_many[32]["ref_us"], by_many[32].get("servil_us"), None),
        ("Batch 64x64 B", by_many[64]["cw_us"], by_many[64]["ref_us"], by_many[64].get("servil_pre_us"), None),
        ("Pairs 64", s["hash_pairs_64"]["cw_us"], s["hash_pairs_64"]["ref_us"], s["hash_pairs_64"].get("servil_us"), None),
        ("8-Core 256 KB", by_par[262144]["cw_us"], par_ref(by_par[262144]), par_srv(by_par[262144]), by_par[262144]["cw_gbps"]),
        ("8-Core 1 MB", by_par[1048576]["cw_us"], par_ref(by_par[1048576]), par_srv(by_par[1048576]), by_par[1048576]["cw_gbps"]),
        ("8-Core 16 MB", by_par[16777216]["cw_us"], par_ref(by_par[16777216]), par_srv(by_par[16777216]), by_par[16777216]["cw_gbps"]),
    ]
    return [
        ("Single-Core Small &amp; QMDB Merkle Shapes", sec1),
        ("Single-Core Stream &amp; XOF", sec2),
        ("Batched &amp; 8-Core Parallel", sec3),
    ]


def render_svg(x86_sections, arm_sections, footer_note):
    W = 1690
    PAD_X = 34
    COL_GAP = 44
    COL_W = (W - 2 * PAD_X - COL_GAP) // 2  # 789

    LABEL_W = 138
    BADGE_W = 64
    BADGE_GAP = 16
    BAR_OFF = LABEL_W + 6
    BAR_100 = 285  # width corresponding to 1.00 (blake3 baseline)
    BAR_CLAMP = 1.12

    HEADER_H = 122
    ARCH_HEAD_H = 38
    SEC_HEAD_H = 30
    ROW_H_3 = 46
    ROW_H_2 = 34
    SEC_GAP = 16
    AXIS_H = 38
    FOOTER_H = 42

    def col_height(sections):
        y = 0
        for si, (_, rows) in enumerate(sections):
            y += SEC_HEAD_H
            for _, _, _, srv, _ in rows:
                y += ROW_H_3 if srv is not None else ROW_H_2
            if si < len(sections) - 1:
                y += SEC_GAP
        y += AXIS_H
        return y

    BODY_H = col_height(x86_sections)
    H = HEADER_H + ARCH_HEAD_H + BODY_H + FOOTER_H

    out = []
    out.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-labelledby="title desc">')
    out.append('  <title id="title">Commonware BLAKE3 vs. C/ASM Baselines</title>')
    out.append('  <desc id="desc">Relative execution time (lower is faster) comparing Commonware (commonware-simd) BLAKE3 against blake3 1.8.9 (with update_rayon on 8 cores) and blake3-servil 0.19.0 (with zero-copy Batch, direct &amp;[[u8; 64]] pairs, and &amp;[Block] parallel) on AWS c8a.4xlarge (Zen 5 AVX-512) and c8g.4xlarge (Graviton4 SVE2).</desc>')
    out.append(f'  <rect width="{W}" height="{H}" fill="{BG}"/>')
    out.append(f'''  <style>
    text {{ font-family: "Liberation Mono", "DejaVu Sans Mono", "Menlo", monospace; }}
    .title {{ font-size: 24px; font-weight: 700; fill: {INK}; }}
    .subtitle {{ font-size: 12.5px; fill: {MUTED}; }}
    .arch-title {{ font-size: 15px; font-weight: 700; fill: {INK}; }}
    .arch-tag {{ font-size: 12px; font-weight: 700; fill: {BLUE}; }}
    .sec-title {{ font-size: 12px; font-weight: 700; fill: {MUTED}; }}
    .col-head {{ font-size: 11px; fill: {SUBTLE}; }}
    .row-lbl {{ font-size: 12px; font-weight: 700; fill: {INK}; }}
    .val-ref {{ font-size: 10.5px; fill: {SUBTLE}; }}
    .val-srv {{ font-size: 10.5px; fill: {MUTED}; }}
    .val-cw {{ font-size: 11.5px; font-weight: 700; fill: {INK}; }}
    .badge-win {{ font-size: 11px; font-weight: 700; fill: {GREEN}; text-anchor: middle; }}
    .badge-flat {{ font-size: 11px; font-weight: 700; fill: {FLAT}; text-anchor: middle; }}
    .badge-na {{ font-size: 11px; fill: {SUBTLE}; text-anchor: middle; }}
    .legend {{ font-size: 12px; font-weight: 700; }}
    .axis-txt {{ font-size: 10.5px; fill: {SUBTLE}; text-anchor: middle; }}
    .axis-lbl {{ font-size: 11px; fill: {MUTED}; text-anchor: middle; }}
    .footer {{ font-size: 10.5px; fill: {SUBTLE}; }}
  </style>''')

    # Top Commonware accent stripe
    out.append(f'  <rect x="0" y="0" width="{W}" height="4" fill="{BLUE}"/>')

    # Header: Commonware logo (all-black glyphs on white) + Title + Subtitle
    LOGO_X, LOGO_Y, LOGO_S = PAD_X - 4, 19, 58
    out.append(f'  <g transform="translate({LOGO_X},{LOGO_Y}) scale({LOGO_S / 1000.0:.4f})">')
    for d in LOGO_PATHS:
        out.append(f'    <path d="{d}" fill="{INK}"/>')
    out.append('  </g>')

    TX = PAD_X + 66
    out.append(f'  <text class="title" x="{TX}" y="46">Commonware BLAKE3 vs. C/ASM Baselines</text>')
    out.append(f'  <text class="subtitle" x="{TX}" y="68">commonware-simd  |  Relative Time vs. blake3 (Lower is Faster)</text>')

    # Legend row
    LY = 98
    leg_items = [
        (BLUE, "Commonware (commonware-simd)", BLUE),
        (GRAY_REF, "blake3 1.8.9 (C/ASM)", MUTED),
        (GRAY_SRV, "blake3-servil 0.19.0 (C/ASM)", MUTED),
    ]
    lx = PAD_X
    for sw_color, lbl, txt_color in leg_items:
        out.append(f'  <rect x="{lx}" y="{LY - 10}" width="12" height="12" rx="1" fill="{sw_color}"/>')
        out.append(f'  <text class="legend" x="{lx + 18}" y="{LY}" fill="{txt_color}">{lbl}</text>')
        lx += 18 + len(lbl) * 7.5 + 26

    out.append(f'  <rect x="{W - PAD_X - 204}" y="{LY - 13}" width="204" height="19" rx="3" fill="{GREEN_BG}"/>')
    out.append(f'  <text x="{W - PAD_X - 102}" y="{LY}" font-size="11" font-weight="700" fill="{GREEN}" text-anchor="middle">-X% = Faster vs. baseline</text>')

    out.append(f'  <line x1="{PAD_X}" y1="{HEADER_H - 8}" x2="{W - PAD_X}" y2="{HEADER_H - 8}" stroke="{RULE}" stroke-width="1.5"/>')

    cols = [
        (PAD_X, "AWS c8a.4xlarge", "x86_64 Zen 5 (AVX-512)", x86_sections),
        (PAD_X + COL_W + COL_GAP, "AWS c8g.4xlarge", "AArch64 Graviton4 (SVE2)", arm_sections),
    ]

    for cx, arch_name, arch_spec, sections in cols:
        y0 = HEADER_H + 14
        out.append(f'  <text class="arch-title" x="{cx}" y="{y0 + 6}">{arch_name}</text>')
        out.append(f'  <text class="arch-tag" x="{cx + len(arch_name) * 9.3 + 12:.1f}" y="{y0 + 6}">{arch_spec}</text>')
        bx_srv = cx + COL_W - BADGE_W
        bx_ref = bx_srv - BADGE_GAP - BADGE_W
        out.append(f'  <text class="col-head" x="{bx_ref + BADGE_W / 2:.1f}" y="{y0 + 6}" text-anchor="middle">vs. blake3</text>')
        out.append(f'  <text class="col-head" x="{bx_srv + BADGE_W / 2:.1f}" y="{y0 + 6}" text-anchor="middle">vs. servil</text>')
        out.append(f'  <line x1="{cx}" y1="{y0 + 16}" x2="{cx + COL_W}" y2="{y0 + 16}" stroke="{RULE}" stroke-width="1"/>')

        bar_x0 = cx + BAR_OFF
        grid_top = y0 + 16
        grid_bot = HEADER_H + ARCH_HEAD_H + BODY_H - AXIS_H

        for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
            gx = bar_x0 + frac * BAR_100
            if frac == 1.0:
                out.append(f'  <line x1="{gx:.1f}" y1="{grid_top}" x2="{gx:.1f}" y2="{grid_bot}" stroke="{REF_LINE}" stroke-width="1" stroke-dasharray="3,3"/>')
            else:
                out.append(f'  <line x1="{gx:.1f}" y1="{grid_top}" x2="{gx:.1f}" y2="{grid_bot}" stroke="{GRID}" stroke-width="1"/>')

        y = HEADER_H + ARCH_HEAD_H
        for si, (sec_title, rows) in enumerate(sections):
            out.append(f'  <rect x="{cx}" y="{y}" width="{COL_W}" height="{SEC_HEAD_H - 4}" fill="#f7f7fa"/>')
            out.append(f'  <text class="sec-title" x="{cx + 6}" y="{y + 17}">{sec_title}</text>')
            y += SEC_HEAD_H

            for ri, (label, cw_us, ref_us, srv_us, cw_gbps) in enumerate(rows):
                has_srv = srv_us is not None
                rh = ROW_H_3 if has_srv else ROW_H_2
                mid_y = y + rh / 2.0

                out.append(f'  <text class="row-lbl" x="{cx + 2}" y="{mid_y + 4:.1f}">{label}</text>')

                if has_srv:
                    bars = [
                        (ref_us, y + 5,  8,  GRAY_REF, "val-ref", fmt_time(ref_us), False),
                        (srv_us, y + 17, 8,  GRAY_SRV, "val-srv", fmt_time(srv_us), False),
                        (cw_us,  y + 29, 11, BLUE,     "val-cw",  fmt_time(cw_us, cw_gbps), True),
                    ]
                else:
                    bars = [
                        (ref_us, y + 6,  9,  GRAY_REF, "val-ref", fmt_time(ref_us), False),
                        (cw_us,  y + 18, 11, BLUE,     "val-cw",  fmt_time(cw_us, cw_gbps), True),
                    ]

                for val_us, by, bh, fill, vcls, vtxt, is_cw in bars:
                    ratio = val_us / ref_us
                    clamped = ratio > BAR_CLAMP
                    plot_r = min(ratio, BAR_CLAMP)
                    bw = max(plot_r * BAR_100, 3.0)
                    out.append(f'  <rect x="{bar_x0:.1f}" y="{by:.1f}" width="{bw:.1f}" height="{bh}" rx="1" fill="{fill}"/>')
                    if clamped:
                        bx_k = bar_x0 + bw - 10
                        out.append(f'  <line x1="{bx_k:.1f}" y1="{by + bh + 1:.1f}" x2="{bx_k + 4:.1f}" y2="{by - 1:.1f}" stroke="{BG}" stroke-width="2"/>')
                        out.append(f'  <line x1="{bx_k + 4:.1f}" y1="{by + bh + 1:.1f}" x2="{bx_k + 8:.1f}" y2="{by - 1:.1f}" stroke="{BG}" stroke-width="2"/>')
                    tx = bar_x0 + bw + 7
                    ty = by + bh - 0.5 if not is_cw else by + bh - 1.5
                    tw = len(vtxt) * (7.0 if is_cw else 6.4) + 4
                    out.append(f'  <rect x="{tx - 2:.1f}" y="{by - 1:.1f}" width="{tw:.1f}" height="{bh + 2}" fill="{BG}"/>')
                    out.append(f'  <text class="{vcls}" x="{tx:.1f}" y="{ty:.1f}">{vtxt}</text>')

                by_pill = mid_y - 11
                pct_ref, win_ref = fmt_pct(cw_us, ref_us)
                out.append(f'  <rect x="{bx_ref:.1f}" y="{by_pill:.1f}" width="{BADGE_W}" height="22" rx="3" fill="{GREEN_BG if win_ref else FLAT_BG}"/>')
                out.append(f'  <text class="{"badge-win" if win_ref else "badge-flat"}" x="{bx_ref + BADGE_W / 2:.1f}" y="{mid_y + 4:.1f}">{pct_ref}</text>')
                if has_srv:
                    pct_srv, win_srv = fmt_pct(cw_us, srv_us)
                    out.append(f'  <rect x="{bx_srv:.1f}" y="{by_pill:.1f}" width="{BADGE_W}" height="22" rx="3" fill="{GREEN_BG if win_srv else FLAT_BG}"/>')
                    out.append(f'  <text class="{"badge-win" if win_srv else "badge-flat"}" x="{bx_srv + BADGE_W / 2:.1f}" y="{mid_y + 4:.1f}">{pct_srv}</text>')
                else:
                    out.append(f'  <text class="badge-na" x="{bx_srv + BADGE_W / 2:.1f}" y="{mid_y + 4:.1f}">-</text>')

                y += rh
                if ri < len(rows) - 1:
                    out.append(f'  <line x1="{cx}" y1="{y}" x2="{cx + COL_W}" y2="{y}" stroke="{SEP}" stroke-width="1"/>')

            if si < len(sections) - 1:
                y += SEC_GAP

        out.append(f'  <line x1="{cx}" y1="{grid_bot}" x2="{cx + COL_W}" y2="{grid_bot}" stroke="{RULE}" stroke-width="1"/>')
        for frac, lbl in [(0.0, "0%"), (0.25, "25%"), (0.5, "50%"), (0.75, "75%"), (1.0, "100%")]:
            gx = bar_x0 + frac * BAR_100
            out.append(f'  <line x1="{gx:.1f}" y1="{grid_bot}" x2="{gx:.1f}" y2="{grid_bot + 4}" stroke="{RULE}" stroke-width="1"/>')
            out.append(f'  <text class="axis-txt" x="{gx:.1f}" y="{grid_bot + 16}">{lbl}</text>')
        out.append(f'  <text class="axis-lbl" x="{bar_x0 + BAR_100 / 2:.1f}" y="{grid_bot + 32}">Relative Time (100% = blake3, Lower is Faster)</text>')

    fy = H - 15
    out.append(f'  <text class="footer" x="{PAD_X}" y="{fy}">{footer_note}</text>')
    out.append(f'  <text class="footer" x="{W - PAD_X}" y="{fy}" text-anchor="end">commonware.xyz</text>')
    out.append('</svg>')
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--profile", choices=["portable", "native"], default="portable")
    ap.add_argument("--svg", required=True)
    ap.add_argument("--png", default=None)
    ap.add_argument("--scale", type=float, default=2.0)
    args = ap.parse_args()

    rdir = Path(args.results_dir)
    prof = args.profile
    if (rdir / f"c8a_{prof}_single.json").exists():
        x86 = load_arch_sections(rdir / f"c8a_{prof}_single.json", rdir / f"c8a_{prof}_parallel.json")
        arm = load_arch_sections(rdir / f"c8g_{prof}_single.json", rdir / f"c8g_{prof}_parallel.json")
    else:
        x86 = load_arch_sections(rdir / f"ab_x86_{prof}_single.json", rdir / f"ab_x86_{prof}_parallel.json")
        arm = load_arch_sections(rdir / f"ab_arm_{prof}_single.json", rdir / f"ab_arm_{prof}_parallel.json")

    if prof == "portable":
        note = "5-round median (rustc 1.100.1, default release, runtime SIMD dispatch)  |  8-core blake3 uses update_rayon; servil 0.19.0 uses zero-copy Batch, direct pairs, and &amp;[Block]"
    else:
        note = "5-round median (rustc 1.100.1, -C target-cpu=native + CFLAGS=-O3 -march=native)  |  8-core blake3 uses update_rayon; servil 0.19.0 uses zero-copy Batch, direct pairs, and &amp;[Block]"

    svg_text = render_svg(x86, arm, note)
    Path(args.svg).write_text(svg_text, encoding="utf-8")
    print(f"Wrote {args.svg}")

    if args.png:
        import cairosvg
        cairosvg.svg2png(bytestring=svg_text.encode("utf-8"), write_to=args.png, scale=args.scale)
        print(f"Wrote {args.png}")


if __name__ == "__main__":
    main()
