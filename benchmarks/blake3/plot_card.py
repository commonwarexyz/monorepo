#!/usr/bin/env python3
"""Render Commonware BLAKE3 3-CPU summary card (c8a Zen 5, c6a Zen 3, c8g Graviton4)."""
import argparse
import json
from html import escape
from pathlib import Path
from statistics import median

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


def load_host(rdir: Path, host: str, profile: str):
    s = json.loads((rdir / f"{host}_{profile}_single.json").read_text())
    p = json.loads((rdir / f"{host}_{profile}_parallel.json").read_text())
    by_len = {r["len"]: r for r in s["single_shot"]}
    by_qmdb = {r["shape"]: r for r in s["qmdb_parts"]}
    by_many = {r["len"]: r for r in s["hash_many_64"]}
    by_par = {r["len"]: r for r in p["parallel_hash_across"]}

    def par_ref(r):
        return r["ref_rayon_us"] if "ref_rayon_us" in r else r["ref_us"]

    def par_srv(r):
        vals = [r[k] for k in ("servil_slice_us", "servil_blk_us", "servil_us") if k in r and r[k] is not None]
        return min(vals)

    return {
        "32 B":           (by_len[32]["cw_us"], by_len[32]["ref_us"], by_len[32]["servil_us"]),
        "64 B":           (by_len[64]["cw_us"], by_len[64]["ref_us"], by_len[64]["servil_us"]),
        "BMT Leaf":       (by_qmdb["bmt_leaf_36"]["cw_us"], by_qmdb["bmt_leaf_36"]["ref_us"], by_qmdb["bmt_leaf_36"]["servil_us"]),
        "MMR Leaf":       (by_qmdb["mmr_leaf_40"]["cw_us"], by_qmdb["mmr_leaf_40"]["ref_us"], by_qmdb["mmr_leaf_40"]["servil_us"]),
        "BMT Node":       (by_qmdb["bmt_node_64"]["cw_us"], by_qmdb["bmt_node_64"]["ref_us"], by_qmdb["bmt_node_64"]["servil_us"]),
        "MMR Node":       (by_qmdb["mmr_node_72"]["cw_us"], by_qmdb["mmr_node_72"]["ref_us"], by_qmdb["mmr_node_72"]["servil_us"]),
        "8 KiB":          (by_len[8192]["cw_us"], by_len[8192]["ref_us"], by_len[8192]["servil_us"]),
        "32 KiB":         (by_len[32768]["cw_us"], by_len[32768]["ref_us"], by_len[32768]["servil_us"]),
        "256 KiB":        (by_len[262144]["cw_us"], by_len[262144]["ref_us"], by_len[262144]["servil_us"]),
        "16 MiB":         (by_len[16777216]["cw_us"], by_len[16777216]["ref_us"], by_len[16777216]["servil_us"]),
        "XOF 16 KiB":     (s["xof_16k"]["cw_us"], s["xof_16k"]["ref_us"], s["xof_16k"]["servil_us"]),
        "Batch 64x32 B":  (by_many[32]["cw_us"], by_many[32]["ref_us"], by_many[32]["servil_us"]),
        "Batch 64x64 B":  (by_many[64]["cw_us"], by_many[64]["ref_us"], by_many[64]["servil_pre_us"]),
        "Pairs 64":       (s["hash_pairs_64"]["cw_us"], s["hash_pairs_64"]["ref_us"], s["hash_pairs_64"]["servil_us"]),
        "8-Core 256 KiB": (by_par[262144]["cw_us"], par_ref(by_par[262144]), par_srv(by_par[262144])),
        "8-Core 1 MiB":   (by_par[1048576]["cw_us"], par_ref(by_par[1048576]), par_srv(by_par[1048576])),
        "8-Core 16 MiB":  (by_par[16777216]["cw_us"], par_ref(by_par[16777216]), par_srv(by_par[16777216])),
    }


def fmt(us: float) -> str:
    if us < 0.1:
        return f"{us * 1000:.1f} ns"
    if us < 1.0:
        return f"{us * 1000:.0f} ns"
    if us < 10.0:
        return f"{us:.2f} µs"
    if us < 100.0:
        return f"{us:.1f} µs"
    if us < 1000.0:
        return f"{us:.0f} µs"
    return f"{us / 1000:.2f} ms"


def render_svg(data: dict, subtitle: str) -> str:
    hosts = ["c8a", "c6a", "c8g"]
    names = ["Zen 5 / AVX-512", "Zen 3 / AVX2", "Graviton4 / SVE2"]
    colors = ["#2424d4", "#b8bdc7", "#646b79"]
    blue, ink, muted, line = colors[0], "#11131a", "#454b58", "#d7dce4"
    cases = [
        ("64 B",          None,             "64 B"),
        ("BMT Node",      "64 B, 2 parts",  "BMT Node"),
        ("16 MiB",        None,             "16 MiB"),
        ("XOF 16 KiB",    None,             "XOF 16 KiB"),
        ("Batch 64×32 B", None,             "Batch 64x32 B"),
        ("8-Core 16 MiB", None,             "8-Core 16 MiB"),
    ]
    W, H = 1400, 1024
    pad, x0, pitch, bw = 34, 225, 390, 256
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        '<style>text{font-family:"Liberation Mono","DejaVu Sans Mono",monospace}</style>',
    ]

    def rect(x, y, w, h, color):
        out.append(f'<rect x="{x}" y="{y}" width="{w:.2f}" height="{h}" fill="{color}"/>')

    def text(x, y, s, size=18, color=ink, bold=False, anchor="start"):
        out.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{700 if bold else 400}" text-anchor="{anchor}">{escape(s)}</text>')

    def rule(y, color=line, w=1):
        rect(pad, y, W - pad * 2, w, color)

    rect(0, 0, W, H, "white")
    rect(0, 0, W, 6, blue)
    out.append('<g transform="translate(26,24) scale(.082)" fill="#000000">')
    for d in LOGO_PATHS:
        out.append(f'<path d="{d}"/>')
    out.append("</g>")

    text(126, 62, "Commonware BLAKE3", 38, ink, True)
    text(126, 94, subtitle, 20, muted)
    for x, c, l in zip(
        [572, 994, 1154],
        colors,
        ["commonware-cryptography-blake3 2026.12.0", "blake3 1.8.9", "blake3-servil 0.19.0"],
    ):
        rect(x, 49, 16, 16, c)
        text(x + 24, 63, l, 15.5, blue if c == blue else ink, True)
    text(W - pad, 94, "Shorter bars mean less time", 17, muted, False, "end")

    rule(121, ink, 2)
    text(pad, 159, "AWS EC2", 20, ink, True)
    text(pad, 185, "Instance type", 17, muted)
    for i, h in enumerate(hosts):
        x = x0 + i * pitch
        text(x, 159, h + ".4xlarge", 25, ink, True)
        text(x, 185, names[i], 18, muted)

    rect(pad, 207, W - 2 * pad, 105, "#f0f2ff")
    text(pad + 12, 249, "Median time", 20, ink, True)
    text(pad + 12, 274, "saved", 20, ink, True)
    text(pad + 12, 297, "17 workloads", 16, muted)

    for i, h in enumerate(hosts):
        x = x0 + i * pitch
        rows = data[h].values()
        med_b3 = median(1.0 - cw / b3 for cw, b3, _ in rows) * 100.0
        med_sv = median(1.0 - cw / sv for cw, _, sv in rows) * 100.0
        for j, (pct, lbl) in enumerate([(med_b3, "vs blake3"), (med_sv, "vs servil")]):
            text(x + 185 * j, 255, f"{pct:.1f}%", 34, blue, True)
            text(x + 185 * j, 287, lbl, 18, ink, True)

    for i in [1, 2]:
        rect(x0 + i * pitch - 22, 223, 1, 73, "#cbd0e9")

    for j, (label_main, label_sub, key) in enumerate(cases):
        y = 327 + j * 104
        if j:
            rule(y - 2)
        if label_sub:
            text(pad, y + 45, label_main, 20, ink, True)
            text(pad, y + 70, label_sub, 15.5, muted)
        else:
            text(pad, y + 57, label_main, 20, ink, True)
        vals = [data[h][key] for h in hosts]
        scale = bw / max(max(v) for v in vals)
        for i, times in enumerate(vals):
            x = x0 + i * pitch
            for k, (value, c) in enumerate(zip(times, colors)):
                top = y + 14 + k * 26
                length = max(value * scale, 4.0)
                rect(x, top, length, 17, c)
                text(x + length + 9, top + 15, fmt(value), 17.5, blue if k == 0 else ink, k == 0)

    rule(953, ink, 2)
    text(pad, 992, "Median of 5 rounds per workload on default release builds", 16.5, muted)
    text(W - pad, 992, "Each row uses one time scale across all three CPUs", 16.5, muted, False, "end")
    out.append("</svg>")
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
    data = {h: load_host(rdir, h, args.profile) for h in ("c8a", "c6a", "c8g")}
    subtitle = (
        "commonware-simd vs. C/ASM baselines"
        if args.profile == "portable"
        else "commonware-simd vs. C/ASM (target-cpu=native)"
    )
    svg = render_svg(data, subtitle)
    Path(args.svg).write_text(svg, encoding="utf-8")
    if args.png:
        import cairosvg
        cairosvg.svg2png(bytestring=svg.encode("utf-8"), write_to=args.png, scale=args.scale)


if __name__ == "__main__":
    main()
