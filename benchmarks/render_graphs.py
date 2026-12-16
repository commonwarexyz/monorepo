#!/usr/bin/env python3
"""Render the recorded Commonware benchmark results as SVG and PNG charts."""
import csv
import json
from html import escape
from pathlib import Path
from statistics import median
import cairosvg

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

COLORS = ["#2424d4", "#b8bdc7", "#646b79"]
BLUE, INK, MUTED, SLATE, LINE = COLORS[0], "#11131a", "#454b58", "#646b79", "#d7dce4"
HOSTS = ["c8a", "c8g"]
HOST_NAMES = ["Zen 5 / AVX-512", "Graviton4 / SVE2"]


def fmt_us(us: float) -> str:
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
    if us < 10_000.0:
        return f"{us / 1000:.2f} ms"
    if us < 100_000.0:
        return f"{us / 1000:.1f} ms"
    return f"{us / 1000:.0f} ms"


def fmt_ns(ns: float) -> str:
    if ns < 10.0:
        return f"{ns:.2f} ns"
    if ns < 100.0:
        return f"{ns:.1f} ns"
    if ns < 1000.0:
        return f"{ns:.0f} ns"
    return f"{ns / 1000:.2f} µs"


def fmt_stat(ratios: list[float], vs_name: str) -> tuple[str, str, bool]:
    med_ratio = median(ratios)
    if med_ratio <= 1.0005:
        saved = max(0.0, (1.0 - med_ratio) * 100.0)
        return (f"{saved:.1f}%", f"vs {vs_name}", True)
    if med_ratio < 10.0:
        return (f"{med_ratio:.2f}×", f"slower vs {vs_name}", False)
    if med_ratio < 100.0:
        return (f"{med_ratio:.1f}×", f"slower vs {vs_name}", False)
    return (f"{med_ratio:.0f}×", f"slower vs {vs_name}", False)


def render_card(
    *,
    title: str,
    subtitle: str,
    legend_labels: list[str],
    summary_workloads_label: str,
    summary_stats: list[list[tuple[str, str, bool]]],
    rows: list[tuple[str, str | None, list[tuple[float, float, float]]]],
    fmt_fn,
    row_step: int,
    bar_gap: int,
    bar_top_offset: int,
    footer_left: str,
    footer_right: str,
    per_cpu_scale: bool = False,
    host_names: list[str] = HOST_NAMES,
) -> str:
    W = 1400
    pad = 34
    x0 = 250
    pitch = 578
    bw = 416

    rows_top = 327 if row_step >= 100 else 320
    rule_bot = rows_top + len(rows) * row_step + 2
    H = rule_bot + 71

    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        '<style>text{font-family:"Liberation Mono","DejaVu Sans Mono",monospace}</style>',
    ]

    def rect(x, y, w, h, color):
        out.append(f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" fill="{color}"/>')

    def text(x, y, s, size=18, color=INK, bold=False, anchor="start"):
        out.append(
            f'<text x="{x:.2f}" y="{y:.2f}" font-size="{size}" fill="{color}" '
            f'font-weight="{700 if bold else 400}" text-anchor="{anchor}">{escape(s)}</text>'
        )

    def rule(y, color=LINE, w=1):
        rect(pad, y, W - pad * 2, w, color)

    rect(0, 0, W, H, "white")
    rect(0, 0, W, 6, BLUE)
    out.append('<g transform="translate(26,24) scale(.082)" fill="#000000">')
    for d in LOGO_PATHS:
        out.append(f'<path d="{d}"/>')
    out.append("</g>")

    text(126, 62, title, 38, INK, True)
    text(126, 94, subtitle, 20, MUTED)

    leg_fs = 15.5
    char_w = leg_fs * 0.602
    box_w = 16
    box_gap = 8
    item_gap = 26
    widths = [box_w + box_gap + len(lbl) * char_w for lbl in legend_labels]
    total_leg_w = sum(widths) + item_gap * (len(legend_labels) - 1)
    lx = (W - pad) - total_leg_w
    for idx, (lbl, c, w_item) in enumerate(zip(legend_labels, COLORS, widths)):
        rect(lx, 49, box_w, box_w, c)
        text(lx + box_w + box_gap, 63, lbl, leg_fs, BLUE if idx == 0 else INK, True)
        lx += w_item + item_gap

    text(W - pad, 94, "Shorter bars mean less time", 17, MUTED, False, "end")

    rule(121, INK, 2)
    text(pad, 159, "AWS EC2", 20, INK, True)
    text(pad, 185, "Instance type", 17, MUTED)
    for i, h in enumerate(HOSTS):
        x = x0 + i * pitch
        text(x, 159, f"{h}.4xlarge", 25, INK, True)
        text(x, 185, host_names[i], 18, MUTED)

    rect(pad, 207, W - 2 * pad, 105, "#f0f2ff")
    text(pad + 12, 249, "Median time", 20, INK, True)
    text(pad + 12, 274, "saved", 20, INK, True)
    text(pad + 12, 297, summary_workloads_label, 16, MUTED)

    for i, stats in enumerate(summary_stats):
        x = x0 + i * pitch
        for j, (big_str, lbl, is_faster) in enumerate(stats):
            text(x + 265 * j, 255, big_str, 34, BLUE if is_faster else SLATE, True)
            lbl_fs = 16.5 if len(lbl) > 16 else 18
            text(x + 265 * j, 287, lbl, lbl_fs, INK if is_faster else MUTED, True)

    rect(x0 + pitch - 22, 223, 1, 73, "#cbd0e9")

    for j, (label_main, label_sub, host_vals) in enumerate(rows):
        y = rows_top + j * row_step
        if j:
            rule(y - 2)
        if label_sub:
            ly_main = y + (45 if row_step >= 100 else 40)
            ly_sub = y + (70 if row_step >= 100 else 65)
            text(pad, ly_main, label_main, 20, INK, True)
            text(pad, ly_sub, label_sub, 15.5, MUTED)
        else:
            ly_main = y + (57 if row_step >= 100 else 53)
            text(pad, ly_main, label_main, 20, INK, True)

        shared_scale = bw / max(max(v) for v in host_vals)
        for i, times in enumerate(host_vals):
            x = x0 + i * pitch
            scale = (bw / max(times)) if per_cpu_scale else shared_scale
            for k, (value, c) in enumerate(zip(times, COLORS)):
                top = y + bar_top_offset + k * bar_gap
                length = max(value * scale, 4.0)
                rect(x, top, length, 17, c)
                text(x + length + 9, top + 15, fmt_fn(value), 17.5, BLUE if k == 0 else INK, k == 0)

    rule(rule_bot, INK, 2)
    text(pad, rule_bot + 39, footer_left, 16.5, MUTED)
    text(W - pad, rule_bot + 39, footer_right, 16.5, MUTED, False, "end")
    out.append("</svg>")
    return "\n".join(out) + "\n"


def save_card(out_dir: Path, stem: str, svg: str):
    (out_dir / f"{stem}.svg").write_text(svg, encoding="utf-8")
    cairosvg.svg2png(bytestring=svg.encode("utf-8"), write_to=str(out_dir / f"{stem}.png"), scale=2.0)
    print(f"Wrote {stem}.{{svg,png}}")


def load_jsonl(path: Path) -> dict[str, dict]:
    return {json.loads(line)["variant"]: json.loads(line) for line in path.read_text().splitlines() if line.strip()}


def build_blake3(rdir: Path, out_dir: Path):
    bdir = rdir / "blake3"

    def load_host(host: str):
        s = json.loads((bdir / f"{host}_portable_single.json").read_text())
        p = json.loads((bdir / f"{host}_portable_parallel.json").read_text())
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

    data = {h: load_host(h) for h in HOSTS}
    summary_stats = [
        [
            fmt_stat([cw / b3 for cw, b3, _ in data[h].values()], "blake3"),
            fmt_stat([cw / sv for cw, _, sv in data[h].values()], "servil"),
        ]
        for h in HOSTS
    ]
    cases = [
        ("64 B",          None,            "64 B"),
        ("BMT Node",      "64 B, 2 parts", "BMT Node"),
        ("16 MiB",        None,            "16 MiB"),
        ("XOF 16 KiB",    None,            "XOF 16 KiB"),
        ("Batch 64×32 B", None,            "Batch 64x32 B"),
        ("8-Core 16 MiB", None,            "8-Core 16 MiB"),
    ]
    rows = [(m, sub, [data[h][k] for h in HOSTS]) for m, sub, k in cases]
    svg = render_card(
        title="Commonware BLAKE3",
        subtitle="commonware-simd vs. C/ASM baselines",
        legend_labels=["commonware-cryptography-blake3", "blake3 1.8.9", "blake3-servil 0.19.0"],
        summary_workloads_label="17 workloads",
        summary_stats=summary_stats,
        rows=rows,
        fmt_fn=fmt_us,
        row_step=104,
        bar_gap=26,
        bar_top_offset=14,
        footer_left="Median of 5 rounds per workload on default release builds",
        footer_right="Each row uses one time scale across both CPUs",
    )
    save_card(out_dir, "commonware-blake3", svg)


def build_sha256(rdir: Path, out_dir: Path):
    # Compare equal units of work. Every batch time includes all output digests.
    cases = [
        ("32 B", "One message", "hash/32"),
        ("16 MiB", "One message", "hash/16777216"),
        ("BMT pair", "2 x 64 B, 2 parts each", "pair/bmt_node_64"),
        ("MMR pair", "2 x 72 B, 3 parts each", "pair/mmr_node_72"),
        ("QMDB update", "73 B, unordered", "parts/unordered_73"),
        ("QMDB update", "105 B, ordered", "parts/ordered_105"),
        ("Batch 64×32 B", "Packed, one worker", "packed/32"),
        ("Batch 64×72 B", "One worker", "batch/72"),
        ("128×4 KiB", "Eight workers", "parallel/4096"),
    ]
    for build, label in [("portable", "Runtime detection"), ("native", "Host-specific builds")]:
        # The fastest external library can differ by workload and processor.
        data = {}
        for host in HOSTS:
            times = data[host] = {}
            for mode in ("single", "parallel"):
                path = rdir / "sha256" / f"{host}_{build}_{mode}.json"
                for row in json.loads(path.read_text()):
                    us = {k: median(v) / 1000 for k, v in row["ns"].items()}
                    best = min(us["sha2"], us["ring"], us["aws_lc"])
                    times[row["name"]] = us["native"], us["assembly"], best
        assert data["c8a"].keys() == data["c8g"].keys()

        # Summaries include every measured request shape, including both Hasher entry points.
        stats = [
            [
                fmt_stat([v[0] / v[1] for v in data[h].values()], "current"),
                fmt_stat([v[0] / v[2] for v in data[h].values()], "best external"),
            ]
            for h in HOSTS
        ]
        svg = render_card(
            title="Commonware SHA-256",
            subtitle=f"{label} on AMD Zen 5 and AWS Graviton4",
            legend_labels=["commonware-simd", "Current Sha256", "Best of sha2, ring, AWS-LC"],
            summary_workloads_label=f"{len(data['c8a'])} workloads",
            summary_stats=stats,
            rows=[(name, sub, [data[h][key] for h in HOSTS]) for name, sub, key in cases],
            fmt_fn=fmt_us,
            row_step=104,
            bar_gap=26,
            bar_top_offset=14,
            footer_left="Median of 5 rounds per workload. Each row shares one time scale.",
            footer_right="Best external time per workload and CPU",
            host_names=["Zen 5 / SHA-NI and AVX-512", "Graviton4 / Arm SHA2"],
        )
        suffix = "" if build == "portable" else "-native"
        save_card(out_dir, f"commonware-sha256{suffix}", svg)


def build_crc32c(rdir: Path, out_dir: Path):
    rows_csv = {
        (r["host"], r["workload"], int(r["bytes"])): r
        for r in csv.DictReader((rdir / "crc32c" / "summary.csv").open())
        if r["suite"] == "suite"
    }
    summary_stats = []
    for h in HOSTS:
        recs = [row for (host, _, _), row in rows_csv.items() if host == h]
        assert len(recs) == 22
        summary_stats.append([
            fmt_stat([float(r["commonware_ns"]) / float(r["crc_fast_ns"]) for r in recs], "crc-fast"),
            fmt_stat([float(r["commonware_ns"]) / float(r["crc32c_ns"]) for r in recs], "crc32c"),
        ])
    cases = [
        ("0–63 B",       "random sizes",     "uniform",         0),
        ("25 B",         "8 + 8 + 8 + 1 B",  "freezer_8_8_8_1", 25),
        ("64 B",         None,               "checksum",        64),
        ("256 B",        None,               "checksum",        256),
        ("4 KiB",        None,               "checksum",        4096),
        ("64 KiB",       None,               "checksum",        65536),
        ("1 MiB",        None,               "checksum",        1048576),
        ("128 MiB scan", "4,084 B per page", "rotating_128MiB", 4084),
        ("128 MiB scan", "4,096 B per page", "rotating_128MiB", 4096),
    ]
    rows = [
        (m, sub, [
            (float(rows_csv[h, kind, n]["commonware_ns"]),
             float(rows_csv[h, kind, n]["crc_fast_ns"]),
             float(rows_csv[h, kind, n]["crc32c_ns"]))
            for h in HOSTS
        ])
        for m, sub, kind, n in cases
    ]
    svg = render_card(
        title="Commonware CRC-32C",
        subtitle="commonware-simd vs. Rust SIMD baselines",
        legend_labels=["commonware_cryptography::Crc32", "crc-fast 1.10.0", "crc32c 0.6.9"],
        summary_workloads_label="22 workloads",
        summary_stats=summary_stats,
        rows=rows,
        fmt_fn=fmt_ns,
        row_step=94,
        bar_gap=24,
        bar_top_offset=12,
        footer_left="Median of 48 samples per workload on default release builds",
        footer_right="Each row uses one time scale across both CPUs",
    )
    save_card(out_dir, "commonware-crc32c", svg)


def build_mldsa(rdir: Path, out_dir: Path):
    data = {h: json.loads((rdir / h / "mldsa.json").read_text()) for h in HOSTS}
    by_h = {
        h: {k: {r["variant"]: r for r in data[h][k]} for k in ("commonware", "aws_lc_rs", "rustcrypto")}
        for h in HOSTS
    }
    cases = [
        ("ML-DSA-44", "Keygen",            "ml_dsa_44", "keygen_us"),
        ("ML-DSA-44", "Sign (64-msg avg)", "ml_dsa_44", "sign_us"),
        ("ML-DSA-44", "Verify",            "ml_dsa_44", "verify_us"),
        ("ML-DSA-65", "Keygen",            "ml_dsa_65", "keygen_us"),
        ("ML-DSA-65", "Sign (64-msg avg)", "ml_dsa_65", "sign_us"),
        ("ML-DSA-65", "Verify",            "ml_dsa_65", "verify_us"),
        ("ML-DSA-87", "Keygen",            "ml_dsa_87", "keygen_us"),
        ("ML-DSA-87", "Sign (64-msg avg)", "ml_dsa_87", "sign_us"),
        ("ML-DSA-87", "Verify",            "ml_dsa_87", "verify_us"),
    ]
    rows = [
        (m, sub, [
            (by_h[h]["commonware"][v][op], by_h[h]["aws_lc_rs"][v][op], by_h[h]["rustcrypto"][v][op])
            for h in HOSTS
        ])
        for m, sub, v, op in cases
    ]
    summary_stats = [
        [
            fmt_stat([r[2][i][0] / r[2][i][1] for r in rows], "aws-lc-rs"),
            fmt_stat([r[2][i][0] / r[2][i][2] for r in rows], "ml-dsa"),
        ]
        for i in range(len(HOSTS))
    ]
    svg = render_card(
        title="Commonware ML-DSA",
        subtitle="commonware-simd vs. C/ASM & Rust baselines",
        legend_labels=["commonware-cryptography-ml-dsa (native)", "aws-lc-rs 1.19.0", "ml-dsa 0.1.0-rc.7"],
        summary_workloads_label="9 workloads",
        summary_stats=summary_stats,
        rows=rows,
        fmt_fn=fmt_us,
        row_step=88,
        bar_gap=22,
        bar_top_offset=10,
        footer_left="Median of 5 rounds per workload on default release builds",
        footer_right="Each row uses one time scale across both CPUs",
    )
    save_card(out_dir, "commonware-mldsa", svg)


def build_mlkem(rdir: Path, out_dir: Path):
    data = {h: json.loads((rdir / h / "mlkem.json").read_text()) for h in HOSTS}
    by_h = {
        h: {k: {r["variant"]: r for r in data[h][k]} for k in ("commonware", "aws_lc_rs", "rustcrypto")}
        for h in HOSTS
    }
    cases = [
        ("ML-KEM-512",  "Keygen", "ml_kem_512",  "keygen_us"),
        ("ML-KEM-512",  "Encaps", "ml_kem_512",  "encaps_us"),
        ("ML-KEM-512",  "Decaps", "ml_kem_512",  "decaps_us"),
        ("ML-KEM-768",  "Keygen", "ml_kem_768",  "keygen_us"),
        ("ML-KEM-768",  "Encaps", "ml_kem_768",  "encaps_us"),
        ("ML-KEM-768",  "Decaps", "ml_kem_768",  "decaps_us"),
        ("ML-KEM-1024", "Keygen", "ml_kem_1024", "keygen_us"),
        ("ML-KEM-1024", "Encaps", "ml_kem_1024", "encaps_us"),
        ("ML-KEM-1024", "Decaps", "ml_kem_1024", "decaps_us"),
    ]
    rows = [
        (m, sub, [
            (by_h[h]["commonware"][v][op], by_h[h]["aws_lc_rs"][v][op], by_h[h]["rustcrypto"][v][op])
            for h in HOSTS
        ])
        for m, sub, v, op in cases
    ]
    summary_stats = [
        [
            fmt_stat([r[2][i][0] / r[2][i][1] for r in rows], "aws-lc-rs"),
            fmt_stat([r[2][i][0] / r[2][i][2] for r in rows], "ml-kem"),
        ]
        for i in range(len(HOSTS))
    ]
    svg = render_card(
        title="Commonware ML-KEM",
        subtitle="commonware-simd vs. C/ASM & Rust baselines",
        legend_labels=["commonware-cryptography-ml-kem (native)", "aws-lc-rs 1.19.0", "ml-kem 0.2"],
        summary_workloads_label="9 workloads",
        summary_stats=summary_stats,
        rows=rows,
        fmt_fn=fmt_us,
        row_step=88,
        bar_gap=22,
        bar_top_offset=10,
        footer_left="Median of 5 rounds per workload on default release builds",
        footer_right="Each row uses one time scale across both CPUs",
    )
    save_card(out_dir, "commonware-mlkem", svg)


def build_faest(rdir: Path, out_dir: Path):
    by_h = {}
    for h in HOSTS:
        d = rdir / h
        by_h[h] = {
            "cw":  {r["variant"]: r for r in json.loads((d / "faest_cw.json").read_text())},
            "opt": load_jsonl(d / "faest_opt.jsonl"),
            "ref": load_jsonl(d / "faest_ref.jsonl"),
        }
    cases = [
        ("FAEST-128f",    "Sign (16-msg avg)", "faest_128f",    "sign_us"),
        ("FAEST-128f",    "Verify",            "faest_128f",    "verify_us"),
        ("FAEST-EM-128f", "Sign (16-msg avg)", "faest_em_128f", "sign_us"),
        ("FAEST-EM-128f", "Verify",            "faest_em_128f", "verify_us"),
        ("FAEST-128s",    "Sign (16-msg avg)", "faest_128s",    "sign_us"),
        ("FAEST-128s",    "Verify",            "faest_128s",    "verify_us"),
    ]
    rows = [
        (m, sub, [
            (by_h[h]["cw"][v][op], by_h[h]["opt"][v][op], by_h[h]["ref"][v][op])
            for h in HOSTS
        ])
        for m, sub, v, op in cases
    ]
    summary_stats = [
        [
            fmt_stat([r[2][i][0] / r[2][i][1] for r in rows], "faest-opt"),
            fmt_stat([r[2][i][0] / r[2][i][2] for r in rows], "faest-ref"),
        ]
        for i in range(len(HOSTS))
    ]
    svg = render_card(
        title="Commonware FAEST",
        subtitle="commonware-simd (v3.0) vs. C/C++ baselines",
        legend_labels=["commonware-cryptography-faest", "faest-arch-opt 3.0.0", "faest-ref 3.0.4"],
        summary_workloads_label="6 workloads",
        summary_stats=summary_stats,
        rows=rows,
        fmt_fn=fmt_us,
        row_step=104,
        bar_gap=26,
        bar_top_offset=14,
        footer_left="Median of 5 rounds per workload on default release builds",
        footer_right="Each row uses one time scale across both CPUs",
    )
    save_card(out_dir, "commonware-faest", svg)


def build_fndsa(rdir: Path, out_dir: Path):
    by_h = {}
    for h in HOSTS:
        d = rdir / h
        fr = json.loads((d / "fndsa_rust.json").read_text())
        by_h[h] = {
            "cw": {r["variant"]: r for r in fr["commonware"]},
            "pq": load_jsonl(d / "fndsa_pqclean.jsonl"),
            "fn": {r["variant"]: r for r in fr["fn_dsa"]},
        }
    cases = [
        ("FN-DSA-512",  "Keygen", "falcon_512",  "keygen_us"),
        ("FN-DSA-512",  "Sign",   "falcon_512",  "sign_us"),
        ("FN-DSA-512",  "Verify", "falcon_512",  "verify_us"),
        ("FN-DSA-1024", "Keygen", "falcon_1024", "keygen_us"),
        ("FN-DSA-1024", "Sign",   "falcon_1024", "sign_us"),
        ("FN-DSA-1024", "Verify", "falcon_1024", "verify_us"),
    ]
    rows = [
        (m, sub, [
            (by_h[h]["cw"][v][op], by_h[h]["pq"][v][op], by_h[h]["fn"][v][op])
            for h in HOSTS
        ])
        for m, sub, v, op in cases
    ]
    summary_stats = [
        [
            fmt_stat([r[2][i][0] / r[2][i][1] for r in rows], "PQClean"),
            fmt_stat([r[2][i][0] / r[2][i][2] for r in rows], "fn-dsa"),
        ]
        for i in range(len(HOSTS))
    ]
    svg = render_card(
        title="Commonware FN-DSA",
        subtitle="commonware-simd (integer-only) vs. C/ASM & Rust",
        legend_labels=["commonware-cryptography-fn-dsa", "PQClean", "fn-dsa 0.4.0"],
        summary_workloads_label="6 workloads",
        summary_stats=summary_stats,
        rows=rows,
        fmt_fn=fmt_us,
        row_step=104,
        bar_gap=26,
        bar_top_offset=14,
        footer_left="Median of 5 rounds · integer-only SIMD (baselines use hardware f64 for signing)",
        footer_right="Each row uses one time scale across both CPUs",
    )
    save_card(out_dir, "commonware-fndsa", svg)


def build_slhdsa(rdir: Path, out_dir: Path):
    by_h = {}
    for h in HOSTS:
        d = rdir / h
        sr = json.loads((d / "slhdsa_rust.json").read_text())
        by_h[h] = {
            "cw": {r["variant"]: r for r in sr["commonware"]},
            "pq": load_jsonl(d / "slhdsa_pqclean.jsonl"),
            "rc": {r["variant"]: r for r in sr["rustcrypto"]},
        }
    cases = [
        ("SHA2-128f",  "Keygen", "sha2_128f",  "keygen_us"),
        ("SHA2-128f",  "Sign",   "sha2_128f",  "sign_us"),
        ("SHA2-128f",  "Verify", "sha2_128f",  "verify_us"),
        ("SHAKE-128f", "Keygen", "shake_128f", "keygen_us"),
        ("SHAKE-128f", "Sign",   "shake_128f", "sign_us"),
        ("SHAKE-128f", "Verify", "shake_128f", "verify_us"),
        ("SHA2-128s",  "Keygen", "sha2_128s",  "keygen_us"),
        ("SHA2-128s",  "Sign",   "sha2_128s",  "sign_us"),
        ("SHA2-128s",  "Verify", "sha2_128s",  "verify_us"),
    ]
    rows = [
        (m, sub, [
            (by_h[h]["cw"][v][op], by_h[h]["pq"][v][op], by_h[h]["rc"][v][op])
            for h in HOSTS
        ])
        for m, sub, v, op in cases
    ]
    summary_stats = [
        [
            fmt_stat([r[2][i][0] / r[2][i][1] for r in rows], "PQClean"),
            fmt_stat([r[2][i][0] / r[2][i][2] for r in rows], "slh-dsa"),
        ]
        for i in range(len(HOSTS))
    ]
    svg = render_card(
        title="Commonware SLH-DSA",
        subtitle="commonware-simd vs. C/ASM & Rust baselines",
        legend_labels=["commonware-cryptography-slh-dsa", "PQClean", "slh-dsa 0.2.0"],
        summary_workloads_label="9 workloads",
        summary_stats=summary_stats,
        rows=rows,
        fmt_fn=fmt_us,
        row_step=88,
        bar_gap=22,
        bar_top_offset=10,
        footer_left="Median of 5 rounds per workload on default release builds",
        footer_right="Each row uses one time scale across both CPUs",
    )
    save_card(out_dir, "commonware-slhdsa", svg)


def build_wotsc(rdir: Path, out_dir: Path):
    by_h = {}
    for h in HOSTS:
        w = json.loads((rdir / h / "wotsc.json").read_text())
        by_h[h] = {k: {r["variant"]: r for r in w[k]} for k in ("blake3", "sha256", "sha3")}
    cases = [
        ("WOTS+C W16",  "Keygen",                  "w16",  "keygen_us"),
        ("WOTS+C W16",  "Sign",                    "w16",  "sign_us"),
        ("WOTS+C W16",  "Verify",                  "w16",  "verify_us"),
        ("WOTS+C W16",  "Verify x64 (/sig)", "w16",  "batch_verify_per_sig_us"),
        ("WOTS+C W256", "Keygen",                  "w256", "keygen_us"),
        ("WOTS+C W256", "Sign",                    "w256", "sign_us"),
        ("WOTS+C W256", "Verify",                  "w256", "verify_us"),
        ("WOTS+C W256", "Verify x64 (/sig)", "w256", "batch_verify_per_sig_us"),
        ("WOTS+C W512", "Keygen",                  "w512", "keygen_us"),
        ("WOTS+C W512", "Sign",                    "w512", "sign_us"),
        ("WOTS+C W512", "Verify",                  "w512", "verify_us"),
        ("WOTS+C W512", "Verify x64 (/sig)", "w512", "batch_verify_per_sig_us"),
    ]
    rows = [
        (m, sub, [
            (by_h[h]["blake3"][v][op], by_h[h]["sha256"][v][op], by_h[h]["sha3"][v][op])
            for h in HOSTS
        ])
        for m, sub, v, op in cases
    ]
    summary_stats = [
        [
            fmt_stat([r[2][i][0] / r[2][i][1] for r in rows], "SHA-256"),
            fmt_stat([r[2][i][0] / r[2][i][2] for r in rows], "SHA3-256"),
        ]
        for i in range(len(HOSTS))
    ]
    svg = render_card(
        title="Commonware WOTS+C",
        subtitle="Internal hash-family comparison (all via commonware-simd)",
        legend_labels=["BLAKE3 (commonware-simd)", "SHA-256 (commonware-simd)", "SHA3-256 (commonware-simd)"],
        summary_workloads_label="12 workloads",
        summary_stats=summary_stats,
        rows=rows,
        fmt_fn=fmt_us,
        row_step=88,
        bar_gap=22,
        bar_top_offset=10,
        footer_left="Batch verification reports time per signature for 64 signatures",
        footer_right="Each row uses one time scale across both CPUs",
    )
    save_card(out_dir, "commonware-wotsc", svg)


def build_aes(rdir: Path, out_dir: Path):
    by_h = {}
    for h in HOSTS:
        d = rdir / h
        by_h[h] = {
            "rust": json.loads((d / "aes_rust.json").read_text()),
            "ossl": json.loads((d / "aes_openssl.json").read_text()),
        }
    cases = [
        ("AES-128 ECB", "64 KiB",          "aes128_ecb_64kb_us"),
        ("AES-256 ECB", "64 KiB",          "aes256_ecb_64kb_us"),
        ("AES-128 CTR", "64 KiB",          "aes128_ctr_64kb_us"),
        ("AES-256 CTR", "64 KiB",          "aes256_ctr_64kb_us"),
        ("AES-128 CTR", "256×128 B batch", "aes128_batch256x128b_us"),
        ("AES-256 CTR", "256×128 B batch", "aes256_batch256x128b_us"),
    ]
    rows = [
        (m, sub, [
            (by_h[h]["rust"][k]["commonware"], by_h[h]["ossl"][k], by_h[h]["rust"][k]["rustcrypto"])
            for h in HOSTS
        ])
        for m, sub, k in cases
    ]
    summary_stats = [
        [
            fmt_stat([r[2][i][0] / r[2][i][1] for r in rows], "OpenSSL"),
            fmt_stat([r[2][i][0] / r[2][i][2] for r in rows], "aes crate"),
        ]
        for i in range(len(HOSTS))
    ]
    svg = render_card(
        title="Commonware AES",
        subtitle="commonware-simd (VAES / ARMv8 AES) vs. C/ASM & Rust baselines",
        legend_labels=["commonware-cryptography-aes", "OpenSSL 3", "aes 0.8 / ctr 0.9"],
        summary_workloads_label="6 workloads",
        summary_stats=summary_stats,
        rows=rows,
        fmt_fn=fmt_us,
        row_step=104,
        bar_gap=26,
        bar_top_offset=14,
        footer_left="Median of 5 rounds per workload on default release builds",
        footer_right="Each row uses one time scale across both CPUs",
    )
    save_card(out_dir, "commonware-aes", svg)


def main():
    root = Path(__file__).resolve().parent
    rdir = root / "results"
    out_dir = root / "charts"
    out_dir.mkdir(parents=True, exist_ok=True)
    build_blake3(rdir, out_dir)
    build_sha256(rdir, out_dir)
    build_crc32c(rdir, out_dir)
    build_mldsa(rdir, out_dir)
    build_mlkem(rdir, out_dir)
    build_faest(rdir, out_dir)
    build_fndsa(rdir, out_dir)
    build_slhdsa(rdir, out_dir)
    build_wotsc(rdir, out_dir)
    build_aes(rdir, out_dir)


if __name__ == "__main__":
    main()
