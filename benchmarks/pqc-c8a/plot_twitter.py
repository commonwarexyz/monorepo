import argparse
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np

HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description="Render the Commonware PQC & AES c8a summary chart.")
parser.add_argument("--results-dir", type=Path, default=HERE / "results")
parser.add_argument("--out", type=Path, default=HERE / "commonware_pqc_c8a_twitter.png")
args = parser.parse_args()

BASE = str(args.results_dir)
aes = json.load(open(f"{BASE}/aes.json"))
faest = json.load(open(f"{BASE}/faest.json"))
fndsa = json.load(open(f"{BASE}/fndsa.json"))
slh = json.load(open(f"{BASE}/slhdsa.json"))
mldsa = json.load(open(f"{BASE}/mldsa.json"))
mlkem = json.load(open(f"{BASE}/mlkem.json"))

def by_var(lst, v):
    return next(x for x in lst if x["variant"] == v)

def fmt_us(us):
    if us >= 10000:
        return f"{us/1000:.1f} ms"
    elif us >= 1000:
        return f"{us/1000:.2f} ms"
    elif us >= 100:
        return f"{us:.0f} \u00b5s"
    elif us >= 10:
        return f"{us:.1f} \u00b5s"
    else:
        return f"{us:.2f} \u00b5s"

def fmt_pct(cw_us, ref_us):
    pct = (cw_us / ref_us - 1.0) * 100.0
    return f"{pct:+.0f}%"

BG = "#F8FAFC"
CARD_BG = "#FFFFFF"
BORDER = "#CBD5E1"
TEXT_DARK = "#0F172A"
TEXT_MUTED = "#475569"
GRID_COL = "#E2E8F0"

C_CW = "#1D4ED8"
C_CASM = "#475569"
C_RUST = "#D97706"
C_PORT = "#94A3B8"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "axes.edgecolor": BORDER,
    "axes.linewidth": 0.9,
})

fig = plt.figure(figsize=(18.0, 10.8), dpi=200, facecolor=BG)

fig.text(
    0.035, 0.966,
    "Commonware Cryptography vs. C/ASM & Rust Baselines",
    fontsize=21, fontweight="bold", color=TEXT_DARK, va="top"
)
fig.text(
    0.035, 0.927,
    "AWS c8a.4xlarge (EPYC 9R45 Zen 5, AVX-512 + VAES + VPCLMULQDQ)  |  Single-core (taskset -c 0), 5-round median  |  C baselines: -O3 -march=native",
    fontsize=10.8, color=TEXT_MUTED, va="top"
)

legend_items = [
    patches.Patch(facecolor=C_CW, label="Commonware (pure Rust, commonware-simd)"),
    patches.Patch(facecolor=C_CASM, label="Best C / ASM (OpenSSL 3 / faest-ref / aws-lc-rs / PQClean AVX2)"),
    patches.Patch(facecolor=C_RUST, label="Off-the-Shelf Rust (RustCrypto / upstream fn-dsa)"),
    patches.Patch(facecolor=C_PORT, label="Upstream fn-dsa scalar int (flr_emu)"),
]
fig.legend(
    handles=legend_items, loc="upper left", bbox_to_anchor=(0.033, 0.896),
    ncol=4, frameon=True, facecolor=CARD_BG, edgecolor="#E2E8F0", fontsize=9.6,
    handlelength=1.4, handleheight=0.9, borderpad=0.5, columnspacing=1.5
)

def draw_panel(ax, title, subtitle, rows, ref_label, xmax, cap_at=None, footnote=None):
    ax.set_facecolor(CARD_BG)
    for spine in ["top", "right"]:
        ax.spines[spine].set_visible(False)
    for spine in ["left", "bottom"]:
        ax.spines[spine].set_color("#CBD5E1")

    n_groups = len(rows)
    bar_h = 0.26
    group_gap = 1.12
    y_centers = []
    y_labels = []
    cap_x = cap_at if cap_at is not None else xmax * 0.72

    for gi, row in enumerate(rows):
        yc = (n_groups - 1 - gi) * group_gap
        y_centers.append(yc)
        y_labels.append(row["label"])
        bars = row["bars"]
        nb = len(bars)
        offsets = np.linspace((nb - 1) * bar_h / 2.0, -(nb - 1) * bar_h / 2.0, nb)
        for (_, color, rel_time, label_txt, is_cw), dy in zip(bars, offsets):
            y = yc + dy
            clipped = rel_time > cap_x
            draw_w = cap_x if clipped else rel_time
            ax.barh(
                y, draw_w, height=bar_h * 0.88, color=color, edgecolor="none",
                zorder=3, alpha=0.95 if is_cw else 0.88
            )
            if clipped:
                bx = draw_w - xmax * 0.035
                ax.plot(
                    [bx - xmax * 0.010, bx + xmax * 0.010],
                    [y - bar_h * 0.48, y + bar_h * 0.48],
                    color=CARD_BG, lw=2.2, zorder=4
                )
                ax.plot(
                    [bx + xmax * 0.008, bx + xmax * 0.028],
                    [y - bar_h * 0.48, y + bar_h * 0.48],
                    color=CARD_BG, lw=2.2, zorder=4
                )
            lbl_bbox = dict(facecolor=CARD_BG, edgecolor="none", pad=0.6, alpha=0.85)
            if is_cw:
                ax.text(
                    draw_w + xmax * 0.022, y, label_txt,
                    va="center", ha="left", fontsize=8.8, fontweight="bold",
                    color=C_CW, zorder=5, bbox=lbl_bbox
                )
            else:
                ax.text(
                    draw_w + xmax * 0.020, y, label_txt,
                    va="center", ha="left", fontsize=7.9, color="#334155", zorder=5, bbox=lbl_bbox
                )

    ax.axvline(1.0, color="#64748B", linestyle="--", linewidth=1.0, zorder=2)
    top_y = y_centers[0] + 0.56
    ax.text(
        1.02, top_y, f"1.0\u00d7 ({ref_label})",
        fontsize=7.6, color="#475569", ha="left", va="bottom", style="italic"
    )

    ax.set_xlim(0, xmax)
    ax.set_ylim(-0.58, top_y + 0.24)
    ax.set_yticks(y_centers)
    ax.set_yticklabels(y_labels, fontsize=9.2, fontweight="bold", color=TEXT_DARK)
    ax.tick_params(axis="x", labelsize=8.5, colors=TEXT_MUTED)
    ax.tick_params(axis="y", length=0, pad=6)
    ax.xaxis.grid(True, linestyle=":", color=GRID_COL, zorder=1)
    ax.set_axisbelow(True)
    ax.set_xlabel("Relative Time (lower = faster)", fontsize=8.6, color=TEXT_MUTED, labelpad=4)

    ax.text(0.0, 1.11, title, transform=ax.transAxes, fontsize=12.4, fontweight="bold", color=TEXT_DARK, ha="left")
    ax.text(0.0, 1.03, subtitle, transform=ax.transAxes, fontsize=8.6, color=TEXT_MUTED, ha="left")
    if footnote:
        ax.text(0.0, -0.22, footnote, transform=ax.transAxes, fontsize=8.0, color="#64748B", ha="left", style="italic")

gs = fig.add_gridspec(2, 3, left=0.075, right=0.978, top=0.790, bottom=0.095, wspace=0.34, hspace=0.52)

# 1. AES
aes_rows = []
for key, lbl in [
    ("aes128_ecb_64kb_us", "AES-128\nECB 64KB"),
    ("aes128_ctr_64kb_us", "AES-128\nCTR 64KB"),
    ("aes256_ctr_64kb_us", "AES-256\nCTR 64KB"),
    ("aes128_batch256x128b_us", "256\u00d7128B\nPRG Batch"),
]:
    d = aes[key]
    ref = min(d["openssl"], d["rustcrypto"])
    cw_r = d["commonware"] / ref
    os_r = d["openssl"] / ref
    rc_r = d["rustcrypto"] / ref
    os_lbl = f"OpenSSL {fmt_us(d['openssl'])} ({os_r:.1f}\u00d7)" if os_r > 1.35 else f"OpenSSL {fmt_us(d['openssl'])}"
    aes_rows.append({
        "label": lbl,
        "bars": [
            ("Commonware", C_CW, cw_r, f"{fmt_us(d['commonware'])} ({fmt_pct(d['commonware'], ref)})", True),
            ("OpenSSL 3", C_CASM, os_r, os_lbl, False),
            ("RustCrypto", C_RUST, rc_r, f"RC {fmt_us(d['rustcrypto'])}", False),
        ]
    })
draw_panel(
    fig.add_subplot(gs[0, 0]),
    "1. AES (VAES-512)",
    "4\u00d7-ZMM pipelined VAES vs OpenSSL 3 & RustCrypto",
    aes_rows, "best off-the-shelf", xmax=2.05, cap_at=1.25,
    footnote="54.9 GB/s ECB, 51.3 GB/s CTR; PRG batch -96% vs OpenSSL 3"
)

# 2. FAEST v3.0
faest_rows = []
for var, lbl in [("faest_128f", "128f"), ("faest_128s", "128s")]:
    cw = by_var(faest["commonware"], var)
    rf = by_var(faest["faest_ref_c"], var)
    for op, oplbl in [("sign_us", "Sign"), ("verify_us", "Verify")]:
        faest_rows.append({
            "label": f"{lbl} {oplbl}",
            "bars": [
                ("Commonware", C_CW, cw[op] / rf[op], f"{fmt_us(cw[op])} ({fmt_pct(cw[op], rf[op])})", True),
                ("faest-ref C", C_CASM, 1.0, f"faest-ref C {fmt_us(rf[op])}", False),
            ]
        })
em_cw = by_var(faest["commonware"], "faest_em_128f")
em_rf = by_var(faest["faest_ref_c"], "faest_em_128f")
draw_panel(
    fig.add_subplot(gs[0, 1]),
    "2. FAEST v3.0",
    "VAES + VPCLMULQDQ + 8-way Keccak vs official faest-ref C",
    faest_rows, "faest-ref C", xmax=1.65, cap_at=1.25,
    footnote=f"FAEST-EM-128f: sign {fmt_us(em_cw['sign_us'])} ({fmt_pct(em_cw['sign_us'], em_rf['sign_us'])}), verify {fmt_us(em_cw['verify_us'])} ({fmt_pct(em_cw['verify_us'], em_rf['verify_us'])})"
)

# 3. Falcon / FN-DSA-512
fn_cw = by_var(fndsa["commonware_native_int_simd"], "falcon_512")
fn_pt = by_var(fndsa["commonware_portable"], "falcon_512")
fn_up = by_var(fndsa["upstream_fn_dsa_rust_hw_f64"], "falcon_512")
fn_pq = by_var(fndsa["pqclean_avx2_c_hw_f64"], "falcon_512")

fndsa_rows = [
    {
        "label": "Verify",
        "bars": [
            ("Commonware", C_CW, fn_cw["verify_us"] / fn_pq["verify_us"],
             f"{fmt_us(fn_cw['verify_us'])} ({fmt_pct(fn_cw['verify_us'], fn_pq['verify_us'])})", True),
            ("PQClean AVX2", C_CASM, 1.0, f"PQClean {fmt_us(fn_pq['verify_us'])}", False),
            ("fn-dsa Rust", C_RUST, fn_up["verify_us"] / fn_pq["verify_us"], f"fn-dsa {fmt_us(fn_up['verify_us'])}", False),
        ]
    },
    {
        "label": "Keygen",
        "bars": [
            ("Commonware", C_CW, fn_cw["keygen_us"] / fn_pq["keygen_us"],
             f"{fmt_us(fn_cw['keygen_us'])} ({fmt_pct(fn_cw['keygen_us'], fn_pq['keygen_us'])})", True),
            ("PQClean AVX2", C_CASM, 1.0, f"PQClean {fmt_us(fn_pq['keygen_us'])}", False),
            ("fn-dsa (f64)", C_RUST, fn_up["keygen_us"] / fn_pq["keygen_us"], f"fn-dsa f64 {fmt_us(fn_up['keygen_us'])}", False),
        ]
    },
    {
        "label": "Sign*\n(int-only)",
        "bars": [
            ("Commonware", C_CW, fn_cw["sign_us"] / fn_pt["sign_us"],
             f"{fmt_us(fn_cw['sign_us'])} ({fmt_pct(fn_cw['sign_us'], fn_pt['sign_us'])})", True),
            ("fn-dsa int-emu", C_PORT, 1.0, f"fn-dsa emu {fmt_us(fn_pt['sign_us'])}", False),
        ]
    },
]
draw_panel(
    fig.add_subplot(gs[0, 2]),
    "3. Falcon / FN-DSA-512",
    "100% integer-only SIMD (zero f64) vs HW-f64 & int-emu",
    fndsa_rows, "PQClean / emu", xmax=1.75, cap_at=1.25,
    footnote="*Zero f64 SIMD; HW-f64 sign: 145 \u00b5s (fn-dsa) / 151 \u00b5s (PQClean)"
)

# 4. SLH-DSA
s_cw_2f = by_var(slh["commonware"], "sha2_128f")
s_pq_2f = by_var(slh["pqclean_avx2_c"], "sha2_128f")
s_rc_2f = by_var(slh["rustcrypto"], "sha2_128f")

s_cw_2s = by_var(slh["commonware"], "sha2_128s")
s_pq_2s = by_var(slh["pqclean_avx2_c"], "sha2_128s")
s_rc_2s = by_var(slh["rustcrypto"], "sha2_128s")

s_cw_kf = by_var(slh["commonware"], "shake_128f")
s_pq_kf = by_var(slh["pqclean_avx2_c"], "shake_128f")
s_rc_kf = by_var(slh["rustcrypto"], "shake_128f")
s_cw_b3 = by_var(slh["commonware"], "blake3_128f")

slh_rows = [
    {
        "label": "SHA2-128f\nKeygen",
        "bars": [
            ("Commonware", C_CW, s_cw_2f["keygen_us"] / s_pq_2f["keygen_us"],
             f"{fmt_us(s_cw_2f['keygen_us'])} ({fmt_pct(s_cw_2f['keygen_us'], s_pq_2f['keygen_us'])})", True),
            ("PQClean AVX2", C_CASM, 1.0, f"PQClean {fmt_us(s_pq_2f['keygen_us'])}", False),
            ("RustCrypto", C_RUST, s_rc_2f["keygen_us"] / s_pq_2f["keygen_us"], f"RC {fmt_us(s_rc_2f['keygen_us'])}", False),
        ]
    },
    {
        "label": "SHA2-128f\nSign",
        "bars": [
            ("Commonware", C_CW, s_cw_2f["sign_us"] / s_pq_2f["sign_us"],
             f"{fmt_us(s_cw_2f['sign_us'])} ({fmt_pct(s_cw_2f['sign_us'], s_pq_2f['sign_us'])})", True),
            ("PQClean AVX2", C_CASM, 1.0, f"PQClean {fmt_us(s_pq_2f['sign_us'])}", False),
            ("RustCrypto", C_RUST, s_rc_2f["sign_us"] / s_pq_2f["sign_us"], f"RC {fmt_us(s_rc_2f['sign_us'])}", False),
        ]
    },
    {
        "label": "SHA2-128s\nSign",
        "bars": [
            ("Commonware", C_CW, s_cw_2s["sign_us"] / s_pq_2s["sign_us"],
             f"{fmt_us(s_cw_2s['sign_us'])} ({fmt_pct(s_cw_2s['sign_us'], s_pq_2s['sign_us'])})", True),
            ("PQClean AVX2", C_CASM, 1.0, f"PQClean {fmt_us(s_pq_2s['sign_us'])}", False),
            ("RustCrypto", C_RUST, s_rc_2s["sign_us"] / s_pq_2s["sign_us"], f"RC {fmt_us(s_rc_2s['sign_us'])}", False),
        ]
    },
    {
        "label": "SHAKE-128f\nSign",
        "bars": [
            ("Commonware", C_CW, s_cw_kf["sign_us"] / s_pq_kf["sign_us"],
             f"{fmt_us(s_cw_kf['sign_us'])} ({fmt_pct(s_cw_kf['sign_us'], s_pq_kf['sign_us'])})", True),
            ("PQClean AVX2", C_CASM, 1.0, f"PQClean {fmt_us(s_pq_kf['sign_us'])}", False),
            ("RustCrypto", C_RUST, s_rc_kf["sign_us"] / s_pq_kf["sign_us"], f"RC {fmt_us(s_rc_kf['sign_us'])}", False),
        ]
    },
]
draw_panel(
    fig.add_subplot(gs[1, 0]),
    "4. SLH-DSA (FIPS 205)",
    "16-way SHA2 / 8-way Keccak vs PQClean AVX2 C & RustCrypto",
    slh_rows, "PQClean AVX2 C", xmax=2.95, cap_at=2.40,
    footnote=f"Commonware BLAKE3-128f: {fmt_us(s_cw_b3['keygen_us'])} kg / {fmt_us(s_cw_b3['sign_us'])} sign"
)

# 5. ML-DSA-65
md_cw = by_var(mldsa["commonware_native"], "ml_dsa_65")
md_lc = by_var(mldsa["aws_lc_rs"], "ml_dsa_65")
md_rc = by_var(mldsa["rustcrypto"], "ml_dsa_65")
mldsa_rows = [
    {
        "label": "Keygen",
        "bars": [
            ("Commonware", C_CW, md_cw["keygen_us"] / md_lc["keygen_us"],
             f"{fmt_us(md_cw['keygen_us'])} ({fmt_pct(md_cw['keygen_us'], md_lc['keygen_us'])})", True),
            ("aws-lc-rs", C_CASM, 1.0, f"aws-lc {fmt_us(md_lc['keygen_us'])}", False),
            ("RustCrypto", C_RUST, md_rc["keygen_us"] / md_lc["keygen_us"], f"RC {fmt_us(md_rc['keygen_us'])}", False),
        ]
    },
    {
        "label": "Sign\n(64-msg)",
        "bars": [
            ("Commonware", C_CW, md_cw["sign_us"] / md_lc["sign_us"],
             f"{fmt_us(md_cw['sign_us'])} ({fmt_pct(md_cw['sign_us'], md_lc['sign_us'])})", True),
            ("aws-lc-rs", C_CASM, 1.0, f"aws-lc {fmt_us(md_lc['sign_us'])}", False),
            ("RustCrypto", C_RUST, md_rc["sign_us"] / md_lc["sign_us"], f"RC {fmt_us(md_rc['sign_us'])}", False),
        ]
    },
    {
        "label": "Verify",
        "bars": [
            ("Commonware", C_CW, md_cw["verify_us"] / md_lc["verify_us"],
             f"{fmt_us(md_cw['verify_us'])} ({fmt_pct(md_cw['verify_us'], md_lc['verify_us'])})", True),
            ("aws-lc-rs", C_CASM, 1.0, f"aws-lc {fmt_us(md_lc['verify_us'])}", False),
            ("RustCrypto", C_RUST, md_rc["verify_us"] / md_lc["verify_us"], f"RC {fmt_us(md_rc['verify_us'])}", False),
        ]
    },
]
draw_panel(
    fig.add_subplot(gs[1, 1]),
    "5. ML-DSA-65 (FIPS 204)",
    "AVX-512 NTT + 8-way Keccak vs aws-lc-rs & RustCrypto",
    mldsa_rows, "aws-lc-rs C/ASM", xmax=5.6, cap_at=4.6,
    footnote="ML-DSA-87 sign: -71% vs aws-lc-rs, -92% vs RustCrypto"
)

# 6. ML-KEM-768
mk_cw = by_var(mlkem["commonware_native"], "ml_kem_768")
mk_lc = by_var(mlkem["aws_lc_rs"], "ml_kem_768")
mk_rc = by_var(mlkem["rustcrypto"], "ml_kem_768")
mlkem_rows = [
    {
        "label": "Keygen",
        "bars": [
            ("Commonware", C_CW, mk_cw["keygen_us"] / mk_lc["keygen_us"],
             f"{fmt_us(mk_cw['keygen_us'])} ({fmt_pct(mk_cw['keygen_us'], mk_lc['keygen_us'])})", True),
            ("aws-lc-rs", C_CASM, 1.0, f"aws-lc {fmt_us(mk_lc['keygen_us'])}", False),
            ("RustCrypto", C_RUST, mk_rc["keygen_us"] / mk_lc["keygen_us"], f"RC {fmt_us(mk_rc['keygen_us'])}", False),
        ]
    },
    {
        "label": "Encaps",
        "bars": [
            ("Commonware", C_CW, mk_cw["encaps_us"] / mk_lc["encaps_us"],
             f"{fmt_us(mk_cw['encaps_us'])} ({fmt_pct(mk_cw['encaps_us'], mk_lc['encaps_us'])})", True),
            ("aws-lc-rs", C_CASM, 1.0, f"aws-lc {fmt_us(mk_lc['encaps_us'])}", False),
            ("RustCrypto", C_RUST, mk_rc["encaps_us"] / mk_lc["encaps_us"], f"RC {fmt_us(mk_rc['encaps_us'])}", False),
        ]
    },
    {
        "label": "Decaps",
        "bars": [
            ("Commonware", C_CW, mk_cw["decaps_us"] / mk_lc["decaps_us"],
             f"{fmt_us(mk_cw['decaps_us'])} ({fmt_pct(mk_cw['decaps_us'], mk_lc['decaps_us'])})", True),
            ("aws-lc-rs", C_CASM, 1.0, f"aws-lc {fmt_us(mk_lc['decaps_us'])}", False),
            ("RustCrypto", C_RUST, mk_rc["decaps_us"] / mk_lc["decaps_us"], f"RC {fmt_us(mk_rc['decaps_us'])}", False),
        ]
    },
]
draw_panel(
    fig.add_subplot(gs[1, 2]),
    "6. ML-KEM-768 (FIPS 203)",
    "AVX-512 NTT + 8-way Keccak vs aws-lc-rs & RustCrypto",
    mlkem_rows, "aws-lc-rs C/ASM", xmax=5.2, cap_at=4.2,
    footnote="ML-KEM-1024 decaps: -76% vs aws-lc-rs, -94% vs RustCrypto"
)

out_path = str(args.out)
fig.savefig(out_path, dpi=200, facecolor=BG)
print("SAVED:", out_path)
