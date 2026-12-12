#!/usr/bin/env python3
"""Generate docs/imgs/mac-auth-size.svg from the continuous exact binomial tail."""
import math
from pathlib import Path

SECURITY_BITS = 128
LOG_Q = 60
TARGET_LOG_E = -(SECURITY_BITS + LOG_Q) * math.log(2.0)


def log_binom_tail(m, p, k):
    if p <= 0.0:
        return -math.inf
    if p >= 1.0:
        return 0.0
    lp = math.log(p)
    lq = math.log1p(-p)
    lg_m1 = math.lgamma(m + 1)
    terms = []
    mx = -math.inf
    for j in range(k, m + 1):
        lt = lg_m1 - math.lgamma(j + 1) - math.lgamma(m - j + 1) + j * lp + (m - j) * lq
        terms.append(lt)
        if lt > mx:
            mx = lt
        if lt < mx - 50 and j > m * p:
            break
    return mx + math.log(sum(math.exp(x - mx) for x in terms))


def cont_t_alg1(f):
    n = 5 * f + 1
    m, k = n - f, f + 1
    lo = math.log2(f) + 1e-9
    hi = 128.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if log_binom_tail(m, f * (2.0 ** (-mid)), k) <= TARGET_LOG_E:
            hi = mid
        else:
            lo = mid
    return hi


def cont_t_prop(f):
    n = 5 * f + 1
    m, k = n - f, f + 1
    target = TARGET_LOG_E - math.log(f)
    lo, hi = 1e-6, 128.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if log_binom_tail(m, 2.0 ** (-mid), k) <= target:
            hi = mid
        else:
            lo = mid
    return hi


def main():
    fs = sorted(set(
        list(range(1, 31))
        + list(range(32, 80, 2))
        + list(range(80, 201, 4))
        + [51, 100, 200]
    ))
    pts = []
    for f in fs:
        n = 5 * f + 1
        ta = cont_t_alg1(f)
        tp = cont_t_prop(f)
        pts.append((f, n, ta, n * ta / 8.0, tp, n * tp / 8.0))

    W, H = 1320, 496
    LP_X0, LP_X1 = 115.0, 540.0
    RP_X0, RP_X1 = 765.0, 1190.0
    PY0, PY1 = 141.0, 411.0

    N_MIN, N_MAX = 6.0, 1001.0

    def map_x(n, x0, x1):
        t = (math.log10(n) - math.log10(N_MIN)) / (math.log10(N_MAX) - math.log10(N_MIN))
        return x0 + t * (x1 - x0)

    LY_MIN, LY_MAX = 0.3, 4500.0

    def map_ly(val):
        t = (math.log10(val) - math.log10(LY_MIN)) / (math.log10(LY_MAX) - math.log10(LY_MIN))
        return PY1 - t * (PY1 - PY0)

    RY_MIN, RY_MAX = 35.0, 25000.0

    def map_ry(val):
        t = (math.log10(val) - math.log10(RY_MIN)) / (math.log10(RY_MAX) - math.log10(RY_MIN))
        return PY1 - t * (PY1 - PY0)

    def path_d(coords):
        return " ".join(f"{'M' if i == 0 else 'L'}{x:.2f} {y:.2f}" for i, (x, y) in enumerate(coords))

    l_alg1 = [(map_x(n, LP_X0, LP_X1), map_ly(ta / 8.0)) for (f, n, ta, ab, tp, pb) in pts]
    l_prop = [(map_x(n, LP_X0, LP_X1), map_ly(tp / 8.0)) for (f, n, ta, ab, tp, pb) in pts]

    r_full = [(map_x(n, RP_X0, RP_X1), map_ry(16.0 * n)) for (f, n, ta, ab, tp, pb) in pts]
    r_alg1 = [(map_x(n, RP_X0, RP_X1), map_ry(ab)) for (f, n, ta, ab, tp, pb) in pts]
    r_prop = [(map_x(n, RP_X0, RP_X1), map_ry(pb)) for (f, n, ta, ab, tp, pb) in pts]

    xticks = [6, 20, 50, 100, 250, 1000]
    lyticks = [(0.5, "0.5"), (1, "1"), (10, "10"), (100, "100"), (1000, "1,000")]
    ryticks = [(100, "100"), (1000, "1,000"), (10000, "10,000")]

    _, _, ta_end, ab_end, tp_end, pb_end = pts[-1]

    lines = []
    lines.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img" aria-labelledby="title description">')
    lines.append('  <title id="title">Authentication Size vs. Committee Size</title>')
    lines.append(f'  <desc id="description">Two logarithmic plots over committee size n from 6 to 1,001 validators (n = 5f + 1). Left panel shows authentication bytes received per validator per transaction: ML-DSA-44 is 2,420 B, Falcon-512 is 666 B, Ed25519 is 64 B, a full MAC is 16 B, while short tags drop to {ta_end:.1f} bits and proposer-bound tags drop to {tp_end:.1f} bits at n = 1,001. Right panel shows bytes uploaded by the user to the proposer: full 128-bit MACs grow as 16n B to 16 KB at n = 1,001, while short tags stay at {round(ab_end):,} B and proposer-bound tags at {round(pb_end):,} B.</desc>')
    lines.append(f'  <rect width="{W}" height="{H}" fill="#fff"/>')
    lines.append('''  <style>
    text { font-family: monospace; }
    .title { font-size: 24px; font-weight: 700; fill: #111; }
    .subtitle { font-size: 14px; fill: #666; }
    .panel-title { font-size: 18px; font-weight: 700; fill: #111; text-anchor: middle; }
    .axis { font-size: 14px; fill: #666; }
    .axis-strong { font-size: 14px; font-weight: 700; fill: #111; }
    .ref-label { font-size: 13px; fill: #666; paint-order: stroke; stroke: #fafafa; stroke-width: 4px; stroke-linejoin: round; }
    .value { font-size: 14px; font-weight: 700; paint-order: stroke; stroke: #fafafa; stroke-width: 4px; stroke-linejoin: round; }
    .grid { stroke: #e2e2e2; stroke-width: 1; }
    .frame { fill: #fafafa; stroke: #d6d6d6; stroke-width: 1.5; }
    .ref { stroke: #999; stroke-width: 1.5; stroke-dasharray: 5 4; fill: none; }
    .red { stroke: #d9251c; fill: none; }
    .blue { stroke: #2424d4; fill: none; }
    .green { stroke: #0e8f3e; fill: none; }
    .red-text { fill: #d9251c; }
    .blue-text { fill: #2424d4; }
    .green-text { fill: #0e8f3e; }
    .series { stroke-width: 3; stroke-linejoin: round; stroke-linecap: round; }
    .dashed { stroke-dasharray: 7 4; stroke-width: 2.4; }
  </style>''')

    lines.append('  <text class="title" x="30" y="38">Authentication Size vs. Committee Size</text>')

    # Legend
    lines.append('  <line class="blue series" x1="30" y1="64" x2="62" y2="64"/>')
    lines.append('  <text class="axis-strong blue-text" x="70" y="69">Short Tags</text>')
    lines.append('  <line class="green series" x1="190" y1="64" x2="222" y2="64"/>')
    lines.append('  <text class="axis-strong green-text" x="230" y="69">Proposer-Bound Tags</text>')
    lines.append('  <line class="red dashed" x1="425" y1="64" x2="457" y2="64"/>')
    lines.append('  <text class="axis-strong red-text" x="465" y="69">Full 128-bit MACs</text>')
    lines.append('  <line class="ref" x1="650" y1="64" x2="682" y2="64"/>')
    lines.append('  <text class="axis" x="690" y="69">Signature baselines (ML-DSA-44, Falcon-512, Ed25519)</text>')

    # ---- LEFT PANEL ----
    lines.append('  <rect class="frame" x="30" y="84" width="610" height="390" rx="3"/>')
    lines.append('  <text class="panel-title" x="335" y="113">Received by Each Validator</text>')
    lines.append(f'  <text class="axis" x="{LP_X0:.0f}" y="132">bytes / tx</text>')

    for val, lbl in lyticks:
        y = map_ly(val)
        lines.append(f'  <line class="grid" x1="{LP_X0:.1f}" y1="{y:.2f}" x2="{LP_X1:.1f}" y2="{y:.2f}"/>')
        lines.append(f'  <text class="axis" x="{LP_X0 - 10:.1f}" y="{y + 5:.2f}" text-anchor="end">{lbl}</text>')

    for n in xticks:
        x = map_x(n, LP_X0, LP_X1)
        lines.append(f'  <line class="grid" x1="{x:.2f}" y1="{PY0:.1f}" x2="{x:.2f}" y2="{PY1:.1f}"/>')
        lines.append(f'  <text class="axis-strong" x="{x:.2f}" y="{PY1 + 24:.1f}" text-anchor="middle">{n:,}</text>')
    lines.append(f'  <text class="axis" x="{(LP_X0 + LP_X1)/2:.1f}" y="{PY1 + 50:.1f}" text-anchor="middle">validators n</text>')

    for val, lbl in [(2420, "ML-DSA-44 (2,420 B)"), (666, "Falcon-512 (666 B)"), (64, "Ed25519 (64 B)")]:
        y = map_ly(val)
        lines.append(f'  <line class="ref" x1="{LP_X0:.1f}" y1="{y:.2f}" x2="{LP_X1:.1f}" y2="{y:.2f}"/>')
        lines.append(f'  <text class="ref-label" x="{LP_X1 - 4:.1f}" y="{y - 6:.2f}" text-anchor="end">{lbl}</text>')

    y_mac = map_ly(16.0)
    lines.append(f'  <line class="red dashed" x1="{LP_X0:.1f}" y1="{y_mac:.2f}" x2="{LP_X1:.1f}" y2="{y_mac:.2f}"/>')
    lines.append(f'  <text class="value red-text" x="{LP_X1 - 4:.1f}" y="{y_mac - 6:.2f}" text-anchor="end">Full MAC (16 B)</text>')

    lines.append(f'  <path class="blue series" d="{path_d(l_alg1)}"/>')
    lines.append(f'  <path class="green series" d="{path_d(l_prop)}"/>')

    lx_end, ly_a_end = l_alg1[-1]
    _, ly_p_end = l_prop[-1]
    lx_start, ly_a_start = l_alg1[0]
    lines.append(f'  <circle cx="{lx_start:.2f}" cy="{ly_a_start:.2f}" r="4.5" fill="#fff" stroke="#2424d4" stroke-width="2.5"/>')
    lines.append(f'  <circle cx="{lx_end:.2f}" cy="{ly_a_end:.2f}" r="4.5" fill="#fff" stroke="#2424d4" stroke-width="2.5"/>')
    lines.append(f'  <circle cx="{lx_end:.2f}" cy="{ly_p_end:.2f}" r="4.5" fill="#fff" stroke="#0e8f3e" stroke-width="2.5"/>')
    lines.append(f'  <text class="value blue-text" x="{lx_start + 4:.1f}" y="{ly_a_start + 24:.2f}">96 bits</text>')
    lines.append(f'  <text class="value blue-text" x="{lx_end + 10:.1f}" y="{ly_a_end + 4:.2f}">{ta_end:.1f} bits</text>')
    lines.append(f'  <text class="value green-text" x="{lx_end + 10:.1f}" y="{ly_p_end + 5:.2f}">{tp_end:.1f} bits</text>')

    # ---- RIGHT PANEL ----
    lines.append('  <rect class="frame" x="680" y="84" width="610" height="390" rx="3"/>')
    lines.append('  <text class="panel-title" x="985" y="113">Uploaded by User to Proposer</text>')
    lines.append(f'  <text class="axis" x="{RP_X0:.0f}" y="132">bytes / tx</text>')

    for val, lbl in ryticks:
        y = map_ry(val)
        lines.append(f'  <line class="grid" x1="{RP_X0:.1f}" y1="{y:.2f}" x2="{RP_X1:.1f}" y2="{y:.2f}"/>')
        lines.append(f'  <text class="axis" x="{RP_X0 - 10:.1f}" y="{y + 5:.2f}" text-anchor="end">{lbl}</text>')

    for n in xticks:
        x = map_x(n, RP_X0, RP_X1)
        lines.append(f'  <line class="grid" x1="{x:.2f}" y1="{PY0:.1f}" x2="{x:.2f}" y2="{PY1:.1f}"/>')
        lines.append(f'  <text class="axis-strong" x="{x:.2f}" y="{PY1 + 24:.1f}" text-anchor="middle">{n:,}</text>')
    lines.append(f'  <text class="axis" x="{(RP_X0 + RP_X1)/2:.1f}" y="{PY1 + 50:.1f}" text-anchor="middle">validators n</text>')

    for val, lbl, ax, align, dy in [
        (2420, "ML-DSA-44 (2,420 B)", RP_X0 + 6, "start", -6),
        (666,  "Falcon-512 (666 B)",  map_x(150, RP_X0, RP_X1), "middle", -6),
        (64,   "Ed25519 (64 B)",      RP_X1 - 4, "end", 16),
    ]:
        y = map_ry(val)
        lines.append(f'  <line class="ref" x1="{RP_X0:.1f}" y1="{y:.2f}" x2="{RP_X1:.1f}" y2="{y:.2f}"/>')
        lines.append(f'  <text class="ref-label" x="{ax:.1f}" y="{y + dy:.2f}" text-anchor="{align}">{lbl}</text>')

    lines.append(f'  <path class="red dashed" d="{path_d(r_full)}"/>')
    lines.append(f'  <path class="blue series" d="{path_d(r_alg1)}"/>')
    lines.append(f'  <path class="green series" d="{path_d(r_prop)}"/>')

    rx_end, ry_f_end = r_full[-1]
    _, ry_a_end = r_alg1[-1]
    _, ry_p_end = r_prop[-1]
    lines.append(f'  <circle cx="{rx_end:.2f}" cy="{ry_f_end:.2f}" r="4.5" fill="#fff" stroke="#d9251c" stroke-width="2.5"/>')
    lines.append(f'  <circle cx="{rx_end:.2f}" cy="{ry_a_end:.2f}" r="4.5" fill="#fff" stroke="#2424d4" stroke-width="2.5"/>')
    lines.append(f'  <circle cx="{rx_end:.2f}" cy="{ry_p_end:.2f}" r="4.5" fill="#fff" stroke="#0e8f3e" stroke-width="2.5"/>')
    lines.append(f'  <text class="value red-text" x="{rx_end + 10:.1f}" y="{ry_f_end + 5:.2f}">16.0 KB</text>')
    lines.append(f'  <text class="value blue-text" x="{rx_end + 10:.1f}" y="{ry_a_end + 5:.2f}">{round(ab_end):,} B</text>')
    lines.append(f'  <text class="value green-text" x="{rx_end + 10:.1f}" y="{ry_p_end + 5:.2f}">{round(pb_end):,} B</text>')

    lines.append('</svg>')

    out = Path(__file__).with_suffix(".svg")
    out.write_text("\n".join(lines) + "\n")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
