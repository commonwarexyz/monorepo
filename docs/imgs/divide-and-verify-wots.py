#!/usr/bin/env python3
"""Generate docs/imgs/divide-and-verify-wots.svg: Standard WOTS+C vs Distributed WOTS (K = 8)."""
from pathlib import Path

BLUE, BLUE_TINT = "#2424d4", "#f4f4ff"
INK, BODY, MUTED, BORDER, FAINT = "#111", "#333", "#666", "#d6d6d6", "#c4c4c4"
PANEL = "#fafafa"

SUBS = "₁₂₃₄₅₆₇₈"
# Standard WOTS+C: 16 shorter chains (4 nodes shown, L = 255).
STD_DEPTHS = [2, 1, 3, 0, 2, 2, 1, 3, 1, 2, 0, 3, 2, 1, 2, 1]
# Distributed WOTS (K = 8): 4 taller chains per group (6 nodes shown, L = 732).
GRP_DEPTHS = [
    [3, 2, 5, 1],
    [2, 4, 1, 3],
    [5, 2, 4, 1],  # G3 (active group)
    [1, 3, 5, 2],
    [4, 1, 2, 5],
    [2, 3, 4, 1],
    [5, 1, 3, 2],
    [3, 4, 1, 2],
]


def text(x, y, value, *, fill=INK, anchor="middle", weight=400, size=None):
    sz = f' font-size="{size}"' if size else ""
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" fill="{fill}" text-anchor="{anchor}" '
        f'font-weight="{weight}"{sz}>{value}</text>'
    )


def rect(x, y, w, h, fill, stroke, *, rx=3, sw=1.1):
    return (
        f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="{rx}" '
        f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>'
    )


def draw_chain(x, y_top, step, nodes, depth, active):
    out = []
    y_bot = y_top + (nodes - 1) * step
    out.append(f'<line x1="{x:.1f}" y1="{y_top:.1f}" x2="{x:.1f}" y2="{y_bot:.1f}" stroke="{FAINT}" stroke-width="1"/>')
    if active and depth > 0:
        y_rev = y_bot - depth * step
        out.append(
            f'<line x1="{x:.1f}" y1="{y_rev:.1f}" x2="{x:.1f}" y2="{y_bot:.1f}" '
            f'stroke="{BLUE}" stroke-width="1.6"/>'
        )
    for d in range(nodes):
        cy = y_bot - d * step
        if active and d == depth:
            out.append(f'<circle cx="{x:.1f}" cy="{cy:.1f}" r="2.7" fill="{BLUE}" stroke="{BLUE}" stroke-width="1"/>')
        elif active and d < depth:
            out.append(f'<circle cx="{x:.1f}" cy="{cy:.1f}" r="2.1" fill="#fff" stroke="{BLUE}" stroke-width="1.2"/>')
        else:
            out.append(f'<circle cx="{x:.1f}" cy="{cy:.1f}" r="1.9" fill="#fff" stroke="{FAINT}" stroke-width="1"/>')
    return out


def main():
    H = 336
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 {H}" role="img" '
        'aria-labelledby="title desc" font-family="monospace" font-size="12">',
        '<title id="title">Standard WOTS+C versus Distributed WOTS across 8 groups</title>',
        '<desc id="desc">Left: standard WOTS+C has 16 hash chains of length 255 under one verification key; '
        'each validator downloads the 16-byte salt and all 16 chain values (272 bytes). Right: distributed WOTS '
        'splits 32 chains of length 732 into 8 groups of 4 committed in a Merkle tree; a Group 3 validator '
        'downloads only the 16-byte shared salt, 4 chain values, and 3 sibling hashes (128 bytes).</desc>',
        f'<rect width="760" height="{H}" fill="#fff"/>',
        f'<path d="M244 6V{H - 6}" stroke="{BORDER}" stroke-width="1"/>',
    ]

    # --- LEFT PANEL: Standard WOTS+C (x = 1..231, width 230, center 116) ---
    parts.append(text(116, 20, "Standard WOTS+C", weight=700))
    parts.append(text(116, 37, "16 chains &#183; L = 255", fill=MUTED, size="11"))
    parts.append(rect(1, 48, 230, 26, PANEL, BORDER))
    parts.append(text(116, 65, "Salt &#956; (16 B)", fill=BODY, size="11.5"))

    # 16 shorter chains (4 nodes, height = 48px, vertically centered between salt bar and summary box)
    for i, d in enumerate(STD_DEPTHS):
        cx = 11.0 + i * 14.0
        parts.extend(draw_chain(cx, 124, 16, 4, d, True))

    parts.append(f'<path d="M9 182V190H223V182 M116 190V202" fill="none" stroke="{BLUE}" stroke-width="1.2"/>')
    parts.append(rect(86, 202, 60, 24, PANEL, BLUE, sw=1.2))
    parts.append(text(116, 218, "vk", fill=BLUE, weight=700))

    # Left summary box (aligned vertically with right summary box)
    parts.append(rect(1, 280, 230, 48, PANEL, BORDER))
    parts.append(text(116, 299, "&#956; (16 B) + 16 chains (256 B)", fill=BODY, size="11"))
    parts.append(text(116, 318, "272 B / validator", fill=INK, weight=700))

    # --- RIGHT PANEL: Distributed WOTS (K = 8, x = 258..759, width 501, center 508.5) ---
    parts.append(text(508.5, 20, "Distributed WOTS (K = 8, n = 5f + 1)", weight=700))
    parts.append(text(508.5, 37, "32 chains: 8 groups &#215; 4 chains &#183; L = 732", fill=MUTED, size="11"))
    parts.append(rect(258, 48, 501, 26, BLUE_TINT, BLUE))
    parts.append(text(508.5, 65, "Shared header: salt &#956; (16 B)", fill=BLUE, size="11.5"))

    xs = [289.0 + g * 62.7 for g in range(8)]
    active_g = 2  # Group 3

    for g, cx in enumerate(xs):
        is_act = g == active_g
        if is_act:
            parts.append(rect(cx - 24, 97, 48, 70, BLUE_TINT, BLUE, sw=1.1))
        parts.append(text(cx, 91, f"G{SUBS[g]}", fill=BLUE if is_act else MUTED, weight=700 if is_act else 400))
        # 4 taller chains (6 nodes, step 11.5 -> height 57.5px) showing longer L = 732
        for k, d in enumerate(GRP_DEPTHS[g]):
            parts.extend(draw_chain(cx - 15 + k * 10, 104, 11.5, 6, d, is_act))
        parts.append(
            f'<line x1="{cx:.1f}" y1="167" x2="{cx:.1f}" y2="177" '
            f'stroke="{BLUE if is_act else FAINT}" stroke-width="{1.4 if is_act else 1.0}"/>'
        )

    y_l0, y_l1, y_l2, y_root = 182.0, 203.0, 224.0, 245.0
    p_xs = [(xs[2 * i] + xs[2 * i + 1]) / 2 for i in range(4)]
    q_xs = [(p_xs[2 * i] + p_xs[2 * i + 1]) / 2 for i in range(2)]
    r_x = (q_xs[0] + q_xs[1]) / 2

    for i in range(4):
        for c in (2 * i, 2 * i + 1):
            act = i == 1
            parts.append(
                f'<line x1="{xs[c]:.1f}" y1="{y_l0:.1f}" x2="{p_xs[i]:.1f}" y2="{y_l1:.1f}" '
                f'stroke="{BLUE if act else BORDER}" stroke-width="{1.6 if act else 1.0}"/>'
            )
    for i in range(2):
        for c in (2 * i, 2 * i + 1):
            act = i == 0
            parts.append(
                f'<line x1="{p_xs[c]:.1f}" y1="{y_l1:.1f}" x2="{q_xs[i]:.1f}" y2="{y_l2:.1f}" '
                f'stroke="{BLUE if act else BORDER}" stroke-width="{1.6 if act else 1.0}"/>'
            )
    for c in (0, 1):
        parts.append(
            f'<line x1="{q_xs[c]:.1f}" y1="{y_l2:.1f}" x2="{r_x:.1f}" y2="{y_root:.1f}" '
            f'stroke="{BLUE}" stroke-width="1.6"/>'
        )

    def sq(x, y, fill, stroke, sw=1.2):
        return f'<rect x="{x - 4.5:.1f}" y="{y - 4.5:.1f}" width="9" height="9" rx="1.5" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>'

    for i, x in enumerate(xs):
        if i == 2:
            parts.append(sq(x, y_l0, BLUE_TINT, BLUE, 1.5))
        elif i == 3:
            parts.append(sq(x, y_l0, BLUE, BLUE, 1.5))
        else:
            parts.append(sq(x, y_l0, "#fff", BORDER))
    for i, x in enumerate(p_xs):
        if i == 1:
            parts.append(sq(x, y_l1, BLUE_TINT, BLUE, 1.5))
        elif i == 0:
            parts.append(sq(x, y_l1, BLUE, BLUE, 1.5))
        else:
            parts.append(sq(x, y_l1, "#fff", BORDER))
    for i, x in enumerate(q_xs):
        if i == 0:
            parts.append(sq(x, y_l2, BLUE_TINT, BLUE, 1.5))
        else:
            parts.append(sq(x, y_l2, BLUE, BLUE, 1.5))
    parts.append(sq(r_x, y_root, BLUE_TINT, BLUE, 1.6))
    parts.append(text(r_x, y_root + 17, "vk", fill=BLUE, weight=700))

    # Right summary box (aligned with left summary box; blue square anchored cleanly between text)
    parts.append(rect(258, 280, 501, 48, BLUE_TINT, BLUE))
    sq_x = 554.0
    parts.append(text(sq_x - 6, 299, "G&#8323;: &#956; (16 B) + 4 chains (64 B) +", fill=BODY, anchor="end", size="11"))
    parts.append(f'<rect x="{sq_x:.1f}" y="290.5" width="9" height="9" rx="1.5" fill="{BLUE}"/>')
    parts.append(text(sq_x + 14, 299, "3 siblings (48 B)", fill=BODY, anchor="start", size="11"))
    parts.append(text(508.5, 318, "128 B / validator", fill=BLUE, weight=700))

    Path(__file__).with_suffix(".svg").write_text("\n".join(parts) + "\n</svg>\n")


if __name__ == "__main__":
    main()
