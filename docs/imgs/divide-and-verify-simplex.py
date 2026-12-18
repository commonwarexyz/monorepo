#!/usr/bin/env python3
"""Draw a Simplex notarization with six validators and one Byzantine voter."""
from pathlib import Path

BLUE, GREEN, RED = "#2424d4", "#0e8f3e", "#d9251c"
INK, MUTED, BORDER = "#111", "#666", "#d6d6d6"


def label(x, y, value, color=INK, *, bold=False, anchor="middle"):
    return (f'<text x="{x}" y="{y}" fill="{color}" text-anchor="{anchor}" '
            f'font-weight="{700 if bold else 400}">{value}</text>')


def path(d, color, width=1.3):
    return f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}"/>'


def rect(x, y, w, h, fill, stroke):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="3" '
            f'fill="{fill}" stroke="{stroke}"/>')


def arrow(x, y, color):
    return f'<path d="M{x} {y}l-7 -4v8Z" fill="{color}"/>'


def main():
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 252" role="img" '
        'aria-labelledby="title desc" font-family="monospace" font-size="12">',
        # At the article's full width, 12 SVG units render as 13 CSS pixels.
        '<style>text { font-size: clamp(12px, 28px - 2.1vw, 16px); }</style>',
        '<title id="title">Five votes guarantee four honest checks</title>',
        '<desc id="desc">All six validators receive block B and their own signature component. '
        'Validators 1 to 4 check their components and vote. Validator 5 is Byzantine and also '
        'votes. Validator 6 checks its component and votes, but its vote arrives after notarization. '
        'At most one of the five votes can be Byzantine, so at least four checks passed.</desc>',
        '<rect width="720" height="252" fill="#fff"/>',
        label(78, 19, "Proposer", bold=True),
        label(233, 19, "Sent separately", bold=True),
        label(378, 19, "Validators", bold=True),
        label(490, 19, "Votes", bold=True),
        label(636, 19, "Notarization", bold=True),
        rect(4, 89, 148, 100, "#f4f4ff", BLUE),
        label(78, 113, "Block B", BLUE, bold=True),
        path("M4 125H152", BLUE, 1),
        label(78, 149, "Transaction m"),
        label(78, 173, "Header σ̄"),
        path("M152 139H178 M178 49V229", BLUE),
        path("M530 49V193 M530 121H550", BLUE),
        arrow(555, 121, BLUE),
        rect(558, 61, 158, 120, "#fff", BLUE),
        label(637, 85, "n − f = 5 votes", BLUE, bold=True),
        label(637, 108, "≤ 1 Byzantine", RED),
        path("M558 121H716", BORDER, 1),
        label(637, 145, "t = 5 − 1 = 4", GREEN, bold=True),
        label(637, 166, "honest checks", GREEN),
    ]
    for i, sub in enumerate("₁₂₃₄₅₆"):
        y = 49 + 36 * i
        parts.extend([
            path(f"M178 {y}H295", BLUE),
            arrow(300, y, BLUE),
            rect(208, y - 12, 50, 24, "#fff", BLUE),
            label(233, y + 5, f"+ σ{sub}", BLUE),
            label(323, y + 5, f"V{sub}", bold=True),
        ])
        if i == 4:
            parts.append(label(350, y + 5, "Byzantine", RED, anchor="start"))
        else:
            parts.extend([
                path(f"M350 {y}l4 4 8 -10", GREEN, 2.2),
                label(371, y + 5, "checked", GREEN, anchor="start"),
            ])
        color = MUTED if i == 5 else BLUE
        parts.extend([
            path(f"M450 {y}H530", color),
            rect(466, y - 10, 48, 20, "#fff", "none"),
            label(490, y + 5, "H(B)", color),
            arrow(530, y, color),
        ])
    parts.append(label(545, 234, "arrives later", MUTED, anchor="start"))
    Path(__file__).with_suffix(".svg").write_text("\n".join(parts) + "\n</svg>\n")


if __name__ == "__main__":
    main()
