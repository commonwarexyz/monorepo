#!/usr/bin/env python3
"""Generate docs/imgs/divide-and-verify-sizes.svg: average bytes per validator for distributed SLH-DSA at n = 256."""
from pathlib import Path


def text(x, y, value, *, anchor="end", weight=400):
    return (f'<text x="{x}" y="{y}" text-anchor="{anchor}" '
            f'font-weight="{weight}">{value}</text>')


# FIPS 205, Table 2: (name, n, h, d, a, k). All sets use lg_w = 4, so a WOTS+ signature has 2n + 3 chains.
PARAMS = [("128s", 16, 63, 7, 12, 14), ("128f", 16, 66, 22, 6, 33),
          ("192s", 24, 63, 7, 14, 17), ("192f", 24, 66, 22, 8, 33),
          ("256s", 32, 64, 8, 14, 22), ("256f", 32, 68, 17, 9, 35)]
N = 256


def sig_bytes(n, h, d, a, k):
    return n * (1 + k * (a + 1) + h + d * (2 * n + 3))


def average(n, h, d, a, k, f):
    """Header (R and d roots) plus each piece of the signature going to 2f+1 of the N validators."""
    return (d + 1) * n + (2 * f + 1) / N * (sig_bytes(n, h, d, a, k) - n)


def rows():
    out = []
    for name, n, h, d, a, k in PARAMS:
        s = sig_bytes(n, h, d, a, k)
        out.append((name, d, s, average(n, h, d, a, k, (N - 1) // 5), average(n, h, d, a, k, (N - 1) // 3)))
    return out


def main():
    data = rows()
    body = [
        '<rect width="760" height="218" fill="#fff"/>',
        '<path d="M1 1H759 M1 217H759" stroke="#222" stroke-width="1.4"/>',
        '<path d="M1 34H759" stroke="#666"/>',
        text(12, 23, "SLH-DSA", anchor="start", weight=700),
        text(119, 23, "d", weight=700),
        text(246, 23, "Standard", weight=700),
        text(496, 23, "Distributed (5f+1)", weight=700),
        text(748, 23, "Distributed (3f+1)", weight=700),
    ]
    descriptions = []
    for i, (name, d, size, five, three) in enumerate(data):
        y = 56 + i * 28 + (i // 2) * 6
        body.extend([text(12, y, name, anchor="start"), text(119, y, d), text(246, y, f"{size:,}")])
        for x, avg in [(496, five), (748, three)]:
            body.append(text(x - 74, y, f"{avg:,.0f}", weight=700))
            body.append(text(x, y, f"({size / avg:.2f}&#215;)"))
        descriptions.append(f"{name}, {d} layers: {size:,}, {five:,.0f}, {three:,.0f} bytes.")

    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 218" role="img" '
        'aria-labelledby="title desc" font-family="monospace" font-size="13" fill="#111">'
        '<title id="title">Average SLH-DSA bytes per validator for 256 validators</title>'
        '<desc id="desc">Standard, distributed with 51 faults, distributed with 85 faults. '
        + " ".join(descriptions) + "</desc>\n" + "\n".join(body) + "\n</svg>\n"
    )
    Path(__file__).with_suffix(".svg").write_text(svg)


if __name__ == "__main__":
    main()
