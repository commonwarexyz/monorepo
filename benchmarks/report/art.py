"""Export the same paired measurements as portable SVG and 2x PNG."""

import json, math, functools, subprocess, statistics
from pathlib import Path
from html import escape
import cairosvg
from versions import BUILD, PREVIEW
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen

HERE = Path(__file__).resolve().parent
LOGO = json.loads((HERE / "mark.json").read_text())
BLUE, INK, SUB, LINE, TINT = "#2424d4", "#101218", "#535a68", "#d1d5de", "#eff1ff"
COLORS = (BLUE, "#adb4c1", "#545c6b")
W = 1200
PAD = 32
CPU = (240, 718)
ROW = 450
HASH_COLORS = ("#4057b8", "#00796f", "#964688")
FONTS = {
    "b": "Liberation Mono:style=Bold",
    "n": "Liberation Mono:style=Regular",
    "s": "Liberation Sans:style=Bold",
    "r": "Liberation Sans:style=Regular",
}


@functools.lru_cache(None)
def font(kind):
    file = subprocess.check_output(["fc-match", "-f", "%{file}", FONTS[kind]]).decode()
    f = TTFont(file)
    return f.getGlyphSet(), f.getBestCmap(), f["head"].unitsPerEm


@functools.lru_cache(None)
def shape(kind, c):
    gs, cmap, _ = font(kind)
    g = gs[cmap[ord(c)]]
    p = SVGPathPen(gs)
    g.draw(p)
    return g.width, p.getCommands()


def length(text, fs, kind="b"):
    return sum(shape(kind, c)[0] for c in text) * fs / font(kind)[2]


class TimeScale:
    """Use one unit and one mapping from elapsed time to position for the entire card."""

    def __init__(self, groups):
        values = [v for group in groups for triple in group for v in triple]
        lo, hi = min(values), max(values)
        assert 0 < lo <= hi and math.isfinite(hi)
        if hi < 4 or lo < 0.01:
            self.factor, self.unit = 1000, "ns"
        elif lo >= 25 and hi >= 10000:
            self.factor, self.unit = 0.001, "ms"
        else:
            self.factor, self.unit = 1, "µs"

        # A 125-fold range leaves about 2.5 pixels for the shortest linear bar.
        self.log = hi / lo > 125
        if self.log:
            self.left = math.floor(math.log10(lo * self.factor) - 0.16)
            self.right = math.log10(hi * self.factor) + 0.09
        else:
            self.left, self.right = 0, hi * self.factor

    def show(self, us):
        v = us * self.factor
        digits = max(0, 2 - math.floor(math.log10(v)))
        return f"{v:,.{digits}f} {self.unit}"

    def fraction(self, us):
        v = us * self.factor
        pos = math.log10(v) if self.log else v
        return (pos - self.left) / (self.right - self.left)

    def ticks(self):
        for e in range(math.ceil(self.left), math.floor(self.right) + 1):
            label = f"{10 ** (e - 3)}k" if e >= 3 else f"{10**e:.{max(0, -e)}f}"
            yield (e - self.left) / (self.right - self.left), label


def percent(p):
    if abs(p) < 0.05:
        return "0.0%"
    return (f"{p:+.1f}%" if abs(p) < 100 else f"{p:+,.0f}%").replace("-", "−")


class Art:
    def __init__(self, h, title):
        self.h = h
        self.title = title
        self.parts = []
        self.syms = {}
        self.boxes = []
        self.rect(0, 0, W, h, "#ffffff")
        self.rect(0, 0, W, 6, BLUE)
        self.parts.append(
            '<g fill="#000000" transform="translate(25,17) scale(.069)">'
            + "".join(f'<path d="{p}"/>' for p in LOGO)
            + "</g>"
        )

    def rect(self, x, y, w, h, c, attrs=""):
        assert min(w, h, x, y) >= 0 and x + w <= W + 0.01 and y + h <= self.h + 0.01, (
            self.title,
            x,
            y,
            w,
            h,
        )
        self.parts.append(
            f'<rect x="{x:.3f}" y="{y:.3f}" width="{w:.3f}" height="{h:.3f}" fill="{c}" {attrs}/>'
        )

    def line(self, y, c=LINE, h=1):
        self.rect(PAD, y, W - 2 * PAD, h, c)

    def text(self, x, y, s, fs=18, kind="b", c=INK, align="left", maxwidth=None):
        s = str(s)
        size = length(s, fs, kind)
        if maxwidth is not None and size > maxwidth:
            fs *= maxwidth / size
            size = maxwidth
        assert fs >= 14, (self.title, s, fs)
        if align == "right":
            x -= size
        if align == "center":
            x -= size / 2
        assert x >= 0 and x + size <= W and y - fs * 0.83 >= 0 and y + 0.22 * fs < self.h, (s, x, y)
        self.boxes.append((s, x, y - 0.74 * fs, x + size, y + 0.18 * fs))
        scale = fs / font(kind)[2]
        source = [
            f'<g fill="{c}" aria-label="{escape(s, quote=True)}" transform="translate({x:.4f},{y:.4f}) scale({scale:.8f},-{scale:.8f})">'
        ]
        off = 0
        for ch in s:
            w, path = shape(kind, ch)
            if path:
                name = f"{kind}{ord(ch):x}"
                self.syms[name] = path
                source.append(f'<use xlink:href="#{name}" x="{off}"/>')
            off += w
        source.append("</g>")
        self.parts.append("".join(source))

    def save(self, stem):
        for i, (a, l, t, r, b) in enumerate(self.boxes):
            for z, x, y, x2, y2 in self.boxes[:i]:
                assert min(b, y2) - max(t, y) < 1.2 or min(r, x2) - max(l, x) < 0.2, (
                    self.title,
                    a,
                    z,
                    l,
                    t,
                    r,
                    b,
                    x,
                    y,
                    x2,
                    y2,
                )
        defs = "".join(f'<path id="{k}" d="{v}"/>' for k, v in sorted(self.syms.items()))
        desc = " | ".join(b[0] for b in self.boxes)
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="{W}" height="{self.h}" viewBox="0 0 {W} {self.h}" role="img"><title>{escape(self.title)}</title><desc>{escape(desc)}</desc><defs>{defs}</defs>'
            + "".join(self.parts)
            + "</svg>"
        )
        stem = Path(stem)
        stem.parent.mkdir(parents=True, exist_ok=True)
        stem.with_suffix(".svg").write_text(svg)
        cairosvg.svg2png(bytestring=svg.encode(), write_to=str(stem.with_suffix(".png")), scale=2)
        return svg


def card(stem, title, legend, rows, measure, caption, versions, short=None, band=True):
    # A row is (primary, secondary, two ordered triples of times in microseconds).
    hashes = tuple(legend) == ("BLAKE3", "SHA-256", "SHA3-256")
    colors = HASH_COLORS if hashes else COLORS
    short = short or legend[1:]
    n = len(rows)
    assert 2 <= n <= 12 and all(len(t) == 2 for _, _, t in rows)
    axis = TimeScale(group for _, _, group in rows)
    top = (240 if band else 154) + (35 if axis.log else 0)
    h = 675 if n <= 3 else 750 if n == 4 else 864 if n <= 6 else 1032 if n <= 9 else 1280
    step = (h - top - 28) / n
    p = Art(h, title)
    if versions[0]:
        starts = (513, 785, 988)
        p.text(108, 54, title, 36, "s", maxwidth=starts[0] - 130)
        p.text(109, 80, caption, 18, "r", SUB, maxwidth=starts[0] - 128)
        for lx, end, label, detail, color in zip(
            starts, (*starts[1:], W - PAD + 16), legend, versions, COLORS
        ):
            limit = end - lx - 40
            if "|" in detail:
                a, b = detail.split("|")
                p.rect(lx, 21, 15, 15, color)
                p.text(lx + 23, 36, label, 20, "s", INK, maxwidth=limit)
                p.text(lx + 23, 58, a, 17, "r", SUB, maxwidth=limit)
                p.text(lx + 23, 79, b, 17, "r", SUB, maxwidth=limit)
            else:
                p.rect(lx, 35, 15, 15, color)
                p.text(lx + 23, 50, label, 20, "s", BLUE if color == BLUE else INK, maxwidth=limit)
                p.text(lx + 23, 76, detail, 18, "r", SUB, maxwidth=limit)
    else:
        lx = W - PAD - sum(25 + length(s, 20, "s") for s in legend) - 48
        subtitle = caption + "@" + BUILD.split("@")[1] + "  ·  " + PREVIEW
        p.text(108, 54, title, 36, "s", maxwidth=lx - 134)
        p.text(109, 80, subtitle, 18, "r", SUB, maxwidth=lx - 130)
        for label, color in zip(legend, colors):
            p.rect(lx, 45, 16, 16, color)
            p.text(
                lx + 24, 61, label, 20, "s", color if hashes else (BLUE if color == BLUE else INK)
            )
            lx += 25 + length(label, 20, "s") + 24
    p.line(97, INK, 2)
    p.text(PAD, 133, measure, 19, "s", SUB, maxwidth=193)
    for i, (name, cpu) in enumerate([("c8a.4xlarge", "AMD Zen 5"), ("c8g.4xlarge", "Graviton4")]):
        x = CPU[i]
        p.text(x, 135, name, 24)
        p.text(x + 181, 134, "/  " + cpu, 21, "s", SUB)
    if band:
        p.rect(PAD, 155, W - 2 * PAD, 79, TINT)
        p.text(PAD + 14, 188, "Median time", 20, "s")
        p.text(PAD + 14, 213, "change", 20, "s")
        p.rect(699, 167, 1, 54, "#c8ceeb")
        for i, x in enumerate(CPU):
            for j, q in enumerate(short, 1):
                med = 100 * (statistics.median(t[i][0] / t[i][j] for _, _, t in rows) - 1)
                xx = x + (j - 1) * 223
                p.text(xx, 191, percent(med), 29, "b", BLUE if med < -0.05 else SUB, maxwidth=204)
                p.text(xx, 217, "vs " + q, 18, "s", SUB, maxwidth=203)
    else:
        p.line(155)
    # Reserve the same label space for both CPUs and every workload.
    fs = min(22, step / 4.55)
    bar_height = min(23, step / 5.12)
    pitch = min(34, step * 0.254)
    widest = max(
        length(axis.show(v), fs, "b") for _, _, group in rows for triple in group for v in triple
    )
    room = ROW - widest - (29 if axis.log else 11)
    if axis.log:
        p.text(PAD, top - 14, f"Log scale ({axis.unit})", 18, "s", SUB)
        for x in CPU:
            for frac, tick in axis.ticks():
                xx = x + frac * room
                p.text(xx, top - 14, tick, 16, "r", SUB, "center")
                p.rect(xx - 0.6, top - 4, 1.2, h - top - 23, "#d9dde4")
        p.line(top - 4)

    for k, (label, detail, both) in enumerate(rows):
        assert all(len(ts) == 3 and all(math.isfinite(v) and v > 0 for v in ts) for ts in both)
        y = top + k * step
        if k:
            p.line(y)
        cy = y + step / 2
        big = n <= 4
        p.text(PAD, cy + (-4 if detail else 8), label, 26 if big else 22, "s", maxwidth=192)
        if detail:
            p.text(
                PAD, cy + (25 if big else 19), detail, 21 if big else 17.5, "r", SUB, maxwidth=191
            )
        for i, x in enumerate(CPU):
            for j, v in enumerate(both[i]):
                yy = cy + (j - 1) * pitch
                w = axis.fraction(v) * room
                meta = f'data-row="{k}" data-cpu="{i}" data-series="{j}" data-us="{v:.15g}"'
                p.rect(x, yy - bar_height / 2, w, bar_height, colors[j], meta)
                p.text(
                    x + ROW - 2 if axis.log else x + w + 9,
                    yy + fs * 0.33,
                    axis.show(v),
                    fs,
                    "b" if hashes or not j else "n",
                    colors[j] if hashes else (BLUE if not j else INK),
                    "right" if axis.log else "left",
                )
    p.line(h - 26, INK, 2)
    return p.save(stem)
