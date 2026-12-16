"""Shared vector shapes for the WOTS+C protocol diagrams."""

from html import escape
import math
from xml.etree import ElementTree as ET

from art import Art, BLUE, INK, SUB, LINE, TINT, W, PAD, length
from versions import BUILD, PREVIEW

from analyze import OUT

WHITE = "#ffffff"
PALE = "#f3f5f9"
SLATE = "#555f73"
DARK = "#273048"
MID = "#8993a5"
SOFT = "#c8cfdf"
WASH = "#e5e8ff"
VOID = "#e6eaf0"
GREEN = "#0e8244"
MINT = "#e8f6ee"
RED = "#bd3637"
ROSE = "#fceeee"


class Card(Art):
    def __init__(self, title, scope, detail, stream=False):
        super().__init__(675, title)
        crate = "commonware-stream-wots-c" if stream else "commonware-cryptography-wots-c"
        self.text(108, 54, title, 36, "s", maxwidth=739)
        self.text(109, 80, crate + "@" + BUILD.split("@")[1] + "  ·  " + PREVIEW, 18, "r", SUB)
        self.text(W - PAD, 47, scope, 22, "s", BLUE, "right", 312)
        self.text(W - PAD, 76, detail, 18, "r", SUB, "right", 319)
        self.line(97, INK, 2)
        self.line(655, INK, 2)

    def txt(self, x, y, t, fs=20, font="s", c=INK, w=None, align="center"):
        self.text(x, y + fs * 0.335, t, fs, font, c, align, w)

    def panel(self, x, y, w, h, bg=WHITE, edge=None, r=4, sw=1.5, dash=False):
        a = f'rx="{r}"'
        if edge:
            a += f' stroke="{edge}" stroke-width="{sw}"'
        if dash:
            a += ' stroke-dasharray="5 5"'
        self.rect(x, y, w, h, bg, a)

    def box(self, x, y, w, h, t, bg=TINT, c=BLUE, fs=20, font="s", edge=None):
        self.panel(x - w / 2, y - h / 2, w, h, bg, edge)
        self.txt(x, y, t, fs, font, c, w - 12)

    def path(self, d, c=SLATE, sw=2, fill="none", dash=False):
        a = ' stroke-dasharray="5 5"' if dash else ""
        self.parts.append(
            f'<path d="{d}" fill="{fill}" stroke="{c}" stroke-width="{sw}" stroke-linejoin="round" stroke-linecap="round"{a}/>'
        )

    def link(self, pts, c=SLATE, sw=2, head=False, dash=False):
        pts = list(pts)
        if head:
            u, v = pts[-2]
            x, y = pts[-1]
            a = math.atan2(y - v, x - u)
            dx, dy = math.cos(a), math.sin(a)
            h = 10.5 if sw >= 2.4 else 9
            px, py = x - h * dx, y - h * dy
            pts[-1] = (px + 1.0 * dx, py + 1.0 * dy)
            self.path(
                f"M{x},{y} L{px - h * 0.50 * dy},{py + h * 0.50 * dx} L{px + h * 0.50 * dy},{py - h * 0.50 * dx} Z",
                c,
                0.5,
                c,
            )
        self.path("M" + " L".join(f"{x},{y}" for x, y in pts), c, sw, dash=dash)

    def arrow(self, x1, y1, x2, y2, c=BLUE, sw=2.5, dash=False):
        self.link([(x1, y1), (x2, y2)], c, sw, True, dash)

    def disk(self, x, y, r, fill, stroke="none", sw=1.5):
        self.parts.append(
            f'<circle cx="{x}" cy="{y}" r="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>'
        )

    def heading(self, x, y, n, t, w):
        self.panel(x, y - 15, 32, 30, BLUE, r=3)
        self.txt(x + 16, y, n, 18, "b", WHITE)
        self.txt(x + 45, y, t, 23, "s", INK, w - 45, "left")

    def check(self, x, y, r=15, c=GREEN):
        self.disk(x, y, r, c)
        self.path(
            f"M{x - r * 0.51} {y} l{r * 0.34} {r * 0.35} l{r * 0.68} {-r * 0.76}",
            WHITE,
            max(2, r * 0.18),
        )

    def cross(self, x, y, r=14):
        self.disk(x, y, r, ROSE, RED, 2)
        d = r * 0.43
        self.path(f"M{x - d} {y - d} L{x + d} {y + d} M{x - d} {y + d} L{x + d} {y - d}", RED, 2.8)

    def key(self, x, y, c=BLUE, scale=1):
        self.parts.append(f'<g transform="translate({x},{y}) scale({scale})">')
        self.disk(-10, 0, 8, "none", c, 3.5)
        self.path("M-2 0 H18 M10 0 V6 M17 0 V8", c, 3.5)
        self.parts.append("</g>")

    def hash(self, x, y, size=30, c=SLATE, bg=WHITE, edge=None):
        self.panel(x - size / 2, y - size / 2, size, size, bg, edge or c, 3, 1.6)
        self.txt(x, y, "#", size * 0.69, "b", c)

    def actor(self, x, y, t, c=BLUE, r=23):
        self.disk(x, y, r, c)
        self.txt(x, y, t, r * 1.12, "b", WHITE)

    def cube(self, x, y, s=20, c=BLUE):
        self.parts.append(f'<g transform="translate({x},{y}) scale({s / 20})">')
        self.path("M0 -22 L21 -11 L0 0 L-21 -11 Z", c, 1.7, TINT)
        self.path("M-21 -11 L0 0 V23 L-21 12 Z", c, 1.7, WASH)
        self.path("M0 0 L21 -11 V12 L0 23 Z", c, 1.7, c)
        self.path("M-10 -16 L11 -5 V3", c, 1.4)
        self.parts.append("</g>")

    def sig(self, x, y, c=BLUE, scale=1):
        self.parts.append(f'<g transform="translate({x},{y}) scale({scale})">')
        self.path(
            "M-33 6 Q-25 3 -20 -8 C-15 -23 -11 -14 -17 2 L-21 12 Q-15 2 -9 -2 Q-8 -1 -10 6 C-5 3 1 -9 -1 2 Q0 9 8 0 C12 -4 9 6 15 4 L32 0",
            c,
            2.4,
        )
        self.parts.append("</g>")

    def vote(self, x, y, c=BLUE):
        self.panel(x - 25, y - 18, 50, 36, WHITE, c, 3, 2)
        self.path(f"M{x - 24} {y - 15} l24 17 l24 -17", c, 2)
        self.path(f"M{x - 24} {y + 16} l17 -15 M{x + 24} {y + 16} l-17 -15", c, 1.7)
        self.check(x + 20, y + 13, 10, c)

    def publish(self, stem, alt):
        file = OUT / stem
        svg = self.save(file)
        a, b = svg.index("<desc>"), svg.index("</desc>") + len("</desc>")
        svg = svg[:a] + '<desc id="description">' + escape(alt) + "</desc>" + svg[b:]
        svg = svg.replace(
            'role="img"><title>',
            'role="img" aria-labelledby="title description"><title id="title">',
        )
        ET.fromstring(svg)
        file.with_suffix(".svg").write_text(svg)
        return file

    def fingerprint(self, x, y, epoch, k=13):
        # These are illustrative byte swatches. Repeated swatches denote the same root.
        pattern = {7: "32010322130023120210311203012332", 8: "10322203320132030133122220102301"}
        colors = ("#e2e6ff", "#b4bdfc", "#737bf0", BLUE)
        for j, t in enumerate(pattern[epoch]):
            self.panel(
                x - 4 * k + (j % 8) * k + 1,
                y - 2 * k + (j // 8) * k + 1,
                k - 2,
                k - 2,
                colors[int(t)],
                r=1.05,
            )

    def mini_cert(self, x, y, who="ABD"):
        self.panel(x + 10, y + 8, 219, 117, PALE, SOFT)
        self.panel(x + 5, y + 4, 219, 117, WHITE, SOFT)
        self.panel(x, y, 219, 117, WHITE, SLATE, 4, 1.75)
        self.cube(x + 36, y + 33, 16)
        self.txt(x + 130, y + 34, "Block X", 23)
        self.link([(x + 12, y + 60), (x + 207, y + 60)], LINE, 1.1)
        for i, t in enumerate("ABCD"):
            self.actor(
                x + 34 + i * 50, y + 89, t if t in who else "–", BLUE if t in who else MID, 17
            )
