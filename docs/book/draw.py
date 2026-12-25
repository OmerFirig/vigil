# SPDX-License-Identifier: Apache-2.0
"""A small drawing kit for the figures of the two handbooks.

Text is measured with the real font. A text that does not fit its place is an
error, so a longer translation cannot spill out of a box unseen. Figures come
in two forms: `paths` (every letter an outline: looks the same everywhere, for
the Markdown files) and `text` (real text, for the PDF).
"""
import json
import math
from html import escape
from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTFont

HERE = Path(__file__).parent
FONTS = HERE.parent.parent / "crates/vigil-gui/fonts"
INK, MUTED, LINE, PANEL, WHITE = "#1B2440", "#55607A", "#CBD3E3", "#F1F4FA", "#FFFFFF"
SEE, DECIDE, ACT, BAD, GOOD, GREY = "#2A78D6", "#D98200", "#A0349B", "#C8323C", "#2E7D4F", "#64708A"
TINT = {SEE: "#E1EDFB", DECIDE: "#FDEDD0", ACT: "#F4E1F3", BAD: "#FBE2E3", GOOD: "#DFF1E6", GREY: "#E8ECF4", INK: "#DDE2EE"}
ICONS = json.loads((HERE / "icons.json").read_text())


class Font:
    def __init__(self, name):
        self.f = TTFont(FONTS / f"Geologica-{name}.ttf")
        self.cmap, self.adv = self.f.getBestCmap(), self.f["hmtx"].metrics
        self.upm, self.gs = self.f["head"].unitsPerEm, self.f.getGlyphSet()

    def glyph(self, c):
        if ord(c) not in self.cmap:
            raise ValueError(f"the font has no {c!r}")
        return self.cmap[ord(c)]

    def width(self, s, size):
        return sum(self.adv[self.glyph(c)][0] for c in s) * size / self.upm


W = {"r": Font("Regular"), "m": Font("Medium"), "b": Font("Bold")}
CSS_WEIGHT = {"r": 400, "m": 500, "b": 700}


def n(v):
    return format(round(v, 1), "g")


class Fig:
    def __init__(self, w, h, lang, form, panel=PANEL):
        self.w, self.h, self.lang, self.form = w, h, lang, form
        self.o, self.defs = [], {}
        if panel:
            self.rect(0, 0, w, h, panel, r=14)

    def L(self, tr, en):
        return tr if self.lang == "tr" else en

    # --- shapes
    def raw(self, s):
        self.o.append(s)

    def rect(self, x, y, w, h, fill=WHITE, stroke=None, r=8, sw=1.5, dash=None, op=None):
        a = f' stroke="{stroke}" stroke-width="{sw}"' if stroke else ""
        a += f' stroke-dasharray="{dash}"' if dash else ""
        a += f' opacity="{op}"' if op else ""
        self.raw(f'<rect x="{n(x)}" y="{n(y)}" width="{n(w)}" height="{n(h)}" rx="{r}" fill="{fill}"{a}/>')

    def circle(self, x, y, r, fill=WHITE, stroke=None, sw=1.5):
        a = f' stroke="{stroke}" stroke-width="{sw}"' if stroke else ""
        self.raw(f'<circle cx="{n(x)}" cy="{n(y)}" r="{n(r)}" fill="{fill}"{a}/>')

    def path(self, d, fill="none", stroke=None, sw=2, dash=None, op=None):
        a = f' stroke="{stroke}" stroke-width="{sw}" stroke-linecap="round" stroke-linejoin="round"' if stroke else ""
        a += f' stroke-dasharray="{dash}"' if dash else ""
        a += f' opacity="{op}"' if op else ""
        self.raw(f'<path d="{d}" fill="{fill}"{a}/>')

    def line(self, x1, y1, x2, y2, color=LINE, sw=1.5, dash=None):
        self.path(f"M{n(x1)} {n(y1)}L{n(x2)} {n(y2)}", stroke=color, sw=sw, dash=dash)

    def arrow(self, *pts, color=INK, sw=2.2, dash=None, head=9):
        """Through the points; right angles get a round corner."""
        (x0, y0), (x1, y1) = pts[-2], pts[-1]
        a = math.atan2(y1 - y0, x1 - x0)
        end = (x1 - head * 0.8 * math.cos(a), y1 - head * 0.8 * math.sin(a))
        p = list(pts[:-1]) + [end]
        d = f"M{n(p[0][0])} {n(p[0][1])}"
        for i in range(1, len(p) - 1):
            (ax, ay), (bx, by), (cx, cy) = p[i - 1], p[i], p[i + 1]
            la, lc = math.hypot(bx - ax, by - ay), math.hypot(cx - bx, cy - by)
            r = min(10, la / 2, lc / 2)
            d += f"L{n(bx - (bx - ax) * r / la)} {n(by - (by - ay) * r / la)}Q{n(bx)} {n(by)} {n(bx + (cx - bx) * r / lc)} {n(by + (cy - by) * r / lc)}"
        d += f"L{n(end[0])} {n(end[1])}"
        self.path(d, stroke=color, sw=sw, dash=dash)
        q = [(x1, y1)] + [(x1 - head * math.cos(a + s), y1 - head * math.sin(a + s)) for s in (0.5, -0.5)]
        self.path("M" + "L".join(f"{n(x)} {n(y)}" for x, y in q) + "Z", fill=color, stroke=color, sw=1.5)

    def icon(self, name, x, y, size=24, color=INK):
        """Centred on (x, y)."""
        s = size / 24
        self.raw(f'<path transform="translate({n(x - size / 2)} {n(y - size / 2)}) scale({s:.3f})" d="{ICONS[name]}" fill="{color}"/>')

    # --- text
    def t(self, x, y, s, size=15, w="r", fill=INK, anchor="start", fit=None):
        f = W[w]
        width = f.width(s, size)
        if fit and width > fit + 0.5:
            raise ValueError(f"[{self.lang}] {width:.0f} > {fit:.0f}: {s!r}")
        x0 = x - {"start": 0, "middle": width / 2, "end": width}[anchor]
        if x0 < 0 or x0 + width > self.w + 0.5:
            raise ValueError(f"[{self.lang}] outside the figure: {s!r}")
        if self.form == "text":
            self.raw(f'<text x="{n(x0)}" y="{n(y)}" font-size="{size}" font-weight="{CSS_WEIGHT[w]}" fill="{fill}">{escape(s)}</text>')
            return width
        k = size / f.upm
        out, pen = [], 0
        for c in s:
            g = f.glyph(c)
            i = f"{w}{f.f.getGlyphID(g)}"
            if i not in self.defs:
                p = SVGPathPen(f.gs, ntos=lambda v: str(round(v)))
                f.gs[g].draw(p)
                self.defs[i] = p.getCommands()
            if self.defs[i]:
                out.append(f'<use href="#{i}" x="{pen}"/>')
            pen += f.adv[g][0]
        self.raw(f'<g transform="translate({n(x0)} {n(y)}) scale({k:.5f} -{k:.5f})" fill="{fill}">{"".join(out)}</g>')
        return width

    def wrap(self, s, width, size, w="r"):
        lines = []
        for part in s.split("\n"):
            cur = ""
            for word in part.split():
                new = f"{cur} {word}".strip()
                if W[w].width(new, size) > width and cur:
                    lines.append(cur)
                    cur = word
                else:
                    cur = new
                if W[w].width(cur, size) > width + 0.5:
                    raise ValueError(f"[{self.lang}] too wide for {width:.0f}: {cur!r}")
            lines.append(cur)
        return lines

    def para(self, x, y, width, s, size=14, w="r", fill=INK, anchor="start", lead=1.36, bottom=None):
        """`y` is the first baseline. Returns the baseline after the last line."""
        ax = x + {"start": 0, "middle": width / 2, "end": width}[anchor]
        for l in self.wrap(s, width, size, w):
            self.t(ax, y, l, size, w, fill, anchor)
            y += size * lead
        if bottom and y - size * lead > bottom:
            raise ValueError(f"[{self.lang}] too long: {s!r}")
        return y

    def box(self, x, y, w, h, title=None, body=None, color=None, fill=None, stroke=None, icon=None, size=15, bsize=13, pad=14, anchor="start", r=8, isize=26, sw=1.5, top=False):
        """A box with a title and a text, together centred in height."""
        fill = fill or (TINT[color] if color else WHITE)
        self.rect(x, y, w, h, fill, stroke or color or LINE, r=r, sw=sw)
        tx, tw = x + pad, w - 2 * pad
        if icon and anchor == "start":
            tx, tw = tx + isize + 10, tw - isize - 10
        tl = self.wrap(title, tw, size, "b") if title else []
        bl = self.wrap(body, tw, bsize) if body else []
        gap = 4 if tl and bl else 0
        ih = isize + 8 if icon and anchor == "middle" else 0
        hh = ih + len(tl) * size * 1.25 + gap + len(bl) * bsize * 1.36
        if hh > h - 8:
            raise ValueError(f"[{self.lang}] box {w}x{h} needs {hh + 8:.0f}: {title!r} {body!r}")
        cy = y + 12 if top else y + (h - hh) / 2
        if icon:
            if anchor == "middle":
                self.icon(icon, x + w / 2, cy + isize / 2, isize, color or INK)
                cy += ih
            else:
                self.icon(icon, x + pad + isize / 2, y + h / 2 if not top else y + 12 + isize / 2, isize, color or INK)
        ax = tx + (tw / 2 if anchor == "middle" else 0)
        cy += size * 0.95
        for l in tl:
            self.t(ax, cy, l, size, "b", INK, anchor)
            cy += size * 1.25
        cy += gap + (bsize - size) * 0.95
        for l in bl:
            self.t(ax, cy, l, bsize, "r", INK if not tl else MUTED if fill == WHITE else INK, anchor)
            cy += bsize * 1.36

    def tag(self, x, y, s, color=SEE, size=13, anchor="start", ink=None, pad=9):
        """A filled label; `y` is its middle. Returns its width."""
        w = W["m"].width(s, size) + 2 * pad
        x -= {"start": 0, "middle": w / 2, "end": w}[anchor]
        self.rect(x, y - size * 0.95, w, size * 1.9, color, r=size * 0.5)
        self.t(x + pad, y + size * 0.36, s, size, "m", ink or (INK if color == DECIDE else WHITE))
        return w

    def step(self, x, y, k, color=INK, r=13):
        self.circle(x, y, r, color)
        self.t(x, y + r * 0.38, str(k), r * 1.08, "b", INK if color == DECIDE else WHITE, "middle")

    # --- people
    def guy(self, x, y, color=SEE, s=1.0, kind=None, look=0):
        """A program as a person; (x, y) is between the feet."""
        g = lambda v: n(v * s)
        self.raw(f'<g transform="translate({n(x)} {n(y)})">')
        coat = {"thief": "#3A3F55", "guard": "#3A55B4"}.get(kind, color)
        self.path(f"M{g(-17)} 0V{g(-22)}Q{g(-17)} {g(-38)} 0 {g(-38)}Q{g(17)} {g(-38)} {g(17)} {g(-22)}V0Z", fill=coat)
        self.circle(0, -50 * s, 14.5 * s, "#F3C9A5")
        if kind == "thief":
            self.path(f"M{g(-14.5)} {g(-55)}H{g(14.5)}V{g(-46)}H{g(-14.5)}Z", fill="#23273A")
            self.path(f"M{g(-15)} {g(-51)}A{g(15)} {g(15)} 0 0 1 {g(15)} {g(-51)}Z", fill="#23273A")
        eye = "#FFFFFF" if kind == "thief" else INK
        for dx in (-5, 5):
            self.circle((dx + look) * s, -50.5 * s, 1.9 * s, eye)
        if kind != "thief":
            self.path(f"M{g(-4 + look)} {g(-44)}Q{g(look)} {g(-41)} {g(4 + look)} {g(-44)}", stroke=INK, sw=1.4 * s)
        if kind is None:
            self.path(f"M{g(-14.8)} {g(-52)}A{g(14.8)} {g(14.8)} 0 0 1 {g(14.8)} {g(-52)}Q{g(6)} {g(-60)} {g(-14.8)} {g(-52)}Z", fill="#5B3F2B")
        if kind == "guard":
            self.path(f"M{g(-15)} {g(-57)}Q{g(-14)} {g(-71)} 0 {g(-71)}Q{g(14)} {g(-71)} {g(15)} {g(-57)}Z", fill="#3A55B4")
            self.path(f"M{g(-17)} {g(-56.5)}H{g(17)}", stroke="#0F1A45", sw=3.4 * s)
            self.circle(0, -64 * s, 2.6 * s, "#F4C04E")
            self.circle(-8 * s, -26 * s, 3 * s, "#F4C04E")
        self.raw("</g>")

    def ice(self, x, y, w, h):
        self.rect(x, y, w, h, "#BFE3F7", "#6BB4DC", r=8, sw=2, op=0.72)
        self.path(f"M{n(x + 10)} {n(y + 24)}L{n(x + 24)} {n(y + 10)}M{n(x + 10)} {n(y + 40)}L{n(x + 40)} {n(y + 10)}", stroke="#FFFFFF", sw=2.5)

    def svg(self, title=""):
        d = "".join(f'<path id="{k}" d="{v}"/>' for k, v in self.defs.items() if v)
        fam = ' font-family="Geologica" style="font-kerning:none"' if self.form == "text" else ""
        t = f"<title>{escape(title)}</title>" if title else ""
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}"{fam} role="img">{t}'
                + (f"<defs>{d}</defs>" if d else "") + "\n".join(self.o) + "</svg>\n")
