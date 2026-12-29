#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Draws MyDM's icons in the Windows 7 style (owner, 5 Dec 2026): vertical gradients in a vibrant
palette, a glass gloss over the top half, a light rim, a soft reflected glow at the bottom, a
white symbol with a soft shadow, and a soft drop shadow under the tile. Everything is drawn here
from shapes (no artwork copied from anywhere). Needs Pillow.

    python ui/assets/make-icon.py

Writes:
- mydm.ico: MyDM's programs built for Windows 7 to 8.1, 16 to 256 px: the mark's own glossy shape,
  without a background box;
- mydm-dark.ico, mydm-light.ico: the flat version for Windows 10 and 11 (`flat_mark`). The dark-mode one
  is also the icon of the program files, which can't follow the mode;
- mydm-dark-56.png, mydm-light-56.png: the same at 56 px, the logo of the web store's pages;
- mydm-48.png, mydm-128.png: the glossy mark for Linux (`make-icon.py program` draws only the
  program icons);
- mydm-tile.bmp: the "Sign in with your work account" tile (mdm-credprov), 192 px, 24-bit;
- mydm-account-{48,192,448}.png and mydm-account-admin-*.png: pictures of the accounts the
  sign-in makes (mdm-agent signin.rs), a person, and for administrators a person with a shield;
- mydm-tile-flat.bmp, mydm-account-flat-*.png, mydm-account-admin-flat-*.png: the same pictures for
  Windows 10 and 11, without gloss (`make-icon.py signin` draws only these);
- icon-packs/<set>.mdmicons: every icon set bundled into one package (mdm_core::icon_pack, Java
  IconPack): the App Store's category icons and the status and app icons (EXTRA), 128 px PNG,
  in the sets an admin chooses from (mdm.agent_ui@1 `store_icons`; styles described in
  docs/design/icon-styles.md);
- ../../docs/images/icon-sets/<set>.png: an overview of every icon of a set with its name.

    python ui/assets/make-icon.py pack <folder> <out.mdmicons> [name]

makes an admin's own package from a folder of <icon name>.png files.
"""
import math
import os

from PIL import Image, ImageChops, ImageDraw, ImageFilter

HERE = os.path.dirname(os.path.abspath(__file__))
M = 1024  # master size; every icon is drawn here and scaled down
SIZES = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
WHITE = (255, 255, 255, 255)


def hexrgb(h):
    if isinstance(h, tuple):
        return h
    h = h.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def vgrad(w, h, top, bottom):
    """A vertical gradient from `top` to `bottom`."""
    g = Image.linear_gradient("L").resize((w, h))
    return Image.composite(Image.new("RGBA", (w, h), bottom + (255,)),
                           Image.new("RGBA", (w, h), top + (255,)), g)


def mix(a, b, t):
    return tuple(round(x + (y - x) * t) for x, y in zip(a, b))


ACCENT = "accent"  # a detail in the tile's colour (white in the shape-only styles)


def part(name):
    """A detail that the multi-colour style paints as a part of its own (`name` in its palette);
    elsewhere it is drawn like ACCENT."""
    return ("part", name)


class Glyph:
    """Draws a symbol in a 32-unit design square mapped onto `box`. Everything drawn WHITE is the
    shape; ACCENT and other colours are details drawn over it. `paint(name)` names the part the
    following shapes belong to: the multi-colour style (`multicolour=True`, Windows 7) fills each
    part with its own colours and gradient, every other style draws them all as one shape."""

    def __init__(self, box, accent, details_white=False, multicolour=False, detail_colour=None):
        x0, y0, x1, y1 = box
        self.x0, self.y0, self.u = x0, y0, (x1 - x0) / 32
        self.shape = Image.new("RGBA", (M, M), (0, 0, 0, 0))
        self.detail = Image.new("RGBA", (M, M), (0, 0, 0, 0))
        self._ds, self._dd = ImageDraw.Draw(self.shape), ImageDraw.Draw(self.detail)
        self.accent = ACCENT
        if detail_colour is not None:
            self._accent = detail_colour + (255,)
        else:
            self._accent = WHITE if details_white else accent + (255,)
        self.multicolour = multicolour
        self.parts = {}  # name -> layer, in drawing order
        self.current = "main"

    def paint(self, name):
        self.current = name

    def _part(self, name):
        if name not in self.parts:
            self.parts[name] = Image.new("RGBA", (M, M), (0, 0, 0, 0))
        return ImageDraw.Draw(self.parts[name])

    @property
    def img(self):
        return Image.alpha_composite(self.shape, self.detail)

    def _to(self, colour):
        """[(draw, colour)] targets for a fill or outline colour."""
        if colour is None:
            return [(self._ds, None)]
        if colour == WHITE:
            t = [(self._ds, WHITE)]
            if self.multicolour:
                t.append((self._part(self.current), WHITE))
            return t
        if isinstance(colour, tuple) and len(colour) == 2 and colour[0] == "part":
            if self.multicolour:
                return [(self._ds, WHITE), (self._part(colour[1]), WHITE)]
            return [(self._dd, self._accent)]
        if colour == ACCENT:
            return [(self._dd, self._accent)]
        return [(self._dd, colour)]

    def P(self, x, y):
        return (self.x0 + x * self.u, self.y0 + y * self.u)

    def line(self, pts, w=2.2, fill=WHITE):
        q = [self.P(*p) for p in pts]
        width = max(1, round(w * self.u))
        for d, c in self._to(fill):
            d.line(q, fill=c, width=width, joint="curve")
            for x, y in (q[0], q[-1]):
                r = width / 2
                d.ellipse([x - r, y - r, x + r, y + r], fill=c)

    def poly(self, pts, fill=WHITE):
        for d, c in self._to(fill):
            d.polygon([self.P(*p) for p in pts], fill=c)

    def rrect(self, x0, y0, x1, y1, r, fill=None, outline=None, w=2.2):
        for d, c in self._to(fill if fill is not None else outline):
            d.rounded_rectangle([*self.P(x0, y0), *self.P(x1, y1)], radius=r * self.u,
                                fill=c if fill is not None else None,
                                outline=c if outline is not None else None,
                                width=max(1, round(w * self.u)) if outline is not None else 0)

    def circle(self, cx, cy, r, fill=None, outline=None, w=2.2):
        self.oval(cx - r, cy - r, cx + r, cy + r, fill, outline, w)

    def oval(self, x0, y0, x1, y1, fill=None, outline=None, w=2.2):
        for d, c in self._to(fill if fill is not None else outline):
            d.ellipse([*self.P(x0, y0), *self.P(x1, y1)], fill=c if fill is not None else None,
                      outline=c if outline is not None else None,
                      width=max(1, round(w * self.u)) if outline is not None else 0)

    def ellipse_rot(self, cx, cy, rx, ry, deg, w=1.6, fill=WHITE):
        a = math.radians(deg)
        pts = []
        for i in range(73):
            t = 2 * math.pi * i / 72
            x, y = rx * math.cos(t), ry * math.sin(t)
            pts.append((cx + x * math.cos(a) - y * math.sin(a), cy + x * math.sin(a) + y * math.cos(a)))
        self.line(pts, w, fill)


def tile(top, bottom, draw_glyph, full_bleed=False, radius=0.22):
    """A Windows 7 style tile: gradient body, glass gloss, rim, glow, symbol, drop shadow.
    `full_bleed` fills the whole square (account pictures, the sign-in tile)."""
    top, bottom = hexrgb(top), hexrgb(bottom)
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    if full_bleed:
        box = (0, 0, M, M)
        r = 0
    else:
        m = round(M * 0.07)
        box = (m, round(m * 0.7), M - m, M - round(m * 1.3))
        r = round((box[2] - box[0]) * radius)
        # Soft drop shadow.
        sh = Image.new("RGBA", (M, M), (0, 0, 0, 0))
        ImageDraw.Draw(sh).rounded_rectangle(
            [box[0] + M * 0.01, box[1] + M * 0.035, box[2] - M * 0.01, box[3] + M * 0.035],
            radius=r, fill=(0, 0, 0, 120))
        out = Image.alpha_composite(out, sh.filter(ImageFilter.GaussianBlur(M * 0.028)))
    bw, bh = box[2] - box[0], box[3] - box[1]
    mask = Image.new("L", (M, M), 0)
    ImageDraw.Draw(mask).rounded_rectangle(box, radius=r, fill=255)

    body = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    body.paste(vgrad(bw, bh, top, bottom), box[:2])
    # Reflected light at the bottom.
    glow = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse([box[0] + bw * 0.12, box[3] - bh * 0.32, box[2] - bw * 0.12,
                                  box[3] + bh * 0.18], fill=mix(top, (255, 255, 255), 0.5) + (110,))
    body = Image.alpha_composite(body, glow.filter(ImageFilter.GaussianBlur(M * 0.05)))

    # The symbol with a soft shadow.
    pad = 0.16 if not full_bleed else 0.14
    gbox = (box[0] + bw * pad, box[1] + bh * pad, box[2] - bw * pad, box[3] - bh * pad)
    g = Glyph(gbox, mix(top, bottom, 0.55))
    draw_glyph(g)
    glyph = g.img
    alpha = glyph.getchannel("A")
    shadow = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    shadow.putalpha(alpha.point(lambda a: a * 0.45))
    shadow = ImageChops.offset(shadow, 0, round(M * 0.014)).filter(ImageFilter.GaussianBlur(M * 0.012))
    body = Image.alpha_composite(body, shadow)
    body = Image.alpha_composite(body, glyph)

    # Glass gloss: a wide ellipse over the top half, fading downwards.
    gloss_mask = Image.new("L", (M, M), 0)
    ImageDraw.Draw(gloss_mask).ellipse([box[0] - bw * 0.35, box[1] - bh * 0.62, box[2] + bw * 0.35,
                                        box[1] + bh * 0.50], fill=255)
    fade = Image.linear_gradient("L").resize((M, bh)).point(lambda v: 150 - v * 0.62)
    fade_full = Image.new("L", (M, M), 0)
    fade_full.paste(fade, (0, box[1]))
    gloss_alpha = ImageChops.multiply(gloss_mask, fade_full)
    gloss = Image.new("RGBA", (M, M), (255, 255, 255, 0))
    gloss.putalpha(gloss_alpha)
    body = Image.alpha_composite(body, gloss)

    # Rims: a light inner line and a faint dark edge.
    rim = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    rd = ImageDraw.Draw(rim)
    if not full_bleed:
        rd.rounded_rectangle(box, radius=r, outline=mix(bottom, (0, 0, 0), 0.35) + (140,),
                             width=max(2, round(M * 0.006)))
        inset = round(M * 0.008)
        rd.rounded_rectangle([box[0] + inset, box[1] + inset, box[2] - inset, box[3] - inset],
                             radius=max(1, r - inset), outline=(255, 255, 255, 110),
                             width=max(2, round(M * 0.006)))
    body = Image.alpha_composite(body, rim)
    body.putalpha(ImageChops.multiply(body.getchannel("A"), mask))
    return Image.alpha_composite(out, body)


# ---- symbols ----

def mydm_mark(g):
    # Monitor and phone, as in the console's mark (console/public/favicon.svg).
    def arc(cx, cy, r, a0, a1, steps=10):
        return [(cx + r * math.cos(math.radians(a0 + (a1 - a0) * i / steps)),
                 cy + r * math.sin(math.radians(a0 + (a1 - a0) * i / steps))) for i in range(steps + 1)]
    k, o = 1.3, 0.4  # the 24-unit mark scaled into the 32-unit box

    def T(pts):
        return [(x * k + o, y * k + o) for x, y in pts]
    monitor = [(18, 8), (18, 6)] + arc(16, 6, 2, 0, -90) + [(4, 4)] + arc(4, 6, 2, -90, -180) \
        + [(2, 13)] + arc(4, 13, 2, 180, 90) + [(12, 15)]
    g.line(T(monitor), 2.8)
    g.line(T([(10, 19), (10, 15)]), 2.8)
    g.line(T([(7, 19), (12, 19)]), 2.8)
    g.rrect(16 * k + o, 12 * k + o, 22 * k + o, 22 * k + o, 2.4, outline=WHITE, w=2.8)


def mydm_mark_solid(g):
    """The MyDM mark as solid shapes for the program icon, which has no tile (owner, 5 Dec 2026):
    a monitor on its stand and a phone, each with a screen."""
    g.paint("case")
    g.rrect(1, 3, 21, 20.5, 2.4, fill=WHITE)
    g.rrect(3, 5, 19, 18.5, 1, fill=part("screen"))
    g.paint("stand")
    g.poly([(9, 20.4), (13, 20.4), (14, 26), (8, 26)])
    g.rrect(4.5, 25.4, 17.5, 28.8, 1.3, fill=WHITE)
    g.paint("phone")
    g.rrect(20, 9.5, 31, 29, 2.4, fill=WHITE)
    g.rrect(21.7, 11.8, 29.3, 25, 0.9, fill=part("pscreen"))
    g.circle(25.5, 27, 0.9, fill=g.accent)


def person(g):
    """A person for the account pictures: a head and shoulders as a rounded rectangle (owner,
    5 Dec 2026: less round, especially the body), cut by the picture's bottom edge."""
    g.circle(16, 10.8, 5.9, fill=WHITE)
    g.rrect(4.8, 19.2, 27.2, 44, 6.5, fill=WHITE)


def apps(g):
    for i, (x, y) in enumerate(((6, 6), (17, 6), (6, 17), (17, 17))):
        g.paint(f"sq{i}")
        g.rrect(x, y, x + 9, y + 9, 2.2, fill=WHITE)


def office(g):
    g.paint("paper")
    g.poly([(8, 4), (19, 4), (25, 10), (25, 28), (8, 28)])
    g.poly([(19, 4), (19, 10), (25, 10)], fill=part("fold"))
    for y in (14, 18.5, 23):
        g.line([(11.5, y), (21.5, y)], 1.8, fill=part("lines"))


def development(g):
    g.paint("brackets")
    g.line([(11, 8), (4, 16), (11, 24)], 2.8)
    g.line([(21, 8), (28, 16), (21, 24)], 2.8)
    g.paint("slash")
    g.line([(18, 6), (14, 26)], 2.6)


def graphics(g):
    g.paint("board")
    g.oval(4, 5, 28, 27, fill=WHITE)
    g.circle(21, 21, 3.4, fill=g.accent)
    for cx, cy, col in ((10, 12, "#e53935"), (15.5, 9, "#fdd835"), (21.5, 11.5, "#43a047"), (9.5, 18.5, "#1e88e5")):
        g.circle(cx, cy, 2.3, fill=hexrgb(col) + (255,))


def media(g):
    g.paint("ring")
    g.circle(16, 16, 12, outline=WHITE, w=2.4)
    g.paint("play")
    g.poly([(13, 10), (13, 22), (23, 16)])


def internet(g):
    g.paint("globe")
    g.circle(16, 16, 12, outline=WHITE, w=2.2)
    g.paint("grid")
    g.ellipse_rot(16, 16, 5.2, 12, 0, 1.8)
    g.line([(4.5, 16), (27.5, 16)], 1.8)
    g.line([(7, 10), (25, 10)], 1.6)
    g.line([(7, 22), (25, 22)], 1.6)


def communication(g):
    g.paint("bubble")
    g.rrect(4, 6, 28, 22, 5, fill=WHITE)
    g.poly([(9, 21), (8, 28), (16, 21)])
    for i, x in enumerate((10, 16, 22)):
        g.circle(x, 14, 1.9, fill=part(f"dot{i}"))


def shield_unit(steps=24):
    """A shield outline in a unit square: a pointed top edge, straight sides and a rounded base
    (owner, 5 Dec 2026: rounded corners at the base)."""
    def bez(p0, p1, p2):
        return [((1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t * t * p2[0],
                 (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t * t * p2[1])
                for t in (i / steps for i in range(steps + 1))]
    right = [(0.5, 0.0), (0.95, 0.13), (0.93, 0.5)] \
        + bez((0.93, 0.5), (0.9, 0.82), (0.6, 0.95)) + bez((0.6, 0.95), (0.5, 1.0), (0.4, 0.95))
    left = bez((0.4, 0.95), (0.1, 0.82), (0.07, 0.5)) + [(0.05, 0.13)]
    return right + left


def security(g):
    g.paint("shield")
    g.poly([(5 + x * 22, 3 + y * 26) for x, y in shield_unit()])
    g.line([(10.5, 16), (14.5, 20), (22, 11)], 2.8, fill=part("check"))


def utilities(g):
    g.paint("gear")
    cx, cy = 16, 16
    for i in range(8):
        a = math.radians(i * 45)
        dx, dy = math.cos(a), math.sin(a)
        px, py = -dy, dx
        w, r0, r1 = 2.6, 8, 12.5
        g.poly([(cx + dx * r0 + px * w, cy + dy * r0 + py * w),
                (cx + dx * r1 + px * w * 0.8, cy + dy * r1 + py * w * 0.8),
                (cx + dx * r1 - px * w * 0.8, cy + dy * r1 - py * w * 0.8),
                (cx + dx * r0 - px * w, cy + dy * r0 - py * w)])
    g.circle(cx, cy, 9, fill=WHITE)
    g.circle(cx, cy, 3.6, fill=part("hub"))


def education(g):
    g.paint("cap")
    g.poly([(16, 6), (30, 12.5), (16, 19), (2, 12.5)])
    g.poly([(8, 15.5), (24, 15.5), (24, 22), (16, 25.5), (8, 22)])
    g.paint("tassel")
    g.line([(27, 13.5), (27, 21)], 1.6)
    g.circle(27, 22, 1.6, fill=WHITE)


def games(g):
    g.paint("pad")
    g.rrect(3, 10, 29, 24, 7, fill=WHITE)
    g.line([(9.5, 14), (9.5, 20)], 2.4, fill=part("dpad"))
    g.line([(6.5, 17), (12.5, 17)], 2.4, fill=part("dpad"))
    g.circle(20, 15.5, 1.8, fill=part("btn_a"))
    g.circle(24, 18.5, 1.8, fill=part("btn_b"))


def science(g):
    g.paint("orbit")
    for deg in (0, 60, 120):
        g.ellipse_rot(16, 16, 12.5, 4.6, deg, 1.7)
    g.paint("nucleus")
    g.circle(16, 16, 2.6, fill=WHITE)


def ai(g):
    # A processor chip with a sparkle on it (local AI and machine learning).
    g.paint("pins")
    for t in (11.5, 16, 20.5):
        g.line([(t, 3.5), (t, 8)], 1.8)
        g.line([(t, 24), (t, 28.5)], 1.8)
        g.line([(3.5, t), (8, t)], 1.8)
        g.line([(24, t), (28.5, t)], 1.8)
    g.paint("chip")
    g.rrect(7, 7, 25, 25, 3.4, fill=WHITE)
    spark = part("spark")
    g.poly([(15, 9.5), (16.6, 14.4), (21.5, 16), (16.6, 17.6), (15, 22.5), (13.4, 17.6),
            (8.5, 16), (13.4, 14.4)], fill=spark)
    g.poly([(20.5, 9), (21.2, 10.8), (23, 11.5), (21.2, 12.2), (20.5, 14), (19.8, 12.2),
            (18, 11.5), (19.8, 10.8)], fill=spark)


def business(g):
    g.paint("base")
    g.line([(5, 27), (27, 27)], 2.0)
    for i, (x, h) in enumerate(((7, 9), (13.5, 15), (20, 21))):
        g.paint(f"bar{i}")
        g.rrect(x, 25 - h, x + 4.6, 25, 1.2, fill=WHITE)


def store(g):
    # A shopping bag with its handle.
    g.paint("handle")
    g.line([(11, 11), (11, 8.5), (12.5, 5.5), (16, 4.5), (19.5, 5.5), (21, 8.5), (21, 11)], 2.4)
    g.paint("bag")
    g.rrect(4.5, 10, 27.5, 28.5, 3.2, fill=WHITE)
    g.circle(11, 14, 1.6, fill=g.accent)
    g.circle(21, 14, 1.6, fill=g.accent)
    g.line([(11, 14), (11, 16.5), (13, 19.5), (16, 20.3), (19, 19.5), (21, 16.5), (21, 14)], 2.0, fill=g.accent)


def compliant(g):
    g.paint("shield")
    g.poly([(5 + x * 22, 3 + y * 26) for x, y in shield_unit()])
    g.line([(10.5, 16), (14.5, 20), (22, 11)], 2.9, fill=g.accent)


def noncompliant(g):
    g.paint("shield")
    g.poly([(5 + x * 22, 3 + y * 26) for x, y in shield_unit()])
    g.line([(11.5, 10.5), (20.5, 19.5)], 2.9, fill=g.accent)
    g.line([(20.5, 10.5), (11.5, 19.5)], 2.9, fill=g.accent)


def warning(g):
    g.paint("sign")
    tri = [(16, 4.5), (28.5, 26.5), (3.5, 26.5), (16, 4.5)]
    g.poly(tri[:3])
    g.line(tri, 3.4)  # the round joins give the triangle rounded corners
    g.line([(16, 11.5), (16, 19)], 3.0, fill=g.accent)
    g.circle(16, 23, 1.8, fill=g.accent)


def error(g):
    g.paint("disc")
    g.circle(16, 16, 13, fill=WHITE)
    g.line([(11, 11), (21, 21)], 3.0, fill=g.accent)
    g.line([(21, 11), (11, 21)], 3.0, fill=g.accent)


def info(g):
    g.paint("disc")
    g.circle(16, 16, 13, fill=WHITE)
    g.circle(16, 9.6, 1.9, fill=g.accent)
    g.line([(16, 14.2), (16, 23)], 3.0, fill=g.accent)


def notification(g):
    # A bell with its clapper.
    g.paint("bell")
    g.oval(8.5, 4.5, 23.5, 22, fill=WHITE)
    g.rrect(8.5, 13, 23.5, 22.5, 0.5, fill=WHITE)
    g.rrect(4.5, 20.5, 27.5, 25, 2.2, fill=WHITE)
    g.circle(16, 4.2, 1.6, fill=WHITE)
    g.paint("clapper")
    g.circle(16, 27, 2.8, fill=WHITE)


def message(g):
    # Two chat bubbles, one answering the other.
    g.paint("bubble_a")
    g.rrect(2.5, 4.5, 21, 17.5, 4, fill=WHITE)
    g.poly([(6, 16.5), (5, 22), (11, 16.5)])
    g.paint("bubble_b")
    g.rrect(11, 13, 29.5, 26, 4, fill=WHITE)
    g.poly([(26, 25), (27, 30.5), (21, 25)])
    for x in (16, 20.25, 24.5):
        g.circle(x, 19.5, 1.4, fill=g.accent)


def settings(g):
    # Three sliders with their knobs.
    g.paint("tracks")
    for y in (9, 16, 23):
        g.line([(5, y), (27, y)], 2.2)
    for i, (x, y) in enumerate(((11, 9), (21, 16), (14, 23))):
        g.paint(f"knob{i}")
        g.circle(x, y, 3.6, fill=WHITE)
        g.circle(x, y, 1.3, fill=g.accent)


def camera(g):
    g.paint("body")
    g.rrect(3, 9, 29, 26.5, 3.5, fill=WHITE)
    g.poly([(10, 9.5), (12.5, 5.5), (19.5, 5.5), (22, 9.5)])
    g.circle(16, 17.6, 6.2, fill=part("lens"))
    g.circle(16, 17.6, 3.0, fill=part("glass"))
    g.circle(14.6, 16.2, 1.0, fill=(252, 252, 252, 255))
    g.circle(24.8, 12.6, 1.3, fill=g.accent)


def payment(g):
    g.paint("card")
    g.rrect(3, 7, 29, 25.5, 3, fill=WHITE)
    g.rrect(3, 10.8, 29, 14.6, 0, fill=part("stripe"))
    g.rrect(6.5, 17.5, 12, 22, 1.2, fill=part("chip"))
    g.line([(16, 20.5), (25, 20.5)], 1.6, fill=g.accent)


def phone(g):
    # A flip phone, open: the lid with its screen, the hinge, and the keypad half.
    g.paint("lid")
    g.rrect(9, 1.8, 23, 15.2, 2.4, fill=WHITE)
    g.rrect(11, 3.8, 21, 12.4, 1, fill=part("screen"))
    g.paint("hinge")
    g.rrect(10, 14.6, 22, 17.4, 1.2, fill=WHITE)
    g.paint("base")
    g.rrect(9, 16.8, 23, 30.4, 2.4, fill=WHITE)
    for y in (19.6, 23, 26.4):
        for x in (12, 16, 20):
            g.rrect(x - 1.3, y - 1, x + 1.3, y + 1.2, 0.6, fill=g.accent)


def arc_pts(cx, cy, r, a0, a1, step=4):
    """Points on a circle from angle a0 to a1 (degrees, clockwise on screen)."""
    n = max(2, int(abs(a1 - a0) / step))
    return [(cx + r * math.cos(math.radians(a0 + (a1 - a0) * i / n)),
             cy + r * math.sin(math.radians(a0 + (a1 - a0) * i / n))) for i in range(n + 1)]


def password(g):
    # A key.
    g.paint("key")
    g.circle(10, 12, 6.8, fill=WHITE)
    g.rrect(14, 10.4, 28.5, 13.6, 1.2, fill=WHITE)
    g.rrect(22, 12.5, 24.8, 18, 1, fill=WHITE)
    g.rrect(26, 12.5, 28.5, 16.5, 1, fill=WHITE)
    g.circle(9, 11.5, 2.5, fill=g.accent)


def calendar(g):
    g.paint("page")
    g.rrect(4, 6, 28, 28, 3, fill=WHITE)
    g.rrect(4, 6, 28, 12.5, 3, fill=part("header"))
    for x in (10, 20):
        g.rrect(x, 3.2, x + 2.4, 9, 1.2, fill=part("rings"))
    for y in (15.5, 21.5):
        for x in (8, 14, 20):
            if (x, y) == (20, 21.5):
                g.rrect(x, y, x + 4, y + 4, 1, fill=part("today"))
            else:
                g.rrect(x, y, x + 4, y + 4, 1, fill=g.accent)


def maps(g):
    # A folded map in three panels and a pin.
    for i, (x0, x1, up) in enumerate(((4, 12, True), (12, 20, False), (20, 28, True))):
        g.paint(f"panel{i}")
        if up:
            g.poly([(x0, 8 if x0 == 4 else 5), (x1, 5 if x0 == 4 else 8), (x1, 25 if x0 == 4 else 28), (x0, 28 if x0 == 4 else 25)])
        else:
            g.poly([(x0, 5), (x1, 8), (x1, 28), (x0, 25)])
    g.circle(17, 12.5, 4.6, fill=part("pin"))
    g.poly([(13, 14.6), (21, 14.6), (17, 22)], fill=part("pin"))
    g.circle(17, 12.5, 1.7, fill=(252, 252, 252, 255))


def news(g):
    g.paint("back")
    g.rrect(22, 10, 29, 27, 2, fill=WHITE)
    g.paint("paper")
    g.rrect(3.5, 6.5, 25.5, 27, 2.5, fill=WHITE)
    g.rrect(7, 10, 22, 14, 1, fill=part("headline"))
    g.rrect(7, 16.5, 13.5, 23.5, 1, fill=part("picture"))
    for y in (18, 21, 24):
        g.line([(16.5, y), (22, y)], 1.5, fill=g.accent)


def photo(g):
    g.paint("frame")
    g.rrect(4, 6, 28, 26, 3, fill=WHITE)
    g.poly([(7.5, 23), (13.5, 13.5), (18.5, 20), (21.5, 16.5), (25.5, 23)], fill=part("mountain"))
    g.circle(21.5, 10.8, 2.5, fill=part("sun"))


def support(g):
    # A headset.
    g.paint("band")
    g.line(arc_pts(16, 17, 10.5, 180, 360), 2.6)
    g.paint("cups")
    g.rrect(3.5, 15.5, 9.5, 25.5, 2.6, fill=WHITE)
    g.rrect(22.5, 15.5, 28.5, 25.5, 2.6, fill=WHITE)
    g.line([(25.5, 25), (24, 28.3), (18.5, 28.6)], 1.7, fill=part("mic"))
    g.circle(17.2, 28.6, 1.8, fill=part("mic"))


def contacts(g):
    # An address book with a person and index tabs.
    g.paint("tabs")
    for y in (8, 14, 20):
        g.rrect(25, y, 29.5, y + 3.4, 1.2, fill=WHITE)
    g.paint("book")
    g.rrect(4.5, 4, 27, 28, 3, fill=WHITE)
    # A bust that stays inside the cover.
    g.circle(15.7, 11.5, 3.7, fill=part("person"))
    g.oval(10.2, 16.8, 21.2, 25.2, fill=part("person"))


def calculator(g):
    g.paint("body")
    g.rrect(6, 3, 26, 29, 3, fill=WHITE)
    g.rrect(9, 6, 23, 11.5, 1.2, fill=part("screen"))
    for y in (14, 19, 24):
        for x in (9, 14.2, 19.4):
            if (x, y) == (19.4, 24):
                g.rrect(x, y, x + 3.6, y + 3.4, 0.9, fill=part("equals"))
            else:
                g.rrect(x, y, x + 3.6, y + 3.4, 0.9, fill=g.accent)


def notes(g):
    # A sticky note with a turned-up corner.
    g.paint("note")
    g.poly([(5, 5), (27, 5), (27, 21), (21, 27), (5, 27)])
    g.poly([(27, 21), (21, 21), (21, 27)], fill=part("fold"))
    for y, x1 in ((11, 22.5), (15.5, 22.5), (20, 17)):
        g.line([(9.5, y), (x1, y)], 1.7, fill=g.accent)


def iot(g):
    # A chip with an antenna's waves.
    g.paint("waves")
    g.line(arc_pts(16, 12, 4.2, 215, 325), 1.8)
    g.line(arc_pts(16, 12, 8, 215, 325), 1.8)
    g.paint("pins")
    for y in (17, 21, 25):
        g.line([(5.5, y), (26.5, y)], 1.6)
    g.paint("chip")
    g.rrect(9, 14, 23, 28, 2.5, fill=WHITE)
    g.rrect(12.5, 17.5, 19.5, 24.5, 1.2, fill=part("core"))


def network(g):
    # Three linked nodes.
    g.paint("links")
    g.line([(16, 7.5), (7, 24), (25, 24), (16, 7.5)], 2.2)
    for i, (x, y) in enumerate(((16, 7.5), (7, 24), (25, 24))):
        g.paint(f"node{i}")
        g.circle(x, y, 4.6, fill=WHITE)


def files(g):
    # A folder: its back with the tab, then the front.
    g.paint("back")
    g.rrect(3.5, 6.5, 14, 12, 2, fill=WHITE)
    g.rrect(3.5, 9.5, 28.5, 27, 2.5, fill=WHITE)
    g.paint("front")
    g.rrect(3.5, 13.5, 28.5, 27, 2.5, fill=WHITE)


def mail(g):
    # An envelope with its flap.
    g.paint("envelope")
    g.rrect(3, 7, 29, 25.5, 2.6, fill=WHITE)
    g.line([(4.2, 8.6), (16, 18), (27.8, 8.6)], 2.0, fill=part("flap"))


def user(g):
    g.paint("person")
    g.circle(16, 9.6, 5.4, fill=WHITE)
    g.rrect(6, 17.6, 26, 29.5, 5.2, fill=WHITE)


def admin(g):
    g.paint("person")
    g.circle(13.5, 9.6, 5.2, fill=WHITE)
    g.rrect(4, 17.6, 23, 29.5, 5, fill=WHITE)
    g.paint("badge")
    g.poly([(16 + x * 13, 14.5 + y * 15.5) for x, y in shield_unit()])
    g.line([(19.5, 22), (22, 24.5), (26, 19.8)], 1.9, fill=part("badge_check"))


def health(g):
    # A heart with a pulse line.
    g.paint("heart")
    g.circle(10.5, 11.5, 6.6, fill=WHITE)
    g.circle(21.5, 11.5, 6.6, fill=WHITE)
    g.poly([(4.3, 13.6), (27.7, 13.6), (16, 28)])
    g.line([(6, 15), (11.5, 15), (13.5, 11), (16.5, 19.5), (18.8, 14), (26, 14)], 1.9, fill=g.accent)


def travel(g):
    # An airplane seen from above.
    g.paint("plane")
    g.rrect(14.6, 2.5, 17.4, 29, 1.4, fill=WHITE)
    g.poly([(15, 12), (2.5, 19), (2.5, 21.5), (15, 18)])
    g.poly([(17, 12), (29.5, 19), (29.5, 21.5), (17, 18)])
    g.poly([(15, 25), (10, 28.5), (10, 30), (15, 28.5)])
    g.poly([(17, 25), (22, 28.5), (22, 30), (17, 28.5)])


def shopping(g):
    # A shopping cart.
    g.paint("cart")
    g.line([(2.5, 6), (6.5, 6), (9.5, 20.5), (25, 20.5)], 2.2)
    g.poly([(7.5, 9), (28.5, 9), (26, 18), (9.2, 18)])
    g.paint("wheels")
    g.circle(11.5, 25.5, 2.6, fill=WHITE)
    g.circle(23, 25.5, 2.6, fill=WHITE)


def weather(g):
    # The sun behind a cloud.
    g.paint("sun")
    g.circle(20.5, 11, 6.5, fill=WHITE)
    for a in range(-60, 181, 40):
        x, y = 20.5 + 9.6 * math.cos(math.radians(a)), 11 + 9.6 * math.sin(math.radians(a))
        x2, y2 = 20.5 + 11.6 * math.cos(math.radians(a)), 11 + 11.6 * math.sin(math.radians(a))
        if y < 15:
            g.line([(x, y), (x2, y2)], 1.6)
    g.paint("cloud")
    g.circle(10, 20.5, 5.2, fill=WHITE)
    g.circle(16.5, 17.5, 6.4, fill=WHITE)
    g.circle(23, 21.5, 4.6, fill=WHITE)
    g.rrect(5, 20.5, 27.5, 26.5, 3, fill=WHITE)


def sports(g):
    # A ball with its seams.
    g.paint("ball")
    g.circle(16, 16, 12.5, fill=WHITE)
    g.line(arc_pts(5, 16, 9.5, -55, 55), 1.7, fill=g.accent)
    g.line(arc_pts(27, 16, 9.5, 125, 235), 1.7, fill=g.accent)
    g.line([(16, 3.8), (16, 28.2)], 1.7, fill=g.accent)
    g.line([(3.8, 16), (28.2, 16)], 1.7, fill=g.accent)


def books(g):
    # An open book.
    g.paint("pages")
    g.poly([(16, 9), (10, 6.5), (3, 7), (3, 25), (10, 24.5), (16, 27)])
    g.poly([(16, 9), (22, 6.5), (29, 7), (29, 25), (22, 24.5), (16, 27)])
    g.line([(16, 9), (16, 27)], 1.2, fill=part("spine"))
    for y in (12, 16, 20):
        g.line([(6, y), (13, y + 0.8)], 1.2, fill=g.accent)
        g.line([(19, y + 0.8), (26, y)], 1.2, fill=g.accent)


def install(g):
    # An arrow down into a tray.
    g.paint("arrow")
    g.rrect(14, 3, 18, 15.5, 1.4, fill=WHITE)
    g.poly([(8.5, 13), (23.5, 13), (16, 21.5)])
    g.paint("tray")
    g.line([(4, 19), (4, 26.5), (28, 26.5), (28, 19)], 3.0)


def uninstall(g):
    # A package with a minus badge.
    g.paint("box")
    g.rrect(3.5, 9, 24, 27.5, 2, fill=WHITE)
    g.rrect(2.5, 6, 25, 11.5, 1.6, fill=WHITE)
    g.line([(10, 15.5), (17.5, 15.5)], 1.8, fill=g.accent)
    g.paint("badge")
    g.circle(24, 22.5, 6.3, fill=WHITE)
    g.line([(20.8, 22.5), (27.2, 22.5)], 2.3, fill=part("badge_mark"))


def delete(g):
    # A waste bin.
    g.paint("lid")
    g.rrect(4.5, 6, 27.5, 9.6, 1.4, fill=WHITE)
    g.rrect(12.5, 3, 19.5, 7, 1.2, fill=WHITE)
    g.paint("bin")
    g.poly([(7, 11), (25, 11), (23.2, 29), (8.8, 29)])
    for x in (12, 16, 20):
        g.line([(x, 14.5), (x, 25.5)], 1.6, fill=g.accent)


def permission(g):
    # A padlock.
    g.paint("shackle")
    g.line(arc_pts(16, 12, 6.2, 180, 360) + [(22.2, 15)], 2.8)
    g.line([(9.8, 12), (9.8, 15)], 2.8)
    g.paint("body")
    g.rrect(6, 14.5, 26, 29, 3, fill=WHITE)
    g.circle(16, 20.5, 2.2, fill=g.accent)
    g.rrect(15, 21, 17, 25.5, 0.8, fill=g.accent)


def request(g):
    # A paper plane.
    g.paint("plane")
    g.poly([(3, 15), (29, 4), (21, 28), (15.5, 19)])
    g.poly([(15.5, 19), (29, 4), (12.5, 25.5)], fill=part("fold"))


def elevate(g):
    # A shield with an arrow up (administrator rights).
    g.paint("shield")
    g.poly([(5 + x * 22, 3 + y * 26) for x, y in shield_unit()])
    g.poly([(16, 8.5), (22.5, 15.5), (18.6, 15.5), (18.6, 23), (13.4, 23), (13.4, 15.5), (9.5, 15.5)],
           fill=part("arrow"))


def update(g):
    # Two arrows turning in a circle.
    g.paint("arrows")
    g.line(arc_pts(16, 16, 10, 200, 340), 2.8)
    g.poly([(25.8, 8.5), (28.5, 16.5), (20.5, 15)])
    g.line(arc_pts(16, 16, 10, 20, 160), 2.8)
    g.poly([(6.2, 23.5), (3.5, 15.5), (11.5, 17)])


def music(g):
    # Two beamed notes.
    g.paint("notes")
    g.line([(11, 9.5), (11, 23)], 2.2)
    g.line([(25, 6), (25, 19.5)], 2.2)
    g.poly([(10, 8), (26, 4.5), (26, 9), (10, 12.5)])
    g.oval(4.5, 20, 12.2, 26.5, fill=WHITE)
    g.oval(18.5, 16.5, 26.2, 23, fill=WHITE)


def share(g):
    # A box with an arrow leaving it.
    g.paint("arrow")
    g.rrect(14.6, 4.5, 17.4, 19.5, 1.2, fill=WHITE)
    g.poly([(9.5, 10.5), (16, 3), (22.5, 10.5)])
    g.paint("box")
    g.line([(11, 13), (6, 13), (6, 28.5), (26, 28.5), (26, 13), (21, 13)], 2.6)


def microphone(g):
    g.paint("capsule")
    g.rrect(11.5, 2.5, 20.5, 19.5, 4.5, fill=WHITE)
    for y in (7, 10.5, 14):
        g.line([(13.5, y), (18.5, y)], 1.2, fill=g.accent)
    g.paint("stand")
    g.line(arc_pts(16, 14, 8, 10, 170), 2.2)
    g.line([(16, 22), (16, 27)], 2.2)
    g.line([(11, 28.3), (21, 28.3)], 2.4)


def clipboard(g):
    g.paint("board")
    g.rrect(5.5, 5, 26.5, 29.5, 2.8, fill=WHITE)
    g.paint("clip")
    g.rrect(11, 2.5, 21, 8.6, 2, fill=WHITE)
    g.rrect(13.8, 3.6, 18.2, 5.6, 1, fill=part("clip_hole"))
    for y in (13, 17.5, 22):
        g.line([(9.5, y), (22.5, y)], 1.7, fill=g.accent)


def text(g):
    # A large T with lines of text.
    g.paint("letter")
    g.rrect(3.5, 4, 20.5, 8, 1.2, fill=WHITE)
    g.rrect(9.8, 4, 14.2, 23, 1.2, fill=WHITE)
    g.paint("lines")
    for y in (13, 18, 23):
        g.line([(18.5, y), (28.5, y)], 2.0)
    g.line([(3.5, 28), (28.5, 28)], 2.0)


def add(g):
    g.paint("disc")
    g.circle(16, 16, 13, fill=WHITE)
    g.line([(16, 9.5), (16, 22.5)], 3.0, fill=g.accent)
    g.line([(9.5, 16), (22.5, 16)], 3.0, fill=g.accent)


def gear(g, cx, cy, r_body, r_tip, teeth, tooth_w, r_hole, hole):
    """A gear: `teeth` teeth around a body, and a hole drawn in `hole` (a colour or part)."""
    for i in range(teeth):
        a = math.radians(i * 360 / teeth)
        dx, dy = math.cos(a), math.sin(a)
        px, py = -dy, dx
        r0 = r_body - 1
        g.poly([(cx + dx * r0 + px * tooth_w, cy + dy * r0 + py * tooth_w),
                (cx + dx * r_tip + px * tooth_w * 0.75, cy + dy * r_tip + py * tooth_w * 0.75),
                (cx + dx * r_tip - px * tooth_w * 0.75, cy + dy * r_tip - py * tooth_w * 0.75),
                (cx + dx * r0 - px * tooth_w, cy + dy * r0 - py * tooth_w)])
    g.circle(cx, cy, r_body, fill=WHITE)
    g.circle(cx, cy, r_hole, fill=hole)


def keyboard(g):
    g.paint("body")
    g.rrect(1.5, 8.5, 30.5, 24.5, 3, fill=WHITE)
    for row, (y, n, x0) in enumerate(((11.5, 8, 4.2), (15.2, 7, 5.6))):
        for i in range(n):
            x = x0 + i * 3.1
            g.rrect(x, y, x + 2.3, y + 2.4, 0.6, fill=g.accent)
    g.rrect(8.5, 19, 23.5, 21.6, 0.8, fill=part("space"))


def mouse(g):
    g.paint("body")
    g.rrect(8.5, 3.5, 23.5, 29, 7.5, fill=WHITE)
    g.line([(16, 3.8), (16, 12.5)], 1.2, fill=g.accent)
    g.line([(8.8, 12.5), (23.2, 12.5)], 1.2, fill=g.accent)
    g.rrect(14.8, 6.2, 17.2, 10.6, 1.2, fill=part("wheel"))


def usb(g):
    # The USB trident: a stem with an arrowhead, a round end on the left branch, a square end on
    # the right branch, and a round foot.
    g.paint("trident")
    g.line([(16, 7), (16, 25)], 2.2)
    g.poly([(16, 1.8), (20.2, 8), (11.8, 8)])
    g.line([(16, 20.5), (9, 15.5), (9, 12)], 2.0)
    g.circle(9, 10.5, 2.6, fill=WHITE)
    g.line([(16, 17.5), (23, 13), (23, 10)], 2.0)
    g.rrect(20.8, 6.6, 25.2, 11, 0.6, fill=WHITE)
    g.circle(16, 26.5, 3.3, fill=WHITE)


def services(g):
    # Two gears working together (services that run in the background).
    g.paint("gear_a")
    gear(g, 12.5, 13, 6.8, 9.6, 8, 1.8, 2.6, part("hub_a"))
    g.paint("gear_b")
    gear(g, 23, 22.5, 4.6, 6.9, 7, 1.5, 1.8, part("hub_b"))


def emoji(g):
    g.paint("face")
    g.circle(16, 16, 13, fill=WHITE)
    g.oval(10.4, 9.5, 13.4, 14.5, fill=g.accent)
    g.oval(18.6, 9.5, 21.6, 14.5, fill=g.accent)
    g.line(arc_pts(16, 15.5, 7.6, 25, 155), 2.2, fill=g.accent)


def switch(g):
    # A toggle switch, on.
    g.paint("track")
    g.rrect(2.5, 9, 29.5, 23, 7, fill=WHITE)
    g.circle(22.5, 16, 5.6, fill=part("knob"))


def lock(g):
    # A closed padlock (lock).
    permission(g)


def unlock(g):
    # An open padlock: the shackle lifted and swung open to the right.
    g.paint("shackle")
    g.line(arc_pts(21.5, 9, 6.2, 180, 360) + [(27.7, 12.5)], 2.8)
    g.line([(15.3, 9), (15.3, 15)], 2.8)
    g.paint("body")
    g.rrect(4, 14.5, 24, 29, 3, fill=WHITE)
    g.circle(14, 20.5, 2.2, fill=g.accent)
    g.rrect(13, 21, 15, 25.5, 0.8, fill=g.accent)


# Drivers and firmware (owner, 26 Dec 2026): an update of a driver shows its category's icon, by
# the driver class Windows and the update catalogue use (mdm_core::store_icons::kind_for_driver).
def driver(g):
    # Any other driver: a plug-in card, its connector below, and a gear on it.
    g.paint("pins")
    for x in (8, 12, 16, 20, 24):
        g.line([(x, 24), (x, 28.5)], 2.0)
    g.paint("card")
    g.rrect(3.5, 5, 28.5, 25, 3, fill=WHITE)
    for i in range(8):
        a = math.radians(i * 45)
        g.line([(16 + 3 * math.cos(a), 15 + 3 * math.sin(a)),
                (16 + 6.6 * math.cos(a), 15 + 6.6 * math.sin(a))], 2.6, fill=part("cog"))
    g.circle(16, 15, 4.9, fill=part("cog"))


def graphics_card(g):
    # A graphics card from the side: the slot bracket, the board, two fans and the connector.
    g.paint("bracket")
    g.line([(2, 6), (4, 6), (4, 27.5)], 2.2)
    g.paint("connector")
    g.rrect(8, 22, 19, 26.5, 0.6, fill=WHITE)
    g.paint("board")
    g.rrect(4.6, 8, 30.5, 23, 2, fill=WHITE)
    for x in (11.6, 23.4):
        g.circle(x, 15.5, 4.9, fill=part("fan"))
        g.circle(x, 15.5, 1.7, fill=WHITE)


def sound(g):
    # A loudspeaker with two waves.
    g.paint("speaker")
    g.rrect(2.5, 11.5, 9.5, 20.5, 1.2, fill=WHITE)
    g.poly([(8, 11.8), (17, 4), (17, 28), (8, 20.2)])
    g.paint("waves")
    g.line(arc_pts(16.5, 16, 6.2, -42, 42), 2.4)
    g.line(arc_pts(16.5, 16, 11.4, -45, 45), 2.4)


def bluetooth(g):
    # A wireless link of our own (not the Bluetooth mark): a small device with waves on both sides.
    g.paint("device")
    g.rrect(12, 5, 20, 27, 3, fill=WHITE)
    g.circle(16, 22.5, 1.5, fill=part("button"))
    g.rrect(14, 8.4, 18, 17.5, 0.8, fill=part("button"))
    g.paint("waves")
    for a0, a1, cx in ((-42, 42, 18.5), (138, 222, 13.5)):
        g.line(arc_pts(cx, 16, 5.6, a0, a1), 2.0)
        g.line(arc_pts(cx, 16, 10.2, a0, a1), 2.0)


def printer(g):
    # Paper in, the body, and a printed sheet out.
    g.paint("paper")
    g.rrect(8.5, 3, 23.5, 13, 1, fill=WHITE)
    g.paint("body")
    g.rrect(2.5, 11, 29.5, 23.5, 2.6, fill=WHITE)
    g.circle(25, 14.8, 1.2, fill=part("lamp"))
    g.rrect(6.8, 17.4, 25.2, 24, 0.8, fill=part("slot"))
    g.paint("sheet")
    g.rrect(8.5, 19, 23.5, 29.5, 1, fill=WHITE)
    g.line([(11.5, 22.6), (20.5, 22.6)], 1.5, fill=g.accent)
    g.line([(11.5, 26), (18, 26)], 1.5, fill=g.accent)


def storage(g):
    # A hard disk: the case, the platter with its hub, and the arm.
    g.paint("case")
    g.rrect(5, 2.5, 27, 29.5, 3, fill=WHITE)
    g.circle(16, 12.8, 8.2, fill=part("platter"))
    g.circle(16, 12.8, 2.4, fill=WHITE)
    g.line([(22.6, 25), (18.4, 15.4)], 2.4, fill=part("arm"))
    g.circle(22.6, 25, 2.3, fill=part("arm"))
    g.line([(8.5, 25.8), (14.5, 25.8)], 1.7, fill=g.accent)


def _chip(g, x0, y0, x1, y1, at, ends):
    g.paint("pins")
    for v in at:
        g.line([(v, ends[0]), (v, ends[1])], 2.0)
        g.line([(ends[0], v), (ends[1], v)], 2.0)
    g.paint("chip")
    g.rrect(x0, y0, x1, y1, 2.4, fill=WHITE)


def processor(g):
    # A processor: pins on all four sides and its square core (chipsets and system devices).
    _chip(g, 6.5, 6.5, 25.5, 25.5, (11, 16, 21), (3, 29))
    g.rrect(11, 11, 21, 21, 1.4, fill=part("core"))


def firmware(g):
    # A chip that is written to: an arrow down into it.
    _chip(g, 6.5, 6.5, 25.5, 25.5, (11, 16, 21), (3, 29))
    g.line([(16, 9.8), (16, 17.5)], 2.8, fill=part("arrow"))
    g.poly([(10.8, 15.4), (21.2, 15.4), (16, 21.2)], fill=part("arrow"))
    g.line([(11.2, 22.8), (20.8, 22.8)], 1.7, fill=part("arrow"))


def monitor(g):
    g.paint("stand")
    g.rrect(13.6, 22, 18.4, 27.5, 0.5, fill=WHITE)
    g.line([(10, 28), (22, 28)], 2.6)
    g.paint("frame")
    g.rrect(2, 4, 30, 23.5, 2.6, fill=WHITE)
    g.rrect(4.6, 6.6, 27.4, 20.9, 1, fill=part("screen"))


def battery(g):
    g.paint("cap")
    g.rrect(26.5, 12, 30.5, 20, 1.4, fill=WHITE)
    g.paint("case")
    g.rrect(2, 8, 28, 24, 3, fill=WHITE)
    for i in range(3):
        g.rrect(5 + i * 7, 11, 10.6 + i * 7, 21, 1, fill=part("charge"))


def fingerprint(g):
    # Ridges of a finger, one inside the other.
    g.paint("ridges")
    g.line(arc_pts(16, 14.5, 11.4, 180, 360) + [(27.4, 19), (26.4, 23.5)], 2.1)
    g.line([(4.6, 14.5), (4.6, 19.5)], 2.1)
    g.line([(8.7, 24.5), (8.7, 14.5)] + arc_pts(16, 14.5, 7.3, 180, 360) + [(23.3, 20), (21.6, 26.5)], 2.1)
    g.line([(12.8, 27.6), (12.8, 14.5)] + arc_pts(16, 14.5, 3.2, 180, 360) + [(19.2, 20), (17.4, 28.6)], 2.1)


# Categories of apps (owner, 26 Dec 2026: generic icons for apps whose own logo may not be used).
def file_transfer(g):
    # Two sheets' worth of traffic: a folder with an arrow each way.
    g.paint("folder")
    g.rrect(2.5, 5, 14, 12, 2, fill=WHITE)
    g.rrect(2.5, 8, 29.5, 27, 2.6, fill=WHITE)
    for x, tip, tail in ((11, 11.4, 23.4), (21, 23.6, 11.6)):
        s = 1 if tip > tail else -1
        g.line([(x, tail), (x, tip - s * 3)], 2.5, fill=part("arrows"))
        g.poly([(x - 4.2, tip - s * 4.6), (x + 4.2, tip - s * 4.6), (x, tip)], fill=part("arrows"))


def cloud_storage(g):
    # A cloud with a folder in it (the weather's cloud has a sun, the internet is a globe).
    g.paint("cloud")
    g.circle(9.2, 19, 6.7, fill=WHITE)
    g.circle(16, 12.2, 8, fill=WHITE)
    g.circle(23.2, 18.4, 7.2, fill=WHITE)
    g.rrect(9, 17, 23.5, 25.6, 1, fill=WHITE)
    g.rrect(10.6, 12.2, 15.8, 16, 1, fill=part("folder"))
    g.rrect(10.6, 13.8, 21.4, 22, 1.3, fill=part("folder"))


def remote_control(g):
    # A screen with a pointer that someone else moves.
    g.paint("stand")
    g.rrect(13.6, 21, 18.4, 26.5, 0.5, fill=WHITE)
    g.line([(10, 27), (22, 27)], 2.4)
    g.paint("frame")
    g.rrect(2, 3.5, 30, 22.5, 2.6, fill=WHITE)
    x, y, k = 11.6, 6.2, 0.86
    g.poly([(x + a * k, y + b * k) for a, b in
            ((0, 0), (0, 13.4), (3.2, 10.4), (5.4, 15.4), (8, 14.2), (5.8, 9.4), (10, 9.2))],
           fill=part("pointer"))


# Windows updates (owner, 26 Dec 2026), by what they are for; no mark of Microsoft's.
def windows_update(g):
    # Any other update of the system: an app window with an arrow down into it.
    g.paint("window")
    g.rrect(2.5, 4, 29.5, 28, 3, fill=WHITE)
    g.rrect(2.5, 9.2, 29.5, 11, 0, fill=part("bar"))
    g.circle(6.4, 6.8, 1.1, fill=part("bar"))
    g.circle(10, 6.8, 1.1, fill=part("bar"))
    g.line([(16, 13.6), (16, 20)], 3.0, fill=part("arrow"))
    g.poly([(10.4, 18), (21.6, 18), (16, 24.4)], fill=part("arrow"))


def security_update(g):
    # A shield with an arrow down in it.
    g.paint("shield")
    g.poly([(5 + x * 22, 3 + y * 26) for x, y in shield_unit()])
    g.line([(16, 8.6), (16, 16)], 3.2, fill=part("arrow"))
    g.poly([(9.8, 14.2), (22.2, 14.2), (16, 21.6)], fill=part("arrow"))


def feature_update(g):
    # A new version: an app window with a star.
    g.paint("window")
    g.rrect(2.5, 4, 29.5, 28, 3, fill=WHITE)
    g.rrect(2.5, 9.2, 29.5, 11, 0, fill=part("bar"))
    g.circle(6.4, 6.8, 1.1, fill=part("bar"))
    g.circle(10, 6.8, 1.1, fill=part("bar"))
    star = []
    for i in range(10):
        a, r = math.radians(-90 + i * 36), (7.2 if i % 2 == 0 else 3.2)
        star.append((16 + r * math.cos(a), 19.4 + r * math.sin(a)))
    g.poly(star, fill=part("star"))


def antivirus(g):
    # A shield with a bug on it (malware definitions).
    g.paint("shield")
    g.poly([(5 + x * 22, 3 + y * 26) for x, y in shield_unit()])
    for y, dy in ((11.6, -1.8), (15, 0), (18.4, 1.8)):
        g.line([(16, y), (9.6, y + dy)], 1.5, fill=part("bug"))
        g.line([(16, y), (22.4, y + dy)], 1.5, fill=part("bug"))
    g.oval(12, 10, 20, 21, fill=part("bug"))
    g.circle(16, 8.9, 2.4, fill=part("bug"))


# Status and app icons in the same sets (owner, 5 Dec 2026): the App Store itself, compliant and
# not compliant, warning, error and information, notifications and messages, settings, camera,
# payment and phone (communications: calls; the speech bubble is the communication category).
# mdm_core::store_icons::EXTRA lists them.
EXTRA = {
    "store": ("#55c2ff", "#1565c0", store),
    "compliant": ("#74dd86", "#1e8e3e", compliant),
    "noncompliant": ("#ff7a6b", "#c62828", noncompliant),
    "warning": ("#ffd75a", "#e08700", warning),
    "error": ("#ff6b6b", "#c62828", error),
    "info": ("#62b8ff", "#1565c0", info),
    "notification": ("#ff9e6b", "#e64a19", notification),
    "message": ("#62b8ff", "#1565c0", message),
    "settings": ("#8fb3d9", "#37587a", settings),
    "camera": ("#8a97a6", "#2c3540", camera),
    "payment": ("#5fd0a0", "#0f8a5f", payment),
    "phone": ("#74dd86", "#1e8e3e", phone),
    "password": ("#ffcf5a", "#d98e00", password),
    "calendar": ("#ff7a6b", "#c62828", calendar),
    "maps": ("#7ed67e", "#2e7d32", maps),
    "news": ("#7aa2d6", "#2f5aa8", news),
    "photo": ("#f48fb1", "#ad1457", photo),
    "support": ("#3fd8e8", "#00838f", support),
    "contacts": ("#ffb547", "#d9600e", contacts),
    "calculator": ("#7c8b9a", "#37474f", calculator),
    "notes": ("#ffe27a", "#d9a200", notes),
    "iot": ("#4dd0e1", "#006064", iot),
    "network": ("#8c9eff", "#283593", network),
    "files": ("#ffd54f", "#e09100", files),
    "mail": ("#62b8ff", "#1565c0", mail),
    "user": ("#7cc4ff", "#2468d8", user),
    "admin": ("#ffcf5a", "#d98e00", admin),
    "install": ("#74dd86", "#1e8e3e", install),
    "uninstall": ("#ff9e6b", "#e64a19", uninstall),
    "delete": ("#ff7a6b", "#c62828", delete),
    "permission": ("#ffcf5a", "#d98e00", permission),
    "request": ("#62b8ff", "#1565c0", request),
    "elevate": ("#ffd75a", "#e08700", elevate),
    "update": ("#5fd0a0", "#0f8a5f", update),
    "music": ("#ff7ab4", "#c2185b", music),
    "share": ("#62b8ff", "#1565c0", share),
    "microphone": ("#a9bcc6", "#4b5f6b", microphone),
    "clipboard": ("#c8a97e", "#7b5a2e", clipboard),
    "text": ("#7aa2d6", "#2f5aa8", text),
    "add": ("#74dd86", "#1e8e3e", add),
    "keyboard": ("#9aa8b6", "#46566a", keyboard),
    "mouse": ("#9aa8b6", "#46566a", mouse),
    "usb": ("#62b8ff", "#1565c0", usb),
    "services": ("#8fb3d9", "#37587a", services),
    "emoji": ("#ffd75a", "#e08700", emoji),
    "switch": ("#74dd86", "#1e8e3e", switch),
    "lock": ("#62b8ff", "#1565c0", lock),
    "unlock": ("#74dd86", "#1e8e3e", unlock),
    "file_transfer": ("#4fd6b0", "#0f8a5f", file_transfer),
    "cloud_storage": ("#5fd0ff", "#0277bd", cloud_storage),
    "remote_control": ("#8c6bff", "#4527a0", remote_control),
    "driver": ("#8fb3d9", "#37587a", driver),
    "graphics_card": ("#ff7ab4", "#c2185b", graphics_card),
    "sound": ("#ff9e6b", "#e64a19", sound),
    "bluetooth": ("#62b8ff", "#1565c0", bluetooth),
    "printer": ("#9aa8b6", "#46566a", printer),
    "storage": ("#7c8b9a", "#37474f", storage),
    "processor": ("#5ee6d0", "#00695c", processor),
    "firmware": ("#a77bff", "#4d22b5", firmware),
    "monitor": ("#5fd0ff", "#0277bd", monitor),
    "battery": ("#74dd86", "#1e8e3e", battery),
    "fingerprint": ("#ffb547", "#d9600e", fingerprint),
    "windows_update": ("#62b8ff", "#1565c0", windows_update),
    "security_update": ("#ffd75a", "#e08700", security_update),
    "feature_update": ("#8c6bff", "#311b92", feature_update),
    "antivirus": ("#ff7a6b", "#c62828", antivirus),
}


# Kind -> (top colour, bottom colour, symbol). The same kinds as mdm_core::store_icons::KINDS.
CATEGORIES = {
    "apps": ("#6aaeff", "#1c5ccc", apps),
    "office": ("#ffb547", "#d9600e", office),
    "development": ("#a77bff", "#4d22b5", development),
    "graphics": ("#ff7ab4", "#c2185b", graphics),
    "media": ("#ff7a6b", "#c62828", media),
    "internet": ("#5fd0ff", "#0277bd", internet),
    "communication": ("#74dd86", "#24873a", communication),
    "security": ("#ffd75a", "#e08700", security),
    "utilities": ("#a9bcc6", "#4b5f6b", utilities),
    "education": ("#3fd8e8", "#00838f", education),
    "games": ("#c56ce0", "#6a1b9a", games),
    "science": ("#8c6bff", "#311b92", science),
    "ai": ("#5ee6d0", "#00695c", ai),
    "business": ("#b2dc6e", "#4f8a22", business),
    "health": ("#ff7a8a", "#c2185b", health),
    "travel": ("#5fd0ff", "#0277bd", travel),
    "shopping": ("#ffb547", "#d9600e", shopping),
    "weather": ("#7cc4ff", "#1c5ccc", weather),
    "sports": ("#9ccc65", "#33691e", sports),
    "books": ("#c58c5c", "#6d3f1a", books),
}


# The App Store's icon sets (owner, 5 Dec 2026), chosen per group in mdm.agent_ui@1
# `store_icons`; mdm_core::store_icons::SETS lists the same names.
SETS = ("ios", "ios_classic", "windows7", "metro", "windows11", "material",
        "gnome", "kde", "xfce", "cinnamon", "mate", "win31", "comic", "wacky", "blocks", "cubie")


def squircle_mask(box, k=0.225):
    """An iOS-like rounded square: a superellipse-ish outline as a smooth polygon."""
    x0, y0, x1, y1 = box
    cx, cy, a, b = (x0 + x1) / 2, (y0 + y1) / 2, (x1 - x0) / 2, (y1 - y0) / 2
    n = 4.6 if k else 50
    pts = []
    for i in range(720):
        t = 2 * math.pi * i / 720
        c, s_ = math.cos(t), math.sin(t)
        pts.append((cx + a * math.copysign(abs(c) ** (2 / n), c), cy + b * math.copysign(abs(s_) ** (2 / n), s_)))
    m = Image.new("L", (M, M), 0)
    ImageDraw.Draw(m).polygon(pts, fill=255)
    return m


def flat_tile(colour, sym, rounded):
    """iOS (rounded, a gentle top-to-bottom gradient) and Metro (square, one flat colour) tiles:
    the background filled, the symbol white and flat."""
    top, bottom = colour
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    if rounded:
        box = (round(M * 0.04), round(M * 0.04), M - round(M * 0.04), M - round(M * 0.04))
        mask = squircle_mask(box)
        fill = vgrad(box[2] - box[0], box[3] - box[1], mix(top, (255, 255, 255), 0.12), mix(top, bottom, 0.8))
    else:
        box = (round(M * 0.06), round(M * 0.06), M - round(M * 0.06), M - round(M * 0.06))
        mask = Image.new("L", (M, M), 0)
        ImageDraw.Draw(mask).rectangle(box, fill=255)
        c = mix(top, bottom, 0.55)
        fill = Image.new("RGBA", (box[2] - box[0], box[3] - box[1]), c + (255,))
    body = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    body.paste(fill, box[:2])
    body.putalpha(mask)
    pad = (box[2] - box[0]) * (0.2 if rounded else 0.24)
    g = Glyph((box[0] + pad, box[1] + pad, box[2] - pad, box[3] - pad), mix(top, bottom, 0.6))
    sym(g)
    return Image.alpha_composite(Image.alpha_composite(out, body), g.img)


# The Windows 7 set's colours (owner, 5 Dec 2026: several colours per icon and several kinds of
# gradient): kind -> part -> (gradient, top colour, bottom colour); "detail" is the colour of the
# remaining details (white when left out). Gradients: linear (top to bottom), diagonal, radial
# (lit from the upper left), split (Aero glass: a light upper half over a deeper lower half) and
# metal (light, dark and light bands).
WIN7 = {
    "mydm": {"case": ("metal", "#f4f6f8", "#8c99a6"), "screen": ("radial", "#8fd3ff", "#1450b8"),
             "stand": ("metal", "#dfe4e9", "#7b8794"), "phone": ("linear", "#5a6573", "#1c232c"),
             "pscreen": ("radial", "#8fd3ff", "#1450b8"), "detail": "#e8eef5"},
    "apps": {"sq0": ("split", "#6aaeff", "#1c5ccc"), "sq1": ("split", "#74dd86", "#24873a"),
             "sq2": ("split", "#ffb547", "#d9600e"), "sq3": ("split", "#ff7a6b", "#c62828")},
    "office": {"paper": ("linear", "#ffffff", "#d3dbe5"), "fold": ("diagonal", "#ffffff", "#a9b6c4"),
               "lines": ("linear", "#5ea2ff", "#1c5ccc")},
    "development": {"brackets": ("linear", "#b896ff", "#4d22b5"), "slash": ("split", "#ffc061", "#d9600e")},
    "graphics": {"board": ("radial", "#fff1cf", "#c79a55"), "detail": "#ffffff"},
    "media": {"ring": ("metal", "#f5f6f8", "#8e98a3"), "play": ("radial", "#ff8a7a", "#c62828")},
    "internet": {"globe": ("radial", "#8fdcff", "#0b5fb3"), "grid": ("linear", "#a5e88f", "#2e8b3e")},
    "communication": {"bubble": ("linear", "#ffffff", "#c6dcf5"), "dot0": ("radial", "#7cc4ff", "#1c5ccc"),
                      "dot1": ("radial", "#8ce59a", "#24873a"), "dot2": ("radial", "#ffc061", "#d9600e")},
    "security": {"shield": ("split", "#ffe27a", "#e09100"), "check": ("linear", "#8ce59a", "#1e8e3e")},
    "utilities": {"gear": ("metal", "#eef2f5", "#6d7b86"), "hub": ("radial", "#7cc4ff", "#1c5ccc")},
    "education": {"cap": ("split", "#6c7fa6", "#1f2a44"), "tassel": ("linear", "#ffe27a", "#e08700")},
    "games": {"pad": ("metal", "#f7f8fa", "#9aa6b2"), "dpad": ("linear", "#5a6573", "#26303a"),
              "btn_a": ("radial", "#ff8a7a", "#c62828"), "btn_b": ("radial", "#7cc4ff", "#1c5ccc")},
    "science": {"orbit": ("linear", "#7cc4ff", "#1c5ccc"), "nucleus": ("radial", "#ff8a7a", "#c62828")},
    "ai": {"pins": ("metal", "#f2d58a", "#a8792a"), "chip": ("split", "#5a6573", "#1c232c"),
           "spark": ("radial", "#8ff5e2", "#00897b")},
    "business": {"base": ("metal", "#e6ebef", "#6d7b86"), "bar0": ("split", "#6aaeff", "#1c5ccc"),
                 "bar1": ("split", "#74dd86", "#24873a"), "bar2": ("split", "#ffb547", "#d9600e")},
    "store": {"handle": ("metal", "#e6ebef", "#6d7b86"), "bag": ("split", "#ffb547", "#d9600e")},
    "compliant": {"shield": ("split", "#8ce59a", "#1e8e3e")},
    "noncompliant": {"shield": ("split", "#ff8a7a", "#c62828")},
    "warning": {"sign": ("split", "#ffe27a", "#e08700"), "detail": "#3d2c00"},
    "error": {"disc": ("radial", "#ff8a8a", "#c62828")},
    "info": {"disc": ("radial", "#8fd3ff", "#1450b8")},
    "notification": {"bell": ("split", "#ffe27a", "#e09100"), "clapper": ("metal", "#f2f4f6", "#7b8794")},
    "message": {"bubble_a": ("linear", "#ffffff", "#c6dcf5"), "bubble_b": ("split", "#8ce59a", "#1e8e3e"),
                "detail": "#ffffff"},
    "mail": {"envelope": ("linear", "#ffffff", "#cfd9e5"), "flap": ("linear", "#5ea2ff", "#1c5ccc")},
    "user": {"person": ("split", "#8fd3ff", "#1450b8")},
    "admin": {"person": ("split", "#8fd3ff", "#1450b8"), "badge": ("split", "#ffe27a", "#e09100"),
              "badge_check": ("linear", "#8ce59a", "#1e8e3e")},
    "health": {"heart": ("radial", "#ff8a9a", "#c2185b")},
    "travel": {"plane": ("metal", "#f4f6f8", "#7b8794")},
    "shopping": {"cart": ("metal", "#e6ebef", "#5a6573"), "wheels": ("radial", "#5a6573", "#1c232c")},
    "weather": {"sun": ("radial", "#fff3a0", "#f0a000"), "cloud": ("linear", "#ffffff", "#c6d4e3")},
    "sports": {"ball": ("radial", "#ffc061", "#d9600e"), "detail": "#5a2a00"},
    "books": {"pages": ("linear", "#ffffff", "#e3d6bf"), "spine": ("metal", "#c58c5c", "#6d3f1a"),
              "detail": "#a08a6a"},
    "install": {"arrow": ("split", "#8ce59a", "#1e8e3e"), "tray": ("metal", "#e6ebef", "#6d7b86")},
    "uninstall": {"box": ("linear", "#f2d8a8", "#b98b4a"), "badge": ("radial", "#ff8a7a", "#c62828"),
                  "badge_mark": ("linear", "#ffffff", "#f2f2f2"), "detail": "#8a6a3a"},
    "delete": {"lid": ("metal", "#eef2f5", "#6d7b86"), "bin": ("metal", "#dfe4e9", "#5a6573"),
               "detail": "#4b5f6b"},
    "permission": {"shackle": ("metal", "#eef2f5", "#6d7b86"), "body": ("split", "#ffe27a", "#e09100"),
                   "detail": "#5a3c00"},
    "request": {"plane": ("linear", "#ffffff", "#c6dcf5"), "fold": ("linear", "#a9c6e8", "#5a86c0")},
    "elevate": {"shield": ("split", "#ffe27a", "#e09100"), "arrow": ("split", "#8fd3ff", "#1450b8")},
    "update": {"arrows": ("split", "#8ce59a", "#1e8e3e")},
    "music": {"notes": ("split", "#ff8ac0", "#c2185b")},
    "share": {"arrow": ("split", "#8fd3ff", "#1450b8"), "box": ("metal", "#e6ebef", "#6d7b86")},
    "microphone": {"capsule": ("metal", "#eef2f5", "#5a6573"), "stand": ("metal", "#dfe4e9", "#5a6573"),
                   "detail": "#3b4450"},
    "clipboard": {"board": ("linear", "#d9b98a", "#8a6232"), "clip": ("metal", "#eef2f5", "#6d7b86"),
                  "clip_hole": ("linear", "#8a6232", "#5a3c18"), "detail": "#ffffff"},
    "text": {"letter": ("split", "#8fb3e8", "#2f5aa8"), "lines": ("metal", "#dfe4e9", "#6d7b86")},
    "add": {"disc": ("radial", "#8ce59a", "#1e8e3e")},
    "keyboard": {"body": ("metal", "#f4f6f8", "#8c99a6"), "space": ("linear", "#5a6573", "#26303a"),
                 "detail": "#3b4450"},
    "mouse": {"body": ("metal", "#f4f6f8", "#8c99a6"), "wheel": ("radial", "#8fd3ff", "#1450b8"),
              "detail": "#5a6573"},
    "usb": {"trident": ("split", "#8fd3ff", "#1450b8")},
    "services": {"gear_a": ("metal", "#eef2f5", "#6d7b86"), "hub_a": ("radial", "#8fd3ff", "#1450b8"),
                 "gear_b": ("metal", "#ffe8a3", "#c99a2e"), "hub_b": ("radial", "#8ce59a", "#1e8e3e")},
    "emoji": {"face": ("radial", "#fff3a0", "#f0a000"), "detail": "#6b3a00"},
    "switch": {"track": ("split", "#8ce59a", "#1e8e3e"), "knob": ("radial", "#ffffff", "#c6d4e3")},
    "lock": {"shackle": ("metal", "#eef2f5", "#6d7b86"), "body": ("split", "#8fd3ff", "#1450b8"),
             "detail": "#0b2a5c"},
    "unlock": {"shackle": ("metal", "#eef2f5", "#6d7b86"), "body": ("split", "#8ce59a", "#1e8e3e"),
               "detail": "#0b4a1e"},
    "settings": {"tracks": ("metal", "#e6ebef", "#6d7b86"), "knob0": ("radial", "#8fd3ff", "#1450b8"),
                 "knob1": ("radial", "#8ce59a", "#1e8e3e"), "knob2": ("radial", "#ffc061", "#d9600e"),
                 "detail": "#ffffff"},
    "camera": {"body": ("metal", "#6b7684", "#1c232c"), "lens": ("radial", "#9aa6b2", "#2c3540"),
               "glass": ("radial", "#8fd3ff", "#0b3f8f"), "detail": "#ffd75a"},
    "payment": {"card": ("split", "#6fd6aa", "#0f8a5f"), "stripe": ("linear", "#3b4450", "#1c232c"),
                "chip": ("metal", "#ffe8a3", "#c99a2e"), "detail": "#ffffff"},
    "phone": {"lid": ("metal", "#6b7684", "#1c232c"), "screen": ("radial", "#8fd3ff", "#1450b8"),
              "hinge": ("metal", "#dfe4e9", "#5a6573"), "base": ("metal", "#6b7684", "#1c232c"),
              "detail": "#e6ebef"},
    "password": {"key": ("metal", "#ffe8a3", "#c99a2e"), "detail": "#ffffff"},
    "calendar": {"page": ("linear", "#ffffff", "#d8dee6"), "header": ("split", "#ff8a7a", "#c62828"),
                 "rings": ("metal", "#eef2f5", "#6d7b86"), "today": ("radial", "#ff8a7a", "#c62828"),
                 "detail": "#9aa6b2"},
    "maps": {"panel0": ("linear", "#c8f0c0", "#62b35a"), "panel1": ("linear", "#bfe6ff", "#5aa9e6"),
             "panel2": ("linear", "#f5e6bf", "#cfa760"), "pin": ("radial", "#ff8a7a", "#c62828")},
    "news": {"back": ("linear", "#e3e8ee", "#a9b6c4"), "paper": ("linear", "#ffffff", "#d8dee6"),
             "headline": ("linear", "#5a6573", "#26303a"), "picture": ("radial", "#8fd3ff", "#1450b8"),
             "detail": "#7b8794"},
    "photo": {"frame": ("linear", "#bfe6ff", "#4f9de0"), "mountain": ("split", "#8ce59a", "#1e8e3e"),
              "sun": ("radial", "#fff3a0", "#f0a000")},
    "support": {"band": ("metal", "#eef2f5", "#6d7b86"), "cups": ("split", "#5fe0ee", "#00838f"),
                "mic": ("metal", "#dfe4e9", "#5a6573")},
    "contacts": {"tabs": ("radial", "#8fd3ff", "#1450b8"), "book": ("split", "#ffc061", "#d9600e"),
                 "person": ("radial", "#ffffff", "#c6d4e3")},
    "calculator": {"body": ("metal", "#6b7684", "#1c232c"), "screen": ("radial", "#e6f7d6", "#7fb069"),
                   "equals": ("radial", "#ffc061", "#d9600e"), "detail": "#e6ebef"},
    "notes": {"note": ("split", "#fff09a", "#e0b400"), "fold": ("diagonal", "#fff8c8", "#c9a000"),
              "detail": "#a07800"},
    "iot": {"waves": ("linear", "#5fe0ee", "#00838f"), "pins": ("metal", "#ffe8a3", "#c99a2e"),
            "chip": ("metal", "#5a6573", "#1c232c"), "core": ("radial", "#7cf0ff", "#00838f")},
    "network": {"links": ("metal", "#e6ebef", "#6d7b86"), "node0": ("radial", "#8fd3ff", "#1450b8"),
                "node1": ("radial", "#8ce59a", "#1e8e3e"), "node2": ("radial", "#ffc061", "#d9600e")},
    "files": {"back": ("linear", "#f5c242", "#b87d00"), "front": ("split", "#ffe68a", "#f0a000")},
    "file_transfer": {"folder": ("split", "#ffe68a", "#f0a000"), "arrows": ("split", "#6fb7ff", "#1450b8")},
    "cloud_storage": {"cloud": ("split", "#ffffff", "#8fc3f0"), "folder": ("split", "#ffd75a", "#e08700")},
    "remote_control": {"stand": ("metal", "#dfe4e9", "#7b8794"), "frame": ("split", "#6fb7ff", "#1450b8"),
                       "pointer": ("linear", "#ffffff", "#d3dbe5")},
    "driver": {"pins": ("metal", "#ffe8a3", "#c99a2e"), "card": ("split", "#6fd6aa", "#0f8a5f"),
               "cog": ("metal", "#f4f6f8", "#8c99a6")},
    "graphics_card": {"bracket": ("metal", "#eef2f5", "#6d7b86"), "connector": ("metal", "#ffe8a3", "#c99a2e"),
                      "board": ("split", "#6fd6aa", "#0f8a5f"), "fan": ("radial", "#5a6573", "#1c232c")},
    "sound": {"speaker": ("metal", "#eef2f5", "#5a6573"), "waves": ("split", "#8fd3ff", "#1450b8")},
    "bluetooth": {"device": ("metal", "#6b7684", "#1c232c"), "button": ("radial", "#8fd3ff", "#1450b8"),
                  "waves": ("split", "#8fd3ff", "#1450b8")},
    "printer": {"paper": ("linear", "#ffffff", "#d3dbe5"), "body": ("metal", "#dfe4e9", "#6d7b86"),
                "lamp": ("radial", "#8ce59a", "#1e8e3e"), "slot": ("linear", "#3b4450", "#1c232c"),
                "sheet": ("linear", "#ffffff", "#d3dbe5"), "detail": "#1c5ccc"},
    "storage": {"case": ("metal", "#aab4be", "#4f5c68"), "platter": ("radial", "#ffffff", "#dfe5eb"),
                "arm": ("linear", "#5a6573", "#26303a"), "detail": "#1e8e3e"},
    "processor": {"pins": ("metal", "#ffe8a3", "#c99a2e"), "chip": ("metal", "#5a6573", "#1c232c"),
                  "core": ("metal", "#f4f6f8", "#8c99a6")},
    "firmware": {"pins": ("metal", "#ffe8a3", "#c99a2e"), "chip": ("metal", "#5a6573", "#1c232c"),
                 "arrow": ("split", "#8ce59a", "#1e8e3e")},
    "monitor": {"stand": ("metal", "#dfe4e9", "#7b8794"), "frame": ("metal", "#6b7684", "#1c232c"),
                "screen": ("radial", "#8fd3ff", "#1450b8")},
    "battery": {"cap": ("metal", "#dfe4e9", "#6d7b86"), "case": ("metal", "#6b7684", "#1c232c"),
                "charge": ("split", "#8ce59a", "#1e8e3e")},
    "fingerprint": {"ridges": ("split", "#8fd3ff", "#1450b8")},
    "windows_update": {"window": ("linear", "#ffffff", "#c6dcf5"), "bar": ("split", "#8fd3ff", "#1450b8"),
                       "arrow": ("split", "#8ce59a", "#1e8e3e")},
    "security_update": {"shield": ("split", "#ffe27a", "#e09100"), "arrow": ("split", "#8ce59a", "#1e8e3e")},
    "feature_update": {"window": ("linear", "#ffffff", "#dcd2f7"), "bar": ("split", "#b896ff", "#4d22b5"),
                       "star": ("radial", "#fff3a0", "#f0a000")},
    "antivirus": {"shield": ("split", "#8fd3ff", "#1450b8"), "bug": ("radial", "#ff8a7a", "#c62828")},
}


def stops_v(w, h, stops):
    """A vertical gradient through (position 0..1, colour) stops."""
    col = Image.new("RGBA", (1, h))
    px = col.load()
    for y in range(h):
        t = y / max(1, h - 1)
        for (p0, c0), (p1, c1) in zip(stops, stops[1:]):
            if p0 <= t <= p1:
                px[0, y] = mix(c0, c1, (t - p0) / max(1e-6, p1 - p0)) + (255,)
                break
    return col.resize((w, h))


def gradient_fill(kind, top, bottom, box):
    """A fill of `kind` covering `box`, as an M x M layer."""
    x0, y0, x1, y1 = box
    w, h = max(1, x1 - x0), max(1, y1 - y0)
    light = mix(top, (255, 255, 255), 0.35)
    if kind == "split":
        img = stops_v(w, h, [(0, light), (0.48, top), (0.481, mix(top, bottom, 0.55)), (1, bottom)])
    elif kind == "metal":
        img = stops_v(w, h, [(0, top), (0.3, mix(top, bottom, 0.35)), (0.5, bottom),
                             (0.62, mix(top, bottom, 0.5)), (1, top)])
    elif kind == "diagonal":
        v = Image.linear_gradient("L").resize((w, h))
        hz = Image.linear_gradient("L").rotate(90).resize((w, h))
        m = ImageChops.add(v.point(lambda a: a / 2), hz.point(lambda a: a / 2))
        img = Image.composite(Image.new("RGBA", (w, h), bottom + (255,)),
                              Image.new("RGBA", (w, h), top + (255,)), m)
    elif kind == "radial":
        big = Image.radial_gradient("L").resize((round(w * 1.7), round(h * 1.7)))
        m = big.crop((round(w * 0.55), round(h * 0.5), round(w * 0.55) + w, round(h * 0.5) + h))
        img = Image.composite(Image.new("RGBA", (w, h), bottom + (255,)),
                              Image.new("RGBA", (w, h), light + (255,)), m)
    else:
        img = vgrad(w, h, top, bottom)
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    out.paste(img, (x0, y0))
    return out


def shape_only(colour, sym, glossy, kind=None):
    """Windows 7 (glossy) and Windows 11 (Fluent) icons: no tile; the symbol's own shape filled
    with a gradient, a darker rim and a soft shadow. Windows 7 paints each part of the symbol in
    its own colours and kind of gradient (WIN7) and adds a glass gloss on the upper half;
    Windows 11 fills the whole shape with one soft gradient."""
    top, bottom = colour
    palette = WIN7.get(kind, {}) if glossy else {}
    m = M * 0.08
    detail = hexrgb(palette["detail"]) if "detail" in palette else None
    g = Glyph((m, m, M - m, M - m), bottom, details_white=True, multicolour=glossy,
              detail_colour=detail)
    sym(g)
    shape_a = g.shape.getchannel("A")
    bbox = shape_a.getbbox() or (0, 0, M, M)
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    # Soft shadow of the whole symbol.
    union = g.img.getchannel("A")
    sh = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    sh.putalpha(union.point(lambda a: a * (0.42 if glossy else 0.25)))
    sh = ImageChops.offset(sh, 0, round(M * (0.022 if glossy else 0.012)))
    out = Image.alpha_composite(out, sh.filter(ImageFilter.GaussianBlur(M * (0.02 if glossy else 0.014))))
    if glossy:
        # Each part: a darker rim, then its own gradient.
        for name, layer in g.parts.items():
            a = layer.getchannel("A")
            pb = a.getbbox()
            if not pb:
                continue
            grad, t, b = palette.get(name, ("split", top, bottom))
            t, b = hexrgb(t), hexrgb(b)
            rim = Image.new("RGBA", (M, M), mix(b, (0, 0, 0), 0.45) + (255,))
            rim.putalpha(a.filter(ImageFilter.MaxFilter(11)).point(lambda v: v * 0.95))
            out = Image.alpha_composite(out, rim)
            fill = gradient_fill(grad, t, b, pb)
            fill.putalpha(ImageChops.multiply(fill.getchannel("A"), a))
            out = Image.alpha_composite(out, fill)
    else:
        c_top, c_bottom, rim = mix(top, (255, 255, 255), 0.1), mix(top, bottom, 0.75), mix(bottom, (0, 0, 0), 0.2)
        grow = shape_a.filter(ImageFilter.MaxFilter(9))
        rim_l = Image.new("RGBA", (M, M), rim + (255,))
        rim_l.putalpha(grow.point(lambda a: a * 0.6))
        out = Image.alpha_composite(out, rim_l)
        fill = Image.new("RGBA", (M, M), (0, 0, 0, 0))
        fill.paste(vgrad(bbox[2] - bbox[0], bbox[3] - bbox[1], c_top, c_bottom), bbox[:2])
        fill.putalpha(shape_a)
        out = Image.alpha_composite(out, fill)
    out = Image.alpha_composite(out, g.detail)
    if glossy:
        h = bbox[3] - bbox[1]
        gm = Image.new("L", (M, M), 0)
        ImageDraw.Draw(gm).ellipse([bbox[0] - (bbox[2] - bbox[0]) * 0.3, bbox[1] - h * 0.7,
                                    bbox[2] + (bbox[2] - bbox[0]) * 0.3, bbox[1] + h * 0.48], fill=255)
        fade = Image.new("L", (M, M), 0)
        fade.paste(Image.linear_gradient("L").resize((M, h)).point(lambda v: 165 - v * 0.66), (0, bbox[1]))
        gloss = Image.new("RGBA", (M, M), (255, 255, 255, 0))
        gloss.putalpha(ImageChops.multiply(ImageChops.multiply(gm, fade), union))
        out = Image.alpha_composite(out, gloss)
    return out


def material_icon(colour, sym):
    """Material (Android 12 and later, themed icons): a circle in a light tonal colour, the
    symbol flat in a deep tone of the same colour, details knocked out in the container colour,
    and a faint level-1 shadow. No gradient, gloss or rim."""
    top, bottom = colour
    container = mix(mix(top, bottom, 0.4), (255, 255, 255), 0.78)
    ink = mix(bottom, (0, 0, 0), 0.22)
    m = round(M * 0.06)
    box = (m, m, M - m, M - m)
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    sh = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    ImageDraw.Draw(sh).ellipse([box[0], box[1] + M * 0.012, box[2], box[3] + M * 0.012], fill=(0, 0, 0, 70))
    out = Image.alpha_composite(out, sh.filter(ImageFilter.GaussianBlur(M * 0.012)))
    disc = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    ImageDraw.Draw(disc).ellipse(box, fill=container + (255,))
    out = Image.alpha_composite(out, disc)
    pad = (box[2] - box[0]) * 0.25
    g = Glyph((box[0] + pad, box[1] + pad, box[2] - pad, box[3] - pad), container)
    sym(g)
    shape = Image.new("RGBA", (M, M), ink + (255,))
    shape.putalpha(g.shape.getchannel("A"))
    out = Image.alpha_composite(out, shape)
    return Image.alpha_composite(out, g.detail)


# Linux desktop sets (owner, 5 Dec 2026): each follows its desktop's own icon theme.
def _face(box, radius, fill_img):
    mask = Image.new("L", (M, M), 0)
    ImageDraw.Draw(mask).rounded_rectangle(box, radius=radius, fill=255)
    body = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    body.paste(fill_img, box[:2])
    body.putalpha(mask)
    return body, mask


def _symbol(sym, box, pad, accent):
    g = Glyph((box[0] + pad, box[1] + pad, box[2] - pad, box[3] - pad), accent)
    sym(g)
    return g


def adwaita_icon(colour, sym):
    """GNOME (Adwaita): a rounded tile on a darker plinth that gives it depth, a gentle gradient
    on the face, the symbol white."""
    top, bottom = colour
    box = (round(M * 0.1), round(M * 0.09), round(M * 0.9), round(M * 0.83))
    r = round(M * 0.11)
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    sh = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    ImageDraw.Draw(sh).rounded_rectangle((box[0], box[1] + M * 0.08, box[2], box[3] + M * 0.08), r,
                                         fill=(0, 0, 0, 60))
    out = Image.alpha_composite(out, sh.filter(ImageFilter.GaussianBlur(M * 0.015)))
    plinth = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    ImageDraw.Draw(plinth).rounded_rectangle((box[0], box[1] + M * 0.06, box[2], box[3] + M * 0.06), r,
                                             fill=mix(bottom, (0, 0, 0), 0.3) + (255,))
    out = Image.alpha_composite(out, plinth)
    face, _ = _face(box, r, vgrad(box[2] - box[0], box[3] - box[1],
                                  mix(top, (255, 255, 255), 0.08), mix(top, bottom, 0.6)))
    out = Image.alpha_composite(out, face)
    return Image.alpha_composite(out, _symbol(sym, box, (box[2] - box[0]) * 0.22, mix(top, bottom, 0.6)).img)


def breeze_icon(colour, sym):
    """KDE Plasma (Breeze): a flat square with slightly rounded corners, one flat colour, a white
    symbol casting a long shadow towards the lower right."""
    top, bottom = colour
    c = mix(top, bottom, 0.45)
    box = (round(M * 0.08), round(M * 0.08), round(M * 0.92), round(M * 0.92))
    face, mask = _face(box, round(M * 0.05), Image.new("RGBA", (box[2] - box[0], box[3] - box[1]), c + (255,)))
    g = _symbol(sym, box, (box[2] - box[0]) * 0.22, mix(top, bottom, 0.6))
    a = g.img.getchannel("A")
    small = a.resize((M // 4, M // 4), Image.BILINEAR)
    longsh = Image.new("L", small.size, 0)
    for i in range(1, 64):
        longsh = ImageChops.lighter(longsh, ImageChops.offset(small, i, i))
    longsh = ImageChops.multiply(longsh.resize((M, M), Image.BILINEAR), mask).point(lambda v: v * 0.22)
    shade = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    shade.putalpha(longsh)
    out = Image.alpha_composite(face, shade)
    return Image.alpha_composite(out, g.img)


def tango_icon(colour, sym):
    """Xfce (Tango-style elementary-xfce): no tile; the symbol's shape with a vertical gradient,
    a dark outline in its own hue, a thin light inner edge and a small drop shadow."""
    top, bottom = colour
    m = M * 0.08
    g = Glyph((m, m, M - m, M - m), bottom, details_white=True)
    sym(g)
    shape = g.shape.getchannel("A")
    bbox = shape.getbbox() or (0, 0, M, M)
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    grow = shape.filter(ImageFilter.MaxFilter(13))
    sh = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    sh.putalpha(grow.point(lambda v: v * 0.35))
    out = Image.alpha_composite(out, ImageChops.offset(sh, 0, round(M * 0.018)).filter(ImageFilter.GaussianBlur(M * 0.01)))
    outline = Image.new("RGBA", (M, M), mix(bottom, (0, 0, 0), 0.4) + (255,))
    outline.putalpha(grow)
    out = Image.alpha_composite(out, outline)
    fill = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    fill.paste(stops_v(bbox[2] - bbox[0], bbox[3] - bbox[1],
                       [(0, mix(top, (255, 255, 255), 0.45)), (0.45, top), (1, bottom)]), bbox[:2])
    fill.putalpha(shape)
    out = Image.alpha_composite(out, fill)
    inner = shape.filter(ImageFilter.MinFilter(9))
    edge = ImageChops.subtract(inner, inner.filter(ImageFilter.MinFilter(7)))
    hl = Image.new("RGBA", (M, M), (255, 255, 255, 0))
    hl.putalpha(edge.point(lambda v: v * 0.45))
    out = Image.alpha_composite(out, hl)
    return Image.alpha_composite(out, g.detail)


def mint_icon(colour, sym):
    """Cinnamon (Mint-Y): a flat rounded square with a lighter diagonal fold over its upper left
    half, the white symbol with a soft shadow under it."""
    top, bottom = colour
    c = mix(top, bottom, 0.5)
    box = (round(M * 0.07), round(M * 0.07), round(M * 0.93), round(M * 0.93))
    face, mask = _face(box, round(M * 0.14), Image.new("RGBA", (box[2] - box[0], box[3] - box[1]), c + (255,)))
    fold = Image.new("L", (M, M), 0)
    ImageDraw.Draw(fold).polygon([(0, 0), (M, 0), (0, M)], fill=255)
    light = Image.new("RGBA", (M, M), (255, 255, 255, 0))
    light.putalpha(ImageChops.multiply(fold, mask).point(lambda v: v * 0.12))
    out = Image.alpha_composite(face, light)
    g = _symbol(sym, box, (box[2] - box[0]) * 0.22, mix(top, bottom, 0.65))
    sh = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    sh.putalpha(g.img.getchannel("A").point(lambda v: v * 0.3))
    sh = ImageChops.offset(sh, 0, round(M * 0.014)).filter(ImageFilter.GaussianBlur(M * 0.008))
    out = Image.alpha_composite(out, sh)
    return Image.alpha_composite(out, g.img)


def menta_icon(colour, sym):
    """MATE (Menta): a rounded tile with a vertical gradient, a dark outline and a light inner
    border, as the classic GNOME 2 icons; the symbol white."""
    top, bottom = colour
    box = (round(M * 0.08), round(M * 0.08), round(M * 0.92), round(M * 0.92))
    r = round(M * 0.13)
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    ImageDraw.Draw(out).rounded_rectangle(box, r, fill=mix(bottom, (0, 0, 0), 0.35) + (255,))
    w = round(M * 0.012)
    inner_box = (box[0] + w, box[1] + w, box[2] - w, box[3] - w)
    face, mask = _face(inner_box, r - w, stops_v(inner_box[2] - inner_box[0], inner_box[3] - inner_box[1],
                                                 [(0, mix(top, (255, 255, 255), 0.3)), (0.5, top), (1, bottom)]))
    out = Image.alpha_composite(out, face)
    ring = ImageChops.subtract(mask, mask.filter(ImageFilter.MinFilter(9)))
    hl = Image.new("RGBA", (M, M), (255, 255, 255, 0))
    hl.putalpha(ring.point(lambda v: v * 0.4))
    out = Image.alpha_composite(out, hl)
    return Image.alpha_composite(out, _symbol(sym, box, (box[2] - box[0]) * 0.22, mix(top, bottom, 0.6)).img)


# Windows 3.1 (owner, 5 Dec 2026): Program Manager's 32 x 32 pixel icons in the 16 VGA colours.
VGA16 = [(0, 0, 0), (128, 0, 0), (0, 128, 0), (128, 128, 0), (0, 0, 128), (128, 0, 128),
         (0, 128, 128), (192, 192, 192), (128, 128, 128), (255, 0, 0), (0, 255, 0), (255, 255, 0),
         (0, 0, 255), (255, 0, 255), (0, 255, 255), (255, 255, 255)]


def _vga(c):
    """The VGA colour nearest to `c` after pushing it to full saturation, so a mid blue becomes
    VGA blue rather than grey."""
    hi, lo = max(c), min(c)
    if hi - lo > 40:
        c = tuple(round((v - lo) * 255 / (hi - lo)) if hi > lo else v for v in c)
        c = tuple(round(v * (0.55 + 0.45 * hi / 255)) for v in c)
    return min(VGA16, key=lambda v: sum((v[i] - c[i]) ** 2 for i in range(3)))


def win31_icon(colour, sym, kind=None):
    """Windows 3.1: the multi-colour drawing with each part in one flat VGA colour, shrunk to
    32 x 32 pixels, every pixel snapped to the 16 VGA colours, a hard one-pixel black outline,
    no soft edges or shadow, then enlarged pixel by pixel."""
    m = M * 0.08
    detail = WIN7.get(kind, {}).get("detail")
    g = Glyph((m, m, M - m, M - m), colour[1], details_white=True, multicolour=True,
              detail_colour=hexrgb(detail) if detail else None)
    sym(g)
    palette = WIN7.get(kind, {})
    top, bottom = colour
    art = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    for name, layer in g.parts.items():
        a = layer.getchannel("A")
        pb = a.getbbox()
        if not pb:
            continue
        _, t, b = palette.get(name, ("linear", top, bottom))
        t, b = hexrgb(t) if isinstance(t, str) else t, hexrgb(b) if isinstance(b, str) else b
        fill = Image.new("RGBA", (M, M), _vga(mix(t, b, 0.6)) + (255,))
        fill.putalpha(a)
        art = Image.alpha_composite(art, fill)
    if not g.parts:
        art = Image.new("RGBA", (M, M), _vga(mix(top, bottom, 0.6)) + (255,))
        art.putalpha(g.shape.getchannel("A"))
    art = Image.alpha_composite(art, g.detail)
    small = art.resize((32, 32), Image.BOX)
    px = small.load()
    out = Image.new("RGBA", (32, 32), (0, 0, 0, 0))
    o = out.load()
    solid = [[px[x, y][3] >= 120 for x in range(32)] for y in range(32)]
    for y in range(32):
        for x in range(32):
            if solid[y][x]:
                r, gg, b, _ = px[x, y]
                c = min(VGA16, key=lambda v: (v[0] - r) ** 2 + (v[1] - gg) ** 2 + (v[2] - b) ** 2)
                o[x, y] = c + (255,)
            elif any(0 <= x + dx < 32 and 0 <= y + dy < 32 and solid[y + dy][x + dx]
                     for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1))):
                o[x, y] = (0, 0, 0, 255)
    return out.resize((M, M), Image.NEAREST)


# Comic (owner, 5 Dec 2026: a Comic Sans style set): hand-drawn marker icons.
def _wobble(img, amp, seed):
    """Warp `img` gently, as a hand would: a mesh of 16 x 16 cells whose corners move by up to
    `amp` pixels along smooth waves."""
    n = 16
    step = M / n

    def shift(x, y):
        return (amp * math.sin(y / M * 7.0 + seed) + amp * 0.5 * math.sin(x / M * 11.0 + seed * 2),
                amp * math.cos(x / M * 6.0 + seed * 1.7) + amp * 0.5 * math.sin(y / M * 9.0 + seed))

    mesh = []
    for j in range(n):
        for i in range(n):
            x0, y0, x1, y1 = i * step, j * step, (i + 1) * step, (j + 1) * step
            quad = []
            for x, y in ((x0, y0), (x0, y1), (x1, y1), (x1, y0)):
                dx, dy = shift(x, y)
                quad += [x + dx, y + dy]
            mesh.append(((round(x0), round(y0), round(x1), round(y1)), quad))
    return img.transform((M, M), Image.MESH, mesh, Image.BICUBIC)


def comic_icon(colour, sym, kind=None):
    """Comic: a thick dark marker outline that wobbles like a hand drew it, bright flat colour
    printed a little off the line (down and right, as a cheap comic print), a halftone dot
    shadow, and white details."""
    top, bottom = colour
    ink = mix(bottom, (0, 0, 0), 0.72)
    fill_c = mix(mix(top, bottom, 0.3), (255, 255, 255), 0.08)
    m = M * 0.11
    g = Glyph((m, m, M - m, M - m), bottom, details_white=True)
    sym(g)
    seed = sum(map(ord, kind or "x")) % 7
    shape = _wobble(g.shape.getchannel("A"), M * 0.006, seed)
    detail = _wobble(g.detail, M * 0.006, seed)
    line = shape.filter(ImageFilter.MaxFilter(25))
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    # Halftone dots in the shadow, down and right.
    dots = Image.new("L", (M, M), 0)
    dd = ImageDraw.Draw(dots)
    for y in range(0, M, 22):
        for x in range((y // 22) % 2 * 11, M, 22):
            dd.ellipse([x - 5, y - 5, x + 5, y + 5], fill=255)
    shadow = ImageChops.multiply(ImageChops.offset(line, round(M * 0.035), round(M * 0.035)), dots)
    sl = Image.new("RGBA", (M, M), ink + (0,))
    sl.putalpha(shadow.point(lambda v: v * 0.55))
    out = Image.alpha_composite(out, sl)
    outline = Image.new("RGBA", (M, M), ink + (255,))
    outline.putalpha(line)
    out = Image.alpha_composite(out, outline)
    # The colour, printed slightly off the line, and a light stroke along its upper edge.
    off = ImageChops.offset(shape, round(M * 0.012), round(M * 0.014))
    fill = Image.new("RGBA", (M, M), fill_c + (255,))
    fill.putalpha(ImageChops.multiply(off, shape.filter(ImageFilter.MaxFilter(13))))
    out = Image.alpha_composite(out, fill)
    shine = ImageChops.subtract(off, ImageChops.offset(off, 0, round(M * 0.03)))
    sh = Image.new("RGBA", (M, M), (255, 255, 255, 0))
    sh.putalpha(ImageChops.multiply(shine, shape).point(lambda v: v * 0.45))
    out = Image.alpha_composite(out, sh)
    return Image.alpha_composite(out, detail)


# Wacky (owner, 5 Dec 2026): stick figures acting out each icon and poking fun at it.
INK = (34, 34, 34)
POSES = {
    "kick": {"delete", "uninstall", "error", "noncompliant", "warning", "games", "sports", "antivirus"},
    "push": {"install", "add", "update", "request", "share", "elevate", "travel", "shopping",
             "files", "network", "services", "driver", "firmware", "file_transfer", "windows_update",
             "security_update", "feature_update"},
    "lift": {"store", "apps", "media", "music", "emoji", "photo", "camera", "graphics", "books",
             "education", "science", "ai", "business", "payment", "compliant", "weather", "sound",
             "monitor", "graphics_card", "battery", "cloud_storage"},
    "hug": {"lock", "unlock", "password", "permission", "security", "health", "contacts", "user",
            "admin", "phone", "message", "mail", "communication", "support"},
}


def _pose(kind):
    for pose, kinds in POSES.items():
        if kind in kinds:
            return pose
    return "point"


def wacky_icon(colour, sym, kind=None):
    """Wacky: the icon's symbol, drawn as in the comic set but smaller, with a stylised human
    acting it out and poking fun at it: kicking what goes away (delete, error), pushing what moves
    (install, update), lifting what it is proud of (the store, media), hugging what it keeps
    (lock, password), or pointing and laughing at the rest. The figure is a solid pictogram
    person (tapered torso, thick rounded limbs bent at elbows and knees, round hands, small shoes,
    a solid head with a white cheeky face) with a soft shadow, and a gentle wobble over the
    whole."""
    pose = _pose(kind or "")
    u = M / 32
    art = comic_icon(colour, sym, kind)
    bb = art.getchannel("A").getbbox() or (0, 0, M, M)
    art = art.crop(bb)
    box, tilt = {
        "lift": ((7, 0.5, 25, 15.5), 0),
        "push": ((13.5, 7, 31, 24.5), 0),
        "kick": ((15, 3.5, 31, 19.5), -14),
        "hug": ((9.5, 4, 27.5, 22), 0),
        "point": ((14, 2.5, 31, 19.5), 6),
    }[pose]
    w, h = round((box[2] - box[0]) * u), round((box[3] - box[1]) * u)
    k = min(w / art.width, h / art.height)
    art = art.resize((max(1, round(art.width * k)), max(1, round(art.height * k))), Image.LANCZOS)
    if tilt:
        art = art.rotate(tilt, resample=Image.BICUBIC, expand=True)
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    cx, cy = (box[0] + box[2]) / 2 * u, (box[1] + box[3]) / 2 * u
    sym_layer = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    sym_layer.alpha_composite(art, (round(cx - art.width / 2), round(cy - art.height / 2)))

    # The figure: a stylised human (owner, 5 Dec 2026: an improved stickman), joint by joint.
    # Each pose: head, neck, hip, then arms and legs as (shoulder or hip, elbow or knee, hand or
    # foot); arms listed under "front" go over the symbol (hugging).
    poses = {
        "lift": {"head": (16, 17.6), "neck": (16, 20.4), "hip": (16, 26),
                 "arms": [((16, 21.4), (12.8, 19), (11.4, 15.4)), ((16, 21.4), (19.2, 19), (20.6, 15.4))],
                 "legs": [((16, 26), (14.4, 28.6), (13.4, 31.2)), ((16, 26), (17.6, 28.6), (18.6, 31.2))],
                 "face": "grin"},
        "push": {"head": (9.8, 10.4), "neck": (9.2, 13.4), "hip": (6.6, 21.4),
                 "arms": [((8.9, 14.6), (11.6, 15.6), (14.2, 14.4)), ((8.6, 15.6), (11.2, 18.2), (14.2, 19.2))],
                 "legs": [((6.6, 21.4), (4.4, 25.8), (2.4, 30.8)), ((6.6, 21.4), (8.6, 26), (9.6, 30.8))],
                 "face": "strain"},
        "kick": {"head": (5.6, 8.6), "neck": (5.9, 11.6), "hip": (7, 20),
                 "arms": [((6.1, 12.8), (3.4, 13.8), (1.6, 10.6)), ((6.1, 12.8), (8.8, 12.4), (10.4, 9.4))],
                 "legs": [((7, 20), (6.4, 25.4), (5.2, 30.8)), ((7, 20), (11.2, 21.6), (15.4, 18.8))],
                 "face": "tongue"},
        "hug": {"head": (5.2, 8.8), "neck": (5.4, 11.8), "hip": (5.8, 21.4),
                "front": [((5.7, 13), (12, 12.4), (20.4, 12.6)), ((5.7, 14.2), (12, 17.8), (19.4, 18.8))],
                "legs": [((5.8, 21.4), (4.6, 26), (3.2, 30.8)), ((5.8, 21.4), (7.2, 26), (8.6, 30.8))],
                "face": "smile"},
        "point": {"head": (6, 12.7), "neck": (6, 15.6), "hip": (6, 23.8),
                  "arms": [((6, 16.6), (9.4, 15.2), (13.4, 12.8)), ((6, 16.8), (3.2, 19.4), (5.6, 21.6))],
                  "legs": [((6, 23.8), (4.8, 27.4), (3.6, 31)), ((6, 23.8), (7.2, 27.4), (8.6, 31))],
                  "face": "tongue"},
    }[pose]
    body_c = (49, 58, 86)
    shade = (36, 43, 66)

    def P(x, y):
        return (x * u, y * u)

    def limb(d, pts, w):
        """A thick, rounded limb in two parts, slimmer towards the hand or foot."""
        q = [P(*p) for p in pts]
        for (a, b), width in zip(zip(q, q[1:]), (w, w * 0.86)):
            d.line([a, b], fill=body_c + (255,), width=round(width * u))
        for (x, y), width in zip(q, (w, w, w * 0.86)):
            r = width * u / 2
            d.ellipse([x - r, y - r, x + r, y + r], fill=body_c + (255,))

    def hand(d, x, y):
        r = 1.05 * u
        d.ellipse([x * u - r, y * u - r, x * u + r, y * u + r], fill=body_c + (255,))

    def foot(d, x, y, forward):
        d.rounded_rectangle([*P(x - (0.6 if forward > 0 else 1.9), y - 0.75),
                             *P(x + (1.9 if forward > 0 else 0.6), y + 0.65)],
                            radius=0.6 * u, fill=shade + (255,))

    fig = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    d = ImageDraw.Draw(fig)
    for leg in poses["legs"]:
        limb(d, leg, 1.75)
        foot(d, *leg[2], 1 if leg[2][0] >= leg[0][0] else -1)
    for arm in poses.get("arms", []):
        limb(d, arm, 1.45)
        hand(d, *arm[2])
    # The torso: broad shoulders, a narrower waist, rounded.
    (nx, ny), (hx, hy) = poses["neck"], poses["hip"]
    dx, dy = hx - nx, hy - ny
    ln = math.hypot(dx, dy) or 1
    px_, py_ = -dy / ln, dx / ln
    torso = [(nx + px_ * 1.9, ny + py_ * 1.9), (hx + px_ * 1.25, hy + py_ * 1.25),
             (hx - px_ * 1.25, hy - py_ * 1.25), (nx - px_ * 1.9, ny - py_ * 1.9)]
    d.polygon([P(*t) for t in torso], fill=body_c + (255,))
    for (x, y), r in (((nx, ny), 1.9), ((hx, hy), 1.25)):
        d.ellipse([*P(x - r, y - r), *P(x + r, y + r)], fill=body_c + (255,))
    # The head: solid, with a white cheeky face.
    x, y = poses["head"]
    r = 2.55
    d.ellipse([*P(x - r, y - r), *P(x + r, y + r)], fill=body_c + (255,))
    white = (255, 255, 255, 255)
    for ex in (-0.9, 0.9):
        d.ellipse([*P(x + ex - 0.42, y - 0.95), *P(x + ex + 0.42, y - 0.05)], fill=white)
        d.ellipse([*P(x + ex - 0.16, y - 0.6), *P(x + ex + 0.2, y - 0.2)], fill=body_c + (255,))
    face = poses["face"]
    if face == "tongue":
        d.line([P(x - 1.1, y + 0.8), P(x + 1.1, y + 0.8)], fill=white, width=round(0.45 * u))
        d.ellipse([*P(x + 0.05, y + 0.75), *P(x + 1.1, y + 1.95)], fill=(236, 84, 112, 255))
    elif face == "grin":
        d.chord([*P(x - 1.4, y - 0.2), *P(x + 1.4, y + 1.9)], 0, 180, fill=white)
    elif face == "strain":
        d.ellipse([*P(x - 0.5, y + 0.6), *P(x + 0.5, y + 1.6)], fill=white)
    else:
        d.arc([*P(x - 1.3, y - 0.3), *P(x + 1.3, y + 1.6)], 20, 160, fill=white, width=round(0.45 * u))
    if pose == "point":
        # "Ha!" marks.
        for a, b in (((1.2, 6.5), (2.4, 8.3)), ((3.2, 5.6), (3.6, 7.8))):
            d.line([P(*a), P(*b)], fill=body_c + (255,), width=round(0.6 * u))
    # A soft shadow under the figure, then the figure and the symbol.
    sh = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    sh.putalpha(fig.getchannel("A").point(lambda v: v * 0.22))
    sh = ImageChops.offset(sh, round(0.25 * u), round(0.35 * u)).filter(ImageFilter.GaussianBlur(0.3 * u))
    out = Image.alpha_composite(out, sh)
    out = Image.alpha_composite(out, sym_layer)
    out = Image.alpha_composite(out, fig)
    if "front" in poses:
        arms = Image.new("RGBA", (M, M), (0, 0, 0, 0))
        da = ImageDraw.Draw(arms)
        for arm in poses["front"]:
            limb(da, arm, 1.45)
            hand(da, *arm[2])
        out = Image.alpha_composite(out, arms)
    return _wobble(out, M * 0.004, sum(map(ord, kind or "x")) % 5 + 1)


# Blocks (owner, 5 Dec 2026): every icon a small block, its symbol built from little cubes.
# Symbols whose thin parts fall between the little cubes: which of the 12 x 12 cubes they show.
VOXELS = {
    "file_transfer": (
        "............",
        "#####.......",
        "###########.",
        "##.####..##.",
        "#...###..##.",
        "##.####..##.",
        "##.####..##.",
        "##.###....#.",
        "##.####..##.",
        "###########.",
        "............",
        "............",
    ),
    "cloud_storage": (
        "............",
        "....####....",
        "...######...",
        "..########..",
        ".##...#####.",
        "###.....####",
        "###.....####",
        "###.....####",
        "############",
        ".##########.",
        "............",
        "............",
    ),
    "remote_control": (
        "############",
        "#.........##",
        "#..#......##",
        "#..##.....##",
        "#..###....##",
        "#..####...##",
        "#..##.....##",
        "#....#....##",
        "############",
        ".....##.....",
        "...######...",
        "............",
    ),
    "driver": (
        "............",
        ".##########.",
        ".##.#..#.##.",
        ".###....###.",
        ".#...##...#.",
        ".#...##...#.",
        ".###....###.",
        ".##.#..#.##.",
        ".##########.",
        "..#.#..#.#..",
        "..#.#..#.#..",
        "............",
    ),
    "graphics_card": (
        "............",
        "##..........",
        ".#..........",
        ".###########",
        ".##...#...##",
        ".##.#.#.#.##",
        ".##...#...##",
        ".###########",
        ".#.#####....",
        ".#..........",
        ".#..........",
        "............",
    ),
    "bluetooth": (
        "............",
        "..#..##..#..",
        ".#..####..#.",
        "#..#....#..#",
        "#.#.#..#.#.#",
        "#.#.####.#.#",
        "#.#.####.#.#",
        "#.#.####.#.#",
        "#..#.##.#..#",
        ".#..####..#.",
        "..#..##..#..",
        "............",
    ),
    "storage": (
        "..########..",
        "..##....##..",
        "..#......#..",
        "..#..##..#..",
        "..#..##..#..",
        "..#......#..",
        "..##....##..",
        "..######.#..",
        "..#####.##..",
        "..#..##..#..",
        "..########..",
        "............",
    ),
    "processor": (
        "...#.##.#...",
        "...#.##.#...",
        "..########..",
        "###......###",
        "..#.####.#..",
        "###.####.###",
        "###.####.###",
        "..#.####.#..",
        "###......###",
        "..########..",
        "...#.##.#...",
        "...#.##.#...",
    ),
    "firmware": (
        "...#.##.#...",
        "..########..",
        "..########..",
        "#####..#####",
        "..###..###..",
        "#####..#####",
        "###......###",
        "..##....##..",
        "#####..#####",
        "..########..",
        "..########..",
        "...#.##.#...",
    ),
    "monitor": (
        "............",
        "############",
        "#..........#",
        "#..........#",
        "#..........#",
        "#..........#",
        "#..........#",
        "############",
        ".....##.....",
        "...######...",
        "............",
        "............",
    ),
    "battery": (
        "............",
        "............",
        "###########.",
        "#.........#.",
        "#.##.##...##",
        "#.##.##...##",
        "#.##.##...##",
        "#.##.##...##",
        "#.........#.",
        "###########.",
        "............",
        "............",
    ),
    "windows_update": (
        "............",
        "############",
        "############",
        "#..........#",
        "#....##....#",
        "#....##....#",
        "#..######..#",
        "#...####...#",
        "#....##....#",
        "############",
        "............",
        "............",
    ),
    "security_update": (
        ".....##.....",
        ".##########.",
        ".####..####.",
        ".####..####.",
        ".####..####.",
        ".##......##.",
        ".###....###.",
        "..###..###..",
        "..########..",
        "...######...",
        ".....##.....",
        "............",
    ),
    "feature_update": (
        "............",
        "############",
        "############",
        "#....##....#",
        "#....##....#",
        "#.########.#",
        "#..######..#",
        "#..##..##..#",
        "#..........#",
        "############",
        "............",
        "............",
    ),
    "antivirus": (
        ".....##.....",
        ".##########.",
        ".#.##..##.#.",
        ".##.#..#.##.",
        ".###....###.",
        ".#........#.",
        ".###....###.",
        "..#......#..",
        "..###..###..",
        "...######...",
        ".....##.....",
        "............",
    ),
}


def blocks_icon(colour, sym, kind=None):
    """Blocks: a cube seen at a slant (front face square, the top face above it and the right face
    beside it, both receding up and to the right), the front in the kind's colour with a gentle
    gradient, the top lighter and the side darker, crisp light edges, and a soft shadow. The
    symbol on the front is made of 12 x 12 little raised cubes (voxels): each a white face with its
    own small top and side, so the symbol stands out of the block."""
    top, bottom = colour
    f0, f1, dep = M * 0.09, M * 0.77, M * 0.14
    y0 = M * 0.23
    y1 = y0 + (f1 - f0)
    front = mix(top, bottom, 0.4)
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    # Shadow on the ground, down and to the right.
    sh = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    ImageDraw.Draw(sh).polygon([(f0 + M * 0.03, y1 - M * 0.01), (f1 + M * 0.02, y1 - M * 0.01),
                                (f1 + dep + M * 0.04, y1 - dep + M * 0.02),
                                (f1 + dep + M * 0.04, y1 + M * 0.04), (f0 + M * 0.05, y1 + M * 0.06)],
                               fill=(0, 0, 0, 80))
    out = Image.alpha_composite(out, sh.filter(ImageFilter.GaussianBlur(M * 0.02)))
    d = ImageDraw.Draw(out)
    d.polygon([(f0, y0), (f1, y0), (f1 + dep, y0 - dep), (f0 + dep, y0 - dep)],
              fill=mix(mix(top, (255, 255, 255), 0.35), front, 0.35) + (255,))
    d.polygon([(f1, y0), (f1 + dep, y0 - dep), (f1 + dep, y1 - dep), (f1, y1)],
              fill=mix(bottom, (0, 0, 0), 0.22) + (255,))
    face = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    face.paste(vgrad(round(f1 - f0), round(y1 - y0), mix(top, front, 0.4), mix(front, bottom, 0.5)),
               (round(f0), round(y0)))
    m = Image.new("L", (M, M), 0)
    ImageDraw.Draw(m).rectangle([f0, y0, f1, y1], fill=255)
    face.putalpha(m)
    out = Image.alpha_composite(out, face)
    d = ImageDraw.Draw(out)
    edge = (255, 255, 255, 110)
    w = max(2, round(M * 0.006))
    d.line([(f0, y1), (f0, y0), (f1, y0), (f1 + dep, y0 - dep)], fill=edge, width=w)
    d.line([(f0, y0), (f0 + dep, y0 - dep), (f1 + dep, y0 - dep)], fill=(255, 255, 255, 70), width=w)
    # The symbol, as voxels.
    pad = (f1 - f0) * 0.14
    box = (f0 + pad, y0 + pad, f1 - pad, y1 - pad)
    g = Glyph(box, front)
    sym(g)
    n = 12
    crop = tuple(round(v) for v in box)
    # A cell is a cube where the shape covers it and no detail crosses it (details show as gaps).
    shape = g.shape.getchannel("A").crop(crop).resize((n, n), Image.BOX).load()
    detail = g.detail.getchannel("A").crop(crop).resize((n, n), Image.BOX).load()
    c = (box[2] - box[0]) / n
    gap, dv = c * 0.045, c * 0.2
    vd = ImageDraw.Draw(out)
    cells = [(i, j) for j in range(n) for i in range(n) if shape[i, j] >= 110 and detail[i, j] < 45]
    if kind in VOXELS:
        cells = [(i, j) for j in range(n) for i in range(n) if VOXELS[kind][j][i] == "#"]
    on = set(cells)
    # Back to front, so each cube's top and side are covered by the next one.
    for i, j in sorted(cells, key=lambda t: (-t[1], t[0])):
        x0, y0c = box[0] + i * c + gap, box[1] + j * c + gap
        x1, y1c = x0 + c - 2 * gap, y0c + c - 2 * gap
        if (i, j - 1) not in on:
            vd.polygon([(x0, y0c), (x1, y0c), (x1 + dv, y0c - dv), (x0 + dv, y0c - dv)], fill=(235, 241, 247, 255))
        if (i + 1, j) not in on:
            vd.polygon([(x1, y0c), (x1 + dv, y0c - dv), (x1 + dv, y1c - dv), (x1, y1c)], fill=(176, 188, 202, 255))
        vd.rectangle([x0, y0c, x1, y1c], fill=(255, 255, 255, 255))
    return out


# Cubie (owner, 5 Dec 2026: an original mascot of MyDM's own): a little cube buddy with big
# eyes, rosy cheeks and stubby arms and legs, holding or acting out each icon.
CUBIE_BODY = ("#ffc468", "#f08a24")


def cubie_icon(colour, sym, kind=None):
    """Cubie: MyDM's own mascot, a small orange cube with a lighter top and a darker side, a face
    on its front (big white eyes with dark pupils and a shine, pink cheeks, a mouth), stubby arms
    and legs in a deeper orange, and shoes. It lifts what it is proud of (the store, media; the
    wacky set's `POSES`), hugs what it keeps (lock, password), and holds out everything else with
    a face to match: cross when the icon takes something away (delete, error), straining when it
    moves things (install, update), cheeky with its tongue out otherwise. The symbol is drawn as in
    the comic set; a soft shadow under both."""
    u = M / 32
    pose = _pose(kind or "")
    mood = {"kick": "cross", "push": "strain", "point": "tongue", "lift": "happy", "hug": "happy"}[pose]
    pose = pose if pose in ("lift", "hug") else "hold"
    art = comic_icon(colour, sym, kind)
    art = art.crop(art.getchannel("A").getbbox() or (0, 0, M, M))
    geo = {
        "lift": {"sym": (8, 0.5, 24, 14.5), "body": (9.5, 17.5, 22.5, 28.2),
                 "arms": [((9.8, 22), (8.2, 18.4), (9.4, 14.6)), ((22.2, 22), (23.8, 18.4), (22.6, 14.6))],
                 "legs": [((12.6, 28), (12.2, 30.9)), ((19.4, 28), (19.8, 30.9))]},
        "hold": {"sym": (15, 5.5, 31, 21.5), "body": (2, 14.5, 15, 25.5),
                 "arms": [((14.6, 20.4), (16.8, 19.6), (18.2, 16.6)), ((2.6, 20.4), (1.0, 23.4))],
                 "legs": [((5, 25.3), (4.6, 30.9)), ((12, 25.3), (12.4, 30.9))]},
        "hug": {"sym": (11, 8, 29, 26), "body": (1.5, 12, 14.5, 23),
                "front": [((13.4, 15.6), (19.4, 15)), ((13.4, 19.2), (18.6, 21.4))],
                "legs": [((4.5, 22.8), (4.2, 30.9)), ((11.5, 22.8), (11.8, 30.9))]},
    }[pose]
    bx = geo["sym"]
    w, h = (bx[2] - bx[0]) * u, (bx[3] - bx[1]) * u
    k = min(w / art.width, h / art.height)
    art = art.resize((max(1, round(art.width * k)), max(1, round(art.height * k))), Image.LANCZOS)
    sym_layer = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    sym_layer.alpha_composite(art, (round((bx[0] + bx[2]) / 2 * u - art.width / 2),
                                    round((bx[1] + bx[3]) / 2 * u - art.height / 2)))
    top_c, bottom_c = hexrgb(CUBIE_BODY[0]), hexrgb(CUBIE_BODY[1])
    limb_c = mix(bottom_c, (120, 50, 0), 0.35)

    def P(x, y):
        return (x * u, y * u)

    def limbs(d, segs, width, end):
        for pts in segs:
            d.line([P(*q) for q in pts], fill=limb_c + (255,), width=round(width * u), joint="curve")
            for x, y in pts:
                r = width * u / 2
                d.ellipse([x * u - r, y * u - r, x * u + r, y * u + r], fill=limb_c + (255,))
            x, y = pts[-1]
            if end == "hand":
                r = 0.95 * u
                d.ellipse([x * u - r, y * u - r, x * u + r, y * u + r], fill=limb_c + (255,))
            else:
                d.rounded_rectangle([*P(x - 1.3, y - 0.7), *P(x + 1.5, y + 0.6)], radius=0.6 * u,
                                    fill=(60, 64, 80, 255))

    fig = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    d = ImageDraw.Draw(fig)
    limbs(d, geo["legs"], 1.5, "foot")
    limbs(d, geo.get("arms", []), 1.3, "hand")
    # The body: a cube, front face with a rounded outline, a lighter top and a darker side.
    x0, y0, x1, y1 = geo["body"]
    dep = 1.6
    d.polygon([P(x0 + 0.6, y0), P(x1, y0), P(x1 + dep, y0 - dep), P(x0 + dep + 0.6, y0 - dep)],
              fill=mix(top_c, (255, 255, 255), 0.3) + (255,))
    d.polygon([P(x1, y0), P(x1 + dep, y0 - dep), P(x1 + dep, y1 - dep - 0.6), P(x1, y1)],
              fill=mix(bottom_c, (0, 0, 0), 0.18) + (255,))
    front = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    front.paste(vgrad(round((x1 - x0) * u), round((y1 - y0) * u), top_c, bottom_c), (round(x0 * u), round(y0 * u)))
    fm = Image.new("L", (M, M), 0)
    ImageDraw.Draw(fm).rounded_rectangle([*P(x0, y0), *P(x1, y1)], radius=1.6 * u, fill=255)
    front.putalpha(fm)
    fig = Image.alpha_composite(fig, front)
    d = ImageDraw.Draw(fig)
    # The face.
    cx, cy = (x0 + x1) / 2, y0 + (y1 - y0) * 0.42
    for ex in (-2.3, 2.3):
        d.ellipse([*P(cx + ex - 1.55, cy - 1.75), *P(cx + ex + 1.55, cy + 1.75)], fill=(255, 255, 255, 255))
        px_ = 0.35 if pose == "hold" else 0
        d.ellipse([*P(cx + ex - 0.8 + px_, cy - 0.7), *P(cx + ex + 0.8 + px_, cy + 0.95)], fill=(40, 42, 58, 255))
        d.ellipse([*P(cx + ex - 0.35 + px_, cy - 0.55), *P(cx + ex + 0.05 + px_, cy - 0.15)], fill=(255, 255, 255, 255))
    if mood == "cross":
        for ex, s_ in ((-2.3, 1), (2.3, -1)):
            d.line([P(cx + ex - 1.5, cy - 2.4 - 0.6 * s_), P(cx + ex + 1.5, cy - 2.4 + 0.6 * s_)],
                   fill=(40, 42, 58, 255), width=round(0.5 * u))
    for ex in (-3.9, 3.9):
        d.ellipse([*P(cx + ex - 1.0, cy + 1.6), *P(cx + ex + 1.0, cy + 2.5)], fill=(255, 128, 150, 170))
    my = cy + 2.6
    ink = (70, 30, 20, 255)
    if mood == "happy":
        d.chord([*P(cx - 1.6, my - 1.0), *P(cx + 1.6, my + 1.5)], 0, 180, fill=ink)
        d.chord([*P(cx - 0.8, my + 0.4), *P(cx + 0.8, my + 1.3)], 0, 180, fill=(236, 96, 120, 255))
    elif mood == "strain":
        d.ellipse([*P(cx - 0.6, my - 0.3), *P(cx + 0.6, my + 1.0)], fill=ink)
    elif mood == "cross":
        d.arc([*P(cx - 1.4, my), *P(cx + 1.4, my + 1.8)], 200, 340, fill=ink, width=round(0.45 * u))
    else:
        d.line([P(cx - 1.2, my + 0.2), P(cx + 1.2, my + 0.2)], fill=ink, width=round(0.45 * u))
        d.ellipse([*P(cx - 0.1, my + 0.1), *P(cx + 1.1, my + 1.4)], fill=(236, 96, 120, 255))
    out = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    union = ImageChops.lighter(fig.getchannel("A"), sym_layer.getchannel("A"))
    sh = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    sh.putalpha(union.point(lambda v: v * 0.22))
    out = Image.alpha_composite(out, ImageChops.offset(sh, round(0.25 * u), round(0.4 * u)).filter(ImageFilter.GaussianBlur(0.35 * u)))
    out = Image.alpha_composite(out, sym_layer)
    out = Image.alpha_composite(out, fig)
    if "front" in geo:
        arms = Image.new("RGBA", (M, M), (0, 0, 0, 0))
        limbs(ImageDraw.Draw(arms), geo["front"], 1.3, "hand")
        out = Image.alpha_composite(out, arms)
    return out


LINUX_STYLES = {"gnome": adwaita_icon, "kde": breeze_icon, "xfce": tango_icon,
                "cinnamon": mint_icon, "mate": menta_icon}


def icon_in_set(style, colour, sym, kind=None):
    if style == "win31":
        return win31_icon(colour, sym, kind)
    if style == "comic":
        return comic_icon(colour, sym, kind)
    if style == "wacky":
        return wacky_icon(colour, sym, kind)
    if style == "blocks":
        return blocks_icon(colour, sym, kind)
    if style == "cubie":
        return cubie_icon(colour, sym, kind)
    if style in LINUX_STYLES:
        return LINUX_STYLES[style](colour, sym)
    if style == "material":
        return material_icon(colour, sym)
    if style == "ios":
        # Modern iOS: a flat squircle with a soft gradient and a flat white symbol.
        return flat_tile(colour, sym, rounded=True)
    if style == "ios_classic":
        # Classic iOS: the glossy rounded tile (gradient, glass gloss, glow, drop shadow).
        return tile(colour[0], colour[1], sym)
    if style == "metro":
        return flat_tile(colour, sym, rounded=False)
    return shape_only(colour, sym, glossy=(style == "windows7"), kind=kind)


def shield_badge(img, x0, y0, s):
    """A small glossy gold shield with a white check, drawn onto `img` at (x0, y0), `s` wide."""
    def check(g):
        g.line([(9, 16.5), (14, 21.5), (23.5, 10.5)], 3.6)
    b = tile("#ffd75a", "#f08c00", check, full_bleed=True)
    shape = [(0.04 + x * 0.92, 0.02 + y * 0.96) for x, y in shield_unit()]
    outer = Image.new("L", (M, M), 0)
    ImageDraw.Draw(outer).polygon([(x * M, y * M) for x, y in shape], fill=255)
    inner = Image.new("L", (M, M), 0)
    ImageDraw.Draw(inner).polygon([(M * (0.5 + (x - 0.5) * 0.84), M * (0.5 + (y - 0.5) * 0.84))
                                   for x, y in shape], fill=255)
    badge = Image.new("RGBA", (M, M), (255, 255, 255, 0))
    badge.putalpha(outer)
    face = b.copy()
    face.putalpha(inner)
    badge = Image.alpha_composite(badge, face)
    # A soft shadow under the badge.
    sh = Image.new("RGBA", (M, M), (0, 0, 0, 0))
    sh.putalpha(outer.point(lambda a: a * 0.5))
    sh = ImageChops.offset(sh, 0, round(M * 0.04)).filter(ImageFilter.GaussianBlur(M * 0.03))
    badge = Image.alpha_composite(sh, badge).resize((s, s), Image.LANCZOS)
    img.alpha_composite(badge, (x0, y0))


def save_rgb(img, path, n, fmt):
    img = img.resize((n, n), Image.LANCZOS)
    flat = Image.new("RGB", (n, n), (255, 255, 255))
    flat.paste(img, (0, 0), img)
    flat.save(path, format=fmt, **({"optimize": True} if fmt == "PNG" else {}))
    print("wrote", path, os.path.getsize(path), "bytes")


# Icon packages (owner, 5 Dec 2026: icons are bundled before distribution). One file per set:
#   b"MYDMICONS1\n", a 4-byte little-endian length, a JSON index
#   {"format": 1, "set": "<name>", "icons": {"<kind>": [offset, length], ...}}
#   and the pictures (PNG), offsets counted from the end of the index. Read by
#   mdm_core::icon_pack and Java IconPack; an admin's own package (mdm.agent_ui@1
#   `store_icon_pack`) has the same format.
PACK_MAGIC = b"MYDMICONS1\n"
PACK_MAX = 16 * 1024 * 1024


def write_pack(path, name, pictures):
    """`pictures`: {kind: png bytes}, written in name order so a package is reproducible."""
    import json
    import struct
    data, icons = b"", {}
    for kind in sorted(pictures):
        icons[kind] = [len(data), len(pictures[kind])]
        data += pictures[kind]
    index = json.dumps({"format": 1, "set": name, "icons": icons}, separators=(",", ":"),
                       sort_keys=True).encode()
    blob = PACK_MAGIC + struct.pack("<I", len(index)) + index + data
    if len(blob) > PACK_MAX:
        raise SystemExit(f"{path}: {len(blob)} bytes, more than {PACK_MAX}")
    with open(path, "wb") as f:
        f.write(blob)
    return len(blob)


def png_bytes(img, n=128):
    import io
    b = io.BytesIO()
    img.resize((n, n), Image.NEAREST if img.width == n else Image.LANCZOS).save(b, "PNG", optimize=True)
    return b.getvalue()


STYLE_NAMES = {
    "ios": "iOS", "ios_classic": "iOS classic", "windows7": "Windows 7", "metro": "Metro",
    "windows11": "Windows 11", "material": "Material", "gnome": "GNOME (Adwaita)",
    "kde": "KDE Plasma (Breeze)", "xfce": "Xfce (Tango)", "cinnamon": "Cinnamon (Mint-Y)",
    "mate": "MATE (Menta)", "win31": "Windows 3.1", "comic": "Comic", "wacky": "Wacky",
    "blocks": "Blocks", "cubie": "Cubie",
}


def overview_sheet(style, pictures, path):
    """Every icon of a set with its name under it, for docs/design/icon-styles.md."""
    from PIL import ImageFont
    font = ImageFont.load_default(size=13)
    title = ImageFont.load_default(size=20)
    cols, cell_w, cell_h, icon = 10, 104, 96, 56
    kinds = list(CATEGORIES) + list(EXTRA)
    rows = (len(kinds) + cols - 1) // cols
    sheet = Image.new("RGB", (cols * cell_w + 24, rows * cell_h + 64), (250, 250, 252))
    d = ImageDraw.Draw(sheet)
    d.text((14, 14), f"{STYLE_NAMES.get(style, style)}  ({style})", fill=(30, 30, 30), font=title)
    for i, kind in enumerate(kinds):
        x, y = 12 + (i % cols) * cell_w, 52 + (i // cols) * cell_h
        im = Image.open(__import__("io").BytesIO(pictures[kind])).convert("RGBA")
        im = im.resize((icon, icon), Image.NEAREST if style == "win31" else Image.LANCZOS)
        sheet.paste(im, (x + (cell_w - icon) // 2, y + 4), im)
        w = d.textlength(kind, font=font)
        d.text((x + (cell_w - w) / 2, y + icon + 10), kind, fill=(60, 60, 70), font=font)
    sheet.save(path, optimize=True)


def pack_folder(folder, out, name):
    """`make-icon.py pack <folder> <out.mdmicons> [name]`: an admin's own package from
    <kind>.png files (any of the kinds; others keep the set's pictures on the devices)."""
    known = set(CATEGORIES) | set(EXTRA)
    pictures = {}
    for f in sorted(os.listdir(folder)):
        kind, ext = os.path.splitext(f)
        if ext.lower() != ".png":
            continue
        if kind not in known:
            print("skipped", f, "(not an icon name)")
            continue
        img = Image.open(os.path.join(folder, f)).convert("RGBA")
        pictures[kind] = png_bytes(img, 128)
    if not pictures:
        raise SystemExit("no <kind>.png files in " + folder)
    n = write_pack(out, name, pictures)
    print("wrote", out, n, "bytes,", len(pictures), "icons")


# The small program icons, on whole pixels: monitor, neck, foot, phone (left, top, right, bottom),
# the frames of monitor and phone, then the phone's screen: its margin at the top and bottom, and
# its button (width, height, distance from the bottom).
SMALL = {
    16: ((0, 1, 10, 10), (4, 10, 6, 12), (2, 12, 8, 14), (11, 5, 16, 14), 1, 1, 1, 2, None),
    20: ((0, 1, 13, 13), (5, 13, 8, 15), (3, 15, 10, 17), (14, 6, 20, 17), 2, 1, 1, 2, (2, 1, 1.5)),
    24: ((0, 2, 15, 15), (6, 15, 9, 18), (3, 18, 12, 21), (16, 7, 24, 21), 2, 2, 2, 3, (2, 1, 2)),
    32: ((0, 2, 21, 20), (8, 20, 13, 24), (4, 24, 17, 28), (22, 8, 32, 28), 3, 2, 3, 5, (2, 2, 4)),
}


def small_mark(n):
    """The program icon at 16 to 32 pixels (owner, 25 Dec 2026: keep the colours, exaggerate them
    slightly): the large icon's monitor and phone with straight edges on whole pixels, a firmer
    outline, a deeper blue and a larger phone, so that both stand out on light and dark."""
    monitor, neck, foot, phone, frame, pframe, ptop, pbottom, button = SMALL[n]
    k = 16  # drawn this much larger, then averaged: smooth corners
    img = Image.new("RGBA", (n * k, n * k), (0, 0, 0, 0))
    screen = ("#cdeaff", "#4c9cf0", "#2a7ae0")

    def box(b, r, colours, inset=0.0):
        x0, y0, x1, y1 = (round(v * k) for v in (b[0] + inset, b[1] + inset, b[2] - inset, b[3] - inset))
        stops = [hexrgb(c) for c in colours]
        layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
        d = ImageDraw.Draw(layer)
        for y in range(y0, y1):
            f = (y - y0) / max(1, y1 - y0 - 1) * (len(stops) - 1)
            i = min(int(f), len(stops) - 2)
            d.line((x0, y, x1 - 1, y), fill=mix(stops[i], stops[i + 1], f - i))
        shape = Image.new("L", img.size, 0)
        ImageDraw.Draw(shape).rounded_rectangle((x0, y0, x1 - 1, y1 - 1), max(0, r - inset) * k, fill=255)
        layer.putalpha(shape)
        img.alpha_composite(layer)

    line = 0.45 * (1 if n <= 16 else 1.25 if n <= 24 else 1.7)
    r = n / 16 * 1.15

    def part(b, r, colours, edge="#4c5b6e"):
        box(b, r, (edge, edge))
        box(b, r, colours, line)

    if n > 16:
        part(neck, 0, ("#93a1b1", "#eef2f6"))
        part(monitor, r, ("#ffffff", "#c2ccd8"))
    else:
        box(neck, 0, ("#93a1b1", "#93a1b1"))
        box(monitor, r, ("#c3cdd8", "#98a6b6"))
    part(foot, r * 0.6, ("#eef2f6", "#93a1b1"))
    box(monitor, r * 1.3, screen, frame)
    if n > 16:  # The glass shine over the upper part of the screen.
        x0, y0, x1, y1 = (v * k for v in (monitor[0] + frame, monitor[1] + frame, monitor[2] - frame, monitor[3] - frame))
        shine = Image.new("RGBA", img.size, (255, 255, 255, 0))
        ImageDraw.Draw(shine).polygon(
            [(x0, y0), (x1, y0), (x1, y0 + (y1 - y0) * 0.35), (x0, y0 + (y1 - y0) * 0.62)], fill=(255, 255, 255, 60))
        img.alpha_composite(shine)
    box(phone, r, ("#6f7d8f", "#4a5666"))
    box(phone, r, ("#4a5666", "#1a212b"), line * 0.8)
    box((phone[0] + pframe, phone[1] + ptop, phone[2] - pframe, phone[3] - pbottom), 0.3, screen)
    if button:
        w, h, up = button
        middle = (phone[0] + phone[2]) // 2
        box((middle - w / 2, phone[3] - up, middle + w / 2, phone[3] - up + h), 0.5, ("#ffffff", "#dfe8f2"))
    return img.resize((n, n), Image.BOX)


# The icon for Windows 10 and 11 (owner, 25 Dec 2026: the glossy one looks out of place there): the
# same picture as filled shapes with soft gradients. `light` is for light mode, `dark` for dark mode
# and for the places that can't follow the mode. Colours from top to bottom.
FLAT_SIZES = [16, 20, 24, 30, 32, 36, 40, 42, 48, 60, 64, 72, 96, 128, 256]
FLAT = {
    "light": dict(stand=("#2e7fd6", "#0a3f94"), body=("#4a6485", "#1e2e45"), glass=("#9be4ff", "#45a6f7"),
                  button="#93a5bc"),
    "dark": dict(stand=("#b7c8db", "#8198b4"), body=("#d9e4ef", "#8fa6c1"), glass=("#2c9bf5", "#0a4fb8"),
                 button="#7c92ad"),
}
FLAT_SCREEN = ("#4fc3ff", "#1a86ea", "#0a4fb8")


def soft_gradient(size, stops, slant):
    """`stops` from the top (left) to the bottom (right); `slant` 0 = straight down."""
    small = Image.new("RGB", (64, 64))
    px = small.load()
    for y in range(64):
        for x in range(64):
            t = (y + slant * x) / (63 * (1 + slant)) * (len(stops) - 1)
            i = min(int(t), len(stops) - 2)
            px[x, y] = tuple(round(a + (b - a) * (t - i)) for a, b in zip(stops[i], stops[i + 1]))
    return small.resize(size, Image.BICUBIC)


def flat_mark(mode, n):
    """The flat MyDM icon at n pixels: drawn for each size, with its straight edges on whole pixels."""
    c = FLAT[mode]
    k = max(8, 1024 // n)
    side, u = n * k, n / 32
    img = Image.new("RGBA", (side, side), (0, 0, 0, 0))

    def q(v):
        return round(v * u)

    def mask(x0, y0, x1, y1, r):
        m = Image.new("L", (side, side), 0)
        ImageDraw.Draw(m).rounded_rectangle(
            [round(x0 * k), round(y0 * k), round(x1 * k) - 1, round(y1 * k) - 1], round(r * k), fill=255)
        return m

    def shape(x0, y0, x1, y1, r, stops, slant=0.0):
        w, h = round((x1 - x0) * k), round((y1 - y0) * k)
        fill = Image.new("RGB", (side, side))
        fill.paste(soft_gradient((w, h), [hexrgb(s) for s in stops], slant), (round(x0 * k), round(y0 * k)))
        fill = fill.convert("RGBA")
        fill.putalpha(mask(x0, y0, x1, y1, r))
        img.alpha_composite(fill)

    sx1, sy0, sy1 = q(27.5), q(2.5), q(23)
    middle = round(sx1 / 2)
    neck, foot, base, thick = max(1, q(2.4)), max(3, q(4.7)), q(28.5), max(1, q(2.1))
    shape(middle - neck, sy1 - 1, middle + neck, base - thick + 1, 0, (c["stand"][1], c["stand"][1]))
    shape(middle - foot, base - thick, middle + foot, base, min(thick / 2, 1.2 * u), c["stand"])
    corner = max(1.5, 2.6 * u)
    shape(0, sy0, sx1, sy1, corner, FLAT_SCREEN, 0.6)
    if n >= 32:  # One soft band of light on the screen, no gloss.
        band = Image.new("L", (side, side), 0)
        ImageDraw.Draw(band).polygon(
            [(0, sy0 * k), (sx1 * 0.62 * k, sy0 * k), (sx1 * 0.2 * k, sy1 * k), (0, sy1 * k)], fill=34)
        white = Image.new("RGBA", (side, side), WHITE)
        white.putalpha(ImageChops.multiply(band, mask(0, sy0, sx1, sy1, corner)))
        img.alpha_composite(white)
    # The phone, with a clear gap round it.
    width = max(5, q(11))
    x0, y0, x1, y1 = n - width, q(11), n, n - (1 if n >= 20 else 0)
    corner, gap = max(1.2, 2.4 * u), max(1, q(1.3))
    around = mask(x0 - gap, y0 - gap, n + gap, n + gap, corner + gap)
    img.putalpha(ImageChops.multiply(img.getchannel("A"), ImageChops.invert(around)))
    shape(x0, y0, x1, y1, corner, c["body"], 0.3)
    edge = max(1, q(1.35))
    below = edge if n < 32 else q(3.1)
    shape(x0 + edge, y0 + edge, x1 - edge, y1 - below, max(0.5, corner - edge), c["glass"], 0.6)
    if n >= 32:
        half, h, y = max(1, q(1.9)), max(0.5, 0.45 * u), y1 - below / 2
        shape((x0 + x1) / 2 - half, y - h, (x0 + x1) / 2 + half, y + h, h, (c["button"], c["button"]))
    return img.resize((n, n), Image.BOX)


def flat_icons():
    """mydm-light.ico and mydm-dark.ico."""
    for mode in FLAT:
        out = os.path.join(HERE, f"mydm-{mode}.ico")
        flat_mark(mode, 256).save(out, format="ICO", sizes=[(s, s) for s in FLAT_SIZES],
                                  append_images=[flat_mark(mode, s) for s in FLAT_SIZES[:-1]])
        print("wrote", out, os.path.getsize(out), "bytes")
        # The web store's logo: 28 pixels, drawn at twice that for sharp screens.
        flat_mark(mode, 56).save(os.path.join(HERE, f"mydm-{mode}-56.png"), optimize=True)


def flat_square(n, stops):
    """A square of n pixels in a soft diagonal gradient, no gloss: the ground of the flat pictures."""
    return soft_gradient((n, n), [hexrgb(s) for s in stops], 0.6).convert("RGBA")


def flat_tile_picture(n=192):
    """The work-account tile on Windows 10 and 11: the flat mark of dark mode on deep navy. The
    sign-in screen is dark in both of Windows' modes and doesn't say which one is on. Windows shows
    the same bitmap at 192 pixels and, in the list of accounts, at about 40, so the mark fills more
    of the square than the glossy one does."""
    img = flat_square(n, ("#22375c", "#14233f", "#0b1629"))
    size = round(n * 0.74)
    size -= (n - size) % 2
    img.alpha_composite(flat_mark("dark", size), ((n - size) // 2, (n - size) // 2))
    return img


def flat_account(admin, n):
    """An account picture on Windows 10 and 11: the same person as the glossy one, white on the
    screen's blue, and for administrators the shield with its check, all without gloss. Below 64
    pixels the shield is larger and its check thicker."""
    k = max(2, 1024 // n)
    side = n * k
    img = flat_square(side, FLAT_SCREEN)
    g = Glyph((0, 0, M, M), (0, 0, 0))
    g.circle(16, 12.2, 5.4, fill=WHITE)
    g.rrect(6.2, 20, 25.8, 44, 6, fill=WHITE)
    img.alpha_composite(g.img.resize((side, side), Image.LANCZOS))
    if admin:
        small = n < 64
        s = round(side * (0.56 if small else 0.44))
        x0, y0 = side - s - round(side * 0.03), side - s - round(side * 0.03)

        def shield(grow, stops):
            pts = [(x0 + s * (0.5 + (x - 0.5) * grow), y0 + s * (0.5 + (y - 0.5) * grow)) for x, y in shield_unit()]
            m = Image.new("L", (side, side), 0)
            ImageDraw.Draw(m).polygon(pts, fill=255)
            face = flat_square(side, stops)
            face.putalpha(m)
            img.alpha_composite(face)
        # A gap in the ground's blue keeps the shield apart from the white shoulder.
        shield(1.0, ("#1a78d8", "#1466c4", "#0a4fb8"))
        shield(0.82, ("#ffd75a", "#ffc02e", "#f59a00"))
        d = ImageDraw.Draw(img)
        w = round(s * (0.13 if small else 0.095))
        pts = [(x0 + s * x, y0 + s * y) for x, y in ((0.32, 0.50), (0.45, 0.63), (0.69, 0.36))]
        d.line(pts, fill=hexrgb("#5a3a00") + (255,), width=w, joint="curve")
        for x, y in (pts[0], pts[-1]):
            d.ellipse((x - w / 2, y - w / 2, x + w / 2, y + w / 2), fill=hexrgb("#5a3a00") + (255,))
    return img.resize((n, n), Image.BOX)


def flat_pictures():
    """mydm-tile-flat.bmp and mydm-account-flat-*.png, mydm-account-admin-flat-*.png."""
    save_rgb(flat_tile_picture(), os.path.join(HERE, "mydm-tile-flat.bmp"), 192, "BMP")
    for kind, admin in (("", False), ("-admin", True)):
        for n in (48, 192, 448):
            save_rgb(flat_account(admin, n), os.path.join(HERE, f"mydm-account{kind}-flat-{n}.png"), n, "PNG")


def program_icon():
    """mydm.ico and mydm-{48,128}.png: the mark's own shape, glossy, without a background box. It
    fills the picture from edge to edge (owner, 25 Dec 2026: bigger), since Windows shows it as
    small as 16 pixels. Sizes up to 32 are drawn by hand (small_mark), larger ones scaled."""
    mark = shape_only((hexrgb("#62a8ff"), hexrgb("#1a56c8")), mydm_mark_solid, glossy=True, kind="mydm")
    x0, y0, x1, y1 = mark.getchannel("A").point(lambda a: 255 if a > 200 else 0).getbbox()
    side = max(x1 - x0, y1 - y0)
    left, top = (x0 + x1 - side) // 2, (y0 + y1 - side) // 2
    mark = mark.crop((left, top, left + side, top + side))

    def at(n):
        return small_mark(n) if n in SMALL else mark.resize((n, n), Image.LANCZOS)

    out = os.path.join(HERE, "mydm.ico")
    at(256).save(out, format="ICO", sizes=[(s, s) for s in SIZES], append_images=[at(s) for s in SIZES[:-1]])
    print("wrote", out, os.path.getsize(out), "bytes")
    for n in (48, 128):
        at(n).save(os.path.join(HERE, f"mydm-{n}.png"), optimize=True)


def main():
    program_icon()
    flat_icons()
    flat_pictures()

    save_rgb(tile("#62a8ff", "#1a56c8", mydm_mark, full_bleed=True),
             os.path.join(HERE, "mydm-tile.bmp"), 192, "BMP")

    # Account pictures: a person, and for administrators a person with a gold shield (owner,
    # 5 Dec 2026), both different from the tile's device mark.
    plain = tile("#7cc4ff", "#2468d8", person, full_bleed=True)
    admin = plain.copy()
    shield_badge(admin, round(M * 0.53), round(M * 0.50), round(M * 0.46))
    for kind, img in (("", plain), ("-admin", admin)):
        for n in (48, 192, 448):
            save_rgb(img, os.path.join(HERE, f"mydm-account{kind}-{n}.png"), n, "PNG")

    packs = os.path.join(HERE, "icon-packs")
    sheets = os.path.join(HERE, "..", "..", "docs", "images", "icon-sets")
    os.makedirs(packs, exist_ok=True)
    os.makedirs(sheets, exist_ok=True)
    for style in SETS:
        pictures = {}
        for kind, (top, bottom, sym) in {**CATEGORIES, **EXTRA}.items():
            img = icon_in_set(style, (hexrgb(top), hexrgb(bottom)), sym, kind)
            pictures[kind] = png_bytes(img.resize((128, 128), Image.NEAREST) if style == "win31" else img)
        n = write_pack(os.path.join(packs, f"{style}.mdmicons"), style, pictures)
        overview_sheet(style, pictures, os.path.join(sheets, f"{style}.png"))
        print("wrote", style, n, "bytes")


if __name__ == "__main__":
    import sys
    if len(sys.argv) >= 4 and sys.argv[1] == "pack":
        pack_folder(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "custom")
    elif sys.argv[1:] == ["signin"]:
        flat_pictures()
    elif sys.argv[1:] == ["program"]:
        program_icon()
        flat_icons()
    else:
        main()
