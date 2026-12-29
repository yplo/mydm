# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Icons drawn new by MyDM after the app's own icon, for apps that have only a small one or none.

Same motif, shapes, colours and proportions as the original, drawn by hand as simple shapes: never an
enlarged or traced bitmap and never the maker's vector file. A square tile gets rounded corners. The marks stay their owners' trademarks
(THIRD-PARTY.md). `python schema/app-logos/redraw.py` writes them to icons/ and their hashes to the list.
Only for apps whose maker's rules don't forbid it (README.md "Rules"); the others show the icon of the
platform's set for their kind.
"""
import hashlib
import json
import math
import pathlib
import re


def at(k):
    return "".join(f' {n.rstrip("_").replace("_", "-")}="{v}"' for n, v in k.items())


def p(d, fill, **k):
    return f'<path d="{d}" fill="{fill}"{at(k)}/>'


def dashed(d, dashes):
    """A line of M, L, H and Q commands cut into its dashes: MyDM's SVG reader refuses `stroke-dasharray`."""
    lengths = [float(n) for n in dashes.split()]
    out = []
    for line in re.findall(r"M[^M]+", d):
        points = []
        for cmd, args in re.findall(r"([MLHQ])([^MLHQ]+)", line):
            v = [float(n) for n in args.split()]
            if cmd in "ML":
                points.append((v[0], v[1]))
            elif cmd == "H":
                points.append((v[0], points[-1][1]))
            for i in range(0, len(v) if cmd == "Q" else 0, 4):
                (x0, y0), (x1, y1, x2, y2) = points[-1], v[i:i + 4]
                for a in (n / 40 for n in range(1, 41)):
                    b = 1 - a
                    points.append((b * b * x0 + 2 * a * b * x1 + a * a * x2, b * b * y0 + 2 * a * b * y1 + a * a * y2))
        n, left, dash = 0, lengths[0], [points[0]]
        for (x0, y0), (x1, y1) in zip(points, points[1:]):
            long, gone = math.hypot(x1 - x0, y1 - y0), 0.0
            while long - gone > left:
                gone += left
                at_ = (x0 + (x1 - x0) * gone / long, y0 + (y1 - y0) * gone / long)
                if n % 2 == 0:
                    out.append(dash + [at_])
                n += 1
                left, dash = lengths[n % len(lengths)], [at_]
            left -= long - gone
            dash.append((x1, y1))
        if n % 2 == 0:
            out.append(dash)
    return "".join("M" + "L".join(f"{x:.1f} {y:.1f}" for x, y in o) for o in out)


def s(d, col, w, **k):
    """A line of one width."""
    k.setdefault("stroke_linecap", "round")
    k.setdefault("stroke_linejoin", "round")
    return f'<path d="{d}" fill="none" stroke="{col}" stroke-width="{w}"{at(k)}/>'


def r(x, y, w, h, fill, rx=0, **k):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}"' + (f' rx="{rx}"' if rx else "") + f' fill="{fill}"{at(k)}/>'


def c(x, y, rad, fill, **k):
    return f'<circle cx="{x}" cy="{y}" r="{rad}" fill="{fill}"{at(k)}/>'


def e(x, y, a, b, fill, **k):
    return f'<ellipse cx="{x}" cy="{y}" rx="{a}" ry="{b}" fill="{fill}"{at(k)}/>'


def stops(st):
    return "".join(f'<stop offset="{o}" stop-color="{v[:7]}"' + (f' stop-opacity="{int(v[7:], 16) / 255:.2g}"' if len(v) > 7 else "") + "/>" for o, v in st)


def lg(i, x1, y1, x2, y2, *st):
    """A linear gradient in the icon's own coordinates; use it as url(#i)."""
    return f'<linearGradient id="{i}" gradientUnits="userSpaceOnUse" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}">{stops(st)}</linearGradient>'


def rg(i, x, y, rad, *st):
    return f'<radialGradient id="{i}" gradientUnits="userSpaceOnUse" cx="{x}" cy="{y}" r="{rad}">{stops(st)}</radialGradient>'


A = {}
B, WH = "#000", "#fff"

A["7zip"] = "0 0 580 580", (
    r(25, 85, 531, 410, B) + r(60, 120, 461, 340, WH) + r(108, 170, 218, 240, B)
    + p("M157 204H292V244L246 292V374H192V284L232 242H157Z", WH) + p("M362 243H472V283L415 372H472V410H362V370L419 281H362Z", B))


A["advanced-ip-scanner"] = "0 0 128 128", (
    lg("a", 0, 0, 0, 128, (0, "#60c6f2"), (.84, "#005ca9"), (1, "#164194"))
    + r(20, 0, 108, 106, WH, 13) + r(0, 20, 108, 108, WH, 13)
    + p("M22.4 11Q22.4 0 33.4 0H117Q128 0 128 11V94.6Q128 105.6 117 105.6V22Q117 11 106 11Z", "url(#a)")
    + r(0, 22.4, 105.6, 105.6, "url(#a)", 11) + s("M74 96.5L103.6 126", WH, 15, stroke_linecap="butt") + c(52.8, 75.2, 28.9, "none", stroke=WH, stroke_width=11.5))

A["advanced-port-scanner"] = "0 0 310 310", (
    c(142, 143, 127, WH, stroke="#224595", stroke_width=30) + s("M243 243L294 294", "#224595", 30)
    + p("M71 85H217Q222 85 222 90V175Q222 180 217 180H188V197Q188 202 183 202H170V215Q170 220 165 220H123Q118 220 118 215V202H105Q100 202 100 197V180H71Q66 180 66 175V90Q66 85 71 85Z", "#224595")
    + "".join(r(78 + i * 15.3, 93, 9.5, 29, WH) for i in range(9)))


_threads = ("M50 168Q75 168 95 172", "M50 222Q75 224 95 228", "M50 277Q90 282 130 270", "M212 100Q300 75 400 88Q470 92 525 115", "M485 160Q505 165 525 172", "M485 218Q505 220 525 226")
_cut = "".join(s(d, "#f5ecca", 5, stroke_linecap="butt") for d in (
    "M90 118Q150 112 215 104", "M90 166Q200 150 320 148Q420 145 492 163", "M90 224Q200 208 320 206Q420 200 492 216", "M165 100V275", "M215 60V262", "M264 150V262", "M314 25V262", "M362 80V262", "M414 20V262"))
A["tightvnc"] = "0 0 580 580", (
    r(0, 0, 580, 580, "#3b382e", 64) + r(8, 8, 564, 564, "#f5ecca", 57)
    + "".join(s(d, "#8a4a3a", 5) for d in _threads)
    + p("M97 64L140 58V108L163 112V160H140V222H163V268Q105 276 97 225Z", "#6d1e14") + e(190, 77, 23, 25, "#6d1e14") + p("M168 116L212 108V262L168 268Z", "#6d1e14")
    + p("M218 258V160Q222 95 280 90H317V30L360 26V90Q412 96 412 150V258Z", "#6d1e14") + p("M218 268H312Q308 308 265 316L218 322Z", "#6d1e14")
    + p("M417 36L463 42V96L485 102V155H463V215H485V266Q425 262 417 215Z", "#6d1e14") + _cut
    + p("M30 335H130V350Q108 352 113 366L157 462L192 368Q198 352 178 350V335H228V350Q210 352 204 366L142 530Q133 548 125 530L54 366Q47 351 30 350Z", B)
    + p("M233 335H287L350 422V364Q350 350 333 350V336H386V350Q371 351 371 365V491H352L265 374V464Q265 477 283 478V491H232V478Q248 477 248 464V364Q248 351 233 350Z", B)
    + p("M513 336H528V392H515Q500 351 466 351Q431 353 431 411Q431 470 472 474Q500 474 518 448L530 456Q508 493 460 494Q386 490 386 412Q388 334 462 332Q488 333 502 343Z", B)
    + r(169, 508, 364, 33, "#005c00", 16.5))


A["peazip"] = "0 0 310 310", (
    p("M48.3 261.7A151 151 0 0 1 261.7 48.3Z", "#ffd55a") + p("M48.3 261.7A151 151 0 0 0 261.7 48.3Z", "#82b548")
    + p("M48.3 261.7Q45 65 261.7 48.3Q265 245 48.3 261.7Z", "#88a43c")
    + "".join(c(x, y, a, "#82b548") + c(x, y, b, "#ffd55a") for x, y, a, b in ((95, 213, 30, 11), (155, 155, 42, 23), (215, 97, 30, 11))))

A["cppcheck"] = "4 2 586 586", (
    p("M262 45V130H240Q225 58 170 56Q112 62 110 172Q115 280 185 282Q230 280 256 240L282 262Q245 312 172 312Q35 305 32 175Q35 40 162 28Q205 28 236 46L244 38H262Z", "#9d9dff", stroke=B, stroke_width=26, stroke_linejoin="round")
    + p("M262 45V130H240Q225 58 170 56Q112 62 110 172Q115 280 185 282Q230 280 256 240L282 262Q245 312 172 312Q35 305 32 175Q35 40 162 28Q205 28 236 46L244 38H262Z", "#9d9dff")
    + "".join(s(f"M{x} 130V220M{x - 45} 175H{x + 45}", B, 52, stroke_linecap="square") + s(f"M{x} 130V220M{x - 45} 175H{x + 45}", "#9d9dff", 28, stroke_linecap="square") for x in (362, 497))
    + p("M22 430L98 360L215 440L460 265L560 318L222 565Z", "#88aa00", stroke=B, stroke_width=20, stroke_linejoin="miter"))

A["mobaxterm"] = "0 0 580 580", (
    r(0, 0, 580, 437, "#d3d3d3") + r(24, 24, 534, 385, "#333") + s("M76 82L134 122L76 162", WH, 21, stroke_linecap="butt", stroke_linejoin="miter") + r(156, 158, 40, 21, WH)
    + p("M160 322L335 477V521L160 362Z", "#b80000") + p("M517 235V262L488 296L465 278Z", "#0057e0")
    + p("M335 477L397 527L395 576L335 521Z", "#4c8c00") + p("M397 527L570 375V421L395 576Z", "#73c300")
    + p("M160 322L285 230L332 274L285 320L395 430L335 477Z", "#ff5d5d") + p("M285 320L455 182L517 235L465 278L512 325L455 378L397 327L340 374Z", "#639eff")
    + p("M340 374L397 327L455 378L512 325L570 375L397 527L335 477L395 430Z", "#bfff00"))

A["nanazip"] = "0 0 580 580", (
    lg("a", 0, 0, 0, 508, (0, "#0095f3"), (1, "#0068d0"))
    + p("M113 0H467Q507 0 507 40V540Q507 580 467 580H113Q73 580 73 540V40Q73 0 113 0Z", "#002f63")
    + p("M73 200H507V503Q507 543 467 543H113Q73 543 73 503Z", "#004a94") + p("M113 0H467Q507 0 507 40V468Q507 508 467 508H113Q73 508 73 468V40Q73 0 113 0Z", "url(#a)")
    + "".join(p(f"M236 {y}H197Q181 {y} 181 {y + 16}V{y + 21}Q181 {y + 37} 197 {y + 37}H236Z", WH) if i % 2 == 0 else p(f"M235 {y}H274Q290 {y} 290 {y + 16}V{y + 21}Q290 {y + 37} 274 {y + 37}H235Z", WH) for i, y in ((i, -1 + i * 36.6) for i in range(6)))
    + r(181, 254, 109, 109, WH, 18) + s("M213 337V280L259 337V280", "#0a83df", 14, stroke_linejoin="miter", stroke_linecap="butt"))

A["gpg4win"] = "-80 0 580 580", (
    lg("a", 0, 0, 420, 0, (0, "#d9a400"), (.05, "#fff06a"), (.14, "#e8b400"), (.55, "#c88c00"), (.88, "#f5cf00"), (.95, "#fff46e"), (1, "#c99a00"))
    + lg("b", 30, 0, 390, 0, (0, "#8d8d8d"), (.06, "#e6e6e6"), (.17, "#8b8b8b"), (.5, "#d0d0d0"), (.86, "#777"), (.94, "#ededed"), (1, "#8d8d8d"))
    + s("M64 250V170Q68 32 208 32Q350 32 354 170V250", "url(#b)", 60, stroke_linecap="butt")
    + p("M0 242H420V570Q420 580 410 580H10Q0 580 0 570Z", "url(#a)") + r(0, 242, 420, 14, "#a87400")
    + s("M170 360Q152 345 130 345Q88 348 86 394Q90 438 132 438Q158 436 170 424V396H134", "#6b4200", 15)
    + s("M206 436V372H228Q250 374 250 392Q250 410 228 411H208", "#6b4200", 14) + s("M330 382Q318 370 302 370Q272 374 271 404Q274 436 304 437Q322 435 331 427V407H306", "#6b4200", 14))

A["librewolf"] = "0 0 580 580", (
    c(290, 290, 290, "#00acff") + c(290, 290, 214, "none", stroke=WH, stroke_width=35)
    + p("M118 405L134 409Q155 405 170 380Q180 355 203 328Q212 308 222 289Q199 266 197 253Q200 242 222 241Q250 240 270 226Q296 209 328 209Q355 193 408 150Q422 170 420 198L414 212Q424 201 440 208Q449 222 441 242Q412 258 392 302Q367 335 366 362Q368 398 360 412Q340 440 337 481L345 505Q205 540 118 405Z", WH)
    + p("M299 237Q305 225 327 221Q318 236 299 237Z", "#00acff"))

A["qemu"] = "0 0 310 310", (
    lg("a", 0, 5, 0, 170, (0, "#fff"), (.35, "#c9c9c9"), (1, "#11111100"))
    + c(155, 155, 154, "#111") + p("M228 270L244 308H302L275 243Z", "#111") + e(155, 92, 103, 86, "url(#a)")
    + p("M71 168Q66 140 71 112Q68 66 100 42L97 28L108 33L113 24L121 30L130 26L138 33Q168 30 194 53Q202 70 226 77Q251 86 251 97Q234 103 204 107Q165 112 144 135Q131 152 139 184Q146 224 166 290Q142 224 71 168Z", "#ff6600")
    + e(169, 62, 14, 9, B, transform="rotate(12 169 62)") + p("M150 76Q205 80 249 97Q205 91 150 76Z", B))

A["spacesniffer"] = "0 0 580 580", (
    lg("a", 120, 40, 430, 560, (0, "#fff07a"), (.45, "#ffd814"), (1, "#d9a800"))
    + p("M50 197Q150 196 196 184Q216 178 204 160Q162 120 170 76Q186 18 270 17Q358 19 368 76Q371 128 345 155Q334 172 356 178H510Q519 178 519 188V240Q515 276 488 268Q468 245 425 246Q363 255 361 325Q365 416 430 421Q466 421 500 390Q522 384 528 407V540Q526 552 514 552L322 559Q300 552 311 530Q337 500 330 450Q311 397 240 396Q146 399 142 460Q145 500 173 527Q181 556 158 560H66Q56 560 56 548Z", "url(#a)", stroke="#c99400", stroke_width=12, stroke_linejoin="round")
    + s("M72 535V217Q165 216 208 202", "#fff8bd", 12) + s("M193 90Q205 42 262 38", "#fff8bd", 14) + s("M382 198H498", "#fff8bd", 10) + s("M392 415Q440 460 505 416", "#fff3a0", 10) + s("M352 465Q352 505 336 535", "#fff3a0", 10))

A["terminals"] = "-4 -4 588 588", (
    rg("a", 330, 200, 370, (0, "#fff"), (.45, "#dcdcdc"), (1, "#6f6f6f"))
    + c(285, 278, 268, "url(#a)", stroke="#8b8b8b", stroke_width=6)
    + s("M12 160Q60 330 290 390Q490 432 574 318", "#2400ff", 21) + s("M68 100Q110 20 240 58Q440 150 512 320Q552 425 476 488", "#2400ff", 15)
    + s("M36 432Q110 500 260 436Q480 320 528 180Q540 115 510 86", "#2400ff", 17) + s("M462 52Q395 -25 285 72Q180 190 182 380Q195 565 325 566", "#2400ff", 15)
    + s("M190 48Q222 225 112 318Q62 362 8 350", "#2400ff", 15))

_dots = "".join(r(x + (7 if (y // 32) % 3 == 0 else 0), y, 10 if (y // 32) % 2 else 17, 13, "#5fae6c", 3, opacity=o) for x, o in ((104, .55), (488, .5)) for y in range(38, 545, 32))
A["hxd"] = "18 12 538 550", (
    lg("a", 0, 17, 0, 556, (0, "#777"), (.45, "#5c5c5c"), (.45, "#151515"), (.75, "#000"), (.8, "#0c0c0c"), (1, "#6a6a6a")) + lg("h", 0, 168, 0, 373, (0, "#a6d9ad"), (.5, "#74bf80"), (1, "#54ad66"))
    + lg("o", 0, 133, 0, 420, (0, "#f9cd94"), (.5, "#f3a848"), (1, "#f29d2b")) + lg("x", 190, 195, 320, 345, (0, "#777"), (.45, "#bbb"), (1, "#fff"))
    + r(23, 17, 528, 539, "url(#a)", 82) + _dots
    + p("M335 133H410Q538 140 540 277Q538 415 410 420H335Q305 420 305 390V163Q305 133 335 133Z", "url(#o)")
    + p("M347 176H405Q497 182 499 277Q497 372 405 377H347ZM380 206V347H400Q466 343 467 277Q466 210 400 206Z", "#161616", fill_rule="evenodd", stroke="#8d8d8d", stroke_width=5)
    + p("M48 168H84V250H164V168H200V373H164V285H84V373H48Z", "url(#h)")
    + p("M192 195H232L258 243L290 195H324L276 270L322 345H280L252 298L220 345H186L234 270Z", "url(#x)", stroke="#3a3a30", stroke_width=5))

_rays = "".join(p(f"M330 300L{x} {y}L{a} {b}Z", col, opacity=o) for x, y, a, b, col, o in (
    (60, 120, 60, 185, "#ff9be8", .55), (60, 215, 60, 265, "#ff6fd8", .6), (150, 60, 205, 60, "#ffd9f4", .45), (250, 60, 290, 60, "#fff", .4), (350, 60, 410, 60, "#ffe1ef", .45), (505, 75, 505, 130, "#ffd0ee", .45), (505, 190, 505, 240, "#ff70d6", .6)))
A["caffeine"] = "0 -30 590 590", (
    lg("f", 0, 20, 0, 470, (0, "#e9e9e9"), (.5, "#a9a9a9"), (1, "#c9c9c9")) + lg("s", 0, 58, 0, 428, (0, "#66567f"), (.45, "#a4549b"), (.7, "#7a2a86"), (.8, "#1d3a55"), (1, "#0b1020"))
    + rg("g", 325, 270, 190, (0, "#ffffff"), (.35, "#ffb5ecd0"), (1, "#ff8ae000")) + lg("c", 190, 0, 480, 0, (0, "#b9b9b9"), (.3, "#fff"), (.7, "#dedede"), (1, "#8f8f8f"))
    + lg("k", 0, 290, 0, 372, (0, "#1d0f02"), (.6, "#4a2d05"), (1, "#1d0f02"))
    + r(23, 18, 519, 452, "url(#f)", 14) + r(56, 54, 453, 377, "#2a2433", 3) + r(62, 60, 441, 365, "url(#s)") + _rays + p("M150 340Q180 110 325 108Q470 110 503 330L503 340Z", "url(#g)")
    + s("M470 325Q560 300 548 360Q535 410 455 415", "#8b8b8b", 25) + s("M470 325Q560 300 548 360Q535 410 455 415", "#ededed", 15)
    + p("M183 330Q188 500 333 505Q478 500 483 330Z", "url(#c)") + e(333, 328, 150, 63, "#f7f7f7", stroke="#a9a9a9", stroke_width=4) + e(333, 333, 131, 45, "url(#k)"))

A["nettime"] = "0 0 580 580", (
    c(365, 360, 203, "#0f0", stroke=B, stroke_width=24) + s("M365 408L470 306", B, 21)
    + c(228, 224, 212, "#ff0", stroke=B, stroke_width=24) + p("M143 170L170 143L228 205L327 122L342 138L225 254Z", B, stroke=B, stroke_width=6, stroke_linejoin="round"))

def office(top, bottom, under, fold, shade, glyph):
    """A LibreOffice document: cut corner, folded corner apart, a darker lower edge."""
    page = "M58 0H165L281 116V{0}Q281 {1} 252 {1}H58Q29 {1} 29 {0}V29Q29 0 58 0Z"
    return (lg("a", 230, 0, 80, 310, (0, top), (1, bottom)) + p(page.format(281, 310), under) + p(page.format(271, 300), "url(#a)")
            + p("M195 0H281V86Z", shade) + p("M212 0H281V69Z", fold) + glyph)


def bars(col, *b):
    return "".join(r(x, y, w, 10, col, 5) for x, y, w in b)


A["libreoffice"] = "0 0 310 310", (
    lg("a", 0, 0, 0, 310, (0, "#686868"), (1, "#303030")) + lg("b", 0, 20, 0, 290, (0, "#fff"), (.7, "#f6f6f6"), (1, "#dcdcdc"))
    + p("M41 0H165Q175 0 183 8L272 101Q281 110 281 122V298Q281 310 269 310H41Q29 310 29 298V12Q29 0 41 0Z", "url(#a)")
    + p("M44 14H162L266 120V295H44Z", "#cdcdcd") + p("M54 24H157L257 126V285H54Z", "url(#b)") + p("M212 0H269Q281 0 281 12V66Q281 84 266 74L206 16Q198 0 212 0Z", "#5e5e5e"))
A["libreoffice-writer"] = "0 0 310 310", office("#26a9ef", "#0a40a8", "#06318a", "#2ec9ff", "#1b86ae", (
    bars(WH, (78, 126, 67), (78, 145, 67), (78, 165, 67), (78, 194, 155), (78, 213, 155), (78, 232, 67))
    + r(165, 126, 68, 48, "#9deaf9", 8) + p("M174 163L184 142Q188 138 193 142L215 163Z", "#1c7ed0") + c(219, 141, 5, "#1c7ed0")))
A["libreoffice-calc"] = "0 0 310 310", office("#5ee34a", "#00823c", "#00642e", "#7bfc4c", "#58b437", (
    r(78, 126, 125, 86, WH, 8) + "".join(r(x, y, 29, 10, "#35b844") for x in (87, 126, 165) for y in (136, 155, 174, 193))
    + r(145, 174, 88, 68, "#b6f58c", 8) + "".join(r(x, y, 10, 232 - y, "#118a3c") for x, y in ((154, 194), (174, 184), (194, 213), (213, 203)))))
A["libreoffice-draw"] = "0 0 310 310", office("#f1d342", "#cc7235", "#a85c2e", "#fdf952", "#c9bb42", (
    c(116, 165, 39, WH) + r(170, 150, 57, 57, "none", 4, stroke=WH, stroke_width=10) + p("M137 164Q141 157 145 164L186 234Q189 242 181 242H100Q92 242 95 234Z", "#fbe48c")))
A["libreoffice-impress"] = "0 0 310 310", office("#f4703a", "#cf0f0f", "#a50c12", "#ff9440", "#c07040", (
    bars(WH, (78, 126, 155), (97, 145, 116), (97, 184, 48), (97, 203, 48), (97, 223, 48)) + "".join(c(82, y, 5, WH) for y in (189, 208, 228))
    + r(155, 184, 78, 58, "#ffcfb9", 8) + s("M170 228L188 210L199 220L218 200", "#e2401f", 9)))


_321 = (("M130 336Q160 318 190 328Q224 346 208 382Q195 400 166 402Q216 406 218 440Q212 488 132 478", "#dd5500"), ("M272 348Q300 312 335 322Q368 348 345 390L290 465L384 456", "#3d8be4"), ("M428 344L470 292L486 456", "#18a00a"))
A["klite"] = "0 0 600 600", (
    lg("a", 0, 230, 0, 550, (0, "#d8d8d8"), (.3, "#fff"), (1, "#dedede")) + p("M20 140L515 12L530 70L145 167L100 152L30 165Z", B)
    + p("M30 155H100L150 190L543 143L580 495Q580 520 558 526L105 580Q78 580 72 556L40 260Z", B)
    + "".join(p(d, "#f4f4f4") for d in ("M160 105L235 87L258 133L185 152Z", "M290 77L360 59L385 101L312 121Z", "M422 43L490 25L520 65L450 83Z", "M197 192L265 183L250 235L180 242Z", "M330 175L398 168L380 221L312 227Z", "M462 160L533 153L515 205L448 210Z"))
    + p("M95 270L500 224Q519 223 522 240L555 485Q556 500 540 503L122 547Q104 548 101 532L74 292Q74 274 95 270Z", "url(#a)")
    + "".join(c(x, y, 13, "#dadada") for x, y in ((63, 173), (68, 226), (122, 220)))
    + "".join(s(d, "#4a4a4a", 42, stroke_linejoin="round", stroke_linecap="butt") + s(d, col, 32, stroke_linecap="butt") for d, col in _321))


A["eid-belgium"] = "0 0 310 310", (
    r(12, 59, 285, 182, "#f6fae6", 10, stroke="#8a8c80", stroke_width=2.5) + "".join(r(x, 68, w, 9, "#222", 2) + r(x, 82, w + 8, 5, "#777", 1) for x, w in ((20, 40), (91, 57), (164, 48), (238, 51)))
    + p("M36 121V150L23 136Z", "#4bd85a") + r(43, 119, 50, 37, "#f3cd62", 4, stroke="#a8842c", stroke_width=2) + s("M43 131H60M43 144H60M60 119V156", "#a8842c", 2)
    + p("M178 142L190 134L200 140L212 137L217 152L208 158L212 168L198 164L184 152Z", "#b0559d") + p("M225 233V218Q228 208 246 203V192Q228 180 230 160Q236 146 254 147Q276 146 278 164Q278 184 266 193V203Q284 208 286 218V233Z", "#bfc0bd")
    + s("M32 228Q46 205 50 208Q42 232 56 220Q62 210 66 218Q74 228 80 212Q92 206 94 222Q108 218 122 206L126 226", "#555", 2)
    + s("M163 188L172 199", "#8c8c8c", 10) + s("M172 199L216 268", "#1b1b1b", 19) + p("M172 192L212 254", "none", stroke="#555", stroke_width=4)
    + c(120, 143, 48, "#cfe6f8", fill_opacity=.72, stroke="#8f979c", stroke_width=6) + p("M82 138Q86 108 118 104Q150 104 158 130Q120 118 82 138Z", WH, opacity=.8))

A["limbo"] = "0 0 310 310", (
    lg("a", 0, 0, 0, 200, (0, "#fbfbf9"), (1, "#dadad5")) + lg("s", 0, 30, 0, 175, (0, "#8fb0d8"), (1, "#3465a4"))
    + s("M205 215Q260 205 290 222Q306 240 262 238Q246 240 248 256", "#7aa0d2", 8) + p("M88 200H216L232 236Q232 245 220 245H82Q70 245 72 236Z", "#cfcfca", stroke="#a9a9a4", stroke_width=3) + r(4, 3, 298, 200, "url(#a)", 20, stroke="#a9a9a4", stroke_width=4)
    + r(30, 23, 246, 156, "#1f4377", 6) + r(38, 31, 230, 140, "url(#s)", 2) + p("M38 31H268V72Q190 78 150 110Q110 134 38 134Z", WH, opacity=.22)
    + p("M22 252H278L302 292Q304 306 290 306H12Q-2 306 2 292Z", "#ebebe7", stroke="#a9a9a4", stroke_width=4, stroke_linejoin="round") + s(dashed("M36 268H180M30 282H176M24 295H172M198 268H226M200 282H230M246 268H268M250 282H276M252 295H282", "9 4"), "#b9b9b3", 7, stroke_linecap="butt"))

A["vlc"] = "0 0 600 600", (
    lg("o", 130, 0, 470, 0, (0, "#c74e00"), (.3, "#ff9326"), (.6, "#f47a00"), (1, "#b84300")) + lg("w", 130, 0, 470, 0, (0, "#8f9493"), (.3, "#fdfdfd"), (.6, "#dfe2e1"), (1, "#848a89")) + lg("b", 0, 370, 0, 580, (0, "#f07800"), (1, "#ffb800"))
    + p("M120 372H480Q492 372 496 384L551 556Q556 588 536 588H62Q41 588 46 556L103 384Q108 372 120 372Z", "#c95600") + p("M120 372H480Q492 372 496 384L551 556Q553 570 538 572H60Q44 570 47 556L103 384Q108 372 120 372Z", "url(#b)")
    + p("M150 505Q300 545 450 505L425 552Q300 575 172 552Z", "#e88200", opacity=.6)
    + p("M157 395L134 460Q150 520 299 521Q448 520 464 460L441 395Z", "url(#o)") + p("M269 14Q299 5 329 14Q336 40 352 92H246Q262 40 269 14Z", "url(#o)") + e(299, 17, 29, 7, "#ffa040")
    + p("M246 90Q299 106 352 90L383 194Q299 228 215 194Z", "url(#w)") + p("M215 192Q299 228 383 192L415 302Q299 368 183 302Z", "url(#o)") + p("M183 300Q299 368 415 300L443 398Q420 442 299 446Q178 442 156 398Z", "url(#w)"))

A["irfanview"] = "0 0 600 600", (
    lg("a", 200, 100, 480, 500, (0, "#dd0000"), (1, "#b10000"))
    + p("M26 125L92 113L135 92Q160 40 175 35Q190 45 202 92Q235 110 247 140V188Q262 190 268 175Q275 160 270 110Q280 60 320 47Q370 58 379 100Q375 140 335 185V235Q355 258 385 265Q430 255 455 262L470 275Q480 255 505 256Q548 270 562 318Q545 375 505 378Q490 370 485 355Q475 345 465 350Q430 370 428 415Q435 445 460 446Q470 440 480 428Q500 415 525 430Q550 450 546 475Q535 500 500 503Q450 500 435 493L390 447Q372 435 360 445L338 480V545Q320 565 290 567Q225 558 209 512Q215 490 228 480Q235 440 220 410Q200 370 170 356Q150 352 108 370Q40 365 23 318Q25 280 37 270Q75 253 110 265L140 282Q155 283 155 270L148 250Q100 240 85 225Q65 190 70 170Q35 140 26 125Z", "url(#a)", stroke="#a30000", stroke_width=5, stroke_linejoin="round")
    + p("M174 178L228 134L238 160Z", WH, stroke=WH, stroke_width=6, stroke_linejoin="round") + p("M170 184L112 212L138 238Z", WH, stroke=WH, stroke_width=6, stroke_linejoin="round")
    + e(162, 125, 37, 25, WH, stroke=B, stroke_width=6) + e(162, 126, 11, 6, B) + p("M97 135Q126 132 143 160Q125 180 107 184Q90 160 97 135Z", WH, stroke=B, stroke_width=6, stroke_linejoin="round") + c(117, 165, 7, B)
    + p("M150 160L166 150L170 170L156 170Z", B, stroke=B, stroke_width=4, stroke_linejoin="round") + p("M192 185L204 212Q188 219 171 209L192 204Z", B))


def star(x, y, big, small, n=5, turn=-90):
    pts = [(x + (big if i % 2 == 0 else small) * math.cos(math.radians(turn + i * 180 / n)), y + (big if i % 2 == 0 else small) * math.sin(math.radians(turn + i * 180 / n))) for i in range(2 * n)]
    return "M" + "L".join(f"{a:.1f} {b:.1f}" for a, b in pts) + "Z"


def around(x, y, rad, n, turn=0):
    return [(round(x + rad * math.cos(math.radians(turn + i * 360 / n)), 1), round(y + rad * math.sin(math.radians(turn + i * 360 / n)), 1)) for i in range(n)]


A["imagemagick"] = "18 18 282 282", (
    lg("a", 118, 175, 138, 195, (0, "#6a6a6a"), (.45, "#474747"), (1, "#1d1d1d")) + lg("b", 220, 72, 238, 92, (0, "#fdfdfd"), (1, "#b2b2b2"))
    + s("M44 267L212 101", "url(#a)", 25, stroke_linecap="butt") + s("M209 104L245 67", "url(#b)", 25, stroke_linecap="butt")
    + "".join(p(star(x, y, a, a * .5, 5, t), "#fdc92f", stroke="#fdc92f", stroke_width=5, stroke_linejoin="round") for x, y, a, t in ((206, 58, 15, -100), (268, 50, 19, -75), (253, 98, 14, -95))))


A["nmap"] = "0 0 310 310", (
    lg("a", 0, 85, 0, 230, (0, "#e2f3fa"), (.5, "#c3e6f3"), (1, "#86cbe8")) + p("M3 172Q62 88 158 87Q242 92 307 172Q305 184 280 188Q225 226 160 227Q88 226 36 190Q6 186 3 172Z", "url(#a)", stroke="#2d6d8c", stroke_width=5, stroke_linejoin="round")
    + p("M30 172Q86 115 155 113Q232 116 284 172Q222 206 155 207Q90 206 30 172Z", "#dff1f8", stroke="#2d6d8c", stroke_width=3)
    + "".join(s(d, "#5c9ab5", 2) for d in ("M17 172Q74 101 156 100Q238 104 296 172", "M20 180Q90 215 158 216Q226 215 292 180")) + "".join(s(f"M{x} {y}L{a} {b}", "#5c9ab5", 2) for x, y, a, b in ((54, 118, 66, 134), (90, 98, 98, 120), (128, 89, 131, 114), (184, 89, 181, 114), (222, 100, 214, 121), (258, 122, 246, 137), (60, 203, 70, 190), (108, 220, 113, 203), (156, 227, 156, 207), (204, 221, 200, 203), (250, 204, 240, 191)))
    + c(155, 153, 57, "#8fb8c8", stroke="#2d6d8c", stroke_width=3) + c(155, 153, 43, "none", stroke="#5f8b9c", stroke_width=2) + "".join(s(f"M155 153L{x} {y}", "#5f8b9c", 2) for x, y in around(155, 153, 55, 16)) + c(155, 153, 24, "#3f5c68") + c(155, 153, 10, "none", stroke=WH, stroke_width=3) + s("M155 137V169M139 153H171", WH, 3) + e(172, 122, 13, 7, "#eaf7fc", opacity=.85))

_I, _J = "M91 85H130V101H119V147H130V163H91V147H102V101H91Z", "M153 85H196V135Q196 166 168 166Q151 166 141 153L154 140Q160 149 167 149Q178 149 178 135V101H153Z"


A["xnview"] = "0 0 310 310", (
    s("M42 150Q40 108 96 98Q190 86 240 122", "#ff944d", 21) + s("M42 146Q44 206 108 228Q190 240 248 172", "#ff944d", 19) + s("M206 212Q238 196 256 170M262 162L276 184M196 226L216 224", "#ff944d", 8)
    + p("M6 58L36 48L60 72L36 100L12 84Z", "#ff944d", stroke="#ff944d", stroke_width=5, stroke_linejoin="round") + p("M84 32L128 24L126 66L92 72Z", "#ff944d", stroke="#ff944d", stroke_width=5, stroke_linejoin="round")
    + p("M176 48L202 18L224 60L206 72Z", "#ff944d", stroke="#ff944d", stroke_width=5, stroke_linejoin="round") + p("M254 80L288 66L304 96L266 116Z", "#ff944d", stroke="#ff944d", stroke_width=5, stroke_linejoin="round")
    + s("M186 124Q216 152 204 176Q186 206 154 202Q116 196 114 156Q122 122 164 124Q190 136 184 164Q170 184 148 174Q136 156 150 146Q164 146 160 158", "#a5002c", 15))

A["gdebi"] = "0 0 310 310", (
    lg("a", 20, 0, 90, 0, (0, "#f6f6f6"), (1, "#cfcfcf")) + lg("k", 0, 10, 0, 90, (0, "#555"), (1, "#111"))
    + p("M8 78L140 8L222 44L90 116Z", "url(#k)", stroke="#2b2b2b", stroke_width=5, stroke_linejoin="round") + p("M8 78L90 116V276L14 228Z", "url(#a)", stroke="#777", stroke_width=5, stroke_linejoin="round") + p("M90 116L222 44V180L90 276Z", "#dadada", stroke="#777", stroke_width=5, stroke_linejoin="round")
    + p("M14 86L84 118V148L14 112Z", "#d02c2c") + p("M154 86L220 50V108L154 146Z", "#c62a2a") + p("M12 172L88 210V272L16 226Z", "#4f7299") + p("M94 212L150 180V228L94 270Z", "#3f5f86")
    + c(226, 182, 72, "#f1c9bb", stroke="#8a4a3a", stroke_width=5) + p("M226 182L188 121A72 72 0 0 1 262 119ZM226 182L264 243A72 72 0 0 1 190 245Z", "#d4553e", opacity=.75) + c(226, 182, 21, "#fbf3ef", stroke="#a86a5a", stroke_width=5)
    + p("M118 188H222Q228 188 228 194V288L218 298H124Q114 298 114 290V194Q114 188 118 188Z", "#7d9cc0", stroke="#2f4a68", stroke_width=5) + r(132, 194, 78, 52, "#fdfdfd") + s("M142 210H200M142 226H200", "#9db0c4", 5) + r(138, 262, 60, 36, "#dfe4ea") + r(146, 268, 18, 28, "#34506e"))

_wave = "M75 195L84 160L92 190L99 128L108 190L116 138L124 185L132 112L140 188L150 130L156 185L163 100L171 190L180 122L188 185L196 128L204 188L212 142L220 190L228 170L236 195L228 222L220 205L212 248L204 208L196 262L188 214L180 268L171 212L163 282L156 214L150 264L140 214L132 284L124 210L116 262L108 210L99 256L92 208L84 236Z"
A["audacity"] = "0 0 310 310", (
    lg("a", 0, 95, 0, 280, (0, "#f39b1a"), (.38, "#f0531a"), (.5, "#ff0a00"), (.62, "#f0531a"), (1, "#f39b1a")) + lg("b", 0, 110, 60, 270, (0, "#1414e6"), (.6, "#0000c4"), (1, "#00005c"))
    + p(_wave, "#f7ea1e", stroke="#f7ea1e", stroke_width=24, stroke_linejoin="round") + p(_wave, "url(#a)") + p("M75 190Q155 170 236 190V206Q155 220 75 206Z", "#ff0a00")
    + s("M46 118Q44 28 155 27Q266 28 264 118", "#00006a", 21, stroke_linecap="butt") + s("M46 116Q46 26 155 25Q264 26 264 116", "#1a1ac0", 7, stroke_linecap="butt")
    + p("M56 112V270Q12 268 0 200Q4 124 56 112Z", "url(#b)") + p("M254 112V270Q298 268 310 200Q306 124 254 112Z", "url(#b)") + r(63, 118, 12, 154, "#0000a0", 3) + r(235, 118, 12, 154, "#0000a0", 3) + s("M18 160Q26 142 42 134M292 160Q284 142 268 134", "#d6d6ff", 7))

A["nemo"] = "0 0 310 310", (
    lg("a", 10, 110, 300, 290, (0, "#5f7f2c"), (.5, "#7a9f3d"), (1, "#8db04c")) + p("M15 180V78Q15 73 20 73H29V58Q29 53 34 53H136Q141 53 141 58V73H290Q295 73 295 78V180Z", "#f8f8f8", stroke="#bdbdbd", stroke_width=6)
    + p("M8 105H302L294 284Q293 290 288 290H22Q17 290 16 284Z", "url(#a)", stroke="#50701c", stroke_width=6, stroke_linejoin="round") + p("M16 114H294L288 282H23Z", "none", stroke="#a7c66c", stroke_width=3, opacity=.7) + p("M14 114H296L294 150Q150 160 18 204Z", WH, opacity=.13))

A["pidgin"] = "0 0 600 600", (
    lg("a", 0, 90, 0, 590, (0, "#431745"), (.45, "#4a1a4e"), (.75, "#6d2c70"), (1, "#6d2c70")) + lg("g", 0, 30, 0, 420, (0, "#fff"), (1, "#c2c2c2"))
    + p("M260 26H500Q572 28 572 100V282Q570 354 500 356H458Q440 416 388 420Q424 392 420 356H260Q188 354 188 282V100Q190 28 260 26Z", "url(#g)", stroke="#6b6b6b", stroke_width=15)
    + p("M420 510Q490 520 534 585H330L380 540Z", "#3a113c", stroke="#2c0b2e", stroke_width=5)
    + p("M264 135Q240 92 190 90Q172 86 164 96Q184 100 180 106Q150 104 148 118Q170 122 172 138Q80 180 82 285L90 390Q84 430 60 450L14 490V588H340Q380 552 420 540Q434 510 410 490L360 456Q338 420 340 385L350 300Q380 160 264 135Z", "url(#a)", stroke="#2c0b2e", stroke_width=5, stroke_linejoin="round")
    + p("M14 490L60 450Q88 430 95 460Q100 500 142 528Q130 530 116 526Q134 560 164 588H14Z", "#431745") + p("M360 456L410 490Q434 510 420 540Q380 552 340 588H324Q352 548 356 520Q344 530 336 526Q356 500 360 456Z", "#431745")
    + e(166, 258, 44, 55, "#8a4594") + e(343, 256, 36, 50, "#8a4594") + e(167, 258, 38, 41, WH) + e(343, 256, 31, 39, WH) + c(166, 259, 16, "#6d2c70") + c(166, 259, 9, B) + c(337, 259, 15, "#6d2c70") + c(337, 259, 9, B)
    + e(247, 307, 16, 15, WH) + e(287, 306, 14, 14, WH) + p("M202 332Q240 334 266 296Q290 334 318 330Q310 356 286 368Q280 390 270 390Q260 388 248 370Q210 354 202 332Z", "#ff8a1f", stroke="#8a3c05", stroke_width=4, stroke_linejoin="round"))
A["gucharmap"] = "14 14 282 282", (
    lg("a", 0, 18, 0, 292, (0, "#e4e6df"), (.75, "#c9cdc2"), (1, "#8e9488")) + lg("b", 0, 58, 0, 228, (0, "#d9dcd3"), (1, "#e6e8e1"))
    + r(20, 20, 268, 270, "url(#a)", 30, stroke="#8a9084", stroke_width=6) + p("M30 262L60 224H246L278 262Q276 282 258 284H50Q32 282 30 262Z", "#a4aa9c", opacity=.6) + p("M30 46L60 70V224L30 262Z", "#f4f5f1", opacity=.6) + p("M278 46L246 70V224L278 262Z", "#b9beb2", opacity=.6)
    + r(58, 56, 190, 172, "url(#b)", 14, stroke="#f7f8f4", stroke_width=5)
    + s("M158 137Q168 128 184 128Q212 128 212 156V200", "#262b31", 18, stroke_linecap="butt") + s("M212 158Q158 156 158 180Q160 198 180 198Q204 196 212 176", "#262b31", 17) + s("M174 94L193 111", "#262b31", 13, stroke_linecap="butt"))

_wv = ("M22 566Q90 505 175 490Q260 484 330 500Q440 512 526 446", "M30 566Q110 512 200 506Q290 504 360 520Q450 528 532 480", "M60 570Q150 526 240 528Q330 534 400 546Q480 552 545 514", "M120 572Q200 548 280 554Q380 566 470 568L556 548")
A["wireshark"] = "0 0 600 600", (
    lg("a", 160, 60, 480, 560, (0, "#1688f4"), (.45, "#0a5fd4"), (1, "#021f73"))
    + p("M10 577Q50 330 200 160Q340 10 565 21Q592 26 588 55Q520 160 517 300Q518 460 570 578Z", "url(#a)") + p("M36 548Q80 340 225 185Q330 80 480 45Q340 100 245 210Q110 370 70 520Z", WH, opacity=.28)
    + p("M10 577Q60 512 175 488Q260 482 330 498Q440 512 527 444L570 578Z", "#041f6e", opacity=.45)
    + "".join(s(dashed(d, a), WH, w, stroke_linecap="butt", opacity=o) for d, w, a, o in ((_wv[0], 9, "16 6 5 6", .85), (_wv[1], 16, "7 8 15 8", 1), (_wv[2], 12, "14 6 5 6", .9), (_wv[3], 13, "5 7 14 7", .95)))
    + p("M10 577Q40 545 90 520L160 577Z", WH, opacity=.55))

A["emacs"] = "10 10 580 580", (
    lg("a", 170, 70, 430, 530, (0, "#8381c5"), (.55, "#7e55b3"), (1, "#a52ecb")) + lg("b", 100, 100, 500, 500, (0, "#5b2a86"), (1, "#411f5d")) + e(300, 300, 282, 284, "url(#b)") + e(300, 300, 266, 268, "url(#a)")
    + p("M256 122Q330 98 365 97Q415 97 420 145Q422 178 385 186L300 191Q245 195 245 213Q248 235 290 252L388 294L345 302Q245 318 218 355Q198 400 260 410Q320 418 400 414Q455 415 455 435Q440 470 340 485L205 495L330 466Q370 455 372 447Q360 443 310 448Q220 448 160 413Q115 380 120 360Q130 295 240 283L300 283Q210 255 175 215Q150 170 215 160L330 150Q360 145 360 135Q355 122 320 122Z", WH))

A["pcmanfm"] = "0 0 310 310", (
    lg("a", 52, 0, 257, 0, (0, "#d4d4d2"), (.3, "#f0f0ee"), (1, "#c2c2c0")) + lg("b", 0, 58, 0, 277, (0, "#fafafa"), (1, "#cfcfcd")) + p("M80 11H230L257 46H52Z", "#e9e9e7", stroke="#8f918c", stroke_width=5, stroke_linejoin="round")
    + r(52, 46, 205, 250, "url(#a)", 3, stroke="#8f918c", stroke_width=5) + "".join(
        r(72, y, 165, 101, "url(#b)", 3, stroke="#a9aba6", stroke_width=4) + s(f"M130 {y + 50}V{y + 63}Q130 {y + 68} 136 {y + 68}H174Q180 {y + 68} 180 {y + 63}V{y + 50}", "#767874", 13) + s(f"M130 {y + 50}V{y + 63}Q130 {y + 67} 136 {y + 67}H174Q180 {y + 67} 180 {y + 63}V{y + 50}", "#e3e3e1", 6) for y in (59, 175)))

A["bluescreenview"] = "0 0 310 310", (
    lg("a", 60, 230, 230, 300, (0, "#fafafa"), (1, "#9f9f9f")) + p("M112 205L200 218L196 262H116Z", "#c4c4c4", stroke="#7a7a7a", stroke_width=5) + e(153, 270, 92, 31, "url(#a)", stroke="#7a7a7a", stroke_width=5)
    + p("M42 14L278 42Q286 44 284 52L252 226Q250 234 242 232L18 202Q9 200 11 192L32 22Q34 13 42 14Z", "#ececec", stroke="#7d7d7d", stroke_width=6) + p("M54 31L262 56L236 214L30 187Z", "#1111f0", stroke="#0a0a30", stroke_width=6))


def points(x, y, out, half, col, shade, turn=0):
    """Four compass points, each lit on one side."""
    d = ""
    for i in range(4):
        k = f'transform="rotate({turn + i * 90} {x} {y})"'
        d += f'<path d="M{x} {y - out}L{x} {y - 150}H{x - half}Z" fill="{col}" {k}/><path d="M{x} {y - out}L{x} {y - 150}H{x + half}Z" fill="{shade}" {k}/>'
    return d


A["freecommander"] = "8 8 584 584", (
    lg("a", 0, 20, 0, 580, (0, "#4ba3dc"), (.5, "#2f86d0"), (1, "#0a409e")) + lg("o", 0, 175, 0, 425, (0, "#f9bd5c"), (.5, "#f6a93a"), (1, "#f4a030")) + c(300, 300, 288, "#5c8fbe") + c(300, 300, 284, WH) + c(300, 300, 265, "url(#a)")
    + points(300, 300, 215, 20, WH, "#bcdcf4", 45) + points(300, 300, 250, 32, WH, "#a9d2f2") + c(300, 300, 176, "#b9daf3") + c(300, 300, 167, "#2560b0") + c(300, 300, 147, "none", stroke="#7fb2e2", stroke_width=20)
    + "".join(s(f"M{a} {b}L{x} {y}", WH, 11 if i % 3 == 0 else 6, stroke_linecap="butt") for i, ((a, b), (x, y)) in enumerate(zip(around(300, 300, 120, 24), [(around(300, 300, 154, 24) if i % 3 == 0 else around(300, 300, 138, 24))[i] for i in range(24)]))) + c(300, 300, 129, "url(#o)", stroke=WH, stroke_width=5)
    + s("M300 300V220", WH, 8) + p("M300 178L316 258H284Z", WH) + s("M300 300L206 358", WH, 8) + s("M300 300L378 346", WH, 8) + p("M398 358L356 354L374 328Z", WH) + c(300, 300, 15, "#f6a93a", stroke=WH, stroke_width=9))


A["vinagre"] = "0 0 310 310", (
    lg("a", 0, 30, 0, 212, (0, "#e6e6e4"), (1, "#a9aba6")) + lg("s", 0, 40, 0, 198, (0, "#4a7ab8"), (1, "#86a9d6")) + lg("m", 0, 238, 0, 258, (0, "#6f716c"), (.4, "#f2f2f0"), (1, "#6f716c"))
    + r(140, 210, 26, 32, "#9d9f9a", stroke="#6f716c", stroke_width=3) + r(4, 241, 302, 15, "url(#m)", 7) + r(127, 236, 52, 24, "#c9cbc6", 5, stroke="#6f716c", stroke_width=4)
    + r(18, 31, 271, 181, "url(#a)", 5, stroke="#6f716c", stroke_width=4) + r(28, 41, 251, 156, "url(#s)", stroke="#33507a", stroke_width=3) + r(29, 42, 249, 12, "#dcddda") + r(29, 54, 36, 54, "#cfd1cc") + "".join(r(33, y, w, 4, "#7b7d78") for y, w in ((60, 24), (70, 20), (80, 26), (90, 24), (99, 18)))
    + r(77, 76, 84, 64, "#e8e9e4", 2, stroke="#5b5d58", stroke_width=3) + r(78, 77, 82, 8, "#5b5d58") + "".join(r(x, y, 19, 14, "#b7c08f", 2, stroke="#6d7550", stroke_width=2) for x in (99, 128) for y in (94, 118))
    + r(184, 121, 82, 64, "#fafafa", 2, stroke="#5b5d58", stroke_width=3) + r(185, 122, 80, 8, "#5b5d58") + "".join(r(191, y, w, 4, "#9a9c97") for y, w in ((137, 28), (148, 56), (157, 58), (166, 52), (175, 42))) + r(256, 132, 8, 50, "#7ba0d0") + r(262, 202, 14, 6, "#4e9a06", 2))


A["xpdf"] = "0 0 512 512", (
    r(0, 0, 512, 512, B, 60) + p("M36 64H142L256 208L370 64H476L312 262L486 488H378L256 324L134 488H26L200 262Z", "#f00")
    + s("M128 352V212M130 256Q130 216 168 216Q206 218 206 260Q206 304 168 304Q130 302 130 262", B, 38, stroke_linejoin="round") + s("M318 300V170M316 256Q316 216 278 216Q240 218 240 260Q240 304 278 304Q316 302 316 262", B, 38) + s("M402 176Q364 164 364 204V300M344 222H396", B, 38)
    + s("M128 352V212M130 256Q130 216 168 216Q206 218 206 260Q206 304 168 304Q130 302 130 262", WH, 20, stroke_linecap="butt") + s("M318 304V168M316 256Q316 216 278 216Q240 218 240 260Q240 304 278 304Q316 302 316 262", WH, 20, stroke_linecap="butt") + s("M402 176Q364 164 364 204V304M344 222H396", WH, 20, stroke_linecap="butt"))

A["scribus"] = "0 0 600 600", (
    lg("a", 200, 20, 330, 560, (0, "#5caef2"), (.45, "#2f7fc0"), (.85, "#004f7a"), (1, "#004f7a")) + lg("g", 372, 230, 470, 285, (0, "#c79a3a"), (.25, "#fff3b8"), (.7, "#8a5a0c"), (1, "#8a5a0c")) + c(287, 300, 284, B) + c(287, 300, 271, "url(#a)")
    + p("M258 24Q305 100 258 220Q205 320 212 390Q215 460 252 516Q60 380 26 215Q70 50 258 24Z", "#cfe6fb", opacity=.55)
    + p("M452 74Q440 20 490 14Q560 20 592 82Q606 130 562 140Z", B) + p("M470 46Q520 24 574 116L512 208Q490 290 495 345Q380 365 270 522L264 518Q325 300 352 252Z", "url(#g)", stroke="#33290f", stroke_width=6, stroke_linejoin="round")
    + p("M550 78L556 88Q474 230 470 308Q440 312 404 352Q458 285 470 220Z", "#ecd9b2", opacity=.85) + s("M268 516L360 275", "#5e4513", 5) + e(369, 268, 9, 20, "#4a370f", transform="rotate(28 369 268)"))


def svg(key):
    box, body = A[key]
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{box}">{body}</svg>\n'


def main():
    here = pathlib.Path(__file__).parent
    listed = json.loads((here / "app-logos.json").read_text(encoding="utf-8"))
    for icon in listed["icons"]:
        if icon["key"] in A:
            b = svg(icon["key"]).encode()
            (here / "icons" / icon["file"]).write_bytes(b)
            icon["sha256"] = hashlib.sha256(b).hexdigest()
    (here / "app-logos.json").write_text(json.dumps(listed, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
