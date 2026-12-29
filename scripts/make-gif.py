#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Make an animated GIF for a guide from step-by-step screenshots.

    python3 scripts/make-gif.py <folder> <out.gif> [--width 960] [--seconds 3] [--crop x,y,w,h]

The folder holds the pictures and steps.json: {"frames": [{"file", "caption", "ring": [x, y, w, h] or
null, "crop": [x, y, w, h] (optional), "seconds" (optional)}]}. Each picture gets a bar with its step
number and caption, and the ring marks what is clicked next. Needs Pillow.
"""
import argparse
import json
import os
import sys

from PIL import Image, ImageDraw, ImageFont

BAR = 44
INK, PAPER, ACCENT = (255, 255, 255), (31, 41, 55), (220, 38, 38)


def font(size):
    for f in ("segoeui.ttf", "DejaVuSans.ttf", "arial.ttf"):
        try:
            return ImageFont.truetype(f, size)
        except OSError:
            continue
    return ImageFont.load_default(size)


def palette(frames, colors):
    """One palette for all frames, so unchanged areas stay the same between steps and compress well.
    A colour counts by the square root of its area: a wallpaper's sky doesn't take every place, and
    small app icons keep their own colours. The ring's red always gets a place."""
    count = {}
    for f in frames:
        for n, (r, g, b) in f.getcolors(f.width * f.height):
            k = (r >> 3, g >> 3, b >> 3)
            t = count.setdefault(k, [0, 0, 0, 0])
            for i, v in enumerate((n, r * n, g * n, b * n)):
                t[i] += v
    pixels = []
    for n, r, g, b in count.values():
        pixels += [(r // n, g // n, b // n)] * max(1, round((n / len(frames)) ** 0.5))
    sample = Image.new("RGB", (len(pixels), 1))
    sample.putdata(pixels)
    own = sample.quantize(colors - 1, method=Image.Quantize.MEDIANCUT).getpalette()[: 3 * (colors - 1)]
    pal = Image.new("P", (1, 1))
    pal.putpalette(own + list(ACCENT))
    return pal


def main():
    p = argparse.ArgumentParser()
    p.add_argument("folder")
    p.add_argument("out")
    p.add_argument("--width", type=int, default=960)
    p.add_argument("--seconds", type=float, default=3)
    p.add_argument("--crop", help="x,y,w,h applied to every picture without its own")
    p.add_argument("--colors", type=int, default=256)
    a = p.parse_args()
    whole = [int(v) for v in a.crop.split(",")] if a.crop else None
    steps = json.load(open(os.path.join(a.folder, "steps.json"), encoding="utf-8-sig"))["frames"]
    frames, times, text = [], [], font(20)
    for n, s in enumerate(steps, 1):
        im = Image.open(os.path.join(a.folder, s["file"])).convert("RGB")
        if s.get("ring"):
            x, y, w, h = s["ring"]
            ImageDraw.Draw(im).rounded_rectangle((x - 5, y - 5, x + w + 5, y + h + 5), 8, outline=ACCENT, width=4)
        crop = s.get("crop") or whole
        if crop:
            x, y, w, h = crop
            im = im.crop((x, y, x + w, y + h))
        im = im.resize((a.width, round(im.height * a.width / im.width)), Image.LANCZOS)
        page = Image.new("RGB", (a.width, im.height + BAR), PAPER)
        page.paste(im, (0, BAR))
        ImageDraw.Draw(page).text((16, BAR // 2), f"{n}/{len(steps)}  {s['caption']}", INK, font=text, anchor="lm")
        frames.append(page)
        times.append(int(1000 * s.get("seconds", a.seconds)))
    size = frames[0].size
    if any(f.size != size for f in frames):
        sys.exit("the pictures differ in shape: give them the same crop")
    pal = palette(frames, a.colors)
    out = [f.quantize(palette=pal, dither=Image.Dither.NONE) for f in frames]
    out[0].save(a.out, save_all=True, append_images=out[1:], duration=times, loop=0, optimize=True, disposal=1)
    print(f"{a.out}: {len(frames)} steps, {size[0]}x{size[1]}, {os.path.getsize(a.out) // 1024} KB")


if __name__ == "__main__":
    main()
