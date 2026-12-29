// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Pictures from packages and sites: PNG, WebP, `.ico`, bitmaps, XPM and SVG read into pixels, with every
//! size checked before anything is decoded, and the finished icon written as a new PNG.

use std::collections::BTreeMap;
use tiny_skia::{ColorU8, FilterQuality, Pixmap, PixmapPaint, Transform};

/// Largest side of a picture that is decoded.
pub const MAX_PX: u32 = 2048;
/// Smallest side that still makes an icon.
pub const MIN_PX: u32 = 16;
/// Largest side of the PNG handed out.
pub const OUT_PX: u32 = 512;
/// Largest PNG handed out: agents don't fetch a larger icon.
pub const MAX_BYTES: usize = 512 << 10;
/// An icon without a size up to this gets one, made from its smallest.
#[cfg(feature = "packages")]
const LIST_PX: u32 = 128;
/// Used in place of a picture that is larger than that.
const LIGHTER_PX: u32 = 256;
/// Most sizes of one icon.
pub const MAX_SIZES: usize = 12;
const MAX_SVG: usize = 512 << 10;

pub fn is_png(b: &[u8]) -> bool {
    b.starts_with(b"\x89PNG\r\n\x1a\n")
}

fn fits(w: u32, h: u32) -> bool {
    w.max(h) <= MAX_PX && w.min(h) >= 1
}

fn png(b: &[u8]) -> Option<Pixmap> {
    let n = |i: usize| Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?));
    if !is_png(b) || b.get(12..16)? != b"IHDR" || !fits(n(16)?, n(20)?) {
        return None;
    }
    Pixmap::decode_png(b).ok()
}

#[cfg(feature = "packages")]
fn webp(b: &[u8]) -> Option<Pixmap> {
    let mut d = image_webp::WebPDecoder::new(std::io::Cursor::new(b)).ok()?;
    d.set_memory_limit(64 << 20);
    let (w, h) = d.dimensions();
    if !fits(w, h) {
        return None;
    }
    let mut buf = vec![0; d.output_buffer_size()?];
    d.read_image(&mut buf).ok()?;
    let each = if d.has_alpha() { 4 } else { 3 };
    let mut out = Pixmap::new(w, h)?;
    for (p, c) in out.pixels_mut().iter_mut().zip(buf.chunks_exact(each)) {
        let a = c.get(3).copied().unwrap_or(255);
        *p = ColorU8::from_rgba(c[0], c[1], c[2], a).premultiply();
    }
    Some(out)
}

/// The largest readable image of a `.ico`; see [`ico_sizes`].
pub fn ico(b: &[u8]) -> Option<Pixmap> {
    ico_sizes(b).into_iter().next()
}

/// Each size a `.ico` holds (PNG or bitmap entries), largest first. Of several of one size the one
/// with the most colours: older icons hold each size in 256, 16 and 2 colours as well.
pub fn ico_sizes(b: &[u8]) -> Vec<Pixmap> {
    let u16_at = |i: usize| Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?) as usize);
    let u32_at = |i: usize| Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize);
    let mut sizes: BTreeMap<u32, (u16, Pixmap)> = BTreeMap::new();
    for i in 0..u16_at(4).unwrap_or(0).min(64) {
        let e = 6 + 16 * i;
        let (Some(len), Some(at)) = (u32_at(e + 8), u32_at(e + 12)) else {
            break;
        };
        let Some(data) = at.checked_add(len).and_then(|end| b.get(at..end)) else {
            continue;
        };
        if let Some(p) = png(data).or_else(|| bitmap(data)) {
            let bits = match data.get(14..16) {
                Some(b) if !is_png(data) => u16::from_le_bytes([b[0], b[1]]),
                _ => 32,
            };
            // Shrunk at once: many large entries would fill the memory.
            let p = shrunk(p);
            if sizes.get(&p.width()).is_none_or(|s| bits > s.0) {
                sizes.insert(p.width(), (bits, p));
            }
            if sizes.len() > MAX_SIZES {
                sizes.pop_first();
            }
        }
    }
    sizes.into_values().rev().map(|s| s.1).collect()
}

/// A picture with more than [`OUT_PX`] pixels made smaller, its proportions kept.
pub fn shrunk(p: Pixmap) -> Pixmap {
    let side = p.width().max(p.height());
    if side <= OUT_PX {
        return p;
    }
    let to = |n: u32| ((n as u64 * OUT_PX as u64 / side as u64) as u32).max(1);
    let (w, h) = (to(p.width()), to(p.height()));
    let Some(mut out) = Pixmap::new(w, h) else {
        return p;
    };
    place(&mut out, &p, 0.0, 0.0, w as f32, h as f32);
    out
}

/// A picture file, by its first bytes. Not SVG: see [`svg`].
pub fn picture(b: &[u8]) -> Option<Pixmap> {
    match b {
        _ if is_png(b) => png(b),
        #[cfg(feature = "packages")]
        _ if b.starts_with(b"RIFF") => webp(b),
        _ if b.starts_with(&[0, 0, 1, 0]) => ico(b),
        #[cfg(feature = "packages")]
        _ if crate::xpm::is_xpm(b) => crate::xpm::read(b),
        _ => None,
    }
}

/// Whether a picture file is on a solid background: a picture without transparent parts, or one
/// whose corners and most of its edge are opaque and nearly of one colour. An icon that fills the
/// picture with rounded corners isn't. A JPEG always is; what can't be read counts as not.
pub fn solid(b: &[u8]) -> bool {
    b.starts_with(b"\xFF\xD8\xFF") || picture(b).is_some_and(|p| solid_background(&p))
}

fn solid_background(p: &Pixmap) -> bool {
    const OPAQUE: u8 = 250;
    const NEAR: u8 = 24;
    if p.pixels().iter().all(|x| x.alpha() >= OPAQUE) {
        return true;
    }
    let (w, h) = (p.width(), p.height());
    let at = |x: u32, y: u32| p.pixels()[(y * w + x) as usize];
    let first = at(0, 0);
    let same = |x: u32, y: u32| {
        let c = at(x, y);
        c.alpha() >= OPAQUE
            && c.red().abs_diff(first.red()) <= NEAR
            && c.green().abs_diff(first.green()) <= NEAR
            && c.blue().abs_diff(first.blue()) <= NEAR
    };
    let corners = [(0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)];
    if !corners.iter().all(|&(x, y)| same(x, y)) {
        return false;
    }
    let edge = (0..w)
        .flat_map(|x| [(x, 0), (x, h - 1)])
        .chain((0..h).flat_map(|y| [(0, y), (w - 1, y)]));
    let (mut all, mut like) = (0u32, 0u32);
    for (x, y) in edge {
        all += 1;
        like += u32::from(same(x, y));
    }
    like * 10 >= all * 9
}

/// A picture a device sent for an installed app, drawn again: a PNG of at most `max` pixels, nothing
/// else. The result is a new PNG that holds only its pixels.
pub fn reported(b: &[u8], max: u32) -> Option<Vec<u8>> {
    let p = png(b)?;
    if p.width().max(p.height()) > max {
        return None;
    }
    finish(&p)
}

/// An SVG from a package drawn at [`OUT_PX`]; see [`crate::svg`] for what is refused. `None` too
/// where only one colour comes out: there are no fonts here, so an icon made of letters (Xpdf's)
/// would be an empty tile.
#[cfg(feature = "packages")]
pub fn svg(b: &[u8]) -> Option<Pixmap> {
    if b.len() > MAX_SVG {
        return None;
    }
    let p = draw_svg(std::str::from_utf8(b).ok()?, OUT_PX, OUT_PX)?;
    let first = p.pixels()[0];
    p.pixels().iter().any(|x| *x != first).then_some(p)
}

/// Draw an SVG scaled into `w` x `h`, centred.
#[cfg(feature = "packages")]
pub(crate) fn draw_svg(text: &str, w: u32, h: u32) -> Option<Pixmap> {
    let tree = crate::svg::read(text, crate::svg::From::Outside).ok()?;
    let (sw, sh) = (tree.size().width(), tree.size().height());
    let k = (w as f32 / sw).min(h as f32 / sh);
    let mut out = Pixmap::new(w, h)?;
    resvg::render(
        &tree,
        Transform::from_scale(k, k)
            .post_translate((w as f32 - sw * k) / 2.0, (h as f32 - sh * k) / 2.0),
        &mut out.as_mut(),
    );
    Some(out)
}

/// `p` drawn into the box (`x`, `y`, `w`, `h`) of `out`, stretched to fill it.
pub(crate) fn place(out: &mut Pixmap, p: &Pixmap, x: f32, y: f32, w: f32, h: f32) {
    let mut cur = p.clone();
    while cur.width() as f32 > w * 2.0 && cur.height() as f32 > h * 2.0 {
        cur = scaled(&cur, (cur.width() / 2).max(1), (cur.height() / 2).max(1));
    }
    out.draw_pixmap(
        0,
        0,
        cur.as_ref(),
        &PixmapPaint {
            quality: FilterQuality::Bicubic,
            ..PixmapPaint::default()
        },
        Transform::from_scale(w / cur.width() as f32, h / cur.height() as f32).post_translate(x, y),
        None,
    );
}

fn scaled(p: &Pixmap, w: u32, h: u32) -> Pixmap {
    let mut out = Pixmap::new(w, h).expect("a size above zero");
    out.draw_pixmap(
        0,
        0,
        p.as_ref(),
        &PixmapPaint {
            quality: FilterQuality::Bilinear,
            ..PixmapPaint::default()
        },
        Transform::from_scale(w as f32 / p.width() as f32, h as f32 / p.height() as f32),
        None,
    );
    out
}

/// The icon as it is stored: a square PNG of at most [`OUT_PX`] pixels. `None` for a picture too
/// small to be one or with nothing on it.
pub fn finish(p: &Pixmap) -> Option<Vec<u8>> {
    finish_at(p, OUT_PX)
}

/// All sizes of an icon as they are stored, largest first, each size once.
#[cfg(feature = "packages")]
pub fn finish_all(sizes: &[Pixmap]) -> Vec<crate::Picture> {
    let mut out: Vec<crate::Picture> = Vec::new();
    for p in sizes.iter().take(MAX_SIZES) {
        let side = p.width().max(p.height()).min(OUT_PX);
        let Some(png) = finish(p) else { continue };
        let made = if png.len() <= MAX_BYTES {
            Some((side, png))
        } else {
            finish_at(p, LIGHTER_PX).map(|png| (side.min(LIGHTER_PX), png))
        };
        if let Some((px, png)) = made {
            if png.len() <= MAX_BYTES && !out.iter().any(|o| o.px == px) {
                out.push(crate::Picture { px, png });
            }
        }
    }
    out.sort_by_key(|p| std::cmp::Reverse(p.px));
    // Lists of apps would load the large one for every row.
    if out.last().is_some_and(|p| p.px > LIST_PX) {
        let small = sizes.iter().min_by_key(|p| p.width().max(p.height()));
        if let Some(png) = small.and_then(|p| finish_at(p, LIST_PX)) {
            out.push(crate::Picture { px: LIST_PX, png });
        }
    }
    out
}

/// [`finish`] with another largest side.
pub fn finish_at(p: &Pixmap, max_px: u32) -> Option<Vec<u8>> {
    let side = p.width().max(p.height());
    if side < MIN_PX || p.pixels().iter().all(|x| x.alpha() < 8) {
        return None;
    }
    let n = side.min(max_px);
    let k = n as f32 / side as f32;
    let (w, h) = (p.width() as f32 * k, p.height() as f32 * k);
    let mut out = Pixmap::new(n, n)?;
    place(
        &mut out,
        p,
        ((n as f32 - w) / 2.0).round(),
        ((n as f32 - h) / 2.0).round(),
        w,
        h,
    );
    out.encode_png().ok()
}

/// Refuse anything an SVG could use to reach outside itself or run code. Strict on purpose: an
/// icon needs none of it.
pub fn check_svg(text: &str) -> Result<(), &'static str> {
    let t = text.to_ascii_lowercase();
    for (needle, what) in [
        ("<script", "a script"),
        ("<foreignobject", "foreign content"),
        ("<image", "an embedded image"),
        ("<text", "text (no fonts on the server)"),
        ("<!entity", "an entity declaration"),
        ("@import", "a style sheet import"),
        ("javascript:", "a script address"),
    ] {
        if t.contains(needle) {
            return Err(what);
        }
    }
    // Every reference must point inside the file (`#id`).
    for key in ["href", "url("] {
        let mut rest = t.as_str();
        while let Some(i) = rest.find(key) {
            rest = &rest[i + key.len()..];
            let v = rest.trim_start_matches(|c: char| {
                c.is_whitespace() || c == '=' || c == '"' || c == '\''
            });
            if !v.starts_with('#') {
                return Err("a reference outside the file");
            }
        }
    }
    Ok(())
}

/// A device-independent bitmap as `.ico` files hold them: uncompressed, bottom-up, followed by a
/// 1-bit mask of transparent pixels.
pub fn bitmap(d: &[u8]) -> Option<Pixmap> {
    let u32_at = |i: usize| Some(u32::from_le_bytes(d.get(i..i + 4)?.try_into().ok()?));
    let header = u32_at(0)? as usize;
    let (w, h) = (u32_at(4)? as usize, u32_at(8)? as usize / 2);
    let bpp = u16::from_le_bytes([*d.get(14)?, *d.get(15)?]) as usize;
    if header < 40 || u32_at(16)? != 0 || !(1..=256).contains(&w) || !(1..=256).contains(&h) {
        return None;
    }
    let colours = match bpp {
        1 | 4 | 8 => match u32_at(32)? as usize {
            0 => 1 << bpp,
            n if n <= 1 << bpp => n,
            _ => return None,
        },
        24 | 32 => 0,
        _ => return None,
    };
    let palette = d.get(header..header.checked_add(4 * colours)?)?;
    let pixels = &d[header + 4 * colours..];
    let stride = (w * bpp).div_ceil(32) * 4;
    let mask_stride = w.div_ceil(32) * 4;
    let mask = pixels.get(stride * h..).unwrap_or_default();
    let mut rgba = vec![[0u8; 4]; w * h];
    for y in 0..h {
        let row = pixels.get(stride * y..stride * (y + 1))?;
        for x in 0..w {
            let (c, a) = match bpp {
                32 => (&row[4 * x..], row[4 * x + 3]),
                24 => (&row[3 * x..], 255),
                _ => {
                    let bit = x * bpp;
                    let i = (row[bit / 8] as usize >> (8 - bpp - bit % 8)) & ((1 << bpp) - 1);
                    (palette.get(4 * i..4 * i + 4)?, 255)
                }
            };
            rgba[(h - 1 - y) * w + x] = [c[2], c[1], c[0], a];
        }
    }
    // Old 32-bit icons leave the alpha channel empty and only use the mask.
    let use_mask = bpp != 32 || rgba.iter().all(|p| p[3] == 0);
    let mut out = Pixmap::new(w as u32, h as u32)?;
    for y in 0..h {
        for x in 0..w {
            let i = (h - 1 - y) * w + x;
            let [r, g, b, mut a] = rgba[i];
            if use_mask {
                let hidden = mask
                    .get(mask_stride * y + x / 8)
                    .is_some_and(|m| m >> (7 - x % 8) & 1 == 1);
                a = if hidden { 0 } else { 255 };
            }
            out.pixels_mut()[i] = ColorU8::from_rgba(r, g, b, a).premultiply();
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_ico_file_becomes_a_small_png() {
        let picture = image(32, &[], &[10u8, 20, 200, 255].repeat(16));
        let mut ico = vec![0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0];
        ico.extend((picture.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend(picture);
        let png = crate::of_file(std::io::Cursor::new(&ico), 128)
            .unwrap()
            .unwrap();
        assert!(super::is_png(&png));
        for not in [&b"GIF89a"[..], b"MZ", b""] {
            assert!(crate::of_file(std::io::Cursor::new(not), 128).is_ok_and(|i| i.is_none()));
        }
    }

    #[cfg(feature = "packages")]
    #[test]
    fn a_picture_whose_letters_cannot_be_drawn_is_none() {
        let svg = |body: &str| {
            super::svg(
                format!(
                    r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8">{body}</svg>"#
                )
                .as_bytes(),
            )
        };
        let tile = r#"<rect width="8" height="8"/>"#;
        assert!(svg(&format!(r#"{tile}<text x="1" y="7" fill="red">X</text>"#)).is_none());
        assert!(svg("").is_none());
        assert!(svg(&format!(r#"{tile}<path fill="red" d="M1 1h4v4z"/>"#)).is_some());
        assert!(svg(r#"<circle cx="4" cy="4" r="4"/>"#).is_some());
    }

    #[test]
    fn icons_on_a_solid_background_are_told_from_shaped_ones() {
        let draw = |f: &dyn Fn(i32, i32) -> [u8; 4]| {
            let mut p = super::Pixmap::new(64, 64).unwrap();
            for y in 0..64 {
                for x in 0..64 {
                    let [r, g, b, a] = f(x, y);
                    p.pixels_mut()[(y * 64 + x) as usize] =
                        tiny_skia::ColorU8::from_rgba(r, g, b, a).premultiply();
                }
            }
            p.encode_png().unwrap()
        };
        const WHITE: [u8; 4] = [255; 4];
        const BLUE: [u8; 4] = [20, 90, 200, 255];
        const NONE: [u8; 4] = [0; 4];
        let round = |x: i32, y: i32, r: i32| (x - 32).pow(2) + (y - 32).pow(2) < r * r;
        // A full tile, and a mark on white: also a white one.
        assert!(super::solid(&draw(&|_, _| BLUE)));
        assert!(super::solid(&draw(&|x, y| if round(x, y, 20) {
            BLUE
        } else {
            WHITE
        })));
        assert!(super::solid(&draw(&|x, y| if round(x, y, 20) {
            [250; 4]
        } else {
            WHITE
        })));
        // The tile with a hole in it is still a tile.
        assert!(super::solid(&draw(&|x, y| if round(x, y, 10) {
            NONE
        } else {
            BLUE
        })));
        // A picture without transparent parts, whatever its colours.
        assert!(super::solid(&draw(&|x, y| [
            x as u8 * 4,
            y as u8 * 4,
            90,
            255
        ])));
        // A shape of its own: a circle, a tile with rounded corners, as an Android icon is drawn.
        assert!(!super::solid(&draw(&|x, y| if round(x, y, 32) {
            WHITE
        } else {
            NONE
        })));
        let tile = |x: i32, y: i32| {
            let (dx, dy) = ((12 - x).max(x - 51).max(0), (12 - y).max(y - 51).max(0));
            if dx * dx + dy * dy <= 144 {
                BLUE
            } else {
                NONE
            }
        };
        assert!(!super::solid(&draw(&tile)));
        // Opaque corners of different colours, transparent between them.
        assert!(!super::solid(&draw(&|x, y| if round(x, y, 40) {
            NONE
        } else {
            [x as u8 * 4, 0, 0, 255]
        })));
        assert!(super::solid(b"\xFF\xD8\xFF\xE0"));
        assert!(!super::solid(b"GIF89a"));
        assert!(!super::solid(b""));
    }

    #[test]
    fn a_reported_picture_is_a_small_png() {
        let mut p = super::Pixmap::new(48, 48).unwrap();
        p.fill(tiny_skia::Color::from_rgba8(200, 30, 30, 255));
        let good = p.encode_png().unwrap();
        let again = super::reported(&good, 128).unwrap();
        assert!(super::is_png(&again));
        // What isn't pixels is gone.
        let mut tail = good.clone();
        tail.extend(b"<script>");
        assert!(super::reported(&tail, 128).is_none_or(|b| !b.ends_with(b"<script>")));
        assert!(super::reported(&good, 32).is_none());
        assert!(super::reported(&good[..good.len() / 2], 128).is_none());
        assert!(super::reported(b"MZ\x90", 128).is_none());
    }
    /// An image of 16 x 16 pixels in one colour, as `.ico` files hold them.
    fn image(bits: u16, palette: &[[u8; 4]], row: &[u8]) -> Vec<u8> {
        let mut b = vec![];
        for n in [40u32, 16, 32] {
            b.extend(n.to_le_bytes());
        }
        b.extend([1, 0]);
        b.extend(bits.to_le_bytes());
        b.extend([0; 16]);
        b.extend((palette.len() as u32).to_le_bytes());
        b.extend([0; 4]);
        b.extend(palette.iter().flatten());
        b.extend(row.repeat(16));
        b.extend([0; 4 * 16]);
        b
    }

    #[test]
    fn of_one_size_the_picture_with_the_most_colours() {
        let red = image(24, &[], &[0, 0, 255].repeat(16));
        let black = image(1, &[[0; 4], [255; 4]], &[0; 4]);
        for images in [[&red, &black], [&black, &red]] {
            let mut ico = vec![0, 0, 1, 0, 2, 0];
            let mut at = 6 + 2 * 16;
            for i in images {
                ico.extend([16, 16, 0, 0, 1, 0, 0, 0]);
                ico.extend((i.len() as u32).to_le_bytes());
                ico.extend((at as u32).to_le_bytes());
                at += i.len();
            }
            images.iter().for_each(|i| ico.extend(*i));
            let p = super::ico(&ico).unwrap().pixel(0, 0).unwrap();
            assert_eq!((p.red(), p.green(), p.blue(), p.alpha()), (255, 0, 0, 255));
        }
    }
}
