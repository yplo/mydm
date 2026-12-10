// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icon sets of web apps (docs/contracts/v1.md §28.3): from one square PNG (at least 512 px) or
//! SVG (at most 1 MB) the server makes every PNG size, the maskable sizes with a 20 % safe zone and
//! a Windows `.ico`. SVGs are rendered by resvg without text, fonts, scripts or anything outside
//! the file; the SVG itself never reaches devices. Without an upload a plain icon is drawn.
//! Icons found on a site ([`make_found`]) may also be `.ico` files, small or not square; they come
//! from outside, so their dimensions are checked before anything is decoded.
//! Pure functions: the handler stores what they return.

use mdm_core::web_apps::{ICO_SIZES, MASKABLE_SIZES, PNG_SIZES};
use resvg::tiny_skia::{
    Color, ColorU8, FillRule, FilterQuality, Paint, PathBuilder, Pixmap, PixmapPaint, Rect, Stroke,
    Transform,
};
use resvg::usvg;

pub const MAX_SVG: usize = 1 << 20;
pub const MAX_PNG: usize = 8 << 20;
pub const MIN_PNG_PX: u32 = 512;
/// Limits for icons found on a site: largest side, smallest side, largest SVG.
const MAX_FOUND_PX: u32 = 2048;
const MIN_FOUND_PX: u32 = 16;
const MAX_FOUND_SVG: usize = 256 << 10;
/// What an SVG counts as beside PNGs when the best found icon is picked (as in
/// `mdm_feeds::site_icons`).
const SVG_PX: u32 = 256;

/// One file of a made icon set, before it is stored.
pub struct Made {
    pub bytes: Vec<u8>,
    pub px: u32,
    /// `png` or `ico`.
    pub format: &'static str,
    /// `any` or `maskable`.
    pub purpose: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum IconError {
    /// Not a PNG or SVG by its bytes.
    Format,
    TooLarge,
    NotSquare,
    TooSmall,
    /// The SVG has something that isn't allowed (script, outside reference, image, text).
    Unsafe(&'static str),
    Unreadable(String),
}

impl std::fmt::Display for IconError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format => write!(f, "the icon must be a PNG or an SVG"),
            Self::TooLarge => write!(f, "the icon is too large (PNG 8 MB, SVG 1 MB)"),
            Self::NotSquare => write!(f, "the icon must be square"),
            Self::TooSmall => write!(
                f,
                "a PNG icon must be at least {MIN_PNG_PX} × {MIN_PNG_PX} pixels"
            ),
            Self::Unsafe(what) => write!(f, "the SVG contains {what}, which isn't allowed"),
            Self::Unreadable(e) => write!(f, "the icon can't be read: {e}"),
        }
    }
}

enum Source {
    Png(Pixmap),
    Svg(Box<usvg::Tree>),
}

pub fn is_png(b: &[u8]) -> bool {
    b.starts_with(b"\x89PNG\r\n\x1a\n")
}

fn looks_svg(b: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&b[..b.len().min(1024)]).to_ascii_lowercase();
    head.contains("<svg")
}

/// Refuse anything an SVG could use to reach outside itself or run code. Strict on purpose: an
/// icon needs none of it.
fn check_svg(text: &str) -> Result<(), IconError> {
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
            return Err(IconError::Unsafe(what));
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
                return Err(IconError::Unsafe("a reference outside the file"));
            }
        }
    }
    Ok(())
}

fn read(bytes: &[u8]) -> Result<Source, IconError> {
    if is_png(bytes) {
        if bytes.len() > MAX_PNG {
            return Err(IconError::TooLarge);
        }
        let p = Pixmap::decode_png(bytes).map_err(|e| IconError::Unreadable(e.to_string()))?;
        if p.width() != p.height() {
            return Err(IconError::NotSquare);
        }
        if p.width() < MIN_PNG_PX {
            return Err(IconError::TooSmall);
        }
        return Ok(Source::Png(p));
    }
    if looks_svg(bytes) {
        if bytes.len() > MAX_SVG {
            return Err(IconError::TooLarge);
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| IconError::Unreadable("not UTF-8".into()))?;
        check_svg(text)?;
        let tree = usvg::Tree::from_data(bytes, &usvg::Options::default())
            .map_err(|e| IconError::Unreadable(e.to_string()))?;
        let s = tree.size();
        if (s.width() - s.height()).abs() > 0.5 {
            return Err(IconError::NotSquare);
        }
        return Ok(Source::Svg(Box::new(tree)));
    }
    Err(IconError::Format)
}

/// Width and height in a PNG's header, before anything is decoded.
fn png_size(b: &[u8]) -> Option<(u32, u32)> {
    let n = |i: usize| Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?));
    (is_png(b) && b.get(12..16)? == b"IHDR").then_some(())?;
    Some((n(16)?, n(20)?))
}

fn found_png(b: &[u8]) -> Result<Pixmap, IconError> {
    let (w, h) = png_size(b).ok_or(IconError::Format)?;
    if w.max(h) > MAX_FOUND_PX {
        return Err(IconError::TooLarge);
    }
    if w.min(h) < MIN_FOUND_PX {
        return Err(IconError::TooSmall);
    }
    Pixmap::decode_png(b).map_err(|e| IconError::Unreadable(e.to_string()))
}

/// The largest readable image of a `.ico` (PNG or bitmap entries).
fn found_ico(b: &[u8]) -> Result<Pixmap, IconError> {
    let bad = || IconError::Unreadable("damaged .ico".into());
    let u16_at = |i: usize| {
        b.get(i..i + 2)
            .map(|x| u16::from_le_bytes([x[0], x[1]]) as usize)
    };
    let u32_at = |i: usize| {
        b.get(i..i + 4)
            .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize)
    };
    let count = u16_at(4).ok_or_else(bad)?.min(64);
    let mut best: Option<Pixmap> = None;
    for i in 0..count {
        let e = 6 + 16 * i;
        let (Some(len), Some(at)) = (u32_at(e + 8), u32_at(e + 12)) else {
            break;
        };
        let Some(data) = at.checked_add(len).and_then(|end| b.get(at..end)) else {
            continue;
        };
        let p = if is_png(data) {
            found_png(data).ok()
        } else {
            bitmap(data)
        };
        if let Some(p) = p.filter(|p| p.width().min(p.height()) >= MIN_FOUND_PX) {
            if best.as_ref().is_none_or(|b| p.width() >= b.width()) {
                best = Some(p);
            }
        }
    }
    best.ok_or_else(bad)
}

/// A device-independent bitmap as `.ico` files hold them: uncompressed, bottom-up, followed by a
/// 1-bit mask of transparent pixels.
fn bitmap(d: &[u8]) -> Option<Pixmap> {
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

/// An icon file from a site, and how many pixels it is worth.
fn read_found(b: &[u8]) -> Result<(Source, u32), IconError> {
    if b.starts_with(&[0, 0, 1, 0]) || is_png(b) {
        let p = if is_png(b) {
            found_png(b)?
        } else {
            found_ico(b)?
        };
        let px = p.width().min(p.height());
        return Ok((Source::Png(p), px));
    }
    if !looks_svg(b) {
        return Err(IconError::Format);
    }
    if b.len() > MAX_FOUND_SVG {
        return Err(IconError::TooLarge);
    }
    let text = std::str::from_utf8(b).map_err(|_| IconError::Unreadable("not UTF-8".into()))?;
    check_svg(text)?;
    // A few nested copies, patterns or filters can cost any amount of memory and time.
    let t = text.to_ascii_lowercase();
    if ["<use", "<pattern", "<filter", "<mask"]
        .iter()
        .any(|x| t.contains(x))
    {
        return Err(IconError::Unsafe("copies, patterns, masks or filters"));
    }
    let tree = usvg::Tree::from_data(b, &usvg::Options::default())
        .map_err(|e| IconError::Unreadable(e.to_string()))?;
    Ok((Source::Svg(Box::new(tree)), SVG_PX))
}

/// Make the set from the best of the icon files found on a site (given best first; the largest
/// readable one wins). Returns which file it was. Icons from sites are drawn on the background
/// colour or white, never on the theme colour, which is often the logo's own.
pub fn make_found(
    files: &[Vec<u8>],
    background: Option<&str>,
) -> Result<(usize, Vec<Made>), IconError> {
    let mut best: Option<(usize, Source, u32)> = None;
    let mut error = IconError::Format;
    for (i, b) in files.iter().enumerate() {
        match read_found(b) {
            Ok((src, px)) => {
                let px = px.min(512);
                if best.as_ref().is_none_or(|(_, _, held)| px > *held) {
                    best = Some((i, src, px));
                }
            }
            Err(e) => error = e,
        }
    }
    let (i, src, _) = best.ok_or(error)?;
    let set = make_set(&src, parse_colour(background).unwrap_or(Color::WHITE))?;
    Ok((i, set))
}

/// Halve a pixmap with bilinear filtering (keeps small sizes from aliasing).
fn halve(p: &Pixmap) -> Pixmap {
    let mut out = Pixmap::new((p.width() / 2).max(1), (p.height() / 2).max(1)).expect("size");
    let paint = PixmapPaint {
        quality: FilterQuality::Bilinear,
        ..PixmapPaint::default()
    };
    out.draw_pixmap(
        0,
        0,
        p.as_ref(),
        &paint,
        Transform::from_scale(0.5, 0.5),
        None,
    );
    out
}

/// A square of `n` pixels with rounded corners.
fn rounded(n: f32) -> resvg::tiny_skia::Path {
    let r = n * 0.1875;
    let mut pb = PathBuilder::new();
    pb.move_to(r, 0.0);
    pb.line_to(n - r, 0.0);
    pb.quad_to(n, 0.0, n, r);
    pb.line_to(n, n - r);
    pb.quad_to(n, n, n - r, n);
    pb.line_to(r, n);
    pb.quad_to(0.0, n, 0.0, n - r);
    pb.line_to(0.0, r);
    pb.quad_to(0.0, 0.0, r, 0.0);
    pb.close();
    pb.finish().expect("path")
}

/// The source drawn into the middle of an `n` × `n` square, inset by `inset` pixels on every side.
/// `fill` covers the whole square (maskable icons). An image so small that filling the square
/// would only blur it is drawn at half size on a tile in `tile`'s colour.
fn render(src: &Source, n: u32, inset: f32, fill: bool, tile: Color) -> Pixmap {
    let mut out = Pixmap::new(n, n).expect("size");
    if fill {
        out.fill(tile);
    }
    let mut inner = n as f32 - 2.0 * inset;
    match src {
        Source::Svg(tree) => {
            let s = tree.size();
            let k = inner / s.width().max(s.height());
            let x = (n as f32 - s.width() * k) / 2.0;
            let y = (n as f32 - s.height() * k) / 2.0;
            resvg::render(
                tree,
                Transform::from_scale(k, k).post_translate(x, y),
                &mut out.as_mut(),
            );
        }
        Source::Png(p) => {
            if p.width().max(p.height()) * 3 < n {
                if !fill {
                    let mut paint = Paint::default();
                    paint.set_color(tile);
                    paint.anti_alias = true;
                    out.fill_path(
                        &rounded(n as f32),
                        &paint,
                        FillRule::Winding,
                        Transform::identity(),
                        None,
                    );
                }
                inner = n as f32 / 2.0;
            }
            let mut cur = p.clone();
            while cur.width().max(cur.height()) as f32 > inner * 2.0 {
                cur = halve(&cur);
            }
            let (w, h) = (cur.width() as f32, cur.height() as f32);
            let k = inner / w.max(h);
            let paint = PixmapPaint {
                quality: FilterQuality::Bicubic,
                ..PixmapPaint::default()
            };
            out.draw_pixmap(
                0,
                0,
                cur.as_ref(),
                &paint,
                Transform::from_scale(k, k)
                    .post_translate((n as f32 - w * k) / 2.0, (n as f32 - h * k) / 2.0),
                None,
            );
        }
    }
    out
}

fn parse_colour(c: Option<&str>) -> Option<Color> {
    let c = c?.strip_prefix('#')?;
    if c.len() != 6 {
        return None;
    }
    let v = u32::from_str_radix(c, 16).ok()?;
    Some(Color::from_rgba8(
        (v >> 16) as u8,
        (v >> 8) as u8,
        v as u8,
        255,
    ))
}

/// A plain icon for entries without an upload: a rounded tile in the theme colour with a white
/// globe (the server has no fonts, so no letter).
fn default_source(theme: Option<&str>) -> Source {
    let n = 512u32;
    let mut p = Pixmap::new(n, n).expect("size");
    let bg = parse_colour(theme).unwrap_or(Color::from_rgba8(0x25, 0x63, 0xeb, 255));
    let mut paint = Paint::default();
    paint.set_color(bg);
    paint.anti_alias = true;
    let tile = rounded(n as f32);
    p.fill_path(
        &tile,
        &paint,
        FillRule::Winding,
        Transform::identity(),
        None,
    );
    let mut white = Paint::default();
    white.set_color(Color::WHITE);
    white.anti_alias = true;
    let stroke = Stroke {
        width: 22.0,
        ..Stroke::default()
    };
    let (cx, cy, rad) = (256.0, 256.0, 150.0);
    let circle = PathBuilder::from_circle(cx, cy, rad).expect("circle");
    p.stroke_path(&circle, &white, &stroke, Transform::identity(), None);
    if let Some(oval) = PathBuilder::from_oval(
        Rect::from_xywh(cx - 62.0, cy - rad, 124.0, 2.0 * rad).expect("rect"),
    ) {
        p.stroke_path(&oval, &white, &stroke, Transform::identity(), None);
    }
    for y in [cy - 60.0, cy + 60.0] {
        let half = (rad * rad - (y - cy) * (y - cy)).sqrt();
        let mut pb = PathBuilder::new();
        pb.move_to(cx - half, y);
        pb.line_to(cx + half, y);
        if let Some(line) = pb.finish() {
            p.stroke_path(&line, &white, &stroke, Transform::identity(), None);
        }
    }
    let mut pb = PathBuilder::new();
    pb.move_to(cx - rad, cy);
    pb.line_to(cx + rad, cy);
    if let Some(line) = pb.finish() {
        p.stroke_path(&line, &white, &stroke, Transform::identity(), None);
    }
    Source::Png(p)
}

/// A `.ico` holding PNG images (Windows Vista and later read PNG entries at every size).
pub fn ico(pngs: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0, 0, 1, 0]);
    out.extend_from_slice(&(pngs.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * pngs.len() as u32;
    for (px, data) in pngs {
        let d = if *px >= 256 { 0 } else { *px as u8 };
        out.extend_from_slice(&[d, d, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes()); // colour planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, data) in pngs {
        out.extend_from_slice(data);
    }
    out
}

fn png(p: &Pixmap) -> Result<Vec<u8>, IconError> {
    p.encode_png()
        .map_err(|e| IconError::Unreadable(e.to_string()))
}

/// Make the whole set from an upload, or the plain icon when `upload` is `None`. Maskable icons get
/// the background colour (else the theme colour, else white) behind a 20 % safe zone.
pub fn make(
    upload: Option<&[u8]>,
    theme: Option<&str>,
    background: Option<&str>,
) -> Result<Vec<Made>, IconError> {
    let src = match upload {
        Some(b) => read(b)?,
        None => default_source(theme),
    };
    let bg = parse_colour(background)
        .or_else(|| parse_colour(theme))
        .unwrap_or(Color::WHITE);
    make_set(&src, bg)
}

fn make_set(src: &Source, bg: Color) -> Result<Vec<Made>, IconError> {
    let mut out = Vec::new();
    let mut ico_parts = Vec::new();
    for &n in PNG_SIZES {
        let bytes = png(&render(src, n, 0.0, false, bg))?;
        if ICO_SIZES.contains(&n) {
            ico_parts.push((n, bytes.clone()));
        }
        out.push(Made {
            bytes,
            px: n,
            format: "png",
            purpose: "any",
        });
    }
    for &n in MASKABLE_SIZES {
        out.push(Made {
            bytes: png(&render(src, n, n as f32 * 0.1, true, bg))?,
            px: n,
            format: "png",
            purpose: "maskable",
        });
    }
    out.push(Made {
        bytes: ico(&ico_parts),
        px: *ICO_SIZES.last().expect("sizes"),
        format: "ico",
        purpose: "any",
    });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
      <defs><linearGradient id="g"><stop offset="0" stop-color="#f00"/><stop offset="1" stop-color="#00f"/></linearGradient></defs>
      <rect width="64" height="64" fill="url(#g)"/><circle cx="32" cy="32" r="20" fill="#fff"/></svg>"##;

    fn png_of(n: u32) -> Vec<u8> {
        let mut p = Pixmap::new(n, n).unwrap();
        p.fill(Color::from_rgba8(10, 200, 30, 255));
        p.encode_png().unwrap()
    }

    fn check_set(set: &[Made]) {
        assert_eq!(set.len(), PNG_SIZES.len() + MASKABLE_SIZES.len() + 1);
        for m in set.iter().filter(|m| m.format == "png") {
            let p = Pixmap::decode_png(&m.bytes).unwrap();
            assert_eq!((p.width(), p.height()), (m.px, m.px));
        }
        let ico = set.iter().find(|m| m.format == "ico").unwrap();
        assert_eq!(&ico.bytes[..4], &[0, 0, 1, 0]);
        assert_eq!(
            u16::from_le_bytes([ico.bytes[4], ico.bytes[5]]) as usize,
            ICO_SIZES.len()
        );
    }

    #[test]
    fn svg_png_and_default_icons_make_every_size() {
        check_set(&make(Some(SVG.as_bytes()), None, None).unwrap());
        check_set(&make(Some(&png_of(512)), Some("#112233"), None).unwrap());
        check_set(&make(None, Some("#112233"), Some("#ffffff")).unwrap());
    }

    #[test]
    fn maskable_icons_keep_a_safe_zone() {
        let set = make(Some(&png_of(600)), None, Some("#000000")).unwrap();
        let m = set
            .iter()
            .find(|m| m.purpose == "maskable" && m.px == 192)
            .unwrap();
        let p = Pixmap::decode_png(&m.bytes).unwrap();
        let corner = p.pixel(2, 2).unwrap();
        assert_eq!((corner.red(), corner.green(), corner.blue()), (0, 0, 0));
        let centre = p.pixel(96, 96).unwrap();
        assert!(centre.green() > 150, "the icon is drawn in the middle");
    }

    fn at(set: &[Made], purpose: &str, n: u32, x: u32, y: u32) -> [u8; 4] {
        let m = set
            .iter()
            .find(|m| m.purpose == purpose && m.px == n && m.format == "png")
            .unwrap();
        let p = Pixmap::decode_png(&m.bytes).unwrap();
        let c = p.pixel(x, y).unwrap().demultiply();
        [c.red(), c.green(), c.blue(), c.alpha()]
    }

    /// A 16 × 16 bitmap icon: red, with the top left pixel hidden by the mask.
    fn old_ico(bpp: usize) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&40u32.to_le_bytes());
        d.extend_from_slice(&16u32.to_le_bytes());
        d.extend_from_slice(&32u32.to_le_bytes());
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&(bpp as u16).to_le_bytes());
        d.extend_from_slice(&[0; 24]);
        if bpp == 4 {
            d.extend_from_slice(&[0, 0, 0, 0, 0, 0, 255, 0]);
            d.extend_from_slice(&[0; 56]);
            d.extend_from_slice(&[0x11; 16 * 8]);
        } else {
            for _ in 0..256 {
                d.extend_from_slice(&[0, 0, 255, 0][..bpp / 8]);
            }
        }
        for y in 0..16 {
            d.extend_from_slice(&[if y == 15 { 0x80 } else { 0 }, 0, 0, 0]);
        }
        let mut out = vec![0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, bpp as u8, 0];
        out.extend_from_slice(&(d.len() as u32).to_le_bytes());
        out.extend_from_slice(&22u32.to_le_bytes());
        out.extend_from_slice(&d);
        out
    }

    #[test]
    fn found_icons_may_be_small_old_or_wide() {
        for bpp in [4, 24, 32] {
            let (_, set) = make_found(&[old_ico(bpp)], None).unwrap();
            check_set(&set);
            assert_eq!(at(&set, "any", 16, 8, 8), [255, 0, 0, 255], "{bpp} bits");
            assert_eq!(at(&set, "any", 16, 0, 0)[3], 0, "{bpp} bits: the mask");
            // Large sizes: on a white tile with transparent corners.
            assert_eq!(at(&set, "any", 512, 0, 0)[3], 0);
            assert_eq!(at(&set, "any", 512, 60, 256), [255; 4]);
            assert_eq!(at(&set, "any", 512, 256, 256), [255, 0, 0, 255]);
        }
        // The largest file wins, whatever its place; a wide one is centred.
        let mut wide = Pixmap::new(300, 150).unwrap();
        wide.fill(Color::from_rgba8(0, 0, 255, 255));
        let wide = wide.encode_png().unwrap();
        let (i, set) = make_found(&[old_ico(32), b"junk".to_vec(), wide], Some("#000000")).unwrap();
        assert_eq!(i, 2);
        assert_eq!(at(&set, "any", 256, 128, 128), [0, 0, 255, 255]);
        assert_eq!(at(&set, "any", 256, 128, 10)[3], 0);
        assert_eq!(at(&set, "maskable", 192, 96, 4), [0, 0, 0, 255]);
        // Our own .ico files are read back.
        let own = make(Some(&png_of(512)), None, None).unwrap().pop().unwrap();
        assert_eq!(found_ico(&own.bytes).unwrap().width(), 256);
    }

    #[test]
    fn hostile_found_icons_are_refused() {
        // A header that claims a huge image is refused before decoding.
        let mut huge = png_of(16);
        huge[16..20].copy_from_slice(&60_000u32.to_be_bytes());
        assert_eq!(make_found(&[huge], None).err(), Some(IconError::TooLarge));
        let copies = r##"<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><g id="a"/><use href="#a"/></svg>"##;
        assert!(matches!(
            make_found(&[copies.as_bytes().to_vec()], None),
            Err(IconError::Unsafe(_))
        ));
        // Cut anywhere, an .ico is an error or an icon, never a panic.
        let ico = old_ico(4);
        for n in 0..ico.len() {
            let _ = make_found(&[ico[..n].to_vec()], None);
        }
        assert!(make_found(&[], None).is_err());
    }

    #[test]
    fn bad_uploads_are_refused() {
        assert_eq!(
            make(Some(b"GIF89a...."), None, None).err(),
            Some(IconError::Format)
        );
        assert_eq!(
            make(Some(&png_of(256)), None, None).err(),
            Some(IconError::TooSmall)
        );
        let mut p = Pixmap::new(600, 512).unwrap();
        p.fill(Color::WHITE);
        assert_eq!(
            make(Some(&p.encode_png().unwrap()), None, None).err(),
            Some(IconError::NotSquare)
        );
        for bad in [
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><script>x()</script></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="8" height="8"><use xlink:href="http://evil/x.svg#a"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><image href="file:///etc/passwd"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><rect fill="url(http://evil/p)"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><text>A</text></svg>"#,
        ] {
            assert!(
                matches!(
                    make(Some(bad.as_bytes()), None, None),
                    Err(IconError::Unsafe(_))
                ),
                "{bad}"
            );
        }
        let wide = r#"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="8"><rect width="16" height="8"/></svg>"#;
        assert_eq!(
            make(Some(wide.as_bytes()), None, None).err(),
            Some(IconError::NotSquare)
        );
    }
}
