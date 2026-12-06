// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icon sets of web apps (docs/contracts/v1.md §28.3): from one square PNG (at least 512 px) or
//! SVG (at most 1 MB) the server makes every PNG size, the maskable sizes with a 20 % safe zone and
//! a Windows `.ico`. SVGs are rendered by resvg without text, fonts, scripts or anything outside
//! the file; the SVG itself never reaches devices. Without an upload a plain icon is drawn.
//! Pure functions: the handler stores what they return.

use mdm_core::web_apps::{ICO_SIZES, MASKABLE_SIZES, PNG_SIZES};
use resvg::tiny_skia::{
    Color, FillRule, FilterQuality, Paint, PathBuilder, Pixmap, PixmapPaint, Rect, Stroke,
    Transform,
};
use resvg::usvg;

pub const MAX_SVG: usize = 1 << 20;
pub const MAX_PNG: usize = 8 << 20;
pub const MIN_PNG_PX: u32 = 512;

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

/// Halve a pixmap with bilinear filtering (keeps small sizes from aliasing).
fn halve(p: &Pixmap) -> Pixmap {
    let n = (p.width() / 2).max(1);
    let mut out = Pixmap::new(n, n).expect("size");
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

/// The source drawn into an `n` × `n` square, inset by `inset` pixels on every side.
fn render(src: &Source, n: u32, inset: f32, background: Option<Color>) -> Pixmap {
    let mut out = Pixmap::new(n, n).expect("size");
    if let Some(c) = background {
        out.fill(c);
    }
    let inner = n as f32 - 2.0 * inset;
    match src {
        Source::Svg(tree) => {
            let s = tree.size();
            let k = inner / s.width();
            resvg::render(
                tree,
                Transform::from_scale(k, k).post_translate(inset, inset),
                &mut out.as_mut(),
            );
        }
        Source::Png(p) => {
            let mut cur = p.clone();
            while cur.width() as f32 > inner * 2.0 {
                cur = halve(&cur);
            }
            let k = inner / cur.width() as f32;
            let paint = PixmapPaint {
                quality: FilterQuality::Bicubic,
                ..PixmapPaint::default()
            };
            out.draw_pixmap(
                0,
                0,
                cur.as_ref(),
                &paint,
                Transform::from_scale(k, k).post_translate(inset, inset),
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
    let r = 96.0;
    let (w, h) = (n as f32, n as f32);
    let mut pb = PathBuilder::new();
    pb.move_to(r, 0.0);
    pb.line_to(w - r, 0.0);
    pb.quad_to(w, 0.0, w, r);
    pb.line_to(w, h - r);
    pb.quad_to(w, h, w - r, h);
    pb.line_to(r, h);
    pb.quad_to(0.0, h, 0.0, h - r);
    pb.line_to(0.0, r);
    pb.quad_to(0.0, 0.0, r, 0.0);
    pb.close();
    let tile = pb.finish().expect("path");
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
    let mut out = Vec::new();
    let mut ico_parts = Vec::new();
    for &n in PNG_SIZES {
        let bytes = png(&render(&src, n, 0.0, None))?;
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
    let bg = parse_colour(background)
        .or_else(|| parse_colour(theme))
        .unwrap_or(Color::WHITE);
    for &n in MASKABLE_SIZES {
        out.push(Made {
            bytes: png(&render(&src, n, n as f32 * 0.1, Some(bg)))?,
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
