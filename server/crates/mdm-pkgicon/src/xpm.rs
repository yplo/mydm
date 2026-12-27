// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! XPM pictures, the older icon format of Linux desktops: C source text with a size line, a line
//! per colour and a line per row, each in quotes. Only the strings are read, nothing is compiled.

use std::collections::HashMap;
use tiny_skia::{ColorU8, Pixmap};

/// Most colours of a picture; real icons have a few hundred.
const MAX_COLOURS: usize = 1 << 16;

pub fn is_xpm(b: &[u8]) -> bool {
    b.trim_ascii_start().starts_with(b"/* XPM */")
}

/// The picture, or `None` when it is damaged, too large, or has a colour this doesn't know: a
/// picture in wrong colours is worse than none.
pub fn read(b: &[u8]) -> Option<Pixmap> {
    let mut lines = strings(b);
    let head = std::str::from_utf8(lines.next()?).ok()?;
    // Width, height, colours, characters per pixel; a hot spot may follow.
    let mut n = head.split_ascii_whitespace().map(str::parse::<usize>);
    let mut next = || n.next()?.ok();
    let (w, h, colours, each) = (next()?, next()?, next()?, next()?);
    let side = 1..=crate::raster::MAX_PX as usize;
    if !side.contains(&w)
        || !side.contains(&h)
        || !(1..=MAX_COLOURS).contains(&colours)
        || !(1..=4).contains(&each)
        || b.len() < w * h * each
    {
        return None;
    }
    let mut palette = HashMap::new();
    for _ in 0..colours {
        let (key, rest) = lines.next()?.split_at_checked(each)?;
        palette.insert(key, colour(std::str::from_utf8(rest).ok()?)?);
    }
    let mut out = Pixmap::new(w as u32, h as u32)?;
    for row in out.pixels_mut().chunks_exact_mut(w) {
        let line = lines.next()?.get(..w * each)?;
        for (p, key) in row.iter_mut().zip(line.chunks_exact(each)) {
            *p = palette.get(key)?.premultiply();
        }
    }
    Some(out)
}

/// The quoted strings, comments between them left out.
fn strings(mut b: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || loop {
        let at = b.iter().position(|c| *c == b'"' || *c == b'/')?;
        let rest = &b[at + 1..];
        if b[at] == b'"' {
            let end = rest.iter().position(|c| *c == b'"')?;
            b = &rest[end + 1..];
            return Some(&rest[..end]);
        }
        b = match rest.strip_prefix(b"*") {
            Some(comment) => &comment[comment.windows(2).position(|c| c == b"*/")? + 2..],
            None => rest,
        };
    })
}

/// The colour for colour screens out of a line such as ` c #0E0000` or `s None c None m white`.
fn colour(line: &str) -> Option<ColorU8> {
    let mut words = line.split_ascii_whitespace();
    words.find(|w| *w == "c")?;
    let name = words.next()?.to_ascii_lowercase();
    let grey = |n: u8| ColorU8::from_rgba(n, n, n, 255);
    if let Some(hex) = name.strip_prefix('#') {
        // One to four digits for each part; the first two count.
        if !hex.is_ascii() || !matches!(hex.len(), 3 | 6 | 9 | 12) {
            return None;
        }
        let digits = hex.len() / 3;
        let part = |i: usize| {
            let v = u8::from_str_radix(&hex[i * digits..i * digits + digits.min(2)], 16).ok()?;
            Some(if digits == 1 { v * 17 } else { v })
        };
        return Some(ColorU8::from_rgba(part(0)?, part(1)?, part(2)?, 255));
    }
    Some(match name.as_str() {
        "none" | "transparent" => ColorU8::from_rgba(0, 0, 0, 0),
        "black" => grey(0),
        "white" => grey(255),
        "gray" | "grey" => grey(190),
        "red" => ColorU8::from_rgba(255, 0, 0, 255),
        "green" => ColorU8::from_rgba(0, 255, 0, 255),
        "blue" => ColorU8::from_rgba(0, 0, 255, 255),
        "yellow" => ColorU8::from_rgba(255, 255, 0, 255),
        "cyan" => ColorU8::from_rgba(0, 255, 255, 255),
        "magenta" => ColorU8::from_rgba(255, 0, 255, 255),
        _ => {
            // gray0 to gray100
            let n = name.strip_prefix("gray").or(name.strip_prefix("grey"))?;
            let n = n.parse::<u16>().ok().filter(|n| *n <= 100)?;
            grey(((n * 255 + 50) / 100) as u8)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: &str = r##"/* XPM */
static char *a[] = {
/* "not a line" */
"2 2 4 2 0 0",
"   c None",
".  s x c #0E10FF m white",
"/* c gray50",
"X  c #F00",
". X ",
"  /*",
};"##;

    fn rgba(p: &Pixmap, x: u32, y: u32) -> [u8; 4] {
        let c = p.pixel(x, y).unwrap().demultiply();
        [c.red(), c.green(), c.blue(), c.alpha()]
    }

    #[test]
    fn colours_transparency_and_comments() {
        let p = read(SMALL.as_bytes()).unwrap();
        assert!(is_xpm(SMALL.as_bytes()));
        assert_eq!(rgba(&p, 0, 0), [14, 16, 255, 255]);
        assert_eq!(rgba(&p, 1, 0), [255, 0, 0, 255]);
        assert_eq!(rgba(&p, 0, 1), [0, 0, 0, 0]);
        assert_eq!(rgba(&p, 1, 1), [128, 128, 128, 255]);
    }

    #[test]
    fn long_colours_keep_their_first_digits() {
        let c = colour(" c #1234ABCD00FF").unwrap();
        assert_eq!((c.red(), c.green(), c.blue()), (0x12, 0xAB, 0));
        assert!(colour(" c #12").is_none());
        assert!(colour(" c papaya whip").is_none());
        assert!(colour(" c #é1234").is_none());
    }

    #[test]
    fn damaged_or_huge_pictures_give_nothing() {
        for (from, to) in [
            ("2 2 4 2", "2048 2048 4 2"),
            ("2 2 4 2", "99999999999 2 4 2"),
            ("2 2 4 2", "2 2 99999999 2"),
            ("2 2 4 2", "2 2 4 0"),
            ("2 2 4 2", "0 2 4 2"),
            ("\". X \"", "\".\""),
            ("\". X \"", "\"??X \""),
            ("gray50", "gray500"),
        ] {
            assert!(SMALL.contains(from));
            assert!(read(SMALL.replace(from, to).as_bytes()).is_none(), "{to}");
        }
        for cut in 0..SMALL.len() {
            let _ = read(&SMALL.as_bytes()[..cut]);
        }
    }
}
