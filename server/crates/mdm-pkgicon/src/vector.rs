// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Android's vector drawings written as SVG, so resvg can draw them: groups, paths, clip paths and
//! gradients. Only numbers, colours and checked path data are copied, never text.

use crate::apk::Apk;
use mdm_apk::xml::{Element, Value};
use std::fmt::Write;

/// The SVG of one drawing, about.
const MAX_SVG: usize = 2 << 20;
const XMLNS: &str = "http://www.w3.org/2000/svg";

struct Svg {
    defs: String,
    body: String,
    ids: usize,
    paths: usize,
}

fn num(e: &Element, id: u32, name: &str, or: f32) -> f32 {
    match e.attr(id, name) {
        Some(Value::Number(n)) if n.is_finite() => n.clamp(-1e6, 1e6),
        _ => or,
    }
}

/// Path data holds commands and numbers only; anything else is refused.
fn path_data(e: &Element) -> Option<&str> {
    match e.attr(0x0101_0405, "pathData") {
        Some(Value::Text(t)) if safe_path(t) => Some(t),
        _ => None,
    }
}

fn safe_path(t: &str) -> bool {
    !t.is_empty()
        && t.bytes().all(|b| {
            b.is_ascii_digit()
                || b.is_ascii_whitespace()
                || b"MmLlHhVvCcSsQqTtAaZzEe.,+-".contains(&b)
        })
}

fn rgb(argb: u32) -> (String, f32) {
    (
        format!("#{:06x}", argb & 0xff_ffff),
        (argb >> 24) as f32 / 255.0,
    )
}

pub fn to_svg(apk: &mut Apk, e: &Element) -> Option<String> {
    let w = num(e, 0x0101_0402, "viewportWidth", 0.0);
    let h = num(e, 0x0101_0403, "viewportHeight", 0.0);
    if w <= 0.0 || h <= 0.0 {
        return None;
    }
    let mut s = Svg {
        defs: String::new(),
        body: String::new(),
        ids: 0,
        paths: 0,
    };
    s.children(apk, e);
    if s.paths == 0 {
        return None;
    }
    let alpha = num(e, 0x0101_031f, "alpha", 1.0).clamp(0.0, 1.0);
    Some(format!(
        r#"<svg xmlns="{XMLNS}" width="{w}" height="{h}" viewBox="0 0 {w} {h}"><defs>{}</defs><g opacity="{alpha}">{}</g></svg>"#,
        s.defs, s.body
    ))
}

/// A square filled with a shape's `<gradient>`.
pub fn shape_gradient(apk: &mut Apk, g: &Element) -> Option<String> {
    let stops = stops(apk, g)?;
    // 0 = left to right, 90 = bottom to top.
    let a = num(g, 0x0101_01a0, "angle", 0.0).to_radians();
    let (dx, dy) = (a.cos() / 2.0, -a.sin() / 2.0);
    let def = if num(g, 0x0101_01a1, "type", 0.0) == 1.0 {
        format!(r#"<radialGradient id="g">{stops}</radialGradient>"#)
    } else {
        format!(
            r#"<linearGradient id="g" x1="{}" y1="{}" x2="{}" y2="{}">{stops}</linearGradient>"#,
            0.5 - dx,
            0.5 - dy,
            0.5 + dx,
            0.5 + dy
        )
    };
    Some(format!(
        r#"<svg xmlns="{XMLNS}" width="108" height="108"><defs>{def}</defs><rect width="108" height="108" fill="url(#g)"/></svg>"#
    ))
}

fn stops(apk: &mut Apk, g: &Element) -> Option<String> {
    let mut list = Vec::new();
    for i in g.children.iter().filter(|c| c.name == "item").take(64) {
        let v = i.attr(0x0101_01a5, "color").cloned()?;
        list.push((num(i, 0x0101_0514, "offset", 0.0), apk.colour(&v)?));
    }
    if list.is_empty() {
        for (at, id, name) in [
            (0.0, 0x0101_019d, "startColor"),
            (0.5, 0x0101_020b, "centerColor"),
            (1.0, 0x0101_019e, "endColor"),
        ] {
            if let Some(v) = g.attr(id, name).cloned() {
                list.push((at, apk.colour(&v)?));
            }
        }
    }
    let mut out = String::new();
    for (at, c) in &list {
        let (c, a) = rgb(*c);
        let at = at.clamp(0.0, 1.0);
        let _ = write!(
            out,
            r#"<stop offset="{at}" stop-color="{c}" stop-opacity="{a}"/>"#
        );
    }
    (!list.is_empty()).then_some(out)
}

impl Svg {
    fn children(&mut self, apk: &mut Apk, e: &Element) {
        let mut clips = 0;
        for c in &e.children {
            match c.name.as_str() {
                "group" => {
                    let n = |id, name, or| num(c, id, name, or);
                    let px = n(0x0101_01b5, "pivotX", 0.0);
                    let py = n(0x0101_01b6, "pivotY", 0.0);
                    let _ = write!(
                        self.body,
                        r#"<g transform="translate({} {}) rotate({}) scale({} {}) translate({} {})">"#,
                        n(0x0101_045a, "translateX", 0.0) + px,
                        n(0x0101_045b, "translateY", 0.0) + py,
                        n(0x0101_0326, "rotation", 0.0),
                        n(0x0101_0324, "scaleX", 1.0),
                        n(0x0101_0325, "scaleY", 1.0),
                        -px,
                        -py
                    );
                    self.children(apk, c);
                    self.body.push_str("</g>");
                }
                // Cuts everything that follows it in the same group.
                "clip-path" => {
                    if let Some(d) = path_data(c).filter(|d| self.room(d)) {
                        self.ids += 1;
                        let id = self.ids;
                        let _ = write!(
                            self.defs,
                            r#"<clipPath id="i{id}"><path d="{d}"/></clipPath>"#
                        );
                        let _ = write!(self.body, r#"<g clip-path="url(#i{id})">"#);
                        clips += 1;
                    }
                }
                "path" => self.path(apk, c),
                _ => {}
            }
        }
        for _ in 0..clips {
            self.body.push_str("</g>");
        }
    }

    fn room(&self, d: &str) -> bool {
        self.defs.len() + self.body.len() + d.len() <= MAX_SVG
    }

    /// `fill` and `fill-opacity` (or the `stroke` ones) for a colour or a gradient.
    fn paint(
        &mut self,
        apk: &mut Apk,
        kind: &str,
        v: Option<&Value>,
        alpha: f32,
    ) -> Option<String> {
        let v = v?;
        if let Some(c) = apk.colour(v) {
            let (c, a) = rgb(c);
            let a = a * alpha;
            return Some(format!(r#" {kind}="{c}" {kind}-opacity="{a}""#));
        }
        let Value::Ref(id) = v else { return None };
        let g = apk.element(*id).filter(|g| g.name == "gradient")?;
        let stops = stops(apk, &g)?;
        self.ids += 1;
        let id = self.ids;
        let n = |id, name| num(&g, id, name, 0.0);
        let _ = if n(0x0101_01a1, "type") == 1.0 {
            write!(
                self.defs,
                r#"<radialGradient id="i{id}" gradientUnits="userSpaceOnUse" cx="{}" cy="{}" r="{}">{stops}</radialGradient>"#,
                n(0x0101_01a2, "centerX"),
                n(0x0101_01a3, "centerY"),
                n(0x0101_01a4, "gradientRadius").max(0.001)
            )
        } else {
            write!(
                self.defs,
                r#"<linearGradient id="i{id}" gradientUnits="userSpaceOnUse" x1="{}" y1="{}" x2="{}" y2="{}">{stops}</linearGradient>"#,
                n(0x0101_0510, "startX"),
                n(0x0101_0511, "startY"),
                n(0x0101_0512, "endX"),
                n(0x0101_0513, "endY")
            )
        };
        Some(format!(r#" {kind}="url(#i{id})" {kind}-opacity="{alpha}""#))
    }

    fn path(&mut self, apk: &mut Apk, e: &Element) {
        let Some(d) = path_data(e).filter(|d| self.room(d)) else {
            return;
        };
        let alpha = |id, name| num(e, id, name, 1.0).clamp(0.0, 1.0);
        let fill = self.paint(
            apk,
            "fill",
            e.attr(0x0101_0404, "fillColor"),
            alpha(0x0101_04cc, "fillAlpha"),
        );
        let stroke = self.paint(
            apk,
            "stroke",
            e.attr(0x0101_0406, "strokeColor"),
            alpha(0x0101_04cb, "strokeAlpha"),
        );
        if fill.is_none() && stroke.is_none() {
            return;
        }
        let pick = |id, name, of: [&'static str; 3]| of[(num(e, id, name, 0.0) as usize).min(2)];
        let rule = if num(e, 0x0101_051e, "fillType", 0.0) == 1.0 {
            "evenodd"
        } else {
            "nonzero"
        };
        let _ = write!(
            self.body,
            r#"<path d="{d}" fill-rule="{rule}"{}{} stroke-width="{}" stroke-linecap="{}" stroke-linejoin="{}" stroke-miterlimit="{}"/>"#,
            fill.unwrap_or_else(|| r#" fill="none""#.into()),
            stroke.unwrap_or_default(),
            num(e, 0x0101_0407, "strokeWidth", 0.0).max(0.0),
            pick(0x0101_040b, "strokeLineCap", ["butt", "round", "square"]),
            pick(0x0101_040c, "strokeLineJoin", ["miter", "round", "bevel"]),
            num(e, 0x0101_040d, "strokeMiterLimit", 4.0).max(1.0),
        );
        self.paths += 1;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn path_data_holds_nothing_but_paths() {
        assert!(super::safe_path("M0,0 h108v108H0z"));
        assert!(super::safe_path("m1.5-2e-3 a1 1 0 0 1 3 4"));
        assert!(!super::safe_path(""));
        assert!(!super::safe_path("M0 0\"/><image href=\"x"));
    }
}
