// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The launcher icon of an APK: `android:icon` in the manifest names a resource with a picture per
//! screen density and, since Android 8, an adaptive icon of two layers. The layers are
//! drawn, cut to a rounded square, since that is sharper than any ready-made picture; but the picture
//! the app's makers made decides when the drawing doesn't look like it.

use crate::inside::Part;
use crate::zipped::Zip;
use crate::{damaged, raster, vector, Error};
use mdm_apk::xml::{self, Candidate, Element, Table, Value};
use resvg::tiny_skia::{FillRule, Mask, Paint, PathBuilder, Pixmap, PixmapPaint, Rect, Transform};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::io::{Read, Seek};

const MAX_FILE: u64 = 8 << 20;
const MAX_TABLE: u64 = 64 << 20;
/// A ready-made picture of at least this size is sharp enough to be shown.
const SHARP: u32 = 144;
/// Pixels of the drawing area of an adaptive icon, whose middle two thirds are shown.
const LAYER: u32 = 768;
/// How much a drawing may differ from the ready-made picture on average, of 255.
const ALIKE: u32 = 40;
/// Resources that name other resources are followed this far.
const MAX_HOPS: usize = 8;
/// Different resources looked up and things drawn for one icon.
const MAX_LOOKUPS: usize = 300;
const MAX_DRAWN: usize = 300;

pub(crate) struct Apk<'a, 'f> {
    zip: Zip<'f>,
    table: Table<'a>,
    /// Files that may still be read, so an icon that names thousands ends.
    budget: usize,
    /// Resources looked up so far: each lookup goes through the whole table.
    known: HashMap<u32, Vec<Candidate>>,
    drawn: usize,
}

/// The icon in its sizes, the best first.
pub fn icon<R: Read + Seek>(r: R) -> Result<Vec<Pixmap>, Error> {
    let zip = Zip::open(&Part::whole(r)?).map_err(damaged)?;
    let Some(manifest) = zip.file("AndroidManifest.xml", MAX_FILE) else {
        return Ok(vec![]);
    };
    let Some(id) = mdm_apk::icon_resource(&manifest).map_err(damaged)? else {
        return Ok(vec![]);
    };
    let Some(arsc) = zip.file("resources.arsc", MAX_TABLE) else {
        return Ok(vec![]);
    };
    let mut apk = Apk {
        zip,
        table: Table::read(&arsc).map_err(damaged)?,
        budget: 64,
        known: HashMap::new(),
        drawn: 0,
    };
    let mut sizes = apk.pictures(id);
    let side = |p: &Pixmap| p.width().min(p.height());
    let sharpest = sizes.first().map_or(0, side);
    if sharpest >= raster::OUT_PX {
        return Ok(sizes);
    }
    if let Some(drawn) = apk.adaptive(id) {
        if sizes.first().is_some_and(|p| alike(&drawn, p)) {
            sizes.insert(0, drawn);
        } else if sharpest < SHARP {
            sizes = vec![drawn];
        }
    }
    Ok(sizes)
}

/// Whether a drawing shows what the ready-made picture shows. Only the middle is compared: the
/// outlines differ, since old icons bring their own.
fn alike(drawn: &Pixmap, made: &Pixmap) -> bool {
    const N: u32 = 24;
    let small = |p: &Pixmap| {
        let mut out = Pixmap::new(N, N)?;
        raster::place(&mut out, p, 0.0, 0.0, N as f32, N as f32);
        Some(out)
    };
    let (Some(a), Some(b)) = (small(drawn), small(made)) else {
        return false;
    };
    let middle = N / 4..N * 3 / 4;
    let mut sum = 0;
    for y in middle.clone() {
        for x in middle.clone() {
            let at = |p: &Pixmap| {
                p.pixel(x, y)
                    .map(|c| [c.red(), c.green(), c.blue(), c.alpha()])
            };
            let (Some(a), Some(b)) = (at(&a), at(&b)) else {
                return false;
            };
            sum += (0..4).map(|i| a[i].abs_diff(b[i]) as u32).sum::<u32>();
        }
    }
    sum / (4 * (N / 2) * (N / 2)) <= ALIKE
}

fn element_of(b: &[u8]) -> Option<Element> {
    xml::is_binary_xml(b).then(|| xml::parse(b).ok()).flatten()
}

impl Apk<'_, '_> {
    fn file(&mut self, name: &str) -> Option<Vec<u8>> {
        self.budget = self.budget.checked_sub(1)?;
        self.zip.file(name, MAX_FILE)
    }

    /// Values of a resource with references followed, best first: plain before special ones (night
    /// mode, languages), then the sharpest.
    fn values(&mut self, id: u32) -> Vec<Candidate> {
        if let Some(v) = self.known.get(&id) {
            return v.clone();
        }
        if self.known.len() >= MAX_LOOKUPS {
            return vec![];
        }
        let mut out = Vec::new();
        let mut open = vec![id];
        for _ in 0..MAX_HOPS {
            let Some(id) = open.pop() else { break };
            for c in self.table.candidates(id) {
                match c.value {
                    Value::Ref(to) => open.push(to),
                    _ => out.push(c),
                }
            }
        }
        out.sort_by_key(|c| (c.special, Reverse((c.density, c.sdk))));
        out.truncate(24);
        self.known.insert(id, out.clone());
        out
    }

    /// The ready-made pictures, the sharpest first.
    fn pictures(&mut self, id: u32) -> Vec<Pixmap> {
        let mut out: Vec<Pixmap> = Vec::new();
        let mut special = None;
        for c in self.values(id) {
            let Value::Text(f) = c.value else { continue };
            // Of the special ones (night mode, languages) only those like the first.
            if c.density >= 0xfffe || out.len() >= 8 || special.is_some_and(|s| s != c.special) {
                continue;
            }
            let Some(p) = self.file(&f).and_then(|b| raster::picture(&b)) else {
                continue;
            };
            special = Some(c.special);
            if !out.iter().any(|o| o.width() == p.width()) {
                out.push(raster::shrunk(p));
            }
        }
        out.sort_by_key(|p| Reverse(p.width()));
        out
    }

    /// The icon drawn from its XML file.
    fn adaptive(&mut self, id: u32) -> Option<Pixmap> {
        let root = self.values(id).into_iter().find_map(|c| match c.value {
            Value::Text(f) => element_of(&self.file(&f)?),
            _ => None,
        })?;
        let mut out = Pixmap::new(LAYER, LAYER)?;
        let all = Area {
            x: 0.0,
            y: 0.0,
            w: LAYER as f32,
            h: LAYER as f32,
        };
        if root.name != "adaptive-icon" {
            return self.draw(&root, all, &mut out, 0).then_some(out);
        }
        let layer = |name: &str| root.children.iter().find(|c| c.name == name);
        if let Some(e) = layer("background") {
            self.draw(e, all, &mut out, 0);
        }
        // A background alone would be an empty tile.
        if !self.draw(layer("foreground")?, all, &mut out, 0) {
            return None;
        }
        cut(&out)
    }

    /// The colour a value stands for.
    pub(crate) fn colour(&mut self, v: &Value) -> Option<u32> {
        match v {
            Value::Color(c) => Some(*c),
            // Android's own colours aren't in the app's table.
            Value::Ref(0x0106_000b) => Some(0xffff_ffff),
            Value::Ref(0x0106_000c) => Some(0xff00_0000),
            Value::Ref(0x0106_000d) => Some(0),
            Value::Ref(id) => match self.values(*id).into_iter().next()?.value {
                Value::Color(c) => Some(c),
                // Colours by state: the last item is the normal one.
                Value::Text(f) => {
                    let e = element_of(&self.file(&f)?)?;
                    if e.name != "selector" {
                        return None;
                    }
                    match e.children.last()?.attr(0x0101_01a5, "color")? {
                        Value::Color(c) => Some(*c),
                        _ => None,
                    }
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// The XML file a reference names.
    pub(crate) fn element(&mut self, id: u32) -> Option<Element> {
        match self.values(id).into_iter().next()?.value {
            Value::Text(f) => element_of(&self.file(&f)?),
            _ => None,
        }
    }

    /// Draw what a value stands for; says whether anything was.
    fn draw_value(&mut self, v: &Value, at: Area, out: &mut Pixmap, depth: usize) -> bool {
        if let Some(c) = self.colour(v) {
            return at.fill(out, c);
        }
        let Value::Ref(id) = v else { return false };
        for c in self.values(*id) {
            let Value::Text(f) = c.value else { continue };
            let Some(b) = self.file(&f) else { continue };
            if let Some(e) = element_of(&b) {
                return self.draw(&e, at, out, depth + 1);
            }
            if let Some(p) = raster::picture(&b) {
                raster::place(out, &p, at.x, at.y, at.w, at.h);
                return true;
            }
        }
        false
    }

    /// Draw an SVG made by [`vector`] into an area.
    fn draw_svg(svg: Option<String>, at: Area, out: &mut Pixmap) -> bool {
        let px = |v: f32| (v.round() as u32).clamp(1, LAYER);
        let Some(p) = svg.and_then(|s| raster::draw_svg(&s, px(at.w), px(at.h))) else {
            return false;
        };
        raster::place(out, &p, at.x, at.y, at.w, at.h);
        true
    }

    fn draw(&mut self, e: &Element, at: Area, out: &mut Pixmap, depth: usize) -> bool {
        self.drawn += 1;
        if depth > MAX_HOPS || self.drawn > MAX_DRAWN || at.w < 1.0 || at.h < 1.0 {
            return false;
        }
        let color = |e: &Element| e.attr(0x0101_01a5, "color").cloned();
        match e.name.as_str() {
            "vector" => Self::draw_svg(vector::to_svg(self, e), at, out),
            "bitmap" => match e.attr(0x0101_0119, "src").cloned() {
                Some(v) => self.draw_value(&v, at, out, depth),
                None => false,
            },
            "color" => color(e)
                .and_then(|v| self.colour(&v))
                .is_some_and(|c| at.fill(out, c)),
            "shape" => {
                let child = |name: &str| e.children.iter().find(|c| c.name == name);
                if let Some(v) = child("solid").and_then(color) {
                    return self.colour(&v).is_some_and(|c| at.fill(out, c));
                }
                let svg = child("gradient").and_then(|g| vector::shape_gradient(self, g));
                Self::draw_svg(svg, at, out)
            }
            // Layers on top of each other.
            "layer-list" | "adaptive-icon" => {
                let mut any = false;
                for c in e.children.iter().take(16) {
                    any |= self.draw(c, at, out, depth + 1);
                }
                any
            }
            "item" | "inset" | "foreground" | "background" => {
                let at = at.inset(e);
                if let Some(v) = e.attr(0x0101_0199, "drawable").cloned() {
                    return self.draw_value(&v, at, out, depth);
                }
                match e.children.first() {
                    Some(c) => self.draw(c, at, out, depth + 1),
                    None => false,
                }
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy)]
struct Area {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

impl Area {
    fn fill(self, out: &mut Pixmap, argb: u32) -> bool {
        let [a, r, g, b] = argb.to_be_bytes();
        let Some(rect) = Rect::from_xywh(self.x, self.y, self.w, self.h) else {
            return false;
        };
        let mut paint = Paint::default();
        paint.set_color_rgba8(r, g, b, a);
        out.fill_rect(rect, &paint, Transform::identity(), None);
        a > 0
    }

    /// Smaller by the element's insets: sizes in dp of the 108 dp an adaptive icon is drawn in, or
    /// shares of the whole.
    fn inset(self, e: &Element) -> Self {
        let side = |id: u32, name: &str, full: f32| {
            let v = e.attr(id, name).or_else(|| e.attr(0x0101_04b5, "inset"));
            let v = match v {
                Some(Value::Number(n)) => n / 108.0 * full,
                Some(Value::Fraction(f)) => f * full,
                _ => 0.0,
            };
            // Negative insets make a layer larger than the icon; keep that within reason.
            if v.is_finite() {
                v.clamp(-full, full)
            } else {
                0.0
            }
        };
        let (l, t, r, b) = if e.name == "item" {
            (
                side(0x0101_01ad, "left", self.w),
                side(0x0101_01ae, "top", self.h),
                side(0x0101_01af, "right", self.w),
                side(0x0101_01b0, "bottom", self.h),
            )
        } else {
            (
                side(0x0101_01b7, "insetLeft", self.w),
                side(0x0101_01b9, "insetTop", self.h),
                side(0x0101_01b8, "insetRight", self.w),
                side(0x0101_01ba, "insetBottom", self.h),
            )
        };
        Self {
            x: self.x + l,
            y: self.y + t,
            w: self.w - l - r,
            h: self.h - t - b,
        }
    }
}

/// The middle two thirds of the layers, cut to a rounded square as launchers do.
fn cut(layers: &Pixmap) -> Option<Pixmap> {
    let n = LAYER * 2 / 3;
    let off = -((LAYER - n) as f32) / 2.0;
    let (s, r) = (n as f32, n as f32 * 0.22);
    let mut pb = PathBuilder::new();
    pb.move_to(r, 0.0);
    pb.line_to(s - r, 0.0);
    pb.quad_to(s, 0.0, s, r);
    pb.line_to(s, s - r);
    pb.quad_to(s, s, s - r, s);
    pb.line_to(r, s);
    pb.quad_to(0.0, s, 0.0, s - r);
    pb.line_to(0.0, r);
    pb.quad_to(0.0, 0.0, r, 0.0);
    pb.close();
    let mut mask = Mask::new(n, n)?;
    mask.fill_path(
        &pb.finish()?,
        FillRule::Winding,
        true,
        Transform::identity(),
    );
    let mut out = Pixmap::new(n, n)?;
    out.draw_pixmap(
        0,
        0,
        layers.as_ref(),
        &PixmapPaint::default(),
        Transform::from_translate(off, off),
        Some(&mask),
    );
    Some(out)
}
