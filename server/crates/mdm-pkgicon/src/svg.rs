// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The gate every SVG passes before it is drawn. A few hundred bytes of SVG can ask for any amount
//! of memory, or for nesting deep enough to end the process (a stack overflow can't be caught), so
//! the elements are counted and their nesting measured first. Only elements on a list get through.

use resvg::usvg::{self, roxmltree};
use std::collections::HashMap;

/// Elements of a drawing, with those its copies add.
const MAX_ELEMENTS: usize = 4000;
/// Elements inside each other.
const MAX_DEPTH: usize = 24;
/// Elements that are drawn on a layer of their own (opacity, clipping, masks, filters), in all and
/// inside each other. Each layer inside another holds its pixels until the inner ones are done.
const MAX_LAYERS: usize = 500;
const MAX_LAYER_DEPTH: usize = 6;
/// Copies, patterns, masks and filters an uploaded drawing may have.
const MAX_COSTLY: usize = 64;
const MAX_STYLE: usize = 64 << 10;
/// Attributes of one element: the XML library compares each with all the others.
const MAX_ATTRS: usize = 100;

const SVG: &str = "http://www.w3.org/2000/svg";
const PLAIN: &[&str] = &[
    "svg",
    "g",
    "a",
    "switch",
    "defs",
    "symbol",
    "title",
    "desc",
    "metadata",
    "style",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "linearGradient",
    "radialGradient",
    "stop",
    "clipPath",
];
/// Only in what an admin uploads. Of the filter effects those that cost the same per pixel whatever
/// they are told.
const COSTLY: &[&str] = &[
    "use",
    "mask",
    "pattern",
    "filter",
    "feBlend",
    "feColorMatrix",
    "feComposite",
    "feDropShadow",
    "feFlood",
    "feGaussianBlur",
    "feMerge",
    "feMergeNode",
    "feOffset",
];

/// Where an SVG comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum From {
    /// A package or a web site: plain shapes only.
    Outside,
    /// Uploaded by an admin: also copies, patterns, masks and shadows, within limits.
    Admin,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SvgError {
    /// Something that isn't allowed, in words.
    Refused(&'static str),
    Unreadable(String),
}

/// Read an SVG that passes the gate.
pub fn read(text: &str, from: From) -> Result<usvg::Tree, SvgError> {
    let bad = |e: &dyn std::fmt::Display| SvgError::Unreadable(e.to_string());
    crate::raster::check_svg(text).map_err(SvgError::Refused)?;
    scan(text.as_bytes()).map_err(SvgError::Refused)?;
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        // Text between elements counts as well.
        nodes_limit: 8 * MAX_ELEMENTS as u32,
    };
    let doc = roxmltree::Document::parse_with_options(text, options).map_err(|e| bad(&e))?;
    gate(&doc, from).map_err(SvgError::Refused)?;
    usvg::Tree::from_xmltree(&doc, &usvg::Options::default()).map_err(|e| bad(&e))
}

/// Nesting, elements and attributes counted in the text itself: the XML library calls itself for every
/// element inside another, so it must never see a deep file. Follows the tags as that library does:
/// `<` can't be in an attribute, so every one outside a comment or the like starts a tag.
fn scan(b: &[u8]) -> Result<(), &'static str> {
    const CUT: &str = "a tag that doesn't end";
    let skip = |from: usize, end: &[u8]| {
        let at = b[from..].windows(end.len()).position(|w| w == end);
        at.map(|n| from + n + end.len()).ok_or(CUT)
    };
    let (mut depth, mut elements, mut i) = (0usize, 0, 0);
    while let Some(n) = b[i..].iter().position(|c| *c == b'<') {
        i += n;
        let rest = &b[i..];
        if rest.starts_with(b"<!--") {
            i = skip(i + 4, b"-->")?;
            continue;
        }
        if rest.starts_with(b"<![CDATA[") {
            i = skip(i + 9, b"]]>")?;
            continue;
        }
        if rest.starts_with(b"<?") {
            i = skip(i + 2, b"?>")?;
            continue;
        }
        // To the `>` that isn't in quotes.
        let (mut quote, mut attributes, mut end) = (None, 0, None);
        for (n, c) in rest.iter().enumerate().skip(1) {
            match (quote, *c) {
                (Some(q), c) if q == c => quote = None,
                (Some(_), _) => {}
                (None, q @ (b'"' | b'\'')) => quote = Some(q),
                (None, b'=') => attributes += 1,
                // Declarations inside a document type can hold anything.
                (None, b'[') => return Err("a document type with declarations"),
                (None, b'>') => {
                    end = Some(n);
                    break;
                }
                _ => {}
            }
        }
        let end = end.ok_or(CUT)?;
        match rest[1] {
            b'/' => depth = depth.saturating_sub(1),
            b'!' => {}
            _ => {
                elements += 1;
                if elements > 2 * MAX_ELEMENTS {
                    return Err("too many elements");
                }
                if attributes > MAX_ATTRS {
                    return Err("too many attributes");
                }
                if rest[end - 1] != b'/' {
                    depth += 1;
                    // The gate looks closer; this only protects the library.
                    if depth > 2 * MAX_DEPTH {
                        return Err("elements nested too deep");
                    }
                }
            }
        }
        i += end + 1;
    }
    Ok(())
}

/// `name: value` pairs of an element: its attributes and its inline style.
fn properties<'a>(e: roxmltree::Node<'a, '_>) -> impl Iterator<Item = (&'a str, &'a str)> {
    e.attributes()
        .filter(|a| a.name() != "style")
        .map(|a| (a.name(), a.value()))
        .chain(
            e.attributes()
                .filter(|a| a.name() == "style")
                .flat_map(|a| declarations(a.value())),
        )
}

/// Comments and escapes can make a style read here as another than the one that is drawn. No icon
/// needs them.
fn plain_css(css: &str) -> Result<(), &'static str> {
    match ["/*", "\\", "<!--"].iter().any(|s| css.contains(s)) {
        true => Err("a style with comments"),
        false => Ok(()),
    }
}

fn dashes((name, value): (&str, &str)) -> bool {
    name.eq_ignore_ascii_case("stroke-dasharray") && value != "none"
}

fn declarations(css: &str) -> impl Iterator<Item = (&str, &str)> {
    css.split(['{', '}', ';'])
        .filter_map(|d| d.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
}

fn makes_layer((name, value): (&str, &str)) -> bool {
    let value = value.trim();
    match name.to_ascii_lowercase().as_str() {
        "opacity" => value.parse::<f32>() != Ok(1.0),
        "mix-blend-mode" => value != "normal",
        "isolation" => value != "auto",
        "clip-path" | "mask" | "filter" => value != "none",
        _ => false,
    }
}

/// The ID a value such as `url(#a)` points at.
fn target(value: &str) -> Option<&str> {
    let i = value.to_ascii_lowercase().find("url(")?;
    let v = value[i + 4..].trim_start_matches([' ', '"', '\'', '#']);
    Some(v.split([')', '"', '\'']).next().unwrap_or(v).trim())
}

fn gate(doc: &roxmltree::Document, from: From) -> Result<(), &'static str> {
    // Only what is drawn can be pointed at: an element of another kind must not pass for one. `xml:id`
    // is an ID too.
    let mut ids: HashMap<&str, roxmltree::Node> = HashMap::new();
    for e in doc.descendants() {
        for a in e.attributes().filter(|a| a.name() == "id") {
            if e.tag_name().namespace() == Some(SVG) && ids.insert(a.value(), e).is_some() {
                return Err("an ID used twice");
            }
        }
        for a in e.attributes().filter(|a| a.name() == "style") {
            plain_css(a.value())?;
        }
    }
    // Surely one of these: an ID that isn't found may be one that is read in another way here.
    let is = |id: &str, names: &[&str]| {
        ids.get(id)
            .is_some_and(|n| names.contains(&n.tag_name().name()))
    };
    const GRADIENTS: &[&str] = &["linearGradient", "radialGradient"];

    // A style sheet can give any element a property; then every element may have it.
    let mut sheet_layers = false;
    let mut sheets = 0;
    for s in doc.descendants().filter(|n| n.tag_name().name() == "style") {
        for css in s.children().filter_map(|c| c.text()) {
            sheets += css.len();
            plain_css(css)?;
            for (name, value) in declarations(css) {
                let known =
                    name.eq_ignore_ascii_case("fill") || name.eq_ignore_ascii_case("stroke");
                if target(value).is_some_and(|t| !known || !is(t, GRADIENTS)) {
                    return Err("a style sheet with references");
                }
                if dashes((name, value)) {
                    return Err("dashed lines");
                }
                sheet_layers |= makes_layer((name, value));
            }
        }
    }
    if sheets > MAX_STYLE {
        return Err("a large style sheet");
    }

    let (mut elements, mut layers, mut costly) = (0, 0, 0);
    // Depths, whether inside a clip path, mask, pattern or filter, and whether inside a symbol or
    // something that is copied; by node.
    let mut at: HashMap<roxmltree::NodeId, (usize, usize, bool)> = HashMap::new();
    let mut copies = Vec::new();
    // In document order, so a parent always comes before its children.
    for e in doc.descendants().filter(|n| n.is_element()) {
        let name = e.tag_name().name();
        if e.tag_name().namespace() == Some(SVG) {
            let costs = COSTLY.contains(&name);
            costly += costs as usize;
            if costs && (from == From::Outside || costly > MAX_COSTLY) {
                return Err("copies, patterns, masks or filters");
            }
            if !costs && !PLAIN.contains(&name) {
                return Err("an element that icons don't need");
            }
        }
        let (above, layers_above, in_container) = e
            .parent_element()
            .and_then(|p| at.get(&p.id()).copied())
            .unwrap_or_default();
        let layer = sheet_layers || properties(e).any(makes_layer);
        let depth = above + 1;
        let layer_depth = layers_above + layer as usize;
        let container = in_container || matches!(name, "clipPath" | "mask" | "pattern" | "filter");
        elements += 1;
        layers += layer as usize;
        if elements > MAX_ELEMENTS {
            return Err("too many elements");
        }
        if depth > MAX_DEPTH || layer_depth > MAX_LAYER_DEPTH {
            return Err("elements nested too deep");
        }
        if layers > MAX_LAYERS {
            return Err("too many layers");
        }
        // Dashes are cut one by one, as many as the numbers ask for.
        if properties(e).any(dashes) {
            return Err("dashed lines");
        }
        if container {
            // A clip path in a clip path in ... is drawn once for every way through them.
            let inside = properties(e).any(|(k, v)| {
                let k = k.to_ascii_lowercase();
                target(v).is_some_and(|t| !is(t, GRADIENTS))
                    || (matches!(k.as_str(), "clip-path" | "mask" | "filter") && v != "none")
            });
            let chained = matches!(name, "pattern" | "mask" | "filter" | "clipPath")
                && e.attributes().any(|a| a.name() == "href");
            if inside || chained || name == "use" {
                return Err("clip paths, masks or copies inside each other");
            }
        }
        if name == "use" {
            copies.push(e);
        }
        at.insert(e.id(), (depth, layer_depth, container));
    }

    // What the copies add, as if it were written out where they stand.
    for c in copies {
        let mut hrefs = c.attributes().filter(|a| a.name() == "href");
        let id = hrefs.next();
        if hrefs.next().is_some() {
            return Err("a copy of two things");
        }
        let Some(of) = id.and_then(|a| ids.get(a.value().trim().trim_start_matches('#'))) else {
            continue;
        };
        let (start, start_layers, _) = at.get(&c.id()).copied().unwrap_or_default();
        let (base, base_layers, _) = at.get(&of.id()).copied().unwrap_or_default();
        for e in of.descendants().filter(|n| n.is_element()) {
            if e.tag_name().name() == "use" {
                return Err("clip paths, masks or copies inside each other");
            }
            let (d, l, _) = at.get(&e.id()).copied().unwrap_or_default();
            let layer = sheet_layers || properties(e).any(makes_layer);
            elements += 1;
            layers += layer as usize;
            if elements > MAX_ELEMENTS || layers > MAX_LAYERS {
                return Err("too many elements");
            }
            // One more for the group a copy is put in.
            if start + 1 + d.saturating_sub(base) > MAX_DEPTH
                || start_layers + 1 + l.saturating_sub(base_layers) > MAX_LAYER_DEPTH
            {
                return Err("elements nested too deep");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="64" height="64">"#;

    fn both(body: &str) -> [Result<(), String>; 2] {
        [From::Outside, From::Admin].map(|f| {
            read(&format!("{HEAD}{body}</svg>"), f)
                .map(drop)
                .map_err(|e| match e {
                    SvgError::Refused(w) => w.to_string(),
                    SvgError::Unreadable(w) => panic!("{w}"),
                })
        })
    }

    #[track_caller]
    fn refused(body: &str) {
        for r in both(body) {
            assert!(r.is_err());
        }
    }

    #[track_caller]
    fn allowed(body: &str) {
        for r in both(body) {
            assert_eq!(r, Ok(()));
        }
    }

    /// The two drawings that took the server down in review (19 Dec 2026).
    #[test]
    fn small_files_that_ask_for_everything() {
        refused(&format!(
            r##"<marker id="m" markerWidth="9" markerHeight="9">{}</marker><path fill="red" marker-mid="url(#m)" d="M0 0{}"/>"##,
            r#"<path d="M0 0H9V9z"/>"#.repeat(2000),
            "H9V9".repeat(2000)
        ));
        for n in [50, 1000, 70_000] {
            refused(&format!(
                "{}<rect width=\"64\" height=\"64\"/>{}",
                r#"<g opacity=".99">"#.repeat(n),
                "</g>".repeat(n)
            ));
            refused(&format!("{}{}", "<g>".repeat(n), "</g>".repeat(n)));
        }
        refused(&r#"<path d="M0 0H9V9z"/>"#.repeat(5000));
        refused(&r#"<path opacity=".5" d="M0 0H9V9z"/>"#.repeat(600));
        refused(r#"<path stroke="red" stroke-dasharray="0.0001" d="M0 0H64"/>"#);
    }

    /// Text that only looks like the end of a tag doesn't hide the nesting from [`scan`].
    #[test]
    fn nesting_can_not_be_hidden() {
        for open in [
            r#"<g a="/>">"#,
            r#"<g a='"/>'>"#,
            "<g><!-- </g> -->",
            "<g><![CDATA[</g>]]>",
            "<g><?x </g>?>",
            "<g >",
        ] {
            refused(&open.repeat(20_000));
        }
        let many: String = (0..5000).map(|i| format!(" a{i}=''")).collect();
        refused(&format!("<g{many}/>"));
        let all = format!("<!DOCTYPE svg [<!ELEMENT a \"<g a='\">]>{HEAD}</svg>");
        assert!(matches!(read(&all, From::Admin), Err(SvgError::Refused(_))));
        // What drawing programs write before the drawing is fine.
        let all = format!(
            r#"<?xml version="1.0"?><!-- a > b --><!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">{HEAD}<rect width="9" height="9"/></svg>"#
        );
        assert!(read(&all, From::Outside).is_ok());
    }

    #[test]
    fn clip_paths_inside_each_other() {
        let mut chain = String::new();
        for i in 0..30 {
            let next = format!(r##"<path clip-path="url(#c{})" d="M0 0H9V9z"/>"##, i + 1);
            chain += &format!(r#"<clipPath id="c{i}">{}</clipPath>"#, next.repeat(10));
        }
        refused(&chain);
        refused(r##"<clipPath id="a" clip-path="url(#b)"/><clipPath id="b"/>"##);
        refused(r##"<style>.x{clip-path:url(#b)}</style><clipPath id="b"/>"##);
        // The same through an inline style.
        refused(
            r##"<clipPath id="b"><g style="clip-path: url('#b')"><path d="M0 0z"/></g></clipPath>"##,
        );
    }

    /// Clip paths that pass for gradients, or whose style reads as another (review, 20 Dec 2026).
    #[test]
    fn references_can_not_be_disguised() {
        let chain = |css: &str, more: &str| {
            let mut out = String::from("<style>");
            for i in 0..11 {
                let to = format!("url(#c{})", i + 1);
                out += &format!(".a{i}{{{}}}", css.replace("URL", &to));
            }
            out += "</style>";
            for i in 0..12 {
                let one = format!(r#"<path class="a{i}" d="M0 0H9V9z"/>"#);
                out += &format!(r#"<clipPath id="c{i}">{}</clipPath>"#, one.repeat(10));
                out += &more.replace("ID", &format!("c{i}"));
            }
            out + r##"<path clip-path="url(#c0)" fill="red" d="M0 0H64V64z"/>"##
        };
        let other = r#"<x:linearGradient xmlns:x="urn:x" id="ID"/>"#;
        for css in [
            "clip-path:/*;fill:*/URL",
            "/*;fill:*/clip-path:URL",
            "/**/clip-path:URL",
            "fill:red;clip-path:URL",
            r"clip\-path:URL",
            "fill:URL",
        ] {
            refused(&chain(css, other));
            refused(&chain(css, r#"<linearGradient id="ID"/>"#));
            refused(&chain(css, ""));
        }
        refused(r#"<linearGradient id="a"/><clipPath xml:id="a"/>"#);
        // A tab before the name, which is skipped when it is drawn.
        refused(r##"<clipPath id="b"><path clip-path="url(&#9;#b)" d="M0 0z"/></clipPath>"##);
        refused(r##"<style>.d{stroke-dasharray:.0001}</style><path class="d" d="M0 0H9"/>"##);
        refused(r##"<path style="/**/stroke-dasharray:.0001" d="M0 0H9"/>"##);
    }

    #[test]
    fn copies_are_for_admins_and_counted() {
        let ok = r##"<defs><g id="a"><path d="M0 0H9V9z"/></g></defs><use xlink:href="#a"/><use href="#a" x="9"/>"##;
        let [outside, admin] = both(ok);
        assert!(outside.is_err());
        assert_eq!(admin, Ok(()));
        // Copies of copies, and many copies of something large.
        refused(
            r##"<g id="a"><path d="M0 0z"/></g><g id="b"><use href="#a"/></g><use href="#b"/>"##,
        );
        refused(&format!(
            r#"<g id="a">{}</g>{}"#,
            r#"<path d="M0 0H9V9z"/>"#.repeat(300),
            r##"<use href="#a"/>"##.repeat(40)
        ));
        let shadow = r##"<filter id="f"><feGaussianBlur stdDeviation="2"/></filter><mask id="m"><rect width="9" height="9"/></mask><g filter="url(#f)"><rect mask="url(#m)" width="9" height="9"/></g>"##;
        assert_eq!(both(shadow)[1], Ok(()));
        refused(r#"<filter id="f"><feTurbulence numOctaves="1000000000"/></filter>"#);
    }

    #[test]
    fn icons_as_drawing_programs_write_them() {
        allowed(
            r##"<defs><linearGradient id="g"><stop stop-color="red"/></linearGradient><clipPath id="c"><rect width="9" height="9"/></clipPath></defs>
            <style>.a{fill:url(#g);opacity:1}</style><sodipodi:namedview xmlns:sodipodi="http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd"/>
            <g clip-path="url(#c)"><path class="a" style="opacity:.5;fill-opacity:.2;stroke-dasharray:none" d="M0 0H9V9z"/></g>"##,
        );
    }
}
