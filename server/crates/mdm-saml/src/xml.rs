// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A strict XML reader for SAML messages: a small tree with namespace prefixes kept (exclusive
//! canonicalization needs them), built from quick-xml events (
//! docs/design/identity-sso-and-sign-in-security.md, "Security review points").
//!
//! Refused: a document type declaration (DTD, so no entity expansion of any kind), processing
//! instructions other than the XML declaration, entity references other than the five predefined
//! ones and character references, undeclared prefixes, more than one root element, text outside the
//! root, documents over `MAX_BYTES` and nesting deeper than `MAX_DEPTH`. Line ends are normalised to
//! `\n` and literal whitespace in attribute values to spaces, as an XML processor must, so the
//! canonical form matches what the signer saw.

use crate::Error;
use quick_xml::events::{BytesStart, Event};

/// The largest message read (a SAML response with many groups is a few tens of KB).
pub const MAX_BYTES: usize = 512 * 1024;
/// The deepest nesting read.
pub const MAX_DEPTH: usize = 48;

pub const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";

#[derive(Debug, Clone, PartialEq)]
pub struct Attr {
    /// Prefix as written (`""` for none).
    pub prefix: String,
    pub local: String,
    /// Namespace URI (`""` for an unprefixed attribute).
    pub ns: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Element(Element),
    Text(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Element {
    pub prefix: String,
    pub local: String,
    /// Namespace URI of the element (`""` when none applies).
    pub ns: String,
    pub attrs: Vec<Attr>,
    /// Namespace declarations written on this element: (prefix, URI), `""` = default namespace.
    pub decls: Vec<(String, String)>,
    /// Every namespace in scope here (prefix, URI), nearest declaration winning.
    pub scope: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl Element {
    pub fn is(&self, ns: &str, local: &str) -> bool {
        self.ns == ns && self.local == local
    }

    /// The value of the unprefixed attribute `name`.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.ns.is_empty() && a.local == name)
            .map(|a| a.value.as_str())
    }

    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    /// Child elements named `ns`/`local`.
    pub fn children_named<'a>(
        &'a self,
        ns: &'a str,
        local: &'a str,
    ) -> impl Iterator<Item = &'a Element> + 'a {
        self.elements().filter(move |e| e.is(ns, local))
    }

    /// The only child element named `ns`/`local`; more than one is an error.
    pub fn child(&self, ns: &str, local: &str) -> Result<Option<&Element>, Error> {
        let mut it = self.elements().filter(|e| e.is(ns, local));
        let first = it.next();
        if it.next().is_some() {
            return Err(Error::Invalid(format!("more than one {local}")));
        }
        Ok(first)
    }

    /// Text content of this element (its text children, joined).
    pub fn text(&self) -> String {
        let mut s = String::new();
        for n in &self.children {
            if let Node::Text(t) = n {
                s.push_str(t);
            }
        }
        s
    }

    /// Every element in this subtree, this one first, in document order.
    pub fn descendants(&self) -> Vec<&Element> {
        let mut out: Vec<&Element> = vec![self];
        let mut i = 0;
        while i < out.len() {
            let e = out[i];
            // Keep document order: insert this element's children right after it.
            let kids: Vec<&Element> = e.elements().collect::<Vec<_>>();
            out.splice(i + 1..i + 1, kids);
            i += 1;
        }
        out
    }

    pub fn namespace_of(&self, prefix: &str) -> Option<&str> {
        self.scope
            .iter()
            .rev()
            .find(|(p, _)| p == prefix)
            .map(|(_, u)| u.as_str())
    }
}

fn split(qname: &str) -> (&str, &str) {
    match qname.split_once(':') {
        Some((p, l)) => (p, l),
        None => ("", qname),
    }
}

/// Resolve character and predefined entity references in `s` (already free of literal markup).
fn unescape(s: &str) -> Result<String, Error> {
    quick_xml::escape::unescape(s)
        .map(|c| c.into_owned())
        .map_err(|e| Error::Invalid(format!("bad reference: {e}")))
}

fn start(e: &BytesStart, parent_scope: &[(String, String)]) -> Result<Element, Error> {
    let qname = std::str::from_utf8(e.name().as_ref())
        .map_err(|_| Error::Invalid("element name is not UTF-8".into()))?
        .to_string();
    let mut decls = Vec::new();
    let mut raw = Vec::new();
    for a in e.attributes().with_checks(true) {
        let a = a.map_err(|e| Error::Invalid(format!("attribute: {e}")))?;
        let key = std::str::from_utf8(a.key.as_ref())
            .map_err(|_| Error::Invalid("attribute name is not UTF-8".into()))?
            .to_string();
        let lit = std::str::from_utf8(&a.value)
            .map_err(|_| Error::Invalid("attribute value is not UTF-8".into()))?;
        // Attribute-value normalisation: literal whitespace characters become spaces.
        let lit: String = lit
            .chars()
            .map(|c| {
                if matches!(c, '\t' | '\n' | '\r') {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        let value = unescape(&lit)?;
        if key == "xmlns" {
            decls.push((String::new(), value));
        } else if let Some(p) = key.strip_prefix("xmlns:") {
            if value.is_empty() {
                return Err(Error::Invalid("prefix undeclared with an empty URI".into()));
            }
            decls.push((p.to_string(), value));
        } else {
            raw.push((key, value));
        }
    }
    let mut scope = parent_scope.to_vec();
    for d in &decls {
        scope.retain(|(p, _)| p != &d.0);
        scope.push(d.clone());
    }
    let lookup = |prefix: &str| -> Result<String, Error> {
        if prefix == "xml" {
            return Ok(NS_XML.into());
        }
        match scope.iter().rev().find(|(p, _)| p == prefix) {
            Some((_, u)) => Ok(u.clone()),
            None if prefix.is_empty() => Ok(String::new()),
            None => Err(Error::Invalid(format!("undeclared prefix `{prefix}`"))),
        }
    };
    let (prefix, local) = split(&qname);
    let ns = lookup(prefix)?;
    let mut attrs = Vec::new();
    for (key, value) in raw {
        let (p, l) = split(&key);
        let ns = if p.is_empty() {
            String::new()
        } else {
            lookup(p)?
        };
        if attrs.iter().any(|a: &Attr| a.local == l && a.ns == ns) {
            return Err(Error::Invalid(format!("attribute `{key}` repeated")));
        }
        attrs.push(Attr {
            prefix: p.to_string(),
            local: l.to_string(),
            ns,
            value,
        });
    }
    Ok(Element {
        prefix: prefix.to_string(),
        local: local.to_string(),
        ns,
        attrs,
        decls,
        scope,
        children: Vec::new(),
    })
}

/// Parse `bytes` strictly into its root element.
pub fn parse(bytes: &[u8]) -> Result<Element, Error> {
    parse_at(bytes, None)
}

/// Parse a decrypted element as the content of `parent`, which sits `depth` levels deep: the
/// namespaces declared around `parent` apply to it, and the limits count from there. The same strict
/// reader; an XML declaration is refused too, since this isn't a document.
pub fn parse_fragment(bytes: &[u8], parent: &Element, depth: usize) -> Result<Element, Error> {
    parse_at(bytes, Some((parent, depth)))
}

fn parse_at(bytes: &[u8], inside: Option<(&Element, usize)>) -> Result<Element, Error> {
    let (outer, depth): (&[(String, String)], usize) = match inside {
        Some((p, d)) => (p.scope.as_slice(), d),
        None => (&[], 0),
    };
    if bytes.len() > MAX_BYTES {
        return Err(Error::Invalid("message too large".into()));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Invalid("not UTF-8".into()))?;
    // End-of-line handling (XML 1.0 §2.11).
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut r = quick_xml::Reader::from_str(&text);
    r.config_mut().check_end_names = true;
    r.config_mut().check_comments = true;
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;
    let mut seen_decl = false;
    loop {
        let ev = r
            .read_event()
            .map_err(|e| Error::Invalid(format!("XML: {e}")))?;
        match ev {
            Event::Decl(_) => {
                if inside.is_some() || seen_decl || !stack.is_empty() || root.is_some() {
                    return Err(Error::Invalid("misplaced XML declaration".into()));
                }
                seen_decl = true;
            }
            Event::DocType(_) => return Err(Error::Invalid("a DTD is not allowed".into())),
            Event::PI(_) => {
                return Err(Error::Invalid(
                    "processing instructions are not allowed".into(),
                ))
            }
            Event::Comment(_) => {}
            Event::Start(e) | Event::Empty(e) if root.is_some() => {
                let _ = e;
                return Err(Error::Invalid("more than one root element".into()));
            }
            Event::Start(e) => {
                if depth + stack.len() >= MAX_DEPTH {
                    return Err(Error::Invalid("nested too deeply".into()));
                }
                let scope = stack.last().map_or(outer, |p| p.scope.as_slice());
                let el = start(&e, scope)?;
                stack.push(el);
            }
            Event::Empty(e) => {
                let scope = stack.last().map_or(outer, |p| p.scope.as_slice());
                let el = start(&e, scope)?;
                match stack.last_mut() {
                    Some(p) => p.children.push(Node::Element(el)),
                    None => root = Some(el),
                }
            }
            Event::End(_) => {
                let el = stack.pop().ok_or(Error::Invalid("stray end tag".into()))?;
                match stack.last_mut() {
                    Some(p) => p.children.push(Node::Element(el)),
                    None => root = Some(el),
                }
            }
            Event::Text(t) => {
                let s = std::str::from_utf8(&t)
                    .map_err(|_| Error::Invalid("text is not UTF-8".into()))?;
                push_text(&mut stack, s, root.is_some())?;
            }
            Event::GeneralRef(g) => {
                let name = std::str::from_utf8(&g)
                    .map_err(|_| Error::Invalid("reference is not UTF-8".into()))?;
                let s = unescape(&format!("&{name};"))?;
                push_text(&mut stack, &s, root.is_some())?;
            }
            Event::CData(c) => {
                let s = std::str::from_utf8(&c)
                    .map_err(|_| Error::Invalid("CDATA is not UTF-8".into()))?
                    .to_string();
                push_text(&mut stack, &s, root.is_some())?;
            }
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(Error::Invalid("unclosed element".into()));
    }
    root.ok_or(Error::Invalid("no root element".into()))
}

fn push_text(stack: &mut [Element], s: &str, after_root: bool) -> Result<(), Error> {
    match stack.last_mut() {
        Some(p) => {
            if let Some(Node::Text(prev)) = p.children.last_mut() {
                prev.push_str(s);
            } else {
                p.children.push(Node::Text(s.to_string()));
            }
            Ok(())
        }
        None if s.trim().is_empty() => Ok(()),
        None => {
            let _ = after_root;
            Err(Error::Invalid("text outside the root element".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_prefixes_and_namespaces() {
        let r = parse(br#"<?xml version="1.0"?><a:x xmlns:a="urn:a" xmlns="urn:d" b="1&amp;2"><y a:z="v">t&lt;</y></a:x>"#).unwrap();
        assert_eq!(
            (r.prefix.as_str(), r.local.as_str(), r.ns.as_str()),
            ("a", "x", "urn:a")
        );
        assert_eq!(r.attr("b"), Some("1&2"));
        let y = r.elements().next().unwrap();
        assert_eq!(y.ns, "urn:d");
        assert_eq!(y.attrs[0].ns, "urn:a");
        assert_eq!(y.text(), "t<");
    }

    #[test]
    fn refuses_what_saml_never_needs() {
        for bad in [
            &br#"<!DOCTYPE x [<!ENTITY e "boom">]><x>&e;</x>"#[..],
            br#"<x><?pi data?></x>"#,
            br#"<x>&e;</x>"#,
            br#"<p:x/>"#,
            br#"<x/><y/>"#,
            br#"<x a="1" a="2"/>"#,
            br#"<x>"#,
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        let deep = "<a>".repeat(MAX_DEPTH + 1) + &"</a>".repeat(MAX_DEPTH + 1);
        assert!(parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn a_fragment_inherits_namespaces_and_depth() {
        let doc = parse(br#"<a:x xmlns:a="urn:a" xmlns="urn:d"><h/></a:x>"#).unwrap();
        let h = doc.elements().next().unwrap();
        let f = parse_fragment(br#"<a:y><z/></a:y>"#, h, 1).unwrap();
        assert!(f.is("urn:a", "y") && f.elements().next().unwrap().is("urn:d", "z"));
        assert!(parse_fragment(br#"<b:y/>"#, h, 1).is_err());
        assert!(parse_fragment(br#"<?xml version="1.0"?><a:y/>"#, h, 1).is_err());
        assert!(parse_fragment(b"<a:y/><a:y/>", h, 1).is_err());
        let deep = "<a>".repeat(MAX_DEPTH) + &"</a>".repeat(MAX_DEPTH);
        assert!(parse(deep.as_bytes()).is_ok());
        assert!(parse_fragment(deep.as_bytes(), h, 1).is_err());
    }

    #[test]
    fn normalises_line_ends_and_attribute_whitespace() {
        let r = parse(b"<x a=\"1\t2\">l1\r\nl2</x>").unwrap();
        assert_eq!(r.attr("a"), Some("1 2"));
        assert_eq!(r.text(), "l1\nl2");
    }
}
