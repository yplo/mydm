// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Exclusive XML canonicalization without comments (W3C `xml-exc-c14n`), the only canonicalization
//! the SAML signature checks accept (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0").
//!
//! Works on the strict tree of [`crate::xml`]: an element renders the namespace declarations it
//! visibly uses (its own prefix, its attributes' prefixes and the `InclusiveNamespaces` prefix list)
//! that an output ancestor hasn't rendered with the same value, sorted by prefix; attributes sorted by
//! namespace URI, then local name; empty elements as start and end tags; the canonical escapes.

use crate::xml::{Element, Node, NS_XML};

pub const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// Canonical form of `el`'s subtree. `inclusive` is the `InclusiveNamespaces` prefix list
/// (`#default` for the default namespace); `exclude` is an element left out entirely (the
/// enveloped signature).
pub fn canonicalize(el: &Element, inclusive: &[String], exclude: Option<&Element>) -> String {
    let mut out = String::new();
    render(el, &[], inclusive, exclude, &mut out);
    out
}

fn rendered_uri<'a>(rendered: &'a [(String, String)], prefix: &str) -> Option<&'a str> {
    rendered
        .iter()
        .rev()
        .find(|(p, _)| p == prefix)
        .map(|(_, u)| u.as_str())
}

fn render(
    el: &Element,
    rendered: &[(String, String)],
    inclusive: &[String],
    exclude: Option<&Element>,
    out: &mut String,
) {
    // Prefixes this element visibly uses, then those of the inclusive list.
    let mut prefixes: Vec<&str> = vec![el.prefix.as_str()];
    for a in &el.attrs {
        if !a.prefix.is_empty() && a.prefix != "xml" {
            prefixes.push(&a.prefix);
        }
    }
    for p in inclusive {
        let p = if p == "#default" { "" } else { p.as_str() };
        // Only prefixes actually in scope count (the default namespace always is, maybe as "").
        if p.is_empty() || el.namespace_of(p).is_some() {
            prefixes.push(p);
        }
    }
    let mut needed: Vec<(String, String)> = Vec::new();
    for p in prefixes {
        if p == "xml" || needed.iter().any(|(q, _)| q == p) {
            continue;
        }
        let uri = el.namespace_of(p).unwrap_or("");
        let current = rendered_uri(rendered, p).unwrap_or("");
        if p.is_empty() {
            if uri != current {
                needed.push((String::new(), uri.to_string()));
            }
        } else if rendered_uri(rendered, p) != Some(uri) {
            needed.push((p.to_string(), uri.to_string()));
        }
    }
    needed.sort_by(|a, b| a.0.cmp(&b.0));

    out.push('<');
    push_qname(out, &el.prefix, &el.local);
    for (p, u) in &needed {
        if p.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(p);
            out.push_str("=\"");
        }
        escape_attr(out, u);
        out.push('"');
    }
    let mut attrs: Vec<_> = el.attrs.iter().collect();
    attrs.sort_by(|a, b| {
        let an = if a.prefix == "xml" {
            NS_XML
        } else {
            a.ns.as_str()
        };
        let bn = if b.prefix == "xml" {
            NS_XML
        } else {
            b.ns.as_str()
        };
        (an, a.local.as_str()).cmp(&(bn, b.local.as_str()))
    });
    for a in attrs {
        out.push(' ');
        push_qname(out, &a.prefix, &a.local);
        out.push_str("=\"");
        escape_attr(out, &a.value);
        out.push('"');
    }
    out.push('>');

    let mut now = rendered.to_vec();
    now.extend(needed);
    for n in &el.children {
        match n {
            Node::Text(t) => escape_text(out, t),
            Node::Element(c) => {
                if exclude.is_some_and(|x| std::ptr::eq(x, c)) {
                    continue;
                }
                render(c, &now, inclusive, exclude, out);
            }
        }
    }
    out.push_str("</");
    push_qname(out, &el.prefix, &el.local);
    out.push('>');
}

fn push_qname(out: &mut String, prefix: &str, local: &str) {
    if !prefix.is_empty() {
        out.push_str(prefix);
        out.push(':');
    }
    out.push_str(local);
}

fn escape_text(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_attr(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::parse;

    fn c14n_child(doc: &str, inclusive: &[&str]) -> String {
        let root = parse(doc.as_bytes()).unwrap();
        let child = root.elements().next().unwrap();
        let incl: Vec<String> = inclusive.iter().map(|s| s.to_string()).collect();
        canonicalize(child, &incl, None)
    }

    #[test]
    fn renders_only_visibly_used_namespaces() {
        // The W3C exc-c14n example: n1 isn't used by n2:elem2, so it isn't rendered.
        let doc = r#"<n0:local xmlns:n0="foo:bar" xmlns:n3="ftp://example.org"><n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"/></n1:elem2></n0:local>"#;
        assert_eq!(
            c14n_child(doc, &[]),
            r#"<n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"></n3:stuff></n1:elem2>"#
        );
        // With n3 inclusive it's rendered on the apex instead.
        assert_eq!(
            c14n_child(doc, &["n3"]),
            r#"<n1:elem2 xmlns:n1="http://example.net" xmlns:n3="ftp://example.org" xml:lang="en"><n3:stuff></n3:stuff></n1:elem2>"#
        );
    }

    #[test]
    fn sorts_attributes_and_escapes() {
        let doc = "<r xmlns:b=\"urn:b\" xmlns:a=\"urn:a\"><e b:x=\"1\" z=\"&quot;&#xA;\" a:y=\"2\" m=\"&lt;&gt;\">a&gt;b&#xD;</e></r>";
        assert_eq!(
            c14n_child(doc, &[]),
            "<e xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" m=\"&lt;>\" z=\"&quot;&#xA;\" a:y=\"2\" b:x=\"1\">a&gt;b&#xD;</e>"
        );
    }

    #[test]
    fn default_namespace_is_undeclared_only_when_needed() {
        let doc = r#"<r xmlns="urn:d"><e><f xmlns=""><g/></f></e></r>"#;
        assert_eq!(
            c14n_child(doc, &[]),
            r#"<e xmlns="urn:d"><f xmlns=""><g></g></f></e>"#
        );
        let doc = r#"<r><e><f/></e></r>"#;
        assert_eq!(c14n_child(doc, &[]), "<e><f></f></e>");
    }
}
