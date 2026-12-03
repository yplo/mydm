// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! ADMX and ADML readers (schema: "Group Policy ADMX Syntax", PolicyDefinitions 2006/07).

use crate::model::*;
use roxmltree::{Document, Node};
use std::collections::BTreeMap;

fn children<'a, 'i>(n: Node<'a, 'i>, name: &'a str) -> impl Iterator<Item = Node<'a, 'i>> + 'a {
    n.children()
        .filter(move |c| c.is_element() && c.tag_name().name() == name)
}

fn child<'a, 'i>(n: Node<'a, 'i>, name: &'a str) -> Option<Node<'a, 'i>> {
    children(n, name).next()
}

fn attr(n: Node, name: &str) -> Option<String> {
    n.attribute(name).map(str::to_string)
}

fn flag(n: Node, name: &str) -> bool {
    n.attribute(name)
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
}

fn num(n: Node, name: &str) -> Option<u64> {
    n.attribute(name).and_then(|v| v.trim().parse().ok())
}

/// `$(string.X)` → `X`; `$(presentation.X)` → `X`; anything else as it is.
pub fn string_ref(s: &str) -> String {
    let s = s.trim();
    for p in ["$(string.", "$(presentation."] {
        if let Some(r) = s.strip_prefix(p).and_then(|r| r.strip_suffix(')')) {
            return r.to_string();
        }
    }
    s.to_string()
}

fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{feff}').unwrap_or(s)
}

/// A `<value>`-like node holding `<decimal>`, `<longDecimal>`, `<string>` or `<delete>`.
fn reg_data(n: Node) -> Result<Option<RegData>, String> {
    if let Some(c) = n.children().find(Node::is_element) {
        return Ok(Some(match c.tag_name().name() {
            "decimal" => {
                let v = c.attribute("value").unwrap_or("0").trim();
                // Some templates write negative DWORDs; keep the bit pattern.
                let n = v.parse::<i64>().map_err(|_| format!("bad decimal {v:?}"))?;
                RegData::Dword(n as u32)
            }
            "longDecimal" => {
                let v = c.attribute("value").unwrap_or("0").trim();
                RegData::Qword(
                    v.parse::<i128>()
                        .map_err(|_| format!("bad longDecimal {v:?}"))? as u64,
                )
            }
            "string" => RegData::String(c.text().unwrap_or_default().to_string()),
            "delete" => RegData::Delete,
            other => return Err(format!("unknown value type <{other}>")),
        }));
    }
    Ok(None)
}

fn value_list(n: Node) -> Result<ValueList, String> {
    let mut items = vec![];
    for i in children(n, "item") {
        let value = child(i, "value")
            .map(reg_data)
            .transpose()?
            .flatten()
            .unwrap_or(RegData::Delete);
        items.push(ListItem {
            key: attr(i, "key"),
            value_name: attr(i, "valueName").unwrap_or_default(),
            value,
        });
    }
    Ok(ValueList {
        default_key: attr(n, "defaultKey"),
        items,
    })
}

fn opt_list(n: Node, name: &str) -> Result<Option<ValueList>, String> {
    child(n, name).map(value_list).transpose()
}

fn opt_value(n: Node, name: &str) -> Result<Option<RegData>, String> {
    Ok(child(n, name).map(reg_data).transpose()?.flatten())
}

fn element(e: Node) -> Result<Option<Element>, String> {
    let id = attr(e, "id").ok_or("element without id")?;
    let kind = match e.tag_name().name() {
        "boolean" => ElementKind::Boolean {
            true_value: opt_value(e, "trueValue")?,
            false_value: opt_value(e, "falseValue")?,
            true_list: opt_list(e, "trueList")?,
            false_list: opt_list(e, "falseList")?,
        },
        t @ ("decimal" | "longDecimal") => ElementKind::Decimal {
            min: num(e, "minValue").unwrap_or(0),
            max: num(e, "maxValue").unwrap_or(if t == "decimal" { 9999 } else { u64::MAX }),
            required: flag(e, "required"),
            store_as_text: flag(e, "storeAsText"),
            long: t == "longDecimal",
        },
        "text" => ElementKind::Text {
            max_length: num(e, "maxLength").unwrap_or(1023) as usize,
            required: flag(e, "required"),
            expandable: flag(e, "expandable"),
        },
        "multiText" => ElementKind::MultiText {
            max_length: num(e, "maxLength").unwrap_or(1023) as usize,
            max_strings: num(e, "maxStrings").unwrap_or(0) as usize,
            required: flag(e, "required"),
        },
        "enum" => {
            let mut items = vec![];
            for i in children(e, "item") {
                items.push(EnumItem {
                    id: string_ref(i.attribute("displayName").unwrap_or_default()),
                    value: child(i, "value")
                        .map(reg_data)
                        .transpose()?
                        .flatten()
                        .unwrap_or(RegData::Delete),
                    value_list: opt_list(i, "valueList")?,
                });
            }
            ElementKind::Enum {
                required: flag(e, "required"),
                items,
            }
        }
        "list" => ElementKind::List {
            value_prefix: attr(e, "valuePrefix"),
            additive: flag(e, "additive"),
            expandable: flag(e, "expandable"),
            explicit_value: flag(e, "explicitValue"),
        },
        _ => return Ok(None),
    };
    Ok(Some(Element {
        id,
        key: attr(e, "key"),
        value_name: attr(e, "valueName"),
        kind,
    }))
}

/// Read an ADMX file.
pub fn admx(xml: &str) -> Result<Admx, String> {
    let doc = Document::parse(strip_bom(xml)).map_err(|e| format!("ADMX is not XML: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "policyDefinitions" {
        return Err("not an ADMX file (no <policyDefinitions>)".into());
    }
    let ns = child(root, "policyNamespaces").ok_or("ADMX without <policyNamespaces>")?;
    let target = child(ns, "target").ok_or("ADMX without a target namespace")?;
    let namespace = attr(target, "namespace").ok_or("target without namespace")?;
    let prefix = attr(target, "prefix").unwrap_or_default();
    let mut prefixes: BTreeMap<String, String> = BTreeMap::new();
    prefixes.insert(prefix.clone(), namespace.clone());
    for u in children(ns, "using") {
        if let (Some(p), Some(n)) = (attr(u, "prefix"), attr(u, "namespace")) {
            prefixes.insert(p, n);
        }
    }
    let full = |r: &str| -> String {
        match r.split_once(':') {
            Some((p, name)) => match prefixes.get(p) {
                Some(n) => format!("{n}:{name}"),
                None => format!("{p}:{name}"),
            },
            None => format!("{namespace}:{r}"),
        }
    };
    let mut out = Admx {
        namespace: namespace.clone(),
        prefix: prefix.clone(),
        revision: attr(root, "revision").unwrap_or_default(),
        ..Default::default()
    };
    if let Some(cats) = child(root, "categories") {
        for c in children(cats, "category") {
            let Some(name) = attr(c, "name") else {
                continue;
            };
            out.categories.push(Category {
                id: format!("{namespace}:{name}"),
                display_name: string_ref(c.attribute("displayName").unwrap_or(&name)),
                parent: child(c, "parentCategory")
                    .and_then(|p| p.attribute("ref"))
                    .map(full),
            });
        }
    }
    if let Some(defs) = child(root, "supportedOn").and_then(|s| child(s, "definitions")) {
        for d in children(defs, "definition") {
            if let Some(name) = attr(d, "name") {
                out.supported_on.insert(
                    format!("{namespace}:{name}"),
                    string_ref(d.attribute("displayName").unwrap_or(&name)),
                );
            }
        }
    }
    if let Some(pols) = child(root, "policies") {
        for p in children(pols, "policy") {
            let name = attr(p, "name").ok_or("policy without name")?;
            let ctx = |e: String| format!("policy {name}: {e}");
            let class = p
                .attribute("class")
                .and_then(Class::parse)
                .ok_or_else(|| ctx("class must be Machine, User or Both".into()))?;
            let mut elements = vec![];
            if let Some(els) = child(p, "elements") {
                for e in els.children().filter(Node::is_element) {
                    if let Some(el) = element(e).map_err(ctx)? {
                        elements.push(el);
                    }
                }
            }
            out.policies.push(Policy {
                id: format!("{namespace}:{name}"),
                class,
                display_name: string_ref(p.attribute("displayName").unwrap_or(&name)),
                explain: p.attribute("explainText").map(string_ref),
                presentation: p.attribute("presentation").map(string_ref),
                key: attr(p, "key").ok_or_else(|| ctx("no key".into()))?,
                value_name: attr(p, "valueName").filter(|v| !v.is_empty()),
                enabled_value: opt_value(p, "enabledValue").map_err(ctx)?,
                disabled_value: opt_value(p, "disabledValue").map_err(ctx)?,
                enabled_list: opt_list(p, "enabledList").map_err(ctx)?,
                disabled_list: opt_list(p, "disabledList").map_err(ctx)?,
                elements,
                category: child(p, "parentCategory")
                    .and_then(|c| c.attribute("ref"))
                    .map(full),
                supported_on: child(p, "supportedOn")
                    .and_then(|c| c.attribute("ref"))
                    .map(full),
                name,
            });
        }
    }
    Ok(out)
}

fn text_of(n: Node) -> String {
    n.text().unwrap_or_default().trim().to_string()
}

/// Read an ADML file (one language of one ADMX).
pub fn adml(xml: &str) -> Result<Adml, String> {
    let doc = Document::parse(strip_bom(xml)).map_err(|e| format!("ADML is not XML: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "policyDefinitionResources" {
        return Err("not an ADML file (no <policyDefinitionResources>)".into());
    }
    let mut out = Adml::default();
    let Some(res) = child(root, "resources") else {
        return Ok(out);
    };
    if let Some(t) = child(res, "stringTable") {
        for s in children(t, "string") {
            if let Some(id) = attr(s, "id") {
                out.strings
                    .insert(id, s.text().unwrap_or_default().to_string());
            }
        }
    }
    if let Some(t) = child(res, "presentationTable") {
        for p in children(t, "presentation") {
            let Some(id) = attr(p, "id") else { continue };
            let mut controls = vec![];
            for c in p.children().filter(Node::is_element) {
                let kind = c.tag_name().name().to_string();
                if kind == "text" {
                    controls.push(Control::Text { text: text_of(c) });
                    continue;
                }
                let Some(ref_id) = attr(c, "refId") else {
                    continue;
                };
                let (label, default) = match kind.as_str() {
                    "textBox" | "comboBox" => (
                        child(c, "label").map(text_of).unwrap_or_default(),
                        child(c, "defaultValue")
                            .or_else(|| child(c, "default"))
                            .map(|d| serde_json::Value::String(text_of(d))),
                    ),
                    "checkBox" => (
                        text_of(c),
                        Some(serde_json::Value::Bool(flag(c, "defaultChecked"))),
                    ),
                    "decimalTextBox" | "longDecimalTextBox" => {
                        (text_of(c), num(c, "defaultValue").map(Into::into))
                    }
                    "dropdownList" => (text_of(c), num(c, "defaultItem").map(Into::into)),
                    _ => (text_of(c), None),
                };
                controls.push(Control::Input {
                    kind,
                    ref_id,
                    label,
                    default,
                });
            }
            out.presentations.insert(id, controls);
        }
    }
    Ok(out)
}
