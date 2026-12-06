// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Administrative Templates (ADMX/ADML) on the server, in pure Rust (docs/contracts/v1.md §16;
//! PLAN.md, "Windows group policy without a domain"). The server never needs Windows: admins import
//! the template files, this crate reads them into a searchable [`Catalog`] and turns a policy
//! choice into the registry values the Group Policy editor would write ([`Catalog::resolve`]).
//! Devices only ever receive those values (`windows.admin_templates@1`). [`gpo`] imports
//! Microsoft's security baselines (GPO backups) into policy templates.

pub mod gpo;
pub mod model;
pub mod parse;
pub mod resolve;

pub use model::*;
pub use resolve::State;

use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// Template files as stored on disk: UTF-8 (with or without BOM) or UTF-16 with a BOM.
pub fn decode_text(b: &[u8]) -> Result<String, String> {
    let utf16 = |b: &[u8], le: bool| {
        let u: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| {
                if le {
                    u16::from_le_bytes(*c)
                } else {
                    u16::from_be_bytes(*c)
                }
            })
            .collect();
        String::from_utf16(&u).map_err(|_| "invalid UTF-16".to_string())
    };
    match b {
        [0xff, 0xfe, rest @ ..] => utf16(rest, true),
        [0xfe, 0xff, rest @ ..] => utf16(rest, false),
        [0xef, 0xbb, 0xbf, rest @ ..] => {
            String::from_utf8(rest.to_vec()).map_err(|_| "invalid UTF-8".into())
        }
        // `<` followed by a zero byte: UTF-16 LE without a BOM.
        [b'<', 0, ..] => utf16(b, true),
        _ => String::from_utf8(b.to_vec()).map_err(|_| "invalid UTF-8".into()),
    }
}

/// One imported template: the ADMX and its ADML files by language (`en-US`, …).
#[derive(Clone, Debug)]
pub struct Template {
    pub file: String,
    pub admx: Admx,
    pub adml: BTreeMap<String, Adml>,
}

impl Template {
    pub fn parse(file: &str, admx: &str, adml: &BTreeMap<String, String>) -> Result<Self, String> {
        let a = parse::admx(admx).map_err(|e| format!("{file}: {e}"))?;
        let mut langs = BTreeMap::new();
        for (lang, xml) in adml {
            langs.insert(
                lang.clone(),
                parse::adml(xml).map_err(|e| format!("{file} ({lang}): {e}"))?,
            );
        }
        Ok(Template {
            file: file.to_string(),
            admx: a,
            adml: langs,
        })
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Summary {
    pub id: String,
    pub title: String,
    pub class: Class,
    /// Category titles from the top down.
    pub category: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category_id: Option<String>,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supported_on: Option<String>,
    pub file: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct CategoryInfo {
    pub id: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Policies directly in this category (not in its subcategories) that apply to the computer
    /// and to users; a policy for both counts in both. Lets the console's tree hide empty branches.
    pub machine: usize,
    pub user: usize,
}

#[derive(Default)]
pub struct Catalog {
    templates: Vec<Template>,
    /// Lower-case id → (template, policy).
    policies: BTreeMap<String, (usize, usize)>,
    categories: BTreeMap<String, (usize, usize)>,
    supported: BTreeMap<String, (usize, String)>,
}

fn lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

impl Catalog {
    pub fn new(templates: Vec<Template>) -> Self {
        let mut c = Catalog::default();
        for (t, tmpl) in templates.iter().enumerate() {
            for (p, pol) in tmpl.admx.policies.iter().enumerate() {
                c.policies.insert(lower(&pol.id), (t, p));
            }
            for (i, cat) in tmpl.admx.categories.iter().enumerate() {
                c.categories.insert(lower(&cat.id), (t, i));
            }
            for (id, s) in &tmpl.admx.supported_on {
                c.supported.insert(lower(id), (t, s.clone()));
            }
        }
        c.templates = templates;
        c
    }

    pub fn len(&self) -> usize {
        self.policies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }

    fn adml(&self, t: usize, lang: &str) -> Option<&Adml> {
        let a = &self.templates[t].adml;
        a.get(lang)
            .or_else(|| {
                a.iter()
                    .find(|(l, _)| l.eq_ignore_ascii_case(lang))
                    .map(|(_, v)| v)
            })
            .or_else(|| a.get("en-US"))
            .or_else(|| a.values().next())
    }

    /// A string of template `t` in `lang` (falling back to en-US, then any), or the id itself.
    fn text(&self, t: usize, lang: &str, sid: &str) -> String {
        self.adml(t, lang)
            .and_then(|a| a.strings.get(sid))
            .cloned()
            .unwrap_or_else(|| sid.to_string())
    }

    pub fn policy(&self, id: &str) -> Option<&Policy> {
        self.policies
            .get(&lower(id))
            .map(|&(t, p)| &self.templates[t].admx.policies[p])
    }

    fn locate(&self, id: &str) -> Option<(usize, &Policy)> {
        self.policies
            .get(&lower(id))
            .map(|&(t, p)| (t, &self.templates[t].admx.policies[p]))
    }

    fn category_path(&self, id: Option<&str>, lang: &str) -> Vec<String> {
        let mut path = vec![];
        let mut cur = id.map(lower);
        while let Some(c) = cur.take() {
            if path.len() > 32 {
                break;
            }
            let Some(&(t, i)) = self.categories.get(&c) else {
                break;
            };
            let cat = &self.templates[t].admx.categories[i];
            path.push(self.text(t, lang, &cat.display_name));
            cur = cat.parent.as_deref().map(lower);
        }
        path.reverse();
        path
    }

    fn category_chain(&self, id: Option<&str>) -> Vec<String> {
        let mut ids = vec![];
        let mut cur = id.map(lower);
        while let Some(c) = cur.take() {
            if ids.len() > 32 {
                break;
            }
            let Some(&(t, i)) = self.categories.get(&c) else {
                break;
            };
            cur = self.templates[t].admx.categories[i]
                .parent
                .as_deref()
                .map(lower);
            ids.push(c);
        }
        ids
    }

    fn summary(&self, t: usize, p: &Policy, lang: &str) -> Summary {
        Summary {
            id: p.id.clone(),
            title: self.text(t, lang, &p.display_name),
            class: p.class,
            category: self.category_path(p.category.as_deref(), lang),
            category_id: p.category.clone(),
            key: p.key.clone(),
            value_name: p.value_name.clone(),
            supported_on: p.supported_on.as_ref().and_then(|s| {
                self.supported
                    .get(&lower(s))
                    .map(|(st, sid)| self.text(*st, lang, sid))
            }),
            file: self.templates[t].file.clone(),
        }
    }

    /// Search: every word of `q` must appear in the title, explain text, key, value name, name
    /// or category path. Returns (total matches, the page).
    pub fn search(
        &self,
        q: &str,
        class: Option<Class>,
        category: Option<&str>,
        lang: &str,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<Summary>) {
        self.search_in(q, class, category, false, lang, offset, limit)
    }

    /// [`Catalog::search`], with `direct`: only policies placed in `category` itself, not in its
    /// subcategories (what one folder of the console's tree shows, like the Group Policy editor).
    #[allow(clippy::too_many_arguments)]
    pub fn search_in(
        &self,
        q: &str,
        class: Option<Class>,
        category: Option<&str>,
        direct: bool,
        lang: &str,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<Summary>) {
        let words: Vec<String> = q.split_whitespace().map(|w| w.to_lowercase()).collect();
        let cat = category.map(lower);
        let mut hits = vec![];
        for (t, tmpl) in self.templates.iter().enumerate() {
            for p in &tmpl.admx.policies {
                if let Some(c) = class {
                    if c != Class::Both && !p.class.allows(c) {
                        continue;
                    }
                }
                if let Some(cat) = &cat {
                    if direct {
                        if p.category.as_deref().map(lower).as_ref() != Some(cat) {
                            continue;
                        }
                    } else if !self.category_chain(p.category.as_deref()).contains(cat) {
                        continue;
                    }
                }
                let s = self.summary(t, p, lang);
                if !words.is_empty() {
                    let explain = p
                        .explain
                        .as_deref()
                        .map(|e| self.text(t, lang, e))
                        .unwrap_or_default();
                    let hay = format!(
                        "{}\n{}\n{}\n{}\n{}\n{}",
                        s.title,
                        explain,
                        p.key,
                        p.value_name.as_deref().unwrap_or_default(),
                        p.id,
                        s.category.join("\n")
                    )
                    .to_lowercase();
                    if !words.iter().all(|w| hay.contains(w.as_str())) {
                        continue;
                    }
                }
                hits.push(s);
            }
        }
        hits.sort_by(|a, b| a.category.cmp(&b.category).then(a.title.cmp(&b.title)));
        let total = hits.len();
        (total, hits.into_iter().skip(offset).take(limit).collect())
    }

    pub fn categories(&self, lang: &str) -> Vec<CategoryInfo> {
        let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for tmpl in &self.templates {
            for p in &tmpl.admx.policies {
                let Some(cat) = p.category.as_deref() else {
                    continue;
                };
                let e = counts.entry(lower(cat)).or_default();
                if p.class.allows(Class::Machine) {
                    e.0 += 1;
                }
                if p.class.allows(Class::User) {
                    e.1 += 1;
                }
            }
        }
        let mut out: Vec<CategoryInfo> = self
            .categories
            .values()
            .map(|&(t, i)| {
                let c = &self.templates[t].admx.categories[i];
                let (machine, user) = counts.get(&lower(&c.id)).copied().unwrap_or_default();
                CategoryInfo {
                    id: c.id.clone(),
                    title: self.text(t, lang, &c.display_name),
                    parent: c.parent.clone(),
                    machine,
                    user,
                }
            })
            .collect();
        out.sort_by(|a, b| a.title.cmp(&b.title));
        out
    }

    /// Presentation defaults by element id (checkBox, text boxes, dropdownList's item index).
    fn defaults(&self, t: usize, p: &Policy) -> Map<String, Value> {
        let mut m = Map::new();
        let Some(pres) = p
            .presentation
            .as_deref()
            .and_then(|id| self.adml(t, "en-US")?.presentations.get(id))
        else {
            return m;
        };
        for c in pres {
            if let Control::Input {
                ref_id,
                default: Some(d),
                ..
            } = c
            {
                m.insert(ref_id.clone(), d.clone());
            }
        }
        m
    }

    /// Everything the console needs to show and edit one policy.
    pub fn detail(&self, id: &str, lang: &str) -> Option<Value> {
        let (t, p) = self.locate(id)?;
        let pres: Vec<Control> = p
            .presentation
            .as_deref()
            .and_then(|pid| self.adml(t, lang)?.presentations.get(pid).cloned())
            .unwrap_or_default();
        let label = |eid: &str| {
            pres.iter().find_map(|c| match c {
                Control::Input { ref_id, label, .. } if ref_id == eid => Some(label.clone()),
                _ => None,
            })
        };
        let defaults = self.defaults(t, p);
        let elements: Vec<Value> = p
            .elements
            .iter()
            .map(|e| {
                let mut v = serde_json::to_value(e).unwrap_or(Value::Null);
                v["label"] = json!(label(&e.id).unwrap_or_else(|| e.id.clone()));
                if let Some(d) = defaults.get(&e.id) {
                    v["default"] = d.clone();
                }
                if let ElementKind::Enum { items, .. } = &e.kind {
                    v["items"] = json!(items
                        .iter()
                        .map(|i| json!({"id": i.id, "title": self.text(t, lang, &i.id)}))
                        .collect::<Vec<_>>());
                }
                v
            })
            .collect();
        let mut out = serde_json::to_value(self.summary(t, p, lang)).ok()?;
        out["explain"] = json!(p.explain.as_deref().map(|e| self.text(t, lang, e)));
        out["elements"] = json!(elements);
        out["presentation"] = json!(pres);
        Some(out)
    }

    /// Registry values for a choice, plus the policy's title (en-US) for display.
    pub fn resolve(
        &self,
        id: &str,
        target: Class,
        state: State,
        elements: &Map<String, Value>,
    ) -> Result<(String, Vec<Value>), String> {
        let (t, p) = self
            .locate(id)
            .ok_or_else(|| format!("no imported template has the policy {id:?}"))?;
        if target == Class::Both || !p.class.allows(target) {
            return Err(format!("{id} applies to {:?}, not {:?}", p.class, target));
        }
        let values = resolve::resolve(p, state, elements, &self.defaults(t, p))?;
        Ok((self.text(t, "en-US", &p.display_name), values))
    }
}

#[cfg(test)]
mod tests;
