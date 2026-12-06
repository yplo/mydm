// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A policy choice (Enabled or Disabled, element values) → the registry values the Group Policy
//! editor would write into Registry.pol (docs/contracts/v1.md §16).

use crate::model::*;
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Enabled,
    Disabled,
}

impl State {
    pub fn parse(s: &str) -> Option<State> {
        match s {
            "enabled" => Some(State::Enabled),
            "disabled" => Some(State::Disabled),
            _ => None,
        }
    }
}

/// One `windows.group_policy@1`-shaped value: `{"key","name","type","data"?}`.
fn item(key: &str, name: &str, ty: &str, data: Option<Value>) -> Value {
    let mut m = Map::new();
    m.insert("key".into(), json!(key));
    m.insert("name".into(), json!(name));
    m.insert("type".into(), json!(ty));
    if let Some(d) = data {
        m.insert("data".into(), d);
    }
    Value::Object(m)
}

fn check_key(key: &str) -> Result<(), String> {
    let k = key.trim_matches('\\');
    if k.is_empty() || k.len() > 255 || k.contains('\0') || k.to_ascii_uppercase().starts_with("HK")
    {
        return Err(format!("template key {key:?} is not usable"));
    }
    Ok(())
}

fn check_name(name: &str) -> Result<(), String> {
    if name.len() > 255 || name.starts_with("**") || name.contains('\0') {
        return Err(format!("template value name {name:?} is not usable"));
    }
    Ok(())
}

struct Out(Vec<Value>);

impl Out {
    fn data(&mut self, key: &str, name: &str, d: &RegData) -> Result<(), String> {
        check_key(key)?;
        check_name(name)?;
        self.0.push(match d {
            RegData::Dword(v) => item(key, name, "dword", Some(json!(v))),
            RegData::Qword(v) => item(key, name, "qword", Some(json!(v))),
            RegData::String(s) => item(key, name, "string", Some(json!(s))),
            RegData::Delete => item(key, name, "delete", None),
        });
        Ok(())
    }
    fn raw(&mut self, key: &str, name: &str, ty: &str, data: Option<Value>) -> Result<(), String> {
        check_key(key)?;
        check_name(name)?;
        self.0.push(item(key, name, ty, data));
        Ok(())
    }
    fn delete_all(&mut self, key: &str) -> Result<(), String> {
        check_key(key)?;
        self.0.push(item(key, "", "delete_all", None));
        Ok(())
    }
    fn list(&mut self, l: &ValueList, key: &str) -> Result<(), String> {
        for i in &l.items {
            let k = i.key.as_deref().or(l.default_key.as_deref()).unwrap_or(key);
            self.data(k, &i.value_name, &i.value)?;
        }
        Ok(())
    }
}

fn int(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

fn strings(v: &Value, what: &str) -> Result<Vec<String>, String> {
    v.as_array()
        .ok_or(format!("{what} must be a list of texts"))?
        .iter()
        .map(|s| {
            s.as_str()
                .map(String::from)
                .ok_or(format!("{what}: texts only"))
        })
        .collect()
}

/// Registry values for `policy` in `state`. `given` holds the setting's element values;
/// `defaults` the presentation's defaults, used for elements the setting leaves out.
pub fn resolve(
    policy: &Policy,
    state: State,
    given: &Map<String, Value>,
    defaults: &Map<String, Value>,
) -> Result<Vec<Value>, String> {
    for k in given.keys() {
        if !policy.elements.iter().any(|e| &e.id == k) {
            return Err(format!("{}: no element {k:?}", policy.id));
        }
    }
    let mut out = Out(vec![]);
    let pkey = policy.key.as_str();
    match state {
        State::Enabled => {
            if let Some(name) = &policy.value_name {
                out.data(
                    pkey,
                    name,
                    policy.enabled_value.as_ref().unwrap_or(&RegData::Dword(1)),
                )?;
            }
            if let Some(l) = &policy.enabled_list {
                out.list(l, pkey)?;
            }
            for e in &policy.elements {
                let ekey = e.key.as_deref().unwrap_or(pkey);
                let ename = e.value_name.as_deref().unwrap_or_default();
                let err = |m: &str| format!("{} element {}: {m}", policy.id, e.id);
                let v = given.get(&e.id).or_else(|| defaults.get(&e.id));
                match &e.kind {
                    ElementKind::Boolean {
                        true_value,
                        false_value,
                        true_list,
                        false_list,
                    } => {
                        let on = match v {
                            Some(Value::Bool(b)) => *b,
                            None => false,
                            Some(_) => return Err(err("must be true or false")),
                        };
                        let (val, list, dflt) = if on {
                            (true_value, true_list, RegData::Dword(1))
                        } else {
                            (false_value, false_list, RegData::Dword(0))
                        };
                        if e.value_name.is_some() {
                            out.data(ekey, ename, val.as_ref().unwrap_or(&dflt))?;
                        }
                        if let Some(l) = list {
                            out.list(l, ekey)?;
                        }
                    }
                    ElementKind::Decimal {
                        min,
                        max,
                        required,
                        store_as_text,
                        long,
                    } => {
                        let Some(v) = v else {
                            if *required {
                                return Err(err("is required"));
                            }
                            continue;
                        };
                        let n = int(v).ok_or_else(|| err("must be a whole number"))?;
                        if n < *min || n > *max {
                            return Err(err(&format!("must be between {min} and {max}")));
                        }
                        if *store_as_text {
                            out.raw(ekey, ename, "string", Some(json!(n.to_string())))?;
                        } else if *long {
                            out.raw(ekey, ename, "qword", Some(json!(n)))?;
                        } else {
                            let n = u32::try_from(n).map_err(|_| err("too large"))?;
                            out.raw(ekey, ename, "dword", Some(json!(n)))?;
                        }
                    }
                    ElementKind::Text {
                        max_length,
                        required,
                        expandable,
                    } => {
                        let s = match v.and_then(Value::as_str) {
                            Some(s) if !s.is_empty() => s,
                            None if v.is_some() => return Err(err("must be text")),
                            _ if *required => return Err(err("is required")),
                            _ => continue,
                        };
                        if s.chars().count() > *max_length {
                            return Err(err(&format!("longer than {max_length} characters")));
                        }
                        let ty = if *expandable {
                            "expand_string"
                        } else {
                            "string"
                        };
                        out.raw(ekey, ename, ty, Some(json!(s)))?;
                    }
                    ElementKind::MultiText {
                        max_length,
                        max_strings,
                        required,
                    } => {
                        let list = match v {
                            Some(v) => strings(v, &err("value"))?,
                            None => vec![],
                        };
                        if list.is_empty() {
                            if *required {
                                return Err(err("is required"));
                            }
                            continue;
                        }
                        if *max_strings > 0 && list.len() > *max_strings {
                            return Err(err(&format!("at most {max_strings} lines")));
                        }
                        if list.iter().any(|s| s.chars().count() > *max_length) {
                            return Err(err(&format!("a line is longer than {max_length}")));
                        }
                        out.raw(ekey, ename, "multi_string", Some(json!(list)))?;
                    }
                    ElementKind::Enum { required, items } => {
                        let Some(v) = v else {
                            if *required {
                                return Err(err("is required"));
                            }
                            continue;
                        };
                        let it = match v {
                            Value::String(s) => items.iter().find(|i| &i.id == s),
                            Value::Number(_) => {
                                int(v).and_then(|n| items.get(usize::try_from(n).ok()?))
                            }
                            _ => None,
                        }
                        .ok_or_else(|| err(&format!("unknown choice {v}")))?;
                        if e.value_name.is_some() {
                            out.data(ekey, ename, &it.value)?;
                        }
                        if let Some(l) = &it.value_list {
                            out.list(l, ekey)?;
                        }
                    }
                    ElementKind::List {
                        value_prefix,
                        additive,
                        expandable,
                        explicit_value,
                    } => {
                        if !additive {
                            out.delete_all(ekey)?;
                        }
                        let ty = if *expandable {
                            "expand_string"
                        } else {
                            "string"
                        };
                        let Some(v) = v else { continue };
                        let arr = v.as_array().ok_or_else(|| err("must be a list"))?;
                        for (i, x) in arr.iter().enumerate() {
                            let (name, data) = if *explicit_value {
                                (
                                    x["name"]
                                        .as_str()
                                        .filter(|n| !n.is_empty())
                                        .ok_or_else(|| err("each entry needs a name"))?
                                        .to_string(),
                                    x["value"].as_str().unwrap_or_default().to_string(),
                                )
                            } else {
                                let s = x.as_str().ok_or_else(|| err("texts only"))?;
                                match value_prefix {
                                    Some(p) => (format!("{p}{}", i + 1), s.to_string()),
                                    None => (s.to_string(), s.to_string()),
                                }
                            };
                            out.raw(ekey, &name, ty, Some(json!(data)))?;
                        }
                    }
                }
            }
        }
        State::Disabled => {
            if let Some(name) = &policy.value_name {
                out.data(
                    pkey,
                    name,
                    policy.disabled_value.as_ref().unwrap_or(&RegData::Delete),
                )?;
            }
            if let Some(l) = &policy.disabled_list {
                out.list(l, pkey)?;
            }
            for e in &policy.elements {
                let ekey = e.key.as_deref().unwrap_or(pkey);
                match &e.kind {
                    ElementKind::List { .. } => out.delete_all(ekey)?,
                    ElementKind::Boolean {
                        false_value,
                        false_list,
                        ..
                    } if false_value.is_some() || false_list.is_some() => {
                        if let (Some(n), Some(f)) = (&e.value_name, false_value) {
                            out.data(ekey, n, f)?;
                        }
                        if let Some(l) = false_list {
                            out.list(l, ekey)?;
                        }
                    }
                    _ => {
                        if let Some(n) = &e.value_name {
                            out.data(ekey, n, &RegData::Delete)?;
                        }
                    }
                }
            }
        }
    }
    // A later write of the same value wins, as in the editor; keep the last of each.
    let mut seen = std::collections::BTreeSet::new();
    let mut values: Vec<Value> = out
        .0
        .into_iter()
        .rev()
        .filter(|v| {
            let id = (
                v["key"].as_str().unwrap_or_default().to_ascii_lowercase(),
                v["name"].as_str().unwrap_or_default().to_ascii_lowercase(),
                v["type"] == "delete_all",
            );
            seen.insert(id)
        })
        .collect();
    values.reverse();
    Ok(values)
}
