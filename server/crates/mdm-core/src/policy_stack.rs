// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Stacked policies: layers and exceptions resolved into one list of settings before the server
//! signs a policy version (docs/design/policy-stacking.md).
//!
//! Pure and deterministic: no database, no clock. The caller loads each layer's settings (a template
//! file, a policy version) and says which fields tell list entries apart (the schemas' `x-key`);
//! [`resolve`] returns the settings, a trace of where each came from and the problems that stop a
//! publish. Devices never see any of this: the result is an ordinary `policy@1` settings list.

use crate::policy::{Scope, Setting};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Most layers one stack may have, counted through stacked policies it includes.
pub const MAX_DEPTH: usize = 8;
/// Longest exception reason.
pub const MAX_REASON: usize = 500;

/// Where a layer's settings come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LayerSource {
    /// A template of `schema/templates`, as this server ships it.
    Template {
        template_id: String,
        /// SHA-256 of the template file the settings were taken from (filled by the server).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
    /// Another policy's published version.
    Policy {
        policy_id: Uuid,
        /// The pinned version; `None` follows the latest (filled with it when resolving).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<i64>,
        /// Follows the latest version: a new base version makes a draft of this policy.
        #[serde(default)]
        follow_latest: bool,
    },
    /// The stacked policy's own settings.
    Own,
    /// Unknown kinds from a newer server (rule 1): refused when resolving.
    #[serde(other)]
    Unknown,
}

/// One layer as the caller loaded it.
#[derive(Debug, Clone, PartialEq)]
pub struct Layer {
    pub source: LayerSource,
    pub settings: Vec<Setting>,
}

/// What an exception does to the setting it names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ExceptionOp {
    /// Leave the whole setting out.
    Remove,
    /// A JSON merge patch (RFC 7396) on the value: `null` leaves a field out.
    Fields { patch: Value },
    /// Leave out entries of the top-level list `list`, each named by its key fields.
    RemoveEntries { list: String, keys: Vec<Value> },
    /// Add entries to the top-level list `list`, replacing those with the same keys.
    AddEntries { list: String, entries: Vec<Value> },
    #[serde(other)]
    Unknown,
}

/// One exception: which setting of the layers below, what changes and why.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Exception {
    #[serde(rename = "type")]
    pub setting_type: String,
    #[serde(default = "default_id")]
    pub id: String,
    #[serde(default)]
    pub scope: Scope,
    #[serde(flatten)]
    pub op: ExceptionOp,
    pub reason: String,
}

fn default_id() -> String {
    "default".into()
}

/// The source of a stacked policy, as stored on the policy and its versions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Stack {
    #[serde(default)]
    pub layers: Vec<LayerSource>,
    #[serde(default)]
    pub exceptions: Vec<Exception>,
    /// The stacked policy's own settings, kept with the stack on each version (the version's
    /// payload holds the resolved settings). Empty in a publish body, which sends them as `settings`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub own: Vec<Setting>,
}

/// Which fields tell the entries of a list apart, from the setting schemas' `x-key`.
pub trait ListKeys {
    /// Key fields of the top-level list `list` of `setting_type` (with or without its major).
    fn keys(&self, setting_type: &str, list: &str) -> Option<Vec<String>>;
}

/// [`ListKeys`] from a plain map `type -> list -> keys` (tests, and the server's schema cache).
impl ListKeys for BTreeMap<String, BTreeMap<String, Vec<String>>> {
    fn keys(&self, setting_type: &str, list: &str) -> Option<Vec<String>> {
        let name = crate::policy::split_type(setting_type).0;
        self.get(setting_type)
            .or_else(|| self.get(name))
            .and_then(|m| m.get(list))
            .cloned()
    }
}

/// Where one resolved setting came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Trace {
    #[serde(rename = "type")]
    pub setting_type: String,
    pub id: String,
    pub scope: Scope,
    /// Index of the layer whose setting was kept.
    pub layer: usize,
    /// Lower layers that set the same setting and were replaced.
    pub replaced: Vec<usize>,
    /// Indexes of the exceptions that changed it.
    pub exceptions: Vec<usize>,
}

/// A rule of a compliance profile turned off because an exception relaxed what it enforces.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelaxedRule {
    /// Type and id of the compliance profile setting.
    pub profile_type: String,
    pub profile_id: String,
    pub rule_id: String,
    pub exception: usize,
}

/// Why a stack can't be published as it is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Problem {
    /// A layer kind this server doesn't know.
    UnknownLayer { layer: usize },
    /// An exception without a reason, or with one that is too long.
    Reason { exception: usize },
    /// An exception operation this server doesn't know.
    UnknownOp { exception: usize },
    /// The setting an exception names isn't in the layers below.
    StaleTarget { exception: usize },
    /// The list isn't in the setting, or isn't a list.
    NoList { exception: usize, list: String },
    /// The schema names no key fields for the list, so entries can't be named.
    NoKeys { exception: usize, list: String },
    /// An entry an exception removes isn't in the list.
    StaleEntry { exception: usize, key: Value },
    /// An entry an exception adds has no value for a key field.
    EntryWithoutKey { exception: usize },
    /// The patch isn't an object, or the value isn't one.
    BadPatch { exception: usize },
}

/// The result of [`resolve`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Resolved {
    pub settings: Vec<Setting>,
    pub trace: Vec<Trace>,
    /// Settings an exception removed, or emptied (a list with nothing left).
    pub removed: Vec<Trace>,
    pub relaxed_rules: Vec<RelaxedRule>,
    pub problems: Vec<Problem>,
}

type Ident = (String, String, Scope);

fn ident_of(s: &Setting) -> Ident {
    (s.type_name().to_owned(), s.id.clone(), s.scope)
}

fn ident_ex(e: &Exception) -> Ident {
    (
        crate::policy::split_type(&e.setting_type).0.to_owned(),
        e.id.clone(),
        e.scope,
    )
}

/// Resolves a stack: layers bottom to top (a higher layer's setting replaces a lower one with the
/// same type name, id and scope, as in the device merge), then the exceptions in order, then turns
/// off the compliance rules whose remediation an exception relaxed (written into each profile's
/// `tailoring`). Order of the result: by first appearance, bottom layer first.
pub fn resolve(layers: &[Layer], exceptions: &[Exception], keys: &dyn ListKeys) -> Resolved {
    let mut out = Resolved::default();
    for (i, l) in layers.iter().enumerate() {
        if l.source == LayerSource::Unknown {
            out.problems.push(Problem::UnknownLayer { layer: i });
        }
    }

    // Layers: one slot per identity, in order of first appearance.
    let mut order: Vec<Ident> = Vec::new();
    let mut slots: BTreeMap<Ident, (Setting, Trace)> = BTreeMap::new();
    for (li, layer) in layers.iter().enumerate() {
        for s in &layer.settings {
            let id = ident_of(s);
            match slots.get_mut(&id) {
                Some((kept, tr)) => {
                    if tr.layer == li {
                        // The same layer sets it twice: the first one wins, as in the merge.
                        continue;
                    }
                    tr.replaced.push(tr.layer);
                    tr.layer = li;
                    *kept = s.clone();
                }
                None => {
                    order.push(id.clone());
                    let tr = Trace {
                        setting_type: s.setting_type.clone(),
                        id: s.id.clone(),
                        scope: s.scope,
                        layer: li,
                        replaced: vec![],
                        exceptions: vec![],
                    };
                    slots.insert(id, (s.clone(), tr));
                }
            }
        }
    }

    // Exceptions, remembering what each one took away for the compliance rules.
    let mut lost: Vec<(usize, String, Value)> = Vec::new(); // (exception, setting type name, lost part)
    let mut gone: BTreeMap<Ident, usize> = BTreeMap::new();
    for (ei, ex) in exceptions.iter().enumerate() {
        if ex.reason.trim().is_empty() || ex.reason.len() > MAX_REASON {
            out.problems.push(Problem::Reason { exception: ei });
        }
        let id = ident_ex(ex);
        let Some((setting, tr)) = slots.get_mut(&id) else {
            out.problems.push(Problem::StaleTarget { exception: ei });
            continue;
        };
        if gone.contains_key(&id) {
            out.problems.push(Problem::StaleTarget { exception: ei });
            continue;
        }
        let before = setting.value.clone();
        let after = match apply_op(
            ei,
            ex,
            &setting.setting_type,
            &before,
            keys,
            &mut out.problems,
        ) {
            Some(v) => v,
            None => continue,
        };
        tr.exceptions.push(ei);
        lost.push((
            ei,
            id.0.clone(),
            lost_part(&before, after.as_ref().unwrap_or(&Value::Null)),
        ));
        match after {
            Some(v) => setting.value = v,
            None => {
                gone.insert(id, ei);
            }
        }
    }

    for id in order {
        let (s, tr) = slots.remove(&id).expect("every identity has a slot");
        if gone.contains_key(&id) {
            out.removed.push(tr);
        } else {
            out.settings.push(s);
            out.trace.push(tr);
        }
    }

    // Compliance rules whose remediation lies in what an exception took away.
    for s in out.settings.iter_mut() {
        if !s.type_name().ends_with(".compliance_profile") {
            continue;
        }
        let rules = s.value["profile"]["rules"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let mut tailored: Vec<Value> = s.value["tailoring"].as_array().cloned().unwrap_or_default();
        for r in rules {
            let (Some(rid), Some(rt)) =
                (r["id"].as_str(), r["remediation"]["setting_type"].as_str())
            else {
                continue;
            };
            let rem = &r["remediation"]["value"];
            let rt_name = crate::policy::split_type(rt).0;
            let Some((ei, _, _)) = lost
                .iter()
                .find(|(_, t, l)| t == rt_name && contains(l, rem))
            else {
                continue;
            };
            if tailored.iter().any(|t| t["rule_id"] == rid) {
                continue;
            }
            tailored.push(serde_json::json!({
                "rule_id": rid,
                "enabled": false,
                "reason": format!("Relaxed by exception: {}", exceptions[*ei].reason),
            }));
            out.relaxed_rules.push(RelaxedRule {
                profile_type: s.setting_type.clone(),
                profile_id: s.id.clone(),
                rule_id: rid.to_owned(),
                exception: *ei,
            });
        }
        if !tailored.is_empty() {
            if let Value::Object(m) = &mut s.value {
                m.insert("tailoring".into(), Value::Array(tailored));
            }
        }
    }
    out
}

/// The value after one exception: `Some(Some(v))` changed, `Some(None)` the setting goes,
/// `None` the exception couldn't apply (a problem was recorded).
fn apply_op(
    ei: usize,
    ex: &Exception,
    setting_type: &str,
    before: &Value,
    keys: &dyn ListKeys,
    problems: &mut Vec<Problem>,
) -> Option<Option<Value>> {
    match &ex.op {
        ExceptionOp::Remove => Some(None),
        ExceptionOp::Unknown => {
            problems.push(Problem::UnknownOp { exception: ei });
            None
        }
        ExceptionOp::Fields { patch } => {
            if !patch.is_object() || !before.is_object() {
                problems.push(Problem::BadPatch { exception: ei });
                return None;
            }
            let mut v = before.clone();
            merge_patch(&mut v, patch);
            Some(Some(v))
        }
        ExceptionOp::RemoveEntries { list, keys: wanted } => {
            let Some(fields) = keys.keys(setting_type, list) else {
                problems.push(Problem::NoKeys {
                    exception: ei,
                    list: list.clone(),
                });
                return None;
            };
            let Some(items) = before.get(list).and_then(Value::as_array) else {
                problems.push(Problem::NoList {
                    exception: ei,
                    list: list.clone(),
                });
                return None;
            };
            let mut kept = items.clone();
            let mut ok = true;
            for k in wanted {
                let before_len = kept.len();
                kept.retain(|e| !key_matches(e, k, &fields));
                if kept.len() == before_len {
                    problems.push(Problem::StaleEntry {
                        exception: ei,
                        key: k.clone(),
                    });
                    ok = false;
                }
            }
            if !ok {
                return None;
            }
            if kept.is_empty() {
                // Nothing left in the list: the setting goes, as `remove` would.
                return Some(None);
            }
            let mut v = before.clone();
            v[list.as_str()] = Value::Array(kept);
            Some(Some(v))
        }
        ExceptionOp::AddEntries { list, entries } => {
            let Some(fields) = keys.keys(setting_type, list) else {
                problems.push(Problem::NoKeys {
                    exception: ei,
                    list: list.clone(),
                });
                return None;
            };
            let mut items = match before.get(list) {
                Some(Value::Array(a)) => a.clone(),
                None => vec![],
                Some(_) => {
                    problems.push(Problem::NoList {
                        exception: ei,
                        list: list.clone(),
                    });
                    return None;
                }
            };
            for e in entries {
                if fields.iter().any(|f| e.get(f).is_none()) {
                    problems.push(Problem::EntryWithoutKey { exception: ei });
                    return None;
                }
                let key = key_of(e, &fields);
                match items.iter().position(|x| key_matches(x, &key, &fields)) {
                    Some(p) => items[p] = e.clone(),
                    None => items.push(e.clone()),
                }
            }
            let mut v = before.clone();
            if !v.is_object() {
                problems.push(Problem::BadPatch { exception: ei });
                return None;
            }
            v[list.as_str()] = Value::Array(items);
            Some(Some(v))
        }
    }
}

/// The key of an entry: its key fields as an object (one field: also matched by the bare value).
fn key_of(e: &Value, fields: &[String]) -> Value {
    let mut m = Map::new();
    for f in fields {
        m.insert(f.clone(), e.get(f).cloned().unwrap_or(Value::Null));
    }
    Value::Object(m)
}

/// Whether entry `e` has the key `k`: an object with the key fields, or, for a list with one key
/// field, that field's bare value. Text keys compare without case (registry keys and names don't
/// care about it).
fn key_matches(e: &Value, k: &Value, fields: &[String]) -> bool {
    let same = |a: &Value, b: &Value| match (a.as_str(), b.as_str()) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => a == b,
    };
    match k {
        Value::Object(km) => fields.iter().all(|f| {
            km.get(f)
                .is_some_and(|kv| e.get(f).is_some_and(|ev| same(ev, kv)))
        }),
        bare if fields.len() == 1 => e.get(&fields[0]).is_some_and(|ev| same(ev, bare)),
        _ => false,
    }
}

/// RFC 7396 merge patch.
pub fn merge_patch(target: &mut Value, patch: &Value) {
    let Value::Object(p) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    let t = target.as_object_mut().expect("made an object above");
    for (k, v) in p {
        if v.is_null() {
            t.remove(k);
        } else {
            merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
        }
    }
}

/// What `before` has that `after` doesn't: object fields gone or changed (recursively), list
/// entries no longer in the list, a scalar that changed.
fn lost_part(before: &Value, after: &Value) -> Value {
    match (before, after) {
        (Value::Object(b), Value::Object(a)) => {
            let mut m = Map::new();
            for (k, bv) in b {
                match a.get(k) {
                    None => {
                        m.insert(k.clone(), bv.clone());
                    }
                    Some(av) if av != bv => {
                        m.insert(k.clone(), lost_part(bv, av));
                    }
                    _ => {}
                }
            }
            Value::Object(m)
        }
        (Value::Array(b), Value::Array(a)) => {
            Value::Array(b.iter().filter(|x| !a.contains(x)).cloned().collect())
        }
        (b, a) if b == a => Value::Null,
        (b, _) => b.clone(),
    }
}

/// Whether `part` lies inside `whole`: objects field by field, every list entry of `part` inside
/// some entry of `whole`, scalars equal.
fn contains(whole: &Value, part: &Value) -> bool {
    match (whole, part) {
        (Value::Object(w), Value::Object(p)) => {
            !p.is_empty()
                && p.iter()
                    .all(|(k, pv)| w.get(k).is_some_and(|wv| contains(wv, pv)))
        }
        (Value::Array(w), Value::Array(p)) => {
            !p.is_empty() && p.iter().all(|pv| w.iter().any(|wv| contains(wv, pv)))
        }
        (w, p) => !w.is_null() && w == p,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn s(t: &str, id: &str, v: Value) -> Setting {
        Setting {
            setting_type: t.into(),
            id: id.into(),
            platforms: vec![],
            scope: Scope::Device,
            value: v,
        }
    }
    fn layer(settings: Vec<Setting>) -> Layer {
        Layer {
            source: LayerSource::Own,
            settings,
        }
    }
    fn ex(t: &str, id: &str, op: ExceptionOp) -> Exception {
        Exception {
            setting_type: t.into(),
            id: id.into(),
            scope: Scope::Device,
            op,
            reason: "IT needs it".into(),
        }
    }
    fn keys() -> BTreeMap<String, BTreeMap<String, Vec<String>>> {
        let mut m = BTreeMap::new();
        m.insert(
            "windows.group_policy".to_string(),
            BTreeMap::from([(
                "values".to_string(),
                vec!["key".to_string(), "name".to_string()],
            )]),
        );
        m.insert(
            "windows.security_policy".to_string(),
            BTreeMap::from([("user_rights".to_string(), vec!["right".to_string()])]),
        );
        m
    }
    const GP: &str = "windows.group_policy@1";

    #[test]
    fn higher_layer_replaces_whole_setting_and_traces_it() {
        let r = resolve(
            &[
                layer(vec![
                    s(GP, "a", json!({"values": [1]})),
                    s(GP, "b", json!({"values": [2]})),
                ]),
                layer(vec![s(GP, "a", json!({"values": [3]}))]),
            ],
            &[],
            &keys(),
        );
        assert!(r.problems.is_empty());
        assert_eq!(r.settings[0].value, json!({"values": [3]}));
        assert_eq!(r.settings[1].value, json!({"values": [2]}));
        assert_eq!(r.trace[0].layer, 1);
        assert_eq!(r.trace[0].replaced, vec![0]);
    }

    #[test]
    fn no_exceptions_equals_layer_order() {
        let a = vec![
            s("x@1", "1", json!({"a": 1})),
            s("y@1", "1", json!({"b": 2})),
        ];
        let r = resolve(&[layer(a.clone())], &[], &keys());
        assert_eq!(r.settings, a);
    }

    #[test]
    fn remove_and_stale_target() {
        let r = resolve(
            &[layer(vec![s(
                GP,
                "camera",
                json!({"values": [{"key": "K", "name": "N", "type": "dword", "data": 1}]}),
            )])],
            &[
                ex(GP, "camera", ExceptionOp::Remove),
                ex(GP, "nothing", ExceptionOp::Remove),
            ],
            &keys(),
        );
        assert!(r.settings.is_empty());
        assert_eq!(r.removed.len(), 1);
        assert_eq!(r.problems, vec![Problem::StaleTarget { exception: 1 }]);
    }

    #[test]
    fn fields_patch_leaves_out_nulls() {
        let r = resolve(
            &[layer(vec![s(
                "android.restrictions@1",
                "r",
                json!({"usbFileTransferDisabled": true, "screenCaptureDisabled": true}),
            )])],
            &[ex(
                "android.restrictions@1",
                "r",
                ExceptionOp::Fields {
                    patch: json!({"usbFileTransferDisabled": null}),
                },
            )],
            &keys(),
        );
        assert_eq!(r.settings[0].value, json!({"screenCaptureDisabled": true}));
        assert_eq!(r.trace[0].exceptions, vec![0]);
    }

    #[test]
    fn entries_by_key_ignoring_case_and_emptied_list_goes() {
        let v = json!({"values": [
            {"key": "SOFTWARE\\Policies\\Microsoft\\Camera", "name": "AllowCamera", "type": "dword", "data": 0},
            {"key": "SOFTWARE\\X", "name": "Y", "type": "dword", "data": 1}
        ]});
        let one = resolve(
            &[layer(vec![s(GP, "p", v.clone())])],
            &[ex(
                GP,
                "p",
                ExceptionOp::RemoveEntries {
                    list: "values".into(),
                    keys: vec![
                        json!({"key": "software\\policies\\microsoft\\camera", "name": "allowcamera"}),
                    ],
                },
            )],
            &keys(),
        );
        assert!(one.problems.is_empty(), "{:?}", one.problems);
        assert_eq!(one.settings[0].value["values"].as_array().unwrap().len(), 1);
        let all = resolve(
            &[layer(vec![s(GP, "p", v)])],
            &[ex(
                GP,
                "p",
                ExceptionOp::RemoveEntries {
                    list: "values".into(),
                    keys: vec![
                        json!({"key": "SOFTWARE\\Policies\\Microsoft\\Camera", "name": "AllowCamera"}),
                        json!({"key": "SOFTWARE\\X", "name": "Y"}),
                    ],
                },
            )],
            &keys(),
        );
        assert!(all.settings.is_empty());
        assert_eq!(all.removed.len(), 1);
    }

    #[test]
    fn stale_entry_and_missing_keys_are_problems() {
        let l = [layer(vec![
            s(GP, "p", json!({"values": [{"key": "A", "name": "B"}]})),
            s("linux.sysctl@1", "k", json!({"values": {"a": "1"}})),
        ])];
        let r = resolve(
            &l,
            &[ex(
                GP,
                "p",
                ExceptionOp::RemoveEntries {
                    list: "values".into(),
                    keys: vec![json!({"key": "Z", "name": "Z"})],
                },
            )],
            &keys(),
        );
        assert_eq!(
            r.problems,
            vec![Problem::StaleEntry {
                exception: 0,
                key: json!({"key": "Z", "name": "Z"})
            }]
        );
        let r = resolve(
            &l,
            &[ex(
                "linux.sysctl@1",
                "k",
                ExceptionOp::RemoveEntries {
                    list: "values".into(),
                    keys: vec![json!("a")],
                },
            )],
            &keys(),
        );
        assert_eq!(
            r.problems,
            vec![Problem::NoKeys {
                exception: 0,
                list: "values".into()
            }]
        );
    }

    #[test]
    fn add_entries_replaces_by_key() {
        let r = resolve(
            &[layer(vec![s(
                "windows.security_policy@1",
                "rights",
                json!({"user_rights": [{"right": "SeRemoteInteractiveLogonRight", "principals": []}]}),
            )])],
            &[ex(
                "windows.security_policy@1",
                "rights",
                ExceptionOp::AddEntries {
                    list: "user_rights".into(),
                    entries: vec![
                        json!({"right": "SeRemoteInteractiveLogonRight", "principals": ["*S-1-5-32-544"]}),
                    ],
                },
            )],
            &keys(),
        );
        assert_eq!(
            r.settings[0].value,
            json!({"user_rights": [{"right": "SeRemoteInteractiveLogonRight", "principals": ["*S-1-5-32-544"]}]})
        );
    }

    #[test]
    fn reason_is_required() {
        let mut e = ex("x@1", "a", ExceptionOp::Remove);
        e.reason = " ".into();
        let r = resolve(&[layer(vec![s("x@1", "a", json!({}))])], &[e], &keys());
        assert_eq!(r.problems, vec![Problem::Reason { exception: 0 }]);
    }

    #[test]
    fn relaxed_values_tailor_their_rules() {
        let cam = json!({"key": "SOFTWARE\\Policies\\Microsoft\\Camera", "name": "AllowCamera", "type": "dword", "data": 0});
        let other = json!({"key": "SOFTWARE\\X", "name": "Y", "type": "dword", "data": 1});
        let profile = s(
            "desktop.compliance_profile@1",
            "checks",
            json!({"mode": "audit", "profile": {"rules": [
                {"id": "camera-off", "remediation": {"setting_type": GP, "value": {"values": [cam.clone()]}}},
                {"id": "other", "remediation": {"setting_type": GP, "value": {"values": [other.clone()]}}},
                {"id": "sysctl", "remediation": {"setting_type": "linux.sysctl@1", "value": {"values": {"net.ipv4.ip_forward": "0"}}}}
            ]}}),
        );
        let r = resolve(
            &[layer(vec![
                s(GP, "camera", json!({"values": [cam]})),
                s(GP, "o", json!({"values": [other]})),
                s(
                    "linux.sysctl@1",
                    "k",
                    json!({"values": {"net.ipv4.ip_forward": "0", "a": "1"}}),
                ),
                profile,
            ])],
            &[
                ex(GP, "camera", ExceptionOp::Remove),
                ex(
                    "linux.sysctl@1",
                    "k",
                    ExceptionOp::Fields {
                        patch: json!({"values": {"net.ipv4.ip_forward": null}}),
                    },
                ),
            ],
            &keys(),
        );
        let ids: Vec<&str> = r.relaxed_rules.iter().map(|x| x.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["camera-off", "sysctl"]);
        let p = r.settings.iter().find(|x| x.id == "checks").unwrap();
        assert_eq!(p.value["tailoring"].as_array().unwrap().len(), 2);
        assert_eq!(p.value["tailoring"][0]["enabled"], json!(false));
        assert_eq!(
            p.value["tailoring"][0]["reason"],
            json!("Relaxed by exception: IT needs it")
        );
    }

    #[test]
    fn stack_round_trips_and_keeps_unknown_kinds_readable() {
        let j = json!({"layers": [{"kind": "template", "template_id": "untrusted-device"}, {"kind": "policy", "policy_id": Uuid::nil(), "version": 3}, {"kind": "own"}, {"kind": "from_the_future"}],
            "exceptions": [{"type": GP, "id": "camera", "op": "remove", "reason": "r"}, {"type": GP, "id": "x", "op": "new_op", "reason": "r"}]});
        let st: Stack = serde_json::from_value(j).unwrap();
        assert_eq!(st.layers[3], LayerSource::Unknown);
        assert_eq!(st.exceptions[1].op, ExceptionOp::Unknown);
    }
}
