// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The person's own choices of what syncs, within the policy (docs/design/user-settings-sync.md,
//! "The person's own choices").
//!
//! A part is a kind of data (`kind:<family>`), an app the policy describes (`app:<id>`) or a
//! browser (`browser:<id>`). Choices for all the person's devices are one synced item
//! (`sync.choices@1`, key `choices`, value `{"parts": {"<part>": true|false}}`, merged per part);
//! a device's own choice ("only on this PC") is kept in its sync store under `HERE` and never
//! uploaded, and wins there. A part without a choice is on. Before a round the policy setting is
//! narrowed by the choices ([`narrow`]), so providers need no change.

use crate::providers::apps::{Apps, Env};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// The synced item's provider and key.
pub const PROVIDER: &str = "sync.choices@1";
pub const KEY: &str = "choices";
/// This device's own choices: part -> bool.
pub const HERE: &str = "sync.choices@1#here";

/// Kinds of data and the providers each stands for.
pub const KINDS: [(&str, &[&str]); 12] = [
    ("kind:git.credentials", &["git.credentials@1"]),
    ("kind:cli.tokens", &["cli.tokens@1"]),
    ("kind:env.tokens", &["env.tokens@1"]),
    ("kind:browser.bookmarks", &["browser.bookmarks@1"]),
    (
        "kind:browser.settings",
        &["firefox.prefs@1", "chromium.prefs@1"],
    ),
    ("kind:firefox.logins", &["firefox.logins@1"]),
    ("kind:thunderbird.prefs", &["thunderbird.prefs@1"]),
    (
        "kind:keepass",
        &["keepass.databases@1", "keepass.settings@1"],
    ),
    ("kind:windows.credentials", &["windows.credentials@1"]),
    ("kind:windows.settings", &["windows.settings@1"]),
    ("kind:windows.shell_layout", &["windows.shell_layout@1"]),
    ("kind:personal.pictures", &["personal.pictures@1"]),
];

/// Browsers a person can switch.
pub const BROWSERS: [(&str, &str); 4] = [
    ("firefox", "Firefox"),
    ("edge", "Microsoft Edge"),
    ("chrome", "Google Chrome"),
    ("chromium", "Chromium"),
];

/// Kinds that exist only on Windows.
const WINDOWS_ONLY: [&str; 3] = [
    "kind:windows.credentials",
    "kind:windows.settings",
    "kind:windows.shell_layout",
];

/// Every provider the policy allows (its `providers`, empty: all).
fn policy_providers(setting: &Value) -> Vec<String> {
    let listed: Vec<String> = setting["providers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if !listed.is_empty() {
        return listed;
    }
    let mut all: Vec<String> = KINDS
        .iter()
        .flat_map(|(_, ps)| ps.iter().map(|p| p.to_string()))
        .collect();
    all.push("app.settings@1".into());
    // Website passwords only where the policy names them.
    all.retain(|p| p != "firefox.logins@1");
    all
}

fn policy_browsers(setting: &Value) -> Vec<String> {
    match setting["browsers"].as_array() {
        Some(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        None => BROWSERS.iter().map(|(b, _)| b.to_string()).collect(),
    }
}

/// The effective choice of every part that has one: the device's own over the synced ones.
pub fn effective(local: &BTreeMap<String, BTreeMap<String, Value>>) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    if let Some(parts) = local
        .get(PROVIDER)
        .and_then(|m| m.get(KEY))
        .and_then(|v| v["parts"].as_object())
    {
        for (k, v) in parts {
            if let Some(b) = v.as_bool() {
                out.insert(k.clone(), b);
            }
        }
    }
    if let Some(here) = local.get(HERE) {
        for (k, v) in here {
            if let Some(b) = v.as_bool() {
                out.insert(k.clone(), b);
            }
        }
    }
    out
}

/// The policy setting narrowed by the person's choices: providers, apps and browsers switched
/// off are left out. Never adds anything the policy doesn't allow.
pub fn narrow(setting: &Value, choices: &BTreeMap<String, bool>) -> Value {
    let off = |part: &str| choices.get(part) == Some(&false);
    if !choices.values().any(|on| !on) {
        return setting.clone();
    }
    let mut s = setting.clone();
    let Some(obj) = s.as_object_mut() else {
        return s;
    };
    let providers: Vec<Value> = policy_providers(setting)
        .into_iter()
        .filter(|p| {
            !KINDS
                .iter()
                .any(|(part, ps)| off(part) && ps.contains(&p.as_str()))
        })
        .map(Value::from)
        .collect();
    // An empty list means "all" to the providers: keep a list that names nothing real instead.
    obj.insert(
        "providers".into(),
        if providers.is_empty() {
            json!(["none"])
        } else {
            Value::Array(providers)
        },
    );
    let browsers: Vec<Value> = policy_browsers(setting)
        .into_iter()
        .filter(|b| !off(&format!("browser:{b}")))
        .map(Value::from)
        .collect();
    obj.insert("browsers".into(), Value::Array(browsers));
    if choices.iter().any(|(k, on)| !on && k.starts_with("app:")) {
        let apps: Vec<Value> = Apps::from_setting(setting, Env::from_os())
            .defs
            .iter()
            .map(|d| d.id.clone())
            .filter(|id| !off(&format!("app:{id}")))
            .map(Value::from)
            .collect();
        obj.insert(
            "apps".into(),
            if apps.is_empty() {
                json!(["none"])
            } else {
                Value::Array(apps)
            },
        );
    }
    s
}

/// One part the person can switch.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Part {
    pub id: String,
    pub on: bool,
    /// The choice is this device's own.
    pub here: bool,
}

/// Every part the policy offers on this platform, with its state.
pub fn parts(
    setting: &Value,
    local: &BTreeMap<String, BTreeMap<String, Value>>,
    platform: &str,
) -> Vec<Part> {
    let eff = effective(local);
    let here = local.get(HERE);
    let allowed = policy_providers(setting);
    let mut ids: Vec<String> = KINDS
        .iter()
        .filter(|(part, ps)| {
            ps.iter().any(|p| allowed.iter().any(|a| a == p))
                && (platform == "windows" || !WINDOWS_ONLY.contains(part))
        })
        .map(|(part, _)| part.to_string())
        .collect();
    if allowed.iter().any(|p| p == "app.settings@1") {
        for d in Apps::from_setting(setting, Env::from_os()).defs {
            if d.platforms.iter().any(|p| p == platform) {
                ids.push(format!("app:{}", d.id));
            }
        }
    }
    let browsers_used = allowed.iter().any(|p| {
        [
            "browser.bookmarks@1",
            "firefox.prefs@1",
            "chromium.prefs@1",
            "firefox.logins@1",
        ]
        .contains(&p.as_str())
    });
    if browsers_used {
        for b in policy_browsers(setting) {
            if BROWSERS.iter().any(|(x, _)| *x == b) {
                ids.push(format!("browser:{b}"));
            }
        }
    }
    ids.into_iter()
        .map(|id| Part {
            on: eff.get(&id).copied().unwrap_or(true),
            here: here.is_some_and(|h| h.contains_key(&id)),
            id,
        })
        .collect()
}

/// Sets a part on or off, for all devices (`here` false: the synced item, and this device's own
/// choice for it dropped) or only this one.
pub fn set(
    local: &mut BTreeMap<String, BTreeMap<String, Value>>,
    part: &str,
    on: bool,
    here: bool,
) {
    if here {
        local
            .entry(HERE.to_string())
            .or_default()
            .insert(part.to_string(), on.into());
        return;
    }
    if let Some(h) = local.get_mut(HERE) {
        h.remove(part);
    }
    let item = local
        .entry(PROVIDER.to_string())
        .or_default()
        .entry(KEY.to_string())
        .or_insert_with(|| json!({"parts": {}}));
    if !item["parts"].is_object() {
        item["parts"] = Value::Object(Map::new());
    }
    item["parts"][part] = on.into();
}

/// Whether `part` names something this client knows (others are kept but ignored).
pub fn known(part: &str) -> bool {
    KINDS.iter().any(|(p, _)| *p == part)
        || part
            .strip_prefix("browser:")
            .is_some_and(|b| BROWSERS.iter().any(|(x, _)| *x == b))
        || part.strip_prefix("app:").is_some_and(|a| {
            !a.is_empty()
                && a.len() <= 64
                && a.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setting() -> Value {
        json!({"enabled": true, "providers": ["git.credentials@1", "browser.bookmarks@1", "firefox.prefs@1", "chromium.prefs@1", "windows.shell_layout@1"], "browsers": ["firefox", "edge"]})
    }

    #[test]
    fn choices_narrow_the_policy_and_never_widen_it() {
        let mut local = BTreeMap::new();
        assert_eq!(narrow(&setting(), &effective(&local)), setting());
        set(&mut local, "kind:browser.settings", false, false);
        set(&mut local, "browser:edge", false, false);
        // Turning on something the policy leaves out changes nothing.
        set(&mut local, "browser:chrome", true, false);
        let n = narrow(&setting(), &effective(&local));
        assert_eq!(
            n["providers"],
            json!([
                "git.credentials@1",
                "browser.bookmarks@1",
                "windows.shell_layout@1"
            ])
        );
        assert_eq!(n["browsers"], json!(["firefox"]));
        // Everything off: a list naming nothing, never the empty "all".
        for (k, _) in KINDS {
            set(&mut local, k, false, false);
        }
        assert_eq!(
            narrow(&setting(), &effective(&local))["providers"],
            json!(["none"])
        );
    }

    #[test]
    fn this_device_wins_and_shared_choices_merge_per_part() {
        let mut local = BTreeMap::new();
        set(&mut local, "kind:windows.shell_layout", false, false);
        set(&mut local, "kind:windows.shell_layout", true, true);
        assert!(effective(&local)["kind:windows.shell_layout"]);
        let ps = parts(&setting(), &local, "windows");
        let taskbar = ps
            .iter()
            .find(|p| p.id == "kind:windows.shell_layout")
            .unwrap();
        assert!(taskbar.on && taskbar.here);
        // Choosing for all devices drops this device's own.
        set(&mut local, "kind:windows.shell_layout", false, false);
        assert!(!effective(&local)["kind:windows.shell_layout"]);
        assert!(!local[HERE].contains_key("kind:windows.shell_layout"));
        assert_eq!(
            local[PROVIDER][KEY],
            json!({"parts": {"kind:windows.shell_layout": false}})
        );
    }

    #[test]
    fn parts_list_only_what_the_policy_offers_here() {
        let local = BTreeMap::new();
        let ids: Vec<String> = parts(&setting(), &local, "linux")
            .into_iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(
            ids,
            [
                "kind:git.credentials",
                "kind:browser.bookmarks",
                "kind:browser.settings",
                "browser:firefox",
                "browser:edge"
            ]
        );
        assert!(known("app:winmerge") && known("kind:keepass") && !known("browser:opera"));
        assert!(!known("app:../x"));
    }
}
