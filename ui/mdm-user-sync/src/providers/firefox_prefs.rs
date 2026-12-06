// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `firefox.prefs@1`: Firefox preferences on an allow-list (docs/design/user-settings-sync.md,
//! "Browser settings").
//!
//! User-set preferences from each synced profile's `prefs.js`, written back into `prefs.js`
//! while Firefox is closed (never `user.js`, which would stop the person changing them). The
//! built-in list covers the home and new-tab page, startup, download prompts, fonts and
//! languages, tab behaviour, the toolbar layout and search suggestions; the policy's
//! `firefox_prefs_extra` adds names (a trailing `*` matches a prefix). Never synced, whatever a
//! list says: `security.*`, `network.proxy.*`, `network.trr.*`, `extensions.*`,
//! `services.sync.*`, `app.update.*`, telemetry, and any value that looks like a file path.
//! Item key `firefox|<profile>|<pref>` (`default` or a sync profile ID, `profiles.rs`), value
//! `{"v": …}`.

use super::apps::{running, Env};
use super::{firefox, profiles};
use super::{Context, Entry, Provider};
use anyhow::{bail, Context as _, Result};
use mdm_core::user_sync::ItemPlain;
use serde_json::{json, Value};
use std::path::PathBuf;

pub const NAME: &str = "firefox.prefs@1";

pub const BUILT_IN: [&str; 17] = [
    "browser.startup.homepage",
    "browser.startup.page",
    "browser.newtabpage.enabled",
    "browser.newtabpage.activity-stream.*",
    "browser.download.always_ask_before_handling_new_types",
    "browser.download.useDownloadDir",
    "font.name.*",
    "font.size.*",
    "font.minimum-size.*",
    "intl.accept_languages",
    "browser.tabs.warnOnClose",
    "browser.tabs.loadInBackground",
    "browser.ctrlTab.sortByRecentlyUsed",
    "browser.uiCustomization.state",
    "browser.search.suggest.enabled",
    "browser.toolbars.bookmarks.visibility",
    "layout.spellcheckDefault",
];

const EXCLUDED: [&str; 10] = [
    "security.",
    "network.proxy.",
    "network.trr.",
    "extensions.",
    "services.sync.",
    "app.update.",
    "toolkit.telemetry.",
    "datareporting.",
    "browser.download.dir",
    "browser.download.lastDir",
];

fn matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(p) => name.starts_with(p),
        None => pattern == name,
    }
}

pub(crate) fn path_like(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        let b = s.as_bytes();
        s.starts_with('/')
            || s.starts_with("\\\\")
            || s.starts_with("file:")
            || (b.len() > 2 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
    })
}

/// Whether `name` with value `v` may be synced under the list.
pub fn allowed(list: &[String], name: &str, v: &Value) -> bool {
    name.len() <= 200
        && !EXCLUDED.iter().any(|e| name.starts_with(e))
        && list.iter().any(|p| matches(p, name))
        && !path_like(v)
}

/// The `user_pref` lines of a `prefs.js`: name and value.
pub fn parse(text: &str) -> Vec<(String, Value)> {
    text.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("user_pref(")?.strip_suffix(");")?;
            // The name is a JSON-style string; the value follows the comma after it.
            let mut de = serde_json::Deserializer::from_str(rest).into_iter::<String>();
            let name = de.next()?.ok()?;
            let after = rest[de.byte_offset()..]
                .trim_start()
                .strip_prefix(',')?
                .trim();
            let v: Value = serde_json::from_str(after).ok()?;
            (v.is_string() || v.is_number() || v.is_boolean()).then_some((name, v))
        })
        .collect()
}

fn line(name: &str, v: &Value) -> String {
    format!("user_pref({}, {});", Value::from(name), v)
}

/// `prefs.js` with `name` set to `v` (`None`: removed); other lines stay as they are.
pub fn rewrite(text: &str, name: &str, v: Option<&Value>) -> String {
    let mut out = vec![];
    let mut done = false;
    for l in text.lines() {
        let same = parse(l).first().is_some_and(|(n, _)| n == name);
        if same {
            if let (Some(v), false) = (v, done) {
                out.push(line(name, v));
                done = true;
            }
        } else {
            out.push(l.to_string());
        }
    }
    if let (Some(v), false) = (v, done) {
        out.push(line(name, v));
    }
    out.join("\n") + "\n"
}

pub struct FirefoxPrefs {
    env: Env,
    list: Vec<String>,
}

impl FirefoxPrefs {
    pub fn from_setting(setting: &Value, env: Env) -> FirefoxPrefs {
        let mut list: Vec<String> = BUILT_IN.iter().map(|s| s.to_string()).collect();
        for x in setting["firefox_prefs_extra"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Some(s) = x.as_str().filter(|s| {
                !s.is_empty()
                    && s.len() <= 200
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-*".contains(&b))
            }) {
                list.push(s.to_string());
            }
        }
        FirefoxPrefs { env, list }
    }

    fn file(&self, cx: &Context, profile: &str) -> Option<PathBuf> {
        Some(profiles::dir_of(&self.env, cx, "firefox", profile)?.join("prefs.js"))
    }
}

/// (profile key, preference) of `firefox|<profile>|<pref>`.
fn pref_of(key: &str) -> Option<(&str, &str)> {
    match profiles::split_key(key)? {
        ("firefox", p, name) => Some((p, name)),
        _ => None,
    }
}

impl Provider for FirefoxPrefs {
    fn name(&self) -> &'static str {
        NAME
    }

    fn read(&self, cx: &mut Context) -> Result<Vec<Entry>> {
        let mut out = vec![];
        for (p, dir) in profiles::synced(&self.env, cx, "firefox") {
            let Ok(text) = std::fs::read_to_string(dir.join("prefs.js")) else {
                continue;
            };
            out.extend(
                parse(&text)
                    .into_iter()
                    .filter(|(n, v)| allowed(&self.list, n, v))
                    .map(|(n, v)| Entry::new(format!("firefox|{p}|{n}"), json!({ "v": v }))),
            );
        }
        Ok(out)
    }

    fn write(&self, cx: &mut Context, item: &ItemPlain) -> Result<()> {
        let (profile, name) = pref_of(&item.key).context("bad Firefox setting key")?;
        let v = item.value.get("v").context("no value")?;
        if !(v.is_string() || v.is_number() || v.is_boolean()) || !allowed(&self.list, name, v) {
            bail!("{name} isn't a Firefox setting this policy syncs");
        }
        let Some(path) = self.file(cx, profile) else {
            return Ok(());
        };
        save(&path, |t| rewrite(t, name, Some(v)))
    }

    fn delete(&self, cx: &mut Context, key: &str) -> Result<()> {
        let Some((profile, name)) = pref_of(key) else {
            return Ok(());
        };
        if !self.list.iter().any(|p| matches(p, name)) {
            return Ok(());
        }
        let Some(path) = self.file(cx, profile).filter(|p| p.exists()) else {
            return Ok(());
        };
        save(&path, |t| rewrite(t, name, None))
    }

    fn holds(&self, cx: &Context, key: &str) -> bool {
        pref_of(key).is_some_and(|(p, _)| self.file(cx, p).is_some() || profiles::removed(cx, p))
    }

    fn ready(&self, _key: &str) -> bool {
        !running(&firefox::process_names())
    }
}

pub(crate) fn save(path: &PathBuf, f: impl FnOnce(&str) -> String) -> Result<()> {
    let old = std::fs::read_to_string(path).unwrap_or_default();
    let new = f(&old);
    if new == old {
        return Ok(());
    }
    if path.exists() {
        std::fs::copy(path, path.with_file_name("prefs.js.mydm-bak"))?;
    }
    let tmp = path.with_file_name("prefs.js.mydm-tmp");
    std::fs::write(&tmp, new)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFS: &str = r#"// Mozilla User Preferences

user_pref("app.update.auto", false);
user_pref("browser.startup.homepage", "https://intranet.example/");
user_pref("browser.download.dir", "C:\\Users\\a\\Downloads");
user_pref("font.size.variable.x-western", 18);
user_pref("browser.uiCustomization.state", "{\"placements\":{\"nav-bar\":[\"back-button\"]}}");
user_pref("security.enterprise_roots.enabled", true);
"#;

    #[test]
    fn only_listed_settings_and_no_paths() {
        let list: Vec<String> = BUILT_IN.iter().map(|s| s.to_string()).collect();
        let all = parse(PREFS);
        assert_eq!(all.len(), 6);
        let kept: Vec<&str> = all
            .iter()
            .filter(|(n, v)| allowed(&list, n, v))
            .map(|(n, _)| n.as_str())
            .collect();
        assert_eq!(
            kept,
            [
                "browser.startup.homepage",
                "font.size.variable.x-western",
                "browser.uiCustomization.state"
            ]
        );
        // An extra list can't open the excluded names.
        let mut extra = list.clone();
        extra.push("security.*".into());
        assert!(!allowed(
            &extra,
            "security.enterprise_roots.enabled",
            &json!(true)
        ));
        assert!(!allowed(
            &list,
            "browser.startup.homepage",
            &json!("file:///etc/passwd")
        ));
    }

    #[test]
    fn rewrites_one_line() {
        let t = rewrite(
            PREFS,
            "browser.startup.homepage",
            Some(&json!("https://new.example/")),
        );
        assert!(t.contains(r#"user_pref("browser.startup.homepage", "https://new.example/");"#));
        assert!(t.contains("app.update.auto"));
        let t = rewrite(&t, "browser.tabs.warnOnClose", Some(&json!(false)));
        assert!(t.ends_with("user_pref(\"browser.tabs.warnOnClose\", false);\n"));
        let t = rewrite(&t, "font.size.variable.x-western", None);
        assert!(!t.contains("x-western"));
        // The toolbar layout survives a round trip with its escaped quotes.
        let back = parse(&t);
        assert!(back
            .iter()
            .any(|(n, v)| n == "browser.uiCustomization.state"
                && v.as_str().unwrap().contains("nav-bar")));
    }
}
