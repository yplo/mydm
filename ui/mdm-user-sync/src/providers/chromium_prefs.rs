// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `chromium.prefs@1`: settings of Edge, Chrome and Chromium on an allow-list
//! (docs/design/user-settings-sync.md, "Browser settings").
//!
//! Only untracked preferences of the profile's `Preferences` file: fonts and sizes, languages and
//! spell-check languages, the download prompt, the bookmark bar, the home button and the colour
//! scheme. Chromium protects some preferences with a MAC and resets them when another program
//! changes them; MyDM never forges those, so any preference listed under `protection.macs` (in
//! `Preferences` or `Secure Preferences`) is left out even when it is on the list. Admin-set values
//! come from browser policy, which isn't in this file. Item key `<browser>|<profile>|<pref>` (`default` or a sync profile ID, `profiles.rs`), value
//! `{"v": …}`. Written only while the browser is closed, atomically, with a `.mydm-bak` copy.

use super::apps::{running, Env};
use super::bookmarks::BROWSERS;
use super::{profiles, Context, Entry, Provider};
use anyhow::{bail, Context as _, Result};
use mdm_core::user_sync::ItemPlain;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

pub const NAME: &str = "chromium.prefs@1";

/// Preferences that are synced (a whole subtree where the name ends at an object).
pub const ALLOWED: [&str; 11] = [
    "webkit.webprefs.fonts",
    "webkit.webprefs.default_font_size",
    "webkit.webprefs.default_fixed_font_size",
    "webkit.webprefs.minimum_font_size",
    "intl.accept_languages",
    "spellcheck.dictionaries",
    "download.prompt_for_download",
    "bookmark_bar.show_on_all_tabs",
    "browser.show_home_button",
    "browser.theme.color_scheme",
    "translate.enabled",
];

pub struct ChromiumPrefs {
    env: Env,
}

fn get<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(v, |n, k| n.get(k))
}

fn set(v: &mut Value, path: &str, val: Value) {
    let mut n = v;
    let parts: Vec<&str> = path.split('.').collect();
    for k in &parts[..parts.len() - 1] {
        if !n.get(*k).is_some_and(Value::is_object) {
            n[*k] = Value::Object(Map::new());
        }
        n = &mut n[*k];
    }
    n[parts[parts.len() - 1]] = val;
}

fn remove(v: &mut Value, path: &str) {
    let parts: Vec<&str> = path.split('.').collect();
    let mut n = v;
    for k in &parts[..parts.len() - 1] {
        match n.get_mut(*k) {
            Some(x) => n = x,
            None => return,
        }
    }
    if let Some(o) = n.as_object_mut() {
        o.remove(parts[parts.len() - 1]);
    }
}

/// Dotted names of the preferences a MAC protects (`protection.macs`, nested like the prefs).
pub fn tracked(doc: &Value) -> Vec<String> {
    fn walk(v: &Value, at: String, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                for (k, c) in m {
                    let p = if at.is_empty() {
                        k.clone()
                    } else {
                        format!("{at}.{k}")
                    };
                    walk(c, p, out);
                }
            }
            _ => out.push(at),
        }
    }
    let mut out = vec![];
    if let Some(m) = get(doc, "protection.macs") {
        walk(m, String::new(), &mut out);
    }
    out
}

fn overlaps(a: &str, b: &str) -> bool {
    a == b || a.starts_with(&format!("{b}.")) || b.starts_with(&format!("{a}."))
}

impl ChromiumPrefs {
    pub fn new(env: Env) -> ChromiumPrefs {
        ChromiumPrefs { env }
    }

    fn dir(&self, cx: &Context, id: &str, profile: &str) -> Option<PathBuf> {
        profiles::dir_of(&self.env, cx, id, profile)
    }

    fn protected(dir: &Path) -> Vec<String> {
        let mut t = vec![];
        for f in ["Preferences", "Secure Preferences"] {
            if let Some(v) = std::fs::read(dir.join(f))
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            {
                t.extend(tracked(&v));
            }
        }
        t
    }

    fn allowed_here(dir: &Path) -> Vec<&'static str> {
        let t = Self::protected(dir);
        ALLOWED
            .iter()
            .copied()
            .filter(|a| !t.iter().any(|x| overlaps(a, x)))
            .collect()
    }
}

/// (browser, profile key, preference) of `<browser>|<profile>|<pref>`.
fn parse_key(key: &str) -> Option<(&str, &str, &str)> {
    let (b, p, pref) = profiles::split_key(key)?;
    (BROWSERS.iter().any(|x| x.id == b) && ALLOWED.contains(&pref)).then_some((b, p, pref))
}

impl Provider for ChromiumPrefs {
    fn name(&self) -> &'static str {
        NAME
    }

    fn read(&self, cx: &mut Context) -> Result<Vec<Entry>> {
        let mut out = vec![];
        for b in &BROWSERS {
            for (p, dir) in profiles::synced(&self.env, cx, b.id) {
                let Ok(bytes) = std::fs::read(dir.join("Preferences")) else {
                    continue;
                };
                let doc: Value =
                    serde_json::from_slice(&bytes).context("Preferences isn't JSON")?;
                for pref in Self::allowed_here(&dir) {
                    if let Some(v) = get(&doc, pref) {
                        out.push(Entry::new(
                            format!("{}|{p}|{pref}", b.id),
                            json!({ "v": v }),
                        ));
                    }
                }
            }
        }
        Ok(out)
    }

    fn write(&self, cx: &mut Context, item: &ItemPlain) -> Result<()> {
        let (b, p, pref) = parse_key(&item.key).context("not an allowed browser setting")?;
        let Some(dir) = self.dir(cx, b, p) else {
            return Ok(());
        };
        if !Self::allowed_here(&dir).contains(&pref) {
            bail!("{pref} is protected by the browser");
        }
        let v = item.value.get("v").context("no value")?.clone();
        edit(&dir, |doc| set(doc, pref, v))
    }

    fn delete(&self, cx: &mut Context, key: &str) -> Result<()> {
        let Some((b, p, pref)) = parse_key(key) else {
            return Ok(());
        };
        let Some(dir) = self.dir(cx, b, p) else {
            return Ok(());
        };
        if !Self::allowed_here(&dir).contains(&pref) {
            return Ok(());
        }
        edit(&dir, |doc| remove(doc, pref))
    }

    fn holds(&self, cx: &Context, key: &str) -> bool {
        parse_key(key)
            .is_some_and(|(b, p, _)| self.dir(cx, b, p).is_some() || profiles::removed(cx, p))
    }

    fn ready(&self, key: &str) -> bool {
        let id = key.split('|').next().unwrap_or_default();
        match BROWSERS.iter().find(|b| b.id == id) {
            Some(b) => !running(&b.process_names()),
            None => true,
        }
    }
}

fn edit(dir: &Path, f: impl FnOnce(&mut Value)) -> Result<()> {
    let path = dir.join("Preferences");
    let mut doc: Value = match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice(&b).context("Preferences isn't JSON")?,
        Err(_) => return Ok(()),
    };
    f(&mut doc);
    std::fs::copy(&path, dir.join("Preferences.mydm-bak"))?;
    let tmp = dir.join("Preferences.mydm-tmp");
    std::fs::write(&tmp, serde_json::to_vec(&doc)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracked_preferences_are_left_out() {
        let doc = json!({
            "browser": {"show_home_button": true, "theme": {"color_scheme": 2}},
            "protection": {"macs": {"browser": {"show_home_button": "AB12"}, "homepage": "CD34"}}
        });
        let t = tracked(&doc);
        assert!(t.contains(&"browser.show_home_button".to_string()));
        assert!(t.contains(&"homepage".to_string()));
        assert!(overlaps(
            "webkit.webprefs.fonts",
            "webkit.webprefs.fonts.standard.Zyyy"
        ));
        assert!(!overlaps("browser.theme", "browser.themes"));
        let mut d = doc.clone();
        set(&mut d, "webkit.webprefs.default_font_size", json!(18));
        assert_eq!(
            get(&d, "webkit.webprefs.default_font_size"),
            Some(&json!(18))
        );
        remove(&mut d, "browser.theme.color_scheme");
        assert!(get(&d, "browser.theme.color_scheme").is_none());
        assert!(parse_key("edge|default|homepage").is_none());
        assert_eq!(
            parse_key("edge|default|intl.accept_languages"),
            Some(("edge", "default", "intl.accept_languages"))
        );
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_key(&format!("chrome|{id}|intl.accept_languages")),
            Some(("chrome", id, "intl.accept_languages"))
        );
        assert!(parse_key("chrome|Profile 1|intl.accept_languages").is_none());
        assert!(parse_key("opera|default|intl.accept_languages").is_none());
    }
}
