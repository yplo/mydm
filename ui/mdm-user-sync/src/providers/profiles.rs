// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Browser profiles beyond the default one, `browser.profile@1` (docs/design/user-settings-sync.md,
//! "Browser profiles").
//!
//! Profiles are found only through Firefox's `profiles.ini` and Chromium's `Local State`
//! (`profile.info_cache`), never by scanning folders. Each browser's default profile keeps the key
//! `default`. Any other profile that syncs gets a random **sync profile ID** the first time,
//! carried by one item of this provider (`{browser, name}`), and every bookmark, setting and login
//! of that profile carries the ID in its key (`<browser>|<id>|…`), so profiles never mix.
//!
//! Which profiles sync: the policy's `browser_profiles` (`default`, `person_chooses` with the
//! default profile on and others ticked by the person, `all`). On another device a synced profile
//! matches a profile of the same browser with the same name (case ignored); one that matches
//! nothing or several waits as "not on this PC" until the person picks one (`mydm-sync profiles
//! use`) or skips it. The match is kept by ID on this device, so a rename doesn't break it.
//! Removing a profile from sync never deletes a profile anywhere.

use super::apps::Env;
use super::bookmarks::BROWSERS;
use super::{firefox, Context, Entry, Provider};
use anyhow::{bail, Context as _, Result};
use mdm_core::user_sync::ItemPlain;
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const NAME: &str = "browser.profile@1";
/// Sync profile ID -> `{"dir": …}` (matched here) or `{"skip": true}` (not synced here).
const MAP: &str = "browser.profile@1#map";
/// Profile folders the person ticked (`person_chooses`).
const CHOSEN: &str = "browser.profile@1#chosen";
/// Every synced profile's item as last seen: sync profile ID -> `{browser, name}`.
const KNOWN: &str = "browser.profile@1#known";
/// Sync profile IDs the person removed from sync on every device: their bookmarks, settings and
/// logins are deleted from sync too (the browser providers' `holds` says yes, so their absence
/// becomes a delete).
const REMOVED: &str = "browser.profile@1#removed";

/// True when the profile key was removed from sync everywhere from this device.
pub fn removed(cx: &Context, key: &str) -> bool {
    key != "default" && cx.local.get(REMOVED).is_some_and(|r| r.contains_key(key))
}

/// One profile on this device.
#[derive(Debug, Clone, PartialEq)]
pub struct Local {
    pub browser: &'static str,
    pub dir: PathBuf,
    pub name: String,
    pub default: bool,
}

/// Profiles listed in a Firefox `profiles.ini`: (name, folder).
pub fn firefox_profiles_in(base: &Path, profiles_ini: &str) -> Vec<(String, PathBuf)> {
    let mut out = vec![];
    let mut cur: Option<(Option<String>, Option<String>, bool)> = None;
    let flush = |c: Option<(Option<String>, Option<String>, bool)>,
                 out: &mut Vec<(String, PathBuf)>| {
        if let Some((Some(name), Some(path), relative)) = c {
            if relative && path.split(['/', '\\']).any(|c| c == "..") {
                return;
            }
            let p = if relative {
                base.join(path)
            } else {
                PathBuf::from(path)
            };
            out.push((name, p));
        }
    };
    for l in profiles_ini.lines() {
        let l = l.trim();
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            flush(cur.take(), &mut out);
            if s.starts_with("Profile") {
                cur = Some((None, None, true));
            }
        } else if let (Some(c), Some((k, v))) = (cur.as_mut(), l.split_once('=')) {
            match k.trim() {
                "Name" => c.0 = Some(v.trim().to_string()),
                "Path" => c.1 = Some(v.trim().to_string()),
                "IsRelative" => c.2 = v.trim() != "0",
                _ => {}
            }
        }
    }
    flush(cur, &mut out);
    out
}

/// Profiles listed in a Chromium `Local State`: (folder name, display name).
pub fn chromium_profiles_in(local_state: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = local_state["profile"]["info_cache"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(folder, _)| {
            !folder.is_empty()
                && !folder.contains(['/', '\\', ':'])
                && *folder != "."
                && *folder != ".."
                && folder.len() <= 100
        })
        .map(|(folder, v)| {
            let name = v["name"].as_str().unwrap_or(folder).to_string();
            (folder.clone(), name)
        })
        .collect();
    out.sort();
    out
}

/// Every profile of every supported browser on this device.
pub fn discover(env: &Env) -> Vec<Local> {
    let mut out = vec![];
    if let Some(base) = firefox::base(env) {
        let default = firefox::default_profile(env);
        if let Ok(ini) = std::fs::read_to_string(base.join("profiles.ini")) {
            for (name, dir) in firefox_profiles_in(&base, &ini) {
                if dir.is_dir() {
                    out.push(Local {
                        browser: "firefox",
                        default: default.as_deref() == Some(dir.as_path()),
                        dir,
                        name,
                    });
                }
            }
        }
    }
    for b in &BROWSERS {
        let Some(data) = b.user_data(env) else {
            continue;
        };
        let state = std::fs::read(data.join("Local State"))
            .ok()
            .and_then(|t| serde_json::from_slice::<Value>(&t).ok())
            .unwrap_or(Value::Null);
        let mut listed = chromium_profiles_in(&state);
        if !listed.iter().any(|(f, _)| f == "Default") && data.join("Default").is_dir() {
            listed.push(("Default".into(), "Default".into()));
        }
        for (folder, name) in listed {
            let dir = data.join(&folder);
            if dir.is_dir() {
                out.push(Local {
                    browser: b.id,
                    default: folder == "Default",
                    dir,
                    name,
                });
            }
        }
    }
    out
}

fn mode(setting: &Value) -> &str {
    setting["browser_profiles"]
        .as_str()
        .unwrap_or("person_chooses")
}

fn dir_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn map_dir(v: &Value) -> Option<PathBuf> {
    v["dir"].as_str().map(PathBuf::from)
}

/// Whether a non-default local profile syncs under the policy and the person's choice.
fn on(setting: &Value, local: &BTreeMap<String, BTreeMap<String, Value>>, dir: &Path) -> bool {
    match mode(setting) {
        "all" => true,
        "default" => false,
        _ => local
            .get(CHOSEN)
            .is_some_and(|c| c.contains_key(&dir_str(dir))),
    }
}

/// Whether a browser takes part: the policy's `browsers` (narrowed by the person's choices,
/// `crate::choices`); a setting without the list means every browser. A browser left out has
/// no place for its items, so they wait.
pub fn browser_on(setting: &Value, browser: &str) -> bool {
    match setting["browsers"].as_array() {
        Some(list) => list.iter().any(|b| b.as_str() == Some(browser)),
        None => true,
    }
}

/// The folder a profile key (`default` or a sync profile ID) stands for on this device, when
/// that profile syncs here.
pub fn dir_of(env: &Env, cx: &Context, browser: &str, key: &str) -> Option<PathBuf> {
    if !browser_on(cx.setting, browser) {
        return None;
    }
    if key == "default" {
        return default_dir(env, browser);
    }
    let dir = map_dir(cx.local.get(MAP)?.get(key)?)?;
    let known = cx.local.get(KNOWN).and_then(|k| k.get(key));
    if known.is_some_and(|k| k["browser"].as_str() != Some(browser)) {
        return None;
    }
    (on(cx.setting, cx.local, &dir) && dir.is_dir()).then_some(dir)
}

/// A browser's default profile here.
pub fn default_dir(env: &Env, browser: &str) -> Option<PathBuf> {
    if browser == "firefox" {
        return firefox::default_profile(env);
    }
    let b = BROWSERS.iter().find(|b| b.id == browser)?;
    let d = b.user_data(env)?.join("Default");
    d.is_dir().then_some(d)
}

/// The profiles of one browser that sync here: (`default` or sync profile ID, folder).
pub fn synced(env: &Env, cx: &Context, browser: &str) -> Vec<(String, PathBuf)> {
    let mut out = vec![];
    if !browser_on(cx.setting, browser) {
        return out;
    }
    if let Some(d) = default_dir(env, browser) {
        out.push(("default".to_string(), d));
    }
    if let Some(map) = cx.local.get(MAP) {
        for id in map.keys() {
            if let Some(d) = dir_of(env, cx, browser, id) {
                if !out.iter().any(|(_, o)| *o == d) {
                    out.push((id.clone(), d));
                }
            }
        }
    }
    out
}

/// `<browser>|<profile key>|<rest>` of a per-profile item key.
pub fn split_key(key: &str) -> Option<(&str, &str, &str)> {
    let mut p = key.splitn(3, '|');
    let (b, prof, rest) = (p.next()?, p.next()?, p.next()?);
    valid_key(prof).then_some((b, prof, rest))
}

/// A profile key is `default` or 32 hex digits.
pub fn valid_key(k: &str) -> bool {
    k == "default" || (k.len() == 32 && k.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn new_id() -> String {
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What `mydm-sync profiles` shows: local profiles and synced ones not on this PC.
#[derive(Debug, Clone, PartialEq)]
pub enum Row {
    Here {
        browser: &'static str,
        name: String,
        default: bool,
        on: bool,
        id: Option<String>,
    },
    NotHere {
        id: String,
        browser: String,
        name: String,
        skipped: bool,
    },
}

pub struct Profiles {
    env: Env,
}

impl Profiles {
    pub fn new(env: Env) -> Profiles {
        Profiles { env }
    }

    /// Matches a synced profile to a local one with the same browser and name, when exactly one
    /// such profile is free.
    fn try_match(&self, cx: &mut Context, id: &str, v: &Value) {
        if mode(cx.setting) == "default" {
            return;
        }
        let (Some(browser), Some(name)) = (v["browser"].as_str(), v["name"].as_str()) else {
            return;
        };
        let taken: Vec<PathBuf> = cx
            .local
            .get(MAP)
            .map(|m| m.values().filter_map(map_dir).collect())
            .unwrap_or_default();
        let found: Vec<Local> = discover(&self.env)
            .into_iter()
            .filter(|l| {
                !l.default
                    && l.browser == browser
                    && l.name.to_lowercase() == name.to_lowercase()
                    && !taken.contains(&l.dir)
            })
            .collect();
        if let [l] = found.as_slice() {
            let d = dir_str(&l.dir);
            cx.local
                .entry(MAP.into())
                .or_default()
                .insert(id.into(), json!({ "dir": d, "seen": l.name }));
            // Chosen on the other device, so on here too.
            cx.local
                .entry(CHOSEN.into())
                .or_default()
                .insert(d, json!(true));
        }
    }

    /// Local profiles and synced profiles not on this PC.
    pub fn rows(
        &self,
        setting: &Value,
        local: &BTreeMap<String, BTreeMap<String, Value>>,
    ) -> Vec<Row> {
        let map = local.get(MAP).cloned().unwrap_or_default();
        let mut out = vec![];
        for l in discover(&self.env) {
            let id = map
                .iter()
                .find(|(_, v)| map_dir(v).as_deref() == Some(l.dir.as_path()))
                .map(|(k, _)| k.clone());
            out.push(Row::Here {
                on: l.default || on(setting, local, &l.dir),
                browser: l.browser,
                name: l.name,
                default: l.default,
                id,
            });
        }
        for (id, v) in local.get(KNOWN).into_iter().flatten() {
            let mapped = map.get(id);
            if mapped.and_then(map_dir).is_some_and(|d| d.is_dir()) {
                continue;
            }
            out.push(Row::NotHere {
                id: id.clone(),
                browser: v["browser"].as_str().unwrap_or_default().into(),
                name: v["name"].as_str().unwrap_or_default().into(),
                skipped: mapped.is_some_and(|m| m["skip"] == true),
            });
        }
        out
    }

    fn find(&self, browser: &str, name: &str) -> Result<Local> {
        let found: Vec<Local> = discover(&self.env)
            .into_iter()
            .filter(|l| l.browser == browser && l.name.to_lowercase() == name.to_lowercase())
            .collect();
        match found.as_slice() {
            [l] => Ok(l.clone()),
            [] => bail!("no {browser} profile named {name} on this device"),
            _ => bail!("several {browser} profiles are named {name}"),
        }
    }

    /// Ticks a profile (`person_chooses`).
    pub fn add(
        &self,
        local: &mut BTreeMap<String, BTreeMap<String, Value>>,
        browser: &str,
        name: &str,
    ) -> Result<()> {
        let l = self.find(browser, name)?;
        if l.default {
            bail!("the default profile always syncs");
        }
        local
            .entry(CHOSEN.into())
            .or_default()
            .insert(dir_str(&l.dir), json!(true));
        Ok(())
    }

    /// Unticks a profile: it stops syncing here. With `everywhere` it leaves sync on every device
    /// (its items are deleted from sync; no profile is deleted anywhere).
    pub fn remove(
        &self,
        local: &mut BTreeMap<String, BTreeMap<String, Value>>,
        browser: &str,
        name: &str,
        everywhere: bool,
    ) -> Result<()> {
        let l = self.find(browser, name)?;
        if l.default {
            bail!("the default profile always syncs");
        }
        let d = dir_str(&l.dir);
        if let Some(c) = local.get_mut(CHOSEN) {
            c.remove(&d);
        }
        let id = local.get(MAP).and_then(|m| {
            m.iter()
                .find(|(_, v)| v["dir"].as_str() == Some(d.as_str()))
                .map(|(k, _)| k.clone())
        });
        if let Some(id) = id {
            if everywhere {
                if let Some(m) = local.get_mut(MAP) {
                    m.remove(&id);
                }
                if let Some(k) = local.get_mut(KNOWN) {
                    k.remove(&id);
                }
                local
                    .entry(REMOVED.into())
                    .or_default()
                    .insert(id, json!(true));
            } else {
                local
                    .entry(MAP.into())
                    .or_default()
                    .insert(id, json!({ "skip": true }));
            }
        }
        Ok(())
    }

    /// Uses a local profile for a synced one that waits here (or moves the match).
    pub fn use_for(
        &self,
        local: &mut BTreeMap<String, BTreeMap<String, Value>>,
        id: &str,
        name: &str,
    ) -> Result<()> {
        let k = local
            .get(KNOWN)
            .and_then(|k| k.get(id))
            .cloned()
            .context("no synced profile with that ID")?;
        let browser = k["browser"].as_str().unwrap_or_default().to_string();
        let l = self.find(&browser, name)?;
        if l.default {
            bail!("the default profile syncs as itself");
        }
        let d = dir_str(&l.dir);
        if local.get(MAP).is_some_and(|m| {
            m.iter()
                .any(|(o, v)| o != id && v["dir"].as_str() == Some(d.as_str()))
        }) {
            bail!("that profile already syncs as another one");
        }
        local
            .entry(MAP.into())
            .or_default()
            .insert(id.into(), json!({ "dir": d }));
        local
            .entry(CHOSEN.into())
            .or_default()
            .insert(d, json!(true));
        Ok(())
    }

    /// Doesn't sync a synced profile on this device.
    pub fn skip(
        &self,
        local: &mut BTreeMap<String, BTreeMap<String, Value>>,
        id: &str,
    ) -> Result<()> {
        if !local.get(KNOWN).is_some_and(|k| k.contains_key(id)) {
            bail!("no synced profile with that ID");
        }
        local
            .entry(MAP.into())
            .or_default()
            .insert(id.into(), json!({ "skip": true }));
        Ok(())
    }
}

impl Provider for Profiles {
    fn name(&self) -> &'static str {
        NAME
    }

    fn read(&self, cx: &mut Context) -> Result<Vec<Entry>> {
        // Profiles that sync here get an ID the first time.
        for l in discover(&self.env) {
            if l.default || !on(cx.setting, cx.local, &l.dir) {
                continue;
            }
            let d = dir_str(&l.dir);
            let map = cx.local.entry(MAP.into()).or_default();
            let (id, seen) = match map
                .iter()
                .find(|(_, v)| v["dir"].as_str() == Some(d.as_str()))
            {
                Some((id, v)) => (id.clone(), v["seen"].as_str().map(str::to_string)),
                None => (new_id(), None),
            };
            // A rename here syncs; a name from another device stays until the profile is renamed
            // here again (so two devices with different names don't overwrite each other).
            let known = cx.local.entry(KNOWN.into()).or_default();
            if seen.as_deref() != Some(l.name.as_str()) || !known.contains_key(&id) {
                known.insert(id.clone(), json!({ "browser": l.browser, "name": l.name }));
            }
            cx.local
                .entry(MAP.into())
                .or_default()
                .insert(id, json!({ "dir": d, "seen": l.name }));
        }
        Ok(cx
            .local
            .get(KNOWN)
            .map(|k| k.iter().map(|(id, v)| Entry::new(id, v.clone())).collect())
            .unwrap_or_default())
    }

    fn write(&self, cx: &mut Context, item: &ItemPlain) -> Result<()> {
        if !valid_key(&item.key) || item.key == "default" {
            bail!("bad profile ID");
        }
        let v = json!({
            "browser": item.value["browser"].as_str().context("no browser")?,
            "name": item.value["name"].as_str().context("no name")?,
        });
        cx.local
            .entry(KNOWN.into())
            .or_default()
            .insert(item.key.clone(), v.clone());
        if !cx.local.get(MAP).is_some_and(|m| m.contains_key(&item.key)) {
            self.try_match(cx, &item.key, &v);
        }
        Ok(())
    }

    fn delete(&self, cx: &mut Context, key: &str) -> Result<()> {
        for k in [KNOWN, MAP] {
            if let Some(m) = cx.local.get_mut(k) {
                m.remove(key);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_from_the_ini_and_local_state() {
        let base = Path::new("/ff");
        let ini = "[General]\nVersion=2\n\n[Profile1]\nName=Work\nIsRelative=1\nPath=Profiles/w.work\n\n[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/d.default-release\nDefault=1\n\n[Profile2]\nName=Bad\nIsRelative=1\nPath=../../etc\n";
        assert_eq!(
            firefox_profiles_in(base, ini),
            vec![
                ("Work".to_string(), base.join("Profiles/w.work")),
                (
                    "default-release".to_string(),
                    base.join("Profiles/d.default-release")
                ),
            ]
        );
        let ls = json!({"profile": {"info_cache": {
            "Default": {"name": "Person 1"}, "Profile 1": {"name": "Work"}, "../x": {"name": "x"}}}});
        assert_eq!(
            chromium_profiles_in(&ls),
            vec![
                ("Default".to_string(), "Person 1".to_string()),
                ("Profile 1".to_string(), "Work".to_string()),
            ]
        );
    }

    fn chrome_profiles(root: &Path, names: &[(&str, &str)]) {
        let data = Env::under(root);
        let data = BROWSERS[1].user_data(&data).unwrap();
        let mut cache = serde_json::Map::new();
        for (folder, name) in names {
            std::fs::create_dir_all(data.join(folder)).unwrap();
            cache.insert(folder.to_string(), json!({ "name": name }));
        }
        std::fs::write(
            data.join("Local State"),
            serde_json::to_vec(&json!({"profile": {"info_cache": cache}})).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn a_ticked_profile_gets_an_id_and_matches_by_name_elsewhere() {
        let a = std::env::temp_dir().join(format!("mydm-prof-a-{}", uuid::Uuid::new_v4()));
        let b = std::env::temp_dir().join(format!("mydm-prof-b-{}", uuid::Uuid::new_v4()));
        chrome_profiles(
            &a,
            &[
                ("Default", "Me"),
                ("Profile 1", "Work"),
                ("Profile 2", "Home"),
            ],
        );
        chrome_profiles(&b, &[("Default", "Me"), ("Profile 3", "work")]);
        let pa = Profiles::new(Env::under(&a));
        let pb = Profiles::new(Env::under(&b));
        let setting = json!({});
        let (mut la, mut lb) = (BTreeMap::new(), BTreeMap::new());

        // Nothing but the default profile until the person ticks one.
        let mut cx = Context {
            platform: "linux",
            setting: &setting,
            local: &mut la,
        };
        assert!(pa.read(&mut cx).unwrap().is_empty());
        pa.add(cx.local, "chrome", "work").unwrap();
        let read = pa.read(&mut cx).unwrap();
        assert_eq!(read.len(), 1);
        let id = read[0].key.clone();
        assert!(valid_key(&id) && id != "default");
        assert_eq!(read[0].value, json!({"browser": "chrome", "name": "Work"}));
        let keys: Vec<String> = synced(&Env::under(&a), &cx, "chrome")
            .into_iter()
            .map(|x| x.0)
            .collect();
        assert_eq!(keys, vec!["default".to_string(), id.clone()]);

        // Device B: matched by name, case ignored.
        let mut cx = Context {
            platform: "linux",
            setting: &setting,
            local: &mut lb,
        };
        let item = ItemPlain {
            provider: NAME.into(),
            key: id.clone(),
            value: read[0].value.clone(),
            value_by_platform: Default::default(),
            platforms: vec![],
            modified_at: "2026-12-06T00:00:00Z".into(),
            device: "a".into(),
            deleted: false,
            history: vec![],
        };
        pb.write(&mut cx, &item).unwrap();
        let d = dir_of(&Env::under(&b), &cx, "chrome", &id).unwrap();
        assert!(d.ends_with("Profile 3"));
        assert!(dir_of(&Env::under(&b), &cx, "edge", &id).is_none());
        // Its item is read back unchanged (the name from device A).
        assert_eq!(pb.read(&mut cx).unwrap()[0].value["name"], "Work");

        // An unknown profile waits; skipping it and the "default" policy turn it off.
        let other = ItemPlain {
            key: "ab".repeat(16),
            value: json!({"browser": "chrome", "name": "Gone"}),
            ..item.clone()
        };
        pb.write(&mut cx, &other).unwrap();
        assert!(dir_of(&Env::under(&b), &cx, "chrome", &other.key).is_none());
        let rows = pb.rows(&setting, cx.local);
        assert!(rows
            .iter()
            .any(|r| matches!(r, Row::NotHere { name, skipped: false, .. } if name == "Gone")));
        pb.skip(cx.local, &other.key).unwrap();
        // Still read, so it isn't deleted for other devices.
        assert_eq!(pb.read(&mut cx).unwrap().len(), 2);
        let only_default = json!({"browser_profiles": "default"});
        let cx2 = Context {
            platform: "linux",
            setting: &only_default,
            local: cx.local,
        };
        assert!(dir_of(&Env::under(&b), &cx2, "chrome", &id).is_none());

        // Removing everywhere stops reading it, which deletes it from sync.
        pa.remove(&mut la, "chrome", "Work", true).unwrap();
        let mut cx = Context {
            platform: "linux",
            setting: &setting,
            local: &mut la,
        };
        assert!(pa.read(&mut cx).unwrap().is_empty());
        assert!(removed(&cx, &id) && !removed(&cx, "default"));
        std::fs::remove_dir_all(a).ok();
        std::fs::remove_dir_all(b).ok();
    }
}
