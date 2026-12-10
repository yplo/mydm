// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! One set of bookmarks for all browsers: `browser.bookmarks@1` with `bookmarks_scope: shared`
//! (docs/design/user-settings-sync.md, "One set of bookmarks for all browsers").
//!
//! The default profiles of Firefox, Edge, Chrome and Chromium on a device form one tree, keyed
//! `shared|default|<id>`. An id is derived from where a bookmark is when first seen (its folder's
//! id, its kind, its address or a folder's title, a counter for identical siblings), so the same
//! bookmark already in two browsers, or on two devices, is one item. Each device keeps the map
//! between ids and each browser's own GUIDs (`MAP`), the value it last saw or wrote per browser
//! (`SEEN`), and changes still owed to a browser that runs (`OWED`), all in the sync store and
//! never uploaded.
//!
//! Top-level folders: `root:toolbar` (Firefox's toolbar, the Chromium browsers' bookmarks bar),
//! `root:other` (Firefox's Other Bookmarks, Chromium's Other bookmarks), `root:mobile` and
//! `root:menu` (Firefox's Bookmarks Menu, a folder of that name kept last in Chromium's Other
//! bookmarks). Firefox separators, tags and keywords stay in Firefox; positions are counted
//! without separators and without the Chromium menu folder. Dates travel as Unix microseconds.

use super::apps::running;
use super::bookmarks::{self as bm, Browser, BROWSERS};
use super::{firefox, places, Context, Entry};
use anyhow::Result;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub const PREFIX: &str = "shared|default|";
const MAP: &str = "browser.bookmarks@1#shared-map";
const SEEN: &str = "browser.bookmarks@1#shared-seen";
const OWED: &str = "browser.bookmarks@1#shared-owed";
/// The Chromium folder that stands for Firefox's Bookmarks Menu (in the map as `<b>|s|root:menu`).
const MENU: &str = "root:menu";
const MENU_TITLE: &str = "Bookmarks menu";
/// Microseconds from 1601-01-01 (Chromium's epoch) to 1970-01-01.
const WEBKIT_OFFSET: i64 = 11_644_473_600_000_000;
/// Browsers in the order a device's own change is taken when two changed the same bookmark.
pub const ORDER: [&str; 4] = ["firefox", "edge", "chrome", "chromium"];

/// Whether the policy asks for one tree for all browsers.
pub fn on(setting: &Value) -> bool {
    setting["bookmarks_scope"].as_str() == Some("shared")
}

/// The id part of a shared key.
pub fn id_of_key(key: &str) -> Option<&str> {
    key.strip_prefix(PREFIX)
        .filter(|i| i.len() == 32 && i.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn chromium(b: &str) -> Option<&'static Browser> {
    BROWSERS.iter().find(|x| x.id == b)
}

/// The id a bookmark gets when first seen.
pub fn derive_id(parent: &str, v: &Value, n: usize) -> String {
    let what = if v["type"] == "folder" {
        v["title"].as_str().unwrap_or_default()
    } else {
        v["url"].as_str().unwrap_or_default()
    };
    let mut h = Sha256::new();
    for part in [
        "mydm-bookmark",
        parent,
        v["type"].as_str().unwrap_or_default(),
        what,
        &n.to_string(),
    ] {
        h.update(part.as_bytes());
        h.update([0]);
    }
    h.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A browser's top-level folder as a shared one, and back.
fn root_to_shared(b: &str, native: &str) -> Option<&'static str> {
    Some(match (b == "firefox", native) {
        (true, "root:toolbar") | (false, "root:bookmark_bar") => "root:toolbar",
        (true, "root:unfiled") | (false, "root:other") => "root:other",
        (true, "root:mobile") | (false, "root:synced") => "root:mobile",
        (true, "root:menu") => MENU,
        _ => return None,
    })
}

fn root_to_native(b: &str, shared: &str) -> Option<&'static str> {
    Some(match (b == "firefox", shared) {
        (true, "root:toolbar") => "root:toolbar",
        (false, "root:toolbar") => "root:bookmark_bar",
        (true, "root:other") => "root:unfiled",
        (false, "root:other") => "root:other",
        (true, "root:mobile") => "root:mobile",
        (false, "root:mobile") => "root:synced",
        (true, "root:menu") => "root:menu",
        _ => return None,
    })
}

/// A browser's date (Firefox: Unix microseconds, Chromium: microseconds since 1601) as Unix
/// microseconds, and back.
fn date_to_shared(b: &str, d: &str) -> Option<String> {
    let n: i64 = d.parse().ok().filter(|n| *n > 0)?;
    Some(if b == "firefox" { n } else { n - WEBKIT_OFFSET }.to_string())
}

fn date_to_native(b: &str, d: &str) -> Option<String> {
    let n: i64 = d.parse().ok().filter(|n| *n > 0)?;
    Some(if b == "firefox" { n } else { n + WEBKIT_OFFSET }.to_string())
}

type Map = BTreeMap<String, Value>;

fn store<'a>(cx: &'a mut Context, name: &str) -> &'a mut Map {
    cx.local.entry(name.to_string()).or_default()
}

fn native_guid(cx: &Context, b: &str, id: &str) -> Option<String> {
    cx.local
        .get(MAP)?
        .get(&format!("{b}|s|{id}"))?
        .as_str()
        .map(str::to_string)
}

fn link(cx: &mut Context, b: &str, id: &str, guid: &str) {
    let m = store(cx, MAP);
    m.insert(format!("{b}|s|{id}"), guid.into());
    m.insert(format!("{b}|n|{guid}"), id.into());
}

fn unlink(cx: &mut Context, b: &str, id: &str) {
    if let Some(g) = native_guid(cx, b, id) {
        store(cx, MAP).remove(&format!("{b}|n|{g}"));
    }
    store(cx, MAP).remove(&format!("{b}|s|{id}"));
}

/// One browser's bookmarks as shared items (id -> value), giving new ones their ids.
pub fn to_shared(cx: &mut Context, b: &str, native: &[(String, Value)]) -> BTreeMap<String, Value> {
    let menu = native_guid(cx, b, MENU);
    let mut out: BTreeMap<String, Value> = BTreeMap::new();
    // Shared ids of this browser's folders seen so far, and the next index per shared folder.
    let mut folders: BTreeMap<String, String> = BTreeMap::new();
    let mut next: BTreeMap<String, usize> = BTreeMap::new();
    for (guid, v) in native {
        let kind = v["type"].as_str().unwrap_or_default();
        if kind == "separator" || (b != "firefox" && Some(guid) == menu.as_ref()) {
            continue;
        }
        let np = v["parent"].as_str().unwrap_or_default();
        let parent = if let Some(r) = root_to_shared(b, np) {
            r.to_string()
        } else if Some(np) == menu.as_deref() && b != "firefox" {
            MENU.to_string()
        } else {
            match folders.get(np) {
                Some(p) => p.clone(),
                None => continue, // inside something not shared (a separator can't hold any)
            }
        };
        let index = {
            let n = next.entry(parent.clone()).or_default();
            *n += 1;
            *n - 1
        };
        let mut sv = json!({"type": kind, "title": v["title"].as_str().unwrap_or_default(), "parent": parent, "index": index});
        if kind == "url" {
            sv["url"] = v["url"].clone();
        }
        if let Some(a) = v["added"].as_str().and_then(|a| date_to_shared(b, a)) {
            sv["added"] = a.into();
        }
        let known = cx
            .local
            .get(MAP)
            .and_then(|m| m.get(&format!("{b}|n|{guid}")))
            .and_then(Value::as_str)
            .map(str::to_string)
            .filter(|id| !out.contains_key(id));
        let id = match known {
            Some(id) => id,
            None => {
                let mut n = 0;
                loop {
                    let id = derive_id(&parent, &sv, n);
                    let taken = out.contains_key(&id)
                        || native_guid(cx, b, &id).is_some_and(|g| g != *guid);
                    if !taken {
                        break id;
                    }
                    n += 1;
                }
            }
        };
        link(cx, b, &id, guid);
        if kind == "folder" {
            folders.insert(guid.clone(), id.clone());
        }
        out.insert(id, sv);
    }
    out
}

/// A browser default profile on this device that takes part.
pub struct Target {
    pub browser: &'static str,
    pub dir: PathBuf,
    /// Tests: the browser counts as running (`Some(true)`) or closed, whatever runs here.
    pub running: Option<bool>,
}

impl Target {
    fn running(&self) -> bool {
        if let Some(r) = self.running {
            return r;
        }
        if self.browser == "firefox" {
            running(&firefox::process_names())
        } else {
            chromium(self.browser).is_some_and(|c| running(&c.process_names()))
        }
    }

    /// The browser's own bookmarks, parents before children.
    fn read_native(&self) -> Result<Vec<(String, Value)>> {
        if self.browser == "firefox" {
            let p = self.dir.join("places.sqlite");
            if !p.is_file() {
                return Ok(vec![]);
            }
            return bm::read_places(&p);
        }
        let p = self.dir.join("Bookmarks");
        if !p.exists() {
            return Ok(vec![]);
        }
        Ok(bm::entries(&bm::load(&p)?, "")
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect())
    }
}

/// Owed changes for one browser: id -> value, or null to delete.
fn owed_for(cx: &Context, b: &str) -> Vec<(String, Value)> {
    let pre = format!("{b}|");
    cx.local
        .get(OWED)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.strip_prefix(&pre)?.to_string(), v.clone())))
                .collect()
        })
        .unwrap_or_default()
}

/// What a shared value is in browser `b`: `None` while its folder isn't there yet.
fn to_native(cx: &Context, b: &str, v: &Value) -> Option<Value> {
    let sp = v["parent"].as_str()?;
    let parent = match root_to_native(b, sp) {
        Some(r) => r.to_string(),
        None if sp == MENU => native_guid(cx, b, MENU)?,
        None => native_guid(cx, b, sp)?,
    };
    let mut n = v.clone();
    n["parent"] = parent.into();
    match v["added"].as_str().and_then(|a| date_to_native(b, a)) {
        Some(a) => n["added"] = a.into(),
        None => {
            if let Some(o) = n.as_object_mut() {
                o.remove("added");
            }
        }
    }
    Some(n)
}

/// Writes what is owed to a browser that isn't running; what can't be placed yet (its folder
/// is owed too, or on its way) stays owed.
pub fn flush(cx: &mut Context, t: &Target) -> Result<()> {
    let owed = owed_for(cx, t.browser);
    if owed.is_empty() || t.running() {
        return Ok(());
    }
    if t.browser == "firefox" {
        // Each change is written to places.sqlite as it is settled.
        flush_firefox(cx, t, owed)
    } else {
        // The Bookmarks file is written once at the end: if that fails, nothing was written, so
        // the maps go back to what they were. Otherwise the next read would take the missing
        // bookmarks for deletions in this browser and delete them everywhere.
        let before: Vec<_> = [MAP, SEEN, OWED]
            .iter()
            .map(|k| (k.to_string(), cx.local.get(*k).cloned()))
            .collect();
        let r = flush_chromium(cx, t, owed);
        if r.is_err() {
            for (k, v) in before {
                match v {
                    Some(v) => cx.local.insert(k, v),
                    None => cx.local.remove(&k),
                };
            }
        }
        r
    }
}

fn settled(cx: &mut Context, b: &str, id: &str, v: Option<&Value>) {
    store(cx, OWED).remove(&format!("{b}|{id}"));
    match v {
        Some(v) => {
            store(cx, SEEN).insert(format!("{b}|{id}"), v.clone());
        }
        None => {
            store(cx, SEEN).remove(&format!("{b}|{id}"));
            unlink(cx, b, id);
        }
    }
}

fn flush_chromium(cx: &mut Context, t: &Target, owed: Vec<(String, Value)>) -> Result<()> {
    let b = t.browser;
    let path = t.dir.join("Bookmarks");
    let mut doc = bm::load(&path)?;
    let mut changed = false;
    // The menu folder, when something goes into it.
    if owed.iter().any(|(_, v)| v["parent"] == MENU) {
        let have = native_guid(cx, b, MENU).filter(|g| bm::has(&doc, g));
        if have.is_none() {
            let g = uuid::Uuid::new_v4().to_string();
            let folder = json!({"type": "folder", "title": MENU_TITLE, "parent": "root:other", "index": u64::MAX});
            bm::place(&mut doc, &g, &folder)?;
            link(cx, b, MENU, &g);
            changed = true;
        }
    }
    let mut todo: Vec<(String, Value)> = owed;
    loop {
        let mut progress = false;
        let mut rest = vec![];
        for (id, v) in todo {
            if v.is_null() {
                if let Some(g) = native_guid(cx, b, &id) {
                    changed |= bm::remove(&mut doc, &g);
                }
                settled(cx, b, &id, None);
                progress = true;
                continue;
            }
            let Some(nv) = to_native(cx, b, &v) else {
                rest.push((id, v));
                continue;
            };
            let g = native_guid(cx, b, &id).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            match bm::place(&mut doc, &g, &nv) {
                Ok(true) => {
                    link(cx, b, &id, &g);
                    settled(cx, b, &id, Some(&v));
                    changed = true;
                    progress = true;
                }
                Ok(false) => rest.push((id, v)),
                // Never placeable here (not a web address, a folder into itself): dropped.
                Err(_) => {
                    store(cx, OWED).remove(&format!("{b}|{id}"));
                    progress = true;
                }
            }
        }
        todo = rest;
        if todo.is_empty() || !progress {
            break;
        }
    }
    if changed {
        bm::save(&path, &mut doc)?;
    }
    Ok(())
}

/// Where shared index `i` falls among a Firefox folder's children (separators don't count).
fn firefox_position(c: &rusqlite::Connection, parent: &str, guid: &str, i: usize) -> Result<i64> {
    let kids = places::children(c, parent)?.unwrap_or_default();
    let mut seen = 0;
    let mut pos = 0i64;
    for (_, ty) in kids.iter().filter(|(g, _)| g != guid) {
        if seen == i {
            return Ok(pos);
        }
        if *ty != 3 {
            seen += 1;
        }
        pos += 1;
    }
    Ok(pos)
}

fn flush_firefox(cx: &mut Context, t: &Target, owed: Vec<(String, Value)>) -> Result<()> {
    let b = t.browser;
    let path = t.dir.join("places.sqlite");
    if !path.is_file() {
        return Ok(());
    }
    let mut c = places::open(&path)?;
    bm::backup(&path, &c)?;
    let mut todo = owed;
    loop {
        let mut progress = false;
        let mut rest = vec![];
        for (id, v) in todo {
            if v.is_null() {
                if let Some(g) = native_guid(cx, b, &id) {
                    places::remove(&mut c, &g)?;
                }
                settled(cx, b, &id, None);
                progress = true;
                continue;
            }
            let Some(mut nv) = to_native(cx, b, &v) else {
                rest.push((id, v));
                continue;
            };
            let g = native_guid(cx, b, &id).unwrap_or_else(places::new_guid);
            let parent = nv["parent"].as_str().unwrap_or_default().to_string();
            let i = v["index"].as_u64().unwrap_or(u64::MAX) as usize;
            match places::children(&c, &parent) {
                Ok(Some(_)) => nv["index"] = firefox_position(&c, &parent, &g, i)?.into(),
                Ok(None) => {
                    rest.push((id, v));
                    continue;
                }
                Err(_) => {}
            }
            match places::place(&mut c, &g, &nv) {
                Ok(true) => {
                    link(cx, b, &id, &g);
                    settled(cx, b, &id, Some(&v));
                    progress = true;
                }
                Ok(false) => rest.push((id, v)),
                Err(_) => {
                    store(cx, OWED).remove(&format!("{b}|{id}"));
                    progress = true;
                }
            }
        }
        todo = rest;
        if todo.is_empty() || !progress {
            break;
        }
    }
    Ok(())
}

/// Owes `v` (or a delete, `None`) to every target.
pub fn owe_all(cx: &mut Context, targets: &[Target], id: &str, v: Option<&Value>) -> Result<()> {
    for t in targets {
        store(cx, OWED).insert(
            format!("{}|{id}", t.browser),
            v.cloned().unwrap_or(Value::Null),
        );
    }
    for t in targets {
        flush(cx, t)?;
    }
    Ok(())
}

/// The device's entries: one per id, a browser's own change taken over its last-seen value, and
/// what one browser changed owed to the others on this device.
pub fn read(cx: &mut Context, targets: &[Target]) -> Result<Vec<Entry>> {
    for t in targets {
        flush(cx, t)?;
    }
    let mut now: Vec<BTreeMap<String, Value>> = vec![];
    for t in targets {
        let native = t.read_native()?;
        now.push(to_shared(cx, t.browser, &native));
    }
    // A browser that reads empty where it had bookmarks (a reset profile, a file being
    // replaced) is refilled, never taken as having deleted everything.
    for (t, m) in targets.iter().zip(&now) {
        let pre = format!("{}|", t.browser);
        let had = cx
            .local
            .get(SEEN)
            .is_some_and(|s| s.keys().any(|k| k.starts_with(&pre)));
        if m.is_empty() && had {
            store(cx, SEEN).retain(|k, _| !k.starts_with(&pre));
            store(cx, MAP).retain(|k, _| !k.starts_with(&pre));
        }
    }
    let seen = cx.local.get(SEEN).cloned().unwrap_or_default();
    let owed = cx.local.get(OWED).cloned().unwrap_or_default();
    let mut ids: BTreeSet<String> = now.iter().flat_map(|m| m.keys().cloned()).collect();
    for k in seen.keys().chain(owed.keys()) {
        if let Some((b, id)) = k.split_once('|') {
            if targets.iter().any(|t| t.browser == b) {
                ids.insert(id.to_string());
            }
        }
    }
    let mut out = vec![];
    for id in ids {
        let key = |t: &Target| format!("{}|{id}", t.browser);
        let mut changed: Option<Option<Value>> = None;
        let mut any: Option<Value> = None;
        for (t, m) in targets.iter().zip(&now) {
            if let Some(o) = owed.get(&key(t)) {
                // Owed to a running browser: its own copy is stale, never a change.
                if any.is_none() && !o.is_null() {
                    any = Some(o.clone());
                }
                continue;
            }
            let cur = m.get(&id);
            if any.is_none() {
                any = cur.cloned();
            }
            if changed.is_none() && cur != seen.get(&key(t)) {
                changed = Some(cur.cloned());
            }
        }
        let result = match changed {
            Some(c) => c,
            None => any,
        };
        for (t, m) in targets.iter().zip(&now) {
            let k = key(t);
            let current = match owed.get(&k) {
                Some(o) if o.is_null() => None,
                Some(o) => Some(o),
                None => m.get(&id),
            };
            if current == result.as_ref() {
                if !owed.contains_key(&k) {
                    match &result {
                        Some(v) => {
                            store(cx, SEEN).insert(k, v.clone());
                        }
                        None => {
                            store(cx, SEEN).remove(&k);
                        }
                    }
                }
            } else {
                store(cx, OWED).insert(k, result.clone().unwrap_or(Value::Null));
            }
        }
        if let Some(v) = result {
            out.push(Entry::new(format!("{PREFIX}{id}"), v));
        }
    }
    for t in targets {
        flush(cx, t)?;
    }
    Ok(out)
}

/// The default profiles that take part here, in [`ORDER`].
pub fn targets(env: &super::apps::Env, cx: &Context) -> Vec<Target> {
    ORDER
        .iter()
        .filter_map(|b| {
            let dir = super::profiles::dir_of(env, cx, b, "default")?;
            Some(Target {
                browser: b,
                dir,
                running: None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_follow_the_place_and_count_twins() {
        let v = json!({"type": "url", "title": "A", "url": "https://a.example/"});
        let w = json!({"type": "url", "title": "Other title", "url": "https://a.example/"});
        assert_eq!(
            derive_id("root:toolbar", &v, 0),
            derive_id("root:toolbar", &w, 0)
        );
        assert_ne!(
            derive_id("root:toolbar", &v, 0),
            derive_id("root:other", &v, 0)
        );
        assert_ne!(
            derive_id("root:toolbar", &v, 0),
            derive_id("root:toolbar", &v, 1)
        );
        assert_eq!(derive_id("root:toolbar", &v, 0).len(), 32);
    }

    use crate::providers::apps::Env;

    fn edge_doc(path: &std::path::Path) -> Value {
        bm::load(&path.to_path_buf()).unwrap()
    }

    /// Edge and Firefox on one device: Edge's bookmarks reach Firefox and back, a rename in
    /// Firefox reaches Edge, a delete in Edge reaches Firefox, the menu folder, and a running
    /// browser's stale copy is never taken as a change.
    #[test]
    fn one_tree_for_edge_and_firefox() {
        let root = std::env::temp_dir().join(format!("mydm-shared-{}", uuid::Uuid::new_v4()));
        let env = Env::under(&root);
        let edge_dir = BROWSERS[0].user_data(&env).unwrap().join("Default");
        std::fs::create_dir_all(&edge_dir).unwrap();
        let edge_file = edge_dir.join("Bookmarks");
        let mut doc = json!({"roots": {
            "bookmark_bar": {"children": [
                {"guid": "aaaa-1", "id": "4", "name": "Work", "type": "folder", "date_added": "13379916800000000", "children": [
                    {"guid": "bbbb-2", "id": "5", "name": "A", "type": "url", "url": "https://a.example/", "date_added": "13379916800000000"}
                ]}
            ], "id": "1", "name": "Bookmarks bar", "type": "folder"},
            "other": {"children": [], "id": "2", "name": "Other bookmarks", "type": "folder"},
            "synced": {"children": [], "id": "3", "name": "Mobile bookmarks", "type": "folder"}
        }, "version": 1});
        bm::save(&edge_file, &mut doc).unwrap();
        let base = firefox::base(&env).unwrap();
        let ff_dir = base.join("Profiles").join("abc.default-release");
        std::fs::create_dir_all(&ff_dir).unwrap();
        std::fs::write(
            base.join("profiles.ini"),
            "[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc.default-release\nDefault=1\n",
        )
        .unwrap();
        let places_path = ff_dir.join("places.sqlite");
        places::tests::new_profile(&rusqlite::Connection::open(&places_path).unwrap());
        let targets = |edge_running: bool| {
            vec![
                Target {
                    browser: "firefox",
                    dir: ff_dir.clone(),
                    running: Some(false),
                },
                Target {
                    browser: "edge",
                    dir: edge_dir.clone(),
                    running: Some(edge_running),
                },
            ]
        };
        let setting = json!({"bookmarks_scope": "shared"});
        let mut local = Default::default();
        let mut cx = Context {
            platform: "windows",
            setting: &setting,
            local: &mut local,
        };

        // Edge's folder and bookmark become two shared items and are written into Firefox.
        let got = read(&mut cx, &targets(false)).unwrap();
        assert_eq!(got.len(), 2, "{got:?}");
        let ff = || bm::read_places(&places_path).unwrap();
        let ffs = ff();
        assert_eq!(ffs.len(), 2, "{ffs:?}");
        let folder = ffs.iter().find(|(_, v)| v["type"] == "folder").unwrap();
        assert_eq!(folder.1["parent"], "root:toolbar");
        assert_eq!(folder.1["title"], "Work");
        let (ff_a, a) = ffs
            .iter()
            .find(|(_, v)| v["type"] == "url")
            .unwrap()
            .clone();
        assert_eq!(a["parent"], folder.0.as_str());
        assert!(cx.local.get(OWED).is_none_or(|o| o.is_empty()));
        // Read again: nothing new, the same ids.
        let again = read(&mut cx, &targets(false)).unwrap();
        assert_eq!(
            again.iter().map(|e| &e.key).collect::<Vec<_>>(),
            got.iter().map(|e| &e.key).collect::<Vec<_>>()
        );

        // Renamed in Firefox: the device's entry and Edge follow.
        let mut c = places::open(&places_path).unwrap();
        let mut renamed = a.clone();
        renamed["title"] = "A2".into();
        assert!(places::place(&mut c, &ff_a, &renamed).unwrap());
        drop(c);
        let got = read(&mut cx, &targets(false)).unwrap();
        assert!(got.iter().any(|e| e.value["title"] == "A2"));
        let d = edge_doc(&edge_file);
        assert_eq!(
            d["roots"]["bookmark_bar"]["children"][0]["children"][0]["name"],
            "A2"
        );

        // Deleted in Edge: gone from the entries and from Firefox.
        let mut d = edge_doc(&edge_file);
        d["roots"]["bookmark_bar"]["children"][0]["children"] = json!([]);
        bm::save(&edge_file, &mut d).unwrap();
        let got = read(&mut cx, &targets(false)).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(ff().len(), 1);

        // From another device, into Firefox's Bookmarks Menu: Edge gets a "Bookmarks menu"
        // folder at the end of Other bookmarks, which is never an item of its own.
        let id = derive_id(
            MENU,
            &json!({"type": "url", "url": "https://m.example/"}),
            0,
        );
        let v = json!({"type": "url", "title": "M", "url": "https://m.example/", "parent": MENU, "index": 0});
        owe_all(&mut cx, &targets(false), &id, Some(&v)).unwrap();
        let d = edge_doc(&edge_file);
        let menu = &d["roots"]["other"]["children"][0];
        assert_eq!(menu["name"], MENU_TITLE);
        assert_eq!(menu["children"][0]["url"], "https://m.example/");
        assert!(ff().iter().any(|(_, v)| v["parent"] == "root:menu"));
        let got = read(&mut cx, &targets(false)).unwrap();
        assert_eq!(got.len(), 2);
        assert!(got
            .iter()
            .any(|e| e.key == format!("{PREFIX}{id}") && e.value["parent"] == MENU));

        // Edge runs: a change owed to it waits, and its stale copy isn't a change.
        let mut v2 = v.clone();
        v2["title"] = "M2".into();
        owe_all(&mut cx, &targets(true), &id, Some(&v2)).unwrap();
        let got = read(&mut cx, &targets(true)).unwrap();
        let m = got
            .iter()
            .find(|e| e.key == format!("{PREFIX}{id}"))
            .unwrap();
        assert_eq!(m.value["title"], "M2");
        assert_eq!(
            edge_doc(&edge_file)["roots"]["other"]["children"][0]["children"][0]["name"],
            "M"
        );
        // Closed: written.
        read(&mut cx, &targets(false)).unwrap();
        assert_eq!(
            edge_doc(&edge_file)["roots"]["other"]["children"][0]["children"][0]["name"],
            "M2"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_failed_write_is_never_taken_for_a_deletion() {
        // Found in the GNOME lab run: Chrome's Bookmarks couldn't be saved (its backup copy
        // failed), the round still recorded the bookmarks as written, and the next round took
        // them for deleted in Chrome and deleted them from Firefox too.
        let root = std::env::temp_dir().join(format!("mydm-shared-{}", uuid::Uuid::new_v4()));
        let env = Env::under(&root);
        let edge_dir = BROWSERS[0].user_data(&env).unwrap().join("Default");
        std::fs::create_dir_all(&edge_dir).unwrap();
        let edge_file = edge_dir.join("Bookmarks");
        bm::save(&edge_file, &mut bm::load(&edge_file).unwrap()).unwrap();
        // The backup copy can't be made: saving fails.
        let blocker = edge_dir.join("Bookmarks.mydm-bak");
        let _ = std::fs::remove_file(&blocker);
        std::fs::create_dir_all(&blocker).unwrap();
        let ff_dir = root.join("ff");
        std::fs::create_dir_all(&ff_dir).unwrap();
        let places_path = ff_dir.join("places.sqlite");
        places::tests::new_profile(&rusqlite::Connection::open(&places_path).unwrap());
        let mut c = places::open(&places_path).unwrap();
        let x = json!({"type": "url", "title": "X", "url": "https://x.example/", "parent": "root:toolbar", "index": 0});
        assert!(places::place(&mut c, &places::new_guid(), &x).unwrap());
        drop(c);
        let targets = vec![
            Target {
                browser: "firefox",
                dir: ff_dir.clone(),
                running: Some(false),
            },
            Target {
                browser: "edge",
                dir: edge_dir.clone(),
                running: Some(false),
            },
        ];
        let setting = json!({"bookmarks_scope": "shared"});
        let mut local = Default::default();
        let mut cx = Context {
            platform: "windows",
            setting: &setting,
            local: &mut local,
        };
        let urls = || {
            bm::read_places(&places_path)
                .unwrap()
                .into_iter()
                .filter_map(|(_, v)| v["url"].as_str().map(str::to_string))
                .collect::<Vec<_>>()
        };
        for _ in 0..3 {
            let _ = read(&mut cx, &targets);
            assert_eq!(urls(), ["https://x.example/"], "Firefox kept its bookmark");
        }
        // Writable again: Edge gets it, Firefox keeps it.
        std::fs::remove_dir(&blocker).unwrap();
        read(&mut cx, &targets).unwrap();
        assert_eq!(
            edge_doc(&edge_file)["roots"]["bookmark_bar"]["children"][0]["url"],
            "https://x.example/"
        );
        assert_eq!(urls(), ["https://x.example/"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_written_change_reads_back_unchanged() {
        // Found in the GNOME lab run: a bookmark that came from another device with another
        // added date was written to Firefox and Chrome, which kept their own dates, so the next
        // round took the difference for a change here, and that change later beat a delete made
        // on the other device.
        let root = std::env::temp_dir().join(format!("mydm-shared-{}", uuid::Uuid::new_v4()));
        let env = Env::under(&root);
        let edge_dir = BROWSERS[0].user_data(&env).unwrap().join("Default");
        std::fs::create_dir_all(&edge_dir).unwrap();
        let edge_file = edge_dir.join("Bookmarks");
        let mut doc = json!({"roots": {
            "bookmark_bar": {"children": [
                {"guid": "bbbb-2", "id": "5", "name": "A", "type": "url", "url": "https://a.example/", "date_added": "13379916800000000"}
            ], "id": "1", "name": "Bookmarks bar", "type": "folder"},
            "other": {"children": [], "id": "2", "name": "Other bookmarks", "type": "folder"},
            "synced": {"children": [], "id": "3", "name": "Mobile bookmarks", "type": "folder"}
        }, "version": 1});
        bm::save(&edge_file, &mut doc).unwrap();
        let ff_dir = root.join("ff");
        std::fs::create_dir_all(&ff_dir).unwrap();
        let places_path = ff_dir.join("places.sqlite");
        places::tests::new_profile(&rusqlite::Connection::open(&places_path).unwrap());
        let targets = vec![
            Target {
                browser: "firefox",
                dir: ff_dir.clone(),
                running: Some(false),
            },
            Target {
                browser: "edge",
                dir: edge_dir.clone(),
                running: Some(false),
            },
        ];
        let setting = json!({"bookmarks_scope": "shared"});
        let mut local = Default::default();
        let mut cx = Context {
            platform: "windows",
            setting: &setting,
            local: &mut local,
        };
        let got = read(&mut cx, &targets).unwrap();
        assert_eq!(got.len(), 1);
        let key = got[0].key.clone();
        let id = id_of_key(&key).unwrap().to_string();
        // From another device: the same bookmark, renamed, with an older added date.
        let mut theirs = got[0].value.clone();
        theirs["title"] = "A (other)".into();
        theirs["added"] = "1600000000000000".into();
        owe_all(&mut cx, &targets, &id, Some(&theirs)).unwrap();
        let again = read(&mut cx, &targets).unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(
            again[0].value, theirs,
            "both browsers hold what was written"
        );
        assert!(cx.local.get(OWED).is_none_or(|o| o.is_empty()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn roots_and_dates_map_both_ways() {
        assert_eq!(
            root_to_shared("edge", "root:bookmark_bar"),
            Some("root:toolbar")
        );
        assert_eq!(
            root_to_shared("firefox", "root:unfiled"),
            Some("root:other")
        );
        assert_eq!(root_to_native("chrome", "root:mobile"), Some("root:synced"));
        assert_eq!(root_to_native("edge", "root:menu"), None);
        let ff = "1733443200000000";
        let ch = date_to_native("edge", ff).unwrap();
        assert_eq!(date_to_shared("edge", &ch).unwrap(), ff);
        assert_eq!(date_to_native("firefox", ff).unwrap(), ff);
    }
}
