// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `browser.bookmarks@1` for the Chromium family: Microsoft Edge, Google Chrome and Chromium
//! (docs/design/user-settings-sync.md, "Browser bookmarks").
//!
//! One item per bookmark or folder, keyed `<browser>|<profile>|<guid>` with the browser's own
//! GUID; the value is `{type, title, url, parent, index, added}`, `parent` being a folder's GUID
//! or `root:bookmark_bar`, `root:other`, `root:synced`. Scope `per_browser`: Edge syncs with Edge,
//! Chrome with Chrome. `<profile>` is `default` for each browser's default profile, else the
//! profile's sync profile ID (`super::profiles`), so profiles never mix.
//!
//! Firefox profiles are handled here too (keys `firefox|<profile>|<guid>`, Firefox's own
//! 12-character GUIDs, roots `root:menu`, `root:toolbar`, `root:unfiled`, `root:mobile`) through
//! `places.sqlite` (`super::places`): read from a copy while Firefox runs, written only while it
//! is closed, with the database kept as `places.sqlite.mydm-bak` before the first change of a
//! round.
//!
//! The profile's `Bookmarks` file is read at any time and written only while the browser is
//! closed (`ready`), atomically, with the checksum computed as Chromium does and the previous file
//! kept as `Bookmarks.mydm-bak`. A bookmark whose folder hasn't arrived yet waits in the sync store
//! (`pending`) and is placed when its folder is written. Managed bookmarks (browser policy) live in
//! another place and are never touched.

use super::apps::{running, Env};
use super::{firefox, places, profiles, shared_bookmarks as shared};
use super::{Context, Entry, Provider};
use anyhow::{bail, Context as _, Result};
use md5::{Digest, Md5};
use mdm_core::user_sync::ItemPlain;
use serde_json::{json, Value};
use std::path::PathBuf;

pub const NAME: &str = "browser.bookmarks@1";
const ROOTS: [&str; 3] = ["bookmark_bar", "other", "synced"];
const PENDING: &str = "browser.bookmarks@1#pending";

pub struct Browser {
    pub id: &'static str,
    /// User data folder under `%LOCALAPPDATA%` (Windows).
    windows: &'static str,
    /// User data folder under `~/.config` (Linux).
    linux: &'static str,
    processes: &'static [&'static str],
}

pub const BROWSERS: [Browser; 3] = [
    Browser {
        id: "edge",
        windows: r"Microsoft\Edge\User Data",
        linux: "microsoft-edge",
        processes: &["msedge"],
    },
    Browser {
        id: "chrome",
        windows: r"Google\Chrome\User Data",
        linux: "google-chrome",
        processes: &["chrome"],
    },
    Browser {
        id: "chromium",
        windows: r"Chromium\User Data",
        linux: "chromium",
        processes: &["chromium", "chromium-browser"],
    },
];

impl Browser {
    /// The browser's user data folder for this person.
    pub fn user_data(&self, env: &Env) -> Option<PathBuf> {
        if cfg!(windows) {
            Some(env.roots.get("LOCALAPPDATA")?.join(self.windows))
        } else {
            Some(env.roots.get("CONFIG")?.join(self.linux))
        }
    }

    /// Its process names (without `.exe`).
    pub fn process_names(&self) -> Vec<String> {
        self.processes.iter().map(|p| p.to_string()).collect()
    }
}

pub struct Bookmarks {
    env: Env,
}

impl Bookmarks {
    pub fn new(env: Env) -> Bookmarks {
        Bookmarks { env }
    }

    /// A synced profile's `Bookmarks` file, when that profile is on this device.
    fn file(&self, cx: &Context, b: &Browser, profile: &str) -> Option<PathBuf> {
        Some(profiles::dir_of(&self.env, cx, b.id, profile)?.join("Bookmarks"))
    }
}

fn browser(id: &str) -> Option<&'static Browser> {
    BROWSERS.iter().find(|b| b.id == id)
}

fn parse_key(key: &str) -> Option<(&'static Browser, &str, &str)> {
    let (b, profile, guid) = profiles::split_key(key)?;
    let b = browser(b)?;
    valid_guid(guid).then_some((b, profile, guid))
}

/// (profile key, GUID) of a Firefox bookmark key `firefox|<profile>|<guid>`.
fn firefox_key(key: &str) -> Option<(&str, &str)> {
    match profiles::split_key(key)? {
        ("firefox", p, guid) => Some((p, guid)),
        _ => None,
    }
}

fn valid_guid(g: &str) -> bool {
    !g.is_empty() && g.len() <= 64 && g.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
}

/// An empty `Bookmarks` file, as Chromium writes one for a new profile.
fn skeleton() -> Value {
    let root = |id: &str, name: &str| json!({"children": [], "date_added": "0", "date_modified": "0", "id": id, "name": name, "type": "folder"});
    json!({
        "roots": {
            "bookmark_bar": root("1", "Bookmarks bar"),
            "other": root("2", "Other bookmarks"),
            "synced": root("3", "Mobile bookmarks"),
        },
        "version": 1
    })
}

/// Every bookmark and folder below the roots, as entries.
pub fn entries(doc: &Value, prefix: &str) -> Vec<Entry> {
    fn walk(node: &Value, parent: &str, prefix: &str, out: &mut Vec<Entry>) {
        for (i, c) in node["children"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let Some(guid) = c["guid"].as_str().filter(|g| valid_guid(g)) else {
                continue;
            };
            let kind = c["type"].as_str().unwrap_or("url");
            let mut v = json!({
                "type": kind,
                "title": c["name"].as_str().unwrap_or_default(),
                "parent": parent,
                "index": i,
            });
            if kind == "url" {
                v["url"] = c["url"].clone();
            }
            if let Some(a) = c["date_added"].as_str() {
                v["added"] = a.into();
            }
            out.push(Entry::new(format!("{prefix}{guid}"), v));
            if kind == "folder" {
                walk(c, guid, prefix, out);
            }
        }
    }
    let mut out = vec![];
    for r in ROOTS {
        walk(&doc["roots"][r], &format!("root:{r}"), prefix, &mut out);
    }
    out
}

/// Chromium's checksum of the bookmarks: MD5 over each node's id, title (UTF-16LE) and type, and
/// a URL's address, depth first over the roots in order (checked against Edge's own file).
pub fn checksum(doc: &Value) -> String {
    fn node(h: &mut Md5, n: &Value) {
        h.update(n["id"].as_str().unwrap_or_default().as_bytes());
        let title: Vec<u8> = n["name"]
            .as_str()
            .unwrap_or_default()
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        h.update(&title);
        if n["type"].as_str() == Some("url") {
            h.update(b"url");
            h.update(n["url"].as_str().unwrap_or_default().as_bytes());
        } else {
            h.update(b"folder");
            for c in n["children"].as_array().into_iter().flatten() {
                node(h, c);
            }
        }
    }
    let mut h = Md5::new();
    for r in ROOTS {
        node(&mut h, &doc["roots"][r]);
    }
    // Roots a browser adds of its own (Edge's `workspaces_v2`) follow, in the file's order.
    for (k, n) in doc["roots"].as_object().into_iter().flatten() {
        if !ROOTS.contains(&k.as_str()) && n.is_object() {
            node(&mut h, n);
        }
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Take the node with `guid` out of the tree.
fn take(node: &mut Value, guid: &str) -> Option<Value> {
    // `get_mut`, never `node["children"]` on a `&mut`: that would add `"children": null` to
    // every bookmark it passes.
    let kids = node.get_mut("children")?.as_array_mut()?;
    if let Some(i) = kids.iter().position(|c| c["guid"].as_str() == Some(guid)) {
        return Some(kids.remove(i));
    }
    kids.iter_mut().find_map(|c| take(c, guid))
}

fn find_mut<'a>(node: &'a mut Value, guid: &str) -> Option<&'a mut Value> {
    if node["guid"].as_str() == Some(guid) {
        return Some(node);
    }
    node.get_mut("children")?
        .as_array_mut()?
        .iter_mut()
        .find_map(|c| find_mut(c, guid))
}

fn max_id(node: &Value) -> u64 {
    let own = node["id"]
        .as_str()
        .and_then(|i| i.parse().ok())
        .unwrap_or(0);
    node["children"]
        .as_array()
        .into_iter()
        .flatten()
        .map(max_id)
        .fold(own, u64::max)
}

/// The folder an item goes into: a root by name or a folder by GUID.
fn parent_mut<'a>(doc: &'a mut Value, parent: &str) -> Option<&'a mut Value> {
    if let Some(r) = parent.strip_prefix("root:") {
        return ROOTS
            .contains(&r)
            .then(|| &mut doc["roots"][r])
            .filter(|n| n.is_object());
    }
    let roots = doc["roots"].as_object_mut()?;
    roots
        .iter_mut()
        .filter(|(k, _)| ROOTS.contains(&k.as_str()))
        .find_map(|(_, n)| find_mut(n, parent))
        .filter(|n| n["type"].as_str() == Some("folder"))
}

/// Put one synced item into the tree; `false` when its folder isn't there yet.
pub fn place(doc: &mut Value, guid: &str, v: &Value) -> Result<bool> {
    let kind = match v["type"].as_str() {
        Some("folder") => "folder",
        Some("url") => "url",
        _ => bail!("not a bookmark"),
    };
    let parent = v["parent"].as_str().context("no folder")?;
    if parent == guid {
        bail!("a folder can't hold itself");
    }
    let title: String = v["title"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(1024)
        .collect();
    let url = v["url"].as_str().unwrap_or_default();
    if kind == "url" && !safe_url(url) {
        bail!("not a web address");
    }
    if parent_mut(doc, parent).is_none() {
        return Ok(false);
    }
    let next = ROOTS
        .iter()
        .map(|r| max_id(&doc["roots"][*r]))
        .max()
        .unwrap_or(0)
        + 1;
    let mut old = None;
    for r in ROOTS {
        if let Some(n) = doc["roots"].get_mut(r).and_then(|n| take(n, guid)) {
            old = Some(n);
            break;
        }
    }
    let mut node = old.unwrap_or_else(|| {
        json!({
            "date_added": v["added"].as_str().unwrap_or("0"),
            "guid": guid,
            "id": next.to_string(),
            "type": kind,
        })
    });
    // Moving a folder into its own subtree would lose it: keep it where it was.
    if kind == "folder" && find_mut(&mut node, parent).is_some() {
        bail!("a folder can't move into itself");
    }
    node["name"] = title.into();
    node["type"] = kind.into();
    // The added date is part of the value: keep it in step, or the next read differs.
    if let Some(a) = v["added"]
        .as_str()
        .filter(|a| a.parse::<i64>().is_ok_and(|n| n > 0))
    {
        node["date_added"] = a.into();
    }
    if kind == "url" {
        node["url"] = url.into();
        if let Some(o) = node.as_object_mut() {
            o.remove("children");
        }
    } else {
        if !node["children"].is_array() {
            node["children"] = json!([]);
        }
        if let Some(o) = node.as_object_mut() {
            o.remove("url");
        }
    }
    let Some(dest) = parent_mut(doc, parent) else {
        return Ok(false);
    };
    let kids = dest["children"].as_array_mut().context("bad folder")?;
    let at = (v["index"].as_u64().unwrap_or(u64::MAX) as usize).min(kids.len());
    kids.insert(at, node);
    Ok(true)
}

/// Whether the tree holds a node with `guid`.
pub(super) fn has(doc: &Value, guid: &str) -> bool {
    let mut d = doc.clone();
    ROOTS.iter().any(|r| {
        d["roots"]
            .get_mut(*r)
            .and_then(|n| find_mut(n, guid))
            .is_some()
    })
}

/// Takes the node with `guid` (and what it holds) out of the tree; `false` when it isn't there.
pub(super) fn remove(doc: &mut Value, guid: &str) -> bool {
    ROOTS.iter().any(|r| {
        doc["roots"]
            .get_mut(*r)
            .and_then(|n| take(n, guid))
            .is_some()
    })
}

/// Only addresses a browser opens as a page, never `javascript:` or `file:`.
fn safe_url(u: &str) -> bool {
    let l = u.to_ascii_lowercase();
    u.len() <= 8192
        && [
            "http://",
            "https://",
            "ftp://",
            "edge://",
            "chrome://",
            "about:",
        ]
        .iter()
        .any(|p| l.starts_with(p))
}

pub(super) fn load(path: &PathBuf) -> Result<Value> {
    match std::fs::read(path) {
        Ok(b) => {
            let v: Value = serde_json::from_slice(&b).context("Bookmarks isn't JSON")?;
            if !v["roots"].is_object() {
                bail!("Bookmarks has no roots");
            }
            Ok(v)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(skeleton()),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn save(path: &PathBuf, doc: &mut Value) -> Result<()> {
    doc["checksum"] = checksum(doc).into();
    let text = serde_json::to_string_pretty(doc)?;
    let bak = path.with_file_name("Bookmarks.mydm-bak");
    if path.exists() {
        std::fs::copy(path, &bak).context("keeping a copy of Bookmarks")?;
    }
    let tmp = path.with_file_name("Bookmarks.mydm-tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Firefox's bookmarks: the file itself while Firefox is closed, else a copy of it (with its
/// write-ahead log), so a running Firefox is never disturbed.
pub(super) fn read_places(path: &std::path::Path) -> Result<Vec<(String, Value)>> {
    if !running(&firefox::process_names()) {
        return places::entries(&places::open(path)?);
    }
    let dir = std::env::temp_dir().join(format!("mydm-places-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir)?;
    let copy = dir.join("places.sqlite");
    let r = (|| {
        std::fs::copy(path, &copy).context("copying places.sqlite")?;
        let wal = path.with_file_name("places.sqlite-wal");
        if wal.exists() {
            std::fs::copy(&wal, dir.join("places.sqlite-wal"))?;
        }
        let c = places::open(&copy)?;
        let e = places::entries(&c);
        drop(c);
        e
    })();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// Keeps `places.sqlite.mydm-bak` from before this round's first change (a copy older than ten
/// minutes is replaced).
pub(super) fn backup(path: &std::path::Path, c: &rusqlite::Connection) -> Result<()> {
    let bak = path.with_file_name("places.sqlite.mydm-bak");
    let fresh = std::fs::metadata(&bak)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age.as_secs() < 600);
    if !fresh {
        // Everything into the main file first, so the copy is whole.
        c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        std::fs::copy(path, &bak).context("keeping a copy of places.sqlite")?;
    }
    Ok(())
}

impl Bookmarks {
    /// A synced Firefox profile's `places.sqlite`, when there is one.
    fn places(&self, cx: &Context, profile: &str) -> Option<PathBuf> {
        Some(profiles::dir_of(&self.env, cx, "firefox", profile)?.join("places.sqlite"))
            .filter(|p| p.is_file())
    }

    fn write_firefox(
        &self,
        cx: &mut Context,
        profile: &str,
        guid: &str,
        item: &ItemPlain,
    ) -> Result<()> {
        let Some(path) = self.places(cx, profile) else {
            return Ok(());
        };
        let prefix = format!("firefox|{profile}|");
        let mut c = places::open(&path)?;
        backup(&path, &c)?;
        if places::place(&mut c, guid, &item.value)? {
            Self::pending(cx).remove(&item.key);
        } else {
            Self::pending(cx).insert(item.key.clone(), item.value.clone());
        }
        // Waiting items whose folder is now there.
        loop {
            let waiting: Vec<(String, Value)> = Self::pending(cx)
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let mut placed = false;
            for (k, v) in waiting {
                if places::place(&mut c, &k[prefix.len()..], &v)? {
                    Self::pending(cx).remove(&k);
                    placed = true;
                }
            }
            if !placed {
                return Ok(());
            }
        }
    }

    /// A per-browser key of a default profile.
    fn is_default(key: &str) -> bool {
        profiles::split_key(key).is_some_and(|(_, p, _)| p == "default")
    }

    fn pending<'a>(cx: &'a mut Context) -> &'a mut std::collections::BTreeMap<String, Value> {
        cx.local.entry(PENDING.to_string()).or_default()
    }

    /// Place waiting items whose folder now exists.
    fn settle(cx: &mut Context, prefix: &str, doc: &mut Value) -> Result<bool> {
        let mut changed = false;
        loop {
            let waiting: Vec<(String, Value)> = Self::pending(cx)
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let mut placed = false;
            for (k, v) in waiting {
                if place(doc, &k[prefix.len()..], &v)? {
                    Self::pending(cx).remove(&k);
                    placed = true;
                    changed = true;
                }
            }
            if !placed {
                return Ok(changed);
            }
        }
    }
}

impl Provider for Bookmarks {
    fn name(&self) -> &'static str {
        NAME
    }

    fn read(&self, cx: &mut Context) -> Result<Vec<Entry>> {
        let mut out = vec![];
        // One tree for all browsers: their default profiles are read through it.
        let shared = shared::on(cx.setting);
        if shared {
            let targets = shared::targets(&self.env, cx);
            out.extend(shared::read(cx, &targets)?);
        }
        let own = |p: &str| !(shared && p == "default");
        for (p, dir) in profiles::synced(&self.env, cx, "firefox") {
            if !own(&p) {
                continue;
            }
            let path = dir.join("places.sqlite");
            if path.is_file() {
                for (g, v) in read_places(&path)? {
                    out.push(Entry::new(format!("firefox|{p}|{g}"), v));
                }
            }
        }
        for b in &BROWSERS {
            for (p, dir) in profiles::synced(&self.env, cx, b.id) {
                if !own(&p) {
                    continue;
                }
                let path = dir.join("Bookmarks");
                if path.exists() {
                    out.extend(entries(&load(&path)?, &format!("{}|{p}|", b.id)));
                }
            }
        }
        // Waiting items count as there, so they aren't taken for deleted here.
        let pending: Vec<Entry> = Self::pending(cx)
            .iter()
            .filter(|(k, _)| !(shared && Self::is_default(k)))
            .map(|(k, v)| Entry::new(k.clone(), v.clone()))
            .collect();
        out.extend(pending);
        Ok(out)
    }

    fn write(&self, cx: &mut Context, item: &ItemPlain) -> Result<()> {
        if let Some(id) = shared::id_of_key(&item.key) {
            let targets = shared::targets(&self.env, cx);
            return shared::owe_all(cx, &targets, id, Some(&item.value));
        }
        if let Some((profile, guid)) = firefox_key(&item.key) {
            return self.write_firefox(cx, profile, guid, item);
        }
        let (b, profile, guid) = parse_key(&item.key).context("bad bookmark key")?;
        let Some(path) = self.file(cx, b, profile) else {
            // The browser or profile isn't on this PC: nothing to write.
            return Ok(());
        };
        let prefix = format!("{}|{profile}|", b.id);
        let mut doc = load(&path)?;
        if place(&mut doc, guid, &item.value)? {
            Self::pending(cx).remove(&item.key);
        } else {
            Self::pending(cx).insert(item.key.clone(), item.value.clone());
        }
        Self::settle(cx, &prefix, &mut doc)?;
        save(&path, &mut doc)
    }

    fn delete(&self, cx: &mut Context, key: &str) -> Result<()> {
        if let Some(id) = shared::id_of_key(key) {
            let targets = shared::targets(&self.env, cx);
            return shared::owe_all(cx, &targets, id, None);
        }
        Self::pending(cx).remove(key);
        if let Some((profile, guid)) = firefox_key(key) {
            let Some(path) = self.places(cx, profile) else {
                return Ok(());
            };
            let mut c = places::open(&path)?;
            backup(&path, &c)?;
            places::remove(&mut c, guid)?;
            return Ok(());
        }
        let Some((b, profile, guid)) = parse_key(key) else {
            return Ok(());
        };
        let Some(path) = self.file(cx, b, profile).filter(|p| p.exists()) else {
            return Ok(());
        };
        let mut doc = load(&path)?;
        let mut gone = false;
        for r in ROOTS {
            if take(&mut doc["roots"][r], guid).is_some() {
                gone = true;
                break;
            }
        }
        if gone {
            save(&path, &mut doc)?;
        }
        Ok(())
    }

    fn holds(&self, cx: &Context, key: &str) -> bool {
        // Items of the other scope wait unchanged (never deleted) until the scope comes back.
        let shared = shared::on(cx.setting);
        if shared::id_of_key(key).is_some() {
            return shared && !shared::targets(&self.env, cx).is_empty();
        }
        if shared && Self::is_default(key) {
            return false;
        }
        if let Some((profile, _)) = firefox_key(key) {
            return self.places(cx, profile).is_some() || profiles::removed(cx, profile);
        }
        parse_key(key).is_some_and(|(b, profile, _)| {
            self.file(cx, b, profile).is_some() || profiles::removed(cx, profile)
        })
    }

    fn ready(&self, key: &str) -> bool {
        // Shared items are owed to running browsers and written when each closes.
        if shared::id_of_key(key).is_some() {
            return true;
        }
        if key.starts_with("firefox|") {
            return !running(&firefox::process_names());
        }
        match key.split('|').next().and_then(browser) {
            Some(b) => !running(
                &b.processes
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>(),
            ),
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> Value {
        let mut d = skeleton();
        d["roots"]["bookmark_bar"]["children"] = json!([
            {"guid": "aaaa-1", "id": "4", "name": "News", "type": "folder", "date_added": "1", "children": [
                {"guid": "bbbb-2", "id": "5", "name": "Example", "type": "url", "url": "https://example.org/", "date_added": "2"}
            ]},
            {"guid": "cccc-3", "id": "6", "name": "Ünïcode", "type": "url", "url": "https://example.com/"}
        ]);
        d
    }

    #[test]
    fn reads_and_places_bookmarks() {
        let d = doc();
        let e = entries(&d, "edge|default|");
        let keys: Vec<&str> = e.iter().map(|x| x.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "edge|default|aaaa-1",
                "edge|default|bbbb-2",
                "edge|default|cccc-3"
            ]
        );
        assert_eq!(e[1].value["parent"], "aaaa-1");
        assert_eq!(e[2].value["index"], 1);

        // Move a bookmark into the folder at the top, rename it; add a new one.
        let mut d2 = d.clone();
        let mv = json!({"type": "url", "title": "Unicode", "url": "https://example.com/", "parent": "aaaa-1", "index": 0});
        assert!(place(&mut d2, "cccc-3", &mv).unwrap());
        let e = entries(&d2, "");
        assert_eq!(e[1].key, "cccc-3");
        assert_eq!(e[1].value["title"], "Unicode");
        let add = json!({"type": "url", "title": "New", "url": "https://new.example/", "parent": "root:other", "index": 5});
        assert!(place(&mut d2, "dddd-4", &add).unwrap());
        assert_eq!(d2["roots"]["other"]["children"][0]["id"], "7");
        // A folder that isn't there yet: waits.
        let orphan = json!({"type": "url", "title": "x", "url": "https://x.example/", "parent": "eeee-5", "index": 0});
        assert!(!place(&mut d2, "ffff-6", &orphan).unwrap());
        // Never a script, never a folder inside itself.
        let bad = json!({"type": "url", "title": "x", "url": "javascript:alert(1)", "parent": "root:other"});
        assert!(place(&mut d2, "abcd-7", &bad).is_err());
        let loop_ = json!({"type": "folder", "title": "News", "parent": "aaaa-1"});
        assert!(place(&mut d2, "aaaa-1", &loop_).is_err());
        assert!(checksum(&d2).len() == 32 && checksum(&d2) != checksum(&d));
        // Placing and removing leave the browser's shape alone: no `children` on bookmarks, no
        // root added (found in the GNOME lab run: `"children": null` on every bookmark passed).
        assert!(remove(&mut d2, "dddd-4") && has(&d2, "cccc-3"));
        fn bare(n: &Value) -> bool {
            match n["type"].as_str() {
                Some("url") => n.get("children").is_none(),
                _ => n["children"].as_array().is_some_and(|k| k.iter().all(bare)),
            }
        }
        for r in ROOTS {
            assert!(d2["roots"].get(r).is_none_or(bare), "{r}: {d2}");
        }
        assert_eq!(
            d2["roots"].as_object().unwrap().len(),
            d["roots"].as_object().unwrap().len()
        );
    }

    /// The checksum walks the roots in order, ids, UTF-16 titles and types.
    #[test]
    fn firefox_bookmarks_through_the_provider() {
        let root = std::env::temp_dir().join(format!("mydm-ff-{}", uuid::Uuid::new_v4()));
        let env = Env::under(&root);
        let base = firefox::base(&env).unwrap();
        let prof = base.join("Profiles").join("abc.default-release");
        std::fs::create_dir_all(&prof).unwrap();
        std::fs::write(
            base.join("profiles.ini"),
            "[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc.default-release\nDefault=1\n",
        )
        .unwrap();
        let path = prof.join("places.sqlite");
        places::tests::new_profile(&rusqlite::Connection::open(&path).unwrap());
        let p = Bookmarks::new(env);
        let mut local = Default::default();
        let mut cx = Context {
            platform: "windows",
            setting: &Value::Null,
            local: &mut local,
        };
        let item = |key: &str, v: Value| {
            ItemPlain {
            key: key.into(),
            value: v,
            ..serde_json::from_value(json!({"provider": NAME, "key": "", "value": null, "modified_at": "2026-12-05T00:00:00Z", "device": "d"})).unwrap()
        }
        };
        // The bookmark arrives before its folder: it waits, and still counts as there.
        let bm = json!({"type": "url", "title": "Docs", "url": "https://docs.example/", "parent": "Folder123456", "index": 0});
        p.write(&mut cx, &item("firefox|default|Bookmark1234", bm))
            .unwrap();
        assert!(p
            .read(&mut cx)
            .unwrap()
            .iter()
            .any(|e| e.key == "firefox|default|Bookmark1234"));
        let folder =
            json!({"type": "folder", "title": "Work", "parent": "root:toolbar", "index": 0});
        p.write(&mut cx, &item("firefox|default|Folder123456", folder))
            .unwrap();
        let got = p.read(&mut cx).unwrap();
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[1].value["parent"], "Folder123456");
        assert!(prof.join("places.sqlite.mydm-bak").exists());
        p.delete(&mut cx, "firefox|default|Folder123456").unwrap();
        assert!(p.read(&mut cx).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn checksum_of_an_empty_profile() {
        let mut h = Md5::new();
        for (id, name) in [
            ("1", "Bookmarks bar"),
            ("2", "Other bookmarks"),
            ("3", "Mobile bookmarks"),
        ] {
            h.update(id.as_bytes());
            let t: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            h.update(&t);
            h.update(b"folder");
        }
        let want: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(checksum(&skeleton()), want);
    }

    /// Against the browsers on this machine: the checksum each one wrote matches ours (only the
    /// two digests are compared; nothing of the bookmarks is printed).
    #[test]
    #[ignore]
    fn checksum_matches_installed_browsers() {
        let env = Env::from_os();
        let mut seen = 0;
        for br in &BROWSERS {
            let Some(p) = profiles::default_dir(&env, br.id)
                .map(|d| d.join("Bookmarks"))
                .filter(|p| p.exists())
            else {
                continue;
            };
            let d = load(&p).unwrap();
            if let Some(c) = d["checksum"].as_str() {
                assert_eq!(checksum(&d), c, "{}", br.id);
                seen += 1;
            }
        }
        println!("browsers checked: {seen}");
    }
}
