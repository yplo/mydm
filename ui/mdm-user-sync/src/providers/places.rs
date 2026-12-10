// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Firefox bookmarks in `places.sqlite` (docs/design/user-settings-sync.md, "Browser bookmarks";
//! decision 5: `rusqlite` with bundled SQLite, in `mydm-sync` only).
//!
//! Items are the bookmarks, folders and separators below the menu, toolbar, other-bookmarks and
//! mobile roots (never the tags root), keyed by Firefox's own 12-character GUID; the value is
//! `{type, title, url, parent, index, added}` with `parent` a folder's GUID or `root:menu`,
//! `root:toolbar`, `root:unfiled`, `root:mobile`.
//!
//! Firefox maintains `places.sqlite` with triggers it creates only while it runs, so a write here
//! does their work itself, in one transaction, while Firefox is closed: positions in both folders
//! are kept contiguous, the page row (`moz_places`) is found by `url_hash` and address or added
//! with its origin (`moz_origins`), reversed host and `url_hash` computed as Firefox does, and
//! `foreign_count` follows the bookmarks that use a page. Changed rows get a new `lastModified`
//! and a higher `syncChangeCounter`, and removing a bookmark Firefox Sync already knows leaves a
//! tombstone in `moz_bookmarks_deleted`, so Firefox Sync, where the person uses it, sees the
//! change as its own. Columns are looked up first, so a newer schema with added columns works.

use anyhow::{bail, Context as _, Result};
use rand::Rng;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::path::Path;

/// Roots MyDM syncs: label and Firefox's fixed GUID.
pub const ROOTS: [(&str, &str); 4] = [
    ("menu", "menu________"),
    ("toolbar", "toolbar_____"),
    ("unfiled", "unfiled_____"),
    ("mobile", "mobile______"),
];
const ROOT: &str = "root________";
const TAGS: &str = "tags________";

/// A Firefox GUID: 12 URL-safe base64 characters.
pub fn valid_guid(g: &str) -> bool {
    g.len() == 12
        && g.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// A new Firefox GUID.
pub fn new_guid() -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut r = rand::thread_rng();
    (0..12).map(|_| ABC[r.gen_range(0..64)] as char).collect()
}

/// Mozilla's string hash (`mozilla::HashString` over bytes): rotate left 5, xor, times the
/// golden ratio.
fn hash_bytes(b: &[u8]) -> u32 {
    b.iter().fold(0u32, |h, &c| {
        (h.rotate_left(5) ^ c as u32).wrapping_mul(0x9E37_79B9)
    })
}

/// `moz_places.url_hash` as Firefox computes it: the address's hash (first 1500 bytes) in the low
/// 32 bits and the low 16 bits of its scheme's hash above them.
pub fn hash_url(url: &str) -> i64 {
    let b = url.as_bytes();
    let h = hash_bytes(&b[..b.len().min(1500)]) as u64;
    let prefix = b
        .iter()
        .take(50)
        .position(|&c| c == b':')
        .map(|i| (hash_bytes(&b[..i]) as u64 & 0xFFFF) << 32)
        .unwrap_or(0);
    prefix.wrapping_add(h) as i64
}

/// Only addresses Firefox opens as a page or a saved search, never `javascript:`, `data:` or
/// `file:`.
pub fn safe_url(u: &str) -> bool {
    let l = u.to_ascii_lowercase();
    u.len() <= 8192
        && ["http://", "https://", "ftp://", "about:", "place:"]
            .iter()
            .any(|p| l.starts_with(p))
}

/// Prefix (`https://`) and host (`www.example.com:8080`, lower case) of an address with a host.
fn origin(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let auth = rest.split(['/', '?', '#']).next()?;
    let host = auth.rsplit('@').next()?.to_ascii_lowercase();
    (!host.is_empty()).then(|| (format!("{}://", scheme.to_ascii_lowercase()), host))
}

/// Firefox's `rev_host`: the host without its port, reversed, ending in a dot.
fn rev_host(url: &str) -> String {
    let Some((_, host)) = origin(url) else {
        return String::new();
    };
    let bare = if host.starts_with('[') {
        host.split_inclusive(']').next().unwrap_or(&host)
    } else {
        match host.rsplit_once(':') {
            Some((h, p)) if p.bytes().all(|c| c.is_ascii_digit()) => h,
            _ => &host,
        }
    };
    bare.chars().rev().collect::<String>() + "."
}

/// Microseconds since 1970 (Firefox's PRTime).
fn now() -> i64 {
    chrono::Utc::now().timestamp_micros()
}

fn has_col(conn: &Connection, table: &str, col: &str) -> bool {
    conn.prepare(&format!(
        "SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1"
    ))
    .and_then(|mut s| s.exists([col]))
    .unwrap_or(false)
}

fn has_table(conn: &Connection, table: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table],
        |_| Ok(()),
    )
    .is_ok()
}

/// Opens `places.sqlite` (or a copy of it) the way the provider uses it.
pub fn open(path: &Path) -> Result<Connection> {
    let c = Connection::open(path).context("opening places.sqlite")?;
    c.busy_timeout(std::time::Duration::from_secs(2))?;
    // A file Firefox has never made isn't a profile's bookmarks.
    if !has_table(&c, "moz_bookmarks") || !has_table(&c, "moz_places") {
        bail!("places.sqlite has no bookmarks tables");
    }
    Ok(c)
}

fn id_of(conn: &Connection, guid: &str) -> Result<Option<i64>> {
    Ok(conn
        .query_row(
            "SELECT id FROM moz_bookmarks WHERE guid = ?1",
            [guid],
            |r| r.get(0),
        )
        .optional()?)
}

/// id, type, GUID, title, position, date added, address.
type Row = (
    i64,
    i64,
    String,
    Option<String>,
    i64,
    Option<i64>,
    Option<String>,
);

/// Every bookmark, folder and separator below the synced roots: (GUID, value).
pub fn entries(conn: &Connection) -> Result<Vec<(String, Value)>> {
    fn walk(
        conn: &Connection,
        parent: i64,
        label: &str,
        depth: usize,
        out: &mut Vec<(String, Value)>,
    ) -> Result<()> {
        if depth > 64 {
            return Ok(());
        }
        let mut st = conn.prepare_cached(
            "SELECT b.id, b.type, b.guid, b.title, b.position, b.dateAdded, p.url
             FROM moz_bookmarks b LEFT JOIN moz_places p ON p.id = b.fk
             WHERE b.parent = ?1 ORDER BY b.position",
        )?;
        let rows: Vec<Row> = st
            .query_map([parent], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        for (id, ty, guid, title, pos, added, url) in rows {
            if !valid_guid(&guid) {
                continue;
            }
            let kind = match ty {
                1 => "url",
                2 => "folder",
                3 => "separator",
                _ => continue,
            };
            let mut v = json!({
                "type": kind,
                "title": title.unwrap_or_default(),
                "parent": label,
                "index": pos,
            });
            if kind == "url" {
                v["url"] = url.unwrap_or_default().into();
            }
            if let Some(a) = added {
                v["added"] = a.to_string().into();
            }
            out.push((guid.clone(), v));
            if kind == "folder" {
                walk(conn, id, &guid, depth + 1, out)?;
            }
        }
        Ok(())
    }
    let mut out = vec![];
    for (label, guid) in ROOTS {
        if let Some(id) = id_of(conn, guid)? {
            walk(conn, id, &format!("root:{label}"), 0, &mut out)?;
        }
    }
    Ok(out)
}

/// The folder ids from `id` up to the top, `id` first.
fn ancestors(conn: &Connection, id: i64) -> Result<Vec<(i64, String)>> {
    let mut out = vec![];
    let mut cur = Some(id);
    while let Some(i) = cur {
        if out.len() > 128 {
            bail!("bookmark folders nest too deep");
        }
        let row: Option<(i64, String)> = conn
            .query_row(
                "SELECT parent, guid FROM moz_bookmarks WHERE id = ?1",
                [i],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((parent, guid)) = row else { break };
        out.push((i, guid));
        cur = (parent > 0).then_some(parent);
    }
    Ok(out)
}

/// The folder a synced parent names; `None` when it isn't here (yet).
fn parent_id(conn: &Connection, parent: &str) -> Result<Option<i64>> {
    if let Some(label) = parent.strip_prefix("root:") {
        return match ROOTS.iter().find(|(l, _)| *l == label) {
            Some((_, g)) => id_of(conn, g),
            None => bail!("unknown bookmarks root {label}"),
        };
    }
    if !valid_guid(parent) {
        bail!("bad folder id");
    }
    Ok(conn
        .query_row(
            "SELECT id FROM moz_bookmarks WHERE guid = ?1 AND type = 2",
            [parent],
            |r| r.get(0),
        )
        .optional()?)
}

/// Finds the page row for `url` or adds it (with its origin), as Firefox's triggers would.
fn page(conn: &Connection, url: &str) -> Result<i64> {
    let h = hash_url(url);
    if let Some(id) = conn
        .query_row(
            "SELECT id FROM moz_places WHERE url_hash = ?1 AND url = ?2",
            params![h, url],
            |r| r.get(0),
        )
        .optional()?
    {
        return Ok(id);
    }
    let mut origin_id: Option<i64> = None;
    if let (Some((prefix, host)), true) = (origin(url), has_table(conn, "moz_origins")) {
        conn.execute(
            "INSERT INTO moz_origins (prefix, host, frecency) VALUES (?1, ?2, 0)
             ON CONFLICT (prefix, host) DO NOTHING",
            params![prefix, host],
        )?;
        origin_id = conn
            .query_row(
                "SELECT id FROM moz_origins WHERE prefix = ?1 AND host = ?2",
                params![prefix, host],
                |r| r.get(0),
            )
            .optional()?;
        if has_col(conn, "moz_origins", "recalc_frecency") {
            conn.execute(
                "UPDATE moz_origins SET recalc_frecency = 1 WHERE id = ?1",
                [origin_id],
            )?;
        }
    }
    conn.execute(
        "INSERT INTO moz_places (url, rev_host, hidden, typed, frecency, guid, foreign_count, url_hash)
         VALUES (?1, ?2, 0, 0, 1, ?3, 0, ?4)",
        params![url, rev_host(url), new_guid(), h],
    )?;
    let id = conn.last_insert_rowid();
    if has_col(conn, "moz_places", "origin_id") {
        conn.execute(
            "UPDATE moz_places SET origin_id = ?1 WHERE id = ?2",
            params![origin_id, id],
        )?;
    }
    if has_col(conn, "moz_places", "recalc_frecency") {
        conn.execute(
            "UPDATE moz_places SET recalc_frecency = 1 WHERE id = ?1",
            [id],
        )?;
    }
    Ok(id)
}

fn touch(conn: &Connection, id: i64, t: i64) -> Result<()> {
    conn.execute(
        "UPDATE moz_bookmarks SET lastModified = ?1, syncChangeCounter = syncChangeCounter + 1
         WHERE id = ?2",
        params![t, id],
    )?;
    Ok(())
}

/// Puts one synced item into the bookmarks; `false` when its folder isn't there yet.
pub fn place(conn: &mut Connection, guid: &str, v: &Value) -> Result<bool> {
    if !valid_guid(guid) || guid == ROOT || guid == TAGS || ROOTS.iter().any(|(_, g)| *g == guid) {
        bail!("not a bookmark id");
    }
    let ty: i64 = match v["type"].as_str() {
        Some("url") => 1,
        Some("folder") => 2,
        Some("separator") => 3,
        _ => bail!("not a bookmark"),
    };
    let parent = v["parent"].as_str().context("no folder")?;
    let title: String = v["title"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(4096)
        .collect();
    let url = v["url"].as_str().unwrap_or_default();
    if ty == 1 && !safe_url(url) {
        bail!("not a web address");
    }
    let tx = conn.transaction()?;
    let Some(dest) = parent_id(&tx, parent)? else {
        return Ok(false);
    };
    let up = ancestors(&tx, dest)?;
    if up.iter().any(|(_, g)| g == TAGS) {
        bail!("bookmarks never go into the tags folder");
    }
    if up.iter().any(|(_, g)| g == guid) {
        bail!("a folder can't move into itself");
    }
    let t = now();
    let fk = if ty == 1 { Some(page(&tx, url)?) } else { None };
    let old: Option<(i64, i64, i64, i64, Option<i64>)> = tx
        .query_row(
            "SELECT id, type, parent, position, fk FROM moz_bookmarks WHERE guid = ?1",
            [guid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let me = match old {
        Some((id, old_ty, old_parent, old_pos, old_fk)) => {
            if old_ty != ty {
                bail!("a bookmark can't change into a folder or back");
            }
            // Out of its old folder: the ones after it move up.
            tx.execute(
                "UPDATE moz_bookmarks SET position = position - 1
                 WHERE parent = ?1 AND position > ?2 AND id <> ?3",
                params![old_parent, old_pos, id],
            )?;
            if old_fk != fk {
                if let Some(f) = old_fk {
                    tx.execute(
                        "UPDATE moz_places SET foreign_count = foreign_count - 1 WHERE id = ?1",
                        [f],
                    )?;
                }
                if let Some(f) = fk {
                    tx.execute(
                        "UPDATE moz_places SET foreign_count = foreign_count + 1 WHERE id = ?1",
                        [f],
                    )?;
                }
            }
            tx.execute(
                "UPDATE moz_bookmarks SET parent = ?1, position = -1, title = ?2, fk = ?3 WHERE id = ?4",
                params![dest, title, fk, id],
            )?;
            // The added date is part of the value: keep it in step, or the next read differs.
            if let Some(a) = v["added"]
                .as_str()
                .and_then(|a| a.parse::<i64>().ok())
                .filter(|a| *a > 0 && *a <= t)
            {
                tx.execute(
                    "UPDATE moz_bookmarks SET dateAdded = ?1 WHERE id = ?2",
                    params![a, id],
                )?;
            }
            touch(&tx, id, t)?;
            if old_parent != dest {
                touch(&tx, old_parent, t)?;
            }
            id
        }
        None => {
            let added = v["added"]
                .as_str()
                .and_then(|a| a.parse::<i64>().ok())
                .filter(|a| *a > 0 && *a <= t)
                .unwrap_or(t);
            tx.execute(
                "INSERT INTO moz_bookmarks
                   (type, fk, parent, position, title, dateAdded, lastModified, guid,
                    syncStatus, syncChangeCounter)
                 VALUES (?1, ?2, ?3, -1, ?4, ?5, ?6, ?7, 1, 1)",
                params![ty, fk, dest, title, added, t, guid],
            )?;
            if let Some(f) = fk {
                tx.execute(
                    "UPDATE moz_places SET foreign_count = foreign_count + 1 WHERE id = ?1",
                    [f],
                )?;
            }
            tx.last_insert_rowid()
        }
    };
    // Into the new folder at its index; the ones from there on move down.
    let n: i64 = tx.query_row(
        "SELECT count(*) FROM moz_bookmarks WHERE parent = ?1 AND id <> ?2",
        params![dest, me],
        |r| r.get(0),
    )?;
    let at = v["index"].as_i64().unwrap_or(i64::MAX).clamp(0, n);
    tx.execute(
        "UPDATE moz_bookmarks SET position = position + 1
         WHERE parent = ?1 AND position >= ?2 AND id <> ?3",
        params![dest, at, me],
    )?;
    tx.execute(
        "UPDATE moz_bookmarks SET position = ?1 WHERE id = ?2",
        params![at, me],
    )?;
    touch(&tx, dest, t)?;
    tx.commit()?;
    Ok(true)
}

/// The children of a folder (`root:<label>` or a GUID) in order: (GUID, type 1 bookmark, 2
/// folder, 3 separator); `None` when the folder isn't here.
pub fn children(conn: &Connection, parent: &str) -> Result<Option<Vec<(String, i64)>>> {
    let Some(id) = parent_id(conn, parent)? else {
        return Ok(None);
    };
    let mut st = conn.prepare_cached(
        "SELECT guid, type FROM moz_bookmarks WHERE parent = ?1 ORDER BY position",
    )?;
    let rows = st
        .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(rows))
}

/// Removes a bookmark, or a folder with everything in it; `false` when it isn't here.
pub fn remove(conn: &mut Connection, guid: &str) -> Result<bool> {
    if !valid_guid(guid) || guid == ROOT || guid == TAGS || ROOTS.iter().any(|(_, g)| *g == guid) {
        return Ok(false);
    }
    let tx = conn.transaction()?;
    let Some((id, parent, pos)): Option<(i64, i64, i64)> = tx
        .query_row(
            "SELECT id, parent, position FROM moz_bookmarks WHERE guid = ?1",
            [guid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
    else {
        return Ok(false);
    };
    if ancestors(&tx, parent)?.iter().any(|(_, g)| g == TAGS) {
        return Ok(false);
    }
    // The subtree, folder by folder.
    let mut ids = vec![id];
    let mut i = 0;
    while i < ids.len() {
        let mut st = tx.prepare_cached("SELECT id FROM moz_bookmarks WHERE parent = ?1")?;
        let kids: Vec<i64> = st
            .query_map([ids[i]], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        ids.extend(kids);
        i += 1;
        if ids.len() > 100_000 {
            bail!("too many bookmarks in one folder tree");
        }
    }
    let t = now();
    let tombstones = has_table(&tx, "moz_bookmarks_deleted");
    for b in &ids {
        let (fk, g, status): (Option<i64>, String, i64) = tx.query_row(
            "SELECT fk, guid, syncStatus FROM moz_bookmarks WHERE id = ?1",
            [b],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        if let Some(f) = fk {
            tx.execute(
                "UPDATE moz_places SET foreign_count = foreign_count - 1 WHERE id = ?1",
                [f],
            )?;
        }
        // Firefox Sync knows it (status NORMAL): leave it the tombstone Firefox would.
        if tombstones && status == 2 {
            tx.execute(
                "INSERT OR REPLACE INTO moz_bookmarks_deleted (guid, dateRemoved) VALUES (?1, ?2)",
                params![g, t],
            )?;
        }
    }
    for b in ids.iter().rev() {
        tx.execute("DELETE FROM moz_bookmarks WHERE id = ?1", [b])?;
    }
    tx.execute(
        "UPDATE moz_bookmarks SET position = position - 1 WHERE parent = ?1 AND position > ?2",
        params![parent, pos],
    )?;
    touch(&tx, parent, t)?;
    tx.commit()?;
    Ok(true)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// The tables and roots of a new Firefox profile (the columns this code uses, as Firefox
    /// creates them).
    pub fn new_profile(conn: &Connection) {
        conn.execute_batch(
            "CREATE TABLE moz_origins (id INTEGER PRIMARY KEY, prefix TEXT NOT NULL,
               host TEXT NOT NULL, frecency INTEGER NOT NULL, recalc_frecency INTEGER NOT NULL DEFAULT 0,
               alt_frecency INTEGER, recalc_alt_frecency INTEGER NOT NULL DEFAULT 0,
               UNIQUE (prefix, host));
             CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
               rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL,
               typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL,
               last_visit_date INTEGER, guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL,
               url_hash INTEGER DEFAULT 0 NOT NULL, description TEXT, preview_image_url TEXT,
               site_name TEXT, origin_id INTEGER REFERENCES moz_origins(id),
               recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER,
               recalc_alt_frecency INTEGER NOT NULL DEFAULT 0);
             CREATE UNIQUE INDEX moz_places_guid_uniqueindex ON moz_places (guid);
             CREATE INDEX moz_places_url_hashindex ON moz_places (url_hash);
             CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER DEFAULT NULL,
               parent INTEGER, position INTEGER, title LONGVARCHAR, keyword_id INTEGER,
               folder_type TEXT, dateAdded INTEGER, lastModified INTEGER, guid TEXT,
               syncStatus INTEGER NOT NULL DEFAULT 0, syncChangeCounter INTEGER NOT NULL DEFAULT 1);
             CREATE UNIQUE INDEX moz_bookmarks_guid_uniqueindex ON moz_bookmarks (guid);
             CREATE TABLE moz_bookmarks_deleted (guid TEXT PRIMARY KEY, dateRemoved INTEGER NOT NULL DEFAULT 0);
             INSERT INTO moz_bookmarks (id, type, parent, position, title, guid) VALUES
               (1, 2, 0, 0, '', 'root________'),
               (2, 2, 1, 0, 'menu', 'menu________'),
               (3, 2, 1, 1, 'toolbar', 'toolbar_____'),
               (4, 2, 1, 2, 'tags', 'tags________'),
               (5, 2, 1, 3, 'unfiled', 'unfiled_____'),
               (6, 2, 1, 4, 'mobile', 'mobile______');",
        )
        .unwrap();
    }

    fn mem() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        new_profile(&c);
        c
    }

    fn positions(c: &Connection, parent: &str) -> Vec<(String, i64)> {
        let mut st = c
            .prepare(
                "SELECT b.guid, b.position FROM moz_bookmarks b JOIN moz_bookmarks p ON p.id = b.parent
                 WHERE p.guid = ?1 ORDER BY b.position",
            )
            .unwrap();
        st.query_map([parent], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    #[test]
    fn url_hashes_match_firefox() {
        // Published values of mozilla::places::HashURL.
        assert_eq!(hash_url("http://www.example.com"), 0x7226_2c1a_3496);
        assert_eq!(
            hash_url("http://user:pass@foo:21/bar;par?b#c"),
            0x7226_61d2_18a7
        );
        assert_eq!(
            hash_url("https://github.com/mozilla/application-services/"),
            0x2b12_e7bd_7fcd
        );
        assert_eq!(hash_url("place:transition=7&sort=4"), 0xf434_ac2b_2daf);
        assert_eq!(hash_url("www.example.com"), 0x8b14_9337);
        let long = format!("data:image/png;base64,{}", "iVBORw0KGgoAAA".repeat(500));
        assert_eq!(hash_url(&long), 0x9736_d65d_86d9);
    }

    #[test]
    fn hosts_and_origins() {
        assert_eq!(
            rev_host("https://www.Example.com:8443/a"),
            "moc.elpmaxe.www."
        );
        assert_eq!(rev_host("place:sort=4"), "");
        assert_eq!(
            origin("https://u:p@Foo.example:21/x"),
            Some(("https://".into(), "foo.example:21".into()))
        );
    }

    #[test]
    fn bookmarks_go_in_move_and_go_away() {
        let mut c = mem();
        let folder =
            json!({"type": "folder", "title": "Work", "parent": "root:toolbar", "index": 0});
        let a = json!({"type": "url", "title": "A", "url": "https://a.example/", "parent": "Fold3r______", "index": 0});
        let b = json!({"type": "url", "title": "B", "url": "https://a.example/", "parent": "Fold3r______", "index": 0});
        // The bookmark waits until its folder exists.
        assert!(!place(&mut c, "BookmarkA___", &a).unwrap());
        assert!(place(&mut c, "Fold3r______", &folder).unwrap());
        assert!(place(&mut c, "BookmarkA___", &a).unwrap());
        assert!(place(&mut c, "BookmarkB___", &b).unwrap());
        assert_eq!(
            positions(&c, "Fold3r______"),
            [
                ("BookmarkB___".to_string(), 0),
                ("BookmarkA___".to_string(), 1)
            ]
        );
        // One page row for both, counted twice, with the hash Firefox looks it up by.
        let (n, fc, h): (i64, i64, i64) = c
            .query_row(
                "SELECT count(*), max(foreign_count), max(url_hash) FROM moz_places",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((n, fc, h), (1, 2, hash_url("https://a.example/")));
        let o: i64 = c
            .query_row(
                "SELECT count(*) FROM moz_origins WHERE prefix = 'https://' AND host = 'a.example'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(o, 1);

        let got = entries(&c).unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].1["parent"], "root:toolbar");
        assert_eq!(got[1].1["title"], "B");

        // Moved to the menu with another address: both folders stay contiguous.
        let moved = json!({"type": "url", "title": "B2", "url": "https://b.example/", "parent": "root:menu", "index": 5});
        assert!(place(&mut c, "BookmarkB___", &moved).unwrap());
        assert_eq!(
            positions(&c, "Fold3r______"),
            [("BookmarkA___".to_string(), 0)]
        );
        assert_eq!(
            positions(&c, "menu________"),
            [("BookmarkB___".to_string(), 0)]
        );
        let fc: i64 = c
            .query_row(
                "SELECT foreign_count FROM moz_places WHERE url = 'https://a.example/'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(fc, 1);

        // A folder can't go into itself; bookmarks never go into tags; no javascript:.
        let inside =
            json!({"type": "folder", "title": "Work", "parent": "Fold3r______", "index": 0});
        assert!(place(&mut c, "Fold3r______", &inside).is_err());
        assert!(place(
            &mut c,
            "Js__________",
            &json!({"type": "url", "url": "javascript:alert(1)", "parent": "root:menu"})
        )
        .is_err());
        assert!(place(
            &mut c,
            "Tagged______",
            &json!({"type": "url", "url": "https://t.example/", "parent": "tags________"})
        )
        .is_err());
        assert!(place(&mut c, "toolbar_____", &folder).is_err());

        // Firefox Sync knew the folder: removing it leaves tombstones and frees the page.
        c.execute(
            "UPDATE moz_bookmarks SET syncStatus = 2 WHERE guid = 'Fold3r______'",
            [],
        )
        .unwrap();
        assert!(remove(&mut c, "Fold3r______").unwrap());
        assert!(positions(&c, "toolbar_____").is_empty());
        assert_eq!(entries(&c).unwrap().len(), 1);
        let (t, fc): (i64, i64) = c
            .query_row(
                "SELECT (SELECT count(*) FROM moz_bookmarks_deleted),
                        (SELECT foreign_count FROM moz_places WHERE url = 'https://a.example/')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((t, fc), (1, 0));
        assert!(!remove(&mut c, "menu________").unwrap());
        assert!(!remove(&mut c, "Fold3r______").unwrap());
    }
}
