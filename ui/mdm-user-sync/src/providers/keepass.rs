// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `keepass.databases@1`: KeePass databases synced as they are (docs/design/user-settings-sync.md,
//! "KeePass").
//!
//! A `.kdbx` file stays encrypted under its own master key; MyDM never opens it, asks for its
//! password or reads an entry. Which files: the ones the person picked (`mydm-sync keepass add`)
//! and those matching the policy's `keepass_files` patterns. The item key is the file name, so
//! `Passwords.kdbx` in Documents on Windows and in `~/Documents` on Linux are the same database.
//!
//! Items: a head `<name>` (`{sha256, size, parts}`, plus `key_file` when the person ticked the
//! database's key file and the policy allows it), parts `<name>@<hash>#<n>` of at most
//! [`super::PART_BYTES`] and the key file `<name>|key@<hash>`. Part keys carry the content hash,
//! so parts of two versions never mix; a database is written only once every part is there and
//! the whole file matches the head's hash and starts like a KDBX file.
//!
//! Writing: atomically (temporary file, then rename) with the previous file kept as
//! `<name>.mydm-bak`, never while KeePass 2's save lock (`<name>.lock`) is there. When the file
//! here changed since it was last synced and the other device's version wins, this device's copy
//! is kept beside it as `<stem> (this device, <date>).kdbx` for KeePass's own Synchronize, so no
//! entry is lost. A key file is written only where no other file has its name. A database
//! removed from sync on another device stops syncing here too; the file stays.

use super::apps::{glob, Env};
use super::{Context, Entry, Provider, PART_BYTES};
use anyhow::{bail, Result};
use base64::Engine;
use mdm_core::user_sync::ItemPlain;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const NAME: &str = "keepass.databases@1";
/// Databases the person picked: file name -> `{path, key_file}`.
pub const PICKED: &str = "keepass.databases@1#picked";
/// Items received and not written yet.
const PENDING: &str = "keepass.databases@1#pending";
/// What this device last synced: file name -> SHA-256 of the database.
const SYNCED: &str = "keepass.databases@1#synced";
/// Largest database synced.
pub const MAX_DATABASE: usize = 32 * 1024 * 1024;
/// Largest key file synced.
pub const MAX_KEY_FILE: usize = 64 * 1024;

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// KDBX 2, 3 and 4 start with these two signatures.
pub fn is_kdbx(b: &[u8]) -> bool {
    b.len() >= 12 && b[..4] == [0x03, 0xD9, 0xA2, 0x9A] && b[4..8] == [0x67, 0xFB, 0x4B, 0xB5]
}

/// A database's file name as an item key: `*.kdbx`, no folders, nothing hidden.
pub fn valid_name(n: &str) -> bool {
    n.len() > 5
        && n.len() <= 200
        && n.to_ascii_lowercase().ends_with(".kdbx")
        && !n.starts_with('.')
        && !n.contains(['/', '\\', ':', '|', '@', '#'])
        && !n.chars().any(char::is_control)
}

fn file_name(p: &Path) -> Option<String> {
    let n = p.file_name()?.to_str()?.to_string();
    valid_name(&n).then_some(n)
}

/// The entries of one database (and its key file).
pub fn split(name: &str, db: &[u8], key_file: Option<(&str, &[u8])>) -> Option<Vec<Entry>> {
    if !is_kdbx(db) || db.len() > MAX_DATABASE {
        return None;
    }
    let sha = hex(&Sha256::digest(db));
    let parts: Vec<&[u8]> = db.chunks(PART_BYTES).collect();
    let mut head = json!({"sha256": sha, "size": db.len(), "parts": parts.len()});
    let mut out = vec![];
    if let Some((kname, kb)) = key_file.filter(|(_, b)| b.len() <= MAX_KEY_FILE) {
        let ksha = hex(&Sha256::digest(kb));
        head["key_file"] = json!({"name": kname, "sha256": ksha, "size": kb.len()});
        out.push(Entry::new(
            format!("{name}|key@{}", &ksha[..16]),
            json!({"data": b64().encode(kb)}),
        ));
    }
    for (i, p) in parts.iter().enumerate() {
        out.push(Entry::new(
            format!("{name}@{}#{i}", &sha[..16]),
            json!({"data": b64().encode(p)}),
        ));
    }
    out.insert(0, Entry::new(name, head));
    Some(out)
}

/// The database from its head and the items received, when all parts are there and match.
pub fn join(name: &str, head: &Value, items: &BTreeMap<String, Value>) -> Option<Vec<u8>> {
    let n = head["parts"].as_u64()? as usize;
    let size = head["size"].as_u64()? as usize;
    let sha = head["sha256"].as_str()?;
    if n == 0 || size > MAX_DATABASE || n > MAX_DATABASE / PART_BYTES + 1 || sha.len() != 64 {
        return None;
    }
    let mut b = Vec::with_capacity(size);
    for i in 0..n {
        let part = items.get(&format!("{name}@{}#{i}", &sha[..16]))?;
        b.extend(b64().decode(part["data"].as_str()?).ok()?);
    }
    (b.len() == size && hex(&Sha256::digest(&b)) == sha && is_kdbx(&b)).then_some(b)
}

/// The key file of a head, when it was received and matches.
fn join_key(
    name: &str,
    head: &Value,
    items: &BTreeMap<String, Value>,
) -> Option<(String, Vec<u8>)> {
    let k = &head["key_file"];
    let kname = k["name"].as_str()?;
    let sha = k["sha256"].as_str().filter(|s| s.len() == 64)?;
    if !valid_key_name(kname) {
        return None;
    }
    let b = b64()
        .decode(items.get(&format!("{name}|key@{}", &sha[..16]))?["data"].as_str()?)
        .ok()?;
    (b.len() <= MAX_KEY_FILE && hex(&Sha256::digest(&b)) == sha).then(|| (kname.to_string(), b))
}

fn valid_key_name(n: &str) -> bool {
    let l = n.to_ascii_lowercase();
    (l.ends_with(".keyx") || l.ends_with(".key"))
        && n.len() <= 200
        && !n.starts_with('.')
        && !n.contains(['/', '\\', ':'])
        && !n.chars().any(char::is_control)
}

/// KeePass 2 holds `<file>.lock` while it saves.
fn saving(p: &Path) -> bool {
    let mut l = p.as_os_str().to_owned();
    l.push(".lock");
    Path::new(&l).exists()
}

fn sibling(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Writes atomically: a temporary file beside it, then a rename over the old one.
fn replace(p: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = sibling(p, ".mydm-tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if let Err(e) = std::fs::rename(&tmp, p) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

pub struct KeePass {
    env: Env,
    /// Policy `keepass_files`: `${DOCUMENTS}/*.kdbx` and the like.
    patterns: Vec<String>,
    /// Policy `keepass_key_files` = `person_chooses`.
    key_files: bool,
}

impl KeePass {
    pub fn from_setting(setting: &Value, env: Env) -> KeePass {
        KeePass {
            env,
            patterns: setting["keepass_files"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect(),
            key_files: setting["keepass_key_files"] == "person_chooses",
        }
    }

    /// Files the policy's patterns name here.
    fn pattern_matches(&self) -> Vec<PathBuf> {
        let mut out = vec![];
        for pat in &self.patterns {
            let pat = pat.replace('\\', "/");
            let (dir, file) = pat.rsplit_once('/').unwrap_or(("", &pat));
            let Some(dir) = self.env.resolve(dir) else {
                continue;
            };
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if e.path().is_file() && glob(file, &n) && valid_name(&n) {
                    out.push(e.path());
                }
            }
        }
        out
    }

    /// Every database this device syncs: name -> (path, key file path).
    fn databases(&self, cx: &Context) -> BTreeMap<String, (PathBuf, Option<PathBuf>)> {
        self.databases_in(cx.local)
    }

    /// [`Self::databases`] from the local state alone (`mydm-sync keepass merge`).
    pub fn databases_in(
        &self,
        local: &BTreeMap<String, BTreeMap<String, Value>>,
    ) -> BTreeMap<String, (PathBuf, Option<PathBuf>)> {
        let mut out = BTreeMap::new();
        for p in self.pattern_matches() {
            if let Some(n) = file_name(&p) {
                out.insert(n, (p, None));
            }
        }
        for (n, v) in local.get(PICKED).into_iter().flatten() {
            if let Some(p) = v["path"].as_str() {
                let key = v["key_file"].as_str().filter(|_| self.key_files);
                out.insert(n.clone(), (PathBuf::from(p), key.map(PathBuf::from)));
            }
        }
        out
    }

    /// Where a database received from another device goes.
    fn target(&self, cx: &Context, name: &str) -> Option<PathBuf> {
        if let Some((p, _)) = self.databases(cx).remove(name) {
            return Some(p);
        }
        for pat in &self.patterns {
            let pat = pat.replace('\\', "/");
            let (dir, file) = pat.rsplit_once('/').unwrap_or(("", &pat));
            if glob(file, name) {
                if let Some(d) = self.env.resolve(dir) {
                    return Some(d.join(name));
                }
            }
        }
        self.env.roots.get("DOCUMENTS").map(|d| d.join(name))
    }

    fn map<'a>(cx: &'a mut Context, which: &str) -> &'a mut BTreeMap<String, Value> {
        cx.local.entry(which.to_string()).or_default()
    }

    /// Writes every database whose parts are all here.
    fn settle(&self, cx: &mut Context) -> Result<()> {
        let pend = Self::map(cx, PENDING).clone();
        for (name, head) in pend.iter().filter(|(k, _)| valid_name(k)) {
            let Some(db) = join(name, head, &pend) else {
                continue;
            };
            let Some(path) = self.target(cx, name) else {
                continue;
            };
            if saving(&path) {
                continue;
            }
            let sha = hex(&Sha256::digest(&db));
            let here = std::fs::read(&path).ok();
            let synced = Self::map(cx, SYNCED).get(name).cloned();
            if here.as_deref().map(|b| hex(&Sha256::digest(b))) != Some(sha.clone()) {
                if let Some(old) = &here {
                    let old_sha = hex(&Sha256::digest(old));
                    // Changed here since the last sync: keep this device's copy beside it.
                    if synced.as_ref().and_then(Value::as_str) != Some(old_sha.as_str()) {
                        let stem = name[..name.len() - 5].to_string();
                        let day = chrono::Local::now().format("%Y-%m-%d %H%M");
                        let copy = path.with_file_name(format!("{stem} (this device, {day}).kdbx"));
                        std::fs::write(copy, old)?;
                    }
                    std::fs::write(sibling(&path, ".mydm-bak"), old)?;
                }
                if let Some(d) = path.parent() {
                    std::fs::create_dir_all(d)?;
                }
                replace(&path, &db)?;
            }
            let mut pick = json!({"path": path.to_string_lossy()});
            if self.key_files {
                if let Some((kname, kb)) = join_key(name, head, &pend) {
                    let kp = path.with_file_name(&kname);
                    let same = std::fs::read(&kp).ok().map(|b| b == kb);
                    if same.is_none() {
                        replace(&kp, &kb)?;
                    }
                    if same != Some(false) {
                        pick["key_file"] = json!(kp.to_string_lossy());
                    }
                }
            }
            Self::map(cx, SYNCED).insert(name.clone(), json!(sha));
            Self::map(cx, PICKED).insert(name.clone(), pick);
            let prefix = (format!("{name}@"), format!("{name}|"));
            Self::map(cx, PENDING)
                .retain(|k, _| k != name && !k.starts_with(&prefix.0) && !k.starts_with(&prefix.1));
        }
        Ok(())
    }
}

/// The copies of this device's changes kept beside `db` when another version won
/// (`<stem> (this device, <date>).kdbx`), oldest first.
pub fn conflict_copies(db: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (db.parent(), file_name(db)) else {
        return vec![];
    };
    let prefix = format!("{} (this device, ", &name[..name.len() - 5]);
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with(&prefix) && n.ends_with(").kdbx") && e.path().is_file()
        })
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

/// `keepassxc-cli` on this device, if KeePassXC is installed.
pub fn keepassxc_cli() -> Option<PathBuf> {
    let exe = if cfg!(windows) {
        "keepassxc-cli.exe"
    } else {
        "keepassxc-cli"
    };
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    if cfg!(windows) {
        for v in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(d) = std::env::var_os(v) {
                dirs.push(PathBuf::from(d).join("KeePassXC"));
            }
        }
    }
    dirs.into_iter().map(|d| d.join(exe)).find(|p| p.is_file())
}

/// Arguments of `keepassxc-cli merge`: `copy` merged into `db` (entry by entry: newer wins, the
/// older version goes into the entry's history), both opened with the same credentials, which
/// KeePassXC asks the person for itself.
pub fn merge_args(db: &Path, copy: &Path, key_file: Option<&Path>) -> Vec<std::ffi::OsString> {
    let mut a: Vec<std::ffi::OsString> = vec!["merge".into(), "--same-credentials".into()];
    if let Some(k) = key_file {
        a.push("--key-file".into());
        a.push(k.into());
    }
    a.push(db.into());
    a.push(copy.into());
    a
}

/// Whether KeePass 2 is saving `db` right now.
pub fn is_saving(db: &Path) -> bool {
    saving(db)
}

/// Adds a database the person picked (`mydm-sync keepass add`).
pub fn pick(
    local: &mut BTreeMap<String, BTreeMap<String, Value>>,
    path: &Path,
    key_file: Option<&Path>,
) -> Result<String> {
    let Some(name) = file_name(path) else {
        bail!("pick a .kdbx file");
    };
    let b = std::fs::read(path)?;
    if !is_kdbx(&b) {
        bail!("{} is not a KeePass 2 database (.kdbx)", path.display());
    }
    if b.len() > MAX_DATABASE {
        bail!(
            "{} is larger than {} MB",
            path.display(),
            MAX_DATABASE >> 20
        );
    }
    let abs = std::path::absolute(path)?;
    let mut v = json!({"path": abs.to_string_lossy()});
    if let Some(k) = key_file {
        if !k
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(valid_key_name)
        {
            bail!("a key file ends in .keyx or .key");
        }
        if std::fs::metadata(k)?.len() as usize > MAX_KEY_FILE {
            bail!("the key file is larger than 64 KB");
        }
        v["key_file"] = json!(std::path::absolute(k)?.to_string_lossy());
    }
    local
        .entry(PICKED.into())
        .or_default()
        .insert(name.clone(), v);
    Ok(name)
}

impl Provider for KeePass {
    fn name(&self) -> &'static str {
        NAME
    }

    fn read(&self, cx: &mut Context) -> Result<Vec<Entry>> {
        self.settle(cx)?;
        let mut out = vec![];
        let pend = Self::map(cx, PENDING).clone();
        for (name, (path, key)) in self.databases(cx) {
            if pend.contains_key(&name) || saving(&path) {
                continue;
            }
            let Ok(db) = std::fs::read(&path) else {
                continue;
            };
            let kf = key.and_then(|k| Some((file_name_any(&k)?, std::fs::read(&k).ok()?)));
            if let Some(e) = split(
                &name,
                &db,
                kf.as_ref().map(|(n, b)| (n.as_str(), b.as_slice())),
            ) {
                out.extend(e);
            }
        }
        // Received and not written yet: still there as far as sync is concerned.
        out.extend(pend.into_iter().map(|(k, v)| Entry::new(k, v)));
        Ok(out)
    }

    fn write(&self, cx: &mut Context, item: &ItemPlain) -> Result<()> {
        let base = item.key.split(['@', '|']).next().unwrap_or_default();
        if !valid_name(base) {
            return Ok(());
        }
        Self::map(cx, PENDING).insert(item.key.clone(), item.value.clone());
        self.settle(cx)
    }

    /// Never deletes a database: one removed from sync elsewhere stops syncing here.
    fn delete(&self, cx: &mut Context, key: &str) -> Result<()> {
        Self::map(cx, PENDING).remove(key);
        if valid_name(key) {
            Self::map(cx, PICKED).remove(key);
            Self::map(cx, SYNCED).remove(key);
        }
        Ok(())
    }
}

fn file_name_any(p: &Path) -> Option<String> {
    p.file_name()?.to_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kdbx(fill: u8, len: usize) -> Vec<u8> {
        let mut b = vec![
            0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x01, 0x00, 0x04, 0x00,
        ];
        b.extend(std::iter::repeat_n(fill, len));
        b
    }

    fn cx_parts(es: &[Entry]) -> BTreeMap<String, Value> {
        es.iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect()
    }

    #[test]
    fn conflict_copies_are_found_and_merged_by_keepassxc() {
        let dir = std::env::temp_dir().join(format!("mydm-kp-merge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("Work.kdbx");
        for n in [
            "Work.kdbx",
            "Work (this device, 2026-12-06 0930).kdbx",
            "Work (this device, 2026-12-05 1800).kdbx",
            "Work Old.kdbx",
            "Other (this device, 2026-12-06 0930).kdbx",
        ] {
            std::fs::write(dir.join(n), b"x").unwrap();
        }
        let copies = conflict_copies(&db);
        assert_eq!(
            copies,
            vec![
                dir.join("Work (this device, 2026-12-05 1800).kdbx"),
                dir.join("Work (this device, 2026-12-06 0930).kdbx"),
            ]
        );
        let a = merge_args(&db, &copies[0], Some(Path::new("Work.keyx")));
        assert_eq!(
            a[..4],
            ["merge", "--same-credentials", "--key-file", "Work.keyx"]
        );
        assert_eq!(a[4], db.as_os_str());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn databases_split_and_join_by_content() {
        let db = kdbx(7, 2 * PART_BYTES + 10);
        let es = split("Passwords.kdbx", &db, None).unwrap();
        assert_eq!(es.len(), 4);
        assert_eq!(es[0].key, "Passwords.kdbx");
        let items = cx_parts(&es);
        assert_eq!(join("Passwords.kdbx", &es[0].value, &items).unwrap(), db);
        // A part of another version never fits.
        let other = split("Passwords.kdbx", &kdbx(8, 2 * PART_BYTES + 10), None).unwrap();
        assert_ne!(other[1].key, es[1].key);
        let mut mixed = items.clone();
        mixed.remove(&es[2].key);
        assert!(join("Passwords.kdbx", &es[0].value, &mixed).is_none());
        // Not a KeePass file: refused both ways.
        assert!(split("x.kdbx", b"PK\x03\x04not a database at all", None).is_none());
        assert!(!valid_name("../x.kdbx") && !valid_name(".hidden.kdbx") && !valid_name("a.txt"));
        assert!(valid_name("Work Passwords.kdbx"));
    }

    #[test]
    fn writes_keep_a_copy_of_local_changes() {
        let root = std::env::temp_dir().join(format!("mydm-kp-{}", uuid::Uuid::new_v4()));
        let env = Env::under(&root);
        let docs = env.roots["DOCUMENTS"].clone();
        std::fs::create_dir_all(&docs).unwrap();
        let kp = KeePass::from_setting(&json!({"keepass_files": ["${DOCUMENTS}/*.kdbx"]}), env);
        let mut local = BTreeMap::new();
        let setting = json!({});
        let mut cx = Context {
            platform: "linux",
            setting: &setting,
            local: &mut local,
        };

        // Nothing here yet: the received database lands in Documents.
        let v1 = kdbx(1, 100);
        for e in split("P.kdbx", &v1, None).unwrap().iter().rev() {
            kp.write(&mut cx, &item(e)).unwrap();
        }
        assert_eq!(std::fs::read(docs.join("P.kdbx")).unwrap(), v1);
        assert_eq!(kp.read(&mut cx).unwrap().len(), 2);

        // Changed here, then a newer version arrives: ours is kept beside it.
        let mine = kdbx(2, 100);
        std::fs::write(docs.join("P.kdbx"), &mine).unwrap();
        let v2 = kdbx(3, 100);
        for e in split("P.kdbx", &v2, None).unwrap() {
            kp.write(&mut cx, &item(&e)).unwrap();
        }
        assert_eq!(std::fs::read(docs.join("P.kdbx")).unwrap(), v2);
        let copies: Vec<_> = std::fs::read_dir(&docs)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("(this device"))
            .collect();
        assert_eq!(copies.len(), 1);
        assert_eq!(std::fs::read(copies[0].path()).unwrap(), mine);
        assert_eq!(std::fs::read(docs.join("P.kdbx.mydm-bak")).unwrap(), mine);

        // While KeePass 2 saves, nothing is written; the items wait.
        std::fs::write(docs.join("P.kdbx.lock"), b"").unwrap();
        let v3 = kdbx(4, 100);
        for e in split("P.kdbx", &v3, None).unwrap() {
            kp.write(&mut cx, &item(&e)).unwrap();
        }
        assert_eq!(std::fs::read(docs.join("P.kdbx")).unwrap(), v2);
        std::fs::remove_file(docs.join("P.kdbx.lock")).unwrap();
        kp.read(&mut cx).unwrap();
        assert_eq!(std::fs::read(docs.join("P.kdbx")).unwrap(), v3);

        // Removed from sync elsewhere: the file stays.
        kp.delete(&mut cx, "P.kdbx").unwrap();
        assert!(docs.join("P.kdbx").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn item(e: &Entry) -> ItemPlain {
        serde_json::from_value(json!({
            "provider": NAME, "key": e.key, "value": e.value,
            "modified_at": "2026-12-05T00:00:00Z", "device": "d",
        }))
        .unwrap()
    }
}
