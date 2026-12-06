// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Encrypted backups (docs/design/backup-upgrade-and-rollback.md, "First build"): every file is
//! encrypted with age (X25519) to the backup public keys (`MDM_BACKUP_RECIPIENTS`, `kid:age1…`,
//! several at once so the key rolls); the private keys stay offline. A backup is a folder
//! `<target>/<id>/` with `database.dump.age`, `config.json.age` and a plain `manifest.json`
//! (format `mydm_backup@1`: kids, every file's SHA-256 and size, the content blobs it needs, table
//! row counts). Content blobs are shared by the backups of a target in `<target>/content/` and
//! copied once (incremental by SHA-256). Folders are written under a temporary name and renamed
//! when complete, so a half-written backup is never taken for a finished one.
//!
//! Point-in-time recovery: when PostgreSQL archives its WAL, a backup also carries the archived
//! segments since the previous one (`wal/<segment>.age`) and, weekly, a physical base backup
//! (`base.tar.age` from `pg_basebackup`). `restore_pitr` turns a base backup and the WAL of the
//! backups after it into a PostgreSQL data folder that recovers to a chosen time.

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const FORMAT: &str = "mydm_backup@1";
pub const DATABASE_FILE: &str = "database.dump.age";
pub const CONFIG_FILE: &str = "config.json.age";
pub const MANIFEST_FILE: &str = "manifest.json";
pub const CONTENT_DIR: &str = "content";
pub const BASE_FILE: &str = "base.tar.age";
pub const WAL_DIR: &str = "wal";
/// Folder inside a restored data folder that holds the WAL its recovery reads.
pub const RESTORE_WAL_DIR: &str = "mydm_restore_wal";

/// The backup public keys, each with its key id.
#[derive(Clone)]
pub struct Recipients(Vec<(String, age::x25519::Recipient)>);

impl Recipients {
    /// `kid:age1…[,kid:age1…]`. Key ids are letters, digits, `-`, `_` and `.`.
    pub fn parse(s: &str) -> Result<Self> {
        let mut out = vec![];
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (kid, key) = part
                .split_once(':')
                .with_context(|| format!("`{part}`: expected kid:age1…"))?;
            if !valid_kid(kid) {
                bail!("`{kid}`: not a valid key id");
            }
            let r = key
                .trim()
                .parse::<age::x25519::Recipient>()
                .map_err(|e| anyhow::anyhow!("{kid}: {e}"))?;
            out.push((kid.to_string(), r));
        }
        if out.is_empty() {
            bail!("no backup keys");
        }
        Ok(Self(out))
    }

    pub fn kids(&self) -> Vec<String> {
        self.0.iter().map(|(k, _)| k.clone()).collect()
    }
}

fn valid_kid(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 64
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// A new backup key: (the private key file's text, its public key `age1…`). The file names the
/// kid in a comment line, as `age-keygen` writes its own.
pub fn new_key(kid: &str) -> Result<(String, String)> {
    use age::secrecy::ExposeSecret;
    if !valid_kid(kid) {
        bail!("`{kid}`: not a valid key id");
    }
    let id = age::x25519::Identity::generate();
    let public = id.to_public().to_string();
    let file = format!(
        "# MyDM backup key {kid} (keep offline; opens the backups encrypted to it)\n# created: {}\n# public key: {public}\n{}\n",
        Utc::now().to_rfc3339(),
        id.to_string().expose_secret()
    );
    Ok((file, public))
}

/// The private keys in a key file (lines `AGE-SECRET-KEY-…`; comments ignored).
pub fn read_identities(text: &str) -> Result<Vec<age::x25519::Identity>> {
    let ids: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("AGE-SECRET-KEY-"))
        .map(|l| {
            l.parse::<age::x25519::Identity>()
                .map_err(|e| anyhow::anyhow!("{e}"))
        })
        .collect::<Result<_>>()?;
    if ids.is_empty() {
        bail!("no AGE-SECRET-KEY line in the key file");
    }
    Ok(ids)
}

/// Encrypt `input` to every recipient into `output`; returns the SHA-256 and size of what was
/// written (the encrypted bytes, which `manifest.json` lists).
pub fn encrypt(
    rec: &Recipients,
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<(String, u64)> {
    let mut sink = HashWriter::new(output);
    {
        let enc =
            age::Encryptor::with_recipients(rec.0.iter().map(|(_, r)| r as &dyn age::Recipient))
                .context("age")?;
        let mut w = enc.wrap_output(&mut sink).context("age")?;
        std::io::copy(input, &mut w)?;
        w.finish().context("age")?;
    }
    Ok(sink.done())
}

/// Decrypt `input` with any of the identities into `output`.
pub fn decrypt(
    ids: &[age::x25519::Identity],
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<u64> {
    let d = age::Decryptor::new(std::io::BufReader::new(input)).context("not an age file")?;
    let mut r = d
        .decrypt(ids.iter().map(|i| i as &dyn age::Identity))
        .context("none of the keys opens this backup")?;
    Ok(std::io::copy(&mut r, output)?)
}

struct HashWriter<'a> {
    inner: &'a mut dyn Write,
    hash: Sha256,
    size: u64,
}

impl<'a> HashWriter<'a> {
    fn new(inner: &'a mut dyn Write) -> Self {
        Self {
            inner,
            hash: Sha256::new(),
            size: 0,
        }
    }
    fn done(self) -> (String, u64) {
        (hex::encode(self.hash.finalize()), self.size)
    }
}

impl Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        self.size += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// One encrypted file of a backup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

/// `manifest.json` (format `mydm_backup@1`). Readers ignore fields they don't know.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    pub format: String,
    pub id: String,
    pub created_at: DateTime<Utc>,
    /// The MyDM version that made it.
    pub app_version: String,
    /// Key ids every file is encrypted to.
    pub kids: Vec<String>,
    pub files: Vec<FileEntry>,
    /// Content blobs (plain SHA-256) this backup needs, kept in `<target>/content/<sha>.age`.
    #[serde(default)]
    pub content: Vec<String>,
    /// Row counts per table as the restore check found them (empty when not checked).
    #[serde(default)]
    pub tables: BTreeMap<String, i64>,
    #[serde(default)]
    pub verified: bool,
    /// Holds a physical base backup (`base.tar.age`).
    #[serde(default)]
    pub base: bool,
    /// Archived WAL segments it holds (`wal/<name>.age`), in order.
    #[serde(default)]
    pub wal: Vec<String>,
}

/// What a backup run hands over to be written.
pub struct Input<'a> {
    pub id: &'a str,
    pub created_at: DateTime<Utc>,
    pub app_version: &'a str,
    /// The plain `pg_dump` custom-format file.
    pub dump: &'a Path,
    /// Configuration note (which variables are set, never their values).
    pub config: &'a serde_json::Value,
    /// Content store root (`<root>/sha256/aa/bb/<sha>`) and the blobs to keep.
    pub content_root: Option<&'a Path>,
    pub blobs: &'a [String],
    pub tables: BTreeMap<String, i64>,
    pub verified: bool,
    /// The plain `pg_basebackup` tar (`-Ft`), weekly.
    pub base: Option<&'a Path>,
    /// Archived WAL files to move into this backup (the caller deletes them once it is written).
    pub wal: &'a [PathBuf],
}

/// What a finished backup wrote.
pub struct Written {
    pub dir: PathBuf,
    pub manifest: Manifest,
    /// SHA-256 of `manifest.json` as written (recorded in the database and the audit log).
    pub manifest_sha256: String,
    pub size: u64,
    /// Content blobs copied this time (the rest were in the target already).
    pub new_blobs: usize,
}

/// A file name `archive_command` writes: a segment (24 hex digits), a timeline history
/// (`0000000N.history`) or a backup label (`<segment>.<offset>.backup`).
pub fn is_wal_name(n: &str) -> bool {
    let hex = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    if let Some(t) = n.strip_suffix(".history") {
        return hex(t, 8);
    }
    if let Some(b) = n.strip_suffix(".backup") {
        return b
            .split_once('.')
            .is_some_and(|(seg, off)| hex(seg, 24) && hex(off, 8));
    }
    hex(n, 24)
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Write one backup into `target`.
pub fn write(target: &Path, rec: &Recipients, inp: &Input) -> Result<Written> {
    if !valid_id(inp.id) {
        bail!("bad backup id {}", inp.id);
    }
    std::fs::create_dir_all(target)
        .with_context(|| format!("backup folder {} missing or not writable", target.display()))?;
    let dir = target.join(inp.id);
    if dir.exists() {
        bail!("backup {} exists already", inp.id);
    }
    let tmp = target.join(format!(".tmp-{}", inp.id));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    let r = write_into(target, &tmp, rec, inp);
    let (manifest, sha, size, new_blobs) = match r {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };
    std::fs::rename(&tmp, &dir).context("finishing the backup folder")?;
    Ok(Written {
        dir,
        manifest,
        manifest_sha256: sha,
        size,
        new_blobs,
    })
}

fn write_into(
    target: &Path,
    tmp: &Path,
    rec: &Recipients,
    inp: &Input,
) -> Result<(Manifest, String, u64, usize)> {
    let mut files = vec![];
    let mut size = 0;
    let mut put = |name: &str, input: &mut dyn Read| -> Result<()> {
        let mut out = std::fs::File::create(tmp.join(name))?;
        let (sha, n) = encrypt(rec, input, &mut out)?;
        out.sync_all()?;
        size += n;
        files.push(FileEntry {
            path: name.into(),
            sha256: sha,
            size: n,
        });
        Ok(())
    };
    put(
        DATABASE_FILE,
        &mut std::fs::File::open(inp.dump).context("database dump")?,
    )?;
    put(
        CONFIG_FILE,
        &mut serde_json::to_vec_pretty(inp.config)?.as_slice(),
    )?;
    if let Some(base) = inp.base {
        put(
            BASE_FILE,
            &mut std::fs::File::open(base).context("base backup")?,
        )?;
    }
    let mut wal = vec![];
    if !inp.wal.is_empty() {
        std::fs::create_dir_all(tmp.join(WAL_DIR))?;
    }
    for w in inp.wal {
        let name = w
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| is_wal_name(n))
            .with_context(|| format!("{} is not a WAL file", w.display()))?
            .to_string();
        put(
            &format!("{WAL_DIR}/{name}.age"),
            &mut std::fs::File::open(w).with_context(|| format!("WAL {name}"))?,
        )?;
        wal.push(name);
    }
    // Content: shared by the target's backups, each blob copied once.
    let mut new_blobs = 0;
    let mut blobs: Vec<String> = inp.blobs.iter().filter(|b| is_sha256(b)).cloned().collect();
    blobs.sort();
    blobs.dedup();
    if let Some(root) = inp.content_root {
        let cdir = target.join(CONTENT_DIR);
        std::fs::create_dir_all(&cdir)?;
        for b in &blobs {
            let dest = cdir.join(format!("{b}.age"));
            if dest.exists() {
                continue;
            }
            let src = root.join("sha256").join(&b[..2]).join(&b[2..4]).join(b);
            let mut f = std::fs::File::open(&src)
                .with_context(|| format!("content {b} missing from the store"))?;
            let part = cdir.join(format!(".{b}.part"));
            let mut out = std::fs::File::create(&part)?;
            encrypt(rec, &mut f, &mut out)?;
            out.sync_all()?;
            std::fs::rename(&part, &dest)?;
            new_blobs += 1;
        }
    }
    let manifest = Manifest {
        format: FORMAT.into(),
        id: inp.id.into(),
        created_at: inp.created_at,
        app_version: inp.app_version.into(),
        kids: rec.kids(),
        files,
        content: if inp.content_root.is_some() {
            blobs
        } else {
            vec![]
        },
        tables: inp.tables.clone(),
        verified: inp.verified,
        base: inp.base.is_some(),
        wal,
    };
    let text = serde_json::to_vec_pretty(&manifest)?;
    std::fs::write(tmp.join(MANIFEST_FILE), &text)?;
    Ok((
        manifest,
        hex::encode(Sha256::digest(&text)),
        size,
        new_blobs,
    ))
}

/// Backup ids are UTC times `YYYYMMDDTHHMMSSZ`.
pub fn id_for(t: DateTime<Utc>) -> String {
    t.format("%Y%m%dT%H%M%SZ").to_string()
}

fn valid_id(id: &str) -> bool {
    chrono::NaiveDateTime::parse_from_str(id, "%Y%m%dT%H%M%SZ").is_ok()
}

fn time_of(id: &str) -> Option<DateTime<Utc>> {
    chrono::NaiveDateTime::parse_from_str(id, "%Y%m%dT%H%M%SZ")
        .ok()
        .map(|t| t.and_utc())
}

/// Finished backups in `target`, newest first.
pub fn list(target: &Path) -> Result<Vec<Manifest>> {
    let mut out = vec![];
    let rd = match std::fs::read_dir(target) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    for e in rd {
        let e = e?;
        let name = e.file_name().to_string_lossy().to_string();
        if !valid_id(&name) {
            continue;
        }
        if let Ok(text) = std::fs::read(e.path().join(MANIFEST_FILE)) {
            if let Ok(m) = serde_json::from_slice::<Manifest>(&text) {
                out.push(m);
            }
        }
    }
    out.sort_by(|a, b| b.id.cmp(&a.id));
    Ok(out)
}

/// Which backups to keep: the newest of each of the last `daily` days, `weekly` ISO weeks and
/// `monthly` months that have one (grandfather-father-son). `ids` newest first.
pub fn keep(ids: &[String], daily: usize, weekly: usize, monthly: usize) -> BTreeSet<String> {
    let mut keep = BTreeSet::new();
    let mut pick = |n: usize, key: &dyn Fn(DateTime<Utc>) -> (i32, u32)| {
        let mut seen = BTreeSet::new();
        for id in ids {
            let Some(t) = time_of(id) else { continue };
            if seen.len() >= n && !seen.contains(&key(t)) {
                break;
            }
            if seen.insert(key(t)) {
                keep.insert(id.clone());
            }
        }
    };
    pick(daily, &|t| (t.year(), t.ordinal()));
    pick(weekly, &|t| (t.iso_week().year(), t.iso_week().week()));
    pick(monthly, &|t| (t.year(), t.month()));
    keep
}

/// Remove backups the retention doesn't keep, then content blobs no remaining backup needs, and
/// leftovers of interrupted runs. Returns the removed backup ids.
pub fn prune(target: &Path, daily: usize, weekly: usize, monthly: usize) -> Result<Vec<String>> {
    let all = list(target)?;
    let ids: Vec<String> = all.iter().map(|m| m.id.clone()).collect();
    let mut kept = keep(&ids, daily.max(1), weekly, monthly);
    // Point-in-time recovery needs a base backup and every backup after it: keep the chain from
    // the newest base backup at least `daily` days older than the newest backup (or the oldest
    // base backup there is), so a restore can go back that far.
    if let Some(from) = pitr_anchor(&all, daily.max(1)) {
        kept.extend(ids.iter().filter(|id| **id >= from).cloned());
    }
    let mut removed = vec![];
    for id in &ids {
        if !kept.contains(id) {
            std::fs::remove_dir_all(target.join(id))?;
            removed.push(id.clone());
        }
    }
    let needed: BTreeSet<String> = all
        .iter()
        .filter(|m| kept.contains(&m.id))
        .flat_map(|m| m.content.iter().cloned())
        .collect();
    if let Ok(rd) = std::fs::read_dir(target.join(CONTENT_DIR)) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let blob = name.strip_suffix(".age").unwrap_or("");
            if name.starts_with('.') || !needed.contains(blob) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(target) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with(".tmp-") {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    Ok(removed)
}

/// The id of the base backup the kept WAL chain starts at. `all` newest first.
fn pitr_anchor(all: &[Manifest], days: usize) -> Option<String> {
    let newest = all.first()?.created_at;
    let cut = newest - chrono::Duration::days(days as i64);
    let mut bases = all.iter().filter(|m| m.base);
    bases
        .clone()
        .find(|m| m.created_at <= cut)
        .or_else(|| bases.next_back())
        .map(|m| m.id.clone())
}

/// Check a backup's files against its manifest (no key needed): every listed file present with
/// its SHA-256, every content blob present.
pub fn check(dir: &Path) -> Result<Manifest> {
    let m: Manifest = serde_json::from_slice(
        &std::fs::read(dir.join(MANIFEST_FILE)).context("manifest.json missing")?,
    )
    .context("manifest.json")?;
    if m.format != FORMAT {
        bail!("unknown backup format {}", m.format);
    }
    for f in &m.files {
        let (sha, size) = hash_file(&dir.join(&f.path))?;
        if sha != f.sha256 || size != f.size {
            bail!("{} does not match the manifest", f.path);
        }
    }
    let cdir = dir.parent().unwrap_or(dir).join(CONTENT_DIR);
    for b in &m.content {
        if !cdir.join(format!("{b}.age")).exists() {
            bail!("content {b} missing");
        }
    }
    Ok(m)
}

fn hash_file(p: &Path) -> Result<(String, u64)> {
    let mut f = std::fs::File::open(p).with_context(|| format!("{} missing", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((hex::encode(h.finalize()), n))
}

/// Restore a backup's files: the plain database dump to `dump_out` and every content blob into
/// the content store at `content_root` (checked against its SHA-256). The database itself is
/// loaded by the caller (`pg_restore`).
pub fn restore_files(
    dir: &Path,
    ids: &[age::x25519::Identity],
    dump_out: &Path,
    content_root: Option<&Path>,
) -> Result<Manifest> {
    let m = check(dir)?;
    let mut out = std::fs::File::create(dump_out)?;
    decrypt(
        ids,
        &mut std::fs::File::open(dir.join(DATABASE_FILE))?,
        &mut out,
    )?;
    out.sync_all()?;
    if let Some(root) = content_root {
        restore_content(dir, &m, ids, root)?;
    }
    Ok(m)
}

/// Put a backup's content blobs back into the content store at `root`, each checked against its
/// SHA-256; blobs already there are left alone.
pub fn restore_content(
    dir: &Path,
    m: &Manifest,
    ids: &[age::x25519::Identity],
    root: &Path,
) -> Result<()> {
    {
        let cdir = dir.parent().unwrap_or(dir).join(CONTENT_DIR);
        for b in &m.content {
            let dest = root.join("sha256").join(&b[..2]).join(&b[2..4]).join(b);
            if dest.exists() {
                continue;
            }
            std::fs::create_dir_all(dest.parent().unwrap())?;
            let part = dest.with_extension("part");
            let mut w = HashWriter::new_owned(std::fs::File::create(&part)?);
            decrypt(
                ids,
                &mut std::fs::File::open(cdir.join(format!("{b}.age")))?,
                &mut w,
            )?;
            let (sha, _) = w.finish();
            if &sha != b {
                let _ = std::fs::remove_file(&part);
                bail!("content {b}: decrypted file has SHA-256 {sha}");
            }
            std::fs::rename(&part, &dest)?;
        }
    }
    Ok(())
}

/// What `restore_pitr` prepared.
#[derive(Debug)]
pub struct Pitr {
    /// The backup whose base backup the data folder starts from.
    pub base_id: String,
    /// Backups whose WAL was put into the data folder (the base one included).
    pub backups: Vec<String>,
    pub wal_files: usize,
}

/// Make a PostgreSQL data folder at `out` (must not exist, or be empty) that recovers to `at`: the
/// newest base backup taken at or before `at`, the WAL of it and of every later backup in
/// `<out>/mydm_restore_wal/`, `recovery.signal`, and in `postgresql.auto.conf` the
/// `restore_command`, `recovery_target_time` and `recovery_target_action = 'promote'`. WAL newer
/// than the last backup (still in the live archive) can be added from `extra_wal`. Content blobs
/// are restored by the caller with `restore_content`.
pub fn restore_pitr(
    target: &Path,
    ids: &[age::x25519::Identity],
    at: DateTime<Utc>,
    out: &Path,
    extra_wal: Option<&Path>,
) -> Result<Pitr> {
    let mut all = list(target)?;
    all.reverse(); // oldest first
    let base = all
        .iter()
        .rev()
        .find(|m| m.base && m.created_at <= at)
        .with_context(|| format!("no base backup taken at or before {at}"))?
        .clone();
    if out.exists() && std::fs::read_dir(out)?.next().is_some() {
        bail!("{} is not empty", out.display());
    }
    std::fs::create_dir_all(out)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o700))?;
    }
    let dir = target.join(&base.id);
    check(&dir)?;
    // The base backup: decrypted to a file first, since a tar is read as it is unpacked.
    let tar_path = out.join(".mydm-base.tar");
    {
        let mut f = std::fs::File::create(&tar_path)?;
        decrypt(ids, &mut std::fs::File::open(dir.join(BASE_FILE))?, &mut f)?;
        f.sync_all()?;
    }
    let unpacked = tar::Archive::new(std::fs::File::open(&tar_path)?).unpack(out);
    let _ = std::fs::remove_file(&tar_path);
    unpacked.context("unpacking the base backup")?;
    let wal_dir = out.join(RESTORE_WAL_DIR);
    std::fs::create_dir_all(&wal_dir)?;
    let mut backups = vec![];
    let mut n = 0;
    for m in all.iter().filter(|m| m.id >= base.id) {
        let d = target.join(&m.id);
        check(&d)?;
        for w in &m.wal {
            let mut f = std::fs::File::create(wal_dir.join(w))?;
            decrypt(
                ids,
                &mut std::fs::File::open(d.join(WAL_DIR).join(format!("{w}.age")))?,
                &mut f,
            )?;
            n += 1;
        }
        backups.push(m.id.clone());
    }
    if let Some(extra) = extra_wal {
        for e in std::fs::read_dir(extra)?.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let dest = wal_dir.join(&name);
            if is_wal_name(&name) && !dest.exists() {
                std::fs::copy(e.path(), dest)?;
                n += 1;
            }
        }
    }
    std::fs::write(out.join("recovery.signal"), b"")?;
    let mut conf = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(out.join("postgresql.auto.conf"))?;
    writeln!(
        conf,
        "\n# Added by mdm-supervisor restore --at (MyDM): recover to this time, then promote.\n\
         restore_command = 'cp {RESTORE_WAL_DIR}/%f \"%p\"'\n\
         recovery_target_time = '{}'\n\
         recovery_target_action = 'promote'",
        at.format("%Y-%m-%d %H:%M:%S%.6f+00")
    )?;
    Ok(Pitr {
        base_id: base.id,
        backups,
        wal_files: n,
    })
}

/// Hashing writer that owns its file (restore).
struct OwnedHashWriter {
    file: std::fs::File,
    hash: Sha256,
}

impl HashWriter<'_> {
    fn new_owned(file: std::fs::File) -> OwnedHashWriter {
        OwnedHashWriter {
            file,
            hash: Sha256::new(),
        }
    }
}

impl OwnedHashWriter {
    fn finish(self) -> (String, ()) {
        let _ = self.file.sync_all();
        (hex::encode(self.hash.finalize()), ())
    }
}

impl Write for OwnedHashWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.file.write(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("mdm-backup-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn writes_checks_and_restores_a_backup() {
        let (key1, pub1) = new_key("backup-1").unwrap();
        let (key2, pub2) = new_key("backup-2").unwrap();
        let rec = Recipients::parse(&format!("backup-1:{pub1}, backup-2:{pub2}")).unwrap();
        assert_eq!(rec.kids(), ["backup-1", "backup-2"]);
        let d = tmp();
        let dump = d.join("plain.dump");
        std::fs::write(&dump, b"PGDMP fake dump").unwrap();
        let store = d.join("store");
        let blob = b"an installer";
        let sha = hex::encode(Sha256::digest(blob));
        let p = store
            .join("sha256")
            .join(&sha[..2])
            .join(&sha[2..4])
            .join(&sha);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, blob).unwrap();
        let target = d.join("target");
        let t = Utc::now();
        let inp = Input {
            id: &id_for(t),
            created_at: t,
            app_version: "26.12.5",
            dump: &dump,
            config: &serde_json::json!({"MDM_KEK": "set"}),
            content_root: Some(&store),
            blobs: std::slice::from_ref(&sha),
            tables: [("devices".to_string(), 3)].into(),
            verified: true,
            base: None,
            wal: &[],
        };
        let w = write(&target, &rec, &inp).unwrap();
        assert_eq!(w.new_blobs, 1);
        assert!(!std::fs::read(w.dir.join(DATABASE_FILE))
            .unwrap()
            .windows(5)
            .any(|x| x == b"PGDMP"));
        // A second backup reuses the blob.
        let t2 = t + chrono::Duration::seconds(1);
        let id2 = id_for(t2);
        let w2 = write(
            &target,
            &rec,
            &Input {
                id: &id2,
                created_at: t2,
                ..inp
            },
        )
        .unwrap();
        assert_eq!(w2.new_blobs, 0);
        assert_eq!(list(&target).unwrap().len(), 2);
        // Either key opens it.
        for key in [&key1, &key2] {
            let ids = read_identities(key).unwrap();
            let out = d.join("restored.dump");
            let store2 = d.join(format!("store-{}", uuid::Uuid::new_v4()));
            let m = restore_files(&w.dir, &ids, &out, Some(&store2)).unwrap();
            assert_eq!(std::fs::read(&out).unwrap(), b"PGDMP fake dump");
            assert_eq!(m.tables["devices"], 3);
            let back = store2
                .join("sha256")
                .join(&sha[..2])
                .join(&sha[2..4])
                .join(&sha);
            assert_eq!(std::fs::read(back).unwrap(), blob);
        }
        // A key it wasn't encrypted to doesn't.
        let (other, _) = new_key("other").unwrap();
        let err = restore_files(
            &w.dir,
            &read_identities(&other).unwrap(),
            &d.join("x"),
            None,
        );
        assert!(err.is_err());
        // A changed file is caught without any key.
        let mut bytes = std::fs::read(w.dir.join(CONFIG_FILE)).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(w.dir.join(CONFIG_FILE), bytes).unwrap();
        assert!(check(&w.dir).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn retention_keeps_days_weeks_and_months() {
        // One backup a day for 120 days, newest first.
        let start = DateTime::parse_from_rfc3339("2026-12-05T02:00:00Z")
            .unwrap()
            .to_utc();
        let ids: Vec<String> = (0..120)
            .map(|d| id_for(start - chrono::Duration::days(d)))
            .collect();
        let k = keep(&ids, 7, 4, 3);
        // The last 7 days, the newest of 4 weeks and of 3 months; overlaps counted once.
        for id in &ids[..7] {
            assert!(k.contains(id));
        }
        // 5 Dec 2026 is a Saturday: weeks end on Sundays 29, 22 and 15 Nov.
        assert!(
            k.contains("20261122T020000Z"),
            "newest of the third week: {k:?}"
        );
        assert!(
            k.contains("20261115T020000Z"),
            "newest of the fourth week: {k:?}"
        );
        assert!(!k.contains("20261108T020000Z"));
        // Months: December (5 Dec), November (30 Nov, a daily one too), October.
        assert!(k.contains("20261031T020000Z"), "newest of October: {k:?}");
        assert!(!k.contains("20260930T020000Z"));
        assert_eq!(k.len(), 7 + 2 + 1, "{k:?}");
    }

    #[test]
    fn prune_removes_old_backups_and_unused_content() {
        let (_, public) = new_key("backup-1").unwrap();
        let rec = Recipients::parse(&format!("backup-1:{public}")).unwrap();
        let d = tmp();
        let dump = d.join("plain.dump");
        std::fs::write(&dump, b"x").unwrap();
        let target = d.join("t");
        let start = DateTime::parse_from_rfc3339("2026-12-05T02:00:00Z")
            .unwrap()
            .to_utc();
        for day in 0..3 {
            let t = start - chrono::Duration::days(day);
            write(
                &target,
                &rec,
                &Input {
                    id: &id_for(t),
                    created_at: t,
                    app_version: "x",
                    dump: &dump,
                    config: &serde_json::json!({}),
                    content_root: None,
                    blobs: &[],
                    tables: BTreeMap::new(),
                    verified: false,
                    base: None,
                    wal: &[],
                },
            )
            .unwrap();
        }
        std::fs::create_dir_all(target.join(CONTENT_DIR)).unwrap();
        std::fs::write(
            target
                .join(CONTENT_DIR)
                .join(format!("{}.age", "a".repeat(64))),
            b"x",
        )
        .unwrap();
        std::fs::create_dir_all(target.join(".tmp-20261201T000000Z")).unwrap();
        let removed = prune(&target, 1, 0, 0).unwrap();
        assert_eq!(removed.len(), 2);
        assert_eq!(list(&target).unwrap().len(), 1);
        assert_eq!(
            std::fs::read_dir(target.join(CONTENT_DIR)).unwrap().count(),
            0
        );
        assert!(!target.join(".tmp-20261201T000000Z").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn wal_names() {
        assert!(is_wal_name("000000010000000000000003"));
        assert!(is_wal_name("00000002.history"));
        assert!(is_wal_name("000000010000000000000003.00000028.backup"));
        assert!(!is_wal_name("000000010000000000000003.partial"));
        assert!(!is_wal_name("../etc/passwd"));
        assert!(!is_wal_name("00000001000000000000000"));
    }

    #[test]
    fn pitr_chain_is_kept_and_restored() {
        let (key, public) = new_key("backup-1").unwrap();
        let rec = Recipients::parse(&format!("backup-1:{public}")).unwrap();
        let ids = read_identities(&key).unwrap();
        let d = tmp();
        let dump = d.join("plain.dump");
        std::fs::write(&dump, b"x").unwrap();
        // A base backup tar with one file in it.
        let base = d.join("base.tar");
        {
            let mut b = tar::Builder::new(std::fs::File::create(&base).unwrap());
            let data = b"PG_VERSION 17";
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o600);
            h.set_cksum();
            b.append_data(&mut h, "PG_VERSION", &data[..]).unwrap();
            b.finish().unwrap();
        }
        let target = d.join("t");
        let start = DateTime::parse_from_rfc3339("2026-11-01T02:00:00Z")
            .unwrap()
            .to_utc();
        // 20 nightly backups; base backups on days 0, 7 and 14; one WAL segment each.
        for day in 0..20i64 {
            let t = start + chrono::Duration::days(day);
            let seg = d.join(format!("{:024X}", day + 1));
            std::fs::write(&seg, format!("wal {day}")).unwrap();
            write(
                &target,
                &rec,
                &Input {
                    id: &id_for(t),
                    created_at: t,
                    app_version: "x",
                    dump: &dump,
                    config: &serde_json::json!({}),
                    content_root: None,
                    blobs: &[],
                    tables: BTreeMap::new(),
                    verified: false,
                    base: (day % 7 == 0).then_some(base.as_path()),
                    wal: std::slice::from_ref(&seg),
                },
            )
            .unwrap();
        }
        // Keep 3 days: the chain from the base of day 14 (newest base at least 3 days old) stays.
        prune(&target, 3, 0, 0).unwrap();
        let left: Vec<String> = list(&target).unwrap().into_iter().map(|m| m.id).collect();
        assert_eq!(left.len(), 6, "{left:?}");
        assert_eq!(
            left.last().unwrap(),
            &id_for(start + chrono::Duration::days(14))
        );
        // Restore to day 16, 12:00: base of day 14, WAL of days 14 to 19.
        let out = d.join("pgdata");
        let at = start + chrono::Duration::days(16) + chrono::Duration::hours(10);
        let p = restore_pitr(&target, &ids, at, &out, None).unwrap();
        assert_eq!(p.base_id, id_for(start + chrono::Duration::days(14)));
        assert_eq!(p.wal_files, 6);
        assert_eq!(
            std::fs::read(out.join("PG_VERSION")).unwrap(),
            b"PG_VERSION 17"
        );
        assert_eq!(
            std::fs::read_to_string(out.join(RESTORE_WAL_DIR).join(format!("{:024X}", 15)))
                .unwrap(),
            "wal 14"
        );
        assert!(out.join("recovery.signal").exists());
        let conf = std::fs::read_to_string(out.join("postgresql.auto.conf")).unwrap();
        assert!(
            conf.contains("recovery_target_time = '2026-11-17 12:00:00.000000+00'"),
            "{conf}"
        );
        assert!(conf.contains("restore_command = 'cp mydm_restore_wal/%f \"%p\"'"));
        // Before the oldest kept base backup there is nothing to start from.
        assert!(restore_pitr(&target, &ids, start, &d.join("x"), None).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn recipients_need_kids() {
        assert!(Recipients::parse("").is_err());
        assert!(Recipients::parse("age1abc").is_err());
        assert!(Recipients::parse("bad kid:age1abc").is_err());
    }
}
