// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A staging machine of its own, away from the server's database (docs/design/network-edge-and-
//! staging-sites.md, "Remote staging: design (phase 2)"): its state (keys, trust, how far each
//! side has heard the other), `setup` from the server's setup file, taking in work bundles,
//! making results bundles, and the two ways they travel: over HTTPS by itself ([`sync`], in
//! `remote_https.rs`) or through a folder somebody carries ([`sync_folder`]).
//!
//! The state file holds this machine's private keys and is readable by its owner only. Work is
//! believed only when signed by a command key of a key manifest that the trust roots pinned at
//! setup lead to, whichever way it came; the HTTPS connection adds privacy, not trust.

use crate::Staging;
use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, DurationRound, TimeDelta, Utc};
use ed25519_dalek::SigningKey;
use mdm_core::envelope::{b64, unb64, Envelope, RootKey, TrustStore, VerifyError, PRIMARY_ALG};
use mdm_core::keys::KeyRole;
use mdm_db::staging_bundles as bundles;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub use crate::remote_https::sync;

/// Version of the state file.
const STATE_FORMAT: u32 = 1;
const STATE_FILE: &str = "staging.json";
/// Tables only the machines themselves read: key manifests coming, the next bundle key going.
const KEY_MANIFESTS: &str = "key_manifests";
const BUNDLE_KEYS: &str = "bundle_keys";
/// Results tables of which only what is new goes into a bundle.
const ONLY_NEW: [&str; 5] = [
    "audit_log",
    "content_blobs",
    "feed_indexes",
    "feed_packages",
    "feed_package_ids",
];

/// The setup file the server writes for a new machine (`setup_format` 1). Holds a one-time
/// token: no `Debug`.
#[derive(Deserialize)]
pub struct Setup {
    pub setup_format: u32,
    pub name: String,
    pub staging_id: Uuid,
    pub tenant_id: Uuid,
    #[serde(default)]
    pub server_url: Option<String>,
    #[serde(default)]
    pub ca_sha256: Option<String>,
    pub join_token: String,
    pub join_expires_at: DateTime<Utc>,
    #[serde(default)]
    pub trust_roots: Vec<RootKey>,
    #[serde(default)]
    pub key_manifest: Option<Envelope>,
}

/// A bundle signing key (Ed25519) and its name on the server.
#[derive(Clone, Serialize, Deserialize)]
struct BundleKey {
    kid: String,
    seed: String,
}

impl BundleKey {
    fn new(n: u32) -> Self {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let public = SigningKey::from_bytes(&seed).verifying_key();
        BundleKey {
            kid: format!(
                "bundle-{n}-{}",
                &hex::encode(Sha256::digest(public.as_bytes()))[..8]
            ),
            seed: b64(&seed),
        }
    }

    fn signing(&self) -> Result<SigningKey> {
        let seed: [u8; 32] = unb64(&self.seed)
            .and_then(|b| b.try_into().ok())
            .context("the state file's bundle key is damaged")?;
        Ok(SigningKey::from_bytes(&seed))
    }

    fn public(&self) -> Result<Value> {
        let pk = hex::encode(self.signing()?.verifying_key().as_bytes());
        Ok(json!({ "kid": self.kid, "public_key": pk }))
    }
}

/// The next bundle key, and the first results bundle that named it to the server.
#[derive(Clone, Serialize, Deserialize)]
struct NextKey {
    key: BundleKey,
    #[serde(default)]
    announced_in: Option<u64>,
}

/// Certificate for mutual TLS (PEM chain and PKCS#8 key).
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Certificate {
    pub chain: String,
    pub key: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// What a results bundle carried, kept until the server says it has it.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Sent {
    pub number: u64,
    made: DateTime<Utc>,
    /// Hash of everything in it.
    digest: String,
    /// Hash of the tables that always go whole.
    whole: String,
    files: BTreeSet<String>,
    /// When each feed's index in it had been read.
    feeds: BTreeMap<Uuid, String>,
}

/// Everything a remote staging machine remembers besides its database.
#[derive(Serialize, Deserialize)]
pub struct State {
    state_format: u32,
    pub name: String,
    pub staging_id: Uuid,
    pub tenant_id: Uuid,
    /// The server's device address; `None`: bundles are only carried by hand.
    pub server_url: Option<String>,
    #[serde(default)]
    pub(crate) ca_sha256: Option<String>,
    trust: TrustStore,
    key: BundleKey,
    key_number: u32,
    #[serde(default)]
    next_key: Option<NextKey>,
    /// Signs this machine in over HTTPS while it has no certificate.
    #[serde(default)]
    pub(crate) credential: Option<String>,
    #[serde(default)]
    pub(crate) certificate: Option<Certificate>,
    /// Number of the last work bundle taken in.
    pub last_work: u64,
    #[serde(default)]
    pub(crate) work_etag: Option<String>,
    /// Number of the last results bundle made (never used again, sent or not).
    pub last_results: u64,
    /// What the server has: everything up to the last bundle it acknowledged.
    #[serde(default)]
    taken: Option<Sent>,
    /// Results bundles made since.
    #[serde(default)]
    pub(crate) waiting: Vec<Sent>,
}

fn state_file(dir: &Path) -> PathBuf {
    dir.join(STATE_FILE)
}

/// Whether this machine was set up as a remote staging machine.
pub fn is_set_up(dir: &Path) -> bool {
    state_file(dir).exists()
}

/// Write a file only its owner can read, whole or not at all.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
}

impl State {
    pub fn load(dir: &Path) -> Result<State> {
        let f = state_file(dir);
        let b = std::fs::read(&f).with_context(|| format!("reading {}", f.display()))?;
        let s: State = serde_json::from_slice(&b).context("the state file is damaged")?;
        ensure!(
            s.state_format == STATE_FORMAT,
            "the state file is from a newer version ({})",
            s.state_format
        );
        Ok(s)
    }

    pub(crate) fn save(&self, dir: &Path) -> Result<()> {
        write_private(&state_file(dir), &serde_json::to_vec_pretty(self)?)
    }

    /// The server has results bundle `number` (and what came before): stop sending what it
    /// carried, and switch to the next bundle key once the server knows it.
    pub(crate) fn acknowledged(&mut self, number: u64) {
        if let Some(mut s) = self.waiting.iter().find(|s| s.number == number).cloned() {
            if let Some(t) = self.taken.take() {
                s.files.extend(t.files);
                for (f, at) in t.feeds {
                    s.feeds.entry(f).or_insert(at);
                }
            }
            self.taken = Some(s);
        }
        self.waiting.retain(|s| s.number > number);
        let known = self
            .next_key
            .as_ref()
            .and_then(|n| n.announced_in)
            .is_some_and(|a| a <= number);
        if known {
            if let Some(n) = self.next_key.take() {
                tracing::info!(kid = %n.key.kid, "switched to the new bundle key");
                self.key = n.key;
            }
        }
    }

    /// Command keys of the held key manifest that may sign work now.
    fn command_keys(&self) -> HashMap<String, [u8; 32]> {
        let now = Utc::now();
        let Some(m) = &self.trust.manifest else {
            return HashMap::new();
        };
        m.keys
            .iter()
            .filter(|k| {
                k.role == KeyRole::Command
                    && k.alg == PRIMARY_ALG
                    && k.status.verifies()
                    && !m.revoked.contains(&k.kid)
                    && now <= k.valid_until
                    && now >= k.valid_from - TimeDelta::hours(1)
            })
            .filter_map(|k| Some((k.kid.clone(), unb64(&k.public_key)?.try_into().ok()?)))
            .collect()
    }

    /// What an admin may want to know, without any key or credential.
    pub fn summary(&self) -> Value {
        json!({
            "name": self.name,
            "staging_id": self.staging_id,
            "tenant_id": self.tenant_id,
            "server_url": self.server_url,
            "syncs_by_itself": self.credential.is_some(),
            "certificate_until": self.certificate.as_ref().map(|c| c.not_after),
            "bundle_key": self.key.kid,
            "next_bundle_key": self.next_key.as_ref().map(|n| &n.key.kid),
            "key_manifest_version": self.trust.manifest_version(),
            "last_work": self.last_work,
            "last_results": self.last_results,
            "last_results_taken": self.taken.as_ref().map(|t| t.number),
        })
    }
}

/// How `setup` ended.
pub enum Joined {
    /// Paired over HTTPS: the machine syncs by itself.
    Online,
    /// The join request to bring to the server (holds the one-time token).
    Request(Value),
}

/// Set this machine up from the server's setup file. `offline`: don't call the server, answer
/// with the join request an admin brings in. A machine that is in use already is left alone; one
/// set up without having exchanged anything yet can be set up again.
pub async fn setup(dir: &Path, s: Setup, offline: bool) -> Result<Joined> {
    ensure!(
        s.setup_format == 1,
        "the setup file is from a newer server (format {}): update this machine first",
        s.setup_format
    );
    if is_set_up(dir) {
        let old = State::load(dir)?;
        ensure!(
            old.last_work == 0 && old.credential.is_none(),
            "this machine is already set up as staging machine `{}`; to set it up anew, move {} away first",
            old.name,
            state_file(dir).display()
        );
    }
    ensure!(
        s.join_expires_at > Utc::now(),
        "the setup file's join token expired at {}: ask for a new setup file",
        s.join_expires_at
    );
    let manifest = s.key_manifest.as_ref().context(
        "the server has no published key manifest yet: finish its key setup, then make a new setup file",
    )?;
    let mut trust = TrustStore::new(s.tenant_id, s.trust_roots.clone());
    trust
        .accept_manifest(manifest)
        .map_err(|e| anyhow::anyhow!("the setup file's key manifest doesn't verify: {e}"))?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut st = State {
        state_format: STATE_FORMAT,
        name: s.name,
        staging_id: s.staging_id,
        tenant_id: s.tenant_id,
        server_url: s.server_url.filter(|_| !offline),
        ca_sha256: s.ca_sha256,
        trust,
        key: BundleKey::new(1),
        key_number: 1,
        next_key: None,
        credential: None,
        certificate: None,
        last_work: 0,
        work_etag: None,
        last_results: 0,
        taken: None,
        waiting: vec![],
    };
    // Written before the token is used: it works once, and the key it registers must be kept.
    st.save(dir)?;
    let body = json!({
        "token": s.join_token,
        "bundle_key": st.key.public()?,
        "version": mdm_http::SERVER_VERSION,
    });
    if st.server_url.is_none() {
        return Ok(Joined::Request(body));
    }
    crate::remote_https::join(&mut st, dir, body).await?;
    Ok(Joined::Online)
}

/// One exchange at a time, whether the service or a command runs it: the connection holds a
/// lock in this machine's database until it is dropped.
pub(crate) async fn exclusive(pool: &PgPool) -> Result<sqlx::PgConnection> {
    let mut c = pool.acquire().await?.detach();
    sqlx::query("SELECT pg_advisory_lock(hashtext('mdm-staging-exchange'))")
        .execute(&mut c)
        .await?;
    Ok(c)
}

/// The files a bundle is made of: itself, or the parts its `.parts.json` index names.
fn bundle_parts(path: &Path) -> Result<Vec<PathBuf>> {
    if !path.to_string_lossy().ends_with(".parts.json") {
        return Ok(vec![path.to_path_buf()]);
    }
    let idx = mdm_bundle::parts::read_index(path)?;
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let paths: Vec<PathBuf> = (0..idx.parts.len() as u64)
        .map(|n| dir.join(mdm_bundle::parts::part_name(&idx.name, n)))
        .collect();
    for (n, (p, want)) in paths.iter().zip(&idx.parts).enumerate() {
        let n = n as u64;
        if !p.exists() {
            return Err(mdm_bundle::parts::PartsError::Missing(n).into());
        }
        if &mdm_bundle::parts::file_sha256(p)? != want {
            return Err(mdm_bundle::parts::PartsError::Damaged(n).into());
        }
    }
    Ok(paths)
}

fn open_parts(paths: &[PathBuf]) -> std::io::Result<impl std::io::Read> {
    Ok(std::io::BufReader::with_capacity(
        1 << 20,
        mdm_bundle::parts::Chain::new(paths.to_vec())?,
    ))
}

/// What the bundle says it is, unchecked.
fn peek(path: &Path) -> Result<(Vec<PathBuf>, mdm_bundle::Manifest)> {
    let parts = bundle_parts(path)?;
    let m = mdm_bundle::peek(open_parts(&parts)?)?;
    Ok((parts, m))
}

/// Check a work bundle and take it in: newer key manifests it brings (each checked against the
/// trust roots held), then its signature by a command key, its number, and its rows in one
/// transaction. Returns its number and what was written.
pub async fn import_work(pool: &PgPool, dir: &Path, file: &Path) -> Result<Value> {
    let _one = exclusive(pool).await?;
    let mut st = State::load(dir)?;
    import_work_into(&mut st, pool, dir, file).await
}

pub(crate) async fn import_work_into(
    st: &mut State,
    pool: &PgPool,
    dir: &Path,
    file: &Path,
) -> Result<Value> {
    let (paths, peeked) = {
        let file = file.to_path_buf();
        tokio::task::spawn_blocking(move || peek(&file)).await??
    };
    // Nothing in the bundle is believed yet. A manifest is taken only when signed by a trust
    // root held now, oldest first so a rotated root is followed step by step.
    let mut newer = false;
    for v in peeked.tables.get(KEY_MANIFESTS).into_iter().flatten() {
        let Ok(env) = serde_json::from_value::<Envelope>(v.clone()) else {
            continue;
        };
        match st.trust.accept_manifest(&env) {
            Ok(n) => newer |= n,
            // Older than the one held (its root may be gone since): nothing to learn from it.
            Err(VerifyError::Downgrade { .. } | VerifyError::UnknownKey(_)) => {}
            Err(e) => {
                tracing::warn!(error = %e, "a key manifest in the work bundle was not accepted")
            }
        }
    }
    if newer {
        tracing::info!(version = st.trust.manifest_version(), "newer key manifest");
        st.save(dir)?;
    }
    let keys = st.command_keys();
    let (tenant, staging, last, tmp) = (
        st.tenant_id.to_string(),
        st.staging_id.to_string(),
        st.last_work,
        dir.join("checking"),
    );
    let checked = tokio::task::spawn_blocking(move || -> Result<mdm_bundle::Checked> {
        Ok(mdm_bundle::read(
            open_parts(&paths)?,
            &mdm_bundle::Expect {
                kind: mdm_bundle::Kind::Work,
                tenant: &tenant,
                staging_id: &staging,
                last_number: last,
                keys: &keys,
            },
            &tmp,
        )?)
    })
    .await??;
    // Work carries rows only; a file it names is not kept.
    for p in checked.files.values() {
        let _ = std::fs::remove_file(p);
    }
    let mut m = checked.manifest;
    m.tables.remove(KEY_MANIFESTS);
    let mut tx = pool.begin().await?;
    let sum = bundles::import_work(&mut tx, st.tenant_id, &m.tables).await?;
    tx.commit().await?;
    st.last_work = m.number;
    st.work_etag = None;
    st.acknowledged(m.acknowledged);
    st.save(dir)?;
    tracing::info!(
        number = m.number,
        acknowledged = m.acknowledged,
        "work bundle taken in"
    );
    Ok(json!({ "number": m.number, "import": sum }))
}

/// Make a results bundle at `dest` (a file, or a folder where it gets its usual name) with what
/// the server hasn't acknowledged yet. `None` when nothing changed since the last one. `full`:
/// everything this machine has, whatever the server took before.
pub async fn export_results(
    staging: &Staging,
    dir: &Path,
    dest: &Path,
    full: bool,
) -> Result<Option<PathBuf>> {
    let _one = exclusive(&staging.pool).await?;
    let mut st = State::load(dir)?;
    if full {
        // When the server last heard stays: its audit log already has the entries before that.
        if let Some(t) = &mut st.taken {
            t.files.clear();
            t.feeds.clear();
        }
    }
    let made = export_into(&mut st, staging, dir, dest, full).await?;
    Ok(made.map(|(_, p)| p))
}

/// The usual name of a results bundle.
pub(crate) fn results_name(st: &State, number: u64) -> String {
    format!("mydm-results-{}-{number}.tar", st.staging_id)
}

pub(crate) async fn export_into(
    st: &mut State,
    staging: &Staging,
    dir: &Path,
    dest: &Path,
    always: bool,
) -> Result<Option<(u64, PathBuf)>> {
    let taken = st.taken.clone().unwrap_or_default();
    let mut tx = staging.pool.begin().await?;
    // The log stands still while it is read, so `made` separates what went from what is next.
    mdm_db::audit::lock(&mut tx).await?;
    let made = Utc::now().duration_trunc(TimeDelta::microseconds(1))?;
    let feeds = bundles::feeds_read(&mut tx, st.tenant_id).await?;
    let same: Vec<Uuid> = feeds
        .iter()
        .filter(|(f, at)| taken.feeds.get(f) == Some(at))
        .map(|(f, _)| *f)
        .collect();
    let since = st.taken.as_ref().map(|t| t.made);
    let mut tables = bundles::results_rows(&mut tx, st.tenant_id, since, &same).await?;
    tx.commit().await?;

    let mut files = vec![];
    for sha256 in bundles::referenced_files(&tables) {
        if taken.files.contains(&sha256) {
            continue;
        }
        // Not here (a pass-through file, or one from the server): nothing to send.
        if let Some(m) = staging
            .store
            .path(&sha256)
            .and_then(|p| std::fs::metadata(p).ok())
        {
            files.push(mdm_bundle::FileRef {
                size: m.len(),
                sha256,
            });
        }
    }
    let going: BTreeSet<String> = files.iter().map(|f| f.sha256.clone()).collect();
    if let Some(rows) = tables.get_mut("content_blobs") {
        rows.retain(|r| r["sha256"].as_str().is_some_and(|h| going.contains(h)));
    }
    let hash =
        |v: &Value| -> Result<String> { Ok(hex::encode(Sha256::digest(serde_json::to_vec(v)?))) };
    let always_whole: BTreeMap<_, _> = tables
        .iter()
        .filter(|(t, _)| !ONLY_NEW.contains(&t.as_str()))
        .collect();
    let whole = hash(&json!(always_whole))?;
    let nothing_new = files.is_empty()
        && ONLY_NEW
            .iter()
            .all(|t| tables.get(*t).is_none_or(Vec::is_empty));
    let announce = st
        .next_key
        .as_ref()
        .is_some_and(|n| n.announced_in.is_none());
    if let Some(n) = &st.next_key {
        tables.insert(BUNDLE_KEYS.into(), vec![n.key.public()?]);
    }
    let digest = hash(&json!([tables, files]))?;
    let unchanged = match st.waiting.last() {
        Some(w) => w.digest == digest,
        None => st.taken.is_some() && nothing_new && taken.whole == whole,
    };
    if unchanged && !announce && !always {
        return Ok(None);
    }

    // The number is used up before the bundle exists: never two bundles with one number.
    st.last_results += 1;
    let number = st.last_results;
    if let Some(n) = &mut st.next_key {
        n.announced_in.get_or_insert(number);
    }
    st.save(dir)?;
    let manifest = mdm_bundle::Manifest {
        format: mdm_bundle::FORMAT,
        kind: mdm_bundle::Kind::Results,
        tenant: st.tenant_id.to_string(),
        staging_id: st.staging_id.to_string(),
        number,
        acknowledged: st.last_work,
        created: made.to_rfc3339(),
        tables,
        files,
        sender_version: Some(mdm_http::SERVER_VERSION.into()),
    };
    let path = if dest.is_dir() {
        dest.join(results_name(st, number))
    } else {
        dest.to_path_buf()
    };
    let (kid, key, store, out) = (
        st.key.kid.clone(),
        st.key.signing()?,
        staging.store.clone(),
        path.clone(),
    );
    tokio::task::spawn_blocking(move || -> Result<()> {
        // Under another name until it is whole: others read the folder.
        let tmp = out.with_extension(WRITING);
        let write = || -> Result<()> {
            let f = std::fs::File::create(&tmp)
                .with_context(|| format!("writing {}", tmp.display()))?;
            let w = std::io::BufWriter::with_capacity(1 << 20, f);
            let w = mdm_bundle::write(w, &manifest, &kid, &key, |h| {
                store.path(h).unwrap_or_default()
            })?;
            w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            std::fs::rename(&tmp, &out)?;
            Ok(())
        };
        let done = write();
        if done.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        done
    })
    .await??;
    st.waiting.push(Sent {
        number,
        made,
        digest,
        whole,
        files: going,
        feeds,
    });
    st.save(dir)?;
    tracing::info!(number, file = %path.display(), "results bundle made");
    Ok(Some((number, path)))
}

/// Extension of a bundle being written.
const WRITING: &str = "writing";

/// Start replacing the bundle signing key: the next results bundles name the new one, signed
/// with the one in use, and once the server has one of them this machine signs with the new key.
pub async fn rotate_key(pool: &PgPool, dir: &Path) -> Result<String> {
    let _one = exclusive(pool).await?;
    let mut st = State::load(dir)?;
    if let Some(n) = &st.next_key {
        bail!(
            "the key {} is already on its way to the server; it is used once a results bundle has arrived",
            n.key.kid
        );
    }
    st.key_number += 1;
    let key = BundleKey::new(st.key_number);
    let kid = key.kid.clone();
    st.next_key = Some(NextKey {
        key,
        announced_in: None,
    });
    st.save(dir)?;
    Ok(kid)
}

/// One exchange through a folder that is carried or mirrored to where `mydmctl staging sync`
/// runs: the newest work bundle from `outbox/` is taken in (it holds everything, so older ones
/// are dropped), and results go to `inbox/` once the last ones were taken away. `part_mb`: split
/// them for media with a file size limit.
pub async fn sync_folder(
    staging: &Staging,
    dir: &Path,
    folder: &Path,
    part_mb: Option<u64>,
) -> Result<Value> {
    let _one = exclusive(&staging.pool).await?;
    let mut st = State::load(dir)?;
    let (inbox, outbox, failed) = (
        folder.join("inbox"),
        folder.join("outbox"),
        folder.join("failed"),
    );
    for d in [&inbox, &outbox, &failed] {
        std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
    }
    let mut work: Vec<(u64, PathBuf, Vec<PathBuf>)> = vec![];
    for e in std::fs::read_dir(&outbox)? {
        let p = e?.path();
        let s = p.to_string_lossy().to_string();
        if !s.ends_with(".tar") && !s.ends_with(".parts.json") {
            continue;
        }
        // Unreadable or half copied: left for the next pass.
        let (file, staging_id) = (p.clone(), st.staging_id.to_string());
        match tokio::task::spawn_blocking(move || peek(&file)).await? {
            Ok((mut parts, m)) => {
                if m.kind == mdm_bundle::Kind::Work && m.staging_id == staging_id {
                    if !parts.contains(&p) {
                        parts.push(p.clone());
                    }
                    work.push((m.number, p, parts));
                }
            }
            Err(e) => {
                tracing::warn!(file = %p.display(), error = %e, "not a whole bundle (yet)");
            }
        }
    }
    work.sort();
    let (mut taken_in, mut refused) = (Value::Null, vec![]);
    while let Some((number, p, files)) = work.pop() {
        let outcome = if number <= st.last_work {
            Ok(Value::Null)
        } else {
            import_work_into(&mut st, &staging.pool, dir, &p).await
        };
        match outcome {
            Ok(v) => {
                if v["number"].is_u64() {
                    taken_in = v["number"].clone();
                }
                for f in files {
                    let _ = std::fs::remove_file(f);
                }
            }
            Err(e) => {
                let name = p
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();
                // A bundle that is wrong is put aside; trouble here (the database) leaves it.
                if e.downcast_ref::<mdm_bundle::BundleError>().is_some() {
                    let note = failed.join(format!("{name}.error.txt"));
                    let _ = std::fs::write(note, format!("{e:#}\n"));
                    for f in files {
                        if let Some(n) = f.file_name() {
                            let _ = std::fs::rename(&f, failed.join(n));
                        }
                    }
                }
                refused.push(json!({ "file": name, "error": format!("{e:#}") }));
            }
        }
    }
    let ours = format!("mydm-results-{}-", st.staging_id);
    let still_there = std::fs::read_dir(&inbox)?.flatten().any(|e| {
        let n = e.file_name().to_string_lossy().to_string();
        n.starts_with(&ours) && !n.ends_with(WRITING)
    });
    let mut written = Value::Null;
    if !still_there {
        if let Some((number, f)) = export_into(&mut st, staging, dir, &inbox, false).await? {
            written = json!(number);
            if let Some(mb) = part_mb {
                let dest = inbox.clone();
                tokio::task::spawn_blocking(move || -> Result<()> {
                    if std::fs::metadata(&f)?.len() > mb << 20 {
                        mdm_bundle::parts::split(&f, mb << 20, &dest)?;
                        std::fs::remove_file(&f)?;
                    }
                    Ok(())
                })
                .await??;
            }
        }
    }
    Ok(json!({
        "work_taken_in": taken_in,
        "work_refused": refused,
        "results_written": written,
        "results_still_waiting": still_there,
    }))
}

/// This machine's own database: the same schema as the server's, kept up to date here, with the
/// tenant its rows belong to.
pub async fn prepare_database(pool: &PgPool, st: &State) -> Result<()> {
    mdm_db::MIGRATOR
        .run(pool)
        .await
        .context("running migrations")?;
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING")
        .bind(st.tenant_id)
        .bind(&st.name)
        .execute(pool)
        .await?;
    Ok(())
}
