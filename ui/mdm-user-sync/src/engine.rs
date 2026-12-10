// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The sync session: open or create the vault, unlock it, and run a round
//! (docs/design/user-settings-sync.md, "Cryptography", "Conflicts and merging").
//!
//! A round pulls what changed on the server since the last cursor, reads every provider, and
//! decides per item against its base (the item as last synced): changed only on the server, it
//! is written locally; changed only here, it is uploaded with the base's version (compare-and-
//! set); changed on both, the two are merged (`mdm_core::user_sync::merge`) and the result is
//! written and uploaded. A field both sides changed whose provider asks the person (a secret) is
//! left as this device has it and kept as a pending conflict until the person decides. A cursor
//! older than the server's `complete_since` (tombstones expired, or a reset) drops the bases and
//! pulls everything again.

use crate::keystore;
use crate::providers::{effective_value, Context, Entry, Provider};
use crate::store::{self, Base, Pending, State};
use crate::transport::{Refused, Transport};
use anyhow::{anyhow, bail, Context as _, Result};
use chrono::{DateTime, Utc};
use mdm_core::local::UserSyncStatus;
use mdm_core::user_sync::crypto::{
    self, Kdf, Owner, RecoveryCode, Unlocked, VaultHeader, KDF_DEFAULT_ITERATIONS,
    KDF_DEFAULT_LANES, KDF_DEFAULT_MEMORY_KIB,
};
use mdm_core::user_sync::merge::{merge_items, Conflict};
use mdm_core::user_sync::wire::Change;
use mdm_core::user_sync::ItemPlain;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Items per upload (well under the server's batch limit for small items).
const PUSH_BATCH: usize = 100;
/// Bytes of ciphertext per upload to start with: under the server's default batch limit
/// (`user_sync.max_batch_kb`, 2 MiB). An upload the server refuses as too large is split again
/// with half the size, so a lower limit set by an admin only costs a few more requests.
const PUSH_BYTES: usize = 1536 * 1024;
/// Most times one item is merged again after another device won the race.
const MAX_RETRIES: usize = 3;

/// What a round did.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Report {
    pub uploaded: usize,
    pub downloaded: usize,
    pub merged: usize,
    pub conflicts: usize,
    pub waiting: usize,
    /// Items with no place on this device yet (a browser or profile it doesn't have).
    pub elsewhere: usize,
    pub errors: Vec<String>,
    pub used: i64,
    pub limit: i64,
}

/// What works without the agent: the kept key and the local state of the person this account
/// last synced as (the git helper and `env` while offline). Changes are uploaded at the next round.
pub struct Offline {
    pub owner: Owner,
    pub unlocked: Unlocked,
    pub dir: PathBuf,
    pub state: State,
}

impl Offline {
    pub fn open() -> Option<Offline> {
        let (tenant, user) = store::load_current()?;
        let unlocked = keystore::recall(user)?;
        let dir = store::dir(user)?;
        let state = State::load(&dir);
        if state.vault_id.as_deref() != Some(unlocked.vault_id.as_str()) {
            return None;
        }
        Some(Offline {
            owner: Owner { tenant, user },
            unlocked,
            dir,
            state,
        })
    }

    pub fn local(&self) -> Result<BTreeMap<String, BTreeMap<String, Value>>> {
        self.state.local(&self.unlocked, self.owner)
    }

    pub fn set_local(&mut self, values: &BTreeMap<String, BTreeMap<String, Value>>) -> Result<()> {
        self.state.set_local(&self.unlocked, self.owner, values)?;
        self.state.save(&self.dir)
    }
}

pub struct Session<T: Transport> {
    pub t: T,
    pub status: UserSyncStatus,
    pub owner: Owner,
    pub header: Option<VaultHeader>,
    pub header_version: i64,
    kdf_m_kib: u32,
    pub unlocked: Option<Unlocked>,
    pub dir: PathBuf,
    pub state: State,
    server_time: DateTime<Utc>,
}

impl<T: Transport> Session<T> {
    /// Reads the policy and the vault; opens it with a key kept on this device, if any.
    pub fn open(t: T) -> Result<Session<T>> {
        Session::open_in(t, None)
    }

    /// `open` with another state folder (tests).
    pub fn open_in(mut t: T, dir: Option<PathBuf>) -> Result<Session<T>> {
        let status = t.status()?;
        if !status.enabled {
            return Err(Refused::Disabled.into());
        }
        let v = t.get_vault()?;
        let owner = Owner {
            tenant: v.tenant_id,
            user: v.user_id,
        };
        let dir = match dir {
            Some(d) => d,
            None => store::dir(v.user_id).context("no profile folder for the sync state")?,
        };
        let mut s = Session {
            t,
            status,
            owner,
            header: v.header.clone(),
            header_version: v.header_version,
            kdf_m_kib: v.kdf_m_kib.unwrap_or(KDF_DEFAULT_MEMORY_KIB),
            unlocked: None,
            state: State::load(&dir),
            dir,
            server_time: Utc::now(),
        };
        s.state.used = v.usage.used;
        s.state.limit = v.usage.limit;
        if s.dir == store::dir(v.user_id).unwrap_or_default() {
            let _ = store::save_current(v.tenant_id, v.user_id);
        }
        if let Some(h) = &v.header {
            if s.state.vault_id.as_deref() != Some(h.vault_id.as_str()) {
                s.state.reset_for(&h.vault_id);
            }
            if let Some(k) = keystore::recall(owner.user) {
                match k.accept(owner, h) {
                    Ok(u) => s.unlocked = Some(u),
                    // Reset or replaced: the kept key is useless now.
                    Err(_) => keystore::forget(owner.user),
                }
            }
        }
        Ok(s)
    }

    pub fn has_vault(&self) -> bool {
        self.header.is_some()
    }

    fn kdf(&self) -> Kdf {
        Kdf::new(
            &mut rand::rngs::OsRng,
            self.kdf_m_kib,
            KDF_DEFAULT_ITERATIONS,
            KDF_DEFAULT_LANES,
        )
    }

    /// Turns sync on for the person: a new vault under `password`. Returns the recovery code to
    /// show once when the policy offers or requires one.
    pub fn create(&mut self, password: &str, recovery: bool) -> Result<Option<String>> {
        if self.header.is_some() {
            bail!("sync is already set up: unlock it with your sync password");
        }
        let (h, u, code) = crypto::new_vault(
            &mut rand::rngs::OsRng,
            self.owner,
            password,
            self.kdf(),
            recovery,
        )?;
        let r = self.t.put_vault(&h, self.header_version)?;
        if r.result != "ok" {
            bail!("another device set up sync at the same time: unlock with that password");
        }
        self.header_version = r.header_version;
        self.state.reset_for(&h.vault_id);
        self.state.header_version = r.header_version;
        self.header = Some(h);
        self.unlocked = Some(u);
        self.save()?;
        Ok(code.map(|c| c.display()))
    }

    /// Opens the vault with the sync password.
    pub fn unlock(&mut self, password: &str) -> Result<()> {
        let h = self.header.as_ref().context("sync isn't set up yet")?;
        self.unlocked = Some(crypto::unlock_password(self.owner, h, password)?);
        Ok(())
    }

    /// Opens the vault with the recovery code (then a new password should be set).
    pub fn unlock_recovery(&mut self, code: &str) -> Result<()> {
        let h = self.header.as_ref().context("sync isn't set up yet")?;
        let c = RecoveryCode::parse(code).context("that isn't a recovery code")?;
        self.unlocked = Some(crypto::unlock_recovery(self.owner, h, &c)?);
        Ok(())
    }

    fn unlocked(&self) -> Result<&Unlocked> {
        self.unlocked
            .as_ref()
            .ok_or_else(|| anyhow!("sync is locked: type your sync password"))
    }

    /// Keeps the opened key on this device (policy `remember_key`).
    pub fn remember(&self, file_ok: bool) -> Result<&'static str> {
        keystore::remember(
            self.owner.user,
            self.unlocked()?,
            keystore::Allow::from_setting(&self.status.setting),
            file_ok,
        )
    }

    /// A new sync password (items stay as they are).
    pub fn change_password(&mut self, new_password: &str) -> Result<()> {
        let h = self.header.clone().context("sync isn't set up yet")?;
        let kdf = self.kdf();
        let nh = self.unlocked()?.change_password(
            &mut rand::rngs::OsRng,
            self.owner,
            &h,
            new_password,
            kdf,
        )?;
        let r = self.t.put_vault(&nh, self.header_version)?;
        if r.result != "ok" {
            bail!("the sync data changed meanwhile: try again");
        }
        self.header_version = r.header_version;
        self.state.header_version = r.header_version;
        self.header = Some(nh);
        self.save()
    }

    /// A new recovery code, replacing the old one; returns it to show once.
    pub fn new_recovery(&mut self) -> Result<String> {
        let h = self.header.clone().context("sync isn't set up yet")?;
        let (nh, code) = self
            .unlocked()?
            .new_recovery(&mut rand::rngs::OsRng, self.owner, &h)?;
        let r = self.t.put_vault(&nh, self.header_version)?;
        if r.result != "ok" {
            bail!("the sync data changed meanwhile: try again");
        }
        self.header_version = r.header_version;
        self.state.header_version = r.header_version;
        self.header = Some(nh);
        self.save()?;
        Ok(code.display())
    }

    /// Deletes everything the person stores (a forgotten password): every device starts over.
    pub fn reset(&mut self) -> Result<()> {
        self.t.reset()?;
        keystore::forget(self.owner.user);
        self.unlocked = None;
        self.header = None;
        let v = self.t.get_vault()?;
        self.header_version = v.header_version;
        self.state = State::default();
        self.save()
    }

    pub fn save(&self) -> Result<()> {
        self.state.save(&self.dir)
    }

    /// The vault-backed provider values.
    pub fn local(&self) -> Result<BTreeMap<String, BTreeMap<String, Value>>> {
        self.state.local(self.unlocked()?, self.owner)
    }

    pub fn set_local(&mut self, values: &BTreeMap<String, BTreeMap<String, Value>>) -> Result<()> {
        let u = self.unlocked()?.clone();
        let _held = store::lock(&self.dir)?;
        self.reload();
        self.state.set_local(&u, self.owner, values)?;
        self.save()
    }

    /// Reads, changes and saves the vault-backed values in one step under the state lock.
    pub fn update_local<R>(
        &mut self,
        f: impl FnOnce(&mut BTreeMap<String, BTreeMap<String, Value>>) -> R,
    ) -> Result<R> {
        let u = self.unlocked()?.clone();
        let _held = store::lock(&self.dir)?;
        self.reload();
        let mut v = self.state.local(&u, self.owner)?;
        let r = f(&mut v);
        self.state.set_local(&u, self.owner, &v)?;
        self.save()?;
        Ok(r)
    }

    /// Takes the state as another process (the tray's watcher, a command) last saved it, when
    /// it is for the same vault.
    fn reload(&mut self) {
        let disk = State::load(&self.dir);
        if disk.vault_id.is_some() && disk.vault_id == self.state.vault_id {
            self.state = disk;
        }
    }

    fn device(&self) -> String {
        self.status.device_id.clone().unwrap_or_default()
    }

    fn open_sealed(&self, id: &str, version: i64, sealed: &str) -> Result<ItemPlain> {
        Ok(self
            .unlocked()?
            .open_item(self.owner, id, version, sealed)?)
    }

    fn seal(&self, id: &str, version: i64, item: &ItemPlain) -> Result<String> {
        Ok(self
            .unlocked()?
            .seal_item(&mut rand::rngs::OsRng, self.owner, id, version, item))
    }

    /// Pulls everything newer than the cursor: item_id -> (version, sealed, opened).
    fn pull_all(
        &mut self,
        report: &mut Report,
    ) -> Result<BTreeMap<String, (i64, String, ItemPlain)>> {
        let mut out = BTreeMap::new();
        let mut restarted = false;
        loop {
            let r = self.t.pull(self.state.cursor)?;
            if self.state.cursor > 0 && self.state.cursor < r.complete_since && !restarted {
                // Changes were dropped since this device last pulled: start over without bases.
                self.state.bases.clear();
                self.state.cursor = 0;
                restarted = true;
                out.clear();
                continue;
            }
            if let Ok(t) = DateTime::parse_from_rfc3339(&r.usage.server_time) {
                self.server_time = t.with_timezone(&Utc);
            }
            self.state.used = r.usage.used;
            self.state.limit = r.usage.limit;
            for w in r.items {
                if self
                    .state
                    .bases
                    .get(&w.item_id)
                    .is_some_and(|b| b.version >= w.version)
                {
                    continue; // our own upload, or nothing new
                }
                match self.open_sealed(&w.item_id, w.version, &w.ciphertext) {
                    Ok(p) => {
                        out.insert(w.item_id, (w.version, w.ciphertext, p));
                    }
                    Err(e) => report.errors.push(format!("an item didn't open: {e}")),
                }
            }
            self.state.cursor = r.cursor;
            if !r.more {
                return Ok(out);
            }
        }
    }

    fn item_from(&self, provider: &str, e: &Entry, base: Option<&ItemPlain>) -> ItemPlain {
        let mut value_by_platform = base
            .map(|b| b.value_by_platform.clone())
            .unwrap_or_default();
        if let Some(own) = &e.value_by_platform {
            value_by_platform.insert(self.status.platform.clone(), own.clone());
        }
        ItemPlain {
            provider: provider.to_string(),
            key: e.key.clone(),
            value: e.value.clone(),
            value_by_platform,
            platforms: e.platforms.clone(),
            modified_at: Utc::now().to_rfc3339(),
            device: self.device(),
            deleted: false,
            history: base.map(|b| b.history.clone()).unwrap_or_default(),
        }
    }

    fn deleted_from(&self, base: &ItemPlain) -> ItemPlain {
        ItemPlain {
            value: Value::Null,
            value_by_platform: Default::default(),
            modified_at: Utc::now().to_rfc3339(),
            device: self.device(),
            deleted: true,
            ..base.clone()
        }
    }

    /// Writes an item through its provider (the caller has checked the app isn't running).
    fn apply(&self, p: &dyn Provider, cx: &mut Context, item: &ItemPlain) -> Result<()> {
        if !item.applies_to(&self.status.platform) {
            return Ok(());
        }
        if item.deleted {
            p.delete(cx, &item.key)?;
        } else {
            let mut local = item.clone();
            local.value = effective_value(item, &self.status.platform);
            p.write(cx, &local)?;
        }
        Ok(())
    }

    /// One sync round over `providers`.
    pub fn sync(&mut self, providers: &[Box<dyn Provider>]) -> Result<Report> {
        let _held = store::lock(&self.dir)?;
        self.reload();
        let mut report = Report::default();
        let u = self.unlocked()?.clone();
        let mut local_values = self.state.local(&u, self.owner)?;
        let setting = self.status.setting.clone();
        let platform = self.status.platform.clone();
        let by_name: BTreeMap<&str, &dyn Provider> =
            providers.iter().map(|p| (p.name(), p.as_ref())).collect();

        // Server versions that waited for their app to close come back as remote changes, so
        // they are merged with anything changed here meanwhile.
        let waiting = std::mem::take(&mut self.state.waiting);
        let mut remote = self.pull_all(&mut report)?;
        for (id, b) in waiting {
            if remote.get(&id).is_some_and(|r| r.0 >= b.version) {
                continue;
            }
            if let Ok(item) = self.open_sealed(&id, b.version, &b.sealed) {
                remote.insert(id, (b.version, b.sealed, item));
            }
        }

        // Bases, opened (only for providers this device runs).
        let mut bases: BTreeMap<String, ItemPlain> = BTreeMap::new();
        for (id, b) in &self.state.bases {
            if let Ok(p) = self.open_sealed(id, b.version, &b.sealed) {
                if by_name.contains_key(p.provider.as_str()) {
                    bases.insert(id.clone(), p);
                }
            }
        }

        // Local entries.
        let mut local: BTreeMap<String, (&str, Entry)> = BTreeMap::new();
        // Providers that couldn't read this round (a locked file, a damaged profile): their
        // items are left alone, so a missing read is never taken for deletes.
        let mut failed: BTreeSet<&str> = BTreeSet::new();
        {
            let mut cx = Context {
                platform: &platform,
                setting: &setting,
                local: &mut local_values,
            };
            for p in providers {
                match p.read(&mut cx) {
                    Ok(entries) => {
                        for e in entries {
                            local.insert(u.item_id(p.name(), &e.key), (p.name(), e));
                        }
                    }
                    Err(err) => {
                        failed.insert(p.name());
                        report.errors.push(format!("{}: {err}", p.name()));
                    }
                }
            }
        }

        // Decide per item.
        let ids: BTreeSet<String> = remote
            .keys()
            .chain(local.keys())
            .chain(bases.keys())
            .cloned()
            .collect();
        // (item_id, base_version, item) to upload.
        let mut uploads: Vec<(String, i64, ItemPlain)> = vec![];
        {
            let mut cx = Context {
                platform: &platform,
                setting: &setting,
                local: &mut local_values,
            };
            for id in ids {
                let base = bases.get(&id);
                let base_version = self.state.bases.get(&id).map(|b| b.version).unwrap_or(0);
                let theirs = remote.get(&id);
                let provider_name = local
                    .get(&id)
                    .map(|(n, _)| *n)
                    .or(theirs.map(|t| t.2.provider.as_str()))
                    .or(base.map(|b| b.provider.as_str()));
                let Some(p) = provider_name.and_then(|n| by_name.get(n)).copied() else {
                    // A provider this device doesn't run (left out by the policy or switched off
                    // by the person): leave the item alone, but keep the newest server version,
                    // since the cursor moves past it, so it is merged once the provider runs.
                    if let Some((v, s, _)) = theirs {
                        self.state.waiting.insert(
                            id.clone(),
                            Base {
                                version: *v,
                                sealed: s.clone(),
                            },
                        );
                    }
                    continue;
                };
                if failed.contains(p.name()) {
                    continue;
                }
                // Waiting for the person: nothing to do until they decide or the server moves on.
                if theirs.is_none() && self.state.conflicts.contains_key(&id) {
                    continue;
                }
                // The app runs: its data can't be written now; take it up again next round.
                let item_key = local
                    .get(&id)
                    .map(|(_, e)| e.key.as_str())
                    .or(theirs.map(|t| t.2.key.as_str()))
                    .or(base.map(|b| b.key.as_str()))
                    .unwrap_or("");
                // No place for it here: never a delete; keep the newest version waiting, with no
                // base, so it is written as new once the place appears.
                if !local.contains_key(&id) && !p.holds(&cx, item_key) {
                    let keep = theirs
                        .map(|(v, s, _)| Base {
                            version: *v,
                            sealed: s.clone(),
                        })
                        .or_else(|| self.state.bases.get(&id).cloned());
                    self.state.bases.remove(&id);
                    if let Some(b) = keep {
                        self.state.waiting.insert(id.clone(), b);
                    }
                    report.elsewhere += 1;
                    continue;
                }
                if !p.ready(item_key) {
                    if let Some((v, sealed, _)) = theirs {
                        self.state.waiting.insert(
                            id.clone(),
                            Base {
                                version: *v,
                                sealed: sealed.clone(),
                            },
                        );
                        report.waiting += 1;
                    }
                    continue;
                }
                // Items for another platform are never read here; don't take their absence as a
                // delete.
                if base.is_some_and(|b| !b.applies_to(&platform)) && !local.contains_key(&id) {
                    if let Some((v, s, _)) = theirs {
                        self.state.bases.insert(
                            id.clone(),
                            Base {
                                version: *v,
                                sealed: s.clone(),
                            },
                        );
                    }
                    continue;
                }
                let ours: Option<ItemPlain> = match (local.get(&id), base) {
                    (Some((n, e)), b) => {
                        let unchanged = b.is_some_and(|b| {
                            !b.deleted
                                && effective_value(b, &platform) == e.value
                                && b.platforms == e.platforms
                        });
                        (!unchanged).then(|| self.item_from(n, e, b))
                    }
                    (None, Some(b)) if !b.deleted => Some(self.deleted_from(b)),
                    _ => None,
                };
                match (ours, theirs) {
                    (None, None) => {}
                    (None, Some((v, sealed, item))) => {
                        self.apply(p, &mut cx, item)?;
                        self.state.bases.insert(
                            id.clone(),
                            Base {
                                version: *v,
                                sealed: sealed.clone(),
                            },
                        );
                        report.downloaded += 1;
                    }
                    (Some(o), None) => uploads.push((id.clone(), base_version, o)),
                    // Already the same here (a first sync on a device that had it): take it.
                    (Some(o), Some((v, sealed, th)))
                        if !o.deleted
                            && !th.deleted
                            && o.value == effective_value(th, &platform) =>
                    {
                        self.state.bases.insert(
                            id.clone(),
                            Base {
                                version: *v,
                                sealed: sealed.clone(),
                            },
                        );
                    }
                    (Some(o), Some((v, sealed, th))) => {
                        let m = merge_items(base, &o, th, &|path| p.rule(path), self.server_time);
                        if !m.conflicts.is_empty() {
                            self.note_conflict(&id, *v, sealed, &m.conflicts);
                            report.conflicts += 1;
                            continue;
                        }
                        self.apply(p, &mut cx, &m.item)?;
                        report.merged += 1;
                        uploads.push((id.clone(), *v, m.item));
                    }
                }
            }
        }

        // Upload, merging again where another device won the race.
        let bases_for_retry = bases;
        let mut pending = uploads;
        let mut budget = PUSH_BYTES;
        for _ in 0..=MAX_RETRIES {
            if pending.is_empty() {
                break;
            }
            let mut next = vec![];
            let mut rest: &[(String, i64, ItemPlain)] = &pending;
            while !rest.is_empty() {
                let chunk = &rest[..chunk_len(rest, budget)];
                let mut changes = vec![];
                for (id, base_version, item) in chunk {
                    changes.push(Change {
                        item_id: id.clone(),
                        base_version: *base_version,
                        ciphertext: self.seal(id, base_version + 1, item)?,
                        tombstone: item.deleted,
                    });
                }
                let sealed: BTreeMap<String, String> = changes
                    .iter()
                    .map(|c| (c.item_id.clone(), c.ciphertext.clone()))
                    .collect();
                let bytes: usize = changes.iter().map(|c| c.ciphertext.len()).sum();
                let r = self.t.push(self.header_version, changes)?;
                if r.result != "ok" {
                    if r.result == "over_limit"
                        && r.which.as_deref() == Some("batch")
                        && chunk.len() > 1
                    {
                        budget = (bytes / 2).max(1);
                        continue;
                    }
                    if r.result == "over_limit" {
                        return Err(Refused::OverLimit(r.which.unwrap_or_default()).into());
                    }
                    return Err(Refused::StaleVault.into());
                }
                self.state.used = r.usage.used;
                self.state.limit = r.usage.limit;
                for res in r.results {
                    let Some((_, _, ours)) = chunk.iter().find(|(i, _, _)| *i == res.item_id)
                    else {
                        continue;
                    };
                    if res.result == "ok" {
                        self.state.bases.insert(
                            res.item_id.clone(),
                            Base {
                                version: res.version,
                                sealed: sealed[&res.item_id].clone(),
                            },
                        );
                        self.state.conflicts.remove(&res.item_id);
                        report.uploaded += 1;
                        continue;
                    }
                    let Some(cur) = res.current else {
                        continue;
                    };
                    let theirs = match self.open_sealed(&cur.item_id, cur.version, &cur.ciphertext)
                    {
                        Ok(t) => t,
                        Err(e) => {
                            report.errors.push(format!("an item didn't open: {e}"));
                            continue;
                        }
                    };
                    let Some(p) = by_name.get(theirs.provider.as_str()).copied() else {
                        continue;
                    };
                    if !p.ready(&theirs.key) {
                        self.state.waiting.insert(
                            res.item_id.clone(),
                            Base {
                                version: cur.version,
                                sealed: cur.ciphertext.clone(),
                            },
                        );
                        report.waiting += 1;
                        continue;
                    }
                    let m = merge_items(
                        bases_for_retry.get(&res.item_id),
                        ours,
                        &theirs,
                        &|path| p.rule(path),
                        self.server_time,
                    );
                    if !m.conflicts.is_empty() {
                        self.note_conflict(
                            &res.item_id,
                            cur.version,
                            &cur.ciphertext,
                            &m.conflicts,
                        );
                        report.conflicts += 1;
                        continue;
                    }
                    let mut cx = Context {
                        platform: &platform,
                        setting: &setting,
                        local: &mut local_values,
                    };
                    self.apply(p, &mut cx, &m.item)?;
                    report.merged += 1;
                    next.push((res.item_id.clone(), cur.version, m.item));
                }
                rest = &rest[chunk.len()..];
            }
            pending = next;
        }
        if !pending.is_empty() {
            report.errors.push(format!(
                "{} item(s) kept changing on other devices; trying again later",
                pending.len()
            ));
        }

        self.state.set_local(&u, self.owner, &local_values)?;
        self.state.header_version = self.header_version;
        self.state.last_sync = Some(Utc::now().to_rfc3339());
        report.used = self.state.used;
        report.limit = self.state.limit;
        report.conflicts = self.state.conflicts.len();
        self.save()?;
        Ok(report)
    }

    fn note_conflict(&mut self, id: &str, version: i64, sealed: &str, c: &[Conflict]) {
        self.state.conflicts.insert(
            id.to_string(),
            Pending {
                theirs_version: version,
                theirs_sealed: sealed.to_string(),
                paths: c.iter().map(|c| c.path.clone()).collect(),
            },
        );
    }

    /// How many items of each kind are synced (names only; needs the open key).
    pub fn kinds(&self) -> Vec<(String, usize)> {
        let mut n: BTreeMap<String, usize> = BTreeMap::new();
        for (id, b) in &self.state.bases {
            if let Ok(p) = self.open_sealed(id, b.version, &b.sealed) {
                // The person's choices are bookkeeping, not something they sync.
                if !p.deleted && p.provider != crate::choices::PROVIDER {
                    *n.entry(p.provider).or_default() += 1;
                }
            }
        }
        n.into_iter().collect()
    }

    /// Every item on the server counted by kind, whether or not this device runs its provider,
    /// without applying or keeping anything (lab runs and diagnostics).
    pub fn remote_kinds(&mut self) -> Result<Vec<(String, usize)>> {
        self.unlocked()?;
        let mut report = Report::default();
        let mut n: BTreeMap<String, usize> = BTreeMap::new();
        for (_, (_, _, item)) in self.pull_all(&mut report)? {
            if !item.deleted {
                *n.entry(item.provider).or_default() += 1;
            }
        }
        Ok(n.into_iter().collect())
    }

    /// The conflicts waiting for the person: (item_id, provider, key, theirs).
    pub fn conflicts(&self) -> Vec<(String, ItemPlain, ItemPlain)> {
        let mut out = vec![];
        for (id, p) in &self.state.conflicts {
            let Ok(theirs) = self.open_sealed(id, p.theirs_version, &p.theirs_sealed) else {
                continue;
            };
            let ours = self
                .state
                .bases
                .get(id)
                .and_then(|b| self.open_sealed(id, b.version, &b.sealed).ok())
                .unwrap_or_else(|| theirs.clone());
            out.push((id.clone(), ours, theirs));
        }
        out
    }

    /// Decides a conflict: keep this device's value (`mine`, uploaded in the next round over the
    /// other one) or take the other device's (written here now).
    pub fn resolve(&mut self, providers: &[Box<dyn Provider>], id: &str, mine: bool) -> Result<()> {
        let p = self
            .state
            .conflicts
            .get(id)
            .cloned()
            .context("no such conflict")?;
        let theirs = self.open_sealed(id, p.theirs_version, &p.theirs_sealed)?;
        if !mine {
            let provider = providers
                .iter()
                .find(|x| x.name() == theirs.provider)
                .context("that kind of data isn't synced on this device")?;
            if !provider.ready(&theirs.key) {
                bail!("close the app first, then try again");
            }
            let u = self.unlocked()?.clone();
            let mut values = self.state.local(&u, self.owner)?;
            let setting = self.status.setting.clone();
            let platform = self.status.platform.clone();
            let mut cx = Context {
                platform: &platform,
                setting: &setting,
                local: &mut values,
            };
            self.apply(provider.as_ref(), &mut cx, &theirs)?;
            self.state.set_local(&u, self.owner, &values)?;
        }
        // Either way the other version becomes the base: with `mine` the local value then differs
        // from it and is uploaded over it.
        self.state.bases.insert(
            id.to_string(),
            Base {
                version: p.theirs_version,
                sealed: p.theirs_sealed,
            },
        );
        self.state.conflicts.remove(id);
        self.save()
    }
}

/// How many of `items` go in the next upload: at least one, at most [`PUSH_BATCH`], and no more
/// than `budget` bytes of ciphertext as far as can be told before sealing (base64 of the item with
/// room for the envelope).
fn chunk_len(items: &[(String, i64, ItemPlain)], budget: usize) -> usize {
    let mut bytes = 0;
    for (n, (_, _, item)) in items.iter().enumerate().take(PUSH_BATCH) {
        let est = serde_json::to_vec(item).map(|v| v.len()).unwrap_or(0) * 4 / 3 + 256;
        if n > 0 && bytes + est > budget {
            return n;
        }
        bytes += est;
    }
    items.len().min(PUSH_BATCH)
}
