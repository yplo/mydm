// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Moves everything sealed under an older key-encryption key to the newest one in `MDM_KEK`, so
//! that the old one can be removed (docs/design/key-inventory-and-rotation.md, "A new KEK").
//! What there is to move is the list `mdm_db::sealed::SEALED`.
//!
//! A round goes through the list in small transactions. Each value is replaced only if it is
//! still the one that was opened, with the same associated data, and rows somebody else holds
//! are left for the next round, so nothing waits and no change is lost. A restart in the middle
//! loses nothing either: what is left is found again by its key ID. One instance at a time does
//! it (an advisory lock). A value that can't be opened is counted, logged without its content and
//! never changed. `GET /api/v1/key-encryption` tells an admin what is left and which old key can
//! go; the server log says the same, and the supervisor's status page that a key is missing.
//!
//! Security-relevant (secret storage): plaintext exists only between opening and sealing.

use crate::AppState;
use axum::{extract::State, Json};
use mdm_db::sealed::{self, Form, Item, Sealed, SEALED};
use mdm_http::{ApiError, ApiResult};
use mdm_signer::Kek;
use serde::Serialize;
use serde_json::json;
use sqlx::postgres::PgAdvisoryLock;
use sqlx::{Connection, PgConnection, PgPool};
use std::collections::BTreeMap;
use std::time::Duration;
use uuid::Uuid;

/// Items per transaction (script output can be a megabyte each).
const BATCH: i64 = 50;
/// The next round while something is still under an older key, and otherwise. The second one
/// catches what a service sealed that was restarted later than this one.
const SOON: Duration = Duration::from_secs(60);
const LATER: Duration = Duration::from_secs(3600);

/// What one round did.
#[derive(Debug, Clone, Default)]
pub struct Round {
    /// Moved items by entry (`Sealed::id`).
    pub moved: BTreeMap<&'static str, u64>,
    /// Items that didn't open with the key they name, by entry, tenant and key ID.
    pub failed: BTreeMap<(&'static str, Uuid, String), u64>,
}

impl Round {
    pub fn moved_total(&self) -> u64 {
        self.moved.values().sum()
    }

    pub fn failed_total(&self) -> u64 {
        self.failed.values().sum()
    }

    fn failed_by_entry(&self) -> BTreeMap<&'static str, u64> {
        let mut m = BTreeMap::new();
        for ((id, ..), n) in &self.failed {
            *m.entry(*id).or_default() += n;
        }
        m
    }
}

fn open(kek: &Kek, s: &Sealed, i: &Item) -> Result<Vec<u8>, mdm_signer::SignerError> {
    match s.form {
        Form::Split { .. } => kek.unwrap(&i.kid, &i.aad, &i.value),
        _ => kek.open(&i.aad, &i.value),
    }
}

/// One round over the whole server; `None` when another instance is at it.
/// `tenant` is whose audit log gets the start and the end.
pub async fn run_once(pool: &PgPool, kek: &Kek, tenant: Uuid) -> anyhow::Result<Option<Round>> {
    let lock = PgAdvisoryLock::new("mdm.kek_rewrap");
    let mut conn = match lock.try_acquire(pool.acquire().await?).await? {
        sqlx::Either::Left(held) => held,
        sqlx::Either::Right(_) => return Ok(None),
    };
    let round = work(&mut conn, kek, tenant).await;
    conn.release_now().await?;
    round.map(Some)
}

async fn work(conn: &mut PgConnection, kek: &Kek, tenant: Uuid) -> anyhow::Result<Round> {
    let older: Vec<String> = kek.kids().iter().skip(1).map(|k| k.to_string()).collect();
    let mut round = Round::default();
    if older.is_empty() {
        return Ok(round);
    }
    let mut started = false;
    for s in SEALED {
        // Items not to look at again in this round.
        let mut skip: Vec<String> = Vec::new();
        loop {
            let mut tx = conn.begin().await?;
            let items = sealed::batch(&mut tx, s, &older, &skip, BATCH).await?;
            if items.is_empty() {
                break;
            }
            let mut opened = Vec::new();
            let mut refused = Vec::new();
            for i in items {
                match open(kek, s, &i) {
                    Ok(plain) => opened.push((i, plain)),
                    Err(_) => refused.push(i),
                }
            }
            if !opened.is_empty() && !started {
                // The audit log's lock is never taken while rows are held: say it first, then
                // read the batch again.
                tx.rollback().await?;
                audit(
                    conn,
                    tenant,
                    "kek.rewrap_started",
                    json!({"kek_kid": kek.current_kid(), "from": older}),
                )
                .await?;
                started = true;
                continue;
            }
            for i in refused {
                *round
                    .failed
                    .entry((s.id, i.tenant_id, i.kid.clone()))
                    .or_default() += 1;
                skip.push(i.key);
            }
            for (i, plain) in opened {
                let (kid, new) = match s.form {
                    Form::Split { .. } => kek.wrap(&i.aad, &plain),
                    _ => (kek.current_kid().to_string(), kek.seal(&i.aad, &plain)),
                };
                if sealed::replace(&mut tx, s, &i, &new, &kid).await? {
                    *round.moved.entry(s.id).or_default() += 1;
                } else {
                    skip.push(i.key);
                }
            }
            tx.commit().await?;
        }
    }
    if started {
        audit(
            conn,
            tenant,
            "kek.rewrap_finished",
            json!({
                "kek_kid": kek.current_kid(),
                "moved": round.moved,
                "failed": round.failed_by_entry(),
            }),
        )
        .await?;
    }
    Ok(round)
}

async fn audit(
    conn: &mut PgConnection,
    tenant: Uuid,
    action: &str,
    detail: serde_json::Value,
) -> sqlx::Result<()> {
    let mut tx = conn.begin().await?;
    mdm_db::audit::append(&mut tx, tenant, "system", action, "kek", detail).await?;
    tx.commit().await
}

/// How many items of one kind one tenant has under one key.
#[derive(Debug, Clone)]
pub struct Under {
    pub kind: &'static str,
    pub kid: String,
    pub tenant_id: Uuid,
    pub items: i64,
}

/// Everything sealed, of every tenant when called outside a request's tenant scope.
pub async fn inventory(pool: &PgPool) -> sqlx::Result<Vec<Under>> {
    let mut conn = pool.acquire().await?;
    let mut all = Vec::new();
    for s in SEALED {
        for c in sealed::count(&mut conn, s).await? {
            all.push(Under {
                kind: s.id,
                kid: c.kid,
                tenant_id: c.tenant_id,
                items: c.items,
            });
        }
    }
    Ok(all)
}

/// [`inventory`] of the whole server from inside a request: a task of its own has no tenant
/// scope. Only totals of it may go into an answer.
async fn whole_server(pool: &PgPool) -> ApiResult<Vec<Under>> {
    let pool = pool.clone();
    tokio::spawn(async move { inventory(&pool).await })
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?
        .map_err(ApiError::from)
}

fn loaded(kek: Option<&Kek>) -> Vec<String> {
    kek.map(|k| k.kids().iter().map(|k| k.to_string()).collect())
        .unwrap_or_default()
}

/// Items by key ID, for the keys that are not in `MDM_KEK`.
pub fn missing(all: &[Under], loaded: &[String]) -> BTreeMap<String, i64> {
    let mut m = BTreeMap::new();
    for u in all.iter().filter(|u| !loaded.contains(&u.kid)) {
        *m.entry(u.kid.clone()).or_default() += u.items;
    }
    m
}

/// A key ID as people read it; a value that names none is damaged.
fn shown(kid: &str) -> &str {
    if kid.is_empty() {
        "(no key ID)"
    } else {
        kid
    }
}

/// For the upgrade check: what stored secrets need and `MDM_KEK` lacks, in words.
pub async fn missing_words(st: &AppState) -> ApiResult<Option<String>> {
    let kek = st.signer.as_ref().map(|s| &s.kek);
    let gone = missing(&whole_server(&st.pool).await?, &loaded(kek));
    if gone.is_empty() {
        return Ok(None);
    }
    let kids: Vec<&str> = gone.keys().map(|k| shown(k)).collect();
    Ok(Some(format!(
        "MDM_KEK lacks a key that {} stored secrets still need: {}. Put it back after the \
         newest one and restart",
        gone.values().sum::<i64>(),
        kids.join(", ")
    )))
}

/// Tell the log and the supervisor's status page how the keys stand, when that changed. Returns
/// whether something is still under an older key.
async fn report(st: &AppState, last: &mut String) -> anyhow::Result<bool> {
    let kek = st.signer.as_ref().map(|s| &s.kek);
    let loaded = loaded(kek);
    let all = inventory(&st.pool).await?;
    let gone = missing(&all, &loaded);
    let old: BTreeMap<&str, i64> = loaded
        .iter()
        .skip(1)
        .map(|k| {
            let n: i64 = all.iter().filter(|u| u.kid == *k).map(|u| u.items).sum();
            (k.as_str(), n)
        })
        .collect();
    let left = old.values().any(|n| *n > 0);
    let now = format!("{gone:?} {old:?}");
    if *last == now {
        return Ok(left);
    }
    *last = now;
    // The page is public: whether a key is missing, never which or how much needs it.
    println!(
        "MDM-KEK {}",
        json!({"state": if gone.is_empty() { "ok" } else { "missing" }})
    );
    for (kid, items) in &gone {
        let mut kinds: Vec<&str> = all
            .iter()
            .filter(|u| u.kid == *kid)
            .map(|u| u.kind)
            .collect();
        kinds.dedup();
        tracing::error!(
            kek_kid = shown(kid),
            items,
            kinds = kinds.join(", "),
            "MDM_KEK lacks a key that stored secrets need, so they can't be used: put it back after the newest one and restart"
        );
    }
    for (kid, items) in old {
        if items == 0 {
            tracing::info!(
                kek_kid = kid,
                "nothing is sealed under this key-encryption key any more: it can be removed from MDM_KEK; keep it with backups made until now"
            );
        } else {
            tracing::info!(
                kek_kid = kid,
                items,
                "still sealed under this older key-encryption key: keep it in MDM_KEK"
            );
        }
    }
    Ok(left)
}

/// A round at start, then again soon while something is left and hourly otherwise. Also without
/// `MDM_KEK`, to say what needs it.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut last = String::new();
        // Before the first round: a missing key is said at once.
        if let Err(e) = report(&st, &mut last).await {
            tracing::warn!(error = %format!("{e:#}"), "looking for secrets under older key-encryption keys");
        }
        loop {
            let left = match one(&st, &mut last).await {
                Ok(left) => left,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "re-wrapping under the newest key-encryption key; it goes on in a minute");
                    true
                }
            };
            tokio::time::sleep(if left { SOON } else { LATER }).await;
        }
    });
}

async fn one(st: &AppState, last: &mut String) -> anyhow::Result<bool> {
    let mut failed = 0;
    if let Some(s) = &st.signer {
        if let Some(round) = run_once(&st.pool, &s.kek, st.tenant_id).await? {
            if round.moved_total() > 0 {
                tracing::info!(
                    items = round.moved_total(),
                    kek_kid = s.kek.current_kid(),
                    "re-wrapped stored secrets under the newest key-encryption key"
                );
            }
            failed = round.failed_total();
            let mut before = st.kek_round.lock().unwrap_or_else(|e| e.into_inner());
            if failed > 0 && before.failed != round.failed {
                tracing::warn!(
                    items = failed,
                    kinds = ?round.failed_by_entry(),
                    "stored secrets don't open with the key-encryption key they name; they are kept as they are"
                );
            }
            *before = round;
        }
    }
    let left = report(st, last).await?;
    // What can't be opened doesn't get better within a minute.
    Ok(left && failed == 0)
}

#[derive(Serialize)]
pub struct KekView {
    /// The key's ID in `MDM_KEK`; empty for stored values that name no key.
    pub kid: String,
    /// `MDM_KEK` has it.
    pub loaded: bool,
    /// New secrets are sealed under it (the first in `MDM_KEK`).
    pub current: bool,
    /// Your organization's items under it.
    pub items: i64,
    /// Nothing on the whole server is under it any more: it can be removed from `MDM_KEK`.
    pub removable: bool,
}

#[derive(Serialize)]
pub struct KekItems {
    /// What it is, such as `signing_keys` or `offline_secrets`. New values may be added.
    pub kind: String,
    pub kid: String,
    pub items: i64,
    /// Of these, how many didn't open with that key at the last round. They are kept.
    pub failed: u64,
}

#[derive(Serialize)]
pub struct KeyEncryption {
    /// `ok`, `moving` (items are still under an older key), `missing` (stored secrets need a key
    /// that `MDM_KEK` lacks) or `off` (`MDM_KEK` isn't set and nothing needs it). New values may
    /// be added.
    pub state: String,
    pub keys: Vec<KekView>,
    pub items: Vec<KekItems>,
}

/// `GET /api/v1/key-encryption`: what is sealed under which key-encryption key, and which older
/// key can be removed from `MDM_KEK`.
pub async fn get_state(State(st): State<AppState>) -> ApiResult<Json<KeyEncryption>> {
    let kek = st.signer.as_ref().map(|s| &s.kek);
    let loaded = loaded(kek);
    let all = whole_server(&st.pool).await?;
    let own: Vec<&Under> = all.iter().filter(|u| u.tenant_id == st.tenant_id).collect();
    let mut kids = loaded.clone();
    for u in &own {
        if !kids.contains(&u.kid) {
            kids.push(u.kid.clone());
        }
    }
    let used = |kid: &str| all.iter().any(|u| u.kid == kid);
    let keys: Vec<KekView> = kids
        .iter()
        .enumerate()
        .map(|(n, kid)| {
            let here = loaded.contains(kid);
            let current = here && n == 0;
            KekView {
                kid: kid.clone(),
                loaded: here,
                current,
                items: own.iter().filter(|u| u.kid == *kid).map(|u| u.items).sum(),
                removable: here && !current && !used(kid),
            }
        })
        .collect();
    let state = if !missing(&all, &loaded).is_empty() {
        "missing"
    } else if loaded.is_empty() {
        "off"
    } else if loaded.iter().skip(1).any(|k| used(k)) {
        "moving"
    } else {
        "ok"
    };
    let round = st
        .kek_round
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let items = own
        .iter()
        .map(|u| KekItems {
            kind: u.kind.into(),
            kid: u.kid.clone(),
            items: u.items,
            failed: round
                .failed
                .get(&(u.kind, u.tenant_id, u.kid.clone()))
                .copied()
                .unwrap_or(0),
        })
        .collect();
    Ok(Json(KeyEncryption {
        state: state.into(),
        keys,
        items,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn under(kid: &str, items: i64) -> Under {
        Under {
            kind: "settings",
            kid: kid.into(),
            tenant_id: Uuid::nil(),
            items,
        }
    }

    #[test]
    fn keys_that_are_needed_and_not_loaded() {
        let all = [under("kek-1", 2), under("kek-2", 1), under("kek-1", 3)];
        let both = ["kek-2".to_string(), "kek-1".to_string()];
        assert!(missing(&all, &both).is_empty());
        assert_eq!(missing(&all, &both[..1])["kek-1"], 5);
        assert_eq!(missing(&all, &[]).len(), 2);
    }
}
