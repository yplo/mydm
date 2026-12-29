// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Reminders for the keys the server gets from its environment (docs/design/key-inventory-and-rotation.md,
//! "Keys from the server's environment"): since when each is in use, and which are due for
//! replacement. Shown with certificate health (`pki.rs` `load_health`).
//!
//! A key is never stored, logged, returned or audited, and neither is a hash of it. Keys with a
//! name (`kid`) are remembered by name. The others are recognised by their SHA-256, stored only
//! sealed under the KEK: without the KEK, which is never in the database, it says nothing.

use crate::AppState;
use chrono::{DateTime, Utc};
use mdm_db::environment_keys::{self as db, EnvironmentKey};
use mdm_db::{audit, settings::Values, setup};
use mdm_signer::Kek;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};

/// Setup step that records when this installation began to watch its keys.
pub const STEP: &str = "environment_keys";
/// Prefix of the token the supervisor makes for itself at each start in demo mode.
const DEMO_TOKEN: &str = "mdmdemo";

/// The kinds of keys: name, variable and the setting with its lifetime.
const KINDS: &[(&str, &str, &str)] = &[
    ("kek", "MDM_KEK", "pki.kek_max_age_days"),
    (
        "backup",
        "MDM_BACKUP_RECIPIENTS",
        "pki.backup_key_max_age_days",
    ),
    (
        "device_proxy",
        "MDM_DEVICE_PROXY_KEYS",
        "pki.proxy_key_max_age_days",
    ),
    (
        "diagnostics",
        "MDM_DIAGNOSTIC_KEYS",
        "pki.diagnostics_key_max_age_days",
    ),
    ("feed", "MDM_FEED_SEAL_KEY", "pki.feed_key_max_age_days"),
    (
        "admin_token",
        "MDM_ADMIN_TOKENS",
        "pki.admin_token_max_age_days",
    ),
];

/// How a key is recognised. No `Debug`: a digest must not reach a log.
#[derive(Clone, PartialEq, Eq)]
enum Id {
    Kid(String),
    Digest(Vec<u8>),
}

/// A key the server has right now.
pub struct Present {
    kind: &'static str,
    id: Id,
    position: i32,
}

fn list(spec: &str) -> impl Iterator<Item = &str> {
    spec.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// The keys in the environment. `get` reads a variable; the KEK and the admin tokens are passed as
/// the server parsed them.
pub fn present(
    kek: &Kek,
    admin_tokens: &[String],
    get: impl Fn(&str) -> Option<String>,
) -> Vec<Present> {
    let kid = |s: &str| Id::Kid(s.split_once(':').map_or(s, |(k, _)| k).trim().to_string());
    let secret = |s: &str| Id::Digest(Sha256::digest(s.as_bytes()).to_vec());
    let mut out: Vec<Present> = vec![];
    for (kind, variable, _) in KINDS {
        let value = get(variable).unwrap_or_default();
        let ids: Vec<Id> = match *kind {
            "kek" => kek
                .kids()
                .into_iter()
                .map(|k| Id::Kid(k.to_string()))
                .collect(),
            // Only what has a name: a spec without `kid:` is refused elsewhere and may be anything.
            "backup" | "feed" => list(&value).filter(|s| s.contains(':')).map(kid).collect(),
            "admin_token" => admin_tokens
                .iter()
                .filter(|t| !t.starts_with(DEMO_TOKEN))
                .map(|t| secret(t))
                .collect(),
            // Shorter ones aren't accepted as keys.
            _ => list(&value).filter(|s| s.len() >= 32).map(secret).collect(),
        };
        let mut position = 0;
        for id in ids {
            if !out.iter().any(|p| p.kind == *kind && p.id == id) {
                out.push(Present { kind, id, position });
                position += 1;
            }
        }
    }
    out
}

/// Compare the keys in the environment with those seen before, once at each start.
pub async fn record(st: &AppState, present: &[Present]) -> anyhow::Result<()> {
    let Some(signer) = &st.signer else {
        return Ok(());
    };
    let (kek, tenant) = (&signer.kek, st.tenant_id);
    let aad = |kind: &str| format!("environment_key:{tenant}:{kind}");
    let mut tx = st.pool.begin().await?;
    db::lock(&mut tx).await?;
    // The first start that watches: on an existing installation the keys may be years old.
    let first = setup::claim(&mut tx, tenant, STEP, "watching").await?;
    let age_known = !first || setup::is_fresh(&mut tx, tenant).await?;
    let known: Vec<(EnvironmentKey, Option<Id>)> = db::all(&mut tx, tenant)
        .await?
        .into_iter()
        .map(|k| {
            let id = match (&k.kid, &k.mark) {
                (Some(kid), _) => Some(Id::Kid(kid.clone())),
                (None, Some(m)) => kek.open(&aad(&k.kind), m).ok().map(Id::Digest),
                (None, None) => None,
            };
            (k, id)
        })
        .collect();

    let mut changes: Vec<(&str, &str, Option<String>)> = vec![];
    for p in present {
        let kid = match &p.id {
            Id::Kid(k) => Some(k.clone()),
            Id::Digest(_) => None,
        };
        let seen = known
            .iter()
            .find(|(k, id)| k.kind == p.kind && id.as_ref() == Some(&p.id));
        if let Some((k, _)) = seen {
            if k.place != Some(p.position) {
                db::set_place(&mut tx, tenant, k.id, Some(p.position)).await?;
            }
            if k.place.is_none() {
                changes.push(("environment_key.added", p.kind, kid));
            }
            continue;
        }
        let mark = match &p.id {
            Id::Kid(_) => None,
            Id::Digest(d) => Some(kek.seal(&aad(p.kind), d)),
        };
        // A mark of the last start that doesn't open (the KEK was replaced without the old one
        // beside it) may be this very key, so its age isn't known.
        let lost = mark.is_some()
            && known
                .iter()
                .any(|(k, id)| k.kind == p.kind && k.place.is_some() && id.is_none());
        db::add(
            &mut tx,
            tenant,
            p.kind,
            kid.as_deref(),
            mark.as_deref(),
            age_known && !lost,
            p.position,
        )
        .await?;
        if !first {
            changes.push(("environment_key.added", p.kind, kid));
        }
    }
    for (k, id) in &known {
        let here = present
            .iter()
            .any(|p| p.kind == k.kind && Some(&p.id) == id.as_ref());
        if !here && k.place.is_some() {
            db::set_place(&mut tx, tenant, k.id, None).await?;
            changes.push(("environment_key.removed", &k.kind, k.kid.clone()));
        }
        if let (Some(m), Some(Id::Digest(d))) = (&k.mark, id) {
            if kek.needs_rewrap(m) {
                db::set_mark(&mut tx, tenant, k.id, &kek.seal(&aad(&k.kind), d)).await?;
            }
        }
    }
    for (action, kind, kid) in changes {
        audit::append(
            &mut tx,
            tenant,
            "system",
            action,
            &format!("environment_key:{kind}"),
            json!({"kind": kind, "kid": kid}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// One key from the environment, as certificate health shows it.
#[derive(Debug, Serialize)]
pub struct EnvironmentKeyHealth {
    /// `kek`, `backup`, `device_proxy`, `diagnostics`, `feed` or `admin_token`.
    kind: String,
    /// The environment variable it comes from.
    variable: &'static str,
    /// Its name, for the kinds that have one.
    kid: Option<String>,
    /// Its place in the variable, 1 for the first.
    position: i32,
    /// Since when this server knows it.
    first_seen_at: DateTime<Utc>,
    /// `false`: it was there before the server began to watch, so it may be older.
    age_known: bool,
    /// Whole days since `first_seen_at`.
    days: i64,
    /// Its lifetime, a server setting; 0 for no reminder.
    max_age_days: i64,
    /// Admins are reminded about it.
    warn: bool,
    /// What to do when `warn`: `replace` it, or `remove` it because a newer one is there.
    action: Option<&'static str>,
}

/// What the reminder asks for: `None` while the key is within its lifetime. An older KEK stays in
/// the list as long as something is sealed under it, so only the first one counts.
fn action(
    k: &EnvironmentKey,
    all: &[EnvironmentKey],
    max: i64,
    now: DateTime<Utc>,
) -> Option<&'static str> {
    if max <= 0 || (now - k.first_seen_at).num_days() < max {
        return None;
    }
    if k.kind == "kek" {
        return (k.place == Some(0)).then_some("replace");
    }
    let newer = all
        .iter()
        .any(|o| o.kind == k.kind && o.first_seen_at > k.first_seen_at);
    Some(if newer { "remove" } else { "replace" })
}

/// The keys the server had at its start, with the reminders that are due.
pub async fn health(
    st: &AppState,
    v: &Values,
    now: DateTime<Utc>,
) -> sqlx::Result<Vec<EnvironmentKeyHealth>> {
    let keys = db::in_use(&st.pool, st.tenant_id).await?;
    let mut out = vec![];
    for (kind, variable, setting) in KINDS {
        let max = v.int(setting);
        for k in keys.iter().filter(|k| k.kind == *kind) {
            let action = action(k, &keys, max, now);
            out.push(EnvironmentKeyHealth {
                kind: k.kind.clone(),
                variable,
                kid: k.kid.clone(),
                position: k.place.unwrap_or_default() + 1,
                first_seen_at: k.first_seen_at,
                age_known: k.age_known,
                days: (now - k.first_seen_at).num_days(),
                max_age_days: max,
                warn: action.is_some(),
                action,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use std::slice::from_ref;

    fn key(kind: &str, position: i32, days: i64, now: DateTime<Utc>) -> EnvironmentKey {
        EnvironmentKey {
            id: uuid::Uuid::now_v7(),
            kind: kind.into(),
            kid: Some(format!("k{position}")),
            mark: None,
            first_seen_at: now - Duration::days(days),
            age_known: true,
            place: Some(position),
        }
    }

    #[test]
    fn an_old_key_is_replaced_and_then_taken_out() {
        let now = Utc::now();
        let old = key("device_proxy", 1, 365, now);
        assert_eq!(action(&old, from_ref(&old), 366, now), None);
        assert_eq!(action(&old, from_ref(&old), 0, now), None, "0 is off");
        assert_eq!(action(&old, from_ref(&old), 365, now), Some("replace"));
        let new = key("device_proxy", 0, 1, now);
        let both = [new.clone(), old.clone()];
        assert_eq!(action(&old, &both, 365, now), Some("remove"));
        assert_eq!(action(&new, &both, 365, now), None);
        // Another kind's new key doesn't count.
        let other = [key("diagnostics", 0, 1, now), old.clone()];
        assert_eq!(action(&old, &other, 365, now), Some("replace"));
    }

    #[test]
    fn an_older_kek_stays() {
        let now = Utc::now();
        let (new, old) = (key("kek", 0, 1, now), key("kek", 1, 900, now));
        assert_eq!(action(&old, &[new, old.clone()], 365, now), None);
        let first = key("kek", 0, 900, now);
        assert_eq!(action(&first, from_ref(&first), 365, now), Some("replace"));
    }

    #[test]
    fn finds_the_keys_in_the_environment() {
        let kek = Kek::parse(&format!(
            "{},{}",
            Kek::generate_spec("kek-2"),
            Kek::generate_spec("kek-1")
        ))
        .unwrap();
        let a = "a".repeat(32);
        let get = |k: &str| match k {
            "MDM_BACKUP_RECIPIENTS" => Some("backup-1:age1abc, backup-2:age1def".to_string()),
            "MDM_DEVICE_PROXY_KEYS" => Some(format!("{a},{a},short")),
            _ => None,
        };
        let tokens = ["t".repeat(32), format!("mdmdemo_{a}")];
        let found: Vec<(&str, i32, Option<String>)> = present(&kek, &tokens, get)
            .into_iter()
            .map(|p| {
                let kid = match p.id {
                    Id::Kid(k) => Some(k),
                    Id::Digest(_) => None,
                };
                (p.kind, p.position, kid)
            })
            .collect();
        let kid = |s: &str| Some(s.to_string());
        assert_eq!(
            found,
            [
                ("kek", 0, kid("kek-2")),
                ("kek", 1, kid("kek-1")),
                ("backup", 0, kid("backup-1")),
                ("backup", 1, kid("backup-2")),
                ("device_proxy", 0, None),
                ("admin_token", 0, None),
            ]
        );
    }
}
