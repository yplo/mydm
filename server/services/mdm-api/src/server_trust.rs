// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Publishes the signed list of root CAs devices trust (`server_trust@1`, contract §50;
//! docs/design/root-ca-rotation.md). A new version is signed whenever the roots or the active
//! policy key changed; nothing is published while a tenant has only ever had one root, so an
//! installation that never rotates its root behaves as before. The list also carries every revoked
//! CA certificate (§50.1 `revoked`), which devices then refuse: revoking an intermediate publishes
//! a list even with one root.

use crate::AppState;
use chrono::Utc;
use mdm_core::envelope::{parse_payload, Envelope};
use mdm_core::keys::{KeyRole, PayloadType};
use mdm_core::server_trust::{RevokedCa, RootStatus, ServerTrust, TrustedRoot, FORMAT};
use mdm_db::{audit, pki};
use serde_json::json;

const EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The roots devices should trust, the one in use first.
fn wanted(roots: &[pki::Ca]) -> Vec<TrustedRoot> {
    let of = |status: &'static str, as_: RootStatus| {
        roots
            .iter()
            .filter(move |r| r.status == status)
            .filter_map(move |r| {
                Some(TrustedRoot {
                    sha256: r.cert_sha256.clone()?,
                    certificate_pem: r.cert_pem.clone()?,
                    status: as_,
                })
            })
    };
    of("active", RootStatus::Active)
        .chain(of("next", RootStatus::Next))
        .chain(of("retiring", RootStatus::Retiring))
        .collect()
}

/// The revoked CAs to list, each with its certificate's and its key's hash (§50.6). A key that a
/// CA still in use holds is never listed: devices would refuse the server itself. The API refuses
/// to revoke such a key and to take a revoked key back (`pki::refuse_key_in_use`, `pki::refuse_revoked_key`), so
/// this only guards against rows changed by hand.
async fn revoked_list(
    tx: &mut sqlx::PgConnection,
    pool: &sqlx::PgPool,
    t: uuid::Uuid,
) -> anyhow::Result<Vec<RevokedCa>> {
    let in_use = crate::pki::keys_in_use(pool, t, None).await?;
    Ok(pki::revoked_certs(tx, t)
        .await?
        .into_iter()
        .map(|(sha256, pem)| {
            let key = mdm_pki::pem_to_der(&pem)
                .ok()
                .and_then(|d| mdm_pki::spki_sha256(&d).ok());
            let spki_sha256 = match key {
                Some(k) if in_use.contains(&k) => {
                    tracing::error!(certificate = %sha256, key = %k,
                        "a revoked CA shares its key with a CA in use; only its certificate is listed");
                    None
                }
                k => k,
            };
            RevokedCa {
                sha256,
                spki_sha256,
            }
        })
        .collect())
}

/// Publish a new list when the newest one no longer fits. Returns the new version.
pub async fn ensure(st: &AppState) -> anyhow::Result<Option<i64>> {
    let Some(signer) = &st.signer else {
        return Ok(None);
    };
    let t = st.tenant_id;
    // One at a time, and never against roots that are being changed.
    let mut tx = st.pool.begin().await?;
    let roots = pki::lock_roots(&mut tx, t, pki::ECDSA).await?;
    let latest = pki::latest_server_trust(&st.pool, t).await?;
    let revoked = revoked_list(&mut tx, &st.pool, t).await?;
    if roots.len() < 2 && latest.is_none() && revoked.is_empty() {
        return Ok(None);
    }
    let want = wanted(&roots);
    if want.is_empty() {
        return Ok(None);
    }
    let Some(key) = mdm_db::keys::active(&st.pool, t, KeyRole::Policy).await? else {
        return Ok(None);
    };
    if let Some((_, v)) = &latest {
        let env: Envelope = serde_json::from_value(v.clone())?;
        let held: ServerTrust = parse_payload(&env.payload_bytes()?)?;
        if env.kid == key.kid && held.roots == want && held.revoked == revoked {
            return Ok(None);
        }
    }
    // After a restore: above any list published since the backup, which devices may hold.
    let version = latest
        .map_or(1, |(v, _)| v + 1)
        .max(mdm_db::restored::floor(&mut tx, t).await?);
    let list = ServerTrust {
        format: FORMAT.into(),
        tenant_id: t,
        version,
        issued_at: Utc::now(),
        roots: want,
        revoked,
    };
    let env = signer.sign(t, PayloadType::ServerTrust, &list).await?;
    pki::insert_server_trust(&mut tx, t, version, &serde_json::to_value(&env)?).await?;
    audit::append(
        &mut tx,
        t,
        "system",
        "pki.server_trust.publish",
        &format!("server_trust:{version}"),
        json!({"version": version, "kid": env.kid, "sha256": env.payload_sha256()?,
            "roots": list.roots.iter().map(|r| json!({"sha256": r.sha256, "status": r.status})).collect::<Vec<_>>(),
            "revoked": list.revoked.iter().map(|r| &r.sha256).collect::<Vec<_>>()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Some(version))
}

/// [`ensure`] right after the roots changed. The change itself is done: when the list can't be
/// signed now, the minute's check does it.
pub async fn publish_now(st: &AppState) {
    match ensure(st).await {
        Ok(Some(version)) => tracing::info!(version, "list of trusted roots published"),
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "list of trusted roots not published yet")
        }
    }
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut tick: u64 = 0;
        let mut connection_published = false;
        loop {
            publish_now(&st).await;
            // The default policies' trust stores follow the roots too (also after an upgrade).
            if let Err(e) = crate::default_policies::sync_roots(&st).await {
                tracing::warn!(error = %format!("{e:#}"), "default policies: MyDM's roots not updated");
            }
            // MyDM connection follows the server's addresses (docs/design/server-access-policy.md):
            // at start and every 15 minutes, so round-robin answers don't publish every minute;
            // every minute until it is first published (it waits for the roots policy).
            if !connection_published || tick.is_multiple_of(15) {
                match crate::server_access::sync(&st).await {
                    Ok(published) => connection_published |= published,
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "MyDM connection policy not updated")
                    }
                }
            }
            // Groups that lack a policy an admin put on every device group.
            if let Err(e) = crate::all_groups::sync(&st).await {
                tracing::warn!(error = %format!("{e:#}"), "policies on every device group not updated");
            }
            tick += 1;
            tokio::time::sleep(EVERY).await;
        }
    });
}
