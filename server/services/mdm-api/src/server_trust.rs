// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Publishes the signed list of root CAs devices trust (`server_trust@1`, contract §50;
//! docs/design/root-ca-rotation.md). A new version is signed whenever the roots or the active
//! policy key changed; nothing is published while a tenant has only ever had one root, so an
//! installation that never rotates its root behaves as before.

use crate::AppState;
use chrono::Utc;
use mdm_core::envelope::{parse_payload, Envelope};
use mdm_core::keys::{KeyRole, PayloadType};
use mdm_core::server_trust::{RootStatus, ServerTrust, TrustedRoot, FORMAT};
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
    if roots.len() < 2 && latest.is_none() {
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
        if env.kid == key.kid && held.roots == want {
            return Ok(None);
        }
    }
    let version = latest.map_or(1, |(v, _)| v + 1);
    let list = ServerTrust {
        format: FORMAT.into(),
        tenant_id: t,
        version,
        issued_at: Utc::now(),
        roots: want,
    };
    let env = signer.sign(t, PayloadType::ServerTrust, &list).await?;
    pki::insert_server_trust(&mut tx, t, version, &serde_json::to_value(&env)?).await?;
    audit::append(
        &mut tx,
        t,
        "system",
        "pki.server_trust.publish",
        &format!("server_trust:{version}"),
        json!({"version": version, "kid": env.kid,
            "roots": list.roots.iter().map(|r| json!({"sha256": r.sha256, "status": r.status})).collect::<Vec<_>>()}),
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
        loop {
            publish_now(&st).await;
            // The default policies' trust stores follow the roots too (also after an upgrade).
            if let Err(e) = crate::default_policies::sync_roots(&st).await {
                tracing::warn!(error = %format!("{e:#}"), "default policies: MyDM's roots not updated");
            }
            tokio::time::sleep(EVERY).await;
        }
    });
}
