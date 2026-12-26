// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signatures added to envelopes after they were stored (dual signing, docs/contracts/v1.md §29):
//! insert-only, keyed by payload type, payload SHA-256 and key, attached when an envelope is
//! served. The signed bytes never change, so the hashes group manifests name stay valid.

use mdm_core::envelope::{Envelope, ExtraSig};
use sqlx::PgConnection;
use uuid::Uuid;

/// The payload type as it is written in envelopes (`policy_version`, `command`…).
pub fn type_name(env: &Envelope) -> String {
    serde_json::to_value(env.payload_type)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Store one added signature (idempotent).
pub async fn add(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    env: &Envelope,
    payload_sha256: &str,
    x: &ExtraSig,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "INSERT INTO envelope_signatures (tenant_id, payload_type, payload_sha256, kid, alg, sig)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(type_name(env))
    .bind(payload_sha256)
    .bind(&x.kid)
    .bind(&x.alg)
    .bind(&x.sig)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Attach the stored added signatures to envelopes about to be served (those they don't carry).
pub async fn attach(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
    envs: &mut [Envelope],
) -> sqlx::Result<()> {
    if envs.is_empty() {
        return Ok(());
    }
    let hashes: Vec<String> = envs
        .iter()
        .map(|e| e.payload_sha256().unwrap_or_default())
        .collect();
    let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT payload_type, payload_sha256, kid, alg, sig FROM envelope_signatures
          WHERE tenant_id = $1 AND payload_sha256 = ANY($2)
          ORDER BY created_at",
    )
    .bind(tenant_id)
    .bind(&hashes)
    .fetch_all(ex)
    .await?;
    for (env, sha) in envs.iter_mut().zip(&hashes) {
        let t = type_name(env);
        for (pt, ps, kid, alg, sig) in &rows {
            if *pt == t && ps == sha && !env.sigs.iter().any(|x| x.kid == *kid) {
                env.sigs.push(ExtraSig {
                    alg: alg.clone(),
                    kid: kid.clone(),
                    sig: sig.clone(),
                });
            }
        }
    }
    Ok(())
}
