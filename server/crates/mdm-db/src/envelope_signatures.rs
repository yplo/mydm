// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signatures added to envelopes after they were stored: by a new ML-DSA key (dual signing,
//! docs/contracts/v1.md §29) and by the Ed25519 key that replaces a retired or revoked one
//! (docs/design/key-inventory-and-rotation.md, "Signing stored envelopes again"). Insert-only,
//! keyed by payload type, payload SHA-256 and key, put on an envelope when it is served. The
//! signed bytes never change, so the hashes group manifests name stay valid.

use mdm_core::envelope::{Envelope, ExtraSig, PRIMARY_ALG};
use mdm_core::pq::ALG;
use sqlx::PgConnection;
use std::collections::HashSet;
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

/// SQL: the signing key `k` can still verify: devices refuse or no longer know any other.
const USABLE: &str = "k.status IN ('next', 'active', 'retiring') AND k.valid_until > now()";

/// Put the stored signatures on envelopes about to be served:
///
/// - ML-DSA signatures the envelopes don't carry are added (dual signing);
/// - once the key of the primary signature is gone (retired, revoked or past its end), `kid` and
///   `sig` become those of a key that still verifies, the active one first. Until then the
///   envelope goes out as stored, so a routine rotation sends nothing twice;
/// - ML-DSA signatures of keys that are gone are left out when another one is there.
///
/// The payload is never touched. An envelope without a usable signature goes out as stored, and
/// devices refuse it.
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
    let own: Vec<String> = envs
        .iter()
        .flat_map(|e| std::iter::once(&e.kid).chain(e.sigs.iter().map(|x| &x.kid)))
        .cloned()
        .collect();
    // One query, so one connection is enough: the added signatures, and with an empty payload type
    // which of the envelopes' own keys can still verify.
    let mut rows: Vec<(String, String, String, String, String)> = sqlx::query_as(&format!(
        "SELECT payload_type, payload_sha256, kid, alg, sig FROM (
           SELECT s.payload_type, s.payload_sha256, s.kid, s.alg, s.sig,
                  k.status = 'active' AS active, s.created_at
             FROM envelope_signatures s
             JOIN signing_keys k ON k.tenant_id = s.tenant_id AND k.kid = s.kid
            WHERE s.tenant_id = $1 AND s.payload_sha256 = ANY($2) AND {USABLE}
           UNION ALL
           SELECT '', '', k.kid, '', '', false, now()
             FROM signing_keys k
            WHERE k.tenant_id = $1 AND k.kid = ANY($3) AND {USABLE}
         ) x ORDER BY active DESC, created_at, kid"
    ))
    .bind(tenant_id)
    .bind(&hashes)
    .bind(&own)
    .fetch_all(ex)
    .await?;
    let usable: HashSet<String> = rows
        .extract_if(.., |r| r.0.is_empty())
        .map(|r| r.2)
        .collect();
    for (env, sha) in envs.iter_mut().zip(&hashes) {
        let t = type_name(env);
        let added: Vec<ExtraSig> = rows
            .iter()
            .filter(|(pt, ps, ..)| *pt == t && ps == sha)
            .map(|(_, _, kid, alg, sig)| ExtraSig {
                alg: alg.clone(),
                kid: kid.clone(),
                sig: sig.clone(),
            })
            .collect();
        merge(env, &added, &usable);
    }
    Ok(())
}

/// [`attach`] for one envelope: `added` are its stored signatures by keys that still verify, the
/// best first; `usable` the keys named in the envelope itself that still do.
fn merge(env: &mut Envelope, added: &[ExtraSig], usable: &HashSet<String>) {
    if !usable.contains(&env.kid) {
        if let Some(x) = added.iter().find(|x| x.alg == PRIMARY_ALG) {
            env.kid = x.kid.clone();
            env.sig = x.sig.clone();
        }
    }
    let alive = |x: &ExtraSig| x.alg != ALG || usable.contains(&x.kid);
    let pq: Vec<&ExtraSig> = added.iter().filter(|x| x.alg == ALG).collect();
    if !pq.is_empty() || env.sigs.iter().any(|x| x.alg == ALG && alive(x)) {
        env.sigs.retain(alive);
    }
    for x in pq {
        if !env.sigs.iter().any(|h| h.kid == x.kid) {
            env.sigs.push(x.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(alg: &str, kid: &str) -> ExtraSig {
        ExtraSig {
            alg: alg.into(),
            kid: kid.into(),
            sig: format!("signature of {kid}"),
        }
    }

    fn stored() -> Envelope {
        serde_json::from_value(serde_json::json!({
            "format": "envelope@1", "type": "policy_version", "kid": "policy-1",
            "payload": "e30", "sig": "signature of policy-1",
            "sigs": [{"alg": ALG, "kid": "pq-1", "sig": "signature of pq-1"}]
        }))
        .unwrap()
    }

    fn keys(kids: &[&str]) -> HashSet<String> {
        kids.iter().map(|k| k.to_string()).collect()
    }

    fn kids(e: &Envelope) -> Vec<&str> {
        e.sigs.iter().map(|x| x.kid.as_str()).collect()
    }

    /// While the old keys still verify, the primary signature stays; never an Ed25519 one in
    /// `sigs`.
    #[test]
    fn primary_stays_while_its_key_verifies() {
        let mut e = stored();
        let added = [sig(PRIMARY_ALG, "policy-2"), sig(ALG, "pq-2")];
        merge(&mut e, &added, &keys(&["policy-1", "pq-1"]));
        assert_eq!(e.kid, "policy-1");
        assert_eq!(e.sig, "signature of policy-1");
        assert_eq!(kids(&e), ["pq-1", "pq-2"]);
    }

    #[test]
    fn keys_that_are_gone_give_way() {
        let mut e = stored();
        let added = [
            sig(PRIMARY_ALG, "policy-3"),
            sig(PRIMARY_ALG, "policy-2"),
            sig(ALG, "pq-2"),
        ];
        merge(&mut e, &added, &keys(&[]));
        assert_eq!(
            (e.kid.as_str(), e.sig.as_str()),
            ("policy-3", "signature of policy-3")
        );
        assert_eq!(kids(&e), ["pq-2"]);
        assert_eq!(e.payload, "e30");
    }

    /// Nothing to put in its place: served as stored.
    #[test]
    fn nothing_better_changes_nothing() {
        let mut e = stored();
        merge(&mut e, &[], &keys(&[]));
        assert_eq!(e, stored());
    }
}
