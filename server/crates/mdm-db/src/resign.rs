// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a new signing key has to sign again (docs/design/key-inventory-and-rotation.md, "Signing
//! stored envelopes again"): the stored envelopes devices can still be sent that lack a signature
//! of the role's active keys. Read only; `mdm_signer::resign` checks and signs them.

use chrono::{DateTime, Utc};
use mdm_core::envelope::Envelope;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use std::collections::HashSet;
use uuid::Uuid;

/// The keys whose signatures are wanted: the role's active Ed25519 key and, with dual signing,
/// its ML-DSA-65 partner. `None`: no such key can sign now.
#[derive(Debug, Clone, Copy)]
pub struct Wanted<'a> {
    pub primary: Option<&'a str>,
    pub pq: Option<&'a str>,
}

/// SQL: the envelope in column `$e` itself lacks a wanted signature (`$2` primary, `$3` ML-DSA).
macro_rules! lacks {
    ($e:literal) => {
        concat!(
            "(($2::text IS NOT NULL AND ",
            $e,
            "->>'kid' <> $2) OR ($3::text IS NOT NULL AND NOT COALESCE(",
            $e,
            "->'sigs', '[]'::jsonb) @> jsonb_build_array(jsonb_build_object('kid', $3::text))))"
        )
    };
}

/// A policy version as stored.
#[derive(Debug, FromRow)]
pub struct PolicyRow {
    pub policy_id: Uuid,
    pub version: i64,
    pub payload_sha256: String,
    pub envelope: Value,
}

/// Every version of the policies that aren't deleted (a rollback can reach each of them) and any
/// version a group still has, where a wanted signature is neither in the envelope nor in
/// `envelope_signatures`.
pub async fn policy_versions(
    pool: &PgPool,
    tenant_id: Uuid,
    w: Wanted<'_>,
) -> sqlx::Result<Vec<PolicyRow>> {
    sqlx::query_as(concat!(
        "SELECT v.policy_id, v.version, v.payload_sha256, v.envelope
           FROM policy_versions v
           JOIN policies p ON p.tenant_id = v.tenant_id AND p.id = v.policy_id
          WHERE v.tenant_id = $1
            AND (p.deleted_at IS NULL OR EXISTS (
                SELECT 1 FROM group_policy_assignments a
                 WHERE a.tenant_id = v.tenant_id AND a.policy_id = v.policy_id
                   AND a.version = v.version))
            AND ",
        lacks!("v.envelope"),
        "   AND (SELECT count(*) FROM envelope_signatures s
                  WHERE s.tenant_id = v.tenant_id AND s.payload_type = 'policy_version'
                    AND s.payload_sha256 = v.payload_sha256 AND s.kid IN ($2, $3))
                < (CASE WHEN $2::text IS NOT NULL AND v.envelope->>'kid' <> $2 THEN 1 ELSE 0 END
                   + CASE WHEN $3::text IS NOT NULL AND NOT COALESCE(v.envelope->'sigs', '[]'::jsonb)
                               @> jsonb_build_array(jsonb_build_object('kid', $3::text))
                          THEN 1 ELSE 0 END)
          ORDER BY v.policy_id, v.version"
    ))
    .bind(tenant_id)
    .bind(w.primary)
    .bind(w.pq)
    .fetch_all(pool)
    .await
}

/// The newest manifest of each group (the only one devices are sent) that lacks a wanted
/// signature itself: group, revision, envelope. [`have`] says which were signed again already.
pub async fn group_manifests(
    pool: &PgPool,
    tenant_id: Uuid,
    w: Wanted<'_>,
) -> sqlx::Result<Vec<(Uuid, i64, Value)>> {
    sqlx::query_as(concat!(
        "SELECT m.group_id, m.revision, m.envelope FROM (
            SELECT DISTINCT ON (group_id) group_id, revision, envelope FROM group_manifests
             WHERE tenant_id = $1 ORDER BY group_id, revision DESC) m
          WHERE ",
        lacks!("m.envelope"),
        " ORDER BY m.group_id"
    ))
    .bind(tenant_id)
    .bind(w.primary)
    .bind(w.pq)
    .fetch_all(pool)
    .await
}

/// The newest list of trusted roots (contract §50), when it lacks a wanted signature itself.
pub async fn server_trust(
    pool: &PgPool,
    tenant_id: Uuid,
    w: Wanted<'_>,
) -> sqlx::Result<Option<(i64, Value)>> {
    sqlx::query_as(concat!(
        "SELECT t.version, t.envelope FROM (
            SELECT version, envelope FROM server_trust_versions
             WHERE tenant_id = $1 ORDER BY version DESC LIMIT 1) t
          WHERE ",
        lacks!("t.envelope")
    ))
    .bind(tenant_id)
    .bind(w.primary)
    .bind(w.pq)
    .fetch_optional(pool)
    .await
}

/// An open command as stored.
#[derive(Debug, FromRow)]
pub struct CommandRow {
    pub id: Uuid,
    pub device_id: Uuid,
    #[sqlx(rename = "type")]
    pub command_type: String,
    pub expires_at: DateTime<Utc>,
    pub envelope: Value,
}

/// Commands devices can still be sent that lack a wanted signature themselves.
pub async fn commands(
    pool: &PgPool,
    tenant_id: Uuid,
    w: Wanted<'_>,
) -> sqlx::Result<Vec<CommandRow>> {
    sqlx::query_as(concat!(
        "SELECT c.id, c.device_id, c.type, c.expires_at, c.envelope FROM device_commands c
          WHERE c.tenant_id = $1 AND c.status IN ('queued', 'pending') AND c.expires_at > now()
            AND ",
        lacks!("c.envelope"),
        " ORDER BY c.issued_at, c.id"
    ))
    .bind(tenant_id)
    .bind(w.primary)
    .bind(w.pq)
    .fetch_all(pool)
    .await
}

/// Which signatures by `kids` are stored already for these payload hashes: (payload type,
/// payload SHA-256, kid).
pub async fn have(
    pool: &PgPool,
    tenant_id: Uuid,
    kids: &[String],
    hashes: &[String],
) -> sqlx::Result<HashSet<(String, String, String)>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT payload_type, payload_sha256, kid FROM envelope_signatures
          WHERE tenant_id = $1 AND kid = ANY($2) AND payload_sha256 = ANY($3)",
    )
    .bind(tenant_id)
    .bind(kids)
    .bind(hashes)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Whether the audit log already says that `target` was refused with this payload and new key,
/// so the hourly round writes it once.
pub async fn refusal_known(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    target: &str,
    payload_sha256: &str,
    kid: &str,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_log
          WHERE tenant_id = $1 AND target = $2 AND action = 'signing_key.resign_refused'
            AND detail->>'payload_sha256' = $3 AND detail->>'kid' = $4)",
    )
    .bind(tenant_id)
    .bind(target)
    .bind(payload_sha256)
    .bind(kid)
    .fetch_one(conn)
    .await
}

/// The stored envelope, when it is one.
pub fn envelope_of(v: Value) -> Option<Envelope> {
    serde_json::from_value(v).ok()
}
