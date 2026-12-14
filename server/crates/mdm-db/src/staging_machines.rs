// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Paired remote staging machines and their results bundle keys (docs/design/network-edge-and-
//! staging-sites.md, "Remote staging: design (phase 2)"). A machine joins with a one-time token,
//! then signs in with a certificate from the `staging` CA (or its bearer credential before that CA
//! exists). Its bundle keys rotate: `next` → `active` (the previous active one turns `retiring`,
//! still accepted during the overlap) → `retired`; `revoked` at once.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Machine {
    pub id: Uuid,
    pub name: String,
    pub status: String,
    pub join_expires_at: Option<DateTime<Utc>>,
    pub joined_at: Option<DateTime<Utc>>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub last_results_number: i64,
    pub last_work_number: i64,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// MyDM version the machine last reported (at join, in its results bundles).
    pub version: Option<String>,
}

const COLS: &str =
    "id, name, status, join_expires_at, joined_at, last_seen_at, last_results_number, \
     last_work_number, created_by, created_at, revoked_at, version";

/// A staging machine as its own requests see it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Identity {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub used_next: bool,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Key {
    pub kid: String,
    pub public_key: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
}

pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    name: &str,
    join_hash: &str,
    join_expires_at: DateTime<Utc>,
    created_by: &str,
) -> sqlx::Result<Option<Machine>> {
    sqlx::query_as(&format!(
        "INSERT INTO staging_machines (id, tenant_id, name, join_hash, join_expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, name) WHERE status <> 'revoked' DO NOTHING
         RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(name)
    .bind(join_hash)
    .bind(join_expires_at)
    .bind(created_by)
    .fetch_optional(conn)
    .await
}

/// A new one-time join token for a machine that hasn't joined yet (the old one stops working).
pub async fn new_join_token(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    join_hash: &str,
    join_expires_at: DateTime<Utc>,
) -> sqlx::Result<Option<Machine>> {
    sqlx::query_as(&format!(
        "UPDATE staging_machines SET join_hash = $3, join_expires_at = $4
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending' RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(join_hash)
    .bind(join_expires_at)
    .fetch_optional(conn)
    .await
}

/// The version the machine reported (in a results bundle).
pub async fn set_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    version: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE staging_machines SET version = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .bind(version)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Machine>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM staging_machines WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Machine>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM staging_machines WHERE tenant_id = $1 ORDER BY name, created_at"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn keys(pool: &PgPool, tenant_id: Uuid, staging_id: Uuid) -> sqlx::Result<Vec<Key>> {
    sqlx::query_as(
        "SELECT kid, public_key, status, created_at, activated_at, retired_at FROM staging_keys
          WHERE tenant_id = $1 AND staging_id = $2 ORDER BY created_at",
    )
    .bind(tenant_id)
    .bind(staging_id)
    .fetch_all(pool)
    .await
}

/// The keys a results bundle from this machine may be signed with (active, next or retiring),
/// as raw Ed25519 public keys by `kid`.
pub async fn bundle_keys(
    pool: &PgPool,
    tenant_id: Uuid,
    staging_id: Uuid,
) -> sqlx::Result<HashMap<String, [u8; 32]>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT kid, public_key FROM staging_keys
          WHERE tenant_id = $1 AND staging_id = $2 AND status IN ('next', 'active', 'retiring')",
    )
    .bind(tenant_id)
    .bind(staging_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(kid, pk)| Some((kid, hex::decode(pk).ok()?.try_into().ok()?)))
        .collect())
}

/// Revoke a machine at once: credentials, certificates and every bundle key.
pub async fn revoke(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    sqlx::query(
        "UPDATE issued_certs SET revoked_at = now(), revocation_reason = 'staging revoked'
          WHERE tenant_id = $1 AND staging_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE staging_keys SET status = 'revoked', retired_at = now()
          WHERE tenant_id = $1 AND staging_id = $2 AND status <> 'revoked'",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut *conn)
    .await?;
    let n = sqlx::query(
        "UPDATE staging_machines SET status = 'revoked', revoked_at = now(), join_hash = NULL,
                credential_hash = NULL, next_credential_hash = NULL
          WHERE tenant_id = $1 AND id = $2 AND status <> 'revoked'",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Revoke one bundle key at once (emergency); the machine keeps its other keys.
pub async fn revoke_key(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    staging_id: Uuid,
    kid: &str,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE staging_keys SET status = 'revoked', retired_at = now()
          WHERE tenant_id = $1 AND staging_id = $2 AND kid = $3 AND status <> 'revoked'",
    )
    .bind(tenant_id)
    .bind(staging_id)
    .bind(kid)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Join: the unexpired token is used up, the machine gets its credential and its first bundle key
/// (active at once). None when no pending machine has the token.
pub async fn join(
    conn: &mut PgConnection,
    join_hashes: &[String],
    credential_hash: &str,
    kid: &str,
    public_key_hex: &str,
    version: Option<&str>,
) -> sqlx::Result<Option<Identity>> {
    let id: Option<Identity> = sqlx::query_as(
        "UPDATE staging_machines SET status = 'active', join_hash = NULL, join_expires_at = NULL,
                credential_hash = $2, next_credential_hash = NULL, joined_at = now(), last_seen_at = now(),
                version = $3
          WHERE join_hash = ANY($1) AND status = 'pending' AND join_expires_at > now()
          RETURNING id, tenant_id, false AS used_next",
    )
    .bind(join_hashes)
    .bind(credential_hash)
    .bind(version)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(m) = &id {
        sqlx::query(
            "INSERT INTO staging_keys (tenant_id, staging_id, kid, public_key, status, activated_at)
             VALUES ($1, $2, $3, $4, 'active', now())",
        )
        .bind(m.tenant_id)
        .bind(m.id)
        .bind(kid)
        .bind(public_key_hex)
        .execute(conn)
        .await?;
    }
    Ok(id)
}

pub async fn find_by_credential(
    pool: &PgPool,
    hashes: &[String],
) -> sqlx::Result<Option<Identity>> {
    sqlx::query_as(
        "SELECT id, tenant_id, coalesce(next_credential_hash = ANY($1), false) AS used_next
           FROM staging_machines
          WHERE status = 'active' AND (credential_hash = ANY($1) OR next_credential_hash = ANY($1))",
    )
    .bind(hashes)
    .fetch_optional(pool)
    .await
}

pub async fn find_by_cert(pool: &PgPool, sha: &str) -> sqlx::Result<Option<Identity>> {
    sqlx::query_as(
        "SELECT m.id, m.tenant_id, false AS used_next
           FROM issued_certs c JOIN staging_machines m ON m.id = c.staging_id AND m.tenant_id = c.tenant_id
          WHERE c.sha256 = $1 AND c.revoked_at IS NULL AND c.not_after > now() AND m.status = 'active'",
    )
    .bind(sha)
    .fetch_optional(pool)
    .await
}

pub async fn promote_next_credential(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE staging_machines SET credential_hash = next_credential_hash, next_credential_hash = NULL
          WHERE tenant_id = $1 AND id = $2 AND next_credential_hash IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn touch(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE staging_machines SET last_seen_at = now() WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Announce the next bundle key (one `next` at a time: a newer announcement replaces it).
pub async fn announce_key(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    staging_id: Uuid,
    kid: &str,
    public_key_hex: &str,
) -> sqlx::Result<bool> {
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM staging_keys WHERE staging_id = $1 AND kid = $2)",
    )
    .bind(staging_id)
    .bind(kid)
    .fetch_one(&mut *conn)
    .await?;
    if taken {
        return Ok(false);
    }
    sqlx::query("UPDATE staging_keys SET status = 'retired', retired_at = now() WHERE staging_id = $1 AND status = 'next'")
        .bind(staging_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO staging_keys (tenant_id, staging_id, kid, public_key, status) VALUES ($1, $2, $3, $4, 'next')")
        .bind(tenant_id)
        .bind(staging_id)
        .bind(kid)
        .bind(public_key_hex)
        .execute(conn)
        .await?;
    Ok(true)
}

/// Switch to the announced key: it becomes `active`, the previous active one `retiring` (still
/// accepted during the overlap). False when `kid` isn't this machine's `next` key.
pub async fn activate_key(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    staging_id: Uuid,
    kid: &str,
) -> sqlx::Result<bool> {
    let is_next: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM staging_keys WHERE tenant_id = $1 AND staging_id = $2 AND kid = $3 AND status = 'next')",
    )
    .bind(tenant_id)
    .bind(staging_id)
    .bind(kid)
    .fetch_one(&mut *conn)
    .await?;
    if !is_next {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE staging_keys SET status = 'retiring' WHERE staging_id = $1 AND status = 'active'",
    )
    .bind(staging_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE staging_keys SET status = 'active', activated_at = now() WHERE staging_id = $1 AND kid = $2")
        .bind(staging_id)
        .bind(kid)
        .execute(conn)
        .await?;
    Ok(true)
}

/// End the overlap: `retiring` keys older than `days` since the switch become `retired`.
pub async fn retire_old_keys(pool: &PgPool, days: i64) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE staging_keys k SET status = 'retired', retired_at = now()
          WHERE k.status = 'retiring' AND EXISTS (
                SELECT 1 FROM staging_keys a WHERE a.staging_id = k.staging_id AND a.status = 'active'
                   AND a.activated_at < now() - make_interval(days => $1::int))",
    )
    .bind(days as i32)
    .execute(pool)
    .await?
    .rows_affected())
}

/// Record a staging certificate (exact SHA-256, like device and edge certificates).
#[allow(clippy::too_many_arguments)]
pub async fn record_cert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ca_id: Uuid,
    staging_id: Uuid,
    sha: &str,
    serial_hex: &str,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO issued_certs (sha256, tenant_id, ca_id, staging_id, serial_hex, subject, not_before, not_after)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(sha)
    .bind(tenant_id)
    .bind(ca_id)
    .bind(staging_id)
    .bind(serial_hex)
    .bind(format!("staging:{staging_id}"))
    .bind(not_before)
    .bind(not_after)
    .execute(conn)
    .await?;
    Ok(())
}
