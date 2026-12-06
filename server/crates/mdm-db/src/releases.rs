// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed desktop agent releases (`agent_release@1`, signed offline with the release key;
//! README phase 5, "signed self-update with rollback"). Insert-only.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SignedRelease {
    pub id: Uuid,
    pub version: String,
    pub kid: String,
    pub envelope: Value,
    pub payload_sha256: String,
    pub expires_at: DateTime<Utc>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

const COLS: &str = "id, version, kid, envelope, payload_sha256, expires_at, created_by, created_at";

pub struct NewRelease<'a> {
    pub version: &'a str,
    pub kid: &'a str,
    pub envelope: &'a Value,
    pub payload_sha256: &'a str,
    pub expires_at: DateTime<Utc>,
    pub created_by: &'a str,
}

pub async fn insert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &NewRelease<'_>,
) -> sqlx::Result<SignedRelease> {
    sqlx::query_as(&format!(
        "INSERT INTO signed_agent_releases (id, tenant_id, version, kid, envelope, payload_sha256, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(r.version)
    .bind(r.kid)
    .bind(r.envelope)
    .bind(r.payload_sha256)
    .bind(r.expires_at)
    .bind(r.created_by)
    .fetch_one(conn)
    .await
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<SignedRelease>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signed_agent_releases WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 100"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// The newest unexpired release: what devices of the tenant update to.
pub async fn latest(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<SignedRelease>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signed_agent_releases WHERE tenant_id = $1 AND expires_at > now()
          ORDER BY created_at DESC LIMIT 1"
    ))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

/// Unexpired releases, newest first (devices pick the newest one that supports their OS).
pub async fn unexpired(
    pool: &PgPool,
    tenant_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<SignedRelease>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signed_agent_releases WHERE tenant_id = $1 AND expires_at > now()
          ORDER BY created_at DESC LIMIT $2"
    ))
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Whether an agent package with this flavour and hash was uploaded for the tenant.
/// Versions the uploaded agent packages with this flavour and SHA-256 were registered under.
pub async fn package_versions(
    pool: &PgPool,
    tenant_id: Uuid,
    flavour: &str,
    sha256: &str,
) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT version FROM agent_releases WHERE tenant_id = $1 AND flavour = $2 AND sha256 = $3",
    )
    .bind(tenant_id)
    .bind(flavour)
    .bind(sha256)
    .fetch_all(pool)
    .await
}

pub async fn package_known(
    pool: &PgPool,
    tenant_id: Uuid,
    flavour: &str,
    sha256: &str,
) -> sqlx::Result<bool> {
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_releases WHERE tenant_id = $1 AND flavour = $2 AND sha256 = $3",
    )
    .bind(tenant_id)
    .bind(flavour)
    .bind(sha256)
    .fetch_one(pool)
    .await?;
    Ok(n > 0)
}
