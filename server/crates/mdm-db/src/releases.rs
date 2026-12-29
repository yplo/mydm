// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed desktop agent releases (`agent_release@1`, signed offline with the release key;
//! README phase 5, "signed self-update with rollback"). Insert-only.

use crate::agent_updates::IndexText;
use chrono::{DateTime, Utc};
use mdm_core::updates::IndexKeys;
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
    /// `signed` (the tenant's release key signed it) or `publisher` (a version of the publisher's
    /// index, released automatically; its `envelope` carries no signature and is never served).
    pub source: String,
}

impl SignedRelease {
    /// Taken from the publisher's index instead of signed by the tenant.
    pub fn from_publisher(&self) -> bool {
        self.source == PUBLISHER
    }

    /// The release itself, whatever its source.
    pub fn payload(&self) -> Option<mdm_core::release::AgentRelease> {
        serde_json::from_value::<mdm_core::envelope::Envelope>(self.envelope.clone())
            .ok()?
            .payload_bytes()
            .ok()
            .and_then(|b| mdm_core::envelope::parse_payload(&b).ok())
    }
}

/// `source` of a release taken from the publisher's index.
pub const PUBLISHER: &str = "publisher";

const COLS: &str =
    "id, version, kid, envelope, payload_sha256, expires_at, created_by, created_at, source";

pub struct NewRelease<'a> {
    pub version: &'a str,
    pub kid: &'a str,
    pub envelope: &'a Value,
    pub payload_sha256: &'a str,
    pub expires_at: DateTime<Utc>,
    pub created_by: &'a str,
}

/// Store a release the tenant signed. A version already there from the publisher's index becomes
/// the signed one (older agents take only that); a version signed before is a unique violation.
pub async fn insert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &NewRelease<'_>,
) -> sqlx::Result<SignedRelease> {
    let adopted = sqlx::query_as(&format!(
        "UPDATE signed_agent_releases
            SET source = 'signed', kid = $3, envelope = $4, payload_sha256 = $5, expires_at = $6,
                created_by = $7, publisher_index = NULL, publisher_sig = NULL, publisher_pq_sig = NULL
          WHERE tenant_id = $1 AND version = $2 AND source = 'publisher' RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(r.version)
    .bind(r.kid)
    .bind(r.envelope)
    .bind(r.payload_sha256)
    .bind(r.expires_at)
    .bind(r.created_by)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(row) = adopted {
        return Ok(row);
    }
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

/// Queue a version of the publisher's index (`envelope`: the unsigned release payload, `index`:
/// what devices check). `requeue` replaces one still there from the index, and its waiting
/// time starts again. Returns whether a row was written.
#[allow(clippy::too_many_arguments)]
pub async fn put_publisher(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &NewRelease<'_>,
    index: &IndexText,
    requeue: bool,
) -> sqlx::Result<bool> {
    let conflict = if requeue {
        "DO UPDATE SET kid = $4, envelope = $5, payload_sha256 = $6, expires_at = $7,
             publisher_index = $9, publisher_sig = $10, publisher_pq_sig = $11, created_at = now()
         WHERE signed_agent_releases.source = 'publisher'"
    } else {
        "DO NOTHING"
    };
    Ok(sqlx::query(&format!(
        "INSERT INTO signed_agent_releases (id, tenant_id, version, kid, envelope, payload_sha256,
                expires_at, created_by, publisher_index, publisher_sig, publisher_pq_sig, source)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'publisher')
         ON CONFLICT (tenant_id, version) {conflict}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(r.version)
    .bind(r.kid)
    .bind(r.envelope)
    .bind(r.payload_sha256)
    .bind(r.expires_at)
    .bind(r.created_by)
    .bind(&index.text)
    .bind(&index.sig)
    .bind(&index.pq_sig)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Give a release from the publisher the index held now, which lists the same packages. Its waiting
/// time and rollout go on.
pub async fn replace_publisher_index(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    version: &str,
    kid: &str,
    index: &IndexText,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE signed_agent_releases
            SET kid = $3, publisher_index = $4, publisher_sig = $5, publisher_pq_sig = $6
          WHERE tenant_id = $1 AND version = $2 AND source = 'publisher'",
    )
    .bind(tenant_id)
    .bind(version)
    .bind(kid)
    .bind(&index.text)
    .bind(&index.sig)
    .bind(&index.pq_sig)
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether a release may go out as far as the ML-DSA keys pinned now are concerned: one from the
/// publisher needs the second signature over the index it was taken from. A list of pinned keys
/// that can't be read lets nothing through.
pub async fn second_signature_ok(
    pool: &PgPool,
    tenant_id: Uuid,
    r: &SignedRelease,
    keys: &Result<IndexKeys, String>,
) -> sqlx::Result<bool> {
    if !r.from_publisher() {
        return Ok(true);
    }
    let Ok(keys) = keys else {
        return Ok(false);
    };
    if !keys.needs_ml_dsa() {
        return Ok(true);
    }
    Ok(publisher_index(pool, tenant_id, &r.version)
        .await?
        .is_some_and(|i| i.check(keys).is_ok()))
}

/// The index a release from the publisher was taken from.
pub async fn publisher_index(
    pool: &PgPool,
    tenant_id: Uuid,
    version: &str,
) -> sqlx::Result<Option<IndexText>> {
    sqlx::query_as(
        "SELECT publisher_index AS text, publisher_sig AS sig, publisher_pq_sig AS pq_sig
           FROM signed_agent_releases
          WHERE tenant_id = $1 AND version = $2 AND source = 'publisher'",
    )
    .bind(tenant_id)
    .bind(version)
    .fetch_optional(pool)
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
