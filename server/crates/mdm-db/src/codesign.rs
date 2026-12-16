// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Code-signing and time-stamping certificates, and uploads signed into new copies
//! (docs/design/code-signing.md; migration 20261216000600).

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SigningCert {
    pub id: Uuid,
    pub purpose: String,
    pub ca_id: Uuid,
    pub cert_pem: String,
    pub sha256: String,
    pub serial_hex: String,
    pub subject: String,
    #[serde(skip)]
    pub key_kek_kid: String,
    #[serde(skip)]
    pub key_wrapped: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
    pub retired_at: Option<DateTime<Utc>>,
}

const COLS: &str = "id, purpose, ca_id, cert_pem, sha256, serial_hex, subject, key_kek_kid, \
    key_wrapped, not_before, not_after, status, created_at, created_by, retired_at";

/// The key-wrapping context of a signing certificate's key.
pub fn key_aad(tenant_id: Uuid, id: Uuid) -> String {
    format!("signing_cert:{tenant_id}:{id}")
}

pub async fn active(
    pool: &PgPool,
    tenant_id: Uuid,
    purpose: &str,
) -> sqlx::Result<Option<SigningCert>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signing_certs WHERE tenant_id = $1 AND purpose = $2 AND status = 'active'"
    ))
    .bind(tenant_id)
    .bind(purpose)
    .fetch_optional(pool)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<SigningCert>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signing_certs WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Every signing certificate, newest first.
pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<SigningCert>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signing_certs WHERE tenant_id = $1 ORDER BY created_at DESC"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Serialise issuing per tenant and purpose (two uploads at once issue one certificate).
pub async fn lock(conn: &mut PgConnection, tenant_id: Uuid, purpose: &str) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('signing_certs:' || $1::text || ':' || $2, 0))")
        .bind(tenant_id)
        .bind(purpose)
        .execute(conn)
        .await?;
    Ok(())
}

/// The active certificate as the locked transaction sees it.
pub async fn active_in(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    purpose: &str,
) -> sqlx::Result<Option<SigningCert>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signing_certs WHERE tenant_id = $1 AND purpose = $2 AND status = 'active'"
    ))
    .bind(tenant_id)
    .bind(purpose)
    .fetch_optional(conn)
    .await
}

/// A new certificate becomes the active one for its purpose; the one before is retired.
#[allow(clippy::too_many_arguments)]
pub async fn insert_active(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    purpose: &str,
    ca_id: Uuid,
    cert_pem: &str,
    sha256: &str,
    serial_hex: &str,
    subject: &str,
    kek_kid: &str,
    wrapped: &str,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    actor: &str,
) -> sqlx::Result<SigningCert> {
    sqlx::query(
        "UPDATE signing_certs SET status = 'retired', retired_at = now()
          WHERE tenant_id = $1 AND purpose = $2 AND status = 'active'",
    )
    .bind(tenant_id)
    .bind(purpose)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "INSERT INTO signing_certs (id, tenant_id, purpose, ca_id, cert_pem, sha256, serial_hex,
            subject, key_kek_kid, key_wrapped, not_before, not_after, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING {COLS}"
    ))
    .bind(id)
    .bind(tenant_id)
    .bind(purpose)
    .bind(ca_id)
    .bind(cert_pem)
    .bind(sha256)
    .bind(serial_hex)
    .bind(subject)
    .bind(kek_kid)
    .bind(wrapped)
    .bind(not_before)
    .bind(not_after)
    .bind(actor)
    .fetch_one(conn)
    .await
}

/// Retire the active certificate of a purpose (the next signature gets a new one). With `revoke`
/// it is `revoked` instead and goes on its CA's CRL: only for a key that may have leaked, since
/// Windows then distrusts what it signed.
pub async fn retire(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    purpose: &str,
    revoke: bool,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE signing_certs SET status = $3, retired_at = now()
          WHERE tenant_id = $1 AND purpose = $2 AND status = 'active'",
    )
    .bind(tenant_id)
    .bind(purpose)
    .bind(if revoke { "revoked" } else { "retired" })
    .execute(conn)
    .await?
    .rows_affected())
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SignedContent {
    pub source_sha256: String,
    pub signed_sha256: String,
    pub signing_cert_id: Uuid,
    pub authenticode_sha256: String,
    pub timestamp_source: String,
    pub timestamped_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
}

const SC_COLS: &str = "source_sha256, signed_sha256, signing_cert_id, authenticode_sha256, \
    timestamp_source, timestamped_at, created_at, created_by";

/// The signed copy made of an upload, if any.
pub async fn signed_copy(
    pool: &PgPool,
    tenant_id: Uuid,
    source_sha256: &str,
) -> sqlx::Result<Option<SignedContent>> {
    sqlx::query_as(&format!(
        "SELECT {SC_COLS} FROM signed_content WHERE tenant_id = $1 AND source_sha256 = $2"
    ))
    .bind(tenant_id)
    .bind(source_sha256)
    .fetch_optional(pool)
    .await
}

/// What a signed copy was made from, if it is one.
pub async fn source_of(
    pool: &PgPool,
    tenant_id: Uuid,
    signed_sha256: &str,
) -> sqlx::Result<Option<SignedContent>> {
    sqlx::query_as(&format!(
        "SELECT {SC_COLS} FROM signed_content WHERE tenant_id = $1 AND signed_sha256 = $2
          ORDER BY created_at DESC LIMIT 1"
    ))
    .bind(tenant_id)
    .bind(signed_sha256)
    .fetch_optional(pool)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn record_signed(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_sha256: &str,
    signed_sha256: &str,
    signing_cert_id: Uuid,
    authenticode_sha256: &str,
    timestamp_source: &str,
    timestamped_at: Option<DateTime<Utc>>,
    actor: &str,
) -> sqlx::Result<SignedContent> {
    sqlx::query_as(&format!(
        "INSERT INTO signed_content (tenant_id, source_sha256, signed_sha256, signing_cert_id,
            authenticode_sha256, timestamp_source, timestamped_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (tenant_id, source_sha256) DO UPDATE SET signed_sha256 = $3,
            signing_cert_id = $4, authenticode_sha256 = $5, timestamp_source = $6,
            timestamped_at = $7, created_by = $8, created_at = now()
         RETURNING {SC_COLS}"
    ))
    .bind(tenant_id)
    .bind(source_sha256)
    .bind(signed_sha256)
    .bind(signing_cert_id)
    .bind(authenticode_sha256)
    .bind(timestamp_source)
    .bind(timestamped_at)
    .bind(actor)
    .fetch_one(conn)
    .await
}
