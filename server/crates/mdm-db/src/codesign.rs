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
    /// `ecdsa` or `rsa`, like its CA.
    pub key_family: String,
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

const COLS: &str =
    "id, purpose, key_family, ca_id, cert_pem, sha256, serial_hex, subject, key_kek_kid, \
    key_wrapped, not_before, not_after, status, created_at, created_by, retired_at";

/// The key-wrapping context of a signing certificate's key.
pub fn key_aad(tenant_id: Uuid, id: Uuid) -> String {
    format!("signing_cert:{tenant_id}:{id}")
}

pub async fn active(
    pool: &PgPool,
    tenant_id: Uuid,
    purpose: &str,
    family: &str,
) -> sqlx::Result<Option<SigningCert>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signing_certs WHERE tenant_id = $1 AND purpose = $2
            AND key_family = $3 AND status = 'active'"
    ))
    .bind(tenant_id)
    .bind(purpose)
    .bind(family)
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
    family: &str,
) -> sqlx::Result<Option<SigningCert>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signing_certs WHERE tenant_id = $1 AND purpose = $2
            AND key_family = $3 AND status = 'active'"
    ))
    .bind(tenant_id)
    .bind(purpose)
    .bind(family)
    .fetch_optional(conn)
    .await
}

/// A new certificate becomes the active one for its purpose and key family; the one before is
/// retired.
#[allow(clippy::too_many_arguments)]
pub async fn insert_active(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    purpose: &str,
    family: &str,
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
          WHERE tenant_id = $1 AND purpose = $2 AND key_family = $3 AND status = 'active'",
    )
    .bind(tenant_id)
    .bind(purpose)
    .bind(family)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "INSERT INTO signing_certs (id, tenant_id, purpose, ca_id, cert_pem, sha256, serial_hex,
            subject, key_kek_kid, key_wrapped, not_before, not_after, created_by,
            key_family)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING {COLS}"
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
    .bind(family)
    .fetch_one(conn)
    .await
}

/// Retire the active certificate of a purpose and key family (the next signature gets a new one). With `revoke`
/// it is `revoked` instead and goes on its CA's CRL: only for a key that may have leaked, since
/// Windows then distrusts what it signed.
pub async fn retire(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    purpose: &str,
    family: &str,
    revoke: bool,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE signing_certs SET status = $3, retired_at = now()
          WHERE tenant_id = $1 AND purpose = $2 AND key_family = $4 AND status = 'active'",
    )
    .bind(tenant_id)
    .bind(purpose)
    .bind(if revoke { "revoked" } else { "retired" })
    .bind(family)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Revoke every certificate a code-signing CA issued, whatever its status: the CA's key may be in
/// other hands, so nothing it signed is worth trusting. Returns how many.
pub async fn revoke_issued_by(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ca_id: Uuid,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE signing_certs SET status = 'revoked', retired_at = now()
          WHERE tenant_id = $1 AND ca_id = $2 AND status <> 'revoked'",
    )
    .bind(tenant_id)
    .bind(ca_id)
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

/// Record the signed copy of an upload. The copy it replaces, if any, is remembered in
/// `replaced_signed_copies`: policies may still name it.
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
    sqlx::query(
        "INSERT INTO replaced_signed_copies (tenant_id, signed_copy, source_file, signing_cert_id)
         SELECT tenant_id, signed_sha256, source_sha256, signing_cert_id FROM signed_content
          WHERE tenant_id = $1 AND source_sha256 = $2 AND signed_sha256 <> $3
         ON CONFLICT (tenant_id, signed_copy) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(source_sha256)
    .bind(signed_sha256)
    .execute(&mut *conn)
    .await?;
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

/// The side whose signatures are no longer trusted (docs/design/rsa-code-signing.md, "If one side
/// is broken").
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Stopped {
    /// `ecdsa` or `rsa`.
    pub key_family: String,
    pub stopped_at: DateTime<Utc>,
    pub stopped_by: String,
}

pub async fn stopped(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
) -> sqlx::Result<Option<Stopped>> {
    sqlx::query_as(
        "SELECT key_family, stopped_at, stopped_by FROM codesign_stopped WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(ex)
    .await
}

/// Stop trusting a side; false when one is stopped already (never both).
pub async fn stop(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    family: &str,
    actor: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "INSERT INTO codesign_stopped (tenant_id, key_family, stopped_by) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(family)
    .bind(actor)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// Trust a side again; false when it wasn't stopped.
pub async fn trust_again(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    family: &str,
) -> sqlx::Result<bool> {
    Ok(
        sqlx::query("DELETE FROM codesign_stopped WHERE tenant_id = $1 AND key_family = $2")
            .bind(tenant_id)
            .bind(family)
            .execute(conn)
            .await?
            .rows_affected()
            == 1,
    )
}

/// A signed copy MyDM made, the current one of its upload or one signed again since.
#[derive(Debug, Clone, FromRow)]
pub struct Copy {
    pub signed: String,
    pub source: String,
    pub key_family: String,
    pub filename: Option<String>,
}

/// Every signed copy with a signature of `family`, or by a certificate of the code-signing CA `ca`.
pub async fn copies(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
    family: Option<&str>,
    ca: Option<Uuid>,
) -> sqlx::Result<Vec<Copy>> {
    sqlx::query_as(
        "SELECT x.signed, x.source, c.key_family, b.filename
           FROM (SELECT signed_sha256 AS signed, source_sha256 AS source, signing_cert_id
                   FROM signed_content WHERE tenant_id = $1
                 UNION
                 SELECT signed_copy, source_file, signing_cert_id
                   FROM replaced_signed_copies WHERE tenant_id = $1) x
           JOIN signing_certs c ON c.tenant_id = $1 AND c.id = x.signing_cert_id
           LEFT JOIN content_blobs b ON b.tenant_id = $1 AND b.sha256 = x.source
          WHERE ($2::text IS NULL OR c.key_family = $2) AND ($3::uuid IS NULL OR c.ca_id = $3)
          ORDER BY b.filename NULLS LAST, x.signed",
    )
    .bind(tenant_id)
    .bind(family)
    .bind(ca)
    .fetch_all(ex)
    .await
}

/// A policy version devices have or get next: the latest of every policy, and any other one
/// assigned to a group.
#[derive(Debug, Clone, FromRow)]
pub struct LivePolicy {
    pub policy_id: Uuid,
    pub name: String,
    pub version: i64,
    pub latest: bool,
    pub envelope: serde_json::Value,
    /// The unpublished draft, for the latest version.
    pub draft: Option<serde_json::Value>,
}

pub async fn live_policies(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<LivePolicy>> {
    sqlx::query_as(
        "SELECT * FROM (
           SELECT v.policy_id, p.name, v.version, v.envelope,
                  v.version = (SELECT max(w.version) FROM policy_versions w
                                WHERE w.tenant_id = v.tenant_id AND w.policy_id = v.policy_id) AS latest,
                  (SELECT d.body FROM policy_drafts d
                    WHERE d.tenant_id = v.tenant_id AND d.policy_id = v.policy_id) AS draft
             FROM policy_versions v
             JOIN policies p ON p.tenant_id = v.tenant_id AND p.id = v.policy_id
            WHERE v.tenant_id = $1 AND p.deleted_at IS NULL) x
          WHERE x.latest OR EXISTS (SELECT 1 FROM group_policy_assignments a
                 WHERE a.tenant_id = $1 AND a.policy_id = x.policy_id AND a.version = x.version)
          ORDER BY x.name, x.version",
    )
    .bind(tenant_id)
    .fetch_all(ex)
    .await
}
