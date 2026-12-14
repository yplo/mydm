// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Certificate authorities and issued certificates (PLAN.md, "Built-in certificate authority").

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Ca {
    pub id: Uuid,
    pub role: String,
    pub status: String,
    pub csr_pem: Option<String>,
    pub cert_pem: Option<String>,
    pub cert_sha256: Option<String>,
    #[serde(skip)]
    pub key_kek_kid: Option<String>,
    #[serde(skip)]
    pub key_wrapped: Option<String>,
    pub not_after: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
}

const COLS: &str = "id, role, status, csr_pem, cert_pem, cert_sha256, key_kek_kid, key_wrapped, not_after, created_at, activated_at";

pub async fn insert_root(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    cert_pem: &str,
    sha: &str,
    not_after: DateTime<Utc>,
    actor: &str,
) -> sqlx::Result<Ca> {
    sqlx::query_as(&format!(
        "INSERT INTO cert_authorities (id, tenant_id, role, status, cert_pem, cert_sha256, not_after, created_by, activated_at)
         VALUES ($1, $2, 'root', 'active', $3, $4, $5, $6, now()) RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(cert_pem)
    .bind(sha)
    .bind(not_after)
    .bind(actor)
    .fetch_one(conn)
    .await
}

pub async fn insert_pending(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    role: &str,
    csr_pem: &str,
    kek_kid: &str,
    wrapped: &str,
    actor: &str,
) -> sqlx::Result<Ca> {
    sqlx::query_as(&format!(
        "INSERT INTO cert_authorities (id, tenant_id, role, status, csr_pem, key_kek_kid, key_wrapped, created_by)
         VALUES ($1, $2, $3, 'pending', $4, $5, $6, $7) RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(role)
    .bind(csr_pem)
    .bind(kek_kid)
    .bind(wrapped)
    .bind(actor)
    .fetch_one(conn)
    .await
}

/// Make a pending intermediate active with its signed certificate; the previous active one of that
/// role is retired (its issued certificates stay valid until they expire).
pub async fn activate(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    cert_pem: &str,
    sha: &str,
    not_after: DateTime<Utc>,
) -> sqlx::Result<Option<Ca>> {
    let role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM cert_authorities WHERE tenant_id = $1 AND id = $2 AND status = 'pending' FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(role) = role else { return Ok(None) };
    sqlx::query("UPDATE cert_authorities SET status = 'retired' WHERE tenant_id = $1 AND role = $2 AND status = 'active'")
        .bind(tenant_id)
        .bind(&role)
        .execute(&mut *conn)
        .await?;
    sqlx::query_as(&format!(
        "UPDATE cert_authorities SET status = 'active', cert_pem = $3, cert_sha256 = $4, not_after = $5, activated_at = now()
          WHERE tenant_id = $1 AND id = $2 RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(cert_pem)
    .bind(sha)
    .bind(not_after)
    .fetch_optional(conn)
    .await
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Ca>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities WHERE tenant_id = $1 ORDER BY role, created_at"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Ca>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub async fn active(pool: &PgPool, tenant_id: Uuid, role: &str) -> sqlx::Result<Option<Ca>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities WHERE tenant_id = $1 AND role = $2 AND status = 'active'
          ORDER BY activated_at DESC LIMIT 1"
    ))
    .bind(tenant_id)
    .bind(role)
    .fetch_optional(pool)
    .await
}

/// Active roots of a tenant (more than one during a root rotation).
pub async fn roots(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Ca>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities WHERE tenant_id = $1 AND role = 'root' AND status = 'active' ORDER BY created_at"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// The root CA hash devices pin when `MDM_CA_SHA256` is unset (docs/design/key-setup-and-upgrade-wizards.md,
/// "Server changes"): the SHA-256 of the tenant's oldest active root, the one enrolled devices
/// already trust while a newer root is being rolled in. `None` until a root is registered.
pub async fn root_pin(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT cert_sha256 FROM cert_authorities
          WHERE tenant_id = $1 AND role = 'root' AND status = 'active' AND cert_sha256 IS NOT NULL
          ORDER BY created_at LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct IssuedCert {
    pub sha256: String,
    pub tenant_id: Uuid,
    pub ca_id: Uuid,
    pub device_id: Option<Uuid>,
    pub serial_hex: String,
    pub subject: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[allow(clippy::too_many_arguments)]
pub async fn record_issued(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ca_id: Uuid,
    device_id: Option<Uuid>,
    sha: &str,
    serial_hex: &str,
    subject: &str,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO issued_certs (sha256, tenant_id, ca_id, device_id, serial_hex, subject, not_before, not_after)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(sha)
    .bind(tenant_id)
    .bind(ca_id)
    .bind(device_id)
    .bind(serial_hex)
    .bind(subject)
    .bind(not_before)
    .bind(not_after)
    .execute(conn)
    .await?;
    Ok(())
}

/// A live device certificate by fingerprint (not revoked, not expired).
pub async fn live_device_cert(pool: &PgPool, sha: &str) -> sqlx::Result<Option<IssuedCert>> {
    sqlx::query_as(
        "SELECT sha256, tenant_id, ca_id, device_id, serial_hex, subject, not_before, not_after, revoked_at
           FROM issued_certs
          WHERE sha256 = $1 AND revoked_at IS NULL AND not_after > now() AND device_id IS NOT NULL",
    )
    .bind(sha)
    .fetch_optional(pool)
    .await
}

pub async fn revoke_device(
    conn: &mut PgConnection,
    device_id: Uuid,
    reason: &str,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE issued_certs SET revoked_at = now(), revocation_reason = $2 WHERE device_id = $1 AND revoked_at IS NULL",
    )
    .bind(device_id)
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected())
}

pub async fn set_device_fingerprint(
    conn: &mut PgConnection,
    device_id: Uuid,
    sha: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE devices SET cert_fingerprint = $2 WHERE id = $1")
        .bind(device_id)
        .bind(sha)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn issued_count(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM issued_certs WHERE tenant_id = $1 AND revoked_at IS NULL AND not_after > now()")
        .bind(tenant_id)
        .fetch_one(pool)
        .await
}

/// A device certificate for the recovery path: not revoked, expiry ignored (PLAN.md, Expired
/// certificates and reconnecting).
pub async fn recoverable_device_cert(pool: &PgPool, sha: &str) -> sqlx::Result<Option<IssuedCert>> {
    sqlx::query_as(
        "SELECT sha256, tenant_id, ca_id, device_id, serial_hex, subject, not_before, not_after, revoked_at
           FROM issued_certs
          WHERE sha256 = $1 AND revoked_at IS NULL AND device_id IS NOT NULL",
    )
    .bind(sha)
    .fetch_optional(pool)
    .await
}

/// Revoked, still unexpired certificates of one CA, for its CRL: (serial hex, revoked at).
pub async fn revoked_for_crl(
    pool: &PgPool,
    ca_id: Uuid,
) -> sqlx::Result<Vec<(String, DateTime<Utc>)>> {
    sqlx::query_as(
        "SELECT serial_hex, revoked_at FROM issued_certs
          WHERE ca_id = $1 AND revoked_at IS NOT NULL AND not_after > now() - interval '1 day'
          ORDER BY revoked_at",
    )
    .bind(ca_id)
    .fetch_all(pool)
    .await
}

/// A CA by id in any tenant, with its tenant (for the public CRL URL).
pub async fn any_tenant(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<(Uuid, Ca)>> {
    let tenant: Option<Uuid> =
        sqlx::query_scalar("SELECT tenant_id FROM cert_authorities WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    match tenant {
        Some(t) => Ok(get(pool, t, id).await?.map(|c| (t, c))),
        None => Ok(None),
    }
}
