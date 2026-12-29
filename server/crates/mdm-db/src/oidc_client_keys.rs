// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! MyDM's client keys at the OpenID Connect provider (`secret_keys`, purpose `oidc_client`): the
//! private half wrapped under the KEK, the public half in a self-signed certificate the admin
//! uploads at the provider (docs/design/identity-sso-and-sign-in-security.md, "Client certificate
//! at the identity provider").
//!
//! `next` (certificate to be uploaded) → `active` → `retiring` (kept for going back, `active`
//! again if asked) → `retired` (private half deleted).

use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, FromRow)]
pub struct ClientKey {
    pub id: Uuid,
    pub kid: String,
    pub status: String,
    pub wrapped_key: Option<Vec<u8>>,
    pub certificate: Option<Vec<u8>>,
    pub not_after: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
}

/// Every client key of the tenant, newest first.
pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<ClientKey>> {
    sqlx::query_as(
        "SELECT id, kid, status, wrapped_key, certificate, not_after, created_at, activated_at, retired_at
           FROM secret_keys WHERE tenant_id = $1 AND purpose = 'oidc_client'
          ORDER BY created_at DESC, kid DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// The `kid` of the key that signs, inside the caller's transaction.
pub async fn active_kid(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT kid FROM secret_keys
          WHERE tenant_id = $1 AND purpose = 'oidc_client' AND status = 'active'",
    )
    .bind(tenant_id)
    .fetch_optional(conn)
    .await
}

/// Lock the tenant's provider row, so that two changes of its keys or its method wait for each
/// other; its `kind` and `client_auth`.
pub async fn lock_provider(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<Option<(String, String)>> {
    sqlx::query_as(
        "SELECT kind, client_auth FROM identity_providers WHERE tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant_id)
    .fetch_optional(conn)
    .await
}

/// Add a key as `next`.
pub async fn insert_next(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
    sealed: &str,
    kek_kid: &str,
    certificate: &[u8],
    not_after: DateTime<Utc>,
) -> sqlx::Result<ClientKey> {
    sqlx::query_as(
        "INSERT INTO secret_keys (id, tenant_id, kid, purpose, algorithm, wrapped_key, wrapped_by_kid,
                status, certificate, not_after)
         VALUES ($1, $2, $3, 'oidc_client', 'rsa-2048', $4, $5, 'next', $6, $7)
         RETURNING id, kid, status, wrapped_key, certificate, not_after, created_at, activated_at, retired_at",
    )
    .bind(Uuid::new_v4())
    .bind(tenant_id)
    .bind(kid)
    .bind(sealed.as_bytes())
    .bind(kek_kid)
    .bind(certificate)
    .bind(not_after)
    .fetch_one(conn)
    .await
}

/// Make `kid` the active key: the `next` one, or a `retiring` one to go back. The active one so
/// far becomes `retiring`. `false` if `kid` is neither.
pub async fn activate(conn: &mut PgConnection, tenant_id: Uuid, kid: &str) -> sqlx::Result<bool> {
    let found: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM secret_keys WHERE tenant_id = $1 AND purpose = 'oidc_client' AND kid = $2
            AND status IN ('next', 'retiring') AND wrapped_key IS NOT NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(kid)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(id) = found else {
        return Ok(false);
    };
    sqlx::query(
        "UPDATE secret_keys SET status = 'retiring'
          WHERE tenant_id = $1 AND purpose = 'oidc_client' AND status = 'active'",
    )
    .bind(tenant_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE secret_keys SET status = 'active', activated_at = now() WHERE id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    Ok(true)
}

/// Retire a key: its private half is deleted. The active one only with `also_active` (while the
/// provider uses the client secret).
pub async fn retire(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
    also_active: bool,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE secret_keys SET status = 'retired', retired_at = now(), wrapped_key = NULL
          WHERE tenant_id = $1 AND purpose = 'oidc_client' AND kid = $2
            AND (status IN ('retiring', 'next') OR ($3 AND status = 'active'))",
    )
    .bind(tenant_id)
    .bind(kid)
    .bind(also_active)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}
