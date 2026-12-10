// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! SAML 2.0 service provider state (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"):
//! the SAML columns of `identity_providers`, SAML login rows in `oidc_logins` (`protocol =
//! 'saml'`), the replay cache `saml_assertions_seen` and the SP signing keys in `secret_keys`
//! (`purpose = 'saml_sp'`).

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// The tenant's identity provider row with its SAML columns.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SamlProvider {
    pub tenant_id: Uuid,
    pub kind: String,
    /// The identity provider's entity ID.
    pub issuer: String,
    /// Our entity ID.
    #[sqlx(rename = "client_id")]
    #[serde(rename = "sp_entity_id")]
    pub sp_entity_id: String,
    /// Our ACS URL.
    #[sqlx(rename = "redirect_uri")]
    #[serde(rename = "acs_url")]
    pub acs_url: String,
    #[sqlx(rename = "groups_claim")]
    #[serde(rename = "groups_attribute")]
    pub groups_attribute: String,
    #[sqlx(rename = "roles_claim")]
    #[serde(rename = "roles_attribute")]
    pub roles_attribute: String,
    pub role_mappings: Value,
    pub subject_mode: String,
    pub saml_metadata_url: Option<String>,
    #[serde(skip)]
    pub saml_metadata_xml: Option<String>,
    pub saml_sso_url: Option<String>,
    pub saml_idp_certs: Value,
    pub saml_metadata_fetched_at: Option<DateTime<Utc>>,
    pub saml_metadata_error: Option<String>,
    pub user_id_attribute: String,
    pub email_attribute: String,
    pub name_attribute: String,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

pub async fn get(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<SamlProvider>> {
    sqlx::query_as("SELECT * FROM identity_providers WHERE tenant_id = $1 AND kind = 'saml'")
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
}

/// What [`upsert`] stores.
pub struct Values<'a> {
    pub idp_entity_id: &'a str,
    pub sp_entity_id: &'a str,
    pub acs_url: &'a str,
    pub groups_attribute: &'a str,
    pub roles_attribute: &'a str,
    pub role_mappings: &'a Value,
    pub subject_mode: &'a str,
    pub metadata_url: Option<&'a str>,
    pub metadata_xml: &'a str,
    pub sso_url: &'a str,
    pub idp_certs: &'a Value,
    pub user_id_attribute: &'a str,
    pub email_attribute: &'a str,
    pub name_attribute: &'a str,
}

/// Save the SAML provider, replacing an OIDC one (its client secret is cleared).
pub async fn upsert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    v: &Values<'_>,
    actor: &str,
) -> sqlx::Result<SamlProvider> {
    sqlx::query_as(
        "INSERT INTO identity_providers (tenant_id, kind, issuer, client_id, client_secret_enc, redirect_uri,
                groups_claim, role_mappings, updated_by, subject_mode, roles_claim,
                saml_metadata_url, saml_metadata_xml, saml_sso_url, saml_idp_certs,
                saml_metadata_fetched_at, saml_metadata_error,
                user_id_attribute, email_attribute, name_attribute)
         VALUES ($1, 'saml', $2, $3, NULL, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, now(), NULL, $14, $15, $16)
         ON CONFLICT (tenant_id) DO UPDATE SET kind = 'saml', issuer = $2, client_id = $3,
             client_secret_enc = NULL, redirect_uri = $4, groups_claim = $5, role_mappings = $6,
             updated_by = $7, updated_at = now(), subject_mode = $8, roles_claim = $9,
             saml_metadata_url = $10, saml_metadata_xml = $11, saml_sso_url = $12,
             saml_idp_certs = $13, saml_metadata_fetched_at = now(), saml_metadata_error = NULL,
             user_id_attribute = $14, email_attribute = $15, name_attribute = $16
         RETURNING *",
    )
    .bind(tenant_id)
    .bind(v.idp_entity_id)
    .bind(v.sp_entity_id)
    .bind(v.acs_url)
    .bind(v.groups_attribute)
    .bind(v.role_mappings)
    .bind(actor)
    .bind(v.subject_mode)
    .bind(v.roles_attribute)
    .bind(v.metadata_url)
    .bind(v.metadata_xml)
    .bind(v.sso_url)
    .bind(v.idp_certs)
    .bind(v.user_id_attribute)
    .bind(v.email_attribute)
    .bind(v.name_attribute)
    .fetch_one(conn)
    .await
}

/// Store freshly read metadata (the entity ID must still be the configured one: the caller checks).
pub async fn set_metadata(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    xml: &str,
    sso_url: &str,
    certs: &Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE identity_providers SET saml_metadata_xml = $2, saml_sso_url = $3, saml_idp_certs = $4,
                saml_metadata_fetched_at = now(), saml_metadata_error = NULL
          WHERE tenant_id = $1 AND kind = 'saml'",
    )
    .bind(tenant_id)
    .bind(xml)
    .bind(sso_url)
    .bind(certs)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record a failed metadata fetch; the old values stay. Counts as an attempt, so the daily refresh
/// tries again the next day (or on Refresh now).
pub async fn metadata_failed(pool: &PgPool, tenant_id: Uuid, error: &str) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE identity_providers SET saml_metadata_error = $2, saml_metadata_fetched_at = now()
          WHERE tenant_id = $1 AND kind = 'saml'",
    )
    .bind(tenant_id)
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

/// Tenants whose SAML metadata URL is due a daily refresh.
pub async fn due_refresh(pool: &PgPool) -> sqlx::Result<Vec<(Uuid, String)>> {
    sqlx::query_as(
        "SELECT tenant_id, saml_metadata_url FROM identity_providers
          WHERE kind = 'saml' AND saml_metadata_url IS NOT NULL
            AND (saml_metadata_fetched_at IS NULL OR saml_metadata_fetched_at < now() - interval '24 hours')",
    )
    .fetch_all(pool)
    .await
}

// ---- logins ----

/// Start a SAML login: `state` is the `RelayState`, `request_id` the AuthnRequest's ID.
pub async fn start_login(
    pool: &PgPool,
    tenant_id: Uuid,
    state: &str,
    request_id: &str,
    step_up_session: Option<Uuid>,
    signin_request: Option<Uuid>,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM oidc_logins WHERE created_at < now() - interval '10 minutes'")
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO oidc_logins (state, tenant_id, nonce, pkce_verifier, step_up_session,
                signin_request_id, protocol)
         VALUES ($1, $2, $3, '', $4, $5, 'saml')",
    )
    .bind(state)
    .bind(tenant_id)
    .bind(request_id)
    .bind(step_up_session)
    .bind(signin_request)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, FromRow)]
pub struct Login {
    pub tenant_id: Uuid,
    /// The AuthnRequest's ID.
    #[sqlx(rename = "nonce")]
    pub request_id: String,
    pub created_at: DateTime<Utc>,
    pub step_up_session: Option<Uuid>,
    pub signin_request_id: Option<Uuid>,
}

/// Take (delete) a SAML login started in the last 10 minutes.
pub async fn take_login(pool: &PgPool, state: &str) -> sqlx::Result<Option<Login>> {
    sqlx::query_as(
        "DELETE FROM oidc_logins WHERE state = $1 AND protocol = 'saml'
           AND created_at > now() - interval '10 minutes'
         RETURNING tenant_id, nonce, created_at, step_up_session, signin_request_id",
    )
    .bind(state)
    .fetch_optional(pool)
    .await
}

/// Remember an assertion until it expires; `false` when it was seen before (a replay).
pub async fn remember_assertion(
    pool: &PgPool,
    tenant_id: Uuid,
    issuer: &str,
    assertion_id: &str,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<bool> {
    sqlx::query(
        "DELETE FROM saml_assertions_seen WHERE expires_at < now() - interval '10 minutes'",
    )
    .execute(pool)
    .await?;
    let r = sqlx::query(
        "INSERT INTO saml_assertions_seen (tenant_id, issuer, assertion_id, expires_at)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(issuer)
    .bind(assertion_id)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

// ---- SP signing keys ----

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SpKey {
    pub id: Uuid,
    pub kid: String,
    pub status: String,
    #[serde(skip)]
    pub wrapped_key: Option<Vec<u8>>,
    pub wrapped_by_kid: Option<String>,
    #[serde(skip)]
    pub certificate: Option<Vec<u8>>,
    pub not_after: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
}

/// Every SP key of the tenant, newest first.
pub async fn sp_keys(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<SpKey>> {
    sqlx::query_as(
        "SELECT id, kid, status, wrapped_key, wrapped_by_kid, certificate, not_after, created_at,
                activated_at, retired_at
           FROM secret_keys WHERE tenant_id = $1 AND purpose = 'saml_sp' ORDER BY created_at DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Add a key (`active` for the first one, `next` for a change).
#[allow(clippy::too_many_arguments)]
pub async fn insert_sp_key(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
    status: &str,
    sealed: &str,
    kek_kid: &str,
    certificate: &[u8],
    not_after: DateTime<Utc>,
) -> sqlx::Result<SpKey> {
    sqlx::query_as(
        "INSERT INTO secret_keys (id, tenant_id, kid, purpose, algorithm, wrapped_key, wrapped_by_kid,
                status, certificate, not_after, activated_at)
         VALUES ($1, $2, $3, 'saml_sp', 'rsa-2048', $4, $5, $6, $7, $8,
                 CASE WHEN $6 = 'active' THEN now() END)
         RETURNING id, kid, status, wrapped_key, wrapped_by_kid, certificate, not_after, created_at,
                   activated_at, retired_at",
    )
    .bind(Uuid::new_v4())
    .bind(tenant_id)
    .bind(kid)
    .bind(sealed.as_bytes())
    .bind(kek_kid)
    .bind(status)
    .bind(certificate)
    .bind(not_after)
    .fetch_one(conn)
    .await
}

/// Make the `next` key `kid` active; the active one becomes `retiring`. `false` if `kid` isn't next.
pub async fn activate_sp_key(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
) -> sqlx::Result<bool> {
    let next: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM secret_keys WHERE tenant_id = $1 AND purpose = 'saml_sp' AND kid = $2
            AND status = 'next' FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(kid)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((id,)) = next else {
        return Ok(false);
    };
    sqlx::query(
        "UPDATE secret_keys SET status = 'retiring'
          WHERE tenant_id = $1 AND purpose = 'saml_sp' AND status = 'active'",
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

/// Retire a `retiring` key (or a `next` key never activated): its private half is deleted.
pub async fn retire_sp_key(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE secret_keys SET status = 'retired', retired_at = now(), wrapped_key = NULL
          WHERE tenant_id = $1 AND purpose = 'saml_sp' AND kid = $2 AND status IN ('retiring', 'next')",
    )
    .bind(tenant_id)
    .bind(kid)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Replace a key's seal after a KEK change.
pub async fn reseal_sp_key(
    conn: &mut PgConnection,
    id: Uuid,
    old: &[u8],
    sealed: &str,
    kek_kid: &str,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE secret_keys SET wrapped_key = $3, wrapped_by_kid = $4 WHERE id = $1 AND wrapped_key = $2",
    )
    .bind(id)
    .bind(old)
    .bind(sealed.as_bytes())
    .bind(kek_kid)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Every SP key still holding a private half, across tenants (for re-sealing under a new KEK).
pub async fn sealed_sp_keys(pool: &PgPool) -> sqlx::Result<Vec<(Uuid, Uuid, String, Vec<u8>)>> {
    sqlx::query_as(
        "SELECT id, tenant_id, kid, wrapped_key FROM secret_keys
          WHERE purpose = 'saml_sp' AND wrapped_key IS NOT NULL",
    )
    .fetch_all(pool)
    .await
}
