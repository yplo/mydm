// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signing-key inventory and key manifests (see `mdm_core::keys`).
//!
//! Routine roll of a signing key, each step its own transaction:
//! 1. [`add_next`] the new version; it goes into the next key manifest
//!    ([`publish_manifest`]) so devices learn it before it signs anything;
//! 2. [`activate`] it once enough devices hold that manifest; the old active
//!    key becomes `retiring` and still verifies during the overlap window;
//! 3. [`retire`] the old key after the overlap window.
//!
//! Emergency: [`revoke`] a kid at once, from any status.

use chrono::{DateTime, Utc};
use mdm_core::keys::{signing_kid, KeyRole};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SigningKey {
    pub id: Uuid,
    pub role: String,
    pub version: i32,
    pub kid: String,
    pub algorithm: String,
    pub public_key: String,
    pub key_ref: Option<String>,
    pub status: String,
    pub valid_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub retiring_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revocation_reason: Option<String>,
}

const COLS: &str = "id, role, version, kid, algorithm, public_key, key_ref, status, valid_from, valid_until, \
                    created_at, activated_at, retiring_at, retired_at, revoked_at, revocation_reason";

pub struct NewSigningKey<'a> {
    pub role: KeyRole,
    /// `ed25519` (signing keys), `x25519` (vault) or `ml-dsa-65` (dual signing, §29).
    pub algorithm: &'a str,
    /// Base64 public key; the kid is derived from it.
    pub public_key: &'a str,
    pub key_ref: Option<&'a str>,
    pub valid_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
}

/// Add the next version of a role's key, in status `next`.
pub async fn add_next(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    k: &NewSigningKey<'_>,
) -> sqlx::Result<SigningKey> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("signing_keys:{tenant_id}:{}", k.role))
        .execute(&mut *conn)
        .await?;
    let version: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) + 1 FROM signing_keys WHERE tenant_id = $1 AND role = $2",
    )
    .bind(tenant_id)
    .bind(k.role.as_str())
    .fetch_one(&mut *conn)
    .await?;
    // The kid hashes the raw key (docs/contracts/v1.md §3), not its text form.
    let len = if k.algorithm == mdm_core::pq::ALG {
        mdm_core::pq::PUBLIC_KEY_LEN
    } else {
        32
    };
    let raw = mdm_core::envelope::unb64(k.public_key)
        .filter(|b| b.len() == len)
        .ok_or_else(|| {
            sqlx::Error::Protocol(format!("public_key must be base64url of {len} bytes"))
        })?;
    let kid = signing_kid(k.role, version, &raw);
    sqlx::query_as(&format!(
        "INSERT INTO signing_keys (id, tenant_id, role, version, kid, public_key, key_ref, status, valid_from, valid_until, algorithm)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'next', $8, $9, $10)
         RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(k.role.as_str())
    .bind(version)
    .bind(kid)
    .bind(k.public_key)
    .bind(k.key_ref)
    .bind(k.valid_from)
    .bind(k.valid_until)
    .bind(k.algorithm)
    .fetch_one(conn)
    .await
}

/// Switch a role to the `next` key `kid`; the current active key becomes
/// `retiring`. `None` if `kid` is not a `next` key of this tenant.
pub async fn activate(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
) -> sqlx::Result<Option<SigningKey>> {
    let found: Option<(String, String)> = sqlx::query_as(
        "SELECT role, algorithm FROM signing_keys WHERE tenant_id = $1 AND kid = $2 AND status = 'next' FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(kid)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((role, algorithm)) = found else {
        return Ok(None);
    };
    // Only the active key of the same algorithm steps down (dual signing keeps one per algorithm).
    sqlx::query("UPDATE signing_keys SET status = 'retiring', retiring_at = now() WHERE tenant_id = $1 AND role = $2 AND algorithm = $3 AND status = 'active'")
        .bind(tenant_id)
        .bind(&role)
        .bind(&algorithm)
        .execute(&mut *conn)
        .await?;
    sqlx::query_as(&format!(
        "UPDATE signing_keys SET status = 'active', activated_at = now()
          WHERE tenant_id = $1 AND kid = $2
          RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(kid)
    .fetch_optional(conn)
    .await
}

/// End the overlap window for a `retiring` (or abandoned `next`) key. The
/// active key can't be retired without a replacement.
pub async fn retire(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
) -> sqlx::Result<Option<SigningKey>> {
    sqlx::query_as(&format!(
        "UPDATE signing_keys SET status = 'retired', retired_at = now()
          WHERE tenant_id = $1 AND kid = $2 AND status IN ('retiring', 'next')
          RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(kid)
    .fetch_optional(conn)
    .await
}

/// Keys of a role that sign or verify today (`active`, plus `retiring` for trust roots, which
/// stay valid for manifests until retired), other than `except`.
pub async fn other_valid(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    role: &str,
    algorithm: &str,
    except: &str,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM signing_keys WHERE tenant_id = $1 AND role = $2 AND algorithm = $4 AND kid <> $3
            AND (status = 'active' OR (role = 'trust_root' AND status IN ('active', 'retiring')))",
    )
    .bind(tenant_id)
    .bind(role)
    .bind(except)
    .bind(algorithm)
    .fetch_one(conn)
    .await
}

/// Emergency revocation, from any status.
pub async fn revoke(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
    reason: &str,
) -> sqlx::Result<Option<SigningKey>> {
    sqlx::query_as(&format!(
        "UPDATE signing_keys SET status = 'revoked', revoked_at = COALESCE(revoked_at, now()), revocation_reason = $3
          WHERE tenant_id = $1 AND kid = $2
          RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(kid)
    .bind(reason)
    .fetch_optional(conn)
    .await
}

/// The key that signs new payloads for a role (Ed25519; X25519 for the vault).
pub async fn active(
    pool: &PgPool,
    tenant_id: Uuid,
    role: KeyRole,
) -> sqlx::Result<Option<SigningKey>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signing_keys WHERE tenant_id = $1 AND role = $2 AND status = 'active'
            AND algorithm <> $3"
    ))
    .bind(tenant_id)
    .bind(role.as_str())
    .bind(mdm_core::pq::ALG)
    .fetch_optional(pool)
    .await
}

/// The active key of a role for one algorithm (the ML-DSA-65 key of dual signing, §29).
pub async fn active_alg(
    pool: &PgPool,
    tenant_id: Uuid,
    role: KeyRole,
    algorithm: &str,
) -> sqlx::Result<Option<SigningKey>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signing_keys WHERE tenant_id = $1 AND role = $2 AND status = 'active'
            AND algorithm = $3"
    ))
    .bind(tenant_id)
    .bind(role.as_str())
    .bind(algorithm)
    .fetch_optional(pool)
    .await
}

/// Keys of a role still accepted for verification (next, active, retiring;
/// not past valid_until), newest first.
pub async fn verification_set(
    pool: &PgPool,
    tenant_id: Uuid,
    role: KeyRole,
) -> sqlx::Result<Vec<SigningKey>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signing_keys
          WHERE tenant_id = $1 AND role = $2
            AND status IN ('next', 'active', 'retiring')
            AND valid_until > now()
          ORDER BY version DESC"
    ))
    .bind(tenant_id)
    .bind(role.as_str())
    .fetch_all(pool)
    .await
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<SigningKey>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signing_keys WHERE tenant_id = $1 ORDER BY role, version"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Store a key manifest signed by the trust root. Refuses (returns `false`)
/// a version that is not higher than the latest, as agents would.
pub async fn publish_manifest(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    version: i64,
    format: &str,
    body: &Value,
    kid: &str,
    signature: &str,
) -> sqlx::Result<bool> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("key_manifests:{tenant_id}"))
        .execute(&mut *conn)
        .await?;
    let latest = latest_manifest_version(&mut *conn, tenant_id).await?;
    if latest.is_some_and(|l| version <= l) {
        return Ok(false);
    }
    sqlx::query("INSERT INTO key_manifests (tenant_id, version, format, body, kid, signature) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(tenant_id)
        .bind(version)
        .bind(format)
        .bind(body)
        .bind(kid)
        .bind(signature)
        .execute(conn)
        .await?;
    Ok(true)
}

pub async fn latest_manifest_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<Option<i64>> {
    sqlx::query_scalar("SELECT MAX(version) FROM key_manifests WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_one(conn)
        .await
}

/// Key manifest as stored: the envelope served to devices and its version.
#[derive(Debug, Clone, FromRow)]
pub struct StoredManifest {
    pub version: i64,
    pub body: Value,
    pub kid: String,
    pub signature: String,
}

/// Every manifest after `after`, oldest first, so a device can walk forward
/// through root rotations it missed.
pub async fn manifests_after(
    pool: &PgPool,
    tenant_id: Uuid,
    after: i64,
) -> sqlx::Result<Vec<StoredManifest>> {
    sqlx::query_as(
        "SELECT version, body, kid, signature FROM key_manifests
          WHERE tenant_id = $1 AND version > $2 ORDER BY version",
    )
    .bind(tenant_id)
    .bind(after)
    .fetch_all(pool)
    .await
}

pub async fn latest_manifest(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<Option<StoredManifest>> {
    sqlx::query_as(
        "SELECT version, body, kid, signature FROM key_manifests
          WHERE tenant_id = $1 ORDER BY version DESC LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, kid: &str) -> sqlx::Result<Option<SigningKey>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM signing_keys WHERE tenant_id = $1 AND kid = $2"
    ))
    .bind(tenant_id)
    .bind(kid)
    .fetch_optional(pool)
    .await
}

/// Store the wrapped private half of an online key.
pub async fn store_material(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
    kek_kid: &str,
    wrapped: &str,
) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO signing_key_material (tenant_id, kid, kek_kid, wrapped) VALUES ($1, $2, $3, $4)")
        .bind(tenant_id)
        .bind(kid)
        .bind(kek_kid)
        .bind(wrapped)
        .execute(conn)
        .await?;
    Ok(())
}

/// `(kek_kid, wrapped)` for an online key.
pub async fn material(
    pool: &PgPool,
    tenant_id: Uuid,
    kid: &str,
) -> sqlx::Result<Option<(String, String)>> {
    sqlx::query_as(
        "SELECT kek_kid, wrapped FROM signing_key_material WHERE tenant_id = $1 AND kid = $2",
    )
    .bind(tenant_id)
    .bind(kid)
    .fetch_optional(pool)
    .await
}

/// Set the algorithm of a key just added (the vault key is `x25519`; signing keys keep the
/// default `ed25519`).
pub async fn set_algorithm(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
    algorithm: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE signing_keys SET algorithm = $3 WHERE tenant_id = $1 AND kid = $2")
        .bind(tenant_id)
        .bind(kid)
        .bind(algorithm)
        .execute(conn)
        .await?;
    Ok(())
}
