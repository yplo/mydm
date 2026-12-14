// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! One-time, expiring enrollment tokens tied to a device group (PLAN.md, Security design).

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// A token as admins see it. The secret itself is never stored, only its hash.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct EnrollmentToken {
    pub id: Uuid,
    pub description: Option<String>,
    pub platform: Option<String>,
    pub device_group_id: Option<Uuid>,
    pub max_uses: i32,
    pub use_count: i32,
    pub expires_at: DateTime<Utc>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// Android management mode the token was made for (contract §31); `None` = any.
    pub management_mode: Option<String>,
    /// Enrolls only with a sign-in ticket (docs/design/android-work-profile-follow-ups.md, part 5).
    pub require_signin: bool,
}

const COLS: &str = "id, description, platform, device_group_id, max_uses, use_count, expires_at, created_by, created_at, used_at, revoked_at, management_mode, require_signin";

pub struct NewToken<'a> {
    pub token_hash: &'a str,
    pub description: Option<&'a str>,
    pub platform: Option<&'a str>,
    pub device_group_id: Option<Uuid>,
    pub max_uses: i32,
    pub expires_at: DateTime<Utc>,
    pub created_by: &'a str,
    /// Android management mode the token is limited to (contract §31); `None` = any.
    pub management_mode: Option<&'a str>,
    /// Enroll only with a sign-in ticket (part 5).
    pub require_signin: bool,
}

pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    t: &NewToken<'_>,
) -> sqlx::Result<EnrollmentToken> {
    sqlx::query_as(&format!(
        "INSERT INTO enrollment_tokens
           (id, tenant_id, token_hash, description, platform, device_group_id, max_uses, expires_at, created_by, management_mode, require_signin)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(t.token_hash)
    .bind(t.description)
    .bind(t.platform)
    .bind(t.device_group_id)
    .bind(t.max_uses)
    .bind(t.expires_at)
    .bind(t.created_by)
    .bind(t.management_mode)
    .bind(t.require_signin)
    .fetch_one(conn)
    .await
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<EnrollmentToken>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM enrollment_tokens WHERE tenant_id = $1 ORDER BY created_at DESC"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Revoke a token (idempotent). `None` if it does not exist in this tenant.
pub async fn revoke(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<EnrollmentToken>> {
    sqlx::query_as(&format!(
        "UPDATE enrollment_tokens SET revoked_at = COALESCE(revoked_at, now())
         WHERE tenant_id = $1 AND id = $2
         RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

#[derive(Debug, Clone, FromRow)]
pub struct ConsumedToken {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub device_group_id: Option<Uuid>,
    /// Network install the token was made for (PLAN.md, Network boot installs and recovery).
    pub boot_session_id: Option<Uuid>,
    /// The enrolling device must report this serial.
    pub bound_serial: Option<String>,
    /// A recovery: the device record the new one replaces.
    pub replaces_device_id: Option<Uuid>,
    /// The Android management mode the enrolling device must report (contract §31).
    pub management_mode: Option<String>,
    /// Enrolls only with a sign-in ticket (follow-ups part 5).
    pub require_signin: bool,
}

/// The token's id and tenant when it could enroll a device of `platform` now (unknown, expired,
/// revoked, used up or for another platform: `None`), without using it. The sign-in broker checks
/// a token when a device asks to sign a person in before enrolling (docs/design/
/// identity-sso-and-sign-in-security.md); the enrollment with the ticket uses it.
pub async fn check(
    pool: &PgPool,
    token_hashes: &[String],
    platform: &str,
) -> sqlx::Result<Option<(Uuid, Uuid)>> {
    sqlx::query_as(
        "SELECT id, tenant_id FROM enrollment_tokens
          WHERE token_hash = ANY($1)
            AND revoked_at IS NULL
            AND expires_at > now()
            AND use_count < max_uses
            AND (platform IS NULL OR platform = $2)",
    )
    .bind(token_hashes)
    .bind(platform)
    .fetch_optional(pool)
    .await
}

/// Like [`consume`], for the token a sign-in request was made with (enrollment by ticket).
pub async fn consume_by_id(
    conn: &mut PgConnection,
    id: Uuid,
    platform: &str,
) -> sqlx::Result<Option<ConsumedToken>> {
    sqlx::query_as(
        "UPDATE enrollment_tokens
            SET use_count = use_count + 1, used_at = now()
          WHERE id = $1
            AND revoked_at IS NULL
            AND expires_at > now()
            AND use_count < max_uses
            AND (platform IS NULL OR platform = $2)
          RETURNING id, tenant_id, device_group_id, boot_session_id, bound_serial, replaces_device_id, management_mode, require_signin",
    )
    .bind(id)
    .bind(platform)
    .fetch_optional(conn)
    .await
}

/// Atomically use one enrollment from a token. Returns `None` if the token is
/// unknown, expired, revoked, used up or limited to another platform. The
/// caller cannot tell which, on purpose.
pub async fn consume(
    conn: &mut PgConnection,
    token_hashes: &[String],
    platform: &str,
) -> sqlx::Result<Option<ConsumedToken>> {
    sqlx::query_as(
        "UPDATE enrollment_tokens
            SET use_count = use_count + 1, used_at = now()
          WHERE token_hash = ANY($1)
            AND revoked_at IS NULL
            AND expires_at > now()
            AND use_count < max_uses
            AND (platform IS NULL OR platform = $2)
          RETURNING id, tenant_id, device_group_id, boot_session_id, bound_serial, replaces_device_id, management_mode, require_signin",
    )
    .bind(token_hashes)
    .bind(platform)
    .fetch_optional(conn)
    .await
}

/// A single-use token for a network install: limited to the platform, scoped to the session's
/// device group, bound to its hardware serial (when known) and naming the device a recovery
/// replaces. Earlier tokens of the same session are revoked, so only the newest answer file works.
#[allow(clippy::too_many_arguments)]
pub async fn create_for_boot(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    token_hash: &str,
    platform: &str,
    device_group_id: Option<Uuid>,
    expires_at: DateTime<Utc>,
    boot_session_id: Uuid,
    bound_serial: Option<&str>,
    replaces_device_id: Option<Uuid>,
) -> sqlx::Result<Uuid> {
    sqlx::query(
        "UPDATE enrollment_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE boot_session_id = $1",
    )
    .bind(boot_session_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_scalar(
        "INSERT INTO enrollment_tokens
           (id, tenant_id, token_hash, description, platform, device_group_id, max_uses, expires_at, created_by,
            boot_session_id, bound_serial, replaces_device_id)
         VALUES ($1, $2, $3, 'network install', $4, $5, 1, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(token_hash)
    .bind(platform)
    .bind(device_group_id)
    .bind(expires_at)
    .bind(format!("boot_session:{boot_session_id}"))
    .bind(boot_session_id)
    .bind(bound_serial)
    .bind(replaces_device_id)
    .fetch_one(conn)
    .await
}
