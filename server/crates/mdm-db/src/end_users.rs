// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device users: the people who use managed devices, as opposed to console accounts
//! (`users.rs`). Devices enroll without one; an admin creates the user later and assigns devices
//! (`devices::set_primary_user`). (PLAN.md, "Device users")

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct EndUser {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub department: Option<String>,
    pub employee_id: Option<String>,
    pub notes: Option<String>,
    pub source: String,
    pub disabled_at: Option<DateTime<Utc>>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Devices assigned to the user that aren't retired.
    pub device_count: i64,
    /// The groups the identity provider gave at the person's last sign-in through it (sign-in
    /// broker, single sign-on page); empty for users that never signed in that way.
    pub idp_groups: Vec<String>,
    /// When `idp_groups` was last read from the identity provider.
    pub groups_synced_at: Option<DateTime<Utc>>,
    /// When the daily check last confirmed the groups at the directory (`directory_check`).
    pub groups_checked_at: Option<DateTime<Utc>>,
    /// What the directory last said about the person: `active`, `disabled` or `missing`.
    pub directory_state: Option<String>,
}

const COLS: &str = "id, username, display_name, email, department, employee_id, notes, source, disabled_at, created_by, created_at, updated_at,
     idp_groups, groups_synced_at, groups_checked_at, directory_state,
     (SELECT count(*) FROM devices d WHERE d.primary_user_id = end_users.id AND d.status <> 'retired') AS device_count";

/// The editable fields of a device user.
#[derive(Debug, Default, Clone)]
pub struct Fields<'a> {
    pub username: &'a str,
    pub display_name: &'a str,
    pub email: Option<&'a str>,
    pub department: Option<&'a str>,
    pub employee_id: Option<&'a str>,
    pub notes: Option<&'a str>,
}

/// A person signed in at the identity provider (sign-in broker ticket).
pub struct IdpPerson<'a> {
    pub subject: &'a str,
    pub display_name: &'a str,
    pub upn: Option<&'a str>,
    pub email: Option<&'a str>,
    pub groups: &'a [String],
}

/// The device user for a person from the identity provider, created just in time or updated
/// (name, UPN, email, groups) when one with the same `idp_subject` exists. A new user's username
/// is the UPN (or email, or subject); when a local user already has it, the new one gets a
/// suffix: an existing account is never taken over by name, an admin links them (design:
/// identity-sso-and-sign-in-security.md, "Federation"). Returns `(id, created)`.
pub async fn upsert_from_idp(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    p: &IdpPerson<'_>,
    actor: &str,
) -> sqlx::Result<(Uuid, bool)> {
    let found: Option<Uuid> = sqlx::query_scalar(
        "UPDATE end_users SET display_name = $3, upn = $4, email = COALESCE($5, email),
                idp_groups = $6, groups_synced_at = now(), directory_state = NULL, updated_at = now()
          WHERE tenant_id = $1 AND idp_subject = $2
          RETURNING id",
    )
    .bind(tenant_id)
    .bind(p.subject)
    .bind(p.display_name)
    .bind(p.upn)
    .bind(p.email)
    .bind(p.groups)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(id) = found {
        // Other groups may bring other policies to all their devices (user_groups.rs).
        let devices = crate::user_groups::devices_of_user(&mut *conn, tenant_id, id).await?;
        crate::user_groups::nudge(&mut *conn, tenant_id, &devices).await?;
        return Ok((id, false));
    }
    let base = p.upn.or(p.email).unwrap_or(p.subject).to_string();
    for n in 0..20 {
        let username = match n {
            0 => base.clone(),
            n => format!("{base}~{}", n + 1),
        };
        let id: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO end_users (id, tenant_id, username, display_name, email, source, created_by,
                    idp_subject, upn, idp_groups, groups_synced_at)
             VALUES ($1, $2, $3, $4, $5, 'idp', $6, $7, $8, $9, now())
             ON CONFLICT (tenant_id, lower(username)) DO NOTHING
             RETURNING id",
        )
        .bind(Uuid::now_v7())
        .bind(tenant_id)
        .bind(&username)
        .bind(p.display_name)
        .bind(p.email)
        .bind(actor)
        .bind(p.subject)
        .bind(p.upn)
        .bind(p.groups)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(id) = id {
            return Ok((id, true));
        }
    }
    Err(sqlx::Error::Protocol(format!(
        "no free username for {base}"
    )))
}

/// Create a user. Returns `None` when the username is taken (case-insensitive).
pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    f: &Fields<'_>,
    actor: &str,
) -> sqlx::Result<Option<EndUser>> {
    sqlx::query_as(&format!(
        "INSERT INTO end_users (id, tenant_id, username, display_name, email, department, employee_id, notes, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (tenant_id, lower(username)) DO NOTHING
         RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(f.username)
    .bind(f.display_name)
    .bind(f.email)
    .bind(f.department)
    .bind(f.employee_id)
    .bind(f.notes)
    .bind(actor)
    .fetch_optional(conn)
    .await
}

#[derive(Debug, Default)]
pub struct Filter<'a> {
    /// Username, name, email, department or employee ID (case-insensitive substring).
    pub q: Option<&'a str>,
    /// Leave out disabled users.
    pub hide_disabled: bool,
    /// Cursor: users after this id.
    pub after: Option<Uuid>,
    pub limit: i64,
    /// Rows to skip after the cursor (numbered pages).
    pub offset: i64,
}

/// The filter of [`list`] and [`count`] (`$1` tenant, `$2` search, `$3` hide disabled).
const FILTER: &str = "tenant_id = $1
            AND ($2::text IS NULL OR username ILIKE '%' || $2 || '%' OR display_name ILIKE '%' || $2 || '%'
                 OR email ILIKE '%' || $2 || '%' OR department ILIKE '%' || $2 || '%'
                 OR employee_id ILIKE '%' || $2 || '%')
            AND (NOT $3 OR disabled_at IS NULL)";

pub async fn list(pool: &PgPool, tenant_id: Uuid, f: &Filter<'_>) -> sqlx::Result<Vec<EndUser>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM end_users
          WHERE {FILTER}
            AND ($4::uuid IS NULL OR id > $4)
          ORDER BY id
          LIMIT $5 OFFSET $6"
    ))
    .bind(tenant_id)
    .bind(f.q)
    .bind(f.hide_disabled)
    .bind(f.after)
    .bind(f.limit)
    .bind(f.offset)
    .fetch_all(pool)
    .await
}

/// How many users the filter matches (cursor, limit and offset ignored).
pub async fn count(pool: &PgPool, tenant_id: Uuid, f: &Filter<'_>) -> sqlx::Result<i64> {
    sqlx::query_scalar(&format!("SELECT count(*) FROM end_users WHERE {FILTER}"))
        .bind(tenant_id)
        .bind(f.q)
        .bind(f.hide_disabled)
        .fetch_one(pool)
        .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<EndUser>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM end_users WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Whether the user exists in the tenant (inside the caller's transaction).
pub async fn exists(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM end_users WHERE tenant_id = $1 AND id = $2)")
        .bind(tenant_id)
        .bind(id)
        .fetch_one(conn)
        .await
}

pub enum Update {
    Done(Box<EndUser>),
    NotFound,
    UsernameTaken,
}

/// Replace the editable fields and set or clear `disabled_at`.
pub async fn update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    f: &Fields<'_>,
    disabled: bool,
) -> sqlx::Result<Update> {
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM end_users WHERE tenant_id = $1 AND lower(username) = lower($2) AND id <> $3)",
    )
    .bind(tenant_id)
    .bind(f.username)
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    if taken {
        return Ok(Update::UsernameTaken);
    }
    let row: Option<EndUser> = sqlx::query_as(&format!(
        "UPDATE end_users SET username = $3, display_name = $4, email = $5, department = $6,
                employee_id = $7, notes = $8,
                disabled_at = CASE WHEN $9 THEN COALESCE(disabled_at, now()) ELSE NULL END,
                updated_at = now()
          WHERE tenant_id = $1 AND id = $2
          RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(f.username)
    .bind(f.display_name)
    .bind(f.email)
    .bind(f.department)
    .bind(f.employee_id)
    .bind(f.notes)
    .bind(disabled)
    .fetch_optional(conn)
    .await?;
    Ok(match row {
        Some(u) => Update::Done(Box::new(u)),
        None => Update::NotFound,
    })
}

/// Delete a user; their devices become unassigned. Returns the ids of the devices that were
/// assigned (retired ones included), or `None` when the user doesn't exist. What the person left
/// at sign-in goes too: SSO sessions, tokens and passkeys, removed or unconfirmed sign-in factors.
/// A hardware token becomes free for somebody else and keeps the counter it reached, so none of its
/// old codes works again.
pub async fn delete(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Vec<Uuid>>> {
    let devices: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE devices SET primary_user_id = NULL WHERE tenant_id = $1 AND primary_user_id = $2 RETURNING id",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    const MINE: &str = "tenant_id = $1 AND end_user_id = $2";
    const HELD: &str = "tenant_id = $1 AND holder_id IN
        (SELECT id FROM signin_factor_holders WHERE tenant_id = $1 AND end_user_id = $2)";
    for sql in [
        "DELETE FROM sso_session_apps WHERE tenant_id = $1 AND session_id IN
            (SELECT id FROM sso_sessions WHERE tenant_id = $1 AND end_user_id = $2)"
            .to_string(),
        format!("DELETE FROM sso_codes WHERE {MINE}"),
        format!("DELETE FROM sso_refresh_tokens WHERE {MINE}"),
        format!("DELETE FROM sso_access_tokens WHERE {MINE}"),
        format!("DELETE FROM sso_consents WHERE {MINE}"),
        format!("DELETE FROM sso_passkeys WHERE {MINE}"),
        format!("DELETE FROM sso_flows WHERE {MINE}"),
        format!("DELETE FROM sso_sessions WHERE {MINE}"),
        "UPDATE signin_tokens t SET counter = greatest(t.counter, u.used)
           FROM (SELECT f.token_id, max(f.hotp_counter) AS used
                   FROM signin_factors f JOIN signin_factor_holders h ON h.id = f.holder_id
                  WHERE h.tenant_id = $1 AND h.end_user_id = $2 AND f.token_id IS NOT NULL
                  GROUP BY f.token_id) u
          WHERE t.tenant_id = $1 AND t.id = u.token_id"
            .to_string(),
        format!(
            "UPDATE signin_tokens SET end_user_id = NULL, assigned_at = NULL, assigned_by = NULL
              WHERE {MINE}"
        ),
        format!("DELETE FROM signin_recovery_codes WHERE {HELD}"),
        format!("DELETE FROM signin_factor_bindings WHERE {HELD}"),
        format!("DELETE FROM signin_factors WHERE {HELD}"),
        format!("DELETE FROM signin_factor_holders WHERE {MINE}"),
    ] {
        sqlx::query(&sql)
            .bind(tenant_id)
            .bind(id)
            .execute(&mut *conn)
            .await?;
    }
    let gone = sqlx::query("DELETE FROM end_users WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected();
    Ok((gone > 0).then_some(devices))
}
