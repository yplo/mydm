// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Devices waiting to be let back into their record after their certificate ended longer ago than
//! the recovery path renews by itself (docs/design/expired-certificates-and-reconnecting.md
//! "Build spec: letting a device back into its record").
//!
//! One row per device from its first refused try until it has a new certificate. `allow` lets it
//! in once, until `allowed_until`; `take` uses that up.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// A device counts as waiting while it asked within this many days and nobody let it in: one that
/// gave up (switched off again, enrolled anew) leaves the list by itself.
pub const WAITING_DAYS: i32 = 30;

/// The rows of `r` that wait for an admin.
pub const WAITING_SQL: &str = "(r.allowed_until IS NULL OR r.allowed_until <= now())
     AND r.last_try_at > now() - interval '30 days'";

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Reconnect {
    /// When the device first asked to come back.
    pub requested_at: DateTime<Utc>,
    pub last_try_at: DateTime<Utc>,
    /// The address its last try came from.
    pub address: Option<String>,
    pub certificate_ended_at: DateTime<Utc>,
    pub allowed_at: Option<DateTime<Utc>>,
    /// Let in until then, for one new certificate. In the past: it didn't come in time.
    pub allowed_until: Option<DateTime<Utc>>,
    pub allowed_by: Option<String>,
}

pub async fn get(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Option<Reconnect>> {
    sqlx::query_as(
        "SELECT requested_at, last_try_at, address, certificate_ended_at, allowed_at, allowed_until, allowed_by
           FROM device_reconnects WHERE tenant_id = $1 AND device_id = $2",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await
}

/// Note a refused try. Returns whether it is the device's first.
pub async fn note_try(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    address: Option<&str>,
    certificate_ended_at: DateTime<Utc>,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "INSERT INTO device_reconnects (device_id, tenant_id, address, certificate_ended_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (device_id) DO UPDATE
            SET last_try_at = now(), address = EXCLUDED.address,
                certificate_ended_at = EXCLUDED.certificate_ended_at
         RETURNING xmax = 0",
    )
    .bind(device_id)
    .bind(tenant_id)
    .bind(address)
    .bind(certificate_ended_at)
    .fetch_one(conn)
    .await
}

/// Let a device that asked back in once, for `days`. `None`: it never asked.
pub async fn allow(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    by: &str,
    days: i32,
) -> sqlx::Result<Option<DateTime<Utc>>> {
    sqlx::query_scalar(
        "UPDATE device_reconnects
            SET allowed_at = now(), allowed_until = now() + make_interval(days => $4), allowed_by = $3
          WHERE tenant_id = $1 AND device_id = $2 RETURNING allowed_until",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(by)
    .bind(days)
    .fetch_optional(conn)
    .await
}

/// Take an unused permission back. False: there is none.
pub async fn withdraw(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE device_reconnects SET allowed_at = NULL, allowed_until = NULL, allowed_by = NULL
          WHERE tenant_id = $1 AND device_id = $2 AND allowed_until > now()",
    )
    .bind(tenant_id)
    .bind(device_id)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() > 0)
}

/// Use a device's permission up: who gave it, or `None` when it has none that is still good. Two
/// tries at the same time can't both use it.
pub async fn take(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "DELETE FROM device_reconnects
          WHERE tenant_id = $1 AND device_id = $2 AND allowed_until > now() RETURNING allowed_by",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(conn)
    .await
}
