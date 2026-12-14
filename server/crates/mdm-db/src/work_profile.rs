// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Work profile notices (docs/design/android-work-profile-follow-ups.md, parts 1 and 3): the notice
//! keys a work profile hands to its personal side, work apps turned off, and profiles the person
//! removed. A notice key can only send these notices for its own device.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// Notice keys kept per device: the newest and the one before it, so a key handed over while the
/// personal side still held the older one keeps working until the next hand-over.
pub const KEYS_KEPT: i64 = 2;

/// A device a notice key belongs to.
#[derive(Debug, Clone)]
pub struct KeyOwner {
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub kid: i32,
    pub status: String,
    pub management_mode: Option<String>,
}

/// Store a new notice key (its hash) for a device and revoke all but the newest `KEYS_KEPT`.
/// Returns the new key's `kid`.
pub async fn add_key(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    key_hash: &str,
) -> sqlx::Result<i32> {
    let kid: i32 = sqlx::query_scalar(
        "INSERT INTO work_profile_notice_keys (tenant_id, device_id, kid, key_hash)
         SELECT $1, $2, coalesce(max(kid), 0) + 1, $3
           FROM work_profile_notice_keys WHERE device_id = $2
         RETURNING kid",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(key_hash)
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE work_profile_notice_keys SET revoked_at = now()
          WHERE device_id = $1 AND revoked_at IS NULL AND kid <= $2 - $3",
    )
    .bind(device_id)
    .bind(kid)
    .bind(KEYS_KEPT as i32)
    .execute(conn)
    .await?;
    Ok(kid)
}

/// The device a live notice key belongs to, by every hashing scheme of the key.
pub async fn find_key(pool: &PgPool, hashes: &[String]) -> sqlx::Result<Option<KeyOwner>> {
    let row: Option<(Uuid, Uuid, i32, String, Option<String>)> = sqlx::query_as(
        "SELECT k.tenant_id, k.device_id, k.kid, d.status, d.management_mode
           FROM work_profile_notice_keys k JOIN devices d ON d.id = k.device_id
          WHERE k.key_hash = ANY($1) AND k.revoked_at IS NULL",
    )
    .bind(hashes)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(tenant_id, device_id, kid, status, management_mode)| KeyOwner {
            tenant_id,
            device_id,
            kid,
            status,
            management_mode,
        },
    ))
}

/// Revoke every notice key of a device (it was retired).
pub async fn revoke_keys(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE work_profile_notice_keys SET revoked_at = now()
          WHERE device_id = $1 AND revoked_at IS NULL",
    )
    .bind(device_id)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Work apps turned off at `at` (kept if already set: the first notice counts).
pub async fn set_work_off(
    conn: &mut PgConnection,
    device_id: Uuid,
    at: DateTime<Utc>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE devices SET work_off_since = $2
          WHERE id = $1 AND work_off_since IS NULL AND status <> 'retired'",
    )
    .bind(device_id)
    .bind(at)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Work apps on again, by a notice or by a sync of the work side. Also ends "likely removed".
/// Returns how long work was off, when it was.
pub async fn clear_work_off(
    conn: &mut PgConnection,
    device_id: Uuid,
) -> sqlx::Result<Option<DateTime<Utc>>> {
    sqlx::query_scalar(
        "UPDATE devices d SET work_off_since = NULL, work_profile_likely_removed_at = NULL
           FROM (SELECT id, work_off_since FROM devices WHERE id = $1 FOR UPDATE) old
          WHERE d.id = old.id
            AND (old.work_off_since IS NOT NULL OR d.work_profile_likely_removed_at IS NOT NULL)
          RETURNING old.work_off_since",
    )
    .bind(device_id)
    .fetch_optional(conn)
    .await
    .map(Option::flatten)
}

/// The profile was removed (told by the personal side): remembered so a later sync of the work
/// side can be audited as disputed.
pub async fn mark_removed(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE devices SET work_profile_removed_at = now(), work_off_since = NULL WHERE id = $1",
    )
    .bind(device_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// A retired device whose profile a notice called removed showed up again: marked disputed the
/// first time. Returns its tenant that first time only, for the audit entry.
pub async fn dispute_removal(pool: &PgPool, device_id: Uuid) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "UPDATE devices SET work_profile_removal_disputed_at = now()
          WHERE id = $1 AND status = 'retired'
            AND work_profile_removed_at IS NOT NULL
            AND work_profile_removal_disputed_at IS NULL
          RETURNING tenant_id",
    )
    .bind(device_id)
    .fetch_optional(pool)
    .await
}

/// Personal phones (BYOD) not heard from since `silent_since` and not yet marked: marked
/// "likely removed". Time with work apps turned off doesn't count: a phone whose work apps are
/// off is left alone (part 1). Returns the marked devices.
pub async fn mark_likely_removed(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    silent_since: DateTime<Utc>,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "UPDATE devices SET work_profile_likely_removed_at = now()
          WHERE tenant_id = $1 AND status <> 'retired'
            AND management_mode = 'byod_work_profile'
            AND work_profile_likely_removed_at IS NULL AND work_off_since IS NULL
            AND coalesce(last_seen, enrolled_at) < $2
          RETURNING id",
    )
    .bind(tenant_id)
    .bind(silent_since)
    .fetch_all(conn)
    .await
}

/// Personal phones marked "likely removed" before `since`: due to be unenrolled.
pub async fn likely_removed_before(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    since: DateTime<Utc>,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM devices
          WHERE tenant_id = $1 AND status <> 'retired'
            AND management_mode = 'byod_work_profile'
            AND work_profile_likely_removed_at < $2",
    )
    .bind(tenant_id)
    .bind(since)
    .fetch_all(conn)
    .await
}
