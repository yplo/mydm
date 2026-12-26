// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! User settings sync storage (docs/design/user-settings-sync.md, "Policy, server, API and RBAC";
//! contract docs/contracts/v1.md §36): which OS accounts are linked to which device user, each
//! person's vault header, their encrypted items with a change counter, link codes and limits.
//!
//! Nothing here can open an item: the server stores ciphertext and counts its size. Usage is kept
//! in the vault row in the same transaction as every change.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// An OS account on a device and the device user it syncs as.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Link {
    pub device_id: Uuid,
    pub os_account: String,
    pub end_user_id: Uuid,
    pub username: String,
    pub linked_by: String,
    pub linked_at: DateTime<Utc>,
    pub last_sync_at: Option<DateTime<Utc>>,
}

const LINK_COLS: &str = "l.device_id, l.os_account, l.end_user_id, u.username, l.linked_by, l.linked_at, l.last_sync_at";

/// The link of an OS account on a device. An account that user sign-in made on this device is
/// linked to its person the first time it asks (`linked_by` = `signin`).
pub async fn link_for(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    os_account: &str,
) -> sqlx::Result<Option<Link>> {
    let q = format!(
        "SELECT {LINK_COLS} FROM user_sync_links l JOIN end_users u ON u.id = l.end_user_id
          WHERE l.tenant_id = $1 AND l.device_id = $2 AND lower(l.os_account) = lower($3)"
    );
    if let Some(l) = sqlx::query_as::<_, Link>(&q)
        .bind(tenant_id)
        .bind(device_id)
        .bind(os_account)
        .fetch_optional(&mut *conn)
        .await?
    {
        return Ok(Some(l));
    }
    let made: Option<Uuid> = sqlx::query_scalar(
        "SELECT end_user_id FROM device_user_accounts
          WHERE tenant_id = $1 AND device_id = $2 AND lower(account_name) = lower($3)",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(os_account)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(user) = made else { return Ok(None) };
    upsert_link(conn, tenant_id, device_id, os_account, user, "signin").await?;
    sqlx::query_as::<_, Link>(&q)
        .bind(tenant_id)
        .bind(device_id)
        .bind(os_account)
        .fetch_optional(&mut *conn)
        .await
}

pub async fn upsert_link(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    os_account: &str,
    end_user_id: Uuid,
    linked_by: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "DELETE FROM user_sync_links WHERE device_id = $1 AND lower(os_account) = lower($2)",
    )
    .bind(device_id)
    .bind(os_account)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO user_sync_links (tenant_id, device_id, os_account, end_user_id, linked_by)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(os_account)
    .bind(end_user_id)
    .bind(linked_by)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Removes a link; returns the device user it was for.
pub async fn delete_link(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    os_account: &str,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "DELETE FROM user_sync_links
          WHERE tenant_id = $1 AND device_id = $2 AND lower(os_account) = lower($3)
      RETURNING end_user_id",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(os_account)
    .fetch_optional(conn)
    .await
}

pub async fn touch_link(
    ex: impl sqlx::PgExecutor<'_>,
    device_id: Uuid,
    os_account: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE user_sync_links SET last_sync_at = now()
          WHERE device_id = $1 AND lower(os_account) = lower($2)",
    )
    .bind(device_id)
    .bind(os_account)
    .execute(ex)
    .await?;
    Ok(())
}

pub async fn links_for_device(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Vec<Link>> {
    sqlx::query_as(&format!(
        "SELECT {LINK_COLS} FROM user_sync_links l JOIN end_users u ON u.id = l.end_user_id
          WHERE l.tenant_id = $1 AND l.device_id = $2 ORDER BY l.linked_at"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .fetch_all(pool)
    .await
}

pub async fn links_for_user(
    pool: &PgPool,
    tenant_id: Uuid,
    end_user_id: Uuid,
) -> sqlx::Result<Vec<Link>> {
    sqlx::query_as(&format!(
        "SELECT {LINK_COLS} FROM user_sync_links l JOIN end_users u ON u.id = l.end_user_id
          WHERE l.tenant_id = $1 AND l.end_user_id = $2 ORDER BY l.linked_at"
    ))
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_all(pool)
    .await
}

/// Devices with an account linked to the person (for MQTT nudges after a change).
pub async fn devices_of_user(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT DISTINCT device_id FROM user_sync_links WHERE tenant_id = $1 AND end_user_id = $2",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_all(conn)
    .await
}

/// A person's vault row.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Vault {
    pub end_user_id: Uuid,
    pub header: Option<Value>,
    pub header_version: i64,
    pub bytes: i64,
    pub items: i32,
    pub seq: i64,
    pub complete_since: i64,
    pub updated_at: DateTime<Utc>,
}

const VAULT_COLS: &str =
    "end_user_id, header, header_version, bytes, items, seq, complete_since, updated_at";

pub async fn vault(
    pool: &PgPool,
    tenant_id: Uuid,
    end_user_id: Uuid,
) -> sqlx::Result<Option<Vault>> {
    sqlx::query_as(&format!(
        "SELECT {VAULT_COLS} FROM user_sync_vaults WHERE tenant_id = $1 AND end_user_id = $2"
    ))
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_optional(pool)
    .await
}

/// The vault row, made empty if missing, locked for the rest of the transaction (every change of
/// a person's sync data goes through this lock, so usage and the counter stay exact).
pub async fn vault_for_update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
) -> sqlx::Result<Vault> {
    sqlx::query(
        "INSERT INTO user_sync_vaults (tenant_id, end_user_id) VALUES ($1, $2)
         ON CONFLICT (end_user_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "SELECT {VAULT_COLS} FROM user_sync_vaults WHERE tenant_id = $1 AND end_user_id = $2 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_one(conn)
    .await
}

/// Size the header counts for.
pub fn header_bytes(header: &Value) -> i64 {
    serde_json::to_vec(header)
        .map(|v| v.len() as i64)
        .unwrap_or(0)
}

/// Stores a new header (the caller checked the version); returns the new header version.
pub async fn put_header(conn: &mut PgConnection, v: &Vault, header: &Value) -> sqlx::Result<i64> {
    let old = v.header.as_ref().map(header_bytes).unwrap_or(0);
    sqlx::query_scalar(
        "UPDATE user_sync_vaults
            SET header = $2, header_version = header_version + 1, bytes = bytes + $3,
                updated_at = now()
          WHERE end_user_id = $1 RETURNING header_version",
    )
    .bind(v.end_user_id)
    .bind(header)
    .bind(header_bytes(header) - old)
    .fetch_one(conn)
    .await
}

/// Reset: header and every item gone; versions and the counter move on, so a device that still
/// holds the old vault is refused (`stale_vault`) and compares everything.
pub async fn reset(conn: &mut PgConnection, end_user_id: Uuid) -> sqlx::Result<i64> {
    let deleted = sqlx::query("DELETE FROM user_sync_items WHERE end_user_id = $1")
        .bind(end_user_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    sqlx::query(
        "UPDATE user_sync_vaults
            SET header = NULL, header_version = header_version + 1, bytes = 0, items = 0,
                seq = seq + 1, complete_since = seq + 1, updated_at = now()
          WHERE end_user_id = $1",
    )
    .bind(end_user_id)
    .execute(conn)
    .await?;
    Ok(deleted as i64)
}

/// One stored item.
#[derive(Debug, Clone, FromRow)]
pub struct Item {
    pub item_id: String,
    pub version: i64,
    pub ciphertext: Vec<u8>,
    pub size: i64,
    pub tombstone: bool,
    pub device_id: Option<Uuid>,
    pub seq: i64,
    pub updated_at: DateTime<Utc>,
}

const ITEM_COLS: &str = "item_id, version, ciphertext, size, tombstone, device_id, seq, updated_at";

/// Items changed after `since`, oldest change first.
pub async fn pull(
    pool: &PgPool,
    end_user_id: Uuid,
    since: i64,
    limit: i64,
) -> sqlx::Result<Vec<Item>> {
    sqlx::query_as(&format!(
        "SELECT {ITEM_COLS} FROM user_sync_items WHERE end_user_id = $1 AND seq > $2
          ORDER BY seq LIMIT $3"
    ))
    .bind(end_user_id)
    .bind(since)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Current rows of these items (inside the vault lock).
pub async fn items_by_id(
    conn: &mut PgConnection,
    end_user_id: Uuid,
    ids: &[String],
) -> sqlx::Result<Vec<Item>> {
    sqlx::query_as(&format!(
        "SELECT {ITEM_COLS} FROM user_sync_items WHERE end_user_id = $1 AND item_id = ANY($2)"
    ))
    .bind(end_user_id)
    .bind(ids)
    .fetch_all(conn)
    .await
}

/// Stores one change as `version` with the next counter value (inside the vault lock).
#[allow(clippy::too_many_arguments)]
pub async fn store_item(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
    item_id: &str,
    version: i64,
    ciphertext: &[u8],
    size: i64,
    tombstone: bool,
    device_id: Uuid,
    seq: i64,
) -> sqlx::Result<DateTime<Utc>> {
    sqlx::query_scalar(
        "INSERT INTO user_sync_items
                (tenant_id, end_user_id, item_id, version, ciphertext, size, tombstone, device_id, seq)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (end_user_id, item_id) DO UPDATE
            SET version = $4, ciphertext = $5, size = $6, tombstone = $7, device_id = $8,
                seq = $9, updated_at = now()
      RETURNING updated_at",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .bind(item_id)
    .bind(version)
    .bind(ciphertext)
    .bind(size)
    .bind(tombstone)
    .bind(device_id)
    .bind(seq)
    .fetch_one(conn)
    .await
}

/// Writes the new usage and counter after a batch.
pub async fn set_usage(
    conn: &mut PgConnection,
    end_user_id: Uuid,
    bytes: i64,
    items: i32,
    seq: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE user_sync_vaults SET bytes = $2, items = $3, seq = $4, updated_at = now()
          WHERE end_user_id = $1",
    )
    .bind(end_user_id)
    .bind(bytes)
    .bind(items)
    .bind(seq)
    .execute(conn)
    .await?;
    Ok(())
}

/// The person's storage limit in MB: their own value, else the largest of their linked devices'
/// groups, else the server value.
pub async fn limit_mb(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
    server_mb: i64,
) -> sqlx::Result<i64> {
    let own: Option<i32> = sqlx::query_scalar(
        "SELECT user_sync_max_mb FROM end_users WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_optional(&mut *conn)
    .await?
    .flatten();
    if let Some(mb) = own {
        return Ok(mb.into());
    }
    let group: Option<i32> = sqlx::query_scalar(
        "SELECT MAX(g.max_mb) FROM user_sync_group_limits g
           JOIN devices d ON d.device_group_id = g.device_group_id AND d.tenant_id = g.tenant_id
           JOIN user_sync_links l ON l.device_id = d.id
          WHERE g.tenant_id = $1 AND l.end_user_id = $2",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_one(&mut *conn)
    .await?;
    Ok(group.map(i64::from).unwrap_or(server_mb))
}

/// Total stored by everyone in the tenant.
pub async fn total_bytes(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT COALESCE(SUM(bytes), 0)::bigint FROM user_sync_vaults WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_one(conn)
    .await
}

pub async fn set_user_limit(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
    max_mb: Option<i32>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE end_users SET user_sync_max_mb = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .bind(max_mb)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct GroupLimit {
    pub device_group_id: Uuid,
    pub max_mb: i32,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

pub async fn group_limits(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<GroupLimit>> {
    sqlx::query_as(
        "SELECT device_group_id, max_mb, updated_by, updated_at FROM user_sync_group_limits
          WHERE tenant_id = $1 ORDER BY device_group_id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn set_group_limit(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    max_mb: Option<i32>,
    actor: &str,
) -> sqlx::Result<()> {
    match max_mb {
        Some(mb) => {
            sqlx::query(
                "INSERT INTO user_sync_group_limits (tenant_id, device_group_id, max_mb, updated_by)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (tenant_id, device_group_id) DO UPDATE
                    SET max_mb = $3, updated_by = $4, updated_at = now()",
            )
            .bind(tenant_id)
            .bind(group_id)
            .bind(mb)
            .bind(actor)
            .execute(conn)
            .await?;
        }
        None => {
            sqlx::query(
                "DELETE FROM user_sync_group_limits WHERE tenant_id = $1 AND device_group_id = $2",
            )
            .bind(tenant_id)
            .bind(group_id)
            .execute(conn)
            .await?;
        }
    }
    Ok(())
}

/// Adds to today's counts for a person.
pub async fn count_day(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
    pushed: i32,
    pulled: i32,
    conflicts: i32,
    refused: i32,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO user_sync_daily (tenant_id, end_user_id, day, pushed, pulled, conflicts, refused)
         VALUES ($1, $2, current_date, $3, $4, $5, $6)
         ON CONFLICT (end_user_id, day) DO UPDATE
            SET pushed = user_sync_daily.pushed + $3, pulled = user_sync_daily.pulled + $4,
                conflicts = user_sync_daily.conflicts + $5, refused = user_sync_daily.refused + $6",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .bind(pushed)
    .bind(pulled)
    .bind(conflicts)
    .bind(refused)
    .execute(conn)
    .await?;
    Ok(())
}

/// Stores a link code (hashed); the caller made it and shows it once.
pub async fn create_link_code(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
    code_hash: &str,
    expires_at: DateTime<Utc>,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO user_sync_link_codes (code_hash, tenant_id, end_user_id, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(code_hash)
    .bind(tenant_id)
    .bind(end_user_id)
    .bind(actor)
    .bind(expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Uses a link code: the device user it was for, once, before it expires.
pub async fn use_link_code(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    code_hashes: &[String],
    device_id: Uuid,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "UPDATE user_sync_link_codes SET used_at = now(), used_by_device = $3
          WHERE tenant_id = $1 AND code_hash = ANY($2) AND used_at IS NULL AND expires_at > now()
      RETURNING end_user_id",
    )
    .bind(tenant_id)
    .bind(code_hashes)
    .bind(device_id)
    .fetch_optional(conn)
    .await
}

/// Deletes tombstones older than `days` and moves `complete_since` past them, so devices that
/// last pulled before compare everything. Returns how many were deleted.
pub async fn purge_tombstones(pool: &PgPool, tenant_id: Uuid, days: i64) -> sqlx::Result<u64> {
    let mut tx = pool.begin().await?;
    let rows: Vec<(Uuid, i64, i64, i64)> = sqlx::query_as(
        "WITH gone AS (
            DELETE FROM user_sync_items
             WHERE tombstone AND tenant_id = $2 AND updated_at < now() - make_interval(days => $1::int)
         RETURNING end_user_id, seq, size)
         SELECT end_user_id, MAX(seq)::bigint, COALESCE(SUM(size), 0)::bigint, COUNT(*)::bigint
           FROM gone GROUP BY end_user_id",
    )
    .bind(days)
    .bind(tenant_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut n = 0u64;
    for (user, max_seq, size, count) in rows {
        sqlx::query(
            "UPDATE user_sync_vaults
                SET complete_since = GREATEST(complete_since, $2), bytes = GREATEST(bytes - $3, 0),
                    items = GREATEST(items - $4::int, 0)
              WHERE end_user_id = $1",
        )
        .bind(user)
        .bind(max_seq)
        .bind(size)
        .bind(count)
        .execute(&mut *tx)
        .await?;
        n += count as u64;
    }
    tx.commit().await?;
    Ok(n)
}

/// One row of the console's overview.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Summary {
    pub end_user_id: Uuid,
    pub username: String,
    pub display_name: String,
    pub has_vault: bool,
    pub header_version: i64,
    pub bytes: i64,
    pub items: i32,
    pub devices: i64,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub user_sync_max_mb: Option<i32>,
}

pub async fn summaries(
    pool: &PgPool,
    tenant_id: Uuid,
    end_user_id: Option<Uuid>,
) -> sqlx::Result<Vec<Summary>> {
    sqlx::query_as(
        "SELECT u.id AS end_user_id, u.username, u.display_name,
                (v.header IS NOT NULL) AS has_vault,
                COALESCE(v.header_version, 0) AS header_version,
                COALESCE(v.bytes, 0) AS bytes, COALESCE(v.items, 0) AS items,
                (SELECT COUNT(DISTINCT device_id) FROM user_sync_links l WHERE l.end_user_id = u.id) AS devices,
                (SELECT MAX(last_sync_at) FROM user_sync_links l WHERE l.end_user_id = u.id) AS last_sync_at,
                u.user_sync_max_mb
           FROM end_users u LEFT JOIN user_sync_vaults v ON v.end_user_id = u.id
          WHERE u.tenant_id = $1 AND ($2::uuid IS NULL OR u.id = $2)
            AND ($2::uuid IS NOT NULL OR v.end_user_id IS NOT NULL
                 OR EXISTS (SELECT 1 FROM user_sync_links l WHERE l.end_user_id = u.id))
          ORDER BY lower(u.username)",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_all(pool)
    .await
}

// ---- App definitions uploaded by admins ----

/// The current row of an uploaded app definition.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct UploadedApp {
    pub app_id: String,
    pub version: i32,
    pub definition: Option<Value>,
    pub removed: bool,
    pub actor: String,
    pub created_at: DateTime<Utc>,
}

/// The newest row of every uploaded app (removed ones included, so a removal stays visible).
pub async fn uploaded_apps(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<UploadedApp>> {
    sqlx::query_as(
        "SELECT DISTINCT ON (app_id) app_id, version, definition, removed, actor, created_at
           FROM user_sync_apps WHERE tenant_id = $1
          ORDER BY app_id, id DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Highest version ever uploaded for an app (0 when none), locked against a concurrent upload.
pub async fn highest_app_version(
    c: &mut PgConnection,
    tenant_id: Uuid,
    app_id: &str,
) -> sqlx::Result<i32> {
    // An advisory lock per tenant and app keeps two uploads from taking the same version.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1 || '/' || $2))")
        .bind(tenant_id.to_string())
        .bind(app_id)
        .execute(&mut *c)
        .await?;
    let v: Option<i32> = sqlx::query_scalar(
        "SELECT max(version) FROM user_sync_apps WHERE tenant_id = $1 AND app_id = $2",
    )
    .bind(tenant_id)
    .bind(app_id)
    .fetch_one(&mut *c)
    .await?;
    Ok(v.unwrap_or(0))
}

/// Store an uploaded definition, or (`definition` None) a removal at `version`.
pub async fn insert_app(
    c: &mut PgConnection,
    tenant_id: Uuid,
    app_id: &str,
    version: i32,
    definition: Option<&Value>,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO user_sync_apps (tenant_id, app_id, version, definition, removed, actor)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(tenant_id)
    .bind(app_id)
    .bind(version)
    .bind(definition)
    .bind(definition.is_none())
    .bind(actor)
    .execute(&mut *c)
    .await?;
    Ok(())
}
