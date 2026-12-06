// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Pass-through downloads (PLAN.md, "Pass-through downloads (proxy instead of storing)"): blobs
//! that live upstream instead of in the content store (`content_blobs.location = 'upstream'`),
//! whether pass-through is on (the setting, or switched on by itself while free space is low,
//! with hysteresis), and the items an admin or the server wants stored again.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// Where an upstream blob is fetched again.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Upstream {
    pub sha256: String,
    pub size: i64,
    pub media_type: String,
    pub filename: Option<String>,
    pub upstream_kind: Option<String>,
    pub upstream_url: Option<String>,
    pub upstream_feed_id: Option<Uuid>,
    pub upstream_status: Option<String>,
    pub upstream_error: Option<String>,
    pub upstream_checked_at: Option<DateTime<Utc>>,
    pub store_requested: bool,
    pub created_at: DateTime<Utc>,
}

const COLS: &str = "sha256, size, media_type, filename, upstream_kind, upstream_url,
    upstream_feed_id, upstream_status, upstream_error, upstream_checked_at, store_requested,
    created_at";

/// Register a blob that staging checked but didn't keep (idempotent; a blob already stored stays
/// stored).
#[allow(clippy::too_many_arguments)]
pub async fn register_upstream(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    sha256: &str,
    size: i64,
    media_type: &str,
    filename: Option<&str>,
    kind: &str,
    url: &str,
    feed_id: Option<Uuid>,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO content_blobs (tenant_id, sha256, size, media_type, filename, created_by,
                                    location, upstream_kind, upstream_url, upstream_feed_id)
         VALUES ($1, $2, $3, $4, $5, $6, 'upstream', $7, $8, $9)
         ON CONFLICT (tenant_id, sha256) DO UPDATE SET
            upstream_kind = EXCLUDED.upstream_kind, upstream_url = EXCLUDED.upstream_url,
            upstream_feed_id = EXCLUDED.upstream_feed_id",
    )
    .bind(tenant_id)
    .bind(sha256)
    .bind(size)
    .bind(media_type)
    .bind(filename)
    .bind(actor)
    .bind(kind)
    .bind(url)
    .bind(feed_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// The upstream record of a blob in any tenant's store that lives upstream.
pub async fn upstream(
    pool: &PgPool,
    tenant_id: Uuid,
    sha256: &str,
) -> sqlx::Result<Option<Upstream>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM content_blobs
          WHERE tenant_id = $1 AND sha256 = $2 AND location = 'upstream'"
    ))
    .bind(tenant_id)
    .bind(sha256)
    .fetch_optional(pool)
    .await
}

/// The same for a blob named only by hash (WSUS file links): the first tenant holding it upstream.
pub async fn upstream_any(pool: &PgPool, sha256: &str) -> sqlx::Result<Option<(Uuid, Upstream)>> {
    #[derive(FromRow)]
    struct Row {
        tenant_id: Uuid,
        #[sqlx(flatten)]
        u: Upstream,
    }
    let r: Option<Row> = sqlx::query_as(&format!(
        "SELECT tenant_id, {COLS} FROM content_blobs
          WHERE sha256 = $1 AND location = 'upstream' ORDER BY created_at LIMIT 1"
    ))
    .bind(sha256)
    .fetch_optional(pool)
    .await?;
    Ok(r.map(|r| (r.tenant_id, r.u)))
}

/// Record how fetching from upstream went: `None` = fine, `changed`, `failed`.
pub async fn set_status(
    pool: &PgPool,
    tenant_id: Uuid,
    sha256: &str,
    status: Option<&str>,
    error: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE content_blobs SET upstream_status = $3, upstream_error = $4, upstream_checked_at = now()
          WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(tenant_id)
    .bind(sha256)
    .bind(status)
    .bind(error.map(|e| e.chars().take(500).collect::<String>()))
    .execute(pool)
    .await?;
    Ok(())
}

/// The blob is in the content store again.
pub async fn mark_stored(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    sha256: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE content_blobs SET location = 'stored', store_requested = false,
                upstream_status = NULL, upstream_error = NULL, upstream_checked_at = now()
          WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(tenant_id)
    .bind(sha256)
    .execute(conn)
    .await?;
    Ok(())
}

/// An admin asks to keep a copy of an upstream blob (Store). `false`: not an upstream blob.
pub async fn request_store(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    sha256: &str,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE content_blobs SET store_requested = true
          WHERE tenant_id = $1 AND sha256 = $2 AND location = 'upstream'",
    )
    .bind(tenant_id)
    .bind(sha256)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Upstream blobs to store: those an admin asked for, and (`all`: pass-through is off again)
/// every other one, items in use by an approved app version or driver first.
pub async fn to_store(
    pool: &PgPool,
    tenant_id: Uuid,
    all: bool,
    limit: i64,
) -> sqlx::Result<Vec<Upstream>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM content_blobs b
          WHERE b.tenant_id = $1 AND b.location = 'upstream' AND (b.store_requested OR $2)
          ORDER BY b.store_requested DESC,
                   EXISTS (SELECT 1 FROM app_upstream_versions v WHERE v.tenant_id = b.tenant_id
                              AND v.sha256 = b.sha256 AND v.status = 'approved') DESC,
                   b.created_at
          LIMIT $3"
    ))
    .bind(tenant_id)
    .bind(all)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Upstream blobs for the console: counts and the ones whose upstream changed or failed.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub upstream: i64,
    pub upstream_bytes: i64,
    pub problems: Vec<Upstream>,
}

pub async fn summary(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Summary> {
    let (upstream, upstream_bytes): (i64, i64) = sqlx::query_as(
        "SELECT count(*), COALESCE(sum(size), 0)::bigint FROM content_blobs
          WHERE tenant_id = $1 AND location = 'upstream'",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await?;
    let problems = sqlx::query_as(&format!(
        "SELECT {COLS} FROM content_blobs
          WHERE tenant_id = $1 AND location = 'upstream' AND upstream_status IS NOT NULL
          ORDER BY upstream_checked_at DESC NULLS LAST LIMIT 200"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(Summary {
        upstream,
        upstream_bytes,
        problems,
    })
}

/// Whether pass-through switched itself on for lack of space.
#[derive(Debug, Clone, Default, Serialize, FromRow)]
pub struct State {
    pub auto_on: bool,
    pub free_gb: Option<f64>,
    pub changed_at: Option<DateTime<Utc>>,
}

pub async fn state(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<State> {
    Ok(sqlx::query_as(
        "SELECT auto_on, free_gb, changed_at FROM content_pass_through_state WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or_default())
}

/// Store the automatic state; returns whether `auto_on` changed (then it is audited by the caller
/// in the same transaction).
pub async fn set_state(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    auto_on: bool,
    free_gb: Option<f64>,
) -> sqlx::Result<bool> {
    let before: Option<bool> = sqlx::query_scalar(
        "SELECT auto_on FROM content_pass_through_state WHERE tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant_id)
    .fetch_optional(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO content_pass_through_state (tenant_id, auto_on, free_gb, changed_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (tenant_id) DO UPDATE SET
            free_gb = EXCLUDED.free_gb,
            changed_at = CASE WHEN content_pass_through_state.auto_on = EXCLUDED.auto_on
                              THEN content_pass_through_state.changed_at ELSE now() END,
            auto_on = EXCLUDED.auto_on",
    )
    .bind(tenant_id)
    .bind(auto_on)
    .bind(free_gb)
    .execute(conn)
    .await?;
    Ok(before.unwrap_or(false) != auto_on)
}

/// Whether low space keeps pass-through on: on below `below_gb` free, off again only above
/// `below_gb` + 10 %, so it doesn't flap. `below_gb` 0 = never; free space unknown = as before.
pub fn auto_on(below_gb: i64, free_gb: Option<f64>, was_on: bool) -> bool {
    let Some(free) = free_gb else {
        return was_on && below_gb > 0;
    };
    if below_gb <= 0 {
        return false;
    }
    let below = below_gb as f64;
    if was_on {
        free < below * 1.1
    } else {
        free < below
    }
}

/// Pass-through is in effect when the setting is on or low space switched it on.
pub fn active(setting: &str, auto_on: bool) -> bool {
    setting == "on" || auto_on
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_space_switches_on_and_off_with_hysteresis() {
        // Above the threshold: off.
        assert!(!auto_on(50, Some(80.0), false));
        // Below: on.
        assert!(auto_on(50, Some(49.0), false));
        // Back above the threshold but within 10 %: stays on.
        assert!(auto_on(50, Some(54.0), true));
        // Above threshold + 10 %: off.
        assert!(!auto_on(50, Some(55.5), true));
        // Off and between: stays off.
        assert!(!auto_on(50, Some(52.0), false));
        // 0 = never.
        assert!(!auto_on(0, Some(1.0), false));
        assert!(!auto_on(0, Some(1.0), true));
        // Free space unknown: keep what it was.
        assert!(auto_on(50, None, true));
        assert!(!auto_on(50, None, false));
        assert!(active("on", false) && active("off", true) && !active("off", false));
    }
}
