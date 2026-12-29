// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Installed apps linked to feed packages, and the package searches staging runs for them
//! (PLAN.md, "Installed apps linked to feed packages").

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// At most this many searches wait for staging at once per tenant.
pub const MAX_PENDING_LOOKUPS: i64 = 20;

#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Link {
    pub platform: String,
    pub app_key: String,
    pub source_id: Uuid,
    pub name: String,
    pub publisher: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

const LINK_COLS: &str = "platform, app_key, source_id, name, publisher, created_by, created_at";

pub async fn links(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Link>> {
    sqlx::query_as(&format!(
        "SELECT {LINK_COLS} FROM app_inventory_links WHERE tenant_id = $1"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn links_for_source(
    pool: &PgPool,
    tenant_id: Uuid,
    source_id: Uuid,
) -> sqlx::Result<Vec<Link>> {
    sqlx::query_as(&format!(
        "SELECT {LINK_COLS} FROM app_inventory_links WHERE tenant_id = $1 AND source_id = $2 ORDER BY platform, app_key"
    ))
    .bind(tenant_id)
    .bind(source_id)
    .fetch_all(pool)
    .await
}

pub async fn link(conn: &mut PgConnection, tenant_id: Uuid, l: &Link) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO app_inventory_links (tenant_id, platform, app_key, source_id, name, publisher, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(tenant_id)
    .bind(&l.platform)
    .bind(&l.app_key)
    .bind(l.source_id)
    .bind(&l.name)
    .bind(&l.publisher)
    .bind(&l.created_by)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn unlink(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    platform: &str,
    app_key: &str,
) -> sqlx::Result<Option<Link>> {
    sqlx::query_as(&format!(
        "DELETE FROM app_inventory_links WHERE tenant_id = $1 AND platform = $2 AND app_key = $3 RETURNING {LINK_COLS}"
    ))
    .bind(tenant_id)
    .bind(platform)
    .bind(app_key)
    .fetch_optional(conn)
    .await
}

/// The installed name and publisher of an app, as the inventory reports it on live devices.
pub async fn installed_identity(
    pool: &PgPool,
    tenant_id: Uuid,
    platform: &str,
    app_key: &str,
) -> sqlx::Result<Option<(String, Option<String>)>> {
    sqlx::query_as(
        "SELECT max(a.name), max(a.publisher) FROM device_apps a JOIN devices d ON d.id = a.device_id
          WHERE d.tenant_id = $1 AND d.platform = $2 AND a.app_key = $3 AND d.status <> 'retired'
         HAVING count(*) > 0",
    )
    .bind(tenant_id)
    .bind(platform)
    .bind(app_key)
    .fetch_optional(pool)
    .await
}

/// A Windows app as PCs report it, found by its catalog name: the reported name (exactly the
/// name, or the name followed by a version or edition) and its publisher, from the most PCs.
pub async fn windows_identity_by_name(
    pool: &PgPool,
    tenant_id: Uuid,
    name: &str,
) -> sqlx::Result<Option<(String, String)>> {
    sqlx::query_as(
        "SELECT a.name, max(a.publisher) FROM device_apps a JOIN devices d ON d.id = a.device_id
          WHERE d.tenant_id = $1 AND d.platform = 'windows' AND d.status <> 'retired'
            AND coalesce(a.publisher, '') <> ''
            AND (lower(a.name) = lower($2) OR lower(a.name) LIKE lower($2) || ' %')
          GROUP BY a.name ORDER BY count(*) DESC, a.name LIMIT 1",
    )
    .bind(tenant_id)
    .bind(name)
    .fetch_optional(pool)
    .await
}

// ---------- package searches ----------

#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Lookup {
    pub id: Uuid,
    pub query: String,
    pub publisher: Option<String>,
    pub platform: Option<String>,
    pub app_key: Option<String>,
    /// Only this feed (the package browser); `None` = every enabled feed, ranked.
    pub feed_id: Option<Uuid>,
    /// Not a search: what each version of this tracked app changed (`results.releases`).
    pub source_id: Option<Uuid>,
    /// Results to skip (paging in the browser).
    pub skip: i32,
    /// Only the feeds whose list the server doesn't hold.
    pub live_only: bool,
    pub status: String,
    /// `packages`, `feed_errors` and `feeds` (where each feed is); filled as feeds answer, so also
    /// while the search is still `pending`.
    pub results: Option<Value>,
    pub error: Option<String>,
    pub requested_by: String,
    pub requested_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

const LOOKUP_COLS: &str = "id, query, publisher, platform, app_key, feed_id, source_id, skip, live_only, status, results, error, requested_by, requested_at, finished_at";

pub struct NewLookup<'a> {
    pub query: &'a str,
    pub publisher: Option<&'a str>,
    pub platform: Option<&'a str>,
    pub app_key: Option<&'a str>,
    pub feed_id: Option<Uuid>,
    pub source_id: Option<Uuid>,
    pub skip: i32,
    pub live_only: bool,
}

/// Queue a search and wake staging (`NOTIFY mdm_feed_lookup`, sent at commit). `None` when the
/// tenant already has [`MAX_PENDING_LOOKUPS`] waiting.
pub async fn request_lookup(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    l: &NewLookup<'_>,
    actor: &str,
) -> sqlx::Result<Option<Lookup>> {
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM feed_lookups WHERE tenant_id = $1 AND status = 'pending'",
    )
    .bind(tenant_id)
    .fetch_one(&mut *conn)
    .await?;
    if pending >= MAX_PENDING_LOOKUPS {
        return Ok(None);
    }
    let row: Lookup = sqlx::query_as(&format!(
        "INSERT INTO feed_lookups (id, tenant_id, query, publisher, platform, app_key, requested_by, feed_id, skip, live_only, source_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING {LOOKUP_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(l.query)
    .bind(l.publisher)
    .bind(l.platform)
    .bind(l.app_key)
    .bind(actor)
    .bind(l.feed_id)
    .bind(l.skip)
    .bind(l.live_only)
    .bind(l.source_id)
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query("SELECT pg_notify('mdm_feed_lookup', $1)")
        .bind(tenant_id.to_string())
        .execute(&mut *conn)
        .await?;
    Ok(Some(row))
}

/// The newest question about the release notes of a tracked app that waits or was answered since
/// `since`; answers are kept for a day ([`prune_lookups`]).
pub async fn release_lookup(
    pool: &PgPool,
    tenant_id: Uuid,
    source_id: Uuid,
    since: DateTime<Utc>,
) -> sqlx::Result<Option<Lookup>> {
    sqlx::query_as(&format!(
        "SELECT {LOOKUP_COLS} FROM feed_lookups
          WHERE tenant_id = $1 AND source_id = $2
            AND (status = 'pending' OR (status = 'done' AND finished_at > $3))
          ORDER BY requested_at DESC LIMIT 1"
    ))
    .bind(tenant_id)
    .bind(source_id)
    .bind(since)
    .fetch_optional(pool)
    .await
}

pub async fn lookup(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Lookup>> {
    sqlx::query_as(&format!(
        "SELECT {LOOKUP_COLS} FROM feed_lookups WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Claim the oldest pending search (staging). No row lock is held while the feeds are asked, so
/// their progress can be stored; a search whose staging stopped is claimed again after 3 minutes.
pub async fn claim_lookup(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<Lookup>> {
    sqlx::query_as(&format!(
        "UPDATE feed_lookups SET started_at = now() WHERE id = (
            SELECT id FROM feed_lookups WHERE tenant_id = $1 AND status = 'pending'
               AND (started_at IS NULL OR started_at < now() - interval '3 minutes')
             ORDER BY requested_at LIMIT 1 FOR UPDATE SKIP LOCKED)
         RETURNING {LOOKUP_COLS}"
    ))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

/// What a running search found so far. `false` when it was cancelled meanwhile. Each write renews
/// the claim.
pub async fn set_lookup_results(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
    results: &Value,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE feed_lookups SET results = $3, started_at = now()
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(results)
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}

pub async fn finish_lookup(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
    results: Option<&Value>,
    error: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE feed_lookups SET status = CASE WHEN $4::text IS NULL THEN 'done' ELSE 'failed' END,
                results = $3, error = $4, finished_at = now()
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(results)
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

/// Forget a search nobody waits for any more (the admin typed something else). Only the one who
/// asked for it can; `false` when it had finished or isn't theirs.
pub async fn cancel_lookup(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    actor: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "DELETE FROM feed_lookups
          WHERE tenant_id = $1 AND id = $2 AND requested_by = $3 AND status = 'pending'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(actor)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Drop finished searches older than a day.
pub async fn prune_lookups(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM feed_lookups WHERE tenant_id = $1 AND status <> 'pending' AND finished_at < now() - interval '1 day'",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?
    .rows_affected())
}

// ---------- blocklist ----------

#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Block {
    pub id: Uuid,
    pub pattern: String,
    pub feed_id: Option<Uuid>,
    pub reason: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

pub async fn blocklist(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Block>> {
    sqlx::query_as(
        "SELECT id, pattern, feed_id, reason, created_by, created_at FROM package_blocklist
          WHERE tenant_id = $1 ORDER BY lower(pattern)",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn add_block(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    pattern: &str,
    feed_id: Option<Uuid>,
    reason: Option<&str>,
    actor: &str,
) -> sqlx::Result<Block> {
    sqlx::query_as(
        "INSERT INTO package_blocklist (id, tenant_id, pattern, feed_id, reason, created_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, pattern, feed_id, reason, created_by, created_at",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(pattern)
    .bind(feed_id)
    .bind(reason)
    .bind(actor)
    .fetch_one(conn)
    .await
}

pub async fn remove_block(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Block>> {
    sqlx::query_as(
        "DELETE FROM package_blocklist WHERE tenant_id = $1 AND id = $2
         RETURNING id, pattern, feed_id, reason, created_by, created_at",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Whether `pattern` (`*` = any characters) matches `id`, ignoring case.
pub fn pattern_matches(pattern: &str, id: &str) -> bool {
    let (p, s) = (pattern.to_ascii_lowercase(), id.to_ascii_lowercase());
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 {
        return p == s;
    }
    let mut rest = s.as_str();
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(at) => rest = &rest[at + part.len()..],
                None => return false,
            }
        }
    }
    true
}

/// The first block that covers this package on this feed.
pub fn blocked_by<'a>(list: &'a [Block], feed_id: Uuid, package_id: &str) -> Option<&'a Block> {
    list.iter()
        .filter(|b| b.feed_id.is_none_or(|f| f == feed_id))
        .find(|b| pattern_matches(&b.pattern, package_id))
}

#[cfg(test)]
mod tests {
    #[test]
    fn patterns() {
        use super::pattern_matches as m;
        assert!(m("utorrent", "uTorrent"));
        assert!(!m("utorrent", "utorrent.install"));
        assert!(m("*.portable", "7zip.portable"));
        assert!(!m("*.portable", "7zip.install"));
        assert!(m("adobe*", "adobereader"));
        assert!(m("*torrent*", "qbittorrent.install"));
        assert!(m("a*b*c", "axxbyyc"));
        assert!(!m("a*b*c", "axxbyy"));
        assert!(m("*", "anything"));
    }
}
