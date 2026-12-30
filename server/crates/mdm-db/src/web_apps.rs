// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Web app catalogue (docs/contracts/v1.md §28.1; PLAN.md "Web apps as installable apps"). The
//! row's id is the web app's `app_id`. Fields arrive checked by `mdm_core::web_apps::validate`.

use chrono::{DateTime, Utc};
use mdm_core::web_apps::{Fields, IconRef};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// The search for an entry's icon on its site (§28.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IconLookup {
    /// `queued` → `fetching` (staging) → `found` → `applied`, or `failed`.
    pub status: String,
    /// The file the icon was made from.
    pub found_url: Option<String>,
    pub error: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct WebApp {
    pub id: Uuid,
    pub version: i64,
    pub name: String,
    pub short_name: Option<String>,
    pub description: Option<String>,
    pub publisher: Option<String>,
    pub category: Option<String>,
    pub start_url: String,
    pub scope: String,
    pub display: String,
    pub theme_color: Option<String>,
    pub background_color: Option<String>,
    pub icon_source_sha256: Option<String>,
    /// `drawn` by the server, `detected` on the site, or `uploaded` by an admin.
    pub icon_origin: String,
    /// Assigned policies still carry the previous icon; the server is about to update them.
    pub icon_publish: bool,
    pub icon_lookup: Option<Json<IconLookup>>,
    pub icons: Json<Vec<IconRef>>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

impl WebApp {
    pub fn fields(&self) -> Fields {
        Fields {
            name: self.name.clone(),
            short_name: self.short_name.clone(),
            description: self.description.clone(),
            publisher: self.publisher.clone(),
            category: self.category.clone(),
            start_url: self.start_url.clone(),
            scope: Some(self.scope.clone()),
            display: self.display.clone(),
            theme_color: self.theme_color.clone(),
            background_color: self.background_color.clone(),
        }
    }
}

const COLS: &str =
    "id, version, name, short_name, description, publisher, category, start_url, scope,
    display, theme_color, background_color, icon_source_sha256, icon_origin, icon_publish, icons,
    created_by, created_at, updated_at, deleted_at,
    (SELECT jsonb_build_object('status', l.status, 'found_url', l.found_url, 'error', l.error,
                               'updated_at', l.updated_at)
       FROM web_app_icon_lookups l
      WHERE l.tenant_id = web_apps.tenant_id AND l.web_app_id = web_apps.id) AS icon_lookup";

pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    f: &Fields,
    icons: &[IconRef],
    actor: &str,
) -> sqlx::Result<WebApp> {
    sqlx::query_as(&format!(
        "INSERT INTO web_apps (id, tenant_id, name, short_name, description, publisher, category,
                start_url, scope, display, theme_color, background_color, icons, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(&f.name)
    .bind(&f.short_name)
    .bind(&f.description)
    .bind(&f.publisher)
    .bind(&f.category)
    .bind(&f.start_url)
    .bind(f.scope.as_deref().unwrap_or_default())
    .bind(&f.display)
    .bind(&f.theme_color)
    .bind(&f.background_color)
    .bind(Json(icons))
    .bind(actor)
    .fetch_one(conn)
    .await
}

/// The filter of [`list`] and [`count`] (`$1` tenant, `$2` search).
const FILTER: &str = "tenant_id = $1 AND deleted_at IS NULL
            AND ($2::text IS NULL OR name ILIKE '%' || $2 || '%' OR short_name ILIKE '%' || $2 || '%'
                 OR publisher ILIKE '%' || $2 || '%' OR start_url ILIKE '%' || $2 || '%')";

/// Live entries, by name; `q` matches name, short name, publisher or start address.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    q: Option<&str>,
    after: Option<Uuid>,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<WebApp>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM web_apps
          WHERE {FILTER}
            AND ($3::uuid IS NULL OR id > $3)
          ORDER BY id LIMIT $4 OFFSET $5"
    ))
    .bind(tenant_id)
    .bind(q)
    .bind(after)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
}

/// How many entries the search matches.
pub async fn count(pool: &PgPool, tenant_id: Uuid, q: Option<&str>) -> sqlx::Result<i64> {
    sqlx::query_scalar(&format!("SELECT count(*) FROM web_apps WHERE {FILTER}"))
        .bind(tenant_id)
        .bind(q)
        .fetch_one(pool)
        .await
}

/// An entry, deleted or not (policy history still names deleted ones).
pub async fn get(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<WebApp>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM web_apps WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Replace the fields of a live entry and raise its version. `expect_version` (from `If-Match`)
/// refuses a change made on a stale copy: `Ok(None)` = not found, `Err(current)` inside = stale.
pub async fn update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    f: &Fields,
    expect_version: Option<i64>,
) -> sqlx::Result<Option<Result<WebApp, i64>>> {
    let cur: Option<i64> = sqlx::query_scalar(
        "SELECT version FROM web_apps WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(cur) = cur else { return Ok(None) };
    if expect_version.is_some_and(|v| v != cur) {
        return Ok(Some(Err(cur)));
    }
    let row = sqlx::query_as(&format!(
        "UPDATE web_apps SET name = $3, short_name = $4, description = $5, publisher = $6,
                category = $7, start_url = $8, scope = $9, display = $10, theme_color = $11,
                background_color = $12, version = version + 1, updated_at = now()
          WHERE tenant_id = $1 AND id = $2 RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(&f.name)
    .bind(&f.short_name)
    .bind(&f.description)
    .bind(&f.publisher)
    .bind(&f.category)
    .bind(&f.start_url)
    .bind(f.scope.as_deref().unwrap_or_default())
    .bind(&f.display)
    .bind(&f.theme_color)
    .bind(&f.background_color)
    .fetch_one(conn)
    .await?;
    Ok(Some(Ok(row)))
}

/// Set a live entry's icon set (its source image and where that came from) and raise its version.
/// `publish`: put it into the assigned policies ([`icons_to_publish`]).
pub async fn set_icons(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    source_sha256: Option<&str>,
    origin: &str,
    icons: &[IconRef],
    publish: bool,
) -> sqlx::Result<Option<WebApp>> {
    sqlx::query_as(&format!(
        "UPDATE web_apps SET icon_source_sha256 = $3, icons = $4, icon_origin = $5, icon_publish = $6,
                version = version + 1, updated_at = now()
          WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(source_sha256)
    .bind(Json(icons))
    .bind(origin)
    .bind(publish)
    .fetch_optional(conn)
    .await
}

/// Live (not deleted) policies' current envelopes (the latest version of each, and every version assigned to a
/// group), with the policy's name, for the caller to look for a web app in (§28.7: deleting an
/// entry is refused while any uses it).
pub async fn current_envelopes(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(String, serde_json::Value)>> {
    sqlx::query_as(
        "SELECT p.name, v.envelope FROM policy_versions v
           JOIN policies p ON p.tenant_id = v.tenant_id AND p.id = v.policy_id
          WHERE v.tenant_id = $1 AND p.deleted_at IS NULL
            AND (v.version = (SELECT max(version) FROM policy_versions w WHERE w.tenant_id = v.tenant_id AND w.policy_id = v.policy_id)
                 OR EXISTS (SELECT 1 FROM group_policy_assignments a WHERE a.tenant_id = v.tenant_id
                             AND a.policy_id = v.policy_id AND a.version = v.version))",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await
}

/// Archive a live entry (§28.1). `false` when there was none.
pub async fn archive(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    actor: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE web_apps SET deleted_at = now(), deleted_by = $3 WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(actor)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// An icon file staging stored, best first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IconFile {
    pub url: String,
    pub sha256: String,
}

/// A lookup as staging and `mdm-api` work on it.
#[derive(Debug, Clone, FromRow)]
pub struct LookupJob {
    pub web_app_id: Uuid,
    pub request_id: Uuid,
    pub start_url: String,
    pub attempts: i32,
    pub candidates: Json<Vec<IconFile>>,
    pub publish: bool,
}

const JOB: &str = "web_app_id, request_id, start_url, attempts, candidates, publish";

/// `NOTIFY` channel that wakes staging when a lookup is queued.
pub const LOOKUP_CHANNEL: &str = "mdm_web_app_icon";

/// Look for an entry's icon (again), dropping any earlier lookup.
pub async fn queue_lookup(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    start_url: &str,
    publish: bool,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO web_app_icon_lookups (web_app_id, tenant_id, start_url, publish, requested_by)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (web_app_id) DO UPDATE SET request_id = gen_random_uuid(),
             start_url = EXCLUDED.start_url, publish = EXCLUDED.publish,
             requested_by = EXCLUDED.requested_by, status = 'queued', attempts = 0,
             not_before = now(), candidates = '[]', found_url = NULL, error = NULL,
             updated_at = now()",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(start_url)
    .bind(publish)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    sqlx::query("SELECT pg_notify($1, '')")
        .bind(LOOKUP_CHANNEL)
        .execute(conn)
        .await?;
    Ok(())
}

/// Forget an entry's lookup (an admin uploaded an icon, or its address can't be looked up).
pub async fn drop_lookup(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM web_app_icon_lookups WHERE tenant_id = $1 AND web_app_id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// The next lookup for staging, marked `fetching` (also one a stopped staging left 15 minutes ago).
pub async fn claim_lookup(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<LookupJob>> {
    sqlx::query_as(&format!(
        "UPDATE web_app_icon_lookups SET status = 'fetching', attempts = attempts + 1, updated_at = now()
          WHERE web_app_id = (
              SELECT web_app_id FROM web_app_icon_lookups
               WHERE tenant_id = $1 AND not_before <= now()
                 AND (status = 'queued'
                      OR (status = 'fetching' AND updated_at < now() - interval '15 minutes'))
               ORDER BY not_before LIMIT 1 FOR UPDATE SKIP LOCKED)
          RETURNING {JOB}"
    ))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

/// Staging stored the site's icon files. Nothing happens when the lookup was asked for anew.
pub async fn lookup_found(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    request_id: Uuid,
    files: &[IconFile],
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE web_app_icon_lookups SET status = 'found', candidates = $3, error = NULL, updated_at = now()
          WHERE tenant_id = $1 AND request_id = $2 AND status = 'fetching'",
    )
    .bind(tenant_id)
    .bind(request_id)
    .bind(Json(files))
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// A lookup didn't work: try again in `retry_minutes`, or for good.
pub async fn lookup_failed(
    pool: &PgPool,
    tenant_id: Uuid,
    request_id: Uuid,
    error: &str,
    retry_minutes: Option<i32>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE web_app_icon_lookups
            SET status = CASE WHEN $4::int IS NULL THEN 'failed' ELSE 'queued' END,
                not_before = now() + make_interval(mins => coalesce($4, 0)),
                error = left($3, 500), updated_at = now()
          WHERE tenant_id = $1 AND request_id = $2",
    )
    .bind(tenant_id)
    .bind(request_id)
    .bind(error)
    .bind(retry_minutes)
    .execute(pool)
    .await?;
    Ok(())
}

/// Lookups whose files wait to be made into an icon set.
pub async fn found_lookups(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<LookupJob>> {
    sqlx::query_as(&format!(
        "SELECT {JOB} FROM web_app_icon_lookups
          WHERE tenant_id = $1 AND status = 'found' ORDER BY updated_at LIMIT 50"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Take a found lookup to its end; `false` when it was asked for anew or dropped meanwhile.
pub async fn lookup_applied(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    request_id: Uuid,
    found_url: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE web_app_icon_lookups SET status = 'applied', found_url = $3, error = NULL, updated_at = now()
          WHERE tenant_id = $1 AND request_id = $2 AND status = 'found'",
    )
    .bind(tenant_id)
    .bind(request_id)
    .bind(found_url)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// Live entries whose new icon isn't in the assigned policies yet, with the version it came in.
pub async fn icons_to_publish(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<(Uuid, i64)>> {
    sqlx::query_as(
        "SELECT id, version FROM web_apps
          WHERE tenant_id = $1 AND icon_publish AND deleted_at IS NULL ORDER BY id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// The assigned policies carry the icon of this version.
pub async fn icon_published(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    version: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE web_apps SET icon_publish = false WHERE tenant_id = $1 AND id = $2 AND version = $3",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(version)
    .execute(conn)
    .await?;
    Ok(())
}

/// Policies whose latest version is assigned to a group and that nobody has a draft of:
/// (policy, version, envelope).
pub async fn assigned_latest(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(Uuid, i64, serde_json::Value)>> {
    latest_without_draft(conn, tenant_id, true).await
}

/// Policies that nobody has a draft of, at their latest version: (policy, version, envelope).
/// With `assigned_only`, only those whose latest version a group is assigned.
pub async fn latest_without_draft(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    assigned_only: bool,
) -> sqlx::Result<Vec<(Uuid, i64, serde_json::Value)>> {
    sqlx::query_as(
        "SELECT v.policy_id, v.version, v.envelope FROM policy_versions v
           JOIN policies p ON p.tenant_id = v.tenant_id AND p.id = v.policy_id
          WHERE v.tenant_id = $1 AND p.deleted_at IS NULL
            AND v.version = (SELECT max(version) FROM policy_versions w
                              WHERE w.tenant_id = v.tenant_id AND w.policy_id = v.policy_id)
            AND (NOT $2 OR EXISTS (SELECT 1 FROM group_policy_assignments a
                                    WHERE a.tenant_id = v.tenant_id
                                      AND a.policy_id = v.policy_id AND a.version = v.version))
            AND NOT EXISTS (SELECT 1 FROM policy_drafts d WHERE d.tenant_id = v.tenant_id
                             AND d.policy_id = v.policy_id)
          ORDER BY v.policy_id",
    )
    .bind(tenant_id)
    .bind(assigned_only)
    .fetch_all(conn)
    .await
}
