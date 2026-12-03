// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Web app catalogue (docs/contracts/v1.md §28.1; PLAN.md "Web apps as installable apps"). The
//! row's id is the web app's `app_id`. Fields arrive checked by `mdm_core::web_apps::validate`.

use chrono::{DateTime, Utc};
use mdm_core::web_apps::{Fields, IconRef};
use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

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
    display, theme_color, background_color, icon_source_sha256, icons, created_by, created_at,
    updated_at, deleted_at";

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

/// Live entries, by name; `q` matches name, short name, publisher or start address.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    q: Option<&str>,
    after: Option<Uuid>,
    limit: i64,
) -> sqlx::Result<Vec<WebApp>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM web_apps
          WHERE tenant_id = $1 AND deleted_at IS NULL
            AND ($2::text IS NULL OR name ILIKE '%' || $2 || '%' OR short_name ILIKE '%' || $2 || '%'
                 OR publisher ILIKE '%' || $2 || '%' OR start_url ILIKE '%' || $2 || '%')
            AND ($3::uuid IS NULL OR id > $3)
          ORDER BY id LIMIT $4"
    ))
    .bind(tenant_id)
    .bind(q)
    .bind(after)
    .bind(limit)
    .fetch_all(pool)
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

/// Set a live entry's icon set (and its source image) and raise its version.
pub async fn set_icons(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    source_sha256: Option<&str>,
    icons: &[IconRef],
) -> sqlx::Result<Option<WebApp>> {
    sqlx::query_as(&format!(
        "UPDATE web_apps SET icon_source_sha256 = $3, icons = $4, version = version + 1, updated_at = now()
          WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(source_sha256)
    .bind(Json(icons))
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
