// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Application templates an admin made, and what each was when it was last applied to a group
//! (docs/design/application-templates-pre-approved-app-bundles.md, "Build spec: own templates").
//! Changing or deleting a template never touches what groups got from it.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, FromRow)]
pub struct OwnTemplate {
    pub id: String,
    pub name: String,
    /// The template as it is exported (`app_template_format` 1).
    pub body: Value,
    pub revision: i64,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

const COLS: &str = "id, name, body, revision, updated_by, updated_at";

/// An own template as it was applied to a group.
#[derive(Debug, Clone, FromRow)]
pub struct Applied {
    pub template_id: String,
    pub group_id: Uuid,
    pub revision: i64,
    pub category: String,
    /// The apps put on the group, now and by earlier applications.
    pub apps: Value,
    /// The keys of every app the template had, taken or not.
    pub seen: Value,
    pub applied_by: String,
    pub applied_at: DateTime<Utc>,
}

const APPLIED_COLS: &str =
    "g.template_id, g.group_id, g.revision, g.category, g.apps, g.seen, g.applied_by, g.applied_at";

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<OwnTemplate>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM own_app_templates WHERE tenant_id = $1 ORDER BY lower(name)"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: &str) -> sqlx::Result<Option<OwnTemplate>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM own_app_templates WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Whether an ID is or was in use: a new template never takes over the groups of a deleted one.
pub async fn id_taken(conn: &mut PgConnection, tenant_id: Uuid, id: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM own_app_templates WHERE tenant_id = $1 AND id = $2)
             OR EXISTS (SELECT 1 FROM own_app_template_groups WHERE tenant_id = $1 AND template_id = $2)
             OR EXISTS (SELECT 1 FROM app_template_items WHERE tenant_id = $1 AND template_id = $2)",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_one(conn)
    .await
}

/// Add a template; `None` when its ID or its name is in use.
pub async fn insert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: &str,
    name: &str,
    body: &Value,
    actor: &str,
) -> sqlx::Result<Option<OwnTemplate>> {
    sqlx::query_as(&format!(
        "INSERT INTO own_app_templates (tenant_id, id, name, body, created_by, updated_by)
         VALUES ($1, $2, $3, $4, $5, $5) ON CONFLICT DO NOTHING RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(name)
    .bind(body)
    .bind(actor)
    .fetch_optional(conn)
    .await
}

/// Replace a template. `None`: there is none; `Some(Err(revision))`: it isn't the expected
/// revision any more. A name in use is a unique violation.
pub async fn update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: &str,
    name: &str,
    body: &Value,
    expect: Option<i64>,
    actor: &str,
) -> sqlx::Result<Option<Result<OwnTemplate, i64>>> {
    let now: Option<i64> = sqlx::query_scalar(
        "SELECT revision FROM own_app_templates WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(now) = now else {
        return Ok(None);
    };
    if expect.is_some_and(|e| e != now) {
        return Ok(Some(Err(now)));
    }
    let row = sqlx::query_as(&format!(
        "UPDATE own_app_templates
            SET name = $3, body = $4, revision = revision + 1, updated_by = $5, updated_at = now()
          WHERE tenant_id = $1 AND id = $2 RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(name)
    .bind(body)
    .bind(actor)
    .fetch_one(conn)
    .await?;
    Ok(Some(Ok(row)))
}

/// Delete a template; its name, or `None` when there is none.
pub async fn delete(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: &str,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "DELETE FROM own_app_templates WHERE tenant_id = $1 AND id = $2 RETURNING name",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// The live groups a template was applied to.
pub async fn applied(
    pool: &PgPool,
    tenant_id: Uuid,
    template_id: &str,
) -> sqlx::Result<Vec<Applied>> {
    sqlx::query_as(&format!(
        "SELECT {APPLIED_COLS} FROM own_app_template_groups g
           JOIN device_groups d ON d.tenant_id = g.tenant_id AND d.id = g.group_id
          WHERE g.tenant_id = $1 AND g.template_id = $2 AND d.deleted_at IS NULL
          ORDER BY d.name"
    ))
    .bind(tenant_id)
    .bind(template_id)
    .fetch_all(pool)
    .await
}

/// What a template was when it was last applied to this group.
pub async fn applied_to(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    template_id: &str,
    group_id: Uuid,
) -> sqlx::Result<Option<Applied>> {
    sqlx::query_as(&format!(
        "SELECT {APPLIED_COLS} FROM own_app_template_groups g
          WHERE g.tenant_id = $1 AND g.template_id = $2 AND g.group_id = $3"
    ))
    .bind(tenant_id)
    .bind(template_id)
    .bind(group_id)
    .fetch_optional(conn)
    .await
}

/// Keep what was just applied (`applied_at` is set here).
pub async fn record_applied(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    a: &Applied,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO own_app_template_groups
                (tenant_id, template_id, group_id, revision, category, apps, seen, applied_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (tenant_id, template_id, group_id) DO UPDATE
            SET revision = EXCLUDED.revision, category = EXCLUDED.category, apps = EXCLUDED.apps,
                seen = EXCLUDED.seen, applied_by = EXCLUDED.applied_by, applied_at = now()",
    )
    .bind(tenant_id)
    .bind(&a.template_id)
    .bind(a.group_id)
    .bind(a.revision)
    .bind(&a.category)
    .bind(&a.apps)
    .bind(&a.seen)
    .bind(&a.applied_by)
    .execute(conn)
    .await?;
    Ok(())
}
