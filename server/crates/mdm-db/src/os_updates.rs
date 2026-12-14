// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows update catalog (PLAN.md, "One place for apps and updates"): the updates of the
//! imported wsusscn2.cab, their payload files and which content-store blob holds each file.
//! Approvals are in `update_approvals` (item_kind `os_update`).

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// One update as stored.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct OsUpdate {
    pub update_id: String,
    pub revision_number: i32,
    pub revision_id: i64,
    pub kb: Option<String>,
    pub title: String,
    pub classification: Option<String>,
    pub classification_name: Option<String>,
    pub severity: Option<String>,
    pub products: Vec<String>,
    pub product_names: Vec<String>,
    pub is_bundle: bool,
    pub superseded_by: Vec<String>,
    pub supersedes: Vec<String>,
    pub published_at: Option<DateTime<Utc>>,
    pub catalog_sha256: String,
    pub imported_at: DateTime<Utc>,
    /// Whether Windows Update can remove it (`None` until the WSUS endpoint looked).
    pub uninstallable: Option<bool>,
}

const COLS: &str = "update_id, revision_number, revision_id, kb, title, classification, classification_name, severity, products, product_names, is_bundle, superseded_by, supersedes, published_at, catalog_sha256, imported_at, uninstallable";

/// One update to store (from `mdm_wsus::import::CatalogUpdate`).
pub struct NewUpdate<'a> {
    pub update_id: &'a str,
    pub revision_number: i32,
    pub revision_id: i64,
    pub kb: Option<&'a str>,
    pub title: &'a str,
    pub classification: Option<&'a str>,
    pub classification_name: Option<&'a str>,
    pub severity: Option<&'a str>,
    pub products: &'a [String],
    pub product_names: &'a [String],
    pub is_bundle: bool,
    pub superseded_by: &'a [String],
    pub supersedes: &'a [String],
    pub published_at: Option<DateTime<Utc>>,
    /// (digest, file name, URL)
    pub files: &'a [(String, String, String)],
}

/// Replace the tenant's catalog rows with this import. Content-store mappings of files that
/// keep their digest survive; updates no longer in the catalog stay (with their old catalog)
/// so approvals of them still resolve until a newer catalog drops them for good.
pub async fn import(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    catalog_sha256: &str,
    created: Option<&str>,
    actor: &str,
    updates: &[NewUpdate<'_>],
) -> sqlx::Result<usize> {
    import_with(
        conn,
        tenant_id,
        catalog_sha256,
        created,
        actor,
        updates,
        &|_| (),
    )
    .await
}

/// [`import`], telling `progress` how many updates are stored as it goes.
pub async fn import_with(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    catalog_sha256: &str,
    created: Option<&str>,
    actor: &str,
    updates: &[NewUpdate<'_>],
    progress: &(dyn Fn(usize) + Sync),
) -> sqlx::Result<usize> {
    for (i, u) in updates.iter().enumerate() {
        progress(i);
        sqlx::query(
            "INSERT INTO os_updates (tenant_id, update_id, revision_number, revision_id, kb, title, classification,
                 classification_name, severity, products, product_names, is_bundle, superseded_by, supersedes,
                 published_at, catalog_sha256, imported_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16, now())
             ON CONFLICT (tenant_id, update_id) DO UPDATE SET revision_number = EXCLUDED.revision_number,
                 revision_id = EXCLUDED.revision_id, kb = EXCLUDED.kb, title = EXCLUDED.title,
                 classification = EXCLUDED.classification, classification_name = EXCLUDED.classification_name,
                 severity = EXCLUDED.severity, products = EXCLUDED.products, product_names = EXCLUDED.product_names,
                 is_bundle = EXCLUDED.is_bundle, superseded_by = EXCLUDED.superseded_by,
                 supersedes = EXCLUDED.supersedes, published_at = EXCLUDED.published_at,
                 catalog_sha256 = EXCLUDED.catalog_sha256, imported_at = now()",
        )
        .bind(tenant_id)
        .bind(u.update_id)
        .bind(u.revision_number)
        .bind(u.revision_id)
        .bind(u.kb)
        .bind(u.title)
        .bind(u.classification)
        .bind(u.classification_name)
        .bind(u.severity)
        .bind(u.products)
        .bind(u.product_names)
        .bind(u.is_bundle)
        .bind(u.superseded_by)
        .bind(u.supersedes)
        .bind(u.published_at)
        .bind(catalog_sha256)
        .execute(&mut *conn)
        .await?;
        for (digest, name, url) in u.files {
            sqlx::query(
                "INSERT INTO os_update_files (tenant_id, update_id, digest, name, url) VALUES ($1,$2,$3,$4,$5)
                 ON CONFLICT (tenant_id, update_id, digest) DO UPDATE SET name = EXCLUDED.name, url = EXCLUDED.url",
            )
            .bind(tenant_id)
            .bind(u.update_id)
            .bind(digest)
            .bind(name)
            .bind(url)
            .execute(&mut *conn)
            .await?;
        }
    }
    sqlx::query(
        "INSERT INTO os_update_catalogs (tenant_id, sha256, created, updates, imported_by) VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (tenant_id, sha256) DO UPDATE SET created = EXCLUDED.created, updates = EXCLUDED.updates,
             imported_by = EXCLUDED.imported_by, imported_at = now()",
    )
    .bind(tenant_id)
    .bind(catalog_sha256)
    .bind(created)
    .bind(updates.len() as i32)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    Ok(updates.len())
}

/// The most recently imported catalog of the tenant.
pub async fn latest_catalog(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT sha256 FROM os_update_catalogs WHERE tenant_id = $1 ORDER BY imported_at DESC LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct CatalogRow {
    pub sha256: String,
    pub created: Option<String>,
    pub updates: i32,
    pub imported_by: String,
    pub imported_at: DateTime<Utc>,
}

pub async fn catalogs(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<CatalogRow>> {
    sqlx::query_as(
        "SELECT sha256, created, updates, imported_by, imported_at FROM os_update_catalogs
          WHERE tenant_id = $1 ORDER BY imported_at DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Filters for the console list.
#[derive(Default)]
pub struct Filter<'a> {
    pub q: Option<&'a str>,
    pub classification: Option<&'a str>,
    pub include_superseded: bool,
    /// Only updates with an active approval (`Some(true)`) or without (`Some(false)`).
    pub approved: Option<bool>,
    /// Only updates for one of these product IDs (empty = every product).
    pub products: &'a [String],
}

/// The filter of [`list`] and [`count`]: `$1` to `$6`.
const FILTER: &str = "tenant_id = $1
            AND ($2::text IS NULL OR title ILIKE $2 OR kb ILIKE $2 OR update_id ILIKE $2)
            AND ($3::text IS NULL OR classification = lower($3) OR classification_name ILIKE $3)
            AND ($4 OR cardinality(superseded_by) = 0)
            AND ($5::bool IS NULL OR $5 = EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = o.tenant_id
                 AND a.item_kind = 'os_update' AND a.item_id = o.update_id AND a.revoked_at IS NULL))
            AND (cardinality($6::text[]) = 0 OR products && $6)";

/// `%q%` for `ILIKE`, with the search's own wildcards taken literally.
fn like(q: Option<&str>) -> Option<String> {
    q.map(|q| format!("%{}%", q.replace('%', "\\%").replace('_', "\\_")))
}

pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &Filter<'_>,
    after: Option<&str>,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<OsUpdate>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM os_updates o WHERE {FILTER}
            AND ($7::text IS NULL OR update_id > $7)
          ORDER BY update_id LIMIT $8 OFFSET $9"
    ))
    .bind(tenant_id)
    .bind(like(f.q))
    .bind(f.classification)
    .bind(f.include_superseded)
    .bind(f.approved)
    .bind(f.products)
    .bind(after)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
}

/// How many updates the filter matches.
pub async fn count(pool: &PgPool, tenant_id: Uuid, f: &Filter<'_>) -> sqlx::Result<i64> {
    sqlx::query_scalar(&format!("SELECT count(*) FROM os_updates o WHERE {FILTER}"))
        .bind(tenant_id)
        .bind(like(f.q))
        .bind(f.classification)
        .bind(f.include_superseded)
        .bind(f.approved)
        .bind(f.products)
        .fetch_one(pool)
        .await
}

/// One product of the catalog, with how many current (not superseded) updates it has.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Product {
    pub product: String,
    pub name: String,
    pub updates: i64,
    pub newest: Option<DateTime<Utc>>,
    /// `[{"name", "updates"}]`, most updates first.
    pub classifications: serde_json::Value,
}

/// The products in the imported catalog (PLAN.md, "One place for apps and updates": the
/// console's package browser lists them).
pub async fn products(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Product>> {
    sqlx::query_as(
        "WITH p AS (
           SELECT u.product, u.name, o.classification_name, o.published_at
             FROM os_updates o, unnest(o.products, o.product_names) AS u(product, name)
            WHERE o.tenant_id = $1 AND cardinality(o.superseded_by) = 0
         ), c AS (
           SELECT product, coalesce(classification_name, 'Other') AS cname, count(*) AS n
             FROM p GROUP BY 1, 2
         )
         SELECT p.product, coalesce(max(p.name), p.product) AS name, count(*) AS updates, max(p.published_at) AS newest,
                (SELECT coalesce(jsonb_agg(jsonb_build_object('name', c.cname, 'updates', c.n) ORDER BY c.n DESC), '[]'::jsonb)
                   FROM c WHERE c.product = p.product) AS classifications
           FROM p GROUP BY p.product ORDER BY lower(coalesce(max(p.name), p.product))",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get(
    pool: &PgPool,
    tenant_id: Uuid,
    update_id: &str,
) -> sqlx::Result<Option<OsUpdate>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM os_updates WHERE tenant_id = $1 AND update_id = lower($2)"
    ))
    .bind(tenant_id)
    .bind(update_id)
    .fetch_optional(pool)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct FileRow {
    pub update_id: String,
    pub digest: String,
    pub name: String,
    pub url: String,
    pub content_sha256: Option<String>,
}

/// Payload files of these updates.
pub async fn files(
    pool: &PgPool,
    tenant_id: Uuid,
    update_ids: &[String],
) -> sqlx::Result<Vec<FileRow>> {
    sqlx::query_as(
        "SELECT update_id, digest, name, url, content_sha256 FROM os_update_files
          WHERE tenant_id = $1 AND update_id = ANY($2) ORDER BY update_id, name",
    )
    .bind(tenant_id)
    .bind(update_ids)
    .fetch_all(pool)
    .await
}

/// Record whether Windows Update can remove an update (seen in its metadata by the WSUS
/// endpoint when a rollback was approved).
pub async fn set_uninstallable(
    pool: &PgPool,
    tenant_id: Uuid,
    update_id: &str,
    uninstallable: bool,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE os_updates SET uninstallable = $3 WHERE tenant_id = $1 AND update_id = lower($2)
            AND uninstallable IS DISTINCT FROM $3",
    )
    .bind(tenant_id)
    .bind(update_id)
    .bind(uninstallable)
    .execute(pool)
    .await?;
    Ok(())
}

/// Record that the content store holds a file (staging, or an admin's upload): every update
/// naming this digest can then be served from the MDM.
pub async fn set_content(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    digest: &str,
    content_sha256: &str,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE os_update_files SET content_sha256 = $3 WHERE tenant_id = $1 AND digest = $2",
    )
    .bind(tenant_id)
    .bind(digest)
    .bind(content_sha256)
    .execute(conn)
    .await?
    .rows_affected())
}
