// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/os-updates`: the Windows update catalog (PLAN.md, "One place for apps and updates";
//! build plan phase 14). An admin imports a wsusscn2.cab from the content store; its updates are
//! listed for approval (`/api/v1/update-approvals`, item_kind `os_update`), the automatic
//! approval rules run over them, and the built-in WSUS endpoint offers what is approved.
//!
//! Permissions: reading needs `app.view`; importing and registering update files need
//! `app.update.approve`.

use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use mdm_db::{apps, audit, os_updates as db};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// One import at a time per process: reading the catalog takes about a minute and a lot of
/// memory.
static IMPORTING: AtomicBool = AtomicBool::new(false);
/// Updates stored by the running import, and how many there are (0 while the file is read).
static STORED: AtomicUsize = AtomicUsize::new(0);
static TO_STORE: AtomicUsize = AtomicUsize::new(0);

/// The right to run the one import of this process; given back when dropped.
pub(crate) struct ImportSlot(());

impl ImportSlot {
    /// `None` while another import runs.
    pub(crate) fn take() -> Option<ImportSlot> {
        (!IMPORTING.swap(true, Ordering::SeqCst)).then(|| {
            STORED.store(0, Ordering::SeqCst);
            TO_STORE.store(0, Ordering::SeqCst);
            ImportSlot(())
        })
    }

    /// (updates stored, updates in the catalog).
    pub(crate) fn progress(&self) -> (usize, usize) {
        (
            STORED.load(Ordering::SeqCst),
            TO_STORE.load(Ordering::SeqCst),
        )
    }
}

impl Drop for ImportSlot {
    fn drop(&mut self) {
        IMPORTING.store(false, Ordering::SeqCst);
    }
}

#[derive(Deserialize)]
pub struct ImportRequest {
    catalog_sha256: String,
}

#[derive(Serialize)]
pub struct ImportStarted {
    status: &'static str,
    catalog_sha256: String,
}

/// `POST /api/v1/os-updates/import`: read the catalog in the background (202). The result shows
/// in `GET /api/v1/os-updates/catalogs` and the audit log (`os_updates.import`).
pub async fn import(
    State(st): State<AppState>,
    Json(req): Json<ImportRequest>,
) -> ApiResult<(StatusCode, Json<ImportStarted>)> {
    crate::windows_update::refuse_with_own_wsus(&st, "the update catalog").await?;
    let sha = req.catalog_sha256.to_lowercase();
    if !mdm_content::is_sha256(&sha) {
        return Err(ApiError::BadRequest(
            "catalog_sha256 must be a SHA-256".into(),
        ));
    }
    apps::blob(&st.pool, st.tenant_id, &sha)
        .await?
        .ok_or_else(|| {
            ApiError::BadRequest("upload the catalog to the content store first".into())
        })?;
    let path = st
        .content
        .as_ref()
        .and_then(|c| c.path(&sha))
        .filter(|p| p.exists())
        .ok_or_else(|| {
            ApiError::BadRequest("the catalog file is not in the content store".into())
        })?;
    let slot = ImportSlot::take()
        .ok_or_else(|| ApiError::Conflict("an import is already running".into()))?;
    let actor = crate::rbac::actor();
    let st2 = st.clone();
    let sha2 = sha.clone();
    tokio::spawn(async move {
        let _slot = slot;
        let started = std::time::Instant::now();
        match run_import(&st2, &path, &sha2, &actor).await {
            Ok((n, approved)) => {
                tracing::info!(
                    updates = n,
                    approvals = approved,
                    secs = started.elapsed().as_secs(),
                    "update catalog imported"
                );
                crate::os_catalog::follow(&st2).await;
            }
            Err(e) => tracing::error!(error = %e, "update catalog import failed"),
        }
    });
    Ok((
        StatusCode::ACCEPTED,
        Json(ImportStarted {
            status: "importing",
            catalog_sha256: sha,
        }),
    ))
}

/// Read the catalog, store its updates, then run the automatic approval rules over them. The
/// caller holds the [`ImportSlot`].
pub(crate) async fn run_import(
    st: &AppState,
    path: &std::path::Path,
    sha: &str,
    actor: &str,
) -> anyhow::Result<(usize, usize)> {
    let path = path.to_path_buf();
    let (created, rows) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let open = || -> anyhow::Result<_> {
            Ok(mdm_wsus::Catalog::open(std::io::BufReader::new(
                std::fs::File::open(&path)?,
            ))?)
        };
        let mut cat = open()?;
        let pkg = cat.package()?;
        let need = mdm_wsus::import::needed_revisions(&pkg);
        let details = cat.details(&need, "en")?;
        Ok((
            pkg.creation_date.clone(),
            mdm_wsus::import::rows(&pkg, &details),
        ))
    })
    .await??;
    let parsed: Vec<Option<DateTime<Utc>>> = rows
        .iter()
        .map(|r| r.created.as_deref().and_then(parse_time))
        .collect();
    let new: Vec<db::NewUpdate> = rows
        .iter()
        .zip(&parsed)
        .map(|(r, published)| db::NewUpdate {
            update_id: &r.update_id,
            revision_number: r.revision_number as i32,
            revision_id: r.revision_id as i64,
            kb: r.kb.as_deref(),
            title: &r.title,
            classification: r.classification.as_deref(),
            classification_name: r.classification_name.as_deref(),
            severity: r.severity.as_deref(),
            products: &r.products,
            product_names: &r.product_names,
            is_bundle: r.is_bundle,
            superseded_by: &r.superseded_by,
            supersedes: &r.supersedes,
            published_at: *published,
            files: &r.files,
        })
        .collect();
    TO_STORE.store(new.len(), Ordering::SeqCst);
    let mut tx = st.pool.begin().await?;
    let n = db::import_with(
        &mut tx,
        st.tenant_id,
        sha,
        created.as_deref(),
        actor,
        &new,
        &|n| STORED.store(n, Ordering::SeqCst),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        actor,
        "os_updates.import",
        &format!("catalog:{sha}"),
        json!({"updates": n, "created": created}),
    )
    .await?;
    tx.commit().await?;
    // Automatic approval rules, for current (not superseded) updates.
    let facts: Vec<mdm_db::approval_rules::UpdateFacts> = rows
        .iter()
        .zip(&parsed)
        .filter(|(r, _)| r.superseded_by.is_empty())
        .map(|(r, published)| mdm_db::approval_rules::UpdateFacts {
            update_id: r.update_id.clone(),
            title: r.title.clone(),
            classification: r
                .classification
                .iter()
                .chain(r.classification_name.iter())
                .cloned()
                .collect(),
            severity: r.severity.clone(),
            products: r
                .products
                .iter()
                .chain(r.product_names.iter())
                .cloned()
                .collect(),
            published_at: *published,
            supersedes: r.supersedes.clone(),
        })
        .collect();
    let approved = crate::update_approvals::apply_rules(st, &facts, Utc::now())
        .await
        .map_err(|e| anyhow::anyhow!("approval rules: {e}"))?;
    Ok((n, approved))
}

/// The catalog writes dates as `2026-10-13T03:51:55.000Z` or without a zone.
pub(crate) fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    s.parse::<DateTime<Utc>>().ok().or_else(|| {
        chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
            .ok()
            .map(|n| n.and_utc())
    })
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    classification: Option<String>,
    #[serde(default)]
    include_superseded: bool,
    #[serde(default)]
    approved: Option<bool>,
    /// Product IDs, comma-separated.
    #[serde(default)]
    products: Option<String>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
    /// Rows to skip, for numbered pages.
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Serialize)]
pub struct OsUpdateList {
    items: Vec<db::OsUpdate>,
    /// Pass as `after` for the next page; null on the last one.
    next: Option<String>,
    /// Every update the filter matches, for numbered pages.
    total: i64,
}

/// `GET /api/v1/os-updates`
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<OsUpdateList>> {
    check_len("q", q.q.as_deref(), 200)?;
    check_len("products", q.products.as_deref(), 4000)?;
    let products: Vec<String> = q
        .products
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    let limit = mdm_http::page_limit(q.limit);
    let filter = db::Filter {
        q: q.q.as_deref(),
        classification: q.classification.as_deref(),
        include_superseded: q.include_superseded,
        approved: q.approved,
        products: &products,
    };
    let items = db::list(
        &st.pool,
        st.tenant_id,
        &filter,
        q.after.as_deref(),
        limit,
        mdm_http::page_offset(q.offset),
    )
    .await?;
    let total = db::count(&st.pool, st.tenant_id, &filter).await?;
    let next = (items.len() as i64 == limit)
        .then(|| items.last().map(|u| u.update_id.clone()))
        .flatten();
    Ok(Json(OsUpdateList { items, next, total }))
}

/// `GET /api/v1/os-updates/products`: the products of the imported catalog, with their current
/// updates per classification (the console's package browser).
pub async fn products(State(st): State<AppState>) -> ApiResult<Json<Vec<db::Product>>> {
    Ok(Json(db::products(&st.pool, st.tenant_id).await?))
}

#[derive(Serialize)]
pub struct CatalogList {
    items: Vec<db::CatalogRow>,
    /// An import is running now.
    importing: bool,
}

/// `GET /api/v1/os-updates/catalogs`
pub async fn catalogs(State(st): State<AppState>) -> ApiResult<Json<CatalogList>> {
    Ok(Json(CatalogList {
        items: db::catalogs(&st.pool, st.tenant_id).await?,
        importing: IMPORTING.load(Ordering::SeqCst),
    }))
}

#[derive(Serialize)]
pub struct OsUpdateDetail {
    update: db::OsUpdate,
    files: Vec<db::FileRow>,
    approvals: Vec<mdm_db::update_approvals::Approval>,
}

/// `GET /api/v1/os-updates/{update_id}`: the update, its files and its approvals.
pub async fn get(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<OsUpdateDetail>> {
    check_len("update_id", Some(&id), 36)?;
    let u = db::get(&st.pool, st.tenant_id, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let files = db::files(&st.pool, st.tenant_id, std::slice::from_ref(&u.update_id)).await?;
    let approvals = mdm_db::update_approvals::list(
        &st.pool,
        st.tenant_id,
        Some("os_update"),
        Some(&u.update_id),
        None,
        false,
        100,
    )
    .await?;
    Ok(Json(OsUpdateDetail {
        update: u,
        files,
        approvals,
    }))
}

#[derive(Deserialize)]
pub struct FileRequest {
    /// The catalog's SHA-1 digest (base64), as listed in the update's files.
    digest: String,
    /// A blob in the content store with exactly that file.
    content_sha256: String,
}

#[derive(Serialize)]
pub struct UpdatedFiles {
    /// Catalog files that now have their content.
    updated: u64,
}

/// `POST /api/v1/os-updates/files`: say which content-store blob holds an update file (an upload
/// on an offline site, or what staging fetched). The blob's SHA-1 must match the catalog's.
pub async fn set_file(
    State(st): State<AppState>,
    Json(req): Json<FileRequest>,
) -> ApiResult<Json<UpdatedFiles>> {
    check_len("digest", Some(&req.digest), 64)?;
    let sha = req.content_sha256.to_lowercase();
    if !mdm_content::is_sha256(&sha) {
        return Err(ApiError::BadRequest(
            "content_sha256 must be a SHA-256".into(),
        ));
    }
    apps::blob(&st.pool, st.tenant_id, &sha)
        .await?
        .ok_or_else(|| ApiError::BadRequest("unknown content".into()))?;
    let path = st
        .content
        .as_ref()
        .and_then(|c| c.path(&sha))
        .ok_or_else(|| ApiError::BadRequest("unknown content".into()))?;
    let digest = req.digest.clone();
    let matches = tokio::task::spawn_blocking(move || -> std::io::Result<bool> {
        let bytes = std::fs::read(path)?;
        Ok(mdm_wsus::digest_matches(&bytes, &digest))
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(|e| ApiError::Internal(e.into()))?;
    if !matches {
        return Err(ApiError::BadRequest(
            "the file's SHA-1 does not match the catalog's digest".into(),
        ));
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let n = db::set_content(&mut tx, st.tenant_id, &req.digest, &sha).await?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "os_updates.file",
        &format!("digest:{}", req.digest),
        json!({"content_sha256": sha, "updates": n}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(UpdatedFiles { updated: n }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn catalog_dates() {
        assert!(super::parse_time("2026-10-13T03:51:55.000Z").is_some());
        assert!(super::parse_time("2026-10-13T03:51:55").is_some());
        assert!(super::parse_time("soon").is_none());
    }
}
