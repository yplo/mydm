// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/os-updates/file-downloads`: the files of approved Windows updates that the content
//! store still lacks, and how staging's download of them goes, with the settings `os_catalog.*`
//! that turn it on and limit it (docs/design/windows-updates-from-the-wsus-catalog.md,
//! "Downloading update files").

use crate::AppState;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use mdm_db::{audit, os_update_downloads as db};
use mdm_http::{page_limit, page_offset, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Serialize)]
pub struct FileDownloads {
    /// The setting `os_catalog.download_files`.
    enabled: bool,
    /// PCs use the organization's own WSUS server: MyDM downloads no update files.
    own_wsus: bool,
    /// Whether a staging service has looked in the last minutes; without one nothing downloads.
    staging_running: bool,
    /// Bytes the update files in the content store take, those added by hand included.
    held_bytes: i64,
    /// Most they may take (`os_catalog.files_max_gb`).
    max_bytes: i64,
    /// Nothing more is downloaded until there is room.
    full: bool,
    /// Files approved updates need that the content store lacks.
    total: i64,
    /// How many of those failed; each is tried again by itself.
    failed: i64,
    items: Vec<db::Row>,
}

#[derive(Deserialize)]
pub struct PageQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn current(st: &AppState, limit: i64, offset: i64) -> ApiResult<FileDownloads> {
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    let counts = db::counts(&st.pool, st.tenant_id).await?;
    let held_bytes = db::held_bytes(&st.pool, st.tenant_id).await?;
    let max_bytes = values.int("os_catalog.files_max_gb") << 30;
    Ok(FileDownloads {
        enabled: values.bool("os_catalog.download_files"),
        own_wsus: mdm_db::settings::own_wsus(&values),
        staging_running: crate::os_catalog::staging_running(st).await?,
        held_bytes,
        max_bytes,
        full: held_bytes >= max_bytes,
        total: counts.missing,
        failed: counts.failed,
        items: db::list(&st.pool, st.tenant_id, limit, offset).await?,
    })
}

/// `GET /api/v1/os-updates/file-downloads`: the files approved Windows updates still need, those
/// downloading now first, and whether and within which limits they are downloaded.
pub async fn get(
    State(st): State<AppState>,
    Query(q): Query<PageQuery>,
) -> ApiResult<Json<FileDownloads>> {
    let (limit, offset) = (page_limit(q.limit), page_offset(q.offset));
    Ok(Json(current(&st, limit, offset).await?))
}

/// `POST /api/v1/os-updates/file-downloads`: try the files that failed again now (202) instead of
/// after their wait. Staging starts within a minute.
pub async fn retry(State(st): State<AppState>) -> ApiResult<(StatusCode, Json<FileDownloads>)> {
    crate::windows_update::refuse_with_own_wsus(&st, "update files").await?;
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    if !values.bool("os_catalog.download_files") {
        return Err(ApiError::Conflict(
            "downloading update files is off: turn on os_catalog.download_files (Settings, Windows update catalog) first".into(),
        ));
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let files = db::retry(&mut tx, st.tenant_id).await?;
    if files > 0 {
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "os_updates.files_retry",
            "os_update_files",
            json!({"files": files}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(current(&st, page_limit(None), 0).await?),
    ))
}
