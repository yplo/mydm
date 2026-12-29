// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Installers fetched by their address (docs/design/app-lifecycle-and-internal-app-store.md, "Apps
//! from an address"). This service checks and queues an address and never calls it: `mdm-staging`
//! downloads, reads and scans the file. Adding the result is the admin's own step and runs the code
//! of an upload (`apps::desktop_from_blob`, `apps::android_from_blob`) with the admin's rights.

use crate::apps::{self, DesktopUploadOptions, UploadedApp, UploadedDesktopPackage};
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use mdm_db::app_downloads::{self as db, Report};
use mdm_db::audit;
use mdm_feeds::net;
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// Downloads the list shows.
const LIST_MAX: i64 = 50;

/// One download of an installer.
#[derive(Serialize)]
pub struct AppDownload {
    id: Uuid,
    /// The address without its parameters.
    address: String,
    /// `queued`, `downloading`, `stored` (waits to be added), `added`, `failed` or `cancelled`.
    status: String,
    /// The SHA-256 the admin gave.
    expected_sha256: Option<String>,
    /// Bytes so far, while downloading.
    progress_done: Option<i64>,
    progress_total: Option<i64>,
    filename: Option<String>,
    /// What the file is, who signed it and what the malware scan said.
    report: Option<Report>,
    /// What to look at before adding it.
    notes: Vec<String>,
    /// Why it failed.
    error: Option<String>,
    /// Once added: the policy setting for it.
    setting: Option<Value>,
    /// Once added: the catalog app of an APK.
    app_id: Option<Uuid>,
    requested_by: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<db::Download> for AppDownload {
    fn from(d: db::Download) -> AppDownload {
        let result = d.result.unwrap_or_default();
        AppDownload {
            id: d.id,
            address: net::without_query(&d.url),
            status: d.status,
            expected_sha256: d.expected_hash,
            progress_done: d.progress_done,
            progress_total: d.progress_total,
            filename: d.filename,
            report: d.report.map(|r| r.0),
            notes: d.notes,
            error: d.error,
            setting: result.get("setting").cloned(),
            app_id: result
                .get("app_id")
                .and_then(Value::as_str)
                .and_then(|i| Uuid::parse_str(i).ok()),
            requested_by: d.requested_by,
            created_at: d.created_at,
            updated_at: d.updated_at,
        }
    }
}

#[derive(Serialize)]
pub struct AppDownloads {
    items: Vec<AppDownload>,
    /// Whether a staging service runs beside this server; without one nothing is downloaded.
    staging_running: bool,
}

/// `GET /api/v1/app-downloads`: installers fetched by their address, the newest first.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<AppDownloads>> {
    let items = db::list(&st.pool, st.tenant_id, LIST_MAX).await?;
    Ok(Json(AppDownloads {
        items: items.into_iter().map(Into::into).collect(),
        staging_running: crate::os_catalog::staging_running(&st).await?,
    }))
}

/// `GET /api/v1/app-downloads/{id}`: one download with its progress or what was found.
pub async fn get(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<AppDownload>> {
    let d = db::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(d.into()))
}

#[derive(Deserialize)]
pub struct NewAppDownload {
    /// Public `https://` address of an MSI, EXE, .deb, .rpm or APK, without a secret in it.
    pub url: String,
    /// The SHA-256 the file must have, as its publisher states it.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// `POST /api/v1/app-downloads`: have staging download an installer from its address (202). It
/// isn't in the catalog until it is added.
pub async fn queue(
    State(st): State<AppState>,
    Json(b): Json<NewAppDownload>,
) -> ApiResult<(StatusCode, Json<AppDownload>)> {
    apps::store(&st)?;
    let url = net::download_address(&b.url).map_err(ApiError::BadRequest)?;
    let expected = b
        .sha256
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if expected
        .as_deref()
        .is_some_and(|h| !mdm_content::is_sha256(h))
    {
        return Err(ApiError::BadRequest(
            "the SHA-256 has 64 characters, 0-9 and a-f".into(),
        ));
    }
    if db::open_count(&st.pool, st.tenant_id).await? >= db::MAX_OPEN {
        return Err(ApiError::TooManyRequests(format!(
            "{} downloads are waiting already; try again when some have finished",
            db::MAX_OPEN
        )));
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let d = db::queue(
        &mut tx,
        st.tenant_id,
        url.as_str(),
        expected.as_deref(),
        net::file_name(&url).as_deref(),
        &actor,
    )
    .await?
    .ok_or_else(|| ApiError::Conflict("this address is being downloaded already".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app.download.queue",
        &format!("app_download:{}", d.id),
        json!({"address": net::without_query(&d.url), "expected_sha256": d.expected_hash}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(d.into())))
}

/// `POST /api/v1/app-downloads/{id}/cancel`: stop a download, or drop a downloaded file that isn't
/// added yet.
pub async fn cancel(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<AppDownload>> {
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let Some(d) = db::cancel(&mut tx, st.tenant_id, id).await? else {
        return Err(ended(&st, id).await?);
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app.download.cancel",
        &format!("app_download:{id}"),
        json!({"address": net::without_query(&d.url)}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(d.into()))
}

/// Why a download can't be cancelled or added.
async fn ended(st: &AppState, id: Uuid) -> ApiResult<ApiError> {
    Ok(match db::get(&st.pool, st.tenant_id, id).await? {
        None => ApiError::NotFound,
        Some(d) => ApiError::Conflict(match d.status.as_str() {
            "added" => "this file was added already".into(),
            "failed" => "this download failed".into(),
            "cancelled" => "this download was cancelled".into(),
            _ => "this file isn't downloaded yet".into(),
        }),
    })
}

/// As the upload forms offer it: the first two for desktop packages, the name for an APK.
#[derive(Deserialize, Default)]
pub struct AddAppDownload {
    /// `machine` (default: all users) or `package` (as the package is built).
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub remove_desktop_shortcuts: Option<bool>,
    /// Name in the catalog instead of the APK's own.
    #[serde(default)]
    pub name: Option<String>,
}

/// What an upload of the file would have answered.
#[derive(Serialize)]
pub struct AddedAppDownload {
    download: AppDownload,
    /// For an MSI, EXE, .deb or .rpm.
    desktop: Option<UploadedDesktopPackage>,
    /// For an APK.
    android: Option<UploadedApp>,
}

/// `POST /api/v1/app-downloads/{id}/add`: add a downloaded file as if it had been uploaded now, by
/// the person who asks.
pub async fn add(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<AddAppDownload>,
) -> ApiResult<Json<AddedAppDownload>> {
    check_len("name", b.name.as_deref(), 200)?;
    let d = db::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let (Some(sha256), Some(report), "stored") = (&d.sha256, &d.report, d.status.as_str()) else {
        return Err(ended(&st, id).await?);
    };
    let blob = mdm_db::apps::blob(&st.pool, st.tenant_id, sha256)
        .await?
        .ok_or(ApiError::NotFound)?;
    let (mut desktop, mut android) = (None, None);
    let result = if report.0.format == "apk" {
        let (_, a) = apps::android_from_blob(&st, blob, b.name.as_deref()).await?;
        let r = json!({"setting": a.setting, "app_id": a.app.id});
        android = Some(a);
        r
    } else {
        let opt = DesktopUploadOptions {
            scope: b.scope,
            remove_desktop_shortcuts: b.remove_desktop_shortcuts,
        };
        let p = apps::desktop_from_blob(&st, blob, d.filename.clone(), &opt).await?;
        let r = json!({"setting": p.setting});
        desktop = Some(p);
        r
    };
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let Some(done) = db::added(&mut tx, st.tenant_id, id, &result).await? else {
        return Err(ended(&st, id).await?);
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app.download.add",
        &format!("app_download:{id}"),
        json!({"address": net::without_query(&d.url), "sha256": sha256,
               "signer": report.0.signer, "notes": d.notes}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(AddedAppDownload {
        download: done.into(),
        desktop,
        android,
    }))
}
