// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Downloads from the content store (PLAN.md "Offline content"). Devices fetch blobs by SHA-256
//! and check the hash themselves; the server only serves blobs registered to the device's tenant.
//! Agent APKs named in a QR code are public by hash: before enrollment the phone has no
//! credential, and the QR's signature checksum protects the download (ARCHITECTURE.md §6.1).

use crate::{AppState, AuthedDevice};
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use mdm_db::apps;
use mdm_http::{ApiError, ApiResult};

async fn serve(st: &AppState, sha256: &str, media_type: &str) -> ApiResult<Response> {
    let store = st.content.as_ref().ok_or(ApiError::NotFound)?;
    let file = store.open(sha256).await.ok_or(ApiError::NotFound)?;
    let len = file
        .metadata()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .len();
    let body = Body::from_stream(tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024));
    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(media_type)
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    h.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{sha256}\""))
            .map_err(|e| ApiError::Internal(e.into()))?,
    );
    // Content-addressed: the bytes behind a hash never change.
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=31536000, immutable"),
    );
    Ok(resp)
}

/// `GET /device/v1/content/{sha256}`
pub async fn device_download(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Path(sha256): Path<String>,
) -> ApiResult<Response> {
    if !mdm_content::is_sha256(&sha256) {
        return Err(ApiError::NotFound);
    }
    let blob = apps::blob(&st.pool, dev.tenant_id, &sha256)
        .await?
        .ok_or(ApiError::NotFound)?;
    serve(&st, &sha256, &blob.media_type).await
}

/// `GET /mdm/agent/android/{sha256}.apk`: the agent APK a provisioning QR points at.
pub async fn agent_apk(
    State(st): State<AppState>,
    Path(file): Path<String>,
) -> ApiResult<Response> {
    let sha256 = file.strip_suffix(".apk").ok_or(ApiError::NotFound)?;
    if !mdm_content::is_sha256(sha256) || !apps::is_release_blob(&st.pool, sha256).await? {
        return Err(ApiError::NotFound);
    }
    serve(&st, sha256, "application/vnd.android.package-archive").await
}

/// `GET /mdm/agent/{sha256}`: a published Windows or Linux agent package, public like the Android
/// release APK (the install scripts fetch it before the device has credentials and check its hash).
pub async fn agent_package(
    State(st): State<AppState>,
    Path(sha256): Path<String>,
) -> ApiResult<Response> {
    if !mdm_content::is_sha256(&sha256) {
        return Err(ApiError::NotFound);
    }
    if !apps::is_release_blob(&st.pool, &sha256).await? && !fetch_listed(&st, &sha256).await? {
        return Err(ApiError::NotFound);
    }
    serve(&st, &sha256, "application/octet-stream").await
}

/// A package the publisher's signed index lists but the server hasn't stored yet: ask for it
/// (staging downloads it from the internet, mdm-api copies it from the image's bundle) and wait
/// up to two minutes, so the install script or agent that asked gets it in this request
/// (PLAN.md, "Agent and server updates from the console"). `false`: not listed. Still not there
/// after the wait: `503` with `Retry-After`.
async fn fetch_listed(st: &AppState, sha256: &str) -> ApiResult<bool> {
    use mdm_db::agent_updates as au;
    let Some((tenant_id, _)) = au::package_any_tenant(&st.pool, sha256).await? else {
        return Ok(false);
    };
    let mut conn = st.pool.acquire().await?;
    au::want(&mut conn, tenant_id, sha256, "download").await?;
    drop(conn);
    for _ in 0..60 {
        if apps::is_release_blob(&st.pool, sha256).await? {
            return Ok(true);
        }
        let p = au::package(&st.pool, tenant_id, sha256).await?;
        if p.as_ref().is_some_and(|p| p.state == "failed") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    Err(ApiError::Unavailable(
        "the agent package is being downloaded; try again in a minute".into(),
    ))
}

/// `GET /mdm/a/{prefix}`: the short form of `/mdm/agent/android/{sha256}.apk` used in provisioning
/// QR codes (12+ hex of the hash).
pub async fn agent_apk_short(
    State(st): State<AppState>,
    Path(prefix): Path<String>,
) -> ApiResult<Response> {
    if prefix.len() < 12 || prefix.len() > 64 || !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::NotFound);
    }
    let sha = apps::android_release_by_prefix(&st.pool, &prefix.to_ascii_lowercase())
        .await?
        .ok_or(ApiError::NotFound)?;
    serve(&st, &sha, "application/vnd.android.package-archive").await
}
