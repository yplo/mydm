// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Downloads from the content store (PLAN.md "Offline content"). Devices fetch blobs by SHA-256
//! and check the hash themselves; the server only serves blobs registered to the device's tenant.
//! Agent APKs named in a QR code are public by hash: before enrollment the phone has no
//! credential, and the QR's signature checksum protects the download (ARCHITECTURE.md §7.1).

use crate::pass_through::{self as pass, Source};
use crate::{AppState, AuthedDevice};
use axum::http::HeaderMap;
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use mdm_db::apps;
use mdm_http::{ApiError, ApiResult};
use uuid::Uuid;

/// The bytes of a blob and its size: from the content store, or (pass-through, PLAN.md
/// "Pass-through downloads") fetched from upstream through staging into the cache. `tenant`:
/// the caller's; `None` for WSUS file links, which name only the hash.
pub(crate) async fn source(
    st: &AppState,
    tenant: Option<Uuid>,
    sha256: &str,
) -> ApiResult<Option<(Source, u64)>> {
    if let Some(store) = &st.content {
        if let Some(f) = store.open(sha256).await {
            let len = f
                .metadata()
                .await
                .map_err(|e| ApiError::Internal(e.into()))?
                .len();
            return Ok(Some((Source::File(f), len)));
        }
    }
    let Some(pt) = &st.pass_through else {
        return Ok(None);
    };
    let up = match tenant {
        Some(t) => mdm_db::pass_through::upstream(&st.pool, t, sha256)
            .await?
            .map(|u| (t, u)),
        None => mdm_db::pass_through::upstream_any(&st.pool, sha256).await?,
    };
    let Some((t, u)) = up else {
        return Ok(None);
    };
    let cache_gb = st
        .settings
        .get(&st.pool, t)
        .await?
        .int("content.pass_through_cache_gb");
    let size = u.size.max(0) as u64;
    let src = pt
        .open(t, sha256, size, cache_gb.max(0) as u64 * 1024 * 1024 * 1024)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(Some((src, size)))
}

/// Answer with a blob's bytes: the whole file, or one `bytes=` range (`206`).
pub(crate) fn respond(
    src: Source,
    size: u64,
    sha256: &str,
    media_type: &str,
    headers: &HeaderMap,
    head: bool,
) -> Response {
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| crate::wsus::parse_range(v, size));
    let (status, start, end) = match range {
        Some(Ok((s, e))) => (StatusCode::PARTIAL_CONTENT, s, e),
        Some(Err(())) => {
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(header::CONTENT_RANGE, format!("bytes */{size}"))],
            )
                .into_response()
        }
        None => (StatusCode::OK, 0, size.saturating_sub(1)),
    };
    let len = if size == 0 { 0 } else { end - start + 1 };
    let mut b = Response::builder()
        .status(status)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_str(media_type)
                .unwrap_or(HeaderValue::from_static("application/octet-stream")),
        )
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, len)
        .header(
            header::ETAG,
            HeaderValue::from_str(&format!("\"{sha256}\""))
                .unwrap_or(HeaderValue::from_static("\"\"")),
        )
        // Content-addressed: the bytes behind a hash never change.
        .header(
            header::CACHE_CONTROL,
            "private, max-age=31536000, immutable",
        );
    if status == StatusCode::PARTIAL_CONTENT {
        b = b.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{size}"));
    }
    if head || len == 0 {
        return b.body(Body::empty()).unwrap_or_default();
    }
    b.body(Body::from_stream(pass::stream(src, start, len)))
        .unwrap_or_default()
}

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

/// `GET /device/v1/content/{sha256}` (with byte ranges; upstream blobs through pass-through)
pub async fn device_download(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Path(sha256): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if !mdm_content::is_sha256(&sha256) {
        return Err(ApiError::NotFound);
    }
    let blob = apps::blob(&st.pool, dev.tenant_id, &sha256)
        .await?
        .ok_or(ApiError::NotFound)?;
    let (src, size) = source(&st, Some(dev.tenant_id), &sha256)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(respond(
        src,
        size,
        &sha256,
        &blob.media_type,
        &headers,
        false,
    ))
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

/// An Android agent APK from the content store (the personal phone page's download).
pub async fn serve_apk(st: &AppState, sha256: &str) -> ApiResult<Response> {
    serve(st, sha256, "application/vnd.android.package-archive").await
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
