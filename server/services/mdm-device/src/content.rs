// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Downloads from the content store (PLAN.md "Offline content"). Devices fetch blobs by SHA-256
//! and check the hash themselves; the server serves a device only blobs registered to its tenant
//! that something sent to that device names ([`may_download`]): the policies of its own group,
//! its open commands and unfinished script runs, or a current agent package.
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
use mdm_db::{apps, content_access, devices, policies};
use mdm_http::{ApiError, ApiResult};
use serde_json::Value;
use std::collections::BTreeSet;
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

/// The answer with `slot` held by its body: given back when the last byte is out, or when the
/// device disconnects and the body is dropped.
fn holding(resp: Response, slot: crate::pacing::Slot) -> Response {
    resp.map(|body| {
        Body::from_stream(futures_util::stream::unfold(
            (body.into_data_stream(), slot),
            |(mut body, slot)| async move {
                use futures_util::StreamExt;
                body.next().await.map(|chunk| (chunk, (body, slot)))
            },
        ))
    })
}

/// A public download from the content store, with byte ranges: a phone's download manager resumes
/// an interrupted agent download with `Range`, and a `200` to that ends the download with
/// "cannot resume" (QR spike, docs/design/android-kiosk-mode-and-qr-provisioning.md).
async fn serve(
    st: &AppState,
    sha256: &str,
    media_type: &str,
    headers: &HeaderMap,
) -> ApiResult<Response> {
    let store = st.content.as_ref().ok_or(ApiError::NotFound)?;
    let file = store.open(sha256).await.ok_or(ApiError::NotFound)?;
    let len = file
        .metadata()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .len();
    // A resumed download names the file it began with (`If-Match`); `/mdm/byod/app.apk` may have
    // moved on to a newer release since, and mixing the two files' bytes is never right.
    let moved = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() != "*" && !v.contains(sha256));
    if moved {
        return Ok(respond(
            Source::File(file),
            len,
            sha256,
            media_type,
            &HeaderMap::new(),
            false,
        ));
    }
    Ok(respond(
        Source::File(file),
        len,
        sha256,
        media_type,
        headers,
        false,
    ))
}

/// Every content hash in a value (payloads name content by SHA-256, lowercased here).
pub(crate) fn hashes_in(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
            out.insert(s.to_ascii_lowercase());
        }
        Value::Array(a) => a.iter().for_each(|x| hashes_in(x, out)),
        Value::Object(o) => o.values().for_each(|x| hashes_in(x, out)),
        _ => {}
    }
}

/// The content hashes a stored signed envelope's payload names (nothing when it doesn't parse).
pub(crate) fn envelope_hashes(env: Value, out: &mut BTreeSet<String>) {
    if let Some(p) = serde_json::from_value::<mdm_core::envelope::Envelope>(env)
        .ok()
        .and_then(|e| e.payload_bytes().ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    {
        hashes_in(&p, out);
    }
}

/// Whether a device may download `sha256`: content named by the policies of its own group (the
/// ones the sync serves it, `sync.rs`), by its queued or delivered commands, by its unfinished
/// script runs, or a current agent package. A device can't fetch another group's packages,
/// images or script bodies by hash. Branch edges fetch any blob of their tenant (`edge.rs`).
pub(crate) async fn may_download(
    st: &AppState,
    tenant_id: Uuid,
    device_id: Uuid,
    sha256: &str,
) -> ApiResult<bool> {
    let sha256 = sha256.to_ascii_lowercase();
    if content_access::run_or_agent_blob(&st.pool, tenant_id, device_id, &sha256).await? {
        return Ok(true);
    }
    let mut envelopes = Vec::new();
    // A device without a group gets the group kept for those (MyDM's roots and what admins add).
    let group = match devices::get(&st.pool, tenant_id, device_id).await? {
        Some(d) => {
            mdm_db::root_policy::policy_group(&st.pool, tenant_id, d.device_group_id).await?
        }
        None => None,
    };
    if let Some(group_id) = group {
        if policies::latest_group_manifest(&st.pool, tenant_id, group_id)
            .await?
            .is_some()
        {
            envelopes.extend(policies::assigned_envelopes(&st.pool, tenant_id, group_id).await?);
        }
    }
    envelopes.extend(content_access::open_command_envelopes(&st.pool, tenant_id, device_id).await?);
    let mut named = BTreeSet::new();
    for env in envelopes {
        envelope_hashes(env, &mut named);
        if named.contains(&sha256) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `GET /device/v1/content/{sha256}` (with byte ranges; upstream blobs through pass-through),
/// only for content named for this device ([`may_download`]). With `Mdm-Download: scheduled` it
/// may be told to come back ([`crate::pacing`]).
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
    // Not for this device: the same answer as an unknown hash, so a device learns nothing.
    if !may_download(&st, dev.tenant_id, dev.id, &sha256).await? {
        tracing::info!(device = %dev.id, sha256, "content not named for this device");
        return Err(ApiError::NotFound);
    }
    // Before the source is opened: a pass-through one starts a download of its own.
    let values = st.settings.get(&st.pool, dev.tenant_id).await?;
    let (group, own) = mdm_db::pacing::for_device(&st.pool, dev.tenant_id, dev.id).await?;
    let limit = |key: &str| values.int(key).max(0) as u64;
    let max_group = match own {
        Some(n) => n.max(0) as u64,
        None => limit("content.group_downloads_at_once"),
    };
    let Some(slot) = st.pacer.take(
        (dev.tenant_id, group),
        limit("content.downloads_at_once"),
        max_group,
        crate::pacing::may_wait(&headers),
        std::time::Instant::now(),
    ) else {
        let retry = limit("devices.busy_retry_secs").max(1);
        tracing::debug!(device = %dev.id, ?group, "download waits its turn");
        return Ok(crate::busy::busy_response(retry, rand::random::<f64>()));
    };
    let (src, size) = source(&st, Some(dev.tenant_id), &sha256)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(holding(
        respond(src, size, &sha256, &blob.media_type, &headers, false),
        slot,
    ))
}

/// `GET /mdm/agent/android/{sha256}.apk`: the agent APK a provisioning QR points at.
pub async fn agent_apk(
    State(st): State<AppState>,
    Path(file): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let sha256 = file.strip_suffix(".apk").ok_or(ApiError::NotFound)?;
    if !mdm_content::is_sha256(sha256) || !apps::is_release_blob(&st.pool, sha256).await? {
        return Err(ApiError::NotFound);
    }
    serve(
        &st,
        sha256,
        "application/vnd.android.package-archive",
        &headers,
    )
    .await
}

/// `GET /mdm/agent/{sha256}`: a published Windows or Linux agent package, public like the Android
/// release APK (the install scripts fetch it before the device has credentials and check its hash).
pub async fn agent_package(
    State(st): State<AppState>,
    Path(sha256): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if !mdm_content::is_sha256(&sha256) {
        return Err(ApiError::NotFound);
    }
    if !apps::is_release_blob(&st.pool, &sha256).await? && !fetch_listed(&st, &sha256).await? {
        return Err(ApiError::NotFound);
    }
    serve(&st, &sha256, "application/octet-stream", &headers).await
}

/// A package the publisher's signed index lists but the server hasn't stored yet: ask for it
/// (staging downloads it from the internet, mdm-api copies it from the image's bundle) and wait
/// up to 50 seconds, so the install script or agent that asked usually gets it in this request
/// (PLAN.md, "Agent and server updates from the console"). Reverse proxies end a request after
/// 60 seconds by default, so it never waits longer. `false`: not listed. Still not there after
/// the wait: `503`, which the install scripts and agents try again.
async fn fetch_listed(st: &AppState, sha256: &str) -> ApiResult<bool> {
    use mdm_db::agent_updates as au;
    let Some((tenant_id, _)) = au::package_any_tenant(&st.pool, sha256).await? else {
        return Ok(false);
    };
    let mut conn = st.pool.acquire().await?;
    au::want(&mut conn, tenant_id, sha256, "download").await?;
    drop(conn);
    for _ in 0..25 {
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
pub async fn serve_apk(st: &AppState, sha256: &str, headers: &HeaderMap) -> ApiResult<Response> {
    serve(
        st,
        sha256,
        "application/vnd.android.package-archive",
        headers,
    )
    .await
}

/// `GET /mdm/a/{prefix}`: the short form of `/mdm/agent/android/{sha256}.apk` used in provisioning
/// QR codes (12+ hex of the hash).
pub async fn agent_apk_short(
    State(st): State<AppState>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if prefix.len() < 12 || prefix.len() > 64 || !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::NotFound);
    }
    let sha = apps::android_release_by_prefix(&st.pool, &prefix.to_ascii_lowercase())
        .await?
        .ok_or(ApiError::NotFound)?;
    serve(
        &st,
        &sha,
        "application/vnd.android.package-archive",
        &headers,
    )
    .await
}
