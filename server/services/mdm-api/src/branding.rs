// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Branding images (PLAN.md, "Branding images"): the wallpapers, lock screens, screensaver and
//! logos of `desktop.branding@1` and `android.branding@1`. Policy authors upload them here (only
//! PNG, JPEG and BMP, checked by their first bytes) and the console shows them back; they land in
//! the ordinary content store and are referenced by SHA-256 like every other content.

use crate::apps::{content_err, store};
use crate::AppState;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use mdm_db::{apps, audit};
use mdm_http::{ApiError, ApiResult};
use serde_json::json;

/// The largest image accepted (the setting schemas allow 50 MB for a wallpaper).
pub const MAX_IMAGE: usize = 50 * 1024 * 1024;

/// Media type of an image from its first bytes; `None` for anything else.
pub fn sniff(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if b.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if b.starts_with(b"BM") && b.len() > 54 {
        Some("image/bmp")
    } else {
        None
    }
}

/// `POST /api/v1/content/images`: the image's bytes in, `{sha256, size, …}` out. Optional
/// `X-Filename`. Anything that isn't a PNG, JPEG or BMP is refused before it is stored.
pub async fn upload_image(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<apps::Blob>)> {
    if body.len() > MAX_IMAGE {
        return Err(ApiError::BadRequest("images are limited to 50 MB".into()));
    }
    let media = sniff(&body).ok_or_else(|| {
        ApiError::BadRequest("only PNG, JPEG and BMP images can be uploaded here".into())
    })?;
    let filename = headers
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control() && !matches!(c, '/' | '\\'))
                .take(100)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty());
    let stored = store(&st)?
        .put_bytes(&body, MAX_IMAGE as u64)
        .await
        .map_err(content_err)?;
    if let Some(expect) = headers
        .get("x-content-sha256")
        .and_then(|v| v.to_str().ok())
    {
        if !expect.eq_ignore_ascii_case(&stored.sha256) {
            return Err(ApiError::BadRequest(format!(
                "the image arrived with SHA-256 {}, not {expect}",
                stored.sha256
            )));
        }
    }
    let mut tx = st.pool.begin().await?;
    let blob = apps::register_blob(
        &mut tx,
        st.tenant_id,
        &stored.sha256,
        stored.size as i64,
        media,
        filename.as_deref(),
        &crate::rbac::actor(),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "content.upload",
        &format!("content:{}", stored.sha256),
        json!({"size": stored.size, "media_type": media, "filename": filename, "kind": "image"}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(blob)))
}

/// `GET /api/v1/content/images/{sha256}`: an image of this tenant's content store, for the
/// console's preview. Only blobs that are images by their bytes are served, with headers that
/// stop a browser from treating them as anything else.
pub async fn get_image(
    State(st): State<AppState>,
    Path(sha256): Path<String>,
) -> ApiResult<Response> {
    use tokio::io::AsyncReadExt;
    let sha256 = sha256.to_ascii_lowercase();
    if !mdm_content::is_sha256(&sha256) {
        return Err(ApiError::NotFound);
    }
    apps::blob(&st.pool, st.tenant_id, &sha256)
        .await?
        .ok_or(ApiError::NotFound)?;
    let f = store(&st)?.open(&sha256).await.ok_or(ApiError::NotFound)?;
    let mut bytes = Vec::new();
    f.take(MAX_IMAGE as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let media = sniff(&bytes)
        .filter(|_| bytes.len() <= MAX_IMAGE)
        .ok_or(ApiError::NotFound)?;
    Ok((
        [
            (header::CONTENT_TYPE, media.to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'".to_string(),
            ),
            (header::CACHE_CONTROL, "private, max-age=86400".to_string()),
            (header::ETAG, format!("\"{sha256}\"")),
        ],
        bytes,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_images_pass() {
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\n...."), Some("image/png"));
        assert_eq!(sniff(&[0xff, 0xd8, 0xff, 0xe1]), Some("image/jpeg"));
        let mut bmp = b"BM".to_vec();
        bmp.resize(80, 0);
        assert_eq!(sniff(&bmp), Some("image/bmp"));
        assert_eq!(sniff(b"<svg xmlns="), None);
        assert_eq!(sniff(b"<html>"), None);
        assert_eq!(sniff(b"BM"), None);
    }
}
