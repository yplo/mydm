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

/// `GET /api/v1/store-icons`: the App Store icon sets and category kinds
/// (`mdm_core::store_icons`), for the console's set picker.
pub async fn store_icon_sets() -> Json<serde_json::Value> {
    Json(json!({
        "sets": mdm_core::store_icons::SETS,
        "kinds": mdm_core::store_icons::KINDS,
        "extra": mdm_core::store_icons::EXTRA,
    }))
}

/// `GET /api/v1/store-icons/{set}/{kind}`: one bundled category icon (PNG), for the preview.
pub async fn store_icon(Path((set, kind)): Path<(String, String)>) -> ApiResult<Response> {
    let set = set.trim_end_matches(".png");
    let kind = kind.trim_end_matches(".png");
    let known = mdm_core::store_icons::KINDS.contains(&kind)
        || mdm_core::store_icons::EXTRA.contains(&kind);
    if !mdm_core::store_icons::SETS.contains(&set) || !known {
        return Err(ApiError::NotFound);
    }
    Ok((
        [
            (header::CONTENT_TYPE, "image/png".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'".to_string(),
            ),
            (header::CACHE_CONTROL, "private, max-age=86400".to_string()),
        ],
        mdm_core::store_icons::png_in(set, kind).to_vec(),
    )
        .into_response())
}

/// `GET /api/v1/store-icons/packs/{set}`: a built-in set's icon package (`.mdmicons`), to
/// download as the starting point of an admin's own package (`mdm.agent_ui@1`
/// `store_icon_pack`).
pub async fn store_icon_pack(Path(set): Path<String>) -> ApiResult<Response> {
    let set = set.trim_end_matches(".mdmicons");
    let Some(bytes) = mdm_core::store_icons::SETS
        .contains(&set)
        .then(|| mdm_core::store_icons::pack(set))
        .flatten()
    else {
        return Err(ApiError::NotFound);
    };
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"mydm-icons-{set}.mdmicons\""),
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::CACHE_CONTROL, "private, max-age=86400".to_string()),
        ],
        bytes.to_vec(),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn store_icons_are_served_by_set_and_kind() {
        let r = store_icon(Path(("metro".into(), "office".into())))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert!(store_icon(Path(("metro".into(), "../x".into())))
            .await
            .is_err());
        assert!(store_icon(Path(("vista".into(), "office".into())))
            .await
            .is_err());
        let p = store_icon_pack(Path("wacky.mdmicons".into()))
            .await
            .unwrap();
        assert_eq!(p.status(), StatusCode::OK);
        assert!(store_icon_pack(Path("../x".into())).await.is_err());
    }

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

/// The demo's MyDM theme (owner, 5 Dec 2026: "For demo, default it to a configured theme"):
/// rolling hills under a blue sky with the MyDM mark, drawn from code (never an OS vendor's
/// artwork), `w` x `h` pixels. Wallpaper, lock screen and screensaver of the demo groups.
pub fn demo_theme_svg(w: u32, h: u32) -> String {
    let (wf, hf) = (w as f32, h as f32);
    let hill = |base: f32, amp: f32, phase: f32, colour: &str| {
        let mut d = format!("M0 {hf}");
        let steps = 48;
        for i in 0..=steps {
            let x = wf * i as f32 / steps as f32;
            let y = hf * base + hf * amp * ((x / wf) * 6.2 + phase).sin();
            d.push_str(&format!(" L{x:.1} {y:.1}"));
        }
        d.push_str(&format!(" L{wf} {hf} Z"));
        format!(r#"<path d="{d}" fill="{colour}"/>"#)
    };
    // The mark: a rounded square with a monitor and a phone, as in the app icon.
    let s = hf.min(wf) * 0.12;
    let (mx, my) = (wf * 0.08, hf * 0.08);
    let k = s / 32.0;
    let mark = format!(
        r##"<g transform="translate({mx:.1} {my:.1}) scale({k:.4})"><rect width="32" height="32" rx="8" fill="#3f6be5"/><g fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M14 17H8a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v2"/><path d="M14 23v-4M11 23h6"/><rect x="20" y="16" width="6" height="10" rx="2"/></g></g>"##
    );
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}"><defs><linearGradient id="sky" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2a5bd7"/><stop offset="1" stop-color="#8fc3ea"/></linearGradient></defs><rect width="{w}" height="{h}" fill="url(#sky)"/><circle cx="{:.1}" cy="{:.1}" r="{:.1}" fill="#ffeaa8"/>{}{}{}{mark}</svg>"##,
        wf * 0.82,
        hf * 0.2,
        hf.min(wf) * 0.07,
        hill(0.62, 0.05, 0.0, "#4a9a6e"),
        hill(0.72, 0.06, 1.3, "#367f5c"),
        hill(0.82, 0.05, 2.1, "#25664b"),
    )
}

/// [`demo_theme_svg`] as a PNG.
pub fn demo_theme_png(w: u32, h: u32) -> anyhow::Result<Vec<u8>> {
    use resvg::tiny_skia::{Pixmap, Transform};
    let tree =
        resvg::usvg::Tree::from_str(&demo_theme_svg(w, h), &resvg::usvg::Options::default())?;
    let mut p = Pixmap::new(w, h).ok_or_else(|| anyhow::anyhow!("image size"))?;
    resvg::render(&tree, Transform::identity(), &mut p.as_mut());
    Ok(p.encode_png()?)
}

#[cfg(test)]
mod demo_theme_tests {
    #[test]
    fn the_demo_theme_renders_as_png_images() {
        for (w, h) in [(1920, 1080), (1080, 1920)] {
            let png = super::demo_theme_png(w, h).unwrap();
            assert_eq!(super::sniff(&png), Some("image/png"));
            // Width and height from the IHDR chunk.
            assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), w);
            assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), h);
        }
    }
}
