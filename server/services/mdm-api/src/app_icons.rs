// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons of installed apps (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec:
//! icons of installed apps"): reads what devices sent and draws it again, and gives the console the
//! icon for an entry of an app list. Nothing here ever reaches the catalog, a policy or an App
//! Store: a device can send any picture it likes.

use crate::package_icons::{read_picture, Reading};
use crate::AppState;
use axum::extract::{Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use mdm_core::app_icon;
use mdm_db::reported_icons as db;
use mdm_http::{check_len, ApiError, ApiResult};
use serde::Deserialize;
use std::time::Duration;

/// Most pictures read in one go.
const ROUND: i64 = 200;

/// Read the pictures that wait. Returns how many were read.
pub async fn round(st: &AppState) -> anyhow::Result<usize> {
    let waiting = db::uploads(&st.pool, st.tenant_id, ROUND).await?;
    let mut n = 0;
    for (icon, picture) in waiting {
        let png = match read_picture(&picture).await {
            Reading::Done(png) => png,
            Reading::Failed(why) | Reading::Short(why) => {
                tracing::info!(icon, why, "a reported app icon can't be read");
                None
            }
            Reading::Later(why) => {
                tracing::warn!(icon, why, "reported app icons");
                break;
            }
        };
        db::record(&st.pool, st.tenant_id, &icon, png.as_deref()).await?;
        n += 1;
    }
    Ok(n)
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            if let Err(e) = round(&st).await {
                tracing::warn!(error = %e, "reported app icons");
            }
        }
    });
}

/// Whether reported icons are asked for and shown (setting `inventory.app_icons`).
pub async fn on(st: &AppState) -> ApiResult<bool> {
    let s = st.settings.get(&st.pool, st.tenant_id).await?;
    Ok(s.bool("inventory.app_icons"))
}

#[derive(Deserialize)]
pub struct IconQuery {
    /// `icon` of an entry of an app list.
    icon: Option<String>,
    platform: Option<mdm_core::Platform>,
    name: Option<String>,
}

/// `GET /api/v1/installed-apps/icon`: the icon devices reported (`icon`), or MyDM's drawing for an
/// app of this `platform` and `name`.
pub async fn installed_app_icon(
    State(st): State<AppState>,
    Query(q): Query<IconQuery>,
) -> ApiResult<Response> {
    check_len("name", q.name.as_deref(), 500)?;
    let own = match q.icon.as_deref() {
        Some(i) if !app_icon::is_hash(i) => {
            return Err(ApiError::BadRequest("icon: a SHA-256".into()))
        }
        Some(i) if on(&st).await? => db::png(&st.pool, st.tenant_id, i)
            .await?
            .map(|png| (i.to_string(), png)),
        _ => None,
    };
    // The device may still send it: the drawing isn't kept for long then.
    let keep = if own.is_none() && q.icon.is_some() {
        "private, max-age=60"
    } else {
        "private, max-age=86400"
    };
    let (tag, png) = own.unwrap_or_else(|| {
        let platform = q.platform.map_or("windows", |p| p.as_str());
        let name = q.name.as_deref().unwrap_or_default();
        let (set, kind, png) = crate::apps::generic_icon(platform, name, None);
        (format!("{set}-{kind}"), png.to_vec())
    });
    Ok((
        [
            (header::CONTENT_TYPE, "image/png".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'".to_string(),
            ),
            (header::CACHE_CONTROL, keep.to_string()),
            (header::ETAG, format!("\"{tag}\"")),
        ],
        png,
    )
        .into_response())
}
