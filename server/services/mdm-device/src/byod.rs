// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Personal phone enrollment page (docs/design/android-management-modes.md, "Build spec: work
//! profiles"; contract §31): `GET /mdm/byod` explains what the organisation can and can't see and
//! hands the enrollment details from the link's fragment to the app; `GET /mdm/byod/app.apk`
//! serves the current offline Android agent. Both public and static: the page holds no data and
//! the token never reaches the server, because browsers don't send fragments.

use crate::AppState;
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use mdm_http::{ApiError, ApiResult};

const PAGE: &str = include_str!("byod.html");

/// `GET /mdm/byod`.
pub async fn page() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; \
                 base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
        ],
        PAGE,
    )
}

/// `GET /mdm/byod/app.apk`: the current offline Android agent of the default tenant.
pub async fn apk(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
) -> ApiResult<Response> {
    let rel =
        mdm_db::apps::current_release(&st.pool, mdm_core::DEFAULT_TENANT_ID, "android", "offline")
            .await?
            .ok_or(ApiError::NotFound)?;
    crate::content::serve_apk(&st, &rel.sha256, &headers).await
}
