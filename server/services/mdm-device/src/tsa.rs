// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `POST /pki/tsa`: MyDM's RFC 3161 time-stamping authority for other tools
//! (docs/design/code-signing.md; owner, 16 Dec 2026: "also allow local timestamping"). Off until
//! `codesign.tsa_public` is on; the server's own signing uses the authority in-process either way.
//!
//! Public like a CRL: a time stamp only says that a digest existed at a time, signed with the
//! time-stamping certificate under the MyDM root. The public-route rate limit applies.

use crate::AppState;
use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use mdm_http::codesign::NotReady;
use mdm_http::{ApiError, ApiResult};

/// Largest request taken (a SHA-512 request with a policy and nonce is about 120 bytes).
const MAX_REQUEST: usize = 4096;

pub async fn stamp(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let tenant = mdm_core::DEFAULT_TENANT_ID;
    let values = st.settings.get(&st.pool, tenant).await?;
    if !values.bool("codesign.tsa_public") {
        return Err(ApiError::NotFound);
    }
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !ct.starts_with("application/timestamp-query") {
        return Err(ApiError::BadRequest(
            "send an RFC 3161 request as application/timestamp-query".into(),
        ));
    }
    if body.is_empty() || body.len() > MAX_REQUEST {
        return Err(ApiError::BadRequest("not a time-stamp request".into()));
    }
    let publisher = mdm_http::codesign::publisher_name(&values);
    let family = mdm_http::codesign::family(&st.pool, tenant, &values).await?;
    let kek = st.kek.as_ref();
    let authority = mdm_http::codesign::authority(&st.pool, kek, tenant, family, &publisher)
        .await
        .map_err(|e| match e {
            NotReady::NoCa | NotReady::NoCaLeft(..) | NotReady::NoKek => {
                ApiError::Unavailable(e.to_string())
            }
            NotReady::Other(e) => ApiError::Internal(e),
        })?;
    let reply = authority.respond(&body, chrono::Utc::now());
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/timestamp-reply")],
        reply,
    )
        .into_response())
}
