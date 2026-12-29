// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Helpers shared by the HTTP services (`mdm-api`, `mdm-device`).

pub mod codesign;
pub mod guard;
pub mod proxy_cert;
pub mod serve;
pub mod served;
pub mod tls;

use axum::{
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

/// This server's version, set at build time through `MDM_AGENT_VERSION`
/// (`scripts/server-version.sh`): `26.12.2` in a release's image, the commit's date and hash
/// (`26.12.12+g81f4f63`) in any other image or lab server, the workspace version in a plain
/// `cargo build` (asking git here would build every service again after each commit). Only for
/// signed-in callers.
pub const SERVER_VERSION: &str = match option_env!("MDM_AGENT_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

/// Error returned by every handler. Internal errors are logged and reported
/// to the client only as a generic `internal` error.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("missing or invalid credentials")]
    Unauthorized,
    #[error("{message}")]
    Forbidden {
        code: &'static str,
        message: &'static str,
    },
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Conflict(String),
    /// `If-Match` named an older version (`412`).
    #[error("{0}")]
    PreconditionFailed(String),
    #[error("{0}")]
    Unavailable(String),
    /// 429: too many requests of this kind are waiting; try again shortly.
    #[error("{0}")]
    TooManyRequests(String),
    /// `503 busy`: come back after this many seconds (contract §37).
    #[error("the server is busy; come back later")]
    Busy(u64),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match &self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized", self.to_string()),
            ApiError::Forbidden { code, message } => {
                (StatusCode::FORBIDDEN, *code, (*message).to_string())
            }
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not_found", self.to_string()),
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m.clone()),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, "conflict", m.clone()),
            ApiError::PreconditionFailed(m) => (
                StatusCode::PRECONDITION_FAILED,
                "precondition_failed",
                m.clone(),
            ),
            ApiError::Unavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable", m.clone()),
            ApiError::Busy(_) => (StatusCode::SERVICE_UNAVAILABLE, "busy", self.to_string()),
            ApiError::TooManyRequests(m) => {
                (StatusCode::TOO_MANY_REQUESTS, "rate_limited", m.clone())
            }
            ApiError::Db(e) => {
                tracing::error!(error = %e, "database error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "internal error".into(),
                )
            }
            ApiError::Internal(e) => {
                tracing::error!(error = %e, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "internal error".into(),
                )
            }
        };
        let mut resp = (
            status,
            Json(json!({ "error": { "code": code, "message": message } })),
        )
            .into_response();
        if let ApiError::Busy(secs) = &self {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, (*secs).max(1).into());
        }
        if status == StatusCode::UNAUTHORIZED {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                "Bearer".parse().expect("static header"),
            );
        }
        resp
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// The token from an `Authorization: Bearer <token>` header.
pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

/// Middleware: tag every response of a versioned router with
/// `MDM-API-Version: <major>`. Use as
/// `.layer(axum::middleware::map_response(version_header::<1>))`.
pub async fn version_header<const V: u32>(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        HeaderName::from_static("mdm-api-version"),
        HeaderValue::from(V),
    );
    resp
}

/// Mark a response as coming from a deprecated version: `Deprecation: true`
/// and `Sunset: <HTTP date>` (RFC 8594). Wrap in a small async fn and add it
/// with `map_response` on the old version's router when it is deprecated.
pub fn mark_deprecated(resp: &mut Response, sunset_http_date: &'static str) {
    resp.headers_mut().insert(
        HeaderName::from_static("deprecation"),
        HeaderValue::from_static("true"),
    );
    resp.headers_mut().insert(
        HeaderName::from_static("sunset"),
        HeaderValue::from_static(sunset_http_date),
    );
}

/// Clamp a `limit` query parameter to 1..=1000, default 50 (the console offers up to 1000 rows).
pub fn page_limit(limit: Option<i64>) -> i64 {
    limit.unwrap_or(50).clamp(1, 1000)
}

/// Rows to skip (`offset` query parameter of lists with numbered pages), never negative.
pub fn page_offset(offset: Option<i64>) -> i64 {
    offset.unwrap_or(0).max(0)
}

/// Reject strings over `max` characters with a 400.
pub fn check_len(field: &str, value: Option<&str>, max: usize) -> ApiResult<()> {
    match value {
        Some(v) if v.chars().count() > max => Err(ApiError::BadRequest(format!(
            "`{field}` is longer than {max} characters"
        ))),
        _ => Ok(()),
    }
}

/// Logs to stderr, filtered by `RUST_LOG` (default `info`).
pub fn init_tracing() {
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

/// Resolves on Ctrl-C or SIGTERM (sent by the supervisor or Docker).
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bearer() {
        let mut h = HeaderMap::new();
        assert_eq!(bearer(&h), None);
        h.insert(header::AUTHORIZATION, "Bearer abc".parse().unwrap());
        assert_eq!(bearer(&h), Some("abc"));
        h.insert(header::AUTHORIZATION, "bearer  abc ".parse().unwrap());
        assert_eq!(bearer(&h), Some("abc"));
        h.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(bearer(&h), None);
        h.insert(header::AUTHORIZATION, "Bearer ".parse().unwrap());
        assert_eq!(bearer(&h), None);
    }
}
