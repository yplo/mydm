// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A feed (or GitHub's raw host) that answers 429: a short Retry-After is waited out and the
//! request repeated; a long one, or one that keeps coming, is reported as rate limited so staging
//! tries again at its next check instead of failing the conversion for good.

use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    Router,
};
use mdm_feeds::{fetch, FeedClient, FeedConfig, FeedError, FeedKind};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[derive(Clone)]
struct Limit {
    hits: Arc<AtomicUsize>,
    /// Requests answered 429 before the first 200.
    limited: usize,
    retry_after: &'static str,
}

async fn answer(State(l): State<Limit>) -> impl IntoResponse {
    let n = l.hits.fetch_add(1, Ordering::SeqCst);
    if n < l.limited {
        let mut h = HeaderMap::new();
        h.insert("retry-after", HeaderValue::from_static(l.retry_after));
        return (StatusCode::TOO_MANY_REQUESTS, h, "slow down").into_response();
    }
    (StatusCode::OK, "payload").into_response()
}

async fn serve(limited: usize, retry_after: &'static str) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let app = Router::new().fallback(answer).with_state(Limit {
        hits: hits.clone(),
        limited,
        retry_after,
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, hits)
}

fn client(base: &str) -> FeedClient {
    FeedClient::new(
        FeedKind::NugetV2,
        FeedConfig {
            kind: Some(FeedKind::NugetV2),
            url: format!("{base}/api/v2/"),
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn short_rate_limits_are_waited_out() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (base, hits) = serve(1, "1").await;
    let d = fetch::download(
        &client(&base),
        &format!("{base}/api/v2/package/a/1"),
        1 << 20,
    )
    .await
    .unwrap();
    assert_eq!(d.bytes, b"payload");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn long_or_repeated_rate_limits_are_reported() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // Asks for an hour: not waited for at all.
    let (base, hits) = serve(usize::MAX, "3600").await;
    let e = fetch::download(&client(&base), &format!("{base}/api/v2/x"), 1 << 20)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            e,
            FeedError::RateLimited {
                retry_after: 3600,
                ..
            }
        ),
        "{e}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // Short waits, but it never lets up: two waits, then reported.
    let (base, hits) = serve(usize::MAX, "1").await;
    let e = fetch::download(&client(&base), &format!("{base}/api/v2/y"), 1 << 20)
        .await
        .err()
        .unwrap();
    assert!(matches!(e, FeedError::RateLimited { .. }), "{e}");
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[test]
fn which_answers_are_rate_limits() {
    let mut h = reqwest::header::HeaderMap::new();
    assert_eq!(mdm_feeds::rate_limit_wait(429, &h, 0), Some(30));
    assert_eq!(mdm_feeds::rate_limit_wait(403, &h, 0), None);
    h.insert("x-ratelimit-remaining", "0".parse().unwrap());
    h.insert("x-ratelimit-reset", "1100".parse().unwrap());
    assert_eq!(mdm_feeds::rate_limit_wait(403, &h, 1000), Some(100));
    h.insert("retry-after", "7".parse().unwrap());
    assert_eq!(mdm_feeds::rate_limit_wait(429, &h, 1000), Some(7));
    assert_eq!(mdm_feeds::rate_limit_wait(200, &h, 1000), None);
}
