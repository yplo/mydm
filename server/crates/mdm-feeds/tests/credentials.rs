// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The feed credential goes only to the configured host and port: not through a redirect to
//! another port, and not to download links the feed hands out (PLAN.md, "Upstream updates",
//! Security).

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect},
    routing::get,
    Router,
};
use mdm_feeds::{fetch, FeedClient, FeedConfig, FeedKind};
use std::sync::{Arc, Mutex};

type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

async fn record(
    State(seen): State<Seen>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> impl IntoResponse {
    let key = headers
        .get("x-nuget-apikey")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    seen.lock().unwrap().push((uri.path().to_string(), key));
    (StatusCode::OK, "payload")
}

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

#[tokio::test]
async fn credential_stays_on_the_feed_host() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let seen: Seen = Arc::default();
    let other = serve(Router::new().fallback(record).with_state(seen.clone())).await;
    let target = format!("{other}/stolen");
    let feed = serve(
        Router::new()
            .route(
                "/api/v2/moved",
                get(move || async move { Redirect::temporary(&target) }),
            )
            .fallback(record)
            .with_state(seen.clone()),
    )
    .await;
    let c = FeedClient::new(
        FeedKind::NugetV2,
        FeedConfig {
            kind: Some(FeedKind::NugetV2),
            url: format!("{feed}/api/v2/"),
            credential: Some("secret-key".into()),
            ..Default::default()
        },
    );
    // On the feed itself: sent.
    fetch::download(&c, &format!("{feed}/api/v2/package/a/1"), 1 << 20)
        .await
        .unwrap();
    // A redirect to another port is followed without the key (a package CDN).
    fetch::download(&c, &format!("{feed}/api/v2/moved"), 1 << 20)
        .await
        .unwrap();
    // A link the feed hands out to another host:port: fetched without the key.
    fetch::download(&c, &format!("{other}/installer.exe"), 1 << 20)
        .await
        .unwrap();
    // Plain HTTP to a host that isn't the lab feed's: refused outright.
    assert!(
        fetch::download(&c, "http://example.com/installer.exe", 1 << 20)
            .await
            .is_err()
    );
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen[0],
        (
            "/api/v2/package/a/1".to_string(),
            Some("secret-key".to_string())
        )
    );
    assert!(seen.contains(&("/stolen".to_string(), None)), "{seen:?}");
    assert!(
        !seen.iter().any(|(p, k)| p == "/stolen" && k.is_some()),
        "{seen:?}"
    );
    assert_eq!(seen.last().unwrap(), &("/installer.exe".to_string(), None));
}
