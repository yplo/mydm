// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A feed that asks staging to wait (HTTP 429 with `Retry-After`, as GitHub does without a
//! token): the tracked app is checked again after that wait, not after the feed's
//! `poll_minutes`; the wait is bounded to at least 30 s and at most `poll_minutes`, and a
//! good answer puts the app back on its schedule (mdm_db::app_updates::due_sources,
//! mark_polled). Needs `DATABASE_URL`; each test gets a fresh database.

mod common;
use axum::{
    body::Body,
    extract::State,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use chrono::{DateTime, Duration, SubsecRound, Utc};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

/// What the feed answers: `Some(secs)` = 429 with `Retry-After: secs`, `None` = an empty list.
#[derive(Clone, Default)]
struct Feed {
    limit: Arc<Mutex<Option<u64>>>,
    hits: Arc<Mutex<usize>>,
}

async fn find_by_id(State(f): State<Feed>) -> axum::response::Response {
    *f.hits.lock().unwrap() += 1;
    if let Some(s) = *f.limit.lock().unwrap() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, s.to_string())],
            "slow down",
        )
            .into_response();
    }
    (
        [(header::CONTENT_TYPE, "application/atom+xml")],
        r#"<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata"></feed>"#,
    )
        .into_response()
}

async fn start_feed() -> (Feed, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let feed = Feed::default();
    let app = Router::new()
        .route("/api/v2/FindPackagesById()", get(find_by_id))
        .with_state(feed.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (feed, base)
}

async fn admin(app: &Router, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let s = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn next_poll_at(pool: &PgPool, id: &str) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT next_poll_at FROM app_sources WHERE id = $1::uuid")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_feed_asking_to_wait_is_checked_again_after_that_wait(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let app = mdm_api::router(state);
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        egress: Default::default(),
        max_bytes: 10 << 20,
    };
    let (feed, base) = start_feed().await;
    let (s, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        json!({"name": "Limited feed", "kind": "nuget_v2", "url": format!("{base}/api/v2/"),
               "poll_minutes": 60}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{f}");
    let (s, src) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        json!({"feed_id": f["id"], "package_id": "testapp", "name": "Test App",
               "approval": "manual"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{src}");
    let sid = src["id"].as_str().unwrap().to_string();

    // GitHub's wait without a token: 52 s, longer than staging waits inside one request.
    *feed.limit.lock().unwrap() = Some(52);
    // PostgreSQL keeps microseconds.
    let t0 = Utc::now().trunc_subsecs(6);
    let sum = staging.poll_due(t0).await.unwrap();
    assert_eq!((sum.sources, sum.errors), (1, 1));
    let err: Option<String> =
        sqlx::query_scalar("SELECT last_error FROM app_sources WHERE id = $1::uuid")
            .bind(&sid)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(err.unwrap_or_default().contains("wait 52 s"));
    assert_eq!(
        next_poll_at(&pool, &sid).await,
        Some(t0 + Duration::seconds(52))
    );
    // Not before the wait is over, but right after it (not after the hour of poll_minutes).
    assert_eq!(
        staging
            .poll_due(t0 + Duration::seconds(30))
            .await
            .unwrap()
            .sources,
        0
    );
    let t1 = t0 + Duration::seconds(53);
    assert_eq!(staging.poll_due(t1).await.unwrap().sources, 1);

    // Too short a wait is raised to 30 s, so a feed can't make staging poll it on every tick.
    *feed.limit.lock().unwrap() = Some(0);
    let t2 = t1 + Duration::seconds(52);
    let sum = staging.poll_due(t2).await.unwrap();
    assert_eq!((sum.sources, sum.errors), (1, 1));
    assert_eq!(
        next_poll_at(&pool, &sid).await,
        Some(t2 + Duration::seconds(30))
    );
    assert_eq!(
        staging
            .poll_due(t2 + Duration::seconds(20))
            .await
            .unwrap()
            .sources,
        0
    );

    // Too long a wait is cut to the feed's schedule, so a feed can't pause an app for days.
    *feed.limit.lock().unwrap() = Some(10_000_000);
    let t3 = t2 + Duration::seconds(31);
    assert_eq!(staging.poll_due(t3).await.unwrap().sources, 1);
    assert_eq!(
        next_poll_at(&pool, &sid).await,
        Some(t3 + Duration::minutes(60))
    );
    assert_eq!(
        staging
            .poll_due(t3 + Duration::minutes(59))
            .await
            .unwrap()
            .sources,
        0
    );

    // A good answer puts the app back on its schedule.
    *feed.limit.lock().unwrap() = None;
    let t4 = t3 + Duration::minutes(60);
    assert_eq!(staging.poll_due(t4).await.unwrap().sources, 1);
    assert_eq!(next_poll_at(&pool, &sid).await, None);
    assert_eq!(
        staging
            .poll_due(t4 + Duration::minutes(30))
            .await
            .unwrap()
            .sources,
        0
    );
    assert_eq!(
        staging
            .poll_due(t4 + Duration::minutes(60))
            .await
            .unwrap()
            .sources,
        1
    );
    let _ = std::fs::remove_dir_all(&content);
}

#[test]
fn only_a_rate_limit_carries_a_wait() {
    let limited: anyhow::Error = mdm_feeds::FeedError::RateLimited {
        url: "https://api.github.com/x".into(),
        retry_after: 52,
    }
    .into();
    assert_eq!(
        mdm_staging::asked_wait(&limited.context("listing testapp")),
        Some(52)
    );
    let other = anyhow::Error::from(mdm_feeds::FeedError::NotFound("testapp".into()));
    assert_eq!(mdm_staging::asked_wait(&other), None);
}
