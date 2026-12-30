// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A package index that was let go (`mdm_staging::held`) is checked like a new one when it is read
//! again: after a first good read, a repository whose signed file or package list was changed is
//! refused, for apt, rpm and F-Droid, and reading goes on once the good files are back. Alpine and
//! FreeBSD leave nothing behind (unit tests in `held.rs`). Needs `DATABASE_URL`.

use axum::{
    body::Body,
    extract::State,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    Router,
};
use chrono::Utc;
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/mdm-feeds/tests/fixtures"
);

type Files = Arc<Mutex<HashMap<String, Vec<u8>>>>;

async fn file(State(files): State<Files>, uri: axum::http::Uri) -> impl IntoResponse {
    match files.lock().unwrap().get(uri.path()) {
        Some(b) => (StatusCode::OK, b.clone()),
        None => (StatusCode::NOT_FOUND, vec![]),
    }
}

fn text(path: &str) -> String {
    let t = std::fs::read_to_string(format!("{FIXTURES}/{path}")).unwrap();
    t.trim().to_string()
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

/// One byte in the middle of a file changed.
fn change(files: &Files, path: &str) {
    let mut f = files.lock().unwrap();
    let b = f.get_mut(&format!("/{path}")).unwrap();
    let at = b.len() / 2;
    b[at] ^= 1;
}

struct Repo {
    kind: &'static str,
    options: Value,
    /// Every file, below the fixtures folder.
    files: Vec<String>,
    /// What carries the signature.
    signed: &'static str,
    /// The package list, in each form offered.
    lists: Vec<String>,
    package: &'static str,
}

async fn a_changed_repository_is_refused(pool: PgPool, repo: Repo) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state);
    let staging = mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let good: HashMap<String, Vec<u8>> = repo
        .files
        .iter()
        .map(|p| {
            let b = std::fs::read(format!("{FIXTURES}/{p}")).unwrap();
            (format!("/{p}"), b)
        })
        .collect();
    let files: Files = Arc::new(Mutex::new(good.clone()));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/{}", l.local_addr().unwrap(), repo.kind);
    let served = Router::new().fallback(file).with_state(files.clone());
    tokio::spawn(async move { axum::serve(l, served).await.unwrap() });

    let (s, feed) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        json!({"name": "test", "kind": repo.kind, "url": url, "options": repo.options}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{feed}");
    let packages = format!(
        "/api/v1/app-feeds/{}/packages",
        feed["id"].as_str().unwrap()
    );
    let error = || async {
        let (_, page) = admin(&app, Method::GET, &packages, Value::Null).await;
        assert!(
            page["total"].as_u64() > Some(0),
            "the good list stays: {page}"
        );
        page["index"]["error"].as_str().map(String::from)
    };
    let day = |n| Utc::now() + chrono::Duration::days(n);

    // Nobody tracks an app of this feed, so only the stub is left after the first read.
    assert_eq!(staging.refresh_indexes(day(0)).await.unwrap(), 1);
    assert_eq!(error().await, None);

    // The signed file no longer matches its signature: refused, whatever the stub says.
    change(&files, repo.signed);
    assert_eq!(staging.refresh_indexes(day(1)).await.unwrap(), 0);
    assert!(error().await.is_some(), "a broken signature is refused");
    *files.lock().unwrap() = good.clone();
    assert_eq!(staging.refresh_indexes(day(2)).await.unwrap(), 0);
    assert_eq!(error().await, None);

    // The signed file is good and unchanged, but the package list isn't the one it names: whoever
    // needs the packages reads the list again and refuses it.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources/import",
        json!({"packages": [{"feed_id": feed["id"], "package_id": repo.package, "name": "Hello"}],
               "track": {"approval": "manual"}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for l in &repo.lists {
        change(&files, l);
    }
    let sum = staging.poll_due(day(2)).await.unwrap();
    assert_eq!((sum.sources, sum.errors, sum.new_versions), (1, 1, 0));
    let (_, sources) = admin(
        &app,
        Method::GET,
        "/api/v1/app-updates/sources",
        Value::Null,
    )
    .await;
    assert!(
        sources.to_string().contains("checksum mismatch"),
        "{sources}"
    );
    *files.lock().unwrap() = good;
    let sum = staging.poll_due(day(3)).await.unwrap();
    assert_eq!((sum.sources, sum.errors), (1, 0));
    assert!(sum.new_versions >= 1);
    let _ = std::fs::remove_dir_all(&content);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn apt(pool: PgPool) {
    let list = "apt/dists/stable/main/binary-amd64/Packages";
    let repo = Repo {
        kind: "apt",
        options: json!({"suite": "stable", "components": ["main"], "architecture": "amd64",
                        "signed_by": text("apt/key.asc")}),
        files: vec![
            "apt/dists/stable/InRelease".into(),
            list.into(),
            format!("{list}.gz"),
            "apt/pool/main/h/hello_1.0-1_amd64.deb".into(),
        ],
        signed: "apt/dists/stable/InRelease",
        lists: vec![list.into(), format!("{list}.gz")],
        package: "hello",
    };
    a_changed_repository_is_refused(pool, repo).await;
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn rpm(pool: PgPool) {
    let list = format!("rpm/{}", text("rpm/primary_name.txt"));
    let repo = Repo {
        kind: "rpm",
        options: json!({"architecture": "x86_64", "signed_by": text("rpm/key.asc")}),
        files: vec![
            "rpm/repodata/repomd.xml".into(),
            "rpm/repodata/repomd.xml.asc".into(),
            list.clone(),
            "rpm/Packages/h/hello-1.0-1.el9.x86_64.rpm".into(),
        ],
        signed: "rpm/repodata/repomd.xml",
        lists: vec![list],
        package: "hello",
    };
    a_changed_repository_is_refused(pool, repo).await;
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn fdroid(pool: PgPool) {
    let repo = Repo {
        kind: "fdroid",
        options: json!({"fingerprint": text("fdroid/fingerprint.txt")}),
        files: vec![
            "fdroid/entry.jar".into(),
            "fdroid/index-v2.json".into(),
            "fdroid/org.example.hello_3.apk".into(),
        ],
        signed: "fdroid/entry.jar",
        lists: vec!["fdroid/index-v2.json".into()],
        package: "org.example.hello",
    };
    a_changed_repository_is_refused(pool, repo).await;
}
