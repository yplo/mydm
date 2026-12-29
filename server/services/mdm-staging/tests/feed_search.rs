// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Package searches while they run (docs/design/app-lifecycle-and-internal-app-store.md, "Search
//! speed and progress"): stored lists answer at once, the other feeds side by side with each
//! one's state, a slow feed never holds up the rest, and a search can be stopped.
//! Needs `DATABASE_URL`; each test gets a fresh database.

mod common;
use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

/// A NuGet v2 feed that answers every search after `wait` with one package.
async fn feed(id: &'static str, wait: Duration) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let link = base.clone();
    let answer = move || {
        let link = link.clone();
        async move {
            tokio::time::sleep(wait).await;
            (
                [(header::CONTENT_TYPE, "application/atom+xml")],
                format!(
                    r#"<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata"><entry><title type="text">{id}</title><author><name>Vendor</name></author><content type="application/zip" src="{link}/api/v2/package/{id}/1.0.0"/><m:properties><d:Id>{id}</d:Id><d:Version>1.0.0</d:Version><d:Title>{id}</d:Title><d:IsPrerelease m:type="Edm.Boolean">false</d:IsPrerelease><d:Published m:type="Edm.DateTime">2026-11-01T00:00:00</d:Published></m:properties></entry></feed>"#
                ),
            )
                .into_response()
        }
    };
    let app = Router::new().route("/api/v2/Search()", get(answer));
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("{base}/api/v2/")
}

async fn admin(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json");
    let body = body.map_or(Body::empty(), |b| Body::from(b.to_string()));
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let s = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

struct Lab {
    app: Router,
    staging: Arc<mdm_staging::Staging>,
}

async fn lab(pool: &PgPool) -> Lab {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_content(mdm_content::ContentStore::new(&content));
    Lab {
        app: mdm_api::router(state),
        staging: Arc::new(mdm_staging::Staging {
            // As the restricted role staging runs under.
            pool: common::staging_role_pool(pool).await,
            tenant_id: DEFAULT_TENANT_ID,
            store: mdm_content::ContentStore::new(&content),
            feed_keys: vec![],
            max_bytes: 10 << 20,
            egress: Default::default(),
        }),
    }
}

impl Lab {
    async fn add(&self, name: &str, url: String) -> Uuid {
        let (s, f) = admin(
            &self.app,
            Method::POST,
            "/api/v1/app-feeds",
            Some(json!({"name": name, "kind": "nuget_v2", "url": url})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{f}");
        f["id"].as_str().unwrap().parse().unwrap()
    }

    async fn ask(&self, body: Value) -> String {
        let (s, l) = admin(
            &self.app,
            Method::POST,
            "/api/v1/installed-apps/lookups",
            Some(body),
        )
        .await;
        assert_eq!(s, StatusCode::ACCEPTED, "{l}");
        format!(
            "/api/v1/installed-apps/lookups/{}",
            l["id"].as_str().unwrap()
        )
    }

    async fn get(&self, uri: &str) -> Value {
        admin(&self.app, Method::GET, uri, None).await.1
    }

    /// The search once `ok` holds.
    async fn until(&self, uri: &str, ok: impl Fn(&Value) -> bool) -> Value {
        let began = Instant::now();
        loop {
            let l = self.get(uri).await;
            if ok(&l) {
                return l;
            }
            assert!(began.elapsed() < Duration::from_secs(20), "{l}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn run(&self) -> tokio::task::JoinHandle<usize> {
        let staging = self.staging.clone();
        tokio::spawn(async move { staging.run_lookups().await.unwrap() })
    }
}

fn state_of<'a>(l: &'a Value, feed: &str) -> &'a Value {
    l["results"]["feeds"]
        .as_array()
        .and_then(|f| f.iter().find(|f| f["feed_name"] == feed))
        .unwrap_or(&Value::Null)
}

fn ids(l: &Value) -> Vec<&str> {
    let mut v: Vec<&str> = l["results"]["packages"]
        .as_array()
        .map(|p| p.iter().filter_map(|p| p["id"].as_str()).collect())
        .unwrap_or_default();
    v.sort_unstable();
    v
}

/// Give `feed` a stored list with these packages.
async fn store(pool: &PgPool, feed: Uuid, packages: &[&str]) {
    let rows: Vec<_> = packages
        .iter()
        .map(|p| mdm_db::feed_packages::NewPackage {
            package_id: p,
            name: None,
            version: "2.0",
            publisher: None,
            description: None,
            section: None,
            homepage: None,
            keywords: None,
        })
        .collect();
    let mut c = pool.acquire().await.unwrap();
    mdm_db::feed_packages::replace(&mut c, DEFAULT_TENANT_ID, feed, "x", None, false, &rows)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_slow_feed_holds_up_no_other(pool: PgPool) {
    let lab = lab(&pool).await;
    let (s, v) = admin(
        &lab.app,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"updates.search_timeout_secs": 5}})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let held = lab
        .add("held", feed("never-asked", Duration::ZERO).await)
        .await;
    store(&pool, held, &["wordtool", "other"]).await;
    lab.add("fast", feed("wordtool-fast", Duration::ZERO).await)
        .await;
    lab.add("slow", feed("wordtool-slow", Duration::from_secs(60)).await)
        .await;
    lab.add("gone", "http://127.0.0.1:1/api/v2/".into()).await;

    let uri = lab.ask(json!({"query": "wordtool"})).await;
    let began = Instant::now();
    let run = lab.run();
    // The stored list and the fast feed are there while the slow one is still asked.
    let l = lab
        .until(&uri, |l| {
            state_of(l, "fast")["state"] == "done" && state_of(l, "gone")["state"] == "failed"
        })
        .await;
    assert_eq!(l["status"], "pending", "{l}");
    assert_eq!(state_of(&l, "slow")["state"], "searching", "{l}");
    assert_eq!(state_of(&l, "held")["state"], "done", "{l}");
    assert_eq!(state_of(&l, "held")["stored"], true, "{l}");
    assert_eq!(state_of(&l, "held")["found"], 1, "{l}");
    assert_eq!(ids(&l), ["wordtool", "wordtool-fast"], "{l}");
    assert_eq!(run.await.unwrap(), 1);
    assert!(
        began.elapsed() < Duration::from_secs(15),
        "{:?}",
        began.elapsed()
    );
    let l = lab.get(&uri).await;
    assert_eq!(l["status"], "done", "{l}");
    assert_eq!(state_of(&l, "slow")["state"], "timed_out", "{l}");
    assert_eq!(ids(&l), ["wordtool", "wordtool-fast"], "{l}");
    // As older consoles read it: a line per feed that didn't answer.
    assert_eq!(
        l["results"]["feed_errors"].as_array().unwrap().len(),
        2,
        "{l}"
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn only_the_feeds_without_a_stored_list(pool: PgPool) {
    let lab = lab(&pool).await;
    let held = lab
        .add("held", feed("never-asked", Duration::ZERO).await)
        .await;
    store(&pool, held, &["wordtool"]).await;
    lab.add("live", feed("unlike-the-query", Duration::ZERO).await)
        .await;
    let uri = lab
        .ask(json!({"query": "wordtool", "live_only": true}))
        .await;
    assert_eq!(lab.run().await.unwrap(), 1);
    let l = lab.get(&uri).await;
    // Whatever the feed found is shown, also when it doesn't resemble the query.
    assert_eq!(ids(&l), ["unlike-the-query"], "{l}");
    assert_eq!(l["results"]["feeds"].as_array().unwrap().len(), 1, "{l}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_search_can_be_stopped(pool: PgPool) {
    let lab = lab(&pool).await;
    lab.add("fast", feed("tool", Duration::from_millis(500)).await)
        .await;
    lab.add("slow", feed("tool-slow", Duration::from_secs(60)).await)
        .await;
    let uri = lab.ask(json!({"query": "tool"})).await;
    let began = Instant::now();
    let run = lab.run();
    lab.until(&uri, |l| state_of(l, "slow")["state"] == "searching")
        .await;
    let (s, _) = admin(&lab.app, Method::DELETE, &uri, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // Staging notices within seconds, and asks no further.
    assert_eq!(run.await.unwrap(), 0);
    assert!(
        began.elapsed() < Duration::from_secs(10),
        "{:?}",
        began.elapsed()
    );
    let (s, _) = admin(&lab.app, Method::GET, &uri, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Once: it is gone.
    let (s, _) = admin(&lab.app, Method::DELETE, &uri, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// A NuGet v2 feed with two versions of one package, and how often it was asked.
async fn versions_feed() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = asked.clone();
    let answer = move || {
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let entry = |version: &str, notes: &str| {
            format!(
                r#"<entry><title type="text">wordtool</title><m:properties><d:Id>wordtool</d:Id><d:Version>{version}</d:Version><d:Published m:type="Edm.DateTime">2026-11-01T00:00:00</d:Published><d:ReleaseNotes>{notes}</d:ReleaseNotes></m:properties></entry>"#
            )
        };
        let page = format!(
            r#"<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">{}{}</feed>"#,
            entry("1.9.0", "https://example.org/notes/1.9"),
            entry("1.10.0", "Opens files twice as fast"),
        );
        async move { ([(header::CONTENT_TYPE, "application/atom+xml")], page) }
    };
    let app = Router::new().route("/api/v2/FindPackagesById()", get(answer));
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("{base}/api/v2/"), asked)
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn release_notes_are_read_when_asked_for(pool: PgPool) {
    let lab = lab(&pool).await;
    let (url, asked) = versions_feed().await;
    let feed = lab.add("Chocolatey", url).await;
    let (s, src) = admin(
        &lab.app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(json!({"feed_id": feed, "package_id": "wordtool", "name": "Wordtool"})),
    )
    .await;
    assert!(s.is_success(), "{s} {src}");
    let id = src["id"].as_str().or(src["source"]["id"].as_str()).unwrap();
    // A version the server saw that the feed no longer lists.
    sqlx::query(
        "INSERT INTO app_upstream_versions (tenant_id, source_id, version) VALUES ($1, $2, '1.8.0')",
    )
    .bind(DEFAULT_TENANT_ID)
    .bind(id.parse::<Uuid>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 0);

    let uri = format!("/api/v1/app-updates/sources/{id}/releases");
    let (s, first) = admin(&lab.app, Method::POST, &uri, None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{first}");
    // Asking again while it waits doesn't queue another.
    let (_, again) = admin(&lab.app, Method::POST, &uri, None).await;
    assert_eq!(again["id"], first["id"]);
    assert_eq!(lab.run().await.unwrap(), 1);

    let (s, l) = admin(&lab.app, Method::POST, &uri, None).await;
    assert_eq!((s, &l["status"]), (StatusCode::OK, &json!("done")), "{l}");
    assert_eq!(l["id"], first["id"]);
    let r = l["results"]["releases"].as_array().unwrap();
    let versions: Vec<_> = r.iter().map(|r| r["version"].as_str().unwrap()).collect();
    assert_eq!(versions, ["1.10.0", "1.9.0", "1.8.0"]);
    assert_eq!(r[0]["notes"], "Opens files twice as fast");
    assert_eq!(r[1]["url"], "https://example.org/notes/1.9");
    assert_eq!(
        (&r[1]["notes"], &r[2]["notes"]),
        (&Value::Null, &Value::Null)
    );
    assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 1);

    let gone = format!("/api/v1/app-updates/sources/{}/releases", Uuid::new_v4());
    let (s, _) = admin(&lab.app, Method::POST, &gone, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
