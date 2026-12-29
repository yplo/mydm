// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The files of approved Windows updates
//! (docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading update files"): staging, as
//! its restricted role, downloads them from a local server standing in for Microsoft's, checks
//! them against the catalog's digests and links them; the admin API shows what is missing and why.

mod common;

use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, Method, Request, StatusCode, Uri},
    response::Response,
    Router,
};
use base64::Engine;
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID as T;
use mdm_db::os_updates::{self, NewUpdate};
use mdm_feeds::authenticode::Roots;
use mdm_staging::update_files::Round;
use serde_json::{json, Value};
use sha1::Digest;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const FILES: &str = "/api/v1/os-updates/file-downloads";
const HOST: &str = "http://download.windowsupdate.com";
/// Approved, not approved, and approved for removal only.
const WANTED: &str = "00000000-0000-0000-0000-000000000001";
const OTHER: &str = "00000000-0000-0000-0000-000000000002";
const REMOVED: &str = "00000000-0000-0000-0000-000000000003";

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../../crates/mdm-feeds/tests/fixtures/wsus-catalog/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn digest(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(sha1::Sha1::digest(bytes))
}

/// Microsoft's download server.
#[derive(Default)]
struct Upstream {
    files: HashMap<String, Vec<u8>>,
    /// Path and `Range` of every request.
    asked: Vec<(String, Option<String>)>,
}

type Shared = Arc<Mutex<Upstream>>;

async fn serve(State(u): State<Shared>, uri: Uri, h: HeaderMap) -> Response {
    let mut u = u.lock().unwrap();
    let path = uri.path().to_string();
    let range = h
        .get("range")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    u.asked.push((path.clone(), range.clone()));
    let Some(body) = u.files.get(&path) else {
        return Response::builder().status(404).body(Body::empty()).unwrap();
    };
    let from: Option<usize> = range
        .as_deref()
        .and_then(|r| r.strip_prefix("bytes=")?.strip_suffix('-')?.parse().ok());
    let r = Response::builder().header("etag", format!("\"{path}\""));
    match from {
        Some(from) => r
            .status(206)
            .header(
                "content-range",
                format!("bytes {from}-{}/{}", body.len() - 1, body.len()),
            )
            .body(Body::from(body[from..].to_vec()))
            .unwrap(),
        None => r.body(Body::from(body.clone())).unwrap(),
    }
}

struct Lab {
    pool: PgPool,
    staging: mdm_staging::Staging,
    api: Router,
    upstream: Shared,
    mirror: String,
    roots: Roots,
}

/// One file of an update as [`Lab::publish`] describes it.
type File = (String, String, String);

impl Lab {
    async fn new(pool: PgPool) -> Lab {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let upstream = Shared::default();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror = format!("http://{}", l.local_addr().unwrap());
        let app = Router::new().fallback(serve).with_state(upstream.clone());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let content = std::env::temp_dir().join(format!("mdm-update-files-{}", Uuid::now_v7()));
        let state = mdm_api::AppState::new(pool.clone(), T, &[ADMIN.to_string()])
            .with_content(mdm_content::ContentStore::new(&content));
        Lab {
            staging: mdm_staging::Staging {
                pool: common::staging_role_pool(&pool).await,
                tenant_id: T,
                store: mdm_content::ContentStore::new(&content),
                feed_keys: vec![],
                egress: Default::default(),
                max_bytes: 10 << 20,
            },
            api: mdm_api::router(state),
            pool,
            upstream,
            mirror,
            roots: Roots::from_der(vec![fixture("root.cer")]),
        }
    }

    /// Put a file on the server; returns its catalog entry (digest, name, address).
    fn publish(&self, path: &str, bytes: &[u8]) -> (String, String, String) {
        let mut u = self.upstream.lock().unwrap();
        u.files.insert(path.to_string(), bytes.to_vec());
        entry(digest(bytes), path)
    }

    fn asked(&self) -> Vec<(String, Option<String>)> {
        let mut a = std::mem::take(&mut self.upstream.lock().unwrap().asked);
        a.sort();
        a
    }

    async fn catalog(&self, updates: &[(&str, &[File])]) {
        let rows: Vec<NewUpdate> = updates
            .iter()
            .map(|(id, files)| NewUpdate {
                update_id: id,
                revision_number: 1,
                revision_id: 1,
                kb: Some("9900001"),
                title: "Test update",
                classification: None,
                classification_name: None,
                severity: None,
                products: &[],
                product_names: &[],
                is_bundle: true,
                superseded_by: &[],
                supersedes: &[],
                published_at: None,
                files,
            })
            .collect();
        let mut conn = self.pool.acquire().await.unwrap();
        os_updates::import(&mut conn, T, &"a".repeat(64), None, "test", &rows)
            .await
            .unwrap();
    }

    async fn call(&self, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
            .unwrap();
        let r = self.api.clone().oneshot(req).await.unwrap();
        let status = r.status();
        let b = r.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    async fn ok(&self, method: Method, uri: &str, body: Option<Value>) -> Value {
        let (s, v) = self.call(method, uri, body).await;
        assert!(s.is_success(), "{uri}: {s} {v}");
        v
    }

    async fn set(&self, values: Value) {
        self.ok(
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({ "values": values })),
        )
        .await;
    }

    async fn approve(&self, update: &str, action: &str) {
        self.ok(
            Method::POST,
            "/api/v1/update-approvals",
            Some(json!({"item_kind": "os_update", "item_id": update, "action": action})),
        )
        .await;
    }

    async fn round(&self, now: chrono::DateTime<Utc>) -> Round {
        self.staging
            .update_files_round_with(now, &self.roots, Some(&self.mirror))
            .await
            .unwrap()
    }

    /// Name -> SHA-256 of the linked files of an update.
    async fn linked(&self, update: &str) -> HashMap<String, String> {
        os_updates::files(&self.pool, T, &[update.to_string()])
            .await
            .unwrap()
            .into_iter()
            .filter_map(|f| Some((f.name, f.content_sha256?)))
            .collect()
    }
}

fn entry(digest: String, path: &str) -> (String, String, String) {
    let name = path.rsplit('/').next().unwrap().to_string();
    (digest, name, format!("{HOST}{path}"))
}

const NONE: Round = Round {
    fetched: 0,
    failed: 0,
};

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn downloads_what_approved_updates_need(pool: PgPool) {
    let lab = Lab::new(pool.clone()).await;
    let msu = lab.publish("/c/a.msu", b"MSWIM\0\0\0 stands in for an update package");
    let cab = lab.publish("/c/b.cab", &fixture("catalog1.cab"));
    let only_other = lab.publish("/c/other.cab", &fixture("catalog2.cab"));
    let only_removed = lab.publish("/c/removed.cab", b"never needed");
    lab.catalog(&[
        (WANTED, &[msu.clone(), cab.clone()]),
        (OTHER, &[cab.clone(), only_other]),
        (REMOVED, &[only_removed]),
    ])
    .await;
    lab.approve(WANTED, "install").await;
    lab.approve(REMOVED, "uninstall").await;
    let now = Utc::now();

    // Off until an admin turns it on: an upgrade downloads nothing.
    assert_eq!(lab.round(now).await, NONE);
    assert!(lab.asked().is_empty());
    let v = lab.ok(Method::GET, FILES, None).await;
    assert_eq!(
        (&v["enabled"], &v["total"], &v["items"][0]["status"]),
        (&json!(false), &json!(2), &json!("waiting")),
        "{v}"
    );
    assert_eq!(v["items"][0]["kb"], "9900001", "{v}");
    let (s, v) = lab.call(Method::POST, FILES, None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    lab.set(json!({"os_catalog.download_files": true})).await;
    assert_eq!(
        lab.round(now).await,
        Round {
            fetched: 2,
            failed: 0
        }
    );
    let paths: Vec<String> = lab.asked().into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, ["/c/a.msu", "/c/b.cab"]);
    let linked = lab.linked(WANTED).await;
    assert_eq!(linked.len(), 2);
    for sha in linked.values() {
        assert!(lab.staging.store.exists(sha).await);
    }
    // The other update has the same file, so it is linked there too.
    assert_eq!(lab.linked(OTHER).await["b.cab"], linked["b.cab"]);
    assert!(lab.linked(REMOVED).await.is_empty());
    let v = lab.ok(Method::GET, FILES, None).await;
    assert_eq!((&v["total"], &v["full"]), (&json!(0), &json!(false)), "{v}");
    assert!(v["held_bytes"].as_i64().unwrap() > 0, "{v}");
    let audited: Vec<Value> = sqlx::query_scalar(
        "SELECT detail FROM audit_log WHERE action = 'os_updates.file' ORDER BY detail->>'name'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(audited.len(), 2);
    assert_eq!(audited[0]["signer"], Value::Null, "{audited:?}");
    assert_eq!(audited[1]["signer"], "MyDM Test Catalog leaf");
    assert_eq!(audited[1]["updates"], 2);

    // Offering an update needs its files as well; what is there isn't downloaded again.
    lab.approve(OTHER, "optional").await;
    assert_eq!(lab.round(now).await.fetched, 1);
    assert_eq!(lab.asked()[0].0, "/c/other.cab");
    assert_eq!(lab.round(now).await, NONE);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn refuses_what_the_catalog_does_not_vouch_for(pool: PgPool) {
    let lab = Lab::new(pool.clone()).await;
    // Another file under the right name, a cabinet Microsoft didn't sign, a missing file, a file
    // elsewhere, and one without a SHA-1 in the catalog.
    let (_, name, url) = lab.publish("/c/swapped.msu", b"something else");
    let swapped = (digest(b"the real one"), name, url);
    let unsigned = lab.publish("/c/unsigned.cab", &fixture("unsigned.cab"));
    let missing = entry(digest(b"gone"), "/c/gone.msu");
    let elsewhere = (
        digest(b"elsewhere"),
        "elsewhere.msu".to_string(),
        "http://windowsupdate.com.evil.example/c/elsewhere.msu".to_string(),
    );
    let nameless = entry("bm90IGEgc2hhMQ==".into(), "/c/nameless.msu");
    lab.catalog(&[(WANTED, &[swapped, unsigned, missing, elsewhere, nameless])])
        .await;
    lab.approve(WANTED, "install").await;
    lab.set(json!({"os_catalog.download_files": true})).await;
    let now = Utc::now();
    assert_eq!(
        lab.round(now).await,
        Round {
            fetched: 0,
            failed: 5
        }
    );
    let paths: Vec<String> = lab.asked().into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, ["/c/gone.msu", "/c/swapped.msu", "/c/unsigned.cab"]);
    assert!(lab.linked(WANTED).await.is_empty());
    let blobs: i64 = sqlx::query_scalar("SELECT count(*) FROM content_blobs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(blobs, 0);
    let v = lab.ok(Method::GET, FILES, None).await;
    assert_eq!((&v["total"], &v["failed"]), (&json!(5), &json!(5)), "{v}");
    let errors: HashMap<&str, &str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["name"].as_str().unwrap(),
                i["last_error"].as_str().unwrap(),
            )
        })
        .collect();
    for (name, words) in [
        ("swapped.msu", "SHA-1 differs"),
        ("unsigned.cab", "not signed"),
        ("gone.msu", "no file at"),
        ("elsewhere.msu", "not on Microsoft's"),
        ("nameless.msu", "no usable digest"),
    ] {
        assert!(errors[name].contains(words), "{name}: {}", errors[name]);
    }

    // Not tried again before its wait is over, unless an admin asks.
    assert_eq!(lab.round(now + Duration::minutes(30)).await, NONE);
    assert_eq!(lab.round(now + Duration::minutes(61)).await.failed, 5);
    lab.publish("/c/swapped.msu", b"the real one");
    let (s, v) = lab.call(Method::POST, FILES, None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(
        lab.round(now + Duration::minutes(62)).await,
        Round {
            fetched: 1,
            failed: 4
        }
    );
    assert!(lab.linked(WANTED).await.contains_key("swapped.msu"));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn goes_on_with_a_part_and_drops_unwanted_ones(pool: PgPool) {
    let lab = Lab::new(pool.clone()).await;
    let body: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
    let file = lab.publish("/c/large.psf", &body);
    lab.catalog(&[(WANTED, &[file])]).await;
    lab.approve(WANTED, "install").await;
    lab.set(json!({"os_catalog.download_files": true})).await;
    // What a staging that stopped left behind.
    let part = |bytes: &[u8]| {
        let sha1 = hex::encode(sha1::Sha1::digest(bytes));
        let probe = lab.staging.store.tmp_path().unwrap();
        probe.with_file_name(format!("{sha1}.update.part"))
    };
    let (wanted, revoked) = (part(&body), part(b"revoked"));
    std::fs::write(&wanted, &body[..150_000]).unwrap();
    std::fs::write(
        format!("{}.json", wanted.display()),
        json!({"etag": "\"/c/large.psf\"", "size": body.len()}).to_string(),
    )
    .unwrap();
    std::fs::write(&revoked, b"rev").unwrap();
    mdm_db::os_update_downloads::started(&pool, T, &digest(&body))
        .await
        .unwrap();

    assert_eq!(lab.round(Utc::now()).await.fetched, 1);
    assert_eq!(
        lab.asked(),
        [(
            "/c/large.psf".to_string(),
            Some("bytes=150000-".to_string())
        )]
    );
    let sha = lab.linked(WANTED).await["large.psf"].clone();
    let stored = std::fs::read(lab.staging.store.path(&sha).unwrap()).unwrap();
    assert_eq!(stored, body);
    assert!(!wanted.exists() && !revoked.exists());
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn stays_within_the_limits(pool: PgPool) {
    let lab = Lab::new(pool.clone()).await;
    let large = lab.publish("/c/large.psf", &vec![7u8; (1 << 20) + 1]);
    let small = lab.publish("/c/small.psf", b"small");
    let held = lab.publish("/c/held.psf", b"held");
    lab.catalog(&[
        (WANTED, &[large, small.clone()]),
        (OTHER, std::slice::from_ref(&held)),
    ])
    .await;
    lab.approve(WANTED, "install").await;
    lab.set(
        json!({"os_catalog.download_files": true, "os_catalog.file_max_mb": 1,
                   "os_catalog.files_max_gb": 1}),
    )
    .await;

    // The space is used up by a file added by hand: nothing is asked of Microsoft.
    let mut conn = pool.acquire().await.unwrap();
    let sha = "b".repeat(64);
    mdm_db::apps::register_blob(&mut conn, T, &sha, 1 << 30, "x/y", None, "test")
        .await
        .unwrap();
    os_updates::set_content(&mut conn, T, &held.0, &sha)
        .await
        .unwrap();
    drop(conn);
    let now = Utc::now();
    assert_eq!(lab.round(now).await, NONE);
    assert!(lab.asked().is_empty());
    let v = lab.ok(Method::GET, FILES, None).await;
    assert_eq!((&v["full"], &v["total"]), (&json!(true), &json!(2)), "{v}");

    // With room again, only the file that is too large fails.
    lab.set(json!({"os_catalog.files_max_gb": 2})).await;
    assert_eq!(
        lab.round(now).await,
        Round {
            fetched: 1,
            failed: 1
        }
    );
    assert!(lab.linked(WANTED).await.contains_key("small.psf"));
    let v = lab.ok(Method::GET, FILES, None).await;
    let why = v["items"][0]["last_error"].as_str().unwrap();
    assert!(why.contains("larger than 1 MB"), "{v}");

    // PCs use the organization's own WSUS server: MyDM fetches nothing.
    lab.asked();
    lab.set(json!({"windows_update.source": "wsus",
                   "windows_update.wsus_url": "http://wsus.corp.lan:8530"}))
        .await;
    assert_eq!(lab.round(now + Duration::days(2)).await, NONE);
    assert!(lab.asked().is_empty());
    assert_eq!(lab.ok(Method::GET, FILES, None).await["own_wsus"], true);
}
