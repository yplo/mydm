// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The edge end to end (docs/design/network-edge-and-staging-sites.md, phase 1): against a real
//! `mdm-device` on a local port, the edge joins with its token, prefetches what its site's policy
//! names, serves it on the device path (with byte ranges), reports, and keeps serving its cache
//! when the WAN to the server is cut. Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn send(app: &Router, r: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    (
        s,
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
}

fn req(method: Method, uri: &str, body: Option<Value>) -> Request<Body> {
    let r = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    }
}

fn v(b: &[u8]) -> Value {
    serde_json::from_slice(b).unwrap_or(Value::Null)
}

async fn signing(admin: &Router) {
    let root = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (_, r) = send(
        admin,
        req(
            Method::POST,
            "/api/v1/key-manifests/trust-roots",
            Some(json!({"public_key": pk})),
        ),
    )
    .await;
    let root_kid = v(&r)["kid"].as_str().unwrap().to_string();
    let (_, k) = send(
        admin,
        req(
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": "policy"})),
        ),
    )
    .await;
    let (_, d) = send(admin, req(Method::GET, "/api/v1/key-manifests/draft", None)).await;
    let m: mdm_core::envelope::KeyManifest = serde_json::from_slice(&d).unwrap();
    let env = mdm_core::envelope::Envelope::sign(
        mdm_core::keys::PayloadType::KeyManifest,
        &root_kid,
        &root,
        &m,
    )
    .unwrap();
    send(
        admin,
        req(
            Method::POST,
            "/api/v1/key-manifests",
            Some(json!({"envelope": env})),
        ),
    )
    .await;
    let kid = v(&k)["kid"].as_str().unwrap().to_string();
    let (s, _) = send(
        admin,
        req(Method::POST, &format!("/api/v1/keys/{kid}/activate"), None),
    )
    .await;
    assert!(s.is_success());
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_edge_caches_its_sites_content_and_survives_a_wan_cut(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tmp = std::env::temp_dir().join(format!("mdm-edge-cache-{}", uuid::Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(tmp.join("server"));
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(store.clone()),
    );
    signing(&admin).await;
    // A site's group with a policy naming a picture, and an edge for the site.
    let (_, g) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/device-groups",
            Some(json!({"name": "Branch"})),
        ),
    )
    .await;
    let gid = v(&g)["id"].as_str().unwrap().to_string();
    let png = [b"\x89PNG\r\n\x1a\n".as_slice(), &[7u8; 5000]].concat();
    let (s, b) = send(
        &admin,
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/content/images")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .header("x-filename", "w.png")
            .body(Body::from(png.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let sha = v(&b)["sha256"].as_str().unwrap().to_string();
    let (_, p) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name": "Look"})),
        ),
    )
    .await;
    let pid = v(&p)["id"].as_str().unwrap().to_string();
    let (s, _) = send(
        &admin,
        req(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(
                json!({"settings": [{"type": "desktop.branding@1", "id": "default", "value": {
                "wallpaper": {"image": {"sha256": sha, "name": "w.png"}, "style": "fill"}}}]}),
            ),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    send(
        &admin,
        req(
            Method::PUT,
            &format!("/api/v1/device-groups/{gid}/policies"),
            Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 1}]})),
        ),
    )
    .await;
    let (_, s1) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/sites",
            Some(json!({"name": "Branch", "group_ids": [gid]})),
        ),
    )
    .await;
    let site = v(&s1)["id"].as_str().unwrap().to_string();
    let (_, e) = send(
        &admin,
        req(
            Method::POST,
            &format!("/api/v1/sites/{site}/edges"),
            Some(json!({"name": "e1", "url": "http://e1:8081"})),
        ),
    )
    .await;
    let token = v(&e)["join_token"].as_str().unwrap().to_string();

    // The server's device API on a real port (the WAN, as the edge sees it).
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(store),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });

    let edge = mdm_edge::Edge::new(mdm_edge::Config {
        server: format!("http://{addr}"),
        ca_sha256: None,
        dir: tmp.join("edge"),
        cache_max: 1024 * 1024,
        blob_max: 1024 * 1024,
    })
    .await
    .unwrap();
    assert!(!edge.joined());
    edge.join(&token).await.unwrap();
    assert!(edge.joined());
    assert!(edge.join(&token).await.is_err(), "the token is single use");
    edge.sync().await.unwrap();
    let st = edge.status().await;
    assert_eq!(st["items"], 1, "{st}");
    assert_eq!(st["missing_items"], 0);
    assert_eq!(st["wan_ok"], true);
    // The server shows what the edge reported.
    let (_, l) = send(&admin, req(Method::GET, "/api/v1/sites", None)).await;
    assert_eq!(v(&l)["items"][0]["edges"][0]["report"]["items"], 1);

    // Devices download it from the edge, whole or in ranges.
    let lan = mdm_edge::router(edge.clone());
    // The LAN's status page has the figures but not the version, which only the server gets.
    assert!(st["version"].is_string());
    let (code, b) = send(&lan, req(Method::GET, "/edge/status", None)).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(v(&b)["items"], st["items"]);
    assert!(v(&b).get("version").is_none());
    let get = |uri: String, range: Option<&str>| {
        let mut r = Request::builder().uri(uri);
        if let Some(x) = range {
            r = r.header(header::RANGE, x);
        }
        r.body(Body::empty()).unwrap()
    };
    let (s, body) = send(&lan, get(format!("/device/v1/content/{sha}"), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, png);
    let (s, body) = send(
        &lan,
        get(format!("/device/v1/content/{sha}"), Some("bytes=0-7")),
    )
    .await;
    assert_eq!(s, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, &png[..8]);
    let (s, _) = send(
        &lan,
        get(format!("/device/v1/content/{}", "a".repeat(64)), None),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::NOT_FOUND,
        "not wanted by the site: never fetched"
    );

    // The WAN goes down: the cache keeps serving; the sync fails quietly.
    server.abort();
    let _ = server.await;
    assert!(edge.sync().await.is_err());
    assert_eq!(edge.status().await["wan_ok"], false);
    let (s, body) = send(&lan, get(format!("/device/v1/content/{sha}"), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, png);
    let _ = std::fs::remove_dir_all(&tmp);
}
