// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The edge's own certificate end to end over real TLS (docs/design/network-edge-and-staging-
//! sites.md, "Joining"; owner's decision 5 Dec 2026: a separate `edge` intermediate): the edge
//! pins the server's root by its SHA-256, joins with its token and a CSR, gets a certificate from
//! the `edge` CA, and from then on signs in with it (mTLS, no bearer); revoking the edge shuts it
//! out. Needs `DATABASE_URL`; each test gets a fresh database.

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

async fn send(app: &Router, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    let r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

/// An intermediate of `role`, signed by the offline root (here in the test).
async fn intermediate(admin: &Router, role: &str, root: &[u8], root_key: &[u8]) {
    let (s, ca) = send(
        admin,
        Method::POST,
        "/api/v1/pki/intermediates",
        Some(json!({"role": role})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ca}");
    let body: String = ca["csr_pem"]
        .as_str()
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let csr = mdm_core::envelope::unb64(&body.replace('+', "-").replace('/', "_")).unwrap();
    let signed = mdm_pki::sign_intermediate(root, root_key, &csr, 5).unwrap();
    let id = ca["id"].as_str().unwrap();
    let (s, v) = send(
        admin,
        Method::POST,
        &format!("/api/v1/pki/intermediates/{id}/certificate"),
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&signed)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_edge_signs_in_with_its_certificate_over_tls(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tmp = std::env::temp_dir().join(format!("mdm-edge-mtls-{}", uuid::Uuid::new_v4()));
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let dstate = mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek);
    let device = mdm_device::router(dstate.clone());

    // The offline root, the server TLS intermediate and the edge intermediate.
    let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
    let (s, _) = send(
        &admin,
        Method::POST,
        "/api/v1/pki/roots",
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&root)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    intermediate(&admin, "server_tls", &root, &root_key).await;
    intermediate(&admin, "edge", &root, &root_key).await;

    // The device API over TLS, as the edge reaches it across the WAN.
    let (chain, key) = mdm_device::tls::issue_from_ca(&dstate, &["localhost".into()])
        .await
        .unwrap();
    let cfg = mdm_http::tls::keep_issued(
        pool.clone(),
        dstate.kek.clone(),
        vec!["localhost".into()],
        (chain, key),
        std::time::Duration::from_millis(100),
        mdm_device::tls::reporter(&dstate, mdm_db::served_certs::DEVICE_API, "127.0.0.1:0"),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(mdm_device::tls::serve_changing(listener, cfg, device));

    let (_, site) = send(
        &admin,
        Method::POST,
        "/api/v1/sites",
        Some(json!({"name": "Branch"})),
    )
    .await;
    let site = site["id"].as_str().unwrap().to_string();
    let (_, e) = send(
        &admin,
        Method::POST,
        &format!("/api/v1/sites/{site}/edges"),
        Some(json!({"name": "e1", "url": "https://e1.branch.lan:8443"})),
    )
    .await;
    let edge_id = e["edge"]["id"].as_str().unwrap().to_string();
    let token = e["join_token"].as_str().unwrap().to_string();

    let cfg = mdm_edge::Config {
        server: format!("https://localhost:{port}"),
        ca_sha256: Some(mdm_pki::sha256_hex(&root)),
        dir: tmp.clone(),
        cache_max: 1024 * 1024,
        blob_max: 1024 * 1024,
    };
    let edge = mdm_edge::Edge::new(cfg.clone()).await.unwrap();
    edge.join(&token).await.unwrap();
    assert!(tmp.join("edge-cert.pem").exists() && tmp.join("edge-key.pem").exists());
    // Without its bearer credential the edge still syncs: the certificate signs it in.
    std::fs::remove_file(tmp.join("edge-credential")).unwrap();
    let edge = mdm_edge::Edge::new(cfg.clone()).await.unwrap();
    edge.sync().await.unwrap();
    let (_, sites) = send(&admin, Method::GET, "/api/v1/sites", None).await;
    assert!(
        sites["items"][0]["edges"][0]["last_seen_at"].is_string(),
        "{sites}"
    );
    let issued: i64 =
        sqlx::query_scalar("SELECT count(*) FROM issued_certs WHERE edge_id IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(issued, 1);

    // The server's root is replaced (docs/design/root-ca-rotation.md): the edge takes the new one
    // because the root it holds signed it, and drops the old one at the end.
    let held = || {
        let pem = std::fs::read_to_string(tmp.join("server-root.pem")).unwrap();
        pem.matches("BEGIN CERTIFICATE").count()
    };
    let two = mdm_pki::next_root(&root, &root_key, 15).unwrap();
    let (s, next) = send(
        &admin,
        Method::POST,
        "/api/v1/pki/roots",
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&two.cert)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{next}");
    edge.sync().await.unwrap();
    assert_eq!(held(), 1, "no root vouches for it yet");
    let (s, v) = send(
        &admin,
        Method::POST,
        "/api/v1/pki/roots",
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&two.cert),
            "cross_certificate_pem": mdm_pki::der_to_pem(&two.cross)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    edge.sync().await.unwrap();
    assert_eq!(held(), 2);
    let step =
        |id: &Value, what: &str| format!("/api/v1/pki/roots/{}/{what}", id.as_str().unwrap());
    let (s, v) = send(
        &admin,
        Method::POST,
        &step(&next["id"], "activate"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    intermediate(&admin, "server_tls", &two.cert, &two.key).await;
    intermediate(&admin, "edge", &two.cert, &two.key).await;
    let (_, pki) = send(&admin, Method::GET, "/api/v1/pki", None).await;
    let old = pki["authorities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["status"] == "retiring")
        .unwrap()["id"]
        .clone();
    let (s, v) = send(&admin, Method::POST, &step(&old, "retire"), Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for _ in 0..100 {
        edge.sync().await.unwrap();
        if held() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let pem = std::fs::read_to_string(tmp.join("server-root.pem")).unwrap();
    assert_eq!(pem, mdm_pki::der_to_pem(&two.cert));
    edge.sync().await.unwrap();

    // Revoked: its certificate stops working at once.
    let (s, _) = send(
        &admin,
        Method::DELETE,
        &format!("/api/v1/edges/{edge_id}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(edge.sync().await.is_err());
    let _ = std::fs::remove_dir_all(&tmp);
}
