// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A device whose certificate ended too long ago comes back into its own record once an admin lets
//! it in (docs/design/expired-certificates-and-reconnecting.md "Build spec: letting a device back
//! into its record").

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn send(app: &Router, r: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn api(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    send(app, r).await
}

fn csr() -> String {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap()
}

/// A request on a device route that came in with the client certificate `sha`.
async fn with_cert(app: &Router, uri: &str, sha: &str, body: Value) -> (StatusCode, Value) {
    let mut r = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    r.extensions_mut()
        .insert(mdm_device::certs::PeerCertSha256(sha.to_string()));
    send(app, r).await
}

async fn renew(app: &Router, sha: &str) -> (StatusCode, Value) {
    with_cert(app, "/device/v1/recover/renew", sha, json!({"csr": csr()})).await
}

/// The certificate's hash and the device's ID of a newly enrolled device.
async fn enroll(admin: &Router, device: &Router) -> (String, String) {
    let (_, tok) = api(
        admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        ADMIN,
        Some(json!({"platform": "linux"})),
    )
    .await;
    let r = Request::builder()
        .method(Method::POST)
        .uri("/device/v1/enroll")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"token": tok["token"], "platform": "linux", "csr": csr()}).to_string(),
        ))
        .unwrap();
    let (s, e) = send(device, r).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let leaf = mdm_pki::pem_to_der(e["certificate_chain"][0].as_str().unwrap()).unwrap();
    (
        mdm_pki::sha256_hex(&leaf),
        e["device_id"].as_str().unwrap().to_string(),
    )
}

async fn ended(pool: &PgPool, sha: &str, days: i32) {
    sqlx::query(
        "UPDATE issued_certs SET not_after = now() - make_interval(days => $2) WHERE sha256 = $1",
    )
    .bind(sha)
    .bind(days)
    .execute(pool)
    .await
    .unwrap();
}

async fn audited(pool: &PgPool, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
        .bind(action)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_admin_lets_a_device_back_into_its_record(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()).with_kek(kek));

    // A root and the device identity CA.
    let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
    let (s, _) = api(
        &admin,
        Method::POST,
        "/api/v1/pki/roots",
        ADMIN,
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&root)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, ca) = api(
        &admin,
        Method::POST,
        "/api/v1/pki/intermediates",
        ADMIN,
        Some(json!({"role": "device_identity", "key_type": "ecdsa-p384"})),
    )
    .await;
    let body: String = ca["csr_pem"]
        .as_str()
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let req = mdm_core::envelope::unb64(&body.replace('+', "-").replace('/', "_")).unwrap();
    let signed = mdm_pki::sign_intermediate(&root, &root_key, &req, 5).unwrap();
    let (s, v) = api(
        &admin,
        Method::POST,
        &format!(
            "/api/v1/pki/intermediates/{}/certificate",
            ca["id"].as_str().unwrap()
        ),
        ADMIN,
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&signed)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (sha, id) = enroll(&admin, &device).await;
    let path = format!("/api/v1/devices/{id}/reconnect");
    let waiting = "/api/v1/devices?reconnect=waiting";
    let count = |v: &Value| v["items"].as_array().unwrap().len();
    let (_, v) = api(&admin, Method::GET, &path, ADMIN, None).await;
    assert_eq!(v, json!({"state": "none"}));

    // Within the grace window it renews by itself, and nobody is asked.
    ended(&pool, &sha, 100).await;
    let (s, _) = renew(&device, &sha).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(audited(&pool, "device.reconnect_requested").await, 0);

    // Letting in a device that never asked is refused.
    let (s, _) = api(&admin, Method::POST, &path, ADMIN, Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Beyond it: refused, shown to the admins, audited once however often it asks.
    ended(&pool, &sha, 200).await;
    for _ in 0..2 {
        let (s, v) = renew(&device, &sha).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(v["error"]["code"], "reenrollment_needed");
    }
    assert_eq!(audited(&pool, "device.reconnect_requested").await, 1);
    let (_, v) = api(&admin, Method::GET, &path, ADMIN, None).await;
    assert_eq!(v["state"], "waiting", "{v}");
    assert!(v["certificate_ended_at"].is_string());
    let (_, v) = api(&admin, Method::GET, waiting, ADMIN, None).await;
    assert_eq!(count(&v), 1);
    assert_eq!(v["items"][0]["id"], id.as_str());
    let home = |v: &Value| {
        v["approvals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["kind"] == "reconnect")
            .unwrap()["waiting"]
            .clone()
    };
    let (_, v) = api(&admin, Method::GET, "/api/v1/dashboard", ADMIN, None).await;
    assert_eq!(home(&v), 1);

    // Only someone with the permission lets it in.
    let (s, t) = api(
        &admin,
        Method::POST,
        "/api/v1/api-tokens",
        ADMIN,
        Some(json!({"name": "ro", "role": "read_only"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let ro = t["token"].as_str().unwrap();
    let (s, _) = api(&admin, Method::GET, &path, ro, None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = api(&admin, Method::POST, &path, ro, Some(json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Taken back: refused again. Run out: refused again, and waiting again.
    let (s, v) = api(&admin, Method::POST, &path, ADMIN, Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = api(&admin, Method::GET, waiting, ADMIN, None).await;
    assert_eq!(count(&v), 0, "an allowed device doesn't wait any more");
    let (s, _) = api(&admin, Method::DELETE, &path, ADMIN, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = api(&admin, Method::DELETE, &path, ADMIN, None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(renew(&device, &sha).await.0, StatusCode::FORBIDDEN);
    api(&admin, Method::POST, &path, ADMIN, Some(json!({}))).await;
    sqlx::query("UPDATE device_reconnects SET allowed_until = now() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(renew(&device, &sha).await.0, StatusCode::FORBIDDEN);
    let (_, v) = api(&admin, Method::GET, &path, ADMIN, None).await;
    assert_eq!(v["state"], "waiting");

    // Let in: one new certificate for the same record, then the old one is refused again.
    api(&admin, Method::POST, &path, ADMIN, Some(json!({}))).await;
    let (s, v) = renew(&device, &sha).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let leaf = mdm_pki::pem_to_der(v["certificate_chain"][0].as_str().unwrap()).unwrap();
    assert!(mdm_pki::inspect(&leaf).unwrap().subject.contains(&id));
    let (_, v) = api(&admin, Method::GET, &path, ADMIN, None).await;
    assert_eq!(v["state"], "none");
    assert_eq!(renew(&device, &sha).await.0, StatusCode::FORBIDDEN);
    let (_, v) = api(&admin, Method::GET, "/api/v1/devices", ADMIN, None).await;
    assert_eq!(count(&v), 1, "still one record");

    // Another tenant can neither see nor allow it.
    let other = uuid::Uuid::new_v4();
    let dev: uuid::Uuid = id.parse().unwrap();
    let mut c = pool.acquire().await.unwrap();
    assert!(mdm_db::reconnect::allow(&mut c, other, dev, "x", 7)
        .await
        .unwrap()
        .is_none());
    assert!(mdm_db::reconnect::get(&pool, other, dev)
        .await
        .unwrap()
        .is_none());
    drop(c);

    // A revoked certificate gets nothing, even with a permission left over.
    api(&admin, Method::POST, &path, ADMIN, Some(json!({}))).await;
    sqlx::query("UPDATE issued_certs SET revoked_at = now() WHERE sha256 = $1")
        .bind(&sha)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(renew(&device, &sha).await.0, StatusCode::UNAUTHORIZED);

    // Nor does a retired device, which can't be let in either.
    let (sha, id) = enroll(&admin, &device).await;
    ended(&pool, &sha, 200).await;
    assert_eq!(renew(&device, &sha).await.0, StatusCode::FORBIDDEN);
    sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1")
        .bind(id.parse::<uuid::Uuid>().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let path = format!("/api/v1/devices/{id}/reconnect");
    let (s, _) = api(&admin, Method::POST, &path, ADMIN, Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(renew(&device, &sha).await.0, StatusCode::UNAUTHORIZED);
}
