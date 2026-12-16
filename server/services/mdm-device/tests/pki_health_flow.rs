// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Certificate health (docs/design/root-ca-rotation.md, "Certificate health"): `GET
//! /api/v1/pki/health` gives each CA's end date with a warning before an active one ends, and
//! counts each device's newest certificate as valid, ending soon or ended, leaving out retired
//! devices and revoked certificates.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn ca(pool: &PgPool, role: &str, status: &str, ends: Option<&str>) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(&format!(
        "INSERT INTO cert_authorities (id, tenant_id, role, status, created_by, not_after)
         VALUES ($1, $2, $3, $4, 'test', {})",
        ends.map_or("NULL".to_string(), |e| format!("now() + interval '{e}'"))
    ))
    .bind(id)
    .bind(DEFAULT_TENANT_ID)
    .bind(role)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn device(pool: &PgPool, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id, tenant_id, platform, hostname, serial) VALUES ($1, $2, 'linux', $3, $3)",
    )
    .bind(id)
    .bind(DEFAULT_TENANT_ID)
    .bind(name)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn cert(pool: &PgPool, ca: Uuid, dev: Uuid, ends: &str, revoked: bool) {
    sqlx::query(&format!(
        "INSERT INTO issued_certs (sha256, tenant_id, ca_id, device_id, serial_hex, subject, not_before, not_after, revoked_at)
         VALUES ($1, $2, $3, $4, '01', 'CN=x', now() - interval '400 days', now() + interval '{ends}', {})",
        if revoked { "now()" } else { "NULL" }
    ))
    .bind(Uuid::new_v4().simple().to_string())
    .bind(DEFAULT_TENANT_ID)
    .bind(ca)
    .bind(dev)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn certificate_health_warns_before_the_root_ends(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let api = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));

    // Nothing yet.
    let (s, h) = get(&api, "/api/v1/pki/health").await;
    assert_eq!(s, StatusCode::OK, "{h}");
    assert_eq!(h["authorities"], serde_json::json!([]));
    assert_eq!(h["ca_warn_days"], 180);
    assert_eq!(h["cert_warn_days"], 30);
    // 47-day server certificates, renewed once two thirds have passed.
    assert_eq!(h["server_renew_days"], 16);

    // A root ending in 60 days warns; the intermediate it signed lasts longer on paper but
    // still shows its own date; one waiting for its signature and a retired one don't warn.
    let root = ca(&pool, "root", "active", Some("60 days 1 hour")).await;
    let inter = ca(&pool, "device_identity", "active", Some("3 years")).await;
    ca(&pool, "server_tls", "pending", None).await;
    ca(&pool, "edge", "retired", Some("1 day")).await;

    // Devices: valid, ending soon (its older certificate ended: only the newest counts), ended,
    // retired (left out), and one whose only certificate is revoked (left out).
    let ok = device(&pool, "ok").await;
    cert(&pool, inter, ok, "300 days", false).await;
    let soon = device(&pool, "soon").await;
    cert(&pool, inter, soon, "-5 days", false).await;
    cert(&pool, inter, soon, "10 days", false).await;
    let ended = device(&pool, "ended").await;
    cert(&pool, inter, ended, "-2 days", false).await;
    let retired = device(&pool, "retired").await;
    cert(&pool, inter, retired, "-2 days", false).await;
    sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .unwrap();
    let revoked = device(&pool, "revoked").await;
    cert(&pool, inter, revoked, "-2 days", true).await;

    let (s, h) = get(&api, "/api/v1/pki/health").await;
    assert_eq!(s, StatusCode::OK, "{h}");
    let cas = h["authorities"].as_array().unwrap();
    assert_eq!(cas.len(), 3, "the retired CA is left out: {h}");
    assert_eq!(cas[0]["id"], root.to_string(), "roots first: {h}");
    assert_eq!(cas[0]["state"], "ending_soon");
    assert_eq!(cas[0]["days_left"], 60);
    assert_eq!(cas[0]["warn"], true);
    let by_role = |r: &str| cas.iter().find(|c| c["role"] == r).unwrap();
    assert_eq!(by_role("device_identity")["state"], "ok");
    assert_eq!(by_role("device_identity")["warn"], false);
    assert_eq!(by_role("server_tls")["state"], "no_certificate");
    assert_eq!(by_role("server_tls")["warn"], false);

    let issued = h["issued"].as_array().unwrap();
    assert_eq!(issued.len(), 1, "{h}");
    assert_eq!(issued[0]["kind"], "device");
    assert_eq!(issued[0]["valid"], 1);
    assert_eq!(issued[0]["ending_soon"], 1);
    assert_eq!(issued[0]["ended"], 1);

    // Both key families: the RSA root is listed after the ECDSA one, and says which it is.
    let rsa = ca(&pool, "root", "active", Some("20 years")).await;
    sqlx::query("UPDATE cert_authorities SET key_family = 'rsa' WHERE id = $1")
        .bind(rsa)
        .execute(&pool)
        .await
        .unwrap();
    let (_, h) = get(&api, "/api/v1/pki/health").await;
    let cas = h["authorities"].as_array().unwrap();
    assert_eq!(cas[0]["key_family"], "ecdsa", "{h}");
    assert_eq!(cas[1]["id"], rsa.to_string(), "{h}");
    assert_eq!(cas[1]["key_family"], "rsa");
    assert_eq!(cas[1]["warn"], false);
}
