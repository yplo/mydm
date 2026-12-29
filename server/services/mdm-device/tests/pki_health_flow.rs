// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Certificate health (docs/design/root-ca-rotation.md, "Certificate health"): `GET
//! /api/v1/pki/health` gives each CA's end date with a warning before an active one ends, and
//! counts each device's newest certificate as valid, ending soon or ended, leaving out retired
//! devices and revoked certificates. The services' own server certificates are listed as they
//! show them, with the reason when replacing one fails.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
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
    assert_eq!(h["server_certs"], json!([]));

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

async fn post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

/// The server certificates in certificate health, once `ready` holds (services report in the
/// background).
async fn server_certs(api: &Router, ready: impl Fn(&[Value]) -> bool) -> Vec<Value> {
    for _ in 0..200 {
        let (s, h) = get(api, "/api/v1/pki/health").await;
        assert_eq!(s, StatusCode::OK, "{h}");
        let rows = h["server_certs"].as_array().unwrap().clone();
        if ready(&rows) {
            return rows;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("not reported in time");
}

/// What a service shows is what certificate health says, with the login mdm-device really has:
/// the certificate, a replaced one, the reason when replacing it fails, and one from files.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn certificate_health_shows_what_services_serve(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    use mdm_db::served_certs::{DEVICE_API, MQTT, REVERSE_PROXY};
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek);
    let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
    let pem = mdm_pki::der_to_pem(&root);
    let (s, v) = post(&api, "/api/v1/pki/roots", json!({"certificate_pem": pem})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, ca) = post(
        &api,
        "/api/v1/pki/intermediates",
        json!({"role": "server_tls"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ca}");
    let csr = mdm_pki::pem_to_der(ca["csr_pem"].as_str().unwrap()).unwrap();
    let signed = mdm_pki::sign_intermediate(&root, &root_key, &csr, 5).unwrap();
    let uri = format!(
        "/api/v1/pki/intermediates/{}/certificate",
        ca["id"].as_str().unwrap()
    );
    let pem = mdm_pki::der_to_pem(&signed);
    let (s, v) = post(&api, &uri, json!({"certificate_pem": pem})).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let names = vec!["mdm.lan".to_string()];
    let first = mdm_device::tls::issue_from_ca(&device, &names)
        .await
        .unwrap();
    let sha = mdm_pki::sha256_hex(&first.0[0]);
    let _serving = mdm_http::tls::keep_issued(
        device.pool.clone(),
        device.kek.clone(),
        names.clone(),
        first,
        std::time::Duration::from_millis(100),
        mdm_device::tls::reporter(&device, DEVICE_API, "0.0.0.0:8443").on_host("one"),
    )
    .unwrap();
    let rows = server_certs(&api, |r| !r.is_empty()).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let c = &rows[0];
    assert_eq!(c["sha256"], sha);
    assert_eq!(c["service"], "device_api");
    assert_eq!(
        (&c["host"], &c["address"]),
        (&json!("one"), &json!("0.0.0.0:8443"))
    );
    assert_eq!(c["names"], json!(["mdm.lan"]));
    assert_eq!(
        (&c["source"], &c["key_family"]),
        (&json!("ca"), &json!("ecdsa"))
    );
    assert_eq!((&c["state"], &c["warn"]), (&json!("ok"), &json!(false)));
    assert!(c["renews_at"].is_string() && c["issuer"].is_string());
    assert!(!c.to_string().contains("PRIVATE"));

    // The CA goes away: the certificate stays, the reason shows, and an hour later it warns.
    sqlx::query("UPDATE cert_authorities SET status = 'retired' WHERE role = 'server_tls'")
        .execute(&pool)
        .await
        .unwrap();
    let rows = server_certs(&api, |r| r[0]["state"] == "failing").await;
    assert_eq!(rows[0]["sha256"], sha);
    assert_eq!(rows[0]["warn"], false);
    assert!(rows[0]["error"].as_str().unwrap().contains("server_tls"));
    sqlx::query("UPDATE served_certs SET error_since = now() - interval '2 hours'")
        .execute(&pool)
        .await
        .unwrap();
    let rows = server_certs(&api, |_| true).await;
    assert_eq!(rows[0]["warn"], true);
    // The home page counts the same.
    let (_, d) = get(&api, "/api/v1/dashboard").await;
    assert_eq!(d["certificates"]["server_certs"][0]["warn"], true, "{d}");
    // Back again: the next round clears it.
    sqlx::query("UPDATE cert_authorities SET status = 'active' WHERE role = 'server_tls'")
        .execute(&pool)
        .await
        .unwrap();
    let rows = server_certs(&api, |r| r[0]["state"] == "ok").await;
    assert_eq!(rows[0]["error"], Value::Null);

    // One from files near its end, on a second instance.
    let links = mdm_pki::IssuerLinks::default();
    let (leaf, _) = mdm_pki::issue_server_cert(&root, &root_key, &names, 365, &links).unwrap();
    let mut fact = mdm_http::served::from_file(&[leaf], None);
    fact.valid_from = Some(chrono::Utc::now() - chrono::Duration::days(355));
    fact.not_after = Some(chrono::Utc::now() + chrono::Duration::days(10));
    mdm_device::tls::reporter(&device, DEVICE_API, "0.0.0.0:8443")
        .on_host("two")
        .report(vec![fact])
        .await;
    let rows = server_certs(&api, |r| r.len() == 2).await;
    assert_eq!(
        (&rows[1]["host"], &rows[1]["source"]),
        (&json!("two"), &json!("file"))
    );
    assert_eq!(
        (&rows[1]["state"], &rows[1]["warn"]),
        (&json!("ending_soon"), &json!(true))
    );
    assert_eq!(rows[1]["renews_at"], Value::Null);

    // The reverse proxy's files: none yet, then written.
    let dir = std::env::temp_dir().join(format!("mydm-served-{}", Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let mut proxy = mdm_device::tls::reporter(&device, REVERSE_PROXY, "proxy-certs");
    let none = mdm_device::proxy_tls::facts(&dir, &names, Some("no CA"));
    proxy.report(none).await;
    let rows = server_certs(&api, |r| r.len() == 3).await;
    assert_eq!(rows[2]["state"], "no_certificate");
    assert_eq!(
        (&rows[2]["error"], &rows[2]["names"]),
        (&json!("no CA"), &json!(["mdm.lan"]))
    );
    let written = mdm_device::proxy_tls::refresh(&device, &dir, &names).await;
    assert_eq!(written.unwrap(), ["mdm.lan"]);
    proxy
        .report(mdm_device::proxy_tls::facts(&dir, &names, None))
        .await;
    let rows = server_certs(&api, |_| true).await;
    assert_eq!(
        (&rows[2]["state"], &rows[2]["error"]),
        (&json!("ok"), &Value::Null)
    );
    std::fs::remove_dir_all(&dir).unwrap();

    // Reporting never fails the service: when that breaks, it only says so in the log.
    sqlx::query("ALTER TABLE served_certs RENAME TO served_certs_gone")
        .execute(&pool)
        .await
        .unwrap();
    mdm_device::tls::reporter(&device, MQTT, "0.0.0.0:8883")
        .report(vec![])
        .await;
}
