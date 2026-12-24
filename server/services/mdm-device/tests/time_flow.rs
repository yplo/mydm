// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed server time (docs/contracts/v1.md §33): a device gets a timestamp naming it and its
//! nonce, signed with the command key, that verifies against the trust root; bad nonces are
//! refused, the per-device limit answers 429 with Retry-After, the recovery path answers a device
//! whose certificate expired, and nothing answers without signing keys.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, Envelope, KeyManifest, RootKey, TrustStore};
use mdm_core::keys::{KeyStatus, PayloadType};
use mdm_core::signed_time::{self, TimeResponse};
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    cert: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<String>, Value) {
    let mut r = Request::builder().method(m).uri(uri);
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let mut r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    if let Some(c) = cert {
        r.extensions_mut()
            .insert(mdm_device::certs::PeerCertSha256(c.to_string()));
    }
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let retry = resp
        .headers()
        .get(header::RETRY_AFTER)
        .map(|v| v.to_str().unwrap().to_string());
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, retry, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

/// Trust root, policy and command keys, manifest 1 signed by the root, keys active.
async fn signing(app: &Router, root: &SigningKey) -> (String, Envelope) {
    let (_, _, v) = call(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(ADMIN),
        None,
        Some(json!({"public_key": b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (s, _, k) = call(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(ADMIN),
            None,
            Some(json!({"role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{k}");
        kids.push(k["kid"].as_str().unwrap().to_string());
    }
    let (_, _, draft) = call(
        app,
        Method::GET,
        "/api/v1/key-manifests/draft",
        Some(ADMIN),
        None,
        None,
    )
    .await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, root, &m).unwrap();
    let (s, _, v) = call(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(ADMIN),
        None,
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        let (s, _, v) = call(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            Some(ADMIN),
            None,
            None,
        )
        .await;
        assert!(s.is_success(), "{v}");
    }
    (root_kid, env)
}

async fn enroll(admin: &Router, device: &Router) -> (Uuid, String) {
    let (_, _, t) = call(
        admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        None,
        Some(json!({"platform": "linux"})),
    )
    .await;
    let (s, _, e) = call(
        device,
        Method::POST,
        "/device/v1/enroll",
        None,
        None,
        Some(json!({"token": t["token"], "platform": "linux", "serial": "SN-TIME"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_id"].as_str().unwrap().parse().unwrap(),
        e["device_credential"].as_str().unwrap().to_string(),
    )
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn signed_time_for_devices(pool: PgPool) {
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    let (dev, cred) = enroll(&admin, &device).await;
    let nonce = b64(&[5; 16]);
    let ask = |nonce: String| {
        let device = device.clone();
        let cred = cred.clone();
        async move {
            call(
                &device,
                Method::POST,
                "/device/v1/time",
                Some(&cred),
                None,
                Some(json!({"nonce": nonce})),
            )
            .await
        }
    };

    // No command key yet: nothing to sign with.
    let (s, _, v) = ask(nonce.clone()).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");

    let root = SigningKey::from_bytes(&[9; 32]);
    let (root_kid, manifest) = signing(&admin, &root).await;
    let mut trust = TrustStore::new(
        DEFAULT_TENANT_ID,
        vec![RootKey {
            kid: root_kid,
            alg: "ed25519".into(),
            public_key: b64(root.verifying_key().as_bytes()),
            status: KeyStatus::Active,
        }],
    );
    assert!(trust.accept_manifest(&manifest).unwrap());

    // A bad nonce is refused; a good one gets a timestamp that verifies for this device only.
    let (s, _, v) = ask("short".into()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let before = chrono::Utc::now();
    let (s, _, v) = ask(nonce.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r: TimeResponse = serde_json::from_value(v).unwrap();
    assert_eq!(r.timestamp.payload_type, PayloadType::Timestamp);
    let p = signed_time::verify(&trust, &r.timestamp, dev, &nonce, None).unwrap();
    assert!(p.time >= before && p.time <= chrono::Utc::now());
    assert_eq!(p.kid_manifest_version, 1);
    assert!(signed_time::verify(&trust, &r.timestamp, Uuid::new_v4(), &nonce, None).is_err());
    assert!(signed_time::verify(&trust, &r.timestamp, dev, &b64(&[6; 16]), None).is_err());

    // Without a credential the route is quiet; the recovery twin wants a certificate.
    let (s, _, _) = call(
        &device,
        Method::POST,
        "/device/v1/time",
        None,
        None,
        Some(json!({"nonce": nonce})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(
        &device,
        Method::POST,
        "/device/v1/recover/time",
        None,
        None,
        Some(json!({"nonce": nonce})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The recovery path: a certificate this MDM issued to the device, expired long ago.
    let ca = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO cert_authorities (id, tenant_id, role, status, created_by)
         VALUES ($1, $2, 'device_identity', 'active', 'test')",
    )
    .bind(ca)
    .bind(DEFAULT_TENANT_ID)
    .execute(&pool)
    .await
    .unwrap();
    let sha = "ab".repeat(32);
    sqlx::query(
        "INSERT INTO issued_certs (sha256, tenant_id, ca_id, device_id, serial_hex, subject, not_before, not_after)
         VALUES ($1, $2, $3, $4, '01', 'CN=x', now() - interval '3 years', now() - interval '2 years')",
    )
    .bind(&sha)
    .bind(DEFAULT_TENANT_ID)
    .bind(ca)
    .bind(dev)
    .execute(&pool)
    .await
    .unwrap();
    let n2 = b64(&[7; 32]);
    let (s, _, v) = call(
        &device,
        Method::POST,
        "/device/v1/recover/time",
        None,
        Some(&sha),
        Some(json!({"nonce": n2})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r: TimeResponse = serde_json::from_value(v).unwrap();
    signed_time::verify(&trust, &r.timestamp, dev, &n2, None).unwrap();

    // Six answers an hour per device (three so far, the unsigned try included; a bad nonce isn't counted): the seventh waits.
    for _ in 0..3 {
        let (s, _, v) = ask(nonce.clone()).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let (s, retry, v) = ask(nonce.clone()).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    let retry: u64 = retry.unwrap().parse().unwrap();
    assert!(retry > 0 && retry <= 3600);
}
