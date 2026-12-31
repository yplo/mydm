// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed discovery and busy answers (docs/contracts/v1.md §8 and §37): anonymous callers get the
//! plain document with the setting types; an enrolled device gets a copy signed with the command
//! key once there is one, which verifies against the trust root; a full process answers the
//! scheduled routes `503 busy` with `Retry-After` and never enrollment; a crowded one suggests the
//! next check-in.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, Envelope, KeyManifest, RootKey, TrustStore};
use mdm_core::keys::{KeyStatus, PayloadType};
use mdm_core::versions::DiscoveryDocument;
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
        .or_else(|| resp.headers().get("mdm-next-check-in"))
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

async fn enroll(admin: &Router, device: &Router, serial: &str) -> (Uuid, String) {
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
        Some(json!({"token": t["token"], "platform": "linux", "serial": serial})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_id"].as_str().unwrap().parse().unwrap(),
        e["device_credential"].as_str().unwrap().to_string(),
    )
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn signed_discovery_and_busy_answers(pool: PgPool) {
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device_pool = mdm_db::roles::as_device(&pool);
    let device = mdm_device::router(mdm_device::AppState::new(device_pool.clone()).with_kek(kek));
    let discover = |cred: Option<String>| {
        let device = device.clone();
        async move {
            let (s, _, v) = call(
                &device,
                Method::GET,
                "/device/discovery",
                cred.as_deref(),
                None,
                None,
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{v}");
            serde_json::from_value::<DiscoveryDocument>(v).unwrap()
        }
    };

    let (s, _, v) = call(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        None,
        Some(json!({"values": {"devices.max_concurrent": 1, "devices.busy_retry_secs": 100}})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    // Anonymous: the plain document, with the setting types from the schemas.
    let d = discover(None).await;
    assert!(d.signed.is_none());
    assert_eq!(d.setting_types.get("android.password"), Some(&vec![1]));
    let (_, cred) = enroll(&admin, &device, "SN-ONE").await;
    // Enrolled, but no command key yet: still unsigned (older behaviour).
    assert!(discover(Some(cred.clone())).await.signed.is_none());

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
    let d = discover(Some(cred.clone())).await;
    assert_eq!(d.key_manifest_version, Some(1));
    let env = d.signed.clone().expect("signed for an enrolled device");
    assert_eq!(env.payload_type, PayloadType::Discovery);
    let opened = d.open_signed(&trust, chrono::Utc::now()).unwrap();
    assert_eq!(opened.device_api.current, 1);
    assert_eq!(opened.setting_types, d.setting_types);
    // A wrong credential just gets the plain document.
    assert!(discover(Some("mdmdev_wrong".into())).await.signed.is_none());

    // Busy: one slot (set first: the device API caches settings), held here; the scheduled
    // routes answer 503 with Retry-After.
    let held = mdm_device::busy::take(0).unwrap();
    let (s, retry, v) = call(
        &device,
        Method::GET,
        "/device/v1/sync",
        Some(&cred),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["error"]["code"], "busy");
    let secs: u64 = retry.unwrap().parse().unwrap();
    assert!((100..=120).contains(&secs), "{secs}");
    // Said without asking the database who it is: with every connection taken the answer still
    // comes at once, and a wrong credential isn't looked up either.
    {
        let mut taken = Vec::new();
        for _ in 0..device_pool.options().get_max_connections() {
            taken.push(device_pool.acquire().await.unwrap());
        }
        for c in [cred.as_str(), "mdmdev_wrong"] {
            let answer = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                call(&device, Method::GET, "/device/v1/sync", Some(c), None, None),
            )
            .await
            .expect("an answer without a database connection");
            assert_eq!(answer.0, StatusCode::SERVICE_UNAVAILABLE, "{}", answer.2);
        }
    }
    // A caller without a credential stays unrecognised, full or not.
    let (s, _, _) = call(&device, Method::GET, "/device/v1/sync", None, None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Enrollment is never turned away.
    let (_, cred2) = enroll(&admin, &device, "SN-TWO").await;
    assert!(!cred2.is_empty());
    drop(held);
    // The slot is free again; with it taken the process is crowded, so a check-in is suggested.
    let (s, next, v) = call(
        &device,
        Method::GET,
        "/device/v1/sync",
        Some(&cred),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(next.as_deref(), Some("100"));
    assert_eq!(mdm_device::busy::in_flight(), 0);
    // With room again a wrong credential is refused as ever.
    let (s, _, _) = call(
        &device,
        Method::GET,
        "/device/v1/sync",
        Some("mdmdev_wrong"),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}
