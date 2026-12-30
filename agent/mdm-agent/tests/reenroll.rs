// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Enrolling again (`mydm-agent enroll --reenroll`) keeps what the agent did on this machine
//! (`State::applied`: certificates it added, apps it installed), so the new enrollment still
//! undoes it when its policy drops the setting. Found by the Untrusted Certificates lab run on
//! Windows 11 (30 Dec 2026): after a re-enrollment, a blocked CA stayed blocked when it was allowed
//! again, and unenrolling left MyDM's roots behind. The OS is a `FakeSys`.
use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::{agent, state::Store, sys::FakeSys};
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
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

async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let (_, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": mdm_core::envelope::b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (_, v) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for k in kids {
        admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{k}/activate"),
            None,
        )
        .await;
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn reenrolling_keeps_what_the_agent_did_here(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;

    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "PCs"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let token = || async {
        let (_, t) = admin(
            &api,
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(json!({"platform": "windows", "device_group_id": gid})),
        )
        .await;
        t["token"].as_str().unwrap().to_string()
    };
    let args = |token: String, reenroll: bool| agent::EnrollArgs {
        server: server.clone(),
        token,
        ca_sha256: None,
        detected: None,
        allow_http: true,
        reenroll,
    };
    let dir = std::env::temp_dir().join(format!("mdm-agent-reenroll-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Windows);
    let first = agent::enroll(&store, &sys, args(token().await, false))
        .await
        .unwrap();
    assert!(
        first.applied.is_empty(),
        "a new enrollment starts with nothing done"
    );

    // What a round would have recorded: a certificate this agent put into Untrusted Certificates.
    let key = "windows.untrusted_certificates#default".to_string();
    let record = json!({"certs": [{"store": "Disallowed", "thumb": "ab12", "added": true}]});
    let mut st = store.load().unwrap().unwrap();
    st.applied.insert(key.clone(), record.clone());
    store.save(&st).unwrap();

    // Without --reenroll an enrolled device refuses, and keeps everything.
    assert!(agent::enroll(&store, &sys, args(token().await, false))
        .await
        .is_err());
    // With it: a new device record, and the agent still knows what it added.
    let again = agent::enroll(&store, &sys, args(token().await, true))
        .await
        .unwrap();
    assert_ne!(again.device_id, first.device_id, "a new device record");
    assert_eq!(again.applied.get(&key), Some(&record));
    assert_eq!(
        store.load().unwrap().unwrap().applied.get(&key),
        Some(&record)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
