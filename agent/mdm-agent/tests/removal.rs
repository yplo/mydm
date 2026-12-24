// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removal requests end to end (contract §51): the agent against the real server code. A person
//! asks over the local socket's code, an admin decides, and the device gives notice before it
//! leaves. The OS is a `FakeSys`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::{agent, local::Local, plugins, state::Store, sys::FakeSys};
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::local::{Op, Request as LocalReq};
use mdm_core::removal::RequestState;
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::sync::Arc;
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

/// Signing set up as in the lab: offline root, policy and command keys, manifest v1.
async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": mdm_core::envelope::b64(root.verifying_key().as_bytes())})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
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
        let (s, v) = admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{k}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

fn ask(reason: &str) -> LocalReq {
    let mut r = LocalReq::new(1, Op::RemovalRequest);
    r.reason = Some(reason.into());
    r
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_person_asks_and_the_device_gives_notice(opts: PgPoolOptions, connect: PgConnectOptions) {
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
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()).with_kek(kek));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;
    let post = |uri: String, body: Value| {
        let api = api.clone();
        async move {
            let (s, v) = admin(&api, Method::POST, &uri, Some(body)).await;
            assert!(s.is_success(), "{uri}: {v}");
            v
        }
    };
    let id = |v: &Value| v["id"].as_str().unwrap().to_string();
    let gid = id(&post("/api/v1/device-groups".into(), json!({"name": "Desktops"})).await);
    let t = post(
        "/api/v1/enrollment-tokens".into(),
        json!({"platform": "linux", "device_group_id": gid}),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-agent-removal-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = Arc::new(FakeSys::new(Platform::Linux));
    let st = agent::enroll(
        &store,
        sys.as_ref(),
        agent::EnrollArgs {
            server,
            token: t["token"].as_str().unwrap().into(),
            ca_sha256: None,
            detected: None,
            allow_http: true,
            reenroll: false,
        },
    )
    .await
    .unwrap();
    let plugins = plugins::all();
    let round = || agent::round(&store, sys.as_ref(), &plugins);
    let local = Local::new(
        dir.clone(),
        Arc::new(tokio::sync::Notify::new()),
        sys.clone(),
    );
    round().await.unwrap();

    // Without the setting the menu has nothing and the agent refuses.
    assert!(local.status_for("uid:1000").removal.is_none());
    let r = local
        .removal(&ask("My own laptop"), Some("ana".into()), false)
        .await;
    assert_eq!(r.error.unwrap().code, "refused");

    let pid = id(&post("/api/v1/policies".into(), json!({"name": "Leaving"})).await);
    post(
        format!("/api/v1/policies/{pid}/versions"),
        json!({"settings": [{"type": "mdm.removal_request@1", "value": {"instructions": "Bring it to IT."}}]}),
    )
    .await;
    let (s, v) = admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    round().await.unwrap();
    let menu = local.status_for("uid:1000").removal.unwrap();
    assert!(menu.can_request, "{menu:?}");
    assert_eq!(menu.instructions.as_deref(), Some("Bring it to IT."));

    // A reason is needed; the account is the connection's.
    let r = local.removal(&ask("  "), Some("ana".into()), false).await;
    assert!(r.error.is_some());
    let r = local
        .removal(&ask("My own laptop"), Some("ana".into()), false)
        .await;
    let q = r.removal.expect("sent").request.unwrap();
    assert_eq!(q.state, RequestState::Pending);
    assert!(!local.status_for("uid:1000").removal.unwrap().can_request);
    let (_, l) = admin(&api, Method::GET, "/api/v1/removal-requests", None).await;
    assert_eq!(l["items"][0]["user_name"], "ana", "{l}");

    // Only the person who asked, or root, takes it back.
    let withdraw = LocalReq::new(1, Op::RemovalWithdraw);
    let r = local.removal(&withdraw, Some("ben".into()), false).await;
    assert_eq!(r.error.unwrap().code, "refused");
    let r = local.removal(&withdraw, Some("ana".into()), false).await;
    assert_eq!(
        r.removal.unwrap().request.unwrap().state,
        RequestState::Withdrawn
    );

    // Approved, then taken back while the notice runs: the device stays.
    local
        .removal(&ask("Again"), Some("ana".into()), false)
        .await
        .removal
        .unwrap();
    let request = || async {
        let (_, l) = admin(&api, Method::GET, "/api/v1/removal-requests?limit=1", None).await;
        l["items"][0].clone()
    };
    let rid = id(&request().await);
    post(format!("/api/v1/removal-requests/{rid}/approve"), json!({})).await;
    let r = round().await.unwrap();
    assert!(!r.unenrolled);
    assert!(
        r.next_secs <= 300,
        "back when the notice ends: {}",
        r.next_secs
    );
    let menu = local.status_for("uid:1000").removal.unwrap();
    assert!(menu.leaving_secs.unwrap() > 0);
    assert!(
        sys.ran().iter().any(|c| c.contains("5 minute")),
        "people are told: {:?}",
        sys.ran()
    );
    assert_eq!(request().await["state"], "approved", "not acknowledged yet");
    post(format!("/api/v1/removal-requests/{rid}/cancel"), json!({})).await;
    assert!(!round().await.unwrap().unenrolled);
    let menu = local.status_for("uid:1000").removal.unwrap();
    assert!(menu.leaving_secs.is_none());
    assert_eq!(menu.request.unwrap().state, RequestState::Cancelled);

    // Approved and left to run: the notice ends, also across a restart, and the device leaves.
    local
        .removal(&ask("Really"), Some("ana".into()), false)
        .await
        .removal
        .unwrap();
    let rid = id(&request().await);
    post(format!("/api/v1/removal-requests/{rid}/approve"), json!({})).await;
    assert!(!round().await.unwrap().unenrolled);
    assert!(!round().await.unwrap().unenrolled, "still running");
    let file = dir.join("removal.json");
    let mut held: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    held["notice"]["left"]["remaining_secs"] = json!(0);
    std::fs::write(&file, held.to_string()).unwrap();
    let r = round().await.unwrap();
    assert!(r.unenrolled, "{:?}", r.problems);
    assert!(store.load().unwrap().is_none());
    assert_eq!(request().await["state"], "completed");
    let (_, d) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{}", st.device_id),
        None,
    )
    .await;
    assert_eq!(d["status"], "retired");
    let _ = std::fs::remove_dir_all(&dir);
}
