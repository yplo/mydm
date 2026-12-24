// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Wrong clocks and signed server time end to end (docs/contracts/v1.md §33): the agent against
//! the real server code (FakeSys OS). A sane clock is compared once and reported in `os.clock`;
//! a clock ten years behind is impossible, the agent asks for signed time, sets the system clock
//! (`date`) and keeps syncing; with `set_clock: never` it leaves the clock alone and runs on the
//! signed time.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::{agent, clock, plugins, state::Store, sys::FakeSys};
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::signed_time::Reason;
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    token: &str,
    m: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let r = Request::builder().method(m).uri(uri);
    let r = if token.is_empty() {
        r
    } else {
        r.header(header::AUTHORIZATION, format!("Bearer {token}"))
    };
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

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(app, ADMIN, m, uri, body).await
}

/// Lab signing plus a vault key: offline root, policy, command and vault keys, manifest v1.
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
    for role in ["policy", "command", "vault"] {
        let (s, v) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        if role == "vault" {
            assert_eq!(v["algorithm"], "x25519", "{v}");
        }
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    assert!(
        m.keys.iter().any(|k| k.alg == "x25519"),
        "vault key in the manifest"
    );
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

struct Lab {
    api: Router,
    store: Store,
    sys: FakeSys,
    dev: uuid::Uuid,
    dir: std::path::PathBuf,
}

/// Server, signing, one enrolled Linux device and a policy with `mdm.signed_time@1` = `value`.
async fn lab(pool: PgPool, value: Value) -> Lab {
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
        Some(json!({"name": "Lab"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-signed-time-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    sys.put("/etc/shadow", "root:HASH-A:20000:0:99999:7:::\n");
    let st = agent::enroll(
        &store,
        &sys,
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
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Clock"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "mdm.signed_time@1", "value": value}]})),
    )
    .await;
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    Lab {
        api,
        store,
        sys,
        dev: st.device_id,
        dir,
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn wrong_clocks_are_corrected_from_signed_time(pool: PgPool) {
    let l = lab(
        pool.clone(),
        json!({"set_clock": "impossible_only", "max_skew_seconds": 300}),
    )
    .await;
    let plugins = plugins::all();
    l.sys.answer(
        "timedatectl show",
        0,
        "no
",
    );
    l.sys.answer("chronyc", 1, "");
    l.sys.answer("ntpq", 1, "");

    // A sane clock: compared once, reported, never set.
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let st = l.store.load().unwrap().unwrap();
    let c = st.clock.clone().expect("clock report");
    assert!(c.skew_seconds.unwrap().abs() <= 5, "{c:?}");
    assert_eq!(c.time_source, "none");
    assert_eq!(c.synced, Some(false));
    assert!(c.last_correction.is_none());
    assert!(st.last_good_time.is_some());
    assert!(!l.sys.ran().iter().any(|c| c.starts_with("date ")));
    assert!(
        r.settings
            .iter()
            .any(|s| s.setting_type == "mdm.signed_time@1"
                && format!("{:?}", s.state).contains("Compliant")),
        "{:?}",
        r.settings
    );
    // The inventory carries it as os.clock.
    let os: Value = sqlx::query_scalar(
        "SELECT data FROM device_inventory WHERE device_id = $1 AND section = 'os'",
    )
    .bind(l.dev)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(os["clock"]["time_source"], "none", "{os}");

    // Ten years behind: impossible; signed time sets the clock and the round goes on.
    clock::fake_system_clock(-10 * 365 * 86400);
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let set: Vec<String> = l
        .sys
        .ran()
        .into_iter()
        .filter(|c| c.starts_with("date -u -s @"))
        .collect();
    assert_eq!(set.len(), 1, "{set:?}");
    let secs: i64 = set[0].trim_start_matches("date -u -s @").parse().unwrap();
    assert!((secs - chrono::Utc::now().timestamp()).abs() <= 5);
    let st = l.store.load().unwrap().unwrap();
    let c = st.clock.unwrap().last_correction.expect("correction");
    assert_eq!(c.reason, Reason::Impossible);
    // The agent ran on the signed time, not on the clock it found.
    assert!(
        (st.last_good_time.unwrap() - chrono::Utc::now())
            .num_seconds()
            .abs()
            <= 5
    );

    // A working time source: the clock is never set, even when impossible.
    l.sys.answer(
        "timedatectl show",
        0,
        "yes
",
    );
    let before = l.sys.ran().len();
    // Signed time is asked again while the clock looks impossible.
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    assert!(!l.sys.ran()[before..].iter().any(|c| c.starts_with("date ")));
    let st = l.store.load().unwrap().unwrap();
    assert_eq!(st.clock.unwrap().synced, Some(true));

    // A clock two hours fast: a round that succeeds doesn't make it the last-known-good time, so
    // the right time afterwards is not taken for an impossible one.
    clock::fake_system_clock(7200);
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let st = l.store.load().unwrap().unwrap();
    assert!(
        (st.last_good_time.unwrap() - chrono::Utc::now())
            .num_seconds()
            .abs()
            <= 60
    );
    clock::fake_system_clock(0);
    assert!(!clock::check(&st).impossible);
    let _ = std::fs::remove_dir_all(&l.dir);
    let _ = &l.api;
}
