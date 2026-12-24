// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removal requests (docs/design/removal-requests.md): a person asks only where a policy allows
//! it, one request at a time and not again for a day after a refusal; an admin approves, declines
//! or cancels; personal phones can be approved by the server; roles, device groups and audit.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder().method(m).uri(uri);
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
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
    call(app, m, uri, Some(ADMIN), body).await
}

async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[9; 32]);
    let (_, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (_, k) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        kids.push(k["kid"].as_str().unwrap().to_string());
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
    for kid in kids {
        admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
    }
}

struct Lab {
    pool: PgPool,
    st: mdm_api::AppState,
    api: Router,
    dev: Router,
    group: String,
}

async fn lab(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone());
    let api = mdm_api::router(st.clone());
    let dev = mdm_device::router(mdm_device::AppState::new(pool.clone()).with_kek(kek));
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Front desk"})),
    )
    .await;
    Lab {
        pool,
        st,
        api,
        dev,
        group: g["id"].as_str().unwrap().to_string(),
    }
}

const PATH: &str = "/device/v1/removal-request";

/// Enroll a device into the lab's group; returns (device id, credential).
async fn enroll(l: &Lab, platform: &str, serial: &str) -> (String, String) {
    let (_, t) = admin(
        &l.api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": platform, "device_group_id": l.group})),
    )
    .await;
    let (s, e) = call(
        &l.dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": t["token"], "platform": platform, "serial": serial, "hostname": format!("host-{serial}")})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_id"].as_str().unwrap().to_string(),
        e["device_credential"].as_str().unwrap().to_string(),
    )
}

/// Publish `mdm.removal_request@1` with `value` and assign it to the lab's group.
async fn policy(l: &Lab, value: Value) {
    let (_, p) = admin(
        &l.api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": format!("Removal {}", Uuid::new_v4())})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "mdm.removal_request@1", "value": value}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &l.api,
        Method::PUT,
        &format!("/api/v1/device-groups/{}/policies", l.group),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn ask(l: &Lab, cred: &str) -> (StatusCode, Value) {
    call(
        &l.dev,
        Method::POST,
        PATH,
        Some(cred),
        Some(json!({"reason": "It is mine", "user": "mei"})),
    )
    .await
}

async fn state(l: &Lab, id: &str) -> Value {
    let (s, v) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/removal-requests?device_id={id}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["items"][0].clone()
}

async fn decide(l: &Lab, id: &Value, what: &str, body: Value) -> (StatusCode, Value) {
    admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/removal-requests/{}/{what}", id.as_str().unwrap()),
        Some(body),
    )
    .await
}

async fn ack(l: &Lab, cred: &str, command: &Value, status: &str) {
    let (s, v) = call(
        &l.dev,
        Method::POST,
        "/device/v1/acks",
        Some(cred),
        Some(json!({"results": [{"command_id": command, "status": status}]})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
}

async fn served(l: &Lab, cred: &str) -> usize {
    let (s, v) = call(&l.dev, Method::GET, "/device/v1/sync", Some(cred), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["commands"].as_array().map_or(0, |c| c.len())
}

async fn audited(l: &Lab, action: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT actor FROM audit_log WHERE action = $1 ORDER BY id")
        .bind(action)
        .fetch_all(&l.pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_request_is_approved_and_the_device_leaves(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = lab(opts, connect).await;
    let (id, cred) = enroll(&l, "linux", "SN-REM-0001").await;

    // Nobody asks until a policy allows it; `allow: false` keeps it that way.
    let (s, v) = call(&l.dev, Method::GET, PATH, Some(&cred), None).await;
    assert_eq!((s, &v["allowed"]), (StatusCode::OK, &json!(false)));
    assert_eq!(ask(&l, &cred).await.0, StatusCode::FORBIDDEN);
    policy(&l, json!({"allow": false})).await;
    assert_eq!(ask(&l, &cred).await.0, StatusCode::FORBIDDEN);
    policy(
        &l,
        json!({"notice_minutes": 2, "decision": "automatic_personal"}),
    )
    .await;

    let (s, _) = call(
        &l.dev,
        Method::POST,
        PATH,
        Some(&cred),
        Some(json!({"reason": "  "})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = ask(&l, &cred).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["request"]["state"], "pending");
    // Asking twice answers the open request.
    let (_, again) = ask(&l, &cred).await;
    assert_eq!(again["request"]["id"], v["request"]["id"]);
    assert_eq!(audited(&l, "device.removal_requested").await.len(), 1);

    // A company device waits for an admin even where personal phones don't.
    let round = mdm_api::removal_requests::run_once(&l.st).await.unwrap();
    assert_eq!(round.approved, 0);

    let r = state(&l, &id).await;
    assert_eq!(r["reason"], "It is mine");
    assert_eq!(r["user_name"], "mei");
    let (s, a) = decide(
        &l,
        &r["id"],
        "approve",
        json!({"keep_agent": true, "note": "Thanks"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["state"], "approved");
    let params: Value = sqlx::query_scalar("SELECT params FROM device_commands WHERE id = $1")
        .bind(a["command_id"].as_str().unwrap().parse::<Uuid>().unwrap())
        .fetch_one(&l.pool)
        .await
        .unwrap();
    assert_eq!(params, json!({"keep_agent": true, "notice_secs": 120}));
    assert_eq!(
        decide(&l, &r["id"], "approve", json!({})).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        decide(&l, &r["id"], "decline", json!({})).await.0,
        StatusCode::CONFLICT
    );
    let (_, v) = call(&l.dev, Method::GET, PATH, Some(&cred), None).await;
    assert_eq!(v["request"]["note"], "Thanks");

    ack(&l, &cred, &a["command_id"], "done").await;
    assert_eq!(state(&l, &id).await["state"], "completed");
    let (_, d) = admin(&l.api, Method::GET, &format!("/api/v1/devices/{id}"), None).await;
    assert_eq!(d["status"], "retired");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn declined_withdrawn_cancelled_and_failed(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (id, cred) = enroll(&l, "windows", "SN-REM-0002").await;
    policy(&l, json!({})).await;

    // Taken back, then asked again at once.
    ask(&l, &cred).await;
    let (s, v) = call(&l.dev, Method::DELETE, PATH, Some(&cred), None).await;
    assert_eq!(
        (s, &v["request"]["state"]),
        (StatusCode::OK, &json!("withdrawn"))
    );
    let (s, _) = call(&l.dev, Method::DELETE, PATH, Some(&cred), None).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Declined: the device waits a day.
    let (_, v) = ask(&l, &cred).await;
    let (s, d) = decide(
        &l,
        &v["request"]["id"],
        "decline",
        json!({"note": "Not yet"}),
    )
    .await;
    assert_eq!((s, &d["state"]), (StatusCode::OK, &json!("declined")));
    let (s, v) = ask(&l, &cred).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (_, v) = call(&l.dev, Method::GET, PATH, Some(&cred), None).await;
    assert!(v["ask_again_at"].is_string(), "{v}");
    sqlx::query("UPDATE unenroll_requests SET decided_at = decided_at - interval '25 hours', requested_at = requested_at - interval '25 hours'")
        .execute(&l.pool)
        .await
        .unwrap();

    // Cancelled: the command is no longer handed out.
    let (_, v) = ask(&l, &cred).await;
    let (_, a) = decide(&l, &v["request"]["id"], "approve", json!({})).await;
    assert_eq!(served(&l, &cred).await, 1);
    let (s, c) = decide(&l, &v["request"]["id"], "cancel", json!({})).await;
    assert_eq!((s, &c["state"]), (StatusCode::OK, &json!("cancelled")));
    assert_eq!(served(&l, &cred).await, 0);
    assert_ne!(state(&l, &id).await["state"], "failed");
    // An older device that had the command already and left is retired all the same.
    let (id2, cred2) = enroll(&l, "windows", "SN-REM-0003").await;
    let (_, v2) = ask(&l, &cred2).await;
    let (_, a2) = decide(&l, &v2["request"]["id"], "approve", json!({})).await;
    decide(&l, &v2["request"]["id"], "cancel", json!({})).await;
    ack(&l, &cred2, &a2["command_id"], "done").await;
    assert_eq!(state(&l, &id2).await["state"], "completed");
    let (_, d) = admin(&l.api, Method::GET, &format!("/api/v1/devices/{id2}"), None).await;
    assert_eq!(d["status"], "retired");
    assert!(a["command_id"].is_string());

    // Failed on the device: marked by the next round, and an admin or the person tries again.
    let (_, v) = ask(&l, &cred).await;
    let (_, a) = decide(&l, &v["request"]["id"], "approve", json!({})).await;
    ack(&l, &cred, &a["command_id"], "failed").await;
    let round = mdm_api::removal_requests::run_once(&l.st).await.unwrap();
    assert_eq!(round.failed, 1);
    assert_eq!(state(&l, &id).await["state"], "failed");
    assert_eq!(ask(&l, &cred).await.0, StatusCode::OK);

    // Unenrolled by an admin meanwhile: the waiting request is closed.
    let (_, c) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{id}/commands"),
        Some(json!({"type": "unenroll"})),
    )
    .await;
    ack(&l, &cred, &c["id"], "done").await;
    assert_eq!(state(&l, &id).await["state"], "closed");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn personal_phones_are_approved_without_an_admin(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = lab(opts, connect).await;
    policy(&l, json!({"decision": "automatic_personal"})).await;
    let (own, own_cred) = enroll(&l, "android", "SN-REM-0004").await;
    let (company, company_cred) = enroll(&l, "android", "SN-REM-0005").await;
    for (id, mode) in [(&own, "byod_work_profile"), (&company, "fully_managed")] {
        sqlx::query("UPDATE devices SET management_mode = $2 WHERE id = $1")
            .bind(id.parse::<Uuid>().unwrap())
            .bind(mode)
            .execute(&l.pool)
            .await
            .unwrap();
    }
    ask(&l, &own_cred).await;
    ask(&l, &company_cred).await;
    let round = mdm_api::removal_requests::run_once(&l.st).await.unwrap();
    assert_eq!(round.approved, 1);
    assert_eq!(state(&l, &own).await["state"], "approved");
    assert_eq!(state(&l, &company).await["state"], "pending");
    assert_eq!(
        audited(&l, "device.removal_approved").await,
        ["system:removal-requests"]
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn roles_and_device_groups(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    policy(&l, json!({})).await;
    let (_, cred) = enroll(&l, "linux", "SN-REM-0006").await;
    let (_, v) = ask(&l, &cred).await;
    let rid = v["request"]["id"].as_str().unwrap().to_string();
    let (_, other) = admin(
        &l.api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Elsewhere"})),
    )
    .await;
    let token = |role: &'static str, group: String| {
        let api = l.api.clone();
        async move {
            let (s, v) = admin(
                &api,
                Method::POST,
                "/api/v1/api-tokens",
                Some(json!({"name": format!("{role}-{group}"), "role": role, "device_group_ids": [group]})),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            v["token"].as_str().unwrap().to_string()
        }
    };
    let here = token("admin", l.group.clone()).await;
    let there = token("admin", other["id"].as_str().unwrap().to_string()).await;
    let helpdesk = token("helpdesk", l.group.clone()).await;
    let seen = |t: String| {
        let api = l.api.clone();
        async move {
            let (s, v) = call(
                &api,
                Method::GET,
                "/api/v1/removal-requests?state=pending",
                Some(&t),
                None,
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{v}");
            v["total"].as_i64().unwrap()
        }
    };
    assert_eq!(seen(here.clone()).await, 1);
    assert_eq!(seen(helpdesk.clone()).await, 1);
    assert_eq!(seen(there.clone()).await, 0);
    for (t, want) in [
        (&helpdesk, StatusCode::FORBIDDEN),
        (&there, StatusCode::NOT_FOUND),
        (&here, StatusCode::OK),
    ] {
        let (s, v) = call(
            &l.api,
            Method::POST,
            &format!("/api/v1/removal-requests/{rid}/decline"),
            Some(t),
            Some(json!({})),
        )
        .await;
        assert_eq!(s, want, "{v}");
    }
}
