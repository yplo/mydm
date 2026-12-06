// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App control end to end through the admin and device APIs (PLAN.md, "Application allow and block
//! lists (app control)"): lists, training data, suggestions and decisions, publishing into a signed
//! policy (entries filled in and training stamped by the server), block entries that would stop
//! the system refused, replay, events and approval requests, per-device training, RBAC.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{parse_payload, Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::DEFAULT_TENANT_ID;
use mdm_signer::Kek;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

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

async fn adm(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(app, m, uri, Some(ADMIN), body).await
}

async fn keys(admin: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (s, v) = adm(
        admin,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (s, v) = adm(
            admin,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = adm(admin, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = adm(
        admin,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        let (s, v) = adm(
            admin,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

/// Enrolls a Linux device; returns (device id, credential).
async fn enroll(admin: &Router, device: &Router, serial: &str, group: &str) -> (String, String) {
    let (_, t) = adm(
        admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": group})),
    )
    .await;
    let (s, e) = call(
        device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": t["token"], "platform": "linux", "serial": serial, "hostname": format!("pc-{serial}")})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_id"].as_str().unwrap().to_string(),
        e["device_credential"].as_str().unwrap().to_string(),
    )
}

fn htop() -> Value {
    json!({"path": "/usr/bin/htop", "package": "htop", "package_version": "3.3.0-4",
           "package_verified": true, "distribution": true, "repo_key": "ABCD1234"})
}
fn tool() -> Value {
    json!({"path": "/tmp/tool", "sha256": "e".repeat(64), "user_writable": true})
}
fn anydesk() -> Value {
    json!({"path": "/usr/bin/anydesk", "package": "anydesk", "package_version": "6.3",
           "package_verified": true, "repo_key": "FFFF0000"})
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn app_control_lists_training_policy_and_requests(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()).with_kek(kek));
    keys(&admin).await;
    let (_, group) = adm(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Office"})),
    )
    .await;
    let gid = group["id"].as_str().unwrap().to_string();
    let (d1, c1) = enroll(&admin, &device, "S1", &gid).await;
    let (d2, c2) = enroll(&admin, &device, "S2", &gid).await;

    // An allow list starts with the Catalog auto-approve rule.
    let (s, list) = adm(
        &admin,
        Method::POST,
        "/api/v1/app-lists",
        Some(json!({"name": "Office Linux", "platform": "linux", "kind": "allow"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{list}");
    let lid = list["id"].as_str().unwrap().to_string();
    let (_, detail) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/app-lists/{lid}"),
        None,
    )
    .await;
    assert_eq!(detail["rules"][0]["rule"]["kind"], "catalog");

    // Training data from two devices.
    let today = chrono::Utc::now().date_naive().to_string();
    for (cred, prog, runs) in [
        (&c1, htop(), 5),
        (&c2, htop(), 2),
        (&c1, tool(), 1),
        (&c2, anydesk(), 3),
    ] {
        let (s, v) = call(
            &device,
            Method::POST,
            "/device/v1/app-control/observations",
            Some(cred),
            Some(json!({"v": 1, "observations": [{"day": today, "program": prog, "runs": runs}], "future": true})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["accepted"], 1);
    }
    // Suggestions: one rule per program, flags for what needs a look.
    let (s, sg) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/app-control/suggest?list_id={lid}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{sg}");
    assert_eq!(sg["training_devices"], 2);
    let items = sg["suggestions"].as_array().unwrap();
    assert_eq!(items.len(), 3, "{sg}");
    let find = |name: &str| items.iter().find(|x| x["name"] == name).unwrap().clone();
    let h = find("htop");
    assert_eq!(h["devices"], 2);
    assert_eq!(h["match"]["kind"], "package");
    assert_eq!(h["state"], "pending");
    let t = find("tool");
    assert!(t["flags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f == "unsigned"));
    let ad = find("anydesk");
    assert!(ad["flags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f == "remote_access"));

    // An auto-approve rule for the distribution's repository key approves htop only.
    let (s, _) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{lid}/rules"),
        Some(json!({"kind": "repository", "keys": ["abcd1234", "ffff0000"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{lid}/auto-approve"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["approved"], 1,
        "the remote-access tool is never approved automatically: {v}"
    );
    // The admin ignores the unsigned tool by hand.
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{lid}/decisions"),
        Some(json!({"keys": [t["key"]], "state": "ignored"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, detail) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/app-lists/{lid}"),
        None,
    )
    .await;
    assert_eq!(detail["entries"].as_array().unwrap().len(), 1);
    assert_eq!(detail["entries"][0]["source"], "auto:repository");
    assert_eq!(detail["unpublished"], true);
    // Link a second identity (a renamed copy) to the entry.
    let eid = detail["entries"][0]["id"].as_str().unwrap().to_string();
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{lid}/entries/{eid}/link"),
        Some(json!({"match": {"kind": "hash", "sha256": "a".repeat(64)}})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    // Wrong platform rules are refused.
    let (s, _) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{lid}/entries"),
        Some(json!({"match": {"kind": "publisher", "publisher": "Mozilla Corporation"}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{lid}/publish"),
        Some(json!({"note": "first"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["version"], 1);
    assert_eq!(
        v["entries"].as_array().unwrap().len(),
        2,
        "the entry and its linked identity"
    );

    // A block list can't name what the system needs.
    let (_, bl) = adm(
        &admin,
        Method::POST,
        "/api/v1/app-lists",
        Some(json!({"name": "Blocked", "platform": "linux", "kind": "block"})),
    )
    .await;
    let bid = bl["id"].as_str().unwrap().to_string();
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{bid}/entries"),
        Some(json!({"match": {"kind": "package", "package": "systemd"}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{bid}/entries"),
        Some(json!({"program": anydesk(), "source": "suggestion"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{bid}/publish"),
        None,
    )
    .await;

    // Replay: the allow list would block the unsigned tool on S1 and anydesk on S2.
    let (s, r) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/app-control/replay?list_id={lid}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["devices_checked"], 2);
    assert_eq!(r["devices_blocked"], 2);
    assert_eq!(r["warn"], true);

    // Published into a policy: entries filled in by the server, training stamped and kept.
    let (_, p) = adm(
        &admin,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Apps"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let setting = json!({"type": "desktop.app_control@1", "value": {
        "mode": "train", "list_kind": "allow", "lists": [{"id": lid}, {"id": bid}],
        "entries": [{"id": "forged", "name": "x", "action": "allow", "match": {"kind": "path", "path": "/"}}],
        "training": {"duration_days": 7, "started_at": "2001-01-01T00:00:00Z"}}});
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [setting.clone()]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let payload = |v: Value| -> Value {
        let env: Envelope = serde_json::from_value(v["envelope"].clone()).unwrap();
        parse_payload(&env.payload_bytes().unwrap()).unwrap()
    };
    let (_, v1) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/1"),
        None,
    )
    .await;
    let val = payload(v1)["settings"][0]["value"].clone();
    let entries = val["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3, "{val}");
    assert!(
        entries.iter().all(|e| e["id"] != "forged"),
        "entries are never taken from the request"
    );
    assert!(entries
        .iter()
        .any(|e| e["action"] == "block" && e["match"]["package"] == "anydesk"));
    assert_eq!(val["lists"][0]["version"], 1, "the list version is pinned");
    let started = val["training"]["started_at"].as_str().unwrap().to_string();
    assert_ne!(started, "2001-01-01T00:00:00Z");
    let (s, _) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [setting]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, v2) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/2"),
        None,
    )
    .await;
    assert_eq!(
        payload(v2)["settings"][0]["value"]["training"]["started_at"],
        started.as_str()
    );
    // A list of another platform is refused.
    let (_, al) = adm(
        &admin,
        Method::POST,
        "/api/v1/app-lists",
        Some(json!({"name": "Phones", "platform": "android", "kind": "block"})),
    )
    .await;
    let aid = al["id"].as_str().unwrap();
    adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{aid}/entries"),
        Some(json!({"match": {"kind": "android_package", "package": "com.game"}})),
    )
    .await;
    adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{aid}/publish"),
        None,
    )
    .await;
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "desktop.app_control@1", "value": {"mode": "enforce", "lists": [{"id": aid}]}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    // A block and a user's request from the device.
    let rid = uuid::Uuid::new_v4();
    let (s, v) = call(
        &device,
        Method::POST,
        "/device/v1/app-control/events",
        Some(&c1),
        Some(json!({"v": 1,
            "events": [{"id": uuid::Uuid::new_v4(), "at": chrono::Utc::now(), "kind": "blocked", "program": tool(),
                        "reason": {"kind": "not_listed"}, "mode": "enforce", "count": 3, "user": "alice",
                        "mechanism": "fanotify"}],
            "requests": [{"id": rid, "at": chrono::Utc::now(), "program": tool(), "reason": "I need it for a report",
                          "minutes": 1440, "user": "alice"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["accepted"], 1);
    assert_eq!(v["decisions"][0]["state"], "pending");
    let (_, ev) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/app-control/events?device_id={d1}"),
        None,
    )
    .await;
    assert_eq!(ev[0]["kind"], "blocked");
    assert_eq!(ev[0]["count"], 3);
    let (_, reqs) = adm(
        &admin,
        Method::GET,
        "/api/v1/app-control/requests?open=true",
        None,
    )
    .await;
    assert_eq!(reqs[0]["id"], rid.to_string());
    // Approve on that device for an hour: a signed app_control_allow is queued.
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-control/requests/{rid}/approve"),
        Some(json!({"minutes": 60})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "approved");
    let (_, cmds) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{d1}/commands"),
        None,
    )
    .await;
    assert!(cmds.to_string().contains("app_control_allow"), "{cmds}");
    let (s, _) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-control/requests/{rid}/deny"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, v) = call(
        &device,
        Method::POST,
        "/device/v1/app-control/events",
        Some(&c1),
        Some(json!({"events": []})),
    )
    .await;
    assert_eq!(v["decisions"][0]["state"], "approved");
    assert!(v["decisions"][0]["until"].is_string());

    // Training one device for a set time; the generic command endpoint refuses it.
    let (s, run) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/devices/{d2}/app-control/training"),
        Some(json!({"minutes": 2880, "note": "reference PC"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{run}");
    let (s, _) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/devices/{d2}/app-control/training"),
        Some(json!({"minutes": 50_000})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "at most 30 days");
    let (_, view) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{d2}/app-control"),
        None,
    )
    .await;
    assert!(view["training_until"].is_string());
    assert_eq!(
        view["can_train"], false,
        "an agent that doesn't list the capability"
    );
    let (s, _) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/devices/{d2}/commands"),
        Some(json!({"type": "app_control_train", "params": {"duration_minutes": 60}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = adm(
        &admin,
        Method::DELETE,
        &format!("/api/v1/devices/{d2}/app-control/training"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, view) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{d2}/app-control"),
        None,
    )
    .await;
    assert!(view["training_until"].is_null());

    // RBAC: read-only can look, not change; helpdesk trains and decides requests, not lists.
    let token = |role: &'static str| {
        let admin = admin.clone();
        async move {
            let (_, v) = adm(
                &admin,
                Method::POST,
                "/api/v1/api-tokens",
                Some(json!({"name": role, "role": role})),
            )
            .await;
            v["token"].as_str().unwrap().to_string()
        }
    };
    let ro = token("read_only").await;
    assert_eq!(
        call(&admin, Method::GET, "/api/v1/app-lists", Some(&ro), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &admin,
            Method::POST,
            "/api/v1/app-lists",
            Some(&ro),
            Some(json!({"name": "x", "platform": "linux", "kind": "allow"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let hd = token("helpdesk").await;
    assert_eq!(
        call(
            &admin,
            Method::POST,
            &format!("/api/v1/devices/{d1}/app-control/training"),
            Some(&hd),
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        call(
            &admin,
            Method::POST,
            &format!("/api/v1/app-lists/{lid}/publish"),
            Some(&hd),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let pa = token("policy_author").await;
    assert_eq!(
        call(
            &admin,
            Method::POST,
            &format!("/api/v1/app-control/requests/{rid}/deny"),
            Some(&pa),
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    // Everything changed is in the audit log.
    let (_, audit) = adm(&admin, Method::GET, "/api/v1/audit?limit=200", None).await;
    let text = audit.to_string();
    for action in [
        "app_list.create",
        "app_list.auto_approve",
        "app_list.publish",
        "app_control.requested",
        "app_control.request_approved",
        "app_control.training_start",
        "app_control.training_stop",
    ] {
        assert!(text.contains(action), "{action} missing from the audit log");
    }
}

/// Quiet reporting (PLAN.md, "Quiet reporting: special handling for noisy apps"): a quiet group is
/// one row per day however many builds it covers, summaries add up, suggestions leave quiet
/// groups out, the server's own budget stops an older agent that reports every build, the quiet
/// view shows both, and admin rules that would cover system folders are refused at publish.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn quiet_reporting_groups_summaries_and_budget(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()).with_kek(kek));
    keys(&admin).await;
    let (_, group) = adm(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Dev"})),
    )
    .await;
    let gid = group["id"].as_str().unwrap().to_string();
    // The server's budget (set first: the device service caches settings for a while).
    let (s, v) = adm(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"app_control.max_rows_per_device_day": 100}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, c1) = enroll(&admin, &device, "Q1", &gid).await;
    let (_, c2) = enroll(&admin, &device, "Q2", &gid).await;
    let today = chrono::Utc::now().date_naive().to_string();
    let build = |i: u32| {
        json!({"path": format!("/home/dev/src/tool/target/debug/tool-{i:x}"),
                                "sha256": format!("{i:064x}"), "user_writable": true})
    };
    let quiet = |why: &str| {
        json!({"rule": "developer_builds", "group": "dev:tool/target/debug/tool",
                                   "files": 40, "runs": 120, "why": why})
    };

    // A newer agent: two rows for the same group on one day are one row; the summary adds up.
    for i in 0..2 {
        let (s, v) = call(&device, Method::POST, "/device/v1/app-control/observations", Some(&c1),
            Some(json!({"v": 1, "observations": [{"day": today, "program": build(i), "runs": 3, "quiet": quiet("first_seen")}],
                        "quiet_summary": [{"day": today, "rule": "developer_builds", "groups": 1, "files": 20, "runs": 60}]}))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app_control_observations WHERE identity_key LIKE 'quiet:%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rows, 1);

    // An older agent reporting every build: the server keeps at most its budget per day.
    let obs: Vec<Value> = (0..150)
        .map(|i| json!({"day": today, "program": build(1000 + i), "runs": 1}))
        .collect();
    let (s, v) = call(
        &device,
        Method::POST,
        "/device/v1/app-control/observations",
        Some(&c2),
        Some(json!({"v": 1, "observations": obs})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["accepted"], 100);

    // The quiet view: the device's own summary and the server's budget, and the reported group.
    let (s, q) = adm(
        &admin,
        Method::GET,
        "/api/v1/app-control/quiet?days=7",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{q}");
    let rule = |name: &str| {
        q["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["rule"] == name)
            .cloned()
            .unwrap()
    };
    let dev = rule("developer_builds");
    assert_eq!(
        (
            dev["groups_reported"].as_i64(),
            dev["files_counted"].as_i64(),
            dev["runs_counted"].as_i64()
        ),
        (Some(1), Some(40), Some(120)),
        "{q}"
    );
    let over = rule("server_budget");
    assert_eq!(over["files_counted"], 50, "{q}");
    assert_eq!(q["groups"].as_array().unwrap().len(), 1);
    assert_eq!(q["groups"][0]["quiet"]["why"], "first_seen");
    assert_eq!(q["groups"][0]["runs"], 6);

    // Suggestions never offer a quiet group (one build's hash would be useless on a list).
    let (_, list) = adm(
        &admin,
        Method::POST,
        "/api/v1/app-lists",
        Some(json!({"name": "Dev", "platform": "linux", "kind": "allow"})),
    )
    .await;
    let lid = list["id"].as_str().unwrap().to_string();
    let (s, sg) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/app-control/suggest?list_id={lid}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{sg}");
    assert!(
        sg["suggestions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["devices"] != 1 || x["name"] != "tool-0"),
        "{sg}"
    );
    assert_eq!(
        sg["suggestions"].as_array().unwrap().len(),
        100,
        "only the older agent's rows"
    );

    // Publish: own rules within the guard rails pass, a rule over a system folder is refused.
    let (_, p) = adm(
        &admin,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Quiet"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let with_rule = |path: &str| {
        json!({"settings": [{"type": "desktop.app_control@1", "value": {
        "mode": "audit", "list_kind": "allow",
        "report_handling": {"rules": [{"id": "lab", "match": {"paths": [path]}, "group_by": "file_name"}]}}}]})
    };
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(with_rule("{profile}/LabTools/**")),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(with_rule("/usr/bin/**")),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    // Inventory churn: with the policy assigned, an app that updates twice in a day keeps one
    // change entry; the current copy has the newest version.
    let (s, v) = adm(
        &admin,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let dev_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM devices WHERE serial = 'Q1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    for ver in ["131.0.1", "131.0.2", "131.0.3"] {
        let (s, v) = call(&device, Method::POST, "/device/v1/inventory", Some(&c1),
            Some(json!({"sections": {"apps": [{"app_key": "chrome", "name": "Chrome", "version": ver}]}}))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let (_, ch) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{dev_id}/inventory/changes?section=apps"),
        None,
    )
    .await;
    let changed = ch.to_string().matches("\"changed\"").count();
    assert_eq!(changed, 1, "{ch}");
}
