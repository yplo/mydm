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
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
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
    // The same again is no change: what the server filled in is the same too.
    let lock = json!({"type": "desktop.screen_lock@1", "value": {"idle_lock_secs": 600}});
    for (settings, want) in [
        (json!([setting]), StatusCode::CONFLICT),
        (json!([setting, lock]), StatusCode::CREATED),
    ] {
        let (s, v) = adm(
            &admin,
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(json!({"settings": settings})),
        )
        .await;
        assert_eq!(s, want, "{v}");
    }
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
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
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

/// Block and unblock from the Apps page (docs/design/app-lifecycle-and-internal-app-store.md,
/// "Console flow"): the app goes onto the platform's block list, the list is published and the
/// policies that use it move to a new version, with the groups that had their newest version.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn apps_are_blocked_and_unblocked_from_the_catalog(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let raw = PgPoolOptions::new()
        .connect_with(connect.clone())
        .await
        .unwrap();
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    keys(&admin).await;
    let (_, group) = adm(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Office"})),
    )
    .await;
    let gid = group["id"].as_str().unwrap().to_string();
    // A block list in a policy assigned to the group.
    let (_, list) = adm(
        &admin,
        Method::POST,
        "/api/v1/app-lists",
        Some(json!({"name": "Linux blocks", "platform": "linux", "kind": "block"})),
    )
    .await;
    let lid = list["id"].as_str().unwrap().to_string();
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/app-lists/{lid}/publish"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, p) = adm(
        &admin,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "App rules"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "desktop.app_control@1",
            "value": {"mode": "enforce", "lists": [{"id": lid}]}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = adm(
        &admin,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let mut conn = raw.acquire().await.unwrap();
    let mut ids = vec![];
    for (platform, ident, name) in [
        ("linux", "htop", "htop"),
        ("linux", "bash", "Bash"),
        ("windows", "Notes.Notes", "Notes"),
        ("android", "com.game", "Game"),
    ] {
        let a =
            mdm_db::apps::upsert_app(&mut conn, DEFAULT_TENANT_ID, platform, ident, name, "test")
                .await
                .unwrap();
        ids.push(a.id.to_string());
    }
    drop(conn);
    let [htop, bash, notes, game] = <[String; 4]>::try_from(ids).unwrap();

    // Block: onto the existing list, published, the policy and its group moved on.
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/apps/{htop}/block"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["list_id"], lid);
    assert_eq!(v["published"], true);
    assert_eq!(v["policies"][0]["id"], pid);
    assert_eq!(v["policies"][0]["version"], 2);
    assert_eq!(v["policies"][0]["groups"], 1);
    let (_, a) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/device-groups/{gid}/policies"),
        None,
    )
    .await;
    assert_eq!(a["assignments"][0]["version"], 2, "{a}");
    let (_, apps) = adm(&admin, Method::GET, "/api/v1/apps", None).await;
    let find = |id: &str| {
        apps.as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(find(&htop)["blocked"][0]["list_id"], lid);
    assert_eq!(find(&bash)["blocked"], json!([]));
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/apps/{htop}/block"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    // Never the system's own packages; a Windows app needs a PC that reports its publisher.
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/apps/{bash}/block"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/apps/{notes}/block"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // Android has no block list yet: one is made.
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/apps/{game}/block"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["list_name"], "Blocked apps (Android)");
    assert_eq!(v["policies"], json!([]));

    // Unblock: off the list, the policy and group moved on again.
    let (s, v) = adm(
        &admin,
        Method::DELETE,
        &format!("/api/v1/apps/{htop}/block"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["lists"][0]["policies"][0]["version"], 3);
    let (_, a) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/device-groups/{gid}/policies"),
        None,
    )
    .await;
    assert_eq!(a["assignments"][0]["version"], 3, "{a}");
    let (_, apps) = adm(&admin, Method::GET, "/api/v1/apps", None).await;
    assert_eq!(
        apps.as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == htop.as_str())
            .unwrap()["blocked"],
        json!([])
    );
    let (s, _) = adm(
        &admin,
        Method::DELETE,
        &format!("/api/v1/apps/{htop}/block"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// Catalog apps are approved by install origin when they are added (docs/design/
/// app-provenance-tracing.md, "Step 1"): published at once where nothing else waits, in the draft
/// otherwise, removable for good, never over a block list.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn added_apps_are_approved_by_where_they_come_from(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let raw = PgPoolOptions::new()
        .connect_with(connect.clone())
        .await
        .unwrap();
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone());
    let admin = mdm_api::router(state.clone());
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    keys(&admin).await;
    let get = |uri: String| {
        let admin = admin.clone();
        async move {
            let (s, v) = adm(&admin, Method::GET, &uri, None).await;
            assert_eq!(s, StatusCode::OK, "{uri}: {v}");
            v
        }
    };
    let post = |uri: String, body: Value| {
        let admin = admin.clone();
        async move {
            let (s, v) = adm(&admin, Method::POST, &uri, Some(body)).await;
            assert!(s.is_success(), "{uri}: {s} {v}");
            v
        }
    };
    let feed = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) VALUES ($1, $2, 'Debian', 'apt', 'https://feed.example', 't')")
        .bind(feed)
        .bind(DEFAULT_TENANT_ID)
        .execute(&raw)
        .await
        .unwrap();
    let track = |pkg: &str| {
        post(
            "/api/v1/app-updates/sources".into(),
            json!({"feed_id": feed, "package_id": pkg, "name": pkg, "approval": "manual"}),
        )
    };

    let gid = post("/api/v1/device-groups".into(), json!({"name": "Office"})).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (d1, c1) = enroll(&admin, &device, "S1", &gid).await;
    let (d2, c2) = enroll(&admin, &device, "S2", &gid).await;
    let lid = post(
        "/api/v1/app-lists".into(),
        json!({"name": "Office Linux", "platform": "linux", "kind": "allow"}),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();
    post(format!("/api/v1/app-lists/{lid}/publish"), json!({})).await;
    let pid = post("/api/v1/policies".into(), json!({"name": "App rules"})).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    post(
        format!("/api/v1/policies/{pid}/versions"),
        json!({"settings": [{"type": "desktop.app_control@1",
            "value": {"mode": "enforce", "lists": [{"id": lid}]}}]}),
    )
    .await;
    let (s, v) = adm(
        &admin,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let assigned = || async {
        get(format!("/api/v1/device-groups/{gid}/policies")).await["assignments"][0]["version"]
            .as_i64()
            .unwrap()
    };

    // Adding the app approves it by origin, publishes the list and moves the policy and group.
    let htop = track("htop").await["app_id"].as_str().unwrap().to_string();
    let app = get(format!("/api/v1/apps/{htop}")).await;
    assert_eq!(app["approved"].as_array().unwrap().len(), 1, "{app}");
    let a = &app["approved"][0];
    assert_eq!(a["match"], json!({"kind": "origin", "app_id": htop}));
    assert_eq!(a["automatic"], true);
    assert_eq!(a["published"], true);
    assert_eq!(assigned().await, 2);
    let version = get(format!("/api/v1/policies/{pid}/versions/2"))
        .await
        .to_string();
    assert!(version.contains(&htop), "devices get the entry: {version}");

    // The chain on the device's app list: feed, catalog app, installed by MyDM. An older agent
    // reports no origin, and one this server can't read counts as none.
    for (c, origin) in [
        (&c1, json!({"channel": "mdm", "app_id": htop})),
        (&c2, json!("?")),
    ] {
        let (s, v) = call(
            &device,
            Method::POST,
            "/device/v1/inventory",
            Some(c),
            Some(json!({"sections": {"apps": [
                {"app_key": "deb:htop", "name": "htop", "version": "3.3.0-4", "origin": origin},
                {"app_key": "deb:vim", "name": "vim", "version": "9"}]}})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let list = get(format!("/api/v1/devices/{d1}/apps")).await;
    let row = |l: &Value, k: &str| {
        l.as_array()
            .unwrap()
            .iter()
            .find(|a| a["app_key"] == k)
            .unwrap()
            .clone()
    };
    let h = row(&list, "deb:htop");
    assert_eq!(
        (&h["origin"], &h["catalog_app_id"], &h["feed_name"]),
        (&json!("mdm"), &json!(htop), &json!("Debian"))
    );
    assert_eq!(row(&list, "deb:vim")["origin"], Value::Null);
    let list = get(format!("/api/v1/devices/{d2}/apps")).await;
    assert_eq!(row(&list, "deb:htop")["origin"], Value::Null);
    assert_eq!(
        get(format!("/api/v1/apps/{htop}")).await["installs"],
        json!([{"version": "3.3.0-4", "devices": 1}])
    );

    // The same as a chain. An agent without traces: only what the app list says.
    let chain = get(format!("/api/v1/apps/{htop}/provenance")).await;
    assert_eq!(chain["items"].as_array().unwrap().len(), 1, "{chain}");
    assert_eq!(chain["items"][0]["traced"], false);
    assert_eq!(chain["items"][0]["app"]["name"], "htop");
    // With a trace: the policy version, the programs, and nothing the server doesn't know itself.
    let program = "b".repeat(64);
    let trace = json!({"app_key": "deb:htop", "name": "htop", "version": "3.3.0-4",
        "app_id": htop, "channel": "mdm", "by": "lab",
        "installer": {"sha256": "a".repeat(64)},
        "policy": {"policy_id": pid, "version": 2, "setting": "desktop.applications@1"},
        "programs": [{"path": "/usr/bin/htop", "sha256": program}]});
    let mut foreign = trace.clone();
    foreign["app_key"] = json!("deb:other");
    foreign["name"] = json!("other");
    foreign["app_id"] = json!(uuid::Uuid::from_u128(1));
    foreign["policy"]["version"] = json!(99);
    let (s, v) = call(
        &device,
        Method::POST,
        "/device/v1/inventory",
        Some(&c1),
        Some(json!({"sections": {"app_provenance": {"apps": [trace, &foreign]}}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let chain = get(format!("/api/v1/devices/{d1}/app-provenance")).await;
    let items = chain["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{chain}");
    let h = &items[0];
    assert_eq!(h["traced"], true);
    assert_eq!(h["policy"]["name"], "App rules");
    assert_eq!(h["policy"]["version"], 2);
    assert_eq!(h["trace"]["programs"][0]["path"], "/usr/bin/htop");
    assert_eq!(h["trace"]["by"], "lab");
    assert_eq!(h["package"], Value::Null);
    assert_eq!(items[1]["app"], Value::Null);
    assert_eq!(items[1]["policy"], Value::Null);
    let chain = get(format!("/api/v1/apps/{htop}/provenance")).await;
    assert_eq!(chain["items"][0]["traced"], true, "{chain}");
    // One install says nothing about what is usual; the device without traces isn't counted.
    let usual = get(format!("/api/v1/apps/{htop}/usual-origin")).await;
    assert_eq!(
        (&usual["installs"], &usual["enough"], &usual["differing"]),
        (&json!(1), &json!(false), &json!([])),
        "{usual}"
    );
    let chain = get(format!("/api/v1/devices/{d2}/app-provenance")).await;
    assert_eq!(chain["items"], json!([]), "an older agent reports nothing");
    // Updated by something else since: the way before it stays, and the update is named.
    let mut updated = trace.clone();
    for k in ["app_id", "installer", "policy"] {
        updated.as_object_mut().unwrap().remove(k);
    }
    updated["app_key"] = json!("deb:htop-new");
    updated["channel"] = json!("user_installer");
    updated["first"] = json!({"app_id": htop, "version": "3.3.0-4", "sha256": "a".repeat(64),
        "policy": trace["policy"]});
    updated["updates"] = json!([{"from": "3.3.0-4", "to": "3.4", "at": "2026-12-08T00:00:00Z",
        "same_signer": true, "signers": ["htop"]}]);
    let report = |apps: Value| {
        call(
            &device,
            Method::POST,
            "/device/v1/inventory",
            Some(&c1),
            Some(json!({"sections": {"app_provenance": {"apps": apps}}})),
        )
    };
    assert_eq!(report(json!([trace, updated])).await.0, StatusCode::OK);
    let chain = get(format!("/api/v1/apps/{htop}/provenance")).await;
    let items = chain["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{chain}");
    let u = items
        .iter()
        .find(|c| c["trace"]["app_key"] == "deb:htop-new")
        .unwrap();
    assert_eq!(
        (&u["app"]["name"], &u["policy"]["version"]),
        (&json!("htop"), &json!(2))
    );
    assert_eq!(u["trace"]["updates"][0]["to"], "3.4");
    assert_eq!(report(json!([trace, foreign])).await.0, StatusCode::OK);
    // Merged over the devices: one path with its version.
    let tree = get(format!("/api/v1/apps/{htop}/files")).await;
    assert_eq!(tree["devices"], 1, "{tree}");
    assert_eq!(tree["files"].as_array().unwrap().len(), 1, "{tree}");
    let f = &tree["files"][0];
    assert_eq!(
        (&f["path"], f["builds"].as_array().unwrap().len()),
        (&json!("/usr/bin/htop"), 1)
    );
    assert_eq!(f["builds"][0]["version"], "3.3.0-4");
    assert_eq!(f["builds"][0]["channel"], "mdm");
    // What the list's entry comes to: the package's program, from the one device that has it.
    let files = get(format!("/api/v1/app-lists/{lid}/files")).await;
    let e = &files["items"][0];
    assert_eq!(
        (&e["app_id"], &e["published"]),
        (&json!(htop), &json!(true))
    );
    assert_eq!(e["devices"], 1, "{e}");
    assert_eq!(e["files"], tree["files"], "one set of data for both views");
    assert_eq!(e["files"][0]["builds"][0]["sha256"], program);
    assert_eq!(e["files"][0]["builds"][0]["by"], "package");
    assert_eq!(
        (&e["deviations"], &tree["deviations"]),
        (&json!(0), &json!(0))
    );
    // Two more, one of them installed from somewhere else and linked to the catalog app.
    for (serial, key, channel) in [("S3", "deb:htop", "mdm"), ("S4", "snap:htop", "snap")] {
        let (d, c) = enroll(&admin, &device, serial, &gid).await;
        let mut t = json!({"app_key": key, "name": "htop", "channel": channel});
        if channel == "mdm" {
            t["app_id"] = json!(htop);
        }
        let (s, v) = call(
            &device,
            Method::POST,
            "/device/v1/inventory",
            Some(&c),
            Some(
                json!({"sections": {"apps": [{"app_key": key, "name": "htop"}],
                "app_provenance": {"apps": [t]}}}),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        if channel != "mdm" {
            sqlx::query(
                "UPDATE device_apps SET catalog_app_id = $1::uuid WHERE device_id = $2::uuid",
            )
            .bind(&htop)
            .bind(&d)
            .execute(&raw)
            .await
            .unwrap();
        }
    }
    let (s, v) = adm(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"provenance.agreement_percent": 60}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let usual = get(format!("/api/v1/apps/{htop}/usual-origin")).await;
    assert_eq!(usual["installs"], 3, "{usual}");
    assert_eq!(
        usual["usual"],
        json!([{"kind": "channel", "value": "mdm", "installs": 2}])
    );
    assert_eq!(usual["differing_total"], 1, "{usual}");
    assert_eq!(
        usual["differing"][0]["differences"],
        json!([{"kind": "channel", "found": "snap", "usual": ["mdm"]}])
    );
    assert_eq!(usual["differing"][0]["sensitive"], false);
    // Account names stay out of the general inventory and its history.
    let inv = get(format!("/api/v1/devices/{d1}/inventory")).await;
    assert_eq!(inv["sections"]["app_provenance"], Value::Null);

    // Removed: off the list and the device's policy, and it stays off in later rounds.
    let (s, v) = adm(
        &admin,
        Method::DELETE,
        &format!("/api/v1/apps/{htop}/approve?list_id={lid}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["lists"][0]["published"], true);
    assert_eq!(assigned().await, 3);
    mdm_api::app_approve::reconcile(&state, "system")
        .await
        .unwrap();
    let app = get(format!("/api/v1/apps/{htop}")).await;
    assert_eq!(app["approved"], json!([]));
    assert_eq!(app["approval_removed"][0]["list_id"], lid.as_str());
    let v = post(format!("/api/v1/apps/{htop}/approve"), json!({})).await;
    assert_eq!(v["lists"][0]["published"], true);
    assert_eq!(assigned().await, 4);
    assert_eq!(
        get(format!("/api/v1/apps/{htop}")).await["approval_removed"],
        json!([])
    );
    // Removing the entry in the list editor is remembered as well.
    let entry = get(format!("/api/v1/apps/{htop}")).await["approved"][0]["entry_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, _) = adm(
        &admin,
        Method::DELETE,
        &format!("/api/v1/app-lists/{lid}/entries/{entry}"),
        None,
    )
    .await;
    assert!(s.is_success());
    mdm_api::app_approve::reconcile(&state, "system")
        .await
        .unwrap();
    assert_eq!(
        get(format!("/api/v1/apps/{htop}")).await["approved"],
        json!([])
    );

    // Someone's unpublished change is never published along: the approval waits in the draft.
    post(
        format!("/api/v1/app-lists/{lid}/entries"),
        json!({"program": self::htop(), "name": "by hand"}),
    )
    .await;
    let before = assigned().await;
    let curl = track("curl").await["app_id"].as_str().unwrap().to_string();
    let app = get(format!("/api/v1/apps/{curl}")).await;
    assert_eq!(app["approved"][0]["published"], false, "{app}");
    assert_eq!(assigned().await, before);

    post(format!("/api/v1/app-lists/{lid}/publish"), json!({})).await;
    let jq = track("jq").await["app_id"].as_str().unwrap().to_string();

    // A blocked app is never approved by itself. The block names the package of the tracked app,
    // not its catalog identifier.
    let v = post(format!("/api/v1/apps/{jq}/block"), json!({})).await;
    let blocks = v["list_id"].as_str().unwrap().to_string();
    let list = get(format!("/api/v1/app-lists/{blocks}")).await;
    assert_eq!(list["entries"][0]["rule"]["package"], "jq", "{list}");
    post(
        "/api/v1/app-lists".into(),
        json!({"name": "Second", "platform": "linux", "kind": "allow"}),
    )
    .await;
    let names = |v: &Value| -> Vec<String> {
        v["approved"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["list_name"].as_str().unwrap().to_string())
            .collect()
    };
    assert!(names(&get(format!("/api/v1/apps/{curl}")).await).contains(&"Second".to_string()));
    assert!(!names(&get(format!("/api/v1/apps/{jq}")).await).contains(&"Second".to_string()));

    // Android: a Play app by package and installer. An app manager may add it, but not move what
    // devices may run: the approval waits in the draft.
    let phones = post(
        "/api/v1/app-lists".into(),
        json!({"name": "Phones", "platform": "android", "kind": "allow"}),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();
    post(format!("/api/v1/app-lists/{phones}/publish"), json!({})).await;
    let t = post(
        "/api/v1/api-tokens".into(),
        json!({"name": "apps", "role": "app_manager"}),
    )
    .await["token"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, v) = call(
        &admin,
        Method::POST,
        "/api/v1/apps/play",
        Some(&t),
        Some(json!({"packages": [{"package": "com.example.mail", "name": "Mail"}]})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let apps = get("/api/v1/apps".into()).await;
    let mail = apps
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["identifier"] == "play:com.example.mail")
        .unwrap();
    assert_eq!(
        mail["approved"][0]["match"],
        json!({"kind": "origin", "app_id": mail["id"], "channel": "store",
               "package": "com.example.mail"})
    );
    assert_eq!(mail["approved"][0]["published"], false);
    let uri = format!("/api/v1/apps/{}/approve", mail["id"].as_str().unwrap());
    let (s, _) = call(&admin, Method::POST, &uri, Some(&t), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // No longer tracked: the approval it has stays, a new list gets none.
    let tree = track("tree").await;
    let id = tree["app_id"].as_str().unwrap().to_string();
    let before = get(format!("/api/v1/apps/{id}")).await["approved"].clone();
    assert!(!before.as_array().unwrap().is_empty());
    let (s, v) = adm(
        &admin,
        Method::DELETE,
        &format!(
            "/api/v1/app-updates/sources/{}",
            tree["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    post(
        "/api/v1/app-lists".into(),
        json!({"name": "After untracking", "platform": "linux", "kind": "allow"}),
    )
    .await;
    assert_eq!(get(format!("/api/v1/apps/{id}")).await["approved"], before);
}

/// New versions of an approved app are learnt from the traces of enough devices and reach the
/// policy by themselves (docs/design/app-provenance-tracing.md, "Learnt traces in policy"): never
/// with a changed signer, never along with somebody else's change, and a removed one stays removed.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn new_versions_are_learnt_from_traces(opts: PgPoolOptions, connect: PgConnectOptions) {
    let raw = PgPoolOptions::new()
        .connect_with(connect.clone())
        .await
        .unwrap();
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone());
    let admin = mdm_api::router(state.clone());
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    keys(&admin).await;
    let get = |uri: String| {
        let admin = admin.clone();
        async move {
            let (s, v) = adm(&admin, Method::GET, &uri, None).await;
            assert_eq!(s, StatusCode::OK, "{uri}: {v}");
            v
        }
    };
    let post = |uri: String, body: Value| {
        let admin = admin.clone();
        async move {
            let (s, v) = adm(&admin, Method::POST, &uri, Some(body)).await;
            assert!(s.is_success(), "{uri}: {s} {v}");
            v
        }
    };
    let text = |v: &Value| v.as_str().unwrap().to_string();
    let feed = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) VALUES ($1, $2, 'Debian', 'apt', 'https://feed.example', 't')")
        .bind(feed)
        .bind(DEFAULT_TENANT_ID)
        .execute(&raw)
        .await
        .unwrap();
    let gid = text(&post("/api/v1/device-groups".into(), json!({"name": "Office"})).await["id"]);
    let mut creds = vec![];
    for s in ["S1", "S2", "S3"] {
        creds.push(enroll(&admin, &device, s, &gid).await.1);
    }
    let lid = text(
        &post(
            "/api/v1/app-lists".into(),
            json!({"name": "Office", "platform": "linux", "kind": "allow"}),
        )
        .await["id"],
    );
    let source = post(
        "/api/v1/app-updates/sources".into(),
        json!({"feed_id": feed, "package_id": "tool", "name": "Tool", "approval": "manual"}),
    )
    .await;
    let app = text(&source["app_id"]);
    // The package MyDM delivers.
    sqlx::query("INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by) VALUES ($1, $2, 1, 'application/octet-stream', 't')")
        .bind(DEFAULT_TENANT_ID)
        .bind("a".repeat(64))
        .execute(&raw)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, sha256, approved_by, approved_at)
         VALUES ($1, $2::uuid, '1.0', 'approved', $3, 't', now())",
    )
    .bind(DEFAULT_TENANT_ID)
    .bind(source["id"].as_str().unwrap())
    .bind("a".repeat(64))
    .execute(&raw)
    .await
    .unwrap();
    post(format!("/api/v1/app-lists/{lid}/publish"), json!({})).await;
    let pid = text(&post("/api/v1/policies".into(), json!({"name": "App rules"})).await["id"]);
    post(
        format!("/api/v1/policies/{pid}/versions"),
        json!({"settings": [{"type": "desktop.app_control@1",
            "value": {"mode": "enforce", "lists": [{"id": lid}]}}]}),
    )
    .await;
    let (s, v) = adm(
        &admin,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let assigned = || async {
        get(format!("/api/v1/device-groups/{gid}/policies")).await["assignments"][0]["version"]
            .as_i64()
            .unwrap()
    };

    // Who may not publish policies may not have the server do it either. The rule exists once per
    // list, and not for Android.
    let rules = format!("/api/v1/app-lists/{lid}/rules");
    let author = text(
        &post(
            "/api/v1/api-tokens".into(),
            json!({"name": "author", "role": "policy_author"}),
        )
        .await["token"],
    );
    let rule = json!({"kind": "trace", "min_devices": 2, "update_policies": true});
    let (s, v) = call(
        &admin,
        Method::POST,
        &rules,
        Some(&author),
        Some(rule.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    for bad in [
        json!({"kind": "trace", "min_devices": 1}),
        json!({"kind": "trace", "min_percent": 50}),
        json!({"kind": "trace", "min_days": 0}),
        json!({"kind": "trace", "platform_percent": 0}),
        json!({"kind": "trace", "platform_percent": 101}),
    ] {
        let (s, v) = adm(&admin, Method::POST, &rules, Some(bad)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    post(rules.clone(), rule.clone()).await;
    let (s, _) = adm(&admin, Method::POST, &rules, Some(rule.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = adm(
        &admin,
        Method::POST,
        "/api/v1/app-lists",
        Some(json!({"name": "P", "platform": "android", "kind": "allow", "rules": [rule]})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let report = |version: &str, channel: &str, signer: &str, hash: char, of: usize| {
        let mut trace = json!({"app_key": "deb:tool", "name": "Tool", "version": version,
            "channel": channel, "app_signer": {"by": signer},
            "programs": [{"path": "/usr/bin/tool", "sha256": hash.to_string().repeat(64)},
                         {"path": "/usr/bin/helper", "sha256": "9".repeat(64)}]});
        let mut row = json!({"app_key": "deb:tool", "name": "Tool", "version": version});
        if channel == "mdm" {
            trace["app_id"] = json!(app);
            trace["installer"] = json!({"sha256": "a".repeat(64)});
            row["origin"] = json!({"channel": "mdm", "app_id": app});
        }
        let body = json!({"sections": {"apps": [row], "app_provenance": {"apps": [trace]}}});
        let (creds, device) = (creds[..of].to_vec(), device.clone());
        async move {
            for c in &creds {
                let (s, v) = call(
                    &device,
                    Method::POST,
                    "/device/v1/inventory",
                    Some(c),
                    Some(body.clone()),
                )
                .await;
                assert_eq!(s, StatusCode::OK, "{v}");
            }
        }
    };
    let round = || async { mdm_api::app_control::tick(&state).await.unwrap() };
    let age = || async {
        sqlx::query(
            "UPDATE app_list_learnt SET programs = (SELECT jsonb_agg(p || jsonb_build_object(
                'first_seen', now() - interval '4 days')) FROM jsonb_array_elements(programs) p)
              WHERE jsonb_array_length(programs) > 0",
        )
        .execute(&raw)
        .await
        .unwrap();
    };
    let learnt = |version: &str| {
        let (uri, version) = (
            format!("/api/v1/app-lists/{lid}/learnt"),
            version.to_string(),
        );
        async move {
            let v = get(uri).await;
            v["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["version"] == version)
                .unwrap_or_else(|| panic!("{version}: {v}"))
                .clone()
        }
    };

    // One device isn't enough; three are, but only after some days.
    report("1.0", "mdm", "Tool Ltd", 'b', 1).await;
    round().await;
    age().await;
    round().await;
    assert_eq!(learnt("1.0").await["state"], "training");
    report("1.0", "mdm", "Tool Ltd", 'b', 3).await;
    sqlx::query("DELETE FROM app_list_learnt")
        .execute(&raw)
        .await
        .unwrap();
    round().await;
    assert_eq!(learnt("1.0").await["state"], "training");
    assert_eq!(assigned().await, 1);
    age().await;
    round().await;
    let v = learnt("1.0").await;
    assert_eq!(
        (&v["state"], &v["app_name"]),
        (&json!("in_policy"), &json!("Tool")),
        "{v}"
    );
    assert_eq!(assigned().await, 2);
    let policy = get(format!("/api/v1/policies/{pid}/versions/2"))
        .await
        .to_string();
    assert!(
        policy.contains(&"b".repeat(64)) && policy.contains(&"9".repeat(64)),
        "{policy}"
    );
    round().await;
    assert_eq!(assigned().await, 2, "nothing new, nothing signed");
    let files = get(format!("/api/v1/app-lists/{lid}/files")).await;
    let e = files["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["app_id"] == json!(app))
        .unwrap_or_else(|| panic!("{files}"));
    assert_eq!(e["files"][1]["path"], "/usr/bin/tool", "{e}");
    assert_eq!(e["files"][1]["builds"][0]["by"], "hash");
    assert_eq!(e["deviations"], 0, "{e}");

    // The app's own updater, the same publisher. Every device moved on, so no trace names the
    // catalog app any more: its key does.
    report("1.1", "user_installer", "Tool Ltd", 'c', 3).await;
    round().await;
    age().await;
    round().await;
    assert_eq!(learnt("1.1").await["state"], "in_policy");
    assert_eq!(assigned().await, 3);

    // Two devices go back to 1.0: one path in the tree, both versions below it.
    report("1.0", "mdm", "Tool Ltd", 'b', 2).await;
    let tree = get(format!("/api/v1/apps/{app}/files")).await;
    let tool = tree["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "/usr/bin/tool")
        .unwrap();
    let builds: Vec<(&str, u64)> = tool["builds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            (
                b["version"].as_str().unwrap(),
                b["devices"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(builds, [("1.1", 1), ("1.0", 2)], "{tree}");

    // Another publisher: an admin decides.
    report("1.2", "user_installer", "Somebody", 'd', 3).await;
    round().await;
    age().await;
    round().await;
    let v = learnt("1.2").await;
    assert_eq!(v["state"], "held", "{v}");
    assert_eq!(v["reasons"], json!(["signer_changed"]));
    // Both views name the one file no entry covers (the helper is the same as before).
    let tree = get(format!("/api/v1/apps/{app}/files")).await;
    assert_eq!(tree["deviations"], 1, "{tree}");
    let files = get(format!("/api/v1/app-lists/{lid}/files")).await;
    let e = files["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["app_id"] == json!(app))
        .unwrap();
    assert_eq!(e["deviations"], 1, "{e}");
    assert_eq!(assigned().await, 3);
    let decide = format!("/api/v1/app-lists/{lid}/learnt/{}", text(&v["id"]));
    let (s, _) = call(
        &admin,
        Method::POST,
        &decide,
        Some(&author),
        Some(json!({"state": "approved"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "it would reach policies");
    post(decide, json!({"state": "approved"})).await;
    round().await;
    assert_eq!(learnt("1.2").await["state"], "in_policy");
    assert_eq!(assigned().await, 4);

    // Three versions: the oldest, which no device has any more, left the list and the policy.
    assert_eq!(learnt("1.0").await["state"], "replaced");
    report("1.3", "user_installer", "Tool Ltd", 'e', 3).await;
    round().await;
    age().await;
    // A draft of the policy: somebody is working on it, so it isn't touched.
    let (s, v) = adm(
        &admin,
        Method::PUT,
        &format!("/api/v1/policies/{pid}/draft"),
        Some(json!({"settings": [{"type": "desktop.app_control@1",
            "value": {"mode": "audit", "lists": [{"id": lid}]}}]})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    round().await;
    assert_eq!(learnt("1.3").await["state"], "learnt");
    assert_eq!(assigned().await, 4);
    let v = get(format!("/api/v1/app-lists/{lid}/learnt")).await;
    assert_eq!(v["policies_waiting"], json!(["App rules"]), "{v}");
    let (s, v) = adm(
        &admin,
        Method::DELETE,
        &format!("/api/v1/policies/{pid}/draft"),
        None,
    )
    .await;
    assert!(s.is_success(), "{v}");
    round().await;
    assert_eq!(learnt("1.3").await["state"], "in_policy");
    assert_eq!(assigned().await, 5);
    let policy = get(format!("/api/v1/policies/{pid}/versions/5"))
        .await
        .to_string();
    assert!(!policy.contains(&"b".repeat(64)), "{policy}");

    // Somebody's own change on the list is never published along.
    post(
        format!("/api/v1/app-lists/{lid}/entries"),
        json!({"program": htop(), "name": "by hand"}),
    )
    .await;
    report("1.4", "user_installer", "Tool Ltd", 'f', 3).await;
    round().await;
    age().await;
    round().await;
    assert_eq!(learnt("1.4").await["state"], "learnt");
    assert_eq!(assigned().await, 5);
    assert_eq!(
        get(format!("/api/v1/app-lists/{lid}/learnt")).await["list_waits"],
        true
    );
    // Published by hand: still not put into the policy by the server, which would carry the
    // hand-made entry.
    post(format!("/api/v1/app-lists/{lid}/publish"), json!({})).await;
    round().await;
    assert_eq!(assigned().await, 5);

    // Removed on the list: refused, the app's approval stays, and it isn't learnt again.
    let entry = text(&learnt("1.4").await["entry_id"]);
    let (s, _) = adm(
        &admin,
        Method::DELETE,
        &format!("/api/v1/app-lists/{lid}/entries/{entry}"),
        None,
    )
    .await;
    assert!(s.is_success());
    round().await;
    round().await;
    assert_eq!(learnt("1.4").await["state"], "refused");
    let a = get(format!("/api/v1/apps/{app}")).await;
    assert_eq!(a["approval_removed"], json!([]), "{a}");

    // A share of all devices of the platform instead of a number: two of three aren't 70 %.
    sqlx::query("DELETE FROM app_list_rules WHERE list_id = $1")
        .bind(lid.parse::<uuid::Uuid>().unwrap())
        .execute(&raw)
        .await
        .unwrap();
    post(
        rules.clone(),
        json!({"kind": "trace", "platform_percent": 70}),
    )
    .await;
    let v = get(format!("/api/v1/app-lists/{lid}/learnt")).await;
    assert_eq!(
        (&v["rule"]["platform_percent"], &v["rule"]["min_devices"]),
        (&json!(70), &json!(3)),
        "{v}"
    );
    for (of, state) in [(2, "training"), (3, "learnt")] {
        report("1.5", "user_installer", "Tool Ltd", '7', of).await;
        round().await;
        age().await;
        round().await;
        assert_eq!(learnt("1.5").await["state"], state, "{of} devices");
    }

    // A quarantine: a file only one device has, approved once the days are over and a scan after
    // them is clean; one with a warning waits for an admin, also after a clean scan.
    sqlx::query("DELETE FROM app_list_rules WHERE list_id = $1")
        .bind(lid.parse::<uuid::Uuid>().unwrap())
        .execute(&raw)
        .await
        .unwrap();
    for bad in [0, 366] {
        let (s, v) = adm(
            &admin,
            Method::POST,
            &rules,
            Some(json!({"kind": "trace", "scan_days": bad})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    post(
        rules.clone(),
        json!({"kind": "trace", "min_devices": 2, "scan_days": 3}),
    )
    .await;
    let (plugin, bad) = ("1a".repeat(32), "2b".repeat(32));
    let later = |found: Option<&str>| {
        let at = chrono::Utc::now();
        let scan = |found: Option<&str>| match found {
            Some(f) => json!({"at": at, "signatures": at, "found": f}),
            None => json!({"at": at, "signatures": at}),
        };
        let body = json!({"sections": {"app_provenance": {"apps": [{
            "app_key": "deb:tool", "name": "Tool", "version": "1.5", "channel": "user_installer",
            "app_signer": {"by": "Tool Ltd"},
            "programs": [{"path": "/usr/bin/tool", "sha256": "7".repeat(64)},
                {"path": "/opt/tool/plugin", "sha256": plugin, "later": true, "scan": scan(None)},
                {"path": "/opt/tool/bad", "sha256": bad, "later": true, "scan": scan(found)}]}]}}});
        let (cred, device) = (creds[0].clone(), device.clone());
        async move {
            let (s, v) = call(
                &device,
                Method::POST,
                "/device/v1/inventory",
                Some(&cred),
                Some(body),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }
    };
    let entries = || async { get(format!("/api/v1/app-lists/{lid}")).await["entries"].to_string() };
    later(Some("Eicar")).await;
    round().await;
    assert!(!entries().await.contains(&plugin), "in quarantine");
    age().await;
    later(None).await;
    round().await;
    let e = entries().await;
    assert!(e.contains(&plugin), "{e}");
    assert!(!e.contains(&bad), "one warning is enough: {e}");

    // An admin decides about the other one, and only about files a device reports.
    let files = format!("/api/v1/app-lists/{lid}/files");
    let decide = |sha: &str, state: &str| json!({"app_id": app, "files": [sha], "state": state});
    for body in [
        decide(&"3c".repeat(32), "approved"),
        decide(&bad, "perhaps"),
    ] {
        let (s, v) = adm(&admin, Method::POST, &files, Some(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    let (s, _) = adm(
        &admin,
        Method::POST,
        &files,
        Some(decide(&plugin, "refused")),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "an entry approves it");
    post(files.clone(), decide(&bad, "refused")).await;
    round().await;
    assert!(!entries().await.contains(&bad));
    let v = get(files.clone()).await.to_string();
    assert!(v.contains("\"refused\":true"), "{v}");
    post(files.clone(), decide(&bad, "approved")).await;
    assert!(entries().await.contains(&bad));

    // A training group: the server installs the list's tracked apps there, and one install is
    // enough to learn the files that came with it.
    sqlx::query("DELETE FROM app_list_rules WHERE list_id = $1")
        .bind(lid.parse::<uuid::Uuid>().unwrap())
        .execute(&raw)
        .await
        .unwrap();
    let train =
        text(&post("/api/v1/device-groups".into(), json!({"name": "Training"})).await["id"]);
    let rule = |group: &str| json!({"kind": "trace", "min_devices": 50, "train_group": group});
    let (s, v) = adm(
        &admin,
        Method::POST,
        &rules,
        Some(rule(&uuid::Uuid::new_v4().to_string())),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = call(
        &admin,
        Method::POST,
        &rules,
        Some(&author),
        Some(rule(&train)),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "it publishes a policy: {v}");
    sqlx::query(
        "INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, sha256, setting, approved_by, approved_at)
         VALUES ($1, $2::uuid, '3.0', 'approved', $3, $4, 't', now())",
    )
    .bind(DEFAULT_TENANT_ID)
    .bind(source["id"].as_str().unwrap())
    .bind("a".repeat(64))
    .bind(json!({"format": "deb", "name": "Tool", "package_name": "tool", "version": "3.0",
        "mdm": {"app_id": app, "sha256": "a".repeat(64), "size": 1, "file_name": "tool.deb"}}))
    .execute(&raw)
    .await
    .unwrap();
    post(rules.clone(), rule(&train)).await;
    round().await;
    let assignments = || async {
        get(format!("/api/v1/device-groups/{train}/policies")).await["assignments"].clone()
    };
    let a = assignments().await;
    assert_eq!(a.as_array().unwrap().len(), 1, "{a}");
    let trainer = text(&a[0]["policy_id"]);
    let v = get(format!(
        "/api/v1/policies/{trainer}/versions/{}",
        a[0]["version"]
    ))
    .await
    .to_string();
    assert!(
        v.contains(&app) && v.contains("desktop.applications@1"),
        "{v}"
    );
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{trainer}/versions"),
        Some(json!({"settings": []})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "kept by app control: {v}");
    round().await;
    assert_eq!(assignments().await, a, "nothing new, nothing signed");

    let cred = enroll(&admin, &device, "T1", &train).await.1;
    let (came, after) = ("4d".repeat(32), "5e".repeat(32));
    let body = json!({"sections": {"app_provenance": {"apps": [{
        "app_key": "deb:tool", "name": "Tool", "version": "3.0", "channel": "mdm", "app_id": app,
        "installer": {"sha256": "a".repeat(64)}, "app_signer": {"by": "Tool Ltd"},
        "programs": [{"path": "/usr/bin/tool", "sha256": came},
                     {"path": "/opt/tool/after", "sha256": after, "later": true}]}]}}});
    let (s, v) = call(
        &device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(body),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    round().await;
    let v = learnt("3.0").await;
    assert_eq!(v["state"], "learnt", "{v}");
    let e = entries().await;
    assert!(e.contains(&came) && !e.contains(&after), "{e}");

    // Without the rule the group loses the policy.
    sqlx::query("DELETE FROM app_list_rules WHERE list_id = $1")
        .bind(lid.parse::<uuid::Uuid>().unwrap())
        .execute(&raw)
        .await
        .unwrap();
    round().await;
    assert_eq!(assignments().await, json!([]));

    // Apps that update themselves: the entry comes from MyDM's own install of the app.
    let mine = |v: Value| -> Vec<Value> {
        let all = v["entries"].as_array().unwrap().iter();
        all.filter(|e| e["source"] == "auto:self_update")
            .cloned()
            .collect()
    };
    let self_update = || async { mine(get(format!("/api/v1/app-lists/{lid}")).await) };
    let body = json!({"kind": "self_update", "apps": [app]});
    let rid = text(&post(rules.clone(), body.clone()).await["id"]);
    let e = self_update().await;
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0]["rule"]["package"], "tool");
    assert_eq!(e[0]["rule"]["app_id"], json!(app));
    let (s, _) = adm(&admin, Method::POST, &rules, Some(body.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT);
    // Taken out by hand it stays out, and the app stays approved.
    let one = format!("/api/v1/app-lists/{lid}/entries/{}", text(&e[0]["id"]));
    let (s, _) = adm(&admin, Method::DELETE, &one, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    round().await;
    assert!(self_update().await.is_empty());
    assert!(entries().await.contains("\"origin\""));
    let drop_rule = |rid: String| {
        let (admin, uri) = (admin.clone(), format!("{rules}/{rid}"));
        async move { adm(&admin, Method::DELETE, &uri, None).await.0 }
    };
    assert_eq!(drop_rule(rid).await, StatusCode::NO_CONTENT);
    // Added again it starts over, and its entries go with it.
    let rid = text(&post(rules.clone(), body).await["id"]);
    assert_eq!(self_update().await.len(), 1);
    assert_eq!(drop_rule(rid).await, StatusCode::NO_CONTENT);
    assert!(self_update().await.is_empty());

    let audit = get("/api/v1/audit?limit=200".into()).await.to_string();
    assert!(audit.contains("app_list.training"));
    assert!(audit.contains("app_list.files_decide"));
    assert!(audit.contains("app_list.trace_learn") && audit.contains("app_list.trace_publish"));
    assert!(audit.contains("app_list.trace_decide"));

    // A list's entries carry the category of the catalog app their tracked app belongs to, for
    // the console's category filter (and none without a tracked app or a category).
    sqlx::query(
        "INSERT INTO app_list_entries (list_id, id, name, action, rule, app_source_id, created_by)
         VALUES ($1::uuid, 'cat-test', 'Tool (category)', 'allow', '{\"kind\": \"path\", \"path\": \"/usr/bin/tool\"}', $2::uuid, 't')",
    )
    .bind(&lid)
    .bind(source["id"].as_str().unwrap())
    .execute(&raw)
    .await
    .unwrap();
    sqlx::query("UPDATE apps SET category = 'Utilities' WHERE id = $1::uuid")
        .bind(&app)
        .execute(&raw)
        .await
        .unwrap();
    let list = get(format!("/api/v1/app-lists/{lid}")).await;
    let entries = list["entries"].as_array().unwrap();
    let tagged = entries.iter().find(|e| e["id"] == "cat-test").unwrap();
    assert_eq!(tagged["category"], "Utilities", "{list}");
    assert!(entries
        .iter()
        .filter(|e| e["app_source_id"].is_null())
        .all(|e| e["category"].is_null()));
}
