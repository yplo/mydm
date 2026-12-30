// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Listening ports end to end through the admin and device APIs (docs/design/listening-ports.md):
//! the inventory section and what counts as new, the use devices record, the exceptions proposed
//! from it, exceptions of several policies adding up, closing ports per group, and an older agent
//! that reports no ports.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{Envelope, KeyManifest};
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

fn port(port: u16, program: &str, path: &str) -> Value {
    json!({"protocol": "tcp", "port": port, "program": program, "path": path, "state": "open"})
}

async fn report(device: &Router, cred: &str, ports: Value) -> (StatusCode, Value) {
    call(
        device,
        Method::POST,
        "/device/v1/inventory",
        Some(cred),
        Some(json!({"sections": {"os": {"os_name": "Debian"}, "listening_ports": ports}})),
    )
    .await
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn ports_training_exceptions_and_closing(opts: PgPoolOptions, connect: PgConnectOptions) {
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
        Some(json!({"name": "Servers"})),
    )
    .await;
    let gid = group["id"].as_str().unwrap().to_string();
    let (d1, c1) = enroll(&admin, &device, "P1", &gid).await;
    let (_d2, c2) = enroll(&admin, &device, "P2", &gid).await;
    let (d3, c3) = enroll(&admin, &device, "P3", &gid).await;

    // What a device lists first is its baseline; a port that appears later is new.
    let sshd = port(22, "sshd", "/usr/sbin/sshd");
    for c in [&c1, &c2] {
        let (s, v) = report(
            &device,
            c,
            json!({"ports": [sshd], "local_only": 3, "mode": "train",
                   "training_since": "2026-12-01T00:00:00Z"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let (s, v) = adm(&admin, Method::GET, "/api/v1/ports", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["total"], 1, "{v}");
    assert_eq!(v["items"][0]["devices"], 2);
    assert_eq!(v["items"][0]["new_devices"], 0);
    assert_eq!(v["items"][0]["flags"], json!(["remote_access"]));
    let db = port(5432, "postgres", "/home/kim/pg/postgres");
    report(
        &device,
        &c1,
        json!({"ports": [sshd, db], "mode": "train", "training_since": "2026-12-01T00:00:00Z"}),
    )
    .await;
    let (_, v) = adm(&admin, Method::GET, "/api/v1/ports?state=new", None).await;
    assert_eq!(v["total"], 1, "{v}");
    assert_eq!(v["items"][0]["port"], 5432);
    assert_eq!(v["items"][0]["new_devices"], 1);
    let (_, v) = adm(
        &admin,
        Method::GET,
        "/api/v1/ports/devices?platform=linux&protocol=tcp&port=5432&program=postgres",
        None,
    )
    .await;
    assert_eq!(v["items"][0]["device_id"], d1, "{v}");
    assert_eq!(v["items"][0]["is_new"], true);

    // Marked as known, it stays known until another file listens there under the same name.
    let which =
        json!({"platform": "linux", "protocol": "tcp", "port": 5432, "program": "postgres"});
    let (s, v) = adm(
        &admin,
        Method::POST,
        "/api/v1/ports/review",
        Some(which.clone()),
    )
    .await;
    assert_eq!((s, &v["devices"]), (StatusCode::OK, &json!(1)));
    let (_, v) = adm(&admin, Method::GET, "/api/v1/ports?state=new", None).await;
    assert_eq!(v["total"], 0);
    let moved = port(5432, "postgres", "/tmp/postgres");
    report(
        &device,
        &c1,
        json!({"ports": [sshd, moved], "mode": "train"}),
    )
    .await;
    let (_, v) = adm(&admin, Method::GET, "/api/v1/ports?state=new", None).await;
    assert_eq!(v["total"], 1, "{v}");

    // The use of a day: sent again or with lower totals, nothing is counted twice.
    let today = chrono::Utc::now().date_naive();
    let line = |n: u64| {
        json!({"items": [
            {"day": today, "protocol": "tcp", "port": 22, "program": "sshd", "path": "/usr/sbin/sshd",
             "connections": n, "blocked": 0, "networks": ["192.0.2.0/24", "junk"], "last_at": chrono::Utc::now()},
            {"day": "2020-01-01", "protocol": "tcp", "port": 22, "connections": 9, "last_at": chrono::Utc::now()}],
            "future_field": 1})
    };
    for (c, n) in [(&c1, 5), (&c1, 5), (&c1, 2), (&c2, 1)] {
        let (s, v) = call(
            &device,
            Method::POST,
            "/device/v1/ports/observations",
            Some(c),
            Some(line(n)),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["accepted"], 1, "a day long past is left out: {v}");
    }
    let suggestions = format!("/api/v1/ports/suggestions?device_group_id={gid}");
    let (s, v) = adm(&admin, Method::GET, &suggestions, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let x = &v["items"][0];
    assert_eq!(
        (&x["connections"], &x["devices"], &x["excepted"]),
        (&json!(6), &json!(2), &json!(0)),
        "{v}"
    );
    assert_eq!(x["networks"], json!(["192.0.2.0/24"]));
    assert_eq!(
        x["rule"],
        json!({"name": "sshd tcp 22", "protocol": "tcp", "ports": ["22"], "program": "sshd"})
    );
    let (_, v) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{d1}/ports"),
        None,
    )
    .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2, "{v}");

    // Two policies with exceptions add up on the device.
    let mut rule = x["rule"].clone();
    rule["remote"] = json!(["192.0.2.0/24"]);
    let mut assigned = vec![];
    for (name, rule) in [
        ("SSH", rule),
        (
            "Web",
            json!({"name": "web", "protocol": "tcp", "ports": ["443"]}),
        ),
    ] {
        let (_, p) = adm(
            &admin,
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name": name})),
        )
        .await;
        let pid = p["id"].as_str().unwrap();
        let versions = format!("/api/v1/policies/{pid}/versions");
        let publish = |value: Value| json!({"settings": [{"type": "desktop.port_exceptions@1", "value": value}]});
        let (s, v) = adm(
            &admin,
            Method::POST,
            &versions,
            Some(publish(
                json!({"rules": [{"name": "all", "protocol": "tcp"}]}),
            )),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::BAD_REQUEST,
            "an exception for everything: {v}"
        );
        let (s, v) = adm(
            &admin,
            Method::POST,
            &versions,
            Some(publish(json!({"rules": [rule]}))),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        assigned.push(json!({"policy_id": pid, "version": v["version"]}));
    }
    let (s, v) = adm(
        &admin,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": assigned})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let (_, v) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/device-groups/{gid}/effective-policy?platform=linux"),
        None,
    )
    .await;
    assert_eq!(
        v.to_string().matches("policy-").count(),
        2,
        "both policies' exceptions apply: {v}"
    );

    // Closing is turned on for the group, and only an explicit choice reaches the device.
    let effective = format!("/api/v1/device-groups/{gid}/effective-policy?platform=linux");
    let (_, v) = adm(&admin, Method::GET, &effective, None).await;
    assert!(!v.to_string().contains("port_hardening"), "{v}");
    let (s, v) = adm(
        &admin,
        Method::PATCH,
        &format!("/api/v1/settings/groups/{gid}"),
        Some(json!({"values": {"ports.hardening": "enforce"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = adm(&admin, Method::GET, &effective, None).await;
    assert!(
        v.to_string().contains(r#""port_hardening":"enforce""#),
        "{v}"
    );

    // The device closes ports now; one that never reports ports is counted, not judged.
    let mut closed = moved.clone();
    closed["state"] = json!("closed");
    let mut excepted = sshd.clone();
    excepted["exception"] = json!("sshd tcp 22");
    report(
        &device,
        &c1,
        json!({"ports": [excepted, closed], "mode": "enforce"}),
    )
    .await;
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/inventory",
        Some(&c3),
        Some(json!({"sections": {"os": {"os_name": "Debian"}}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = adm(&admin, Method::GET, "/api/v1/ports/groups", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let g = &v["items"][0];
    assert_eq!(
        [
            &g["devices"],
            &g["reporting"],
            &g["training"],
            &g["enforcing"]
        ],
        [&json!(3), &json!(2), &json!(1), &json!(1)],
        "{v}"
    );
    assert_eq!(v["training_days"], 14);
    let (_, v) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{d3}/ports"),
        None,
    )
    .await;
    assert_eq!(v["items"], json!([]));
    let (_, v) = adm(&admin, Method::GET, "/api/v1/ports?state=closed", None).await;
    assert_eq!(v["total"], 1, "{v}");
    let (s, _) = adm(&admin, Method::GET, "/api/v1/ports?state=odd", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // A malformed section is refused, not stored in part.
    let (s, _) = report(
        &device,
        &c1,
        json!({"ports": [{"protocol": "sctp", "port": 1}]}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}
