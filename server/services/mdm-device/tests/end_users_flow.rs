// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device users (PLAN.md, Device users): devices enroll without a user; an admin creates users,
//! imports them, assigns devices, filters and searches by them; re-enrolled hardware keeps its user;
//! deleting a user leaves the devices enrolled and unassigned.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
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

async fn enroll(admin: &Router, device: &Router, serial: &str) -> String {
    let (_, t) = call(
        admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"platform": "linux"})),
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
    e["device_id"].as_str().unwrap().to_string()
}

async fn token(app: &Router, role: &str) -> String {
    let (s, v) = call(
        app,
        Method::POST,
        "/api/v1/api-tokens",
        Some(ADMIN),
        Some(json!({"name": role, "role": role})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["token"].as_str().unwrap().to_string()
}

fn ids(v: &Value) -> Vec<String> {
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap().to_string())
        .collect()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn device_users_assign_filter_and_keep(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    let a = Some(ADMIN);

    // Devices enroll without a user.
    let laptop = enroll(&admin, &device, "SER-LAPTOP-1").await;
    let desktop = enroll(&admin, &device, "SER-DESK-2").await;
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{laptop}"),
        a,
        None,
    )
    .await;
    assert!(d["primary_user_id"].is_null() && d["primary_user_name"].is_null());

    // Create users; usernames are unique regardless of case; bad email refused.
    let (s, alice) = call(
        &admin,
        Method::POST,
        "/api/v1/end-users",
        a,
        Some(json!({"username": "alice", "display_name": "Alice Tan", "email": "alice@example.com", "department": "Finance"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{alice}");
    let alice_id = alice["id"].as_str().unwrap().to_string();
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/end-users",
        a,
        Some(json!({"username": "ALICE"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/end-users",
        a,
        Some(json!({"username": "bob", "email": "not an email"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/end-users",
        a,
        Some(json!({"username": "  "})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // CSV import (parsed by the console): new rows created, existing left alone, invalid reported.
    let (s, imp) = call(
        &admin,
        Method::POST,
        "/api/v1/end-users/import",
        a,
        Some(json!({"users": [
            {"username": "bob", "display_name": "Bob Lim"},
            {"username": "Alice", "display_name": "Someone else"},
            {"username": ""},
            {"username": "carol", "email": "carol@example.com", "employee_id": "E-7"}
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{imp}");
    assert_eq!(
        (
            imp["created"].as_u64(),
            imp["existing"].as_u64(),
            imp["invalid"].as_u64()
        ),
        (Some(2), Some(1), Some(1))
    );
    assert_eq!(imp["rows"][2]["result"], "invalid");
    let (_, a2) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/end-users/{alice_id}"),
        a,
        None,
    )
    .await;
    assert_eq!(a2["display_name"], "Alice Tan", "import never overwrites");

    // Search users.
    let (_, found) = call(&admin, Method::GET, "/api/v1/end-users?q=fin", a, None).await;
    assert_eq!(ids(&found), vec![alice_id.clone()]);
    let (_, all) = call(&admin, Method::GET, "/api/v1/end-users", a, None).await;
    assert_eq!(all["items"].as_array().unwrap().len(), 3);

    // Numbered pages: `offset` skips rows, `total` counts every match; a page past the end is
    // empty and still says how many there are.
    assert_eq!(all["total"], 3);
    assert_eq!(found["total"], 1);
    for (uri, want) in [
        ("/api/v1/end-users?limit=2&offset=0", 0..2),
        ("/api/v1/end-users?limit=2&offset=2", 2..3),
        ("/api/v1/end-users?limit=2&offset=4", 3..3),
        ("/api/v1/end-users?limit=2&offset=-1", 0..2),
    ] {
        let (_, page) = call(&admin, Method::GET, uri, a, None).await;
        assert_eq!(ids(&page), ids(&all)[want], "{uri}");
        assert_eq!(page["total"], 3, "{uri}");
    }
    let (_, devs) = call(&admin, Method::GET, "/api/v1/devices", a, None).await;
    let (_, second) = call(
        &admin,
        Method::GET,
        "/api/v1/devices?limit=1&offset=1&counts=true",
        a,
        None,
    )
    .await;
    assert_eq!(ids(&second), ids(&devs)[1..2]);
    assert_eq!(second["counts"]["total"], ids(&devs).len());

    // Assign both devices to Alice: one user, many devices.
    for dev in [&laptop, &desktop] {
        let (s, d) = call(
            &admin,
            Method::PATCH,
            &format!("/api/v1/devices/{dev}"),
            a,
            Some(json!({"primary_user_id": alice_id})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{d}");
        assert_eq!(d["primary_user_name"], "Alice Tan");
    }
    let (s, _) = call(
        &admin,
        Method::PATCH,
        &format!("/api/v1/devices/{laptop}"),
        a,
        Some(json!({"primary_user_id": uuid::Uuid::now_v7()})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "unknown user refused");
    let (_, u) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/end-users/{alice_id}"),
        a,
        None,
    )
    .await;
    assert_eq!(u["device_count"], 2);

    // Filter and search devices by user.
    let (_, mine) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices?primary_user_id={alice_id}"),
        a,
        None,
    )
    .await;
    assert_eq!(mine["items"].as_array().unwrap().len(), 2);
    let (_, by_name) = call(
        &admin,
        Method::GET,
        "/api/v1/devices?q=alice%20tan",
        a,
        None,
    )
    .await;
    assert_eq!(by_name["items"].as_array().unwrap().len(), 2);
    let (_, none) = call(
        &admin,
        Method::GET,
        "/api/v1/devices?unassigned=true",
        a,
        None,
    )
    .await;
    assert!(none["items"].as_array().unwrap().is_empty());

    // Unassign with null; asset tag alone leaves the user as is.
    let (s, d) = call(
        &admin,
        Method::PATCH,
        &format!("/api/v1/devices/{desktop}"),
        a,
        Some(json!({"primary_user_id": null})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(d["primary_user_id"].is_null());
    let (_, d) = call(
        &admin,
        Method::PATCH,
        &format!("/api/v1/devices/{laptop}"),
        a,
        Some(json!({"asset_tag": "IT-1"})),
    )
    .await;
    assert_eq!(d["primary_user_id"], alice_id.as_str());
    let (_, none) = call(
        &admin,
        Method::GET,
        "/api/v1/devices?unassigned=true",
        a,
        None,
    )
    .await;
    assert_eq!(ids(&none), vec![desktop.clone()]);

    // Re-enrolling the same hardware: the new record keeps the user.
    let laptop2 = enroll(&admin, &device, "SER-LAPTOP-1").await;
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{laptop2}"),
        a,
        None,
    )
    .await;
    assert_eq!(d["primary_user_id"], alice_id.as_str(), "{d}");
    let (_, u) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/end-users/{alice_id}"),
        a,
        None,
    )
    .await;
    assert_eq!(u["device_count"], 1, "retired record not counted");

    // Edit and disable.
    let (s, u) = call(
        &admin,
        Method::PATCH,
        &format!("/api/v1/end-users/{alice_id}"),
        a,
        Some(json!({"department": "", "disabled": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{u}");
    assert!(
        u["department"].is_null()
            && !u["disabled_at"].is_null()
            && u["email"] == "alice@example.com"
    );
    let (_, live) = call(
        &admin,
        Method::GET,
        "/api/v1/end-users?hide_disabled=true",
        a,
        None,
    )
    .await;
    assert!(!ids(&live).contains(&alice_id));
    let (s, _) = call(
        &admin,
        Method::PATCH,
        &format!("/api/v1/end-users/{alice_id}"),
        a,
        Some(json!({"username": "Bob"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // RBAC: read-only sees users but can't change them or assign devices; helpdesk can.
    let ro = token(&admin, "read_only").await;
    let (s, _) = call(&admin, Method::GET, "/api/v1/end-users", Some(&ro), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/end-users",
        Some(&ro),
        Some(json!({"username": "eve"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let hd = token(&admin, "helpdesk").await;
    let (s, d) = call(
        &admin,
        Method::PATCH,
        &format!("/api/v1/devices/{desktop}"),
        Some(&hd),
        Some(json!({"primary_user_id": alice_id})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    let pa = token(&admin, "policy_author").await;
    let (s, _) = call(
        &admin,
        Method::PATCH,
        &format!("/api/v1/devices/{desktop}"),
        Some(&pa),
        Some(json!({"primary_user_id": null})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Delete: devices stay enrolled, unassigned.
    let (s, _) = call(
        &admin,
        Method::DELETE,
        &format!("/api/v1/end-users/{alice_id}"),
        a,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{laptop2}"),
        a,
        None,
    )
    .await;
    assert_eq!(d["status"], "active");
    assert!(d["primary_user_id"].is_null());
    let (s, _) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/end-users/{alice_id}"),
        a,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Every change is audited.
    let actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log WHERE action LIKE 'end_user.%' OR action LIKE 'device.%assign_user'")
        .fetch_all(&pool)
        .await
        .unwrap();
    for want in [
        "end_user.create",
        "end_user.import",
        "end_user.update",
        "end_user.delete",
        "device.assign_user",
        "device.unassign_user",
    ] {
        assert!(
            actions.iter().any(|a| a == want),
            "{want} missing from {actions:?}"
        );
    }
}
