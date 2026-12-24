// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Deleting device groups (TODO "Test runs clean up after themselves"): refused while active
//! devices are in the group; afterwards the group is gone from lists, its name free, its tokens
//! revoked, and nothing can be assigned to it. Needs `DATABASE_URL`; each test gets a fresh database.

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

async fn call(app: &Router, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn groups_are_deleted_once_no_active_device_is_left(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    let (_, g) = call(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "e2e-1"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, t) = call(
        &admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid, "max_uses": 5})),
    )
    .await;
    let token = t["token"].as_str().unwrap().to_string();
    let (s, e) = call(
        &device,
        Method::POST,
        "/device/v1/enroll",
        Some(json!({"token": token, "platform": "linux", "hostname": "lab"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");

    // An active device is still in it.
    let (s, v) = call(
        &admin,
        Method::DELETE,
        &format!("/api/v1/device-groups/{gid}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    // Once the device is retired, the group goes.
    sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1::uuid")
        .bind(e["device_id"].as_str().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let (s, v) = call(
        &admin,
        Method::DELETE,
        &format!("/api/v1/device-groups/{gid}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["name"], "e2e-1");
    assert_eq!(v["tokens_revoked"], 1);
    let (_, list) = call(&admin, Method::GET, "/api/v1/device-groups", None).await;
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .all(|g| g["id"] != json!(gid)),
        "{list}"
    );
    // The name is free again, the token no longer enrolls, nothing can be assigned.
    let (s, v) = call(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "e2e-1"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/enroll",
        Some(json!({"token": token, "platform": "linux"})),
    )
    .await;
    assert!(s.is_client_error(), "a revoked token enrolls nothing: {s}");
    let (s, _) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/device-groups/{gid}/policies"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Twice: not found. Audited.
    let (s, _) = call(
        &admin,
        Method::DELETE,
        &format!("/api/v1/device-groups/{gid}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'device_group.delete'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 1);
}

/// Device list pages (TODO "Paging on every list"): the console pages through the server with
/// cursors, and `counts=true` counts the whole filter, not one page; without it the answer keeps
/// its old shape.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn device_list_pages_and_counts_the_whole_filter(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    let (_, g) = call(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "pages"})),
    )
    .await;
    let (_, t) = call(
        &admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": g["id"], "max_uses": 5})),
    )
    .await;
    let mut ids = Vec::new();
    for host in ["pc-1", "pc-2", "pc-3"] {
        let (s, e) = call(
            &device,
            Method::POST,
            "/device/v1/enroll",
            Some(json!({"token": t["token"], "platform": "linux", "hostname": host})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{e}");
        ids.push(e["device_id"].as_str().unwrap().to_string());
    }
    sqlx::query(
        "UPDATE devices SET compliance = 'compliant', last_seen = now() WHERE id = $1::uuid",
    )
    .bind(&ids[0])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE devices SET last_seen = now() - interval '2 days' WHERE id = $1::uuid")
        .bind(&ids[1])
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1::uuid")
        .bind(&ids[2])
        .execute(&pool)
        .await
        .unwrap();

    let (s, p1) = call(
        &admin,
        Method::GET,
        "/api/v1/devices?hide_retired=true&counts=true&limit=1",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{p1}");
    assert_eq!(p1["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        p1["counts"],
        json!({"total": 2, "compliant": 1, "non_compliant": 0, "not_seen_day": 1, "not_seen": 0})
    );
    let cursor = p1["next_cursor"].as_str().unwrap();
    let (_, p2) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices?hide_retired=true&counts=true&limit=1&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(p2["items"][0]["id"], json!(ids[1]));
    assert_eq!(p2["counts"]["total"], 2, "counts don't depend on the page");
    // A search narrows the counts too; without counts=true there is no `counts`.
    let (_, p) = call(
        &admin,
        Method::GET,
        "/api/v1/devices?hide_retired=true&counts=true&q=pc-2",
        None,
    )
    .await;
    assert_eq!(p["counts"]["total"], 1, "{p}");
    let (_, p) = call(&admin, Method::GET, "/api/v1/devices", None).await;
    assert_eq!(p["items"].as_array().unwrap().len(), 3);
    assert!(p.get("counts").is_none(), "{p}");
}
