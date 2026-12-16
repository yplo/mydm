// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The console's home page (`GET /api/v1/dashboard`; docs/design/compliance-configuration.md,
//! "Fleet dashboard"): devices by platform, compliance and when last seen, compliance profile
//! rates by profile and group, devices without any report counted as not reporting, retired
//! devices left out, and a caller limited to a device group seeing only that group.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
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
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if body.is_some() {
        r = r.header(header::CONTENT_TYPE, "application/json");
    }
    let r = r
        .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn group(pool: &PgPool, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO device_groups (id, tenant_id, name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(DEFAULT_TENANT_ID)
        .bind(name)
        .execute(pool)
        .await
        .unwrap();
    id
}

/// A device; `seen` is an interval ago (`None`: never), `compliance` its last policy report.
async fn device(
    pool: &PgPool,
    platform: &str,
    group: Uuid,
    seen: Option<&str>,
    compliance: Option<&str>,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(&format!(
        "INSERT INTO devices (id, tenant_id, platform, hostname, serial, device_group_id, compliance, last_seen)
         VALUES ($1, $2, $3, $4, $4, $5, $6, {})",
        seen.map_or("NULL".to_string(), |s| format!("now() - interval '{s}'"))
    ))
    .bind(id)
    .bind(DEFAULT_TENANT_ID)
    .bind(platform)
    .bind(id.to_string())
    .bind(group)
    .bind(compliance)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn profile_result(pool: &PgPool, dev: Uuid, state: &str) {
    sqlx::query(
        "INSERT INTO device_compliance (device_id, tenant_id, setting_id, profile_id, profile_version,
             state, score, counts, results_sha256, checked_at, received_at)
         VALUES ($1, $2, 'cis', 'cis-l1', 1, $3, 50, '{}', $4, now(), now())",
    )
    .bind(dev)
    .bind(DEFAULT_TENANT_ID)
    .bind(state)
    .bind("ab".repeat(32))
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_home_page_counts_the_fleet_in_scope(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let api = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let (office, lab) = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        (group(&pool, "Office").await, group(&pool, "Lab").await)
    })
    .await;

    // Office: a compliant Windows PC seen today with a passing profile, a non-compliant one not
    // seen for 30 days with a failing profile, and a Linux PC that never reported anything.
    // Lab: a compliant Android phone, and a retired PC that must not count.
    let (w1, w2) = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        let w1 = device(&pool, "windows", office, Some("1 hour"), Some("compliant")).await;
        let w2 = device(
            &pool,
            "windows",
            office,
            Some("30 days"),
            Some("non_compliant"),
        )
        .await;
        device(&pool, "linux", office, None, None).await;
        device(&pool, "android", lab, Some("2 hours"), Some("compliant")).await;
        let gone = device(
            &pool,
            "windows",
            lab,
            Some("400 days"),
            Some("non_compliant"),
        )
        .await;
        sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1")
            .bind(gone)
            .execute(&pool)
            .await
            .unwrap();
        profile_result(&pool, w1, "compliant").await;
        profile_result(&pool, w2, "non_compliant").await;
        (w1, w2)
    })
    .await;
    let _ = (w1, w2);

    let (s, d) = call(&api, Method::GET, "/api/v1/dashboard", ADMIN, None).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(d["not_seen_days"], 7);
    let dev = &d["devices"];
    assert_eq!(dev["total"], 4, "the retired PC is left out: {d}");
    assert_eq!(dev["not_seen"], 1);
    assert_eq!(dev["never_seen"], 1);
    assert_eq!(
        dev["by_platform"],
        json!([{"key": "windows", "devices": 2}, {"key": "android", "devices": 1}, {"key": "linux", "devices": 1}])
    );
    // The Linux PC that never reported is not reporting, not failing.
    assert_eq!(
        dev["by_compliance"],
        json!([{"key": "compliant", "devices": 2}, {"key": "non_compliant", "devices": 1}, {"key": "not_reporting", "devices": 1}])
    );
    let c = &d["compliance"];
    assert_eq!(c["by_profile"][0]["profile_id"], "cis-l1");
    assert_eq!(c["by_profile"][0]["compliant"], 1);
    assert_eq!(c["by_profile"][0]["non_compliant"], 1);
    assert_eq!(c["by_group"].as_array().unwrap().len(), 1, "{c}");
    assert_eq!(c["by_group"][0]["group_name"], "Office");
    assert_eq!(c["by_group"][0]["results"], 2);
    assert_eq!(
        c["not_reporting"],
        json!([{"platform": "linux", "devices": 1}])
    );

    // A token limited to the Lab group sees only the Lab phone.
    let (s, t) = call(
        &api,
        Method::POST,
        "/api/v1/api-tokens",
        ADMIN,
        Some(json!({"name": "lab", "role": "read_only", "device_group_ids": [lab]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let lab_token = t["token"].as_str().unwrap();
    let (s, d) = call(&api, Method::GET, "/api/v1/dashboard", lab_token, None).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(d["devices"]["total"], 1, "{d}");
    assert_eq!(
        d["devices"]["by_platform"],
        json!([{"key": "android", "devices": 1}])
    );
    assert_eq!(d["compliance"]["by_profile"], json!([]));
    assert_eq!(d["compliance"]["by_group"], json!([]));
    assert_eq!(d["compliance"]["not_reporting"], json!([]));
}
