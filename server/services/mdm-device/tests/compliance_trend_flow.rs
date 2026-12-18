// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance over time (docs/design/compliance-configuration.md, "Fleet dashboard"): the daily
//! summary per group, platform and profile, written once however often it runs, devices without
//! a report counted apart and out of the rate, read back within the caller's device groups, kept
//! append-only and pruned by the nightly cleanup.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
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

/// A device in `group` whose last policy report said `compliance` (`None`: never sent one).
async fn device(pool: &PgPool, platform: &str, group: Uuid, compliance: Option<&str>) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id, tenant_id, platform, hostname, serial, device_group_id, compliance)
         VALUES ($1, $2, $3, $4, $4, $5, $6)",
    )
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

fn point<'a>(t: &'a Value, profile: &str) -> &'a Value {
    t["points"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["profile_id"] == profile)
        .unwrap_or_else(|| panic!("no {profile:?} point: {t}"))
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_trend_counts_each_day_once_within_scope(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let api = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let today = Utc::now().date_naive();
    let (office, lab) = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        let office = group(&pool, "Office").await;
        let lab = group(&pool, "Lab").await;
        // Office: a compliant PC passing the profile, a non-compliant one failing it, one whose
        // report is pending and whose profile test ended in an error, and a PC that reports
        // nothing. Lab: a compliant phone (no profile on Android), and a retired PC.
        let w1 = device(&pool, "windows", office, Some("compliant")).await;
        let w2 = device(&pool, "windows", office, Some("non_compliant")).await;
        let w3 = device(&pool, "windows", office, Some("pending")).await;
        device(&pool, "windows", office, None).await;
        device(&pool, "android", lab, Some("compliant")).await;
        let gone = device(&pool, "windows", lab, Some("non_compliant")).await;
        profile_result(&pool, w1, "compliant").await;
        profile_result(&pool, w2, "non_compliant").await;
        profile_result(&pool, w3, "error").await;
        profile_result(&pool, gone, "non_compliant").await;
        sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1")
            .bind(gone)
            .execute(&pool)
            .await
            .unwrap();

        // Written once: the second run of the day adds nothing.
        let n = mdm_db::compliance_trend::record(&pool, DEFAULT_TENANT_ID, today)
            .await
            .unwrap();
        // Office windows: policy report and cis-l1; lab android: policy report.
        assert_eq!(n, 3);
        assert_eq!(
            mdm_db::compliance_trend::record(&pool, DEFAULT_TENANT_ID, today)
                .await
                .unwrap(),
            0
        );
        assert!(
            mdm_db::compliance_trend::recorded(&pool, DEFAULT_TENANT_ID, today)
                .await
                .unwrap()
        );
        // Append-only: a row can't be changed.
        let e = sqlx::query("UPDATE compliance_daily SET compliant = 9")
            .execute(&pool)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("append-only"), "{e}");
        // An old day, for the prune below.
        mdm_db::compliance_trend::record(&pool, DEFAULT_TENANT_ID, today - Duration::days(800))
            .await
            .unwrap();
        (office, lab)
    })
    .await;

    let (s, t) = call(&api, Method::GET, "/api/v1/compliance/trend", ADMIN, None).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(t["keep_days"], 730);
    assert_eq!(
        t["points"].as_array().unwrap().len(),
        2,
        "the old day is outside 90 days: {t}"
    );
    // The policy report: four devices reported (2 compliant, 1 not, 1 pending: unknown, which
    // lowers the rate), one didn't and is out of the rate.
    let p = point(&t, "");
    assert_eq!(p["day"], json!(today));
    assert_eq!(
        (
            &p["devices"],
            &p["compliant"],
            &p["non_compliant"],
            &p["unknown"],
            &p["not_reporting"]
        ),
        (&json!(4), &json!(2), &json!(1), &json!(1), &json!(1)),
        "{p}"
    );
    assert!((p["rate"].as_f64().unwrap() - 2.0 / 4.0).abs() < 1e-9);
    // The profile: the error is unknown; the Windows PC without a result is not reporting; the
    // phone isn't counted.
    let p = point(&t, "cis-l1");
    assert_eq!(
        (
            &p["devices"],
            &p["compliant"],
            &p["unknown"],
            &p["not_reporting"]
        ),
        (&json!(3), &json!(1), &json!(1), &json!(1)),
        "{p}"
    );
    // The home page gives the profile the same rate for today.
    let (s, home) = call(&api, Method::GET, "/api/v1/dashboard", ADMIN, None).await;
    assert_eq!(s, StatusCode::OK, "{home}");
    let tile = home["compliance"]["by_profile"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["profile_id"] == "cis-l1")
        .unwrap_or_else(|| panic!("no cis-l1 tile: {home}"));
    assert_eq!(
        (&tile["devices"], &tile["compliant"], &tile["unknown"]),
        (&p["devices"], &p["compliant"], &p["unknown"]),
        "{tile}"
    );

    // Filters: one platform, one profile.
    let (_, t) = call(
        &api,
        Method::GET,
        "/api/v1/compliance/trend?platform=android&profile_id=",
        ADMIN,
        None,
    )
    .await;
    assert_eq!(t["points"].as_array().unwrap().len(), 1, "{t}");
    assert_eq!(point(&t, "")["devices"], 1);
    let (s, _) = call(
        &api,
        Method::GET,
        "/api/v1/compliance/trend?days=0",
        ADMIN,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // A caller limited to the lab sees the lab only, also when it asks for the office.
    let (s, tok) = call(
        &api,
        Method::POST,
        "/api/v1/api-tokens",
        ADMIN,
        Some(json!({"name": "lab", "role": "read_only", "device_group_ids": [lab]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let lab_token = tok["token"].as_str().unwrap();
    let (s, t) = call(
        &api,
        Method::GET,
        "/api/v1/compliance/trend",
        lab_token,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(t["points"].as_array().unwrap().len(), 1, "{t}");
    assert_eq!(point(&t, "")["devices"], 1);
    let (_, t) = call(
        &api,
        Method::GET,
        &format!("/api/v1/compliance/trend?group_id={office}"),
        lab_token,
        None,
    )
    .await;
    assert_eq!(t["points"], json!([]), "{t}");

    // The nightly cleanup prunes days older than history.compliance_trend_days (730).
    let (s, run) = call(&api, Method::POST, "/api/v1/cleanup/run", ADMIN, None).await;
    assert_eq!(s, StatusCode::OK, "{run}");
    let left: Vec<chrono::NaiveDate> = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        sqlx::query_scalar("SELECT DISTINCT day FROM compliance_daily ORDER BY day")
            .fetch_all(&pool)
            .await
            .unwrap()
    })
    .await;
    assert_eq!(left, vec![today]);
}
