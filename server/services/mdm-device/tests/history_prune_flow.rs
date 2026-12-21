// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Pruning of server history tables by the nightly cleanup (docs/design/storage-limits-and-
//! logging-controls.md, "Build spec: pruning of server history"): rows past each `history.*`
//! limit go, what a table always keeps stays, 0 keeps everything, another tenant is untouched,
//! and the preview, the run's summary and the audit log say what happened.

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

async fn exec(pool: &PgPool, sql: &str, t: Uuid, d: Uuid) {
    sqlx::query(sql)
        .bind(t)
        .bind(d)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// History rows for one device: some past the default limits, some within, and the rows each
/// table always keeps. `$1` tenant, `$2` device.
async fn history(pool: &PgPool, t: Uuid, d: Uuid) {
    for sql in [
        // Reports (90 days): the 200-day one goes; the 100-day one is the device's newest, so stays.
        "INSERT INTO device_reports (tenant_id, device_id, observed_at, received_at, settings, events)
         VALUES ($1, $2, now() - interval '200 days', now() - interval '200 days', '[]', '[]'),
                ($1, $2, now() - interval '100 days', now() - interval '100 days', '[]', '[]')",
        // Compliance (365 days): r1 at 400 days goes, its newer 380-day result stays; r2 stays.
        "INSERT INTO compliance_results (tenant_id, device_id, setting_id, profile_id, profile_version, rule_id, outcome, checked_at)
         VALUES ($1, $2, 's', 'p', 1, 'r1', 'fail', now() - interval '400 days'),
                ($1, $2, 's', 'p', 1, 'r1', 'pass', now() - interval '380 days'),
                ($1, $2, 's', 'p', 1, 'r2', 'pass', now() - interval '10 days')",
        // Commands (365 days): an old finished one goes, an old one still queued stays.
        "INSERT INTO device_commands (id, tenant_id, device_id, type, envelope, kid, issued_at, expires_at, created_by, status, result_at)
         VALUES (gen_random_uuid(), $1, $2, 'sync', '{}', 'k', now() - interval '400 days', now() - interval '399 days', 'test', 'done', now() - interval '400 days'),
                (gen_random_uuid(), $1, $2, 'sync', '{}', 'k', now() - interval '400 days', now() - interval '399 days', 'test', 'queued', NULL)",
        // Windows Update events (180 days) and sign-in events (365 days).
        "INSERT INTO wsus_events (tenant_id, device_id, client_id, event_id, received_at)
         VALUES ($1, $2, 'c', 1, now() - interval '200 days'), ($1, $2, 'c', 2, now() - interval '1 day')",
        "INSERT INTO user_signin_events (id, tenant_id, device_id, username, result, created_at)
         VALUES (gen_random_uuid(), $1, $2, 'u', 'ok', now() - interval '400 days')",
        // Requests (365 days): a denied one long expired goes, a pending one stays.
        "INSERT INTO credential_requests (id, tenant_id, device_id, account, reason, requested_by, requested_at, expires_at, status, decided_at)
         VALUES (gen_random_uuid(), $1, $2, 'a', 'r', 'x', now() - interval '400 days', now() - interval '399 days', 'denied', now() - interval '400 days'),
                (gen_random_uuid(), $1, $2, 'a', 'r', 'x', now() - interval '400 days', now() - interval '399 days', 'pending', NULL)",
        // The inventory change log: kept by default (0).
        "INSERT INTO inventory_changes (tenant_id, device_id, section, item, change, observed_at, received_at)
         VALUES ($1, $2, 'os', '', 'changed', now() - interval '1000 days', now() - interval '1000 days')",
    ] {
        exec(pool, sql, t, d).await;
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn history_tables_are_pruned(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let other = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'second')")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    let (mine, theirs) = (Uuid::new_v4(), Uuid::new_v4());
    for (t, d) in [(DEFAULT_TENANT_ID, mine), (other, theirs)] {
        exec(
            &pool,
            "INSERT INTO devices (id, tenant_id, platform, hostname, serial) VALUES ($2, $1, 'linux', 'h', 'SN')",
            t,
            d,
        )
        .await;
        history(&pool, t, d).await;
    }
    let rows =
        |table: &str, d: Uuid| format!("SELECT count(*) FROM {table} WHERE device_id = '{d}'");

    // The preview counts what would go, table by table, and changes nothing.
    let (s, p) = call(&admin, Method::GET, "/api/v1/cleanup/preview", None).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let preview: Vec<(String, i64)> = p["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            (
                h["table"].as_str().unwrap().to_string(),
                h["rows"].as_i64().unwrap(),
            )
        })
        .collect();
    for (table, n) in [
        ("device_reports", 1),
        ("compliance_results", 1),
        ("device_commands", 1),
        ("wsus_events", 1),
        ("user_signin_events", 1),
        ("credential_requests", 1),
    ] {
        assert!(
            preview.contains(&(table.to_string(), n)),
            "{table}: {preview:?}"
        );
    }
    assert!(
        !preview.iter().any(|(t, _)| t == "inventory_changes"),
        "0 = keep: no limit, so not listed: {preview:?}"
    );
    assert_eq!(count(&pool, &rows("device_reports", mine)).await, 2);

    let (s, run) = call(&admin, Method::POST, "/api/v1/cleanup/run", None).await;
    assert_eq!(s, StatusCode::OK, "{run}");
    let pruned = &run["summary"]["history_pruned"];
    let rows_of = |table: &str| {
        pruned
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["table"] == table)
            .map(|h| h["rows"].as_i64().unwrap())
    };
    assert_eq!(rows_of("device_reports"), Some(1), "{pruned}");
    assert_eq!(rows_of("device_commands"), Some(1), "{pruned}");

    // What stays: the newest report, the newest result of a rule, the queued command, the
    // recent event, the pending request and the whole change log.
    for (table, left) in [
        ("device_reports", 1),
        ("compliance_results", 2),
        ("device_commands", 1),
        ("wsus_events", 1),
        ("user_signin_events", 0),
        ("credential_requests", 1),
        ("inventory_changes", 1),
    ] {
        assert_eq!(count(&pool, &rows(table, mine)).await, left, "{table}");
    }
    assert_eq!(
        count(&pool, &format!("SELECT count(*) FROM device_commands WHERE device_id = '{mine}' AND status = 'queued'")).await,
        1
    );
    assert_eq!(
        count(&pool, &format!("SELECT count(*) FROM compliance_results WHERE device_id = '{mine}' AND outcome = 'fail'")).await,
        0,
        "the older r1 result went"
    );
    // Another tenant's rows are untouched.
    for (table, all) in [
        ("device_reports", 2),
        ("compliance_results", 3),
        ("device_commands", 2),
        ("wsus_events", 2),
    ] {
        assert_eq!(
            count(&pool, &rows(table, theirs)).await,
            all,
            "{table} of the other tenant"
        );
    }
    // One audit entry per table that lost rows.
    let audited = count(
        &pool,
        &format!(
            "SELECT count(*) FROM audit_log WHERE tenant_id = '{DEFAULT_TENANT_ID}' AND action = 'history.pruned'"
        ),
    )
    .await;
    assert_eq!(audited, 6);

    // A limit on the change log, and a second run: the 1000-day change goes; nothing else does.
    let (s, v) = call(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"history.inventory_change_days": 365}})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (s, run) = call(&admin, Method::POST, "/api/v1/cleanup/run", None).await;
    assert_eq!(s, StatusCode::OK, "{run}");
    assert_eq!(count(&pool, &rows("inventory_changes", mine)).await, 0);
    assert_eq!(count(&pool, &rows("inventory_changes", theirs)).await, 1);
    assert_eq!(count(&pool, &rows("device_reports", mine)).await, 1);
}

/// The nightly run drops whole months only when every tenant's limit has passed, and writes each
/// tenant's own audit entry.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_nightly_run_respects_every_tenants_limit(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let other = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'second')")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    let (mine, theirs) = (Uuid::new_v4(), Uuid::new_v4());
    for (t, d) in [(DEFAULT_TENANT_ID, mine), (other, theirs)] {
        exec(&pool, "INSERT INTO devices (id, tenant_id, platform, hostname, serial) VALUES ($2, $1, 'linux', 'h', 'SN')", t, d).await;
        // Two old reports in a month of their own, and today's.
        exec(
            &pool,
            "INSERT INTO device_reports (tenant_id, device_id, observed_at, received_at)
             VALUES ($1, $2, now(), '2020-02-01Z'), ($1, $2, now(), '2020-02-02Z'), ($1, $2, now(), now())",
            t,
            d,
        )
        .await;
    }
    // The table from before the split, as if it had ended in March 2020.
    sqlx::raw_sql(
        "BEGIN;
         ALTER TABLE device_reports DETACH PARTITION device_reports_before_split;
         ALTER TABLE device_reports_before_split RENAME TO older;
         CREATE TABLE device_reports_before_split PARTITION OF device_reports FOR VALUES FROM (MINVALUE) TO ('2020-03-01Z');
         SELECT mdm_history_protect('device_reports_before_split'::regclass);
         INSERT INTO device_reports SELECT * FROM older;
         DROP TABLE older;
         COMMIT;",
    )
    .execute(&pool)
    .await
    .unwrap();
    let exists = "SELECT count(*) FROM pg_class WHERE relname = 'device_reports_before_split'";
    let rows = |d: Uuid| format!("SELECT count(*) FROM device_reports WHERE device_id = '{d}'");

    // The other tenant keeps everything: the month stays, only my rows go.
    sqlx::query("INSERT INTO server_settings (tenant_id, key, value, version, updated_by) VALUES ($1, 'history.report_days', '0', 1, 'test')")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    mdm_api::cleanup::run(&state, "system", chrono::Utc::now())
        .await
        .unwrap();
    assert_eq!(count(&pool, exists).await, 1);
    assert_eq!(count(&pool, &rows(mine)).await, 1);
    assert_eq!(count(&pool, &rows(theirs)).await, 3);

    // Back to the default limit for both (a new state: settings are cached): the month goes.
    sqlx::query("DELETE FROM server_settings WHERE tenant_id = $1")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    mdm_api::cleanup::run(&state, "system", chrono::Utc::now())
        .await
        .unwrap();
    assert_eq!(count(&pool, exists).await, 0);
    assert_eq!(count(&pool, &rows(mine)).await, 1);
    assert_eq!(count(&pool, &rows(theirs)).await, 1);
    let audited = count(
        &pool,
        &format!("SELECT count(*) FROM audit_log WHERE tenant_id = '{other}' AND action = 'history.pruned' AND detail->>'rows' = '2'"),
    )
    .await;
    assert_eq!(audited, 1);
}
