// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The upgrade wizard's server side (docs/design/key-setup-and-upgrade-wizards.md, Part 2): a new
//! installation starts acknowledged, an upgraded one names the version it came from and waits for
//! an admin to read the notes, the acknowledgement is audited, and the checks report what needs
//! attention.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(app: &Router, m: Method, uri: &str) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn check<'a>(u: &'a Value, id: &str) -> &'a Value {
    u["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no check {id}: {u}"))
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn new_installation_starts_acknowledged(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    mdm_api::upgrade::record_start(&st).await.unwrap();
    let api = mdm_api::router(st);
    let (s, u) = call(&api, Method::GET, "/api/v1/upgrade").await;
    assert_eq!(s, StatusCode::OK, "{u}");
    assert_eq!(u["acknowledged"], true);
    assert!(u["previous"].is_null());
    assert_eq!(u["downgrade"], false);
    // No MDM_KEK: the check says so (keys can't be made without it), so the wizard still opens.
    assert_eq!(check(&u, "kek")["state"], "needs_attention");
    assert!(check(&u, "kek").get("fix").is_none(), "{u}");
    assert_eq!(check(&u, "signing_keys")["state"], "not_applicable");
    assert_eq!(u["show"], true);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn upgraded_installation_waits_for_an_admin(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    // An installation that ran an older release (test builds report 0.1.0) (not new: it has a group).
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO device_groups (id, tenant_id, name) VALUES (gen_random_uuid(), $1, 'Old')",
    )
    .bind(DEFAULT_TENANT_ID)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO server_versions (tenant_id, version, first_started_at, last_started_at)
         VALUES ($1, '0.0.9', now() - interval '3 days', now() - interval '1 day')",
    )
    .bind(DEFAULT_TENANT_ID)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    mdm_api::upgrade::record_start(&st).await.unwrap();
    // A second start of the same version changes nothing.
    mdm_api::upgrade::record_start(&st).await.unwrap();
    let api = mdm_api::router(st);
    let (_, u) = call(&api, Method::GET, "/api/v1/upgrade").await;
    assert_eq!(u["acknowledged"], false, "{u}");
    assert_eq!(u["show"], true);
    assert_eq!(u["previous"]["version"], "0.0.9");
    assert_eq!(u["downgrade"], false);

    let (s, _) = call(&api, Method::POST, "/api/v1/upgrade/acknowledge").await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, u) = call(&api, Method::GET, "/api/v1/upgrade").await;
    assert_eq!(u["acknowledged"], true);
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'upgrade.acknowledged'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 1);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn old_database_edges_are_shown_to_admins(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    mdm_api::upgrade::record_start(&st).await.unwrap();
    let api = mdm_api::router(st);
    // No old edge has started: nothing to do.
    let (_, u) = call(&api, Method::GET, "/api/v1/upgrade").await;
    assert_eq!(check(&u, "legacy_edge")["state"], "not_applicable", "{u}");

    // A branch host on an older image notes in the audit log that its old edge runs.
    mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        let mut tx = pool.begin().await.unwrap();
        mdm_db::audit::append(
            &mut tx,
            DEFAULT_TENANT_ID,
            "system:edge",
            mdm_db::edges::LEGACY_EDGE_ACTION,
            "edge-host:branch-1",
            serde_json::json!({"host": "branch-1"}),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    })
    .await;

    let (_, u) = call(&api, Method::GET, "/api/v1/upgrade").await;
    let c = check(&u, "legacy_edge");
    assert_eq!(c["state"], "needs_attention", "{u}");
    let what = c["what"].as_str().unwrap();
    assert!(what.contains("ran on branch-1 in the last week"), "{what}");
    assert!(what.contains("MDM_SERVER_URL"), "{what}");
    assert!(!what.contains("  "), "{what}");
    // The console's Fix it section names the hosts and has an address of its own.
    assert_eq!(c["fix"]["hosts"], serde_json::json!(["branch-1"]), "{c}");
    assert_eq!(c["link"], "#/settings/sites/legacy_edge");
    assert_eq!(u["show"], true);
}
