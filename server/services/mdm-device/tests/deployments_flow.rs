// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Trial, A/B and gradual deployment of Windows updates and app versions (PLAN.md, "Agent and
//! server updates from the console"): with no option set nothing is held back; with a trial group
//! and Promote by hand, an approved update reaches only the trial group, then waits for Promote,
//! then reaches everyone. Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use http_body_util::BodyExt;
use mdm_api::deployments::{round, Gate};
use mdm_core::DEFAULT_TENANT_ID;
use mdm_db::deployments::{APP, OS_UPDATE};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const UPDATE: &str = "0b3a1c52-1111-4c3e-9a9e-123456789abc";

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
async fn windows_update_goes_to_the_trial_group_then_everyone(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let api = mdm_api::router(state.clone());
    let mut gid = vec![];
    for name in ["Pilot", "Office"] {
        let (s, g) = call(
            &api,
            Method::POST,
            "/api/v1/device-groups",
            Some(json!({"name": name})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{g}");
        gid.push(Uuid::parse_str(g["id"].as_str().unwrap()).unwrap());
    }
    let (pilot, office) = (gid[0], gid[1]);
    let (pilot_pc, office_pc) = (Uuid::from_u128(1), Uuid::from_u128(2));

    // An approved Windows update for every group.
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::update_approvals::put(
        &mut conn,
        DEFAULT_TENANT_ID,
        &mdm_db::update_approvals::NewApproval {
            item_kind: "os_update",
            item_id: UPDATE,
            group_id: None,
            action: "install",
            route: "wsus",
            deadline: None,
            rule: None,
        },
        "test",
    )
    .await
    .unwrap();
    drop(conn);

    // No option set: nothing is held back, and no rollout is tracked.
    round(&state, OS_UPDATE).await.unwrap();
    let g = Gate::load(&state, OS_UPDATE).await.unwrap();
    assert!(g.allows(UPDATE, office_pc, Some(office), Utc::now()));
    let (_, l) = call(&api, Method::GET, "/api/v1/deployments", None).await;
    assert_eq!(l["rollouts"], json!([]), "{l}");
    assert_eq!(l["options"]["os_update"]["active"], false, "{l}");

    // A trial group and Promote by hand.
    let (s, v) = call(
        &api,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {
            "os_update_rollout.trial_group": "Pilot",
            "os_update_rollout.trial_hours": 0,
            "os_update_rollout.trial_min_devices": 0,
            "os_update_rollout.require_promotion": true,
        }})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    round(&state, OS_UPDATE).await.unwrap();
    let g = Gate::load(&state, OS_UPDATE).await.unwrap();
    assert!(
        g.allows(UPDATE, pilot_pc, Some(pilot), Utc::now()),
        "trial group first"
    );
    assert!(!g.allows(UPDATE, office_pc, Some(office), Utc::now()));
    // An update the engine hasn't seen yet waits.
    assert!(!g.allows(
        "ffffffff-1111-4c3e-9a9e-123456789abc",
        pilot_pc,
        Some(pilot),
        Utc::now()
    ));

    // The trial passes and waits for Promote.
    round(&state, OS_UPDATE).await.unwrap();
    let (_, l) = call(
        &api,
        Method::GET,
        "/api/v1/deployments?kind=os_update",
        None,
    )
    .await;
    assert_eq!(l["rollouts"][0]["phase"], "awaiting_promotion", "{l}");
    let g = Gate::load(&state, OS_UPDATE).await.unwrap();
    assert!(!g.allows(UPDATE, office_pc, Some(office), Utc::now()));

    // Promote: everyone (no spread).
    let (s, v) = call(
        &api,
        Method::POST,
        &format!("/api/v1/deployments/os_update/{UPDATE}/promote"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let g = Gate::load(&state, OS_UPDATE).await.unwrap();
    assert!(
        g.allows(UPDATE, office_pc, Some(office), Utc::now()),
        "everyone after Promote"
    );
    let (s, _) = call(
        &api,
        Method::POST,
        &format!("/api/v1/deployments/os_update/{UPDATE}/promote"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "promoted once");
    // The audit log has the phases.
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action IN ('deployment.phase', 'deployment.promote')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(n >= 3, "{n}");

    // Roll out now: a second update skips the trial and Promote and reaches everyone at once.
    const SECOND: &str = "0b3a1c52-2222-4c3e-9a9e-123456789abc";
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::update_approvals::put(
        &mut conn,
        DEFAULT_TENANT_ID,
        &mdm_db::update_approvals::NewApproval {
            item_kind: "os_update",
            item_id: SECOND,
            group_id: None,
            action: "install",
            route: "wsus",
            deadline: None,
            rule: None,
        },
        "test",
    )
    .await
    .unwrap();
    drop(conn);
    let (s, v) = call(
        &api,
        Method::POST,
        &format!("/api/v1/deployments/os_update/{SECOND}/rollout-now"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["phase"], "complete", "{v}");
    let g = Gate::load(&state, OS_UPDATE).await.unwrap();
    assert!(
        g.allows(SECOND, office_pc, Some(office), Utc::now()),
        "everyone at once"
    );
    let (s, _) = call(
        &api,
        Method::POST,
        &format!("/api/v1/deployments/os_update/{SECOND}/rollout-now"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "already everywhere");

    // Apps use the same options under app_rollout.*, per group: none set, nothing held back.
    let g = Gate::load(&state, APP).await.unwrap();
    assert!(g.allows("any:1.0", office, Some(office), Utc::now()));
}
