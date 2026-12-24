// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Roaming, metered networks and the user's pause (docs/contracts/v1.md §45): the `downloads`
//! inventory section is stored and shown, the device list filters on it, pause events reach the
//! timeline, and a device that doesn't send the section shows nothing (rule 5).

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

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

struct Apps {
    admin: Router,
    device: Router,
}

/// A pool with row-level security on, as in the services (mdm_db::tenant_scope).
async fn guarded(opts: PgPoolOptions, connect: PgConnectOptions) -> PgPool {
    mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap()
}

fn apps(pool: &PgPool) -> Apps {
    Apps {
        admin: mdm_api::router(mdm_api::AppState::new(
            pool.clone(),
            DEFAULT_TENANT_ID,
            &[ADMIN.to_string()],
        )),
        device: mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(pool))),
    }
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(b) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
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
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn q(t: chrono::DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
        .replace('+', "%2B")
}

/// A Linux device enrolled into a new group with the given inventory; returns (id, credential, group).
async fn enrolled(a: &Apps, group: &str, sections: Value) -> (String, String, String) {
    let (s, g) = call(
        &a.admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(ADMIN),
        Some(json!({ "name": group })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    let (s, t) = call(
        &a.admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"platform": "linux", "device_group_id": g["id"], "expires_in_hours": 1})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let (s, v) = call(
        &a.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(
            json!({"token": t["token"], "platform": "linux", "hostname": group,
                    "serial": format!("SN-{group}"), "agent_version": "0.1.0",
                    "inventory": {"sections": sections}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    (
        v["device_id"].as_str().unwrap().into(),
        v["device_credential"].as_str().unwrap().into(),
        g["id"].as_str().unwrap().into(),
    )
}

async fn report(a: &Apps, cred: &str, sections: Value) {
    let (s, v) = call(
        &a.device,
        Method::POST,
        "/device/v1/inventory",
        Some(cred),
        Some(json!({ "sections": sections })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn admin_get(a: &Apps, uri: &str) -> Value {
    let (s, v) = call(&a.admin, Method::GET, uri, Some(ADMIN), None).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {v}");
    v
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn downloads_section_filter_and_pause_events(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let a = apps(&pool);
    let held = json!({
        "network": {"roaming": true, "metered": false},
        "held": [{"kind": "app", "id": "org.example.maps", "bytes": 73_400_320u64}]
    });
    let (id, cred, _) = enrolled(
        &a,
        "dl-new",
        json!({"os": {"name": "Linux"}, "downloads": held}),
    )
    .await;
    let (old_id, old_cred, _) = enrolled(&a, "dl-old", json!({"os": {"name": "Linux"}})).await;

    // Stored and shown as sent.
    let v = admin_get(&a, &format!("/api/v1/devices/{id}/inventory")).await;
    assert_eq!(v["sections"]["downloads"]["data"], held);
    // An older agent: no section, nothing shown.
    let v = admin_get(&a, &format!("/api/v1/devices/{old_id}/inventory")).await;
    assert!(v["sections"].get("downloads").is_none(), "{v}");

    // The device list filter finds only the device with something waiting.
    let list = admin_get(&a, "/api/v1/devices?downloads_held=true&counts=true").await;
    let ids: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![id.as_str()]);
    assert_eq!(list["counts"]["total"], 1);
    let all = admin_get(&a, "/api/v1/devices").await;
    assert_eq!(all["items"].as_array().unwrap().len(), 2);

    // Nothing held any more, but a pause runs: still listed. Once it has ended: not listed.
    let until = Utc::now() + Duration::days(1);
    report(
        &a,
        &cred,
        json!({"downloads": {"pause_until": until.to_rfc3339(), "held": []}}),
    )
    .await;
    let list = admin_get(&a, "/api/v1/devices?downloads_held=true").await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    report(&a, &cred, json!({"downloads": {"pause_until": (Utc::now() - Duration::hours(1)).to_rfc3339(), "held": []}})).await;
    let list = admin_get(&a, "/api/v1/devices?downloads_held=true").await;
    assert!(list["items"].as_array().unwrap().is_empty(), "{list}");

    // A malformed section is refused.
    let (s, _) = call(
        &a.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(json!({"sections": {"downloads": {"pause_until": "tomorrow"}}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Pause events go to the device timeline (management rows); other report events don't.
    let started = Utc::now() - Duration::minutes(10);
    let ended = Utc::now() - Duration::minutes(5);
    let (s, v) = call(
        &a.device,
        Method::POST,
        "/device/v1/reports",
        Some(&cred),
        Some(json!({"settings": [], "events": [
            {"type": "download_pause_started", "at": started.to_rfc3339(), "data": {"who": "user", "until": until.to_rfc3339()}},
            {"type": "download_pause_ended", "at": ended.to_rfc3339(), "data": {"who": "user"}},
            {"type": "install_prompt_answered", "at": ended.to_rfc3339(), "data": {"answer": "now", "names": ["Zoom"]}},
            {"type": "something_else", "at": ended.to_rfc3339(), "data": {}}
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let tl = admin_get(
        &a,
        &format!("/api/v1/devices/{id}/timeline?kinds=management"),
    )
    .await;
    let keys: Vec<&str> = tl["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["title_key"].as_str().unwrap())
        .collect();
    let i_end = keys
        .iter()
        .position(|k| *k == "event.download_pause_ended")
        .expect("ended row");
    let i_start = keys
        .iter()
        .position(|k| *k == "event.download_pause_started")
        .expect("started row");
    assert!(i_end < i_start, "newest first: {keys:?}");
    assert!(!keys.contains(&"event.something_else"), "{keys:?}");
    // Install prompts are shown the same way (contract §56.4).
    assert!(keys.contains(&"event.install_prompt_answered"), "{keys:?}");
    let row = &tl["items"][i_start];
    assert_eq!(row["kind"], "management");
    assert_eq!(row["params"]["who"], "user");
    // Paging: rows before the pause end leave it out.
    let tl = admin_get(
        &a,
        &format!(
            "/api/v1/devices/{id}/timeline?kinds=management&before={}",
            q(ended)
        ),
    )
    .await;
    let keys: Vec<&str> = tl["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["title_key"].as_str().unwrap())
        .collect();
    assert!(
        keys.contains(&"event.download_pause_started")
            && !keys.contains(&"event.download_pause_ended"),
        "{keys:?}"
    );
    // Only the inventory kind: no event rows.
    let tl = admin_get(&a, &format!("/api/v1/devices/{id}/timeline?kinds=apps")).await;
    assert!(tl["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["kind"] == "apps"));

    // The older device's timeline has no pause rows.
    let _ = old_cred;
    let tl = admin_get(&a, &format!("/api/v1/devices/{old_id}/timeline")).await;
    assert!(tl["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| !r["title_key"].as_str().unwrap().starts_with("event.")));
}
