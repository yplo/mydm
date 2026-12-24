// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons of installed apps (docs/contracts/v1.md §62): what the server asks for, what it takes and
//! what it shows, against devices that send the wrong thing.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use mdm_core::{secrets::sha256_hex, DEFAULT_TENANT_ID};
use mdm_db::reported_icons;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
/// 32 by 32 red pixels.
const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAAL0lEQVR42u3OIQEAAAgDsCd5/yi0ghiYifll2v0UAQEBAQEBAQEBAQEBAQGB78ABU20MecZrIXkAAAAASUVORK5CYII=";

struct Apps {
    pool: PgPool,
    state: mdm_api::AppState,
    admin: Router,
    device: Router,
}

async fn apps(opts: PgPoolOptions, connect: PgConnectOptions) -> Apps {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    Apps {
        admin: mdm_api::router(state.clone()),
        device: mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool))),
        state,
        pool,
    }
}

async fn bytes(
    app: &Router,
    m: Method,
    uri: &str,
    who: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder().method(m).uri(uri);
    if !who.is_empty() {
        req = req.header(header::AUTHORIZATION, format!("Bearer {who}"));
    }
    let req = req
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, body.to_vec())
}

async fn call(app: &Router, m: Method, uri: &str, who: &str, body: Value) -> (StatusCode, Value) {
    let body = if body.is_null() {
        vec![]
    } else {
        body.to_string().into_bytes()
    };
    let (s, b) = bytes(app, m, uri, who, body).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

/// A device in its own group: (id, credential).
async fn enrolled(a: &Apps, name: &str) -> (String, String) {
    let (s, t) = call(
        &a.admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        ADMIN,
        json!({"platform": "windows", "expires_in_hours": 1}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let (s, v) = call(
        &a.device,
        Method::POST,
        "/device/v1/enroll",
        "",
        json!({"token": t["token"], "platform": "windows", "hostname": name,
               "serial": format!("SN-{name}"), "agent_version": "0.1.0"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let text = |k: &str| v[k].as_str().unwrap().to_string();
    (text("device_id"), text("device_credential"))
}

fn app(key: &str, icon: Option<&str>) -> Value {
    let mut v = json!({"app_key": format!("win:{key}"), "name": key, "version": "1.0"});
    if let Some(i) = icon {
        v["icon"] = json!(i);
    }
    v
}

/// Report an app list; what the server asks for.
async fn report(a: &Apps, cred: &str, list: Value) -> Vec<String> {
    let body = json!({"sections": {"apps": list}});
    let (s, v) = call(&a.device, Method::POST, "/device/v1/inventory", cred, body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    wanted(&v)
}

fn wanted(v: &Value) -> Vec<String> {
    let list = v["icons_wanted"].as_array().cloned().unwrap_or_default();
    list.iter().map(|i| i.as_str().unwrap().into()).collect()
}

async fn send(a: &Apps, cred: &str, icon: &str, picture: &[u8]) -> StatusCode {
    let uri = format!("/device/v1/app-icons/{icon}");
    bytes(&a.device, Method::PUT, &uri, cred, picture.to_vec())
        .await
        .0
}

async fn get(a: &Apps, uri: &str) -> Value {
    let (s, v) = call(&a.admin, Method::GET, uri, ADMIN, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {v}");
    v
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn icons_are_asked_for_once_and_shown(opts: PgPoolOptions, connect: PgConnectOptions) {
    let a = apps(opts, connect).await;
    let png = STANDARD.decode(PNG).unwrap();
    let icon = sha256_hex(&png);
    let (id, cred) = enrolled(&a, "pc-1").await;
    let (_, other) = enrolled(&a, "pc-2").await;

    // An agent without the field is asked nothing.
    assert!(report(&a, &cred, json!([app("Tool", None)]))
        .await
        .is_empty());
    // Asked of the first device that names it, and not of a second one as well.
    let list = json!([app("Tool", Some(&icon)), app("Plain", None)]);
    assert_eq!(
        report(&a, &cred, list.clone()).await,
        std::slice::from_ref(&icon)
    );
    assert!(report(&a, &other, list.clone()).await.is_empty());
    let (_, again) = call(
        &a.device,
        Method::GET,
        "/device/v1/app-icons",
        &cred,
        Value::Null,
    )
    .await;
    assert_eq!(wanted(&again), std::slice::from_ref(&icon));
    // Not here yet: the lists name no icon.
    let apps = get(&a, &format!("/api/v1/devices/{id}/apps")).await;
    assert!(apps.as_array().unwrap().iter().all(|x| x["icon"].is_null()));

    // The other device wasn't asked, and a picture must be the one it is named for.
    assert_eq!(send(&a, &other, &icon, &png).await, StatusCode::NOT_FOUND);
    assert_eq!(
        send(&a, &cred, &"ab".repeat(32), &png).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(send(&a, &cred, "..%2Fx", &png).await, StatusCode::NOT_FOUND);
    assert_eq!(
        send(&a, &cred, &icon, b"something else").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &a,
            &cred,
            &icon,
            &vec![0; mdm_core::app_icon::MAX_BYTES + 1]
        )
        .await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(send(&a, &cred, &icon, &png).await, StatusCode::NO_CONTENT);
    assert_eq!(send(&a, &cred, &icon, &png).await, StatusCode::NOT_FOUND);
    assert_eq!(mdm_api::app_icons::round(&a.state).await.unwrap(), 1);

    // Both lists show it, as the server drew it.
    let apps = get(&a, &format!("/api/v1/devices/{id}/apps")).await;
    let named = |v: &Value, n: &str| {
        v.as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == n)
            .unwrap()["icon"]
            .clone()
    };
    assert_eq!(
        (named(&apps, "Tool"), named(&apps, "Plain")),
        (json!(icon), Value::Null)
    );
    let fleet = get(&a, "/api/v1/installed-apps").await;
    assert_eq!(
        (named(&fleet, "Tool"), named(&fleet, "Plain")),
        (json!(icon), Value::Null)
    );
    let uri = format!("/api/v1/installed-apps/icon?icon={icon}");
    let (s, shown) = bytes(&a.admin, Method::GET, &uri, ADMIN, vec![]).await;
    assert!(s == StatusCode::OK && shown.starts_with(b"\x89PNG"));
    // Without one: MyDM's drawing for the name.
    let uri = "/api/v1/installed-apps/icon?platform=windows&name=Plain";
    let (s, drawn) = bytes(&a.admin, Method::GET, uri, ADMIN, vec![]).await;
    assert!(s == StatusCode::OK && drawn.starts_with(b"\x89PNG") && drawn != shown);

    // It is nowhere a policy or the catalog could name it.
    let blobs: i64 = sqlx::query_scalar("SELECT count(*) FROM content_blobs")
        .fetch_one(&a.pool)
        .await
        .unwrap();
    assert_eq!(blobs, 0);
    // A picture is no news about an app.
    let changed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inventory_changes WHERE item = 'win:Tool' AND change = 'changed'",
    )
    .fetch_one(&a.pool)
    .await
    .unwrap();
    assert_eq!(changed, 0);

    // Off: nothing is asked for or shown.
    let (s, v) = call(
        &a.admin,
        Method::PATCH,
        "/api/v1/settings",
        ADMIN,
        json!({"values": {"inventory.app_icons": false}}),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let list = json!([app("Tool", Some(&"cd".repeat(32)))]);
    let fresh = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&a.pool)));
    let body = json!({"sections": {"apps": list}});
    let (_, v) = call(&fresh, Method::POST, "/device/v1/inventory", &cred, body).await;
    assert!(wanted(&v).is_empty(), "{v}");
    assert!(named(&get(&a, "/api/v1/installed-apps").await, "Tool").is_null());
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn unusable_pictures_and_old_icons(opts: PgPoolOptions, connect: PgConnectOptions) {
    let a = apps(opts, connect).await;
    let png = STANDARD.decode(PNG).unwrap();
    let (_, cred) = enrolled(&a, "pc-1").await;
    let (_, other) = enrolled(&a, "pc-2").await;

    // No PNG by its first bytes; and one that only starts like one.
    let (gif, half) = (b"GIF89a".to_vec(), png[..50].to_vec());
    let (g, h) = (sha256_hex(&gif), sha256_hex(&half));
    let list = json!([app("Gif", Some(&g)), app("Half", Some(&h))]);
    assert_eq!(report(&a, &cred, list.clone()).await.len(), 2);
    assert_eq!(send(&a, &cred, &g, &gif).await, StatusCode::BAD_REQUEST);
    assert_eq!(send(&a, &cred, &h, &half).await, StatusCode::NO_CONTENT);
    assert_eq!(mdm_api::app_icons::round(&a.state).await.unwrap(), 1);
    // Neither is asked for again, of anybody.
    assert!(report(&a, &cred, list.clone()).await.is_empty());
    assert!(report(&a, &other, list).await.is_empty());

    // At most 20 at a time. A device that never sends them isn't waited for longer than a day.
    let many: Vec<Value> = (0..25)
        .map(|n| {
            app(
                &format!("App {n}"),
                Some(&sha256_hex(format!("{n}").as_bytes())),
            )
        })
        .collect();
    assert_eq!(report(&a, &cred, json!(many)).await.len(), 20);
    assert_eq!(report(&a, &other, json!(many)).await.len(), 5);
    sqlx::query("UPDATE reported_icons SET asked_at = now() - interval '25 hours'")
        .execute(&a.pool)
        .await
        .unwrap();
    assert_eq!(report(&a, &other, json!(many)).await.len(), 20);

    // The nightly cleanup: icons nobody has named for a month.
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM reported_icons")
            .fetch_one(&a.pool)
            .await
            .unwrap()
    };
    assert_eq!(count().await, 27);
    let later = Utc::now() + Duration::days(31);
    let gone = reported_icons::prune(
        &a.pool,
        DEFAULT_TENANT_ID,
        later,
        later - Duration::days(30),
    );
    assert_eq!(gone.await.unwrap(), 2);
    assert_eq!(count().await, 25);
}
