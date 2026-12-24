// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Waiting devices (docs/design/waiting-devices-and-pairing-codes.md): a device that enrolls with
//! the pairing code takes the prepared name, group and user; a code works once, for its platform
//! and mode, until it is replaced, deleted, expired or its group is gone; group limits, permissions
//! and an audit log without codes.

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

struct Lab {
    pool: PgPool,
    api: Router,
    dev: Router,
    group: String,
    user: String,
}

impl Lab {
    async fn admin(&self, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.api, m, uri, Some(ADMIN), body).await
    }

    async fn add(&self, body: Value) -> Value {
        let (s, v) = self
            .admin(Method::POST, "/api/v1/waiting-devices", Some(body))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        v
    }

    /// Enrolls as every agent does: the code goes where a token goes.
    async fn enroll(&self, token: &str, extra: Value) -> (StatusCode, Value) {
        let mut b = json!({"token": token, "platform": "linux", "hostname": "vm"});
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        call(&self.dev, Method::POST, "/device/v1/enroll", None, Some(b)).await
    }

    async fn list(&self, query: &str) -> Vec<Value> {
        let (s, v) = self
            .admin(
                Method::GET,
                &format!("/api/v1/waiting-devices{query}"),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["items"].as_array().unwrap().clone()
    }
}

async fn lab(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let api = mdm_api::router(st);
    let dev = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    let (_, g) = call(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(ADMIN),
        Some(json!({"name": "Front desk"})),
    )
    .await;
    let (_, u) = call(
        &api,
        Method::POST,
        "/api/v1/end-users",
        Some(ADMIN),
        Some(json!({"username": "mei", "display_name": "Mei Lin"})),
    )
    .await;
    Lab {
        pool,
        api,
        dev,
        group: g["id"].as_str().unwrap().into(),
        user: u["id"].as_str().unwrap().into(),
    }
}

fn code(v: &Value) -> String {
    v["code"].as_str().unwrap().to_string()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_device_takes_over_what_was_prepared(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let w = l
        .add(json!({"name": " Reception 1 ", "platform": "linux", "device_group_id": l.group, "primary_user_id": l.user}))
        .await;
    let c = code(&w);
    assert_eq!(c.len(), 14, "{c}");
    assert_eq!(w["waiting_device"]["status"], "waiting");
    assert_eq!(w["waiting_device"]["name"], "Reception 1");
    assert_eq!(w["waiting_device"]["primary_user_name"], "Mei Lin");
    // Not a device yet, and the code is nowhere to be read again.
    let (_, d) = l
        .admin(Method::GET, "/api/v1/devices?counts=true", None)
        .await;
    assert_eq!(d["counts"]["total"], 0, "{d}");
    let shown = Value::from(l.list("").await).to_string();
    let (_, tokens) = l
        .admin(Method::GET, "/api/v1/enrollment-tokens", None)
        .await;
    for hidden in [c.clone(), c.replace('-', "")] {
        assert!(!shown.contains(&hidden) && !tokens.to_string().contains(&hidden));
    }

    // Another platform is refused like any bad token, and doesn't use the code up.
    let (s, bad) = l.enroll(&c, json!({"platform": "windows"})).await;
    let (s2, unknown) = l.enroll("AAAA-BBBB-CCCC", json!({})).await;
    assert_eq!((s, s2), (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN));
    assert_eq!(bad, unknown);

    // Typed in lower case without hyphens.
    let typed = c.replace('-', "").to_lowercase();
    let (s, e) = l.enroll(&typed, json!({"serial": "SN-WAIT-01"})).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let id = e["device_id"].as_str().unwrap();
    let (_, d) = l
        .admin(Method::GET, &format!("/api/v1/devices/{id}"), None)
        .await;
    assert_eq!(d["asset_tag"], "Reception 1");
    assert_eq!(d["device_group_id"], l.group.as_str());
    assert_eq!(d["primary_user_id"], l.user.as_str());

    assert!(l.list("").await.is_empty());
    let done = l.list("?paired=true").await;
    assert_eq!(done[0]["status"], "paired");
    assert_eq!(done[0]["paired_device_id"], id);
    // Once only, also for a new code.
    assert_eq!(l.enroll(&c, json!({})).await.0, StatusCode::FORBIDDEN);
    let wid = w["waiting_device"]["id"].as_str().unwrap();
    let (s, _) = l
        .admin(
            Method::POST,
            &format!("/api/v1/waiting-devices/{wid}/code"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // The log tells what happened without the code.
    let log: Vec<(String, String)> =
        sqlx::query_as("SELECT action, detail::text FROM audit_log ORDER BY id")
            .fetch_all(&l.pool)
            .await
            .unwrap();
    for a in [
        "waiting_device.create",
        "waiting_device.code",
        "waiting_device.paired",
    ] {
        assert_eq!(log.iter().filter(|(x, _)| x == a).count(), 1, "{a}");
    }
    assert!(!log
        .iter()
        .any(|(_, d)| d.contains(&c) || d.contains(&c.replace('-', ""))));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn old_codes_stop_working(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let w = l.add(json!({"name": "A", "platform": "linux"})).await;
    let id = w["waiting_device"]["id"].as_str().unwrap().to_string();
    let url = format!("/api/v1/waiting-devices/{id}");

    // Replaced.
    let (s, n) = l.admin(Method::POST, &format!("{url}/code"), None).await;
    assert_eq!(s, StatusCode::CREATED, "{n}");
    assert_ne!(code(&w), code(&n));
    assert_eq!(
        l.enroll(&code(&w), json!({})).await.0,
        StatusCode::FORBIDDEN
    );

    // Expired: shown so, and a new code brings it back.
    sqlx::query("UPDATE enrollment_tokens SET expires_at = now() - interval '1 minute'")
        .execute(&l.pool)
        .await
        .unwrap();
    assert_eq!(
        l.enroll(&code(&n), json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(l.list("").await[0]["status"], "expired");
    let (_, n) = l.admin(Method::POST, &format!("{url}/code"), None).await;
    assert_eq!(l.list("").await[0]["status"], "waiting");

    // Deleted.
    assert_eq!(
        l.admin(Method::DELETE, &url, None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        l.enroll(&code(&n), json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        l.admin(Method::DELETE, &url, None).await.0,
        StatusCode::NOT_FOUND
    );

    // Its group was deleted: the code is revoked with it, and no new one is made.
    let w = l
        .add(json!({"name": "B", "platform": "linux", "device_group_id": l.group}))
        .await;
    let (s, v) = l
        .admin(
            Method::DELETE,
            &format!("/api/v1/device-groups/{}", l.group),
            None,
        )
        .await;
    assert!(s.is_success(), "{s} {v}");
    assert_eq!(
        l.enroll(&code(&w), json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(l.list("").await[0]["group_deleted"], true);
    let id = w["waiting_device"]["id"].as_str().unwrap();
    let (s, _) = l
        .admin(
            Method::POST,
            &format!("/api/v1/waiting-devices/{id}/code"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn android_codes_keep_their_mode(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    // Without an agent release there is no QR code yet, but the code works.
    let w = l.add(json!({"name": "Phone", "platform": "android"})).await;
    assert_eq!(w["waiting_device"]["management_mode"], "fully_managed");
    assert!(w.get("qr_svg").is_none());
    let mode = |m: &str| json!({"platform": "android", "management_mode": m});
    let (s, _) = l.enroll(&code(&w), mode("cope_work_profile")).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, e) = l.enroll(&code(&w), mode("fully_managed")).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");

    for bad in [
        json!({"name": "P", "platform": "android", "management_mode": "byod_work_profile"}),
        json!({"name": "P", "platform": "linux", "management_mode": "fully_managed"}),
        json!({"name": "  ", "platform": "linux"}),
        json!({"name": "P", "platform": "toaster"}),
        json!({"name": "P", "platform": "linux", "device_group_id": uuid::Uuid::nil()}),
        json!({"name": "P", "platform": "linux", "primary_user_id": uuid::Uuid::nil()}),
    ] {
        let (s, v) = l
            .admin(Method::POST, "/api/v1/waiting-devices", Some(bad.clone()))
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} {v}");
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn permissions_and_group_limits(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    l.add(json!({"name": "Elsewhere", "platform": "linux"}))
        .await;
    let token = |role: &'static str, groups: Value| {
        let l = &l;
        async move {
            let (s, v) = l
                .admin(
                    Method::POST,
                    "/api/v1/api-tokens",
                    Some(json!({"name": role, "role": role, "device_group_ids": groups})),
                )
                .await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            v["token"].as_str().unwrap().to_string()
        }
    };
    let url = "/api/v1/waiting-devices";
    let new = |g: Value| Some(json!({"name": "X", "platform": "linux", "device_group_id": g}));

    // Sees them, changes nothing.
    let reader = token("read_only", Value::Null).await;
    let (s, v) = call(&l.api, Method::GET, url, Some(&reader), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&l.api, Method::POST, url, Some(&reader), new(Value::Null)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Limited to one group: only there, and nothing else is seen.
    let local = token("admin", json!([l.group])).await;
    let (s, _) = call(&l.api, Method::POST, url, Some(&local), new(Value::Null)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(&l.api, Method::POST, url, Some(&local), new(json!(l.group))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, v) = call(&l.api, Method::GET, url, Some(&local), None).await;
    let names: Vec<_> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["X"]);
    let other = l
        .list("")
        .await
        .into_iter()
        .find(|w| w["name"] == "Elsewhere")
        .unwrap();
    let (s, _) = call(
        &l.api,
        Method::DELETE,
        &format!("{url}/{}", other["id"].as_str().unwrap()),
        Some(&local),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
