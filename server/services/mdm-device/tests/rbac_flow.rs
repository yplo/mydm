// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! RBAC on /api/v1: built-in roles, device-group scope, revocation, audit actor
//! (PLAN.md, "Role-based access control for admins"; README phase 1 exit: "a Read-only token can't publish").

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
    bearer: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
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

async fn token(app: &Router, role: &str, groups: Option<Vec<&str>>) -> (String, String) {
    let (s, v) = call(
        app,
        Method::POST,
        "/api/v1/api-tokens",
        ADMIN,
        Some(json!({"name": role, "role": role, "device_group_ids": groups})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    (
        v["token"].as_str().unwrap().to_string(),
        v["api_token"]["id"].as_str().unwrap().to_string(),
    )
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn roles_scopes_and_revocation(opts: PgPoolOptions, connect: PgConnectOptions) {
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

    // Two groups, one device in each.
    let mut gids = vec![];
    let mut dids = vec![];
    for name in ["Site A", "Site B"] {
        let (_, g) = call(
            &admin,
            Method::POST,
            "/api/v1/device-groups",
            ADMIN,
            Some(json!({"name": name})),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        let (_, t) = call(
            &admin,
            Method::POST,
            "/api/v1/enrollment-tokens",
            ADMIN,
            Some(json!({"device_group_id": gid})),
        )
        .await;
        let req = Request::builder()
            .method(Method::POST)
            .uri("/device/v1/enroll")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"token": t["token"], "platform": "linux"}).to_string(),
            ))
            .unwrap();
        let resp = device.clone().oneshot(req).await.unwrap();
        let e: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        dids.push(e["device_id"].as_str().unwrap().to_string());
        gids.push(gid);
    }

    // Read-only: can look, can't change (phase 1 exit test).
    let (ro, ro_id) = token(&admin, "read_only", None).await;
    assert_eq!(
        call(&admin, Method::GET, "/api/v1/devices", &ro, None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&admin, Method::GET, "/api/v1/policies", &ro, None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &admin,
            Method::POST,
            "/api/v1/policies",
            &ro,
            Some(json!({"name": "x"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &admin,
            Method::POST,
            "/api/v1/device-groups",
            &ro,
            Some(json!({"name": "x"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &admin,
            Method::POST,
            &format!("/api/v1/devices/{}/commands", dids[0]),
            &ro,
            Some(json!({"type": "lock"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&admin, Method::GET, "/api/v1/keys", &ro, None).await.0,
        StatusCode::FORBIDDEN
    );
    let (_, me) = call(&admin, Method::GET, "/api/v1/me", &ro, None).await;
    assert_eq!(me["role"], "read_only");

    // Helpdesk scoped to Site A: lock A's device, not B's, never wipe, no tokens.
    let (hd, _) = token(&admin, "helpdesk", Some(vec![&gids[0]])).await;
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", dids[0]),
        &hd,
        Some(json!({"type": "lock"})),
    )
    .await;
    // No signing keys in this test, so a permitted command stops at the signer (409), not at RBAC (403).
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_ne!(s, StatusCode::FORBIDDEN);
    assert_eq!(
        call(
            &admin,
            Method::POST,
            &format!("/api/v1/devices/{}/commands", dids[1]),
            &hd,
            Some(json!({"type": "lock"}))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &admin,
            Method::GET,
            &format!("/api/v1/devices/{}", dids[1]),
            &hd,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &admin,
            Method::GET,
            &format!("/api/v1/devices/{}", dids[0]),
            &hd,
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &admin,
            Method::POST,
            &format!("/api/v1/devices/{}/commands", dids[0]),
            &hd,
            Some(json!({"type": "wipe"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    // Without a group the list holds the devices of the caller's groups only (the home page's
    // counts are over the same devices).
    let (s, v) = call(&admin, Method::GET, "/api/v1/devices", &hd, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ids: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&dids[0].as_str()), "{v}");
    assert!(!ids.contains(&dids[1].as_str()), "{v}");
    assert_eq!(
        call(
            &admin,
            Method::GET,
            &format!("/api/v1/devices?device_group_id={}", gids[0]),
            &hd,
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &admin,
            Method::GET,
            &format!("/api/v1/devices?device_group_id={}", gids[1]),
            &hd,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &admin,
            Method::POST,
            "/api/v1/api-tokens",
            &hd,
            Some(json!({"name": "x", "role": "read_only"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // Admin can't manage keys or tokens; owner tokens can't be minted.
    let (ad, _) = token(&admin, "admin", None).await;
    assert_eq!(
        call(
            &admin,
            Method::POST,
            "/api/v1/keys",
            &ad,
            Some(json!({"role": "policy"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &admin,
            Method::POST,
            "/api/v1/api-tokens",
            ADMIN,
            Some(json!({"name": "x", "role": "owner"}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // Writes by a token are audited under the token's name.
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/policies",
        &ad,
        Some(json!({"name": "by-token"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, a) = call(&admin, Method::GET, "/api/v1/audit?limit=5", ADMIN, None).await;
    assert_eq!(a["chain_ok"], true);
    // A later page: the total, and no chain check when it isn't asked for.
    let (_, p2) = call(
        &admin,
        Method::GET,
        "/api/v1/audit?limit=2&offset=2&verify=false",
        ADMIN,
        None,
    )
    .await;
    assert_eq!(p2["items"][0]["id"], a["items"][2]["id"]);
    assert!(p2["total"].as_i64().unwrap() >= 5 && p2["total"] == a["total"]);
    assert!(p2.get("chain_ok").is_none());
    assert!(a["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["action"] == "policy.create"
            && e["actor"].as_str().unwrap().starts_with("api_token:")));

    // Revoked tokens stop working at once; junk tokens never work.
    assert_eq!(
        call(
            &admin,
            Method::DELETE,
            &format!("/api/v1/api-tokens/{ro_id}"),
            ADMIN,
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&admin, Method::GET, "/api/v1/devices", &ro, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&admin, Method::GET, "/api/v1/devices", "mdmapi_nope", None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

/// The console language is saved per person (PLAN.md, "Languages and translations"): any role may
/// set its own, `/me` returns it, bad tags are refused, and the change is audited.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn console_language_preference(opts: PgPoolOptions, connect: PgConnectOptions) {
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
    let (ro, _) = token(&admin, "read_only", None).await;

    let (_, me) = call(&admin, Method::GET, "/api/v1/me", &ro, None).await;
    assert_eq!(me["preferences"]["locale"], Value::Null);

    let (s, _) = call(
        &admin,
        Method::PUT,
        "/api/v1/me/preferences",
        &ro,
        Some(json!({"locale": "de"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, me) = call(&admin, Method::GET, "/api/v1/me", &ro, None).await;
    assert_eq!(me["preferences"]["locale"], "de");
    // Another caller has its own choice.
    let (_, other) = call(&admin, Method::GET, "/api/v1/me", ADMIN, None).await;
    assert_eq!(other["preferences"]["locale"], Value::Null);

    let (s, _) = call(
        &admin,
        Method::PUT,
        "/api/v1/me/preferences",
        &ro,
        Some(json!({"locale": "<b>"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &admin,
        Method::PUT,
        "/api/v1/me/preferences",
        &ro,
        Some(json!({"locale": "system"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, me) = call(&admin, Method::GET, "/api/v1/me", &ro, None).await;
    assert_eq!(me["preferences"]["locale"], "system");

    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'preferences.update'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 2);
}
