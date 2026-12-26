// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Custom roles (docs/design/role-based-access-control-for-admins.md, "Build spec: custom roles"):
//! made, given to accounts, tokens and group mappings, enforced, changed and deleted; never with
//! Owner rights, never by anyone but an Owner.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::{secrets, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const OWNER: &str = "test-admin-token-0123456789abcdef0123456789";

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

async fn token(app: &Router, name: &str, role: &str) -> (String, String) {
    let (s, v) = call(
        app,
        Method::POST,
        "/api/v1/api-tokens",
        OWNER,
        Some(json!({"name": name, "role": role})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    (
        v["token"].as_str().unwrap().into(),
        v["api_token"]["id"].as_str().unwrap().into(),
    )
}

async fn session(pool: &PgPool, subject: &str, role: &str) -> String {
    let t = secrets::generate_secret("mdmses");
    let mut c = pool.acquire().await.unwrap();
    mdm_db::oidc::create_session(
        &mut c,
        DEFAULT_TENANT_ID,
        &secrets::hash_secret(&t),
        subject,
        "Someone",
        role,
        None,
        chrono::Utc::now() + chrono::Duration::hours(1),
    )
    .await
    .unwrap();
    t
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn custom_roles(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[OWNER.to_string()]).with_kek(kek),
    );
    let (get, post, patch, del) = (Method::GET, Method::POST, Method::PATCH, Method::DELETE);

    // The catalogue says what a custom role may hold.
    let (s, perms) = call(&app, get.clone(), "/api/v1/permissions", OWNER, None).await;
    assert_eq!(s, StatusCode::OK);
    let may = |p: &str| {
        perms
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["permission"] == p)
            .unwrap()["assignable"]
            .clone()
    };
    assert_eq!(may("device.command"), true);
    assert_eq!(may("token.manage"), false);

    // Refused: Owner-only, everything, unknown, none, a built-in role's name.
    for (body, want) in [
        (json!({"name": "X", "permissions": ["role.manage"]}), 400),
        (json!({"name": "X", "permissions": ["token.manage"]}), 400),
        (json!({"name": "X", "permissions": ["*"]}), 400),
        (json!({"name": "X", "permissions": ["device.fly"]}), 400),
        (json!({"name": "X", "permissions": []}), 400),
        (json!({"name": " ", "permissions": ["device.view"]}), 400),
        (
            json!({"name": "X", "key": "owner", "permissions": ["device.view"]}),
            400,
        ),
        (
            json!({"name": "Help desk", "permissions": ["device.view"]}),
            409,
        ),
    ] {
        let (s, v) = call(
            &app,
            post.clone(),
            "/api/v1/roles",
            OWNER,
            Some(body.clone()),
        )
        .await;
        assert_eq!(s.as_u16(), want, "{body}: {v}");
    }

    let (s, role) = call(
        &app,
        post.clone(),
        "/api/v1/roles",
        OWNER,
        Some(json!({"name": "Field techs", "based_on": "helpdesk",
            "permissions": ["device.view", "device.command", "device.view"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{role}");
    assert_eq!(role["key"], "custom:field-techs");
    assert_eq!(
        role["permissions"],
        json!(["device.command", "device.view"])
    );
    let uri = "/api/v1/roles/custom:field-techs";
    let (s, _) = call(
        &app,
        post.clone(),
        "/api/v1/roles",
        OWNER,
        Some(json!({"name": "FIELD TECHS", "permissions": ["device.view"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Only Owners, not even to look; a custom role can't reach it either.
    let (admin, _) = token(&app, "admin", "admin").await;
    let (tech, tech_id) = token(&app, "tech", "custom:field-techs").await;
    for t in [&admin, &tech] {
        for (m, u, b) in [
            (&get, "/api/v1/roles", None),
            (&get, "/api/v1/permissions", None),
            (&get, uri, None),
            (
                &post,
                "/api/v1/roles",
                Some(json!({"name": "Y", "permissions": ["device.view"]})),
            ),
            (&patch, uri, Some(json!({"permissions": ["device.wipe"]}))),
            (&del, uri, None),
            (&get, "/api/v1/users", None),
        ] {
            let (s, _) = call(&app, m.clone(), u, t, b).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{m} {u}");
        }
    }

    // What each role may do is for every account (the console's process diagrams say who can do a
    // step); who holds a role, descriptions and the grid stay with Owners.
    for t in [OWNER, admin.as_str(), tech.as_str()] {
        let (s, v) = call(&app, get.clone(), "/api/v1/me/roles", t, None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let role = |key: &str| {
            v.as_array()
                .unwrap()
                .iter()
                .find(|r| r["key"] == key)
                .unwrap()
        };
        assert_eq!(role("owner")["permissions"], json!(["*"]));
        assert_eq!(
            role("custom:field-techs"),
            &json!({"key": "custom:field-techs", "name": "Field techs",
                "permissions": ["device.command", "device.view"]})
        );
    }
    let (s, _) = call(&app, get.clone(), "/api/v1/me/roles", "wrong", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // The token may do what the role says and nothing else.
    let (s, me) = call(&app, get.clone(), "/api/v1/me", &tech, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["role"], "custom:field-techs");
    assert_eq!(me["role_name"], "Field techs");
    assert_eq!(me["permissions"], json!(["device.command", "device.view"]));
    let status = |t: String, u: &'static str| {
        let app = app.clone();
        async move { call(&app, Method::GET, u, &t, None).await.0 }
    };
    assert_eq!(
        status(tech.clone(), "/api/v1/devices").await,
        StatusCode::OK
    );
    assert_eq!(
        status(tech.clone(), "/api/v1/policies").await,
        StatusCode::FORBIDDEN
    );
    let (_, doc) = call(&app, get.clone(), "/api/v1/openapi.json", &tech, None).await;
    assert!(doc["paths"]["/api/v1/devices"].is_object());
    assert!(doc["paths"]["/api/v1/policies"].is_null());

    // Unknown roles are refused wherever a role is given.
    for (m, u, b) in [
        (
            &post,
            "/api/v1/api-tokens",
            json!({"name": "t", "role": "custom:nope"}),
        ),
        (
            &post,
            "/api/v1/users",
            json!({"username": "bob", "role": "custom:nope", "password": "correct horse battery"}),
        ),
        (
            &Method::PUT,
            "/api/v1/oidc",
            json!({"issuer": "https://idp.example", "client_id": "c", "redirect_uri": "https://mdm.lan/cb",
            "role_mappings": [{"group": "g", "role": "custom:nope"}]}),
        ),
    ] {
        let (s, v) = call(&app, m.clone(), u, OWNER, Some(b)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{u}: {v}");
    }

    // An account, an imported account (by the role's name) and a group mapping.
    let (s, bob) = call(
        &app,
        post.clone(),
        "/api/v1/users",
        OWNER,
        Some(json!({"username": "bob", "role": "custom:field-techs", "password": "correct horse battery"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{bob}");
    let (_, imp) = call(
        &app,
        post.clone(),
        "/api/v1/users/import",
        OWNER,
        Some(json!({"users": [{"username": "carol", "role": "field techs"}, {"username": "dave", "role": "Help desk"},
            {"username": "erin", "role": "Field"}]})),
    )
    .await;
    assert_eq!(
        (&imp["created"], &imp["invalid"]),
        (&json!(2), &json!(1)),
        "{imp}"
    );
    let idp = |role: &str| {
        json!({"issuer": "https://idp.example", "client_id": "c", "redirect_uri": "https://mdm.lan/cb",
        "role_mappings": [{"group": "technicians", "role": role}]})
    };
    let (s, v) = call(
        &app,
        Method::PUT,
        "/api/v1/oidc",
        OWNER,
        Some(idp("custom:field-techs")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, r) = call(&app, get.clone(), uri, OWNER, None).await;
    assert_eq!(
        r["used_by"],
        json!({"accounts": ["bob", "carol"], "api_tokens": ["tech"], "idp_groups": ["technicians"]})
    );

    // New permissions end the holders' sessions and count for tokens at once; a new name doesn't
    // sign anyone out. Other roles' sessions go on.
    let techs = session(&pool, "idp-person", "custom:field-techs").await;
    let helpdesk = session(&pool, "other", "helpdesk").await;
    let (s, v) = call(
        &app,
        patch.clone(),
        uri,
        OWNER,
        Some(json!({"description": "On the road"})),
    )
    .await;
    assert_eq!((s, &v["version"]), (StatusCode::OK, &json!(2)));
    assert_eq!(
        status(techs.clone(), "/api/v1/devices").await,
        StatusCode::OK
    );
    let (s, _) = call(
        &app,
        patch.clone(),
        uri,
        OWNER,
        Some(json!({"permissions": ["key.manage"]})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &app,
        patch.clone(),
        uri,
        OWNER,
        Some(json!({"permissions": ["policy.view", "device.view"]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        status(techs, "/api/v1/devices").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(status(helpdesk, "/api/v1/devices").await, StatusCode::OK);
    assert_eq!(
        status(tech.clone(), "/api/v1/policies").await,
        StatusCode::OK
    );
    let (_, log) = call(&app, get.clone(), "/api/v1/audit", OWNER, None).await;
    let e = log["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "role.update")
        .unwrap()
        .to_string();
    assert!(
        e.contains("policy.view") && e.contains("device.command"),
        "{e}"
    );
    let (_, h) = call(
        &app,
        get.clone(),
        "/api/v1/roles/custom:field-techs/history",
        OWNER,
        None,
    )
    .await;
    assert_eq!(h.as_array().unwrap().len(), 3);
    assert_eq!(h[0]["permissions"], json!(["device.view", "policy.view"]));

    // Owner rights written into the database by other means still grant nothing.
    sqlx::query("UPDATE custom_roles SET permissions = permissions || '{token.manage}'::text[]")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        status(tech.clone(), "/api/v1/users").await,
        StatusCode::FORBIDDEN
    );

    // Built-in roles stay; a role in use stays and says who holds it.
    for m in [&patch, &del] {
        let b = (*m == patch).then(|| json!({"name": "Z"}));
        let (s, _) = call(&app, m.clone(), "/api/v1/roles/admin", OWNER, b).await;
        assert_eq!(s, StatusCode::CONFLICT);
    }
    let (s, v) = call(&app, del.clone(), uri, OWNER, None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let msg = v["error"]["message"].as_str().unwrap();
    for who in ["bob", "carol", "tech", "technicians"] {
        assert!(msg.contains(who), "{msg}");
    }

    // Once nobody holds it, it goes, and a session left over from the mapping ends with it.
    let left = session(&pool, "idp-person", "custom:field-techs").await;
    let u = format!("/api/v1/users/{}", bob["id"].as_str().unwrap());
    let (s, _) = call(
        &app,
        patch.clone(),
        &u,
        OWNER,
        Some(json!({"role": "helpdesk"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    sqlx::query("UPDATE admin_users SET role = 'helpdesk' WHERE username = 'carol'")
        .execute(&pool)
        .await
        .unwrap();
    call(
        &app,
        del.clone(),
        &format!("/api/v1/api-tokens/{tech_id}"),
        OWNER,
        None,
    )
    .await;
    call(
        &app,
        Method::PUT,
        "/api/v1/oidc",
        OWNER,
        Some(idp("helpdesk")),
    )
    .await;
    let (s, v) = call(&app, del.clone(), uri, OWNER, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    assert_eq!(
        status(left, "/api/v1/devices").await,
        StatusCode::UNAUTHORIZED
    );
    // Even a session made with the deleted role grants nothing.
    let stale = session(&pool, "idp-person", "custom:field-techs").await;
    assert_eq!(
        status(stale, "/api/v1/devices").await,
        StatusCode::UNAUTHORIZED
    );
    let (s, _) = call(&app, get.clone(), uri, OWNER, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Its history stays, its name is free again, its key isn't.
    let (_, h) = call(
        &app,
        get,
        "/api/v1/roles/custom:field-techs/history",
        OWNER,
        None,
    )
    .await;
    assert_eq!(h[0]["action"], "delete");
    let (s, v) = call(
        &app,
        post,
        "/api/v1/roles",
        OWNER,
        Some(json!({"name": "Field techs", "permissions": ["device.view"]})),
    )
    .await;
    assert_eq!(
        (s, &v["key"]),
        (StatusCode::CREATED, &json!("custom:field-techs-2"))
    );
}
