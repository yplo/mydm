// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! OIDC sign-in against a mock identity provider: PKCE, state, nonce, ID token check, group → role
//! mapping, session use, refusal of unmapped users and logout (PLAN.md, "Role-based access control
//! for admins").

use axum::{
    body::Body,
    extract::{Form, State},
    http::{header, Method, Request, StatusCode},
    routing::{get, post},
    Json, Router,
};
use base64::Engine;
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

#[derive(Clone)]
struct Idp {
    issuer: String,
    pem: String,
    jwk: Value,
    groups: Arc<Mutex<Vec<String>>>,
    /// code → (nonce, PKCE challenge)
    codes: Arc<Mutex<HashMap<String, (String, String)>>>,
    wrong_aud: Arc<Mutex<bool>>,
    /// Seconds since the user last authenticated (`auth_time`).
    auth_age: Arc<Mutex<i64>>,
}

async fn token_endpoint(
    State(idp): State<Idp>,
    Form(f): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    let Some((nonce, challenge)) = idp.codes.lock().unwrap().remove(&f["code"]) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        );
    };
    let got = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        <sha2::Sha256 as sha2::Digest>::digest(f["code_verifier"].as_bytes()),
    );
    if got != challenge
        || f["client_id"] != "mydm-console"
        || f.get("client_secret").map(String::as_str) != Some("s3cret")
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        );
    }
    let now = chrono::Utc::now().timestamp();
    let aud = if *idp.wrong_aud.lock().unwrap() {
        "someone-else"
    } else {
        "mydm-console"
    };
    let claims = json!({"iss": idp.issuer, "aud": aud, "sub": "u-42", "email": "ana@example.test",
        "nonce": nonce, "iat": now, "exp": now + 300, "groups": *idp.groups.lock().unwrap(),
        "auth_time": now - *idp.auth_age.lock().unwrap()});
    let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    h.kid = Some("k1".into());
    let jwt = jsonwebtoken::encode(
        &h,
        &claims,
        &jsonwebtoken::EncodingKey::from_ec_pem(idp.pem.as_bytes()).unwrap(),
    )
    .unwrap();
    (
        StatusCode::OK,
        Json(json!({"access_token": "x", "token_type": "Bearer", "id_token": jwt})),
    )
}

async fn start_idp() -> Idp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let key = rcgen::KeyPair::generate().unwrap(); // P-256
    let raw = key.public_key_raw(); // 0x04 || x || y
    let b = |s: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    let jwk = json!({"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
        "x": b(&raw[1..33]), "y": b(&raw[33..65])});
    let idp = Idp {
        issuer: issuer.clone(),
        pem: key.serialize_pem(),
        jwk,
        groups: Arc::default(),
        codes: Arc::default(),
        wrong_aud: Arc::default(),
        auth_age: Arc::default(),
    };
    let i2 = idp.clone();
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let i = issuer.clone();
                async move {
                    Json(
                        json!({"issuer": i, "authorization_endpoint": format!("{i}/authorize"),
                    "token_endpoint": format!("{i}/token"), "jwks_uri": format!("{i}/jwks")}),
                    )
                }
            }),
        )
        .route(
            "/jwks",
            get(move || {
                let k = i2.jwk.clone();
                async move { Json(json!({"keys": [k]})) }
            }),
        )
        .route("/token", post(token_endpoint))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    idp
}

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, Option<String>) {
    let mut r = Request::builder().method(m).uri(uri);
    if let Some(t) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {t}"));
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
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_string());
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null), loc)
}

fn param(url: &str, name: &str) -> String {
    let q = url.split_once('?').unwrap().1;
    q.split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
        .unwrap()
        .to_string()
}

/// Start a sign-in, let the "user" authenticate at the IdP, and return the callback's redirect.
async fn sign_in(app: &Router, idp: &Idp) -> String {
    let (s, _, loc) = call(app, Method::GET, "/api/v1/auth/oidc/login", None, None).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let loc = loc.unwrap();
    assert!(
        loc.starts_with(&format!("{}/authorize?", idp.issuer)),
        "{loc}"
    );
    assert_eq!(param(&loc, "code_challenge_method"), "S256");
    let code = format!("code-{}", uuid::Uuid::new_v4());
    idp.codes.lock().unwrap().insert(
        code.clone(),
        (param(&loc, "nonce"), param(&loc, "code_challenge")),
    );
    let (s, _, back) = call(
        app,
        Method::GET,
        &format!(
            "/api/v1/auth/oidc/callback?code={code}&state={}",
            param(&loc, "state")
        ),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    back.unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn oidc_sign_in(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let idp = start_idp().await;
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );

    // Not configured yet.
    let (_, v, _) = call(&app, Method::GET, "/api/v1/auth/oidc", None, None).await;
    assert_eq!(v["oidc"], false);

    // A bad role is refused; then configure it (Owner only).
    let cfg = |role: &str| {
        json!({"issuer": idp.issuer, "client_id": "mydm-console", "client_secret": "s3cret",
        "redirect_uri": "https://mdm.lan/api/v1/auth/oidc/callback",
        "role_mappings": [{"group": "mdm-helpdesk", "role": role}, {"group": "mdm-admins", "role": "admin"}]})
    };
    let (s, _, _) = call(
        &app,
        Method::PUT,
        "/api/v1/oidc",
        Some(ADMIN),
        Some(cfg("superuser")),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v, _) = call(
        &app,
        Method::PUT,
        "/api/v1/oidc",
        Some(ADMIN),
        Some(cfg("helpdesk")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v.get("client_secret_enc").is_none(),
        "secret never returned"
    );
    let (_, v, _) = call(&app, Method::GET, "/api/v1/auth/oidc", None, None).await;
    assert_eq!(v["oidc"], true);

    // A user in no mapped group gets no session.
    let back = sign_in(&app, &idp).await;
    assert!(back.starts_with("/#/signin?error="), "{back}");

    // A helpdesk user signs in and gets a helpdesk session.
    *idp.groups.lock().unwrap() = vec!["staff".into(), "mdm-helpdesk".into()];
    let back = sign_in(&app, &idp).await;
    let token = back
        .strip_prefix("/#/auth/")
        .unwrap_or_else(|| panic!("{back}"))
        .to_string();
    assert!(token.starts_with("mdmses_"));
    let (s, me, _) = call(&app, Method::GET, "/api/v1/me", Some(&token), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["role"], "helpdesk");
    let (s, _, _) = call(&app, Method::GET, "/api/v1/devices", Some(&token), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(&token),
        Some(json!({"name": "x"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "helpdesk can't edit policies");

    // The audit log names the person.
    let (_, a, _) = call(
        &app,
        Method::GET,
        "/api/v1/audit?limit=50",
        Some(ADMIN),
        None,
    )
    .await;
    let text = a.to_string();
    assert!(
        text.contains("admin.sign_in") && text.contains("user:ana@example.test"),
        "{text}"
    );

    // An ID token for another audience is refused.
    *idp.wrong_aud.lock().unwrap() = true;
    let back = sign_in(&app, &idp).await;
    assert!(back.starts_with("/#/signin?error="), "{back}");
    *idp.wrong_aud.lock().unwrap() = false;

    // Step-up for a sensitive action: the provider is asked to sign the user in again
    // (prompt=login, max_age=0); a fresh auth_time marks the session, used once.
    let step_up = |auth_age: i64| {
        let (app, idp, token) = (app.clone(), idp.clone(), token.clone());
        async move {
            *idp.auth_age.lock().unwrap() = auth_age;
            let (s, v, _) =
                call(&app, Method::POST, "/api/v1/me/step-up", Some(&token), None).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            let url = v["oidc_url"].as_str().unwrap().to_string();
            assert_eq!(param(&url, "prompt"), "login");
            assert_eq!(param(&url, "max_age"), "0");
            let code = format!("code-{}", uuid::Uuid::new_v4());
            idp.codes.lock().unwrap().insert(
                code.clone(),
                (param(&url, "nonce"), param(&url, "code_challenge")),
            );
            let r = Request::builder()
                .uri(format!(
                    "/api/v1/auth/oidc/callback?code={code}&state={}",
                    param(&url, "state")
                ))
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(r).await.unwrap().status()
        }
    };
    let sid: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM admin_sessions WHERE revoked_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    // An old sign-in at the provider (an hour ago) doesn't count.
    assert_eq!(
        step_up(3600).await,
        StatusCode::SEE_OTHER,
        "back to sign-in with an error"
    );
    assert!(!mdm_db::oidc::take_step_up(&pool, sid, 5).await.unwrap());
    assert_eq!(
        step_up(0).await,
        StatusCode::OK,
        "a page that closes itself"
    );
    assert!(mdm_db::oidc::take_step_up(&pool, sid, 5).await.unwrap());
    assert!(
        !mdm_db::oidc::take_step_up(&pool, sid, 5).await.unwrap(),
        "used once"
    );
    let (_, a, _) = call(
        &app,
        Method::GET,
        "/api/v1/audit?limit=50",
        Some(ADMIN),
        None,
    )
    .await;
    let text = a.to_string();
    assert!(
        text.contains("admin.step_up_failed") && text.contains("\"admin.step_up\""),
        "{text}"
    );

    // Logout ends the session.
    let (s, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _, _) = call(&app, Method::GET, "/api/v1/me", Some(&token), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}
