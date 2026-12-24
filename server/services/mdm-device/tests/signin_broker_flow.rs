// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The sign-in broker end to end against a mock identity provider (contract §34;
//! docs/design/identity-sso-and-sign-in-security.md): a device asks with its enrollment token,
//! the person signs in on `/s/<code>` and approves, the device collects the one-time ticket and
//! enrolls for that person. Also: deny, expiry, a replayed ticket, a ticket tried on another
//! device, and an enrolled device binding its user.

use axum::{
    body::Body,
    extract::{Form, State},
    http::{header, HeaderMap, Method, Request, StatusCode},
    routing::{get, post},
    Json, Router,
};
use base64::Engine;
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

#[derive(Clone)]
struct Idp {
    issuer: String,
    pem: String,
    jwk: Value,
    /// code → (nonce, PKCE challenge)
    codes: Arc<Mutex<HashMap<String, (String, String)>>>,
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
    if got != challenge || f.get("client_secret").map(String::as_str) != Some("s3cret") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        );
    }
    let now = chrono::Utc::now().timestamp();
    let claims = json!({"iss": idp.issuer, "aud": "mydm-console", "sub": "u-42",
        "email": "ana@example.test", "preferred_username": "ana@example.test", "name": "Ana Tan",
        "nonce": nonce, "iat": now, "exp": now + 300, "groups": ["staff", "laptops"],
        "roles": ["Device.User"]});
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
    let key = rcgen::KeyPair::generate().unwrap();
    let raw = key.public_key_raw();
    let b = |s: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    let jwk = json!({"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
        "x": b(&raw[1..33]), "y": b(&raw[33..65])});
    let idp = Idp {
        issuer: issuer.clone(),
        pem: key.serialize_pem(),
        jwk,
        codes: Arc::default(),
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

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }
    fn location(&self) -> String {
        self.headers[header::LOCATION].to_str().unwrap().to_string()
    }
}

async fn send(
    app: &Router,
    m: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<(&str, String)>,
) -> Resp {
    let mut r = Request::builder().method(m).uri(uri);
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    let r = match body {
        Some((ct, b)) => r.header(header::CONTENT_TYPE, ct).body(Body::from(b)),
        None => r.body(Body::empty()),
    }
    .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        headers,
        text: String::from_utf8_lossy(&b).into_owned(),
    }
}

async fn json_call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> Resp {
    let auth = bearer.map(|t| format!("Bearer {t}"));
    let mut h = vec![];
    if let Some(a) = &auth {
        h.push(("authorization", a.as_str()));
    }
    send(
        app,
        m,
        uri,
        &h,
        body.map(|b| ("application/json", b.to_string())),
    )
    .await
}

fn param(url: &str, name: &str) -> String {
    let q = url.split_once('?').unwrap().1;
    q.split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
        .unwrap()
        .to_string()
}

/// The person opens `/s/<code>`, signs in at the IdP and comes back: returns the browser cookie.
async fn browser_sign_in(api: &Router, idp: &Idp, code: &str) -> String {
    let page = send(api, Method::GET, &format!("/s/{code}"), &[], None).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let login = send(api, Method::GET, &format!("/s/{code}/login"), &[], None).await;
    assert_eq!(login.status, StatusCode::SEE_OTHER, "{}", login.text);
    let loc = login.location();
    assert!(
        loc.starts_with(&format!("{}/authorize?", idp.issuer)),
        "{loc}"
    );
    let c = format!("code-{}", uuid::Uuid::new_v4());
    idp.codes.lock().unwrap().insert(
        c.clone(),
        (param(&loc, "nonce"), param(&loc, "code_challenge")),
    );
    let back = send(
        api,
        Method::GET,
        &format!(
            "/api/v1/auth/oidc/callback?code={c}&state={}",
            param(&loc, "state")
        ),
        &[],
        None,
    )
    .await;
    assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.text);
    assert_eq!(back.location(), format!("/s/{code}"));
    let cookie = back.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        cookie.contains("HttpOnly") && cookie.contains("Path=/s/"),
        "{cookie}"
    );
    cookie.split(';').next().unwrap().to_string()
}

async fn decide(api: &Router, code: &str, cookie: Option<&str>, decision: &str) -> Resp {
    let mut h = vec![];
    if let Some(c) = cookie {
        h.push(("cookie", c));
    }
    send(
        api,
        Method::POST,
        &format!("/s/{code}/decision"),
        &h,
        Some((
            "application/x-www-form-urlencoded",
            format!("decision={decision}"),
        )),
    )
    .await
}

fn device_body(token: &str, serial: &str) -> Value {
    json!({"purpose": "enroll", "enrollment_token": token, "platform": "linux",
        "hostname": "lab-01", "os_version": "Ubuntu 24.04", "serial": serial})
}

fn enroll_body(serial: &str, ticket: &str) -> Value {
    json!({"platform": "linux", "hostname": "lab-01", "os_version": "Ubuntu 24.04",
        "serial": serial, "signin_ticket": ticket})
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn sign_in_broker(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let idp = start_idp().await;
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    let dev = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_signin_url("https://mdm.lan/"),
    );

    let r = json_call(
        &api,
        Method::PUT,
        "/api/v1/oidc",
        Some(ADMIN),
        Some(
            json!({"issuer": idp.issuer, "client_id": "mydm-console", "client_secret": "s3cret",
            "redirect_uri": "https://mdm.lan/api/v1/auth/oidc/callback", "role_mappings": []}),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = json_call(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"max_uses": 5})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let token = r.json()["token"].as_str().unwrap().to_string();

    // A wrong token gets no request; a right one does.
    let bad = json_call(
        &dev,
        Method::POST,
        "/device/v1/enroll/signin-requests",
        None,
        Some(device_body("mdmenr_nope", "SER-1")),
    )
    .await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN);
    let made = json_call(
        &dev,
        Method::POST,
        "/device/v1/enroll/signin-requests",
        None,
        Some(device_body(&token, "SER-1")),
    )
    .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text);
    let m = made.json();
    let (id, code, key) = (
        m["id"].as_str().unwrap().to_string(),
        m["code"].as_str().unwrap().to_string(),
        m["poll_key"].as_str().unwrap().to_string(),
    );
    assert_eq!(m["url"], format!("https://mdm.lan/s/{code}"));
    assert!(mdm_core::signin::normalize_code(&code).as_deref() == Some(code.as_str()));
    let poll_path = format!("/device/v1/enroll/signin-requests/{id}");
    let poll = |key: Option<String>| {
        let (dev, path) = (dev.clone(), poll_path.clone());
        async move { json_call(&dev, Method::GET, &path, key.as_deref(), None).await }
    };
    assert_eq!(poll(None).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        poll(Some("mdmsrq_wrong".into())).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(poll(Some(key.clone())).await.json()["status"], "pending");

    // The page names the device and the code; an unknown code is a 404.
    let page = send(
        &api,
        Method::GET,
        &format!("/s/{}", code.to_lowercase()),
        &[],
        None,
    )
    .await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.text.contains("lab-01") && page.text.contains(&mdm_core::signin::display_code(&code))
    );
    assert_eq!(
        page.headers[header::X_FRAME_OPTIONS].to_str().unwrap(),
        "DENY"
    );
    let nope = send(&api, Method::GET, "/s/ZZZZZZZZ", &[], None).await;
    assert_eq!(nope.status, StatusCode::NOT_FOUND);

    // Sign in at the IdP; only that browser sees the approval and may decide.
    let cookie = browser_sign_in(&api, &idp, &code).await;
    let other = send(&api, Method::GET, &format!("/s/{code}"), &[], None).await;
    assert_eq!(other.status, StatusCode::CONFLICT);
    let mine = send(
        &api,
        Method::GET,
        &format!("/s/{code}"),
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert!(
        mine.text.contains("Approve") && mine.text.contains("ana@example.test"),
        "{}",
        mine.text
    );
    assert_eq!(
        poll(Some(key.clone())).await.json()["status"],
        "authenticated"
    );
    assert_eq!(
        decide(&api, &code, None, "approve").await.status,
        StatusCode::FORBIDDEN
    );
    let ok = decide(&api, &code, Some(&cookie), "approve").await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text);

    // The next poll carries the ticket and the person, once.
    let p = poll(Some(key.clone())).await.json();
    assert_eq!(p["status"], "approved");
    let ticket = p["ticket"].as_str().unwrap().to_string();
    assert!(ticket.starts_with("mdmtkt_"));
    assert_eq!(p["user"]["subject"], "u-42");
    assert_eq!(p["user"]["upn"], "ana@example.test");
    assert_eq!(
        p["user"]["groups"],
        json!(["staff", "laptops", "Device.User"])
    );
    assert!(poll(Some(key.clone())).await.json()["ticket"].is_null());

    // A ticket for another device (other serial) is refused and stays usable for this one.
    let wrong = json_call(
        &dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(enroll_body("SER-OTHER", &ticket)),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN, "{}", wrong.text);
    let enrolled = json_call(
        &dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(enroll_body("SER-1", &ticket)),
    )
    .await;
    assert_eq!(enrolled.status, StatusCode::CREATED, "{}", enrolled.text);
    let e = enrolled.json();
    let user_id = e["user"]["id"].as_str().unwrap().to_string();
    let device_id = e["device_id"].as_str().unwrap().to_string();
    let credential = e["device_credential"].as_str().unwrap().to_string();
    let (primary, source, groups): (Option<uuid::Uuid>, String, Vec<String>) = sqlx::query_as(
        "SELECT d.primary_user_id, u.source, u.idp_groups FROM devices d
           JOIN end_users u ON u.id = d.primary_user_id WHERE d.id = $1::uuid",
    )
    .bind(&device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(primary.unwrap().to_string(), user_id);
    assert_eq!(source, "idp");
    assert_eq!(groups, vec!["staff", "laptops", "Device.User"]);
    // The console sees the groups and when they were read (device user page and list).
    let u = json_call(
        &api,
        Method::GET,
        &format!("/api/v1/end-users/{user_id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(u.status, StatusCode::OK, "{}", u.text);
    let u = u.json();
    assert_eq!(u["idp_groups"], json!(["staff", "laptops", "Device.User"]));
    assert!(u["groups_synced_at"].is_string(), "{u}");

    // Replaying the ticket is refused.
    let again = json_call(
        &dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(enroll_body("SER-1", &ticket)),
    )
    .await;
    assert_eq!(again.status, StatusCode::FORBIDDEN);
    assert_eq!(poll(Some(key.clone())).await.json()["status"], "used");

    // Deny: the device learns it, no ticket.
    let made = json_call(
        &dev,
        Method::POST,
        "/device/v1/enroll/signin-requests",
        None,
        Some(device_body(&token, "SER-2")),
    )
    .await
    .json();
    let code2 = made["code"].as_str().unwrap().to_string();
    let cookie2 = browser_sign_in(&api, &idp, &code2).await;
    let denied = decide(&api, &code2, Some(&cookie2), "deny").await;
    assert_eq!(denied.status, StatusCode::OK);
    let p = json_call(
        &dev,
        Method::GET,
        &format!(
            "/device/v1/enroll/signin-requests/{}",
            made["id"].as_str().unwrap()
        ),
        made["poll_key"].as_str(),
        None,
    )
    .await
    .json();
    assert_eq!(p["status"], "denied");
    assert!(p["ticket"].is_null());

    // Expiry: an open request past its 10 minutes is expired and its page is gone.
    let made = json_call(
        &dev,
        Method::POST,
        "/device/v1/enroll/signin-requests",
        None,
        Some(device_body(&token, "SER-3")),
    )
    .await
    .json();
    sqlx::query(
        "UPDATE signin_requests SET expires_at = now() - interval '1 second' WHERE id = $1::uuid",
    )
    .bind(made["id"].as_str().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let p = json_call(
        &dev,
        Method::GET,
        &format!(
            "/device/v1/enroll/signin-requests/{}",
            made["id"].as_str().unwrap()
        ),
        made["poll_key"].as_str(),
        None,
    )
    .await
    .json();
    assert_eq!(p["status"], "expired");
    let gone = send(
        &api,
        Method::GET,
        &format!("/s/{}", made["code"].as_str().unwrap()),
        &[],
        None,
    )
    .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);

    // An enrolled device binds its user; another device can't use its ticket. The loopback
    // address gets the browser back after the decision.
    let other_dev = json_call(
        &dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": token, "platform": "linux", "hostname": "lab-02", "serial": "SER-9"})),
    )
    .await;
    assert_eq!(other_dev.status, StatusCode::CREATED, "{}", other_dev.text);
    let other_cred = other_dev.json()["device_credential"]
        .as_str()
        .unwrap()
        .to_string();
    let bad_redirect = json_call(
        &dev,
        Method::POST,
        "/device/v1/signin-requests",
        Some(&credential),
        Some(json!({"redirect_uri": "https://evil.example/x"})),
    )
    .await;
    assert_eq!(bad_redirect.status, StatusCode::BAD_REQUEST);
    let made = json_call(
        &dev,
        Method::POST,
        "/device/v1/signin-requests",
        Some(&credential),
        Some(json!({"redirect_uri": "http://127.0.0.1:50123/mydm-signin"})),
    )
    .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text);
    let m = made.json();
    assert!(
        m["poll_key"].is_null(),
        "enrolled devices poll as themselves"
    );
    let code3 = m["code"].as_str().unwrap().to_string();
    let cookie3 = browser_sign_in(&api, &idp, &code3).await;
    let back = decide(&api, &code3, Some(&cookie3), "approve").await;
    assert_eq!(back.status, StatusCode::SEE_OTHER);
    assert_eq!(
        back.location(),
        "http://127.0.0.1:50123/mydm-signin?status=approved"
    );
    let path = format!("/device/v1/signin-requests/{}", m["id"].as_str().unwrap());
    assert_eq!(
        json_call(&dev, Method::GET, &path, Some(&other_cred), None)
            .await
            .status,
        StatusCode::NOT_FOUND,
        "another device can't poll it"
    );
    let p = json_call(&dev, Method::GET, &path, Some(&credential), None)
        .await
        .json();
    let t3 = p["ticket"].as_str().unwrap().to_string();
    let r = json_call(
        &dev,
        Method::POST,
        "/device/v1/signin-tickets",
        Some(&other_cred),
        Some(json!({"ticket": t3})),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "another device's ticket");
    let r = json_call(
        &dev,
        Method::POST,
        "/device/v1/signin-tickets",
        Some(&credential),
        Some(json!({"ticket": t3})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        r.json()["id"].as_str().unwrap(),
        user_id,
        "same person, same device user"
    );

    // The audit log has the whole story.
    let actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log")
        .fetch_all(&pool)
        .await
        .unwrap();
    for a in [
        "signin_request.created",
        "signin_request.approved",
        "signin_request.denied",
        "signin_request.expired",
        "signin_request.used",
        "end_user.create",
        "device.assign_user",
    ] {
        assert!(actions.iter().any(|x| x == a), "{a} missing: {actions:?}");
    }
}
