// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! OIDC sign-in against a mock identity provider: PKCE, state, nonce, ID token check, group → role
//! mapping, session use, refusal of unmapped users and logout (PLAN.md, "Role-based access control
//! for admins"). Also Microsoft Entra ID's ways (docs/design/identity-sso-and-sign-in-security.md,
//! "Admin console"): people keyed by `tid` + `oid`, app roles, group overage read from a mock
//! Microsoft Graph, and the `identity_providers` migration keeping an existing provider.

use axum::{
    body::Body,
    extract::{Form, Path, Query, State},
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
    groups: Arc<Mutex<Vec<String>>>,
    /// code → (nonce, PKCE challenge)
    codes: Arc<Mutex<HashMap<String, (String, String)>>>,
    wrong_aud: Arc<Mutex<bool>>,
    /// Seconds since the user last authenticated (`auth_time`).
    auth_age: Arc<Mutex<i64>>,
    /// Claims added to (or, with `null`, removed from) the ID token.
    extra: Arc<Mutex<serde_json::Map<String, Value>>>,
    /// A public client: the code exchange works without the client secret.
    public_client: Arc<Mutex<bool>>,
    /// The groups Microsoft Graph lists for the user, and the users it was asked about.
    graph_groups: Arc<Mutex<Vec<String>>>,
    graph_asked: Arc<Mutex<Vec<String>>>,
}

async fn token_endpoint(
    State(idp): State<Idp>,
    Form(f): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    if f.get("grant_type").map(String::as_str) == Some("client_credentials") {
        // Client credentials for Microsoft Graph: secret and Graph scope required.
        let ok = f.get("client_id").map(String::as_str) == Some("mydm-console")
            && f.get("client_secret").map(String::as_str) == Some("s3cret")
            && f.get("scope") == Some(&format!("{}/graph/.default", idp.issuer));
        return if ok {
            (
                StatusCode::OK,
                Json(json!({"access_token": "graph-at", "token_type": "Bearer"})),
            )
        } else {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_client"})),
            )
        };
    }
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
        || f.get("client_secret").map(String::as_str)
            != (!*idp.public_client.lock().unwrap()).then_some("s3cret")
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
    let mut claims = json!({"iss": idp.issuer, "aud": aud, "sub": "u-42", "email": "ana@example.test",
        "nonce": nonce, "iat": now, "exp": now + 300, "groups": *idp.groups.lock().unwrap(),
        "auth_time": now - *idp.auth_age.lock().unwrap()});
    for (k, v) in idp.extra.lock().unwrap().iter() {
        if v.is_null() {
            claims.as_object_mut().unwrap().remove(k);
        } else {
            claims[k] = v.clone();
        }
    }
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

/// Microsoft Graph's `transitiveMemberOf`, one group per page (to check paging), plus a
/// directory role that isn't a group.
async fn graph_member_of(
    State(idp): State<Idp>,
    Path(oid): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some("Bearer graph-at")
    {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }
    idp.graph_asked.lock().unwrap().push(oid.clone());
    let groups = idp.graph_groups.lock().unwrap().clone();
    let i: usize = q.get("page").and_then(|p| p.parse().ok()).unwrap_or(0);
    let mut value = vec![json!({"@odata.type": "#microsoft.graph.directoryRole", "id": "role-x"})];
    if let Some(g) = groups.get(i) {
        value.push(json!({"@odata.type": "#microsoft.graph.group", "id": g}));
    }
    let mut page = json!({"value": value});
    if i + 1 < groups.len() {
        page["@odata.nextLink"] = json!(format!(
            "{}/graph/v1.0/users/{oid}/transitiveMemberOf?$select=id&page={}",
            idp.issuer,
            i + 1
        ));
    }
    (StatusCode::OK, Json(page))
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
        extra: Arc::default(),
        public_client: Arc::default(),
        graph_groups: Arc::default(),
        graph_asked: Arc::default(),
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
        .route(
            "/graph/v1.0/users/{oid}/transitiveMemberOf",
            get(graph_member_of),
        )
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
async fn oidc_sign_in(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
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

fn sign_in_error(back: &str) -> String {
    let e = back
        .strip_prefix("/#/signin?error=")
        .unwrap_or_else(|| panic!("expected an error, got {back}"));
    urlencoding_decode(e)
}

fn urlencoding_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 3 <= b.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// Microsoft Entra ID: `tid` + `oid` as the person, app roles, group overage through Graph.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn entra_sign_in(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let idp = start_idp().await;
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
    let oid = "00000000-0000-0000-0000-0000000000aa";

    // An Entra issuer defaults to keying people by tid + oid; Graph defaults to graph.microsoft.com.
    let (s, v, _) = call(
        &app,
        Method::PUT,
        "/api/v1/oidc",
        Some(ADMIN),
        Some(json!({"issuer": format!("https://login.microsoftonline.com/{tid}/v2.0"),
            "client_id": "mydm-console", "redirect_uri": "https://mdm.lan/api/v1/auth/oidc/callback",
            "role_mappings": []})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["subject_mode"], "entra_oid");
    assert_eq!(v["roles_claim"], "roles");
    assert_eq!(v["kind"], "oidc");
    assert_eq!(v["graph_base_url"], "https://graph.microsoft.com");
    // Not SAML yet, and only the two subject modes.
    for bad in [json!({"kind": "saml"}), json!({"subject_mode": "email"})] {
        let mut b = json!({"issuer": idp.issuer, "client_id": "mydm-console",
            "redirect_uri": "https://mdm.lan/cb", "role_mappings": []});
        b.as_object_mut()
            .unwrap()
            .extend(bad.as_object().unwrap().clone());
        let (s, _, _) = call(&app, Method::PUT, "/api/v1/oidc", Some(ADMIN), Some(b)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    // The mock provider, keyed by tid + oid, with an app role and a group (object ID) mapped.
    let (s, v, _) = call(
        &app,
        Method::PUT,
        "/api/v1/oidc",
        Some(ADMIN),
        Some(json!({"issuer": idp.issuer, "client_id": "mydm-console", "client_secret": "s3cret",
            "redirect_uri": "https://mdm.lan/api/v1/auth/oidc/callback", "subject_mode": "entra_oid",
            "graph_base_url": format!("{}/graph", idp.issuer), "graph_tenant_id": tid,
            "role_mappings": [{"group": "MyDM.Admin", "role": "admin"},
                              {"group": "6e9b1f0c-helpdesk", "role": "helpdesk"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["subject_mode"], "entra_oid");
    // A later save without the new fields keeps them (the console sends none of them).
    let (s, v, _) = call(
        &app,
        Method::PUT,
        "/api/v1/oidc",
        Some(ADMIN),
        Some(json!({"issuer": idp.issuer, "client_id": "mydm-console",
            "redirect_uri": "https://mdm.lan/api/v1/auth/oidc/callback",
            "role_mappings": [{"group": "MyDM.Admin", "role": "admin"},
                              {"group": "6e9b1f0c-helpdesk", "role": "helpdesk"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["subject_mode"], "entra_oid");
    assert_eq!(v["graph_tenant_id"], tid);
    assert_eq!(v["graph_base_url"], format!("{}/graph", idp.issuer));

    // App role in the `roles` claim: an admin session for oid:<tid>:<oid>, not the per-app sub.
    *idp.extra.lock().unwrap() = serde_json::from_value(json!({"tid": tid, "oid": oid,
        "roles": ["MyDM.Admin"], "groups": null}))
    .unwrap();
    let back = sign_in(&app, &idp).await;
    let token = back
        .strip_prefix("/#/auth/")
        .unwrap_or_else(|| panic!("{back}"))
        .to_string();
    let (_, me, _) = call(&app, Method::GET, "/api/v1/me", Some(&token), None).await;
    assert_eq!(me["role"], "admin");
    let subject: String = sqlx::query_scalar(
        "SELECT subject FROM admin_sessions WHERE revoked_at IS NULL ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(subject, format!("oid:{tid}:{oid}"));
    assert!(
        idp.graph_asked.lock().unwrap().is_empty(),
        "no overage, no Graph"
    );

    // Without an oid the person can't be named: refused.
    idp.extra.lock().unwrap().insert("oid".into(), Value::Null);
    let back = sign_in(&app, &idp).await;
    assert!(sign_in_error(&back).contains("tid and oid"), "{back}");
    idp.extra.lock().unwrap().insert("oid".into(), json!(oid));

    // Group overage: the token only says there are groups; Graph lists them (two pages).
    *idp.graph_groups.lock().unwrap() = vec!["g-other".into(), "6e9b1f0c-helpdesk".into()];
    *idp.extra.lock().unwrap() = serde_json::from_value(json!({"tid": tid, "oid": oid,
        "groups": null, "_claim_names": {"groups": "src1"},
        "_claim_sources": {"src1": {"endpoint": "https://graph.windows.net/x/getMemberObjects"}}}))
    .unwrap();
    let back = sign_in(&app, &idp).await;
    let token = back
        .strip_prefix("/#/auth/")
        .unwrap_or_else(|| panic!("{back}"))
        .to_string();
    let (_, me, _) = call(&app, Method::GET, "/api/v1/me", Some(&token), None).await;
    assert_eq!(me["role"], "helpdesk");
    assert_eq!(
        *idp.graph_asked.lock().unwrap(),
        vec![oid.to_string(), oid.to_string()],
        "both pages read for this person"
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
        text.contains(r#""groups_source":"graph""#) && text.contains(r#""groups_source":"token""#),
        "{text}"
    );

    // A token of another tenant gets no Graph lookup.
    idp.extra
        .lock()
        .unwrap()
        .insert("tid".into(), json!("11111111-2222-3333-4444-555555555555"));
    let back = sign_in(&app, &idp).await;
    assert!(sign_in_error(&back).contains("tenant"), "{back}");
    idp.extra.lock().unwrap().insert("tid".into(), json!(tid));

    // `hasgroups` (implicit flow's overage marker) without a client secret: refused, saying how
    // to fix it.
    sqlx::query("UPDATE identity_providers SET client_secret_enc = NULL")
        .execute(&pool)
        .await
        .unwrap();
    *idp.public_client.lock().unwrap() = true;
    *idp.extra.lock().unwrap() = serde_json::from_value(json!({"tid": tid, "oid": oid,
        "groups": null, "hasgroups": true}))
    .unwrap();
    let asked = idp.graph_asked.lock().unwrap().len();
    let back = sign_in(&app, &idp).await;
    let e = sign_in_error(&back);
    assert!(
        e.contains("app roles") && e.contains("GroupMember.Read.All"),
        "{e}"
    );
    assert_eq!(idp.graph_asked.lock().unwrap().len(), asked);
}

/// An OIDC provider configured before `identity_providers` keeps working unchanged: same row,
/// `kind = oidc`, people still keyed by `sub`; the old name still answers (for a roll back).
#[sqlx::test(migrations = false)]
async fn migration_keeps_an_existing_provider(pool: sqlx::PgPool) {
    const RENAME: i64 = 20261205001100;
    let before = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            mdm_db::MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version < RENAME)
                .cloned()
                .collect(),
        ),
        ..sqlx::migrate::Migrator::DEFAULT
    };
    before.run(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO oidc_providers (tenant_id, issuer, client_id, redirect_uri, role_mappings, updated_by)
         VALUES ($1, 'https://idp.example', 'mydm-console', 'https://mdm.lan/cb',
                 '[{\"group\": \"mdm-admins\", \"role\": \"admin\"}]', 'owner')",
    )
    .bind(DEFAULT_TENANT_ID)
    .execute(&pool)
    .await
    .unwrap();
    mdm_db::MIGRATOR.run(&pool).await.unwrap();

    let p = mdm_db::oidc::get(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .expect("provider kept");
    assert_eq!(p.issuer, "https://idp.example");
    assert_eq!(p.kind, "oidc");
    assert_eq!(p.subject_mode, "sub");
    assert_eq!(p.roles_claim, "roles");
    assert_eq!(p.groups_claim, "groups");
    assert_eq!(p.graph_base_url, "https://graph.microsoft.com");
    assert_eq!(p.role_mappings[0]["role"], "admin");

    // The previous release's upsert, through the old name.
    sqlx::query(
        "INSERT INTO oidc_providers (tenant_id, issuer, client_id, client_secret_enc, redirect_uri, groups_claim, role_mappings, updated_by)
         VALUES ($1, $2, 'c', NULL, 'https://mdm.lan/cb', 'groups', '[]', 'owner')
         ON CONFLICT (tenant_id) DO UPDATE SET issuer = $2,
             client_secret_enc = COALESCE(NULL, oidc_providers.client_secret_enc)",
    )
    .bind(DEFAULT_TENANT_ID)
    .bind("https://idp2.example")
    .execute(&pool)
    .await
    .unwrap();
    let old: String = sqlx::query_scalar("SELECT issuer FROM oidc_providers")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(old, "https://idp2.example");
}
