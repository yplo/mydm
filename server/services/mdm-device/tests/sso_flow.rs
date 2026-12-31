// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! MyDM as an OpenID Connect provider end to end (docs/design/identity-sso-and-sign-in-security.md,
//! "MyDM as an identity provider (SSO for web apps)"): off by default; discovery and keys; an app
//! registered in the console; a device user signs in with their MyDM password (wrong password,
//! right password), the code is exchanged with PKCE and the client secret, the ID token verifies
//! against the published keys and carries groups and roles; code replay revokes what the code
//! gave; refresh rotation with reuse detection; userinfo and revocation; `prompt=none`; an
//! unregistered redirect address; a second factor (TOTP) for an app that needs one, with replay
//! refused; consent; `private_key_jwt` with a replayed assertion refused; an app limited to a
//! device group; RP-initiated logout with back-channel logout to the app; the account page; key
//! rotation rules.

use axum::{
    body::Body,
    extract::{Form, State},
    http::{header, HeaderMap, Method, Request, StatusCode},
    routing::post,
    Router,
};
use base64::Engine;
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const CONSOLE: &str = "http://localhost:8080";
const ISSUER: &str = "http://localhost:8080/sso";
const RP: &str = "http://localhost:9999/cb";
const PASSWORD: &str = "correct horse battery";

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
        self.headers
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default()
    }
}

/// A browser: keeps cookies.
#[derive(Default, Clone)]
struct Jar(Arc<Mutex<HashMap<String, String>>>);

impl Jar {
    fn header(&self) -> String {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
    fn take(&self, h: &HeaderMap) {
        for v in h.get_all(header::SET_COOKIE) {
            let s = v.to_str().unwrap();
            let (kv, attrs) = s.split_once(';').unwrap_or((s, ""));
            let (k, val) = kv.split_once('=').unwrap();
            if val.is_empty() || attrs.contains("Max-Age=0") {
                self.0.lock().unwrap().remove(k);
            } else {
                self.0.lock().unwrap().insert(k.into(), val.into());
            }
        }
    }
    fn has(&self, k: &str) -> bool {
        self.0.lock().unwrap().contains_key(k)
    }
}

async fn send(
    app: &Router,
    m: Method,
    uri: &str,
    headers: &[(&str, String)],
    body: Option<(&str, String)>,
) -> Resp {
    let mut r = Request::builder().method(m).uri(uri);
    for (k, v) in headers {
        r = r.header(*k, v);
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

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> Resp {
    send(
        app,
        m,
        uri,
        &[("authorization", format!("Bearer {ADMIN}"))],
        body.map(|b| ("application/json", b.to_string())),
    )
    .await
}

async fn browse(app: &Router, jar: &Jar, uri: &str) -> Resp {
    let r = send(app, Method::GET, uri, &[("cookie", jar.header())], None).await;
    jar.take(&r.headers);
    r
}

async fn post_form(app: &Router, jar: &Jar, uri: &str, form: &[(&str, &str)]) -> Resp {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let r = send(
        app,
        Method::POST,
        uri,
        &[("cookie", jar.header())],
        Some(("application/x-www-form-urlencoded", body)),
    )
    .await;
    jar.take(&r.headers);
    r
}

fn param(url: &str, name: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    u.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

fn flow_of(location: &str) -> String {
    location
        .split("flow=")
        .nth(1)
        .expect("a flow")
        .split('&')
        .next()
        .unwrap()
        .to_string()
}

fn pkce() -> (String, String) {
    let verifier = format!("v-{}-{}", Uuid::new_v4(), Uuid::new_v4());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(<sha2::Sha256 as sha2::Digest>::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn authorize_url(client: &str, challenge: &str, extra: &str) -> String {
    format!(
        "/sso/authorize?response_type=code&client_id={client}&redirect_uri={}&scope=openid%20profile%20email%20groups%20offline_access&state=st-1&nonce=n-1&code_challenge={challenge}&code_challenge_method=S256{extra}",
        urlencode(RP)
    )
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn basic(client: &str, secret: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{client}:{secret}"))
    )
}

async fn token(app: &Router, auth: Option<String>, form: &[(&str, &str)]) -> Resp {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let h: Vec<(&str, String)> = auth.map(|a| vec![("authorization", a)]).unwrap_or_default();
    send(
        app,
        Method::POST,
        "/sso/token",
        &h,
        Some(("application/x-www-form-urlencoded", body)),
    )
    .await
}

async fn verify_id_token(api: &Router, jwt: &str, client: &str) -> Value {
    let jwks = send(api, Method::GET, "/sso/jwks", &[], None).await.json();
    let h = jsonwebtoken::decode_header(jwt).unwrap();
    let set: jsonwebtoken::jwk::JwkSet = serde_json::from_value(jwks).unwrap();
    let k = set.find(h.kid.as_deref().unwrap()).expect("published key");
    let mut v = jsonwebtoken::Validation::new(h.alg);
    v.set_audience(&[client]);
    v.set_issuer(&[ISSUER]);
    jsonwebtoken::decode::<Value>(jwt, &jsonwebtoken::DecodingKey::from_jwk(k).unwrap(), &v)
        .expect("ID token verifies")
        .claims
}

#[derive(Clone, Default)]
struct Received(Arc<Mutex<Vec<String>>>);

async fn bcl(State(r): State<Received>, Form(f): Form<HashMap<String, String>>) -> StatusCode {
    r.0.lock().unwrap().push(f["logout_token"].clone());
    StatusCode::OK
}

async fn start_app_backend() -> (String, Received) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://127.0.0.1:{}/bcl",
        listener.local_addr().unwrap().port()
    );
    let rec = Received::default();
    let app = Router::new()
        .route("/bcl", post(bcl))
        .with_state(rec.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, rec)
}

fn totp_now(secret_b32: &str) -> String {
    let s = mdm_core::otp::base32_decode(secret_b32).unwrap();
    mdm_core::otp::hotp(
        &s,
        (chrono::Utc::now().timestamp() / 30) as u64,
        mdm_core::otp::DIGITS,
    )
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn sso_provider(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let spec = mdm_signer::Kek::generate_spec("kek-1");
    let kek = mdm_signer::Kek::parse(&spec).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(mdm_signer::Kek::parse(&spec).unwrap())
            .with_console_url(CONSOLE)
            .unwrap(),
    );

    // Off by default: every /sso address is the quiet 404.
    let r = send(
        &api,
        Method::GET,
        "/sso/.well-known/openid-configuration",
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.text.is_empty());
    let r = admin(&api, Method::GET, "/api/v1/sso/status", None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["active"], false);

    let r = admin(
        &api,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"sso.mode": "mydm"}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // Discovery and keys.
    let d = send(
        &api,
        Method::GET,
        "/sso/.well-known/openid-configuration",
        &[],
        None,
    )
    .await;
    assert_eq!(d.status, StatusCode::OK, "{}", d.text);
    let d = d.json();
    assert_eq!(d["issuer"], ISSUER);
    assert_eq!(d["token_endpoint"], format!("{ISSUER}/token"));
    assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(d["response_types_supported"], json!(["code"]));
    let jwks = send(&api, Method::GET, "/sso/jwks", &[], None).await.json();
    let algs: Vec<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["alg"].as_str().unwrap())
        .collect();
    assert!(algs.contains(&"ES256") && algs.contains(&"RS256"), "{jwks}");
    assert!(
        jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .all(|k| k.get("d").is_none()),
        "no private parts"
    );

    // A device user with a password, and a device group they're in through their device.
    let u = admin(
        &api,
        Method::POST,
        "/api/v1/end-users",
        Some(json!({"username": "ana", "display_name": "Ana Tan", "email": "ana@example.com", "department": "Finance"})),
    )
    .await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.text);
    let uid: Uuid = u.json()["id"].as_str().unwrap().parse().unwrap();
    let r = admin(
        &api,
        Method::POST,
        &format!("/api/v1/end-users/{uid}/password"),
        Some(json!({"password": PASSWORD, "must_change": false})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let g = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Finance laptops"})),
    )
    .await;
    let group: Uuid = g.json()["id"].as_str().unwrap().parse().unwrap();
    let other = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Kiosks"})),
    )
    .await;
    let other: Uuid = other.json()["id"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "INSERT INTO devices (id, tenant_id, platform, hostname, serial, device_group_id, primary_user_id)
         VALUES ($1, $2, 'windows', 'ana-pc', 'SN-ANA', $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(DEFAULT_TENANT_ID)
    .bind(group)
    .bind(uid)
    .execute(&pool)
    .await
    .unwrap();

    // Bad apps are refused.
    for bad in [
        json!({"name": "x", "client_type": "confidential", "auth_method": "none", "redirect_uris": [RP]}),
        json!({"name": "x", "client_type": "confidential", "auth_method": "client_secret_basic", "redirect_uris": ["http://evil.example/cb"]}),
        json!({"name": "x", "client_type": "confidential", "auth_method": "client_secret_basic", "redirect_uris": ["https://a.example/cb#frag"]}),
        json!({"name": "x", "client_type": "confidential", "auth_method": "client_secret_basic", "redirect_uris": [RP], "scopes": ["profile"]}),
        json!({"name": "x", "client_type": "confidential", "auth_method": "private_key_jwt", "redirect_uris": [RP]}),
    ] {
        let r = admin(&api, Method::POST, "/api/v1/sso/apps", Some(bad.clone())).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.text);
    }

    // The app: confidential, secret in the header, everyone allowed, roles from the group.
    let (bcl_url, received) = start_app_backend().await;
    let a = admin(
        &api,
        Method::POST,
        "/api/v1/sso/apps",
        Some(json!({"name": "Grafana", "template": "grafana", "client_type": "confidential",
            "auth_method": "client_secret_basic", "redirect_uris": [RP],
            "post_logout_uris": ["http://localhost:9999/bye"], "backchannel_logout_uri": bcl_url,
            "scopes": ["openid", "profile", "email", "groups", "offline_access"],
            "claims": {"groups_as": "names", "roles": {group.to_string(): ["Admin"]}, "extra": ["department"]},
            "allow_everyone": true})),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    let a = a.json();
    let client = a["client_id"].as_str().unwrap().to_string();
    let secret = a["client_secret"].as_str().unwrap().to_string();
    let app_id = a["id"].as_str().unwrap().to_string();
    // The secret is shown once and stored only as a hash.
    let again = admin(
        &api,
        Method::GET,
        &format!("/api/v1/sso/apps/{app_id}"),
        None,
    )
    .await;
    assert!(again.json().get("client_secret").is_none());
    assert!(!again.text.contains(&secret));
    let stored: String = sqlx::query_scalar("SELECT hash FROM sso_app_secrets LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!stored.contains(&secret));

    // An unregistered redirect address gets a page, never a redirect.
    let jar = Jar::default();
    let (verifier, challenge) = pkce();
    let r = browse(
        &api,
        &jar,
        &format!(
            "/sso/authorize?response_type=code&client_id={client}&redirect_uri={}&scope=openid&code_challenge={challenge}&code_challenge_method=S256",
            urlencode("http://localhost:9999/elsewhere")
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.location().is_empty());
    // No PKCE: error back to the app.
    let r = browse(
        &api,
        &jar,
        &format!(
            "/sso/authorize?response_type=code&client_id={client}&redirect_uri={}&scope=openid&state=s",
            urlencode(RP)
        ),
    )
    .await;
    assert_eq!(
        param(&r.location(), "error").as_deref(),
        Some("invalid_request")
    );
    assert_eq!(param(&r.location(), "iss").as_deref(), Some(ISSUER));
    // prompt=none without a session.
    let r = browse(
        &api,
        &jar,
        &authorize_url(&client, &challenge, "&prompt=none"),
    )
    .await;
    assert_eq!(
        param(&r.location(), "error").as_deref(),
        Some("login_required")
    );

    // A wrong password, then the right one.
    let r = browse(&api, &jar, &authorize_url(&client, &challenge, "")).await;
    let flow = flow_of(&r.location());
    assert!(jar.has("mydm_sso_flow"));
    // Another browser can't use the flow.
    let stranger = Jar::default();
    let r = post_form(
        &api,
        &stranger,
        "/sso/signin",
        &[
            ("flow", &flow),
            ("action", "password"),
            ("username", "ana"),
            ("password", PASSWORD),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = post_form(
        &api,
        &jar,
        "/sso/signin",
        &[
            ("flow", &flow),
            ("action", "password"),
            ("username", "ana"),
            ("password", "nope"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.text.contains("Wrong username or password"));
    let r = post_form(
        &api,
        &jar,
        "/sso/signin",
        &[
            ("flow", &flow),
            ("action", "password"),
            ("username", "ana"),
            ("password", PASSWORD),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let back = r.location();
    assert!(back.starts_with(RP), "{back}");
    assert_eq!(param(&back, "state").as_deref(), Some("st-1"));
    assert_eq!(param(&back, "iss").as_deref(), Some(ISSUER));
    assert!(jar.has("mydm_sso"));
    let code = param(&back, "code").unwrap();

    // Token: wrong secret, then right.
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", RP),
        ("code_verifier", verifier.as_str()),
    ];
    let r = token(&api, Some(basic(&client, "wrong")), &form).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    assert_eq!(r.json()["error"], "invalid_client");
    let r = token(&api, Some(basic(&client, &secret)), &form).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    let t = r.json();
    let claims = verify_id_token(&api, t["id_token"].as_str().unwrap(), &client).await;
    assert_eq!(claims["nonce"], "n-1");
    assert_eq!(claims["preferred_username"], "ana");
    assert_eq!(claims["email"], "ana@example.com");
    assert_eq!(claims["department"], "Finance");
    assert_eq!(claims["groups"], json!(["Finance laptops"]));
    assert_eq!(claims["roles"], json!(["Admin"]));
    assert_eq!(claims["amr"], json!(["pwd"]));
    assert_eq!(claims["acr"], "urn:mydm:acr:password");
    let sub = claims["sub"].as_str().unwrap().to_string();
    assert_ne!(sub, uid.to_string(), "the subject is not the internal ID");
    let access = t["access_token"].as_str().unwrap().to_string();
    let refresh1 = t["refresh_token"].as_str().unwrap().to_string();

    // userinfo.
    let r = send(
        &api,
        Method::GET,
        "/sso/userinfo",
        &[("authorization", format!("Bearer {access}"))],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["sub"], sub);
    assert_eq!(r.json()["name"], "Ana Tan");

    // The code again: refused, and what it gave is revoked.
    let r = token(&api, Some(basic(&client, &secret)), &form).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    let r = token(
        &api,
        Some(basic(&client, &secret)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh1),
        ],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant", "{}", r.text);
    let r = send(
        &api,
        Method::GET,
        "/sso/userinfo",
        &[("authorization", format!("Bearer {access}"))],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // With the session, the next authorization needs no sign-in.
    let (verifier, challenge) = pkce();
    let r = browse(&api, &jar, &authorize_url(&client, &challenge, "")).await;
    let back = r.location();
    assert!(back.starts_with(RP), "{back}");
    let code = param(&back, "code").unwrap();
    let t = token(
        &api,
        Some(basic(&client, &secret)),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", RP),
            ("code_verifier", &verifier),
        ],
    )
    .await;
    assert_eq!(t.status, StatusCode::OK, "{}", t.text);
    let r1 = t.json()["refresh_token"].as_str().unwrap().to_string();
    // A wrong verifier would have been refused: PKCE is checked (new code, wrong verifier).
    let (_, ch2) = pkce();
    let c2 = param(
        &browse(&api, &jar, &authorize_url(&client, &ch2, ""))
            .await
            .location(),
        "code",
    )
    .unwrap();
    let r = token(
        &api,
        Some(basic(&client, &secret)),
        &[
            ("grant_type", "authorization_code"),
            ("code", &c2),
            ("redirect_uri", RP),
            ("code_verifier", &verifier),
        ],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");

    // Refresh rotation, then reuse of the old token ends the family.
    let r = token(
        &api,
        Some(basic(&client, &secret)),
        &[("grant_type", "refresh_token"), ("refresh_token", &r1)],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r2 = r.json()["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(r1, r2);
    // A refresh can't widen the scope.
    let r = token(
        &api,
        Some(basic(&client, &secret)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &r2),
            ("scope", "openid admin"),
        ],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_scope");
    let r = token(
        &api,
        Some(basic(&client, &secret)),
        &[("grant_type", "refresh_token"), ("refresh_token", &r1)],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
    let r = token(
        &api,
        Some(basic(&client, &secret)),
        &[("grant_type", "refresh_token"), ("refresh_token", &r2)],
    )
    .await;
    assert_eq!(
        r.json()["error"],
        "invalid_grant",
        "the whole family is revoked"
    );

    // Revocation (RFC 7009) answers 200 for anything.
    let r = send(
        &api,
        Method::POST,
        "/sso/revoke",
        &[("authorization", basic(&client, &secret))],
        Some(("application/x-www-form-urlencoded", "token=nothing".into())),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);

    // The account page lists the session; forms need the page's token.
    let r = browse(&api, &jar, "/sso/account").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.text.contains("this browser") && r.text.contains("Ana Tan"));
    let r = post_form(
        &api,
        &jar,
        "/sso/account",
        &[("form", "forged"), ("action", "signout_all")],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // A second factor: an app that needs one, and Ana's TOTP from the device sign-in.
    let secret_b32 = mdm_core::signin_factor::new_otp_secret();
    let holder: Uuid = {
        let mut c = pool.acquire().await.unwrap();
        mdm_db::signin_factors::person_holder(&mut c, DEFAULT_TENANT_ID, uid)
            .await
            .unwrap()
            .id
    };
    let fid = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO signin_factors (id, tenant_id, holder_id, kind, label, status, secret_sealed, confirmed_at)
         VALUES ($1, $2, $3, 'totp', 'Phone', 'active', $4, now())",
    )
    .bind(fid)
    .bind(DEFAULT_TENANT_ID)
    .bind(holder)
    .bind(kek.seal(&format!("signin_factor:{fid}"), secret_b32.as_bytes()))
    .execute(&pool)
    .await
    .unwrap();
    let a2 = admin(
        &api,
        Method::POST,
        "/api/v1/sso/apps",
        Some(
            json!({"name": "Payroll", "client_type": "public", "auth_method": "none",
            "redirect_uris": [RP], "allow_everyone": true, "require_second_factor": true,
            "consent": "ask", "id_token_alg": "RS256"}),
        ),
    )
    .await;
    assert_eq!(a2.status, StatusCode::OK, "{}", a2.text);
    assert!(a2.json().get("client_secret").is_none());
    let payroll = a2.json()["client_id"].as_str().unwrap().to_string();
    let (v3, ch3) = pkce();
    // The live session has only a password: the factor page comes up.
    let r = browse(&api, &jar, &authorize_url(&payroll, &ch3, "&prompt=none")).await;
    assert_eq!(
        param(&r.location(), "error").as_deref(),
        Some("interaction_required")
    );
    let r = browse(&api, &jar, &authorize_url(&payroll, &ch3, "")).await;
    let loc = r.location();
    let flow = flow_of(&loc);
    let page = browse(&api, &jar, &loc).await;
    assert!(page.text.contains("second factor"), "{}", page.text);
    let r = post_form(
        &api,
        &jar,
        "/sso/signin",
        &[("flow", &flow), ("action", "factor"), ("code", "000000")],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let code_now = totp_now(&secret_b32);
    let r = post_form(
        &api,
        &jar,
        "/sso/signin",
        &[("flow", &flow), ("action", "factor"), ("code", &code_now)],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "consent page: {}", r.text);
    assert!(r.text.contains("Payroll") && r.text.contains("asks for"));
    let r = post_form(
        &api,
        &jar,
        "/sso/signin",
        &[("flow", &flow), ("action", "consent")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let code3 = param(&r.location(), "code").unwrap();
    let t = token(
        &api,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code3),
            ("redirect_uri", RP),
            ("code_verifier", &v3),
            ("client_id", &payroll),
        ],
    )
    .await;
    assert_eq!(t.status, StatusCode::OK, "{}", t.text);
    let c3 = verify_id_token(&api, t.json()["id_token"].as_str().unwrap(), &payroll).await;
    assert_eq!(c3["acr"], "urn:mydm:acr:mfa");
    assert!(c3["amr"].as_array().unwrap().contains(&json!("otp")));
    assert_eq!(
        jsonwebtoken::decode_header(t.json()["id_token"].as_str().unwrap())
            .unwrap()
            .alg,
        jsonwebtoken::Algorithm::RS256
    );
    // The same TOTP code can't be used twice (another browser, fresh sign-in).
    let jar2 = Jar::default();
    let (_, ch4) = pkce();
    let flow2 = {
        let r = browse(&api, &jar2, &authorize_url(&payroll, &ch4, "")).await;
        flow_of(&r.location())
    };
    let _ = browse(&api, &jar2, &format!("/sso/signin?flow={flow2}")).await;
    let r = post_form(
        &api,
        &jar2,
        "/sso/signin",
        &[
            ("flow", &flow2),
            ("action", "password"),
            ("username", "ana"),
            ("password", PASSWORD),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = post_form(
        &api,
        &jar2,
        "/sso/signin",
        &[("flow", &flow2), ("action", "factor"), ("code", &code_now)],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "a TOTP code works once");

    // An app limited to another device group: access denied.
    let a3 = admin(
        &api,
        Method::POST,
        "/api/v1/sso/apps",
        Some(json!({"name": "Kiosk admin", "client_type": "confidential", "auth_method": "client_secret_post",
            "redirect_uris": [RP], "allowed_groups": [other]})),
    )
    .await;
    let kiosk = a3.json()["client_id"].as_str().unwrap().to_string();
    let (_, ch5) = pkce();
    let r = browse(&api, &jar, &authorize_url(&kiosk, &ch5, "")).await;
    assert_eq!(
        param(&r.location(), "error").as_deref(),
        Some("access_denied"),
        "{}",
        r.location()
    );

    // private_key_jwt: the app's own key; a replayed assertion is refused.
    let key = rcgen::KeyPair::generate().unwrap();
    let raw = key.public_key_raw();
    let b = |s: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    let jwk = json!({"kty": "EC", "crv": "P-256", "kid": "app-1", "alg": "ES256", "use": "sig",
        "x": b(&raw[1..33]), "y": b(&raw[33..65])});
    let a4 = admin(
        &api,
        Method::POST,
        "/api/v1/sso/apps",
        Some(
            json!({"name": "Wiki", "client_type": "confidential", "auth_method": "private_key_jwt",
            "jwks": {"keys": [jwk]}, "redirect_uris": [RP], "allow_everyone": true}),
        ),
    )
    .await;
    assert_eq!(a4.status, StatusCode::OK, "{}", a4.text);
    let wiki = a4.json()["client_id"].as_str().unwrap().to_string();
    let (v6, ch6) = pkce();
    let code6 = param(
        &browse(&api, &jar, &authorize_url(&wiki, &ch6, ""))
            .await
            .location(),
        "code",
    )
    .unwrap();
    let now = chrono::Utc::now().timestamp();
    let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    h.kid = Some("app-1".into());
    let assertion = jsonwebtoken::encode(
        &h,
        &json!({"iss": wiki, "sub": wiki, "aud": format!("{ISSUER}/token"), "iat": now, "exp": now + 60, "jti": "j-1"}),
        &jsonwebtoken::EncodingKey::from_ec_pem(key.serialize_pem().as_bytes()).unwrap(),
    )
    .unwrap();
    let jwt_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    let r = token(
        &api,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code6),
            ("redirect_uri", RP),
            ("code_verifier", &v6),
            ("client_assertion_type", jwt_type),
            ("client_assertion", &assertion),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = token(
        &api,
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", "x"),
            ("client_assertion_type", jwt_type),
            ("client_assertion", &assertion),
        ],
    )
    .await;
    assert_eq!(
        r.json()["error"],
        "invalid_client",
        "an assertion is used once"
    );

    // RP-initiated logout with the ID token: the session ends and the app hears it.
    let (v7, ch7) = pkce();
    let code7 = param(
        &browse(&api, &jar, &authorize_url(&client, &ch7, ""))
            .await
            .location(),
        "code",
    )
    .unwrap();
    let t = token(
        &api,
        Some(basic(&client, &secret)),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code7),
            ("redirect_uri", RP),
            ("code_verifier", &v7),
        ],
    )
    .await;
    let id_token = t.json()["id_token"].as_str().unwrap().to_string();
    let r7 = t.json()["refresh_token"].as_str().unwrap().to_string();
    let r = browse(
        &api,
        &jar,
        &format!(
            "/sso/logout?id_token_hint={id_token}&post_logout_redirect_uri={}&state=bye",
            urlencode("http://localhost:9999/bye")
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(r.location(), "http://localhost:9999/bye?state=bye");
    assert!(!jar.has("mydm_sso"));
    let mut got = None;
    for _ in 0..50 {
        if let Some(t) = received.0.lock().unwrap().first().cloned() {
            got = Some(t);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let lt = got.expect("back-channel logout arrived");
    let jwks = send(&api, Method::GET, "/sso/jwks", &[], None).await.json();
    let set: jsonwebtoken::jwk::JwkSet = serde_json::from_value(jwks).unwrap();
    let hdr = jsonwebtoken::decode_header(&lt).unwrap();
    assert_eq!(hdr.typ.as_deref(), Some("logout+jwt"));
    let mut v = jsonwebtoken::Validation::new(hdr.alg);
    v.set_audience(&[&client]);
    let lc = jsonwebtoken::decode::<Value>(
        &lt,
        &jsonwebtoken::DecodingKey::from_jwk(set.find(hdr.kid.as_deref().unwrap()).unwrap())
            .unwrap(),
        &v,
    )
    .unwrap()
    .claims;
    assert_eq!(lc["sub"], sub);
    assert!(lc["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object());
    assert!(lc.get("nonce").is_none());
    // Refresh tokens of the ended session are gone (offline_access tokens outlive it).
    let r = token(
        &api,
        Some(basic(&client, &secret)),
        &[("grant_type", "refresh_token"), ("refresh_token", &r7)],
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "offline_access refresh outlives the session: {}",
        r.text
    );
    // A logout address the app didn't register is refused.
    let r = browse(
        &api,
        &jar,
        &format!(
            "/sso/logout?client_id={client}&post_logout_redirect_uri={}",
            urlencode("https://evil.example/")
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // An admin signs Ana out everywhere: the refresh token dies too.
    let r = admin(
        &api,
        Method::POST,
        &format!("/api/v1/end-users/{uid}/sso/signout"),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = token(
        &api,
        Some(basic(&client, &secret)),
        &[("grant_type", "refresh_token"), ("refresh_token", &r7)],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");

    // Key rotation: a next key is published but may not sign before its time; emergency
    // rotation ends every session.
    let r = admin(&api, Method::POST, "/api/v1/sso/keys/ES256/next", None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let next = r.json()["kid"].as_str().unwrap().to_string();
    let jwks = send(&api, Method::GET, "/sso/jwks", &[], None).await.json();
    assert!(
        jwks.to_string().contains(&next),
        "the next key is published"
    );
    let r = admin(
        &api,
        Method::POST,
        &format!("/api/v1/sso/keys/{next}/activate"),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    let r = admin(&api, Method::POST, "/api/v1/sso/keys/ES256/emergency", None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(live, 0);

    // Audit: sign-ins, failures, apps; never a password, code or secret.
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT action, detail::text FROM audit_log WHERE action LIKE 'sso.%'")
            .fetch_all(&pool)
            .await
            .unwrap();
    let actions: Vec<&str> = rows.iter().map(|(a, _)| a.as_str()).collect();
    for a in [
        "sso.app_created",
        "sso.signin",
        "sso.signin_failed",
        "sso.token_issued",
        "sso.code_reused",
        "sso.refresh_reused",
        "sso.consent_granted",
        "sso.access_denied",
        "sso.signout",
        "sso.key_emergency_rotation",
    ] {
        assert!(actions.contains(&a), "{a} audited: {actions:?}");
    }
    for (_, d) in &rows {
        assert!(
            !d.contains(PASSWORD) && !d.contains(&secret) && !d.contains(&code_now),
            "{d}"
        );
    }

    // Off again: the addresses disappear.
    let r = admin(
        &api,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"sso.mode": "off"}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = send(&api, Method::GET, "/sso/jwks", &[], None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

/// An identity provider of its own for a tenant, with one app: the API, client ID and secret.
async fn provider(pool: &sqlx::PgPool, tenant: Uuid, spec: &str) -> (Router, String, String) {
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), tenant, &[ADMIN.to_string()])
            .with_kek(mdm_signer::Kek::parse(spec).unwrap())
            .with_console_url(CONSOLE)
            .unwrap(),
    );
    let on = json!({"values": {"sso.mode": "mydm"}});
    let r = admin(&api, Method::PATCH, "/api/v1/settings", Some(on)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let a = admin(
        &api,
        Method::POST,
        "/api/v1/sso/apps",
        Some(json!({"name": "Wiki", "client_type": "confidential",
            "auth_method": "client_secret_basic", "redirect_uris": [RP],
            "scopes": ["openid", "profile", "email", "groups", "offline_access"],
            "allow_everyone": true})),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    let a = a.json();
    let text = |k: &str| a[k].as_str().unwrap().to_string();
    (api, text("client_id"), text("client_secret"))
}

/// Two tenants, each an identity provider: people, apps, sessions, codes and tokens of one mean
/// nothing to the other, and trying them there doesn't use them up.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn another_tenants_sign_in_is_unknown(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let spec = mdm_signer::Kek::generate_spec("kek-1");
    let second = Uuid::now_v7();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'second')")
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();
    let (a, a_app, a_secret) = provider(&pool, DEFAULT_TENANT_ID, &spec).await;
    let (b, b_app, b_secret) = provider(&pool, second, &spec).await;
    let (a_auth, b_auth) = (basic(&a_app, &a_secret), basic(&b_app, &b_secret));
    let ana = json!({"username": "ana", "display_name": "Ana Tan", "email": "ana@example.com"});
    let u = admin(&a, Method::POST, "/api/v1/end-users", Some(ana)).await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.text);
    let r = admin(
        &a,
        Method::POST,
        &format!(
            "/api/v1/end-users/{}/password",
            u.json()["id"].as_str().unwrap()
        ),
        Some(json!({"password": PASSWORD, "must_change": false})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // A's app and A's person at B.
    let (verifier, challenge) = pkce();
    let r = browse(&b, &Jar::default(), &authorize_url(&a_app, &challenge, "")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert!(r.location().is_empty());
    let signin = |flow: String| {
        [
            ("flow", flow),
            ("action", "password".to_string()),
            ("username", "ana".to_string()),
            ("password", PASSWORD.to_string()),
        ]
    };
    let at = |api: Router, client: String, challenge: String| async move {
        let jar = Jar::default();
        let r = browse(&api, &jar, &authorize_url(&client, &challenge, "")).await;
        let form = signin(flow_of(&r.location()));
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let r = post_form(&api, &jar, "/sso/signin", &form).await;
        (jar, r)
    };
    let (_, r) = at(b.clone(), b_app.clone(), challenge.clone()).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    let (jar, r) = at(a.clone(), a_app.clone(), challenge.clone()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let code = param(&r.location(), "code").unwrap();

    // A's browser session at B: nobody is signed in there. (A copy of the cookies: B clears what
    // it doesn't know.)
    let copy = Jar(Arc::new(Mutex::new(jar.0.lock().unwrap().clone())));
    let r = browse(
        &b,
        &copy,
        &authorize_url(&b_app, &challenge, "&prompt=none"),
    )
    .await;
    assert_eq!(
        param(&r.location(), "error").as_deref(),
        Some("login_required")
    );
    let r = browse(&b, &copy, "/sso/account").await;
    assert!(!r.text.contains("Ana Tan"), "{}", r.text);

    // A's code: neither with A's app at B, nor with B's own, and it still works at A.
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", RP),
        ("code_verifier", verifier.as_str()),
    ];
    let r = token(&b, Some(a_auth.clone()), &form).await;
    assert_eq!(r.json()["error"], "invalid_client", "{}", r.text);
    let r = token(&b, Some(b_auth.clone()), &form).await;
    assert_eq!(r.json()["error"], "invalid_grant", "{}", r.text);
    let r = token(&a, Some(a_auth.clone()), &form).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let t = r.json();
    let access = format!("Bearer {}", t["access_token"].as_str().unwrap());
    let refresh = t["refresh_token"].as_str().unwrap();

    // A's tokens at B: not read, not refreshed, not revoked.
    let info = |api: Router| {
        let h = [("authorization", access.clone())];
        async move {
            send(&api, Method::GET, "/sso/userinfo", &h, None)
                .await
                .status
        }
    };
    assert_eq!(info(b.clone()).await, StatusCode::UNAUTHORIZED);
    let form = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
    let r = token(&b, Some(b_auth.clone()), &form).await;
    assert_eq!(r.json()["error"], "invalid_grant", "{}", r.text);
    let r = send(
        &b,
        Method::POST,
        "/sso/revoke",
        &[("authorization", b_auth)],
        Some((
            "application/x-www-form-urlencoded",
            format!("token={}", urlencode(refresh)),
        )),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(info(a.clone()).await, StatusCode::OK);
    let r = token(&a, Some(a_auth), &form).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
}

/// The routine switch of the token signing key, and of an app's client secret: old and new work
/// side by side until the old one is taken away.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn signing_key_and_client_secret_roll(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let spec = mdm_signer::Kek::generate_spec("kek-1");
    let (api, client, secret) = provider(&pool, DEFAULT_TENANT_ID, &spec).await;
    let ana = json!({"username": "ana", "display_name": "Ana Tan", "email": "ana@example.com"});
    let u = admin(&api, Method::POST, "/api/v1/end-users", Some(ana)).await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.text);
    let path = format!(
        "/api/v1/end-users/{}/password",
        u.json()["id"].as_str().unwrap()
    );
    let body = json!({"password": PASSWORD, "must_change": false});
    let r = admin(&api, Method::POST, &path, Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // One sign-in; every later ID token comes from its session.
    let jar = Jar::default();
    let (_, challenge) = pkce();
    let r = browse(&api, &jar, &authorize_url(&client, &challenge, "")).await;
    let flow = flow_of(&r.location());
    let form = [
        ("flow", flow.as_str()),
        ("action", "password"),
        ("username", "ana"),
        ("password", PASSWORD),
    ];
    let r = post_form(&api, &jar, "/sso/signin", &form).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let exchange = |secret: String| {
        let (api, jar, client) = (&api, &jar, &client);
        async move {
            let (verifier, challenge) = pkce();
            let r = browse(api, jar, &authorize_url(client, &challenge, "")).await;
            let code = param(&r.location(), "code").unwrap();
            let form = [
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", RP),
                ("code_verifier", verifier.as_str()),
            ];
            token(api, Some(basic(client, &secret)), &form).await
        }
    };
    let id_token = |r: Resp| {
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let t = r.json()["id_token"].as_str().unwrap().to_string();
        let h = jsonwebtoken::decode_header(&t).unwrap();
        (t, h.kid.unwrap(), format!("{:?}", h.alg))
    };
    let key = |kid: String, what: &'static str| {
        let api = &api;
        async move {
            let uri = format!("/api/v1/sso/keys/{kid}/{what}");
            admin(api, Method::POST, &uri, None).await
        }
    };

    // The next key is published at once and signs nothing for 7 days.
    let (old_token, old, alg) = id_token(exchange(secret.clone()).await);
    let r = key(alg, "next").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let next = r.json()["kid"].as_str().unwrap().to_string();
    assert_eq!(
        key(next.clone(), "activate").await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(id_token(exchange(secret.clone()).await).1, old);
    let later = |sql: &'static str, kid: String| {
        let pool = &pool;
        async move {
            let r = sqlx::query(sql).bind(kid).execute(pool).await.unwrap();
            assert_eq!(r.rows_affected(), 1);
        }
    };
    later(
        "UPDATE secret_keys SET sign_from = now() - interval '1 minute' WHERE kid = $1",
        next.clone(),
    )
    .await;
    let r = key(next.clone(), "activate").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // It signs now, and apps can still check what the old key signed.
    let (new_token, kid, _) = id_token(exchange(secret.clone()).await);
    assert_eq!(kid, next);
    for t in [&old_token, &new_token] {
        verify_id_token(&api, t, &client).await;
    }
    // The old key goes only once its tokens have run out.
    assert_eq!(
        key(old.clone(), "retire").await.status,
        StatusCode::CONFLICT
    );
    later(
        "UPDATE secret_keys SET retired_at = now() - interval '25 hours' WHERE kid = $1",
        old.clone(),
    )
    .await;
    let r = key(old.clone(), "retire").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let jwks = send(&api, Method::GET, "/sso/jwks", &[], None).await.text;
    assert!(!jwks.contains(&old) && jwks.contains(&next), "{jwks}");
    verify_id_token(&api, &new_token, &client).await;

    // The client secret: two at a time, then the old one ends.
    let apps = admin(&api, Method::GET, "/api/v1/sso/apps", None)
        .await
        .json();
    let id = apps["items"][0]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{apps}"));
    let secrets = format!("/api/v1/sso/apps/{id}/secrets");
    let r = admin(&api, Method::POST, &secrets, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let second = r.json()["client_secret"].as_str().unwrap().to_string();
    let first = r.json()["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .min_by_key(|s| s["created_at"].as_str().unwrap().to_string())
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    for s in [&secret, &second] {
        id_token(exchange(s.clone()).await);
    }
    let third = admin(&api, Method::POST, &secrets, None).await;
    assert_eq!(third.status, StatusCode::CONFLICT, "{}", third.text);
    let r = admin(&api, Method::DELETE, &format!("{secrets}/{first}"), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = exchange(secret).await;
    assert_eq!(r.json()["error"], "invalid_client", "{}", r.text);
    id_token(exchange(second).await);
}
