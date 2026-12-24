// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Silent single sign-on on managed devices end to end (contract §41): the certificate address is
//! stamped by the server; an account signed in to the OS gets a session only when the server knows
//! whose it is; a device-user certificate for a key the device keeps; the certificate address over
//! real TLS gives a one-time ticket for one sign-in, only to the console's origin; the app's token
//! says what was proved (`amr`, `auth_time`); factors checked by the server, or only by the device
//! and then per app; `prompt=login` and `max_age`; what ends a session (tray, admin, OS sign-out,
//! unassigning, non-compliance, switching it off) ends browsers, tokens and certificates with it
//! and tells the apps.

use axum::{
    body::Body,
    extract::{Form, State},
    http::{header, HeaderMap, Method, Request, StatusCode},
    routing::post,
    Router,
};
use base64::Engine;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    DEFAULT_TENANT_ID,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const CONSOLE: &str = "http://localhost:8080";
const CERT_HOST: &str = "sso-device.localhost";
const CERT_URL: &str = "https://sso-device.localhost:8444";
const RP: &str = "http://localhost:9999/cb";
const PASSWORD: &str = "correct horse battery";

struct Lab {
    pool: PgPool,
    api_state: mdm_api::AppState,
    api: Router,
    device_state: mdm_device::AppState,
    device: Router,
    root_ca: Vec<u8>,
    port: u16,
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
        self.headers
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default()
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
    let (status, headers) = (resp.status(), resp.headers().clone());
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        headers,
        text: String::from_utf8_lossy(&b).into_owned(),
    }
}

async fn bearer(app: &Router, m: Method, uri: &str, tok: &str, body: Option<Value>) -> Resp {
    send(
        app,
        m,
        uri,
        &[("authorization", format!("Bearer {tok}"))],
        body.map(|b| ("application/json", b.to_string())),
    )
    .await
}

async fn admin(l: &Lab, m: Method, uri: &str, body: Option<Value>) -> Value {
    let r = bearer(&l.api, m, uri, ADMIN, body).await;
    assert!(r.status.is_success(), "{uri}: {} {}", r.status, r.text);
    r.json()
}

async fn set(l: &Lab, values: Value) {
    admin(
        l,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({ "values": values })),
    )
    .await;
    // The device API keeps settings for 10 seconds.
    l.device_state.settings.invalidate(DEFAULT_TENANT_ID);
}

async fn dev(l: &Lab, cred: &str, path: &str, body: Value) -> Resp {
    bearer(
        &l.device,
        Method::POST,
        &format!("/device/v1/{path}"),
        cred,
        Some(body),
    )
    .await
}

/// `POST /device/v1/sso/session`.
async fn session(l: &Lab, cred: &str, account: &str, os: &str, extra: Value) -> Value {
    let mut b = json!({"account": account, "os_session": os});
    for (k, v) in extra.as_object().into_iter().flatten() {
        b[k] = v.clone();
    }
    let r = dev(l, cred, "sso/session", b).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.json()
}

struct Cert {
    der: Vec<u8>,
    key: Vec<u8>,
    sha256: String,
}

async fn certificate(l: &Lab, cred: &str, account: &str, os: &str) -> Result<Cert, Box<Resp>> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let r = dev(
        l,
        cred,
        "sso/certificate",
        json!({"account": account, "os_session": os, "csr": csr, "key_protection": "tpm"}),
    )
    .await;
    if r.status != StatusCode::OK {
        return Err(Box::new(r));
    }
    let v = r.json();
    Ok(Cert {
        der: mdm_pki::pem_to_der(v["chain"][0].as_str().unwrap()).unwrap(),
        key: key.serialize_der(),
        sha256: v["sha256"].as_str().unwrap().to_string(),
    })
}

/// The browser's request to the certificate address, over TLS.
async fn ticket(l: &Lab, cert: Option<&Cert>, origin: &str, flow: &str) -> (String, Value) {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(l.root_ca.clone()))
        .unwrap();
    let b = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots);
    let cfg = match cert {
        Some(c) => b
            .with_client_auth_cert(
                vec![rustls::pki_types::CertificateDer::from(c.der.clone())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(c.key.clone().into()),
            )
            .unwrap(),
        None => b.with_no_client_auth(),
    };
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", l.port))
        .await
        .unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(CERT_HOST.try_into().unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(
        format!(
            "POST /v1/ticket HTTP/1.1\r\nHost: {CERT_HOST}\r\nOrigin: {origin}\r\n\
             Content-Type: text/plain\r\nContent-Length: {}\r\n\r\n{flow}",
            flow.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = String::new();
    // The server closes the connection itself.
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tls.read_to_string(&mut out),
    )
    .await
    .expect("connection closed");
    let (head, body) = out.split_once("\r\n\r\n").unwrap_or((&out, ""));
    (
        head.to_string(),
        serde_json::from_str(body).unwrap_or(Value::Null),
    )
}

/// A browser: keeps cookies.
#[derive(Default, Clone)]
struct Jar(Arc<Mutex<HashMap<String, String>>>);

impl Jar {
    fn header(&self) -> String {
        let m = self.0.lock().unwrap();
        let v: Vec<String> = m.iter().map(|(k, v)| format!("{k}={v}")).collect();
        v.join("; ")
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
}

async fn browse(l: &Lab, jar: &Jar, uri: &str) -> Resp {
    let r = send(&l.api, Method::GET, uri, &[("cookie", jar.header())], None).await;
    jar.take(&r.headers);
    r
}

async fn post_form(l: &Lab, jar: &Jar, uri: &str, form: &[(&str, &str)]) -> Resp {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let r = send(
        &l.api,
        Method::POST,
        uri,
        &[("cookie", jar.header())],
        Some(("application/x-www-form-urlencoded", body)),
    )
    .await;
    jar.take(&r.headers);
    r
}

struct App {
    client: String,
    secret: String,
}

async fn new_app(l: &Lab, name: &str, extra: Value) -> App {
    let mut b = json!({"name": name, "redirect_uris": [RP], "allow_everyone": true, "client_type": "confidential",
        "auth_method": "client_secret_basic",
        "scopes": ["openid", "profile", "offline_access"]});
    for (k, v) in extra.as_object().into_iter().flatten() {
        b[k] = v.clone();
    }
    let v = admin(l, Method::POST, "/api/v1/sso/apps", Some(b)).await;
    App {
        client: v["client_id"].as_str().unwrap().into(),
        secret: v["client_secret"].as_str().unwrap().into(),
    }
}

const VERIFIER: &str = "verifier-verifier-verifier-verifier-verifier-1";

fn authorize(app: &App, extra: &str) -> String {
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(<sha2::Sha256 as sha2::Digest>::digest(VERIFIER.as_bytes()));
    format!(
        "/sso/authorize?response_type=code&client_id={}&redirect_uri=http%3A%2F%2Flocalhost%3A9999%2Fcb&scope=openid%20profile%20offline_access&state=s&nonce=n&code_challenge={challenge}&code_challenge_method=S256{extra}",
        app.client
    )
}

/// Open the app in this browser; returns the sign-in's ID and its page.
async fn open(l: &Lab, jar: &Jar, app: &App, extra: &str) -> (String, String) {
    let r = browse(l, jar, &authorize(app, extra)).await;
    let loc = r.location();
    let flow = loc
        .split("flow=")
        .nth(1)
        .unwrap_or_else(|| panic!("no sign-in page: {} {loc} {}", r.status, r.text))
        .to_string();
    let page = browse(l, jar, &loc).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    (flow, page.text)
}

/// What the page's script does: a ticket from the certificate address, then the form.
async fn silently(l: &Lab, jar: &Jar, cert: &Cert, app: &App, extra: &str) -> Resp {
    let (flow, page) = open(l, jar, app, extra).await;
    assert!(page.contains("id=devsso"), "{page}");
    let (_, t) = ticket(l, Some(cert), CONSOLE, &flow).await;
    let t = t["ticket"].as_str().expect("a ticket").to_string();
    post_form(
        l,
        jar,
        "/sso/signin",
        &[("flow", &flow), ("action", "device"), ("ticket", &t)],
    )
    .await
}

fn code_of(r: &Resp) -> String {
    let loc = r.location();
    assert!(
        loc.starts_with(RP),
        "back at the app: {} {loc} {}",
        r.status,
        r.text
    );
    let u = url::Url::parse(&loc).unwrap();
    let c = u.query_pairs().find(|(k, _)| k == "code");
    c.unwrap_or_else(|| panic!("no code: {loc}")).1.into_owned()
}

async fn token(l: &Lab, app: &App, form: &[(&str, &str)]) -> Resp {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let basic =
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", app.client, app.secret));
    send(
        &l.api,
        Method::POST,
        "/sso/token",
        &[("authorization", format!("Basic {basic}"))],
        Some(("application/x-www-form-urlencoded", body)),
    )
    .await
}

/// The ID token's claims and the refresh token for a code.
async fn exchange(l: &Lab, app: &App, r: &Resp) -> (Value, String) {
    let code = code_of(r);
    let t = token(
        l,
        app,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", RP),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(t.status, StatusCode::OK, "{}", t.text);
    let t = t.json();
    let id = t["id_token"].as_str().unwrap().split('.').nth(1).unwrap();
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(id)
        .unwrap();
    (
        serde_json::from_slice(&claims).unwrap(),
        t["refresh_token"].as_str().unwrap().to_string(),
    )
}

fn amr(claims: &Value) -> Vec<String> {
    serde_json::from_value(claims["amr"].clone()).unwrap()
}

async fn refresh(l: &Lab, app: &App, rt: &str) -> Resp {
    token(
        l,
        app,
        &[("grant_type", "refresh_token"), ("refresh_token", rt)],
    )
    .await
}

#[derive(Clone, Default)]
struct Received(Arc<Mutex<Vec<String>>>);

async fn bcl(State(r): State<Received>, Form(f): Form<HashMap<String, String>>) -> StatusCode {
    r.0.lock().unwrap().push(f["logout_token"].clone());
    StatusCode::OK
}

async fn app_backend() -> (String, Received) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/bcl", listener.local_addr().unwrap());
    let rec = Received::default();
    let app = Router::new()
        .route("/bcl", post(bcl))
        .with_state(rec.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, rec)
}

async fn intermediate(api: &Router, role: &str, root: &[u8], root_key: &[u8]) {
    let r = bearer(
        api,
        Method::POST,
        "/api/v1/pki/intermediates",
        ADMIN,
        Some(json!({"role": role})),
    )
    .await;
    let ca = r.json();
    let csr = mdm_pki::pem_to_der(
        &ca["csr_pem"]
            .as_str()
            .unwrap()
            .replace("CERTIFICATE REQUEST", "CERTIFICATE"),
    )
    .unwrap();
    let signed = mdm_pki::sign_intermediate(root, root_key, &csr, 5).unwrap();
    let r = bearer(
        api,
        Method::POST,
        &format!(
            "/api/v1/pki/intermediates/{}/certificate",
            ca["id"].as_str().unwrap()
        ),
        ADMIN,
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&signed)})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
}

async fn lab(pool: PgPool) -> Lab {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api_state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone())
        .with_console_url(CONSOLE)
        .unwrap()
        .with_sso_device_url(CERT_URL)
        .unwrap();
    let api = mdm_api::router(api_state.clone());
    let device_state = mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
        .with_kek(kek)
        .with_signin_url(CONSOLE);
    let device = mdm_device::router(device_state.clone());
    let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
    let r = bearer(
        &api,
        Method::POST,
        "/api/v1/pki/roots",
        ADMIN,
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&root)})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    intermediate(&api, "device_identity", &root, &root_key).await;
    intermediate(&api, "server_tls", &root, &root_key).await;
    let addr = mdm_api::sso::device::listen(api_state.clone(), "127.0.0.1:0", None)
        .await
        .unwrap();
    let l = Lab {
        pool,
        api_state,
        api,
        device_state,
        device,
        root_ca: root,
        port: addr.port(),
    };
    // Signing keys.
    let trust = SigningKey::from_bytes(&[9; 32]);
    let pk = mdm_core::envelope::b64(trust.verifying_key().as_bytes());
    let v = admin(
        &l,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let v = admin(
            &l,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let draft = admin(&l, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &trust, &m).unwrap();
    admin(
        &l,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    for kid in kids {
        admin(
            &l,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
    }
    l
}

fn totp(secret_b32: &str, offset: i64) -> String {
    let s = mdm_core::otp::base32_decode(secret_b32).unwrap();
    let step = chrono::Utc::now().timestamp() / 30 + offset;
    mdm_core::otp::hotp(&s, step as u64, mdm_core::otp::DIGITS)
}

async fn audited(l: &Lab, action: &str) -> usize {
    mdm_db::audit::list(&l.pool, DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .iter()
        .filter(|e| e.action == action)
        .count()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn silent_sign_on_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = lab(pool).await;
    set(&l, json!({"sso.mode": "mydm"})).await;

    // --- the policy: the address is the server's, whatever the request says
    let g = admin(
        &l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "PCs"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let p = admin(
        &l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "SSO"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [
            {"type": "desktop.user_signin@1", "value": {"who": "assigned_only", "offer": "always"}},
            {"type": "desktop.device_sso@1", "value": {"url": "https://evil.example"}},
        ]})),
    )
    .await;
    let v = admin(
        &l,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/1"),
        None,
    )
    .await;
    assert!(
        v.to_string().contains(CERT_URL) && !v.to_string().contains("evil.example"),
        "{v}"
    );
    admin(
        &l,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
    )
    .await;

    // --- a person and their PC
    let u = admin(
        &l,
        Method::POST,
        "/api/v1/end-users",
        Some(json!({"username": "ana", "display_name": "Ana Tan"})),
    )
    .await;
    let ana = u["id"].as_str().unwrap().to_string();
    admin(
        &l,
        Method::POST,
        &format!("/api/v1/end-users/{ana}/password"),
        Some(json!({"password": PASSWORD, "must_change": false})),
    )
    .await;
    let tok = admin(
        &l,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "windows", "device_group_id": gid})),
    )
    .await;
    let e = send(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        &[],
        Some((
            "application/json",
            json!({"token": tok["token"], "platform": "windows", "serial": "S-1", "hostname": "pc1"})
                .to_string(),
        )),
    )
    .await
    .json();
    let cred = e["device_credential"].as_str().unwrap().to_string();
    let device_id = e["device_id"].as_str().unwrap().to_string();

    // Off until an Owner turns it on.
    let s = session(&l, &cred, "ana", "1", json!({})).await;
    assert_eq!(s["state"], "off");
    set(&l, json!({"sso.device_signin": true})).await;

    // Nobody's account: naming a person's account doesn't make it theirs.
    let s = session(&l, &cred, "ana", "1", json!({})).await;
    assert_eq!(s["state"], "not_linked", "{s}");
    let r = dev(
        &l,
        &cred,
        "user-signin",
        json!({"username": "ana", "password": PASSWORD}),
    )
    .await
    .json();
    assert_eq!(r["result"], "ok", "{r}");
    let account = r["account"]["name"]
        .as_str()
        .or(r["account_name"].as_str())
        .unwrap_or("ana")
        .to_string();

    // --- the OS sign-in starts the session, with what the server checked
    let s = session(
        &l,
        &cred,
        &account.to_uppercase(),
        "1",
        json!({"signed_in_secs_ago": 120}),
    )
    .await;
    assert_eq!(s["state"], "active", "{s}");
    assert_eq!(s["amr"], json!(["device", "pwd"]));
    assert_eq!(s["username"], "ana");
    assert_eq!(s["apps_url"], format!("{CONSOLE}/sso/account"));
    let sid = s["session_id"].clone();
    assert_eq!(
        session(&l, &cred, &account, "1", json!({})).await["session_id"],
        sid,
        "kept"
    );
    assert_eq!(
        session(&l, &cred, "administrator", "1", json!({})).await["state"],
        "not_linked"
    );

    // --- the certificate
    let r = certificate(&l, &cred, &account, "other")
        .await
        .err()
        .unwrap();
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    let cert = certificate(&l, &cred, &account, "1").await.ok().unwrap();
    // It signs nobody in to the device API.
    let mut req = Request::builder()
        .uri("/device/v1/sync")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(mdm_device::certs::PeerCertSha256(cert.sha256.clone()));
    assert_eq!(
        l.device.clone().oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // --- the certificate address
    let (bcl_url, received) = app_backend().await;
    let wiki = new_app(&l, "Wiki", json!({"backchannel_logout_uri": bcl_url})).await;
    let jar = Jar::default();
    let (flow, page) = open(&l, &jar, &wiki, "").await;
    assert!(page.contains("data-auto=\"true\""), "{page}");
    let r = browse(&l, &jar, &format!("/sso/signin?flow={flow}")).await;
    let csp = r.headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(
        csp.contains(&format!("connect-src 'self' {CERT_URL};")),
        "{csp}"
    );
    let (head, t) = ticket(&l, None, CONSOLE, &flow).await;
    assert!(
        head.is_empty() && t.is_null(),
        "refused without a certificate: {head}"
    );
    let (head, t) = ticket(&l, Some(&cert), "https://evil.example", &flow).await;
    assert!(
        !head.contains("200 OK") && t.is_null(),
        "another site gets nothing: {head}"
    );
    let (head, t) = ticket(&l, Some(&cert), CONSOLE, &flow).await;
    assert!(
        head.to_lowercase()
            .contains(&format!("access-control-allow-origin: {CONSOLE}")),
        "{head}"
    );
    let t = t["ticket"].as_str().unwrap().to_string();

    // The ticket works for that sign-in only, in that browser only, once.
    let other = Jar::default();
    let (flow2, _) = open(&l, &other, &wiki, "").await;
    let form = |f: &str| {
        vec![
            ("flow".to_string(), f.to_string()),
            ("action".into(), "device".into()),
            ("ticket".into(), t.clone()),
        ]
    };
    async fn go(l: &Lab, j: &Jar, f: Vec<(String, String)>) -> Resp {
        let f: Vec<(&str, &str)> = f.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        post_form(l, j, "/sso/signin", &f).await
    }
    let r = go(&l, &other, form(&flow2)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "another sign-in");
    assert!(!r.text.contains("id=devsso"), "no loop: {}", r.text);
    let r = go(&l, &other, form(&flow)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "another browser");
    let r = go(&l, &jar, form(&flow)).await;
    let (c, rt) = exchange(&l, &wiki, &r).await;
    assert_eq!(amr(&c), ["device", "pwd"]);
    let age = chrono::Utc::now().timestamp() - c["auth_time"].as_i64().unwrap();
    assert!(
        (115..180).contains(&age),
        "the OS sign-in's time, not now: {age}"
    );
    assert_eq!(c["preferred_username"], "ana");

    // --- a second factor only the device checked: each app decides
    let bank = new_app(&l, "Bank", json!({"require_second_factor": true})).await;
    let strict = new_app(
        &l,
        "Strict",
        json!({"require_second_factor": true, "accept_device_verified_mfa": false}),
    )
    .await;
    let j2 = Jar::default();
    let r = silently(&l, &j2, &cert, &bank, "").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "no factor: {}", r.text);
    assert!(r.text.contains("needs a second factor"), "{}", r.text);
    let s = session(
        &l,
        &cred,
        &account,
        "1",
        json!({"device_factor_secs_ago": 5}),
    )
    .await;
    assert_eq!(s["amr"], json!(["device", "pwd", "device_mfa"]));
    let r = silently(&l, &j2, &cert, &bank, "").await;
    let (c, _) = exchange(&l, &bank, &r).await;
    assert_eq!(amr(&c), ["device", "pwd", "mfa"]);
    assert_eq!(c["acr"], "urn:mydm:acr:mfa");
    // The same browser session, as an app that doesn't count it sees it.
    let (_, page) = {
        let r = browse(&l, &j2, &authorize(&strict, "")).await;
        let p = browse(&l, &j2, &r.location()).await;
        (p.status, p.text)
    };
    assert!(page.contains("needs a second factor"), "{page}");

    // --- a code the server checks itself
    let f = dev(
        &l,
        &cred,
        "factors",
        json!({"kind": "totp", "account": account}),
    )
    .await
    .json();
    let secret = f["secret"].as_str().unwrap().to_string();
    let r = dev(
        &l,
        &cred,
        &format!("factors/{}/confirm", f["id"].as_str().unwrap()),
        json!({"account": account, "code": totp(&secret, 0)}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let code = totp(&secret, 1);
    let proof = json!({"account": account, "code": code});
    let r = dev(&l, &cred, "sso/factor", proof.clone()).await;
    assert_eq!(r.json()["accepted"], true, "{}", r.text);
    let r = dev(&l, &cred, "sso/factor", proof).await;
    assert_eq!(r.json()["accepted"], false, "a code works once");
    let s = session(&l, &cred, &account, "1", json!({})).await;
    assert_eq!(s["amr"], json!(["device", "pwd", "otp", "mfa"]));
    let j3 = Jar::default();
    let r = silently(&l, &j3, &cert, &strict, "").await;
    let (c, _) = exchange(&l, &strict, &r).await;
    assert_eq!(amr(&c), ["device", "pwd", "otp", "mfa"]);
    assert!(chrono::Utc::now().timestamp() - c["auth_time"].as_i64().unwrap() < 60);

    // --- apps that want a new sign-in, and signing out in the browser
    let (_, page) = open(&l, &Jar::default(), &wiki, "&prompt=login").await;
    assert!(!page.contains("id=devsso"), "{page}");
    sqlx::query("UPDATE device_sso_sessions SET auth_time = now() - interval '2 hours'")
        .execute(&l.pool)
        .await
        .unwrap();
    let r = silently(&l, &Jar::default(), &cert, &wiki, "&max_age=3600").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.text.contains("more recent"), "{}", r.text);
    let acc = browse(&l, &j3, "/sso/account").await.text;
    assert!(
        acc.contains("pc1") && acc.contains("(this device)"),
        "{acc}"
    );
    assert!(
        acc.contains("Sign in again to add a passkey"),
        "an open desktop alone can't add a passkey"
    );
    let ft = acc
        .split("name=form value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    post_form(
        &l,
        &j3,
        "/sso/account",
        &[("form", &ft), ("action", "signout")],
    )
    .await;
    let (_, page) = open(&l, &j3, &wiki, "").await;
    assert!(
        page.contains("data-auto=\"false\""),
        "signed out here: it asks first"
    );
    assert_eq!(
        session(&l, &cred, &account, "1", json!({})).await["state"],
        "active"
    );

    // --- the app's refresh token lives as long as the device session, offline_access or not
    let r = refresh(&l, &wiki, &rt).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let rt = r.json()["refresh_token"].as_str().unwrap().to_string();

    // --- "Sign out of work apps" in the tray
    let r = dev(
        &l,
        &cred,
        "sso/session/end",
        json!({"account": account, "os_session": "1", "reason": "tray"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let r = refresh(&l, &wiki, &rt).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert!(
        browse(&l, &jar, &authorize(&wiki, "&prompt=none"))
            .await
            .location()
            .contains("login_required"),
        "the browser is signed out too"
    );
    mdm_api::sso::device::sweep(&l.api_state).await.unwrap();
    assert!(!received.0.lock().unwrap().is_empty(), "the app was told");
    let (flow, _) = open(&l, &Jar::default(), &wiki, "").await;
    // A browser that remembers the revoked certificate: told once, then refused in the handshake,
    // which makes it choose again.
    assert_eq!(
        ticket(&l, Some(&cert), CONSOLE, &flow).await.1,
        json!({"again": true})
    );
    let (head, none) = ticket(&l, Some(&cert), CONSOLE, &flow).await;
    assert!(head.is_empty() && none.is_null(), "{head}");
    let s = session(&l, &cred, &account, "1", json!({})).await;
    assert_eq!(s["state"], "signed_out");
    assert_eq!(s["certificates"], json!([]));
    let s = session(&l, &cred, &account, "1", json!({"again": true})).await;
    assert_eq!(s["state"], "active");
    assert_eq!(
        s["amr"],
        json!(["device", "pwd", "otp", "mfa"]),
        "the same OS session"
    );
    let cert = certificate(&l, &cred, &account, "1").await.ok().unwrap();
    let r = silently(&l, &Jar::default(), &cert, &wiki, "").await;
    code_of(&r);

    // --- renewal keeps the one before (running browsers still use it), nothing older
    let second = certificate(&l, &cred, &account, "1").await.ok().unwrap();
    let third = certificate(&l, &cred, &account, "1").await.ok().unwrap();
    let s = session(&l, &cred, &account, "1", json!({})).await;
    assert_eq!(s["certificates"], json!([third.sha256, second.sha256]));
    let cert = third;

    // --- an admin ends it: not again in this OS session
    let list = admin(&l, Method::GET, "/api/v1/sso/sessions", None).await;
    let d = list["device_sessions"][0].clone();
    assert_eq!(d["hostname"], "pc1");
    assert_eq!(d["key_protection"], "tpm");
    admin(
        &l,
        Method::DELETE,
        &format!("/api/v1/sso/sessions/{}", d["id"].as_str().unwrap()),
        None,
    )
    .await;
    let s = session(&l, &cred, &account, "1", json!({"again": true})).await;
    assert_eq!(s["state"], "ended");
    // The next OS sign-in starts a new one, with only what it proves itself.
    let s = session(&l, &cred, &account, "2", json!({})).await;
    assert_eq!(s["state"], "active");
    assert_eq!(s["amr"], json!(["device"]));
    // A late message about the old one changes nothing.
    dev(
        &l,
        &cred,
        "sso/session/end",
        json!({"account": account, "os_session": "1", "reason": "os_signout", "revoke_certificates": true}),
    )
    .await;
    let s = session(&l, &cred, &account, "2", json!({})).await;
    assert_eq!(s["state"], "active");
    let jar = Jar::default();
    let (flow, _) = open(&l, &jar, &wiki, "").await;
    assert!(ticket(&l, Some(&cert), CONSOLE, &flow).await.1["ticket"].is_string());

    // --- a device that isn't compliant, at once
    sqlx::query("UPDATE devices SET compliance = 'non_compliant' WHERE id = $1::uuid")
        .bind(&device_id)
        .execute(&l.pool)
        .await
        .unwrap();
    assert_eq!(ticket(&l, Some(&cert), CONSOLE, &flow).await.1, json!({}));
    let s = session(&l, &cred, &account, "2", json!({})).await;
    assert_eq!(s["state"], "not_allowed", "{s}");
    mdm_api::sso::device::sweep(&l.api_state).await.unwrap();
    sqlx::query("UPDATE devices SET compliance = 'compliant' WHERE id = $1::uuid")
        .bind(&device_id)
        .execute(&l.pool)
        .await
        .unwrap();
    let s = session(&l, &cred, &account, "2", json!({})).await;
    assert_eq!(s["state"], "active", "comes back by itself");
    assert_eq!(s["certificates"], json!([]), "the certificate doesn't");
    let cert = certificate(&l, &cred, &account, "2").await.ok().unwrap();

    // --- somebody who has a factor but didn't use it at this OS sign-in is asked for it
    let r = silently(&l, &Jar::default(), &cert, &wiki, "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.contains("<h1>Second factor</h1>"), "{}", r.text);
    let s = session(
        &l,
        &cred,
        &account,
        "2",
        json!({"device_factor_secs_ago": 5}),
    )
    .await;
    assert_eq!(s["amr"], json!(["device", "device_mfa"]));

    // --- the device is taken away from the person
    let r = silently(&l, &jar, &cert, &wiki, "").await;
    let (_, rt) = exchange(&l, &wiki, &r).await;
    admin(
        &l,
        Method::PATCH,
        &format!("/api/v1/devices/{device_id}"),
        Some(json!({"primary_user_id": null})),
    )
    .await;
    let (flow, _) = open(&l, &Jar::default(), &wiki, "").await;
    assert_eq!(ticket(&l, Some(&cert), CONSOLE, &flow).await.1, json!({}));
    assert_eq!(
        refresh(&l, &wiki, &rt).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        session(&l, &cred, &account, "2", json!({})).await["state"],
        "not_linked"
    );
    admin(
        &l,
        Method::PATCH,
        &format!("/api/v1/devices/{device_id}"),
        Some(json!({"primary_user_id": ana})),
    )
    .await;
    assert_eq!(
        session(&l, &cred, &account, "2", json!({})).await["state"],
        "active"
    );

    // --- switching it off leaves nothing
    set(&l, json!({"sso.device_signin": false})).await;
    mdm_api::sso::device::switched_off(&l.api_state)
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM device_sso_sessions WHERE ended_at IS NULL)
              + (SELECT count(*) FROM device_sso_certificates WHERE revoked_at IS NULL)",
    )
    .fetch_one(&l.pool)
    .await
    .unwrap();
    assert_eq!(left, 0);

    for a in [
        "sso.device_session_started",
        "sso.device_session_ended",
        "sso.device_certificate_issued",
        "sso.device_certificate_revoked",
        "sso.device_signin_off",
    ] {
        assert!(audited(&l, a).await > 0, "{a} is audited");
    }
    // No code or ticket in the log.
    let log = serde_json::to_string(
        &mdm_db::audit::list(&l.pool, DEFAULT_TENANT_ID)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!log.contains(&format!("\"{code}\"")) && !log.contains(&t));
}
