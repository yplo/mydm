// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! SAML 2.0 sign-in against a real Keycloak (docs/design/identity-sso-and-sign-in-security.md,
//! "SAML 2.0", tests). Ignored by default: `server/deploy/lab-saml-keycloak.sh` starts Keycloak in
//! a container and runs it with `MDM_TEST_KEYCLOAK` (its address) and
//! `MDM_TEST_KEYCLOAK_ADMIN_PASSWORD` set. The test makes a realm, a person with a role and a SAML
//! client that requires signed requests (MyDM's certificate imported), configures MyDM from
//! Keycloak's metadata address, then signs in as a browser would: MyDM's redirect, Keycloak's
//! login form, Keycloak's signed answer posted to the ACS. Step-up (ForceAuthn) is checked too.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::collections::BTreeMap;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const SP: &str = "https://mdm.lan/api/v1/saml/metadata";
const ACS: &str = "https://mdm.lan/api/v1/saml/acs";
const REALM: &str = "mydm";
const PERSON: &str = "alice";
const PERSON_PASSWORD: &str = "lab-only-Alice-2026";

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

/// A browser without JavaScript: cookies by name, no automatic redirects.
struct Browser {
    http: reqwest::Client,
    cookies: BTreeMap<String, String>,
}

impl Browser {
    fn new() -> Self {
        Browser {
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            cookies: BTreeMap::new(),
        }
    }

    fn keep(&mut self, resp: &reqwest::Response) {
        for v in resp.headers().get_all(reqwest::header::SET_COOKIE) {
            let v = v.to_str().unwrap_or("");
            if let Some((name, rest)) = v.split_once('=') {
                let value = rest.split(';').next().unwrap_or("");
                self.cookies.insert(name.trim().into(), value.into());
            }
        }
    }

    fn cookie(&self) -> String {
        self.cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// GET, following redirects inside the identity provider; returns the final page.
    async fn get(&mut self, url: &str) -> String {
        let mut url = url::Url::parse(url).unwrap();
        for _ in 0..8 {
            let resp = self
                .http
                .get(url.clone())
                .header(reqwest::header::COOKIE, self.cookie())
                .send()
                .await
                .unwrap();
            self.keep(&resp);
            if resp.status().is_redirection() {
                let loc = resp.headers()[reqwest::header::LOCATION].to_str().unwrap();
                url = url.join(loc).unwrap();
                continue;
            }
            assert!(resp.status().is_success(), "{url}: {}", resp.status());
            return resp.text().await.unwrap();
        }
        panic!("too many redirects");
    }

    async fn post_form(&mut self, url: &str, form: &[(&str, &str)]) -> String {
        let resp = self
            .http
            .post(url)
            .header(reqwest::header::COOKIE, self.cookie())
            .form(form)
            .send()
            .await
            .unwrap();
        self.keep(&resp);
        let s = resp.status();
        let body = resp.text().await.unwrap();
        assert!(s.is_success(), "{url}: {s}: {body}");
        body
    }
}

fn unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#x3d;", "=")
        .replace("&#61;", "=")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

/// The value of attribute `attr` in the first tag after `marker`.
fn attr_after(page: &str, marker: &str, attr: &str) -> Option<String> {
    let at = page.find(marker)?;
    let tag_start = page[..at].rfind('<')?;
    let tag_end = at + page[at..].find('>')?;
    let tag = &page[tag_start..tag_end];
    let key = format!("{attr}=\"");
    let v = &tag[tag.find(&key)? + key.len()..];
    Some(unescape(&v[..v.find('"')?]))
}

/// Sign in at Keycloak's form (when it asks) and return the ACS form's SAMLResponse and RelayState.
async fn through_keycloak(browser: &mut Browser, redirect: &str) -> (String, String) {
    let mut page = browser.get(redirect).await;
    if page.contains("kc-form-login") {
        let action = attr_after(&page, "id=\"kc-form-login\"", "action").expect("login form");
        page = browser
            .post_form(
                &action,
                &[
                    ("username", PERSON),
                    ("password", PERSON_PASSWORD),
                    ("credentialId", ""),
                ],
            )
            .await;
    }
    let action = attr_after(&page, "method=\"post\"", "action")
        .or_else(|| attr_after(&page, "METHOD=\"POST\"", "ACTION"))
        .unwrap_or_default();
    assert_eq!(action, ACS, "Keycloak's answer page: {page}");
    let response = attr_after(&page, "name=\"SAMLResponse\"", "value").expect("SAMLResponse");
    let relay = attr_after(&page, "name=\"RelayState\"", "value").expect("RelayState");
    (response, relay)
}

async fn post_acs(app: &Router, response: &str, relay: &str) -> (StatusCode, Option<String>) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", response)
        .append_pair("RelayState", relay)
        .finish();
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/saml/acs")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_string());
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        s == StatusCode::SEE_OTHER || s == StatusCode::OK,
        "ACS refused: {s} {}",
        String::from_utf8_lossy(&b)
    );
    (s, loc)
}

/// Keycloak's admin REST API with a token for the bootstrap admin.
struct KeycloakAdmin {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl KeycloakAdmin {
    async fn new(base: &str, password: &str) -> Self {
        let http = reqwest::Client::new();
        let v: Value = http
            .post(format!(
                "{base}/realms/master/protocol/openid-connect/token"
            ))
            .form(&[
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", "admin"),
                ("password", password),
            ])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let token = v["access_token"].as_str().expect("admin token").to_string();
        KeycloakAdmin {
            http,
            base: base.into(),
            token,
        }
    }

    async fn send(&self, m: reqwest::Method, path: &str, body: Option<Value>) -> Value {
        let deleting = m == reqwest::Method::DELETE;
        let mut r = self
            .http
            .request(m, format!("{}/admin{path}", self.base))
            .bearer_auth(&self.token);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let resp = r.send().await.unwrap();
        let s = resp.status();
        let text = resp.text().await.unwrap();
        assert!(
            s.is_success() || s.as_u16() == 409 || (deleting && s.as_u16() == 404),
            "{path}: {s}: {text}"
        );
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
#[ignore = "needs Keycloak: server/deploy/lab-saml-keycloak.sh"]
async fn keycloak_saml_sign_in(opts: PgPoolOptions, connect: PgConnectOptions) {
    let base = std::env::var("MDM_TEST_KEYCLOAK").expect("MDM_TEST_KEYCLOAK");
    let password = std::env::var("MDM_TEST_KEYCLOAK_ADMIN_PASSWORD")
        .expect("MDM_TEST_KEYCLOAK_ADMIN_PASSWORD");
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );

    // Keycloak: realm, role, person.
    let kc = KeycloakAdmin::new(&base, &password).await;
    use reqwest::Method as M;
    kc.send(M::DELETE, &format!("/realms/{REALM}"), None).await;
    kc.send(
        M::POST,
        "/realms",
        Some(json!({"realm": REALM, "enabled": true})),
    )
    .await;
    kc.send(
        M::POST,
        &format!("/realms/{REALM}/roles"),
        Some(json!({"name": "mdm-admins"})),
    )
    .await;
    kc.send(
        M::POST,
        &format!("/realms/{REALM}/users"),
        Some(json!({
            "username": PERSON, "enabled": true, "email": "alice@example.org",
            "emailVerified": true, "firstName": "Alice", "lastName": "Example",
            "credentials": [{"type": "password", "value": PERSON_PASSWORD, "temporary": false}]
        })),
    )
    .await;
    let users = kc
        .send(
            M::GET,
            &format!("/realms/{REALM}/users?username={PERSON}&exact=true"),
            None,
        )
        .await;
    let user_id = users[0]["id"].as_str().unwrap().to_string();
    let role = kc
        .send(M::GET, &format!("/realms/{REALM}/roles/mdm-admins"), None)
        .await;
    kc.send(
        M::POST,
        &format!("/realms/{REALM}/users/{user_id}/role-mappings/realm"),
        Some(json!([role])),
    )
    .await;

    // MyDM from Keycloak's metadata address.
    let metadata = format!("{base}/realms/{REALM}/protocol/saml/descriptor");
    let (s, v, _) = call(
        &app,
        Method::PUT,
        "/api/v1/saml",
        Some(ADMIN),
        Some(json!({
            "metadata_url": metadata, "sp_entity_id": SP, "acs_url": ACS,
            "groups_attribute": "groups", "roles_attribute": "roles",
            "email_attribute": "email",
            "role_mappings": [{"group": "mdm-admins", "role": "admin"}]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["provider"]["issuer"],
        format!("{base}/realms/{REALM}"),
        "{v}"
    );
    let (_, v, _) = call(&app, Method::GET, "/api/v1/saml", Some(ADMIN), None).await;
    let pem = v["sp_keys"][0]["certificate_pem"].as_str().unwrap();
    let cert_b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();

    // Keycloak's client for MyDM: signed requests required (MyDM's certificate), signed
    // documents and assertions, no encryption, NameID = username, roles as an attribute.
    kc.send(
        M::POST,
        &format!("/realms/{REALM}/clients"),
        Some(json!({
            "clientId": SP, "protocol": "saml", "enabled": true,
            "redirectUris": [ACS], "frontchannelLogout": false,
            "attributes": {
                "saml.client.signature": "true",
                "saml.signing.certificate": cert_b64,
                "saml.server.signature": "true",
                "saml.assertion.signature": "true",
                "saml.signature.algorithm": "RSA_SHA256",
                "saml_signature_canonicalization_method": "http://www.w3.org/2001/10/xml-exc-c14n#",
                "saml.encrypt": "false",
                "saml.authnstatement": "true",
                "saml_name_id_format": "username",
                "saml_force_name_id_format": "true",
                "saml_assertion_consumer_url_post": ACS
            },
            "protocolMappers": [
                {"name": "roles", "protocol": "saml", "protocolMapper": "saml-role-list-mapper",
                 "config": {"attribute.name": "roles", "attribute.nameformat": "Basic", "single": "true"}},
                {"name": "email", "protocol": "saml", "protocolMapper": "saml-user-property-mapper",
                 "config": {"user.attribute": "email", "attribute.name": "email", "attribute.nameformat": "Basic"}}
            ]
        })),
    )
    .await;

    // Sign in as a browser would.
    let mut browser = Browser::new();
    let (s, _, loc) = call(&app, Method::GET, "/api/v1/auth/saml/login", None, None).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let (response, relay) = through_keycloak(&mut browser, &loc.unwrap()).await;
    let (s, loc) = post_acs(&app, &response, &relay).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let token = loc
        .unwrap()
        .strip_prefix("/#/auth/")
        .expect("session token")
        .to_string();
    let (s, me, _) = call(&app, Method::GET, "/api/v1/me", Some(&token), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["role"], "admin", "{me}");
    // The same answer again is a replay.
    let (s2, _, loc2) = call(&app, Method::GET, "/api/v1/auth/saml/login", None, None).await;
    assert_eq!(s2, StatusCode::SEE_OTHER);
    let relay2 = url::Url::parse(&loc2.unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "RelayState")
        .unwrap()
        .1
        .into_owned();
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", &response)
        .append_pair("RelayState", &relay2)
        .finish();
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/saml/acs")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(r).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Step-up: ForceAuthn makes Keycloak ask for the password again.
    let (s, v, _) = call(&app, Method::POST, "/api/v1/me/step-up", Some(&token), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let url = v["oidc_url"].as_str().unwrap().to_string();
    let page = browser.get(&url).await;
    assert!(page.contains("kc-form-login"), "ForceAuthn ignored: {page}");
    let (response, relay) = {
        let action = attr_after(&page, "id=\"kc-form-login\"", "action").unwrap();
        let page = browser
            .post_form(
                &action,
                &[
                    ("username", PERSON),
                    ("password", PERSON_PASSWORD),
                    ("credentialId", ""),
                ],
            )
            .await;
        (
            attr_after(&page, "name=\"SAMLResponse\"", "value").unwrap(),
            attr_after(&page, "name=\"RelayState\"", "value").unwrap(),
        )
    };
    let (s, _) = post_acs(&app, &response, &relay).await;
    assert!(s.is_redirection() || s.is_success());
    let sid: uuid::Uuid = sqlx::query_scalar(
        "SELECT id FROM admin_sessions WHERE revoked_at IS NULL ORDER BY created_at LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(mdm_db::oidc::take_step_up(&pool, sid, 5).await.unwrap());

    kc.send(M::DELETE, &format!("/realms/{REALM}"), None).await;
}
