// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! SAML 2.0 console sign-in against the test identity provider of `mdm-saml`
//! (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"): configuration from metadata
//! XML and from a metadata address, the signed AuthnRequest, the ACS with role mapping, refusals
//! (tampering, unmapped groups, an answer to another request, a reused login), step-up with
//! ForceAuthn and AuthnInstant, MyDM's signing key rotation, the metadata refresh with a new
//! identity provider certificate, the replay cache and RLS on it, and encrypted assertions
//! (accepted, offered in the metadata, required, and across a key change).

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    routing::get,
    Router,
};
use base64::Engine;
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use mdm_saml::test_idp::{Encryption, Issue, TestIdp};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::io::Read;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const SP: &str = "https://mdm.lan/api/v1/saml/metadata";
const ACS: &str = "https://mdm.lan/api/v1/saml/acs";
const IDP_ENTITY: &str = "https://idp.lan/realms/mydm";
const IDP_SSO: &str = "https://idp.lan/sso";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, Option<String>, String) {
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
    let text = String::from_utf8_lossy(&b).into_owned();
    (
        s,
        serde_json::from_slice(&b).unwrap_or(Value::Null),
        loc,
        text,
    )
}

fn query(url: &str) -> std::collections::HashMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

/// The AuthnRequest inside a redirect, inflated.
fn authn_request(url: &str) -> String {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&query(url)["SAMLRequest"])
        .unwrap();
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(&raw[..])
        .read_to_string(&mut xml)
        .unwrap();
    xml
}

fn request_id(url: &str) -> String {
    let xml = authn_request(url);
    let el = mdm_saml::xml::parse(xml.as_bytes()).unwrap();
    el.attr("ID").unwrap().to_string()
}

/// Post an answer to the ACS as the browser would; returns status, location and body.
async fn post_acs(
    app: &Router,
    response_b64: &str,
    relay: &str,
) -> (StatusCode, Option<String>, String) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", response_b64)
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
    (s, loc, String::from_utf8_lossy(&b).into_owned())
}

fn issue(rid: &str) -> Issue {
    Issue {
        request_id: rid.into(),
        acs_url: ACS.into(),
        audience: SP.into(),
        ..Default::default()
    }
}

/// Start a login and answer it with `make` (given the request ID).
async fn sign_in(
    app: &Router,
    idp: &TestIdp,
    make: impl FnOnce(&str) -> Issue,
) -> (StatusCode, Option<String>, String) {
    let (s, _, loc, _) = call(app, Method::GET, "/api/v1/auth/saml/login", None, None).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let loc = loc.unwrap();
    assert!(loc.starts_with(&format!("{IDP_SSO}?")), "{loc}");
    let rid = request_id(&loc);
    let relay = query(&loc)["RelayState"].clone();
    post_acs(app, &idp.post(&make(&rid)), &relay).await
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn saml_sign_in(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let idp = TestIdp::new(IDP_ENTITY, IDP_SSO);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );

    let (_, v, _, _) = call(&app, Method::GET, "/api/v1/auth/oidc", None, None).await;
    assert_eq!(v["saml"], false);
    // MyDM's metadata exists only once SAML is configured.
    let (s, _, _, _) = call(&app, Method::GET, "/api/v1/saml/metadata", None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Configure from pasted metadata; bad metadata and bad mappings are refused.
    let cfg = |xml: String| {
        json!({"metadata_xml": xml, "sp_entity_id": SP, "acs_url": ACS,
            "role_mappings": [{"group": "mdm-admins", "role": "admin"}]})
    };
    let (s, _, _, _) = call(
        &app,
        Method::PUT,
        "/api/v1/saml",
        Some(ADMIN),
        Some(cfg("<x/>".into())),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v, _, _) = call(
        &app,
        Method::PUT,
        "/api/v1/saml",
        Some(ADMIN),
        Some(cfg(idp.metadata())),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["provider"]["issuer"], IDP_ENTITY);
    let (_, v, _, _) = call(&app, Method::GET, "/api/v1/saml", Some(ADMIN), None).await;
    let keys = v["sp_keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["status"], "active");
    assert_eq!(keys[0]["kid"], "saml-sp-1");
    let (_, v, _, _) = call(&app, Method::GET, "/api/v1/auth/oidc", None, None).await;
    assert_eq!(
        (v["oidc"].clone(), v["saml"].clone(), v["kind"].clone()),
        (json!(true), json!(true), json!("saml"))
    );

    // MyDM's metadata (public) names the ACS and the active certificate; the AuthnRequest is
    // signed with that key.
    let (s, _, _, md) = call(&app, Method::GET, "/api/v1/saml/metadata", None, None).await;
    assert_eq!(s, StatusCode::OK);
    let sp_certs = sp_certificates(&md);
    assert_eq!(sp_certs.len(), 1);
    let (_, _, loc, _) = call(&app, Method::GET, "/api/v1/auth/saml/login", None, None).await;
    let loc = loc.unwrap();
    assert!(check_redirect_signature(&loc, &sp_certs[0]));
    let req = authn_request(&loc);
    assert!(
        req.contains(ACS) && req.contains(SP) && !req.contains("ForceAuthn"),
        "{req}"
    );

    // A good answer makes a session with the mapped role.
    let (s, loc, body) = sign_in(&app, &idp, issue).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{body}");
    let token = loc
        .unwrap()
        .strip_prefix("/#/auth/")
        .expect("session token")
        .to_string();
    let (s, me, _, _) = call(&app, Method::GET, "/api/v1/me", Some(&token), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["role"], "admin", "{me}");

    // The same login can't be used twice, and an answer to another request is refused.
    let (_, _, loc2, _) = call(&app, Method::GET, "/api/v1/auth/saml/login", None, None).await;
    let loc2 = loc2.unwrap();
    let relay2 = query(&loc2)["RelayState"].clone();
    let (s, _, _) = post_acs(&app, &idp.post(&issue("_another-request")), &relay2).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = post_acs(&app, &idp.post(&issue(&request_id(&loc2))), &relay2).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "login row taken already");
    let (s, _, _) = post_acs(&app, &idp.post(&issue("_x")), "no-such-state").await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Another identity provider's key is refused (tampering: mdm-saml's own tests).
    let other = TestIdp::new(IDP_ENTITY, IDP_SSO);
    let (s, _, page) = sign_in(&app, &other, issue).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(page.contains("/#/signin?error="), "{page}");

    // No mapped group: refused and audited.
    let (s, _, _) = sign_in(&app, &idp, |rid| Issue {
        attributes: vec![("groups".into(), vec!["staff".into()])],
        ..issue(rid)
    })
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Step-up: ForceAuthn, and an old sign-in at the identity provider doesn't count.
    let sid: uuid::Uuid = sqlx::query_scalar(
        "SELECT id FROM admin_sessions WHERE revoked_at IS NULL ORDER BY created_at LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let step_up = |age_secs: i64| {
        let (app, token) = (app.clone(), token.clone());
        let idp = &idp;
        async move {
            let (s, v, _, _) =
                call(&app, Method::POST, "/api/v1/me/step-up", Some(&token), None).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            let url = v["oidc_url"].as_str().unwrap().to_string();
            assert!(authn_request(&url).contains("ForceAuthn=\"true\""));
            let rid = request_id(&url);
            let relay = query(&url)["RelayState"].clone();
            let i = Issue {
                authn_instant: Some(chrono::Utc::now() - chrono::Duration::seconds(age_secs)),
                ..issue(&rid)
            };
            post_acs(&app, &idp.post(&i), &relay).await.0
        }
    };
    assert_eq!(step_up(3600).await, StatusCode::FORBIDDEN);
    assert!(!mdm_db::oidc::take_step_up(&pool, sid, 5).await.unwrap());
    assert_eq!(step_up(0).await, StatusCode::OK);
    assert!(mdm_db::oidc::take_step_up(&pool, sid, 5).await.unwrap());

    let (_, a, _, _) = call(
        &app,
        Method::GET,
        "/api/v1/audit?limit=100",
        Some(ADMIN),
        None,
    )
    .await;
    let text = a.to_string();
    for action in [
        "saml.configure",
        "saml.sp_key.created",
        "\"admin.sign_in\"",
        "admin.sign_in_denied",
        "saml.response_refused",
        "\"admin.step_up\"",
    ] {
        assert!(text.contains(action), "{action} missing");
    }
    assert!(!text.contains("SAMLResponse") && !text.contains("SignatureValue"));

    // MyDM's key rotation: next (published), activate (signs), retire the old one.
    let (s, v, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/saml/sp-keys/next",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["kid"], "saml-sp-2");
    let (s, _, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/saml/sp-keys/next",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, _, _, md) = call(&app, Method::GET, "/api/v1/saml/metadata", None, None).await;
    let both = sp_certificates(&md);
    assert_eq!(both.len(), 2);
    let (s, _, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/saml/sp-keys/saml-sp-1/retire",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "the active key can't be retired");
    let (s, _, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/saml/sp-keys/saml-sp-2/activate",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, _, loc, _) = call(&app, Method::GET, "/api/v1/auth/saml/login", None, None).await;
    let loc = loc.unwrap();
    assert!(check_redirect_signature(&loc, &both[1]) && !check_redirect_signature(&loc, &both[0]));
    let (s, v, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/saml/sp-keys/saml-sp-1/retire",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, _, _, md) = call(&app, Method::GET, "/api/v1/saml/metadata", None, None).await;
    assert_eq!(sp_certificates(&md), vec![both[1].clone()]);
    let wrapped: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT wrapped_key FROM secret_keys WHERE kid = 'saml-sp-1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(wrapped.is_none(), "a retired key's private half is gone");

    // The replay cache refuses an assertion ID seen before (also when the request matches).
    let exp = chrono::Utc::now() + chrono::Duration::minutes(5);
    assert!(
        mdm_db::saml::remember_assertion(&pool, DEFAULT_TENANT_ID, IDP_ENTITY, "_a1", exp)
            .await
            .unwrap()
    );
    assert!(
        !mdm_db::saml::remember_assertion(&pool, DEFAULT_TENANT_ID, IDP_ENTITY, "_a1", exp)
            .await
            .unwrap()
    );

    // Switching back to OIDC replaces SAML: the OIDC configuration takes over the row.
    let (s, _, _, _) = call(
        &app,
        Method::PUT,
        "/api/v1/oidc",
        Some(ADMIN),
        Some(json!({"issuer": "https://login.example", "client_id": "c", "redirect_uri": "https://mdm.lan/cb",
            "role_mappings": []})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, v, _, _) = call(&app, Method::GET, "/api/v1/auth/oidc", None, None).await;
    assert_eq!(v["saml"], false);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn metadata_address_and_daily_refresh(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let first = TestIdp::new(IDP_ENTITY, IDP_SSO);
    let second = TestIdp::new(IDP_ENTITY, IDP_SSO);
    // The identity provider's metadata address; it starts publishing the second certificate
    // beside the first, then the second only.
    let served = Arc::new(Mutex::new(first.metadata()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let md_url = format!(
        "http://127.0.0.1:{}/metadata",
        listener.local_addr().unwrap().port()
    );
    let s2 = served.clone();
    let md_app = Router::new().route(
        "/metadata",
        get(move || {
            let s = s2.clone();
            async move { s.lock().unwrap().clone() }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, md_app).await.unwrap() });

    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    let (s, v, _, _) = call(
        &app,
        Method::PUT,
        "/api/v1/saml",
        Some(ADMIN),
        Some(
            json!({"metadata_url": md_url, "sp_entity_id": SP, "acs_url": ACS,
            "role_mappings": [{"group": "mdm-admins", "role": "helpdesk"}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, _) = sign_in(&app, &second, issue).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "not trusted yet");

    // Both certificates published: both verify after a refresh.
    let both = first.metadata().replace(
        "<md:SingleSignOnService",
        &format!(
            "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService",
            second.cert_b64()
        ),
    );
    *served.lock().unwrap() = both;
    let (s, v, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/saml/refresh",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["certificates_changed"], true);
    assert_eq!(sign_in(&app, &first, issue).await.0, StatusCode::SEE_OTHER);
    assert_eq!(sign_in(&app, &second, issue).await.0, StatusCode::SEE_OTHER);

    // The old certificate dropped: only the second verifies. A failed fetch keeps the values.
    *served.lock().unwrap() = second.metadata();
    call(
        &app,
        Method::POST,
        "/api/v1/saml/refresh",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(sign_in(&app, &first, issue).await.0, StatusCode::FORBIDDEN);
    *served.lock().unwrap() = "<not metadata".into();
    let (s, _, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/saml/refresh",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, v, _, _) = call(&app, Method::GET, "/api/v1/saml", Some(ADMIN), None).await;
    assert!(v["provider"]["saml_metadata_error"].is_string());
    assert_eq!(sign_in(&app, &second, issue).await.0, StatusCode::SEE_OTHER);
    assert!(
        mdm_db::saml::due_refresh(&pool).await.unwrap().is_empty(),
        "fetched today"
    );
}

/// The certificates (base64 DER) in MyDM's SP metadata.
fn sp_certificates(md: &str) -> Vec<String> {
    let root = mdm_saml::xml::parse(md.as_bytes()).unwrap();
    root.descendants()
        .into_iter()
        .filter(|e| e.local == "X509Certificate")
        .map(|e| e.text())
        .collect()
}

/// Whether the redirect's signature verifies with this certificate (HTTP-Redirect binding).
fn check_redirect_signature(url: &str, cert_b64: &str) -> bool {
    let cert = mdm_saml::Certificate::from_base64(cert_b64).unwrap();
    let q = url.split_once('?').unwrap().1;
    let signed = &q[..q.find("&Signature=").unwrap()];
    let sig = base64::engine::general_purpose::STANDARD
        .decode(&query(url)["Signature"])
        .unwrap();
    let mdm_saml::dsig::PublicKey::Rsa(pk) = cert.key else {
        return false;
    };
    pk.verify(
        rsa::Pkcs1v15Sign::new::<sha2::Sha256>(),
        &<sha2::Sha256 as sha2::Digest>::digest(signed.as_bytes()),
        &sig,
    )
    .is_ok()
}

/// Identity provider groups can be mapped to a custom role, and only to one that exists
/// (docs/design/role-based-access-control-for-admins.md, "Build spec: custom roles").
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn custom_role_mapping(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let idp = TestIdp::new(IDP_ENTITY, IDP_SSO);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    let cfg = json!({"metadata_xml": idp.metadata(), "sp_entity_id": SP, "acs_url": ACS,
        "role_mappings": [{"group": "mdm-admins", "role": "custom:field-techs"}]});
    let put = |b: Value| call(&app, Method::PUT, "/api/v1/saml", Some(ADMIN), Some(b));
    let (s, v, _, _) = put(cfg.clone()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "no such role yet: {v}");
    let (s, v, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/roles",
        Some(ADMIN),
        Some(json!({"name": "Field techs", "permissions": ["device.view"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v, _, _) = put(cfg).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (s, _, body) = sign_in(&app, &idp, issue).await;
    assert!(s.is_redirection() || s.is_success(), "{s} {body}");
    let role: String = sqlx::query_scalar("SELECT role FROM admin_sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(role, "custom:field-techs");

    // The mapping holds the role, so it can't be deleted.
    let (s, v, _, _) = call(
        &app,
        Method::DELETE,
        "/api/v1/roles/custom:field-techs",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
}

/// Encrypted assertions (design, "Encrypted assertions"): opened with MyDM's key whatever the
/// setting, its certificate offered only when asked, plain ones refused only when required, and
/// answers to the old key still open while it is retiring.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn encrypted_assertions(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let idp = TestIdp::new(IDP_ENTITY, IDP_SSO);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    let configure = |encryption: Option<&str>| {
        let mut b = json!({"metadata_xml": idp.metadata(), "sp_entity_id": SP, "acs_url": ACS,
            "role_mappings": [{"group": "mdm-admins", "role": "admin"}]});
        if let Some(e) = encryption {
            b["assertion_encryption"] = json!(e);
        }
        let app = app.clone();
        async move {
            let (s, v, _, _) = call(&app, Method::PUT, "/api/v1/saml", Some(ADMIN), Some(b)).await;
            (s, v["provider"]["assertion_encryption"].clone())
        }
    };
    let metadata = || async {
        call(&app, Method::GET, "/api/v1/saml/metadata", None, None)
            .await
            .3
    };
    let key_step = |path: &'static str| {
        let app = app.clone();
        async move {
            let uri = format!("/api/v1/saml/sp-keys/{path}");
            let (s, v, _, _) = call(&app, Method::POST, &uri, Some(ADMIN), None).await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }
    };

    assert_eq!(configure(None).await, (StatusCode::OK, json!("accept")));
    assert_eq!(configure(Some("maybe")).await.0, StatusCode::BAD_REQUEST);
    let md = metadata().await;
    assert!(!md.contains("use=\"encryption\""), "{md}");
    let der = |b64: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap()
    };
    let old = der(&sp_certificates(&md)[0]);
    let sealed_to = |cert: &[u8]| {
        let e = Encryption::to(cert);
        move |rid: &str| Issue {
            encrypt: Some(e),
            ..issue(rid)
        }
    };

    // Opened without any setting, plain ones too.
    let (s, _, body) = sign_in(&app, &idp, sealed_to(&old)).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(sign_in(&app, &idp, issue).await.0, StatusCode::SEE_OTHER);

    // To somebody else's key: the usual refusal page, and the one audit reason.
    let (s, _, page) = sign_in(&app, &idp, sealed_to(&idp.cert_der)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let other = TestIdp::new(IDP_ENTITY, IDP_SSO);
    let (_, _, unsigned) = sign_in(&app, &other, issue).await;
    assert_eq!(page, unsigned, "outside, every refusal looks the same");
    // Encrypting is no proof of origin.
    let (s, _, _) = sign_in(&app, &idp, |rid| Issue {
        sign_assertion: false,
        ..sealed_to(&old)(rid)
    })
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT detail->>'reason' FROM audit_log WHERE action = 'saml.response_refused' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        reasons[0],
        "the encrypted assertion can't be opened with MyDM's keys"
    );

    // Offered: the active certificate, for encryption too. Left out of a request, it stays.
    assert_eq!(
        configure(Some("offer")).await,
        (StatusCode::OK, json!("offer"))
    );
    assert_eq!(configure(None).await.1, "offer");
    let md = metadata().await;
    assert_eq!(md.matches("use=\"encryption\"").count(), 1);
    assert_eq!(der(sp_certificates(&md).last().unwrap()), old);
    assert_eq!(sign_in(&app, &idp, issue).await.0, StatusCode::SEE_OTHER);

    // Required: a plain answer is refused.
    assert_eq!(
        configure(Some("require")).await,
        (StatusCode::OK, json!("require"))
    );
    assert_eq!(sign_in(&app, &idp, issue).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        sign_in(&app, &idp, sealed_to(&old)).await.0,
        StatusCode::SEE_OTHER
    );

    // A key change: the metadata offers the new key once it is active, and the old one opens
    // answers until it is retired.
    key_step("next").await;
    let md = metadata().await;
    assert_eq!(der(sp_certificates(&md).last().unwrap()), old);
    key_step("saml-sp-2/activate").await;
    let md = metadata().await;
    let new = der(sp_certificates(&md).last().unwrap());
    assert_ne!(new, old);
    for cert in [&old, &new] {
        assert_eq!(
            sign_in(&app, &idp, sealed_to(cert)).await.0,
            StatusCode::SEE_OTHER
        );
    }
    key_step("saml-sp-1/retire").await;
    assert_eq!(
        sign_in(&app, &idp, sealed_to(&old)).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        sign_in(&app, &idp, sealed_to(&new)).await.0,
        StatusCode::SEE_OTHER
    );
}
