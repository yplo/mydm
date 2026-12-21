// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Key setup in the browser (docs/design/key-setup-and-upgrade-wizards.md, Part 1): the console's
//! steps, run with `mdm-ceremony` (the code the page runs as WebAssembly) against the existing key
//! and PKI endpoints, leave a server with every key and CA it needs, a pin from the database
//! without `MDM_CA_SHA256`, and private halves only in the kit, which opens again. Then the root is
//! replaced the same way (docs/design/root-ca-rotation.md, "The next root in the browser").

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_ceremony::{ca, keys, kit};
use mdm_core::keys::KeyRole;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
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

async fn get(app: &Router, uri: &str) -> Value {
    let (s, v) = call(app, Method::GET, uri, None).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {v}");
    v
}

async fn post(app: &Router, uri: &str, b: Value) -> Value {
    let (s, v) = call(app, Method::POST, uri, Some(b)).await;
    assert!(s.is_success(), "{uri}: {s} {v}");
    v
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn browser_key_setup(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    // One-liners on, with no MDM_CA_SHA256: the pin must come from the database.
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek)
            .with_install("https://mdm.example", "https://mdm.example", None)
            .unwrap(),
    );

    let s = get(&api, "/api/v1/key-setup").await;
    assert_eq!(s["complete"], false);
    assert_eq!(s["kek"], true);
    assert_eq!(s["trust_roots"][0]["status"], "missing");
    assert_eq!(s["pin"]["source"], "none");

    // 1. Trust root, made in the tab; only its public half goes to the server.
    let root = keys::new_key(KeyRole::TrustRoot, 1, "ed25519").unwrap();
    post(&api, "/api/v1/key-manifests/trust-roots", root.public()).await;
    // 2. Online keys, made on the server.
    for role in ["policy", "command", "vault"] {
        post(&api, "/api/v1/keys", json!({"role": role})).await;
    }
    let s = get(&api, "/api/v1/key-setup").await;
    assert!(
        s["keys"]
            .as_array()
            .unwrap()
            .iter()
            .all(|k| k["status"] == "next"),
        "{s}"
    );
    // 3. The draft signed in the tab, published, keys activated.
    let draft = get(&api, "/api/v1/key-manifests/draft").await;
    let m = keys::read_draft(&draft.to_string()).unwrap();
    let env = keys::sign_manifest(&m, std::slice::from_ref(&root)).unwrap();
    post(&api, "/api/v1/key-manifests", json!({"envelope": env})).await;
    for k in get(&api, "/api/v1/key-setup").await["keys"]
        .as_array()
        .unwrap()
    {
        let kid = k["kid"].as_str().unwrap();
        post(&api, &format!("/api/v1/keys/{kid}/activate"), json!({})).await;
    }
    // 4. Root CA in the tab; intermediates from the server's requests, signed in the tab.
    let root_ca = ca::new_root("MyDM Root CA", 20).unwrap();
    post(&api, "/api/v1/pki/roots", root_ca.public()).await;
    for role in ["device_identity", "server_tls"] {
        let req = post(&api, "/api/v1/pki/intermediates", json!({"role": role})).await;
        let cert = ca::sign_intermediate(&root_ca, req["csr_pem"].as_str().unwrap(), 5).unwrap();
        let id = req["id"].as_str().unwrap();
        post(
            &api,
            &format!("/api/v1/pki/intermediates/{id}/certificate"),
            json!({"certificate_pem": cert}),
        )
        .await;
    }

    let s = get(&api, "/api/v1/key-setup").await;
    assert_eq!(s["complete"], true, "{s}");
    assert_eq!(s["manifest_version"], 1);
    assert_eq!(s["pin"]["source"], "database");
    assert_eq!(s["pin"]["sha256"], root_ca.sha256.as_str());
    assert_eq!(s["pin"]["mismatch"], false);

    // The one-liners pin the database's root without the variable.
    let lines = post(
        &api,
        "/api/v1/enrollment/one-liners",
        json!({"platform": "linux"}),
    )
    .await;
    assert!(lines.to_string().contains(&root_ca.sha256), "{lines}");

    // No private half reached the database.
    let dump: Vec<String> = sqlx::query_scalar(
        "SELECT row_to_json(t)::text FROM (SELECT * FROM signing_keys) t
         UNION ALL SELECT row_to_json(t)::text FROM (SELECT * FROM cert_authorities) t
         UNION ALL SELECT row_to_json(t)::text FROM (SELECT * FROM audit_log) t",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let all = dump.join("\n");
    assert!(!all.contains(&root.seed), "trust root seed on the server");
    assert!(!all.contains(&root_ca.key), "root CA key on the server");

    // The kit holds them and opens again (the page re-opens it before sending anything).
    let k = kit::Kit::new(
        "2026-12-13T08:00:00Z",
        Default::default(),
        vec![root.clone()],
        Some(root_ca.clone()),
        vec![],
    );
    let file = kit::seal(&k, "a long enough passphrase").unwrap();
    let back = kit::open(&file, "a long enough passphrase").unwrap();
    assert_eq!(back.trust_roots[0].seed, root.seed);
    assert_eq!(
        back.fingerprints.root_ca_sha256,
        s["pin"]["sha256"].as_str().unwrap()
    );

    // Years later, the next root in the tab (docs/design/root-ca-rotation.md, "Build spec: the next
    // root in the browser"): made with the kit's root, saved in a new kit, registered, switched to.
    let next = ca::next_root_ca(back.root_ca.as_ref().unwrap(), 20).unwrap();
    let k = back
        .with_next_root(next.clone(), "2031-01-01T00:00:00Z")
        .unwrap();
    let back = kit::open(
        &kit::seal(&k, "another long passphrase").unwrap(),
        "another long passphrase",
    )
    .unwrap();
    assert_eq!(back.next_root_cas, std::slice::from_ref(&next));
    // Another organization's root is refused, and so is a cross-signature by a root not in use.
    let other = ca::next_root_ca(&ca::new_root("Other Root CA", 20).unwrap(), 20).unwrap();
    let (code, v) = call(
        &api,
        Method::POST,
        "/api/v1/pki/roots",
        Some(other.public()),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{v}");
    let twin = ca::next_root_ca(&ca::new_root("MyDM Root CA", 20).unwrap(), 20).unwrap();
    let (code, v) = call(&api, Method::POST, "/api/v1/pki/roots", Some(twin.public())).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{v}");
    let made = post(&api, "/api/v1/pki/roots", next.public()).await;
    assert_eq!(made["status"], "next");
    let id = made["id"].as_str().unwrap();
    post(&api, &format!("/api/v1/pki/roots/{id}/activate"), json!({})).await;
    // Every intermediate again, from the new kit; the old root's signature is no longer taken.
    for role in ["device_identity", "server_tls"] {
        let req = post(&api, "/api/v1/pki/intermediates", json!({"role": role})).await;
        let csr = req["csr_pem"].as_str().unwrap();
        let uri = format!(
            "/api/v1/pki/intermediates/{}/certificate",
            req["id"].as_str().unwrap()
        );
        let old = ca::sign_intermediate(&root_ca, csr, 5).unwrap();
        let (code, _) = call(
            &api,
            Method::POST,
            &uri,
            Some(json!({"certificate_pem": old})),
        )
        .await;
        assert!(code.is_client_error(), "{code}");
        let cert = ca::sign_intermediate(&back.next_root_cas[0], csr, 5).unwrap();
        post(&api, &uri, json!({"certificate_pem": cert})).await;
    }
    let s = get(&api, "/api/v1/key-setup").await;
    assert_eq!(s["complete"], true, "{s}");
    assert_eq!(s["pin"]["sha256"], next.sha256.as_str());
    let dump: Vec<String> = sqlx::query_scalar(
        "SELECT row_to_json(t)::text FROM (SELECT * FROM cert_authorities) t
         UNION ALL SELECT row_to_json(t)::text FROM (SELECT * FROM audit_log) t",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        !dump.join("\n").contains(&next.key),
        "next root key on the server"
    );
}
