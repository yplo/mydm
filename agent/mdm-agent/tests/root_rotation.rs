// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Replacing the server's root CA without losing a device (docs/design/root-ca-rotation.md,
//! contract §50), the agent against the real server code over TLS: a device that takes part in
//! every step, one that was away through all of them, an older agent that knows no list, and a
//! root whose key leaked. Root keys exist only in this test, as they do only offline in real use.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::{agent, net, plugins, server_trust, state::State, state::Store, sys::FakeSys};
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::time::Duration;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn post(app: &Router, uri: &str, body: Value, want: StatusCode) -> Value {
    let (s, v) = call(app, Method::POST, uri, Some(body)).await;
    assert_eq!(s, want, "{uri}: {v}");
    v
}

/// Offline trust root, policy and command keys, manifest v1.
async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let v = post(
        app,
        "/api/v1/key-manifests/trust-roots",
        json!({"public_key": mdm_core::envelope::b64(root.verifying_key().as_bytes())}),
        StatusCode::CREATED,
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (_, v) = call(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = call(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    post(
        app,
        "/api/v1/key-manifests",
        json!({"envelope": env}),
        StatusCode::CREATED,
    )
    .await;
    for k in kids {
        post(
            app,
            &format!("/api/v1/keys/{k}/activate"),
            json!({}),
            StatusCode::OK,
        )
        .await;
    }
}

/// An intermediate signed offline by `root`; the answer to uploading it.
async fn intermediate(app: &Router, role: &str, root: (&[u8], &[u8])) -> (StatusCode, Value) {
    let ca = post(
        app,
        "/api/v1/pki/intermediates",
        json!({"role": role}),
        StatusCode::CREATED,
    )
    .await;
    let csr = mdm_pki::pem_to_der(ca["csr_pem"].as_str().unwrap()).unwrap();
    let signed = mdm_pki::sign_intermediate(root.0, root.1, &csr, 5).unwrap();
    let uri = format!(
        "/api/v1/pki/intermediates/{}/certificate",
        ca["id"].as_str().unwrap()
    );
    call(
        app,
        Method::POST,
        &uri,
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&signed)})),
    )
    .await
}

struct Device {
    store: Store,
    sys: FakeSys,
}

impl Device {
    async fn enroll(api: &Router, server: &str, pin: &[u8]) -> Device {
        let t = post(
            api,
            "/api/v1/enrollment-tokens",
            json!({"platform": "linux"}),
            StatusCode::CREATED,
        )
        .await;
        let dir = std::env::temp_dir().join(format!("mdm-agent-test-{}", uuid::Uuid::new_v4()));
        let d = Device {
            store: Store::new(&dir),
            sys: FakeSys::new(Platform::Linux),
        };
        let args = agent::EnrollArgs {
            server: server.into(),
            token: t["token"].as_str().unwrap().into(),
            ca_sha256: Some(mdm_pki::sha256_hex(pin)),
            detected: None,
            allow_http: false,
            reenroll: false,
        };
        agent::enroll(&d.store, &d.sys, args).await.unwrap();
        d
    }
    async fn round(&self) {
        let r = agent::round(&self.store, &self.sys, &plugins::all())
            .await
            .unwrap();
        assert!(r.problems.is_empty(), "{:?}", r.problems);
    }
    fn state(&self) -> State {
        self.store.load().unwrap().unwrap()
    }
    /// The roots it trusts, as hashes, sorted.
    fn roots(&self) -> Vec<String> {
        hashes(&self.state())
    }
}

fn hashes(st: &State) -> Vec<String> {
    let mut v: Vec<String> = st
        .root_cas
        .iter()
        .map(|p| net::root_sha256(p).unwrap())
        .collect();
    v.sort();
    v
}

fn pins(ders: &[&[u8]]) -> Vec<String> {
    let mut v: Vec<String> = ders.iter().map(|d| mdm_pki::sha256_hex(d)).collect();
    v.sort();
    v
}

/// A device's connection trusting exactly `roots`, syncing the way an agent without the list does.
async fn old_agent_sync(d: &Device, roots: &[&[u8]]) -> anyhow::Result<Value> {
    let mut st = d.state();
    st.root_cas = roots.iter().map(|r| mdm_pki::der_to_pem(r)).collect();
    let key = d.store.key_of(&st)?;
    net::client_for(&st, key.as_deref())?
        .get("/device/v1/sync?km=1", None)
        .await?
        .ok()?
        .json()
}

async fn rotation(api: &Router) -> Value {
    call(api, Method::GET, "/api/v1/pki", None).await.1["rotation"].clone()
}

/// Wait until the running server presents a chain that `roots` alone accept.
async fn until_served(d: &Device, roots: &[&[u8]]) {
    for _ in 0..100 {
        if old_agent_sync(d, roots).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the running server never took its new certificate");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_root_is_replaced_without_losing_a_device(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let dstate = mdm_device::AppState::new(pool.clone()).with_kek(kek.clone());
    signing(&api).await;

    let pem = mdm_pki::der_to_pem;
    let (r1, k1) = mdm_pki::new_root("Test Root", 15).unwrap();
    let first = post(
        &api,
        "/api/v1/pki/roots",
        json!({"certificate_pem": pem(&r1)}),
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(first["status"], "active");
    for role in ["device_identity", "server_tls"] {
        let (s, v) = intermediate(&api, role, (&r1, &k1)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let names = vec!["localhost".to_string()];
    let issued = mdm_device::tls::issue_from_ca(&dstate, &names)
        .await
        .unwrap();
    let cfg = mdm_http::tls::keep_issued(
        pool.clone(),
        Some(kek),
        names,
        issued,
        Duration::from_millis(100),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = format!("https://localhost:{port}");
    tokio::spawn(mdm_device::tls::serve_changing(
        listener,
        cfg,
        mdm_device::router(dstate),
    ));

    let here = Device::enroll(&api, &server, &r1).await;
    let away = Device::enroll(&api, &server, &r1).await;
    let old = Device::enroll(&api, &server, &r1).await;
    here.round().await;
    // One root: no list exists and nothing changed for anybody.
    assert_eq!(rotation(&api).await["trust_version"], Value::Null);
    assert_eq!(here.state().server_trust_done, 0);

    // The next root: same subject, cross-signed by the one in use.
    let two = mdm_pki::next_root(&r1, &k1, 15).unwrap();
    let (stranger, _) = mdm_pki::new_root("Other name", 15).unwrap();
    let roots = "/api/v1/pki/roots";
    let body = json!({"certificate_pem": pem(&stranger)});
    post(&api, roots, body, StatusCode::BAD_REQUEST).await;
    // Registered without the cross-signed certificate first, then with it.
    let body = json!({"certificate_pem": pem(&two.cert)});
    let next = post(&api, roots, body.clone(), StatusCode::CREATED).await;
    assert_eq!(next["status"], "next");
    post(&api, roots, body, StatusCode::CONFLICT).await;
    let body = json!({"certificate_pem": pem(&two.cert), "cross_certificate_pem": pem(&two.cross)});
    let next = post(&api, roots, body, StatusCode::OK).await;
    let activate2 = format!("{roots}/{}/activate", next["id"].as_str().unwrap());
    let retire1 = format!("{roots}/{}/retire", first["id"].as_str().unwrap());

    // Not before the devices know it, nor can it sign anything yet.
    let r = rotation(&api).await;
    assert_eq!(r["trust_version"], 1, "{r}");
    assert_eq!(
        r["devices"],
        json!({"current": 0, "behind": 1, "not_reported": 2})
    );
    post(&api, &activate2, json!({}), StatusCode::CONFLICT).await;
    let (s, v) = intermediate(&api, "server_tls", (&two.cert, &two.key)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    post(&api, &retire1, json!({}), StatusCode::CONFLICT).await;

    here.round().await;
    assert_eq!(here.roots(), pins(&[&r1, &two.cert]));
    assert_eq!(here.state().server_trust_done, 1);
    here.round().await; // tells the server
    assert_eq!(rotation(&api).await["devices"]["behind"], 0);

    // Switch. New intermediates come from the new root only.
    let v = post(&api, &activate2, json!({}), StatusCode::OK).await;
    assert_eq!(v["status"], "active");
    let (s, _) = intermediate(&api, "server_tls", (&r1, &k1)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = intermediate(&api, "server_tls", (&two.cert, &two.key)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The running server takes it by itself.
    until_served(&here, &[&two.cert]).await;
    here.round().await;
    // An agent that knows no list gets in through the cross-signed certificate, and is sent none.
    let v = old_agent_sync(&old, &[&r1]).await.unwrap();
    assert!(v.get("server_trust").is_none(), "{v}");
    // New devices pin the new root; a one-liner copied before still works.
    let (_, k) = call(&api, Method::GET, "/api/v1/key-setup", None).await;
    assert_eq!(k["pin"]["sha256"], mdm_pki::sha256_hex(&two.cert));
    Device::enroll(&api, &server, &two.cert).await;
    Device::enroll(&api, &server, &r1).await;

    // Retired only once nothing in use is signed by it.
    let v = post(&api, &retire1, json!({}), StatusCode::CONFLICT).await;
    assert!(v.to_string().contains("device_identity"), "{v}");
    let (s, v) = intermediate(&api, "device_identity", (&two.cert, &two.key)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v = post(&api, &retire1, json!({}), StatusCode::OK).await;
    assert_eq!(v["status"], "retired");
    here.round().await;
    assert_eq!(here.roots(), pins(&[&two.cert]));

    // The device that was away all that time comes back and is up to date in one round.
    assert_eq!(away.roots(), pins(&[&r1]));
    away.round().await;
    assert_eq!(away.roots(), pins(&[&two.cert]));
    old_agent_sync(&old, &[&r1]).await.unwrap();

    // A second rotation, because the key of the root in use leaked.
    let three = mdm_pki::next_root(&two.cert, &two.key, 15).unwrap();
    let body =
        json!({"certificate_pem": pem(&three.cert), "cross_certificate_pem": pem(&three.cross)});
    let v = post(&api, roots, body, StatusCode::CREATED).await;
    here.round().await;
    let behind = rotation(&api).await["devices"]["behind"].as_i64().unwrap();
    let activate3 = format!("{roots}/{}/activate", v["id"].as_str().unwrap());
    let few = json!({"confirm_missing": behind - 1});
    post(&api, &activate3, few, StatusCode::CONFLICT).await;
    let enough = json!({"confirm_missing": behind});
    post(&api, &activate3, enough, StatusCode::OK).await;

    // A list the server can't live up to yet never costs the working root.
    let mut st = here.state();
    let before = hashes(&st);
    let mut held = st.server_trust.clone().unwrap();
    let hash3 = mdm_pki::sha256_hex(&three.cert);
    held.list.version += 1;
    held.list.roots.retain(|r| r.sha256 == hash3);
    let done = st.server_trust_done;
    st.server_trust = Some(held);
    let key = here.store.key_of(&st).unwrap();
    server_trust::finish(&mut st, key.as_deref()).await;
    assert_eq!((hashes(&st), st.server_trust_done), (before, done));

    for role in ["device_identity", "server_tls"] {
        let (s, v) = intermediate(&api, role, (&three.cert, &three.key)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    until_served(&here, &[&three.cert]).await;
    // Still every older way in, through two cross-signed certificates.
    old_agent_sync(&old, &[&r1]).await.unwrap();
    here.round().await;
    let retire2 = format!("{roots}/{}/retire", next["id"].as_str().unwrap());
    let body = json!({"compromised": true});
    post(&api, &retire2, body, StatusCode::CONFLICT).await;
    let body = json!({"compromised": true, "confirm_missing": 100});
    let v = post(&api, &retire2, body, StatusCode::OK).await;
    assert_eq!(v["status"], "revoked");
    here.round().await;
    assert_eq!(here.roots(), pins(&[&three.cert]));
    // Its chain is no longer served: whoever knows only older roots is out, as confirmed.
    for _ in 0..100 {
        if old_agent_sync(&old, &[&r1]).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(old_agent_sync(&old, &[&r1]).await.is_err());
    assert!(old_agent_sync(&old, &[&two.cert]).await.is_err());
    here.round().await;

    // Every step is in the audit log, and no root key ever reached the database.
    let (_, log) = call(&api, Method::GET, "/api/v1/audit?limit=500", None).await;
    for action in [
        "pki.root.register",
        "pki.root.activate",
        "pki.root.retire",
        "pki.server_trust.publish",
    ] {
        assert!(log.to_string().contains(action), "{action} not audited");
    }
    let wrapped: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cert_authorities WHERE role = 'root' AND key_wrapped IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(wrapped, 0);
}
