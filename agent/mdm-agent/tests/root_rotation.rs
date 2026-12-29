// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Replacing the server's root CA without losing a device (docs/design/root-ca-rotation.md,
//! contract §50), the agent against the real server code over TLS: a device that takes part in
//! every step, one that was away through all of them, an older agent that knows no list, and a
//! root whose key leaked. Root keys exist only in this test, as they do only offline in real use.
//! Also a server TLS intermediate whose key leaked: revoked through the same signed list (§50.1),
//! the agent refuses a server that presents it, without a new root, nor a re-signed copy of it
//! (same key, different certificate hash). And a device that was away until its certificate
//! expired: within the grace window, beyond it, and refused for a reason that passes.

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

/// Where the test server reports the certificate it shows.
fn served(pool: &sqlx::PgPool) -> mdm_http::served::Reporter {
    mdm_http::served::Reporter::new(pool.clone(), DEFAULT_TENANT_ID, "device", "127.0.0.1:0")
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
    let dstate = mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek.clone());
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
        served(&pool),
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
    // Its chain is no longer served after the server's next check: whoever knows only older roots
    // is out, as confirmed. Until then the chain still presents the revoked root, which a device
    // holding the new list refuses (contract §50.6), so the device that follows syncs after it.
    for _ in 0..100 {
        if old_agent_sync(&old, &[&r1]).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    here.round().await;
    assert_eq!(here.roots(), pins(&[&three.cert]));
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

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_leaked_server_intermediate_is_refused(opts: PgPoolOptions, connect: PgConnectOptions) {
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

    let (r1, k1) = mdm_pki::new_root("Test Root", 15).unwrap();
    let body = json!({"certificate_pem": mdm_pki::der_to_pem(&r1)});
    post(&api, "/api/v1/pki/roots", body, StatusCode::CREATED).await;
    let (s, v) = intermediate(&api, "device_identity", (&r1, &k1)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, leaked) = intermediate(&api, "server_tls", (&r1, &k1)).await;
    assert_eq!(s, StatusCode::OK, "{leaked}");
    let leaked_sha = leaked["cert_sha256"].as_str().unwrap().to_string();

    // The real server, and someone who took the intermediate's key and made a certificate with it.
    let names = vec!["localhost".to_string()];
    let issued = mdm_device::tls::issue_from_ca(&dstate, &names)
        .await
        .unwrap();
    let (chain, key) = mdm_device::tls::issue_from_ca(&dstate, &names)
        .await
        .unwrap();
    assert!(chain.iter().any(|c| mdm_pki::sha256_hex(c) == leaked_sha));
    let leaked_spki = chain
        .iter()
        .find(|c| mdm_pki::sha256_hex(c) == leaked_sha)
        .map(|c| mdm_pki::spki_sha256(c).unwrap())
        .unwrap();
    // The same intermediate with its ECDSA signature (r, s) rewritten as (r, n - s): anyone can
    // make it without the root's key, it is just as valid, and its certificate hash differs.
    let twin_chain: Vec<_> = chain
        .iter()
        .map(|c| {
            if mdm_pki::sha256_hex(c) == leaked_sha {
                twin(c)
            } else {
                c.clone()
            }
        })
        .collect();
    assert!(!twin_chain
        .iter()
        .any(|c| mdm_pki::sha256_hex(c) == leaked_sha));
    let twin_cfg = mdm_device::tls::server_config(twin_chain, key.clone()).unwrap();
    let cfg = mdm_http::tls::keep_issued(
        pool.clone(),
        Some(kek),
        names,
        issued,
        Duration::from_millis(100),
        served(&pool),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(mdm_device::tls::serve_changing(
        listener,
        cfg,
        mdm_device::router(dstate.clone()),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let impostor = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(mdm_device::tls::serve(
        listener,
        mdm_device::tls::server_config(chain, key).unwrap(),
        mdm_device::router(dstate.clone()),
    ));
    let twin_router = mdm_device::router(dstate);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let twin_url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(mdm_device::tls::serve(listener, twin_cfg, twin_router));

    let here = Device::enroll(&api, &server, &r1).await;
    here.round().await;
    let at = |url: &str| {
        let mut st = here.state();
        st.server = url.to_string();
        st
    };
    let store = &here.store;
    let reach = |st: State| async move {
        let key = store.key_of(&st)?;
        net::client_for(&st, key.as_deref())?
            .get("/device/discovery", None)
            .await?
            .ok()?;
        anyhow::Ok(())
    };
    // Before the revocation the impostor's chain is as good as the server's.
    reach(at(&impostor)).await.unwrap();
    reach(at(&twin_url)).await.unwrap();

    // Replaced (a new intermediate retires it), then revoked because its key leaked.
    let (s, v) = intermediate(&api, "server_tls", (&r1, &k1)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let withdraw = format!(
        "/api/v1/pki/intermediates/{}/withdraw",
        leaked["id"].as_str().unwrap()
    );
    let v = post(
        &api,
        &withdraw,
        json!({"compromised": true}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(v["status"], "revoked");
    // One root and no rotation, yet a list is published, naming the intermediate.
    assert_eq!(rotation(&api).await["trust_version"], 1);

    // The running server moves to its new intermediate by itself: wait for it with a probe that
    // already refuses the old one.
    let mut probe = at(&server);
    probe.server_trust = Some(mdm_core::server_trust::Held {
        list: mdm_core::server_trust::ServerTrust {
            format: mdm_core::server_trust::FORMAT.into(),
            tenant_id: DEFAULT_TENANT_ID,
            version: 1,
            issued_at: chrono::Utc::now(),
            roots: vec![],
            revoked: vec![mdm_core::server_trust::RevokedCa {
                sha256: leaked_sha.clone(),
                spki_sha256: None,
            }],
        },
        payload_sha256: String::new(),
    });
    let mut ok = false;
    for _ in 0..100 {
        if reach(probe.clone()).await.is_ok() {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "the running server never left the revoked intermediate");

    here.round().await;
    let held = here.state().server_trust.unwrap();
    assert_eq!(
        held.list.revoked_sha256(),
        std::slice::from_ref(&leaked_sha)
    );
    assert_eq!(
        held.list.revoked_spki_sha256(),
        std::slice::from_ref(&leaked_spki)
    );
    let revoked = net::revoked_of(&here.state());
    assert_eq!(revoked.certs, std::slice::from_ref(&leaked_sha));
    assert_eq!(revoked.keys, std::slice::from_ref(&leaked_spki));
    here.round().await;
    reach(at(&server)).await.unwrap();
    // The impostor is refused by TLS, with the same pinned root.
    let e = reach(at(&impostor)).await.unwrap_err();
    assert!(format!("{e:#}").to_lowercase().contains("revoked"), "{e:#}");
    // So is the re-signed copy, whose certificate hash isn't listed: its key is.
    let e = reach(at(&twin_url)).await.unwrap_err();
    assert!(format!("{e:#}").to_lowercase().contains("revoked"), "{e:#}");
    // So is the signed-time client, which ignores certificate dates but not revocation.
    let st = at(&impostor);
    let key = here.store.key_of(&st).unwrap();
    let e = net::time_client_for(&st, key.as_deref())
        .unwrap()
        .get("/device/discovery", None)
        .await
        .err()
        .expect("the signed-time client reached the impostor");
    assert!(format!("{e:#}").to_lowercase().contains("revoked"), "{e:#}");

    let (_, log) = call(&api, Method::GET, "/api/v1/audit?limit=100", None).await;
    assert!(
        log.to_string().contains(&leaked_sha),
        "the published list's revocation isn't audited"
    );
}

/// The certificate with its ECDSA P-384 signature (r, s) rewritten as (r, n - s).
fn twin(der: &[u8]) -> Vec<u8> {
    const N: [u8; 48] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37,
        0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc,
        0xc5, 0x29, 0x73,
    ];
    fn tlv(d: &[u8]) -> (u8, &[u8], &[u8]) {
        let (n, h) = if d[1] < 0x80 {
            (d[1] as usize, 2)
        } else {
            let k = (d[1] & 0x7f) as usize;
            (
                d[2..2 + k].iter().fold(0, |a, b| a << 8 | *b as usize),
                2 + k,
            )
        };
        (d[0], &d[h..h + n], &d[h + n..])
    }
    fn enc(tag: u8, v: &[u8]) -> Vec<u8> {
        let mut o = vec![tag];
        if v.len() < 0x80 {
            o.push(v.len() as u8);
        } else if v.len() < 0x100 {
            o.extend([0x81, v.len() as u8]);
        } else {
            o.extend([0x82, (v.len() >> 8) as u8, v.len() as u8]);
        }
        o.extend(v);
        o
    }
    let (_, body, _) = tlv(der);
    let (_, _, rest) = tlv(body);
    let (_, _, bits) = tlv(rest);
    let head = &body[..body.len() - bits.len()];
    let (_, sig, _) = tlv(bits);
    let (_, rs, _) = tlv(&sig[1..]);
    let (_, r, s) = tlv(rs);
    let (_, s, _) = tlv(s);
    let mut wide = [0u8; 48];
    let s = if s.len() == 49 { &s[1..] } else { s };
    wide[48 - s.len()..].copy_from_slice(s);
    let mut out = [0u8; 48];
    let mut borrow = 0i16;
    for i in (0..48).rev() {
        let mut d = N[i] as i16 - wide[i] as i16 - borrow;
        borrow = if d < 0 {
            d += 256;
            1
        } else {
            0
        };
        out[i] = d as u8;
    }
    let first = out.iter().position(|b| *b != 0).unwrap();
    let mut s2 = out[first..].to_vec();
    if s2[0] & 0x80 != 0 {
        s2.insert(0, 0);
    }
    let mut sig = vec![0u8];
    sig.extend(enc(0x30, &[enc(2, r), enc(2, &s2)].concat()));
    enc(0x30, &[head, &enc(3, &sig)].concat())
}

/// "Re-enrollment needed" (docs/design/expired-certificates-and-reconnecting.md): said only when
/// the server gives that as the reason, kept until a full round works, and shown to the user.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_expired_certificate_says_when_to_enroll_again(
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
    let (r1, k1) = mdm_pki::new_root("Test Root", 15).unwrap();
    post(
        &api,
        "/api/v1/pki/roots",
        json!({"certificate_pem": mdm_pki::der_to_pem(&r1)}),
        StatusCode::CREATED,
    )
    .await;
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
        served(&pool),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(mdm_device::tls::serve_changing(
        listener,
        cfg,
        mdm_device::router(dstate),
    ));
    let d = Device::enroll(&api, &format!("https://localhost:{port}"), &r1).await;
    d.round().await;
    let expire = |days: i32| {
        sqlx::query(
            "UPDATE issued_certs SET not_after = now() - make_interval(days => $1)
              WHERE device_id IS NOT NULL",
        )
        .bind(days)
        .execute(&pool)
    };
    let ca = |from: &'static str, to: &'static str| {
        sqlx::query(
            "UPDATE cert_authorities SET status = $2 WHERE role = 'device_identity' AND status = $1",
        )
        .bind(from)
        .bind(to)
        .execute(&pool)
    };
    let plugins = plugins::all();
    let round = || agent::round(&d.store, &d.sys, &plugins);

    // Refused because the server can't issue right now: not a reason to enroll again.
    assert_eq!(expire(10).await.unwrap().rows_affected(), 1);
    assert_eq!(ca("active", "retired").await.unwrap().rows_affected(), 1);
    let r = round().await.unwrap();
    assert!(r.recovery_only);
    let st = d.state();
    assert!(st.reenroll_since.is_none());
    let e = st.last_error.clone().unwrap();
    assert!(e.contains("could not be replaced"), "{e}");
    assert!(mdm_agent::local::status_of(&st, false)
        .reenrollment_needed
        .is_none());

    // Beyond the grace window: the user is told, and since when stays the same.
    assert_eq!(ca("retired", "active").await.unwrap().rows_affected(), 1);
    expire(181).await.unwrap();
    let r = round().await.unwrap();
    assert!(r.recovery_only);
    let since = d.state().reenroll_since.expect("told to enroll again");
    let r = round().await.unwrap();
    assert!(r
        .problems
        .iter()
        .any(|p| p.contains("re-enrollment needed")));
    let st = d.state();
    assert_eq!(st.reenroll_since, Some(since));
    assert_eq!(
        mdm_agent::local::status_of(&st, false).reenrollment_needed,
        Some(since)
    );
    // What the service does after such a round: the held policy is applied, the notice stays.
    agent::enforce_offline(&d.store, &d.sys, &plugins).unwrap();
    assert_eq!(d.state().reenroll_since, Some(since));

    // Back within the window: the certificate is replaced and the notice goes away.
    expire(10).await.unwrap();
    d.round().await;
    let st = d.state();
    assert!(st.reenroll_since.is_none() && st.last_error.is_none());
}
