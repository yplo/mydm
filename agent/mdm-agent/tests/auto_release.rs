// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Automatic agent releases (docs/design/automatic-agent-releases.md) against the real server and
//! agent code: nothing without the publisher's key in a manifest the offline root signed, the
//! waiting time, an agent that learned the manifest before it knew the publisher role, agents and
//! servers that don't know the feature, switching it off, and signing a queued version by hand.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::{agent, net, plugins, state::Store, sys::FakeSys};
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::{signing_kid, KeyRole, PayloadType};
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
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

/// Sign the server's draft with the offline root and publish it.
async fn publish_manifest(app: &Router, root: &SigningKey) -> KeyManifest {
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let kid = m.trust_roots[0].kid.clone();
    let env = Envelope::sign(PayloadType::KeyManifest, &kid, root, &m).unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({ "envelope": env })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    m
}

/// Offline root, policy and command keys, and an offline release key, all in manifest v1.
async fn signing(app: &Router, root: &SigningKey, release: &SigningKey) -> String {
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": mdm_core::envelope::b64(root.verifying_key().as_bytes())})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (_, v) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let pk = release.verifying_key();
    let rkid = signing_kid(KeyRole::Release, 1, pk.as_bytes());
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/offline-keys",
        Some(json!({"role": "release", "public_key": mdm_core::envelope::b64(pk.as_bytes()), "kid": rkid})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    kids.push(rkid.clone());
    publish_manifest(app, root).await;
    for k in kids {
        let (s, v) = admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{k}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    rkid
}

fn sha(b: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(b))
}

/// An index with one version for this architecture (the agent and its desktop add-on), signed and
/// placed in the bundle folder with its packages.
fn write_bundle(dir: &std::path::Path, serial: i64, version: &str, deb: &[u8], key: &SigningKey) {
    let arch = std::env::consts::ARCH;
    let desktop = [deb, b" desktop"].concat();
    let now = chrono::Utc::now();
    let pkg = |flavour: String, bytes: &[u8]| {
        let name = format!("{flavour}-{version}.deb");
        std::fs::write(dir.join(&name), bytes).unwrap();
        json!({"flavour": flavour, "sha256": sha(bytes), "size": bytes.len(), "url": name})
    };
    let index = json!({
        "format": "agent_index@1", "serial": serial,
        "published_at": now, "expires_at": now + chrono::Duration::days(30),
        "agents": [{"version": version, "packages": [
            pkg(format!("deb-{arch}"), deb),
            pkg(format!("deb-desktop-{arch}"), &desktop),
        ]}],
    });
    let bytes = serde_json::to_vec(&index).unwrap();
    let sig = mdm_core::updates::sign_index(&bytes, "index-1", key);
    std::fs::write(dir.join("agent-index.json"), &bytes).unwrap();
    std::fs::write(
        dir.join("agent-index.json.sig"),
        serde_json::to_vec(&sig).unwrap(),
    )
    .unwrap();
}

/// The ML-DSA signature file of the index in the bundle folder.
fn write_pq_signature(dir: &std::path::Path, key: &mdm_core::pq::MlDsaKey) {
    let bytes = std::fs::read(dir.join("agent-index.json")).unwrap();
    let sig = mdm_core::updates::sign_index_pq(&bytes, "index-pq-1", key);
    std::fs::write(
        dir.join(mdm_core::updates::PQ_SIGNATURE_FILE),
        serde_json::to_vec(&sig).unwrap(),
    )
    .unwrap();
}

/// One round that also asks for a new agent version; the version it starts to install.
async fn round(store: &Store, sys: &FakeSys) -> Option<String> {
    let mut st = store.load().unwrap().unwrap();
    st.update.checked_at = None;
    st.update.pending = None;
    store.save(&st).unwrap();
    let r = agent::round(store, sys, &plugins::all()).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    store.load().unwrap().unwrap().update.pending.map(|p| p.to)
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn publisher_versions_go_out_by_themselves(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let blobs = std::env::temp_dir().join(format!("mdm-blobs-{}", uuid::Uuid::new_v4()));
    let bundle = std::env::temp_dir().join(format!("mdm-bundle-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&bundle).unwrap();
    let publisher = SigningKey::from_bytes(&[5; 32]);
    write_bundle(&bundle, 1, "99.0.0", b"!<arch>\nfirst", &publisher);
    std::env::set_var("MDM_AGENT_BUNDLE_DIR", &bundle);

    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone())
        .with_content(mdm_content::ContentStore::new(&blobs));
    let api = mdm_api::router(state.clone());
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(mdm_content::ContentStore::new(&blobs)),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    let root = SigningKey::from_bytes(&[7; 32]);
    let release = SigningKey::from_bytes(&[9; 32]);
    let rkid = signing(&api, &root, &release).await;

    let set = |values: Value| {
        let api = &api;
        async move {
            admin(
                api,
                Method::PATCH,
                "/api/v1/settings",
                Some(json!({ "values": values })),
            )
            .await
        }
    };
    let overview = || async {
        admin(&api, Method::GET, "/api/v1/agent-updates", None)
            .await
            .1
    };
    let on = || set(json!({"agent_updates.auto_release": true}));
    let engine = || async { mdm_api::agent_updates::rollout_round(&state).await.unwrap() };
    let packages = || async {
        mdm_api::agent_updates::register_bundle(&state)
            .await
            .unwrap();
        engine().await;
        mdm_api::agent_updates::copy_wanted_from_bundle(&state)
            .await
            .unwrap()
    };

    // Off by default, and it can't be turned on before the offline root allowed the key.
    let pinned = mdm_core::envelope::b64(publisher.verifying_key().as_bytes());
    let (s, v) = set(json!({"agent_source.keys": format!("index-1:{pinned}")})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(packages().await, 0, "nothing queued while it is off");
    let o = overview().await;
    assert_eq!(o["settings"]["auto_release"], false, "{o}");
    assert_eq!(o["settings"]["auto_release_wait_hours"], 24, "{o}");
    assert_eq!(o["auto_release"]["state"], "no_key", "{o}");
    assert_eq!(on().await.0, StatusCode::CONFLICT);
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/key-manifests/publisher-keys",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["added"][0]["public_key"], pinned.as_str(), "{v}");
    let publisher_kid = v["added"][0]["kid"].as_str().unwrap().to_string();
    let (_, v) = admin(
        &api,
        Method::POST,
        "/api/v1/key-manifests/publisher-keys",
        None,
    )
    .await;
    assert_eq!(
        (v["added"].as_array().unwrap().len(), v["known"].as_i64()),
        (0, Some(1))
    );
    assert_eq!(overview().await["auto_release"]["state"], "not_in_manifest");
    let (s, v) = on().await;
    assert_eq!(
        s,
        StatusCode::CONFLICT,
        "registering alone allows nothing: {v}"
    );

    // An agent of the version before this feature takes the manifest that lists the key: it keeps
    // the role as unknown.
    publish_manifest(&api, &root).await;
    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux"})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-agent-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    sys.answer("dpkg-query", 0, "mydm-agent install ok installed");
    agent::enroll(
        &store,
        &sys,
        agent::EnrollArgs {
            server: server.clone(),
            token: t["token"].as_str().unwrap().into(),
            ca_sha256: None,
            detected: None,
            allow_http: true,
            reenroll: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(round(&store, &sys).await, None);
    let forget_role = || {
        let mut st = store.load().unwrap().unwrap();
        for k in &mut st.trust.manifest.as_mut().unwrap().keys {
            if k.role == KeyRole::Publisher {
                k.role = KeyRole::Unknown;
            }
        }
        st.round_version = Some("0.0.1".into());
        store.save(&st).unwrap();
        assert!(store.load().unwrap().unwrap().trust.has_unknown_roles());
    };
    forget_role();

    // On: the newest version is queued and waits, whatever the usual delay says.
    let (s, v) = on().await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The device service cached the setting in the round above.
    let settings_cache = mdm_db::settings::CACHE_TTL + std::time::Duration::from_secs(1);
    tokio::time::sleep(settings_cache).await;
    assert_eq!(
        packages().await,
        2,
        "both packages are fetched during the wait"
    );
    let o = overview().await;
    assert_eq!(o["auto_release"]["state"], "ready", "{o}");
    assert_eq!(o["auto_release"]["devices_need_signed"], 0, "{o}");
    let r = &o["releases"][0];
    assert_eq!(
        (&r["version"], &r["source"]),
        (&json!("99.0.0"), &json!("publisher")),
        "{o}"
    );
    let at = |v: &Value| {
        v.as_str()
            .unwrap()
            .parse::<chrono::DateTime<chrono::Utc>>()
            .unwrap()
    };
    assert_eq!(
        (at(&r["rollout_starts_at"]) - at(&r["created_at"])).num_hours(),
        24,
        "{o}"
    );
    assert_eq!(round(&store, &sys).await, None, "still waiting");

    // The publisher replaces the packages during the wait: it starts again.
    let backdate = |hours: i32| {
        sqlx::query(
            "UPDATE signed_agent_releases SET created_at = now() - make_interval(hours => $1)",
        )
        .bind(hours)
        .execute(&pool)
    };
    backdate(20).await.unwrap();
    let deb = b"!<arch>\nsecond".to_vec();
    write_bundle(&bundle, 2, "99.0.0", &deb, &publisher);
    assert_eq!(packages().await, 2);
    let r = overview().await["releases"][0].clone();
    assert!(
        chrono::Utc::now() - at(&r["created_at"]) < chrono::Duration::hours(1),
        "{r}"
    );

    // Halted during the wait: nothing goes out when the time is over.
    let act = |what: &str| {
        let uri = format!("/api/v1/agent-updates/releases/99.0.0/{what}");
        let api = &api;
        async move { admin(api, Method::POST, &uri, None).await.0 }
    };
    assert_eq!(act("halt").await, StatusCode::NO_CONTENT);
    backdate(25).await.unwrap();
    engine().await;
    assert_eq!(round(&store, &sys).await, None, "halted");
    assert_eq!(act("resume").await, StatusCode::NO_CONTENT);

    // The wait is over. The agent learned the role since, by asking for its manifest again.
    engine().await;
    engine().await;
    forget_role();
    assert_eq!(round(&store, &sys).await.as_deref(), Some("99.0.0"));
    assert!(!store.load().unwrap().unwrap().trust.has_unknown_roles());
    assert_eq!(
        std::fs::read(dir.join("update").join("mydm-agent-99.0.0.deb")).unwrap(),
        deb
    );

    // An agent that doesn't ask for the publisher's versions is told of none.
    let st = store.load().unwrap().unwrap();
    let key = store.key_of(&st).unwrap();
    let client = net::client_for(&st, key.as_deref()).unwrap();
    let old = client.get("/device/v1/agent-release", None).await.unwrap();
    assert_eq!(old.status, 204);
    let new = client
        .get("/device/v1/agent-release?publisher=1", None)
        .await
        .unwrap();
    let new: Value = new.json().unwrap();
    assert_eq!(new["publisher"]["versions"], json!(["99.0.0"]), "{new}");
    assert!(new.get("envelope").is_none(), "{new}");

    // An ML-DSA key is pinned now, and the index of this version was never checked with one: the
    // version stops for everyone, and the option can't be turned on.
    let queued_at = overview().await["releases"][0]["created_at"].clone();
    let pq = mdm_core::pq::MlDsaKey::from_seed(&[11; 32]);
    let pq_pin = format!("index-pq-1:{}", mdm_core::envelope::b64(&pq.public_key()));
    let (s, v) = set(json!({"agent_source.pq_keys": pq_pin})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    engine().await;
    tokio::time::sleep(settings_cache).await;
    let asks = || async {
        client
            .get("/device/v1/agent-release?publisher=1", None)
            .await
            .unwrap()
    };
    let to_this_device = || {
        let id = store.load().unwrap().unwrap().device_id;
        admin(
            &api,
            Method::POST,
            "/api/v1/agent-updates/now",
            Some(json!({"version": "99.0.0", "device_ids": [id]})),
        )
    };
    assert_eq!(
        overview().await["auto_release"]["state"],
        "no_second_signature"
    );
    assert_eq!(asks().await.status, 204);
    assert_eq!(to_this_device().await.0, StatusCode::CONFLICT);
    let (s, v) = set(json!({"agent_updates.auto_release": false})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(on().await.0, StatusCode::CONFLICT);
    let (s, v) = set(json!({"agent_source.pq_keys": null})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(on().await.0, StatusCode::OK);
    let (s, v) = set(json!({"agent_source.pq_keys": pq_pin})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // A newer version without the signature, or with another key's, isn't even read.
    write_bundle(&bundle, 3, "99.1.0", b"!<arch>\nthird", &publisher);
    for other in [None, Some(mdm_core::pq::MlDsaKey::from_seed(&[12; 32]))] {
        if let Some(k) = &other {
            write_pq_signature(&bundle, k);
        }
        assert!(mdm_api::agent_updates::register_bundle(&state)
            .await
            .is_err());
        engine().await;
        let o = overview().await;
        assert_eq!(o["releases"].as_array().unwrap().len(), 1, "{o}");
        assert_eq!(o["auto_release"]["state"], "no_second_signature", "{o}");
    }
    tokio::time::sleep(settings_cache).await;
    assert_eq!(asks().await.status, 204);
    // Both signatures over an index with the same packages: the version goes on where it was.
    write_bundle(&bundle, 4, "99.0.0", &deb, &publisher);
    write_pq_signature(&bundle, &pq);
    packages().await;
    let o = overview().await;
    assert_eq!(o["auto_release"]["state"], "ready", "{o}");
    assert_eq!(o["releases"][0]["created_at"], queued_at, "{o}");
    let again: Value = asks().await.json().unwrap();
    assert_eq!(again["publisher"]["versions"], json!(["99.0.0"]), "{again}");
    assert_eq!(round(&store, &sys).await.as_deref(), Some("99.0.0"));

    // Without the publisher key in its manifest the agent takes nothing.
    let mut st = store.load().unwrap().unwrap();
    st.trust
        .manifest
        .as_mut()
        .unwrap()
        .keys
        .retain(|k| k.role != KeyRole::Publisher);
    store.save(&st).unwrap();
    assert_eq!(
        round(&store, &sys).await,
        None,
        "not a key the root allowed"
    );

    // Switched off: the version stops for everyone, also for Update now.
    let (s, _) = set(json!({"agent_updates.auto_release": false})).await;
    assert_eq!(s, StatusCode::OK);
    let now_body = json!({"version": "99.0.0", "device_ids": [st.device_id]});
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/agent-updates/now",
        Some(now_body),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    tokio::time::sleep(settings_cache).await;
    let gone = client
        .get("/device/v1/agent-release?publisher=1", None)
        .await
        .unwrap();
    assert_eq!(gone.status, 204);

    // Signed by hand after all: an ordinary release, also for older agents.
    let now = chrono::Utc::now();
    let rel = mdm_core::release::AgentRelease {
        format: mdm_core::release::RELEASE_FORMAT.into(),
        tenant_id: DEFAULT_TENANT_ID,
        version: "99.0.0".into(),
        issued_at: now,
        expires_at: now + chrono::Duration::days(30),
        packages: vec![mdm_core::release::ReleasePackage {
            flavour: format!("deb-{}", std::env::consts::ARCH),
            sha256: sha(&deb),
            size: deb.len() as u64,
            os: vec![],
        }],
        notes: None,
    };
    let sign = || Envelope::sign(PayloadType::AgentRelease, &rkid, &release, &rel).unwrap();
    for expect in [StatusCode::CREATED, StatusCode::CONFLICT] {
        let (s, v) = admin(
            &api,
            Method::POST,
            "/api/v1/agent-releases/signed",
            Some(json!({"envelope": sign()})),
        )
        .await;
        assert_eq!(s, expect, "{v}");
    }
    assert_eq!(overview().await["releases"][0]["source"], "signed");
    let old = client.get("/device/v1/agent-release", None).await.unwrap();
    assert_eq!(old.status, 200);
    assert_eq!(round(&store, &sys).await.as_deref(), Some("99.0.0"));

    // The key revoked: off, and it can't be turned on again.
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/keys/{publisher_kid}/revoke"),
        Some(json!({"reason": "test"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(on().await.0, StatusCode::CONFLICT);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&blobs);
    let _ = std::fs::remove_dir_all(&bundle);
}
