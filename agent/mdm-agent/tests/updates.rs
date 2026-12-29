// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Agent and server updates from the console (PLAN.md, "Agent and server updates from the
//! console") against the real server code: agent packages listed in the publisher's signed index
//! and bundled in the image, copied into the content store only when an install script asks for
//! one or a signed release names it; manual rollout with Update now (the `update_agent` command);
//! a halted release offered to no one; and a server image approved for the host updater.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::{agent, plugins, state::Store, sys::FakeSys};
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
    let root_kid = v["kid"].as_str().unwrap().to_string();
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
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, root, &m).unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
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

async fn get(server: &str, path: &str) -> (u16, Vec<u8>) {
    let r = reqwest::get(format!("{server}{path}")).await.unwrap();
    (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn bundled_packages_rollout_and_server_update(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    mdm_agent::net::install_crypto();
    let arch = std::env::consts::ARCH;
    let other_arch = if arch == "aarch64" {
        "x86_64"
    } else {
        "aarch64"
    };
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let blobs = std::env::temp_dir().join(format!("mdm-blobs-{}", uuid::Uuid::new_v4()));

    // The image's bundle: two agent packages of 99.0.0 and an index signed by the publisher,
    // whose key is pinned in agent_source.keys.
    let bundle = std::env::temp_dir().join(format!("mdm-bundle-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&bundle).unwrap();
    let deb = b"!<arch>\nagent 99 for this arch".to_vec();
    let other = b"!<arch>\nagent 99 for another arch".to_vec();
    std::fs::write(bundle.join("mydm-agent_99.0.0_this.deb"), &deb).unwrap();
    std::fs::write(bundle.join("mydm-agent_99.0.0_arm64.deb"), &other).unwrap();
    let sha = |b: &[u8]| hex::encode(sha2::Sha256::digest(b));
    let now = chrono::Utc::now();
    let index = json!({
        "format": "agent_index@1", "serial": 3,
        "published_at": now, "expires_at": now + chrono::Duration::days(30),
        "agents": [{"version": "99.0.0", "packages": [
            {"flavour": format!("deb-{arch}"), "sha256": sha(&deb), "size": deb.len(), "url": "mydm-agent_99.0.0_this.deb",
             "platform": "linux", "arch": arch,
             "supports": [{"id": "debian", "name": "Debian", "min_version": "12"}]},
            {"flavour": format!("deb-{other_arch}"), "sha256": sha(&other), "size": other.len(), "url": "mydm-agent_99.0.0_arm64.deb"},
        ]}],
        "server": [{"version": "99.0.0", "image": "ghcr.io/example/mydm",
                    "digest": format!("sha256:{}", "d".repeat(64)), "notes": "test"}],
    });
    let index_bytes = serde_json::to_vec(&index).unwrap();
    let publisher = SigningKey::from_bytes(&[5; 32]);
    let sig = mdm_core::updates::sign_index(&index_bytes, "index-1", &publisher);
    std::fs::write(bundle.join("agent-index.json"), &index_bytes).unwrap();
    std::fs::write(
        bundle.join("agent-index.json.sig"),
        serde_json::to_vec(&sig).unwrap(),
    )
    .unwrap();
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

    // Settings first (each service caches them for a few seconds): the pinned publisher key and
    // manual rollout.
    let (s, v) = admin(
        &api,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {
            "agent_source.keys": format!("index-1:{}", mdm_core::envelope::b64(publisher.verifying_key().as_bytes())),
            "agent_updates.mode": "manual",
        }})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    mdm_api::agent_updates::spawn_bundle(state.clone());
    // The bundled index is registered: both packages listed, none stored.
    let mut listed = Value::Null;
    for _ in 0..50 {
        let (_, o) = admin(&api, Method::GET, "/api/v1/agent-updates", None).await;
        if o["packages"].as_array().is_some_and(|p| p.len() == 2) && !o["source"].is_null() {
            listed = o;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        listed["packages"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["state"] == "available"),
        "{listed}"
    );
    assert_eq!(listed["source"]["url"], "bundle", "{listed}");
    // What the index says about supported systems is shown; a package without it shows none.
    for p in listed["packages"].as_array().unwrap() {
        if p["sha256"] == sha(&deb) {
            assert_eq!(p["supports"][0]["name"], "Debian", "{p}");
            assert_eq!(p["supports"][0]["min_version"], "12", "{p}");
        } else {
            assert!(p["supports"].as_array().is_none_or(Vec::is_empty), "{p}");
        }
    }

    // The install script names the new architecture's package; the first download fetches it.
    let (s, script) = get(&server, "/mdm/install.sh").await;
    assert_eq!(s, 200);
    assert!(String::from_utf8_lossy(&script).contains(&sha(&other)));
    let (s, body) = get(&server, &format!("/mdm/agent/{}", sha(&other))).await;
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body, other);
    // Not listed and not uploaded: still 404.
    assert_eq!(
        get(&server, &format!("/mdm/agent/{}", "e".repeat(64)))
            .await
            .0,
        404
    );

    // A release signed from the index alone (no upload): accepted, and its package fetched.
    let rel = mdm_core::release::AgentRelease {
        format: mdm_core::release::RELEASE_FORMAT.into(),
        tenant_id: DEFAULT_TENANT_ID,
        version: "99.0.0".into(),
        issued_at: now,
        expires_at: now + chrono::Duration::days(30),
        packages: vec![mdm_core::release::ReleasePackage {
            flavour: format!("deb-{arch}"),
            sha256: sha(&deb),
            size: deb.len() as u64,
            os: vec![],
        }],
        notes: None,
    };
    let env = Envelope::sign(PayloadType::AgentRelease, &rkid, &release, &rel).unwrap();
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/agent-releases/signed",
        Some(json!({ "envelope": env })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut cached = false;
    for _ in 0..100 {
        let (_, o) = admin(&api, Method::GET, "/api/v1/agent-updates", None).await;
        cached = o["packages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["sha256"] == sha(&deb).as_str() && p["state"] == "cached");
        if cached {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(cached, "the release's package was copied from the bundle");

    // Enroll a Debian-packaged agent.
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
    let plugins = plugins::all();
    // Manual rollout: the release is not offered.
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let st = store.load().unwrap().unwrap();
    assert!(st.update.pending.is_none(), "manual mode: no update yet");
    let device_id = st.device_id;

    // Update now: a target and an update_agent command; the next round updates at once even
    // though the agent checked less than an hour ago.
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/agent-updates/now",
        Some(json!({"version": "99.0.0", "device_ids": [device_id]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["commands_sent"], 1, "{v}");
    let (_, cmds) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{device_id}/commands"),
        None,
    )
    .await;
    assert!(
        cmds.to_string().contains("update_agent"),
        "the agent lists the capability, so it gets update_agent: {cmds}"
    );
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let st = store.load().unwrap().unwrap();
    assert_eq!(
        st.update.pending.as_ref().map(|p| p.to.as_str()),
        Some("99.0.0")
    );
    assert_eq!(
        std::fs::read(dir.join("update").join("mydm-agent-99.0.0.deb")).unwrap(),
        deb
    );

    // Halted: offered to no one, not even with the Update now target.
    let (s, _) = admin(
        &api,
        Method::POST,
        "/api/v1/agent-updates/releases/99.0.0/halt",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/agent-updates/now",
        Some(json!({"version": "99.0.0", "device_ids": [device_id]})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    // Server update: the bundled index lists server 99.0.0; an Owner approves it, the host
    // updater picks it up and reports.
    let (s, su) = admin(&api, Method::GET, "/api/v1/server-update", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(su["available"]["version"], "99.0.0", "{su}");
    let (_, plan) = admin(&api, Method::GET, "/api/v1/server-update/plan", None).await;
    assert!(
        plan["update"].is_null(),
        "manual mode: nothing until approved"
    );
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/server-update",
        Some(json!({"version": "99.0.0"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, plan) = admin(&api, Method::GET, "/api/v1/server-update/plan", None).await;
    let id = plan["update"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        plan["update"]["digest"],
        format!("sha256:{}", "d".repeat(64))
    );
    // Only between `started` and the final report does the server count as being updated (the
    // version is readable without a credential then, for the older host updater).
    let running = || async {
        mdm_api::agent_updates::host_update_running(&state)
            .await
            .unwrap()
    };
    assert!(!running().await, "approved is not started");
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/server-update/{id}/report"),
        Some(json!({"status": "started"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(running().await);
    for (status, code) in [("done", StatusCode::OK), ("failed", StatusCode::CONFLICT)] {
        let (s, v) = admin(
            &api,
            Method::POST,
            &format!("/api/v1/server-update/{id}/report"),
            Some(json!({"status": status, "message": "test"})),
        )
        .await;
        assert_eq!(s, code, "{status}: {v}");
    }
    let (_, plan) = admin(&api, Method::GET, "/api/v1/server-update/plan", None).await;
    assert!(
        plan["update"].is_null(),
        "a finished update is not offered again"
    );
    assert!(!running().await);
    // Not one the index lists: refused.
    let (s, _) = admin(
        &api,
        Method::POST,
        "/api/v1/server-update",
        Some(json!({"version": "98.0.0"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // An approval of a version this server is already past (it was updated by hand) is never handed
    // to the host updater, and closed at the next start; a newer one stays open.
    let running_version = mdm_api::agent_updates::SERVER_VERSION;
    let approve = |version: &'static str| {
        let pool = pool.clone();
        async move {
            let mut c = pool.acquire().await.unwrap();
            mdm_db::agent_updates::add_server_update(
                &mut c,
                DEFAULT_TENANT_ID,
                version,
                "example.org/mydm",
                "sha256:0",
                "0.0.0",
                false,
                "user:test",
            )
            .await
            .unwrap()
            .id
            .to_string()
        }
    };
    for old in ["0.0.1", running_version] {
        let id = approve(old).await;
        let (_, plan) = admin(&api, Method::GET, "/api/v1/server-update/plan", None).await;
        assert!(plan["update"].is_null(), "{old}: {plan}");
        assert_eq!(
            mdm_api::agent_updates::supersede_outdated(&state)
                .await
                .unwrap(),
            1
        );
        let (_, su) = admin(&api, Method::GET, "/api/v1/server-update", None).await;
        assert_eq!(su["requests"][0]["id"], id.as_str());
        assert_eq!(su["requests"][0]["status"], "superseded", "{su}");
    }
    let id = approve("99.0.0").await;
    assert_eq!(
        mdm_api::agent_updates::supersede_outdated(&state)
            .await
            .unwrap(),
        0
    );
    let (_, plan) = admin(&api, Method::GET, "/api/v1/server-update/plan", None).await;
    assert_eq!(plan["update"]["id"], id.as_str(), "{plan}");

    // An offline bundle uploaded in the console: a tar of the same signed index and packages is
    // accepted; one whose index another key signed is refused.
    let tar_with = |sig: &mdm_core::updates::IndexSignature, pq_sig: Option<&[u8]>| {
        let mut b = tar::Builder::new(Vec::new());
        let mut add = |name: &str, data: &[u8]| {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, name, data).unwrap();
        };
        add("agent-index.json", &index_bytes);
        add("agent-index.json.sig", &serde_json::to_vec(sig).unwrap());
        if let Some(s) = pq_sig {
            add("agent-index.json.pq.sig", s);
        }
        add("mydm-agent_99.0.0_this.deb", &deb);
        add("mydm-agent_99.0.0_arm64.deb", &other);
        b.into_inner().unwrap()
    };
    let tar_of = |sig: &mdm_core::updates::IndexSignature| tar_with(sig, None);
    let upload = |bytes: Vec<u8>| {
        let api = api.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agent-source/bundle")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
                .header(header::CONTENT_TYPE, "application/x-tar")
                .body(Body::from(bytes))
                .unwrap();
            let resp = api.oneshot(req).await.unwrap();
            let s = resp.status();
            let b = resp.into_body().collect().await.unwrap().to_bytes();
            (
                s,
                serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null),
            )
        }
    };
    let (s, v) = upload(tar_of(&sig)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["stored"].as_array().unwrap().len(), 2, "{v}");
    let forged =
        mdm_core::updates::sign_index(&index_bytes, "index-1", &SigningKey::from_bytes(&[6; 32]));
    let (s, v) = upload(tar_of(&forged)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    // An ML-DSA publisher key pinned (security path): a bundle with the Ed25519 signature alone,
    // as an attacker who strips the second one would send it, is refused, uploaded or in the image.
    let pq = mdm_core::pq::MlDsaKey::from_seed(&[15; 32]);
    let (s, v) = admin(
        &api,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {
            "agent_source.pq_keys": format!("index-pq-1:{}", mdm_core::envelope::b64(&pq.public_key())),
        }})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, o) = admin(&api, Method::GET, "/api/v1/agent-updates", None).await;
    assert_eq!(o["settings"]["source_pq_keys_set"], true, "{o}");
    let (s, v) = upload(tar_of(&sig)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("agent-index.json.pq.sig"), "{v}");
    let e = mdm_api::agent_updates::register_bundle(&state)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("agent-index.json.pq.sig"), "{e}");
    let second = |k: &mdm_core::pq::MlDsaKey| {
        serde_json::to_vec(&mdm_core::updates::sign_index_pq(
            &index_bytes,
            "index-pq-1",
            k,
        ))
        .unwrap()
    };
    let wrong = second(&mdm_core::pq::MlDsaKey::from_seed(&[16; 32]));
    let (s, v) = upload(tar_with(&sig, Some(&wrong))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let good = second(&pq);
    // Both keys are checked: a good second signature doesn't make up for a forged first one.
    let (s, v) = upload(tar_with(&forged, Some(&good))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = upload(tar_with(&sig, Some(&good))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    std::fs::write(bundle.join("agent-index.json.pq.sig"), &good).unwrap();
    mdm_api::agent_updates::register_bundle(&state)
        .await
        .unwrap();

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&blobs);
    let _ = std::fs::remove_dir_all(&bundle);
}

/// Trial, then promotion, then everyone (PLAN.md, "Agent and server updates from the console":
/// trial, A/B and gradual deployment): only the trial group's device is offered a new release;
/// after the trial passes the release waits for Promote; then the rest of the fleet gets it.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn trial_group_first_then_promotion(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    mdm_agent::net::install_crypto();
    let arch = std::env::consts::ARCH;
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let blobs = std::env::temp_dir().join(format!("mdm-blobs-{}", uuid::Uuid::new_v4()));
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
    let release = SigningKey::from_bytes(&[9; 32]);
    let rkid = signing(&api, &SigningKey::from_bytes(&[7; 32]), &release).await;

    // Groups: a trial group and everyone else. Settings before any device call (cached).
    let mut gid = vec![];
    for name in ["Pilot", "Office"] {
        let (s, g) = admin(
            &api,
            Method::POST,
            "/api/v1/device-groups",
            Some(json!({"name": name})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{g}");
        gid.push(g["id"].as_str().unwrap().to_string());
    }
    let (s, v) = admin(
        &api,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {
            "agent_updates.trial_group": "Pilot",
            "agent_updates.trial_hours": 0,
            "agent_updates.trial_min_devices": 1,
            "agent_updates.require_promotion": true,
        }})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // The package, uploaded as an agent release, and the signed release.
    let pkg = mdm_pkginfo::build::deb("mydm-agent", "99.0.0", "amd64");
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/api/v1/agent-releases/desktop?package=deb&arch={arch}&version=99.0.0"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(pkg.clone()))
        .unwrap();
    let resp = api.clone().oneshot(req).await.unwrap();
    let code = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        code,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let now = chrono::Utc::now();
    let rel = mdm_core::release::AgentRelease {
        format: mdm_core::release::RELEASE_FORMAT.into(),
        tenant_id: DEFAULT_TENANT_ID,
        version: "99.0.0".into(),
        issued_at: now,
        expires_at: now + chrono::Duration::days(30),
        packages: vec![mdm_core::release::ReleasePackage {
            flavour: format!("deb-{arch}"),
            sha256: hex::encode(sha2::Sha256::digest(&pkg)),
            size: pkg.len() as u64,
            os: vec![],
        }],
        notes: None,
    };
    let env = Envelope::sign(PayloadType::AgentRelease, &rkid, &release, &rel).unwrap();
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/agent-releases/signed",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // Two Debian agents: one in the trial group, one not.
    let mut agents = vec![];
    for g in &gid {
        let (_, t) = admin(
            &api,
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(json!({"platform": "linux", "device_group_id": g})),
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
        agents.push((dir, store, sys));
    }
    let plugins = plugins::all();
    // Recheck now (the agents check at most hourly) and say whether an update started.
    let round = |i: usize| {
        let (_, store, sys) = &agents[i];
        let mut st = store.load().unwrap().unwrap();
        st.update.checked_at = None;
        store.save(&st).unwrap();
        let plugins = &plugins;
        async move {
            agent::round(store, sys, plugins).await.unwrap();
            store.load().unwrap().unwrap().update.pending.map(|p| p.to)
        }
    };
    let phase = |o: &Value| {
        o["releases"][0]["rollout"]["phase"]
            .as_str()
            .map(String::from)
    };

    // Trial: only the pilot device.
    mdm_api::agent_updates::rollout_round(&state).await.unwrap();
    let (_, o) = admin(&api, Method::GET, "/api/v1/agent-updates", None).await;
    assert_eq!(phase(&o).as_deref(), Some("trial"), "{o}");
    assert_eq!(round(1).await, None, "not in the trial group");
    assert_eq!(
        round(0).await.as_deref(),
        Some("99.0.0"),
        "trial group first"
    );

    // The pilot device now runs it (its next check-in says so): the trial passes and waits for
    // Promote; the office device still gets nothing.
    let pilot = agents[0].1.load().unwrap().unwrap().device_id;
    sqlx::query("UPDATE devices SET agent_version = '99.0.0' WHERE id = $1")
        .bind(pilot)
        .execute(&pool)
        .await
        .unwrap();
    mdm_api::agent_updates::rollout_round(&state).await.unwrap();
    let (_, o) = admin(&api, Method::GET, "/api/v1/agent-updates", None).await;
    assert_eq!(phase(&o).as_deref(), Some("awaiting_promotion"), "{o}");
    assert_eq!(
        o["releases"][0]["rollout"]["stats"]["trial_updated"], 1,
        "{o}"
    );
    assert_eq!(round(1).await, None, "waiting for Promote");

    // Roll out now refuses nothing tracked and reports it.
    let (s, _) = admin(
        &api,
        Method::POST,
        "/api/v1/agent-updates/releases/98.0.0/rollout-now",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "not a tracked release");

    // Promote: gradual (no spread: everyone at once), then complete.
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/agent-updates/releases/99.0.0/promote",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["rollout"]["phase"], "gradual", "{v}");
    let (s, _) = admin(
        &api,
        Method::POST,
        "/api/v1/agent-updates/releases/99.0.0/promote",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "promoted once");
    assert_eq!(
        round(1).await.as_deref(),
        Some("99.0.0"),
        "everyone after Promote"
    );
    mdm_api::agent_updates::rollout_round(&state).await.unwrap();
    let (_, o) = admin(&api, Method::GET, "/api/v1/agent-updates", None).await;
    assert_eq!(phase(&o).as_deref(), Some("complete"), "{o}");

    for (dir, _, _) in &agents {
        let _ = std::fs::remove_dir_all(dir);
    }
    let _ = std::fs::remove_dir_all(&blobs);
}
