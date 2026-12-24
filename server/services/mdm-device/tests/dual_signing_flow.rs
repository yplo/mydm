// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Dual signing with ML-DSA-65 end to end (docs/contracts/v1.md §29): an ML-DSA root and ML-DSA
//! policy and command keys beside the Ed25519 ones, a key manifest signed by both roots that
//! requires ML-DSA, policies and group manifests that reach the device with both signatures, the
//! guard that refuses to require ML-DSA before every signer has a key, and the revocation guard
//! per algorithm. A device that only knows Ed25519 keeps verifying the same envelopes.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    api::{EnrollResponse, SyncResponse},
    envelope::{b64, Envelope, KeyManifest, TrustStore, VerifyError},
    keys::PayloadType,
    pq::{MlDsaKey, ALG},
};
use mdm_signer::Kek;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder().method(m).uri(uri);
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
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
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn adm(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(app, m, uri, Some(ADMIN), body).await
}

/// Sign a drafted manifest offline with the Ed25519 root and, when given, the ML-DSA root.
fn sign_manifest(
    m: &KeyManifest,
    root: &SigningKey,
    root_kid: &str,
    pq: Option<(&MlDsaKey, &str)>,
) -> Envelope {
    let mut env = Envelope::sign(PayloadType::KeyManifest, root_kid, root, m).unwrap();
    if let Some((k, kid)) = pq {
        env.add_mldsa(kid, k).unwrap();
    }
    env
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn dual_signed_policies_reach_the_device(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(
            pool.clone(),
            mdm_core::DEFAULT_TENANT_ID,
            &[ADMIN.to_string()],
        )
        .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );

    // Classic setup first: Ed25519 root, policy and command keys, manifest v1.
    let root = SigningKey::from_bytes(&[7; 32]);
    let (s, v) = adm(
        &admin,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": b64(root.verifying_key().as_bytes())})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut classic = vec![];
    for role in ["policy", "command"] {
        let (s, v) = adm(
            &admin,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        assert_eq!(v["algorithm"], "ed25519");
        classic.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, d) = adm(&admin, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m1: KeyManifest = serde_json::from_value(d).unwrap();
    let (s, v) = adm(
        &admin,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": sign_manifest(&m1, &root, &root_kid, None)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in &classic {
        let (s, v) = adm(
            &admin,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }

    // Enroll a device now: it holds manifest v1 (Ed25519 only).
    let (_, group) = adm(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Lab"})),
    )
    .await;
    let gid = group["id"].as_str().unwrap().to_string();
    let (_, tok) = adm(
        &admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let (s, e) = call(
        &device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(
            json!({"token": tok["token"], "platform": "linux", "serial": "PQ1", "hostname": "pq1"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let e: EnrollResponse = serde_json::from_value(e).unwrap();
    let mut trust = TrustStore::new(e.tenant_id, e.trust_roots.clone());
    trust
        .accept_manifest(e.key_manifest.as_ref().unwrap())
        .unwrap();
    // A device that never learns about ML-DSA (keeps v1 and ignores `sigs`).
    let older = trust.clone();

    // A policy published before any ML-DSA key exists: Ed25519 only, backfilled later.
    let (_, early) = adm(
        &admin,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Early"})),
    )
    .await;
    let early_id = early["id"].as_str().unwrap().to_string();
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{early_id}/versions"),
        Some(json!({"settings": [{"type": "linux.sysctl@1", "value": {"values": {"kernel.dmesg_restrict": "1"}}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // Requiring ML-DSA before there are ML-DSA keys is refused.
    let (s, v) = adm(
        &admin,
        Method::GET,
        "/api/v1/key-manifests/draft?require_algs=ml-dsa-65",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("ML-DSA-65 trust root"), "{v}");

    // ML-DSA root (offline) and ML-DSA policy and command keys (online).
    let pq_root = MlDsaKey::from_seed(&[9; 32]);
    let (s, v) = adm(
        &admin,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": b64(&pq_root.public_key()), "algorithm": ALG})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        v["status"], "next",
        "an ML-DSA root is never the first, active one"
    );
    let pq_root_kid = v["kid"].as_str().unwrap().to_string();
    // An ML-DSA key can't be registered as Ed25519.
    let (s, _) = adm(
        &admin,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": b64(&pq_root.public_key())})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut pq_keys = vec![];
    for role in ["policy", "command"] {
        let (s, v) = adm(
            &admin,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role, "algorithm": ALG})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        assert_eq!(v["algorithm"], ALG);
        pq_keys.push(v["kid"].as_str().unwrap().to_string());
    }
    let (s, _) = adm(
        &admin,
        Method::POST,
        "/api/v1/keys",
        Some(json!({"role": "vault", "algorithm": ALG})),
    )
    .await;
    assert_ne!(s, StatusCode::CREATED, "vault keys stay X25519");

    // Manifest v2 announces them (keys are activated only once a manifest lists them).
    let (s, d) = adm(&admin, Method::GET, "/api/v1/key-manifests/draft", None).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    let m2: KeyManifest = serde_json::from_value(d).unwrap();
    assert!(m2.require_algs.is_empty());
    assert!(m2.trust_roots.iter().any(|r| r.alg == ALG));
    let env2 = sign_manifest(&m2, &root, &root_kid, Some((&pq_root, &pq_root_kid)));
    let (s, v) = adm(
        &admin,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env2})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // Requiring ML-DSA while its keys are only announced is refused: the signer adds ML-DSA
    // signatures only with active keys, so devices would refuse everything signed meanwhile.
    let (s, v) = adm(
        &admin,
        Method::GET,
        "/api/v1/key-manifests/draft?require_algs=ml-dsa-65",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("activate"), "{v}");
    for kid in pq_keys.iter().chain([&pq_root_kid]) {
        let (s, v) = adm(
            &admin,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    // Both an Ed25519 and an ML-DSA policy key are active at once.
    let (_, keys) = adm(&admin, Method::GET, "/api/v1/keys", None).await;
    let active_policy: Vec<&Value> = keys
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["role"] == "policy" && k["status"] == "active")
        .collect();
    assert_eq!(active_policy.len(), 2, "{keys}");

    // Manifest v3 requires ML-DSA; signed by both roots, accepted (the held v2 requires nothing).
    let (s, d) = adm(
        &admin,
        Method::GET,
        "/api/v1/key-manifests/draft?require_algs=ml-dsa-65",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    let m3: KeyManifest = serde_json::from_value(d).unwrap();
    assert_eq!(m3.require_algs, vec![ALG.to_string()]);
    let (s, v) = adm(
        &admin,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": sign_manifest(&m3, &root, &root_kid, Some((&pq_root, &pq_root_kid)))})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // A manifest v4 signed by the Ed25519 root alone is refused now (v3 requires ML-DSA).
    let (_, d) = adm(&admin, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m4: KeyManifest = serde_json::from_value(d).unwrap();
    assert_eq!(m4.require_algs, vec![ALG.to_string()], "kept from v3");
    let (s, v) = adm(
        &admin,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": sign_manifest(&m4, &root, &root_kid, None)})),
    )
    .await;
    assert!(s.is_client_error(), "{s} {v}");

    // A policy reaches the device with both signatures.
    let (_, p) = adm(
        &admin,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "PQ"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "linux.sysctl@1", "value": {"values": {"kernel.kptr_restrict": "2"}}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = adm(
        &admin,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(
            json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10},
                                    {"policy_id": early_id, "version": 1, "priority": 5}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let uri = format!("/device/v1/sync?km={}", trust.manifest_version());
    let (s, r) = call(&device, Method::GET, &uri, Some(&e.device_credential), None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let r: SyncResponse = serde_json::from_value(r).unwrap();
    for m in &r.key_manifests {
        trust.accept_manifest(m).unwrap();
    }
    assert_eq!(trust.manifest_version(), 3);
    let now = Utc::now();
    assert_eq!(r.policies.len(), 2);
    // Every envelope carries both signatures, the early policy through the backfill.
    for env in r.group_manifests.iter().chain(&r.policies) {
        assert_eq!(env.sigs.len(), 1, "dual-signed");
        assert_eq!(env.sigs[0].alg, ALG);
        trust.verify(env, now).unwrap();
        // The older device still verifies the Ed25519 signature.
        older.verify(env, now).unwrap();
        // Without the ML-DSA signature, the new device refuses it.
        let mut stripped = env.clone();
        stripped.sigs.clear();
        assert_eq!(
            trust.verify(&stripped, now),
            Err(VerifyError::MissingSignature(ALG.into()))
        );
    }

    // The ML-DSA policy key can't be revoked without a replacement of the same algorithm.
    let pq_policy = &pq_keys[0];
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/keys/{pq_policy}/revoke"),
        Some(json!({"reason": "test"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/keys/{pq_policy}/revoke"),
        Some(json!({"reason": "test", "replacement_kid": classic[0]})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "an Ed25519 key can't replace an ML-DSA one: {v}"
    );
}
