// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Pairing a remote staging machine (docs/design/network-edge-and-staging-sites.md, "Remote
//! staging: design (phase 2)"): it joins once with its token and its first bundle key; results
//! bundles verify against its keys through a rotation (the old key accepted while retiring,
//! refused once retired or revoked); revoking the machine ends its sign-in and every key. Needs
//! `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder().method(method).uri(uri);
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

/// A results bundle from the machine, signed with `key` under `kid`, numbered `n`.
fn bundle(staging: &str, kid: &str, key: &ed25519_dalek::SigningKey, n: u64) -> Vec<u8> {
    let m = mdm_bundle::Manifest {
        format: mdm_bundle::FORMAT,
        kind: mdm_bundle::Kind::Results,
        tenant: DEFAULT_TENANT_ID.to_string(),
        staging_id: staging.into(),
        number: n,
        acknowledged: 0,
        created: "2026-12-05T00:00:00Z".into(),
        tables: Default::default(),
        files: vec![],
        sender_version: None,
    };
    mdm_bundle::write(Vec::new(), &m, kid, key, |_| std::path::PathBuf::new()).unwrap()
}

async fn verifies(pool: &PgPool, staging: &str, b: &[u8]) -> Result<(), mdm_bundle::BundleError> {
    let id: uuid::Uuid = staging.parse().unwrap();
    let keys = mdm_db::staging_machines::bundle_keys(pool, DEFAULT_TENANT_ID, id)
        .await
        .unwrap();
    let tenant = DEFAULT_TENANT_ID.to_string();
    let dir = std::env::temp_dir().join(format!("mdm-staging-pair-{}", uuid::Uuid::new_v4()));
    mdm_bundle::read(
        b,
        &mdm_bundle::Expect {
            kind: mdm_bundle::Kind::Results,
            tenant: &tenant,
            staging_id: staging,
            last_number: 0,
            keys: &keys,
        },
        &dir,
    )
    .map(|_| ())
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_staging_machine_pairs_and_rotates_its_bundle_key(pool: PgPool) {
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    let (s, b) = send(
        &admin,
        Method::POST,
        "/api/v1/staging-machines",
        Some(ADMIN),
        Some(json!({"name": "dmz-1"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let token = b["join_token"].as_str().unwrap().to_string();
    assert!(token.starts_with("mdmstj"));

    let k1 = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let pk = |k: &ed25519_dalek::SigningKey| hex::encode(k.verifying_key().as_bytes());
    // A bad key is refused; then joining works once.
    let (s, _) = send(
        &device,
        Method::POST,
        "/staging/v1/join",
        None,
        Some(json!({"token": token, "bundle_key": {"kid": "k1", "public_key": "00"}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, j) = send(
        &device,
        Method::POST,
        "/staging/v1/join",
        None,
        Some(json!({"token": token, "bundle_key": {"kid": "k1", "public_key": pk(&k1)}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{j}");
    let cred = j["credential"].as_str().unwrap().to_string();
    let staging = j["staging_id"].as_str().unwrap().to_string();
    let (s, _) = send(
        &device,
        Method::POST,
        "/staging/v1/join",
        None,
        Some(json!({"token": token, "bundle_key": {"kid": "k1", "public_key": pk(&k1)}})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "single use");
    // Results signed with its key verify; with any other key they don't.
    assert!(verifies(&pool, &staging, &bundle(&staging, "k1", &k1, 1))
        .await
        .is_ok());
    let stranger = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    assert!(
        verifies(&pool, &staging, &bundle(&staging, "k1", &stranger, 1))
            .await
            .is_err()
    );

    // Rotation: announce k2, switch; k1 still accepted while retiring, then not once retired.
    let k2 = ed25519_dalek::SigningKey::from_bytes(&[2; 32]);
    let (s, _) = send(
        &device,
        Method::POST,
        "/staging/v1/keys",
        Some(&cred),
        Some(json!({"kid": "k2", "public_key": pk(&k2)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = send(
        &device,
        Method::POST,
        "/staging/v1/keys",
        Some(&cred),
        Some(json!({"kid": "k1", "public_key": pk(&k2)})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "a kid is never reused");
    let (s, _) = send(
        &device,
        Method::POST,
        "/staging/v1/keys/k2/activate",
        Some(&cred),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(verifies(&pool, &staging, &bundle(&staging, "k2", &k2, 2))
        .await
        .is_ok());
    assert!(
        verifies(&pool, &staging, &bundle(&staging, "k1", &k1, 2))
            .await
            .is_ok(),
        "overlap"
    );
    sqlx::query(
        "UPDATE staging_keys SET activated_at = now() - interval '8 days' WHERE kid = 'k2'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        mdm_db::staging_machines::retire_old_keys(&pool, 7)
            .await
            .unwrap(),
        1
    );
    assert!(matches!(
        verifies(&pool, &staging, &bundle(&staging, "k1", &k1, 3)).await,
        Err(mdm_bundle::BundleError::UnknownKey(_))
    ));
    let (_, l) = send(
        &admin,
        Method::GET,
        "/api/v1/staging-machines",
        Some(ADMIN),
        None,
    )
    .await;
    let keys: Vec<(String, String)> = l["items"][0]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            (
                k["kid"].as_str().unwrap().into(),
                k["status"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert_eq!(
        keys,
        [
            ("k1".into(), "retired".into()),
            ("k2".into(), "active".into())
        ]
    );

    // An admin revokes a key at once, then the whole machine.
    let (s, _) = send(
        &admin,
        Method::DELETE,
        &format!("/api/v1/staging-machines/{staging}/keys/k2"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(verifies(&pool, &staging, &bundle(&staging, "k2", &k2, 4))
        .await
        .is_err());
    let (s, _) = send(
        &admin,
        Method::DELETE,
        &format!("/api/v1/staging-machines/{staging}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = send(
        &device,
        Method::POST,
        "/staging/v1/keys",
        Some(&cred),
        Some(json!({"kid": "k3", "public_key": pk(&k2)})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Without a credential: the quiet 404.
    let (s, _) = send(
        &device,
        Method::POST,
        "/staging/v1/keys",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_air_gapped_machine_joins_from_its_setup_and_request_files(pool: PgPool) {
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let add = |name: &'static str| {
        let admin = admin.clone();
        async move {
            let (s, b) = send(
                &admin,
                Method::POST,
                "/api/v1/staging-machines",
                Some(ADMIN),
                Some(json!({"name": name})),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{b}");
            b
        }
    };
    let a = add("vault-a").await;
    let other = add("vault-b").await;
    // The setup file: everything the machine needs, with its one-time token.
    let setup = &a["setup"];
    assert_eq!(setup["setup_format"], 1);
    assert_eq!(setup["staging_id"], a["machine"]["id"]);
    assert_eq!(setup["join_token"], a["join_token"]);
    assert!(setup["trust_roots"].is_array());
    let id = a["machine"]["id"].as_str().unwrap().to_string();

    // A new token replaces the old one.
    let (s, n) = send(
        &admin,
        Method::POST,
        &format!("/api/v1/staging-machines/{id}/join-token"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let token = n["setup"]["join_token"].as_str().unwrap().to_string();
    assert_ne!(token, a["join_token"].as_str().unwrap());

    let k = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
    let request = |token: &str| {
        json!({"token": token, "version": "26.12.5",
               "bundle_key": {"kid": "vault-a-1", "public_key": hex::encode(k.verifying_key().as_bytes())}})
    };
    let uri = format!("/api/v1/staging-machines/{id}/join");
    for bad in [
        a["join_token"].as_str().unwrap(),
        other["join_token"].as_str().unwrap(),
    ] {
        let (s, _) = send(&admin, Method::POST, &uri, Some(ADMIN), Some(request(bad))).await;
        assert_eq!(
            s,
            StatusCode::BAD_REQUEST,
            "old token, or another machine's"
        );
    }
    let (s, j) = send(
        &admin,
        Method::POST,
        &uri,
        Some(ADMIN),
        Some(request(&token)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert_eq!(j["machine"]["status"], "active");
    assert_eq!(j["machine"]["version"], "26.12.5");
    // Used once; the other machine is still waiting for its own.
    let (s, _) = send(
        &admin,
        Method::POST,
        &uri,
        Some(ADMIN),
        Some(request(&token)),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, l) = send(
        &admin,
        Method::GET,
        "/api/v1/staging-machines",
        Some(ADMIN),
        None,
    )
    .await;
    let status: Vec<(String, String)> = l["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["name"].as_str().unwrap().into(),
                m["status"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert_eq!(
        status,
        [
            ("vault-a".into(), "active".into()),
            ("vault-b".into(), "pending".into())
        ]
    );
    assert_eq!(l["items"][0]["keys"][0]["kid"], "vault-a-1");
}
