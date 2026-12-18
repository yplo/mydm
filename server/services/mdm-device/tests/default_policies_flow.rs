// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Built-in default policy per platform (`mdm_api::default_policies`): made on upgrade once a
//! policy key exists, published once, assigned to a default group per
//! platform that devices enrolled without a group join; devices with a group stay where they are;
//! neither the policy nor the group can be deleted.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_api::setup::{first_start, run_pending, DefaultFeeds};
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    DEFAULT_TENANT_ID,
};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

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

async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn token(admin: &Router, body: Value) -> String {
    let (s, v) = call(
        admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(body),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["token"].as_str().unwrap().to_string()
}

async fn enroll(
    pool: &PgPool,
    device: &Router,
    token: &str,
    platform: &str,
    hostname: &str,
) -> Option<Uuid> {
    let (s, v) = call(
        device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": token, "platform": platform, "hostname": hostname})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    sqlx::query_scalar::<_, Option<Uuid>>(
        "SELECT device_group_id FROM devices WHERE hostname = $1 ORDER BY enrolled_at DESC LIMIT 1",
    )
    .bind(hostname)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The offline ceremony of policy_flow.rs: trust root, policy and command keys, manifest v1.
async fn signing_keys(app: &Router) {
    let root = SigningKey::from_bytes(&[9; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (s, v) = call(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(ADMIN),
        Some(json!({"public_key": pk})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (s, v) = call(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(ADMIN),
            Some(json!({"role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (s, draft) = call(
        app,
        Method::GET,
        "/api/v1/key-manifests/draft",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{draft}");
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = call(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(ADMIN),
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        let (s, v) = call(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            Some(ADMIN),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn defaults_on_upgrade_and_for_new_devices(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let st =
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek);
    let admin = mdm_api::router(st.clone());
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()));

    // An existing installation from before the defaults: a group, a device in it and one
    // enrolled without a group (no policy at all, as before).
    let (s, lab) = call(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(ADMIN),
        Some(json!({"name": "Lab"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{lab}");
    let lab_id: Uuid = lab["id"].as_str().unwrap().parse().unwrap();
    let lab_token = token(
        &admin,
        json!({"platform": "windows", "device_group_id": lab_id, "max_uses": 5}),
    )
    .await;
    let open_token = token(&admin, json!({"max_uses": 5})).await;
    assert_eq!(
        enroll(&pool, &device, &lab_token, "windows", "pc-lab-1").await,
        Some(lab_id)
    );
    assert_eq!(
        enroll(&pool, &device, &open_token, "windows", "pc-old").await,
        None
    );

    // The upgrade: the step waits for a policy key.
    first_start(&st, DefaultFeeds::None, false).await.unwrap();
    assert!(run_pending(&st).await.unwrap(), "waits for a policy key");
    assert_eq!(count(&pool, "default_policies").await, 0);
    signing_keys(&admin).await;
    run_pending(&st).await.unwrap();
    let outcome: String =
        sqlx::query_scalar("SELECT outcome FROM setup_steps WHERE step = 'default_policies'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(outcome, "added");

    // One policy and group per platform, published once and assigned at priority 0.
    let rows: Vec<(String, Uuid, Uuid)> = sqlx::query_as(
        "SELECT platform, policy_id, device_group_id FROM default_policies ORDER BY platform",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let platforms: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(platforms, ["android", "freebsd", "linux", "windows"]);
    for (platform, policy, group) in &rows {
        let (version, priority): (i64, i32) = sqlx::query_as(
            "SELECT version, priority FROM group_policy_assignments WHERE group_id = $1 AND policy_id = $2",
        )
        .bind(group)
        .bind(policy)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("{platform}: {e}"));
        assert_eq!((version, priority), (1, 0), "{platform}");
        let (s, p) = call(
            &admin,
            Method::GET,
            &format!("/api/v1/policies/{policy}"),
            Some(ADMIN),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{p}");
        let p = if p.get("policy").is_some() {
            p["policy"].clone()
        } else {
            p
        };
        assert_eq!(p["default_platform"], json!(platform), "{p}");
    }
    let windows = rows.iter().find(|r| r.0 == "windows").unwrap();
    let env: Value =
        sqlx::query_scalar("SELECT envelope FROM policy_versions WHERE policy_id = $1")
            .bind(windows.1)
            .fetch_one(&pool)
            .await
            .unwrap();
    let env: Envelope = serde_json::from_value(env).unwrap();
    let pv: mdm_core::policy::PolicyVersion =
        mdm_core::envelope::parse_payload(&env.payload_bytes().unwrap()).unwrap();
    let types: Vec<&str> = pv
        .settings
        .iter()
        .map(|s| s.setting_type.as_str())
        .collect();
    assert_eq!(types, ["mdm.agent_ui@1", "mdm.agent_protection@1"]);
    assert_eq!(pv.settings[1].value["watchdog"], json!(true));

    // Devices that had a group, or none, are left where they were.
    let groups: Vec<(String, Option<Uuid>)> =
        sqlx::query_as("SELECT hostname, device_group_id FROM devices ORDER BY hostname")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        groups,
        vec![("pc-lab-1".into(), Some(lab_id)), ("pc-old".into(), None)]
    );

    // New devices: a token without a group puts them in their platform's default group; a token
    // with a group still wins.
    assert_eq!(
        enroll(&pool, &device, &open_token, "windows", "pc-new").await,
        Some(windows.2)
    );
    let linux = rows.iter().find(|r| r.0 == "linux").unwrap();
    assert_eq!(
        enroll(&pool, &device, &open_token, "linux", "tux-new").await,
        Some(linux.2)
    );
    assert_eq!(
        enroll(&pool, &device, &lab_token, "windows", "pc-lab-2").await,
        Some(lab_id)
    );

    // Nothing is made or published twice.
    let versions = count(&pool, "policy_versions").await;
    assert!(mdm_api::default_policies::ensure(&st).await.unwrap());
    assert_eq!(count(&pool, "policy_versions").await, versions);
    assert_eq!(count(&pool, "default_policies").await, 4);

    // Not lost by accident: neither the policy nor the group can be deleted.
    let (s, v) = call(
        &admin,
        Method::DELETE,
        &format!("/api/v1/policies/{}", windows.1),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let android = rows.iter().find(|r| r.0 == "android").unwrap();
    let (s, v) = call(
        &admin,
        Method::DELETE,
        &format!("/api/v1/device-groups/{}", android.2),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_new_installation_gets_them_and_stays_new(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // A server set up through the API alone (keys, no console account, no wizard): the defaults
    // come with the keys, and the installation still counts as new for the first-run wizard.
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let st =
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek);
    let admin = mdm_api::router(st.clone());
    first_start(&st, DefaultFeeds::None, false).await.unwrap();
    signing_keys(&admin).await;
    run_pending(&st).await.unwrap();
    assert_eq!(count(&pool, "default_policies").await, 4);
    assert_eq!(count(&pool, "policy_versions").await, 4);
    let mut conn = pool.acquire().await.unwrap();
    assert!(mdm_db::setup::is_fresh(&mut conn, DEFAULT_TENANT_ID)
        .await
        .unwrap());
}

/// The settings of a policy's latest version and that version.
async fn latest(pool: &PgPool, policy: Uuid) -> (i64, Vec<mdm_core::policy::Setting>) {
    let (version, env): (i64, Value) = sqlx::query_as(
        "SELECT version, envelope FROM policy_versions WHERE policy_id = $1 ORDER BY version DESC LIMIT 1",
    )
    .bind(policy)
    .fetch_one(pool)
    .await
    .unwrap();
    let env: Envelope = serde_json::from_value(env).unwrap();
    let pv: mdm_core::policy::PolicyVersion =
        mdm_core::envelope::parse_payload(&env.payload_bytes().unwrap()).unwrap();
    (version, pv.settings)
}

/// MyDM's ECDSA and RSA roots reach every device (owner, 16 Dec 2026): one roots policy, kept
/// current with the roots, on every group below any other policy (the default groups, custom
/// groups, and the group whose manifest devices without a group get). The default policies
/// drop the root settings they carried on the branch before (26.12.17 upgrade path).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn mydm_roots_reach_every_device(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let st =
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek);
    let admin = mdm_api::router(st.clone());
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()));
    first_start(&st, DefaultFeeds::None, false).await.unwrap();
    signing_keys(&admin).await;
    run_pending(&st).await.unwrap();
    let rows: Vec<(String, Uuid, Uuid)> = sqlx::query_as(
        "SELECT platform, policy_id, device_group_id FROM default_policies ORDER BY platform",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let policy = |p: &str| rows.iter().find(|r| r.0 == p).unwrap().clone();

    // A custom group with a device, and a device from before the defaults without a group.
    let (s, lab) = call(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(ADMIN),
        Some(json!({"name": "Lab"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{lab}");
    let lab_id: Uuid = lab["id"].as_str().unwrap().parse().unwrap();
    let lab_token = token(
        &admin,
        json!({"platform": "linux", "device_group_id": lab_id, "max_uses": 5}),
    )
    .await;
    assert_eq!(
        enroll(&pool, &device, &lab_token, "linux", "tux-lab").await,
        Some(lab_id)
    );
    let open_token = token(&admin, json!({"max_uses": 5})).await;
    enroll(&pool, &device, &open_token, "windows", "pc-old").await;
    let old: Uuid = sqlx::query_scalar(
        "UPDATE devices SET device_group_id = NULL WHERE hostname = 'pc-old' RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    // A default policy as the branch before published it, with a root in its trust store.
    let (ec, _) = mdm_pki::new_root("Example ECDSA Root", 20).unwrap();
    let b64 = |d: &[u8]| -> String {
        mdm_pki::der_to_pem(d)
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect()
    };
    let (_, win_policy, win_group) = policy("windows");
    let (_, mut old_settings) = latest(&pool, win_policy).await;
    old_settings.push(
        serde_json::from_value(json!({
            "type": "desktop.ca_certificates@1",
            "id": mdm_api::default_policies::ROOTS_ID,
            "platforms": ["windows"],
            "value": {"certificates": [{"name": "MyDM root ECDSA", "x509": b64(&ec), "store": "root"}]}
        }))
        .unwrap(),
    );
    {
        let mut tx = pool.begin().await.unwrap();
        let v = mdm_api::policy::sign_policy_version(
            &st,
            &mut tx,
            win_policy,
            old_settings,
            "system:setup",
        )
        .await
        .unwrap();
        mdm_api::policy::sign_group_assignments(
            &st,
            &mut tx,
            win_group,
            &[(win_policy, v.version, 0)],
            "system:setup",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let with_root = latest(&pool, win_policy).await.0;

    // No root yet: no roots policy.
    mdm_api::default_policies::sync_roots(&st).await.unwrap();
    assert_eq!(count(&pool, "root_policies").await, 0);

    let (rsa, _) = mdm_pki::new_root_for(
        "Example RSA Root",
        mdm_pki::Org::default(),
        mdm_pki::KeyType::Rsa4096,
        20,
    )
    .unwrap();
    for root in [&ec, &rsa] {
        let (s, v) = call(
            &admin,
            Method::POST,
            "/api/v1/pki/roots",
            Some(ADMIN),
            Some(json!({"certificate_pem": mdm_pki::der_to_pem(root)})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        assert_eq!(v["status"], "active", "{v}");
    }
    mdm_api::default_policies::sync_roots(&st).await.unwrap();
    let (root_policy, ungrouped): (Uuid, Uuid) =
        sqlx::query_as("SELECT policy_id, ungrouped_group_id FROM root_policies")
            .fetch_one(&pool)
            .await
            .unwrap();

    // The roots policy: both roots for Windows, Linux and FreeBSD, one setting per root for Android.
    let (version, settings) = latest(&pool, root_policy).await;
    let desk = settings
        .iter()
        .find(|s| s.id == mdm_api::default_policies::ROOTS_ID)
        .unwrap();
    assert_eq!(desk.setting_type, "desktop.ca_certificates@1");
    let names: Vec<&str> = desk.platforms.iter().map(|p| p.as_str()).collect();
    assert_eq!(names, ["windows", "linux", "freebsd"]);
    let certs: Vec<&str> = desk.value["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["x509"].as_str().unwrap())
        .collect();
    assert_eq!(certs, [b64(&ec), b64(&rsa)]);
    assert_eq!(
        settings
            .iter()
            .filter(|s| s.setting_type == "android.ca_certificate@1")
            .count(),
        2
    );

    // On every live group at the lowest priority, on its latest version.
    let groups: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM device_groups WHERE deleted_at IS NULL")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        groups.len(),
        6,
        "four default groups, Lab and devices without a group"
    );
    for g in &groups {
        let (v, prio): (i64, i32) = sqlx::query_as(
            "SELECT version, priority FROM group_policy_assignments WHERE group_id = $1 AND policy_id = $2",
        )
        .bind(g)
        .bind(root_policy)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((v, prio), (version, mdm_db::root_policy::PRIORITY));
    }

    // The default policy dropped its own root setting and kept the rest.
    let (v, settings) = latest(&pool, win_policy).await;
    assert_eq!(v, with_root + 1);
    assert!(!settings
        .iter()
        .any(|s| s.id == mdm_api::default_policies::ROOTS_ID));
    assert!(settings.iter().any(|s| s.setting_type == "mdm.agent_ui@1"));

    // The device without a group gets the roots: its effective policy has them, from the roots policy.
    let (s, eff) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{old}/effective-policy"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{eff}");
    let kept: Vec<&Value> = eff["settings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["id"] == mdm_api::default_policies::ROOTS_ID)
        .collect();
    assert_eq!(kept.len(), 1, "{eff}");
    assert_eq!(kept[0]["source"]["policy_id"], json!(root_policy));
    assert_eq!(kept[0]["source"]["managed"], json!(true));
    assert_eq!(
        mdm_db::root_policy::policy_group(&pool, DEFAULT_TENANT_ID, None)
            .await
            .unwrap(),
        Some(ungrouped)
    );

    // An admin's assignment change keeps the roots; a new group gets them with its first manifest.
    let (s, v) = call(
        &admin,
        Method::PUT,
        &format!("/api/v1/device-groups/{lab_id}/policies"),
        Some(ADMIN),
        Some(json!({"assignments": []})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["policy_id"] == json!(root_policy)),
        "{v}"
    );

    // Kept by the server: not published, renamed or deleted by hand; the group isn't deleted.
    let (s, v) = call(
        &admin,
        Method::DELETE,
        &format!("/api/v1/policies/{root_policy}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{root_policy}/versions"),
        Some(ADMIN),
        Some(json!({"settings": []})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = call(
        &admin,
        Method::DELETE,
        &format!("/api/v1/device-groups/{ungrouped}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    // Nothing new when nothing changed; a retired root leaves every group.
    let before = count(&pool, "policy_versions").await;
    mdm_api::default_policies::sync_roots(&st).await.unwrap();
    assert_eq!(count(&pool, "policy_versions").await, before);
    let rsa_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM cert_authorities WHERE role = 'root' AND key_family = 'rsa'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!("/api/v1/pki/roots/{rsa_id}/retire"),
        Some(ADMIN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    mdm_api::default_policies::sync_roots(&st).await.unwrap();
    let (v2, settings) = latest(&pool, root_policy).await;
    assert_eq!(v2, version + 1);
    assert_eq!(
        settings
            .iter()
            .filter(|s| s.setting_type == "android.ca_certificate@1")
            .count(),
        1
    );
    let on: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM group_policy_assignments WHERE policy_id = $1 AND version = $2",
    )
    .bind(root_policy)
    .bind(v2)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(on, 6);
}
