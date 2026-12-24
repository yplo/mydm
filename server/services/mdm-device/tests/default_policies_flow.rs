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
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));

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
    assert_eq!(
        types,
        [
            "mdm.agent_ui@1",
            "mdm.network_recovery@1",
            "mdm.agent_protection@1",
            "mdm.device_naming@1"
        ]
    );
    assert_eq!(pv.settings[2].value["watchdog"], json!(true));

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

    // MyDM connection: published once the roots policy exists (it was refused by the check that
    // keeps its setting type out of admins' policies, found by the Linux lab run), on every group.
    assert!(mdm_api::server_access::sync(&st).await.unwrap());
    let conn: Uuid = sqlx::query_scalar("SELECT connection_policy_id FROM root_policies")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (conn_version, conn_settings) = latest(&pool, conn).await;
    assert_eq!(conn_version, 1);
    assert!(conn_settings
        .iter()
        .all(|s| s.setting_type == mdm_core::server_access::SETTING_TYPE));
    let on_lab: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM group_policy_assignments WHERE group_id = $1 AND policy_id = $2",
    )
    .bind(lab_id)
    .bind(conn)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(on_lab, 1);
    // Unchanged addresses: no new version.
    assert!(mdm_api::server_access::sync(&st).await.unwrap());
    assert_eq!(latest(&pool, conn).await.0, 1);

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

/// The settings of a default policy's newest version, and that version.
async fn newest(pool: &PgPool, platform: &str) -> (i64, Vec<mdm_core::policy::Setting>) {
    let (version, env): (i64, Value) = sqlx::query_as(
        "SELECT v.version, v.envelope FROM policy_versions v
           JOIN default_policies d ON d.policy_id = v.policy_id
          WHERE d.platform = $1 ORDER BY v.version DESC LIMIT 1",
    )
    .bind(platform)
    .fetch_one(pool)
    .await
    .unwrap();
    (version, mdm_db::company_admin::settings_of(env).unwrap())
}

fn types(s: &[mdm_core::policy::Setting]) -> Vec<&str> {
    s.iter().map(|s| s.setting_type.as_str()).collect()
}

const ROTATION: &str = "desktop.credential_rotation@1";
const SIGNIN: &str = "desktop.user_signin@1";

async fn state(opts: PgPoolOptions, connect: PgConnectOptions) -> (PgPool, mdm_api::AppState) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let st =
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek);
    (pool, st)
}

/// Runs the first-run wizard with these extra answers, makes the keys and publishes the defaults.
async fn set_up(st: &mdm_api::AppState, extra: Value) -> (StatusCode, Value) {
    let app = mdm_api::router(st.clone());
    if !st.wizard.is_open() {
        mdm_api::wizard::open(st, Some("lab1-lab2-lab3".into()), false)
            .await
            .unwrap();
    }
    let mut body = json!({
        "code": "lab1-lab2-lab3",
        "owner": {"username": "alex", "password": "correct horse battery"},
        "organization": {"name": "Example Pte Ltd"},
    });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    let r = call(&app, Method::POST, "/api/v1/setup/wizard", None, Some(body)).await;
    if r.0 == StatusCode::CREATED {
        signing_keys(&app).await;
        run_pending(st).await.unwrap();
    }
    r
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn wizard_defaults_reach_the_first_version(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, st) = state(opts, connect).await;
    first_start(&st, DefaultFeeds::None, false).await.unwrap();
    // Names devices can't use, and disabling the built-in account without another one.
    for bad in [
        json!({"name": "Administrator"}),
        json!({"name": "a name"}),
        json!({"admin": false, "disable_builtin": true}),
    ] {
        let (s, v) = set_up(&st, json!({"device_admin": bad})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    // A request from before the fields existed gets the defaults.
    let (s, v) = set_up(&st, json!({})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (version, win) = newest(&pool, "windows").await;
    assert_eq!(version, 1);
    assert_eq!(
        types(&win),
        [
            "mdm.agent_ui@1",
            "mdm.network_recovery@1",
            "mdm.agent_protection@1",
            "mdm.device_naming@1",
            ROTATION,
            SIGNIN
        ]
    );
    assert_eq!(
        win[4].value,
        json!({"account": "example-pte-lt-admin", "create_if_missing": true, "existing": "refuse", "disable_builtin": true})
    );
    let (_, linux) = newest(&pool, "linux").await;
    assert_eq!(
        types(&linux),
        [
            "mdm.agent_ui@1",
            "mdm.network_recovery@1",
            "mdm.device_naming@1",
            ROTATION,
            SIGNIN
        ]
    );
    assert!(linux[3].value.get("disable_builtin").is_none());
    assert_eq!(
        types(&newest(&pool, "freebsd").await.1),
        [
            "mdm.agent_ui@1",
            "mdm.network_recovery@1",
            "mdm.device_naming@1",
            ROTATION
        ]
    );
    assert_eq!(
        types(&newest(&pool, "android").await.1),
        [
            "mdm.agent_ui@1",
            "mdm.network_recovery@1",
            "mdm.device_naming@1"
        ]
    );
    // The decision is made: the upgrade wizard doesn't ask.
    assert!(!mdm_api::company_admin::undecided(&st).await.unwrap());
    // A network install makes the same account.
    for (platform, name) in [("windows", Some("example-pte-lt-admin")), ("android", None)] {
        let n = mdm_db::company_admin::managed_name(&pool, DEFAULT_TENANT_ID, None, platform)
            .await
            .unwrap();
        assert_eq!(n.as_deref(), name, "{platform}");
    }
    // A device user whose account would be the administrator's is refused.
    let app = mdm_api::router(st.clone());
    for (username, want) in [
        ("example-pte-lt-admin@example.org", StatusCode::BAD_REQUEST),
        ("ann@example.org", StatusCode::CREATED),
    ] {
        let (s, v) = call(
            &app,
            Method::POST,
            "/api/v1/end-users",
            Some(ADMIN),
            Some(json!({"username": username})),
        )
        .await;
        assert_eq!(s, want, "{v}");
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn unticked_wizard_choices_stay_out(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, st) = state(opts, connect).await;
    first_start(&st, DefaultFeeds::None, false).await.unwrap();
    let off = json!({"admin": false, "disable_builtin": false, "signin": false});
    let (s, v) = set_up(&st, json!({"device_admin": off})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        types(&newest(&pool, "windows").await.1),
        [
            "mdm.agent_ui@1",
            "mdm.network_recovery@1",
            "mdm.agent_protection@1",
            "mdm.device_naming@1"
        ]
    );
    assert!(!mdm_api::company_admin::undecided(&st).await.unwrap());
}

/// Stores what an agent reports about itself and its accounts.
async fn report(pool: &PgPool, hostname: &str, capabilities: Value, accounts: Option<Value>) {
    let mut sections = vec![("mdm", json!({"capabilities": capabilities}))];
    if let Some(a) = accounts {
        sections.push(("local_accounts", json!({"accounts": a})));
    }
    for (section, data) in sections {
        sqlx::query(
            "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
             SELECT id, $2, $3, '', now() FROM devices WHERE hostname = $1
             ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data",
        )
        .bind(hostname)
        .bind(section)
        .bind(data)
        .execute(pool)
        .await
        .unwrap();
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn existing_installation_decides_in_the_upgrade_wizard(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let (pool, st) = state(opts, connect).await;
    let admin = mdm_api::router(st.clone());
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()));
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(ADMIN),
        Some(json!({"name": "Lab"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    first_start(&st, DefaultFeeds::None, false).await.unwrap();
    sqlx::query("INSERT INTO setup_steps (tenant_id, step, outcome) VALUES ($1, 'first_run_wizard', 'skipped: existing installation')")
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    // Nothing is published yet, so there is nothing to decide.
    assert!(!mdm_api::company_admin::undecided(&st).await.unwrap());
    signing_keys(&admin).await;
    run_pending(&st).await.unwrap();
    assert!(mdm_api::company_admin::undecided(&st).await.unwrap());

    // pc-old: its agent would take the account over. pc-new: it leaves it alone. tux: free.
    let t = token(&admin, json!({"max_uses": 9})).await;
    for (platform, host) in [
        ("windows", "pc-old"),
        ("windows", "pc-new"),
        ("linux", "tux"),
    ] {
        enroll(&pool, &device, &t, platform, host).await.unwrap();
    }
    let taken = json!([
        {"name": "Mydm-Admin", "enabled": true},
        {"name": "Administrator", "enabled": true}
    ]);
    report(&pool, "pc-old", json!([]), Some(taken.clone())).await;
    report(&pool, "pc-new", json!(["account_existing"]), Some(taken)).await;
    report(&pool, "tux", json!(["account_existing"]), Some(json!([]))).await;

    let uri = "/api/v1/upgrade/company-admin";
    let (s, r) = call(&admin, Method::GET, uri, Some(ADMIN), None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert!(r["decided"].is_null());
    assert_eq!(r["name"], "mydm-admin", "no organization name is set");
    let win = &r["policies"][0];
    assert_eq!(win["platform"], "windows");
    assert_eq!(win["devices"], 2);
    assert_eq!(win["adds"].as_array().unwrap().len(), 2);
    assert_eq!(win["at_risk"]["items"][0]["hostname"], "pc-old");
    assert_eq!(win["at_risk"]["count"], 1);
    assert_eq!(win["existing"]["items"][0]["hostname"], "pc-new");
    assert_eq!(win["builtin_enabled"]["count"], 2);
    assert_eq!(win["old_agents"], 1);
    // Another name is free everywhere; a reserved one can't be used.
    let (_, r) = call(
        &admin,
        Method::GET,
        &format!("{uri}?name=it-team"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(r["policies"][0]["at_risk"]["count"], 0);
    let (_, r) = call(
        &admin,
        Method::GET,
        &format!("{uri}?name=root"),
        Some(ADMIN),
        None,
    )
    .await;
    assert!(r["name_problem"].is_string());
    // Looking changes nothing.
    assert_eq!(newest(&pool, "windows").await.0, 1);

    let body = |accept: bool| {
        json!({
            "name": "mydm-admin",
            "disable_builtin": true,
            "platforms": [
                {"platform": "windows", "admin": true, "signin": true, "accept_old_agents": accept},
                {"platform": "linux", "signin": true}
            ],
        })
    };
    for bad in [
        // The old agent would take the account over.
        (body(false), StatusCode::CONFLICT),
        (
            json!({"name": "x y", "platforms": [{"platform": "linux", "admin": true}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"name": "it", "disable_builtin": true, "platforms": [{"platform": "linux", "admin": true}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"name": "it", "platforms": [{"platform": "android", "admin": true}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"name": "it", "platforms": [], "profiles": [Uuid::now_v7()]}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (s, v) = call(&admin, Method::POST, uri, Some(ADMIN), Some(bad.0)).await;
        assert_eq!(s, bad.1, "{v}");
    }
    assert!(mdm_api::company_admin::undecided(&st).await.unwrap());

    let (s, v) = call(&admin, Method::POST, uri, Some(ADMIN), Some(body(true))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["policies"].as_array().unwrap().len(), 2);
    let (version, win) = newest(&pool, "windows").await;
    assert_eq!(version, 2);
    assert_eq!(
        types(&win),
        [
            "mdm.agent_ui@1",
            "mdm.network_recovery@1",
            "mdm.agent_protection@1",
            "mdm.device_naming@1",
            ROTATION,
            SIGNIN
        ]
    );
    assert_eq!(win[4].value["existing"], "refuse");
    // Linux got only what was ticked, FreeBSD nothing; the groups moved with their policy.
    assert_eq!(
        types(&newest(&pool, "linux").await.1),
        [
            "mdm.agent_ui@1",
            "mdm.network_recovery@1",
            "mdm.device_naming@1",
            SIGNIN
        ]
    );
    assert_eq!(newest(&pool, "freebsd").await.0, 1);
    let on: Vec<(String, i64)> = sqlx::query_as(
        "SELECT d.platform, a.version FROM group_policy_assignments a
           JOIN default_policies d ON d.policy_id = a.policy_id ORDER BY d.platform",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        on,
        [
            ("android".to_string(), 1),
            ("freebsd".into(), 1),
            ("linux".into(), 2),
            ("windows".into(), 2)
        ]
    );
    assert!(!mdm_api::company_admin::undecided(&st).await.unwrap());
    // "Not now" afterwards doesn't undo the decision, and what is there isn't added twice.
    let (s, _) = call(
        &admin,
        Method::POST,
        &format!("{uri}/not-now"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, r) = call(&admin, Method::GET, uri, Some(ADMIN), None).await;
    assert_eq!(r["decided"]["admin"], true);
    assert_eq!(r["policies"][0]["admin"], "mydm-admin");
    assert_eq!(r["policies"][0]["adds"], json!([]));
    let (s, v) = call(&admin, Method::POST, uri, Some(ADMIN), Some(body(true))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["policies"], json!([]));
    assert_eq!(newest(&pool, "windows").await.0, 2);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn not_now_stops_the_question(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, st) = state(opts, connect).await;
    let admin = mdm_api::router(st.clone());
    first_start(&st, DefaultFeeds::None, false).await.unwrap();
    sqlx::query("INSERT INTO setup_steps (tenant_id, step, outcome) VALUES ($1, 'first_run_wizard', 'skipped: existing installation')")
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    signing_keys(&admin).await;
    run_pending(&st).await.unwrap();
    assert!(mdm_api::company_admin::undecided(&st).await.unwrap());
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/upgrade/company-admin/not-now",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(!mdm_api::company_admin::undecided(&st).await.unwrap());
    assert_eq!(newest(&pool, "windows").await.0, 1);
}

/// One request from a machine on the boot network.
async fn boot(app: &Router, m: Method, uri: &str, form: Option<String>) -> (StatusCode, String) {
    let ip: std::net::SocketAddr = "192.168.50.21:40000".parse().unwrap();
    let mut r = Request::builder()
        .method(m)
        .uri(uri)
        .extension(axum::extract::ConnectInfo(ip));
    if form.is_some() {
        r = r.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    }
    let resp = app
        .clone()
        .oneshot(r.body(Body::from(form.unwrap_or_default())).unwrap())
        .await
        .unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, String::from_utf8_lossy(&b).into_owned())
}

fn between<'a>(s: &'a str, a: &str, end: char) -> &'a str {
    let i = s.find(a).unwrap_or_else(|| panic!("no {a}: {s}")) + a.len();
    s[i..].split(end).next().unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn network_installs_make_the_policies_administrator(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let (pool, st) = state(opts, connect).await;
    first_start(&st, DefaultFeeds::None, false).await.unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-managed-admin-{}", Uuid::now_v7()));
    let store = mdm_content::ContentStore::new(&dir);
    let st = st.with_content(store.clone());
    let (s, v) = set_up(&st, json!({"device_admin": {"name": "it-admin"}})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    let iso = mdm_netboot::iso::testing::build_iso(
        "casper",
        &[
            ("vmlinuz", b"KERNEL".as_slice()),
            ("initrd", b"INITRD".as_slice()),
        ],
    );
    let stored = store.put_bytes(&iso, 1 << 30).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::apps::register_blob(
        &mut conn,
        DEFAULT_TENANT_ID,
        &stored.sha256,
        stored.size as i64,
        "application/x-iso9660-image",
        Some("ubuntu.iso"),
        "test",
    )
    .await
    .unwrap();
    drop(conn);
    let admin = mdm_api::router(st);
    let device = mdm_device::router(
        mdm_device::AppState::new(pool.clone())
            .with_content(store)
            .with_boot(mdm_device::boot::BootConfig {
                base_url: "http://192.168.50.10:8069".into(),
                base_url6: None,
                tenant_id: DEFAULT_TENANT_ID,
                upstream: false,
                bootstrap_url: "http://192.168.50.10:8069".into(),
                server_url: "https://mdm.lan:8443".into(),
                ca_sha256: Some("ab".repeat(32)),
                loader_dir: None,
            }),
    );
    let post = |uri: &'static str, body: Value| {
        let admin = admin.clone();
        async move {
            let (s, v) = call(&admin, Method::POST, uri, Some(ADMIN), Some(body)).await;
            assert_eq!(s, StatusCode::CREATED, "{uri}: {v}");
            v
        }
    };
    let image = post(
        "/api/v1/boot/images",
        json!({"name": "Ubuntu", "os_family": "ubuntu", "version": "24.04", "sha256": stored.sha256}),
    )
    .await;
    // A group without policies, next to the platform's default group.
    let bare = post("/api/v1/device-groups", json!({"name": "Bare"})).await;
    for (n, group, name) in [
        (1, Value::Null, Some("it-admin")),
        (2, bare["id"].clone(), None),
    ] {
        // What the console shows for the profile is what the install makes.
        let q = group
            .as_str()
            .map(|g| format!("&device_group_id={g}"))
            .unwrap_or_default();
        let (s, v) = call(
            &admin,
            Method::GET,
            &format!("/api/v1/boot/managed-admin?platform=linux{q}"),
            Some(ADMIN),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["name"].as_str(), name, "{v}");

        let profile = admin_profile(&admin, n, &image, &group).await;
        let code = post(
            "/api/v1/boot/codes",
            json!({"profile_id": profile, "max_uses": 1}),
        )
        .await;
        let (_, menu) = boot(
            &device,
            Method::GET,
            &format!("/boot/v1/menu.ipxe?mac=00-0c-29-aa-cc-0{n}&uuid=&serial=SER-MANAGED-{n}&manufacturer=VMware&product=VMware&platform=efi&arch=x86_64&ip=192.168.50.21"),
            None,
        )
        .await;
        let host = between(&menu, "/boot/v1/pair?host=", '&');
        let form = format!("host={host}&code={}", code["code"].as_str().unwrap());
        let (s, script) = boot(&device, Method::POST, "/boot/v1/code", Some(form)).await;
        assert_eq!(s, StatusCode::OK, "{script}");
        let key = between(&script, "/boot/v1/s/", '/');
        let (s, ud) = boot(
            &device,
            Method::GET,
            &format!("/boot/v1/s/{key}/user-data"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{ud}");
        assert_eq!(ud.contains("- name: it-admin"), name.is_some(), "{ud}");
        // The agent is told which account the installer made.
        assert_eq!(
            ud.contains("/etc/mydm/installed-accounts"),
            name.is_some(),
            "{ud}"
        );
        assert!(!ud.contains("password:"), "no password in an answer file");
        let told: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM boot_session_events WHERE message LIKE 'no policy of the device group%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(told, i64::from(name.is_none()));
    }
    let _ = std::fs::remove_dir_all(dir);
}

async fn admin_profile(admin: &Router, n: i32, image: &Value, group: &Value) -> Value {
    let (s, p) = call(
        admin,
        Method::POST,
        "/api/v1/boot/profiles",
        Some(ADMIN),
        Some(
            json!({"name": format!("Ubuntu {n}"), "image_id": image["id"], "device_group_id": group,
                    "settings": {"hostname": "pc-{serial}", "managed_admin": true}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    p["id"].clone()
}

/// A default policy an admin made into a stack: the review adds the account to the stack's own
/// settings, keeps its layers and exceptions, and an exception written for a layer's setting of
/// the same id doesn't take the new account away (docs/design/policy-stacking.md).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_stacked_default_policy_keeps_its_stack(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, st) = state(opts, connect).await;
    let admin = mdm_api::router(st.clone());
    first_start(&st, DefaultFeeds::None, false).await.unwrap();
    sqlx::query("INSERT INTO setup_steps (tenant_id, step, outcome) VALUES ($1, 'first_run_wizard', 'skipped: existing installation')")
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    signing_keys(&admin).await;
    run_pending(&st).await.unwrap();
    let (id,): (Uuid,) =
        sqlx::query_as("SELECT policy_id FROM default_policies WHERE platform = 'windows'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (_, own) = newest(&pool, "windows").await;

    // A base policy with an account setting of the review's id, which the stack removes.
    let (s, base) = call(
        &admin,
        Method::POST,
        "/api/v1/policies",
        Some(ADMIN),
        Some(json!({"name": "Old admin"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{base}");
    let base = base["id"].as_str().unwrap().to_string();
    let old = json!({"type": ROTATION, "id": mdm_core::company_admin::ADMIN_SETTING,
        "platforms": ["windows"], "value": {"account": "old-admin"}});
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{base}/versions"),
        Some(ADMIN),
        Some(json!({"settings": [old], "confirm_warnings": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let stack = json!({
        "layers": [{"kind": "policy", "policy_id": base}, {"kind": "own"}],
        "exceptions": [{"type": ROTATION, "id": mdm_core::company_admin::ADMIN_SETTING,
            "op": "remove", "reason": "Not that account"}]
    });
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{id}/versions"),
        Some(ADMIN),
        Some(json!({"settings": own, "stack": stack, "confirm_warnings": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (version, flat) = newest(&pool, "windows").await;
    assert_eq!(version, 2);
    assert!(!types(&flat).contains(&ROTATION), "{:?}", types(&flat));

    let body = json!({
        "name": "mydm-admin",
        "platforms": [{"platform": "windows", "admin": true, "signin": true, "accept_old_agents": true}],
    });
    let uri = "/api/v1/upgrade/company-admin";
    let (s, v) = call(&admin, Method::POST, uri, Some(ADMIN), Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // The resolved version has the account; the stack, its exception and its base stay.
    let (version, flat) = newest(&pool, "windows").await;
    assert_eq!(version, 3);
    let account: Vec<_> = flat.iter().filter(|s| s.setting_type == ROTATION).collect();
    assert_eq!(account.len(), 1, "{:?}", types(&flat));
    assert_eq!(account[0].value["account"], "mydm-admin");
    assert_ne!(account[0].id, mdm_core::company_admin::ADMIN_SETTING);
    assert!(types(&flat).contains(&SIGNIN));
    let (kept,): (Value,) =
        sqlx::query_as("SELECT stack FROM policy_versions WHERE policy_id = $1 AND version = 3")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(kept["layers"][0]["policy_id"], base, "{kept}");
    assert_eq!(kept["exceptions"].as_array().unwrap().len(), 1, "{kept}");
    let own_types: Vec<&str> = kept["own"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["type"].as_str().unwrap())
        .collect();
    assert!(
        own_types.contains(&ROTATION) && own_types.contains(&SIGNIN),
        "{kept}"
    );
    // The new version is signed like any other: the envelope names a policy key.
    let (env,): (Value,) =
        sqlx::query_as("SELECT envelope FROM policy_versions WHERE policy_id = $1 AND version = 3")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(env["kid"].as_str().is_some_and(|k| !k.is_empty()), "{env}");
}
