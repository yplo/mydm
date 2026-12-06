// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! First-start setup (`mdm_api::setup`): a new installation gets every public feed preset as a
//! feed and, with MDM_DEMO, a `demo`/`demo` Owner that signs in without a second step, device
//! users, an empty group per platform, sample App Store apps (Notepad++ and WinMerge, Geany and
//! Meld on Linux) and kiosk groups whose kiosk policies are published once signing keys exist;
//! nothing comes back after it is deleted; an existing installation gets neither.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_api::setup::{
    first_start, run_pending, DefaultFeeds, DEMO_GROUPS, DEMO_KIOSKS, DEMO_POLICIES, DEMO_THEME,
    DEMO_THEME_GROUPS,
};
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    DEFAULT_TENANT_ID,
};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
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

fn state(pool: &PgPool) -> mdm_api::AppState {
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek)
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn new_installation_gets_feeds_and_demo(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = state(&pool);
    let presets = mdm_feeds::presets::all().len();
    assert!(presets >= 40, "{presets}");

    let r = first_start(&st, DefaultFeeds::All, true).await.unwrap();
    assert_eq!(r.feeds_added, Some(presets));
    assert!(r.demo);
    assert_eq!(count(&pool, "app_feeds").await, presets as i64);
    assert_eq!(
        count(&pool, "app_feeds WHERE credential_enc IS NOT NULL").await,
        0
    );
    assert_eq!(count(&pool, "end_users").await, 8);
    let groups: Vec<String> = sqlx::query_scalar("SELECT name FROM device_groups ORDER BY name")
        .fetch_all(&pool)
        .await
        .unwrap();
    let mut want: Vec<String> = DEMO_GROUPS
        .iter()
        .map(|g| g.0.to_string())
        .chain(DEMO_KIOSKS.iter().map(|k| k.0.to_string()))
        .collect();
    want.sort();
    assert_eq!(groups, want);
    assert_eq!(count(&pool, "devices").await, 0);

    // Sample apps: Notepad++ and WinMerge from winget on the Windows group, Geany and Meld from
    // Ubuntu universe and EPEL 9 on the Linux group, approved automatically with no quarantine.
    let apps: Vec<(String, String, String, i32, i32)> = sqlx::query_as(
        "SELECT g.name, f.name, s.package_id, s.quarantine_days, s.min_watch_hours
         FROM app_template_items i JOIN device_groups g ON g.id = i.group_id
         JOIN app_sources s ON s.id = i.source_id JOIN app_feeds f ON f.id = s.feed_id
         ORDER BY g.name, f.name, s.package_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let got: Vec<(&str, &str, &str)> = apps
        .iter()
        .map(|a| (a.0.as_str(), a.1.as_str(), a.2.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("Linux devices", "EPEL 9", "geany"),
            ("Linux devices", "EPEL 9", "meld"),
            ("Linux devices", "Ubuntu 24.04 LTS universe", "geany"),
            ("Linux devices", "Ubuntu 24.04 LTS universe", "meld"),
            ("Windows devices", "winget community", "Notepad++.Notepad++"),
            ("Windows devices", "winget community", "WinMerge.WinMerge"),
        ]
    );
    assert!(apps.iter().all(|a| a.3 == 0 && a.4 == 0), "{apps:?}");
    assert_eq!(
        count(&pool, "app_sources WHERE approval = 'automatic'").await,
        6
    );
    // The kiosk policies wait for signing keys (a new installation has none).
    let kiosk: String =
        sqlx::query_scalar("SELECT outcome FROM setup_steps WHERE step = 'demo_policies'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(kiosk, "pending");
    assert_eq!(count(&pool, "policy_versions").await, 0);
    assert!(count(&pool, "audit_log WHERE actor = 'system:setup'").await > presets as i64);

    // demo / demo signs in with the password alone and is an Owner.
    let app = mdm_api::router(st.clone());
    let (s, l) = call(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({"username": "demo", "password": "demo"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{l}");
    assert_eq!(l["skip_allowed"], true, "{l}");
    let (s, v) = call(
        &app,
        Method::POST,
        "/api/v1/auth/login/verify",
        None,
        Some(json!({"challenge": l["challenge"], "kind": "skip", "code": ""})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let token = v["token"].as_str().unwrap().to_string();
    let (s, me) = call(&app, Method::GET, "/api/v1/me", Some(&token), None).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert_eq!(me["role"], "owner", "{me}");

    // Deleted feeds and the deleted demo account don't come back at the next start.
    sqlx::query("DELETE FROM app_feeds WHERE id = (SELECT id FROM app_feeds ORDER BY id LIMIT 1)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE admin_users SET deleted_at = now() WHERE username = 'demo'")
        .execute(&pool)
        .await
        .unwrap();
    let r = first_start(&st, DefaultFeeds::All, true).await.unwrap();
    assert_eq!(r, mdm_api::setup::Report::default());
    assert_eq!(count(&pool, "app_feeds").await, presets as i64 - 1);
    assert_eq!(
        count(&pool, "admin_users WHERE deleted_at IS NULL").await,
        0
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn existing_installation_gets_nothing(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = state(&pool);
    let app = mdm_api::router(st.clone());
    let (s, g) = call(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        Some(ADMIN),
        Some(json!({"name": "Office"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{g}");

    let r = first_start(&st, DefaultFeeds::All, true).await.unwrap();
    assert_eq!(r, mdm_api::setup::Report::default());
    assert_eq!(count(&pool, "app_feeds").await, 0);
    assert_eq!(count(&pool, "admin_users").await, 0);
    assert_eq!(count(&pool, "end_users").await, 0);
    let outcome: String =
        sqlx::query_scalar("SELECT outcome FROM setup_steps WHERE step = 'default_feeds'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(outcome.starts_with("skipped"), "{outcome}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn no_default_feeds_then_demo_later(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = state(&pool);
    let r = first_start(&st, DefaultFeeds::None, false).await.unwrap();
    assert_eq!(r.feeds_added, None);
    assert_eq!(count(&pool, "app_feeds").await, 0);
    // MDM_DEMO set at a later start of a still empty installation.
    let r = first_start(&st, DefaultFeeds::All, true).await.unwrap();
    assert!(r.demo);
    assert_eq!(r.feeds_added, None, "the feed step ran at the first start");
    assert_eq!(count(&pool, "admin_users").await, 1);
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
async fn demo_policies_follow_the_signing_keys(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-setup-test-{}", uuid::Uuid::new_v4()));
    let st = state(&pool).with_content(mdm_content::ContentStore::new(&dir));
    first_start(&st, DefaultFeeds::All, true).await.unwrap();
    assert!(run_pending(&st).await.unwrap(), "policies wait for keys");
    assert_eq!(count(&pool, "policy_versions").await, 0);
    assert!(
        run_pending(&st).await.unwrap(),
        "still waiting, nothing made twice"
    );
    signing_keys(&mdm_api::router(st.clone())).await;
    run_pending(&st).await.unwrap();
    let outcome: String =
        sqlx::query_scalar("SELECT outcome FROM setup_steps WHERE step = 'demo_policies'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(outcome.starts_with("added"), "{outcome}");
    // Each kiosk group has its kiosk policy, and the Windows group the clean-up set, published
    // from the templates and assigned.
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT g.name, p.name FROM group_policy_assignments a
         JOIN device_groups g ON g.id = a.group_id JOIN policies p ON p.id = a.policy_id
         ORDER BY g.name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let wanted: Vec<(&str, &str)> = DEMO_KIOSKS
        .iter()
        .map(|(g, _, t)| (*g, *t))
        .chain(DEMO_POLICIES.iter().copied())
        .collect();
    // The theme on each device group, one policy and one signed version.
    for group in DEMO_THEME_GROUPS {
        assert!(
            rows.iter().any(|r| r.0 == *group && r.1 == DEMO_THEME),
            "{group}: {rows:?}"
        );
    }
    let themed = DEMO_THEME_GROUPS.len();
    assert_eq!(rows.len(), wanted.len() + themed, "{rows:?}");
    // Its pictures are this tenant's content, and the policy names them.
    let pictures: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM content_blobs WHERE filename LIKE 'mydm-theme-%' AND media_type = 'image/png'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pictures, 2);
    for (group, template) in &wanted {
        let t: Value = serde_json::from_str(
            mdm_api::policy::POLICY_TEMPLATES
                .iter()
                .find(|(id, _)| id == template)
                .unwrap()
                .1,
        )
        .unwrap();
        assert!(
            rows.iter()
                .any(|r| r.0 == *group && r.1 == t["name"].as_str().unwrap()),
            "{group} {template}: {rows:?}"
        );
    }
    // A template on several groups is one policy with one version; plus the theme.
    let templates: std::collections::BTreeSet<&str> = wanted.iter().map(|w| w.1).collect();
    assert_eq!(
        count(&pool, "policy_versions").await,
        templates.len() as i64 + 1
    );
    // Run again: nothing more (only the boot profiles still wait for installation media).
    assert!(run_pending(&st).await.unwrap());
    assert_eq!(
        count(&pool, "policy_versions").await,
        templates.len() as i64 + 1
    );
    // The demo's policies, the theme and the two sample-app policies ("Apps: …" per group).
    assert_eq!(
        count(&pool, "policies").await,
        templates.len() as i64 + 1 + 2
    );
    let _ = std::fs::remove_dir_all(&dir);
}

async fn boot_image(pool: &PgPool, name: &str, family: &str) {
    sqlx::query(
        "INSERT INTO boot_images (id, tenant_id, name, os_family, sha256, size, created_by, arch)
         VALUES ($1, $2, $3, $4, $5, 1, 'test', 'x86_64')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(DEFAULT_TENANT_ID)
    .bind(name)
    .bind(family)
    .bind(format!(
        "{:064x}",
        name.len() as u64 + family.len() as u64 * 1000
    ))
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn demo_boot_profiles_follow_the_images(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = state(&pool);
    first_start(&st, DefaultFeeds::None, true).await.unwrap();
    signing_keys(&mdm_api::router(st.clone())).await;
    // No installation media yet: the boot step waits.
    assert!(run_pending(&st).await.unwrap());
    assert_eq!(count(&pool, "boot_profiles").await, 0);
    // An Ubuntu image: a profile for Linux devices; still waiting for Windows.
    boot_image(&pool, "Ubuntu 24.04", "ubuntu").await;
    boot_image(&pool, "Ubuntu 24.04 again", "ubuntu").await;
    assert!(run_pending(&st).await.unwrap());
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT p.name, g.name FROM boot_profiles p JOIN device_groups g ON g.id = p.device_group_id ORDER BY p.name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![(
            "Install Ubuntu 24.04 (Linux devices)".to_string(),
            "Linux devices".to_string()
        )]
    );
    // A Windows image: its profile, and nothing waits any more.
    boot_image(&pool, "Windows 11", "windows").await;
    assert!(!run_pending(&st).await.unwrap());
    assert_eq!(count(&pool, "boot_profiles").await, 2);
    let outcome: String =
        sqlx::query_scalar("SELECT outcome FROM setup_steps WHERE step = 'demo_boot'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(outcome, "added");
}
