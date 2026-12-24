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
    demo_custom_policies, demo_region, first_start, run_pending, DefaultFeeds, DEMO_GROUPS,
    DEMO_KIOSKS, DEMO_POLICIES, DEMO_THEME, DEMO_THEME_GROUPS,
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

/// Sets `locale.region`, as the console does from the first admin's browser.
async fn set_region(pool: &PgPool, region: &str) {
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::settings::store(
        &mut conn,
        DEFAULT_TENANT_ID,
        "locale.region",
        mdm_db::settings::Change::Value(json!(region)),
        "test",
    )
    .await
    .unwrap();
}

async fn setting(pool: &PgPool, key: &str) -> Option<Value> {
    sqlx::query_scalar("SELECT value FROM server_settings WHERE key = $1")
        .bind(key)
        .fetch_optional(pool)
        .await
        .unwrap()
}

/// Policy versions and policies other than the built-in default ones (mdm_api::default_policies),
/// which every installation gets once its keys exist.
const NOT_DEFAULT_VERSIONS: &str =
    "policy_versions v WHERE NOT EXISTS (SELECT 1 FROM default_policies d WHERE d.policy_id = v.policy_id)";
const NOT_DEFAULT_POLICIES: &str =
    "policies p WHERE NOT EXISTS (SELECT 1 FROM default_policies d WHERE d.policy_id = p.id)";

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
    let dir = std::env::temp_dir().join(format!("mdm-setup-test-{}", uuid::Uuid::new_v4()));
    let st = state(&pool).with_content(mdm_content::ContentStore::new(&dir));
    let presets = mdm_feeds::presets::all().len();
    assert!(presets >= 40, "{presets}");

    let r = first_start(&st, DefaultFeeds::All, true).await.unwrap();
    assert_eq!(r.feeds_added, Some(presets));
    assert!(r.demo);
    assert_eq!(count(&pool, "app_feeds").await, presets as i64);
    // Presets are public repositories: marked so for the malware scan.
    assert_eq!(
        count(&pool, "app_feeds WHERE visibility = 'public'").await,
        presets as i64
    );
    assert_eq!(
        count(&pool, "app_feeds WHERE credential_enc IS NOT NULL").await,
        0
    );
    // People, company and helpdesk wait for the region, and so do the waiting devices.
    assert_eq!(count(&pool, "waiting_devices").await, 0);
    assert_eq!(count(&pool, "end_users").await, 0);
    assert!(run_pending(&st).await.unwrap(), "the region step waits");
    assert_eq!(count(&pool, "end_users").await, 0);
    set_region(&pool, "SG").await;
    run_pending(&st).await.unwrap();
    assert_eq!(count(&pool, "end_users").await, 8);
    // Prepared for an emulator and two VMs, each with its group and person, and without a code:
    // one is shown once, when somebody asks for it.
    assert_eq!(
        count(
            &pool,
            "waiting_devices WHERE device_group_id IS NOT NULL AND primary_user_id IS NOT NULL AND token_id IS NULL"
        )
        .await,
        mdm_api::setup::DEMO_WAITING.len() as i64
    );
    // Eight different people from the region's list, with the slots' employee IDs.
    let (_, sg) = demo_region("SG");
    let people: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT username, employee_id FROM end_users ORDER BY employee_id")
            .fetch_all(&pool)
            .await
            .unwrap();
    for (i, (username, id)) in people.iter().enumerate() {
        assert!(sg.people.iter().any(|(u, _)| u == username), "{username}");
        assert_eq!(id.as_deref(), Some(format!("DEMO-{:02}", i + 1).as_str()));
    }
    // The region's fictional IT helpdesk and one of its company names for the sign-in page.
    assert_eq!(
        setting(&pool, "helpdesk.phone").await,
        Some(json!(sg.phone))
    );
    assert_eq!(
        setting(&pool, "helpdesk.name").await,
        Some(json!(sg.helpdesk))
    );
    let org = setting(&pool, "branding.organization").await.unwrap();
    assert!(sg.companies.iter().any(|c| json!(c) == org), "{org}");
    // Every demo policy carries the helpdesk.
    for (_, name, _, settings) in demo_custom_policies(&json!({"type": "mdm.helpdesk@1"})) {
        assert!(
            settings
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["type"] == "mdm.helpdesk@1"),
            "{name} has no helpdesk"
        );
    }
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

    // The sample apps wait until staging has read the demo's feeds, so each is tracked from the
    // feed that lists it: here Ubuntu universe and EPEL 9 list theirs, the other feeds were
    // read empty.
    let step = |pool: PgPool, name: &'static str| async move {
        sqlx::query_scalar::<_, String>("SELECT outcome FROM setup_steps WHERE step = $1")
            .bind(name)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(step(pool.clone(), "demo_apps").await, "pending");
    assert_eq!(count(&pool, "app_template_items").await, 0);
    assert!(run_pending(&st).await.unwrap(), "apps wait for the feeds");
    let feeds: Vec<(uuid::Uuid, String)> = sqlx::query_as("SELECT id, name FROM app_feeds")
        .fetch_all(&pool)
        .await
        .unwrap();
    let listed: &[(&str, &[&str])] = &[
        (
            "Ubuntu 24.04 LTS universe",
            &[
                "geany",
                "meld",
                "vlc",
                "keepassxc",
                "putty",
                "wireshark",
                "7zip",
            ],
        ),
        ("EPEL 9", &["geany", "meld", "keepassxc", "putty"]),
    ];
    let mut tx = pool.begin().await.unwrap();
    for (id, name) in &feeds {
        match listed.iter().find(|l| l.0 == name) {
            Some((_, packages)) => {
                let rows: Vec<mdm_db::feed_packages::NewPackage> = packages
                    .iter()
                    .map(|p| mdm_db::feed_packages::NewPackage {
                        package_id: p,
                        name: None,
                        version: "1.0",
                        publisher: None,
                        description: None,
                        section: None,
                        homepage: None,
                        keywords: None,
                    })
                    .collect();
                mdm_db::feed_packages::replace(
                    &mut tx,
                    DEFAULT_TENANT_ID,
                    *id,
                    "test",
                    None,
                    true,
                    &rows,
                )
                .await
                .unwrap();
            }
            None => mdm_db::feed_packages::mark_checked(&mut tx, DEFAULT_TENANT_ID, *id, None)
                .await
                .unwrap(),
        }
    }
    tx.commit().await.unwrap();
    run_pending(&st).await.unwrap();
    assert!(
        step(pool.clone(), "demo_apps").await.starts_with("done"),
        "{}",
        step(pool.clone(), "demo_apps").await
    );

    // Sample apps from the application templates: the Windows ones from winget on the Windows
    // group, their Linux equivalents from the Ubuntu and Rocky/EPEL feeds on the Linux group, the
    // Android ones from F-Droid; approved automatically with no quarantine.
    let apps: Vec<(String, String, String, i32, i32)> = sqlx::query_as(
        "SELECT g.name, f.name, s.package_id, s.quarantine_days, s.min_watch_hours
         FROM app_template_items i JOIN device_groups g ON g.id = i.group_id
         JOIN app_sources s ON s.id = i.source_id JOIN app_feeds f ON f.id = s.feed_id
         ORDER BY g.name, f.name, s.package_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let has = |group: &str, feed: &str, package: &str| {
        apps.iter()
            .any(|a| a.0 == group && a.1 == feed && a.2 == package)
    };
    for package in [
        "Notepad++.Notepad++",
        "WinMerge.WinMerge",
        "Mozilla.Firefox",
        "VideoLAN.VLC",
        "PuTTY.PuTTY",
    ] {
        assert!(
            has("Windows devices", "winget community", package),
            "{package}: {apps:?}"
        );
    }
    for package in ["geany", "meld", "vlc", "keepassxc"] {
        assert!(
            has("Linux devices", "Ubuntu 24.04 LTS universe", package),
            "{package}: {apps:?}"
        );
    }
    assert!(has("Linux devices", "EPEL 9", "geany"), "{apps:?}");
    assert!(apps.iter().all(|a| a.3 == 0 && a.4 == 0), "{apps:?}");
    let fdroid: i64 = count(&pool, "app_sources s JOIN app_feeds f ON f.id = s.feed_id WHERE f.kind = 'fdroid' AND s.approval = 'automatic'").await;
    assert_eq!(fdroid, mdm_api::setup::DEMO_FDROID_APPS.len() as i64);
    // The library: scripts, web apps, a branch site and app lists.
    let library = step(pool.clone(), "demo_library").await;
    assert_eq!(
        count(&pool, "scripts").await,
        mdm_api::setup::DEMO_SCRIPTS.len() as i64,
        "{library}"
    );
    assert_eq!(
        count(&pool, "web_apps").await,
        mdm_api::setup::DEMO_WEB_APPS.len() as i64
    );
    assert_eq!(count(&pool, "sites").await, 1);
    assert_eq!(count(&pool, "app_lists").await, 3);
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
    set_region(&pool, "DE").await;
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
         WHERE NOT EXISTS (SELECT 1 FROM default_policies d WHERE d.device_group_id = g.id)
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
    // The hand-written policies, each on its groups.
    let custom = demo_custom_policies(&json!({}));
    for (on, name, _, _) in &custom {
        for group in *on {
            assert!(
                rows.iter().any(|r| r.0 == *group && r.1 == *name),
                "{group} {name}: {rows:?}"
            );
        }
    }
    let custom_rows: usize = custom.iter().map(|c| c.0.len()).sum();
    assert_eq!(rows.len(), wanted.len() + themed + custom_rows, "{rows:?}");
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
    // A template on several groups is one policy with one version; plus the theme and the
    // hand-written policies.
    let templates: std::collections::BTreeSet<&str> = wanted.iter().map(|w| w.1).collect();
    assert_eq!(
        count(&pool, NOT_DEFAULT_VERSIONS).await,
        (templates.len() + 1 + custom.len()) as i64
    );
    // Run again: nothing more (only the boot profiles still wait for installation media).
    assert!(run_pending(&st).await.unwrap());
    assert_eq!(
        count(&pool, NOT_DEFAULT_VERSIONS).await,
        (templates.len() + 1 + custom.len()) as i64
    );
    // The demo's policies, the theme and the two sample-app policies ("Apps: …" per group).
    assert_eq!(
        count(&pool, NOT_DEFAULT_POLICIES).await,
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
    set_region(&pool, "JP").await;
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
    // A Windows image: its profile; once the demo keys are made (the supervisor's ceremony,
    // not run here), nothing waits any more.
    boot_image(&pool, "Windows 11", "windows").await;
    assert!(run_pending(&st).await.unwrap(), "the demo keys still wait");
    // Nor are the sample apps fetched, which the sample devices wait for; and the default agent
    // policies wait for the first-run wizard (default_policies_flow.rs).
    sqlx::query(
        "UPDATE setup_steps SET outcome = 'added' WHERE step IN ('demo_keys', 'demo_traces', 'default_policies')",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(!run_pending(&st).await.unwrap());
    assert_eq!(count(&pool, "boot_profiles").await, 2);
    let outcome: String =
        sqlx::query_scalar("SELECT outcome FROM setup_steps WHERE step = 'demo_boot'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(outcome, "added");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn demo_stage_one_steps_and_boot_downloads(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = state(&pool);
    first_start(&st, DefaultFeeds::All, true).await.unwrap();
    let app = mdm_api::router(st.clone());

    // The steps, with what each did; the key ceremony and the internet check wait.
    let (s, v) = call(&app, Method::GET, "/api/v1/setup", Some(ADMIN), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["demo_keys"], true, "{v}");
    let outcome = |step: &str| {
        v["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["step"] == step)
            .map(|s| s["outcome"].as_str().unwrap().to_string())
            .unwrap_or_else(|| panic!("{step}: {v}"))
    };
    assert_eq!(outcome("demo_keys"), "pending");
    assert_eq!(outcome("internet_check"), "pending");
    assert!(outcome("agent_source").starts_with("added"), "{v}");
    let presets = mdm_feeds::boot_images::all();
    assert_eq!(
        outcome("demo_boot_images"),
        format!("queued {} downloads", presets.len())
    );
    assert!(v["steps"]
        .as_array()
        .unwrap()
        .iter()
        .all(|s| s["label"].is_string()));

    // The publisher's agent index is where devices' packages come from.
    let url: String = sqlx::query_scalar(
        "SELECT value #>> '{}' FROM server_settings WHERE key = 'agent_source.url'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(url, mdm_api::setup::PUBLISHER_INDEX_URL);

    // Every bundled Linux boot image is queued for staging, and never Windows.
    assert_eq!(
        count(&pool, "boot_image_downloads WHERE status = 'queued'").await,
        presets.len() as i64
    );
    assert_eq!(
        count(&pool, "boot_image_downloads WHERE os_family = 'windows'").await,
        0
    );
    let (s, v) = call(
        &app,
        Method::GET,
        "/api/v1/boot/image-presets",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["presets"].as_array().unwrap().len(), presets.len());
    assert_eq!(v["presets"][0]["download"]["status"], "queued", "{v}");

    // Asking again for a queued preset is refused; Windows media and plain http are too.
    let (s, v) = call(
        &app,
        Method::POST,
        "/api/v1/boot/downloads",
        Some(ADMIN),
        Some(json!({"preset_id": presets[0].id})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    for body in [
        json!({"os_family": "windows", "url": "https://example.org/w.iso", "check": "a".repeat(64)}),
        json!({"os_family": "ubuntu", "url": "http://example.org/u.iso", "check": "a".repeat(64)}),
        json!({"os_family": "ubuntu", "url": "https://example.org/u.iso", "check": "md5"}),
        json!({"preset_id": "windows-11"}),
    ] {
        let (s, v) = call(
            &app,
            Method::POST,
            "/api/v1/boot/downloads",
            Some(ADMIN),
            Some(body),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    let (s, d) = call(
        &app,
        Method::POST,
        "/api/v1/boot/downloads",
        Some(ADMIN),
        Some(
            json!({"os_family": "debian", "url": "https://example.org/x/debian-custom.iso",
                    "check": "B".repeat(64)}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{d}");
    assert_eq!(d["name"], "debian-custom.iso");
    assert_eq!(d["source_check"], "b".repeat(64));

    // A stored download whose file isn't a usable ISO is marked failed, not added.
    sqlx::query(
        "UPDATE boot_image_downloads SET status = 'stored', sha256 = $1, size = 1 WHERE id = $2",
    )
    .bind("c".repeat(64))
    .bind(uuid::Uuid::parse_str(d["id"].as_str().unwrap()).unwrap())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(mdm_api::setup::add_downloaded_images(&st).await.unwrap(), 0);
    let (status, error): (String, Option<String>) =
        sqlx::query_as("SELECT status, error FROM boot_image_downloads WHERE id = $1")
            .bind(uuid::Uuid::parse_str(d["id"].as_str().unwrap()).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "failed");
    assert!(error.is_some_and(|e| e.contains("upload the ISO")));
    assert!(count(&pool, "audit_log WHERE action = 'boot.image.download'").await > 1);
}

/// The sample devices come once the policies carry apps for Windows and Linux, show the demo's own
/// policy and app, and come only once.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn demo_sample_devices_show_app_origins(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = state(&pool);
    first_start(&st, DefaultFeeds::None, true).await.unwrap();
    // A demo server from before this step: the next start in demo mode adds it, a normal one not.
    sqlx::query("DELETE FROM setup_steps WHERE step = 'demo_traces'")
        .execute(&pool)
        .await
        .unwrap();
    let steps = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM setup_steps WHERE step = 'demo_traces'")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    first_start(&st, DefaultFeeds::None, false).await.unwrap();
    assert_eq!(steps().await, 0);
    first_start(&st, DefaultFeeds::None, true).await.unwrap();
    assert_eq!(steps().await, 1);
    let api = mdm_api::router(st.clone());
    signing_keys(&api).await;
    run_pending(&st).await.unwrap();
    assert_eq!(count(&pool, "devices").await, 0, "no app is offered yet");

    let mut settings = vec![];
    for (platform, name, value) in [
        (
            "windows",
            "7-Zip",
            json!({"format": "msi", "product_code": "{23170F69-40C1-2702-2601-000001000000}"}),
        ),
        (
            "windows",
            "Notepad++",
            json!({"format": "exe", "install_args": ["/S"], "display_name": "Notepad++"}),
        ),
        (
            "windows",
            "WinMerge",
            json!({"format": "exe", "install_args": ["/VERYSILENT"], "display_name": "WinMerge"}),
        ),
        (
            "linux",
            "Geany",
            json!({"format": "deb", "package_name": "geany"}),
        ),
    ] {
        let app = uuid::Uuid::new_v4();
        let sha = mdm_core::secrets::sha256_hex(name.as_bytes());
        sqlx::query(
            "INSERT INTO apps (id, tenant_id, name, platform, identifier, created_by)
             VALUES ($1, $2, $3, $4, $3, 'test')",
        )
        .bind(app)
        .bind(DEFAULT_TENANT_ID)
        .bind(name)
        .bind(platform)
        .execute(&pool)
        .await
        .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        mdm_db::apps::register_blob(
            &mut conn,
            DEFAULT_TENANT_ID,
            &sha,
            1,
            "application/octet-stream",
            Some(name),
            "test",
        )
        .await
        .unwrap();
        let mut value = value;
        value["name"] = json!(name);
        value["version"] = json!("1.0");
        value["mdm"] = json!({"app_id": app, "sha256": sha, "size": 1});
        settings.push(
            serde_json::from_value::<mdm_core::policy::Setting>(
                json!({"type": "desktop.store_app@1", "id": name.to_lowercase().replace('+', "p"), "value": value}),
            )
            .unwrap(),
        );
    }
    let mut tx = pool.begin().await.unwrap();
    let policy = mdm_db::policies::create(&mut tx, DEFAULT_TENANT_ID, "Sample apps", None, "test")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    mdm_api::policy::sign_policy_version(&st, &mut tx, policy.id, settings, "test")
        .await
        .unwrap();
    tx.commit().await.unwrap();

    run_pending(&st).await.unwrap();
    let all = mdm_api::demo_traces::DEVICES.len() as i64;
    assert_eq!(count(&pool, "devices").await, all);
    let logins: i64 =
        sqlx::query_scalar("SELECT count(*) FROM devices WHERE credential_hash IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(logins, 0, "nobody can sign in as a sample device");
    for (hostname, .., traced) in mdm_api::demo_traces::DEVICES {
        let id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM devices WHERE hostname = $1")
            .bind(hostname)
            .fetch_one(&pool)
            .await
            .unwrap();
        let uri = format!("/api/v1/devices/{id}/app-provenance");
        let (s, v) = call(&api, Method::GET, &uri, Some(ADMIN), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let first = &v["items"][0];
        assert_eq!(first["traced"], *traced, "{v}");
        assert!(first["app"]["name"].is_string(), "{v}");
        if *traced {
            assert_eq!(first["policy"]["name"], "Sample apps", "{v}");
            assert!(first["trace"]["programs"][0]["path"].is_string(), "{v}");
            let names: Vec<&str> = v["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["trace"]["name"].as_str().unwrap())
                .collect();
            // What MyDM installed first, then the app somebody installed by hand.
            let mut wanted = vec!["Geany"];
            if hostname.contains("LAPTOP") {
                wanted = vec!["7-Zip", "Notepad++", "WinMerge"];
            }
            wanted.push("Example Tool");
            assert_eq!(names, wanted);
        }
    }
    first_start(&st, DefaultFeeds::None, true).await.unwrap();
    run_pending(&st).await.unwrap();
    assert_eq!(count(&pool, "devices").await, all, "added once");
}
