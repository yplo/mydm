// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! First-run wizard (`mdm_api::wizard`): offered only on a new installation, only with the setup
//! code, applied in one go (Owner, second administrator, organization, region, time zone,
//! language, two-step sign-in, feeds kept, proxy, first device groups), then gone; existing installations and demo mode never see it.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_api::setup::{first_start, DefaultFeeds};
use mdm_api::wizard::{open, Opened, STEP};
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let r = Request::builder().method(m).uri(uri);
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

async fn setting(pool: &PgPool, key: &str) -> Option<Value> {
    sqlx::query_scalar("SELECT value FROM server_settings WHERE key = $1")
        .bind(key)
        .fetch_optional(pool)
        .await
        .unwrap()
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn step(pool: &PgPool) -> Option<String> {
    sqlx::query_scalar("SELECT outcome FROM setup_steps WHERE step = $1")
        .bind(STEP)
        .fetch_optional(pool)
        .await
        .unwrap()
}

fn answers(code: &str) -> Value {
    json!({
        "code": code,
        "owner": {"username": "Alex", "display": "Alex Tan", "password": "correct horse battery"},
        "second_admin": {"username": "sam", "password": "another long password"},
        "organization": {"name": "Example Ltd", "region": "SG", "time_zone": "Asia/Singapore", "language": "en-SG"},
        "require_second_factor": true,
        "proxy_url": "http://proxy.example:3128",
        "no_proxy": ".corp.lan",
        "groups": ["windows", "linux"],
        "windows_updates": {"source": "wsus", "wsus_url": "https://wsus.example:8531", "catalog": false, "drivers": false},
    })
}

/// What staging would record.
async fn internet(pool: &PgPool, outcome: &str) {
    sqlx::query("UPDATE setup_steps SET outcome = $1 WHERE step = 'internet_check'")
        .bind(outcome)
        .execute(pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn new_installation_runs_the_wizard(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = state(&pool);
    first_start(&st, DefaultFeeds::All, false).await.unwrap();
    let app = mdm_api::router(st.clone());
    // Before the start decided, the routes don't exist.
    let (s, _) = call(&app, Method::GET, "/api/v1/setup/wizard", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let Opened::NewCode(code) = open(&st, None, false).await.unwrap() else {
        panic!("a new installation opens the wizard");
    };
    assert_eq!(
        step(&pool).await,
        None,
        "nothing recorded until it finishes"
    );
    let (s, info) = call(&app, Method::GET, "/api/v1/setup/wizard", None).await;
    assert_eq!(s, StatusCode::OK, "{info}");
    assert_eq!(info["open"], true);
    assert_eq!(info["kek"], true);
    assert_eq!(info["code_preset"], false);
    assert!(info["regions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "SG"));
    assert!(info.get("code").is_none());
    let feeds = info["feeds"].as_array().unwrap();
    assert!(!feeds.is_empty());
    assert_eq!(feeds.len() as i64, count(&pool, "app_feeds").await);
    let off = feeds[0]["id"].clone();
    // The internet check waits for staging. Its result is only for who has the setup code, and
    // never with the error text.
    assert!(info.get("internet").is_none(), "{info}");
    let ask = |code: &str| {
        let body = json!({ "code": code });
        call(
            &app,
            Method::POST,
            "/api/v1/setup/wizard/internet",
            Some(body),
        )
    };
    let (s, v) = ask("AAAA-AAAA-AAAA").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(!v.to_string().contains("waiting"), "{v}");
    let (s, v) = ask(&code).await;
    assert_eq!((s, &v), (StatusCode::OK, &json!({"internet": "waiting"})));
    internet(&pool, "failed: no feed answered (dns error)").await;
    let (_, v) = ask(&code).await;
    assert_eq!(v, json!({"internet": "failed"}));
    assert_eq!(info["windows_updates"]["mydm_available"], false);
    assert_eq!(info["platforms"].as_array().unwrap().len(), 3);

    // Wrong codes are refused (and count as failed sign-ins); the right one, in any case, works.
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/v1/setup/wizard/code",
        Some(json!({"code": "AAAA-AAAA-AAAA"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/v1/setup/wizard",
        Some(answers("AAAA-AAAA-AAAA")),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let lower = code.to_lowercase();
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/v1/setup/wizard/code",
        Some(json!({"code": lower})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Bad answers change nothing.
    let mut bad = answers(&code);
    bad["owner"]["password"] = json!("short");
    let (s, _) = call(&app, Method::POST, "/api/v1/setup/wizard", Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut bad = answers(&code);
    bad["organization"]["time_zone"] = json!("../etc/passwd");
    let (s, _) = call(&app, Method::POST, "/api/v1/setup/wizard", Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut bad = answers(&code);
    bad["second_admin"]["username"] = json!("alex");
    let (s, _) = call(&app, Method::POST, "/api/v1/setup/wizard", Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut bad = answers(&code);
    bad["organization"]["language"] = json!("klingon!");
    let (s, _) = call(&app, Method::POST, "/api/v1/setup/wizard", Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut bad = answers(&code);
    bad["groups"] = json!(["windows", "beos"]);
    let (s, _) = call(&app, Method::POST, "/api/v1/setup/wizard", Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut bad = answers(&code);
    bad["proxy_url"] = json!("ftp://proxy.example");
    let (s, _) = call(&app, Method::POST, "/api/v1/setup/wizard", Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // A server chosen without its address: an own WSUS server, or MyDM without MDM_PUBLIC_URL.
    for w in [json!({"source": "wsus"}), json!({"source": "mydm"})] {
        let mut bad = answers(&code);
        bad["windows_updates"] = w;
        let (s, _) = call(&app, Method::POST, "/api/v1/setup/wizard", Some(bad)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM admin_users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 0);

    let mut good = answers(&code);
    good["feeds_off"] = json!([off]);
    let (s, v) = call(&app, Method::POST, "/api/v1/setup/wizard", Some(good)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["username"], "alex");
    assert_eq!(v["groups"].as_array().unwrap().len(), 2);
    let groups: Vec<String> = sqlx::query_scalar("SELECT name FROM device_groups ORDER BY name")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(groups, vec!["Linux devices", "Windows devices"]);
    let disabled: Vec<uuid::Uuid> =
        sqlx::query_scalar("SELECT id FROM app_feeds WHERE NOT enabled")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(json!(disabled), json!([off]));
    assert_eq!(
        setting(&pool, "network.proxy_url").await,
        Some(json!("http://proxy.example:3128"))
    );
    assert_eq!(
        setting(&pool, "network.no_proxy").await,
        Some(json!(".corp.lan"))
    );
    let owners: Vec<(String, String, String)> =
        sqlx::query_as("SELECT username, display, role FROM admin_users ORDER BY username")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        owners,
        vec![
            ("alex".into(), "Alex Tan".into(), "owner".into()),
            ("sam".into(), "sam".into(), "owner".into()),
        ]
    );
    assert_eq!(
        setting(&pool, "branding.organization").await,
        Some(json!("Example Ltd"))
    );
    assert_eq!(setting(&pool, "locale.region").await, Some(json!("SG")));
    assert_eq!(
        setting(&pool, "locale.time_zone").await,
        Some(json!("Asia/Singapore"))
    );
    assert_eq!(setting(&pool, "locale.default").await, Some(json!("en-SG")));
    assert_eq!(
        setting(&pool, "auth.require_second_factor").await,
        None,
        "left at its default (on)"
    );
    for (key, v) in [
        ("windows_update.source", Some(json!("wsus"))),
        (
            "windows_update.wsus_url",
            Some(json!("https://wsus.example:8531")),
        ),
        // Not used with their own WSUS server: left at their defaults.
        ("os_catalog.mode", None),
        ("drivers.discovery", None),
    ] {
        assert_eq!(setting(&pool, key).await, v, "{key}");
    }
    assert_eq!(step(&pool).await.as_deref(), Some("done: Owner alex, sam"));
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE actor = 'system:setup-wizard'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(audited >= 12, "{audited}");

    // The proxy from the wizard is checked again.
    let check: String =
        sqlx::query_scalar("SELECT outcome FROM setup_steps WHERE step = 'internet_check'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(check, "pending");

    // The Owner signs in as usual and is asked to set up a second step.
    let (s, l) = call(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username": "alex", "password": "correct horse battery"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{l}");
    assert!(l["enroll"]["secret"].is_string());

    // The wizard is gone: same code, every route a bare 404; a restart doesn't bring it back.
    for (m, uri, body) in [
        (Method::GET, "/api/v1/setup/wizard", None),
        (
            Method::POST,
            "/api/v1/setup/wizard/internet",
            Some(json!({ "code": code })),
        ),
        (
            Method::POST,
            "/api/v1/setup/wizard/code",
            Some(json!({"code": code})),
        ),
        (Method::POST, "/api/v1/setup/wizard", Some(answers(&code))),
    ] {
        let (s, _) = call(&app, m, uri, body).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{uri}");
    }
    assert_eq!(
        open(&st, None, false).await.unwrap(),
        Opened::Closed("done: Owner alex, sam".into())
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn optional_two_step_and_preset_code(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = state(&pool);
    assert_eq!(
        open(&st, Some("lab1-lab2-lab3".into()), false)
            .await
            .unwrap(),
        Opened::Preset
    );
    let app = mdm_api::router(st.clone());
    let mut a = answers("LAB1LAB2LAB3");
    a["second_admin"] = Value::Null;
    a["require_second_factor"] = json!(false);
    a["organization"] = json!({"name": "", "region": "", "time_zone": ""});
    a["groups"] = json!([]);
    a["proxy_url"] = json!("");
    a["no_proxy"] = json!("");
    let (s, v) = call(&app, Method::POST, "/api/v1/setup/wizard", Some(a)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        setting(&pool, "auth.require_second_factor").await,
        Some(json!(false))
    );
    assert_eq!(
        setting(&pool, "locale.region").await,
        None,
        "empty: the console detects it later"
    );
    assert_eq!(setting(&pool, "branding.organization").await, None);
    assert_eq!(count(&pool, "device_groups").await, 0);
    assert_eq!(setting(&pool, "network.proxy_url").await, None);
    let internet: Option<String> =
        sqlx::query_scalar("SELECT outcome FROM setup_steps WHERE step = 'internet_check'")
            .fetch_optional(&pool)
            .await
            .unwrap();
    assert_eq!(internet, None, "no feeds were added, so no check was due");
    // Without a required second step the Owner may skip enrolling one.
    let (s, l) = call(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username": "alex", "password": "correct horse battery"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{l}");
    assert_eq!(l["skip_allowed"], true);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn existing_installations_and_demo_skip_it(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = state(&pool);
    // An installation from before the wizard: it already has a device group.
    let app = mdm_api::router(st.clone());
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/device-groups")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"name": "Laptops"}).to_string()))
        .unwrap();
    assert!(app.clone().oneshot(r).await.unwrap().status().is_success());
    assert_eq!(
        open(&st, None, false).await.unwrap(),
        Opened::Closed("skipped: existing installation".into())
    );
    let (s, _) = call(&app, Method::GET, "/api/v1/setup/wizard", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Recorded once: deleting the group later doesn't bring the wizard back.
    sqlx::query("DELETE FROM device_groups")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        open(&st, None, false).await.unwrap(),
        Opened::Closed("skipped: existing installation".into())
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn demo_mode_skips_it(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = state(&pool);
    assert_eq!(
        open(&st, None, true).await.unwrap(),
        Opened::Closed("skipped: demo mode".into())
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_server_set_up_meanwhile_closes_it(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = state(&pool);
    let Opened::NewCode(code) = open(&st, None, false).await.unwrap() else {
        panic!("open");
    };
    let app = mdm_api::router(st.clone());
    // Someone used the bootstrap token to make an account first.
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/users")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"username": "ops", "role": "owner", "password": "a long enough password"})
                .to_string(),
        ))
        .unwrap();
    assert!(app.clone().oneshot(r).await.unwrap().status().is_success());
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/v1/setup/wizard",
        Some(answers(&code)),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = call(&app, Method::GET, "/api/v1/setup/wizard", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// A code set in advance is not in the log: the page is told so, without the code.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_preset_code_is_named_not_shown(pool: PgPool) {
    let st = state(&pool);
    let app = mdm_api::router(st.clone());
    let preset = "LAB1-LAB2-LAB3";
    let opened = open(&st, Some(preset.into()), false).await.unwrap();
    assert_eq!(opened, Opened::Preset);
    let (_, info) = call(&app, Method::GET, "/api/v1/setup/wizard", None).await;
    assert_eq!(info["code_preset"], true);
    assert!(!info.to_string().contains("LAB1"));
    let body = Some(json!({ "code": preset }));
    let (s, _) = call(&app, Method::POST, "/api/v1/setup/wizard/code", body).await;
    assert!(s.is_success(), "{s}");
}
