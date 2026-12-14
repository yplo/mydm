// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons of web apps found on their sites (docs/contracts/v1.md §28.3), end to end: an entry queues
//! a lookup, staging (with only its own database rights) reads a mock site, `mdm-api` makes the
//! icon set and puts it into the assigned policies. Uploads win; older entries are queued by the
//! migration. Needs `DATABASE_URL`.

mod common;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::DEFAULT_TENANT_ID;
use mdm_db::web_apps as db;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn send(app: &Router, r: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn as_token(
    app: &Router,
    token: &str,
    m: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    send(app, req.body(body).unwrap()).await
}

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    as_token(app, ADMIN, m, uri, body).await
}

async fn signing_ready(app: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (s, v) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        let (s, v) = admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

fn svg(colour: &str) -> String {
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><rect width="64" height="64" fill="{colour}"/></svg>"##
    )
}

/// A site whose manifest names one icon, which the test can change.
async fn site(icon: Arc<Mutex<String>>) -> String {
    let app = Router::new().fallback(move |uri: axum::http::Uri| async move {
        match uri.path() {
            "/app/" => r#"<link rel="manifest" href="m.json">"#.into_response(),
            "/app/m.json" => r#"{"icons": [{"src": "i.svg", "sizes": "any"}]}"#.into_response(),
            "/app/i.svg" => icon.lock().unwrap().clone().into_response(),
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

/// Web apps are `https://`; the mock site isn't.
async fn point_at(pool: &PgPool, id: &str, url: &str) {
    sqlx::query("UPDATE web_app_icon_lookups SET start_url = $2 WHERE web_app_id = $1::uuid")
        .bind(id)
        .bind(url)
        .execute(pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn found_icons_reach_the_catalogue_and_the_policies(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("mdm-webicons-{}", Uuid::now_v7()));
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek)
        .with_content(store.clone());
    let api = mdm_api::router(st.clone());
    signing_ready(&api).await;
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: store.clone(),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let icon = Arc::new(Mutex::new(svg("#ff0000")));
    let base = site(icon.clone()).await;

    // Adding a web app queues the lookup; until it is done there is a drawn icon.
    let (s, w) = admin(
        &api,
        Method::POST,
        "/api/v1/web-apps",
        Some(json!({"name": "Wiki", "start_url": "https://wiki.example.com/app/"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{w}");
    assert_eq!(w["icon_origin"], "drawn");
    assert_eq!(w["icon_lookup"]["status"], "queued");
    let id = w["id"].as_str().unwrap().to_string();
    let uri = format!("/api/v1/web-apps/{id}");

    // A policy with the drawn icon, assigned to a group.
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Web"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let settings = json!([
        {"type": "desktop.web_app@1", "id": id, "value": {"install_type": "required", "mdm": {"app_id": id}}},
        {"type": "android.web_app@1", "id": id, "value": {"installType": "FORCE_INSTALLED", "mdm": {"app_id": id}}}
    ]);
    let versions = format!("/api/v1/policies/{pid}/versions");
    let (s, v) = admin(
        &api,
        Method::POST,
        &versions,
        Some(json!({"settings": settings})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Staff", "platform": "windows"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    let assigned = format!(
        "/api/v1/device-groups/{}/policies",
        g["id"].as_str().unwrap()
    );
    let (s, v) = admin(
        &api,
        Method::PUT,
        &assigned,
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 5}]})),
    )
    .await;
    assert!(s.is_success(), "{v}");

    // A change that isn't published yet must not ride along with the icon.
    let (s, _) = admin(&api, Method::PATCH, &uri, Some(json!({"name": "Renamed"}))).await;
    assert_eq!(s, StatusCode::OK);

    // Staging finds the icon, the server makes the set and publishes it.
    point_at(&pool, &id, &format!("{base}/app/")).await;
    assert_eq!(staging.web_app_icon_round(true).await.unwrap(), 1);
    assert_eq!(mdm_api::web_app_detect::apply_found(&st).await.unwrap(), 1);
    let (_, w) = admin(&api, Method::GET, &uri, None).await;
    assert_eq!(w["icon_origin"], "detected", "{w}");
    assert_eq!(w["icon_publish"], true);
    assert_eq!(w["icon_lookup"]["status"], "applied");
    assert_eq!(w["icon_lookup"]["found_url"], format!("{base}/app/i.svg"));
    assert_eq!(w["icons"].as_array().unwrap().len(), 11);
    assert_eq!(
        mdm_api::web_app_detect::publish_icons(&st).await.unwrap(),
        1
    );
    assert_eq!(
        mdm_api::web_app_detect::publish_icons(&st).await.unwrap(),
        0
    );
    let (_, a) = admin(&api, Method::GET, &assigned, None).await;
    assert_eq!(a["assignments"][0]["version"], 2, "{a}");
    assert_eq!(a["assignments"][0]["priority"], 5, "{a}");
    let (_, v2) = admin(&api, Method::GET, &format!("{versions}/2"), None).await;
    let d = &v2["policy"]["settings"][0]["value"];
    assert_eq!(d["mdm"]["icons"], w["icons"]);
    assert_eq!(d["mdm"]["version"], w["version"]);
    assert_eq!(d["name"], "Wiki", "only the icon changed");
    let a = &v2["policy"]["settings"][1]["value"];
    assert_eq!(a["mdm"]["icons"], w["icons"]);
    assert_eq!(a["versionCode"], w["version"]);

    // The same icon again changes nothing.
    let (s, v) = admin(&api, Method::POST, &format!("{uri}/icon/detect"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    point_at(&pool, &id, &format!("{base}/app/")).await;
    staging.web_app_icon_round(true).await.unwrap();
    assert_eq!(mdm_api::web_app_detect::apply_found(&st).await.unwrap(), 0);

    // An App manager may look for icons but not publish: devices wait for the next version.
    let (s, t) = admin(
        &api,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "apps", "role": "app_manager"})),
    )
    .await;
    assert!(s.is_success(), "{t}");
    let token = t["token"].as_str().unwrap();
    *icon.lock().unwrap() = svg("#00ff00");
    let (s, v) = as_token(
        &api,
        token,
        Method::POST,
        &format!("{uri}/icon/detect"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    point_at(&pool, &id, &format!("{base}/app/")).await;
    staging.web_app_icon_round(true).await.unwrap();
    assert_eq!(mdm_api::web_app_detect::apply_found(&st).await.unwrap(), 1);
    assert_eq!(
        mdm_api::web_app_detect::publish_icons(&st).await.unwrap(),
        0
    );

    // An upload wins over a lookup that is under way, and a new address doesn't replace it.
    admin(&api, Method::POST, &format!("{uri}/icon/detect"), None).await;
    point_at(&pool, &id, &format!("{base}/app/")).await;
    staging.web_app_icon_round(true).await.unwrap();
    let upload = Request::post(format!("{uri}/icon"))
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .body(Body::from(svg("#0000ff")))
        .unwrap();
    let (s, w) = send(&api, upload).await;
    assert_eq!(s, StatusCode::OK, "{w}");
    assert_eq!(
        (&w["icon_origin"], &w["icon_lookup"]),
        (&json!("uploaded"), &Value::Null)
    );
    assert_eq!(mdm_api::web_app_detect::apply_found(&st).await.unwrap(), 0);
    let (_, w) = admin(
        &api,
        Method::PATCH,
        &uri,
        Some(json!({"start_url": "https://wiki.example.com/app/new"})),
    )
    .await;
    assert_eq!(
        (&w["icon_origin"], &w["icon_lookup"]),
        (&json!("uploaded"), &Value::Null)
    );

    // A newer, unassigned version is somebody's work in progress: not passed over.
    let (s, v) = admin(
        &api,
        Method::POST,
        &versions,
        Some(json!({"settings": settings})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        mdm_api::web_app_detect::publish_icons(&st).await.unwrap(),
        0
    );

    // A site without an icon: said so, and the drawn icon stays.
    let (_, w) = admin(
        &api,
        Method::POST,
        "/api/v1/web-apps",
        Some(json!({"name": "Bare", "start_url": "https://bare.example.com/"})),
    )
    .await;
    let bare = w["id"].as_str().unwrap().to_string();
    point_at(&pool, &bare, &format!("{base}/nothing")).await;
    assert_eq!(staging.web_app_icon_round(true).await.unwrap(), 0);
    let (_, w) = admin(&api, Method::GET, &format!("/api/v1/web-apps/{bare}"), None).await;
    assert_eq!(w["icon_lookup"]["status"], "failed", "{w}");
    assert_eq!(w["icon_origin"], "drawn");

    // Turned off: nothing is queued and asking is refused.
    let (s, v) = admin(
        &api,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"web_apps.detect_icons": false}})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (_, w) = admin(
        &api,
        Method::POST,
        "/api/v1/web-apps",
        Some(json!({"name": "Off", "start_url": "https://off.example.com/"})),
    )
    .await;
    assert_eq!(w["icon_lookup"], Value::Null, "{w}");
    let (s, _) = admin(&api, Method::POST, &format!("{uri}/icon/detect"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let _ = std::fs::remove_dir_all(dir);
}

/// Upgrading: entries with the drawn icon are looked up by themselves, uploads are kept as such.
#[sqlx::test(migrations = false)]
async fn existing_web_apps_are_queued_by_the_migration(pool: PgPool) {
    const VERSION: i64 = 20261207000500;
    let all = &mdm_db::MIGRATOR;
    let before = sqlx::migrate::Migrator {
        migrations: all
            .iter()
            .filter(|m| m.version < VERSION)
            .cloned()
            .collect(),
        ..sqlx::migrate::Migrator::DEFAULT
    };
    before.run(&pool).await.unwrap();
    let rows = [
        ("Public", "https://a.example.com/", None),
        ("Uploaded", "https://b.example.com/", Some("00")),
        ("Plain", "http://wiki.corp.lan/", None),
    ];
    for (name, url, source) in rows {
        sqlx::query(
            "INSERT INTO web_apps (id, tenant_id, name, start_url, scope, icon_source_sha256, created_by)
             VALUES ($1, $2, $3, $4, $4, $5, 'test')",
        )
        .bind(Uuid::now_v7())
        .bind(DEFAULT_TENANT_ID)
        .bind(name)
        .bind(url)
        .bind(source)
        .execute(&pool)
        .await
        .unwrap();
    }
    all.run(&pool).await.unwrap();
    let apps = db::list(&pool, DEFAULT_TENANT_ID, None, None, 10, 0)
        .await
        .unwrap();
    let got: Vec<_> = apps
        .iter()
        .map(|w| {
            (
                w.name.as_str(),
                w.icon_origin.as_str(),
                w.icon_lookup.is_some(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("Public", "drawn", true),
            ("Uploaded", "uploaded", false),
            ("Plain", "drawn", false)
        ]
    );
    let job = db::claim_lookup(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .unwrap();
    assert!(job.publish, "devices that have the web app get its icon");
}
