// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Android apps from F-Droid and Google Play into the app catalog (PLAN.md, "App catalog import
//! from Google Play and F-Droid"), end to end:
//! an F-Droid repository (the signed fixture from mdm-feeds, served locally) is added as a feed →
//! staging reads its index after checking entry.jar against the configured fingerprint → the
//! package browser lists the app under its name → a pasted F-Droid link tracks it → staging
//! downloads the APK, checks hash, package, version code and signer, and stores an
//! `android.applications@1` value → once approved, the rollout fills the APK fields into a policy
//! that names the catalog app, keeping the admin's install type. A feed with the wrong
//! fingerprint is refused. Google Play apps are added by package name or link only, and an
//! `android.play_app@1` setting publishes.
//! Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    extract::State,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    Router,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    policy::PolicyVersion,
    DEFAULT_TENANT_ID,
};
use mdm_signer::Kek;
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::Arc;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/mdm-feeds/tests/fixtures/fdroid"
);

type Files = Arc<HashMap<String, Vec<u8>>>;

async fn file(State(files): State<Files>, uri: axum::http::Uri) -> impl IntoResponse {
    match files.get(uri.path()) {
        Some(b) => (StatusCode::OK, b.clone()),
        None => (StatusCode::NOT_FOUND, vec![]),
    }
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURE}/{name}")).unwrap()
}

fn text(name: &str) -> String {
    String::from_utf8(read(name)).unwrap().trim().to_string()
}

async fn serve_repo() -> String {
    let mut files = HashMap::new();
    for p in ["entry.jar", "index-v2.json", "org.example.hello_3.apk"] {
        files.insert(format!("/repo/{p}"), read(p));
    }
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = Router::new().fallback(file).with_state(Arc::new(files));
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("{base}/repo")
}

async fn admin(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req
            .header(header::CONTENT_LENGTH, "0")
            .body(Body::empty())
            .unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let s = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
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

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn fdroid_feed_browse_track_convert_and_roll_out(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek)
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let url = serve_repo().await;

    // An F-Droid feed needs the repository key's fingerprint.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "nofp", "kind": "fdroid", "url": url})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("fingerprint"), "{v}");
    let (s, fd) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "F-Droid test", "kind": "fdroid", "url": url,
                    "options": {"fingerprint": text("fingerprint.txt")}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{fd}");
    let fd_id = fd["id"].as_str().unwrap().to_string();
    let (_, wrong) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "wrong key", "kind": "fdroid", "url": url,
                    "options": {"fingerprint": text("fingerprint-other.txt")}})),
    )
    .await;
    let wrong_id = wrong["id"].as_str().unwrap().to_string();

    // Staging reads both: the signed index is stored, the other refused with both fingerprints.
    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 1);
    let (s, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{fd_id}/packages?q=hello"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 1, "{page}");
    let p = &page["packages"][0];
    assert_eq!(p["id"], "org.example.hello");
    assert_eq!(p["name"], "Hello");
    assert_eq!(p["latest_version"], "1.2");
    assert_eq!(p["description"], "A test app");
    assert_eq!(page["index"]["signed"], true);
    let (_, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{wrong_id}/packages"),
        None,
    )
    .await;
    assert_eq!(page["total"], 0);
    assert!(
        page["index"]["error"]
            .as_str()
            .unwrap()
            .contains(&text("fingerprint-other.txt")),
        "{page}"
    );
    // The allow-list box finds it by its app name.
    let (_, sug) = admin(&app, Method::GET, "/api/v1/app-updates/suggest?q=hel", None).await;
    assert!(
        sug.as_array().unwrap().iter().any(|x| x["kind"] == "index"
            && x["package_id"] == "org.example.hello"
            && x["name"] == "Hello"),
        "{sug}"
    );

    // Track it from a pasted F-Droid page link; an ABI preference is checked.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources/import",
        Some(
            json!({"feed_id": fd_id, "text": "https://f-droid.org/packages/org.example.hello/\n",
                    "track": {"approval": "manual"}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["results"][0]["result"], "added", "{v}");
    let (_, sources) = admin(&app, Method::GET, "/api/v1/app-updates/sources", None).await;
    let src = sources
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["feed_id"] == fd_id.as_str())
        .unwrap()
        .clone();
    let sid = src["id"].as_str().unwrap().to_string();
    let app_id = src["app_id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &app,
        Method::PATCH,
        &format!("/api/v1/app-updates/sources/{sid}"),
        Some(json!({"prefs": {"abis": ["sparc"]}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = admin(
        &app,
        Method::PATCH,
        &format!("/api/v1/app-updates/sources/{sid}"),
        Some(json!({"prefs": {"abis": ["x86_64", "arm64-v8a"]}})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (_, apps) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    assert!(
        apps.as_array()
            .unwrap()
            .iter()
            .any(|a| a["id"] == app_id.as_str() && a["platform"] == "android"),
        "{apps}"
    );

    // Staging converts the APK: hash from the signed index, then package, version code and
    // signer read from the file.
    let sum = staging.poll_due(Utc::now()).await.unwrap();
    assert!(sum.converted >= 1, "{sum:?}");
    let (_, d) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{sid}"),
        None,
    )
    .await;
    let v = d["versions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["version"] == "1.2")
        .unwrap_or_else(|| panic!("{d}"))
        .clone();
    let apk = read("org.example.hello_3.apk");
    let sha = hex::encode(sha2::Sha256::digest(&apk));
    assert_eq!(v["review"], json!([]), "{v}");
    let setting = &v["setting"];
    assert_eq!(setting["packageName"], "org.example.hello", "{v}");
    assert_eq!(setting["mdm"]["sha256"], sha.as_str());
    assert_eq!(setting["mdm"]["versionCode"], 3);
    assert_eq!(
        setting["mdm"]["name"], "Hello",
        "the device shows the app's name, not its package"
    );
    assert_eq!(
        setting["mdm"]["signingCertSha256"],
        text("apk-signer.txt").as_str()
    );
    assert_eq!(setting["mdm"]["app_id"], app_id.as_str());
    assert_eq!(d["source"]["name"], "Hello", "{d}");

    // A policy that names the catalog app, offered in the app store; on a group.
    let (_, g) = admin(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Phones"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, p) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Phone apps"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [
            {"type": "android.applications@1", "id": "org.example.hello",
             "value": {"packageName": "org.example.hello", "installType": "AVAILABLE",
                       "mdm": {"app_id": app_id}}},
            {"type": "android.play_app@1", "id": "org.mozilla.firefox",
             "value": {"packageName": "org.mozilla.firefox", "installType": "FORCE_INSTALLED",
                       "mdm": {"name": "Firefox"}}}
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &app,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Approved by hand: the rollout fills in the APK and keeps the admin's install type.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/versions/decide",
        Some(json!({"decision": "approve", "reason": "checked",
                    "items": [{"source_id": sid, "version": "1.2"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let e = mdm_api::app_updates::run_engine(&state, Utc::now())
        .await
        .unwrap();
    assert_eq!(e.rolled_out, 1, "{e:?}");
    let (_, a) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/device-groups/{gid}/policies"),
        None,
    )
    .await;
    let ver = a["assignments"][0]["version"].as_i64().unwrap();
    assert_eq!(ver, 2, "{a}");
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/{ver}"),
        None,
    )
    .await;
    let pol: PolicyVersion = serde_json::from_value(pv["policy"].clone()).unwrap();
    let s = pol
        .settings
        .iter()
        .find(|s| s.setting_type == "android.applications@1")
        .unwrap();
    assert_eq!(s.value["installType"], "AVAILABLE");
    assert_eq!(s.value["mdm"]["sha256"], sha.as_str());
    assert_eq!(s.value["mdm"]["versionCode"], 3);
    assert_eq!(
        s.value["mdm"]["signingCertSha256"],
        text("apk-signer.txt").as_str()
    );
    assert!(pol
        .settings
        .iter()
        .any(|s| s.setting_type == "android.play_app@1"));
    let _ = std::fs::remove_dir_all(&content);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn google_play_apps_by_package_name(pool: PgPool) {
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let app = mdm_api::router(state);
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/apps/play",
        Some(json!({"text": "https://play.google.com/store/apps/details?id=org.mozilla.firefox&hl=en\ncom.whatsapp\nnot a package\n# a comment\n",
                    "packages": [{"package": "market://details?id=com.whatsapp"},
                                 {"package": "com.microsoft.teams", "name": "Microsoft Teams"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let r: Vec<&str> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["result"].as_str().unwrap())
        .collect();
    assert_eq!(r, ["added", "added", "invalid", "exists", "added"], "{v}");
    assert_eq!(v["added"], 3);
    let teams = &v["results"][4];
    assert_eq!(teams["setting_type"], "android.play_app@1");
    assert_eq!(teams["setting"]["packageName"], "com.microsoft.teams");
    assert_eq!(teams["setting"]["installType"], "AVAILABLE");
    assert_eq!(teams["setting"]["mdm"]["name"], "Microsoft Teams");
    // Added again: nothing new.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/apps/play",
        Some(json!({"text": "com.whatsapp"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["results"][0]["result"], "exists");
    let (s, list) = admin(&app, Method::GET, "/api/v1/apps/play", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let pk: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["package"].as_str().unwrap())
        .collect();
    assert_eq!(pk.len(), 3);
    assert!(pk.contains(&"org.mozilla.firefox"));
    let (_, audit) = admin(&app, Method::GET, "/api/v1/audit?limit=50", None).await;
    assert!(audit.to_string().contains("app.play_added"), "{audit}");
}
