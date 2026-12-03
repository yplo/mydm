// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Alpine (apk) repositories as a feed end to end (PLAN.md, "Upstream updates", Alpine
//! sources): the signed fixture repositories from mdm-feeds (made with abuild-sign and
//! apk-tools 3), served locally, are added as feeds → staging reads their package lists once the
//! index signature checks out (v2 `APKINDEX.tar.gz` and v3 `packages.adb`) → the browser finds
//! the packages offline → tracked packages are converted into `linux.apk_package@1` values, each
//! file checked against the signed index → an approved version goes into a policy as that
//! setting type, and a rollout moves it → a feed with the wrong key is refused. Needs
//! `DATABASE_URL`.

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
    "/../../crates/mdm-feeds/tests/fixtures/alpine"
);

type Files = Arc<HashMap<String, Vec<u8>>>;

async fn file(State(files): State<Files>, uri: axum::http::Uri) -> impl IntoResponse {
    match files.get(uri.path()) {
        Some(b) => (StatusCode::OK, b.clone()),
        None => (StatusCode::NOT_FOUND, vec![]),
    }
}

async fn serve_repo() -> String {
    let mut files = HashMap::new();
    for p in [
        "v2/x86_64/APKINDEX.tar.gz",
        "v2/x86_64/hello-1.0-r0.apk",
        "v2/x86_64/hi-2.0-r1.apk",
        "v3/x86_64/packages.adb",
        "v3/x86_64/hi-2.0-r1.apk",
        "v3/x86_64/hello-1.0-r0.apk",
    ] {
        files.insert(
            format!("/repo/{p}"),
            std::fs::read(format!("{FIXTURE}/{p}")).unwrap(),
        );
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

fn key(name: &str) -> String {
    std::fs::read_to_string(format!("{FIXTURE}/{name}")).unwrap()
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
async fn alpine_feed_browse_track_convert_and_add_to_a_policy(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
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

    // An Alpine feed needs the repository's keys (or `trusted`).
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "nokey", "kind": "alpine", "url": format!("{url}/v2")})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("signed_by"), "{v}");
    let mut ids = vec![];
    for (name, path, index) in [("v2 repo", "v2", "v2"), ("v3 repo", "v3", "v3")] {
        let (s, feed) = admin(
            &app,
            Method::POST,
            "/api/v1/app-feeds",
            Some(
                json!({"name": name, "kind": "alpine", "url": format!("{url}/{path}"),
                        "options": {"architecture": "x86_64", "index": index,
                                    "signed_by": key("key.rsa.pub")}}),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{feed}");
        ids.push(feed["id"].as_str().unwrap().to_string());
    }
    let (_, wrong) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(
            json!({"name": "wrong key", "kind": "alpine", "url": format!("{url}/v3"),
                    "options": {"index": "v3", "signed_by": key("other.rsa.pub")}}),
        ),
    )
    .await;
    let wrong_id = wrong["id"].as_str().unwrap().to_string();

    // Staging reads the signed ones and refuses the other.
    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 2);
    for id in &ids {
        let (s, page) = admin(
            &app,
            Method::GET,
            &format!("/api/v1/app-feeds/{id}/packages"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{page}");
        assert_eq!(page["total"], 2, "{page}");
        assert_eq!(page["index"]["signed"], true);
        let hi = page["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "hi")
            .unwrap()
            .clone();
        assert_eq!(hi["latest_version"], "2.0-r1");
        assert_eq!(hi["description"], "MyDM test package hi");
        assert_eq!(hi["section"], "MIT");
    }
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
            .contains("not signed by a configured key"),
        "{page}"
    );
    let (_, sug) = admin(
        &app,
        Method::GET,
        "/api/v1/app-updates/suggest?q=helo",
        None,
    )
    .await;
    assert!(
        sug.as_array()
            .unwrap()
            .iter()
            .any(|x| x["package_id"] == "hello"),
        "{sug}"
    );

    // Track hi (a v2 package from the v2 feed, a v3 package from the v3 feed) and hello, and
    // let staging convert them.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources/import",
        Some(json!({"packages": [
                        {"feed_id": ids[0], "package_id": "hi", "name": "hi (v2)"},
                        {"feed_id": ids[1], "package_id": "hi", "name": "hi (v3)"},
                        {"feed_id": ids[1], "package_id": "hello", "name": "hello"}],
                    "track": {"approval": "manual"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let sum = staging.poll_due(Utc::now()).await.unwrap();
    assert!(sum.converted >= 3, "{sum:?}");
    let (_, sources) = admin(&app, Method::GET, "/api/v1/app-updates/sources", None).await;
    let mut by_name = HashMap::new();
    for s in sources.as_array().unwrap() {
        by_name.insert(
            s["name"].as_str().unwrap().to_string(),
            s["id"].as_str().unwrap().to_string(),
        );
    }
    let version = |sid: String, ver: &'static str| {
        let app = app.clone();
        async move {
            let (_, src) = admin(
                &app,
                Method::GET,
                &format!("/api/v1/app-updates/sources/{sid}"),
                None,
            )
            .await;
            src["versions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["version"] == ver)
                .unwrap_or_else(|| panic!("{src}"))
                .clone()
        }
    };
    for (name, file, arch) in [
        ("hi (v2)", "v2/x86_64/hi-2.0-r1.apk", Some("x86_64")),
        ("hi (v3)", "v3/x86_64/hi-2.0-r1.apk", Some("x86_64")),
        ("hello", "v3/x86_64/hello-1.0-r0.apk", None),
    ] {
        let ver = if name == "hello" { "1.0-r0" } else { "2.0-r1" };
        let v = version(by_name[name].clone(), ver).await;
        let bytes = std::fs::read(format!("{FIXTURE}/{file}")).unwrap();
        let s = &v["setting"];
        assert!(s.get("format").is_none(), "{v}");
        assert_eq!(s["package_name"], name.split(' ').next().unwrap(), "{v}");
        assert_eq!(s["version"], ver);
        assert_eq!(
            s["mdm"]["sha256"],
            hex::encode(sha2::Sha256::digest(&bytes)).as_str()
        );
        match arch {
            Some(a) => assert_eq!(s["mdm"]["architectures"], json!([a]), "{v}"),
            None => assert!(s["mdm"].get("architectures").is_none(), "{v}"),
        }
        assert_eq!(v["review"], json!([]), "{name}: {v}");
    }

    // Approved by hand, then added to a policy: as `linux.apk_package@1`, install only.
    let sid = by_name["hi (v3)"].clone();
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/versions/decide",
        Some(json!({"decision": "approve", "reason": "checked",
                    "items": [{"source_id": sid, "version": "2.0-r1"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, p) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Alpine apps"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/add-to-policy"),
        Some(json!({"policy_id": pid, "mode": "store"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/add-to-policy"),
        Some(json!({"policy_id": pid, "mode": "install"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["type"], "linux.apk_package@1");
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/1"),
        None,
    )
    .await;
    let pol: PolicyVersion = serde_json::from_value(pv["policy"].clone()).unwrap();
    let s = &pol.settings[0];
    assert_eq!(s.setting_type, "linux.apk_package@1");
    assert_eq!(s.value["action"], "install");
    assert_eq!(s.value["package_name"], "hi");
    assert_eq!(s.value["mdm"]["architectures"], json!(["x86_64"]));
    assert!(s.platforms.is_empty() || s.platforms.iter().all(|p| p.as_str() == "linux"));
    let _ = std::fs::remove_dir_all(&content);
}
