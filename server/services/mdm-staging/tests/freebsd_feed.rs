// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! FreeBSD pkg repositories as a feed end to end (docs/design/freebsd-agent.md, "pkg repositories
//! as app feeds"): the fixture repositories from mdm-feeds (made with pkg itself), served locally,
//! are added as feeds → staging reads their package lists once the catalogue's signature checks
//! out, by key fingerprint and by public key → the browser finds the packages offline → a tracked
//! package is converted into a `freebsd.pkg_package@1` value, its file checked against the signed
//! catalogue → an approved version goes into a policy as that setting type → a feed with the
//! wrong key is refused. Needs `DATABASE_URL`.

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
    "/../../crates/mdm-feeds/tests/fixtures/freebsd"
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
        "prints/packagesite.pkg",
        "prints/All/hello-1.0.pkg",
        "prints/All/hi-2.0_1,1.pkg",
        "pubkey/packagesite.pkg",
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

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{FIXTURE}/{name}"))
        .unwrap()
        .trim()
        .to_string()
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
async fn freebsd_feed_browse_track_convert_and_add_to_a_policy(pool: PgPool) {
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

    let add = |name: &'static str, repo: &'static str, options: Value| {
        let (app, url) = (app.clone(), url.clone());
        async move {
            admin(
                &app,
                Method::POST,
                "/api/v1/app-feeds",
                Some(
                    json!({"name": name, "kind": "freebsd", "url": format!("{url}/{repo}"),
                            "options": options}),
                ),
            )
            .await
        }
    };

    // A FreeBSD feed needs fingerprints or a key (or `trusted`), and a real ABI.
    let (s, v) = add("nokey", "prints", json!({})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("fingerprints"), "{v}");
    let (s, v) = add("abi", "prints", json!({"abi": "amd64", "trusted": true})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let mut ids = vec![];
    for (name, options) in [
        ("prints", json!({"fingerprints": [read("fingerprint")]})),
        ("pubkey", json!({"signed_by": read("pubkey.pub")})),
        ("other", json!({"signed_by": read("other.pub")})),
    ] {
        let repo = if name == "other" { "pubkey" } else { name };
        let (s, feed) = add(name, repo, options).await;
        assert_eq!(s, StatusCode::CREATED, "{feed}");
        ids.push(feed["id"].as_str().unwrap().to_string());
    }

    // Staging reads the two it can check and refuses the third.
    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 2);
    for (i, id) in ids.iter().enumerate() {
        let (s, page) = admin(
            &app,
            Method::GET,
            &format!("/api/v1/app-feeds/{id}/packages"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{page}");
        if i == 2 {
            assert_eq!(page["total"], 0);
            let e = page["index"]["error"].as_str().unwrap();
            assert!(e.contains("not signed by a configured key"), "{page}");
            continue;
        }
        assert_eq!(page["total"], 2, "{page}");
        assert_eq!(page["index"]["signed"], true);
        let list = page["packages"].as_array().unwrap();
        let hi = list.iter().find(|p| p["id"] == "hi").unwrap();
        assert_eq!(hi["latest_version"], "2.0_1,1");
        assert_eq!(hi["description"], "MyDM test package hi");
        assert_eq!(hi["section"], "misc, MIT");
    }

    // Track both packages and let staging convert them.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources/import",
        Some(json!({"packages": [
                        {"feed_id": ids[0], "package_id": "hi", "name": "hi"},
                        {"feed_id": ids[0], "package_id": "hello", "name": "hello"}],
                    "track": {"approval": "manual"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let sum = staging.poll_due(Utc::now()).await.unwrap();
    assert!(sum.converted >= 2, "{sum:?}");
    let (_, sources) = admin(&app, Method::GET, "/api/v1/app-updates/sources", None).await;
    let mut hi = String::new();
    for src in sources.as_array().unwrap() {
        let sid = src["id"].as_str().unwrap();
        let name = src["name"].as_str().unwrap();
        let (_, full) = admin(
            &app,
            Method::GET,
            &format!("/api/v1/app-updates/sources/{sid}"),
            None,
        )
        .await;
        let v = &full["versions"][0];
        let (ver, abi, archs) = match name {
            "hi" => ("2.0_1,1", "FreeBSD:14:amd64", json!(["x86_64"])),
            _ => ("1.0", "FreeBSD:14:*", Value::Null),
        };
        let bytes = std::fs::read(format!("{FIXTURE}/prints/All/{name}-{ver}.pkg")).unwrap();
        let s = &v["setting"];
        assert!(s.get("format").is_none(), "{v}");
        assert_eq!(s["package_name"], name, "{v}");
        assert_eq!(s["version"], ver, "{v}");
        assert_eq!(s["mdm"]["abi"], abi, "{v}");
        assert_eq!(s["mdm"]["architectures"], archs, "{v}");
        assert_eq!(
            s["mdm"]["sha256"],
            hex::encode(sha2::Sha256::digest(&bytes)).as_str()
        );
        assert_eq!(v["review"], json!([]), "{name}: {v}");
        if name == "hi" {
            hi = sid.to_string();
        }
    }

    // Approved by hand, then added to a policy: as `freebsd.pkg_package@1`, install only.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/versions/decide",
        Some(json!({"decision": "approve", "reason": "checked",
                    "items": [{"source_id": hi, "version": "2.0_1,1"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, p) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "FreeBSD apps"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let to_policy = |mode: &'static str| {
        let (app, hi, pid) = (app.clone(), hi.clone(), pid.clone());
        async move {
            admin(
                &app,
                Method::POST,
                &format!("/api/v1/app-updates/sources/{hi}/add-to-policy"),
                Some(json!({"policy_id": pid, "mode": mode})),
            )
            .await
        }
    };
    for mode in ["store", "upgrade"] {
        let (s, v) = to_policy(mode).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    let (s, v) = to_policy("install").await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["type"], "freebsd.pkg_package@1");
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/1"),
        None,
    )
    .await;
    let pol: PolicyVersion = serde_json::from_value(pv["policy"].clone()).unwrap();
    let s = &pol.settings[0];
    assert_eq!(s.setting_type, "freebsd.pkg_package@1");
    assert_eq!(s.value["action"], "install");
    assert_eq!(s.value["version"], "2.0_1,1");
    assert_eq!(s.value["mdm"]["abi"], "FreeBSD:14:amd64");
    assert!(s.platforms.iter().all(|p| p.as_str() == "freebsd"));
    let _ = std::fs::remove_dir_all(&content);
}
