// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Web apps as installable apps (docs/contracts/v1.md §28): the catalogue and what publishing a
//! policy with web app settings writes into it. Needs `DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn send(app: &Router, r: Request<Body>) -> (StatusCode, Vec<u8>, header::HeaderMap) {
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let h = resp.headers().clone();
    (
        s,
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
        h,
    )
}

fn req(method: Method, uri: &str, bearer: &str, body: Option<Value>) -> Request<Body> {
    let r = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    }
}

fn raw(uri: &str, bearer: &str, bytes: Vec<u8>, name: &str) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("x-filename", name)
        .body(Body::from(bytes))
        .unwrap()
}

fn v(b: &[u8]) -> Value {
    serde_json::from_slice(b).unwrap_or(Value::Null)
}

/// Trust root, policy key and manifest v1, so policies can be published.
async fn signing(admin: &Router) {
    let root = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (_, r, _) = send(
        admin,
        req(
            Method::POST,
            "/api/v1/key-manifests/trust-roots",
            ADMIN,
            Some(json!({"public_key": pk})),
        ),
    )
    .await;
    let root_kid = v(&r)["kid"].as_str().unwrap().to_string();
    let (_, k, _) = send(
        admin,
        req(
            Method::POST,
            "/api/v1/keys",
            ADMIN,
            Some(json!({"role": "policy"})),
        ),
    )
    .await;
    let (_, d, _) = send(
        admin,
        req(Method::GET, "/api/v1/key-manifests/draft", ADMIN, None),
    )
    .await;
    let m: mdm_core::envelope::KeyManifest = serde_json::from_slice(&d).unwrap();
    let env = mdm_core::envelope::Envelope::sign(
        mdm_core::keys::PayloadType::KeyManifest,
        &root_kid,
        &root,
        &m,
    )
    .unwrap();
    send(
        admin,
        req(
            Method::POST,
            "/api/v1/key-manifests",
            ADMIN,
            Some(json!({"envelope": env})),
        ),
    )
    .await;
    let kid = v(&k)["kid"].as_str().unwrap().to_string();
    let (s, _, _) = send(
        admin,
        req(
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            ADMIN,
            None,
        ),
    )
    .await;
    assert!(s.is_success());
}

const SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32"><rect width="32" height="32" rx="6" fill="#0a7"/><circle cx="16" cy="16" r="8" fill="#fff"/></svg>"##;

fn with_if_match(mut r: Request<Body>, tag: &str) -> Request<Body> {
    r.headers_mut()
        .insert(header::IF_MATCH, tag.parse().unwrap());
    r
}

/// Web apps (docs/contracts/v1.md §28): catalogue entries with checked fields and server-made icon
/// sets; publishing fills every server field of `desktop.web_app@1` / `android.web_app@1` from the
/// entry; stale edits get 412; an entry in use can't be deleted; plain http only for listed hosts.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn web_apps_catalogue_and_publish(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-webapps-test-{}", uuid::Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek)
            .with_content(store.clone()),
    );
    signing(&admin).await;

    // Checks: plain http refused, a script address refused, colours and scope normalised.
    for bad in [
        json!({"name": "Wiki", "start_url": "http://wiki.corp.lan/"}),
        json!({"name": "X", "start_url": "javascript:alert(1)"}),
        json!({"name": "", "start_url": "https://example.com/"}),
        json!({"name": "X", "start_url": "https://example.com/a/", "scope": "https://example.com/b/"}),
    ] {
        let (s, b, _) = send(
            &admin,
            req(Method::POST, "/api/v1/web-apps", ADMIN, Some(bad.clone())),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::BAD_REQUEST,
            "{bad}: {}",
            String::from_utf8_lossy(&b)
        );
    }
    let (s, b, h) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/web-apps",
            ADMIN,
            Some(json!({"name": "Intranet", "short_name": "Intra", "start_url": "https://intra.example.com/portal/home",
                        "theme_color": "#00AA77", "category": "Office"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let w = v(&b);
    let id = w["id"].as_str().unwrap().to_string();
    assert_eq!(w["scope"], "https://intra.example.com/portal/");
    assert_eq!(w["theme_color"], "#00aa77");
    assert_eq!(h[header::ETAG], "\"1\"");
    // The drawn icon set: 8 PNG sizes, 2 maskable, 1 .ico, all in the content store.
    let icons = w["icons"].as_array().unwrap().clone();
    assert_eq!(icons.len(), 11, "{w}");
    for i in &icons {
        assert!(
            store
                .path(i["sha256"].as_str().unwrap())
                .is_some_and(|p| p.exists()),
            "{i}"
        );
    }

    // Plain http once the host is listed.
    let (s, b, _) = send(
        &admin,
        req(
            Method::PATCH,
            "/api/v1/settings",
            ADMIN,
            Some(json!({"values": {"web_apps.http_hosts": "wiki.corp.lan"}})),
        ),
    )
    .await;
    assert!(s.is_success(), "{}", String::from_utf8_lossy(&b));
    let (s, b, _) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/web-apps",
            ADMIN,
            Some(json!({"name": "Wiki", "start_url": "http://wiki.corp.lan/"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));

    // Numbered pages.
    let (_, b, _) = send(
        &admin,
        req(
            Method::GET,
            "/api/v1/web-apps?limit=1&offset=1",
            ADMIN,
            None,
        ),
    )
    .await;
    assert_eq!(
        (&v(&b)["total"], &v(&b)["items"][0]["name"]),
        (&json!(2), &json!("Wiki"))
    );

    // Upload an SVG icon: a new set, version 2; unsafe SVGs refused.
    let (s, b, _) = send(
        &admin,
        raw(
            &format!("/api/v1/web-apps/{id}/icon"),
            ADMIN,
            SVG.as_bytes().to_vec(),
            "i.svg",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let w = v(&b);
    assert_eq!(w["version"], 2);
    assert!(w["icon_source_sha256"].is_string());
    assert_ne!(w["icons"], json!(icons));
    let (s, _, _) = send(
        &admin,
        raw(&format!("/api/v1/web-apps/{id}/icon"), ADMIN, br#"<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><script>x()</script></svg>"#.to_vec(), "x.svg"),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Edit with a stale ETag: 412; with the current one: version 3.
    let patch = json!({"description": "Company portal"});
    let (s, _, _) = send(
        &admin,
        with_if_match(
            req(
                Method::PATCH,
                &format!("/api/v1/web-apps/{id}"),
                ADMIN,
                Some(patch.clone()),
            ),
            "\"1\"",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED);
    let (s, b, _) = send(
        &admin,
        with_if_match(
            req(
                Method::PATCH,
                &format!("/api/v1/web-apps/{id}"),
                ADMIN,
                Some(patch),
            ),
            "\"2\"",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    assert_eq!(v(&b)["version"], 3);
    assert_eq!(v(&b)["name"], "Intranet");

    // Publish: the server fills every field from the entry and drops what the request said.
    let (_, p, _) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/policies",
            ADMIN,
            Some(json!({"name": "Web apps"})),
        ),
    )
    .await;
    let pid = v(&p)["id"].as_str().unwrap().to_string();
    let settings = json!([
        {"type": "desktop.web_app@1", "id": id, "value": {"install_type": "available",
            "start_url": "https://evil.example/", "mdm": {"app_id": id, "icons": []}}},
        {"type": "android.web_app@1", "id": id, "value": {"installType": "FORCE_INSTALLED", "mdm": {"app_id": id}}}
    ]);
    let (s, b, _) = send(
        &admin,
        req(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            ADMIN,
            Some(json!({"settings": settings})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let (_, b, _) = send(
        &admin,
        req(
            Method::GET,
            &format!("/api/v1/policies/{pid}/versions/1"),
            ADMIN,
            None,
        ),
    )
    .await;
    let pv = v(&b);
    let d = &pv["policy"]["settings"][0]["value"];
    assert_eq!(d["start_url"], "https://intra.example.com/portal/home");
    assert_eq!(d["name"], "Intranet");
    assert_eq!(d["short_name"], "Intra");
    assert_eq!(d["description"], "Company portal");
    assert_eq!(d["install_type"], "available");
    assert_eq!(d["mdm"]["version"], 3);
    assert_eq!(d["mdm"]["icons"].as_array().unwrap().len(), 11);
    let a = &pv["policy"]["settings"][1]["value"];
    assert_eq!(a["title"], "Intranet");
    assert_eq!(a["startUrl"], "https://intra.example.com/portal/home");
    assert_eq!(a["displayMode"], "STANDALONE");
    assert_eq!(a["versionCode"], 3);
    assert_eq!(a["mdm"]["themeColor"], "#00aa77");

    // Unknown entry or a setting id that isn't the entry's id: refused.
    let other = uuid::Uuid::now_v7().to_string();
    for bad in [
        json!([{"type": "desktop.web_app@1", "id": other, "value": {"install_type": "required", "mdm": {"app_id": other}}}]),
        json!([{"type": "desktop.web_app@1", "id": "something-else", "value": {"install_type": "required", "mdm": {"app_id": id}}}]),
    ] {
        let (s, _, _) = send(
            &admin,
            req(
                Method::POST,
                &format!("/api/v1/policies/{pid}/versions"),
                ADMIN,
                Some(json!({"settings": bad})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    // A setting without an id takes the web app's id.
    let (s, b, _) = send(&admin, req(Method::POST, &format!("/api/v1/policies/{pid}/versions"), ADMIN, Some(json!({"settings": [
        {"type": "desktop.web_app@1", "value": {"install_type": "required", "mdm": {"app_id": id}}}]})))).await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let (_, b, _) = send(
        &admin,
        req(
            Method::GET,
            &format!("/api/v1/policies/{pid}/versions/2"),
            ADMIN,
            None,
        ),
    )
    .await;
    assert_eq!(v(&b)["policy"]["settings"][0]["id"], json!(id));

    // In use: delete refused naming the policy; the manifest reads.
    let (s, b, _) = send(
        &admin,
        req(
            Method::DELETE,
            &format!("/api/v1/web-apps/{id}"),
            ADMIN,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(String::from_utf8_lossy(&b).contains("Web apps"));
    let (s, b, _) = send(
        &admin,
        req(
            Method::GET,
            &format!("/api/v1/web-apps/{id}/manifest"),
            ADMIN,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v(&b)["id"], format!("mydm:{id}"));
    assert_eq!(v(&b)["icons"].as_array().unwrap().len(), 10);

    // Deleting the policy that uses it (unassigned) frees the entry; deleted, the web app is gone
    // from the list and can't be published again.
    let (s, _, _) = send(
        &admin,
        req(
            Method::DELETE,
            &format!("/api/v1/policies/{pid}"),
            ADMIN,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &admin,
        req(
            Method::DELETE,
            &format!("/api/v1/web-apps/{id}"),
            ADMIN,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, b, _) = send(&admin, req(Method::GET, "/api/v1/web-apps", ADMIN, None)).await;
    assert!(v(&b)["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|w| w["id"] != json!(id)));
    let (_, p, _) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/policies",
            ADMIN,
            Some(json!({"name": "Web apps 2"})),
        ),
    )
    .await;
    let pid2 = v(&p)["id"].as_str().unwrap().to_string();
    let (s, _, _) = send(
        &admin,
        req(
            Method::POST,
            &format!("/api/v1/policies/{pid2}/versions"),
            ADMIN,
            Some(json!({"settings": settings})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action LIKE 'web_app.%'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 5, "create ×2, icon, update, delete");
    let _ = std::fs::remove_dir_all(&dir);
}
