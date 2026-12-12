// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The full-screen app store's server side (PLAN.md, "App lifecycle and internal app store":
//! full-screen store, unapproved apps; `mdm_core::store`): devices list unapproved apps from the
//! cached feed catalogues only where a policy allows it, only for their platform and never
//! blocked ones; they request one; an admin approves (the package is tracked) or denies, and the
//! device sees the decision. Offers that name a catalogue app get its icon at publish.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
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

async fn upload(app: &Router, bytes: Vec<u8>, name: &str) -> String {
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/content")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("x-filename", name)
        .body(Body::from(bytes))
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    assert!(resp.status().is_success());
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice::<Value>(&b).unwrap()["sha256"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn signing(admin: &Router) {
    let root = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (_, r) = call(
        admin,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(ADMIN),
        Some(json!({"public_key": pk})),
    )
    .await;
    let root_kid = r["kid"].as_str().unwrap().to_string();
    let (_, k) = call(
        admin,
        Method::POST,
        "/api/v1/keys",
        Some(ADMIN),
        Some(json!({"role": "policy"})),
    )
    .await;
    let (_, d) = call(
        admin,
        Method::GET,
        "/api/v1/key-manifests/draft",
        Some(ADMIN),
        None,
    )
    .await;
    let m: mdm_core::envelope::KeyManifest = serde_json::from_value(d).unwrap();
    let env = mdm_core::envelope::Envelope::sign(
        mdm_core::keys::PayloadType::KeyManifest,
        &root_kid,
        &root,
        &m,
    )
    .unwrap();
    call(
        admin,
        Method::POST,
        "/api/v1/key-manifests",
        Some(ADMIN),
        Some(json!({"envelope": env})),
    )
    .await;
    let kid = k["kid"].as_str().unwrap().to_string();
    let (s, _) = call(
        admin,
        Method::POST,
        &format!("/api/v1/keys/{kid}/activate"),
        Some(ADMIN),
        None,
    )
    .await;
    assert!(s.is_success());
}

async fn feed(pool: &PgPool, kind: &str, name: &str, packages: &[(&str, &str, &str)]) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) VALUES ($1, $2, $3, $4, 'https://feed.example', 't')",
    )
    .bind(id)
    .bind(DEFAULT_TENANT_ID)
    .bind(name)
    .bind(kind)
    .execute(pool)
    .await
    .unwrap();
    for (pkg, title, desc) in packages {
        sqlx::query(
            "INSERT INTO feed_packages (tenant_id, feed_id, package_id, version, name, description, publisher)
             VALUES ($1, $2, $3, '1.0', $4, $5, 'Example')",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(id)
        .bind(pkg)
        .bind(title)
        .bind(desc)
        .execute(pool)
        .await
        .unwrap();
    }
    id
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn unapproved_apps_are_listed_requested_and_decided(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-store-test-{}", Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(store.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(pool.clone())
            .with_kek(kek)
            .with_content(store.clone()),
    );
    signing(&admin).await;

    let debian = feed(
        &pool,
        "apt",
        "Debian",
        &[
            ("htop", "htop", "interactive process viewer"),
            ("vim", "Vim", "Vi IMproved text editor"),
            ("nano", "GNU nano", "small text editor"),
            ("telnet", "telnet", "the old remote login client"),
        ],
    )
    .await;
    let rocky = feed(
        &pool,
        "rpm",
        "Rocky 9",
        &[("firefox", "Firefox", "web browser (el9)")],
    )
    .await;
    let choco = feed(
        &pool,
        "nuget_v2",
        "Chocolatey",
        &[("7zip", "7-Zip", "file archiver")],
    )
    .await;
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/app-updates/blocklist",
        Some(ADMIN),
        Some(json!({"pattern": "telnet", "reason": "insecure"})),
    )
    .await;
    assert!(s.is_success());

    // A Linux PC in a group.
    let (_, group) = call(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(ADMIN),
        Some(json!({"name": "Office"})),
    )
    .await;
    let gid = group["id"].as_str().unwrap().to_string();
    let (_, t) = call(
        &admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let (s, e) = call(
        &device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": t["token"], "platform": "linux", "serial": "S1", "hostname": "pc-1"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let cred = e["device_credential"].as_str().unwrap().to_string();
    let dev = |m: Method, uri: &str, body: Option<Value>| {
        let device = device.clone();
        let cred = cred.clone();
        let uri = uri.to_string();
        async move { call(&device, m, &uri, Some(&cred), body).await }
    };

    // Not allowed by any policy yet: refused.
    let (s, _) = dev(Method::GET, "/device/v1/store/catalog?q=", None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (_, p) = call(
        &admin,
        Method::POST,
        "/api/v1/policies",
        Some(ADMIN),
        Some(json!({"name": "Store"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(ADMIN),
        Some(
            json!({"settings": [{"type": "mdm.agent_ui@1", "id": "default",
            "value": {"show_app_store": true, "store_show_unapproved": true}}]}),
        ),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (s, v) = call(
        &admin,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(ADMIN),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Until the agent reports its distribution, a Linux device sees apt and rpm packages; an
    // Ubuntu PC then sees only .deb packages, and can't request an rpm.
    let (_, c) = dev(Method::GET, "/device/v1/store/catalog?q=firefox", None).await;
    assert_eq!(c["total"], 1, "{c}");
    let (s, v) = dev(
        Method::POST,
        "/device/v1/inventory",
        Some(json!({"sections": {"os": {"platform": "linux", "distribution": "ubuntu"}}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, c) = dev(Method::GET, "/device/v1/store/catalog?q=firefox", None).await;
    assert_eq!(c["total"], 0, "{c}");
    let (s, _) = dev(
        Method::POST,
        "/device/v1/store/requests",
        Some(json!({"feed_id": rocky, "package_id": "firefox", "user": "alice"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Linux packages only (not Chocolatey's), never the blocked one, by name.
    let (s, c) = dev(Method::GET, "/device/v1/store/catalog?q=", None).await;
    assert_eq!(s, StatusCode::OK, "{c}");
    let names: Vec<&str> = c["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["GNU nano", "htop", "Vim"]);
    assert_eq!(c["items"][0]["source"], "Debian");
    // Search by description words, paging.
    let (_, c) = dev(
        Method::GET,
        "/device/v1/store/catalog?q=text%20editor",
        None,
    )
    .await;
    assert_eq!(c["total"], 2);
    let (_, c) = dev(
        Method::GET,
        "/device/v1/store/catalog?q=&offset=1&limit=1",
        None,
    )
    .await;
    assert_eq!(c["items"].as_array().unwrap().len(), 1);
    assert_eq!(c["total"], 4, "the count before the blocklist filter");

    // Requests: once per package while open, never for another platform or a blocked one.
    let ask = |pkg: &str, feed: Uuid| json!({"feed_id": feed, "package_id": pkg, "reason": "for the project", "user": "alice"});
    let (s, r1) = dev(
        Method::POST,
        "/device/v1/store/requests",
        Some(ask("htop", debian)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r1}");
    assert_eq!(r1["state"], "pending");
    let (_, r2) = dev(
        Method::POST,
        "/device/v1/store/requests",
        Some(ask("HTOP", debian)),
    )
    .await;
    assert_eq!(r2["id"], r1["id"], "the open request is returned");
    let (s, _) = dev(
        Method::POST,
        "/device/v1/store/requests",
        Some(ask("7zip", choco)),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = dev(
        Method::POST,
        "/device/v1/store/requests",
        Some(ask("telnet", debian)),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = dev(
        Method::POST,
        "/device/v1/store/requests",
        Some(ask("vim", debian)),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, c) = dev(Method::GET, "/device/v1/store/catalog?q=htop", None).await;
    assert_eq!(c["items"][0]["request"]["state"], "pending");

    // The console's queue; approving tracks the package. A request carries the package's
    // catalogue category (console category filter), matched without regard to case.
    sqlx::query("UPDATE feed_packages SET category = 'utilities' WHERE package_id = 'htop'")
        .execute(&pool)
        .await
        .unwrap();
    let (s, list) = call(
        &admin,
        Method::GET,
        "/api/v1/store-requests?state=pending",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 2);
    let htop = list
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["package_id"] == "htop")
        .unwrap();
    assert_eq!(htop["hostname"], "pc-1");
    assert_eq!(htop["category"], "utilities");
    assert!(list
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["package_id"] != "htop" && r["category"].is_null()));
    assert_eq!(htop["user_name"], "alice");
    assert_eq!(htop["reason"], "for the project");
    let (s, a) = call(
        &admin,
        Method::POST,
        &format!(
            "/api/v1/store-requests/{}/approve",
            htop["id"].as_str().unwrap()
        ),
        Some(ADMIN),
        Some(json!({"note": "coming this week"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    let app_id = a["app_id"].as_str().unwrap().to_string();
    let (_, sources) = call(
        &admin,
        Method::GET,
        "/api/v1/app-updates/sources",
        Some(ADMIN),
        None,
    )
    .await;
    assert!(sources
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["package_id"] == "htop" && s["app_id"] == app_id.as_str()));
    let (s, _) = call(
        &admin,
        Method::POST,
        &format!(
            "/api/v1/store-requests/{}/deny",
            htop["id"].as_str().unwrap()
        ),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "decided once");
    let vim = list
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["package_id"] == "vim")
        .unwrap();
    let (s, _) = call(
        &admin,
        Method::POST,
        &format!(
            "/api/v1/store-requests/{}/deny",
            vim["id"].as_str().unwrap()
        ),
        Some(ADMIN),
        Some(json!({"note": "use nano"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, c) = dev(Method::GET, "/device/v1/store/catalog?q=", None).await;
    let by = |n: &str| {
        c["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["package_id"] == n)
            .cloned()
            .unwrap()
    };
    assert_eq!(by("htop")["request"]["state"], "approved");
    assert_eq!(by("htop")["request"]["note"], "coming this week");
    assert_eq!(by("htop")["app_id"], app_id.as_str());
    assert_eq!(by("vim")["request"]["state"], "denied");
    assert_eq!(by("vim")["request"]["note"], "use nano");
    // A denied app may be asked for again.
    let (_, r3) = dev(
        Method::POST,
        "/device/v1/store/requests",
        Some(ask("vim", debian)),
    )
    .await;
    assert_eq!(r3["state"], "pending");
    // Audited.
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action IN ('store.request', 'store.request_approved', 'store.request_denied')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 5);

    // An offer naming the catalogue app gets its icon at publish; a client-sent icon is dropped.
    let icon = upload(
        &admin,
        [b"\x89PNG\r\n\x1a\n".as_slice(), b"icon"].concat(),
        "htop.png",
    )
    .await;
    sqlx::query("UPDATE apps SET icon_sha256 = $1, icon_type = 'image/png', description = 'Process viewer' WHERE id = $2")
        .bind(&icon)
        .bind(Uuid::parse_str(&app_id).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    // The app's details belong to the app: an admin edits them, and a feed refresh then leaves
    // them alone (docs/design/app-lifecycle-and-internal-app-store.md, "App details").
    let (s, edited) = call(
        &admin,
        Method::PATCH,
        &format!("/api/v1/apps/{app_id}"),
        Some(ADMIN),
        Some(json!({"name": " htop (process viewer) ", "category": "System", "publisher": "Hisham Muhammad"})),
    )
    .await;
    assert!(s.is_success(), "{edited}");
    assert_eq!(edited["app"]["name"], "htop (process viewer)");
    assert!(edited["app"]["details_edited_at"].is_string());
    let (s, _) = call(
        &admin,
        Method::PATCH,
        &format!("/api/v1/apps/{app_id}"),
        Some(ADMIN),
        Some(json!({"name": ""})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    {
        let mut conn = pool.acquire().await.unwrap();
        mdm_db::app_updates::set_app_details(
            &mut conn,
            DEFAULT_TENANT_ID,
            Uuid::parse_str(&app_id).unwrap(),
            Some("Text from the feed"),
            None,
        )
        .await
        .unwrap();
    }
    let pkg = upload(&admin, b"not really a deb".to_vec(), "htop.deb").await;
    let (_, p2) = call(
        &admin,
        Method::POST,
        "/api/v1/policies",
        Some(ADMIN),
        Some(json!({"name": "Offers"})),
    )
    .await;
    let pid2 = p2["id"].as_str().unwrap().to_string();
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{pid2}/versions"),
        Some(ADMIN),
        Some(json!({"settings": [
            {"type": "desktop.store_app@1", "id": "htop", "value": {
                "name": "htop", "format": "deb", "package_name": "htop", "category": "Utilities",
                "mdm": {"sha256": pkg, "app_id": app_id}}},
            {"type": "desktop.store_app@1", "id": "other", "value": {
                "name": "Other", "format": "deb", "package_name": "other",
                "mdm": {"sha256": pkg, "icon": {"sha256": "ab".repeat(32), "size": 1}}}}
        ]})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (_, got) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/policies/{pid2}/versions/1"),
        Some(ADMIN),
        None,
    )
    .await;
    let settings = got["policy"]["settings"].as_array().expect("settings");
    let htop = settings.iter().find(|s| s["id"] == "htop").unwrap();
    assert_eq!(htop["value"]["mdm"]["icon"]["sha256"], icon.as_str());
    assert_eq!(htop["value"]["mdm"]["icon"]["media_type"], "image/png");
    assert_eq!(htop["value"]["description"], "Process viewer");
    // Name, category and publisher come from the app; the size from the stored file.
    assert_eq!(htop["value"]["name"], "htop (process viewer)");
    assert_eq!(htop["value"]["category"], "System");
    assert_eq!(htop["value"]["publisher"], "Hisham Muhammad");
    assert_eq!(htop["value"]["mdm"]["size"], 16);
    let other = settings.iter().find(|s| s["id"] == "other").unwrap();
    assert!(other["value"]["mdm"].get("icon").is_none());
    assert_eq!(other["value"]["name"], "Other");
    assert_eq!(other["value"]["mdm"]["size"], 16);
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'app.details_changed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 1);
    let _ = std::fs::remove_dir_all(&dir);
}
