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

/// A server with nothing else to do and memory to spare.
fn quiet() -> mdm_api::server_load::Load {
    mdm_api::server_load::Load {
        cpu_percent: Some(3),
        free_memory: 8 << 30,
    }
}

/// Read every package whose turn it is on a quiet server.
async fn read_icons(st: &mdm_api::AppState) -> usize {
    let small = mdm_api::package_icons::work(st, false, quiet)
        .await
        .unwrap();
    small + mdm_api::package_icons::work(st, true, quiet).await.unwrap()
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
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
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
    // A device downloads that icon like a package: once a policy of its group names it.
    let icon_uri = format!("/device/v1/content/{icon}");
    let (s, _) = dev(Method::GET, &icon_uri, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = call(
        &admin,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(ADMIN),
        Some(json!({"assignments": [{"policy_id": pid2, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = dev(Method::GET, &icon_uri, None).await;
    assert_eq!(s, StatusCode::OK);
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

/// Icons inside packages (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: app
/// icons from packages"): read in the background after an upload, and so are packages that were
/// there before; shown in the catalog and written into App Store offers. A feed's icon goes first.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn apps_show_the_icon_of_their_package(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-store-test-{}", Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek)
        .with_content(store.clone());
    let admin = mdm_api::router(st.clone());
    signing(&admin).await;
    let post = |uri: &'static str, bytes: &'static [u8]| {
        let admin = admin.clone();
        async move {
            let r = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
                .body(Body::from(bytes))
                .unwrap();
            let resp = admin.oneshot(r).await.unwrap();
            let s = resp.status();
            let b = resp.into_body().collect().await.unwrap().to_bytes();
            let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            assert!(s.is_success(), "{s} {v}");
            v
        }
    };

    // An uploaded APK: the catalog and the icon route have the icon once the queue got to it.
    let up = post(
        "/api/v1/apps/android",
        include_bytes!("../../../crates/mdm-pkgicon/tests/fixtures/icon.apk"),
    )
    .await;
    let apk = up["version"]["sha256"].as_str().unwrap().to_string();
    assert_eq!(up["app"]["icon_sha256"], Value::Null);
    assert_eq!(read_icons(&st).await, 1);
    let icon_of = |package: String| {
        let admin = admin.clone();
        async move {
            let uri = format!("/api/v1/package-jobs/{package}");
            let (s, v) = call(&admin, Method::GET, &uri, Some(ADMIN), None).await;
            assert!(s.is_success(), "{v}");
            assert_eq!(v["done"], true, "{v}");
            v["icon_sha256"].as_str().expect("icon").to_string()
        }
    };
    let apk_icon = icon_of(apk.clone()).await;
    let id = up["app"]["id"].as_str().unwrap().to_string();
    let picture = |id: String| {
        let admin = admin.clone();
        async move {
            let r = Request::builder()
                .uri(format!("/api/v1/apps/{id}/icon"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
                .body(Body::empty())
                .unwrap();
            let resp = admin.oneshot(r).await.unwrap();
            if resp.status() != StatusCode::OK {
                return None;
            }
            assert_eq!(resp.headers()[header::CONTENT_TYPE], "image/png");
            Some(resp.into_body().collect().await.unwrap().to_bytes())
        }
    };
    let own_picture = picture(id.clone()).await.unwrap();
    assert!(own_picture.starts_with(b"\x89PNG"));

    // An app from before the upgrade gets it from the job, which then has nothing left to do.
    let shown = |uri: String| {
        let admin = admin.clone();
        async move {
            let (s, v) = call(&admin, Method::GET, &uri, Some(ADMIN), None).await;
            assert!(s.is_success(), "{v}");
            v
        }
    };
    sqlx::query("DELETE FROM package_icons")
        .execute(&pool)
        .await
        .unwrap();
    let app = shown(format!("/api/v1/apps/{id}")).await;
    assert_eq!(app["app"]["icon_sha256"], Value::Null, "{app}");
    // Until then, and for good when there is none: the one for its category, in Android's style.
    use mdm_core::store_icons::png_in;
    let generic = picture(id.clone()).await.unwrap();
    assert_eq!(generic, png_in("material", "apps"));
    sqlx::query("UPDATE apps SET category = 'Games'")
        .execute(&pool)
        .await
        .unwrap();
    let generic = picture(id.clone()).await.unwrap();
    assert_eq!(generic, png_in("material", "games"));
    // A category that says nothing: a well-known app by its name.
    sqlx::query("UPDATE apps SET category = NULL, name = 'VLC for Android'")
        .execute(&pool)
        .await
        .unwrap();
    let generic = picture(id.clone()).await.unwrap();
    assert_eq!(generic, png_in("material", "media"));
    let unknown = uuid::Uuid::new_v4().to_string();
    assert!(picture(unknown).await.is_none());
    use mdm_api::package_icons::find_work;
    assert_eq!(find_work(&st).await.unwrap(), 1);
    assert_eq!(find_work(&st).await.unwrap(), 0);
    assert_eq!(read_icons(&st).await, 1);
    assert_eq!(find_work(&st).await.unwrap(), 0);
    let app = shown(format!("/api/v1/apps/{id}")).await;
    assert_eq!(app["app"]["icon_sha256"], apk_icon.as_str());

    // A desktop package has no catalog entry: the upload form asks for its icon.
    let up = post(
        "/api/v1/apps/desktop",
        include_bytes!("../../../crates/mdm-pkgicon/tests/fixtures/icon.deb"),
    )
    .await;
    let deb = up["blob"]["sha256"].as_str().unwrap().to_string();
    assert_eq!(up["icon_sha256"], Value::Null);
    assert_eq!(read_icons(&st).await, 1);
    let deb_icon = icon_of(deb.clone()).await;
    assert_ne!(deb_icon, apk_icon);

    // Publishing writes the package's icon, also without a catalog app; a package without an icon
    // stays without, and is looked at once.
    let plain = upload(&admin, b"not really a deb".to_vec(), "plain.deb").await;
    let (_, p) = call(
        &admin,
        Method::POST,
        "/api/v1/policies",
        Some(ADMIN),
        Some(json!({"name": "Offers"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let offer = |id: &str, sha: &str| {
        json!({"type": "desktop.store_app@1", "id": id, "value": {"name": id, "format": "deb",
               "package_name": id, "mdm": {"sha256": sha}}})
    };
    let android = json!({"type": "android.applications@1", "id": "icon", "value": {
        "packageName": "org.example.icon", "installType": "AVAILABLE",
        "mdm": {"versionCode": 1, "sha256": apk, "size": 2896}}});
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(ADMIN),
        Some(json!({"settings": [offer("hello-icon", &deb), offer("plain", &plain), android]})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let got = shown(format!("/api/v1/policies/{pid}/versions/1")).await;
    let icon = |id: &str| {
        let all = got["policy"]["settings"].as_array().unwrap();
        all.iter().find(|s| s["id"] == id).unwrap()["value"]["mdm"]["icon"].clone()
    };
    assert_eq!(icon("hello-icon")["sha256"], deb_icon.as_str());
    assert_eq!(icon("hello-icon")["media_type"], "image/png");
    assert_eq!(icon("icon")["sha256"], apk_icon.as_str());
    assert_eq!(icon("plain"), Value::Null);
    assert_eq!(read_icons(&st).await, 1);
    let looked = mdm_db::package_icons::get(&pool, DEFAULT_TENANT_ID, &plain).await;
    use mdm_db::package_icons::Known;
    assert_eq!(looked.unwrap(), Known::Read(None));
    // A package whose reading ended the server before there was a queue is not read again.
    sqlx::query(
        "UPDATE package_icons SET checked_at = NULL, icon_sha256 = NULL WHERE package = $1",
    )
    .bind(&apk)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(find_work(&st).await.unwrap(), 0);
    assert_eq!(mdm_api::package_icons::icon_of(&st, &apk).await, None);
    let left = mdm_db::package_icons::get(&pool, DEFAULT_TENANT_ID, &apk).await;
    assert_eq!(left.unwrap(), Known::Started);
    sqlx::query("UPDATE package_icons SET checked_at = now(), icon_sha256 = $2 WHERE package = $1")
        .bind(&apk)
        .bind(&apk_icon)
        .execute(&pool)
        .await
        .unwrap();

    // The icon counts as an app's file, and as in use while its package is there.
    let used = mdm_db::cleanup::content_by_category(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert!(used.iter().any(|c| c.category == "apps" && c.files >= 3));
    // A feed's icon goes before the package's.
    let own = upload(&admin, b"feed icon".to_vec(), "feed.png").await;
    sqlx::query("UPDATE apps SET icon_sha256 = $1, icon_type = 'image/png' WHERE id = $2")
        .bind(&own)
        .bind(Uuid::parse_str(&id).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let app = shown(format!("/api/v1/apps/{id}")).await;
    assert_eq!(app["app"]["icon_sha256"], own.as_str());
    // A small one gives way to a larger one the server has for the same app; one it can't measure
    // stays.
    use mdm_api::sharper_icons::round;
    assert_eq!(round(&st).await.unwrap(), 0);
    let square = |px: u32| {
        let mut b = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        b.extend(px.to_be_bytes());
        b.extend(px.to_be_bytes());
        b
    };
    let feed_icon = |sha: String| {
        let (pool, id) = (pool.clone(), Uuid::parse_str(&id).unwrap());
        async move {
            sqlx::query("UPDATE apps SET icon_sha256 = $1 WHERE id = $2")
                .bind(sha)
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    let small = upload(&admin, square(16), "small.png").await;
    let large = upload(&admin, square(128), "large.png").await;
    feed_icon(small.clone()).await;
    assert_eq!(round(&st).await.unwrap(), 1);
    assert_eq!(round(&st).await.unwrap(), 0);
    let app = shown(format!("/api/v1/apps/{id}")).await;
    assert_eq!(app["app"]["icon_sha256"], apk_icon.as_str());
    assert_eq!(picture(id.clone()).await.unwrap(), own_picture);
    // Nothing better, and too small to show: the drawing.
    sqlx::query("UPDATE package_icons SET icon_sha256 = NULL WHERE package = $1")
        .bind(&apk)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(round(&st).await.unwrap(), 1);
    let app = shown(format!("/api/v1/apps/{id}")).await;
    assert_eq!(app["app"]["icon_sha256"], Value::Null);
    let generic = picture(id.clone()).await.unwrap();
    assert_eq!(generic, png_in("material", "media"));
    // The same app from another place has a larger one, but only a group an admin chose, or a
    // known app, is sure to be the same.
    let twin = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO apps (id, tenant_id, platform, identifier, name, created_by, icon_sha256, icon_type)
         VALUES ($1, $2, 'linux', 'twin', 'Twin', 'test', $3, 'image/png')",
    )
    .bind(twin)
    .bind(DEFAULT_TENANT_ID)
    .bind(&large)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(round(&st).await.unwrap(), 0);
    let (s, v) = call(
        &admin,
        Method::PUT,
        &format!("/api/v1/apps/{id}/family"),
        Some(ADMIN),
        Some(json!({"with_app": twin})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    assert_eq!(round(&st).await.unwrap(), 1);
    let app = shown(format!("/api/v1/apps/{id}")).await;
    assert_eq!(app["app"]["icon_sha256"], large.as_str());
    // The feed brings a large one: the app's own again.
    feed_icon(large.clone()).await;
    assert_eq!(round(&st).await.unwrap(), 1);
    let left: Option<String> = sqlx::query_scalar(
        "SELECT better_icon_sha256 FROM apps WHERE icon_sha256 = $1 AND id <> $2",
    )
    .bind(&large)
    .bind(twin)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, None);
    // What was found goes away with the package.
    sqlx::query("DELETE FROM content_blobs WHERE sha256 = $1")
        .bind(&deb)
        .execute(&pool)
        .await
        .unwrap();
    let gone = mdm_db::package_icons::get(&pool, DEFAULT_TENANT_ID, &deb).await;
    assert_eq!(gone.unwrap(), Known::No);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The icons that come with MyDM for well-known apps (the same design, "Build spec: substitute
/// icons"): only for the package itself from a public feed, off with the setting, and gone as soon
/// as the app has a sharp icon of its own.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn well_known_apps_get_a_bundled_icon(opts: PgPoolOptions, connect: PgConnectOptions) {
    use mdm_api::{sharper_icons::round, substitute_icons::Set};
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-store-test-{}", Uuid::new_v4()));
    let logos = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../schema/app-logos");
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_app_logos(Set::load(&logos).unwrap())
        .with_content(mdm_content::ContentStore::new(&dir));
    let admin = mdm_api::router(st.clone());
    let feed = |kind: &'static str, url: &'static str| {
        let pool = pool.clone();
        async move {
            let id = Uuid::now_v7();
            sqlx::query("INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) VALUES ($1, $2, $3, $4, $5, 't')")
                .bind(id).bind(DEFAULT_TENANT_ID).bind(id.to_string()).bind(kind).bind(url)
                .execute(&pool).await.unwrap();
            id
        }
    };
    // All are called 7-Zip, whatever they are; each is tracked as `package` from its feed.
    let app = |feed: Uuid, package: &'static str| {
        let pool = pool.clone();
        async move {
            let id = Uuid::now_v7();
            sqlx::query("INSERT INTO apps (id, tenant_id, platform, identifier, name, created_by) VALUES ($1, $2, 'windows', $3, '7-Zip', 't')")
                .bind(id).bind(DEFAULT_TENANT_ID).bind(id.to_string())
                .execute(&pool).await.unwrap();
            sqlx::query("INSERT INTO app_sources (id, tenant_id, feed_id, package_id, app_id, created_by) VALUES ($1, $2, $3, $4, $5, 't')")
                .bind(Uuid::now_v7()).bind(DEFAULT_TENANT_ID).bind(feed).bind(package).bind(id)
                .execute(&pool).await.unwrap();
            id
        }
    };
    let winget = feed("winget_github", "https://github.com/microsoft/winget-pkgs").await;
    let foreign = feed("nuget_v2", "https://packages.example.com/api/v2/").await;
    let real = app(winget, "7zip.7zip").await;
    let named = app(winget, "Someone.Else").await;
    let copied = app(foreign, "7zip").await;
    // An uploaded one, with the well-known name as its identifier too.
    let uploaded = Uuid::now_v7();
    sqlx::query("INSERT INTO apps (id, tenant_id, platform, identifier, name, created_by) VALUES ($1, $2, 'windows', '7zip.7zip', '7-Zip', 't')")
        .bind(uploaded).bind(DEFAULT_TENANT_ID)
        .execute(&pool).await.unwrap();

    let shown = |id: Uuid| {
        let admin = admin.clone();
        async move {
            let uri = format!("/api/v1/apps/{id}");
            let (s, v) = call(&admin, Method::GET, &uri, Some(ADMIN), None).await;
            assert!(s.is_success(), "{v}");
            let app = v["app"].clone();
            (app["icon_sha256"].clone(), app["substitute_icon"].clone())
        }
    };
    assert_eq!(round(&st).await.unwrap(), 1);
    assert_eq!(round(&st).await.unwrap(), 0);
    let (icon, key) = shown(real).await;
    assert_eq!(key, "7zip");
    let sha = icon.as_str().unwrap().to_string();
    for other in [named, copied, uploaded] {
        assert_eq!(shown(other).await, (Value::Null, Value::Null));
    }
    // Kept in every size, as an icon read from a package.
    let sizes: Vec<i32> =
        sqlx::query_scalar("SELECT px FROM icon_pictures WHERE icon = $1 ORDER BY px")
            .bind(&sha)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!((sizes.first(), sizes.last()), (Some(&128), Some(&512)));

    let switch = |on: bool| {
        let admin = admin.clone();
        async move {
            let v = json!({"values": {"app_icons.substitutes": on}});
            let (s, v) = call(
                &admin,
                Method::PATCH,
                "/api/v1/settings",
                Some(ADMIN),
                Some(v),
            )
            .await;
            assert!(s.is_success(), "{v}");
        }
    };
    switch(false).await;
    assert_eq!(round(&st).await.unwrap(), 1);
    assert_eq!(shown(real).await, (Value::Null, Value::Null));
    switch(true).await;
    assert_eq!(round(&st).await.unwrap(), 1);
    assert_eq!(shown(real).await.0, sha.as_str());

    // The feed brings a sharp one: that one, by itself.
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    png.extend([256u32.to_be_bytes(), 256u32.to_be_bytes()].concat());
    let own = upload(&admin, png, "own.png").await;
    sqlx::query("UPDATE apps SET icon_sha256 = $1, icon_type = 'image/png' WHERE id = $2")
        .bind(&own)
        .bind(real)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(round(&st).await.unwrap(), 1);
    assert_eq!(shown(real).await, (json!(own), Value::Null));
    // Still nothing for the others: they aren't that app, whatever their name says.
    for other in [named, copied, uploaded] {
        assert_eq!(shown(other).await, (Value::Null, Value::Null));
    }

    // A sharp one on a solid background (a JPEG has no other) gives way too, but only for an app
    // MyDM has one for.
    let jpeg = b"\xFF\xD8\xFF\xE0\0\x04ab\xFF\xC2\0\x0B\x08\x01\0\x01\0".to_vec();
    let tile = upload(&admin, jpeg, "tile.jpg").await;
    for id in [real, named] {
        sqlx::query("UPDATE apps SET icon_sha256 = $1, icon_type = 'image/jpeg' WHERE id = $2")
            .bind(&tile)
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }
    assert_eq!(round(&st).await.unwrap(), 1);
    assert_eq!(shown(real).await, (json!(sha), json!("7zip")));
    assert_eq!(shown(named).await, (json!(tile), Value::Null));
    let solid: Option<bool> = sqlx::query_scalar("SELECT solid FROM icon_sizes WHERE icon = $1")
        .bind(&tile)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(solid, Some(true));

    // The maker's rules allow neither its icon nor a drawing after it: the icon for its kind goes
    // before a small own one, never before a sharp one, also on a solid background.
    let brave = app(winget, "Brave.Brave").await;
    sqlx::query("UPDATE apps SET icon_sha256 = $1, icon_type = 'image/jpeg' WHERE id = $2")
        .bind(&tile)
        .bind(brave)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(round(&st).await.unwrap(), 0);
    assert_eq!(shown(brave).await, (json!(tile), Value::Null));
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    png.extend([48u32.to_be_bytes(), 48u32.to_be_bytes()].concat());
    let small = upload(&admin, png, "small.png").await;
    sqlx::query("UPDATE apps SET icon_sha256 = $1, icon_type = 'image/png' WHERE id = $2")
        .bind(&small)
        .bind(brave)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(round(&st).await.unwrap(), 1);
    assert_eq!(shown(brave).await, (Value::Null, Value::Null));
    sqlx::query("UPDATE apps SET icon_sha256 = $1, icon_type = 'image/png' WHERE id = $2")
        .bind(&own)
        .bind(brave)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(round(&st).await.unwrap(), 1);
    assert_eq!(shown(brave).await, (json!(own), Value::Null));

    // VLC on Linux: MyDM's drawing, until the server has the real icon from VLC on Windows.
    let ubuntu = feed("apt", "https://archive.ubuntu.com/ubuntu").await;
    let linux = app(ubuntu, "vlc").await;
    assert_eq!(round(&st).await.unwrap(), 1);
    assert_eq!(shown(linux).await.1, "vlc");
    let windows = app(winget, "VideoLAN.VLC").await;
    sqlx::query("UPDATE apps SET icon_sha256 = $1, icon_type = 'image/png' WHERE id = $2")
        .bind(&own)
        .bind(windows)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(round(&st).await.unwrap(), 1);
    assert_eq!(shown(linux).await, (json!(own), Value::Null));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The queue of packages to read (docs/design/console-look-and-feel-icons-and-layout.md, "Build
/// spec: icon queue, sizes and refresh"): a large one waits until the server is quiet and has
/// memory, an admin sees why and can have it read now; every size of the icon is in the database,
/// which restores a lost file; assigned policies get the icon in a new version.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn large_packages_wait_for_a_quiet_server(opts: PgPoolOptions, connect: PgConnectOptions) {
    use mdm_api::{app_icon_publish::publish, package_icons as icons, server_load::Load};
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-store-test-{}", Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek)
        .with_content(store.clone());
    let admin = mdm_api::router(st.clone());
    signing(&admin).await;
    let ok = |m: Method, uri: String, body: Option<Value>| {
        let admin = admin.clone();
        async move {
            let (s, v) = call(&admin, m, &uri, Some(ADMIN), body).await;
            assert!(s.is_success(), "{uri}: {s} {v}");
            v
        }
    };
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/apps/desktop")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .body(Body::from(
            &include_bytes!("../../../crates/mdm-pkgicon/tests/fixtures/icon.deb")[..],
        ))
        .unwrap();
    let resp = admin.clone().oneshot(r).await.unwrap();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    let up: Value = serde_json::from_slice(&b).unwrap();
    let deb = up["blob"]["sha256"].as_str().unwrap().to_string();
    let job = format!("/api/v1/package-jobs/{deb}");
    // Four gigabytes, as far as the queue knows.
    let size = |bytes: i64| {
        sqlx::query("UPDATE content_blobs SET size = $1 WHERE sha256 = $2")
            .bind(bytes)
            .bind(deb.clone())
            .execute(&pool)
    };
    size(4 << 30).await.unwrap();

    // Offered to a group before anyone looked at it: published without an icon, and nothing waits.
    let p = json!({"name": "Offers"});
    let p = ok(Method::POST, "/api/v1/policies".into(), Some(p)).await;
    let pid = p["id"].as_str().unwrap().to_string();
    let versions = format!("/api/v1/policies/{pid}/versions");
    let offer = json!({"type": "desktop.store_app@1", "id": "hello", "value": {"name": "Hello",
        "format": "deb", "package_name": "hello-icon", "mdm": {"sha256": deb}}});
    // And installed by another setting, which the store lists too.
    let install = json!({"type": "desktop.applications@1", "id": "hello-too", "value": {
        "name": "Hello too", "action": "install", "format": "deb", "package_name": "hello-too",
        "mdm": {"sha256": deb}}});
    let settings = json!({"settings": [offer, install]});
    ok(Method::POST, versions.clone(), Some(settings)).await;
    let g = json!({"name": "Office"});
    let g = ok(Method::POST, "/api/v1/device-groups".into(), Some(g)).await;
    let assigned = format!(
        "/api/v1/device-groups/{}/policies",
        g["id"].as_str().unwrap()
    );
    let to = json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]});
    ok(Method::PUT, assigned.clone(), Some(to)).await;
    // Another policy with two versions: a trial group has the newer one, and one group was left on
    // the older one on purpose.
    let two = json!({"name": "Two groups"});
    let two = ok(Method::POST, "/api/v1/policies".into(), Some(two)).await;
    let two = two["id"].as_str().unwrap().to_string();
    let two_versions = format!("/api/v1/policies/{two}/versions");
    let mut groups = vec![];
    for (n, name) in [(1, "Left behind"), (2, "Trial")] {
        // Two apps, so icons that come together are one batch.
        let app = |i: i32| {
            json!({"type": "desktop.applications@1", "id": format!("app-{i}"), "value": {
                "name": format!("App {i} of {n}"), "action": "install", "format": "deb",
                "package_name": format!("app-{i}"), "mdm": {"sha256": deb}}})
        };
        let b = json!({"settings": [app(1), app(2)]});
        ok(Method::POST, two_versions.clone(), Some(b)).await;
        let g = json!({ "name": name });
        let g = ok(Method::POST, "/api/v1/device-groups".into(), Some(g)).await;
        let path = format!(
            "/api/v1/device-groups/{}/policies",
            g["id"].as_str().unwrap()
        );
        let to = json!({"assignments": [{"policy_id": two, "version": n, "priority": 10}]});
        ok(Method::PUT, path.clone(), Some(to)).await;
        groups.push(path);
    }
    assert_eq!(publish(&st).await.unwrap(), 0);

    // It isn't one of the small ones, and waits for a quiet server with memory.
    let load = |cpu, gb: u64| {
        move || Load {
            cpu_percent: Some(cpu),
            free_memory: gb << 30,
        }
    };
    assert_eq!(icons::work(&st, false, quiet).await.unwrap(), 0);
    for (l, why) in [(load(90, 8), "busy"), (load(5, 0), "memory")] {
        assert_eq!(icons::work(&st, true, l).await.unwrap(), 0);
        let all = ok(Method::GET, "/api/v1/package-jobs".into(), None).await;
        assert_eq!(all["total"], 1, "{all}");
        let j = &all["items"][0];
        assert_eq!((&j["state"], &j["large"]), (&json!(why), &json!(true)));
        assert_eq!(j["package"], deb.as_str());
        assert!(j["latest_at"].is_string() && all["load"]["free_memory"].is_number());
    }
    // An admin wants it now; the busy server doesn't keep it any more. Written to the audit log.
    ok(Method::POST, format!("{job}/run"), None).await;
    assert_eq!(icons::work(&st, true, load(90, 8)).await.unwrap(), 1);
    let done = ok(Method::GET, job.clone(), None).await;
    assert_eq!(
        (&done["done"], &done["waiting"]),
        (&json!(true), &Value::Null)
    );
    let icon = done["icon_sha256"].as_str().expect("icon").to_string();
    let run = format!("{job}/run");
    let (s, _) = call(&admin, Method::POST, &run, Some(ADMIN), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "it no longer waits");
    let asked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'app.package_read_now'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(asked, 1);

    // Every size is in the database, and a lost file comes back from there.
    let sizes: Vec<(i32, Vec<u8>)> =
        sqlx::query_as("SELECT px, picture FROM icon_pictures WHERE icon = $1 ORDER BY px DESC")
            .bind(&icon)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(!sizes.is_empty());
    let file = store.path(&icon).unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), sizes[0].1);
    assert_eq!(icons::restore_files(&st).await.unwrap(), 0);
    std::fs::remove_file(&file).unwrap();
    assert_eq!(icons::restore_files(&st).await.unwrap(), 1);
    assert_eq!(std::fs::read(&file).unwrap(), sizes[0].1);

    // The assigned policy gets the icon in a new version, unless the setting is off.
    let set = |on: bool| {
        let v = json!({"values": {"app_icons.publish": on}});
        ok(Method::PATCH, "/api/v1/settings".into(), Some(v))
    };
    set(false).await;
    assert_eq!(publish(&st).await.unwrap(), 0);
    set(true).await;
    assert_eq!(publish(&st).await.unwrap(), 2);
    assert_eq!(publish(&st).await.unwrap(), 0);
    // One new version for both icons. Only the group on the latest version moved to it; the one
    // left on the older version got nothing it wasn't given.
    let at = |path: String| {
        let on = ok(Method::GET, path, None);
        async move { on.await["assignments"][0]["version"].clone() }
    };
    assert_eq!(at(groups[0].clone()).await, 1);
    assert_eq!(at(groups[1].clone()).await, 3);
    let newest: i64 =
        sqlx::query_scalar("SELECT max(version) FROM policy_versions WHERE policy_id::text = $1")
            .bind(&two)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(newest, 3);
    let third = ok(Method::GET, format!("{two_versions}/3"), None).await;
    for i in 0..2 {
        let value = &third["policy"]["settings"][i]["value"];
        assert_eq!(value["name"], format!("App {} of 2", i + 1));
        assert_eq!(value["mdm"]["icon"]["sha256"], icon.as_str());
    }
    let v = |n: i32| ok(Method::GET, format!("{versions}/{n}"), None);
    let (mut old, new) = (v(1).await, v(2).await);
    for i in 0..2 {
        let value = &new["policy"]["settings"][i]["value"];
        assert_eq!(value["mdm"]["icon"]["sha256"], icon.as_str());
        old["policy"]["settings"][i]["value"]["mdm"]["icon"] = value["mdm"]["icon"].clone();
    }
    // Nothing else changed.
    assert_eq!(old["policy"]["settings"], new["policy"]["settings"]);
    let now = ok(Method::GET, assigned, None).await;
    assert!(now.to_string().contains("\"version\":2"), "{now}");

    // A newer reader looks again, and so does the refresh where reading was cut short.
    size(2896).await.unwrap();
    assert_eq!(icons::find_work(&st).await.unwrap(), 0);
    for old in [
        "reader = 1",
        "again = true, checked_at = now() - interval '31 days'",
    ] {
        sqlx::query(&format!("UPDATE package_icons SET {old}"))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(icons::find_work(&st).await.unwrap(), 1, "{old}");
        let j = ok(Method::GET, job.clone(), None).await;
        assert_eq!(j["waiting"]["refresh"], true, "{j}");
        // The icon stays meanwhile.
        assert_eq!(j["icon_sha256"], icon.as_str());
        assert_eq!(read_icons(&st).await, 1);
        assert_eq!(icons::find_work(&st).await.unwrap(), 0);
    }
    // Storage that fails is tried again later, without losing the icon.
    sqlx::query("UPDATE package_icons SET reader = 1")
        .execute(&pool)
        .await
        .unwrap();
    std::fs::rename(store.path(&deb).unwrap(), dir.join("away")).unwrap();
    assert_eq!(icons::find_work(&st).await.unwrap(), 1);
    read_icons(&st).await;
    let j = ok(Method::GET, job.clone(), None).await;
    assert_eq!(j["waiting"]["state"], "retry", "{j}");
    assert_eq!(j["icon_sha256"], icon.as_str());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Unapproved apps show the icon that comes with MyDM: only for the package itself on a public
/// feed, else the picture for their kind; off with the setting, and small with every icon on one
/// page (the same design).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn unapproved_apps_show_a_bundled_icon(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-store-test-{}", Uuid::new_v4()));
    let logos = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../schema/app-logos");
    let set = mdm_app_logos::Set::load(&logos).unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(mdm_content::ContentStore::new(&dir)),
    );
    // As the limited login of the service, so a right that is missing shows here.
    let state = |s: Option<mdm_app_logos::Set>| {
        let st = mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek.clone());
        mdm_device::router(match s {
            Some(s) => st.with_app_logos(s),
            None => st,
        })
    };
    let device = state(Some(mdm_app_logos::Set::load(&logos).unwrap()));
    let without = state(None);
    signing(&admin).await;

    let generic = set.logos().iter();
    let generic = generic
        .clone()
        .find(|l| l.is_kind() && !l.winget.is_empty());
    let (generic, shows) = generic
        .map(|l| (l.winget[0].as_str(), l.shows.as_str()))
        .unwrap();
    let all: Vec<&str> = set
        .logos()
        .iter()
        .flat_map(|l| &l.winget)
        .map(String::as_str)
        .collect();
    let mut packages = vec![("Someone.Else", "7-Zip", "only the same name")];
    packages.extend(all.iter().map(|p| (*p, *p, "a well-known app")));
    let winget = feed(&pool, "winget_github", "winget", &packages).await;
    sqlx::query(
        "UPDATE app_feeds SET url = 'https://github.com/microsoft/winget-pkgs' WHERE id = $1",
    )
    .bind(winget)
    .execute(&pool)
    .await
    .unwrap();
    // The well-known package name on a feed an admin added by its address.
    let foreign = [("7zip", "Seven", "a copy")];
    feed(&pool, "nuget_v2", "Own feed", &foreign).await;

    let post = |m: Method, uri: String, body: Value| {
        let admin = admin.clone();
        async move {
            let (s, v) = call(&admin, m, &uri, Some(ADMIN), Some(body)).await;
            assert!(s.is_success(), "{uri}: {v}");
            v
        }
    };
    let g = post(
        Method::POST,
        "/api/v1/device-groups".into(),
        json!({"name": "Office"}),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let t = json!({"platform": "windows", "device_group_id": gid});
    let t = post(Method::POST, "/api/v1/enrollment-tokens".into(), t).await;
    let e = json!({"token": t["token"], "platform": "windows", "serial": "S1", "hostname": "pc-1"});
    let (s, e) = call(&device, Method::POST, "/device/v1/enroll", None, Some(e)).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let cred = e["device_credential"].as_str().unwrap().to_string();
    let p = post(
        Method::POST,
        "/api/v1/policies".into(),
        json!({"name": "Store"}),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let ui = json!({"show_app_store": true, "store_show_unapproved": true});
    let v = json!({"settings": [{"type": "mdm.agent_ui@1", "id": "default", "value": ui}]});
    post(Method::POST, format!("/api/v1/policies/{pid}/versions"), v).await;
    let a = json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]});
    post(
        Method::PUT,
        format!("/api/v1/device-groups/{gid}/policies"),
        a,
    )
    .await;

    let list = |router: &Router, q: &str| {
        let (router, cred) = (router.clone(), cred.clone());
        let uri = format!("/device/v1/store/catalog?{q}");
        async move {
            let (s, c) = call(&router, Method::GET, &uri, Some(&cred), None).await;
            assert_eq!(s, StatusCode::OK, "{c}");
            c
        }
    };
    let item = |c: &Value, package: &str| {
        let items = c["items"].as_array().unwrap();
        let i = items.iter().find(|i| i["package_id"] == package);
        i.unwrap_or_else(|| panic!("{package} isn't listed"))
            .clone()
    };
    let c = list(&device, "q=&limit=200").await;
    assert!(
        c["total"].as_u64().unwrap() <= 200,
        "one page holds them all"
    );
    let real = item(&c, "7zip.7zip");
    assert_eq!(real["icon"]["media_type"], "image/png");
    assert_eq!(real.get("icon_kind"), None);
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let png = b64.decode(real["icon"]["data"].as_str().unwrap()).unwrap();
    assert_eq!(&png[..4], b"\x89PNG");
    assert_eq!(
        (&png[16..20], &png[20..24]),
        (&128u32.to_be_bytes()[..], &128u32.to_be_bytes()[..])
    );
    for package in ["Someone.Else", "7zip", generic] {
        let i = item(&c, package);
        assert_eq!(i.get("icon"), None, "{package}");
        assert!(i["icon_kind"].is_string(), "{i}");
    }
    assert_eq!(item(&c, generic)["icon_kind"], shows);
    // The whole page with every icon there is.
    let size = c.to_string().len();
    assert!(size < 2 * 1024 * 1024, "{size} bytes");
    // Pictures only for what is sent.
    let c = list(&device, "q=7zip&limit=1").await;
    assert_eq!(c["items"].as_array().unwrap().len(), 1);

    // winget's index has no descriptions: one from a package of the same name on another feed.
    sqlx::query("UPDATE feed_packages SET description = NULL, name = 'Seven' WHERE package_id = 'Someone.Else'")
        .execute(&pool)
        .await
        .unwrap();
    let c = list(&device, "q=&limit=200").await;
    assert_eq!(item(&c, "Someone.Else")["description"], "a copy");

    // No icons on this server, or the setting off: the kind of app.
    let c = list(&without, "q=&limit=200").await;
    assert_eq!(item(&c, "7zip.7zip").get("icon"), None);
    let off = json!({"values": {"app_icons.substitutes": false}});
    post(Method::PATCH, "/api/v1/settings".into(), off).await;
    let fresh = state(Some(set));
    let c = list(&fresh, "q=&limit=200").await;
    let i = item(&c, "7zip.7zip");
    assert_eq!(i.get("icon"), None);
    assert!(i["icon_kind"].is_string(), "{i}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn apps_without_a_description_take_one_from_elsewhere(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let admin = mdm_api::router(state.clone());
    feed(
        &pool,
        "nuget_v2",
        "Chocolatey",
        &[
            ("inkloom.install", "Inkloom (Install)", "Drawing program"),
            ("empty", "Bare", ""),
        ],
    )
    .await;
    let add = |platform: &'static str, name: &'static str, description: Option<&'static str>| {
        let pool = pool.clone();
        async move {
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO apps (id, tenant_id, platform, identifier, name, description, created_by)
                 VALUES ($1, $2, $3, $4, $5, $6, 't')",
            )
            .bind(id)
            .bind(DEFAULT_TENANT_ID)
            .bind(platform)
            .bind(format!("t:{platform}:{name}"))
            .bind(name)
            .bind(description)
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };
    let ink = add("windows", "Inkloom", None).await;
    let bare = add("windows", "Bare", None).await;
    let round = || async { mdm_api::app_descriptions::round(&state).await.unwrap() };
    let app = |id: Uuid| {
        let admin = admin.clone();
        async move {
            let uri = format!("/api/v1/apps/{id}");
            call(&admin, Method::GET, &uri, Some(ADMIN), None).await.1["app"].clone()
        }
    };
    assert_eq!(round().await, 1);
    assert_eq!(round().await, 0, "nothing new, nothing written");
    let a = app(ink).await;
    assert_eq!(a["description"], Value::Null);
    assert_eq!(a["borrowed_description"], "Drawing program");
    assert_eq!(a["borrowed_from"], "Inkloom (Install) · Chocolatey");
    assert_eq!(app(bare).await["borrowed_description"], Value::Null);

    // The same app in the catalog goes before a feed's list.
    let phone = add("android", "Inkloom", Some("Draw anywhere")).await;
    assert_eq!(round().await, 1);
    let a = app(ink).await;
    assert_eq!(a["borrowed_description"], "Draw anywhere");
    assert_eq!(a["borrowed_from"], "Inkloom · Android");

    // What an admin writes counts at once, and is passed on.
    let own = json!({"description": "Our drawing program"});
    let uri = format!("/api/v1/apps/{ink}");
    let (s, v) = call(&admin, Method::PATCH, &uri, Some(ADMIN), Some(own)).await;
    assert!(s.is_success(), "{v}");
    let a = app(ink).await;
    assert_eq!(a["description"], "Our drawing program");
    assert_eq!(a["borrowed_description"], Value::Null);
    assert_eq!(app(phone).await["description"], "Draw anywhere");
}

/// `POST /device/v1/store/details`: how the apps of the device's own policies are described.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn details_are_given_for_the_devices_own_apps_only(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Without row-level security, to write another tenant's app.
    let raw = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(connect.clone())
        .await
        .unwrap();
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-details-test-{}", Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(store.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(store),
    );
    signing(&admin).await;
    let other = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'Other')")
        .bind(other)
        .execute(&raw)
        .await
        .unwrap();
    let add = |tenant: Uuid,
               name: &'static str,
               own: Option<&'static str>,
               lent: Option<&'static str>| {
        let raw = raw.clone();
        async move {
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO apps (id, tenant_id, platform, identifier, name, description,
                                   borrowed_description, publisher, category, created_by)
                 VALUES ($1, $2, 'linux', $3, $4, $5, $6, 'Maker', 'Tools', 't')",
            )
            .bind(id)
            .bind(tenant)
            .bind(format!("t:{name}"))
            .bind(name)
            .bind(own)
            .bind(lent)
            .execute(&raw)
            .await
            .unwrap();
            id
        }
    };
    let long: &'static str = "word ".repeat(1000).leak();
    let required = add(
        DEFAULT_TENANT_ID,
        "Required",
        Some("Its own text"),
        Some("Lent"),
    )
    .await;
    let offered = add(DEFAULT_TENANT_ID, "Offered", None, Some(long)).await;
    let elsewhere = add(
        DEFAULT_TENANT_ID,
        "Elsewhere",
        Some("Not in the policy"),
        None,
    )
    .await;
    let foreign = add(other, "Foreign", Some("Another customer's"), None).await;
    let f = feed(&pool, "apt", "Debian", &[("required", "Required", "x")]).await;
    sqlx::query("UPDATE feed_packages SET homepage = 'https://required.example/'")
        .execute(&raw)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO app_sources (id, tenant_id, feed_id, package_id, app_id, created_by)
         VALUES ($1, $2, $3, 'required', $4, 't')",
    )
    .bind(Uuid::new_v4())
    .bind(DEFAULT_TENANT_ID)
    .bind(f)
    .bind(required)
    .execute(&raw)
    .await
    .unwrap();

    let post = |uri: &str, body: Value| {
        let (admin, uri) = (admin.clone(), uri.to_string());
        async move {
            let (s, v) = call(&admin, Method::POST, &uri, Some(ADMIN), Some(body)).await;
            assert!(s.is_success(), "{uri}: {v}");
            v
        }
    };
    let gid = post("/api/v1/device-groups", json!({"name": "Office"})).await["id"].clone();
    let t = post(
        "/api/v1/enrollment-tokens",
        json!({"platform": "linux", "device_group_id": gid}),
    )
    .await;
    let e = json!({"token": t["token"], "platform": "linux", "serial": "S1", "hostname": "pc-1"});
    let (s, e) = call(&device, Method::POST, "/device/v1/enroll", None, Some(e)).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let cred = e["device_credential"].as_str().unwrap().to_string();
    let ask = |body: Value| {
        let (device, cred) = (device.clone(), cred.clone());
        async move {
            let uri = "/device/v1/store/details";
            call(&device, Method::POST, uri, Some(&cred), Some(body)).await
        }
    };
    let all = json!({"apps": [{"app_id": required}, {"app_id": offered}, {"app_id": elsewhere}, {"app_id": foreign}]});
    let (s, v) = ask(all.clone()).await;
    assert_eq!((s, &v["apps"]), (StatusCode::OK, &json!([])));

    let pkg = upload(&admin, b"a deb".to_vec(), "a.deb").await;
    let pid = post("/api/v1/policies", json!({"name": "Apps"})).await["id"].clone();
    let pid = pid.as_str().unwrap();
    let app = |t: &str, id: Uuid| {
        let mut v = json!({"name": "x", "format": "deb", "package_name": "x", "mdm": {"sha256": pkg, "app_id": id}});
        if t == "desktop.applications@1" {
            v["action"] = json!("install");
        }
        json!({"type": t, "id": id, "value": v})
    };
    post(
        &format!("/api/v1/policies/{pid}/versions"),
        json!({"settings": [
            app("desktop.applications@1", required),
            app("desktop.store_app@1", offered),
            app("desktop.store_app@1", foreign),
        ]}),
    )
    .await;
    let uri = format!("/api/v1/device-groups/{}/policies", gid.as_str().unwrap());
    let assign = json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]});
    let (s, v) = call(&admin, Method::PUT, &uri, Some(ADMIN), Some(assign)).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (s, v) = ask(all).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let apps = v["apps"].as_array().unwrap();
    // Nothing about an app of no policy of this device, nor about another tenant's.
    assert_eq!(apps.len(), 2, "{v}");
    let of = |id: Uuid| apps.iter().find(|a| a["app_id"] == json!(id)).unwrap();
    let r = of(required);
    assert_eq!(r["description"], "Its own text");
    assert_eq!(r["website"], "https://required.example/");
    assert_eq!(
        (&r["publisher"], &r["category"]),
        (&json!("Maker"), &json!("Tools"))
    );
    let text = of(offered)["description"].as_str().unwrap();
    assert!(text.starts_with("word word") && text.chars().count() <= 4000);

    // What the device holds isn't sent again.
    let known = json!({"apps": [{"app_id": required, "hash": r["hash"]}, {"app_id": offered, "hash": "old"}]});
    let (_, v) = ask(known).await;
    assert_eq!(v["unchanged"], json!([required]));
    assert_eq!(v["apps"].as_array().unwrap().len(), 1);

    let many: Vec<Value> = (0..201)
        .map(|_| json!({"app_id": Uuid::new_v4()}))
        .collect();
    let (s, _) = ask(json!({"apps": many})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let uri = "/device/v1/store/details";
    let (s, _) = call(&device, Method::POST, uri, None, Some(json!({"apps": []}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(&dir);
}
