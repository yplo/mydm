// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Branding images (PLAN.md, "Branding images"): policy authors upload images (and only images)
//! for desktop.branding@1 / android.branding@1, the console reads them back, a policy may only
//! reference images the content store holds, and devices download them like any content: only
//! what the policies of their own group name (for a device without a group, those of the group
//! kept for them).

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

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn branding_images(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-branding-test-{}", uuid::Uuid::new_v4()));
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

    // A policy author (no content.upload) may upload images, and only images.
    let (s, t, _) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/api-tokens",
            ADMIN,
            Some(json!({"name": "author", "role": "policy_author"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let author = v(&t)["token"].as_str().unwrap().to_string();
    let png = [b"\x89PNG\r\n\x1a\n".as_slice(), b"wallpaper pixels"].concat();
    let (s, b, _) = send(
        &admin,
        raw("/api/v1/content/images", &author, png.clone(), "wall.png"),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let sha = v(&b)["sha256"].as_str().unwrap().to_string();
    assert_eq!(v(&b)["media_type"], "image/png");
    let (s, _, _) = send(
        &admin,
        raw(
            "/api/v1/content/images",
            &author,
            b"<svg onload=x>".to_vec(),
            "x.svg",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "only PNG, JPEG and BMP");
    let (s, _, _) = send(
        &admin,
        raw("/api/v1/content", &author, b"script".to_vec(), "a.sh"),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "other content still needs content.upload"
    );

    // The console reads the image back as an image; anything else in the store isn't served.
    let (s, body, h) = send(
        &admin,
        req(
            Method::GET,
            &format!("/api/v1/content/images/{sha}"),
            &author,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, png);
    assert_eq!(h[header::CONTENT_TYPE], "image/png");
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let (_, b, _) = send(
        &admin,
        raw("/api/v1/content", ADMIN, b"#!/bin/sh".to_vec(), "a.sh"),
    )
    .await;
    let script = v(&b)["sha256"].as_str().unwrap().to_string();
    let (s, _, _) = send(
        &admin,
        req(
            Method::GET,
            &format!("/api/v1/content/images/{script}"),
            &author,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // A policy may only name images the store holds.
    let (_, p, _) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/policies",
            &author,
            Some(json!({"name": "Branding"})),
        ),
    )
    .await;
    let pid = v(&p)["id"].as_str().unwrap().to_string();
    let publish = |img: &str| {
        json!({"settings": [
            {"type": "desktop.branding@1", "id": "default", "value": {
                "wallpaper": {"image": {"sha256": img, "name": "wall.png"}, "style": "fill"},
                "boot_logo": {"image": {"sha256": img}, "background": "#10233f"}}},
            {"type": "android.branding@1", "id": "default", "value": {
                "home_screen": {"sha256": img}, "prevent_changes": true}}
        ]})
    };
    let (s, b, _) = send(
        &admin,
        req(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            ADMIN,
            Some(publish(&"0".repeat(64))),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&b).contains("not in the content store"));
    let (s, b, _) = send(
        &admin,
        req(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            ADMIN,
            Some(publish(&sha)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));

    // A device of a group the policy is assigned to downloads the image and checks its hash.
    let (_, g, _) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/device-groups",
            ADMIN,
            Some(json!({"name": "Branded"})),
        ),
    )
    .await;
    let gid = v(&g)["id"].as_str().unwrap().to_string();
    let (s, b, _) = send(
        &admin,
        req(
            Method::PUT,
            &format!("/api/v1/device-groups/{gid}/policies"),
            ADMIN,
            Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let (_, tok, _) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/enrollment-tokens",
            ADMIN,
            Some(json!({"platform": "windows", "device_group_id": gid})),
        ),
    )
    .await;
    let (_, e, _) = send(
        &device,
        Request::builder()
            .method(Method::POST)
            .uri("/device/v1/enroll")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"token": v(&tok)["token"], "platform": "windows"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    let cred = v(&e)["device_credential"].as_str().unwrap().to_string();
    let (s, body, _) = send(
        &device,
        req(
            Method::GET,
            &format!("/device/v1/content/{sha}"),
            &cred,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, png);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Enroll a Windows device into a group; its device credential.
async fn enroll(admin: &Router, device: &Router, gid: &str) -> String {
    let (_, tok, _) = send(
        admin,
        req(
            Method::POST,
            "/api/v1/enrollment-tokens",
            ADMIN,
            Some(json!({"platform": "windows", "device_group_id": gid})),
        ),
    )
    .await;
    let (s, e, _) = send(
        device,
        Request::builder()
            .method(Method::POST)
            .uri("/device/v1/enroll")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"token": v(&tok)["token"], "platform": "windows"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert!(s.is_success(), "{}", String::from_utf8_lossy(&e));
    v(&e)["device_credential"].as_str().unwrap().to_string()
}

/// A device downloads only content that the policies of its own group name (or its own commands,
/// `scripts_flow`): not another group's, not content no policy names, and not once unassigned.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn content_only_for_the_devices_group(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-content-scope-test-{}", uuid::Uuid::new_v4()));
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

    // Two groups, each with a policy naming its own wallpaper; one more file no policy names.
    let mut groups = vec![];
    let mut images = vec![];
    for name in ["Sales", "Finance"] {
        let png = [b"\x89PNG\r\n\x1a\n".as_slice(), name.as_bytes()].concat();
        let (s, b, _) = send(&admin, raw("/api/v1/content/images", ADMIN, png, "w.png")).await;
        assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
        let sha = v(&b)["sha256"].as_str().unwrap().to_string();
        let (_, p, _) = send(
            &admin,
            req(
                Method::POST,
                "/api/v1/policies",
                ADMIN,
                Some(json!({"name": name})),
            ),
        )
        .await;
        let pid = v(&p)["id"].as_str().unwrap().to_string();
        let (s, b, _) = send(
            &admin,
            req(
                Method::POST,
                &format!("/api/v1/policies/{pid}/versions"),
                ADMIN,
                Some(
                    json!({"settings": [{"type": "desktop.branding@1", "id": "default", "value": {
                    "wallpaper": {"image": {"sha256": sha, "name": "w.png"}, "style": "fill"}}}]}),
                ),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
        let (_, g, _) = send(
            &admin,
            req(
                Method::POST,
                "/api/v1/device-groups",
                ADMIN,
                Some(json!({"name": name})),
            ),
        )
        .await;
        let gid = v(&g)["id"].as_str().unwrap().to_string();
        let (s, b, _) = send(
            &admin,
            req(
                Method::PUT,
                &format!("/api/v1/device-groups/{gid}/policies"),
                ADMIN,
                Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        groups.push(gid);
        images.push(sha);
    }
    let (s, b, _) = send(
        &admin,
        raw(
            "/api/v1/content",
            ADMIN,
            b"not in any policy".to_vec(),
            "x.bin",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let unnamed = v(&b)["sha256"].as_str().unwrap().to_string();

    let cred = enroll(&admin, &device, &groups[0]).await;
    let get = |sha: &str, upper: bool| {
        let sha = if upper {
            sha.to_ascii_uppercase()
        } else {
            sha.to_string()
        };
        req(
            Method::GET,
            &format!("/device/v1/content/{sha}"),
            &cred,
            None,
        )
    };
    assert_eq!(
        send(&device, get(&images[0], false)).await.0,
        StatusCode::OK
    );
    // Another group's file and a file no policy names look like unknown hashes.
    assert_eq!(
        send(&device, get(&images[1], false)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&device, get(&unnamed, false)).await.0,
        StatusCode::NOT_FOUND
    );
    // Uppercase hex is no way around it.
    assert_ne!(send(&device, get(&images[1], true)).await.0, StatusCode::OK);

    // A device without a group downloads what the policies of the group kept for those name
    // (`root_policies.ungrouped_group_id`, "Devices without a group"), as it is sent them.
    let cred2 = enroll(&admin, &device, &groups[1]).await;
    sqlx::query(
        "UPDATE devices SET device_group_id = NULL WHERE id = (SELECT id FROM devices ORDER BY enrolled_at DESC LIMIT 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let get2 = |sha: &str| {
        req(
            Method::GET,
            &format!("/device/v1/content/{sha}"),
            &cred2,
            None,
        )
    };
    assert_eq!(
        send(&device, get2(&images[1])).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, p, _) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/policies",
            ADMIN,
            Some(json!({"name": "MyDM roots"})),
        ),
    )
    .await;
    let roots: uuid::Uuid = v(&p)["id"].as_str().unwrap().parse().unwrap();
    let ungrouped: uuid::Uuid = groups[1].parse().unwrap();
    sqlx::query(
        "INSERT INTO root_policies (tenant_id, policy_id, ungrouped_group_id) VALUES ($1, $2, $3)",
    )
    .bind(DEFAULT_TENANT_ID)
    .bind(roots)
    .bind(ungrouped)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(send(&device, get2(&images[1])).await.0, StatusCode::OK);
    assert_eq!(
        send(&device, get2(&images[0])).await.0,
        StatusCode::NOT_FOUND
    );

    // Once the policy is no longer assigned to its group, its file isn't served either.
    let gid = &groups[0];
    let (s, b, _) = send(
        &admin,
        req(
            Method::PUT,
            &format!("/api/v1/device-groups/{gid}/policies"),
            ADMIN,
            Some(json!({"assignments": []})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    assert_eq!(
        send(&device, get(&images[0], false)).await.0,
        StatusCode::NOT_FOUND
    );
    let _ = std::fs::remove_dir_all(&dir);
}
