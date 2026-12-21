// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Download pacing end to end (docs/design/scalability-device-side-decisions-queues-and-server-pools.md,
//! "Build spec: download pacing per group"): a group's number, the server settings, requests that
//! may not be told to wait, slots given back, and the API that sets the number.

use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn send(app: &Router, r: Request<Body>) -> (StatusCode, Vec<u8>, HeaderMap) {
    let resp = app.clone().oneshot(r).await.unwrap();
    let (s, h) = (resp.status(), resp.headers().clone());
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (s, body.to_vec(), h)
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

async fn ok(app: &Router, r: Request<Body>) -> Value {
    let (s, b, _) = send(app, r).await;
    assert!(s.is_success(), "{s}: {}", String::from_utf8_lossy(&b));
    v(&b)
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

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn downloads_wait_their_turn(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-pacing-test-{}", uuid::Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(store.clone()),
    );
    let state = mdm_device::AppState::new(pool.clone())
        .with_kek(kek)
        .with_content(store.clone());
    let pacer = state.pacer.clone();
    let settings = state.settings.clone();
    let device = mdm_device::router(state);
    signing(&admin).await;

    // One file in a policy both groups have, larger than one piece of the answer.
    let bytes = [b"\x89PNG\r\n\x1a\n".as_slice(), &vec![7u8; 300_000]].concat();
    let up = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/content/images")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(bytes.clone()))
        .unwrap();
    let sha = ok(&admin, up).await["sha256"].as_str().unwrap().to_string();
    let p = ok(
        &admin,
        req(
            Method::POST,
            "/api/v1/policies",
            ADMIN,
            Some(json!({"name": "P"})),
        ),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    ok(
        &admin,
        req(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            ADMIN,
            Some(json!({"settings": [
            {"type": "desktop.branding@1", "id": "default", "value": {
                "wallpaper": {"image": {"sha256": sha, "name": "w.png"}, "style": "fill"}}}]})),
        ),
    )
    .await;
    let mut groups = vec![];
    let mut creds = vec![];
    for name in ["Branch", "Office"] {
        let g = ok(
            &admin,
            req(
                Method::POST,
                "/api/v1/device-groups",
                ADMIN,
                Some(json!({"name": name})),
            ),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        ok(
            &admin,
            req(
                Method::PUT,
                &format!("/api/v1/device-groups/{gid}/policies"),
                ADMIN,
                Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
            ),
        )
        .await;
        creds.push(enroll(&admin, &device, &gid).await);
        groups.push(gid);
    }
    let get = |cred: &str, waits: bool| {
        let mut r = req(
            Method::GET,
            &format!("/device/v1/content/{sha}"),
            cred,
            None,
        );
        if waits {
            r.headers_mut()
                .insert("mdm-download", "scheduled".parse().unwrap());
        }
        device.clone().oneshot(r)
    };

    // The defaults: nobody waits.
    let held: Vec<_> = futures_util::future::join_all((0..5).map(|_| get(&creds[0], true))).await;
    assert!(held
        .iter()
        .all(|r| r.as_ref().unwrap().status() == StatusCode::OK));
    assert_eq!(pacer.running(), 5);
    drop(held);
    assert_eq!(pacer.running(), 0, "given back when the device disconnects");

    // One at a time for the branch.
    let pacing = format!("/api/v1/device-groups/{}/pacing", groups[0]);
    let before = ok(&admin, req(Method::GET, &pacing, ADMIN, None)).await;
    assert_eq!(
        before,
        json!({"downloads_at_once": null, "default_downloads_at_once": 0})
    );
    let set = ok(
        &admin,
        req(
            Method::PUT,
            &pacing,
            ADMIN,
            Some(json!({"downloads_at_once": 1})),
        ),
    )
    .await;
    assert_eq!(set["downloads_at_once"], 1);
    let first = get(&creds[0], true).await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let (s, b, h) = {
        let mut r = req(
            Method::GET,
            &format!("/device/v1/content/{sha}"),
            &creds[0],
            None,
        );
        r.headers_mut()
            .insert("mdm-download", "scheduled".parse().unwrap());
        send(&device, r).await
    };
    assert_eq!(
        (s, v(&b)["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("busy"))
    );
    let retry: u64 = h[header::RETRY_AFTER].to_str().unwrap().parse().unwrap();
    assert!((120..=144).contains(&retry), "{retry}");
    // Without the header (older agents, a person waiting) it is served; so is another group.
    assert_eq!(
        get(&creds[0], false).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(get(&creds[1], true).await.unwrap().status(), StatusCode::OK);
    // The first transfer ends: its bytes are whole, its length was announced, and there is room.
    assert_eq!(
        first.headers()[header::CONTENT_LENGTH],
        bytes.len().to_string().as_str()
    );
    assert_eq!(first.into_body().collect().await.unwrap().to_bytes(), bytes);
    assert_eq!(pacer.running(), 0);
    assert_eq!(get(&creds[0], true).await.unwrap().status(), StatusCode::OK);

    // The server settings: a group without a number follows them, one with 0 has no limit.
    ok(
        &admin,
        req(
            Method::PATCH,
            "/api/v1/settings",
            ADMIN,
            Some(json!({"values": {"content.group_downloads_at_once": 1}})),
        ),
    )
    .await;
    settings.invalidate(DEFAULT_TENANT_ID);
    ok(
        &admin,
        req(
            Method::PUT,
            &pacing,
            ADMIN,
            Some(json!({"downloads_at_once": 0})),
        ),
    )
    .await;
    let held = [
        get(&creds[0], true).await.unwrap(),
        get(&creds[0], true).await.unwrap(),
    ];
    assert!(held.iter().all(|r| r.status() == StatusCode::OK));
    let office = get(&creds[1], true).await.unwrap();
    assert_eq!(office.status(), StatusCode::OK);
    assert_eq!(
        get(&creds[1], true).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    ok(
        &admin,
        req(
            Method::PUT,
            &pacing,
            ADMIN,
            Some(json!({"downloads_at_once": null})),
        ),
    )
    .await;
    assert_eq!(
        get(&creds[0], true).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop((held, office));

    // Refused: numbers out of range, unknown groups, callers without the permission.
    for (path, body, want) in [
        (
            pacing.clone(),
            json!({"downloads_at_once": -1}),
            StatusCode::BAD_REQUEST,
        ),
        (
            pacing.clone(),
            json!({"downloads_at_once": 10_001}),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("/api/v1/device-groups/{}/pacing", uuid::Uuid::new_v4()),
            json!({"downloads_at_once": 1}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(
            send(&admin, req(Method::PUT, &path, ADMIN, Some(body)))
                .await
                .0,
            want
        );
    }
    let t = ok(
        &admin,
        req(
            Method::POST,
            "/api/v1/api-tokens",
            ADMIN,
            Some(json!({"name": "ro", "role": "read_only"})),
        ),
    )
    .await;
    let ro = t["token"].as_str().unwrap();
    assert!(send(&admin, req(Method::GET, &pacing, ro, None))
        .await
        .0
        .is_success());
    assert_eq!(
        send(
            &admin,
            req(
                Method::PUT,
                &pacing,
                ro,
                Some(json!({"downloads_at_once": 1}))
            )
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'group.pacing'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 3);
    let _ = std::fs::remove_dir_all(&dir);
}
