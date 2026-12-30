// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Stacked policies (docs/design/policy-stacking.md): a policy built on the untrusted device
//! template and another policy, relaxed by exceptions, published as an ordinary signed version;
//! relaxed rules tailored; dependencies both ways; a base change making a draft; refreshing
//! dependents; refused cycles, stale exceptions and missing reasons. Needs `DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    DEFAULT_TENANT_ID,
};
use mdm_signer::Kek;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

struct Lab {
    admin: Router,
    root: SigningKey,
    root_kid: String,
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: &str,
    body: Option<Value>,
    if_match: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    if let Some(e) = if_match {
        req = req.header(header::IF_MATCH, e);
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn admin(l: &Lab, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let (s, _, v) = call(&l.admin, method, uri, ADMIN, body, None).await;
    (s, v)
}

/// The offline ceremony: fetch the draft, sign it with the root, publish.
async fn sign_and_publish_manifest(l: &Lab) -> i64 {
    let (s, draft) = admin(l, Method::GET, "/api/v1/key-manifests/draft", None).await;
    assert_eq!(s, StatusCode::OK, "{draft}");
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &l.root_kid, &l.root, &m).unwrap();
    let (s, v) = admin(
        l,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["version"].as_i64().unwrap()
}

async fn new_online_key(l: &Lab, role: &str) -> String {
    let (s, v) = admin(l, Method::POST, "/api/v1/keys", Some(json!({"role": role}))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["status"], "next");
    v["kid"].as_str().unwrap().to_string()
}

async fn setup(pool: &PgPool) -> Lab {
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let admin_app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    let mut l = Lab {
        admin: admin_app,
        root: SigningKey::from_bytes(&[7; 32]),
        root_kid: String::new(),
    };
    let pk = mdm_core::envelope::b64(l.root.verifying_key().as_bytes());
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    l.root_kid = v["kid"].as_str().unwrap().to_string();
    let pk_kid = new_online_key(&l, "policy").await;
    sign_and_publish_manifest(&l).await;
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/keys/{pk_kid}/activate"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    l
}

const TEMPLATE: &str = include_str!("../../../../schema/templates/untrusted-device.json");

/// The settings of a published version, from its signed payload.
async fn version_settings(l: &Lab, id: &str, v: i64) -> Vec<Value> {
    let (s, body) = admin(
        l,
        Method::GET,
        &format!("/api/v1/policies/{id}/versions/{v}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    body["policy"]["settings"].as_array().unwrap().clone()
}

fn find<'a>(settings: &'a [Value], t: &str, id: &str) -> Option<&'a Value> {
    settings.iter().find(|s| s["type"] == t && s["id"] == id)
}

async fn create(l: &Lab, name: &str) -> String {
    let (s, p) = admin(
        l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": name})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    p["id"].as_str().unwrap().to_string()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn stacks_resolve_relax_and_follow_their_bases(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let template: Value = serde_json::from_str(TEMPLATE).unwrap();
    let camera = find(
        template["settings"].as_array().unwrap(),
        "windows.group_policy@1",
        "untrusted-camera",
    )
    .unwrap()["value"]["values"][0]
        .clone();

    // A plain base policy.
    let base = create(&l, "Company baseline").await;
    let (s, v) = admin(&l, Method::POST, &format!("/api/v1/policies/{base}/versions"),
        Some(json!({"settings": [{"type": "desktop.screen_lock@1", "id": "company", "platforms": ["linux"], "value": {"idle_lock_secs": 600}}]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // The stacked policy: the template, the base (following it) and exceptions.
    let stacked = create(&l, "Untrusted laptops").await;
    let body = json!({
        "settings": [],
        "confirm_warnings": true,
        "stack": {
            "layers": [
                {"kind": "template", "template_id": "untrusted-device"},
                {"kind": "policy", "policy_id": base, "follow_latest": true}
            ],
            "exceptions": [
                {"type": "windows.service@1", "id": "spooler", "op": "remove", "reason": "Printing for the office"},
                {"type": "windows.group_policy@1", "id": "untrusted-camera", "op": "remove_entries", "list": "values",
                 "keys": [{"key": camera["key"], "name": camera["name"]}], "reason": "Video calls"},
                {"type": "android.restrictions@1", "id": "untrusted-restrictions", "op": "fields",
                 "patch": {"usbFileTransferDisabled": null}, "reason": "Photos off the phone"}
            ]
        }
    });
    // The preview shows the trace and no problems.
    let (s, prev) = admin(
        &l,
        Method::POST,
        "/api/v1/policy-stacks/resolve",
        Some(json!({"policy_id": stacked, "stack": body["stack"], "settings": []})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{prev}");
    assert_eq!(prev["problems"], json!([]), "{prev}");
    assert!(
        !prev["relaxed_rules"].as_array().unwrap().is_empty(),
        "{prev}"
    );
    assert_eq!(prev["layers"][1]["name"], "Company baseline");

    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{stacked}/versions"),
        Some(body.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // The same stack again changes nothing, until its base has a new version (below).
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{stacked}/versions"),
        Some(body.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let unpublished = format!("/api/v1/policies/{stacked}/unpublished");
    let (_, v) = admin(&l, Method::GET, &unpublished, None).await;
    assert_eq!(v["reasons"], json!([]), "{v}");
    let settings = version_settings(&l, &stacked, 1).await;
    assert!(find(&settings, "windows.service@1", "spooler").is_none());
    assert!(
        find(&settings, "windows.group_policy@1", "untrusted-camera").is_none(),
        "the only value left: the setting goes"
    );
    assert!(find(&settings, "windows.service@1", "winrm").is_some());
    assert!(find(&settings, "desktop.screen_lock@1", "company").is_some());
    let r = find(
        &settings,
        "android.restrictions@1",
        "untrusted-restrictions",
    )
    .unwrap();
    assert!(r["value"].get("usbFileTransferDisabled").is_none());
    assert_eq!(r["value"]["screenCaptureDisabled"], true);
    let profile = find(
        &settings,
        "desktop.compliance_profile@1",
        "untrusted-checks-windows",
    )
    .unwrap();
    let tailored = profile["value"]["tailoring"].as_array().unwrap();
    assert!(tailored.iter().all(|t| t["enabled"] == false
        && t["reason"]
            .as_str()
            .unwrap()
            .starts_with("Relaxed by exception")));
    assert!(!tailored.is_empty());

    // Dependencies both ways.
    let (s, d) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/policies/{base}/dependencies"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(d["used_by"][0]["policy_id"], stacked);
    assert_eq!(d["used_by"][0]["follow_latest"], true);
    assert_eq!(d["used_by"][0]["base_changed"], false);
    let (s, d) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/policies/{stacked}/dependencies"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(d["built_from"].as_array().unwrap().len(), 2, "{d}");
    assert_eq!(d["exceptions"], 3);
    let (s, d) = admin(
        &l,
        Method::GET,
        "/api/v1/policy-templates/untrusted-device/dependencies",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(d["used_by"][0]["policy_id"], stacked);

    // A new base version: the follower gets a draft, never a new version by itself.
    let (s, v) = admin(&l, Method::POST, &format!("/api/v1/policies/{base}/versions"),
        Some(json!({"settings": [{"type": "desktop.screen_lock@1", "id": "company", "platforms": ["linux"], "value": {"idle_lock_secs": 300}}]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, v) = admin(&l, Method::GET, &unpublished, None).await;
    assert_eq!(v["reasons"], json!(["base", "filled_in"]), "{v}");
    assert_eq!(v["draft"], true, "{v}");
    let (s, draft) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/policies/{stacked}/draft"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{draft}");
    assert!(draft["stack"].is_object(), "{draft}");
    let (_, d) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/policies/{base}/dependencies"),
        None,
    )
    .await;
    assert_eq!(d["used_by"][0]["base_changed"], true);
    assert_eq!(d["used_by"][0]["has_draft"], true);

    // Refresh: a dry run first, then publish.
    let refresh = format!("/api/v1/policies/{base}/refresh-dependents");
    let (s, r) = admin(&l, Method::POST, &refresh, Some(json!({"dry_run": true}))).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["items"][0]["outcome"], "would_change", "{r}");
    let (s, r) = admin(
        &l,
        Method::POST,
        &refresh,
        Some(json!({"publish": true, "confirm_warnings": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["items"][0]["outcome"], "published", "{r}");
    assert_eq!(r["items"][0]["version"], 2);
    let settings = version_settings(&l, &stacked, 2).await;
    assert_eq!(
        find(&settings, "desktop.screen_lock@1", "company").unwrap()["value"]["idle_lock_secs"],
        300
    );
    assert!(
        find(&settings, "windows.service@1", "spooler").is_none(),
        "the exceptions stay"
    );
    let (_, d) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/policies/{base}/dependencies"),
        None,
    )
    .await;
    assert_eq!(d["used_by"][0]["base_changed"], false);

    // A loop is refused.
    let (s, v) = admin(&l, Method::POST, &format!("/api/v1/policies/{base}/versions"),
        Some(json!({"settings": [], "stack": {"layers": [{"kind": "policy", "policy_id": stacked}]}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    // An exception with no reason, and one whose target is gone, stop a publish.
    let mut bad = body.clone();
    bad["stack"]["exceptions"][0]["reason"] = json!("");
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{stacked}/versions"),
        Some(bad),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let mut stale = body.clone();
    stale["stack"]["exceptions"][0]["id"] = json!("not-there");
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{stacked}/versions"),
        Some(stale),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no layer below"),
        "{v}"
    );
}
