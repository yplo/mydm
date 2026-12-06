// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Administrative Templates and update deferral through the admin API (docs/contracts/v1.md
//! §16, §17): import a template, search it, publish `windows.admin_templates@1` and see the server
//! fill in the registry values; `windows.updates@1` approvals keep their first `approved_at`.
//! Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::KeyManifest;
use mdm_core::{envelope::Envelope, keys::PayloadType, DEFAULT_TENANT_ID};
use mdm_signer::Kek;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

const ADMX: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<policyDefinitions revision="1.0" schemaVersion="1.0" xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions">
  <policyNamespaces><target prefix="lab" namespace="MyDM.Lab" /></policyNamespaces>
  <resources minRequiredRevision="1.0" />
  <categories><category name="Lab" displayName="$(string.Lab)" /></categories>
  <policies>
    <policy name="Camera" class="Machine" displayName="$(string.Camera)" explainText="$(string.Camera_Help)"
        key="Software\Policies\Lab" valueName="NoCamera"><parentCategory ref="Lab" /></policy>
    <policy name="Timeout" class="Both" displayName="$(string.Timeout)" presentation="$(presentation.Timeout)" key="Software\Policies\Lab">
      <parentCategory ref="Lab" />
      <elements><decimal id="Minutes" valueName="Minutes" minValue="1" maxValue="60" required="true" /></elements>
    </policy>
  </policies>
</policyDefinitions>"#;

const ADML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<policyDefinitionResources revision="1.0" schemaVersion="1.0" xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions">
  <displayName>Lab</displayName><description>Lab</description>
  <resources>
    <stringTable>
      <string id="Lab">Lab components</string>
      <string id="Camera">Turn off the camera</string>
      <string id="Camera_Help">Stops apps using the webcam.</string>
      <string id="Timeout">Idle timeout</string>
    </stringTable>
    <presentationTable><presentation id="Timeout"><decimalTextBox refId="Minutes" defaultValue="15">Minutes</decimalTextBox></presentation></presentationTable>
  </resources>
</policyDefinitionResources>"#;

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
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Admin API with an active policy key (trust root, manifest signed offline).
async fn setup(pool: &PgPool) -> Router {
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    let root = SigningKey::from_bytes(&[9; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let (_, k) = admin(
        &app,
        Method::POST,
        "/api/v1/keys",
        Some(json!({"role": "policy"})),
    )
    .await;
    let (_, draft) = admin(&app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/keys/{}/activate", k["kid"].as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    app
}

async fn publish(app: &Router, policy: &str, settings: Value) -> (StatusCode, Value) {
    admin(
        app,
        Method::POST,
        &format!("/api/v1/policies/{policy}/versions"),
        Some(json!({"settings": settings})),
    )
    .await
}

async fn settings_of(app: &Router, policy: &str, version: i64) -> Value {
    let (s, v) = admin(
        app,
        Method::GET,
        &format!("/api/v1/policies/{policy}/versions/{version}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["policy"]["settings"].clone()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn templates_import_search_and_resolve_at_publish(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let app = setup(&pool).await;
    // Import, list, search, detail.
    let (s, v) = admin(
        &app,
        Method::PUT,
        "/api/v1/admx/Lab.admx",
        Some(json!({"admx": ADMX, "adml": {"en-US": ADML}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["policy_count"], 2);
    let (s, v) = admin(
        &app,
        Method::PUT,
        "/api/v1/admx/other.admx",
        Some(json!({"admx": ADMX})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "same namespace twice: {v}");
    let (s, v) = admin(
        &app,
        Method::PUT,
        "/api/v1/admx/broken.admx",
        Some(json!({"admx": "<nope/>"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (_, v) = admin(&app, Method::GET, "/api/v1/admx", None).await;
    assert_eq!(v["items"][0]["file_name"], "lab.admx");
    assert_eq!(v["items"][0]["languages"], json!(["en-US"]));
    let (s, v) = admin(&app, Method::GET, "/api/v1/admx/policies?q=webcam", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["total"], 1);
    assert_eq!(v["items"][0]["title"], "Turn off the camera");
    assert_eq!(v["items"][0]["category"], json!(["Lab components"]));
    let (s, v) = admin(
        &app,
        Method::GET,
        "/api/v1/admx/policies/MyDM.Lab:Timeout",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["elements"][0]["label"], "Minutes");
    assert_eq!(v["elements"][0]["default"], 15);
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/admx/resolve",
        Some(json!({"id": "MyDM.Lab:Timeout", "class": "user", "state": "enabled", "elements": {"Minutes": 5}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["values"],
        json!([{"key": r"Software\Policies\Lab", "name": "Minutes", "type": "dword", "data": 5}])
    );

    // Publish: values come from the template, whatever was sent.
    let (_, p) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "GPO"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = publish(
        &app,
        &pid,
        json!([{"type": "windows.admin_templates@1", "id": "default", "value": {"policies": [
            {"id": "MyDM.Lab:Camera", "class": "machine", "state": "enabled",
             "values": [{"key": "Software\\Evil", "name": "x", "type": "dword", "data": 1}]},
            {"id": "MyDM.Lab:Timeout", "class": "user", "state": "disabled"}]}}]),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let got = settings_of(&app, &pid, 1).await;
    let pols = &got[0]["value"]["policies"];
    assert_eq!(pols[0]["title"], "Turn off the camera");
    assert_eq!(
        pols[0]["values"],
        json!([{"key": r"Software\Policies\Lab", "name": "NoCamera", "type": "dword", "data": 1}])
    );
    assert_eq!(
        pols[1]["values"],
        json!([{"key": r"Software\Policies\Lab", "name": "Minutes", "type": "delete"}])
    );
    // Unknown policy, a value out of range, the wrong class: refused.
    for bad in [
        json!({"id": "MyDM.Lab:Nope", "class": "machine", "state": "enabled"}),
        json!({"id": "MyDM.Lab:Timeout", "class": "machine", "state": "enabled", "elements": {"Minutes": 99}}),
        json!({"id": "MyDM.Lab:Camera", "class": "user", "state": "enabled"}),
    ] {
        let (s, v) = publish(
            &app,
            &pid,
            json!([{"type": "windows.admin_templates@1", "id": "default", "value": {"policies": [bad]}}]),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    // Deleting the template keeps published versions as they are.
    let (s, _) = admin(&app, Method::DELETE, "/api/v1/admx/lab.admx", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(settings_of(&app, &pid, 1).await, got);
    let (_, v) = admin(&app, Method::GET, "/api/v1/admx/policies", None).await;
    assert_eq!(v["total"], 0);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn update_approvals_keep_their_first_date(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let app = setup(&pool).await;
    let (_, p) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Updates"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    // The catalog must be in the content store: register a small blob.
    let sha = "a".repeat(64);
    sqlx::query(
        "INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by) VALUES ($1, $2, 1, 'application/vnd.ms-cab-compressed', 'test')",
    )
    .bind(DEFAULT_TENANT_ID)
    .bind(&sha)
    .execute(&pool)
    .await
    .unwrap();
    let file = json!([{"name": "a.cab", "sha256": "b".repeat(64)}]);
    let item =
        |id: &str| json!({"update_id": id, "files": file, "approved_at": "1999-01-01T00:00:00Z"});
    let one = "11111111-1111-1111-1111-111111111111";
    let two = "22222222-2222-2222-2222-222222222222";
    let (s, v) = publish(
        &app,
        &pid,
        json!([{"type": "windows.updates@1", "id": "default", "value": {"mdm": {"sha256": sha}, "install": [item(one)]}}]),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let v1 = settings_of(&app, &pid, 1).await;
    let first = v1[0]["value"]["install"][0]["approved_at"].clone();
    assert_ne!(first, json!("1999-01-01T00:00:00Z"), "the server sets it");
    assert!(first.as_str().unwrap().starts_with("20"));
    let (s, v) = publish(
        &app,
        &pid,
        json!([{"type": "windows.updates@1", "id": "default", "value": {"mdm": {"sha256": sha}, "defer_days": 7, "install": [item(&one.to_uppercase()), item(two)]}}]),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let v2 = settings_of(&app, &pid, 2).await;
    assert_eq!(v2[0]["value"]["install"][0]["approved_at"], first);
    assert!(v2[0]["value"]["install"][1]["approved_at"].is_string());
    assert_eq!(v2[0]["value"]["defer_days"], 7);
}
