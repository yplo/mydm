// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The served OpenAPI document against real answers: every readable list and record of a small
//! installation fits the schema `/api/v1/openapi.json` gives for it
//! (docs/design/rest-api-and-webhooks.md, "Spec").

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

async fn call(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

/// What `value` breaks of `schema`, with the document's components in reach.
fn problems(doc: &Value, schema: &Value, value: &Value) -> Vec<String> {
    let whole = json!({"allOf": [schema], "components": doc["components"]});
    let v = jsonschema::validator_for(&whole).expect("schema compiles");
    v.iter_errors(value)
        .map(|e| format!("{}: {e}", e.instance_path))
        .collect()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn answers_fit_the_served_schemas(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    let (s, doc) = call(&admin, Method::GET, "/api/v1/openapi.json", None).await;
    assert_eq!(s, StatusCode::OK);

    // A group, a policy, a device user, an API token and a device with some inventory. Each body
    // fits its request schema too.
    let post = |path: &'static str, body: Value| {
        let (admin, doc) = (admin.clone(), doc.clone());
        async move {
            let op = &doc["paths"][path]["post"];
            let schema = &op["requestBody"]["content"]["application/json"]["schema"];
            assert_eq!(
                problems(&doc, schema, &body),
                Vec::<String>::new(),
                "{path}"
            );
            let (s, v) = call(&admin, Method::POST, path, Some(body)).await;
            assert!(s.is_success(), "{path}: {s} {v}");
            let answer = &op["responses"][s.as_str()]["content"]["application/json"]["schema"];
            assert!(answer.is_object(), "{path}: {s} is not described");
            assert_eq!(problems(&doc, answer, &v), Vec::<String>::new(), "{path}");
            v
        }
    };
    let group = post("/api/v1/device-groups", json!({"name": "Office"})).await;
    let policy = post("/api/v1/policies", json!({"name": "Baseline"})).await;
    let user = post(
        "/api/v1/end-users",
        json!({"username": "ann", "display_name": "Ann Example"}),
    )
    .await;
    post(
        "/api/v1/api-tokens",
        json!({"name": "reader", "role": "read_only"}),
    )
    .await;
    let token = post(
        "/api/v1/enrollment-tokens",
        json!({"device_group_id": group["id"]}),
    )
    .await;
    let (s, enrolled) = call(
        &device,
        Method::POST,
        "/device/v1/enroll",
        Some(json!({"token": token["token"], "platform": "linux", "hostname": "pc-1"})),
    )
    .await;
    assert!(s.is_success(), "{enrolled}");

    // Wrong bodies don't fit: the schemas say something.
    let schema = &doc["paths"]["/api/v1/device-groups"]["post"]["requestBody"]["content"]
        ["application/json"]["schema"];
    assert!(!problems(&doc, schema, &json!({})).is_empty());
    assert!(!problems(&doc, schema, &json!({"name": 5})).is_empty());

    // Every GET that needs nothing but an ID of one of those.
    let ids = [
        ("/api/v1/devices/{id}", &enrolled["device_id"]),
        ("/api/v1/device-groups/{id}", &group["id"]),
        ("/api/v1/policies/{id}", &policy["id"]),
        ("/api/v1/end-users/{id}", &user["id"]),
    ];
    let (mut checked, mut wrong) = (0, vec![]);
    for (path, item) in doc["paths"].as_object().unwrap() {
        let op = &item["get"];
        let schema = &op["responses"]["200"]["content"]["application/json"]["schema"];
        if !schema.is_object() {
            continue;
        }
        let mut uri = path.clone();
        if let Some((_, id)) = ids
            .iter()
            .find(|(p, _)| path == p || path.starts_with(&format!("{p}/")))
        {
            uri = uri.replacen("{id}", id.as_str().unwrap(), 1);
        }
        let needs_more = op["parameters"].as_array().is_some_and(|ps| {
            ps.iter()
                .any(|p| p["in"] == "query" && p["required"] == true)
        });
        if uri.contains('{') || needs_more {
            continue;
        }
        let (s, v) = call(&admin, Method::GET, &uri, None).await;
        if s != StatusCode::OK {
            continue; // e.g. nothing of that kind yet
        }
        checked += 1;
        wrong.extend(
            problems(&doc, schema, &v)
                .into_iter()
                .map(|p| format!("{path} {p}")),
        );
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(checked > 80, "only {checked} answers checked");
}
