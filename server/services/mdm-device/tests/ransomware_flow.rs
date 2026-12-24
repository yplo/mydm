// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ransomware incidents (docs/contracts/v1.md §47): reported once, listed, resolved and reopened;
//! the signed `ransomware_action` command, its permission and older agents; retention.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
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

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(app, m, uri, Some(ADMIN), body).await
}

async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[9; 32]);
    let (_, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (_, k) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        kids.push(k["kid"].as_str().unwrap().to_string());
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
        admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
    }
}

struct Lab {
    pool: PgPool,
    api: Router,
    dev: Router,
}

async fn lab(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let dev = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    signing(&api).await;
    Lab { pool, api, dev }
}

async fn enroll(l: &Lab, serial: &str) -> (String, String) {
    let (_, t) = admin(
        &l.api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux"})),
    )
    .await;
    let (s, e) = call(
        &l.dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": t["token"], "platform": "linux", "serial": serial})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_id"].as_str().unwrap().to_string(),
        e["device_credential"].as_str().unwrap().to_string(),
    )
}

async fn report(l: &Lab, cred: &str, incidents: Value) -> (StatusCode, Value) {
    call(
        &l.dev,
        Method::POST,
        "/device/v1/ransomware/incidents",
        Some(cred),
        Some(json!({ "incidents": incidents })),
    )
    .await
}

fn incident(id: Uuid) -> Value {
    json!({
        "id": id, "at": "2026-12-10T09:00:00Z", "verdict": "ransomware", "action": "stopped",
        "blocked": true, "points": 80, "signs": ["content_destroyed", "a_sign_of_tomorrow"],
        "files": 21, "folders": 4, "destroyed": 20, "ending": "locked",
        "examples": ["/home/ann/secret-plan.docx.locked"],
        "program": {"path": "/home/ann/evil", "sha256": "AB".repeat(32)},
        "something_new": true,
    })
}

async fn token(l: &Lab, role: &str) -> String {
    let (_, t) = admin(
        &l.api,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": role, "role": role})),
    )
    .await;
    t["token"].as_str().unwrap().to_string()
}

const LIST: &str = "/api/v1/ransomware/incidents";

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn incidents_are_reported_and_resolved(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (dev, cred) = enroll(&l, "SN-RAN-0001").await;
    let (other, other_cred) = enroll(&l, "SN-RAN-0002").await;
    let id = Uuid::now_v7();
    let (s, v) = report(&l, &cred, json!([incident(id)])).await;
    assert_eq!((s, &v["accepted"]), (StatusCode::OK, &json!(1)), "{v}");
    let (_, v) = report(&l, &cred, json!([incident(id)])).await;
    assert_eq!(v["accepted"], 0, "sent again after a lost answer");
    // Another device can't take the place of this one's incident by its ID.
    let (_, v) = report(&l, &other_cred, json!([incident(id)])).await;
    assert_eq!(v["accepted"], 1);
    let (s, _) = report(
        &l,
        &cred,
        json!([{"id": id, "at": "2099-01-01T00:00:00Z", "verdict": "ransomware", "program": {}}]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, v) = admin(
        &l.api,
        Method::GET,
        &format!("{LIST}?status=open&device_id={dev}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["items"].as_array().unwrap().len(), &v["open"]),
        (1, &json!(2))
    );
    let i = &v["items"][0]["incident"];
    assert_eq!((&i["files"], &i["action"]), (&json!(21), &json!("stopped")));
    let (s, _) = admin(&l.api, Method::GET, &format!("{LIST}?status=x"), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // File names stay out of the audit log.
    let logged: String = sqlx::query_scalar("SELECT string_agg(detail::text, ' ') FROM audit_log")
        .fetch_one(&l.pool)
        .await
        .unwrap();
    assert!(logged.contains(&id.to_string()) && !logged.contains("secret-plan"));

    // Helpdesk sees them and changes nothing; read-only doesn't see them.
    let one = format!("/api/v1/devices/{dev}/ransomware/incidents/{id}");
    let (helpdesk, reader) = (token(&l, "helpdesk").await, token(&l, "read_only").await);
    let (s, _) = call(&l.api, Method::GET, LIST, Some(&helpdesk), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&l.api, Method::GET, LIST, Some(&reader), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let answer = json!({"resolution": "test", "note": " a drill "});
    let (s, _) = call(
        &l.api,
        Method::POST,
        &format!("{one}/resolve"),
        Some(&helpdesk),
        Some(answer.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, _) = admin(
        &l.api,
        Method::POST,
        &format!("{one}/resolve"),
        Some(json!({"resolution": "boredom"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &format!("{one}/resolve"),
        Some(answer),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, v) = admin(
        &l.api,
        Method::GET,
        &format!("{LIST}?status=resolved"),
        None,
    )
    .await;
    assert_eq!(v["items"][0]["note"], "a drill");
    assert_eq!(
        (&v["items"][0]["device_id"], &v["open"]),
        (&json!(dev), &json!(1))
    );

    // Retention takes resolved incidents only.
    let now = chrono::Utc::now() + chrono::Duration::hours(1);
    let n = mdm_db::ransomware::prune(&l.pool, DEFAULT_TENANT_ID, now).await;
    assert_eq!(n.unwrap(), 1);
    let (s, _) = admin(&l.api, Method::POST, &format!("{one}/reopen"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, v) = admin(&l.api, Method::GET, LIST, None).await;
    assert_eq!(v["items"][0]["device_id"], json!(other));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn actions_need_the_permission_and_the_agent(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (dev, cred) = enroll(&l, "SN-RAN-0003").await;
    let uri = format!("/api/v1/devices/{dev}/ransomware/actions");
    let cut = json!({"action": "isolate", "minutes": 60});
    // An agent that doesn't know the command.
    let (s, _) = admin(&l.api, Method::POST, &uri, Some(cut.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT);
    sqlx::query(
        "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
         VALUES ($1, 'mdm', $2, 'x', now())
         ON CONFLICT (device_id, section) DO UPDATE SET data = excluded.data",
    )
    .bind(Uuid::parse_str(&dev).unwrap())
    .bind(json!({"capabilities": [mdm_core::ransomware::CAPABILITY]}))
    .execute(&l.pool)
    .await
    .unwrap();
    let (s, v) = admin(&l.api, Method::POST, &uri, Some(cut.clone())).await;
    assert_eq!(
        (s, &v["type"]),
        (StatusCode::CREATED, &json!("ransomware_action")),
        "{v}"
    );
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &uri,
        Some(json!({"action": "isolate", "minutes": 1})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Not through the general endpoint either.
    let helpdesk = token(&l, "helpdesk").await;
    let general = format!("/api/v1/devices/{dev}/commands");
    for (to, body) in [
        (&uri, cut.clone()),
        (
            &general,
            json!({"type": "ransomware_action", "params": cut}),
        ),
    ] {
        let (s, _) = call(&l.api, Method::POST, to, Some(&helpdesk), Some(body)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{to}");
    }
    let (s, v) = call(&l.dev, Method::GET, "/device/v1/sync", Some(&cred), None).await;
    assert!(s.is_success(), "{v}");
    assert_eq!(v["commands"].as_array().unwrap().len(), 1, "{v}");
}
