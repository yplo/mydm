// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Policy drafts (docs/design/policy-drafts-and-install-plans.md, "A. Policy drafts"): a Policy
//! author saves a draft but can't publish it, problems are listed instead of refused, `If-Match`
//! guards a concurrent save, an Admin publishes it as the next signed version, a draft started
//! from an older version is refused, and discarding works. Needs `DATABASE_URL`.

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

fn password(min: i64) -> Value {
    json!({"type": "desktop.password@1", "id": "default", "value": {"min_length": min}})
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn drafts_are_saved_by_authors_and_published_by_admins(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "author", "role": "policy_author"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let author = v["token"].as_str().unwrap().to_string();
    let (s, p) = admin(
        &l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Baseline"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let id = p["id"].as_str().unwrap().to_string();
    let draft = format!("/api/v1/policies/{id}/draft");

    // No draft yet.
    let (s, _, _) = call(&l.admin, Method::GET, &draft, &author, None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The author saves a draft with a problem: saved anyway, the problem listed.
    let bad = json!({"settings": [password(12), password(14)]});
    let (s, h, d) = call(&l.admin, Method::PUT, &draft, &author, Some(bad), None).await;
    assert_eq!(s, StatusCode::CREATED, "{d}");
    assert_eq!(d["problems"].as_array().unwrap().len(), 1, "{d}");
    assert!(
        d["problems"][0].as_str().unwrap().contains("appears twice"),
        "{d}"
    );
    let etag = h[header::ETAG].to_str().unwrap().to_string();
    assert_eq!(etag, format!("\"{}\"", d["etag"].as_str().unwrap()));
    // Nothing is published, and the list shows the draft.
    let (_, list) = admin(&l, Method::GET, "/api/v1/policies", None).await;
    let row = list
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id.as_str())
        .unwrap()
        .clone();
    assert!(row["latest_version"].is_null(), "{row}");
    assert_eq!(row["draft"]["updated_by"], d["updated_by"]);

    // Fixed with the ETag; a save with the stale ETag is refused.
    let good = json!({"settings": [password(14)]});
    let (s, h2, d2) = call(
        &l.admin,
        Method::PUT,
        &draft,
        &author,
        Some(good.clone()),
        Some(&etag),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d2}");
    assert_eq!(d2["problems"], json!([]));
    let (s, _, _) = call(
        &l.admin,
        Method::PUT,
        &draft,
        &author,
        Some(good),
        Some(&etag),
    )
    .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED);
    assert_ne!(h2[header::ETAG], etag.as_str());

    // The author can't publish it; an Admin (the bootstrap Owner here) can.
    let (s, _, _) = call(
        &l.admin,
        Method::POST,
        &format!("{draft}/publish"),
        &author,
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = admin(&l, Method::POST, &format!("{draft}/publish"), None).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["version"], 1);
    let (s, _) = admin(&l, Method::GET, &draft, None).await;
    assert_eq!(
        s,
        StatusCode::NOT_FOUND,
        "the draft is gone after publishing"
    );
    let (_, ver) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/policies/{id}/versions/1"),
        None,
    )
    .await;
    assert!(ver.to_string().contains("min_length"), "{ver}");

    // A draft from v1, then someone publishes v2 directly: the draft is outdated and refused.
    let (s, _, d) = call(
        &l.admin,
        Method::PUT,
        &draft,
        &author,
        Some(json!({"settings": [password(16)]})),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(d["base_version"], 1);
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{id}/versions"),
        Some(json!({"settings": [password(15)]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, d) = admin(&l, Method::GET, &draft, None).await;
    assert_eq!(d["outdated"], true, "{d}");
    let (s, _) = admin(&l, Method::POST, &format!("{draft}/publish"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    // An invalid draft can't be published either.
    let (s, _, _) = call(
        &l.admin,
        Method::PUT,
        &draft,
        &author,
        Some(json!({"settings": [password(1), password(2)], "base_version": 2})),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = admin(&l, Method::POST, &format!("{draft}/publish"), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Discard; the audit log has each step.
    let (s, _, _) = call(&l.admin, Method::DELETE, &draft, &author, None, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _, _) = call(&l.admin, Method::DELETE, &draft, &author, None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_log WHERE target = $1 ORDER BY id")
            .bind(format!("policy:{id}"))
            .fetch_all(&pool)
            .await
            .unwrap();
    for a in [
        "policy.draft_saved",
        "policy.draft_published",
        "policy.draft_discarded",
    ] {
        assert!(actions.iter().any(|x| x == a), "{a} missing in {actions:?}");
    }
    // Autosaves by one author are audited once within the hour per draft: two drafts, two entries.
    assert_eq!(
        actions
            .iter()
            .filter(|x| *x == "policy.draft_saved")
            .count(),
        2,
        "{actions:?}"
    );
}

/// A version that says the same as the one before isn't signed (owner, 29 Dec 2026).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn nothing_changed_is_not_signed(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let new = Some(json!({"name": "Baseline"}));
    let (_, p) = admin(&l, Method::POST, "/api/v1/policies", new).await;
    let policy = format!("/api/v1/policies/{}", p["id"].as_str().unwrap());
    let (versions, draft) = (format!("{policy}/versions"), format!("{policy}/draft"));
    let lock =
        json!({"type": "desktop.screen_lock@1", "id": "a", "value": {"idle_lock_secs": 600}});
    let one = json!({"settings": [password(14), lock]});
    let (s, v) = admin(&l, Method::POST, &versions, Some(one.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // The same again, in another order, as MyDM stored it, and for the sake of signing.
    let stored = admin(&l, Method::GET, &format!("{versions}/1"), None)
        .await
        .1;
    for same in [
        one.clone(),
        json!({"settings": [lock, password(14)]}),
        json!({"settings": stored["policy"]["settings"]}),
        json!({"settings": one["settings"], "sign_again": true}),
    ] {
        let (s, v) = admin(&l, Method::POST, &versions, Some(same)).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        let why = v["error"]["message"].as_str().unwrap();
        assert!(why.contains("no changes since version 1"), "{why}");
    }
    let (s, v) = admin(&l, Method::PUT, &draft, Some(one.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT, "nothing to save: {v}");
    let unpublished = format!("{policy}/unpublished");
    let (_, v) = admin(&l, Method::GET, &unpublished, None).await;
    assert_eq!(v, json!({"version": 1, "reasons": []}));

    // Changed in a draft and changed back: saved, not signed.
    let two = json!({"settings": [password(16), lock]});
    let (s, _) = admin(&l, Method::PUT, &draft, Some(two)).await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, v) = admin(&l, Method::GET, &unpublished, None).await;
    assert_eq!(v["draft"], true, "{v}");
    let (s, _) = admin(&l, Method::PUT, &draft, Some(one.clone())).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = admin(&l, Method::GET, &unpublished, None).await;
    assert_eq!(v["draft"], false, "{v}");
    let (s, v) = admin(&l, Method::POST, &format!("{draft}/publish"), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    // Devices get the policy's name, so a new name is a change.
    let (s, v) = admin(&l, Method::PATCH, &policy, Some(json!({"name": "Laptops"}))).await;
    assert!(s.is_success(), "{v}");
    let (_, v) = admin(&l, Method::GET, &unpublished, None).await;
    assert_eq!(v["reasons"], json!(["name"]), "{v}");
    let (s, v) = admin(&l, Method::POST, &versions, Some(one)).await;
    assert_eq!((s, &v["version"]), (StatusCode::CREATED, &json!(2)), "{v}");
}

/// Going back to an older version deletes an Android app's data (contract §81): signed only with
/// an admin's confirmation, which the audit log names.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn android_goes_back_only_with_a_confirmation(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect.clone())
        .await
        .unwrap();
    let l = setup(&pool).await;
    let new = Some(json!({"name": "Phones"}));
    let (_, p) = admin(&l, Method::POST, "/api/v1/policies", new).await;
    let versions = format!("/api/v1/policies/{}/versions", p["id"].as_str().unwrap());
    let app = |mdm: Value| {
        json!({"settings": [{"type": "android.applications@1", "id": "notes", "value": {
            "packageName": "org.example.notes", "installType": "AVAILABLE", "mdm": mdm}}]})
    };
    let (s, v) = admin(
        &l,
        Method::POST,
        &versions,
        Some(app(json!({"when_newer": "restore"}))),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("data"), "{v}");
    let confirmed = app(json!({"when_newer": "restore", "downgrade_deletes_data": true}));
    let (s, v) = admin(&l, Method::POST, &versions, Some(confirmed)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let owner = sqlx::PgPool::connect_with(connect).await.unwrap();
    let detail: Value = sqlx::query_scalar(
        "SELECT detail FROM audit_log WHERE action = 'policy.publish' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&owner)
    .await
    .unwrap();
    assert_eq!(
        detail["android_data_loss_confirmed"],
        json!(["org.example.notes"]),
        "{detail}"
    );
}

/// CA certificates go by their common name (`mdm-api/src/cert_names.rs`): the editor sends none,
/// the signed version has it, and a certificate that can't be read is a problem of the draft.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn certificates_are_named_at_publish(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let (der, _) = mdm_pki::new_root("Corp Root", 5).unwrap();
    let x509: String = mdm_pki::der_to_pem(&der)
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();

    let look = "/api/v1/certificates/inspect";
    let (s, v) = admin(&l, Method::POST, look, Some(json!({"x509": x509}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (&v["name"], &v["is_ca"]),
        (&json!("Corp Root"), &json!(true))
    );
    assert_eq!(v["sha256"], mdm_pki::sha256_hex(&der));
    let (s, _) = admin(&l, Method::POST, look, Some(json!({"x509": "AAAA"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Roots"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let policy = format!("/api/v1/policies/{}", v["id"].as_str().unwrap());
    let settings = |x509: &str| {
        json!([
            {"type": "desktop.ca_certificates@1", "id": "corp",
             "platforms": ["windows", "linux", "freebsd", "android"],
             "value": {"certificates": [{"name": "", "x509": x509, "store": "root"}]}},
            {"type": "android.ca_certificate@1", "id": "default",
             "value": {"GUID": "", "Type": "Authority", "X509": x509}},
        ])
    };
    let (s, v) = admin(
        &l,
        Method::PUT,
        &format!("{policy}/draft"),
        Some(json!({"settings": settings("AAAA"), "base_version": null})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    assert!(v["problems"].as_array().unwrap().len() >= 2, "{v}");

    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("{policy}/versions"),
        Some(json!({"settings": settings(&x509)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, v) = admin(&l, Method::GET, &format!("{policy}/versions/1"), None).await;
    let signed = &v["policy"]["settings"];
    assert_eq!(signed[0]["value"]["certificates"][0]["name"], "Corp Root");
    assert_eq!(
        signed[0]["platforms"],
        json!(["windows", "linux", "freebsd"])
    );
    // The one made for phones because Android is ticked, then the admin's own.
    assert_eq!(signed.as_array().unwrap().len(), 3);
    for i in [1, 2] {
        assert_eq!(signed[i]["type"], "android.ca_certificate@1");
        assert_eq!(signed[i]["platforms"], json!(["android"]));
        let id = signed[i]["value"]["GUID"].as_str().unwrap();
        assert!(id.starts_with("Corp Root ("), "{id}");
    }
    assert!(signed[1]["id"]
        .as_str()
        .unwrap()
        .starts_with("shared-ca-corp-"));

    // For phones alone nothing of the desktop type is signed.
    let phones = json!([{"type": "desktop.ca_certificates@1", "id": "corp", "platforms": ["android"],
        "value": {"certificates": [{"x509": x509}]}}]);
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("{policy}/versions"),
        Some(json!({"settings": phones})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, v) = admin(&l, Method::GET, &format!("{policy}/versions/2"), None).await;
    let signed = v["policy"]["settings"].as_array().unwrap();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0]["type"], "android.ca_certificate@1");
}

/// Only real roots go to the root store (`mdm-api/src/cert_trust.rs`): another CA certificate is
/// refused there without "Trust it anyway", which is audited, and one the policy already has warns.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_root_that_is_none_needs_the_tick(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let text = |der: &[u8]| -> String {
        mdm_pki::der_to_pem(der)
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect()
    };
    let (old, key) = mdm_pki::new_root("Corp Root", 5).unwrap();
    let next = mdm_pki::next_root(&old, &key, 5).unwrap();
    let cross = text(&next.cross);
    for (x509, own) in [(text(&old), true), (cross.clone(), false)] {
        let look = "/api/v1/certificates/inspect";
        let (_, v) = admin(&l, Method::POST, look, Some(json!({"x509": x509}))).await;
        assert_eq!(v["self_signed"], own, "{v}");
    }

    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Roots"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let policy = format!("/api/v1/policies/{}", v["id"].as_str().unwrap());
    let versions = format!("{policy}/versions");
    let body = |cert: Value| {
        json!({"settings": [{"type": "desktop.ca_certificates@1", "id": "corp",
            "platforms": ["windows", "android"], "value": {"certificates": [cert]}}]})
    };
    let plain = json!({"x509": cross, "store": "root"});
    let (s, v) = admin(&l, Method::POST, &versions, Some(body(plain.clone()))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let why = v["error"]["message"].as_str().unwrap();
    assert!(
        why.contains("not a self-signed root") && why.contains("Trust it anyway"),
        "{why}"
    );

    let ticked = json!({"x509": cross, "store": "root", "trust_anyway": true});
    let (s, v) = admin(&l, Method::POST, &versions, Some(body(ticked))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(v.get("warnings").is_none(), "{v}");
    let (_, v) = admin(&l, Method::GET, &format!("{versions}/1"), None).await;
    let phone = &v["policy"]["settings"][1];
    assert_eq!(phone["type"], "android.ca_certificate@1");
    assert_eq!(phone["value"]["mdm"]["trust_anyway"], true);
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'policy.certificate_trusted_anyway'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);

    // What the policy has keeps being published, as a policy from before the check would.
    let mut draft = body(plain.clone());
    draft["base_version"] = json!(1);
    let (s, v) = admin(&l, Method::PUT, &format!("{policy}/draft"), Some(draft)).await;
    assert!(s.is_success(), "{v}");
    assert_eq!(v["problems"], json!([]), "{v}");
    assert_eq!(v["warnings"].as_array().unwrap().len(), 1, "{v}");
    let (s, v) = admin(&l, Method::POST, &versions, Some(body(plain))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["warnings"].as_array().unwrap().len(), 1, "{v}");
}
