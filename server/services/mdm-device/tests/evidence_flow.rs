// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed compliance evidence reports (docs/design/compliance-configuration.md, "Signed
//! evidence reports"; contract §30): the server's zip verifies offline against the trust root
//! alone, a changed CSV or a stranger's root fails, filters narrow it, it's audited, and
//! without a command key there's no report.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, Envelope, KeyManifest, RootKey};
use mdm_core::evidence::{verify_bundle, Bundle, EvidenceError};
use mdm_core::keys::{KeyStatus, PayloadType};
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::io::Read;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Vec<u8>) {
    let mut r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    let body = match body {
        Some(b) => {
            r = r.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(r.body(body).unwrap()).await.unwrap();
    let s = resp.status();
    (
        s,
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
}

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let (s, b) = call(app, m, uri, body).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

/// Trust root, policy and command keys, manifest 1 signed by the root, keys active.
async fn signing(app: &Router, root: &SigningKey) -> String {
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
        let (s, k) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{k}");
        kids.push(k["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, root, &m).unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        let (s, v) = admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert!(s.is_success(), "{v}");
    }
    root_kid
}

/// A device with a compliance result of two rules, one citing CIS.
async fn device(pool: &PgPool, name: &str, state: &str, outcome2: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, hostname, serial) VALUES ($1, $2, 'windows', $3, 'SN-1')")
        .bind(id)
        .bind(DEFAULT_TENANT_ID)
        .bind(name)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO device_compliance (device_id, tenant_id, setting_id, profile_id, profile_version,
                state, score, counts, results_sha256, checked_at, received_at)
         VALUES ($1, $2, 'cp', 'baseline', 2, $3, 50, '{}', 'x', now(), now())",
    )
    .bind(id)
    .bind(DEFAULT_TENANT_ID)
    .bind(state)
    .execute(pool)
    .await
    .unwrap();
    for (rule, outcome, actual) in [("r1", "pass", "14"), ("r2", outcome2, "=HYPERLINK(1)")] {
        sqlx::query(
            "INSERT INTO compliance_results (tenant_id, device_id, setting_id, profile_id, profile_version,
                    rule_id, outcome, actual, checked_at)
             VALUES ($1, $2, 'cp', 'baseline', 2, $3, $4, $5, (SELECT checked_at FROM device_compliance WHERE device_id = $2))",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(id)
        .bind(rule)
        .bind(outcome)
        .bind(actual)
        .execute(pool)
        .await
        .unwrap();
    }
    id
}

fn unzip(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut a = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let mut out = BTreeMap::new();
    for i in 0..a.len() {
        let mut f = a.by_index(i).unwrap();
        let mut b = vec![];
        f.read_to_end(&mut b).unwrap();
        out.insert(f.name().to_string(), b);
    }
    out
}

fn check(
    files: &BTreeMap<String, Vec<u8>>,
    roots: &[RootKey],
) -> Result<mdm_core::evidence::Verified, EvidenceError> {
    let mut files = files.clone();
    let bundle: Bundle = serde_json::from_slice(&files.remove("evidence.json").unwrap()).unwrap();
    files.remove("README.txt");
    verify_bundle(&bundle, DEFAULT_TENANT_ID, roots, &files)
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn evidence_report_verifies_offline(pool: PgPool) {
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    let url = "/api/v1/compliance/evidence";
    // No keys yet: no report.
    let (s, b) = call(&api, Method::POST, url, Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));

    let root = SigningKey::from_bytes(&[9; 32]);
    let root_kid = signing(&api, &root).await;
    device(&pool, "pc-1", "compliant", "pass").await;
    device(&pool, "pc-2", "non_compliant", "fail").await;
    sqlx::query(
        "INSERT INTO compliance_rule_refs (tenant_id, policy_id, policy_version, profile_id, profile_version,
                release, rule_id, framework, ref_id, title)
         VALUES ($1, gen_random_uuid(), 1, 'baseline', 2, 'CIS 1', 'r2', 'cis', '1.1.1', 'Rule two')",
    )
    .bind(DEFAULT_TENANT_ID)
    .execute(&pool)
    .await
    .unwrap();

    let (s, zip) = call(&api, Method::POST, url, None).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&zip));
    let files = unzip(&zip);
    assert_eq!(
        files.keys().cloned().collect::<Vec<_>>(),
        ["README.txt", "evidence.json", "report.pdf", "results.csv"]
    );
    assert!(files["report.pdf"].starts_with(b"%PDF-1.4"));
    let csv = String::from_utf8(files["results.csv"].clone()).unwrap();
    assert_eq!(csv.lines().count(), 5, "{csv}");
    assert!(csv.contains(",'=HYPERLINK(1),"), "{csv}");
    assert!(csv.contains("cis:1.1.1"), "{csv}");

    let roots = [RootKey {
        kid: root_kid.clone(),
        alg: "ed25519".into(),
        public_key: b64(root.verifying_key().as_bytes()),
        status: KeyStatus::Active,
    }];
    let v = check(&files, &roots).expect("verifies");
    assert_eq!(v.root_kid, root_kid);
    assert_eq!(v.payload.totals["devices"], 2);
    assert_eq!(v.payload.totals["compliant"], 1);
    assert_eq!(v.payload.totals["non_compliant"], 1);
    assert_eq!(v.payload.files[0].rows, 4);
    assert_eq!(v.payload.generated_by, mdm_api::BOOTSTRAP_ACTOR);

    // A changed CSV and a stranger's root fail.
    let mut changed = files.clone();
    changed.insert(
        "results.csv".into(),
        csv.replace(",fail,", ",pass,").into_bytes(),
    );
    assert!(matches!(
        check(&changed, &roots),
        Err(EvidenceError::FileChanged { .. })
    ));
    let stranger = SigningKey::from_bytes(&[3; 32]);
    let strangers = [RootKey {
        public_key: b64(stranger.verifying_key().as_bytes()),
        ..roots[0].clone()
    }];
    assert!(check(&files, &strangers).is_err());

    // Framework filter: only the rule citing CIS.
    let (s, zip) = call(&api, Method::POST, url, Some(json!({"framework": "cis"}))).await;
    assert_eq!(s, StatusCode::OK);
    let files = unzip(&zip);
    let v = check(&files, &roots).expect("verifies");
    assert_eq!(v.payload.files[0].rows, 2);
    assert_eq!(v.payload.filters["framework"], "cis");

    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'compliance.evidence'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 2);
}
