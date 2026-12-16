// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Code signing end to end (docs/design/code-signing.md): the code-signing CA signed offline by
//! the root, an unsigned EXE uploaded to the app catalog comes back signed and time-stamped by
//! MyDM's own authority, the signed copy chains to the root, uploading it again gives the same
//! copy, signed files are left alone, the public time-stamping address, renewal and revocation,
//! and the trust Windows devices get.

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

async fn send(app: &Router, r: Request<Body>) -> (StatusCode, Vec<u8>, Option<String>) {
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let b = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (s, b, ct)
}

async fn call(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    let r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    let (s, b, _) = send(app, r).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn upload(app: &Router, bytes: Vec<u8>, name: &str) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/apps/desktop")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("x-filename", name)
        .body(Body::from(bytes))
        .unwrap();
    let (s, b, _) = send(app, r).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn tsa(device: &Router, req: Vec<u8>) -> (StatusCode, Vec<u8>, Option<String>) {
    let r = Request::builder()
        .method(Method::POST)
        .uri("/pki/tsa")
        .header(header::CONTENT_TYPE, "application/timestamp-query")
        .body(Body::from(req))
        .unwrap();
    send(device, r).await
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn unsigned_uploads_are_signed_and_time_stamped(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek_spec = mdm_signer::Kek::generate_spec("kek-1");
    let kek = mdm_signer::Kek::parse(&kek_spec).unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-codesign-flow-{}", uuid::Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone())
        .with_content(store.clone());
    let admin = mdm_api::router(state.clone());
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()).with_kek(kek));
    let exe = mdm_codesign::testing::tiny_exe(b"installer payload");

    // Before the code-signing CA exists, uploads are used as they came, with the reason.
    let (s, v) = upload(&admin, exe.clone(), "tool.exe").await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["signature"]["status"], "not_signed", "{v}");
    assert!(v["signature"]["reason"]
        .as_str()
        .unwrap()
        .contains("code-signing CA"));
    let unsigned_sha = v["blob"]["sha256"].as_str().unwrap().to_string();

    // The root (offline) and the code-signing CA it signs.
    let (s, _) = call(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"branding.organization": "Example Corp"}})),
    )
    .await;
    assert!(s.is_success());
    let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/pki/roots",
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&root)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, ca) = call(
        &admin,
        Method::POST,
        "/api/v1/pki/intermediates",
        Some(json!({"role": "code_signing"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ca}");
    let csr = mdm_pki::pem_to_der(ca["csr_pem"].as_str().unwrap()).unwrap();
    let ca_der = mdm_pki::sign_intermediate(&root, &root_key, &csr, 5).unwrap();
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!(
            "/api/v1/pki/intermediates/{}/certificate",
            ca["id"].as_str().unwrap()
        ),
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&ca_der)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // No device trust until a code-signing certificate exists.
    let values = mdm_db::settings::load(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert!(mdm_api::codesign::device_trust(&state, &values)
        .await
        .unwrap()
        .is_none());

    // Now the upload is signed, time-stamped by MyDM, and the setting uses the signed copy.
    let (s, v) = upload(&admin, exe.clone(), "tool.exe").await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let sig = &v["signature"];
    assert_eq!(sig["status"], "signed", "{v}");
    assert_eq!(sig["source_sha256"], unsigned_sha.as_str());
    assert_eq!(sig["timestamp"], "local");
    assert!(
        sig["signer"].as_str().unwrap().contains("Example Corp"),
        "{sig}"
    );
    let signed_sha = sig["sha256"].as_str().unwrap().to_string();
    assert_ne!(signed_sha, unsigned_sha);
    assert_eq!(v["blob"]["sha256"], signed_sha.as_str());
    assert_eq!(v["setting"]["mdm"]["sha256"], signed_sha.as_str());
    let signed_path = store.path(&signed_sha).unwrap();
    let found = mdm_codesign::check(&signed_path).unwrap();
    assert_eq!(found.signer, "Example Corp");
    let ts = found.timestamp.expect("time-stamped");
    assert_eq!(ts.tsa, "Example Corp Time Stamping");
    // The signer chains to the root through the code-signing CA.
    assert!(mdm_pki::signed_by(&found.signer_cert, &ca_der));
    // The upload as it came is still there.
    assert!(store.exists(&unsigned_sha).await);

    // The same upload again: the same signed copy, no second signature.
    let (_, again) = upload(&admin, exe.clone(), "tool.exe").await;
    assert_eq!(again["signature"]["sha256"], signed_sha.as_str());
    // A signed file is left as it is.
    let (_, as_is) = upload(
        &admin,
        std::fs::read(&signed_path).unwrap(),
        "tool-signed.exe",
    )
    .await;
    assert_eq!(as_is["signature"]["status"], "already_signed");
    assert_eq!(as_is["blob"]["sha256"], signed_sha.as_str());
    // Not an EXE or MSI: nothing to sign.
    let (_, deb) = upload(
        &admin,
        mdm_pkginfo::build::deb("htop", "3.3.0", "amd64"),
        "htop.deb",
    )
    .await;
    assert_eq!(deb["signature"]["status"], "not_applicable");

    // Windows devices get the root, the CA and the publisher.
    let trust = mdm_api::codesign::device_trust(&state, &values)
        .await
        .unwrap()
        .expect("trust once a certificate exists");
    let stores: Vec<&str> = trust["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["store"].as_str().unwrap())
        .collect();
    assert_eq!(stores, ["root", "intermediate", "trusted_publisher"]);
    let schema: Value = serde_json::from_str(include_str!(
        "../../../../schema/settings/windows.code_signing_trust@1.schema.json"
    ))
    .unwrap();
    assert!(jsonschema::is_valid(&schema, &trust), "{trust}");

    // An upload from before, signed afterwards on request.
    let other = mdm_codesign::testing::tiny_exe(b"another installer");
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/content")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .body(Body::from(other))
        .unwrap();
    let (s, b, _) = send(&admin, r).await;
    assert_eq!(s, StatusCode::CREATED);
    let other_sha = serde_json::from_slice::<Value>(&b).unwrap()["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!("/api/v1/content/{other_sha}/sign"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "signed");

    // The public time-stamping address is off until switched on.
    let digest = [9u8; 32];
    let (req, nonce) = mdm_codesign::tsa::request(&digest);
    let (s, _, _) = tsa(&device, req.clone()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"codesign.tsa_public": true}})),
    )
    .await;
    assert!(s.is_success());
    // (A new device service: each process caches the settings for a while.)
    let device = mdm_device::router(
        mdm_device::AppState::new(pool.clone())
            .with_kek(mdm_signer::Kek::parse(&kek_spec).unwrap()),
    );
    let (s, body, ct) = tsa(&device, req).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ct.as_deref(), Some("application/timestamp-reply"));
    let (_, info) = mdm_codesign::tsa::read_response(&body, &digest, &nonce).unwrap();
    assert_eq!(info.tsa, "Example Corp Time Stamping");
    // A request that isn't one gets an RFC 3161 refusal, not an error page.
    let (s, body, _) = tsa(&device, vec![0x30, 0x03, 0x02, 0x01, 0x05]).await;
    assert_eq!(s, StatusCode::OK);
    assert!(mdm_codesign::tsa::read_response(&body, &digest, &nonce).is_err());

    // Renewal: a new certificate; revoking puts the old one on the CA's CRL.
    let (_, status) = call(&admin, Method::GET, "/api/v1/code-signing", None).await;
    assert_eq!(status["ca_ready"], true);
    assert_eq!(status["signed_uploads"], 2);
    let old = status["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["purpose"] == "code_signing" && c["status"] == "active")
        .unwrap()
        .clone();
    let (s, new) = call(
        &admin,
        Method::POST,
        "/api/v1/code-signing/renew",
        Some(json!({"purpose": "code_signing", "revoke": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{new}");
    assert_ne!(new["sha256"], old["sha256"]);
    let r = Request::builder()
        .uri(format!("/pki/crl/{}", ca["id"].as_str().unwrap()))
        .body(Body::empty())
        .unwrap();
    let (s, crl, _) = send(&device, r).await;
    assert_eq!(s, StatusCode::OK);
    let (_, crl) = x509_parser::parse_x509_crl(&crl).unwrap();
    let old_der = mdm_pki::pem_to_der(old["cert_pem"].as_str().unwrap()).unwrap();
    let (_, old_cert) = x509_parser::parse_x509_certificate(&old_der).unwrap();
    assert!(crl
        .iter_revoked_certificates()
        .any(|r| r.raw_serial() == old_cert.raw_serial()));
    // The revoked publisher is no longer sent to devices; the new one is.
    let trust = mdm_api::codesign::device_trust(&state, &values)
        .await
        .unwrap()
        .unwrap();
    let publishers = trust["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["store"] == "trusted_publisher")
        .count();
    assert_eq!(publishers, 1);
    let _ = std::fs::remove_dir_all(&dir);
}
