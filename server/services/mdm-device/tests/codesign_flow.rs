// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Code signing end to end (docs/design/code-signing.md): the code-signing CA signed offline by
//! the root, an unsigned EXE uploaded to the app catalog comes back signed and time-stamped by
//! MyDM's own authority, the signed copy chains to the root, uploading it again gives the same
//! copy, signed files are left alone, the public time-stamping address, renewal and revocation,
//! and the trust Windows devices get; then both kinds of signature side by side, signing files
//! again, and taking the trust of one side away (docs/design/rsa-code-signing.md).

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

/// Trust root, policy and command keys and the first key manifest, as an admin sets them up.
async fn signing_keys(app: &Router) {
    let post = |uri: String, body: Value| async move {
        let (s, v) = call(app, Method::POST, &uri, Some(body)).await;
        assert!(s.is_success(), "{uri}: {v}");
        v
    };
    let root = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let v = post(
        "/api/v1/key-manifests/trust-roots".into(),
        json!({ "public_key": pk }),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let v = post("/api/v1/keys".into(), json!({ "role": role })).await;
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = call(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: mdm_core::envelope::KeyManifest = serde_json::from_value(draft).unwrap();
    let env = mdm_core::envelope::Envelope::sign(
        mdm_core::keys::PayloadType::KeyManifest,
        &root_kid,
        &root,
        &m,
    )
    .unwrap();
    post("/api/v1/key-manifests".into(), json!({ "envelope": env })).await;
    for kid in kids {
        post(format!("/api/v1/keys/{kid}/activate"), json!({})).await;
    }
}

/// Registers a root and has it sign a code-signing CA of the same key family.
async fn side(admin: &Router, key: mdm_pki::KeyType) -> ((Vec<u8>, Vec<u8>), String) {
    let (root, root_key) =
        mdm_pki::new_root_for("Test Root", mdm_pki::Org::default(), key, 15).unwrap();
    let (s, v) = call(
        admin,
        Method::POST,
        "/api/v1/pki/roots",
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&root)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = signed_ca(admin, key, &root, &root_key).await;
    ((root, root_key), id)
}

/// A new code-signing CA signed by `root`, in use from then on.
async fn signed_ca(admin: &Router, key: mdm_pki::KeyType, root: &[u8], root_key: &[u8]) -> String {
    let (s, ca) = call(
        admin,
        Method::POST,
        "/api/v1/pki/intermediates",
        Some(json!({"role": "code_signing", "key_type": key.as_str()})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ca}");
    let csr = mdm_pki::pem_to_der(ca["csr_pem"].as_str().unwrap()).unwrap();
    let der = mdm_pki::sign_intermediate(root, root_key, &csr, 5).unwrap();
    let id = ca["id"].as_str().unwrap().to_string();
    let (s, v) = call(
        admin,
        Method::POST,
        &format!("/api/v1/pki/intermediates/{id}/certificate"),
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&der)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    id
}

async fn trusted_roots(st: &mdm_api::AppState, pool: &sqlx::PgPool) -> Vec<String> {
    let values = mdm_db::settings::load(pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    let trust = mdm_api::codesign::device_trust(st, &values).await.unwrap();
    let schema: Value = serde_json::from_str(include_str!(
        "../../../../schema/settings/windows.code_signing_trust@1.schema.json"
    ))
    .unwrap();
    let Some(trust) = trust else { return vec![] };
    assert!(jsonschema::is_valid(&schema, &trust), "{trust}");
    trust["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["store"] == "root")
        .map(|c| c["x509"].as_str().unwrap().to_string())
        .collect()
}

/// The roots of the newest "MyDM roots" policy, per platform.
async fn store_roots(pool: &sqlx::PgPool, platform: &str) -> Vec<String> {
    let env: Value = sqlx::query_scalar(
        "SELECT v.envelope FROM policy_versions v JOIN root_policies r ON r.policy_id = v.policy_id
          ORDER BY v.version DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let mut out: Vec<String> = mdm_db::company_admin::settings_of(env)
        .unwrap()
        .iter()
        .filter(|s| {
            s.setting_type == "desktop.ca_certificates@1"
                && s.platforms.iter().any(|p| p.as_str() == platform)
        })
        .flat_map(|s| s.value["certificates"].as_array().unwrap().clone())
        .map(|c| c["x509"].as_str().unwrap().to_string())
        .collect();
    out.sort();
    out
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn either_side_of_code_signing_can_be_left(opts: PgPoolOptions, connect: PgConnectOptions) {
    use base64::Engine;
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-codesign-sides-{}", uuid::Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek)
        .with_content(store.clone());
    let admin = mdm_api::router(state.clone());
    let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
    let api = |m: Method, uri: &'static str, body: Value| {
        let admin = admin.clone();
        async move { call(&admin, m, uri, (!body.is_null()).then_some(body)).await }
    };
    signing_keys(&admin).await;

    let ((ec_root, ec_key), ec_ca) = side(&admin, mdm_pki::KeyType::EcdsaP384).await;
    let exe = mdm_codesign::testing::tiny_exe(b"side by side");
    let (_, first) = upload(&admin, exe.clone(), "tool.exe").await;
    assert_eq!(first["signature"]["key_family"], "ecdsa", "{first}");
    let ec_sha = first["blob"]["sha256"].as_str().unwrap().to_string();
    // A policy installs it; another one has an unpublished draft as well.
    let settings = json!([{"type": "desktop.applications@1", "id": "tool", "platforms": ["windows"],
        "value": first["setting"]}]);
    let mut ids = vec![];
    for name in ["Tools", "Tools with a draft"] {
        let body = json!({ "name": name });
        let (_, p) = call(&admin, Method::POST, "/api/v1/policies", Some(body)).await;
        let id = p["id"].as_str().unwrap().to_string();
        let (s, v) = call(
            &admin,
            Method::POST,
            &format!("/api/v1/policies/{id}/versions"),
            Some(json!({ "settings": settings })),
        )
        .await;
        assert!(s.is_success(), "{v}");
        ids.push(id);
    }
    // A draft must change something (a policy without a change isn't saved): the same file under
    // another setting id.
    let mut drafted = settings.clone();
    drafted[0]["id"] = json!("tool-next");
    let (s, v) = call(
        &admin,
        Method::PUT,
        &format!("/api/v1/policies/{}/draft", ids[1]),
        Some(json!({ "settings": drafted })),
    )
    .await;
    assert!(s.is_success(), "{v}");

    // Without the other side, nothing can be stopped and nothing signed again.
    let stop = |f: &str, n: i64| json!({"key_family": f, "confirm_files": n});
    let (s, v) = api(
        Method::POST,
        "/api/v1/code-signing/stop-trusting",
        stop("ecdsa", 9),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("RSA"));
    let (s, _) = api(
        Method::POST,
        "/api/v1/code-signing/sign-again",
        json!({"key_family": "ecdsa"}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(trusted_roots(&state, &pool).await, [b64(&ec_root)]);

    // The RSA side: new files are signed with it, time stamps included, and both are trusted.
    let ((rsa_root, _), _) = side(&admin, mdm_pki::KeyType::Rsa4096).await;
    let (_, v) = upload(
        &admin,
        mdm_codesign::testing::tiny_exe(b"the next one"),
        "next.exe",
    )
    .await;
    assert_eq!(v["signature"]["key_family"], "rsa", "{v}");
    let path = store.path(v["blob"]["sha256"].as_str().unwrap()).unwrap();
    let found = mdm_codesign::check(&path).unwrap();
    assert_eq!(
        mdm_pki::family_of(&found.signer_cert).unwrap(),
        mdm_pki::KeyFamily::Rsa
    );
    assert!(found.timestamp.is_some());
    let (_, status) = api(Method::GET, "/api/v1/code-signing", Value::Null).await;
    assert_eq!(status["signs_with"], "rsa", "{status}");
    for c in status["certificates"].as_array().unwrap() {
        let der = mdm_pki::pem_to_der(c["cert_pem"].as_str().unwrap()).unwrap();
        assert_eq!(
            c["key_family"],
            mdm_pki::family_of(&der).unwrap().as_str(),
            "{c}"
        );
    }
    assert_eq!(
        trusted_roots(&state, &pool).await,
        [b64(&ec_root), b64(&rsa_root)]
    );
    // An upload from before keeps its signature: a policy names it.
    let (_, v) = upload(&admin, exe.clone(), "tool.exe").await;
    assert_eq!(v["blob"]["sha256"], ec_sha.as_str());

    // What still carries the ECDSA signature, and that number must be confirmed.
    let (_, v) = api(
        Method::GET,
        "/api/v1/code-signing/files?key_family=ecdsa",
        Value::Null,
    )
    .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["items"][0]["policies"].as_array().unwrap().len(), 2);
    let (s, v) = api(
        Method::POST,
        "/api/v1/code-signing/stop-trusting",
        stop("ecdsa", 0),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(mdm_db::codesign::stopped(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .is_none());

    // Signed again: the policy without a draft names the new copy, the other is left alone.
    let (s, v) = api(
        Method::POST,
        "/api/v1/code-signing/sign-again",
        json!({"key_family": "ecdsa"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (&v["signed"], &v["policies"]),
        (&json!(1), &json!(1)),
        "{v}"
    );
    assert_eq!(v["left"][0]["policies"][0]["name"], "Tools with a draft");
    assert_eq!(v["left"][0]["policies"].as_array().unwrap().len(), 1);
    let named = |id: String| {
        let pool = pool.clone();
        async move {
            let env: Value = sqlx::query_scalar(
                "SELECT envelope FROM policy_versions WHERE policy_id = $1::uuid
                  ORDER BY version DESC LIMIT 1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            let s = mdm_db::company_admin::settings_of(env).unwrap();
            s[0].value["mdm"]["sha256"].as_str().unwrap().to_string()
        }
    };
    let new_sha = named(ids[0].clone()).await;
    assert_ne!(new_sha, ec_sha);
    let copy = mdm_codesign::check(&store.path(&new_sha).unwrap()).unwrap();
    assert_eq!(
        mdm_pki::family_of(&copy.signer_cert).unwrap(),
        mdm_pki::KeyFamily::Rsa
    );
    assert_eq!(named(ids[1].clone()).await, ec_sha);

    // ECDSA signatures are no longer trusted: Windows loses the root, Linux keeps it.
    mdm_api::default_policies::sync_roots(&state).await.unwrap();
    let mut both = vec![b64(&ec_root), b64(&rsa_root)];
    both.sort();
    assert_eq!(store_roots(&pool, "windows").await, both);
    let (s, v) = api(
        Method::POST,
        "/api/v1/code-signing/stop-trusting",
        stop("ecdsa", 1),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["trusted"], false);
    assert_eq!(store_roots(&pool, "windows").await, [b64(&rsa_root)]);
    assert_eq!(store_roots(&pool, "linux").await, both);
    assert_eq!(trusted_roots(&state, &pool).await, [b64(&rsa_root)]);
    // Even with the setting on ECDSA, nothing is signed with it any more.
    let (s, _) = api(
        Method::PATCH,
        "/api/v1/settings",
        json!({"values": {"codesign.key_family": "ecdsa"}}),
    )
    .await;
    assert!(s.is_success());
    let (_, status) = api(Method::GET, "/api/v1/code-signing", Value::Null).await;
    assert_eq!(status["signs_with"], "rsa");
    let (s, _) = api(
        Method::POST,
        "/api/v1/code-signing/renew",
        json!({"purpose": "code_signing", "key_family": "ecdsa"}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    // Never both sides, and the one left can't lose its CA by a withdrawal.
    let (s, v) = api(
        Method::POST,
        "/api/v1/code-signing/stop-trusting",
        stop("rsa", 99),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let rsa_ca = status["ca_id"].as_str().unwrap().to_string();
    assert_ne!(rsa_ca, ec_ca);
    let withdraw = format!("/api/v1/pki/intermediates/{rsa_ca}/withdraw");
    let (s, v) = call(&admin, Method::POST, &withdraw, Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    // An upload whose copy carries the refused signature is signed again.
    let (_, v) = upload(&admin, exe.clone(), "tool.exe").await;
    assert_eq!(v["signature"]["key_family"], "rsa", "{v}");

    // Undone; then the other way round.
    let (s, v) = api(
        Method::POST,
        "/api/v1/code-signing/trust-again",
        json!({"key_family": "ecdsa"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(store_roots(&pool, "windows").await, both);
    assert_eq!(
        trusted_roots(&state, &pool).await,
        [b64(&ec_root), b64(&rsa_root)]
    );
    let (_, status) = api(Method::GET, "/api/v1/code-signing", Value::Null).await;
    assert_eq!(status["signs_with"], "ecdsa");
    let (s, v) = api(
        Method::POST,
        "/api/v1/code-signing/sign-again",
        json!({"key_family": "rsa"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["left"], json!([]), "{v}");
    let (s, v) = api(
        Method::POST,
        "/api/v1/code-signing/stop-trusting",
        stop("rsa", 0),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(store_roots(&pool, "windows").await, [b64(&ec_root)]);
    assert_eq!(store_roots(&pool, "freebsd").await, both);
    assert_eq!(trusted_roots(&state, &pool).await, [b64(&ec_root)]);
    for what in ["codesign.stop_trusting", "codesign.sign_again"] {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
            .bind(what)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 2, "{what}");
    }
    // The key of the ECDSA CA leaks: a new CA of the same side takes over and signs its files again.
    let by_ca = json!({ "ca_id": ec_ca });
    let again = |body: Value| api(Method::POST, "/api/v1/code-signing/sign-again", body);
    let (s, v) = again(by_ca.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT, "not revoked yet: {v}");
    signed_ca(&admin, mdm_pki::KeyType::EcdsaP384, &ec_root, &ec_key).await;
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!("/api/v1/pki/intermediates/{ec_ca}/withdraw"),
        Some(json!({"compromised": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let leaked = named(ids[0].clone()).await;
    let (s, v) = again(by_ca).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["signed"], 1, "{v}");
    let fresh = named(ids[0].clone()).await;
    assert_ne!(fresh, leaked);
    let copy = mdm_codesign::check(&store.path(&fresh).unwrap()).unwrap();
    assert_eq!(
        mdm_pki::family_of(&copy.signer_cert).unwrap(),
        mdm_pki::KeyFamily::Ecdsa
    );
    let _ = std::fs::remove_dir_all(&dir);
}
