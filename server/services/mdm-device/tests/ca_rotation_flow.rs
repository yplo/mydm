// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The intermediates that certify something other than devices and the server are replaced, and the
//! old one is then revoked as leaked (docs/design/key-inventory-and-rotation.md, "The rotation
//! drill"): branch edges, staging machines, and the code-signing CA with its publisher and
//! time-stamping certificates. What the old CA issued works until then and not a moment longer.
//! The network CA is in `network_cert_flow.rs`, the device CA in `pki_flow.rs`. Needs
//! `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use mdm_device::certs::PeerCertSha256;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

/// Who calls: nobody, somebody with a credential, or somebody with a client certificate (PEM).
enum As<'a> {
    Nobody,
    Bearer(&'a str),
    Cert(&'a str),
}

struct Lab {
    pool: PgPool,
    state: mdm_api::AppState,
    admin: Router,
    device: Router,
    root: Vec<u8>,
    root_key: Vec<u8>,
    blobs: std::path::PathBuf,
}

async fn bytes(app: &Router, r: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, b.to_vec())
}

async fn call(app: &Router, who: As<'_>, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let method = if body.is_some() {
        Method::POST
    } else {
        Method::GET
    };
    let mut r = Request::builder().method(method).uri(uri);
    if let As::Bearer(b) = who {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let mut r = r
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    if let As::Cert(pem) = who {
        let sha = mdm_pki::sha256_hex(&mdm_pki::pem_to_der(pem).unwrap());
        r.extensions_mut().insert(PeerCertSha256(sha));
    }
    let (s, b) = bytes(app, r).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn csr() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    rcgen::CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap()
}

/// The leaf of an answer's `certificate_chain`, which must come from `ca`.
fn leaf_of(v: &Value, ca: &[u8]) -> String {
    let pem = v["certificate_chain"][0].as_str().unwrap().to_string();
    assert!(mdm_pki::signed_by(&mdm_pki::pem_to_der(&pem).unwrap(), ca));
    pem
}

impl Lab {
    async fn new(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
        // Row-level security on, as in the services (mdm_db::tenant_scope).
        let pool = mdm_db::tenant_scope::guard(opts)
            .connect_with(connect)
            .await
            .unwrap();
        let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
        let blobs = std::env::temp_dir().join(format!("mdm-ca-rotation-{}", uuid::Uuid::new_v4()));
        let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(mdm_content::ContentStore::new(&blobs));
        let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
        let l = Lab {
            admin: mdm_api::router(state.clone()),
            device: mdm_device::router(
                mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
            ),
            pool,
            state,
            root,
            root_key,
            blobs,
        };
        let pem = mdm_pki::der_to_pem(&l.root);
        l.adm("/api/v1/pki/roots", json!({"certificate_pem": pem}))
            .await;
        l
    }

    /// `POST` as an admin; it must succeed.
    async fn adm(&self, uri: &str, body: Value) -> Value {
        let (s, v) = call(&self.admin, As::Bearer(ADMIN), uri, Some(body)).await;
        assert!(s.is_success(), "{uri}: {s} {v}");
        v
    }

    async fn dev(&self, who: As<'_>, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.device, who, uri, body).await
    }

    /// The offline ceremony for one intermediate, which takes the place of the one in use:
    /// its ID and certificate.
    async fn ca(&self, role: &str) -> (String, Vec<u8>) {
        let ca = self
            .adm("/api/v1/pki/intermediates", json!({"role": role}))
            .await;
        let csr = mdm_pki::pem_to_der(ca["csr_pem"].as_str().unwrap()).unwrap();
        let cert = mdm_pki::sign_intermediate(&self.root, &self.root_key, &csr, 5).unwrap();
        let id = ca["id"].as_str().unwrap().to_string();
        self.adm(
            &format!("/api/v1/pki/intermediates/{id}/certificate"),
            json!({"certificate_pem": mdm_pki::der_to_pem(&cert)}),
        )
        .await;
        (id, cert)
    }

    /// An offline trust root, and active policy and command keys: what a signed policy needs.
    async fn signing_keys(&self) {
        use mdm_core::envelope::{b64, Envelope, KeyManifest};
        let root = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let v = self
            .adm(
                "/api/v1/key-manifests/trust-roots",
                json!({"public_key": b64(root.verifying_key().as_bytes())}),
            )
            .await;
        let root_kid = v["kid"].as_str().unwrap().to_string();
        let mut kids = vec![];
        for role in ["policy", "command"] {
            let v = self.adm("/api/v1/keys", json!({"role": role})).await;
            kids.push(v["kid"].as_str().unwrap().to_string());
        }
        let (s, v) = call(
            &self.admin,
            As::Bearer(ADMIN),
            "/api/v1/key-manifests/draft",
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let m: KeyManifest = serde_json::from_value(v).unwrap();
        let kind = mdm_core::keys::PayloadType::KeyManifest;
        let env = Envelope::sign(kind, &root_kid, &root, &m).unwrap();
        self.adm("/api/v1/key-manifests", json!({"envelope": env}))
            .await;
        for kid in kids {
            self.adm(&format!("/api/v1/keys/{kid}/activate"), json!({}))
                .await;
        }
    }

    /// The key of a CA that was replaced may be in other hands.
    async fn leaked(&self, ca: &str) {
        let v = self
            .adm(
                &format!("/api/v1/pki/intermediates/{ca}/withdraw"),
                json!({"compromised": true}),
            )
            .await;
        assert_eq!(v["status"], "revoked", "{v}");
    }

    /// Whether the CA's revocation list names a certificate.
    async fn on_crl(&self, ca: &str, leaf: &[u8]) -> bool {
        let r = Request::builder()
            .uri(format!("/pki/crl/{ca}"))
            .body(Body::empty())
            .unwrap();
        let (s, crl) = bytes(&self.device, r).await;
        assert_eq!(s, StatusCode::OK);
        let (_, crl) = x509_parser::parse_x509_crl(&crl).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(leaf).unwrap();
        let named = crl
            .iter_revoked_certificates()
            .any(|r| r.raw_serial() == cert.raw_serial());
        named
    }

    /// Two members of one kind joined under the first CA (their credential and certificate).
    /// The CA is replaced, one of them renews in time, then the old CA leaks.
    async fn roll(&self, role: &str, old: &str, members: [(String, String); 2], probe: &str) {
        let renew = format!("/{role}/v1/certificate/renew");
        let [(_, early), (late_credential, late)] = members;
        let (_, ca) = self.ca(role).await;
        // Replaced, not leaked: what it issued goes on working.
        for c in [&early, &late] {
            let (s, _) = self.dev(As::Cert(c), probe, None).await;
            assert_eq!(s, StatusCode::OK, "{role}: a retired CA's certificate");
        }
        let (s, v) = self
            .dev(As::Cert(&early), &renew, Some(json!({"csr": csr()})))
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let renewed = leaf_of(&v, &ca);

        self.leaked(old).await;
        for c in [&early, &late] {
            let (s, _) = self.dev(As::Cert(c), probe, None).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{role}: the leaked CA's");
            let der = mdm_pki::pem_to_der(c).unwrap();
            assert!(self.on_crl(old, &der).await, "{role}: on the CRL");
        }
        let (s, _) = self.dev(As::Cert(&renewed), probe, None).await;
        assert_eq!(s, StatusCode::OK, "{role}: renewed in time");
        // The one that didn't renew in time still has its credential, which gets it a new one.
        let (s, v) = self
            .dev(
                As::Bearer(&late_credential),
                &renew,
                Some(json!({"csr": csr()})),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (s, _) = self.dev(As::Cert(&leaf_of(&v, &ca)), probe, None).await;
        assert_eq!(s, StatusCode::OK, "{role}: renewed afterwards");
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.blobs);
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_edge_ca_is_replaced(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = Lab::new(opts, connect).await;
    let (old, ca) = l.ca("edge").await;
    let site = l.adm("/api/v1/sites", json!({"name": "Branch"})).await;
    let edges = format!("/api/v1/sites/{}/edges", site["id"].as_str().unwrap());
    let mut members = vec![];
    for name in ["early", "late"] {
        let e = l
            .adm(
                &edges,
                json!({"name": name, "url": "https://edge.branch.lan:8443"}),
            )
            .await;
        let (s, v) = l
            .dev(
                As::Nobody,
                "/edge/v1/join",
                Some(json!({"token": e["join_token"], "csr": csr()})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        members.push((
            v["credential"].as_str().unwrap().to_string(),
            leaf_of(&v["certificate"], &ca),
        ));
    }
    let members = members.try_into().unwrap();
    l.roll("edge", &old, members, "/edge/v1/wanted").await;
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_staging_ca_is_replaced(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = Lab::new(opts, connect).await;
    let (old, ca) = l.ca("staging").await;
    let mut members = vec![];
    for (n, name) in [(1u8, "early"), (2, "late")] {
        let m = l
            .adm("/api/v1/staging-machines", json!({"name": name}))
            .await;
        let key = ed25519_dalek::SigningKey::from_bytes(&[n; 32]);
        let public = hex::encode(key.verifying_key().as_bytes());
        let (s, v) = l
            .dev(
                As::Nobody,
                "/staging/v1/join",
                Some(json!({"token": m["join_token"], "csr": csr(),
                    "bundle_key": {"kid": "k1", "public_key": public}})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        members.push((
            v["credential"].as_str().unwrap().to_string(),
            leaf_of(&v["certificate"], &ca),
        ));
    }
    let members = members.try_into().unwrap();
    l.roll("staging", &old, members, "/staging/v1/status").await;
}

/// The answer to an upload that gets signed.
async fn upload(l: &Lab, file: &[u8]) -> Value {
    let r = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/apps/desktop")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("x-filename", "tool.exe")
        .body(Body::from(file.to_vec()))
        .unwrap();
    let (s, b) = bytes(&l.admin, r).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["signature"]["status"], "signed", "{v}");
    v
}

/// The signature of an upload, and the certificate it was made with.
async fn sign(l: &Lab, file: &[u8]) -> (String, mdm_codesign::Found) {
    let v = upload(l, file).await;
    let sha = v["signature"]["sha256"].as_str().unwrap().to_string();
    let path = mdm_content::ContentStore::new(&l.blobs).path(&sha).unwrap();
    (sha, mdm_codesign::check(&path).unwrap())
}

/// The certificates Windows devices are told to trust: (store, DER in base64), in order.
async fn trusted(l: &Lab) -> Vec<(String, String)> {
    let values = mdm_db::settings::load(&l.pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    let text = |v: &Value| v.as_str().unwrap().to_string();
    mdm_api::codesign::device_trust(&l.state, &values)
        .await
        .unwrap()
        .iter()
        .flat_map(|t| t["certificates"].as_array().unwrap().clone())
        .map(|c| (text(&c["store"]), text(&c["x509"])))
        .collect()
}

/// The active certificate of a purpose (DER).
async fn active(l: &Lab, purpose: &str) -> Vec<u8> {
    let c = mdm_db::codesign::active(&l.pool, DEFAULT_TENANT_ID, purpose, "ecdsa")
        .await
        .unwrap()
        .expect("one is active");
    mdm_pki::pem_to_der(&c.cert_pem).unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_code_signing_ca_is_replaced(opts: PgPoolOptions, connect: PgConnectOptions) {
    use base64::Engine;
    let b64 = |der: &[u8]| base64::engine::general_purpose::STANDARD.encode(der);
    let l = Lab::new(opts, connect).await;
    let (old, old_ca) = l.ca("code_signing").await;
    let first = mdm_codesign::testing::tiny_exe(b"first");
    let (first_copy, found) = sign(&l, &first).await;
    assert!(mdm_pki::signed_by(&found.signer_cert, &old_ca));
    let old_publisher = found.signer_cert.clone();

    // The time-stamping certificate alone: replaced, the next file is stamped with the new one,
    // and the earlier one stays good.
    let old_tsa = active(&l, "timestamping").await;
    l.adm(
        "/api/v1/code-signing/renew",
        json!({"purpose": "timestamping"}),
    )
    .await;
    let new_tsa = active(&l, "timestamping").await;
    assert_ne!(old_tsa, new_tsa);
    let (_, found) = sign(&l, &mdm_codesign::testing::tiny_exe(b"second")).await;
    assert!(found.timestamp.is_some(), "stamped with the new one");
    assert!(!l.on_crl(&old, &old_tsa).await, "replaced, not revoked");

    // The CA: a new one signs from now on, what the old one signed is still trusted.
    let (_, new_ca) = l.ca("code_signing").await;
    let (_, found) = sign(&l, &mdm_codesign::testing::tiny_exe(b"third")).await;
    assert!(mdm_pki::signed_by(&found.signer_cert, &new_ca));
    let new_publisher = found.signer_cert.clone();
    assert!(mdm_pki::signed_by(
        &active(&l, "timestamping").await,
        &new_ca
    ));
    let trust = trusted(&l).await;
    for der in [&old_ca, &old_publisher, &new_ca, &new_publisher] {
        assert!(trust.iter().any(|(_, x)| *x == b64(der)));
    }
    assert_eq!(sign(&l, &first).await.0, first_copy, "the same copy again");
}

/// A server whose code-signing CA signed a file and was then replaced: the lab, the old CA's ID,
/// the file and its signed copy, and the new CA with the publisher it certified.
struct Replaced {
    l: Lab,
    old: String,
    old_certs: Vec<Vec<u8>>,
    file: Vec<u8>,
    copy: String,
    new_ca: Vec<u8>,
    new_publisher: Vec<u8>,
}

async fn replaced(opts: PgPoolOptions, connect: PgConnectOptions) -> Replaced {
    let l = Lab::new(opts, connect).await;
    let (old, _) = l.ca("code_signing").await;
    let file = mdm_codesign::testing::tiny_exe(b"first");
    let (copy, found) = sign(&l, &file).await;
    let old_certs = vec![found.signer_cert, active(&l, "timestamping").await];
    let (_, new_ca) = l.ca("code_signing").await;
    let (_, found) = sign(&l, &mdm_codesign::testing::tiny_exe(b"second")).await;
    Replaced {
        l,
        old,
        old_certs,
        file,
        copy,
        new_ca,
        new_publisher: found.signer_cert,
    }
}

impl Replaced {
    /// What devices are to trust once the old CA is revoked: nothing of it.
    fn only_new(&self) -> Vec<(String, String)> {
        use base64::Engine;
        let b64 = |der: &[u8]| base64::engine::general_purpose::STANDARD.encode(der);
        [
            ("root", b64(&self.l.root)),
            ("intermediate", b64(&self.new_ca)),
            ("trusted_publisher", b64(&self.new_publisher)),
        ]
        .map(|(s, x)| (s.to_string(), x))
        .to_vec()
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_revoked_code_signing_ca_leaves_the_devices(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let r = replaced(opts, connect).await;
    r.l.leaked(&r.old).await;
    assert_eq!(trusted(&r.l).await, r.only_new());
    for der in &r.old_certs {
        assert!(r.l.on_crl(&r.old, der).await);
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_file_a_revoked_ca_signed_is_signed_again(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let r = replaced(opts, connect).await;
    r.l.leaked(&r.old).await;
    let (again, found) = sign(&r.l, &r.file).await;
    assert_ne!(again, r.copy, "the old signature was handed out again");
    assert_eq!(found.signer_cert, r.new_publisher);
    assert_eq!(sign(&r.l, &r.file).await.0, again, "once is enough");
}

/// Revoked before an update that knows better: the migration ends the certificates, and the round
/// takes them off the groups, also when nothing trusted is left, and blocks the CA.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_earlier_revocation_is_completed(opts: PgPoolOptions, connect: PgConnectOptions) {
    const REPAIR: i64 = 20270103000100;
    let l = Lab::new(opts, connect).await;
    l.signing_keys().await;
    let group = l.adm("/api/v1/device-groups", json!({"name": "PCs"})).await;
    let group: uuid::Uuid = group["id"].as_str().unwrap().parse().unwrap();
    let (old, old_ca) = l.ca("code_signing").await;
    sign(&l, &mdm_codesign::testing::tiny_exe(b"first")).await;
    mdm_api::windows_update::round(&l.state).await.unwrap();
    let carries = || mdm_api::agent_settings::carries_trust(&l.state, group);
    assert!(carries().await.unwrap());

    // What the older server did: the CA alone.
    sqlx::query("UPDATE cert_authorities SET status = 'revoked' WHERE id = $1::uuid")
        .bind(&old)
        .execute(&l.pool)
        .await
        .unwrap();
    assert_eq!(trusted(&l).await.len(), 3, "still trusted");
    let repair = mdm_db::MIGRATOR
        .iter()
        .find(|m| m.version == REPAIR)
        .unwrap();
    sqlx::raw_sql(&repair.sql).execute(&l.pool).await.unwrap();
    assert!(trusted(&l).await.is_empty());
    assert_eq!(mdm_api::windows_update::round(&l.state).await.unwrap(), 1);
    // Nothing uses its files, so the round also blocks it (untrusted certificates): the group's
    // Settings policy now refuses the CA instead of trusting it.
    assert!(carries().await.unwrap());
    assert_eq!(refused(&l, group).await, [b64(&old_ca)]);
    assert_eq!(mdm_api::windows_update::round(&l.state).await.unwrap(), 0);
}

/// The certificates (DER in base64) the group's newest Settings policy tells Windows to refuse.
async fn refused(l: &Lab, group: uuid::Uuid) -> Vec<String> {
    let mut conn = l.pool.acquire().await.unwrap();
    let Some(m) = mdm_db::settings::managed_policy(&mut conn, DEFAULT_TENANT_ID, group)
        .await
        .unwrap()
    else {
        return vec![];
    };
    let env: Value = sqlx::query_scalar(
        "SELECT envelope FROM policy_versions WHERE policy_id = $1 ORDER BY version DESC LIMIT 1",
    )
    .bind(m.policy_id)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    let schema: Value = serde_json::from_str(include_str!(
        "../../../../schema/settings/windows.untrusted_certificates@1.schema.json"
    ))
    .unwrap();
    mdm_db::company_admin::settings_of(env)
        .unwrap()
        .iter()
        .filter(|s| s.setting_type == mdm_api::codesign_block::SETTING_TYPE)
        .flat_map(|s| {
            assert!(jsonschema::is_valid(&schema, &s.value), "{}", s.value);
            s.value["certificates"].as_array().unwrap().clone()
        })
        .map(|c| c["x509"].as_str().unwrap().to_string())
        .collect()
}

async fn count(l: &Lab, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
        .bind(action)
        .fetch_one(&l.pool)
        .await
        .unwrap()
}

fn b64(der: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(der)
}

/// Windows is told to refuse a revoked CA (docs/design/untrusted-certificates.md): only once it is
/// revoked, files in use are counted first, and allowing it again takes it back.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_revoked_ca_is_blocked_on_windows(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = Lab::new(opts, connect).await;
    l.signing_keys().await;
    let group = l.adm("/api/v1/device-groups", json!({"name": "PCs"})).await;
    let group: uuid::Uuid = group["id"].as_str().unwrap().parse().unwrap();
    let (old, old_ca) = l.ca("code_signing").await;
    let file = upload(&l, &mdm_codesign::testing::tiny_exe(b"first")).await;
    let policy = l.adm("/api/v1/policies", json!({"name": "Tools"})).await;
    let versions = format!(
        "/api/v1/policies/{}/versions",
        policy["id"].as_str().unwrap()
    );
    l.adm(
        &versions,
        json!({"settings": [{"type": "desktop.applications@1", "id": "tool",
            "platforms": ["windows"], "value": file["setting"]}]}),
    )
    .await;
    l.ca("code_signing").await;

    let step = |ca: &str, what: &str, body: Value| {
        let uri = format!("/api/v1/pki/intermediates/{ca}/{what}");
        let admin = l.admin.clone();
        async move { call(&admin, As::Bearer(ADMIN), &uri, Some(body)).await }
    };
    // Replaced, but not revoked: devices would refuse what is still good.
    let (s, v) = step(&old, "block", json!({"confirm_files": 9})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = step(&old, "withdraw", json!({"block": true})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // Revoking and blocking in one step counts the files, and does neither without that number.
    let leak = |n: i64| json!({"compromised": true, "block": true, "confirm_files": n});
    let (s, v) = step(&old, "withdraw", leak(0)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("1 files"),
        "{v}"
    );
    let (s, v) = step(&old, "withdraw", leak(1)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "revoked");
    assert!(v["blocked_at"].is_string(), "{v}");
    assert_eq!(refused(&l, group).await, [b64(&old_ca)]);
    let (s, _) = step(&old, "block", json!({"confirm_files": 9})).await;
    assert_eq!(s, StatusCode::CONFLICT, "blocked already");

    // Also with the trust switched off: Windows may trust the root through the roots policy.
    let r = Request::builder()
        .method(Method::PATCH)
        .uri("/api/v1/settings")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"values": {"codesign.trust_on_devices": false}}).to_string(),
        ))
        .unwrap();
    assert!(bytes(&l.admin, r).await.0.is_success());
    mdm_api::windows_update::round(&l.state).await.unwrap();
    assert!(trusted(&l).await.is_empty());
    assert_eq!(refused(&l, group).await, [b64(&old_ca)]);

    // Another online CA: nothing to sign again.
    let (edge, edge_ca) = l.ca("edge").await;
    l.ca("edge").await;
    l.leaked(&edge).await;
    assert_eq!(refused(&l, group).await.len(), 1, "revoked without a block");
    mdm_api::windows_update::round(&l.state).await.unwrap();
    assert_eq!(refused(&l, group).await.len(), 1, "that was a choice");
    let (s, v) = step(&edge, "block", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(refused(&l, group).await, [b64(&old_ca), b64(&edge_ca)]);

    // What the console shows.
    let (_, o) = call(&l.admin, As::Bearer(ADMIN), "/api/v1/pki", None).await;
    assert_eq!(o["blocks"]["can_sign"], true, "{o}");
    assert_eq!(o["blocks"]["devices"]["blocked"], 0, "{o}");

    // An admin's own policy can't hold the setting: it would replace the server's.
    let own = json!({"settings": [{"type": mdm_api::codesign_block::SETTING_TYPE, "id": "mine",
        "value": {"certificates": [{"name": "x", "x509": b64(&edge_ca)}]}}]});
    let (s, v) = call(&l.admin, As::Bearer(ADMIN), &versions, Some(own)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    // Allowed again, one after the other.
    for (ca, left) in [(&old, vec![b64(&edge_ca)]), (&edge, vec![])] {
        let (s, v) = step(ca, "unblock", json!({})).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(
            (&v["status"], &v["blocked_at"]),
            (&json!("revoked"), &Value::Null)
        );
        assert_eq!(refused(&l, group).await, left);
    }
    let (s, _) = step(&edge, "unblock", json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT);
    mdm_api::windows_update::round(&l.state).await.unwrap();
    assert!(refused(&l, group).await.is_empty(), "a choice stays");
    assert_eq!(
        (
            count(&l, "pki.ca.block").await,
            count(&l, "pki.ca.unblock").await
        ),
        (2, 2)
    );
}

/// CAs a release that couldn't block revoked: blocked by itself when nothing uses their files,
/// else once the files are signed again.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_ca_revoked_earlier_is_blocked_when_nothing_needs_it(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = Lab::new(opts, connect).await;
    l.signing_keys().await;
    let group = l.adm("/api/v1/device-groups", json!({"name": "PCs"})).await;
    let group: uuid::Uuid = group["id"].as_str().unwrap().parse().unwrap();
    let (old, old_ca) = l.ca("code_signing").await;
    let file = upload(&l, &mdm_codesign::testing::tiny_exe(b"first")).await;
    let policy = l.adm("/api/v1/policies", json!({"name": "Tools"})).await;
    l.adm(
        &format!(
            "/api/v1/policies/{}/versions",
            policy["id"].as_str().unwrap()
        ),
        json!({"settings": [{"type": "desktop.applications@1", "id": "tool",
            "platforms": ["windows"], "value": file["setting"]}]}),
    )
    .await;
    l.ca("code_signing").await;
    let (edge, edge_ca) = l.ca("edge").await;
    l.ca("edge").await;
    for ca in [&old, &edge] {
        l.leaked(ca).await;
    }
    // As the older release left them.
    sqlx::query("UPDATE cert_authorities SET block_decided_at = NULL")
        .execute(&l.pool)
        .await
        .unwrap();
    mdm_api::windows_update::round(&l.state).await.unwrap();
    assert_eq!(refused(&l, group).await, [b64(&edge_ca)]);
    // The upgrade page answers once this start is recorded, as mdm-api does when it starts.
    mdm_api::upgrade::record_start(&l.state).await.unwrap();
    let check = || async {
        let (_, v) = call(&l.admin, As::Bearer(ADMIN), "/api/v1/upgrade", None).await;
        let checks = v["checks"]
            .as_array()
            .unwrap_or_else(|| panic!("{v}"))
            .clone();
        let c = checks.iter().find(|c| c["id"] == "revoked_cas_blocked");
        c.unwrap()["state"].as_str().unwrap().to_string()
    };
    assert_eq!(check().await, "needs_attention");

    let v = l
        .adm("/api/v1/code-signing/sign-again", json!({"ca_id": old}))
        .await;
    assert_eq!((&v["signed"], &v["left"]), (&json!(1), &json!([])), "{v}");
    mdm_api::windows_update::round(&l.state).await.unwrap();
    let mut now = refused(&l, group).await;
    now.sort();
    let mut both = vec![b64(&old_ca), b64(&edge_ca)];
    both.sort();
    assert_eq!(now, both);
    assert_eq!(check().await, "ok");
}
