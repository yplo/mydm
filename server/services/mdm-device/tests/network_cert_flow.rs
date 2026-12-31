// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Network certificates for company Wi-Fi (docs/contracts/v1.md §54): what may be published, who
//! gets a certificate and what it says, that it never signs a device in to MyDM, and every way it
//! ends: replaced, dropped from the policy, device retired.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, unb64, Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::DEFAULT_TENANT_ID;
use mdm_device::certs::PeerCertSha256;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const ROUTE: &str = "/device/v1/network-certificate";

async fn send(app: &Router, r: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn request(m: Method, uri: &str, bearer: Option<&str>, body: Option<Value>) -> Request<Body> {
    let mut r = Request::builder().method(m).uri(uri);
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    }
}

struct Lab {
    pool: PgPool,
    state: mdm_api::AppState,
    api: Router,
    dev: Router,
    root: Vec<u8>,
    root_key: Vec<u8>,
}

/// A phone: its device ID, its interim credential and the SHA-256 of its device certificate.
struct Phone {
    id: Uuid,
    credential: String,
    cert: String,
}

fn csr() -> String {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap()
}

impl Lab {
    async fn new(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
        let pool = mdm_db::tenant_scope::guard(opts)
            .connect_with(connect)
            .await
            .unwrap();
        let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
        let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone());
        let dev = mdm_device::router(mdm_device::AppState::new(pool.clone()).with_kek(kek));
        let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
        let l = Lab {
            pool,
            api: mdm_api::router(state.clone()),
            state,
            dev,
            root,
            root_key,
        };
        l.signing().await;
        let (s, v) = l
            .admin(
                Method::POST,
                "/api/v1/pki/roots",
                Some(json!({"certificate_pem": mdm_pki::der_to_pem(&l.root)})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        l.intermediate("device_identity").await;
        l
    }

    async fn admin(&self, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        send(&self.api, request(m, uri, Some(ADMIN), body)).await
    }

    async fn signing(&self) {
        let root = SigningKey::from_bytes(&[9; 32]);
        let (_, v) = self
            .admin(
                Method::POST,
                "/api/v1/key-manifests/trust-roots",
                Some(json!({"public_key": b64(root.verifying_key().as_bytes())})),
            )
            .await;
        let root_kid = v["kid"].as_str().unwrap().to_string();
        let mut kids = vec![];
        for role in ["policy", "command"] {
            let (_, k) = self
                .admin(Method::POST, "/api/v1/keys", Some(json!({"role": role})))
                .await;
            kids.push(k["kid"].as_str().unwrap().to_string());
        }
        let (_, draft) = self
            .admin(Method::GET, "/api/v1/key-manifests/draft", None)
            .await;
        let m: KeyManifest = serde_json::from_value(draft).unwrap();
        let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
        let (s, v) = self
            .admin(
                Method::POST,
                "/api/v1/key-manifests",
                Some(json!({"envelope": env})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        for kid in kids {
            self.admin(Method::POST, &format!("/api/v1/keys/{kid}/activate"), None)
                .await;
        }
    }

    /// The offline ceremony for one intermediate; returns its ID and certificate.
    async fn intermediate(&self, role: &str) -> (String, Vec<u8>) {
        let (s, ca) = self
            .admin(
                Method::POST,
                "/api/v1/pki/intermediates",
                Some(json!({"role": role})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{ca}");
        let body: String = ca["csr_pem"]
            .as_str()
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let csr = unb64(&body.replace('+', "-").replace('/', "_")).unwrap();
        let cert = mdm_pki::sign_intermediate(&self.root, &self.root_key, &csr, 5).unwrap();
        let id = ca["id"].as_str().unwrap().to_string();
        let (s, v) = self
            .admin(
                Method::POST,
                &format!("/api/v1/pki/intermediates/{id}/certificate"),
                Some(json!({"certificate_pem": mdm_pki::der_to_pem(&cert)})),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        (id, cert)
    }

    async fn created(&self, uri: &str, body: Value) -> String {
        let (s, v) = self.admin(Method::POST, uri, Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        v["id"].as_str().unwrap().to_string()
    }

    async fn enroll(&self, group: &str, serial: &str) -> Phone {
        let (_, t) = self
            .admin(
                Method::POST,
                "/api/v1/enrollment-tokens",
                Some(json!({"platform": "android", "device_group_id": group})),
            )
            .await;
        let (s, e) = send(
            &self.dev,
            request(
                Method::POST,
                "/device/v1/enroll",
                None,
                Some(json!({"token": t["token"], "platform": "android", "serial": serial, "csr": csr()})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{e}");
        let leaf = mdm_pki::pem_to_der(e["certificate_chain"][0].as_str().unwrap()).unwrap();
        Phone {
            id: e["device_id"].as_str().unwrap().parse().unwrap(),
            credential: e["device_credential"].as_str().unwrap().to_string(),
            cert: mdm_pki::sha256_hex(&leaf),
        }
    }

    async fn publish(&self, policy: &str, value: Value) -> (StatusCode, Value) {
        self.admin(
            Method::POST,
            &format!("/api/v1/policies/{policy}/versions"),
            Some(json!({"settings": [{"type": "android.wifi@1", "id": "office", "value": value}]})),
        )
        .await
    }

    async fn assign(&self, group: &str, assignments: Value) {
        let (s, v) = self
            .admin(
                Method::PUT,
                &format!("/api/v1/device-groups/{group}/policies"),
                Some(json!({ "assignments": assignments })),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }

    /// As the phone, with this client certificate.
    async fn with_cert(
        &self,
        cert: &str,
        m: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut r = request(m, uri, None, body);
        r.extensions_mut().insert(PeerCertSha256(cert.to_string()));
        send(&self.dev, r).await
    }

    async fn ask(&self, p: &Phone) -> (StatusCode, Value) {
        self.with_cert(&p.cert, Method::POST, ROUTE, Some(json!({"csr": csr()})))
            .await
    }

    async fn current(&self, p: &Phone) -> Value {
        let (s, v) = self.with_cert(&p.cert, Method::GET, ROUTE, None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }

    /// Why each of the phone's network certificates ended, oldest first (null: still good).
    async fn ended(&self, p: &Phone) -> Vec<Option<String>> {
        sqlx::query_scalar(
            "SELECT revocation_reason FROM issued_certs WHERE network_device_id = $1 ORDER BY created_at",
        )
        .bind(p.id)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    async fn audited(&self, action: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
            .bind(action)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

/// A company network for phones; `ca` is the RADIUS server's CA (DER).
fn office(ca: &[u8]) -> Value {
    json!({"GUID": "office", "Type": "WiFi", "mdm": {"certificate_days": 90}, "WiFi": {
    "SSID": "Office", "Security": "WPA-EAP", "EAP": {
        "Outer": "EAP-TLS",
        "ServerCAPEMs": [b64(ca).replace('-', "+").replace('_', "/")],
        "DomainSuffixMatch": "radius.example.org",
    }}})
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn phones_get_and_lose_network_certificates(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = Lab::new(opts, connect).await;
    let policy = l
        .created("/api/v1/policies", json!({"name": "Office Wi-Fi"}))
        .await;
    let group = l
        .created("/api/v1/device-groups", json!({"name": "Phones"}))
        .await;
    let (radius, _) = mdm_pki::new_root("RADIUS CA", 5).unwrap();

    // What can't be published: no CA that issues, and no trust in a named server.
    let (s, v) = l.publish(&policy, office(&radius)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v.to_string().contains("network CA"), "{v}");
    let (ca_id, ca) = l.intermediate("network").await;
    let mut bad = office(&radius);
    bad["WiFi"]["EAP"]["ServerCAPEMs"] = json!(["A".repeat(200)]);
    let (s, v) = l.publish(&policy, bad).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v.to_string().contains("not a certificate"), "{v}");
    let mut bad = office(&radius);
    bad["WiFi"]["EAP"]
        .as_object_mut()
        .unwrap()
        .remove("DomainSuffixMatch");
    let (s, v) = l.publish(&policy, bad).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v.to_string().contains("name is required"), "{v}");
    let (s, v) = l.publish(&policy, office(&radius)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // No network in the policy yet: no certificate.
    let phone = l.enroll(&group, "P-1").await;
    let (s, v) = l.ask(&phone).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("no_network")),
        "{v}"
    );
    assert_eq!(l.current(&phone).await["certificate_sha256"], Value::Null);
    l.assign(
        &group,
        json!([{"policy_id": policy, "version": 1, "priority": 10}]),
    )
    .await;

    // The credential alone isn't enough for a phone that has a device certificate.
    let body = Some(json!({"csr": csr()}));
    let r = request(Method::POST, ROUTE, Some(&phone.credential), body);
    let (s, v) = send(&l.dev, r).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("certificate_required")),
        "{v}"
    );

    let (s, first) = l.ask(&phone).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    let chain: Vec<Vec<u8>> = first["certificate_chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| mdm_pki::pem_to_der(p.as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1], ca, "issued by the network CA");
    assert!(mdm_pki::signed_by(&chain[0], &chain[1]));
    assert!(mdm_pki::inspect(&chain[0])
        .unwrap()
        .subject
        .contains(&phone.id.to_string()));
    let left = mdm_pki::not_after(&chain[0]).unwrap() - chrono::Utc::now();
    assert_eq!(left.num_days(), 89, "the setting's 90 days");
    let sha = first["sha256"].as_str().unwrap().to_string();
    assert_eq!(sha, mdm_pki::sha256_hex(&chain[0]));
    let now = l.current(&phone).await;
    assert_eq!(now["certificate_sha256"], json!(sha));
    assert_eq!(now["issuer_sha256"], first["issuer_sha256"]);

    // It never signs a device in to MyDM, also not on the way for expired device certificates.
    for path in ["/device/v1/sync", "/device/v1/recover/commands"] {
        let (s, _) = l.with_cert(&sha, Method::GET, path, None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{path}");
    }
    let (s, _) = l
        .with_cert(&sha, Method::POST, ROUTE, Some(json!({"csr": csr()})))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // RADIUS names the phone by the certificate it saw (network quarantine).
    let (s, v) = l
        .admin(
            Method::GET,
            &format!("/api/v1/nac/lookup?cert_sha256={sha}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.to_string().contains(&phone.id.to_string()), "{v}");

    // A new one takes its place; the old one works for seven more days.
    let (s, second) = l.ask(&phone).await;
    assert_eq!(s, StatusCode::OK, "{second}");
    assert_eq!(
        l.current(&phone).await["certificate_sha256"],
        second["sha256"]
    );
    let round = || mdm_api::network_certs::run_once(&l.state);
    assert_eq!(round().await.unwrap(), Default::default());
    assert_eq!(l.ended(&phone).await, [None, None]);
    sqlx::query(
        "UPDATE issued_certs SET replaced_at = now() - interval '8 days' WHERE sha256 = $1",
    )
    .bind(&sha)
    .execute(&l.pool)
    .await
    .unwrap();
    assert_eq!(round().await.unwrap().replaced, 1);
    assert_eq!(
        l.ended(&phone).await,
        [Some("superseded".to_string()), None]
    );
    // Its serial number is on the list RADIUS reads.
    let serial: String =
        sqlx::query_scalar("SELECT serial_hex FROM issued_certs WHERE sha256 = $1")
            .bind(&sha)
            .fetch_one(&l.pool)
            .await
            .unwrap();
    let r = request(Method::GET, &format!("/pki/crl/{ca_id}"), None, None);
    let resp = l.dev.clone().oneshot(r).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let crl = resp.into_body().collect().await.unwrap().to_bytes();
    let serial = hex::decode(serial).unwrap();
    assert!(crl.windows(serial.len()).any(|w| w == serial));

    // Another phone gets its own; the policy without the network takes both away.
    let other = l.enroll(&group, "P-2").await;
    assert_eq!(l.ask(&other).await.0, StatusCode::OK);
    l.assign(&group, json!([])).await;
    assert_eq!(round().await.unwrap().dropped, 2);
    let dropped = Some("cessation_of_operation".to_string());
    assert_eq!(l.ended(&other).await, [dropped]);
    assert_eq!(l.current(&phone).await["certificate_sha256"], Value::Null);
    assert_eq!(l.ask(&phone).await.0, StatusCode::FORBIDDEN);

    // Back again, and retired: revoked at once, and nothing more is issued.
    l.assign(
        &group,
        json!([{"policy_id": policy, "version": 1, "priority": 10}]),
    )
    .await;
    assert_eq!(l.ask(&phone).await.0, StatusCode::OK);
    let mut tx = l.pool.begin().await.unwrap();
    mdm_device::retire(&mut tx, DEFAULT_TENANT_ID, phone.id, "test", json!({}))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(l.ended(&phone).await.iter().all(Option::is_some));
    assert_ne!(l.ask(&phone).await.0, StatusCode::OK);

    // A phone that asks again and again is stopped.
    for _ in 0..9 {
        assert_eq!(l.ask(&other).await.0, StatusCode::OK);
    }
    assert_eq!(l.ask(&other).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        l.audited("device.network_certificate.issue").await,
        2 + 1 + 1 + 9
    );
    assert_eq!(l.audited("device.network_certificate.revoke").await, 2);
    // Health counts each phone's newest certificate, apart from the device certificates.
    let health = mdm_db::pki::issued_health(&l.pool, DEFAULT_TENANT_ID, 30)
        .await
        .unwrap();
    let of = |k: &str| health.iter().find(|h| h.kind == k).map(|h| h.valid);
    assert_eq!((of("device"), of("network")), (Some(1), Some(1)));
}

/// The network CA is replaced, then the old one leaks: phones move to the new one, and only a
/// phone that hadn't moved has to ask again.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_network_ca_is_replaced(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = Lab::new(opts, connect).await;
    let (old, old_ca) = l.intermediate("network").await;
    let (radius, _) = mdm_pki::new_root("RADIUS CA", 5).unwrap();
    let policy = l
        .created("/api/v1/policies", json!({"name": "Office Wi-Fi"}))
        .await;
    let group = l
        .created("/api/v1/device-groups", json!({"name": "Phones"}))
        .await;
    let (s, v) = l.publish(&policy, office(&radius)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    l.assign(
        &group,
        json!([{"policy_id": policy, "version": 1, "priority": 10}]),
    )
    .await;
    let issuer =
        |v: &Value| mdm_pki::pem_to_der(v["certificate_chain"][1].as_str().unwrap()).unwrap();
    let (early, late) = (l.enroll(&group, "P-1").await, l.enroll(&group, "P-2").await);
    for p in [&early, &late] {
        let (s, v) = l.ask(p).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(issuer(&v), old_ca);
    }

    let (_, new_ca) = l.intermediate("network").await;
    let (s, moved) = l.ask(&early).await;
    assert_eq!(s, StatusCode::OK, "{moved}");
    assert_eq!(issuer(&moved), new_ca);
    // Replaced, not leaked: nobody loses the network.
    assert_eq!(l.ended(&early).await, [None, None]);
    assert_eq!(l.ended(&late).await, [None]);

    // Both phones hold a certificate of it, and the admin has to confirm that number.
    let uri = format!("/api/v1/pki/intermediates/{old}/withdraw");
    let ask = json!({"compromised": true});
    let (s, v) = l.admin(Method::POST, &uri, Some(ask)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let confirmed = json!({"compromised": true, "confirm_devices": 2});
    let (s, v) = l.admin(Method::POST, &uri, Some(confirmed)).await;
    assert_eq!((s, v["status"].as_str()), (StatusCode::OK, Some("revoked")));
    let leaked = Some("ca_compromised".to_string());
    assert_eq!(l.ended(&early).await, [leaked.clone(), None]);
    assert_eq!(l.ended(&late).await, [leaked]);
    let held = l.current(&early).await;
    assert_eq!(held["certificate_sha256"], moved["sha256"]);
    // The server tells the other phone that it holds none any more, and it gets a new one.
    let held = l.current(&late).await;
    assert_eq!(held["certificate_sha256"], Value::Null);
    let (s, v) = l.ask(&late).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(issuer(&v), new_ca);
}
