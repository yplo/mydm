// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! PKI end to end: offline root → intermediates signed offline → device certificate from the
//! device's CSR at enrollment → the device authenticates over TLS with that certificate, no bearer
//! → revocation stops it at once (PLAN.md, "Built-in certificate authority"; ARCHITECTURE.md §7).

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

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

/// The offline ceremony for one intermediate role.
async fn intermediate(admin: &Router, role: &str, root: &[u8], root_key: &[u8]) {
    let (s, ca) = call(
        admin,
        Method::POST,
        "/api/v1/pki/intermediates",
        Some(ADMIN),
        Some(json!({"role": role})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ca}");
    let csr_pem = ca["csr_pem"].as_str().unwrap();
    let body: String = csr_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let csr = mdm_core::envelope::unb64(&body.replace('+', "-").replace('/', "_")).unwrap();
    let signed = mdm_pki::sign_intermediate(root, root_key, &csr, 5).unwrap();
    let id = ca["id"].as_str().unwrap();
    let (s, v) = call(
        admin,
        Method::POST,
        &format!("/api/v1/pki/intermediates/{id}/certificate"),
        Some(ADMIN),
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&signed)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "active");
}

async fn https_get(
    port: u16,
    path: &str,
    client_cert: Option<(&[u8], &[u8])>,
    root: &[u8],
) -> String {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(root.to_vec()))
        .unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots);
    let cfg = match client_cert {
        Some((cert, key)) => builder
            .with_client_auth_cert(
                vec![rustls::pki_types::CertificateDer::from(cert.to_vec())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.to_vec().into()),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    let conn = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut tls = conn
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut out = String::new();
    let _ = tls.read_to_string(&mut out).await;
    out.lines().next().unwrap_or_default().to_string()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn device_certificates_and_mtls(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let dstate = mdm_device::AppState::new(pool.clone()).with_kek(kek);
    let device = mdm_device::router(dstate.clone());

    // Offline root (mdm-keytool ca-root-new); the server only learns the certificate.
    let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/pki/roots",
        Some(ADMIN),
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&root)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    // A certificate signed by some other root is refused.
    let (other, other_key) = mdm_pki::new_root("Rogue", 1).unwrap();
    let (_, ca) = call(
        &admin,
        Method::POST,
        "/api/v1/pki/intermediates",
        Some(ADMIN),
        Some(json!({"role": "network"})),
    )
    .await;
    let body: String = ca["csr_pem"]
        .as_str()
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let csr = mdm_core::envelope::unb64(&body.replace('+', "-").replace('/', "_")).unwrap();
    let rogue = mdm_pki::sign_intermediate(&other, &other_key, &csr, 1).unwrap();
    let (s, _) = call(
        &admin,
        Method::POST,
        &format!(
            "/api/v1/pki/intermediates/{}/certificate",
            ca["id"].as_str().unwrap()
        ),
        Some(ADMIN),
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&rogue)})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    intermediate(&admin, "device_identity", &root, &root_key).await;
    intermediate(&admin, "server_tls", &root, &root_key).await;

    // Enrollment with a CSR from a key that never leaves the device.
    let dev_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&dev_key)
        .unwrap()
        .pem()
        .unwrap();
    let (_, tok) = call(
        &admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"platform": "linux"})),
    )
    .await;
    let (s, e) = call(
        &device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": tok["token"], "platform": "linux", "csr": csr})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let chain: Vec<Vec<u8>> = e["certificate_chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| mdm_pki::pem_to_der(p.as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(chain.len(), 2);
    assert!(mdm_pki::signed_by(&chain[0], &chain[1]) && mdm_pki::signed_by(&chain[1], &root));
    let roots = e["root_cas"].as_array().unwrap();
    assert_eq!(
        mdm_pki::sha256_hex(&mdm_pki::pem_to_der(roots[0].as_str().unwrap()).unwrap()),
        mdm_pki::sha256_hex(&root),
        "pin matches"
    );
    let device_id: uuid::Uuid = e["device_id"].as_str().unwrap().parse().unwrap();
    assert!(mdm_pki::inspect(&chain[0])
        .unwrap()
        .subject
        .contains(&device_id.to_string()));

    // HTTPS: the server certificate chains to the root; the device logs in with its certificate.
    let (srv_chain, srv_key) = mdm_device::tls::issue_from_ca(&dstate, &["localhost".into()])
        .await
        .unwrap();
    let cfg = mdm_device::tls::server_config(srv_chain, srv_key).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(mdm_device::tls::serve(listener, cfg, device.clone()));
    let key_der = dev_key.serialize_der();
    assert!(
        https_get(port, "/device/v1/sync", Some((&chain[0], &key_der)), &root)
            .await
            .contains("200")
    );
    // Without a certificate (and no bearer) the device API doesn't answer at all: the TLS
    // listener closes the connection (protection.answer = drop; PLAN.md, "Quiet answers to
    // unrecognised traffic").
    assert_eq!(https_get(port, "/device/v1/sync", None, &root).await, "");
    // A self-made certificate for the same key is not one the CA issued.
    let fake = CertificateParams::new(vec!["x".into()])
        .unwrap()
        .self_signed(&dev_key)
        .unwrap();
    assert!(
        https_get(port, "/device/v1/sync", Some((fake.der(), &key_der)), &root)
            .await
            .contains("401")
    );

    // The same login through a reverse proxy that ends TLS and passes the certificate on.
    const PROXY_KEY: &str = "proxy-key-0123456789abcdef0123456789";
    let trusted = mdm_http::guard::TrustedProxies::parse("172.27.0.0/16").unwrap();
    let certs = mdm_http::proxy_cert::ProxyCerts::parse(PROXY_KEY, trusted.clone()).unwrap();
    // The shield trusts the same proxies, as it does when both read MDM_TRUSTED_PROXIES.
    let shield = mdm_http::guard::Shield::new(pool.clone(), DEFAULT_TENANT_ID);
    let behind = dstate.clone().with_shield(shield.with_trusted(trusted));
    let proxied = mdm_device::router(behind.clone().with_proxy_certs(certs));
    let without_key = mdm_device::router(behind);
    let escaped = |der: &[u8]| {
        mdm_pki::der_to_pem(der)
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
            .replace(' ', "%20")
            .replace('\n', "%0A")
    };
    let through = |app: Router, peer: &str, key: &str, der: &[u8], path: &str| {
        let mut req = Request::builder()
            .uri(path)
            .header(mdm_http::proxy_cert::CERT_HEADER, escaped(der))
            .header(mdm_http::proxy_cert::KEY_HEADER, key)
            .header("x-forwarded-for", "198.51.100.7")
            .body(Body::empty())
            .unwrap();
        let peer: std::net::SocketAddr = format!("{peer}:4000").parse().unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        async move { app.oneshot(req).await.unwrap().status() }
    };
    let sync = "/device/v1/sync";
    let (proxy, leaf) = ("172.27.0.5", chain[0].as_slice());
    let s = through(proxied.clone(), proxy, PROXY_KEY, leaf, sync).await;
    assert_eq!(s, StatusCode::OK);
    let s = through(proxied.clone(), proxy, PROXY_KEY, fake.der(), sync).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "not issued by this CA");
    // Without the key, or with it from somewhere else, the certificate counts for nothing:
    // the caller is one without any credential. So it is where no proxy is set up.
    let s = through(proxied.clone(), proxy, "wrong", leaf, sync).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let s = through(proxied.clone(), "203.0.113.9", PROXY_KEY, leaf, sync).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let s = through(without_key, proxy, PROXY_KEY, leaf, sync).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Expired-certificate recovery takes the passed-on certificate too.
    let recover = "/device/v1/recover/commands";
    let s = through(proxied.clone(), proxy, PROXY_KEY, leaf, recover).await;
    assert_eq!(s, StatusCode::OK);

    // The certificate the proxy shows: written once, left alone while good, replaced when broken.
    let dir = std::env::temp_dir().join(format!("mydm-proxy-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let names = ["Devices.example.org".to_string()];
    let refresh = || mdm_device::proxy_tls::refresh(&dstate, &dir, &names);
    assert_eq!(refresh().await.unwrap(), ["devices.example.org"]);
    let crt = dir.join("devices.example.org.crt");
    let key = dir.join("devices.example.org.key");
    let (c, _) = mdm_device::tls::from_files(crt.to_str().unwrap(), key.to_str().unwrap()).unwrap();
    assert_eq!(
        c.last().unwrap(),
        &root,
        "the chain ends in the pinned root"
    );
    assert!(refresh().await.unwrap().is_empty());
    std::fs::write(&crt, "half a file").unwrap();
    assert_eq!(refresh().await.unwrap().len(), 1);
    std::fs::remove_dir_all(&dir).unwrap();

    // Renewal with a new key over the certificate login.
    let new_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let new_csr = CertificateParams::default()
        .serialize_request(&new_key)
        .unwrap()
        .pem()
        .unwrap();
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/device/v1/certificate/renew")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"csr": new_csr}).to_string()))
        .unwrap();
    req.extensions_mut()
        .insert(mdm_device::certs::PeerCertSha256(mdm_pki::sha256_hex(
            &chain[0],
        )));
    let resp = device.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Revocation (retire, compromise) takes effect at once.
    let mut c = pool.acquire().await.unwrap();
    assert!(
        mdm_db::pki::revoke_device(&mut c, device_id, "test")
            .await
            .unwrap()
            >= 1
    );
    assert!(
        https_get(port, "/device/v1/sync", Some((&chain[0], &key_der)), &root)
            .await
            .contains("401")
    );
    // Every issuance is audited.
    let entries = mdm_db::audit::list(&pool, DEFAULT_TENANT_ID).await.unwrap();
    assert!(
        entries
            .iter()
            .filter(|e| e.action == "device.certificate.issue")
            .count()
            >= 2
    );
}
