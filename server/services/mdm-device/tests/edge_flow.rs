// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Branch-site edges, server side (docs/design/network-edge-and-staging-sites.md, phase 1): a
//! site serves a group; an edge joins once with its token, lists what the site's devices need,
//! downloads it, reports, rolls its credential, and is shut out when revoked. Needs
//! `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn send(app: &Router, r: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = app.clone().oneshot(r).await.unwrap();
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

fn req(method: Method, uri: &str, bearer: Option<&str>, body: Option<Value>) -> Request<Body> {
    let mut r = Request::builder().method(method).uri(uri);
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

fn v(b: &[u8]) -> Value {
    serde_json::from_slice(b).unwrap_or(Value::Null)
}

async fn signing(admin: &Router) {
    let root = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (_, r) = send(
        admin,
        req(
            Method::POST,
            "/api/v1/key-manifests/trust-roots",
            Some(ADMIN),
            Some(json!({"public_key": pk})),
        ),
    )
    .await;
    let root_kid = v(&r)["kid"].as_str().unwrap().to_string();
    let (_, k) = send(
        admin,
        req(
            Method::POST,
            "/api/v1/keys",
            Some(ADMIN),
            Some(json!({"role": "policy"})),
        ),
    )
    .await;
    let (_, d) = send(
        admin,
        req(
            Method::GET,
            "/api/v1/key-manifests/draft",
            Some(ADMIN),
            None,
        ),
    )
    .await;
    let m: mdm_core::envelope::KeyManifest = serde_json::from_slice(&d).unwrap();
    let env = mdm_core::envelope::Envelope::sign(
        mdm_core::keys::PayloadType::KeyManifest,
        &root_kid,
        &root,
        &m,
    )
    .unwrap();
    send(
        admin,
        req(
            Method::POST,
            "/api/v1/key-manifests",
            Some(ADMIN),
            Some(json!({"envelope": env})),
        ),
    )
    .await;
    let kid = v(&k)["kid"].as_str().unwrap().to_string();
    let (s, _) = send(
        admin,
        req(
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            Some(ADMIN),
            None,
        ),
    )
    .await;
    assert!(s.is_success());
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_edge_joins_caches_what_its_site_needs_and_is_revoked(pool: PgPool) {
    let dir = std::env::temp_dir().join(format!("mdm-edge-test-{}", uuid::Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(store.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(store.clone()),
    );
    signing(&admin).await;

    // A group with a published, assigned policy that names a picture in the content store.
    let (_, g) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/device-groups",
            Some(ADMIN),
            Some(json!({"name": "Branch A"})),
        ),
    )
    .await;
    let gid = v(&g)["id"].as_str().unwrap().to_string();
    let png = [b"\x89PNG\r\n\x1a\n".as_slice(), b"branch wallpaper"].concat();
    let (s, b) = send(
        &admin,
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/content/images")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("x-filename", "wall.png")
            .body(Body::from(png.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let sha = v(&b)["sha256"].as_str().unwrap().to_string();
    let (_, p) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/policies",
            Some(ADMIN),
            Some(json!({"name": "Branding"})),
        ),
    )
    .await;
    let pid = v(&p)["id"].as_str().unwrap().to_string();
    let (s, b) = send(
        &admin,
        req(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(ADMIN),
            Some(
                json!({"settings": [{"type": "desktop.branding@1", "id": "default", "value": {
                "wallpaper": {"image": {"sha256": sha, "name": "wall.png"}, "style": "fill"}}}]}),
            ),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let (s, b) = send(
        &admin,
        req(
            Method::PUT,
            &format!("/api/v1/device-groups/{gid}/policies"),
            Some(ADMIN),
            Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));

    // Sites need site.manage: a policy author can't make one.
    let (_, t) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/api-tokens",
            Some(ADMIN),
            Some(json!({"name": "author", "role": "policy_author"})),
        ),
    )
    .await;
    let author = v(&t)["token"].as_str().unwrap().to_string();
    let (s, _) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/sites",
            Some(&author),
            Some(json!({"name": "x"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // The site and its edge; the join token is shown once.
    let (s, b) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/sites",
            Some(ADMIN),
            Some(json!({"name": "Branch A", "group_ids": [gid]})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let site = v(&b);
    assert_eq!(site["group_ids"][0], gid.as_str());
    let site_id = site["id"].as_str().unwrap().to_string();
    let (s, _) = send(
        &admin,
        req(
            Method::POST,
            &format!("/api/v1/sites/{site_id}/edges"),
            Some(ADMIN),
            Some(json!({"name": "edge1", "url": "ftp://x"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "only http or https");
    let (s, b) = send(
        &admin,
        req(
            Method::POST,
            &format!("/api/v1/sites/{site_id}/edges"),
            Some(ADMIN),
            Some(json!({"name": "edge1", "url": "http://edge1.branch.lan:8081/"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let created = v(&b);
    let edge_id = created["edge"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["edge"]["status"], "pending");
    assert_eq!(created["edge"]["url"], "http://edge1.branch.lan:8081");
    let join_token = created["join_token"].as_str().unwrap().to_string();
    assert!(join_token.starts_with("mdmedj"));
    let (_, b) = send(&admin, req(Method::GET, "/api/v1/sites", Some(ADMIN), None)).await;
    assert!(
        !String::from_utf8_lossy(&b).contains(&join_token),
        "the token is never listed"
    );
    // Devices of the site's group learn the edge from the managed policy "Edges: Branch A".
    let (_, b) = send(
        &admin,
        req(
            Method::GET,
            &format!("/api/v1/device-groups/{gid}/policies"),
            Some(ADMIN),
            None,
        ),
    )
    .await;
    let assigned = v(&b);
    let site_policy: uuid::Uuid = sqlx::query_scalar("SELECT policy_id FROM sites")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (_, pb) = send(
        &admin,
        req(
            Method::GET,
            &format!("/api/v1/policies/{site_policy}"),
            Some(ADMIN),
            None,
        ),
    )
    .await;
    assert_eq!(v(&pb)["name"], "Edges: Branch A");
    let edges_policy = assigned["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["policy_id"] == site_policy.to_string().as_str())
        .unwrap_or_else(|| panic!("{assigned}"))
        .clone();
    assert_eq!(edges_policy["priority"], 0);
    let sources: Value = sqlx::query_scalar("SELECT published_sources FROM sites")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        sources,
        json!({"sources": [{"url": "http://edge1.branch.lan:8081"}]})
    );

    // Without a credential: the quiet 404; a wrong one: 401; a wrong join token: 401.
    let (s, b) = send(&device, req(Method::GET, "/edge/v1/wanted", None, None)).await;
    assert_eq!((s, b.len()), (StatusCode::NOT_FOUND, 0));
    let (s, _) = send(
        &device,
        req(Method::GET, "/edge/v1/wanted", Some("mdmedg_nope"), None),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = send(
        &device,
        req(
            Method::POST,
            "/edge/v1/join",
            None,
            Some(json!({"token": "mdmedj_nope"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Joining uses the token up.
    let (s, b) = send(
        &device,
        req(
            Method::POST,
            "/edge/v1/join",
            None,
            Some(json!({"token": join_token, "version": "26.12.5"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let cred = v(&b)["credential"].as_str().unwrap().to_string();
    assert_eq!(v(&b)["site_id"], site_id.as_str());
    let (s, _) = send(
        &device,
        req(
            Method::POST,
            "/edge/v1/join",
            None,
            Some(json!({"token": join_token})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "single use");

    // What the site needs: the picture its group's policy names.
    let (s, b) = send(
        &device,
        req(Method::GET, "/edge/v1/wanted", Some(&cred), None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let w = v(&b);
    assert!(
        w["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["sha256"] == sha.as_str() && i["size"] == png.len()),
        "{w}"
    );
    // The edge downloads it; unknown hashes aren't served.
    let (s, body) = send(
        &device,
        req(
            Method::GET,
            &format!("/edge/v1/content/{sha}"),
            Some(&cred),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, png);
    let (s, _) = send(
        &device,
        req(
            Method::GET,
            &format!("/edge/v1/content/{}", "0".repeat(64)),
            Some(&cred),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // An edge credential is not a device credential.
    let (s, _) = send(
        &device,
        req(
            Method::GET,
            &format!("/device/v1/content/{sha}"),
            Some(&cred),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // It reports; the console shows it.
    let (s, _) = send(
        &device,
        req(
            Method::POST,
            "/edge/v1/status",
            Some(&cred),
            Some(json!({"cache_bytes": 24, "items": 1})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, b) = send(&admin, req(Method::GET, "/api/v1/sites", Some(ADMIN), None)).await;
    let e = &v(&b)["items"][0]["edges"][0];
    assert_eq!(e["status"], "active");
    assert_eq!(e["report"]["items"], 1);
    assert!(e["last_seen_at"].is_string());

    // Rotation: both work until the new one is used, then only the new one.
    let (s, b) = send(
        &device,
        req(
            Method::POST,
            "/edge/v1/credential/rotate",
            Some(&cred),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let next = v(&b)["credential"].as_str().unwrap().to_string();
    let (s, _) = send(
        &device,
        req(Method::GET, "/edge/v1/wanted", Some(&cred), None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "the old credential still works");
    let (s, _) = send(
        &device,
        req(Method::GET, "/edge/v1/wanted", Some(&next), None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = send(
        &device,
        req(Method::GET, "/edge/v1/wanted", Some(&cred), None),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "the old one ends once the new one is used"
    );

    // Revoked: shut out at once.
    let (s, _) = send(
        &admin,
        req(
            Method::DELETE,
            &format!("/api/v1/edges/{edge_id}"),
            Some(ADMIN),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = send(
        &device,
        req(Method::GET, "/edge/v1/wanted", Some(&next), None),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // The site's policy no longer lists it (a new signed version), still assigned.
    let sources: Value = sqlx::query_scalar("SELECT published_sources FROM sites")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sources, json!({"sources": []}));
    let (_, b) = send(
        &admin,
        req(
            Method::GET,
            &format!("/api/v1/device-groups/{gid}/policies"),
            Some(ADMIN),
            None,
        ),
    )
    .await;
    let after = v(&b)["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["policy_id"] == site_policy.to_string().as_str())
        .unwrap()
        .clone();
    assert!(
        after["version"].as_i64() > edges_policy["version"].as_i64(),
        "{after}"
    );
    // The group leaves the site: the policy comes off it, the branding policy stays.
    let (s, _) = send(
        &admin,
        req(
            Method::PATCH,
            &format!("/api/v1/sites/{site_id}"),
            Some(ADMIN),
            Some(json!({"group_ids": []})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, b) = send(
        &admin,
        req(
            Method::GET,
            &format!("/api/v1/device-groups/{gid}/policies"),
            Some(ADMIN),
            None,
        ),
    )
    .await;
    let ids: Vec<String> = v(&b)["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["policy_id"].as_str().unwrap_or_default().to_string())
        .collect();
    assert!(
        ids.contains(&pid) && !ids.contains(&site_policy.to_string()),
        "{ids:?}"
    );

    // Every step is in the audit log.
    let actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    for a in [
        "site.create",
        "edge.create",
        "edge.join",
        "edge.credential_rotate",
        "edge.revoke",
    ] {
        assert!(actions.iter().any(|x| x == a), "{a} in {actions:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `edge` intermediate, made like the other intermediates: CSR from the server, signed with
/// the offline root (here in the test), certificate back.
async fn edge_ca(admin: &Router) {
    let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
    let (s, _) = send(
        admin,
        req(
            Method::POST,
            "/api/v1/pki/roots",
            Some(ADMIN),
            Some(json!({"certificate_pem": mdm_pki::der_to_pem(&root)})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, b) = send(
        admin,
        req(
            Method::POST,
            "/api/v1/pki/intermediates",
            Some(ADMIN),
            Some(json!({"role": "edge"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let ca = v(&b);
    let body: String = ca["csr_pem"]
        .as_str()
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let csr = mdm_core::envelope::unb64(&body.replace('+', "-").replace('/', "_")).unwrap();
    let signed = mdm_pki::sign_intermediate(&root, &root_key, &csr, 5).unwrap();
    let id = ca["id"].as_str().unwrap();
    let (s, b) = send(
        admin,
        req(
            Method::POST,
            &format!("/api/v1/pki/intermediates/{id}/certificate"),
            Some(ADMIN),
            Some(json!({"certificate_pem": mdm_pki::der_to_pem(&signed)})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
}

fn csr() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    rcgen::CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap()
}

fn with_cert(uri: &str, leaf_pem: &str, body: Option<Value>) -> Request<Body> {
    let mut r = req(
        if body.is_some() {
            Method::POST
        } else {
            Method::GET
        },
        uri,
        None,
        body,
    );
    let der = mdm_pki::pem_to_der(leaf_pem).unwrap();
    r.extensions_mut()
        .insert(mdm_device::certs::PeerCertSha256(mdm_pki::sha256_hex(&der)));
    r
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn edges_sign_in_with_their_certificate(pool: PgPool) {
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    let site = |name: &str| json!({ "name": name });
    let (_, b) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/sites",
            Some(ADMIN),
            Some(site("Branch B")),
        ),
    )
    .await;
    let site_id = v(&b)["id"].as_str().unwrap().to_string();
    let add = |n: &str| {
        req(
            Method::POST,
            &format!("/api/v1/sites/{site_id}/edges"),
            Some(ADMIN),
            Some(json!({"name": n, "url": "https://edge.branch.lan:8443"})),
        )
    };

    // No edge CA yet: joining with a CSR still works, with the bearer credential only.
    let (_, b) = send(&admin, add("early")).await;
    let token = v(&b)["join_token"].as_str().unwrap().to_string();
    let (s, b) = send(
        &device,
        req(
            Method::POST,
            "/edge/v1/join",
            None,
            Some(json!({"token": token, "csr": csr()})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert!(v(&b)["certificate"].is_null());

    // With the edge CA: a certificate at join, and it alone signs the edge in.
    edge_ca(&admin).await;
    let (_, b) = send(&admin, add("edge2")).await;
    let edge_id = v(&b)["edge"]["id"].as_str().unwrap().to_string();
    let token = v(&b)["join_token"].as_str().unwrap().to_string();
    let (s, b) = send(
        &device,
        req(
            Method::POST,
            "/edge/v1/join",
            None,
            Some(json!({"token": token, "csr": csr()})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    let chain = v(&b)["certificate"]["certificate_chain"].clone();
    let leaf = chain[0].as_str().unwrap().to_string();
    assert_eq!(chain.as_array().unwrap().len(), 2);
    let (s, _) = send(&device, with_cert("/edge/v1/wanted", &leaf, None)).await;
    assert_eq!(s, StatusCode::OK, "the certificate is enough");
    // It is an edge's certificate, not a device's.
    let (s, _) = send(
        &device,
        with_cert(
            &format!("/device/v1/content/{}", "0".repeat(64)),
            &leaf,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Renewal with a new key, over the certificate.
    let (s, b) = send(
        &device,
        with_cert(
            "/edge/v1/certificate/renew",
            &leaf,
            Some(json!({"csr": csr()})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let renewed = v(&b)["certificate_chain"][0].as_str().unwrap().to_string();
    let (s, _) = send(&device, with_cert("/edge/v1/wanted", &renewed, None)).await;
    assert_eq!(s, StatusCode::OK);
    // An unknown certificate gets 401; revoking the edge revokes its certificates at once.
    let (s, _) = send(
        &device,
        with_cert("/edge/v1/wanted", &mdm_pki::der_to_pem(b"not a cert"), None),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = send(
        &admin,
        req(
            Method::DELETE,
            &format!("/api/v1/edges/{edge_id}"),
            Some(ADMIN),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    for c in [&leaf, &renewed] {
        let (s, _) = send(&device, with_cert("/edge/v1/wanted", c, None)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let revoked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM issued_certs WHERE edge_id IS NOT NULL AND revoked_at IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revoked, 2);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn devices_report_bad_edges_and_enough_of_them_revoke_it(pool: PgPool) {
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    let (_, b) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/sites",
            Some(ADMIN),
            Some(json!({"name": "Branch C"})),
        ),
    )
    .await;
    let site_id = v(&b)["id"].as_str().unwrap().to_string();
    let add = |name: &str, url: &str| {
        req(
            Method::POST,
            &format!("/api/v1/sites/{site_id}/edges"),
            Some(ADMIN),
            Some(json!({"name": name, "url": url})),
        )
    };
    let (_, b) = send(&admin, add("bad", "http://bad.branch.lan:8081")).await;
    let bad_id = v(&b)["edge"]["id"].as_str().unwrap().to_string();
    let (_, b) = send(&admin, add("flaky", "http://flaky.branch.lan:8081")).await;
    let flaky_id = v(&b)["edge"]["id"].as_str().unwrap().to_string();
    // Three devices.
    let (_, t) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(ADMIN),
            Some(json!({"platform": "linux", "max_uses": 5})),
        ),
    )
    .await;
    let token = v(&t)["token"].as_str().unwrap().to_string();
    let mut creds = vec![];
    for n in 0..3 {
        let (s, e) = send(
            &device,
            req(
                Method::POST,
                "/device/v1/enroll",
                None,
                Some(json!({"token": token, "platform": "linux", "hostname": format!("pc{n}")})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&e));
        creds.push(v(&e)["device_credential"].as_str().unwrap().to_string());
    }
    let report = |cred: &str, url: &str, kind: &str| {
        req(
            Method::POST,
            "/device/v1/edge-reports",
            Some(cred),
            Some(
                json!({"reports": [{"url": url, "kind": kind, "sha256": "ab".repeat(32), "detail": "x"}]}),
            ),
        )
    };
    let status = |id: &str| {
        let id = id.to_string();
        let admin = admin.clone();
        async move {
            let (_, b) = send(&admin, req(Method::GET, "/api/v1/sites", Some(ADMIN), None)).await;
            v(&b)["items"][0]["edges"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["id"] == id.as_str())
                .unwrap()
                .clone()
        }
    };

    // Unreachable reports never revoke, from any number of devices.
    for c in &creds {
        let (s, b) = send(
            &device,
            report(c, "http://flaky.branch.lan:8081", "unreachable"),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    }
    assert_eq!(status(&flaky_id).await["status"], "pending");
    assert_eq!(
        status(&flaky_id).await["reports_24h"]["unreachable"]["devices"],
        3
    );
    // Unknown addresses and kinds are ignored; nothing without a device credential.
    let (_, b) = send(
        &device,
        report(&creds[0], "http://elsewhere:8081", "hash_mismatch"),
    )
    .await;
    assert_eq!(v(&b)["recorded"], 0);
    let (s, _) = send(
        &device,
        req(
            Method::POST,
            "/device/v1/edge-reports",
            None,
            Some(json!({"reports": []})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Hash mismatches: one device, however often, doesn't revoke (default threshold 3 devices).
    for _ in 0..3 {
        send(
            &device,
            report(&creds[0], "http://bad.branch.lan:8081/", "hash_mismatch"),
        )
        .await;
    }
    send(
        &device,
        report(&creds[1], "http://bad.branch.lan:8081", "hash_mismatch"),
    )
    .await;
    assert_eq!(status(&bad_id).await["status"], "pending");
    assert_eq!(
        status(&bad_id).await["reports_24h"]["hash_mismatch"]["devices"],
        2
    );
    // The third device: revoked at once, by the system, audited.
    let (_, b) = send(
        &device,
        report(&creds[2], "http://bad.branch.lan:8081", "hash_mismatch"),
    )
    .await;
    assert_eq!(v(&b)["revoked"][0], bad_id.as_str());
    assert_eq!(status(&bad_id).await["status"], "revoked");
    let actor: String = sqlx::query_scalar(
        "SELECT actor FROM audit_log WHERE action = 'edge.revoke' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(actor, "system:edge-reports");

    // With the setting at 0 nothing is revoked automatically.
    let (s, b) = send(
        &admin,
        req(
            Method::PATCH,
            "/api/v1/settings",
            Some(ADMIN),
            Some(json!({"values": {"edge.revoke_after_mismatch_devices": 0}, "reason": "test"})),
        ),
    )
    .await;
    assert!(s.is_success(), "{}", String::from_utf8_lossy(&b));
    // A fresh device service reads the new value (settings are cached for 10 s).
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    for c in &creds {
        send(
            &device,
            report(c, "http://flaky.branch.lan:8081", "hash_mismatch"),
        )
        .await;
    }
    assert_eq!(status(&flaky_id).await["status"], "pending");
    assert_eq!(
        status(&flaky_id).await["reports_24h"]["hash_mismatch"]["devices"],
        3
    );
}
