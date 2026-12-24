// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Work export and results import for a paired remote staging machine
//! (docs/design/network-edge-and-staging-sites.md, "Remote staging: design (phase 2)", step c):
//! the work bundle carries staging's inputs and nothing about devices or server secrets, signed
//! with the command key; a results bundle signed with the machine's bundle key is taken in table
//! by table without overturning a server decision, its files land in the content store, and
//! replays, strangers' keys and rows for other tenants or deleted parents get nowhere. Needs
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
use std::collections::HashMap;
use tower::ServiceExt;
use uuid::Uuid;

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

fn req(method: Method, uri: &str, body: Option<Value>) -> Request<Body> {
    let r = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    }
}

fn upload(uri: &str, bytes: Vec<u8>) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/x-tar")
        .body(Body::from(bytes))
        .unwrap()
}

fn v(b: &[u8]) -> Value {
    serde_json::from_slice(b).unwrap_or(Value::Null)
}

/// Trust root, a published manifest and active policy and command keys; returns the command
/// key's kid and public key.
async fn signing(admin: &Router) -> (String, [u8; 32]) {
    let root = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (_, r) = send(
        admin,
        req(
            Method::POST,
            "/api/v1/key-manifests/trust-roots",
            Some(json!({"public_key": pk})),
        ),
    )
    .await;
    let root_kid = v(&r)["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (_, k) = send(
            admin,
            req(Method::POST, "/api/v1/keys", Some(json!({"role": role}))),
        )
        .await;
        kids.push(v(&k));
    }
    let (_, d) = send(admin, req(Method::GET, "/api/v1/key-manifests/draft", None)).await;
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
            Some(json!({"envelope": env})),
        ),
    )
    .await;
    for k in &kids {
        let kid = k["kid"].as_str().unwrap();
        let (s, _) = send(
            admin,
            req(Method::POST, &format!("/api/v1/keys/{kid}/activate"), None),
        )
        .await;
        assert!(s.is_success());
    }
    let cmd = &kids[1];
    let public = mdm_core::envelope::verifying_key(cmd["public_key"].as_str().unwrap())
        .unwrap()
        .to_bytes();
    (cmd["kid"].as_str().unwrap().to_string(), public)
}

fn sha(b: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(b))
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn work_goes_out_and_results_come_back_without_overturning_the_server(pool: PgPool) {
    let t = DEFAULT_TENANT_ID;
    let dir = std::env::temp_dir().join(format!("mdm-staging-bundle-{}", Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), t, &[ADMIN.to_string()])
            .with_kek(kek)
            .with_content(store.clone()),
    );
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    let (cmd_kid, cmd_public) = signing(&admin).await;

    // A paired machine with its bundle key.
    let (s, b) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/staging-machines",
            Some(json!({"name": "dmz-1"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let token = v(&b)["join_token"].as_str().unwrap().to_string();
    let k1 = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let (s, j) = send(
        &device,
        Request::builder()
            .method(Method::POST)
            .uri("/staging/v1/join")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"token": token, "bundle_key": {"kid": "k1",
                    "public_key": hex::encode(k1.verifying_key().as_bytes())}})
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let staging: Uuid = v(&j)["staging_id"].as_str().unwrap().parse().unwrap();

    // What staging works on: a feed, a tracked app with an approved and a quarantined version,
    // a pending lookup, a hardware ID, a scan request; and things that must stay home: a device,
    // a sealed server secret.
    let (feed, app, src) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    // The approved version's installer, already on the server.
    let old = "a".repeat(64);
    for q in [
        format!("INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) VALUES ('{feed}', '{t}', 'choco', 'nuget_v2', 'https://example.org/api/v2', 'admin:alice')"),
        format!("INSERT INTO apps (id, tenant_id, platform, identifier, name, created_by) VALUES ('{app}', '{t}', 'windows', 'notepadplusplus', 'notepadplusplus', 'admin:alice')"),
        format!("INSERT INTO app_sources (id, tenant_id, feed_id, package_id, app_id, created_by) VALUES ('{src}', '{t}', '{feed}', 'notepadplusplus', '{app}', 'admin:alice')"),
        format!("INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by) VALUES ('{t}', '{old}', 1, 'application/octet-stream', 'admin:alice')"),
        format!("INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, sha256, size, approved_by, approved_at) VALUES ('{t}', '{src}', '8.6.0', 'approved', '{old}', 1, 'admin:alice', now())"),
        format!("INSERT INTO app_upstream_versions (tenant_id, source_id, version, status) VALUES ('{t}', '{src}', '8.6.1', 'quarantined')"),
        format!("INSERT INTO feed_lookups (id, tenant_id, query, requested_by) VALUES ('{}', '{t}', 'gimp', 'admin:alice')", Uuid::new_v4()),
        format!("INSERT INTO driver_lookups (tenant_id, hardware_id) VALUES ('{t}', 'PCI\\VEN_8086&DEV_1234')"),
        format!("INSERT INTO server_settings (tenant_id, key, value, secret_sealed, version, updated_by) VALUES ('{t}', 'scan.virustotal_key', NULL, 'sealed-under-kek', 1, 'admin:alice')"),
        format!("INSERT INTO devices (id, tenant_id, platform, hostname) VALUES ('{}', '{t}', 'windows', 'ceo-laptop')", Uuid::new_v4()),
    ] {
        sqlx::query(&q).execute(&pool).await.unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    let lookup: (Uuid,) = sqlx::query_as("SELECT id FROM feed_lookups")
        .fetch_one(&pool)
        .await
        .unwrap();

    // Work out: signed with the command key, numbered 1, inputs only.
    let (s, tar) = send(
        &admin,
        req(
            Method::POST,
            &format!("/api/v1/staging-machines/{staging}/work"),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&tar));
    let keys = HashMap::from([(cmd_kid.clone(), cmd_public)]);
    let (tenant, sid) = (t.to_string(), staging.to_string());
    let read_dir = dir.join("read");
    let work = mdm_bundle::read(
        tar.as_slice(),
        &mdm_bundle::Expect {
            kind: mdm_bundle::Kind::Work,
            tenant: &tenant,
            staging_id: &sid,
            last_number: 0,
            keys: &keys,
        },
        &read_dir,
    )
    .unwrap();
    assert_eq!(work.kid, cmd_kid);
    let m = &work.manifest;
    assert_eq!((m.number, m.acknowledged), (1, 0));
    for table in [
        "app_feeds",
        "apps",
        "app_sources",
        "app_upstream_versions",
        "feed_lookups",
        "driver_lookups",
    ] {
        assert!(!m.tables[table].is_empty(), "{table}");
    }
    assert!(!m.tables.contains_key("devices") && !m.tables.contains_key("device_inventory"));
    let text = serde_json::to_string(&m.tables).unwrap();
    for secret in ["ceo-laptop", "sealed-under-kek", "admin:alice"] {
        assert!(!text.contains(secret), "{secret} left the server");
    }
    // A bundle key isn't a command key: the machine's own key can't pass as the server.
    let k1_keys = HashMap::from([(cmd_kid.clone(), k1.verifying_key().to_bytes())]);
    assert!(mdm_bundle::read(
        tar.as_slice(),
        &mdm_bundle::Expect {
            kind: mdm_bundle::Kind::Work,
            tenant: &tenant,
            staging_id: &sid,
            last_number: 0,
            keys: &k1_keys,
        },
        &dir.join("read2"),
    )
    .is_err());

    // Results back: what staging found and fetched, with some rows it must not get through.
    let installer = b"MZ fake notepad++ 8.6.2 installer".to_vec();
    let inst = sha(&installer);
    let files_dir = dir.join("staging-files");
    std::fs::create_dir_all(&files_dir).unwrap();
    std::fs::write(files_dir.join(&inst), &installer).unwrap();
    let other_tenant = Uuid::new_v4();
    let halted_at = chrono::Utc::now();
    let mut tables = std::collections::BTreeMap::new();
    tables.insert("content_blobs".to_string(), vec![
        json!({"sha256": inst, "size": installer.len(), "media_type": "application/octet-stream",
               "filename": "npp.8.6.2.Installer.x64.exe", "created_by": "staging", "created_at": halted_at}),
        // No bytes came with it: not registered.
        json!({"sha256": "b".repeat(64), "size": 5, "media_type": "x", "created_by": "staging"}),
    ]);
    tables.insert("app_upstream_versions".to_string(), vec![
        // Approved on the server: staging can't reject it or swap its installer, but it may say
        // the feed no longer lists it.
        json!({"tenant_id": t, "source_id": src, "version": "8.6.0", "status": "rejected",
               "sha256": "cc", "size": 2, "listed": false}),
        // Undecided: staging withdraws it.
        json!({"tenant_id": t, "source_id": src, "version": "8.6.1", "status": "withdrawn",
               "status_reason": "pulled by the feed"}),
        // New, converted; claims another tenant (written under ours anyway).
        json!({"tenant_id": other_tenant, "source_id": src, "version": "8.6.2", "status": "quarantined",
               "sha256": inst, "size": installer.len(), "published_at": halted_at}),
        // New and born approved: refused.
        json!({"tenant_id": t, "source_id": src, "version": "9.0.0", "status": "approved",
               "approved_by": "staging", "sha256": inst, "size": installer.len()}),
        // New, but its installer didn't come along: not taken, staging sends it again.
        json!({"tenant_id": t, "source_id": src, "version": "8.6.3", "status": "quarantined",
               "sha256": "dd", "size": 2}),
        // For a source the server doesn't have: dropped.
        json!({"tenant_id": t, "source_id": Uuid::new_v4(), "version": "1.0", "status": "quarantined"}),
    ]);
    tables.insert(
        "app_sources".to_string(),
        vec![json!({
        "id": src, "last_poll_at": halted_at, "last_error": null, "baseline_done": true,
        "halted_reason": "approved version 8.6.0 pulled by the feed", "halted_at": halted_at,
        // Server-owned: ignored.
        "approval": "automatic", "package_id": "evil"})],
    );
    tables.insert(
        "apps".to_string(),
        vec![json!({"id": app, "name": "Notepad++",
        "description": "A text editor", "platform": "linux"})],
    );
    tables.insert(
        "feed_indexes".to_string(),
        vec![json!({"feed_id": feed, "signed": true,
        "packages": 2, "refreshed_at": halted_at})],
    );
    tables.insert("feed_packages".to_string(), vec![
        json!({"feed_id": feed, "package_id": "notepadplusplus", "version": "8.6.2", "name": "Notepad++"}),
        json!({"feed_id": feed, "package_id": "7zip", "version": "24.08", "name": "7-Zip"}),
        json!({"feed_id": Uuid::new_v4(), "package_id": "stray", "version": "1"}),
    ]);
    // Hardware a driver package declares, read with the feed's index; another feed's is dropped.
    tables.insert(
        "driver_package_hardware".to_string(),
        vec![
            json!({"feed_id": feed, "package_id": "7zip", "version": "24.08",
            "patterns": ["pci:v000010DEd00002684sv*"], "style": "deb", "release": null}),
            json!({"feed_id": Uuid::new_v4(), "package_id": "stray", "version": "1",
            "patterns": ["pci:v*"], "style": "deb"}),
        ],
    );
    // What winget's index says about a package: another feed's is dropped too.
    tables.insert(
        "feed_package_ids".to_string(),
        vec![
            json!({"feed_id": feed, "package_id": "7zip", "kind": "product", "value": "7-zip"}),
            json!({"feed_id": Uuid::new_v4(), "package_id": "stray", "kind": "maker",
            "value": "stray"}),
        ],
    );
    tables.insert(
        "feed_lookups".to_string(),
        vec![json!({"id": lookup.0, "status": "done",
        "results": [{"package_id": "gimp"}], "finished_at": halted_at, "query": "changed"})],
    );
    tables.insert(
        "driver_lookups".to_string(),
        vec![json!({"hardware_id": "PCI\\VEN_8086&DEV_1234",
        "checked_at": halted_at, "found": 1})],
    );
    tables.insert(
        "audit_log".to_string(),
        vec![json!({"actor": "system", "action": "app_update.converted",
        "target": format!("app_source:{src}"), "detail": {"version": "8.6.2"}, "at": halted_at})],
    );
    tables.insert("future_table".to_string(), vec![json!({"x": 1})]);
    let results = |number: u64, key: &ed25519_dalek::SigningKey| {
        let m = mdm_bundle::Manifest {
            format: mdm_bundle::FORMAT,
            kind: mdm_bundle::Kind::Results,
            tenant: t.to_string(),
            staging_id: staging.to_string(),
            number,
            acknowledged: 1,
            created: chrono::Utc::now().to_rfc3339(),
            tables: tables.clone(),
            files: vec![mdm_bundle::FileRef {
                sha256: inst.clone(),
                size: installer.len() as u64,
            }],
            sender_version: Some("26.12.5".into()),
        };
        mdm_bundle::write(Vec::new(), &m, "k1", key, |s| files_dir.join(s)).unwrap()
    };

    // A stranger's key: refused, nothing taken.
    let stranger = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let uri = format!("/api/v1/staging-machines/{staging}/results");
    let (s, _) = send(&admin, upload(&uri, results(1, &stranger))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(!store.exists(&inst).await);

    let bundle = results(1, &k1);
    let (s, b) = send(&admin, upload(&uri, bundle.clone())).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let sum = &v(&b)["summary"]["import"];
    assert_eq!(sum["ignored"], json!(["future_table"]));
    assert_eq!(sum["dropped"]["app_upstream_versions"], 3, "{sum}");
    assert_eq!(sum["dropped"]["driver_package_hardware"], 1, "{sum}");
    assert_eq!(sum["dropped"]["feed_package_ids"], 1, "{sum}");
    let ids: Vec<(String, String)> = sqlx::query_as("SELECT kind, value FROM feed_package_ids")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(ids, [("product".into(), "7-zip".into())]);
    assert!(
        store.exists(&inst).await,
        "the installer is in the content store"
    );

    let versions: Vec<(String, String, Option<String>, bool, Uuid)> = sqlx::query_as(
        "SELECT version, status, sha256, listed, tenant_id FROM app_upstream_versions ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        versions,
        [
            (
                "8.6.0".into(),
                "approved".into(),
                Some(old.clone()),
                false,
                t
            ),
            ("8.6.1".into(), "withdrawn".into(), None, true, t),
            (
                "8.6.2".into(),
                "quarantined".into(),
                Some(inst.clone()),
                true,
                t
            ),
        ]
    );
    let (halted, approval, package): (Option<String>, String, String) =
        sqlx::query_as("SELECT halted_reason, approval, package_id FROM app_sources WHERE id = $1")
            .bind(src)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(halted.is_some());
    assert_eq!(
        (approval.as_str(), package.as_str()),
        ("manual", "notepadplusplus")
    );
    let (name, platform, desc): (String, String, Option<String>) =
        sqlx::query_as("SELECT name, platform, description FROM apps WHERE id = $1")
            .bind(app)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (name.as_str(), platform.as_str(), desc.as_deref()),
        ("Notepad++", "windows", Some("A text editor"))
    );
    let pkgs: Vec<(String,)> =
        sqlx::query_as("SELECT package_id FROM feed_packages ORDER BY package_id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(pkgs, [("7zip".into(),), ("notepadplusplus".into(),)]);
    let hw: Vec<(String, Vec<String>)> =
        sqlx::query_as("SELECT package_id, patterns FROM driver_package_hardware ORDER BY 1")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        hw,
        [("7zip".into(), vec!["pci:v000010DEd00002684sv*".to_string()])]
    );
    let (status, query): (String, String) =
        sqlx::query_as("SELECT status, query FROM feed_lookups WHERE id = $1")
            .bind(lookup.0)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((status.as_str(), query.as_str()), ("done", "gimp"));
    let found: (Option<i32>,) = sqlx::query_as("SELECT found FROM driver_lookups")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(found.0, Some(1));
    let blobs: Vec<(String,)> =
        sqlx::query_as("SELECT sha256 FROM content_blobs WHERE sha256 NOT LIKE 'aaaa%'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(blobs, [(inst.clone(),)]);
    let audit: (String,) =
        sqlx::query_as("SELECT actor FROM audit_log WHERE action = 'app_update.converted'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audit.0, format!("staging:{staging}"));

    // The same bundle again: a replay.
    let (s, _) = send(&admin, upload(&uri, bundle)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    // An admin clears the halt; a later bundle still carrying staging's old halt (set before the
    // work bundle it acknowledges) doesn't bring it back.
    sqlx::query("UPDATE app_sources SET halted_reason = NULL, halted_at = NULL")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE staging_bundles SET created = now() WHERE kind = 'work'")
        .execute(&pool)
        .await
        .unwrap();
    let (s, _) = send(&admin, upload(&uri, results(2, &k1))).await;
    assert_eq!(s, StatusCode::OK);
    let halted: (Option<String>,) =
        sqlx::query_as("SELECT halted_reason FROM app_sources WHERE id = $1")
            .bind(src)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(halted.0, None);

    let (s, l) = send(
        &admin,
        req(
            Method::GET,
            &format!("/api/v1/staging-machines/{staging}/bundles"),
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let kinds: Vec<(String, i64)> = v(&l)["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            (
                b["kind"].as_str().unwrap().into(),
                b["number"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            ("results".into(), 2),
            ("results".into(), 1),
            ("work".into(), 1)
        ]
    );
    let last: (i64,) = sqlx::query_as("SELECT last_results_number FROM staging_machines")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(last.0, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

fn put_part(uri: &str, bytes: Vec<u8>, sha: Option<String>) -> Request<Body> {
    let mut r = Request::builder()
        .method(Method::PUT)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/octet-stream");
    if let Some(h) = sha {
        r = r.header("Mdm-Part-Sha256", h);
    }
    r.body(Body::from(bytes)).unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_large_results_bundle_arrives_in_fixed_size_parts_and_resumes(pool: PgPool) {
    let t = DEFAULT_TENANT_ID;
    let dir = std::env::temp_dir().join(format!("mdm-staging-parts-{}", Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), t, &[ADMIN.to_string()]).with_content(store.clone()),
    );
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    // Parts of 1 MB.
    sqlx::query(
        "INSERT INTO server_settings (tenant_id, key, value, version, updated_by)
         VALUES ($1, 'staging.bundle_part_mb', '1', 1, 'test')",
    )
    .bind(t)
    .execute(&pool)
    .await
    .unwrap();
    let (_, b) = send(
        &admin,
        req(
            Method::POST,
            "/api/v1/staging-machines",
            Some(json!({"name": "dmz-2"})),
        ),
    )
    .await;
    let token = v(&b)["join_token"].as_str().unwrap().to_string();
    let k1 = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
    let (_, j) = send(
        &device,
        Request::builder()
            .method(Method::POST)
            .uri("/staging/v1/join")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"token": token, "bundle_key": {"kid": "k1",
                    "public_key": hex::encode(k1.verifying_key().as_bytes())}})
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    let staging: Uuid = v(&j)["staging_id"].as_str().unwrap().parse().unwrap();

    // A results bundle of about 2.5 MB: one driver package.
    let payload: Vec<u8> = (0..2_600_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let psha = sha(&payload);
    let files_dir = dir.join("staging-files");
    std::fs::create_dir_all(&files_dir).unwrap();
    std::fs::write(files_dir.join(&psha), &payload).unwrap();
    let mut tables = std::collections::BTreeMap::new();
    tables.insert(
        "content_blobs".to_string(),
        vec![json!({"sha256": psha, "size": payload.len(),
        "media_type": "application/vnd.ms-cab-compressed", "created_by": "staging"})],
    );
    let bundle = |n: u64| {
        let m = mdm_bundle::Manifest {
            format: mdm_bundle::FORMAT,
            kind: mdm_bundle::Kind::Results,
            tenant: t.to_string(),
            staging_id: staging.to_string(),
            number: n,
            acknowledged: 0,
            created: chrono::Utc::now().to_rfc3339(),
            tables: tables.clone(),
            files: vec![mdm_bundle::FileRef {
                sha256: psha.clone(),
                size: payload.len() as u64,
            }],
            sender_version: None,
        };
        mdm_bundle::write(Vec::new(), &m, "k1", &k1, |s| files_dir.join(s)).unwrap()
    };
    let tar = bundle(1);
    let base = format!("/api/v1/staging-machines/{staging}/results/uploads");
    let (s, u) = send(
        &admin,
        req(
            Method::POST,
            &base,
            Some(json!({"size": tar.len(), "filename": "results-1.tar"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&u));
    let u = v(&u);
    let (id, part_size, parts) = (
        u["id"].as_str().unwrap().to_string(),
        u["part_size"].as_u64().unwrap() as usize,
        u["parts"].as_u64().unwrap() as usize,
    );
    assert_eq!(part_size, 1024 * 1024);
    assert_eq!(parts, tar.len().div_ceil(part_size));
    assert!(parts >= 3);
    let part = |n: usize| tar[n * part_size..((n + 1) * part_size).min(tar.len())].to_vec();
    let puri = |n: usize| format!("{base}/{id}/parts/{n}");

    // Out of order: the last part first.
    let last = parts - 1;
    let (s, _) = send(
        &admin,
        put_part(&puri(last), part(last), Some(sha(&part(last)))),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // A damaged part, a part of the wrong size and a part past the end are refused.
    let mut bad = part(0);
    bad[7] ^= 1;
    let (s, _) = send(&admin, put_part(&puri(0), bad, Some(sha(&part(0))))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = send(&admin, put_part(&puri(0), part(0)[..1000].to_vec(), None)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = send(&admin, put_part(&puri(parts), vec![1], None)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = send(&admin, put_part(&puri(0), part(0), Some(sha(&part(0))))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Finishing with a part missing keeps the upload; the list shows what arrived.
    let (s, _) = send(
        &admin,
        req(Method::POST, &format!("{base}/{id}/complete"), None),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, l) = send(&admin, req(Method::GET, &base, None)).await;
    let l = v(&l);
    assert_eq!(l["items"].as_array().unwrap().len(), 1);
    assert_eq!(l["items"][0]["received"], json!([0, last]));

    // Resume: the missing parts, then the bundle is taken in and the upload is gone.
    for n in 1..last {
        let (s, _) = send(&admin, put_part(&puri(n), part(n), None)).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    let (s, r) = send(
        &admin,
        req(Method::POST, &format!("{base}/{id}/complete"), None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&r));
    assert_eq!(v(&r)["number"], 1);
    assert!(store.exists(&psha).await);
    let (s, _) = send(&admin, req(Method::GET, &format!("{base}/{id}"), None)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(!dir
        .join("tmp")
        .join(format!("staging-upload-{id}"))
        .exists());

    // A whole that doesn't match its declared SHA-256 is refused and discarded.
    let tar2 = bundle(2);
    let (_, u) = send(
        &admin,
        req(
            Method::POST,
            &base,
            Some(json!({"size": tar2.len(), "sha256": "0".repeat(64)})),
        ),
    )
    .await;
    let id2 = v(&u)["id"].as_str().unwrap().to_string();
    for n in 0..tar2.len().div_ceil(part_size) {
        let p = tar2[n * part_size..((n + 1) * part_size).min(tar2.len())].to_vec();
        let (s, _) = send(
            &admin,
            put_part(&format!("{base}/{id2}/parts/{n}"), p, None),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    let (s, _) = send(
        &admin,
        req(Method::POST, &format!("{base}/{id2}/complete"), None),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = send(&admin, req(Method::GET, &format!("{base}/{id2}"), None)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // A client may ask for its own part size: 1 MiB to 4 GiB.
    for (part, ok) in [
        (2u64 << 20, true),
        (4u64 << 30, true),
        ((4u64 << 30) + 1, false),
        (1000, false),
    ] {
        let (s, u) = send(
            &admin,
            req(
                Method::POST,
                &base,
                Some(json!({"size": 5_000_000, "part_size": part})),
            ),
        )
        .await;
        if ok {
            assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&u));
            let u = v(&u);
            assert_eq!(u["part_size"], part);
            assert_eq!(u["parts"].as_u64().unwrap(), 5_000_000u64.div_ceil(part));
            let (s, _) = send(
                &admin,
                req(
                    Method::DELETE,
                    &format!("{base}/{}", u["id"].as_str().unwrap()),
                    None,
                ),
            )
            .await;
            assert_eq!(s, StatusCode::NO_CONTENT);
        } else {
            assert_eq!(s, StatusCode::BAD_REQUEST, "part size {part}");
        }
    }

    // Discarding an unfinished upload.
    let (_, u) = send(&admin, req(Method::POST, &base, Some(json!({"size": 10})))).await;
    let id3 = v(&u)["id"].as_str().unwrap().to_string();
    let (s, _) = send(&admin, req(Method::DELETE, &format!("{base}/{id3}"), None)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, l) = send(&admin, req(Method::GET, &base, None)).await;
    assert!(v(&l)["items"].as_array().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
