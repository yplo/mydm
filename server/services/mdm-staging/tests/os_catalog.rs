// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The Windows update catalog, downloaded and imported
//! (docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading the catalog"): staging, as
//! its restricted role, downloads small test catalogs signed with a throwaway root from a local
//! server, and `mdm-api` imports them: on the schedule and when an admin asks, skipping an
//! unchanged file, refusing an unsigned one, and removing the files of older catalogs. Policies
//! with `windows.updates@1` then move to the newest catalog, by themselves or when an admin asks.

mod common;

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{header, HeaderMap, Method, Request, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::DEFAULT_TENANT_ID as T;
use mdm_feeds::authenticode::Roots;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const SYNC: &str = "/api/v1/os-updates/catalog-sync";
const POLICIES: &str = "/api/v1/os-updates/catalog-policies";

/// A policy's settings: Windows updates with this catalog, and something that has none.
fn updates(sha256: &str, size: usize) -> Value {
    json!([
        {"type": "windows.updates@1", "id": "default", "platforms": ["windows"],
         "value": {"compliant_when": "no_missing", "defer_days": 5, "scan_every_hours": 12,
                   "mdm": {"sha256": sha256, "size": size}}},
        {"type": "desktop.screen_lock@1", "id": "lock", "platforms": ["windows"],
         "value": {"idle_lock_secs": 600}}
    ])
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../../crates/mdm-feeds/tests/fixtures/wsus-catalog/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// Microsoft's server: one file with an `ETag`.
#[derive(Default)]
struct Upstream {
    body: Vec<u8>,
    etag: String,
    /// Status of every answer.
    answers: Vec<u16>,
}

type Shared = Arc<Mutex<Upstream>>;

async fn serve(State(u): State<Shared>, h: HeaderMap) -> Response {
    let mut u = u.lock().unwrap();
    let same = h.get("if-none-match").and_then(|v| v.to_str().ok()) == Some(&u.etag);
    let status = if same { 304 } else { 200 };
    u.answers.push(status);
    let body = if same {
        Bytes::new()
    } else {
        Bytes::from(u.body.clone())
    };
    Response::builder()
        .status(status)
        .header("etag", &u.etag)
        .body(Body::from(body))
        .unwrap()
}

struct Lab {
    pool: PgPool,
    staging: mdm_staging::Staging,
    state: mdm_api::AppState,
    api: Router,
    upstream: Shared,
    url: String,
    roots: Roots,
}

impl Lab {
    async fn new(pool: PgPool) -> Lab {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let upstream = Shared::default();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/wsusscn2.cab", l.local_addr().unwrap());
        let app = Router::new()
            .route("/wsusscn2.cab", get(serve))
            .with_state(upstream.clone());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let content = std::env::temp_dir().join(format!("mdm-os-catalog-{}", Uuid::now_v7()));
        let roots = Roots::from_der(vec![fixture("root.cer")]);
        let state = mdm_api::AppState::new(pool.clone(), T, &[ADMIN.to_string()])
            .with_content(mdm_content::ContentStore::new(&content))
            .with_kek(mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap())
            .with_driver_roots(roots.clone());
        Lab {
            staging: mdm_staging::Staging {
                pool: common::staging_role_pool(&pool).await,
                tenant_id: T,
                store: mdm_content::ContentStore::new(&content),
                feed_keys: vec![],
                egress: Default::default(),
                max_bytes: 10 << 20,
            },
            api: mdm_api::router(state.clone()),
            pool,
            state,
            upstream,
            url,
            roots,
        }
    }

    fn publish(&self, file: &str) {
        let mut u = self.upstream.lock().unwrap();
        u.body = fixture(file);
        u.etag = format!("\"{file}\"");
        u.answers.clear();
    }

    fn answers(&self) -> Vec<u16> {
        self.upstream.lock().unwrap().answers.clone()
    }

    async fn staging_round(&self, now: chrono::DateTime<Utc>) -> bool {
        self.staging
            .os_catalog_round_with(now, &self.url, &self.roots)
            .await
            .unwrap()
    }

    async fn call(&self, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
            .unwrap();
        let r = self.api.clone().oneshot(req).await.unwrap();
        let status = r.status();
        let b = r.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    /// The process has one import slot, which the other test may hold.
    async fn import(&self) {
        while !mdm_api::os_catalog::import_round(&self.state)
            .await
            .unwrap()
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    async fn status(&self) -> Value {
        let (s, v) = self.call(Method::GET, SYNC, None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }

    async fn set(&self, key: &str, value: Value) {
        let (s, v) = self
            .call(
                Method::PATCH,
                "/api/v1/settings",
                Some(json!({"values": {key: value}})),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }

    async fn ok(&self, method: Method, uri: &str, body: Option<Value>) -> Value {
        let (s, v) = self.call(method, uri, body).await;
        assert!(s.is_success(), "{uri}: {s} {v}");
        v
    }

    /// Trust root, key manifest, policy and command key.
    async fn signing_ready(&self) {
        let root = SigningKey::from_bytes(&[7; 32]);
        let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
        let v = self
            .ok(
                Method::POST,
                "/api/v1/key-manifests/trust-roots",
                Some(json!({"public_key": pk})),
            )
            .await;
        let root_kid = v["kid"].as_str().unwrap().to_string();
        let mut kids = vec![];
        for role in ["policy", "command"] {
            let v = self
                .ok(Method::POST, "/api/v1/keys", Some(json!({"role": role})))
                .await;
            kids.push(v["kid"].as_str().unwrap().to_string());
        }
        let draft = self
            .ok(Method::GET, "/api/v1/key-manifests/draft", None)
            .await;
        let m: KeyManifest = serde_json::from_value(draft).unwrap();
        let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
        self.ok(
            Method::POST,
            "/api/v1/key-manifests",
            Some(json!({"envelope": env})),
        )
        .await;
        for kid in kids {
            self.ok(Method::POST, &format!("/api/v1/keys/{kid}/activate"), None)
                .await;
        }
    }

    /// Download and import `file`; returns its SHA-256.
    async fn take_in(&self, file: &str) -> String {
        self.publish(file);
        self.ok(Method::POST, SYNC, None).await;
        assert!(self.staging_round(Utc::now()).await);
        self.import().await;
        assert_eq!(self.status().await["last_result"], "imported");
        mdm_db::os_updates::latest_catalog(&self.pool, T)
            .await
            .unwrap()
            .unwrap()
    }

    async fn policy(&self, name: &str) -> String {
        let p = self
            .ok(
                Method::POST,
                "/api/v1/policies",
                Some(json!({"name": name})),
            )
            .await;
        p["id"].as_str().unwrap().to_string()
    }

    async fn publish_policy(&self, id: &str, body: Value) -> i64 {
        let v = self
            .ok(
                Method::POST,
                &format!("/api/v1/policies/{id}/versions"),
                Some(body),
            )
            .await;
        v["version"].as_i64().unwrap()
    }

    /// The settings of a published version, from its signed payload.
    async fn settings(&self, id: &str, version: i64) -> Value {
        let v = self
            .ok(
                Method::GET,
                &format!("/api/v1/policies/{id}/versions/{version}"),
                None,
            )
            .await;
        v["policy"]["settings"].clone()
    }

    /// A Windows group with one policy.
    async fn group(&self, name: &str, policy: &str, version: i64) -> String {
        let g = self
            .ok(
                Method::POST,
                "/api/v1/device-groups",
                Some(json!({"name": name, "platform": "windows"})),
            )
            .await;
        let id = g["id"].as_str().unwrap().to_string();
        self.ok(
            Method::PUT,
            &format!("/api/v1/device-groups/{id}/policies"),
            Some(
                json!({"assignments": [{"policy_id": policy, "version": version, "priority": 7}]}),
            ),
        )
        .await;
        id
    }

    /// (version, priority) of a policy in a group.
    async fn assigned(&self, group: &str, policy: &str) -> (i64, i64) {
        let v = self
            .ok(
                Method::GET,
                &format!("/api/v1/device-groups/{group}/policies"),
                None,
            )
            .await;
        let a = v["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["policy_id"] == policy)
            .unwrap()
            .clone();
        (
            a["version"].as_i64().unwrap(),
            a["priority"].as_i64().unwrap(),
        )
    }

    /// Name -> state, of the policies on another catalog than the newest.
    async fn behind(&self) -> std::collections::BTreeMap<String, String> {
        let v = self.ok(Method::GET, POLICIES, None).await;
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                (
                    i["name"].as_str().unwrap().to_string(),
                    i["state"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    }

    async fn blobs(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM content_blobs")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn downloads_on_schedule_and_on_request(pool: PgPool) {
    let lab = Lab::new(pool.clone()).await;
    lab.publish("catalog1.cab");
    let now = Utc::now();

    // No Windows device: the schedule waits, nothing is asked of Microsoft.
    let v = lab.status().await;
    assert_eq!(
        (&v["mode"], &v["interval_days"], &v["staging_running"]),
        (&json!("automatic"), &json!(7), &json!(false))
    );
    assert_eq!(v["waiting_for_windows_device"], true);
    assert!(!lab.staging_round(now).await);
    assert_eq!(lab.status().await["staging_running"], true);
    assert!(lab.answers().is_empty());

    // The first Windows device: due at once.
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, status, hostname) VALUES ($1, $2, 'windows', 'active', 'pc-1')")
        .bind(Uuid::now_v7())
        .bind(T)
        .execute(&pool)
        .await
        .unwrap();
    assert!(lab.staging_round(now).await);
    let v = lab.status().await;
    assert_eq!(
        (&v["status"], &v["started_by"]),
        (&json!("downloaded"), &json!("schedule")),
        "{v}"
    );
    assert_eq!(v["signer"], "MyDM Test Catalog leaf", "{v}");
    lab.import().await;
    let v = lab.status().await;
    assert_eq!(
        (&v["status"], &v["last_result"]),
        (&json!("idle"), &json!("imported")),
        "{v}"
    );
    assert!(v["last_updates"].as_i64().unwrap() >= 2, "{v}");
    let (_, list) = lab
        .call(Method::GET, "/api/v1/os-updates?q=9900001", None)
        .await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1, "{list}");

    // Not due again until a week has passed; then the file is unchanged and not downloaded.
    assert!(!lab.staging_round(now + Duration::days(6)).await);
    assert!(lab.staging_round(now + Duration::days(8)).await);
    assert_eq!(lab.answers(), [200, 304]);
    assert_eq!(lab.status().await["last_result"], "unchanged");
    assert_eq!(lab.blobs().await, 1);

    // By hand only: never by itself, but an admin can start it; a second click changes nothing.
    lab.set("os_catalog.mode", json!("manual")).await;
    lab.set("os_catalog.keep_files", json!(1)).await;
    lab.publish("catalog2.cab");
    assert!(!lab.staging_round(now + Duration::days(90)).await);
    assert!(lab.status().await["next_run"].is_null());
    for _ in 0..2 {
        let (s, v) = lab.call(Method::POST, SYNC, None).await;
        assert_eq!((s, &v["status"]), (StatusCode::ACCEPTED, &json!("queued")));
    }
    let asked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'os_updates.catalog_download'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(asked, 1);
    assert!(lab.staging_round(now).await);
    lab.import().await;
    let v = lab.status().await;
    assert_eq!(v["last_result"], "imported", "{v}");
    // The older catalog's file is gone; the new one stays.
    assert_eq!(lab.blobs().await, 1);
    assert!(!mdm_api::os_catalog::import_round(&lab.state).await.unwrap());
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn refuses_a_catalog_microsoft_did_not_sign(pool: PgPool) {
    let lab = Lab::new(pool.clone()).await;
    lab.publish("unsigned.cab");
    assert_eq!(
        lab.call(Method::POST, SYNC, None).await.0,
        StatusCode::ACCEPTED
    );
    assert!(lab.staging_round(Utc::now()).await);
    let v = lab.status().await;
    assert_eq!(
        (&v["status"], &v["last_result"]),
        (&json!("idle"), &json!("failed")),
        "{v}"
    );
    assert!(v["last_error"].as_str().unwrap().contains("refused"), "{v}");
    assert_eq!(lab.blobs().await, 0);

    // Microsoft can't be reached: the reason is shown, and the next try is by hand or an hour on.
    lab.upstream.lock().unwrap().etag.clear();
    assert_eq!(
        lab.call(Method::POST, SYNC, None).await.0,
        StatusCode::ACCEPTED
    );
    lab.staging
        .os_catalog_round_with(Utc::now(), &lab.url.replace("wsusscn2", "gone"), &lab.roots)
        .await
        .unwrap();
    let v = lab.status().await;
    assert_eq!(v["last_result"], "failed", "{v}");
    assert!(
        v["last_error"]
            .as_str()
            .unwrap()
            .contains("no catalog at http"),
        "{v}"
    );

    // Staging stopped half way: its successor takes the run up again.
    assert_eq!(
        lab.call(Method::POST, SYNC, None).await.0,
        StatusCode::ACCEPTED
    );
    let staging = &lab.staging;
    assert!(mdm_db::os_catalog::claim(&staging.pool, T).await.unwrap());
    assert!(!lab.staging_round(Utc::now()).await);
    assert!(mdm_db::os_catalog::requeue_interrupted(&staging.pool, T)
        .await
        .unwrap());
    lab.publish("catalog1.cab");
    assert!(lab.staging_round(Utc::now()).await);
    assert_eq!(lab.status().await["status"], "downloaded");

    // The file in the content store was changed: mdm-api checks it again and refuses it.
    let sha: String = sqlx::query_scalar("SELECT download_sha256 FROM os_catalog_sync")
        .fetch_one(&pool)
        .await
        .unwrap();
    std::fs::write(staging.store.path(&sha).unwrap(), fixture("unsigned.cab")).unwrap();
    lab.import().await;
    let v = lab.status().await;
    assert!(v["last_error"].as_str().unwrap().contains("refused"), "{v}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn policies_follow_a_new_catalog_by_themselves(pool: PgPool) {
    let lab = Lab::new(pool.clone()).await;
    lab.signing_ready().await;
    let old = lab.take_in("catalog1.cab").await;
    let (old_size, new_size) = (fixture("catalog1.cab").len(), fixture("catalog2.cab").len());
    let body = json!({"settings": updates(&old, old_size)});

    let plain = lab.policy("Plain").await;
    lab.publish_policy(&plain, body.clone()).await;
    let plain_group = lab.group("Office", &plain, 1).await;

    // Somebody's unpublished changes.
    let drafted = lab.policy("Drafted").await;
    lab.publish_policy(&drafted, body.clone()).await;
    let drafted_group = lab.group("Drafted", &drafted, 1).await;
    lab.ok(
        Method::PUT,
        &format!("/api/v1/policies/{drafted}/draft"),
        Some(json!({"settings": []})),
    )
    .await;

    // One group was left on the older version, the other has the newest.
    let held = lab.policy("Held").await;
    lab.publish_policy(&held, json!({"settings": [body["settings"][0]]}))
        .await;
    lab.publish_policy(&held, body.clone()).await;
    let held_group = lab.group("Held back", &held, 1).await;
    let current_group = lab.group("Current", &held, 2).await;

    // Two stacked policies: the catalog comes from the policy below, or from the policy itself.
    let layer = json!({"kind": "policy", "policy_id": plain, "follow_latest": true});
    let above = lab.policy("Above").await;
    lab.publish_policy(
        &above,
        json!({"settings": [], "stack": {"layers": [layer]}}),
    )
    .await;
    let above_group = lab.group("Above", &above, 1).await;
    let lock = lab.policy("Lock").await;
    lab.publish_policy(&lock, json!({"settings": [body["settings"][1]]}))
        .await;
    let own = lab.policy("Own").await;
    lab.publish_policy(
        &own,
        json!({"settings": [body["settings"][0]], "stack": {"layers": [
            {"kind": "policy", "policy_id": lock, "follow_latest": true}, {"kind": "own"}]}}),
    )
    .await;
    let own_group = lab.group("Own", &own, 1).await;

    lab.set("os_catalog.update_policies", json!(true)).await;
    let before = lab.settings(&plain, 1).await;
    let new = lab.take_in("catalog2.cab").await;
    assert_ne!(old, new);

    // Nothing but the catalog changed.
    assert_eq!(lab.assigned(&plain_group, &plain).await, (2, 7));
    let mut want = before.clone();
    want[0]["value"]["mdm"]["sha256"] = json!(new);
    want[0]["value"]["mdm"]["size"] = json!(new_size);
    assert_eq!(lab.settings(&plain, 2).await, want);
    assert_eq!(lab.settings(&plain, 1).await, before);

    assert_eq!(lab.assigned(&drafted_group, &drafted).await.0, 1);
    assert_eq!(lab.assigned(&held_group, &held).await.0, 1);
    assert_eq!(lab.assigned(&current_group, &held).await.0, 3);

    // The one above got a draft, as after any change below it; the other is still a stack.
    assert_eq!(lab.assigned(&above_group, &above).await.0, 1);
    let draft = lab
        .ok(
            Method::GET,
            &format!("/api/v1/policies/{above}/draft"),
            None,
        )
        .await;
    assert!(draft["stack"].is_object(), "{draft}");
    assert_eq!(lab.assigned(&own_group, &own).await.0, 2);
    let stack: Value = sqlx::query_scalar(
        "SELECT stack FROM policy_versions WHERE policy_id = $1::uuid AND version = 2",
    )
    .bind(&own)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stack["own"][0]["value"]["mdm"]["sha256"], new, "{stack}");
    assert_eq!(stack["layers"].as_array().unwrap().len(), 2, "{stack}");
    let bases = "SELECT base_policy_id, base_version, follow_latest, layer FROM policy_stack_bases
                  WHERE policy_id = $1::uuid AND version = $2 ORDER BY layer";
    let mut built = vec![];
    for version in [1i64, 2] {
        let rows: Vec<(Option<Uuid>, Option<i64>, bool, i32)> = sqlx::query_as(bases)
            .bind(&own)
            .bind(version)
            .fetch_all(&pool)
            .await
            .unwrap();
        built.push(rows);
    }
    assert!(!built[0].is_empty());
    assert_eq!(built[0], built[1], "built from the same versions");

    let behind = lab.behind().await;
    let want = [
        ("Above", "draft"),
        ("Drafted", "draft"),
        ("Held", "older_version"),
    ];
    assert_eq!(
        behind,
        std::collections::BTreeMap::from(want.map(|(a, b)| (a.to_string(), b.to_string())))
    );
    let by: Vec<String> = sqlx::query_scalar(
        "SELECT actor FROM audit_log WHERE action = 'os_updates.policies_moved'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(by, ["system:os-catalog"]);

    // A second round has nothing to do. Once the draft is gone, its policy follows.
    let follow = || mdm_api::catalog_policies::follow(&lab.state);
    assert_eq!(follow().await.unwrap(), 0);
    lab.call(
        Method::DELETE,
        &format!("/api/v1/policies/{drafted}/draft"),
        None,
    )
    .await;
    assert_eq!(follow().await.unwrap(), 1);
    assert_eq!(lab.assigned(&drafted_group, &drafted).await.0, 2);
    // The older catalog's file stays while a group's policy names it.
    assert_eq!(lab.blobs().await, 2);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_admin_moves_policies_to_the_newest_catalog(pool: PgPool) {
    let lab = Lab::new(pool.clone()).await;
    lab.signing_ready().await;
    let old = lab.take_in("catalog1.cab").await;
    let id = lab.policy("Updates").await;
    let size = fixture("catalog1.cab").len();
    lab.publish_policy(&id, json!({"settings": updates(&old, size)}))
        .await;
    let group = lab.group("Office", &id, 1).await;
    let v = lab.ok(Method::GET, POLICIES, None).await;
    assert_eq!(
        (&v["newest_sha256"], &v["automatic"], &v["items"]),
        (&json!(old), &json!(false), &json!([])),
        "{v}"
    );

    // The setting is off: an import moves nothing.
    let new = lab.take_in("catalog2.cab").await;
    assert_eq!(
        mdm_api::catalog_policies::follow(&lab.state).await.unwrap(),
        0
    );
    assert_eq!(lab.assigned(&group, &id).await.0, 1);
    let v = lab.ok(Method::GET, POLICIES, None).await;
    assert_eq!(v["newest_sha256"], new);
    assert_eq!(v["items"][0]["state"], "ready", "{v}");
    assert_eq!(v["items"][0]["groups"], json!(["Office"]), "{v}");

    // Imported later, but made earlier by Microsoft: never moved to.
    let created = |at: &'static str| {
        sqlx::query("UPDATE os_update_catalogs SET created = $1 WHERE sha256 = $2")
            .bind(at)
            .bind(&new)
            .execute(&pool)
    };
    created("2026-11-10T18:00:00Z").await.unwrap();
    assert!(lab.behind().await.is_empty());
    let v = lab.ok(Method::POST, POLICIES, None).await;
    assert_eq!(v["items"], json!([]), "{v}");
    created("2026-12-08T18:00:00Z").await.unwrap();

    // A file Microsoft didn't sign, or that is gone.
    let store = &lab.staging.store;
    let path = store.path(&new).unwrap();
    std::fs::write(&path, fixture("unsigned.cab")).unwrap();
    let (s, v) = lab.call(Method::POST, POLICIES, None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    std::fs::remove_file(&path).unwrap();
    assert!(lab.behind().await.is_empty());
    std::fs::write(&path, fixture("catalog2.cab")).unwrap();
    assert_eq!(lab.assigned(&group, &id).await.0, 1);

    // Someone who may not publish policies may not move them either.
    let t = lab
        .ok(
            Method::POST,
            "/api/v1/api-tokens",
            Some(json!({"name": "apps", "role": "app_manager"})),
        )
        .await;
    let req = Request::post(POLICIES)
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", t["token"].as_str().unwrap()),
        )
        .body(Body::empty())
        .unwrap();
    let r = lab.api.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let v = lab.ok(Method::POST, POLICIES, None).await;
    assert_eq!(v["catalog_sha256"], new, "{v}");
    assert_eq!(
        (&v["items"][0]["name"], &v["items"][0]["version"]),
        (&json!("Updates"), &json!(2)),
        "{v}"
    );
    assert_eq!(lab.assigned(&group, &id).await, (2, 7));
    assert!(lab.behind().await.is_empty());
    let v = lab.ok(Method::POST, POLICIES, None).await;
    assert_eq!(v["items"], json!([]), "nothing left: {v}");
}
