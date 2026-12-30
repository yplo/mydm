// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Tracking container images and Helm charts end to end (docs/design/helm-and-container-updates.md,
//! build step 1): a registry that wants a token and a chart repository, both served locally →
//! an image follows one tag (a new digest is a new version, a digest the registry dropped is
//! withdrawn) or a pattern (new tags, never another major version), and stops after the quarantine:
//! nothing is approved or downloaded → a chart is downloaded and checked, its first version
//! approved by a person, the next ones of that major version by themselves, and a Helm app's
//! setting follows with nothing but its chart changed. Needs `DATABASE_URL`.

mod common;

use axum::{
    body::Body,
    extract::{Request as Incoming, State},
    http::{header, HeaderMap, Method, Request, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    DEFAULT_TENANT_ID,
};
use mdm_db::app_updates as db;
use mdm_signer::Kek;
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

#[derive(Default)]
struct Registry {
    base: String,
    tags: BTreeMap<String, String>,
    /// Manifests and configurations by digest.
    blobs: HashMap<String, Vec<u8>>,
    charts: String,
    /// Method and path of everything asked.
    asked: Vec<String>,
}
type Shared = Arc<Mutex<Registry>>;

fn digest(b: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(b)))
}

/// A chart as far as anything here looks into it: the start of a gzip file.
fn chart_file(version: &str) -> Vec<u8> {
    [&[0x1f, 0x8b, 8, 0], version.as_bytes()].concat()
}

impl Registry {
    fn put(&mut self, v: Value) -> String {
        let b = v.to_string().into_bytes();
        let d = digest(&b);
        self.blobs.insert(d.clone(), b);
        d
    }
    /// An image for one platform behind a list of platforms, as most are published.
    fn push(&mut self, tag: &str, version: &str) -> String {
        let config = self.put(json!({
            "os": "linux", "architecture": "amd64", "created": "1970-01-01T00:00:00Z",
            "config": {"Labels": {"org.opencontainers.image.version": version,
                                   "org.opencontainers.image.description": "A runner"}}
        }));
        let manifest = self
            .put(json!({"config": {"digest": config}, "layers": [{"digest": digest(b"layer")}]}));
        let index = self.put(json!({"manifests": [
            {"digest": manifest, "platform": {"os": "linux", "architecture": "amd64"}},
            {"digest": digest(b"attestation"), "platform": {"os": "unknown", "architecture": "unknown"}}
        ]}));
        self.tags.insert(tag.into(), index.clone());
        index
    }
}

async fn registry(State(r): State<Shared>, req: Incoming) -> Response {
    let mut r = r.lock().unwrap();
    let path = req.uri().path().to_string();
    r.asked.push(format!("{} {path}", req.method()));
    if path == "/charts/index.yaml" {
        return r.charts.clone().into_response();
    }
    if let Some(v) = path.strip_prefix("/charts/gitlab-runner-") {
        return chart_file(v.trim_end_matches(".tgz")).into_response();
    }
    if path == "/token" {
        assert_eq!(
            req.uri().query(),
            Some("service=test&scope=repository%3Agitlab-org%2Fgitlab-runner%3Apull")
        );
        return axum::Json(json!({"token": "read-me"})).into_response();
    }
    let signed_in = req
        .headers()
        .get(header::AUTHORIZATION)
        .is_some_and(|h| h == "Bearer read-me");
    if !signed_in {
        let mut h = HeaderMap::new();
        let c = format!("Bearer realm=\"{}/token\",service=\"test\"", r.base);
        h.insert(header::WWW_AUTHENTICATE, c.parse().unwrap());
        return (StatusCode::UNAUTHORIZED, h).into_response();
    }
    let Some(rest) = path.strip_prefix("/v2/gitlab-org/gitlab-runner/") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if rest == "tags/list" {
        return axum::Json(json!({"tags": r.tags.keys().collect::<Vec<_>>()})).into_response();
    }
    let Some((_, reference)) = rest.split_once('/') else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let d = r.tags.get(reference).cloned().unwrap_or(reference.into());
    match r.blobs.get(&d) {
        Some(b) => ([("docker-content-digest", d)], b.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn admin(app: &Router, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let s = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn feed(app: &Router, name: &str, kind: &str, url: String) -> String {
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/app-feeds",
        json!({"name": name, "kind": kind, "url": url}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["id"].as_str().unwrap().to_string()
}

async fn track(app: &Router, body: Value) -> Uuid {
    let (s, v) = admin(app, Method::POST, "/api/v1/app-updates/sources", body).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["id"].as_str().unwrap().parse().unwrap()
}

struct World {
    pool: PgPool,
    staging: mdm_staging::Staging,
    state: mdm_api::AppState,
}

impl World {
    async fn poll(&self, id: Uuid, now: DateTime<Utc>) {
        let s = db::source(&self.pool, DEFAULT_TENANT_ID, id)
            .await
            .unwrap()
            .unwrap();
        // The test's clock moves by days; indexes held for ten minutes of real time must go.
        mdm_staging::forget_held_indexes();
        self.staging.poll_source(&s, now).await.unwrap();
    }
    /// (version, status), newest first.
    async fn versions(&self, id: Uuid) -> Vec<(String, String)> {
        let mut v: Vec<_> = db::upstream_versions(&self.pool, DEFAULT_TENANT_ID, id)
            .await
            .unwrap()
            .into_iter()
            .map(|v| (v.version, v.status))
            .collect();
        v.sort_by(|a, b| mdm_feeds::version::compare(&b.0, &a.0));
        v
    }
    async fn engine(&self, now: DateTime<Utc>) {
        mdm_api::app_updates::run_engine(&self.state, now)
            .await
            .unwrap();
    }
}

async fn signing_ready(app: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        json!({"public_key": pk}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (s, v) = admin(app, Method::POST, "/api/v1/keys", json!({"role": role})).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", Value::Null).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        json!({"envelope": env}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        let (s, v) = admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            Value::Null,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn charts_and_images_are_tracked_and_charts_reach_helm_apps(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let r: Shared = Default::default();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let first = {
        let mut r = r.lock().unwrap();
        r.base = base.clone();
        r.push("v18.9.0", "18.9.0");
        r.push("v19.6.1", "19.6.1");
        r.push("latest", "19.6.1")
    };
    let chart = |v: &str, app: &str| {
        format!(
            "  - version: {v}\n    appVersion: {app}\n    created: \"2026-12-01T00:00:00Z\"\n    digest: {}\n    description: GitLab Runner\n    urls: [gitlab-runner-{v}.tgz]\n",
            digest(&chart_file(v)).trim_start_matches("sha256:")
        )
    };
    r.lock().unwrap().charts = format!("entries:\n  gitlab-runner:\n{}", chart("0.95.2", "19.6.2"));
    let mock = Router::new().fallback(registry).with_state(r.clone());
    tokio::spawn(async move { axum::serve(l, mock).await.unwrap() });

    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    let w = World {
        staging: mdm_staging::Staging {
            pool: common::staging_role_pool(&pool).await,
            tenant_id: DEFAULT_TENANT_ID,
            store: mdm_content::ContentStore::new(&content),
            feed_keys: vec![],
            max_bytes: 10 << 20,
            egress: Default::default(),
        },
        pool: pool.clone(),
        state,
    };
    let images = feed(&app, "registry", "oci", base.clone()).await;
    let charts = feed(&app, "charts", "helm", format!("{base}/charts")).await;

    // Without a rule, charts and images are approved by hand, whatever the server's setting says,
    // and neither a change of the setting nor "let all apps follow it" reaches them.
    let (s, v) = admin(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        json!({"values": {"updates.approval": "automatic"}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let plain = [
        track(
            &app,
            json!({"feed_id": charts, "package_id": "plain-chart"}),
        )
        .await,
        track(
            &app,
            json!({"feed_id": images, "package_id": "acme/plain", "approval": "default"}),
        )
        .await,
    ];
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/follow-approval",
        json!({ "source_ids": plain }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["changed"], json!([]));
    for id in plain {
        let rule: (String, bool) =
            sqlx::query_as("SELECT approval, approval_follows FROM app_sources WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(rule, ("manual".into(), false));
    }

    // What can't be followed is refused at once.
    for (package, follow) in [
        ("gitlab-org/gitlab-runner", "x"),
        ("gitlab-org/gitlab-runner", "a b"),
        ("../gitlab-runner", "latest"),
    ] {
        let (s, v) = admin(
            &app,
            Method::POST,
            "/api/v1/app-updates/sources",
            json!({"feed_id": images, "package_id": package, "prefs": {"follow": follow}}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{package} {follow}: {v}");
    }

    let image = json!({"feed_id": images, "package_id": "gitlab-org/gitlab-runner",
                       "approval": "automatic", "quarantine_days": 0, "min_watch_hours": 1});
    let with = |variant: &str, follow: &str| {
        let mut b = image.clone();
        b["variant"] = json!(variant);
        b["prefs"] = json!({"follow": follow});
        b
    };
    let latest = track(&app, with("", "latest")).await;
    let v19 = track(&app, with("19", "v19.x.x")).await;
    let helm = track(
        &app,
        json!({"feed_id": charts, "package_id": "gitlab-runner", "approval": "automatic",
               "quarantine_days": 0, "min_watch_hours": 1}),
    )
    .await;

    let t0 = Utc::now();
    for id in [latest, v19, helm] {
        w.poll(id, t0).await;
    }
    let at_first = w.versions(latest).await;
    assert_eq!(at_first.len(), 1);
    assert_eq!(
        mdm_feeds::oci::version_digest(&at_first[0].0).as_deref(),
        Some(first.as_str())
    );
    assert_eq!(w.versions(v19).await[0].0, "v19.6.1");
    assert_eq!(w.versions(helm).await[0].0, "0.95.2");

    // Nothing changed: the same digest stays the same version.
    w.poll(latest, t0 + Duration::hours(6)).await;
    assert_eq!(w.versions(latest).await.len(), 1);

    // Upstream moves on, a new major version included.
    let t1 = t0 + Duration::days(1);
    let second = {
        let mut r = r.lock().unwrap();
        r.push("v19.6.2", "19.6.2");
        r.push("v20.0.0", "20.0.0");
        r.charts = format!(
            "entries:\n  gitlab-runner:\n{}{}",
            chart("0.96.0", "19.7.0"),
            chart("0.95.2", "19.6.2")
        );
        r.push("latest", "20.0.0")
    };
    for id in [latest, v19, helm] {
        // The chart index is held for ten minutes; a new client asks again after that.
        w.poll(id, t1).await;
    }
    let moved = w.versions(latest).await;
    assert_eq!(moved.len(), 2, "{moved:?}");
    assert!(moved[0].0.ends_with(second.trim_start_matches("sha256:")));
    let names: Vec<String> = w.versions(v19).await.into_iter().map(|v| v.0).collect();
    assert_eq!(names, ["v19.6.2", "v19.6.1"], "never another major version");

    // The quarantine ends, and for images that is all: automatic approval has nothing to approve.
    // A chart waits for a person the first time.
    w.engine(t1 + Duration::days(1)).await;
    for id in [latest, v19, helm] {
        for (v, status) in w.versions(id).await {
            assert_eq!(status, "ready", "{v}");
        }
    }
    let newest = moved[0].0.replace('+', "%2B");
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{latest}/versions/{newest}/approve"),
        json!({"reason": "now"}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    // What the console shows about a version.
    let row = db::upstream_versions(&pool, DEFAULT_TENANT_ID, latest)
        .await
        .unwrap()
        .into_iter()
        .find(|v| v.version == moved[0].0)
        .unwrap();
    assert!(row.setting.is_none() && row.sha256.is_none());
    let image = &row.resolved.unwrap()["image"];
    assert_eq!(image["digest"], second.as_str());
    assert_eq!(image["version"], "20.0.0");
    assert_eq!(image["platforms"].as_array().unwrap().len(), 1, "{image}");
    let row = db::upstream_versions(&pool, DEFAULT_TENANT_ID, helm)
        .await
        .unwrap();
    assert!(row
        .iter()
        .any(|v| v.resolved.as_ref().unwrap()["chart"]["app_version"] == "19.6.2"));

    // What a device runs, against the tracked images (contract §61.4).
    let host = base.trim_start_matches("http://");
    let vm = Uuid::now_v7();
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, status, hostname) VALUES ($1, $2, 'linux', 'active', 'runner-host')")
        .bind(vm)
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    let runner = format!("{host}/gitlab-org/gitlab-runner");
    let container = |name: &str, image: &str, id: &str| json!({"engine": "docker", "name": name, "image": image, "image_id": id, "state": "running"});
    let mut pod = container("job-1", &format!("{runner}:latest"), "a1");
    pod["namespace"] = json!("ci");
    let inventory = json!({
    "containers": [
        container("old", &format!("{runner}:latest"), "a1"),
        container("new", &format!("{runner}:latest"), "a2"),
        container("nineteen", &format!("{runner}:v19.6.1"), "a3"),
        container("older-agent", &format!("{runner}:latest"), "a4"),
        container("twenty", &format!("{runner}:v20.0.0"), "a5"),
        container("web", "nginx:1.27", "a6"),
        container("mine", "localhost/tool:1", "a7"),
        pod,
    ],
    "images": [
        {"engine": "docker", "id": "a1", "digests": [format!("{runner}@{first}")]},
        // A mirror's digest says nothing about the tracked registry.
        {"engine": "docker", "id": "a2", "digests": [format!("{runner}@{second}"), format!("mirror.example/gitlab-org/gitlab-runner@{first}")]},
        {"engine": "docker", "id": "a3", "digests": [format!("{runner}@{first}")]},
        {"engine": "docker", "id": "a4"},
    ]});
    sqlx::query("INSERT INTO device_inventory (device_id, section, data, sha256, observed_at) VALUES ($1, 'containers', $2, 'x', now())")
        .bind(vm)
        .bind(inventory)
        .execute(&pool)
        .await
        .unwrap();
    let (s, v) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/devices/{vm}/container-images"),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let by: HashMap<String, Value> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["name"].as_str().unwrap().to_string(), i.clone()))
        .collect();
    assert!(!by.contains_key("job-1"), "pods belong to Kubernetes: {v}");
    let status = |n: &str| by[n]["status"].as_str().unwrap().to_string();
    assert_eq!(status("old"), "update_available", "{v}");
    assert_eq!(by["old"]["sources"][0]["source_id"], json!(latest));
    assert_eq!(by["old"]["sources"][0]["newest_label"], "20.0.0");
    assert_eq!(by["old"]["digests"], json!([first]));
    assert_eq!(status("new"), "up_to_date", "{v}");
    assert_eq!(status("nineteen"), "update_available", "{v}");
    assert_eq!(
        by["nineteen"]["sources"][0]["follows"], "v19.x.x",
        "the source that applies first"
    );
    assert_eq!(by["nineteen"]["sources"][0]["newest_version"], "v19.6.2");
    assert_eq!(
        status("older-agent"),
        "not_reported",
        "never up to date: {v}"
    );
    assert_eq!(status("twenty"), "other_tag", "{v}");
    assert_eq!(status("web"), "not_tracked", "{v}");
    assert_eq!(
        by["web"]["track"],
        json!({"registry": "docker.io", "repository": "library/nginx", "follow": "1.x"})
    );
    assert_eq!(status("mine"), "local", "{v}");
    assert!(by["mine"]["track"].is_null());
    let (s, _) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/devices/{}/container-images", Uuid::now_v7()),
        Value::Null,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Several apps at once leave both out, with the reason: each is decided for itself.
    let app_of = |id: Uuid| {
        let pool = pool.clone();
        async move {
            let s = db::source(&pool, DEFAULT_TENANT_ID, id).await.unwrap();
            s.unwrap()
        }
    };
    let ids = [app_of(helm).await.app_id, app_of(latest).await.app_id];
    let (_, p) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        json!({"name": "Runners"}),
    )
    .await;
    let apps = json!([{"app_id": ids[0]}, {"app_id": ids[1]}]);
    let mut asked = vec![
        (
            "add-to-policy",
            json!({"policy_id": p["id"], "mode": "install", "when_approved": true, "apps": apps}),
        ),
        ("urgent", json!({"apps": apps, "reason": "now"})),
    ];
    for rule in ["default", "after_quarantine", "immediate"] {
        asked.push(("approval-rule", json!({"app_ids": ids, "rule": rule})));
    }
    for (what, body) in asked {
        let uri = format!("/api/v1/apps/{what}");
        let (s, v) = admin(&app, Method::POST, &uri, body).await;
        assert_eq!(s, StatusCode::OK, "{what}: {v}");
        let results = v["results"].as_array().unwrap();
        assert_eq!(results.len(), 2, "{what}: {v}");
        for r in results {
            assert_eq!(r["status"], "failed", "{what}: {v}");
            assert!(r["error"].is_string(), "{what}: {v}");
        }
    }
    let kept = app_of(helm).await;
    assert_eq!((kept.min_watch_hours, kept.approval_follows), (1, false));
    assert!(w.versions(helm).await.iter().all(|v| v.1 == "ready"));

    // The first chart is approved by a person; later ones follow by themselves, but never into
    // another major version, where charts rename and drop values.
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{helm}/versions/0.95.2/approve"),
        json!({"reason": "the one that runs"}),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let t2 = t1 + Duration::days(2);
    r.lock().unwrap().charts = format!(
        "entries:\n  gitlab-runner:\n{}{}{}",
        chart("1.0.0", "20.0.0"),
        chart("0.96.0", "19.7.0"),
        chart("0.95.2", "19.6.2")
    );
    w.poll(helm, t2).await;
    w.engine(t2 + Duration::days(1)).await;
    let status: HashMap<String, String> = w.versions(helm).await.into_iter().collect();
    assert_eq!(status["0.95.2"], "approved");
    assert_eq!(status["0.96.0"], "approved");
    assert_eq!(
        status["1.0.0"], "ready",
        "a person approves a new major version"
    );
    let row = db::upstream_versions(&pool, DEFAULT_TENANT_ID, helm)
        .await
        .unwrap()
        .into_iter()
        .find(|v| v.version == "0.96.0")
        .unwrap();
    let new = row.setting.unwrap();
    assert_eq!(new["mdm"]["sha256"], row.sha256.unwrap());

    // What a rollout writes into a Helm app's setting: the chart, nothing else of it.
    let mine = json!({"cluster": "k3s", "namespace": "ci", "name": "runner", "chart": "gitlab-runner",
        "version": "0.95.2", "wait_for_pods": "job.runner.gitlab.com/pod"});
    let up = mdm_api::app_updates::merge_value(&mine, &new, None);
    assert_eq!(up["version"], "0.96.0");
    assert_eq!(up["mdm"], new["mdm"]);
    for k in ["cluster", "namespace", "name", "chart", "wait_for_pods"] {
        assert_eq!(up[k], mine[k], "{k}");
    }
    assert!(up.get("allow_downgrade").is_none());
    let mut older = new.clone();
    older["version"] = json!("0.94.0");
    let down = mdm_api::app_updates::merge_value(&up, &older, None);
    assert_eq!(down["allow_downgrade"], true, "a roll back by an admin");
    older["chart"] = json!("nginx");
    assert_eq!(mdm_api::app_updates::merge_value(&up, &older, None), up);

    // Back to approval by hand works for several at once.
    let (_, v) = admin(
        &app,
        Method::POST,
        "/api/v1/apps/approval-rule",
        json!({"app_ids": [ids[0]], "rule": "manual"}),
    )
    .await;
    assert_eq!(v["results"][0]["status"], "changed", "{v}");
    assert_eq!(app_of(helm).await.approval, "manual");

    // The registry dropped the digest the tag named before: withdrawn.
    r.lock().unwrap().blobs.remove(&first);
    w.poll(latest, t1 + Duration::days(2)).await;
    w.engine(t1 + Duration::days(2)).await;
    let left = w.versions(latest).await;
    assert_eq!(left[0].1, "ready");
    assert_eq!(left[1].1, "withdrawn");

    // No layer of an image was ever downloaded.
    let r = r.lock().unwrap();
    let layer = digest(b"layer");
    assert!(!r.asked.iter().any(|a| a.contains(&layer)), "{:?}", r.asked);
}

/// Manage puts a Helm app into a policy on the version it runs, and a rollout moves it on.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_helm_app_is_managed_on_the_version_it_runs(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let r: Shared = Default::default();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let chart = |v: &str| {
        format!(
            "  - version: {v}\n    appVersion: {v}\n    digest: {}\n    urls: [gitlab-runner-{v}.tgz]\n",
            digest(&chart_file(v)).trim_start_matches("sha256:")
        )
    };
    // 0.95.2, the one that runs, is long gone from the repository's list. The first round
    // records only the newest version, so 0.94.0 is seen first and 0.96.0 comes later.
    r.lock().unwrap().charts = format!("entries:\n  gitlab-runner:\n{}", chart("0.94.0"));
    let mock = Router::new().fallback(registry).with_state(r.clone());
    tokio::spawn(async move { axum::serve(l, mock).await.unwrap() });
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let w = World {
        staging: mdm_staging::Staging {
            pool: common::staging_role_pool(&pool).await,
            tenant_id: DEFAULT_TENANT_ID,
            store: mdm_content::ContentStore::new(&content),
            feed_keys: vec![],
            max_bytes: 10 << 20,
            egress: Default::default(),
        },
        pool: pool.clone(),
        state,
    };
    let charts = feed(&app, "charts", "helm", format!("{base}/charts")).await;
    let helm = track(
        &app,
        json!({"feed_id": charts, "package_id": "gitlab-runner",
               "quarantine_days": 0, "min_watch_hours": 1}),
    )
    .await;
    let src = db::source(&pool, DEFAULT_TENANT_ID, helm)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(src.approval, "manual", "whatever the default for apps is");
    let t0 = Utc::now();
    w.poll(helm, t0).await;
    r.lock().unwrap().charts = format!(
        "entries:\n  gitlab-runner:\n{}{}",
        chart("0.96.0"),
        chart("0.94.0")
    );
    w.poll(helm, t0 + Duration::hours(2)).await;
    w.engine(t0 + Duration::days(1)).await;

    // A device with the app, its agent not ready for it yet.
    let (_, g) = admin(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        json!({"name": "Builders"}),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let vm = Uuid::now_v7();
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, status, hostname, device_group_id) VALUES ($1, $2, 'linux', 'active', 'vm', $3::uuid)")
        .bind(vm)
        .bind(DEFAULT_TENANT_ID)
        .bind(&gid)
        .execute(&pool)
        .await
        .unwrap();
    let report = |section: &'static str, data: Value| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
                 VALUES ($1, $2, $3, 'x', now())
                 ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data",
            )
            .bind(vm)
            .bind(section)
            .bind(data)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    report(
        "containers",
        json!({"clusters": [{"key": "k3s", "role": "server"}], "apps": [
            {"cluster": "k3s", "namespace": "ci", "name": "runner", "chart": "gitlab-runner",
             "version": "0.95.2", "status": "deployed"},
            {"cluster": "k3s", "namespace": "kube-system", "name": "traefik", "chart": "traefik",
             "version": "34.2.1", "status": "deployed"}]}),
    )
    .await;
    report("mdm", json!({"setting_types": ["linux.k3s@1"]})).await;
    let uri = format!("/api/v1/devices/{vm}/helm-apps");
    let (s, v) = admin(&app, Method::GET, &uri, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["can_manage"], false);
    let runner = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "runner")
        .unwrap();
    assert_eq!(runner["sources"][0]["newest_version"], "0.96.0", "{v}");
    assert_eq!(runner["sources"][0]["update_available"], true);
    // A repository of ours isn't the publisher's, whatever the chart is called.
    assert_eq!(runner["sources"][0]["copy"], "other");
    assert_eq!(runner["official"]["repository"], "https://charts.gitlab.io");
    assert!(runner["managed_by"].is_null());

    let (_, p) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        json!({"name": "Build servers"}),
    )
    .await;
    let policy = p["id"].as_str().unwrap().to_string();
    let manage = |name: &str| {
        json!({"cluster": "k3s", "namespace": "ci", "name": name, "source_id": helm,
               "policy_id": policy, "wait_for_pods": "job.runner.gitlab.com/pod"})
    };
    let post = format!("{uri}/manage");
    let (s, v) = admin(&app, Method::POST, &post, manage("runner")).await;
    assert_eq!(s, StatusCode::CONFLICT, "an agent that can't do it: {v}");
    report("mdm", json!({"setting_types": ["linux.helm_release@1"]})).await;
    let (s, _) = admin(&app, Method::POST, &post, manage("nope")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let mut wrong = manage("traefik");
    wrong["namespace"] = json!("kube-system");
    let (s, v) = admin(&app, Method::POST, &post, wrong).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "another chart: {v}");
    // Not before staging has brought Helm: the device would have none to run (lab run 3, 23 Dec 2026).
    let (s, v) = admin(&app, Method::POST, &post, manage("runner")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "before Helm: {v}");
    assert!(v.to_string().contains("hasn't downloaded Helm"), "{v}");
    let program = mdm_core::helm_release::program();
    {
        let mut c = pool.acquire().await.unwrap();
        for f in &program.files {
            mdm_db::apps::register_blob(
                &mut c,
                DEFAULT_TENANT_ID,
                &f.sha256,
                f.size as i64,
                "application/octet-stream",
                Some("helm"),
                "test",
            )
            .await
            .unwrap();
        }
    }
    let (s, v) = admin(&app, Method::POST, &post, manage("runner")).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["chart_version"], "0.95.2");
    let (s, v) = admin(&app, Method::POST, &post, manage("runner")).await;
    assert_eq!(s, StatusCode::CONFLICT, "twice: {v}");

    let (s, v) = admin(
        &app,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        json!({"assignments": [{"policy_id": policy, "version": 1}]}),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let held = || async {
        let v = mdm_db::policies::versions(&pool, DEFAULT_TENANT_ID, policy.parse().unwrap())
            .await
            .unwrap();
        let e: Envelope = serde_json::from_value(v[0].envelope.clone()).unwrap();
        let p: Value =
            serde_json::from_slice(&mdm_core::envelope::unb64(&e.payload).unwrap()).unwrap();
        (v.len(), p["settings"][0]["value"].clone())
    };

    // An older approved version never takes the app back.
    let approve = |v: &'static str| {
        let app = app.clone();
        async move {
            let (s, b) = admin(
                &app,
                Method::POST,
                &format!("/api/v1/app-updates/sources/{helm}/versions/{v}/approve"),
                json!({"reason": "tested"}),
            )
            .await;
            assert!(s.is_success(), "{s} {b}");
        }
    };
    approve("0.94.0").await;
    w.engine(t0 + Duration::days(2)).await;
    assert_eq!(held().await.0, 1);

    approve("0.96.0").await;
    w.engine(t0 + Duration::days(3)).await;
    let (n, value) = held().await;
    assert_eq!(n, 2, "{value}");
    assert_eq!(
        value["helm"]["version"],
        program.version.as_str(),
        "{value}"
    );
    assert_eq!(
        value["helm"]["files"].as_array().map(Vec::len),
        Some(program.files.len()),
        "{value}"
    );
    assert_eq!(value["version"], "0.96.0");
    assert_eq!(value["wait_for_pods"], "job.runner.gitlab.com/pod");
    assert!(value["mdm"]["sha256"].is_string());
    assert!(value.get("allow_downgrade").is_none());
    let (_, v) = admin(&app, Method::GET, &uri, Value::Null).await;
    assert!(
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["managed_by"] == "helm-ci-runner"),
        "{v}"
    );
}
