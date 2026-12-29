// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Older agents against today's router (docs/design/versioned-apis-and-backward-compatibility.md;
//! docs/contracts/v1.md §12): the calls earlier releases make, kept in `older_agents/*.json`, are
//! sent again word for word through enrollment, sync, a command, a report, a new policy version
//! and inventory; and agents that offer other device API majors fall back to one this server has.
//!
//! The files were written from the released agents' source (each names it in `source`), not
//! captured from the network. Never change one to make a test pass: an agent of that release is
//! out there and still sends exactly this. Add a file when a release changes what its agent sends.
//! Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::api::{EnrollResponse, SyncResponse};
use mdm_core::envelope::{b64, Envelope, KeyManifest, TrustStore};
use mdm_core::keys::PayloadType;
use mdm_core::policy::{merge, Command, GroupManifest, PolicyRef, PolicyVersion};
use mdm_core::versions::{fallback_order, versions_response, DiscoveryDocument, FALLBACK_STATUSES};
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

const RECORDED: &[(&str, &str)] = &[
    (
        "desktop-26.12.15",
        include_str!("older_agents/desktop-26.12.15.json"),
    ),
    (
        "desktop-26.12.24",
        include_str!("older_agents/desktop-26.12.24.json"),
    ),
    (
        "android-26.12.24",
        include_str!("older_agents/android-26.12.24.json"),
    ),
];

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<String>,
) -> (StatusCode, HeaderMap, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn admin(app: &Router, method: Method, uri: &str, body: Option<Value>) -> Value {
    let auth = format!("Bearer {ADMIN}");
    let (s, _, v) = send(
        app,
        method,
        uri,
        &[("authorization", &auth)],
        body.map(|b| b.to_string()),
    )
    .await;
    assert!(s.is_success(), "{uri}: {s} {v}");
    v
}

/// The admin and the device router on one database, with signing set up (offline trust root,
/// policy and command key, manifest 1).
async fn server(pool: &PgPool) -> (Router, Router) {
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device =
        mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(pool)).with_kek(kek));
    let root = SigningKey::from_bytes(&[9; 32]);
    let v = admin(
        &api,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let k = admin(
            &api,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        kids.push(k["kid"].as_str().unwrap().to_string());
    }
    let draft = admin(&api, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    admin(
        &api,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    for kid in kids {
        admin(
            &api,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
    }
    (api, device)
}

/// A certificate request as the agents make it: the key stays on the device.
fn csr() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    rcgen::CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap()
}

/// One release's agent: its recorded calls and what it knows by now.
struct Older {
    name: &'static str,
    rec: Value,
    auth: String,
    /// Placeholders of the recorded bodies and paths, `{name}` -> value.
    vars: Vec<(&'static str, String)>,
}

impl Older {
    fn set(&mut self, name: &'static str, value: String) {
        self.vars.retain(|(n, _)| *n != name);
        self.vars.push((name, value));
    }

    fn fill(&self, text: &str) -> String {
        self.vars.iter().fold(text.to_string(), |t, (n, v)| {
            // Inside a JSON string: a PEM's line ends have to be escaped.
            let v = json!(v).to_string();
            t.replace(&format!("{{{n}}}"), &v[1..v.len() - 1])
        })
    }

    /// Make the recorded call `step`; `etag` as the agent sends it. Checks the status that agent
    /// asks for, the served version and every answer field it reads.
    async fn call(&self, app: &Router, step: &str, etag: Option<&str>) -> (HeaderMap, Value) {
        let rec = &self.rec[step];
        let (method, path) = match step {
            "sync" => (Method::GET, self.fill(rec["path"].as_str().unwrap())),
            _ => (Method::POST, format!("/device/v1/{step}")),
        };
        let mut headers = vec![("mdm-agent-version", self.rec["header"].as_str().unwrap())];
        if !self.auth.is_empty() {
            headers.push(("authorization", self.auth.as_str()));
        }
        if let Some(e) = etag {
            headers.push(("if-none-match", e));
        }
        let body = rec.get("body").map(|b| self.fill(&b.to_string()));
        let (s, h, v) = send(app, method, &path, &headers, body).await;
        let name = self.name;
        assert_eq!(h["mdm-api-version"], "1", "{name} {step}");
        if etag.is_some() && s == StatusCode::NOT_MODIFIED {
            return (h, Value::Null);
        }
        assert_eq!(
            u64::from(s.as_u16()),
            rec["status"].as_u64().unwrap(),
            "{name} {step}: {v}"
        );
        for f in rec["needs"].as_array().unwrap() {
            let f = f.as_str().unwrap();
            assert!(!v[f].is_null(), "{name} {step} needs `{f}`: {v}");
        }
        (h, v)
    }
}

/// What the agent does with a sync answer: check every signature and hash, then merge. Returns
/// the newest policy version among them and the merged hash it reports.
fn apply(
    name: &str,
    trust: &mut TrustStore,
    r: &SyncResponse,
    platform: Platform,
) -> (i64, String) {
    let now = Utc::now();
    for m in &r.key_manifests {
        trust.accept_manifest(m).unwrap();
    }
    let refs: Vec<PolicyRef> = r
        .group_manifests
        .iter()
        .flat_map(|e| trust.open::<GroupManifest>(e, now).unwrap().policies)
        .collect();
    let policies: Vec<PolicyVersion> = r
        .policies
        .iter()
        .map(|e| {
            let p: PolicyVersion = trust.open(e, now).unwrap();
            let sha256 = e.payload_sha256().unwrap();
            assert!(
                refs.iter()
                    .any(|x| x.policy_id == p.policy_id && x.sha256 == sha256),
                "{name}: the policy's bytes match the group manifest"
            );
            p
        })
        .collect();
    let merged = merge(&refs, &policies, platform);
    assert!(!merged.settings.is_empty(), "{name}: the setting arrives");
    (
        policies.iter().map(|p| p.version).max().unwrap(),
        merged.sha256().unwrap(),
    )
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn recorded_calls_of_older_agents_still_work(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let (api, device) = server(&pool).await;
    for &(name, text) in RECORDED {
        let rec: Value = serde_json::from_str(text).unwrap();
        let platform: Platform = serde_json::from_value(rec["platform"].clone()).unwrap();
        let setting = |n: u32| match platform {
            Platform::Android => {
                json!({"type": "android.restrictions@1", "value": {"cameraDisabled": n == 1}})
            }
            _ => {
                json!({"type": "linux.sysctl@1", "value": {"values": {"kernel.kptr_restrict": n}}})
            }
        };

        // A group of its own with one policy.
        let g = admin(
            &api,
            Method::POST,
            "/api/v1/device-groups",
            Some(json!({"name": name})),
        )
        .await;
        let group = g["id"].as_str().unwrap().to_string();
        let p = admin(
            &api,
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name": name})),
        )
        .await;
        let policy = p["id"].as_str().unwrap().to_string();
        for n in [1, 2] {
            let v = admin(
                &api,
                Method::POST,
                &format!("/api/v1/policies/{policy}/versions"),
                Some(json!({"settings": [setting(n)]})),
            )
            .await;
            assert_eq!(v["version"], n);
        }
        let assign = |version: i64| {
            let body =
                json!({"assignments": [{"policy_id": policy, "version": version, "priority": 10}]});
            let uri = format!("/api/v1/device-groups/{group}/policies");
            let api = api.clone();
            async move { admin(&api, Method::PUT, &uri, Some(body)).await }
        };
        assign(1).await;
        let tok = admin(
            &api,
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(json!({"platform": rec["platform"], "device_group_id": group})),
        )
        .await;

        let mut a = Older {
            name,
            rec,
            auth: String::new(),
            vars: vec![],
        };
        a.set("token", tok["token"].as_str().unwrap().to_string());
        a.set("now", Utc::now().to_rfc3339());
        a.set("csr", csr());

        // Enrollment, and the trust the agent takes from it.
        let (_, v) = a.call(&device, "enroll", None).await;
        let e: EnrollResponse = serde_json::from_value(v).unwrap();
        a.auth = format!("Bearer {}", e.device_credential);
        let mut trust = TrustStore::new(e.tenant_id, e.trust_roots.clone());
        assert!(trust
            .accept_manifest(e.key_manifest.as_ref().unwrap())
            .unwrap());
        a.set("km", trust.manifest_version().to_string());

        // Its policy, and nothing new the second time.
        let (h, v) = a.call(&device, "sync", None).await;
        let etag = h[header::ETAG].to_str().unwrap().to_string();
        let r: SyncResponse = serde_json::from_value(v).unwrap();
        let (version, sha256) = apply(name, &mut trust, &r, platform);
        assert_eq!(version, 1, "{name}");
        let (_, v) = a.call(&device, "sync", Some(&etag)).await;
        assert!(v.is_null(), "{name}: 304 for an unchanged policy");

        // A command, delivered until it is acknowledged.
        let cmd = admin(
            &api,
            Method::POST,
            &format!("/api/v1/devices/{}/commands", e.device_id),
            Some(json!({"type": "sync"})),
        )
        .await;
        let (_, v) = a.call(&device, "sync", Some(&etag)).await;
        let r: SyncResponse = serde_json::from_value(v).unwrap();
        let c: Command = trust.open(&r.commands[0], Utc::now()).unwrap();
        assert_eq!(cmd["id"], c.command_id.to_string(), "{name}");
        a.set("command_id", c.command_id.to_string());
        let (_, v) = a.call(&device, "acks", None).await;
        assert_eq!(v["accepted"], 1, "{name}");

        // The report counts.
        a.set("merged_sha256", sha256.clone());
        a.call(&device, "reports", None).await;
        let d = admin(
            &api,
            Method::GET,
            &format!("/api/v1/devices/{}", e.device_id),
            None,
        )
        .await;
        assert_eq!(d["compliance"], "compliant", "{name}");
        assert_eq!(d["agent_version"], a.rec["agent"], "{name}");

        // A new policy version reaches it too, and the old command is gone.
        assign(2).await;
        let (_, v) = a.call(&device, "sync", Some(&etag)).await;
        let r: SyncResponse = serde_json::from_value(v).unwrap();
        assert!(r.commands.is_empty(), "{name}");
        let (version, newer) = apply(name, &mut trust, &r, platform);
        assert_eq!(version, 2, "{name}");
        assert_ne!(newer, sha256, "{name}");

        // Inventory.
        let (_, v) = a.call(&device, "inventory", None).await;
        assert_eq!(v["changed"].as_array().unwrap().len(), 2, "{name}: {v}");
    }
    assert_eq!(
        mdm_db::audit::verify_chain(&pool, DEFAULT_TENANT_ID)
            .await
            .unwrap(),
        None
    );
}

/// Contract §8: on `404`, `410` or `426` an agent tries its next lower version. No released agent
/// knows more than v1, so this walks the order `mdm_core::versions` gives one that does.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn agents_fall_back_to_a_version_this_server_has(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let (api, device) = server(&pool).await;
    let tok = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux"})),
    )
    .await;
    let (s, _, e) = send(
        &device,
        Method::POST,
        "/device/v1/enroll",
        &[],
        Some(json!({"token": tok["token"], "platform": "linux"}).to_string()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let auth = format!("Bearer {}", e["device_credential"].as_str().unwrap());

    // What discovery answers: the highest major both have, none when there is none, and none for
    // an agent that doesn't say (it then uses the one it enrolled with).
    for (header, selected) in [
        (Some("26.12.15; device-api=1"), Some(1)),
        (Some("27.6.1; device-api=2,1"), Some(1)),
        (Some("29.1.1; device-api=v4, v3, v1; future=x"), Some(1)),
        (Some("29.1.1; device-api=4,3"), None),
        (Some("26.12.15"), None),
        (Some(";;device-api="), None),
        (None, None),
    ] {
        let headers: Vec<(&str, &str)> = header
            .map(|h| ("mdm-agent-version", h))
            .into_iter()
            .collect();
        let (s, _, v) = send(&device, Method::GET, "/device/discovery", &headers, None).await;
        assert_eq!(s, StatusCode::OK, "{header:?}");
        let d: DiscoveryDocument = serde_json::from_value(v).unwrap();
        assert_eq!(d.selected_device_api, selected, "{header:?}");
        assert!(
            d.device_api.versions.iter().any(|v| v.version == 1),
            "v1 is served while agents of it are out there"
        );
    }

    // Without discovery the agent starts at its own newest and walks down. A major the server
    // doesn't have must answer with a status that means "try lower", never 401 or 5xx: a 401
    // would start certificate recovery instead.
    let unknown = versions_response("/device", &[], &[]);
    let order = fallback_order(&[3, 2, 1], &unknown, 1);
    assert_eq!(order, [3, 2, 1]);
    let mut served = None;
    for v in order {
        let (s, h, body) = send(
            &device,
            Method::GET,
            &format!("/device/v{v}/sync?km=0"),
            &[
                ("authorization", auth.as_str()),
                ("mdm-agent-version", "28.1.1; device-api=3,2,1"),
            ],
            None,
        )
        .await;
        if FALLBACK_STATUSES.contains(&s.as_u16()) {
            continue;
        }
        assert_eq!(s, StatusCode::OK, "v{v}: {body}");
        assert_eq!(h["mdm-api-version"], v.to_string().as_str());
        // Nothing marks v1 as going away while it is the only one.
        assert!(!h.contains_key("deprecation") && !h.contains_key("sunset"));
        served = Some(v);
        break;
    }
    assert_eq!(served, Some(1));

    // An agent that only knows majors this server lacks gets the same clear answer.
    for path in ["enroll", "sync", "recover/commands"] {
        let (s, _, _) = send(
            &device,
            Method::GET,
            &format!("/device/v9/{path}"),
            &[("authorization", auth.as_str())],
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{path}");
    }
}
