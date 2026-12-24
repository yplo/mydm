// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Install plans (docs/contracts/v1.md §38): a device's plan is answered with a `plan_approval`
//! signed by the command key that verifies against the trust root for this device, nonce and
//! policy only; an item its policy names is approved, one it doesn't name is held, a stale
//! policy hash holds everything, a revoked update approval holds the update, an agent version
//! nobody released is held, malformed plans are refused, and the latest plan is kept per device.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, Envelope, KeyManifest, RootKey, TrustStore};
use mdm_core::install_plan::{
    self, decide, Answer, HoldReason, InstallPlanSetting, Kind, Mode, Outcome, PlanItem,
    PlanRequest, PlanResponse,
};
use mdm_core::keys::{KeyStatus, PayloadType};
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const UPDATE: &str = "6c3e1a2b-0000-4000-8000-00000000c0de";

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Vec<u8>>,
    ct: &str,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(b) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, ct)
            .body(Body::from(b))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn admin(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    call(
        app,
        method,
        uri,
        Some(ADMIN),
        body.map(|b| b.to_string().into_bytes()),
        "application/json",
    )
    .await
}

/// Trust root, policy and command keys, manifest 1 signed by the root, keys active.
async fn signing(app: &Router, root: &SigningKey) -> TrustStore {
    let (_, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (s, k) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{k}");
        kids.push(k["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, root, &m).unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        let (s, v) = admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert!(s.is_success(), "{v}");
    }
    let mut trust = TrustStore::new(
        DEFAULT_TENANT_ID,
        vec![RootKey {
            kid: root_kid,
            alg: "ed25519".into(),
            public_key: b64(root.verifying_key().as_bytes()),
            status: KeyStatus::Active,
        }],
    );
    assert!(trust.accept_manifest(&env).unwrap());
    trust
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn install_plans_narrow_what_the_policy_allows(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-plans-test-{}", Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(store.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(store),
    );
    let trust = signing(&api, &SigningKey::from_bytes(&[9; 32])).await;

    // An installer in the content store and a policy that names it, with the check on.
    let (s, b) = call(
        &api,
        Method::POST,
        "/api/v1/content",
        Some(ADMIN),
        Some(b"MZ installer".to_vec()),
        "application/octet-stream",
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let sha = b["sha256"].as_str().unwrap().to_string();
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Office"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Apps"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [
            {"type": "desktop.applications@1", "id": "tool", "value": {
                "name": "Tool", "action": "install", "format": "exe", "version": "2.0",
                "install_args": ["/S"], "mdm": {"sha256": sha, "size": 12}}},
            {"type": "mdm.install_plan@1", "value": {"mode": "prefer", "approval_hours": 2}}
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, eff) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/device-groups/{gid}/effective-policy?platform=windows"),
        None,
    )
    .await;
    let merged = eff["sha256"].as_str().unwrap().to_string();

    // Enroll a Windows device into the group.
    let (_, tok) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "windows", "device_group_id": gid})),
    )
    .await;
    let (s, e) = call(
        &device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(
            json!({"token": tok["token"], "platform": "windows", "hostname": "pc-01"})
                .to_string()
                .into_bytes(),
        ),
        "application/json",
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let dev: Uuid = e["device_id"].as_str().unwrap().parse().unwrap();
    let cred = e["device_credential"].as_str().unwrap().to_string();

    // What the merged policy names, as the agent computes it.
    let settings: Vec<mdm_core::policy::Setting> = serde_json::from_value(
        Value::Array(
            eff["settings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| json!({"type": s["type"], "id": s["id"], "value": s["value"], "scope": s["scope"]}))
                .collect(),
        ),
    )
    .unwrap();
    let setting = InstallPlanSetting::from_settings(&settings);
    assert_eq!(setting.mode, Mode::Prefer);
    let named = install_plan::named_items(&settings);
    assert_eq!(named.len(), 1, "{named:?}");
    let tool = named[0].clone();
    assert_eq!(
        (tool.kind, tool.version.as_deref()),
        (Kind::App, Some("2.0"))
    );

    let plan = |items: Vec<PlanItem>, hash: &str, nonce: u8| PlanRequest {
        v: 1,
        nonce: b64(&[nonce; 16]),
        merged_policy_sha256: hash.to_string(),
        items,
    };
    let ask = |req: PlanRequest| {
        let device = device.clone();
        let cred = cred.clone();
        async move {
            call(
                &device,
                Method::POST,
                install_plan::PATH,
                Some(&cred),
                Some(serde_json::to_vec(&req).unwrap()),
                "application/json",
            )
            .await
        }
    };
    let other = PlanItem {
        kind: Kind::App,
        id: "tool".into(),
        version: Some("3.0".into()),
        sha256: Some("cd".repeat(32)),
        size: None,
    };
    let update = PlanItem {
        kind: Kind::OsUpdate,
        id: UPDATE.into(),
        version: None,
        sha256: None,
        size: None,
    };
    let agent = PlanItem {
        kind: Kind::Agent,
        id: "msi-x86_64".into(),
        version: Some("99.1.1".into()),
        sha256: Some("ef".repeat(32)),
        size: Some(1),
    };

    // Named item approved; another version, an update the policy doesn't list and an agent
    // release nobody made are held.
    let req = plan(
        vec![tool.clone(), other.clone(), update.clone(), agent.clone()],
        &merged,
        1,
    );
    let (s, v) = ask(req.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r: PlanResponse = serde_json::from_value(v).unwrap();
    assert_eq!(r.approval.payload_type, PayloadType::PlanApproval);
    let now = chrono::Utc::now();
    let a = install_plan::verify(&trust, &r.approval, dev, &req, now).unwrap();
    assert_eq!(a.approved, vec![tool.clone()]);
    let reason = |i: &PlanItem| a.held.iter().find(|h| h.item == *i).map(|h| h.reason);
    assert_eq!(reason(&other), Some(HoldReason::NotInPolicy));
    assert_eq!(reason(&update), Some(HoldReason::NotInPolicy));
    assert_eq!(reason(&agent), Some(HoldReason::NotApproved));
    assert!(
        (a.expires_at - a.issued_at).num_minutes() == 120,
        "approval_hours from the policy"
    );
    assert_eq!(
        decide(&setting, &Answer::Verified(&a), &tool, false),
        Outcome::Install
    );
    assert!(matches!(
        decide(&setting, &Answer::Verified(&a), &other, false),
        Outcome::Hold { .. }
    ));
    // Bound to this device, nonce and time.
    assert!(install_plan::verify(&trust, &r.approval, Uuid::new_v4(), &req, now).is_err());
    assert!(install_plan::verify(
        &trust,
        &r.approval,
        dev,
        &plan(req.items.clone(), &merged, 2),
        now
    )
    .is_err());
    assert!(install_plan::verify(
        &trust,
        &r.approval,
        dev,
        &req,
        now + chrono::Duration::hours(3)
    )
    .is_err());

    // A stale policy hash holds everything.
    let req = plan(vec![tool.clone()], &"00".repeat(32), 3);
    let (_, v) = ask(req.clone()).await;
    let r: PlanResponse = serde_json::from_value(v).unwrap();
    let a = install_plan::verify(&trust, &r.approval, dev, &req, chrono::Utc::now()).unwrap();
    assert!(a.approved.is_empty());
    assert_eq!(a.held[0].reason, HoldReason::StalePolicy);

    // Malformed plans are refused; no credential is the quiet 404.
    let mut bad = plan(vec![tool.clone(), tool.clone()], &merged, 4);
    assert_eq!(ask(bad.clone()).await.0, StatusCode::BAD_REQUEST);
    bad.items = vec![];
    assert_eq!(ask(bad).await.0, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &device,
        Method::POST,
        install_plan::PATH,
        None,
        Some(serde_json::to_vec(&req).unwrap()),
        "application/json",
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // A Windows update named by the policy: approved while its shared approval stands, held
    // once the approval is revoked.
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [
            {"type": "desktop.applications@1", "id": "tool", "value": {
                "name": "Tool", "action": "install", "format": "exe", "version": "2.0",
                "install_args": ["/S"], "mdm": {"sha256": sha, "size": 12}}},
            {"type": "windows.updates@1", "value": {"mdm": {"sha256": sha, "size": 12},
                "install": [{"update_id": UPDATE, "files": [{"name": "windows11.0-kb1.msu", "sha256": sha}]}]}},
            {"type": "mdm.install_plan@1", "value": {"mode": "require"}}
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 2, "priority": 10}]})),
    )
    .await;
    let (_, eff) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/device-groups/{gid}/effective-policy?platform=windows"),
        None,
    )
    .await;
    let merged = eff["sha256"].as_str().unwrap().to_string();
    let gid: Uuid = gid.parse().unwrap();
    sqlx::query(
        "INSERT INTO update_approvals (id, tenant_id, item_kind, item_id, group_id, action, approved_by)
         VALUES ($1, $2, 'os_update', $3, $4, 'install', 'test')",
    )
    .bind(Uuid::new_v4())
    .bind(DEFAULT_TENANT_ID)
    .bind(UPDATE)
    .bind(gid)
    .execute(&pool)
    .await
    .unwrap();
    let req = plan(vec![update.clone()], &merged, 5);
    let (_, v) = ask(req.clone()).await;
    let r: PlanResponse = serde_json::from_value(v).unwrap();
    let a = install_plan::verify(&trust, &r.approval, dev, &req, chrono::Utc::now()).unwrap();
    assert_eq!(a.approved, vec![update.clone()], "{:?}", a.held);
    assert_eq!(
        (a.expires_at - a.issued_at).num_hours(),
        24,
        "default approval_hours"
    );
    sqlx::query(
        "UPDATE update_approvals SET revoked_at = now(), revoked_by = 'test' WHERE item_id = $1",
    )
    .bind(UPDATE)
    .execute(&pool)
    .await
    .unwrap();
    let req = plan(vec![update.clone()], &merged, 6);
    let (_, v) = ask(req.clone()).await;
    let r: PlanResponse = serde_json::from_value(v).unwrap();
    let a = install_plan::verify(&trust, &r.approval, dev, &req, chrono::Utc::now()).unwrap();
    assert_eq!(a.held[0].reason, HoldReason::ApprovalRevoked);

    // The latest plan is kept, one row per device.
    let (n, held): (i64, Value) = sqlx::query_as(
        "SELECT count(*) OVER (), held FROM device_install_plans WHERE device_id = $1",
    )
    .bind(dev)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    assert_eq!(held[0]["reason"], "approval_revoked");
    let (s, v) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{dev}/install-plan"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["held"][0]["reason"], "approval_revoked");
    assert_eq!(v["merged_policy_sha256"], merged);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A Linux driver package is installed only while its driver approval stands: the plan check
/// itself holds one without an approval (also one written into a policy by hand) and one whose
/// approval was revoked (docs/design/driver-updates-on-every-platform.md).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn driver_packages_need_their_approval(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-plans-drv-{}", Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(store.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(store),
    );
    let trust = signing(&api, &SigningKey::from_bytes(&[9; 32])).await;

    let (s, b) = call(
        &api,
        Method::POST,
        "/api/v1/content",
        Some(ADMIN),
        Some(b"!<arch>\ndebian-binary".to_vec()),
        "application/octet-stream",
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let sha = b["sha256"].as_str().unwrap().to_string();
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Workstations"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Drivers by hand"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let feed = Uuid::new_v4();
    let approval = format!("pkg:{feed}:nvidia-driver-550:550.120-1");
    let driver = |extra: Value| {
        let mut mdm = json!({"sha256": sha, "size": 21});
        if let Some(o) = extra.as_object() {
            for (k, v) in o {
                mdm[k] = v.clone();
            }
        }
        json!({"type": "desktop.driver_package@1", "id": "driver-pkg-nvidia-driver-550",
            "platforms": ["linux"], "value": {
            "name": "nvidia-driver-550", "action": "install", "format": "deb",
            "version": "550.120-1", "package_name": "nvidia-driver-550",
            "hardware": ["pci:v000010DEd00002684sv*"], "mdm": mdm}})
    };
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [
            driver(json!({"approval": approval})),
            {"type": "mdm.install_plan@1", "value": {"mode": "require"}}
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let effective = |gid: String| {
        let api = api.clone();
        async move {
            let (_, eff) = admin(
                &api,
                Method::GET,
                &format!("/api/v1/device-groups/{gid}/effective-policy?platform=linux"),
                None,
            )
            .await;
            let settings: Vec<mdm_core::policy::Setting> = serde_json::from_value(Value::Array(
                eff["settings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| json!({"type": s["type"], "id": s["id"], "value": s["value"], "scope": s["scope"]}))
                    .collect(),
            ))
            .unwrap();
            (eff["sha256"].as_str().unwrap().to_string(), settings)
        }
    };
    let (merged, settings) = effective(gid.clone()).await;
    let named = install_plan::named_items(&settings);
    assert_eq!(named.len(), 1, "{named:?}");
    let item = named[0].clone();
    assert_eq!(
        (item.kind, item.id.as_str()),
        (Kind::Driver, approval.as_str())
    );

    let (_, tok) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let (s, e) = call(
        &device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(
            json!({"token": tok["token"], "platform": "linux", "hostname": "ws-01"})
                .to_string()
                .into_bytes(),
        ),
        "application/json",
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let dev: Uuid = e["device_id"].as_str().unwrap().parse().unwrap();
    let cred = e["device_credential"].as_str().unwrap().to_string();
    let ask = |items: Vec<PlanItem>, merged: String, nonce: u8| {
        let device = device.clone();
        let cred = cred.clone();
        let trust = &trust;
        async move {
            let req = PlanRequest {
                v: 1,
                nonce: b64(&[nonce; 16]),
                merged_policy_sha256: merged,
                items,
            };
            let (s, v) = call(
                &device,
                Method::POST,
                install_plan::PATH,
                Some(&cred),
                Some(serde_json::to_vec(&req).unwrap()),
                "application/json",
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{v}");
            let r: PlanResponse = serde_json::from_value(v).unwrap();
            install_plan::verify(trust, &r.approval, dev, &req, chrono::Utc::now()).unwrap()
        }
    };

    // Named by the policy, but nobody approved it: held by the plan check.
    let a = ask(vec![item.clone()], merged.clone(), 1).await;
    assert!(a.approved.is_empty(), "{a:?}");
    assert_eq!(a.held[0].reason, HoldReason::NotApproved);

    // Approved for the group: it goes.
    let group: Uuid = gid.parse().unwrap();
    sqlx::query(
        "INSERT INTO update_approvals (id, tenant_id, item_kind, item_id, group_id, action, approved_by)
         VALUES ($1, $2, 'driver', $3, $4, 'install', 'test')",
    )
    .bind(Uuid::new_v4())
    .bind(DEFAULT_TENANT_ID)
    .bind(&approval)
    .bind(group)
    .execute(&pool)
    .await
    .unwrap();
    let a = ask(vec![item.clone()], merged.clone(), 2).await;
    assert_eq!(a.approved, vec![item.clone()], "{:?}", a.held);

    // Revoked: held again, though the policy still names it.
    sqlx::query(
        "UPDATE update_approvals SET revoked_at = now(), revoked_by = 'test' WHERE item_id = $1",
    )
    .bind(&approval)
    .execute(&pool)
    .await
    .unwrap();
    let a = ask(vec![item.clone()], merged.clone(), 3).await;
    assert!(a.approved.is_empty(), "{a:?}");
    assert_eq!(a.held[0].reason, HoldReason::ApprovalRevoked);

    // Written into a policy by hand without an approval: never approved by the plan check.
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [
            driver(json!({})),
            {"type": "mdm.install_plan@1", "value": {"mode": "require"}}
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 2, "priority": 10}]})),
    )
    .await;
    let (merged, settings) = effective(gid.clone()).await;
    let named = install_plan::named_items(&settings);
    assert_eq!(named[0].id, "pkg:nvidia-driver-550:550.120-1", "{named:?}");
    let a = ask(named.clone(), merged, 4).await;
    assert!(a.approved.is_empty(), "{a:?}");
    assert_eq!(a.held[0].reason, HoldReason::NotApproved);
    let _ = std::fs::remove_dir_all(&dir);
}
