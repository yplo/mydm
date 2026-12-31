// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance profiles end to end (docs/contracts/v1.md §20): a profile published in a policy,
//! tested by the agent in its sync round, results stored and shown by the admin API, a test on
//! request, the profile checked at publish, and a device without results counted as "not
//! reporting". The OS is a `FakeSys`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::{agent, plugins, state::Store, sys::FakeSys};
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::policy::SettingState;
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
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
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let (_, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": mdm_core::envelope::b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (_, v) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for k in kids {
        admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{k}/activate"),
            None,
        )
        .await;
    }
}

fn profile(mode: &str, rules: Value) -> Value {
    json!({"type": "desktop.compliance_profile@1", "id": "cis", "value": {
        "mode": mode,
        "profile": {"id": "cis-linux-l1", "version": 3, "name": "CIS Linux L1", "rules": rules}
    }})
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn compliance_profile_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;

    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Linux servers"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-agent-compliance-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    sys.put("/proc/sys/net/ipv4/ip_forward", "1\n");
    sys.answer("dpkg-query -W -f=${Status}\t${Version} telnet", 1, "");
    let st = agent::enroll(
        &store,
        &sys,
        agent::EnrollArgs {
            server: server.clone(),
            token: t["token"].as_str().unwrap().into(),
            ca_sha256: None,
            detected: None,
            allow_http: true,
            reenroll: false,
        },
    )
    .await
    .unwrap();

    // Before any result the device counts as "not reporting", not as failing (rule 5).
    let (s, sum) = admin(&api, Method::GET, "/api/v1/compliance/summary", None).await;
    assert_eq!(s, StatusCode::OK, "{sum}");
    assert_eq!(sum["profiles"], json!([]));
    assert_eq!(
        sum["not_reporting"],
        json!([{"platform": "linux", "devices": 1}])
    );

    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Hardening"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let rules = json!([
        {"id": "ip_forward", "title": "IP forwarding off", "reference": "3.3.1",
         "check": {"type": "sysctl", "key": "net.ipv4.ip_forward", "expect": {"op": "equals", "value": 0}}},
        {"id": "telnet", "title": "telnet not installed",
         "check": {"type": "package", "name": "telnet", "installed": false}}
    ]);

    // The server checks the profile beyond the schema: duplicate rule ids are refused.
    let mut dup = rules.clone();
    dup.as_array_mut().unwrap().push(rules[0].clone());
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [profile("audit", dup)]})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("duplicate rule id"), "{v}");

    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [profile("audit", rules.clone())]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;

    let plugins = plugins::all();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let s = r
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.compliance_profile@1")
        .unwrap();
    // Audit mode reports what fails; the device stays compliant.
    assert_eq!(s.state, SettingState::Compliant, "{:?}", s.detail);
    assert_eq!(
        s.detail.as_deref(),
        Some("test only: score 50%, 1 rule failing")
    );
    // Audit mode changed nothing.
    assert_eq!(
        sys.file("/proc/sys/net/ipv4/ip_forward").as_deref(),
        Some("1\n")
    );

    let dev = st.device_id;
    let (_, res) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/compliance/results?device_id={dev}&setting_id=cis"),
        None,
    )
    .await;
    assert_eq!(res["items"][0]["state"], "test_only", "{res}");
    assert_eq!(res["items"][0]["score"], 50);
    assert_eq!(res["items"][0]["profile_id"], "cis-linux-l1");
    let rules_out = res["rules"].as_array().unwrap();
    assert_eq!(rules_out.len(), 2, "{res}");
    let ip = rules_out
        .iter()
        .find(|r| r["rule_id"] == "ip_forward")
        .unwrap();
    assert_eq!(
        (ip["outcome"].as_str(), ip["actual"].as_str()),
        (Some("fail"), Some("1"))
    );

    let (_, fr) = admin(
        &api,
        Method::GET,
        "/api/v1/compliance/failing-rules?profile_id=cis-linux-l1",
        None,
    )
    .await;
    assert_eq!(fr["items"].as_array().unwrap().len(), 1, "{fr}");
    assert_eq!(fr["items"][0]["rule_id"], "ip_forward");
    assert_eq!(fr["items"][0]["devices"], 1);
    assert_eq!(fr["items"][0]["profile_id"], "cis-linux-l1");
    assert_eq!(fr["items"][0]["reporting"], 1);
    assert_eq!(fr["not_reporting"], json!([]));
    // Across every profile, by platform: the same rule; another platform has none.
    let (_, all) = admin(
        &api,
        Method::GET,
        "/api/v1/compliance/failing-rules?platform=linux",
        None,
    )
    .await;
    assert_eq!(all["items"][0]["rule_id"], "ip_forward", "{all}");
    let (_, win) = admin(
        &api,
        Method::GET,
        "/api/v1/compliance/failing-rules?platform=windows",
        None,
    )
    .await;
    assert_eq!(win["items"], json!([]), "{win}");
    // The device behind the rule, with what it found.
    let (_, behind) = admin(
        &api,
        Method::GET,
        "/api/v1/compliance/failing-rules/devices?rule_id=ip_forward",
        None,
    )
    .await;
    assert_eq!(behind["items"].as_array().unwrap().len(), 1, "{behind}");
    assert_eq!(behind["items"][0]["device_id"], dev.to_string());
    assert_eq!(behind["items"][0]["platform"], "linux");
    let (_, sum) = admin(&api, Method::GET, "/api/v1/compliance/summary", None).await;
    assert_eq!(sum["profiles"][0]["test_only"], 1, "{sum}");
    assert_eq!(sum["profiles"][0]["non_compliant"], 0, "{sum}");
    assert_eq!(sum["not_reporting"], json!([]));

    // Fixed by hand; the next round doesn't test again until due...
    sys.put("/proc/sys/net/ipv4/ip_forward", "0\n");
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    let s = r
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.compliance_profile@1")
        .unwrap();
    assert_eq!(
        s.detail.as_deref(),
        Some("test only: score 50%, 1 rule failing"),
        "the last result until the next test"
    );

    // ...but `compliance_check` makes it test in the round that receives it.
    let (s, c) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/commands"),
        Some(json!({"type": "compliance_check", "params": {"setting_id": "cis"}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let s = r
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.compliance_profile@1")
        .unwrap();
    assert_eq!(s.state, SettingState::Compliant, "{:?}", s.detail);
    let (_, res) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/compliance/results?device_id={dev}&setting_id=cis&outcome=fail"),
        None,
    )
    .await;
    assert_eq!(res["items"][0]["state"], "compliant", "{res}");
    assert_eq!(res["rules"], json!([]));

    // Only rows that changed are history: two distinct results so far.
    let n: i64 = sqlx::query_scalar("SELECT count(DISTINCT checked_at) FROM compliance_results")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 2);

    // The same failing rule in enforce mode makes the device non-compliant.
    sys.put("/proc/sys/net/ipv4/ip_forward", "1\n");
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [profile("enforce", rules)]})),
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
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let s = r
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.compliance_profile@1")
        .unwrap();
    assert_eq!(s.state, SettingState::Failed, "{:?}", s.detail);
    assert_eq!(
        s.detail.as_deref(),
        Some("score 50%, 1 rule failing; 1 failing rule without an automatic fix")
    );
    let (_, sum) = admin(&api, Method::GET, "/api/v1/compliance/summary", None).await;
    assert_eq!(sum["profiles"][0]["non_compliant"], 1, "{sum}");
    assert_eq!(sum["profiles"][0]["test_only"], 0, "{sum}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Compliance by framework (PLAN.md, "Compliance configuration", Microsoft security baselines):
/// rules carry framework references, the fleet view counts devices passing, failing and not
/// reporting per framework release, lists failing controls, and shows a device's expected and
/// found values. A device that reports nothing is "not reporting", never failing (rule 5).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn compliance_by_framework(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Servers"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let mut devices = vec![];
    for _ in 0..2 {
        let (_, t) = admin(
            &api,
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(json!({"platform": "linux", "device_group_id": gid})),
        )
        .await;
        let dir =
            std::env::temp_dir().join(format!("mdm-agent-framework-{}", uuid::Uuid::new_v4()));
        let store = Store::new(&dir);
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/proc/sys/net/ipv4/ip_forward", "1\n");
        sys.put("/proc/sys/kernel/randomize_va_space", "2\n");
        let st = agent::enroll(
            &store,
            &sys,
            agent::EnrollArgs {
                server: server.clone(),
                token: t["token"].as_str().unwrap().into(),
                ca_sha256: None,
                detected: None,
                allow_http: true,
                reenroll: false,
            },
        )
        .await
        .unwrap();
        devices.push((dir, store, sys, st.device_id));
    }
    let rules = json!([
        {"id": "ip_forward", "title": "IP forwarding off",
         "check": {"type": "sysctl", "key": "net.ipv4.ip_forward", "expect": {"op": "equals", "value": 0}},
         "references": [{"framework": "test_baseline", "id": "Release 1 / net.ipv4.ip_forward"},
                        {"framework": "nist_800_53r5", "id": "SC-7"}]},
        {"id": "aslr", "title": "ASLR on",
         "check": {"type": "sysctl", "key": "kernel.randomize_va_space", "expect": {"op": "equals", "value": 2}},
         "references": [{"framework": "test_baseline", "id": "Release 1 / kernel.randomize_va_space"}]}
    ]);
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Baseline"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let setting = json!({"type": "desktop.compliance_profile@1", "id": "base", "value": {
        "mode": "audit",
        "profile": {"id": "test-baseline", "version": 1, "name": "Test baseline",
                    "benchmark": {"title": "Test baseline", "version": "release 1"}, "rules": rules}}});
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [setting]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;

    // Nobody reported yet: both devices "not reporting" for each framework.
    let (s, f) = admin(&api, Method::GET, "/api/v1/compliance/frameworks", None).await;
    assert_eq!(s, StatusCode::OK, "{f}");
    let row = |f: &Value, fw: &str| {
        f["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["framework"] == fw)
            .cloned()
            .unwrap_or(Value::Null)
    };
    assert_eq!(row(&f, "test_baseline")["not_reporting"], 2, "{f}");
    assert_eq!(row(&f, "test_baseline")["failing"], 0, "{f}");

    // Only the first device runs a round: ip_forward fails, ASLR passes.
    let plugins = plugins::all();
    let (_, store, sys, dev) = &devices[0];
    let r = agent::round(store, sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let (_, f) = admin(&api, Method::GET, "/api/v1/compliance/frameworks", None).await;
    let tb = row(&f, "test_baseline");
    assert_eq!(tb["release"], "Test baseline release 1");
    assert_eq!(
        (
            tb["devices"].as_i64(),
            tb["failing"].as_i64(),
            tb["passing"].as_i64()
        ),
        (Some(1), Some(1), Some(0)),
        "{f}"
    );
    assert_eq!(
        tb["not_reporting"], 1,
        "the silent device is not reporting, not failing: {f}"
    );
    assert_eq!(
        (tb["controls"].as_i64(), tb["failing_controls"].as_i64()),
        (Some(2), Some(1))
    );
    assert_eq!(row(&f, "nist_800_53r5")["failing"], 1, "{f}");

    let (_, c) = admin(
        &api,
        Method::GET,
        "/api/v1/compliance/frameworks/test_baseline",
        None,
    )
    .await;
    let items = c["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "failing only by default: {c}");
    assert_eq!(items[0]["ref_id"], "Release 1 / net.ipv4.ip_forward");
    assert_eq!(items[0]["failing"], 1);
    assert_eq!(items[0]["rule_ids"], json!(["ip_forward"]));
    let (_, c) = admin(
        &api,
        Method::GET,
        "/api/v1/compliance/frameworks/test_baseline?failing=false",
        None,
    )
    .await;
    assert_eq!(c["items"].as_array().unwrap().len(), 2, "{c}");

    let (s, d) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/compliance/frameworks/test_baseline?device_id={dev}&failing=false"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    let first = &d["items"][0];
    assert_eq!(first["outcome"], "fail", "failing first: {d}");
    assert_eq!(first["actual"], "1");
    assert_eq!(first["expected"], r#"{"op":"equals","value":0}"#);
    assert_eq!(d["items"].as_array().unwrap().len(), 2);

    // Fixed and tested again: the device passes.
    sys.put("/proc/sys/net/ipv4/ip_forward", "0\n");
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/commands"),
        Some(json!({"type": "compliance_check", "params": {"setting_id": "base"}})),
    )
    .await;
    agent::round(store, sys, &plugins).await.unwrap();
    let (_, f) = admin(&api, Method::GET, "/api/v1/compliance/frameworks", None).await;
    let tb = row(&f, "test_baseline");
    assert_eq!(
        (tb["passing"].as_i64(), tb["failing"].as_i64()),
        (Some(1), Some(0)),
        "{f}"
    );

    // The index is filled for versions published before it existed, too.
    sqlx::query("DELETE FROM compliance_rule_refs")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM compliance_ref_indexed")
        .execute(&pool)
        .await
        .unwrap();
    assert!(mdm_db::compliance_refs::backfill(&pool).await.unwrap() >= 1);
    let (_, f) = admin(&api, Method::GET, "/api/v1/compliance/frameworks", None).await;
    assert_eq!(row(&f, "test_baseline")["passing"], 1, "{f}");
    for (dir, ..) in devices {
        let _ = std::fs::remove_dir_all(dir);
    }
}
