// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance profiles on Android (docs/contracts/v1.md §55): what may be published, results that
//! reach the Compliance page, a phone with an older agent that stays compliant, and what a personal
//! phone must not tell being taken out whatever its agent sends.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const TYPE: &str = "android.compliance_profile@1";

async fn send(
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
            .body(Body::from(b.to_string())),
        None => r.body(Body::empty()),
    };
    let resp = app.clone().oneshot(r.unwrap()).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

struct Lab {
    api: Router,
    dev: Router,
    group: String,
    policy: String,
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
        let mut l = Lab {
            api: mdm_api::router(state),
            dev: mdm_device::router(mdm_device::AppState::new(pool).with_kek(kek)),
            group: String::new(),
            policy: String::new(),
        };
        l.signing().await;
        l.group = l
            .post("/api/v1/device-groups", json!({"name": "Phones"}))
            .await["id"]
            .as_str()
            .unwrap()
            .into();
        l.policy = l
            .post("/api/v1/policies", json!({"name": "Phone checks"}))
            .await["id"]
            .as_str()
            .unwrap()
            .into();
        l
    }

    async fn admin(&self, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        send(&self.api, m, uri, Some(ADMIN), body).await
    }

    async fn post(&self, uri: &str, body: Value) -> Value {
        let (s, v) = self.admin(Method::POST, uri, Some(body)).await;
        assert!(s.is_success(), "{uri}: {s} {v}");
        v
    }

    async fn get(&self, uri: &str) -> Value {
        let (s, v) = self.admin(Method::GET, uri, None).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {v}");
        v
    }

    async fn signing(&self) {
        let root = SigningKey::from_bytes(&[9; 32]);
        let root_kid = self
            .post(
                "/api/v1/key-manifests/trust-roots",
                json!({"public_key": b64(root.verifying_key().as_bytes())}),
            )
            .await["kid"]
            .as_str()
            .unwrap()
            .to_string();
        let mut kids = vec![];
        for role in ["policy", "command"] {
            let k = self.post("/api/v1/keys", json!({"role": role})).await;
            kids.push(k["kid"].as_str().unwrap().to_string());
        }
        let m: KeyManifest =
            serde_json::from_value(self.get("/api/v1/key-manifests/draft").await).unwrap();
        let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
        self.post("/api/v1/key-manifests", json!({"envelope": env}))
            .await;
        for kid in kids {
            self.post(&format!("/api/v1/keys/{kid}/activate"), json!({}))
                .await;
        }
    }

    async fn publish(&self, settings: Value) -> (StatusCode, Value) {
        self.admin(
            Method::POST,
            &format!("/api/v1/policies/{}/versions", self.policy),
            Some(json!({ "settings": settings })),
        )
        .await
    }

    /// A phone's (id, credential).
    async fn enroll(&self, mode: &str, serial: &str) -> (String, String) {
        let t = self
            .post(
                "/api/v1/enrollment-tokens",
                json!({"platform": "android", "management_mode": mode, "device_group_id": self.group}),
            )
            .await;
        let body = json!({"token": t["token"], "platform": "android", "management_mode": mode, "serial": serial});
        let (s, e) = send(
            &self.dev,
            Method::POST,
            "/device/v1/enroll",
            None,
            Some(body),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{e}");
        let text = |k: &str| e[k].as_str().unwrap().to_string();
        (text("device_id"), text("device_credential"))
    }

    async fn send_results(&self, credential: &str, report: &Value) {
        let (s, v) = send(
            &self.dev,
            Method::POST,
            "/device/v1/compliance/results",
            Some(credential),
            Some(json!({"setting_id": "checks", "report": report})),
        )
        .await;
        assert_eq!((s, &v), (StatusCode::OK, &json!({"accepted": true})));
    }

    /// The server's result of the one profile: state, score, and outcome and value per rule.
    async fn result(&self, device: &str) -> (Value, Value, Vec<(String, String, Value)>) {
        let r = self
            .get(&format!(
                "/api/v1/compliance/results?device_id={device}&setting_id=checks"
            ))
            .await;
        let items = r["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{r}");
        let rules = r["rules"].as_array().unwrap_or_else(|| panic!("{r}"));
        let rules = rules
            .iter()
            .map(|x| {
                let text = |k: &str| x[k].as_str().unwrap().to_string();
                (text("rule_id"), text("outcome"), x["actual"].clone())
            })
            .collect();
        (items[0]["state"].clone(), items[0]["score"].clone(), rules)
    }
}

fn rule(id: &str, check: Value) -> Value {
    json!({"id": id, "title": id, "check": check, "references": [{"framework": "cis", "id": "1.1"}]})
}

fn fact(fact: &str, expect: Value) -> Value {
    json!({"type": "android", "fact": fact, "expect": expect})
}

fn setting(rules: Value) -> Value {
    json!([{"type": TYPE, "id": "checks", "value": {"mode": "enforce",
        "profile": {"id": "phones", "version": 1, "name": "Phones", "rules": rules}}}])
}

fn rules() -> Value {
    let yes = json!({"op": "equals", "value": "yes"});
    let mut safe_boot = rule(
        "safe-boot",
        fact("restriction:safeBootDisabled", yes.clone()),
    );
    safe_boot["remediation"] =
        json!({"setting_type": "android.restrictions@1", "value": {"safeBootDisabled": true}});
    json!([
        rule(
            "patch",
            fact("os.patch_age_days", json!({"op": "at_most", "value": 90}))
        ),
        rule("bootloader", fact("boot.bootloader_locked", yes)),
        safe_boot,
    ])
}

fn report(results: Value, pass: u32, fail: u32) -> Value {
    json!({
        "profile_id": "phones", "profile_version": 1, "checked_at": "2026-12-20T10:00:00Z",
        "results": results,
        "counts": {"pass": pass, "fail": fail, "error": 0, "exempt": 0, "not_applicable": 0, "unsupported": 0, "disabled": 0},
        "score": pass * 100 / (pass + fail),
        "state": if fail > 0 { "non_compliant" } else { "compliant" },
    })
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn phones_report_compliance(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = Lab::new(opts, connect).await;
    let rules_of_policy = rules();

    // What can't be published: a fact no phone has, a pattern (Java and Rust read them
    // differently), and a fix that isn't a valid setting.
    for (check, why) in [
        (
            fact("os.mood", json!({"op": "equals", "value": "good"})),
            "os.mood",
        ),
        (
            fact("encryption", json!({"op": "matches", "pattern": "^file"})),
            "matches",
        ),
    ] {
        let (s, v) = l.publish(setting(json!([rule("x", check)]))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert!(v.to_string().contains(why), "{v}");
    }
    let mut bad = rules();
    bad[2]["remediation"]["value"] = json!({"safeBootDisabled": "yes"});
    let (s, v) = l.publish(setting(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    let (s, v) = l.publish(setting(rules())).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = l
        .admin(
            Method::PUT,
            &format!("/api/v1/device-groups/{}/policies", l.group),
            Some(json!({"assignments": [{"policy_id": l.policy, "version": 1, "priority": 10}]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let results = json!([
        {"rule_id": "patch", "outcome": "pass", "actual": "30"},
        {"rule_id": "bootloader", "outcome": "fail", "actual": "no", "detail": "expected yes"},
        {"rule_id": "safe-boot", "outcome": "pass", "actual": "yes"},
    ]);
    let told =
        |id: &str, outcome: &str, actual: Value| (id.to_string(), outcome.to_string(), actual);

    // A company phone: kept as sent.
    let (company, company_credential) = l.enroll("fully_managed", "C-1").await;
    l.send_results(&company_credential, &report(results.clone(), 2, 1))
        .await;
    let (state, score, rules) = l.result(&company).await;
    assert_eq!((state, score), (json!("non_compliant"), json!(66)));
    assert_eq!(rules.len(), 3);
    assert!(rules.contains(&told("bootloader", "fail", json!("no"))));

    // A personal phone: the bootloader is its owner's, and a rule the policy doesn't have is nobody's.
    let (personal, credential) = l.enroll("byod_work_profile", "P-1").await;
    let mut more = results.as_array().unwrap().clone();
    more.push(
        json!({"rule_id": "made-up", "outcome": "pass", "actual": "org.example.private 1.0"}),
    );
    l.send_results(&credential, &report(json!(more), 3, 1))
        .await;
    let (state, score, rules) = l.result(&personal).await;
    assert_eq!((state, score), (json!("compliant"), json!(100)));
    for id in ["bootloader", "made-up"] {
        assert!(
            rules.contains(&told(id, "unsupported", Value::Null)),
            "{rules:?}"
        );
    }
    assert!(rules.contains(&told("patch", "pass", json!("30"))));

    // Audit mode only tests: the same failure is "test only", also when the agent, of an earlier
    // release, still reports the setting as failed.
    let mut audit = setting(rules_of_policy);
    audit[0]["value"]["mode"] = json!("audit");
    let (s, v) = l.publish(audit).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = l
        .admin(
            Method::PUT,
            &format!("/api/v1/device-groups/{}/policies", l.group),
            Some(json!({"assignments": [{"policy_id": l.policy, "version": 2, "priority": 10}]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    l.send_results(&company_credential, &report(results.clone(), 2, 1))
        .await;
    assert_eq!(l.result(&company).await.0, json!("test_only"));
    let (s, v) = send(
        &l.dev,
        Method::POST,
        "/device/v1/reports",
        Some(&company_credential),
        Some(
            json!({"settings": [{"type": TYPE, "id": "checks", "scope": "device",
            "state": "failed", "detail": "score 66%, 1 rule failing"}]}),
        ),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let d = l.get(&format!("/api/v1/devices/{company}")).await;
    assert_eq!(d["compliance"], "compliant", "{d}");
    assert_eq!(l.result(&company).await.0, json!("test_only"));

    // An agent of an earlier release: the setting is unsupported, which counts as compliant, and
    // the phone isn't among the results.
    let (old, credential) = l.enroll("fully_managed", "O-1").await;
    let (s, v) = send(
        &l.dev,
        Method::POST,
        "/device/v1/reports",
        Some(&credential),
        Some(
            json!({"merged_policy_sha256": "0".repeat(64), "events": [], "settings": [
            {"type": TYPE, "id": "checks", "scope": "device", "state": "unsupported",
             "detail": "not supported by this agent version yet"}]}),
        ),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let d = l.get(&format!("/api/v1/devices/{old}")).await;
    assert_ne!(d["compliance"], "non_compliant", "{d}");
    let r = l
        .get(&format!("/api/v1/compliance/results?device_id={old}"))
        .await;
    assert_eq!(r["items"], json!([]));
}
