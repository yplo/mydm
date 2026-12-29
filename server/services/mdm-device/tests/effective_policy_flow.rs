// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Effective policy of a group and a device: every kept setting traced to its policy and version,
//! the values it overrode and why, settings for other platforms, and whether the device holds it
//! (docs/design/policy-model.md, "Effective policy"). Needs `DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    DEFAULT_TENANT_ID,
};
use mdm_signer::Kek;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(b) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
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

struct Lab {
    admin: Router,
    device: Router,
}

impl Lab {
    async fn admin(&self, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.admin, method, uri, Some(ADMIN), body).await
    }
}

/// Signing keys in place (trust root, manifest, active policy and command keys).
async fn setup(pool: &PgPool) -> Lab {
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let l = Lab {
        admin: mdm_api::router(
            mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
                .with_kek(kek.clone()),
        ),
        device: mdm_device::router(
            mdm_device::AppState::new(mdm_db::roles::as_device(pool)).with_kek(kek),
        ),
    };
    let root = SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (s, v) = l
        .admin(
            Method::POST,
            "/api/v1/key-manifests/trust-roots",
            Some(json!({"public_key": pk})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (s, v) = l
            .admin(Method::POST, "/api/v1/keys", Some(json!({"role": role})))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = l
        .admin(Method::GET, "/api/v1/key-manifests/draft", None)
        .await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = l
        .admin(
            Method::POST,
            "/api/v1/key-manifests",
            Some(json!({"envelope": env})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        let (s, v) = l
            .admin(Method::POST, &format!("/api/v1/keys/{kid}/activate"), None)
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    l
}

async fn publish(l: &Lab, pid: &str, settings: Value) -> i64 {
    let (s, v) = l
        .admin(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(json!({"settings": settings})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["version"].as_i64().unwrap()
}

async fn new_policy(l: &Lab, name: &str) -> String {
    let (s, p) = l
        .admin(
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name": name})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    p["id"].as_str().unwrap().to_string()
}

fn by_type<'a>(list: &'a Value, ty: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|s| s["type"] == ty)
        .unwrap_or_else(|| panic!("no {ty} in {list}"))
}
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn effective_policy_traces_each_setting_to_its_policy_and_version(pool: PgPool) {
    let l = setup(&pool).await;
    let (_, group) = l
        .admin(
            Method::POST,
            "/api/v1/device-groups",
            Some(json!({"name": "Office PCs"})),
        )
        .await;
    let gid = group["id"].as_str().unwrap().to_string();

    // Nothing assigned yet: an empty effective policy, not an error.
    let (s, v) = l
        .admin(
            Method::GET,
            &format!("/api/v1/device-groups/{gid}/effective-policy"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["revision"], Value::Null);
    assert_eq!(v["platform"], "windows");
    assert_eq!(v["settings"], json!([]));

    let baseline = new_policy(&l, "Baseline").await;
    publish(
        &l,
        &baseline,
        json!([{"type": "desktop.password@1", "value": {"min_length": 8}}]),
    )
    .await;
    let v2 = publish(
        &l,
        &baseline,
        json!([
            {"type": "desktop.password@1", "value": {"min_length": 10, "complexity": true}},
            {"type": "desktop.screen_lock@1", "value": {"idle_lock_secs": 600}}
        ]),
    )
    .await;
    assert_eq!(v2, 2);
    let strict = new_policy(&l, "Strict").await;
    publish(
        &l,
        &strict,
        json!([
            {"type": "desktop.password@1", "value": {"min_length": 14, "complexity": true}},
            {"type": "android.password@1", "value": {"passwordMinimumLength": 6}}
        ]),
    )
    .await;
    let (s, v) = l
        .admin(
            Method::PUT,
            &format!("/api/v1/device-groups/{gid}/policies"),
            Some(json!({"assignments": [
                {"policy_id": baseline, "version": 2, "priority": 10},
                {"policy_id": strict, "version": 1, "priority": 20}
            ]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (s, eff) = l
        .admin(
            Method::GET,
            &format!("/api/v1/device-groups/{gid}/effective-policy?platform=windows"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{eff}");
    assert_eq!(eff["group_name"], "Office PCs");
    let revision = eff["revision"].as_i64().unwrap();
    // The password comes from Strict v1, and Baseline v2's value is listed as overridden.
    let pw = by_type(&eff["settings"], "desktop.password@1");
    assert_eq!(pw["value"]["min_length"], 14);
    assert_eq!(pw["source"]["policy_id"], strict.as_str());
    assert_eq!(pw["source"]["name"], "Strict");
    assert_eq!(pw["source"]["version"], 1);
    assert_eq!(pw["source"]["priority"], 20);
    let lost = pw["overridden"].as_array().unwrap();
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0]["source"]["name"], "Baseline");
    assert_eq!(lost[0]["source"]["version"], 2);
    assert_eq!(lost[0]["value"]["min_length"], 10);
    assert_eq!(lost[0]["reason"], "lower_priority");
    // The screen lock only Baseline sets: kept from v2, nothing overridden.
    let lock = by_type(&eff["settings"], "desktop.screen_lock@1");
    assert_eq!(lock["source"]["version"], 2);
    assert_eq!(lock["overridden"], json!([]));
    // The Android setting is not merged for Windows, but still listed with its source.
    let other = by_type(&eff["other_platforms"], "android.password@1");
    assert_eq!(other["source"]["name"], "Strict");
    let pols = eff["policies"].as_array().unwrap();
    let strict_row = pols.iter().find(|p| p["name"] == "Strict").unwrap();
    let base_row = pols.iter().find(|p| p["name"] == "Baseline").unwrap();
    assert_eq!(
        (&strict_row["kept"], &strict_row["other_platforms"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(
        (&base_row["kept"], &base_row["overridden"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(base_row["latest_version"], 2);

    // Android view of the same group: the Android setting is in effect, the desktop ones aren't.
    let (_, android) = l
        .admin(
            Method::GET,
            &format!("/api/v1/device-groups/{gid}/effective-policy?platform=android"),
            None,
        )
        .await;
    assert_eq!(android["settings"].as_array().unwrap().len(), 1);
    assert_eq!(android["settings"][0]["type"], "android.password@1");
    let (s, _) = l
        .admin(
            Method::GET,
            &format!("/api/v1/device-groups/{gid}/effective-policy?platform=amiga"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Equal priority: the tie goes to the lower policy id, and says so.
    let (s, _) = l
        .admin(
            Method::PUT,
            &format!("/api/v1/device-groups/{gid}/policies"),
            Some(json!({"assignments": [
                {"policy_id": baseline, "version": 2, "priority": 10},
                {"policy_id": strict, "version": 1, "priority": 10}
            ]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, tie) = l
        .admin(
            Method::GET,
            &format!("/api/v1/device-groups/{gid}/effective-policy"),
            None,
        )
        .await;
    let pw = by_type(&tie["settings"], "desktop.password@1");
    let winner = if baseline < strict {
        "Baseline"
    } else {
        "Strict"
    };
    assert_eq!(pw["source"]["name"], winner);
    assert_eq!(pw["overridden"][0]["reason"], "tie_broken_by_policy_id");
    assert!(tie["revision"].as_i64().unwrap() > revision);

    // A device in the group: same merge for its platform, plus whether it holds it.
    let (s, tok) = l
        .admin(
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(json!({"platform": "windows", "device_group_id": gid})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let (s, e) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": tok["token"], "platform": "windows", "hostname": "pc-01"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let did = e["device_id"].as_str().unwrap().to_string();
    let cred = e["device_credential"].as_str().unwrap().to_string();
    let uri = format!("/api/v1/devices/{did}/effective-policy");
    let (s, dev) = l.admin(Method::GET, &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{dev}");
    assert_eq!(dev["platform"], "windows");
    assert_eq!(dev["sha256"], tie["sha256"]);
    // No report yet: "not reported", never "out of sync".
    assert_eq!(dev["device"]["in_sync"], Value::Null);
    assert!(by_type(&dev["settings"], "desktop.password@1")
        .get("reported")
        .is_none());

    // An older hash first, then the current one with a per-setting state.
    for (hash, want) in [
        ("00".repeat(32), false),
        (dev["sha256"].as_str().unwrap().to_string(), true),
    ] {
        let (s, v) = call(
            &l.device,
            Method::POST,
            "/device/v1/reports",
            Some(&cred),
            Some(json!({
                "merged_policy_sha256": hash,
                "settings": [{"type": "desktop.password@1", "state": "applied"}],
                "events": []
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (_, dev) = l.admin(Method::GET, &uri, None).await;
        assert_eq!(dev["device"]["in_sync"], want, "{dev}");
        assert_eq!(
            by_type(&dev["settings"], "desktop.password@1")["reported"]["state"],
            "applied"
        );
    }

    // The group's view: which merged policy its devices hold.
    let group_uri = format!("/api/v1/device-groups/{gid}/effective-policy?platform=windows");
    let (_, g) = l.admin(Method::GET, &group_uri, None).await;
    assert_eq!(g["devices"]["in_sync"], 1, "{g}");
    assert_eq!(g["devices"]["not_yet_applied"], 0);
    assert_eq!(g["devices"]["not_reported"], 0);
    assert_eq!(g["devices"]["held"][0]["current"], true);
    assert_eq!(g["devices"]["held"][0]["merged_policy_sha256"], g["sha256"]);
    assert_eq!(g["devices"]["held"][0]["devices"][0]["hostname"], "pc-01");
    // A second device that never reported, and the first one back on an older hash.
    let (_, tok2) = l
        .admin(
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(json!({"platform": "windows", "device_group_id": gid})),
        )
        .await;
    let (s, e2) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": tok2["token"], "platform": "windows", "hostname": "pc-02"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e2}");
    let (s, _) = call(
        &l.device,
        Method::POST,
        "/device/v1/reports",
        Some(&cred),
        Some(json!({"merged_policy_sha256": "11".repeat(32), "settings": [], "events": []})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, g) = l.admin(Method::GET, &group_uri, None).await;
    let d = &g["devices"];
    assert_eq!(
        (&d["in_sync"], &d["not_yet_applied"], &d["not_reported"]),
        (&json!(0), &json!(1), &json!(1)),
        "{d}"
    );
    assert_eq!(d["held"][0]["merged_policy_sha256"], "11".repeat(32));
    assert_eq!(d["held"][0]["current"], false);
    assert_eq!(d["held"][1]["merged_policy_sha256"], Value::Null);
    assert_eq!(d["held"][1]["devices"][0]["hostname"], "pc-02");
    // The device list shows exactly the devices each number counts.
    let list = |policy: &str| {
        format!(
            "/api/v1/devices?device_group_id={gid}&platform=windows&counts=true&policy={policy}"
        )
    };
    for (policy, want) in [
        ("in_sync", None),
        ("not_yet_applied", Some("pc-01")),
        ("not_reported", Some("pc-02")),
    ] {
        let (s, v) = l.admin(Method::GET, &list(policy), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["counts"]["total"], d[policy], "{policy}: {v}");
        assert_eq!(v["items"][0]["hostname"].as_str(), want, "{policy}: {v}");
    }
    for bad in [
        list("other"),
        "/api/v1/devices?policy=in_sync".to_string(),
        format!("/api/v1/devices?policy=in_sync&device_group_id={gid}"),
    ] {
        let (s, v) = l.admin(Method::GET, &bad, None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    // Android: no devices of that platform here.
    let (_, a) = l
        .admin(
            Method::GET,
            &format!("/api/v1/device-groups/{gid}/effective-policy?platform=android"),
            None,
        )
        .await;
    assert_eq!(a["devices"]["held"], json!([]));

    let (s, _) = l
        .admin(
            Method::GET,
            &format!("/api/v1/devices/{}/effective-policy", uuid::Uuid::nil()),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn setting_history_lists_one_setting_in_every_version(pool: PgPool) {
    let l = setup(&pool).await;
    let pid = new_policy(&l, "Baseline").await;
    for settings in [
        json!([{"type": "desktop.password@1", "value": {"min_length": 8}}]),
        json!([{"type": "desktop.screen_lock@1", "value": {"idle_lock_secs": 600}}]),
        json!([
            {"type": "desktop.password@1", "value": {"min_length": 12, "complexity": true}},
            {"type": "desktop.screen_lock@1", "value": {"idle_lock_secs": 300}}
        ]),
    ] {
        publish(&l, &pid, settings).await;
    }
    let (s, h) = l
        .admin(
            Method::GET,
            &format!("/api/v1/policies/{pid}/setting-history?type=desktop.password@1"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{h}");
    assert_eq!(h["type"], "desktop.password");
    assert_eq!(h["id"], "default");
    assert_eq!(h["latest_version"], 3);
    let versions = h["versions"].as_array().unwrap();
    // Newest first; the version without the setting says so.
    let got: Vec<(i64, Value)> = versions
        .iter()
        .map(|v| {
            (
                v["version"].as_i64().unwrap(),
                v["setting"]["value"]["min_length"].clone(),
            )
        })
        .collect();
    assert_eq!(got, vec![(3, json!(12)), (2, Value::Null), (1, json!(8))]);
    assert_eq!(versions[1]["setting"], Value::Null);
    assert!(versions[0]["published_by"].as_str().is_some());
    // The type without its major matches too; an unknown policy is 404.
    let (s, h) = l
        .admin(
            Method::GET,
            &format!("/api/v1/policies/{pid}/setting-history?type=desktop.screen_lock"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["versions"][0]["setting"]["value"]["idle_lock_secs"], 300);
    assert_eq!(h["versions"][2]["setting"], Value::Null);
    let (s, _) = l
        .admin(
            Method::GET,
            &format!(
                "/api/v1/policies/{}/setting-history?type=desktop.password",
                uuid::Uuid::nil()
            ),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

async fn make(l: &Lab, path: &str, body: Value) -> String {
    let (s, v) = l
        .admin(Method::POST, &format!("/api/v1/{path}"), Some(body))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{path}: {v}");
    v["id"].as_str().unwrap().into()
}

async fn put(l: &Lab, path: &str, body: Value) {
    let (s, v) = l
        .admin(Method::PUT, &format!("/api/v1/{path}"), Some(body))
        .await;
    assert_eq!(s, StatusCode::OK, "{path}: {v}");
}

async fn get(l: &Lab, path: &str) -> Value {
    let (s, v) = l.admin(Method::GET, &format!("/api/v1/{path}"), None).await;
    assert_eq!(s, StatusCode::OK, "{path}: {v}");
    v
}

/// Enrolls a Windows device for a person: its id and credential.
async fn enroll_for(
    l: &Lab,
    gid: &str,
    host: &str,
    agent: &str,
    user: Option<&str>,
) -> (String, String) {
    let (s, tok) = l
        .admin(
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(json!({"platform": "windows", "device_group_id": gid})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let body = json!({"token": tok["token"], "platform": "windows", "hostname": host,
                      "agent_version": agent});
    let (s, e) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(body),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let id = e["device_id"].as_str().unwrap().to_string();
    if let Some(u) = user {
        let (s, v) = l
            .admin(
                Method::PATCH,
                &format!("/api/v1/devices/{id}"),
                Some(json!({"primary_user_id": u})),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    (id, e["device_credential"].as_str().unwrap().into())
}

/// The numbers of a group's view or of one expected policy: in sync, not yet applied, not reported.
fn numbers(v: &Value) -> [i64; 3] {
    ["in_sync", "not_yet_applied", "not_reported"].map(|k| v[k].as_i64().unwrap())
}

/// Devices whose person's user groups add policies are measured against their own merge, and the
/// view says which groups add up to what (docs/design/policy-model.md, "Effective policy").
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn devices_holding_counts_user_groups(pool: PgPool) {
    let l = setup(&pool).await;
    let office = make(&l, "device-groups", json!({"name": "Office"})).await;
    let lab = make(&l, "device-groups", json!({"name": "Lab"})).await;
    let person = |u: &str| json!({"username": u, "display_name": u});
    let dana = make(&l, "end-users", person("dana")).await;
    let lee = make(&l, "end-users", person("lee")).await;
    let finance = make(&l, "user-groups", json!({"name": "Finance"})).await;
    let club = make(&l, "user-groups", json!({"name": "Club"})).await;
    for (g, u) in [(&finance, &dana), (&club, &lee)] {
        let path = format!("user-groups/{g}/members");
        put(&l, &path, json!({"user_ids": [u]})).await;
    }
    for (name, n, priority, target) in [
        ("Base", 8, 100, format!("device-groups/{office}/policies")),
        ("Strict", 14, 200, format!("user-groups/{finance}/policies")),
    ] {
        let p = new_policy(&l, name).await;
        let settings = json!([{"type": "desktop.password@1", "value": {"min_length": n}}]);
        publish(&l, &p, settings).await;
        let one = json!({"assignments": [{"policy_id": p, "version": 1, "priority": priority}]});
        put(&l, &target, one).await;
    }

    // Club has no policies, and the older agent gets none through user groups: both hold the
    // device group's own. The last device never reports.
    let pcs = [
        ("pc-1", "26.12.17", None, true),
        ("pc-2-club", "26.12.17", Some(lee.as_str()), true),
        ("pc-3-old", "26.12.16", Some(dana.as_str()), true),
        ("pc-4-finance", "26.12.17", Some(dana.as_str()), true),
        ("pc-5-silent", "26.12.17", Some(dana.as_str()), false),
    ];
    for (host, agent, user, reports) in pcs {
        let (id, cred) = enroll_for(&l, &office, host, agent, user).await;
        if !reports {
            continue;
        }
        let d = get(&l, &format!("devices/{id}/effective-policy")).await;
        let body = json!({"merged_policy_sha256": d["sha256"], "settings": [], "events": []});
        let (s, v) = call(
            &l.device,
            Method::POST,
            "/device/v1/reports",
            Some(&cred),
            Some(body),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }

    let uri = format!("device-groups/{office}/effective-policy?platform=windows");
    let g = get(&l, &uri).await;
    let d = &g["devices"];
    assert_eq!(numbers(d), [4, 0, 1], "{d}");
    // Two different merged policies: Office alone (Club adds nothing), and with Finance.
    let expected = d["expected"].as_array().unwrap();
    assert_eq!(expected.len(), 2, "{d}");
    assert_eq!(expected[0]["sha256"], g["sha256"]);
    assert_eq!(numbers(&expected[0]), [3, 0, 0]);
    let sets = expected[0]["groups"].as_array().unwrap();
    assert_eq!(sets.len(), 2, "{d}");
    assert_eq!(
        (&sets[0]["user_groups"], &sets[0]["count"]),
        (&json!([]), &json!(2))
    );
    assert_eq!(sets[0]["device_group"]["name"], "Office");
    assert_eq!(sets[1]["user_groups"][0]["name"], "Club");
    assert_eq!(numbers(&expected[1]), [1, 0, 1]);
    assert_eq!(
        expected[1]["groups"][0]["user_groups"][0]["name"],
        "Finance"
    );
    // Both hashes are current ones; the device without a report comes last.
    let current: Vec<bool> = d["held"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["current"].as_bool().unwrap())
        .collect();
    assert_eq!(current, [true, true, false], "{d}");
    assert_eq!(d["held"][2]["merged_policy_sha256"], Value::Null);

    // What Office and Finance add up to, each setting traced to its group.
    let with = get(&l, &format!("{uri}&user_groups={finance}")).await;
    assert_eq!(with["sha256"], expected[1]["sha256"]);
    assert_eq!(with["with_user_groups"][0]["name"], "Finance");
    let pw = by_type(&with["settings"], "desktop.password@1");
    assert_eq!(pw["value"]["min_length"], 14);
    assert_eq!(pw["source"]["user_group"]["name"], "Finance");
    assert_eq!(pw["overridden"][0]["source"]["name"], "Base");
    assert!(pw["overridden"][0]["source"].get("user_group").is_none());

    // The user group's own view measures the devices it reaches the same way.
    let theirs = format!("user-groups/{finance}/effective-policy?platform=windows");
    let f = get(&l, &theirs).await;
    assert_eq!(numbers(&f["devices"]), [1, 0, 1], "{f}");
    assert_eq!(f["devices"]["expected"][0]["sha256"], with["sha256"]);
    assert_eq!(
        f["devices"]["expected"][0]["groups"][0]["device_group"]["name"],
        "Office"
    );

    // A caller limited to device groups reads only sets their devices have.
    let mut tokens = vec![];
    for g in [&office, &lab] {
        let body = json!({"name": "scoped", "role": "admin", "device_group_ids": [g]});
        let (s, v) = l
            .admin(Method::POST, "/api/v1/api-tokens", Some(body))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        tokens.push(v["token"].as_str().unwrap().to_string());
    }
    let of_lab = format!("device-groups/{lab}/effective-policy?platform=windows");
    for (token, path, want) in [
        (0, format!("{uri}&user_groups={finance}"), StatusCode::OK),
        (
            0,
            format!("{uri}&user_groups={finance},{club}"),
            StatusCode::NOT_FOUND,
        ),
        (
            0,
            format!("{uri}&user_groups=finance"),
            StatusCode::BAD_REQUEST,
        ),
        (0, theirs.clone(), StatusCode::FORBIDDEN),
        (1, of_lab.clone(), StatusCode::OK),
        (
            1,
            format!("{of_lab}&user_groups={finance}"),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let path = format!("/api/v1/{path}");
        let (s, v) = call(&l.admin, Method::GET, &path, Some(&tokens[token]), None).await;
        assert_eq!(s, want, "{path}: {v}");
    }

    // Dana leaves Finance: what was right for pc-4 is now an older policy, and nobody else's.
    let path = format!("user-groups/{finance}/members");
    put(&l, &path, json!({"user_ids": []})).await;
    let g = get(&l, &uri).await;
    let d = &g["devices"];
    assert_eq!(numbers(d), [3, 1, 1], "{d}");
    assert_eq!(d["expected"].as_array().unwrap().len(), 1, "{d}");
    assert_eq!(d["held"][1]["current"], false);
    assert_eq!(d["held"][1]["merged_policy_sha256"], with["sha256"]);
    assert_eq!(d["held"][1]["devices"][0]["hostname"], "pc-4-finance");
    assert_eq!(get(&l, &theirs).await["devices"]["expected"], json!([]));
    // The device list counts what the view counts.
    for (policy, n) in [("in_sync", 3), ("not_yet_applied", 1), ("not_reported", 1)] {
        let path = format!(
            "devices?device_group_id={office}&platform=windows&counts=true&policy={policy}"
        );
        assert_eq!(get(&l, &path).await["counts"]["total"], n, "{policy}");
    }
}
