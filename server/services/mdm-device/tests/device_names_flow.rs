// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Renaming a device (docs/contracts/v1.md §65): an admin's name stays through inventory reports
//! and re-enrollment, the reported one stays visible and searchable, and the host name change goes
//! only to agents that know it, as a signed command, or nothing changes at all.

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
use sqlx::PgPool;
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

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(app, m, uri, Some(ADMIN), body).await
}

async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[9; 32]);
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
        let (_, k) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        kids.push(k["kid"].as_str().unwrap().to_string());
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
    for kid in kids {
        admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
    }
}

struct Lab {
    pool: PgPool,
    state: mdm_api::AppState,
    api: Router,
    dev: Router,
}

async fn lab(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone());
    let api = mdm_api::router(state.clone());
    let dev = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    signing(&api).await;
    Lab {
        pool,
        state,
        api,
        dev,
    }
}

async fn enroll(l: &Lab, platform: &str, serial: &str, hostname: &str) -> (String, String) {
    enroll_in(l, None, platform, serial, hostname).await
}

async fn enroll_in(
    l: &Lab,
    group: Option<&str>,
    platform: &str,
    serial: &str,
    hostname: &str,
) -> (String, String) {
    let (_, t) = admin(
        &l.api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({ "platform": platform, "device_group_id": group })),
    )
    .await;
    let (s, e) = call(
        &l.dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": t["token"], "platform": platform, "serial": serial, "hostname": hostname})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_id"].as_str().unwrap().to_string(),
        e["device_credential"].as_str().unwrap().to_string(),
    )
}

async fn inventory(l: &Lab, cred: &str, sections: Value) {
    let (s, v) = call(
        &l.dev,
        Method::POST,
        "/device/v1/inventory",
        Some(cred),
        Some(json!({ "sections": sections })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn device(l: &Lab, id: &str) -> Value {
    let (s, v) = admin(&l.api, Method::GET, &format!("/api/v1/devices/{id}"), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

async fn rename(l: &Lab, id: &str, body: Value) -> (StatusCode, Value) {
    admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{id}/rename"),
        Some(body),
    )
    .await
}

async fn found(l: &Lab, q: &str) -> usize {
    let (_, v) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices?hide_retired=true&q={q}"),
        None,
    )
    .await;
    v["items"].as_array().unwrap().len()
}

fn knows_hostname() -> Value {
    json!({"capabilities": [mdm_core::device_name::CAPABILITY]})
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_admins_name_stays(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (id, cred) = enroll(&l, "linux", "SER-1001", "old-pc").await;
    let d = device(&l, &id).await;
    assert_eq!(
        (&d["hostname"], &d["reported_hostname"]),
        (&json!("old-pc"), &json!("old-pc"))
    );
    assert!(d.get("custom_name").is_none());

    let (s, v) = rename(&l, &id, json!({"name": " Front desk "})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["device"]["hostname"], "Front desk");
    assert!(v.get("command_id").is_none(), "nothing sent to the device");

    // The device reports in with another host name: the admin's name stays, both are found.
    inventory(&l, &cred, json!({"os": {"hostname": "other-pc"}})).await;
    let d = device(&l, &id).await;
    assert_eq!(d["hostname"], "Front desk");
    assert_eq!(d["reported_hostname"], "other-pc");
    assert_eq!(found(&l, "front").await, 1);
    assert_eq!(found(&l, "other-pc").await, 1);

    // The same hardware enrolls again: the new record keeps the name.
    let (again, _) = enroll(&l, "linux", "SER-1001", "fresh-pc").await;
    let d = device(&l, &again).await;
    assert_eq!(d["hostname"], "Front desk");
    assert_eq!(d["reported_hostname"], "fresh-pc");

    // No name shows the reported one again.
    let (s, v) = rename(&l, &again, json!({"name": null})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["device"]["hostname"], "fresh-pc");
    assert!(v["device"].get("custom_name").is_none());

    let (s, _) = rename(&l, &again, json!({"name": "a\nb"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'device.rename' AND target IN ($1, $2)",
    )
    .bind(format!("device:{id}"))
    .bind(format!("device:{again}"))
    .fetch_one(&l.pool)
    .await
    .unwrap();
    assert_eq!(audited, 3, "rename, carried over, cleared");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_host_name_goes_to_agents_that_know_it(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (pc, cred) = enroll(&l, "windows", "SER-2001", "OLD-PC").await;
    let (_other, _) = enroll(&l, "windows", "SER-2002", "TAKEN").await;
    let (phone, _) = enroll(&l, "android", "SER-2003", "Pixel 9").await;
    let ask = |name: &str| json!({"name": name, "change_hostname": true, "restart": true});

    // An agent that doesn't say it can: refused, and the name in MyDM stays too.
    let (s, v) = rename(&l, &pc, ask("PC-0042")).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(device(&l, &pc).await["hostname"], "OLD-PC");
    // The name in MyDM works for it.
    assert_eq!(
        rename(&l, &pc, json!({"name": "Anna"})).await.0,
        StatusCode::OK
    );

    inventory(&l, &cred, json!({"mdm": knows_hostname()})).await;
    for bad in ["PC 42", "a-name-that-is-too-long", "42", ""] {
        assert_eq!(
            rename(&l, &pc, ask(bad)).await.0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    assert_eq!(rename(&l, &pc, ask("taken")).await.0, StatusCode::CONFLICT);
    assert_eq!(
        rename(&l, &phone, ask("phone-1")).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        rename(&l, &phone, json!({"name": "Lobby phone"})).await.0,
        StatusCode::OK
    );
    assert_eq!(
        device(&l, &pc).await["hostname"],
        "Anna",
        "a refusal changes nothing"
    );

    let (s, v) = rename(&l, &pc, ask("PC-0042")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["device"]["hostname"], "PC-0042");
    let (_, cmds) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices/{pc}/commands"),
        None,
    )
    .await;
    let c = &cmds[0];
    assert_eq!(
        (&c["id"], c["type"].as_str()),
        (&v["command_id"], Some("set_hostname"))
    );
    assert_eq!(c["params"], json!({"hostname": "PC-0042", "restart": true}));

    // Only through the rename endpoint, where the name is checked.
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{pc}/commands"),
        Some(json!({"type": "set_hostname", "params": {"hostname": "x"}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn who_may_rename(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (id, _) = enroll(&l, "linux", "SER-3001", "pc-1").await;
    let uri = format!("/api/v1/devices/{id}/rename");
    for (role, expect) in [
        ("helpdesk", StatusCode::OK),
        ("read_only", StatusCode::FORBIDDEN),
        ("auditor", StatusCode::FORBIDDEN),
    ] {
        let (s, t) = admin(
            &l.api,
            Method::POST,
            "/api/v1/api-tokens",
            Some(json!({"name": role, "role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        let (s, v) = call(
            &l.api,
            Method::POST,
            &uri,
            t["token"].as_str(),
            Some(json!({"name": role})),
        )
        .await;
        assert_eq!(s, expect, "{role}: {v}");
    }
    assert_eq!(device(&l, &id).await["hostname"], "helpdesk");
}

/// The naming rules' round, as the server runs it once a minute.
async fn round(l: &Lab) -> usize {
    let st = l.state.clone();
    mdm_api::naming::run_once(&st, None).await.unwrap()
}

/// Change the default rule; returns its ID.
async fn rule(l: &Lab, template: &str, enabled: bool) -> String {
    let (s, v) = admin(
        &l.api,
        Method::PUT,
        "/api/v1/naming-rules",
        Some(json!({"template": template, "enabled": enabled})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["id"].as_str().unwrap().into()
}

/// Publish `mdm.device_naming@1` with `value` and make it the group's only policy.
async fn naming_policy(l: &Lab, group: &str, value: Value) {
    let (_, p) = admin(
        &l.api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": format!("Names of {group}")})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "mdm.device_naming@1", "value": value}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &l.api,
        Method::PUT,
        &format!("/api/v1/device-groups/{group}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn rules(l: &Lab) -> Vec<Value> {
    let (s, v) = admin(&l.api, Method::GET, "/api/v1/naming-rules", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["items"].as_array().unwrap().clone()
}

async fn shown(l: &Lab, id: &str) -> String {
    device(l, id).await["hostname"].as_str().unwrap().into()
}

async fn user(l: &Lab, username: &str, name: &str) -> String {
    let (s, v) = admin(
        &l.api,
        Method::POST,
        "/api/v1/end-users",
        Some(json!({"username": username, "display_name": name})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["id"].as_str().unwrap().into()
}

async fn assign(l: &Lab, device: &str, user: &str) {
    let (s, v) = admin(
        &l.api,
        Method::PATCH,
        &format!("/api/v1/devices/{device}"),
        Some(json!({"primary_user_id": user})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn group(l: &Lab, name: &str) -> String {
    let (_, v) = admin(
        &l.api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({ "name": name })),
    )
    .await;
    v["id"].as_str().unwrap().into()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_rule_names_new_devices(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (old, _) = enroll(&l, "android", "SER-4001", "Pixel 8").await;
    let mei = user(&l, "mei.lin@example.org", "Mei Lin").await;
    assign(&l, &old, &mei).await;
    assert_eq!(
        round(&l).await,
        0,
        "enrolled before the server had naming rules"
    );
    let r = rules(&l).await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(
        (&r[0]["enabled"], &r[0]["template"]),
        (&json!(true), &json!("{initials}-{model}")),
        "on by default"
    );
    let id = r[0]["id"].as_str().unwrap().to_string();

    let (phone, cred) = enroll(&l, "android", "SER-4002", "Pixel 9").await;
    inventory(&l, &cred, json!({"hardware": {"model": "Pixel 9"}})).await;
    assert_eq!(round(&l).await, 0, "its user isn't known yet");
    assert_eq!(shown(&l, &phone).await, "Pixel 9");
    assign(&l, &phone, &mei).await;
    assert_eq!(round(&l).await, 1);
    assert_eq!(shown(&l, &phone).await, "ML-Pixel-9");
    assert_eq!(round(&l).await, 0, "once");
    assert_eq!(shown(&l, &old).await, "Pixel 8", "enrolled before the rule");

    // A second one of the same user and model.
    let (second, cred) = enroll(&l, "android", "SER-4003", "Pixel 9").await;
    inventory(&l, &cred, json!({"hardware": {"model": "Pixel 9"}})).await;
    assign(&l, &second, &mei).await;
    round(&l).await;
    assert_eq!(shown(&l, &second).await, "ML-Pixel-9-2");

    // Its user changes: the name follows. An admin's name wins, until it is taken back.
    let omar = user(&l, "omar", "Omar").await;
    assign(&l, &second, &omar).await;
    round(&l).await;
    assert_eq!(shown(&l, &second).await, "O-Pixel-9");
    rename(&l, &second, json!({"name": "Front desk"})).await;
    assign(&l, &second, &mei).await;
    assert_eq!(round(&l).await, 0);
    assert_eq!(shown(&l, &second).await, "Front desk");
    rename(&l, &second, json!({"name": null})).await;
    round(&l).await;
    assert_eq!(shown(&l, &second).await, "ML-Pixel-9-2");

    // The same phone enrolls again: a rule's name still follows.
    let (again, cred) = enroll(&l, "android", "SER-4002", "Pixel 9").await;
    assert_eq!(shown(&l, &again).await, "ML-Pixel-9");
    assign(&l, &again, &omar).await;
    assert_eq!(round(&l).await, 0, "its model isn't reported yet");
    assert_eq!(shown(&l, &again).await, "ML-Pixel-9");
    inventory(&l, &cred, json!({"hardware": {"model": "Pixel 9"}})).await;
    assert_eq!(round(&l).await, 1);
    assert_eq!(shown(&l, &again).await, "O-Pixel-9");

    // A changed rule renames nothing until it is applied; devices keep names when it is turned off.
    assert_eq!(rule(&l, "{username}/{n:3}", true).await, id);
    assert_eq!(round(&l).await, 0);
    let (_, p) = admin(
        &l.api,
        Method::POST,
        "/api/v1/naming-rules/preview",
        Some(json!({"template": "{username}/{n:3}"})),
    )
    .await;
    assert_eq!(p["total"], 3, "{p}");
    let (s, v) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/naming-rules/{id}/apply"),
        Some(json!({})),
    )
    .await;
    assert_eq!((s, &v["renamed"]), (StatusCode::OK, &json!(3)), "{v}");
    assert_eq!(
        shown(&l, &old).await,
        "mei.lin-001",
        "enrolled before the rule"
    );
    assert_eq!(shown(&l, &second).await, "mei.lin-002");
    assert_eq!(shown(&l, &again).await, "omar-001");
    assert_eq!(
        p["items"][1]["name"], "mei.lin-002",
        "as the preview said: {p}"
    );
    assert_eq!(p["items"][0]["missing"], json!([]), "{p}");
    rule(&l, "{username}/{n:3}", false).await;
    assign(&l, &second, &omar).await;
    assert_eq!(round(&l).await, 0, "off");
    assert_eq!(shown(&l, &second).await, "mei.lin-002");
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/naming-rules/{id}/apply"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "an off rule can't be applied");
}

/// A device without a user gets the fallback, and what its own name says already isn't repeated.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn devices_without_a_user_are_named_too(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (old, _) = enroll(&l, "windows", "SER-5000", "LYP-Old").await;
    rule(&l, "{lower}{initials|lyp}-{hostname:once}", true).await;
    let (_, p) = admin(
        &l.api,
        Method::POST,
        "/api/v1/naming-rules/preview",
        Some(json!({"template": "{lower}{initials|lyp}-{hostname:once}"})),
    )
    .await;
    assert_eq!(p["items"][0]["name"], "lyp-old", "{p}");
    assert_eq!(p["items"][0]["missing"], json!([]), "{p}");
    let (pc, cred) = enroll(&l, "windows", "SER-5001", "LYP-QuietLakeMF1").await;
    assert_eq!(round(&l).await, 1);
    assert_eq!(shown(&l, &pc).await, "lyp-quietlakemf1");
    assert_eq!(shown(&l, &old).await, "LYP-Old", "enrolled before the rule");

    // Once it has a user the name follows.
    let mei = user(&l, "mei.lin", "Mei Lin").await;
    assign(&l, &pc, &mei).await;
    assert_eq!(round(&l).await, 1);
    assert_eq!(shown(&l, &pc).await, "ml-lyp-quietlakemf1");

    // Short maker and model, with a short form an admin chose for a model.
    let (s, v) = admin(
        &l.api,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"branding.short_names": "Venus series = UM780"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let id = rule(&l, "{lower}{initials|lyp}-{maker}-{shortmodel}", true).await;
    inventory(
        &l,
        &cred,
        json!({"hardware": {"manufacturer": "Micro Computer (HK) Tech Limited", "model": "Venus series"}}),
    )
    .await;
    assert_eq!(round(&l).await, 0, "a saved rule renames nothing");
    let (s, v) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/naming-rules/{id}/apply"),
        Some(json!({})),
    )
    .await;
    assert_eq!((s, &v["renamed"]), (StatusCode::OK, &json!(1)), "{v}");
    assert_eq!(shown(&l, &pc).await, "ml-minisforum-um780");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn policies_carry_naming_rules_and_change_host_names_once(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = lab(opts, connect).await;
    let (sales, lab_group) = (group(&l, "Sales").await, group(&l, "Lab").await);
    let quiet = group(&l, "Quiet").await;
    rule(&l, "{platform}-{serial:4}", true).await;
    naming_policy(
        &l,
        &sales,
        json!({"template": "{group} {model} {n}", "change_hostname": true, "restart": true}),
    )
    .await;
    naming_policy(&l, &quiet, json!({"enabled": false})).await;
    let r = rules(&l).await;
    assert_eq!(r.len(), 3, "{r:?}");
    let of_sales = r
        .iter()
        .find(|r| r["device_group_id"] == json!(sales))
        .unwrap();
    assert_eq!(of_sales["platforms"].as_array().unwrap().len(), 4);
    let model = json!({"hardware": {"model": "Latitude 7440"}, "mdm": knows_hostname()});
    let commands = |id: String| {
        let api = l.api.clone();
        async move {
            let (_, v) = admin(
                &api,
                Method::GET,
                &format!("/api/v1/devices/{id}/commands"),
                None,
            )
            .await;
            v.as_array().unwrap().clone()
        }
    };

    let (a, cred_a) = enroll_in(&l, Some(&sales), "windows", "SER-5001", "DESKTOP-1").await;
    let (b, cred_b) = enroll_in(&l, Some(&sales), "windows", "SER-5002", "DESKTOP-2").await;
    let (c, _) = enroll_in(&l, Some(&lab_group), "windows", "SER-5003", "DESKTOP-3").await;
    let (d, cred_d) = enroll_in(&l, Some(&sales), "linux", "SER-5004", "old-linux").await;
    inventory(&l, &cred_a, model.clone()).await;
    inventory(&l, &cred_b, model.clone()).await;
    // An agent that can't change it is named in MyDM only.
    inventory(
        &l,
        &cred_d,
        json!({"hardware": {"model": "Latitude 7440"}, "mdm": {"capabilities": []}}),
    )
    .await;
    assert_eq!(round(&l).await, 4);
    assert_eq!(shown(&l, &a).await, "Sales-Latitude-7440-1");
    assert_eq!(shown(&l, &b).await, "Sales-Latitude-7440-2");
    assert_eq!(shown(&l, &c).await, "Windows-5003", "the default rule");
    let (q, _) = enroll_in(&l, Some(&quiet), "windows", "SER-5005", "DESKTOP-5").await;
    assert_eq!(round(&l).await, 0, "off in its policy");
    assert_eq!(shown(&l, &q).await, "DESKTOP-5");
    assert!(commands(c.clone()).await.is_empty() && commands(d.clone()).await.is_empty());
    let host = |v: &Value| v["params"]["hostname"].as_str().unwrap().to_string();
    let (ca, cb) = (commands(a.clone()).await, commands(b.clone()).await);
    assert_eq!((ca.len(), cb.len()), (1, 1));
    assert!(
        host(&ca[0]).len() <= 15 && host(&ca[0]).ends_with("-1"),
        "{ca:?}"
    );
    assert_ne!(host(&ca[0]), host(&cb[0]));
    assert_eq!(ca[0]["params"]["restart"], true);

    // Another round, and another model, send nothing again; the name in MyDM follows.
    inventory(&l, &cred_a, json!({"hardware": {"model": "XPS 13"}})).await;
    round(&l).await;
    assert_eq!(shown(&l, &a).await, "Sales-XPS-13-1");
    assert_eq!(commands(a.clone()).await.len(), 1);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn short_forms_and_names_in_other_scripts(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let team = group(&l, "Field Service").await;
    rule(&l, "{org}-{team}-{initials}", true).await;
    let (id, _) = enroll_in(&l, Some(&team), "windows", "SER-7001", "DESKTOP-7").await;
    let u = user(&l, "mei.lin@example.org", "美玲").await;
    assign(&l, &id, &u).await;
    assert_eq!(round(&l).await, 0, "the organization has no name yet");
    for (changes, expect) in [
        (
            json!({"branding.organization": "Example Pte Ltd"}),
            "EXA-FS-ML",
        ),
        (
            json!({"branding.short_names": "Example Pte Ltd = EX, field service = OPS"}),
            "EX-OPS-ML",
        ),
    ] {
        let (s, v) = admin(
            &l.api,
            Method::PATCH,
            "/api/v1/settings",
            Some(json!({ "values": changes })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(round(&l).await, 1);
        assert_eq!(shown(&l, &id).await, expect);
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn who_may_change_naming_rules(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let uri = "/api/v1/naming-rules/example";
    let (s, v) = admin(
        &l.api,
        Method::POST,
        uri,
        Some(json!({"template": "{user}-{model}"})),
    )
    .await;
    assert_eq!(
        (s, &v["items"][1]["name"]),
        (StatusCode::OK, &json!("Mei-Lin-Pixel-9")),
        "{v}"
    );
    let (s, _) = admin(&l.api, Method::POST, uri, Some(json!({"template": "{x}"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, v) = admin(&l.api, Method::GET, "/api/v1/naming-rules", None).await;
    assert_eq!(
        v["presets"][0]["examples"],
        json!([
            {"platform": "windows", "name": "ML-Latitude-7440", "hostname": v["presets"][0]["examples"][0]["hostname"], "hostname_shortened": true},
            {"platform": "android", "name": "ML-Pixel-9", "hostname": null, "hostname_shortened": false},
        ]),
        "{v}"
    );
    let (mine, other) = (group(&l, "Mine").await, group(&l, "Other").await);
    for bad in ["PC", "{nope}", "{user"] {
        let (s, _) = admin(
            &l.api,
            Method::PUT,
            "/api/v1/naming-rules",
            Some(json!({ "template": bad })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        let (_, p) = admin(
            &l.api,
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name": format!("Bad {bad}")})),
        )
        .await;
        let (s, v) = admin(
            &l.api,
            Method::POST,
            &format!("/api/v1/policies/{}/versions", p["id"].as_str().unwrap()),
            Some(
                json!({"settings": [{"type": "mdm.device_naming@1", "value": {"template": bad}}]}),
            ),
        )
        .await;
        assert!(s.is_client_error(), "{bad}: {v}");
    }
    // Too long for a Windows computer name, fine for a name in MyDM.
    let long = "SINGAPORE-{serial:6}";
    for (host, expect) in [(true, StatusCode::BAD_REQUEST), (false, StatusCode::OK)] {
        let (s, v) = admin(
            &l.api,
            Method::PUT,
            "/api/v1/naming-rules",
            Some(json!({"template": long, "change_hostname": host})),
        )
        .await;
        assert_eq!(s, expect, "{v}");
    }
    let (_, v) = admin(&l.api, Method::POST, uri, Some(json!({"template": long}))).await;
    assert!(
        v["hostname_problem"].as_str().unwrap().contains("15"),
        "{v}"
    );
    naming_policy(&l, &mine, json!({})).await;
    naming_policy(&l, &other, json!({})).await;
    let r = rules(&l).await;
    let of = |g: &str| {
        let r = r.iter().find(|r| r["device_group_id"] == json!(g));
        r.unwrap()["id"].as_str().unwrap().to_string()
    };
    let default = r.iter().find(|r| r["policy_id"].is_null()).unwrap();
    let default = default["id"].as_str().unwrap().to_string();
    for (role, groups, id, expect) in [
        ("admin", Value::Null, &default, StatusCode::OK),
        ("admin", json!([mine]), &of(&mine), StatusCode::OK),
        ("admin", json!([mine]), &of(&other), StatusCode::NOT_FOUND),
        ("admin", json!([mine]), &default, StatusCode::FORBIDDEN),
        ("helpdesk", Value::Null, &of(&mine), StatusCode::FORBIDDEN),
        ("read_only", Value::Null, &of(&mine), StatusCode::FORBIDDEN),
    ] {
        let (s, t) = admin(
            &l.api,
            Method::POST,
            "/api/v1/api-tokens",
            Some(json!({"name": "t", "role": role, "device_group_ids": groups})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        let (s, v) = call(
            &l.api,
            Method::POST,
            &format!("/api/v1/naming-rules/{id}/apply"),
            t["token"].as_str(),
            Some(json!({})),
        )
        .await;
        assert_eq!(s, expect, "{role} {groups}: {v}");
        let (s, v) = call(
            &l.api,
            Method::PUT,
            "/api/v1/naming-rules",
            t["token"].as_str(),
            Some(json!({"template": "{serial}"})),
        )
        .await;
        let may = role == "admin" && groups.is_null();
        let expect = if may {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(s, expect, "{role} {groups}: {v}");
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn only_the_case_changes(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let caps = group(&l, "Caps").await;
    naming_policy(
        &l,
        &caps,
        json!({"template": "{upper}{hostname}", "change_hostname": true}),
    )
    .await;
    let (a, cred) = enroll_in(&l, Some(&caps), "linux", "SER-8001", "web-1.example.org").await;
    inventory(&l, &cred, json!({"mdm": knows_hostname()})).await;
    assert_eq!(round(&l).await, 1);
    assert_eq!(shown(&l, &a).await, "WEB-1");
    let uri = format!("/api/v1/devices/{a}/commands");
    let (_, v) = admin(&l.api, Method::GET, &uri, None).await;
    let c = v.as_array().unwrap();
    assert_eq!(c.len(), 1, "{v}");
    assert_eq!(c[0]["params"]["hostname"], "WEB-1");

    let (s, v) = rename(&l, &a, json!({"name": "web-1"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(shown(&l, &a).await, "web-1", "by hand");
}
