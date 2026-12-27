// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The console's numbers that open lists (feature/console-links): each number a page shows and
//! the list its link opens must agree, for the whole fleet and for a caller limited to a device
//! group. Devices that report nothing are counted as not reporting, never as failing.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if body.is_some() {
        r = r.header(header::CONTENT_TYPE, "application/json");
    }
    let r = r
        .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn get(app: &Router, uri: &str, token: &str) -> Value {
    let (s, v) = call(app, Method::GET, uri, token, None).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {v}");
    v
}

async fn group(pool: &PgPool, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO device_groups (id, tenant_id, name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(DEFAULT_TENANT_ID)
        .bind(name)
        .execute(pool)
        .await
        .unwrap();
    id
}

async fn device(pool: &PgPool, platform: &str, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id, tenant_id, platform, hostname, serial, device_group_id, last_seen)
         VALUES ($1, $2, $3, $4, $4, $5, now())",
    )
    .bind(id)
    .bind(DEFAULT_TENANT_ID)
    .bind(platform)
    .bind(id.to_string())
    .bind(group)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn retire(pool: &PgPool, dev: Uuid) {
    sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1")
        .bind(dev)
        .execute(pool)
        .await
        .unwrap();
}

async fn profile_result(pool: &PgPool, dev: Uuid, profile: &str, state: &str) {
    sqlx::query(
        "INSERT INTO device_compliance (device_id, tenant_id, setting_id, profile_id, profile_version,
             state, score, counts, results_sha256, checked_at, received_at)
         VALUES ($1, $2, $3, $3, 1, $4, 50, '{}', $5, now(), now())",
    )
    .bind(dev)
    .bind(DEFAULT_TENANT_ID)
    .bind(profile)
    .bind(state)
    .bind("ab".repeat(32))
    .execute(pool)
    .await
    .unwrap();
}

async fn token(app: &Router, role: &str, groups: Option<Vec<Uuid>>) -> String {
    let mut body = json!({"name": role, "role": role});
    if let Some(g) = groups {
        body["device_group_ids"] = json!(g);
    }
    let (s, t) = call(app, Method::POST, "/api/v1/api-tokens", ADMIN, Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    t["token"].as_str().unwrap().to_string()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn each_compliance_number_opens_a_list_with_that_many_results(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let api = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let lab = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        let office = group(&pool, "Office").await;
        let lab = group(&pool, "Lab").await;
        for g in [office, lab] {
            for (platform, profile, state) in [
                ("windows", "cis-windows", "compliant"),
                ("windows", "cis-windows", "non_compliant"),
                ("windows", "cis-windows", "error"),
                ("linux", "cis-linux", "non_compliant"),
                ("linux", "cis-windows", "compliant"),
            ] {
                let d = device(&pool, platform, g).await;
                profile_result(&pool, d, profile, state).await;
            }
            // Two profiles on one PC count once per profile.
            let d = device(&pool, "windows", g).await;
            profile_result(&pool, d, "cis-windows", "non_compliant").await;
            profile_result(&pool, d, "cis-linux", "unknown").await;
            // No results: counted as not reporting (Android never is), never as failing.
            device(&pool, "windows", g).await;
            device(&pool, "freebsd", g).await;
            device(&pool, "android", g).await;
            // Retired devices count nowhere, whatever they reported.
            let gone = device(&pool, "windows", g).await;
            profile_result(&pool, gone, "cis-windows", "non_compliant").await;
            retire(&pool, gone).await;
            retire(&pool, device(&pool, "linux", g).await).await;
        }
        lab
    })
    .await;

    let lab_token = token(&api, "helpdesk", Some(vec![lab])).await;
    for (who, caller) in [("owner", ADMIN), ("lab helpdesk", lab_token.as_str())] {
        let s = get(&api, "/api/v1/compliance/summary", caller).await;
        let profiles = s["profiles"].as_array().unwrap();
        assert!(!profiles.is_empty(), "{who}: {s}");
        let mut non_compliant = 0;
        for p in profiles {
            let (id, platform) = (
                p["profile_id"].as_str().unwrap(),
                p["platform"].as_str().unwrap(),
            );
            for state in ["compliant", "non_compliant", "unknown"] {
                let uri = format!("/api/v1/compliance/results?limit=1000&profile_id={id}&platform={platform}&state={state}");
                let l = get(&api, &uri, caller).await;
                assert_eq!(l["total"], p[state], "{who} {uri}: {l}");
                assert_eq!(
                    l["items"].as_array().unwrap().len() as i64,
                    p[state].as_i64().unwrap(),
                    "{who} {uri}"
                );
            }
            non_compliant += p["non_compliant"].as_i64().unwrap();
        }
        // The "Not compliant" tile: every profile.
        let l = get(
            &api,
            "/api/v1/compliance/results?limit=1000&state=non_compliant",
            caller,
        )
        .await;
        assert_eq!(l["total"], non_compliant, "{who}: {l}");
        // "Devices without results" opens the device list filtered the same way.
        let not_reporting: i64 = s["not_reporting"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["devices"].as_i64().unwrap())
            .sum();
        let l = get(
            &api,
            "/api/v1/devices?hide_retired=true&counts=true&limit=500&profile_results=none",
            caller,
        )
        .await;
        assert_eq!(l["counts"]["total"], not_reporting, "{who}: {l}");
        assert_eq!(
            l["items"].as_array().unwrap().len() as i64,
            not_reporting,
            "{who}"
        );
        assert!(
            l["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d["platform"] != "android"),
            "{l}"
        );
        // Results name their device.
        let l = get(&api, "/api/v1/compliance/results?limit=1", caller).await;
        assert!(l["items"][0]["hostname"].is_string(), "{l}");
    }
    // The lab helpdesk sees half of the owner's not reporting devices.
    let l = get(
        &api,
        "/api/v1/devices?counts=true&profile_results=none",
        &lab_token,
    )
    .await;
    assert_eq!(l["counts"]["total"], 2, "{l}");

    // Unknown values of the new filters are refused, not ignored.
    for uri in [
        "/api/v1/compliance/results?platform=amiga",
        "/api/v1/devices?profile_results=some",
    ] {
        let (s, v) = call(&api, Method::GET, uri, ADMIN, None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{uri}: {v}");
    }
}

async fn services(pool: &PgPool, dev: Uuid, findings: &[&str]) {
    sqlx::query(
        "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
         VALUES ($1, 'services', $2, 'x', now())",
    )
    .bind(dev)
    .bind(json!({"items": [{"name": "Spooler", "startup": "automatic", "state": "running", "findings": findings}]}))
    .execute(pool)
    .await
    .unwrap();
}

/// A report: `old` first, then `new` (the latest), each a `windows.service@1` result.
async fn reports(pool: &PgPool, dev: Uuid, old: (&str, &str), new: (&str, &str)) {
    for ((state, detail), ago) in [(old, "2 hours"), (new, "1 hour")] {
        sqlx::query(&format!(
            "INSERT INTO device_reports (tenant_id, device_id, observed_at, received_at, settings, events)
             VALUES ($1, $2, now() - interval '{ago}', now(), $3, '[]')"
        ))
        .bind(DEFAULT_TENANT_ID)
        .bind(dev)
        .bind(json!([{"type": "windows.service@1", "id": "s", "state": state, "detail": detail}]))
        .execute(pool)
        .await
        .unwrap();
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn each_services_number_opens_a_list_with_that_many_devices(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let api = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let lab = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        let office = group(&pool, "Office").await;
        let lab = group(&pool, "Lab").await;
        for g in [office, lab] {
            let a = device(&pool, "windows", g).await;
            services(&pool, a, &["unquoted_path"]).await;
            reports(&pool, a, ("failed", ""), ("applied", "")).await; // fixed since
            let b = device(&pool, "windows", g).await;
            services(&pool, b, &[]).await;
            reports(&pool, b, ("applied", ""), ("failed", "")).await;
            let c = device(&pool, "windows", g).await;
            services(&pool, c, &["writable_folder"]).await;
            reports(
                &pool,
                c,
                ("applied", ""),
                ("failed", "rolled_back: no answer"),
            )
            .await;
            let d = device(&pool, "windows", g).await;
            reports(&pool, d, ("applied", ""), ("pending", "pending_reboot")).await;
            // An older agent without the section: in no number (rule 5).
            device(&pool, "windows", g).await;
            let gone = device(&pool, "windows", g).await;
            services(&pool, gone, &["unquoted_path"]).await;
            reports(&pool, gone, ("applied", ""), ("failed", "")).await;
            retire(&pool, gone).await;
        }
        lab
    })
    .await;

    let lab_token = token(&api, "helpdesk", Some(vec![lab])).await;
    for (who, caller, half) in [("owner", ADMIN, 2), ("lab helpdesk", lab_token.as_str(), 1)] {
        let s = get(&api, "/api/v1/services?limit=1", caller).await["summary"].clone();
        for (field, kind, want) in [
            ("devices_reporting", "reporting", 3),
            ("devices_with_findings", "finding", 2),
            ("devices_failed", "failed", 2),
            ("devices_rolled_back", "rolled_back", 1),
            ("devices_pending_reboot", "pending_reboot", 1),
        ] {
            assert_eq!(s[field], want * half, "{who} {field}: {s}");
            let uri =
                format!("/api/v1/devices?hide_retired=true&counts=true&limit=500&services={kind}");
            let l = get(&api, &uri, caller).await;
            assert_eq!(l["counts"]["total"], s[field], "{who} {uri}: {l}");
            assert_eq!(
                l["items"].as_array().unwrap().len() as i64,
                s[field].as_i64().unwrap(),
                "{who} {uri}"
            );
        }
    }
    let (s, v) = call(
        &api,
        Method::GET,
        "/api/v1/devices?services=broken",
        ADMIN,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

/// The same numbers for Linux (contract §52.3): the tile with `platform=linux`, and a device list
/// that counts Linux services only when the platform filter says so.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn linux_services_numbers_open_their_own_lists(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let api = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        let g = group(&pool, "Servers").await;
        let win = device(&pool, "windows", g).await;
        services(&pool, win, &["unquoted_path"]).await;
        for (findings, state, detail) in [
            (json!(["failed"]), "applied", ""),
            (json!([]), "failed", "rolled_back: no answer"),
        ] {
            let dev = device(&pool, "linux", g).await;
            sqlx::query(
                "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
                 VALUES ($1, 'systemd_units', $2, 'x', now())",
            )
            .bind(dev)
            .bind(json!({"items": [{"name": "cups.service", "startup": "enabled", "state": "running", "findings": findings}]}))
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO device_reports (tenant_id, device_id, observed_at, received_at, settings, events)
                 VALUES ($1, $2, now(), now(), $3, '[]')",
            )
            .bind(DEFAULT_TENANT_ID)
            .bind(dev)
            .bind(json!([{"type": "linux.systemd_unit@1", "id": "cups.service", "state": state, "detail": detail}]))
            .execute(&pool)
            .await
            .unwrap();
        }
        // An older agent without the section: in no number (rule 5).
        device(&pool, "linux", g).await;
    })
    .await;

    let linux =
        get(&api, "/api/v1/services?platform=linux&limit=1", ADMIN).await["summary"].clone();
    let windows = get(&api, "/api/v1/services?limit=1", ADMIN).await["summary"].clone();
    for (field, kind, on_linux, on_windows) in [
        ("devices_reporting", "reporting", 2, 1),
        ("devices_with_findings", "finding", 1, 1),
        ("devices_failed", "failed", 1, 0),
        ("devices_rolled_back", "rolled_back", 1, 0),
        ("devices_pending_reboot", "pending_reboot", 0, 0),
    ] {
        assert_eq!(linux[field], on_linux, "{field}: {linux}");
        assert_eq!(windows[field], on_windows, "{field}: {windows}");
        for (platform, want) in [("&platform=linux", on_linux), ("", on_windows)] {
            let uri = format!("/api/v1/devices?counts=true&services={kind}{platform}");
            let l = get(&api, &uri, ADMIN).await;
            assert_eq!(l["counts"]["total"], want, "{uri}: {l}");
        }
    }
}

/// A product on a device: `cats`, running or not, signatures `age` days old.
async fn tool(pool: &PgPool, dev: Uuid, key: &str, cats: &[&str], running: bool, age: i64) {
    sqlx::query(&format!(
        "INSERT INTO device_security_tools (device_id, product_key, name, categories, running, enabled,
             sig_updated_at, first_seen, last_seen)
         VALUES ($1, $2, $2, $3, $4, true, now() - interval '{age} days', now(), now())"
    ))
    .bind(dev)
    .bind(key)
    .bind(cats.iter().map(|c| c.to_string()).collect::<Vec<_>>())
    .bind(running)
    .execute(pool)
    .await
    .unwrap();
}

async fn reports_tools(pool: &PgPool, dev: Uuid) {
    sqlx::query(
        "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
         VALUES ($1, 'security_tools', '{\"products\": []}', 'x', now())",
    )
    .bind(dev)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn each_security_tools_number_opens_a_list_with_that_many_devices(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let api = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let lab = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        let office = group(&pool, "Office").await;
        let lab = group(&pool, "Lab").await;
        for g in [office, lab] {
            let a = device(&pool, "windows", g).await;
            reports_tools(&pool, a).await;
            tool(&pool, a, "defender", &["antimalware"], true, 1).await;
            tool(&pool, a, "wazuh", &["siem"], true, 0).await;
            let b = device(&pool, "windows", g).await;
            reports_tools(&pool, b).await;
            tool(&pool, b, "defender", &["antimalware"], true, 20).await; // stale after 7 days
            let c = device(&pool, "linux", g).await;
            reports_tools(&pool, c).await;
            tool(&pool, c, "clamav", &["antimalware"], false, 3).await; // stopped: not running
            let d = device(&pool, "linux", g).await;
            reports_tools(&pool, d).await;
            // An older agent: no section, never a gap (rule 5).
            device(&pool, "windows", g).await;
            let gone = device(&pool, "windows", g).await;
            reports_tools(&pool, gone).await;
            retire(&pool, gone).await;
        }
        lab
    })
    .await;

    let lab_token = token(&api, "helpdesk", Some(vec![lab])).await;
    for (who, caller) in [("owner", ADMIN), ("lab helpdesk", lab_token.as_str())] {
        for days in [7, 30] {
            let o = get(
                &api,
                &format!("/api/v1/security-tools?stale_days={days}"),
                caller,
            )
            .await;
            let coverage = o["coverage"].as_array().unwrap();
            let sum = |f: &str| coverage.iter().map(|c| c[f].as_i64().unwrap()).sum::<i64>();
            let mut checks: Vec<(String, i64)> = vec![
                ("security=reporting".into(), sum("reporting")),
                (
                    format!("security=stale&stale_days={days}"),
                    sum("stale_signatures"),
                ),
            ];
            for c in coverage {
                let p = c["platform"].as_str().unwrap();
                let (reporting, n) = (
                    c["reporting"].as_i64().unwrap(),
                    c["antimalware"].as_i64().unwrap(),
                );
                checks.push((format!("platform={p}&security=with_antimalware"), n));
                checks.push((
                    format!("platform={p}&security=without_antimalware"),
                    reporting - n,
                ));
                checks.push((
                    format!("platform={p}&security=without_edr"),
                    reporting - c["edr"].as_i64().unwrap(),
                ));
            }
            for (q, want) in checks {
                let uri = format!("/api/v1/devices?hide_retired=true&counts=true&limit=500&{q}");
                let l = get(&api, &uri, caller).await;
                assert_eq!(l["counts"]["total"], want, "{who} {uri}: {l}");
                assert_eq!(
                    l["items"].as_array().unwrap().len() as i64,
                    want,
                    "{who} {uri}"
                );
            }
        }
    }
    // One stale PC per group at 7 days, none at 30.
    let l = get(&api, "/api/v1/devices?counts=true&security=stale", ADMIN).await;
    assert_eq!(l["counts"]["total"], 2, "{l}");
    let (s, v) = call(
        &api,
        Method::GET,
        "/api/v1/devices?security=with_firewall",
        ADMIN,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

async fn has_app(pool: &PgPool, dev: Uuid, key: &str, version: Option<&str>, app: Option<Uuid>) {
    sqlx::query(
        "INSERT INTO device_apps (device_id, app_key, name, version, first_seen, last_seen,
             catalog_app_id, origin)
         VALUES ($1, $2, 'Seven Zip', $3, now(), now(), $4, CASE WHEN $4 IS NULL THEN NULL ELSE 'mdm' END)",
    )
    .bind(dev)
    .bind(key)
    .bind(version)
    .bind(app)
    .execute(pool)
    .await
    .unwrap();
}

/// Each version with a number of devices, of an installed app, a tracked app, an app MyDM
/// installed, a security product and the agent, opens a list with that many devices.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn each_version_opens_a_list_of_the_devices_that_have_it(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let api = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let (feed, app, source) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let lab = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        let t = DEFAULT_TENANT_ID;
        for sql in [
            format!("INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) VALUES ('{feed}', '{t}', 'f', 'nuget_v2', 'https://feed.example', 't')"),
            format!("INSERT INTO apps (id, tenant_id, platform, identifier, name, created_by) VALUES ('{app}', '{t}', 'windows', '7zip', '7-Zip', 't')"),
            format!("INSERT INTO app_sources (id, tenant_id, feed_id, package_id, app_id, created_by) VALUES ('{source}', '{t}', '{feed}', '7zip', '{app}', 't')"),
            format!("INSERT INTO app_inventory_links (tenant_id, platform, app_key, source_id, name, created_by) VALUES ('{t}', 'windows', 'win:7-zip', '{source}', '7-Zip', 't'), ('{t}', 'windows', 'win:7-zip x86', '{source}', '7-Zip', 't')"),
        ] {
            sqlx::query(&sql).execute(&pool).await.unwrap();
        }
        let office = group(&pool, "Office").await;
        let lab = group(&pool, "Lab").await;
        for g in [office, lab] {
            // Both editions of one version: one device.
            let a = device(&pool, "windows", g).await;
            has_app(&pool, a, "win:7-zip", Some("26.05"), Some(app)).await;
            has_app(&pool, a, "win:7-zip x86", Some("26.05"), None).await;
            let b = device(&pool, "windows", g).await;
            has_app(&pool, b, "win:7-zip", Some("26.02"), None).await;
            let c = device(&pool, "windows", g).await;
            has_app(&pool, c, "win:7-zip", None, None).await; // no version
            has_app(&pool, c, "win:other", Some("26.05"), None).await;
            // The same key on Linux is another app.
            let d = device(&pool, "linux", g).await;
            has_app(&pool, d, "win:7-zip", Some("26.05"), None).await;
            let gone = device(&pool, "windows", g).await;
            has_app(&pool, gone, "win:7-zip", Some("26.05"), Some(app)).await;
            for (dev, v) in [(a, "4.18"), (b, "4.17"), (gone, "4.18")] {
                tool(&pool, dev, "defender", &["antimalware"], true, 1).await;
                sqlx::query("UPDATE device_security_tools SET version = $2 WHERE device_id = $1")
                    .bind(dev)
                    .bind(v)
                    .execute(&pool)
                    .await
                    .unwrap();
                sqlx::query("UPDATE devices SET agent_version = $2, status = 'active' WHERE id = $1")
                    .bind(dev)
                    .bind(v)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            retire(&pool, gone).await;
        }
        lab
    })
    .await;

    let lab_token = token(&api, "helpdesk", Some(vec![lab])).await;
    for (who, caller, groups) in [("owner", ADMIN, 2), ("lab helpdesk", lab_token.as_str(), 1)] {
        // What to open, the number it was opened from, and the name the list shows for it.
        let mut checks: Vec<(String, i64, Value)> = vec![];
        for a in get(&api, "/api/v1/installed-apps?include_os=true", caller)
            .await
            .as_array()
            .unwrap()
        {
            let q = format!(
                "platform={}&app_key={}",
                a["platform"].as_str().unwrap(),
                a["app_key"].as_str().unwrap().replace(' ', "%20")
            );
            checks.push((
                q.clone(),
                a["devices"].as_i64().unwrap(),
                json!("Seven Zip"),
            ));
            for v in a["versions"].as_array().unwrap() {
                checks.push((
                    format!("{q}&app_version={}", v["version"].as_str().unwrap()),
                    v["devices"].as_i64().unwrap(),
                    json!("Seven Zip"),
                ));
            }
        }
        assert_eq!(checks.len(), 4 + 6, "{who}: {checks:?}");
        let o = get(&api, "/api/v1/security-tools", caller).await;
        for p in o["products"].as_array().unwrap() {
            for v in p["versions"].as_array().unwrap() {
                checks.push((
                    format!(
                        "platform=windows&security_product=defender&app_version={}",
                        v["version"].as_str().unwrap()
                    ),
                    v["devices"].as_i64().unwrap(),
                    json!("defender"),
                ));
            }
        }
        checks.push((format!("app_source={source}"), 3 * groups, json!("7-Zip")));
        checks.push((
            format!("app_source={source}&app_version=26.05"),
            groups,
            json!("7-Zip"),
        ));
        checks.push((
            format!("app_source={source}&app_version="),
            groups,
            json!("7-Zip"),
        ));
        checks.push((
            format!("app_id={app}&app_version=26.05"),
            groups,
            json!("7-Zip"),
        ));
        checks.push((format!("app_id={app}&app_version=26.02"), 0, json!("7-Zip")));
        checks.push(("agent_version=4.18".into(), groups, Value::Null));
        checks.push(("app_key=win:none".into(), 0, Value::Null));
        for (q, want, name) in checks {
            let uri = format!("/api/v1/devices?hide_retired=true&counts=true&limit=500&{q}");
            let l = get(&api, &uri, caller).await;
            assert_eq!(l["counts"]["total"], want, "{who} {uri}: {l}");
            assert_eq!(
                l["items"].as_array().unwrap().len() as i64,
                want,
                "{who} {uri}"
            );
            assert_eq!(l["app_name"], name, "{who} {uri}");
        }
    }
    // The tracked app's own page counts the same devices.
    let d = get(
        &api,
        &format!("/api/v1/app-updates/sources/{source}"),
        ADMIN,
    )
    .await;
    let by: Vec<(&str, i64)> = d["installed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["version"].as_str().unwrap(),
                i["devices"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(by, [("26.05", 2), ("26.02", 2), ("", 2)], "{d}");
    let (s, v) = call(
        &api,
        Method::GET,
        "/api/v1/devices?app_version=26.05",
        ADMIN,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}
