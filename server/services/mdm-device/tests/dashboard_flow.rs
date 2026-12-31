// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The console's home page (`GET /api/v1/dashboard`; docs/design/compliance-configuration.md,
//! "Fleet dashboard"): devices by platform, compliance and when last seen, compliance profile
//! rates by profile and group, devices without any report counted as not reporting, retired
//! devices left out, and a caller limited to a device group seeing only that group.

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

/// A device; `seen` is an interval ago (`None`: never), `compliance` its last policy report.
async fn device(
    pool: &PgPool,
    platform: &str,
    group: Uuid,
    seen: Option<&str>,
    compliance: Option<&str>,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(&format!(
        "INSERT INTO devices (id, tenant_id, platform, hostname, serial, device_group_id, compliance, last_seen)
         VALUES ($1, $2, $3, $4, $4, $5, $6, {})",
        seen.map_or("NULL".to_string(), |s| format!("now() - interval '{s}'"))
    ))
    .bind(id)
    .bind(DEFAULT_TENANT_ID)
    .bind(platform)
    .bind(id.to_string())
    .bind(group)
    .bind(compliance)
    .execute(pool)
    .await
    .unwrap();
    id
}

/// The device's `os` section, with a clock that was `skew` seconds off (`None`: an agent that
/// sends no clock).
async fn clock(pool: &PgPool, dev: Uuid, skew: Option<i64>) {
    let data = match skew {
        Some(s) => json!({"name": "x", "clock": {"skew_seconds": s, "time_source": "ntp"}}),
        None => json!({"name": "x"}),
    };
    sqlx::query(
        "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
         VALUES ($1, 'os', $2, $3, now())",
    )
    .bind(dev)
    .bind(data)
    .bind("cd".repeat(32))
    .execute(pool)
    .await
    .unwrap();
}

async fn profile_result(pool: &PgPool, dev: Uuid, state: &str) {
    sqlx::query(
        "INSERT INTO device_compliance (device_id, tenant_id, setting_id, profile_id, profile_version,
             state, score, counts, results_sha256, checked_at, received_at)
         VALUES ($1, $2, 'cis', 'cis-l1', 1, $3, 50, '{}', $4, now(), now())",
    )
    .bind(dev)
    .bind(DEFAULT_TENANT_ID)
    .bind(state)
    .bind("ab".repeat(32))
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_home_page_counts_the_fleet_in_scope(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let api = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let (office, lab) = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        (group(&pool, "Office").await, group(&pool, "Lab").await)
    })
    .await;

    // Office: a compliant Windows PC seen today with a passing profile, a non-compliant one not
    // seen for 30 days with a failing profile, and a Linux PC that never reported anything.
    // Lab: a compliant Android phone, and a retired PC that must not count.
    let (w1, w2) = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        let w1 = device(&pool, "windows", office, Some("1 hour"), Some("compliant")).await;
        let w2 = device(
            &pool,
            "windows",
            office,
            Some("30 days"),
            Some("non_compliant"),
        )
        .await;
        device(&pool, "linux", office, None, None).await;
        device(&pool, "android", lab, Some("2 hours"), Some("compliant")).await;
        let gone = device(
            &pool,
            "windows",
            lab,
            Some("400 days"),
            Some("non_compliant"),
        )
        .await;
        sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1")
            .bind(gone)
            .execute(&pool)
            .await
            .unwrap();
        profile_result(&pool, w1, "compliant").await;
        profile_result(&pool, w2, "non_compliant").await;
        (w1, w2)
    })
    .await;
    let _ = (w1, w2);

    let (s, d) = call(&api, Method::GET, "/api/v1/dashboard", ADMIN, None).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(d["not_seen_days"], 7);
    let dev = &d["devices"];
    assert_eq!(dev["total"], 4, "the retired PC is left out: {d}");
    assert_eq!(dev["not_seen"], 1);
    assert_eq!(dev["never_seen"], 1);
    assert_eq!(
        dev["by_platform"],
        json!([{"key": "windows", "devices": 2}, {"key": "android", "devices": 1}, {"key": "linux", "devices": 1}])
    );
    // The Linux PC that never reported is not reporting, not failing.
    assert_eq!(
        dev["by_compliance"],
        json!([{"key": "compliant", "devices": 2}, {"key": "non_compliant", "devices": 1}, {"key": "not_reporting", "devices": 1}])
    );
    let c = &d["compliance"];
    assert_eq!(c["by_profile"][0]["profile_id"], "cis-l1");
    assert_eq!(c["by_profile"][0]["compliant"], 1);
    assert_eq!(c["by_profile"][0]["non_compliant"], 1);
    assert_eq!(c["by_group"].as_array().unwrap().len(), 1, "{c}");
    assert_eq!(c["by_group"][0]["group_name"], "Office");
    assert_eq!(c["by_group"][0]["results"], 2);
    assert_eq!(
        c["not_reporting"],
        json!([{"platform": "linux", "devices": 1}])
    );

    // A token limited to the Lab group sees only the Lab phone.
    let (s, t) = call(
        &api,
        Method::POST,
        "/api/v1/api-tokens",
        ADMIN,
        Some(json!({"name": "lab", "role": "read_only", "device_group_ids": [lab]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let lab_token = t["token"].as_str().unwrap();
    let (s, d) = call(&api, Method::GET, "/api/v1/dashboard", lab_token, None).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(d["devices"]["total"], 1, "{d}");
    assert_eq!(
        d["devices"]["by_platform"],
        json!([{"key": "android", "devices": 1}])
    );
    assert_eq!(d["compliance"]["by_profile"], json!([]));
    assert_eq!(d["compliance"]["by_group"], json!([]));
    assert_eq!(d["compliance"]["not_reporting"], json!([]));
}

/// A command the device ran: `status` (`failed`, `rejected`, `done`…), its result `ago`.
async fn command(pool: &PgPool, dev: Uuid, kind: &str, status: &str, ago: &str) {
    sqlx::query(&format!(
        "INSERT INTO device_commands (id, tenant_id, device_id, type, envelope, kid, issued_at,
             expires_at, created_by, status, result_at, result_detail)
         VALUES ($1, $2, $3, $4, '{{}}', 'cmd-1', now() - interval '{ago}' - interval '1 minute',
             now() + interval '1 day', 'test', $5, now() - interval '{ago}', 'it broke')"
    ))
    .bind(Uuid::new_v4())
    .bind(DEFAULT_TENANT_ID)
    .bind(dev)
    .bind(kind)
    .bind(status)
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

fn kinds(d: &Value) -> Vec<String> {
    d["approvals"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|w| w["kind"].as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn waiting(d: &Value, kind: &str) -> i64 {
    d["approvals"]
        .as_array()
        .and_then(|a| a.iter().find(|w| w["kind"] == kind))
        .map_or(-1, |w| w["waiting"].as_i64().unwrap())
}

/// What needs attention on the home page: each part only for a caller who may see the same items
/// on its own page, and device-bound items only for the caller's groups.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn attention_follows_permissions_and_group_scopes(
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
    let (office, lab, office_pc, lab_pc) = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        let office = group(&pool, "Office").await;
        let lab = group(&pool, "Lab").await;
        let w = device(&pool, "windows", office, Some("1 hour"), Some("compliant")).await;
        let l = device(&pool, "linux", lab, Some("1 hour"), Some("compliant")).await;
        // Failed in time: two on the office PC (one refused), one on the lab PC. Not counted:
        // a command that worked, one an older agent didn't know, and one that failed too long ago.
        command(&pool, w, "lock", "failed", "1 hour").await;
        command(&pool, w, "reboot", "rejected", "2 days").await;
        command(&pool, l, "lock", "failed", "3 hours").await;
        command(&pool, l, "lock", "done", "1 hour").await;
        command(&pool, l, "wipe", "unsupported", "1 hour").await;
        command(&pool, w, "lock", "failed", "30 days").await;
        // Approvals: admin rights on both PCs (one expired), App Store requests on both, a
        // security setting change.
        for (dev, ago) in [(w, "10 minutes"), (l, "20 minutes"), (l, "3 days")] {
            sqlx::query(&format!(
                "INSERT INTO admin_access_requests (id, tenant_id, device_id, account_name, minutes,
                     requested_at, received_at, status, requested_by, approval)
                 VALUES ($1, $2, $3, 'ana', 30, now() - interval '{ago}', now() - interval '{ago}',
                     'pending', 'ana', 'admin')"
            ))
            .bind(Uuid::new_v4())
            .bind(DEFAULT_TENANT_ID)
            .bind(dev)
            .execute(&pool)
            .await
            .unwrap();
        }
        let feed = Uuid::new_v4();
        sqlx::query("INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) VALUES ($1, $2, 'Debian', 'apt', 'https://feed.example', 't')")
            .bind(feed)
            .bind(DEFAULT_TENANT_ID)
            .execute(&pool)
            .await
            .unwrap();
        for dev in [w, l] {
            sqlx::query(
                "INSERT INTO store_requests (id, tenant_id, device_id, feed_id, package_id, name)
                 VALUES ($1, $2, $3, $4, 'htop', 'htop')",
            )
            .bind(Uuid::new_v4())
            .bind(DEFAULT_TENANT_ID)
            .bind(dev)
            .bind(feed)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO setting_change_requests (id, tenant_id, changes, versions, summary,
                 requested_by, expires_at)
             VALUES ($1, $2, '{}', '{}', '[]', 'someone', now() + interval '1 day')",
        )
        .bind(Uuid::new_v4())
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
        (office, lab, w, l)
    })
    .await;
    let _ = office;

    // The Owner sees every part, the whole fleet. Password views need a second admin only with
    // vault.approval_required, off by default: with none waiting that kind is left out. A
    // settings change waits, so that kind stays although settings.two_admin is off.
    let (s, d) = call(&api, Method::GET, "/api/v1/dashboard", ADMIN, None).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert!(d["certificates"]["keys"].is_array(), "{d}");
    assert_eq!(d["certificates"]["key_warn_days"], 60);
    assert_eq!(
        kinds(&d),
        [
            "admin_access",
            "store",
            "app_control",
            "settings",
            "script",
            "reconnect"
        ]
    );
    assert_eq!(
        waiting(&d, "admin_access"),
        2,
        "the expired one is left out: {d}"
    );
    assert_eq!(waiting(&d, "store"), 2);
    assert_eq!(waiting(&d, "settings"), 1);
    assert_eq!(waiting(&d, "script"), 0);
    let f = &d["failed_commands"];
    assert_eq!(f["days"], 7);
    assert_eq!(f["commands"], 3, "{f}");
    assert_eq!(
        f["by_type"],
        json!([{"type": "lock", "commands": 2, "devices": 2}, {"type": "reboot", "commands": 1, "devices": 1}])
    );
    let (s, l) = call(&api, Method::GET, "/api/v1/commands/failed", ADMIN, None).await;
    assert_eq!(s, StatusCode::OK, "{l}");
    assert_eq!(l["total"], 3);
    assert_eq!(l["items"][0]["type"], "lock", "newest first: {l}");
    assert_eq!(l["items"][0]["result_detail"], "it broke");

    // Password views waiting on both PCs (asked while approval was required): the kind is back.
    mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        for dev in [office_pc, lab_pc] {
            sqlx::query(
                "INSERT INTO credential_requests (id, tenant_id, device_id, account, reason,
                     requested_by, expires_at)
                 VALUES ($1, $2, $3, 'Administrator', 'printer driver', 'ana',
                     now() + interval '1 hour')",
            )
            .bind(Uuid::new_v4())
            .bind(DEFAULT_TENANT_ID)
            .bind(dev)
            .execute(&pool)
            .await
            .unwrap();
        }
    })
    .await;
    let (_, d) = call(&api, Method::GET, "/api/v1/dashboard", ADMIN, None).await;
    assert_eq!(waiting(&d, "credential_view"), 2, "{d}");

    // Helpdesk limited to the lab: no keys (no key.view), no script approvals (no
    // script.approve), password views yes; only the lab PC's requests and commands.
    let help = token(&api, "helpdesk", Some(vec![lab])).await;
    let (s, d) = call(&api, Method::GET, "/api/v1/dashboard", &help, None).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert!(d.get("certificates").is_none(), "{d}");
    assert_eq!(
        kinds(&d),
        [
            "admin_access",
            "credential_view",
            "store",
            "app_control",
            "settings",
            "reconnect"
        ]
    );
    assert_eq!(waiting(&d, "admin_access"), 1, "{d}");
    assert_eq!(waiting(&d, "credential_view"), 1, "{d}");
    assert_eq!(waiting(&d, "store"), 1);
    // The password view page lists the same request, named by its device.
    let (s, r) = call(
        &api,
        Method::GET,
        "/api/v1/credential-requests?open=true",
        &help,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let r = r.as_array().unwrap();
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0]["device_id"], json!(lab_pc));
    assert_eq!(r[0]["hostname"], json!(lab_pc.to_string()));
    assert_eq!(d["failed_commands"]["commands"], 1);
    let (_, l) = call(&api, Method::GET, "/api/v1/commands/failed", &help, None).await;
    assert_eq!(l["total"], 1, "{l}");
    let (_, l) = call(
        &api,
        Method::GET,
        "/api/v1/commands/failed?type=reboot",
        ADMIN,
        None,
    )
    .await;
    assert_eq!(l["total"], 1, "{l}");
    // The App Store request page shows the same requests the tile counts.
    let (s, r) = call(
        &api,
        Method::GET,
        "/api/v1/store-requests?state=pending",
        &help,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r.as_array().unwrap().len(), 1, "{r}");

    // Read-only: no password views either.
    let ro = token(&api, "read_only", None).await;
    let (s, d) = call(&api, Method::GET, "/api/v1/dashboard", &ro, None).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert!(d.get("certificates").is_none(), "{d}");
    assert_eq!(
        kinds(&d),
        ["admin_access", "store", "app_control", "settings"]
    );
    assert_eq!(waiting(&d, "admin_access"), 2);
    assert_eq!(d["failed_commands"]["commands"], 3);
}

/// Every number on the home page, and the device list's query that opens it (the console's
/// links, `console/src/deviceFilters.ts`): the list's total must be the number on the tile.
fn tiles(d: &Value) -> Vec<(String, i64)> {
    let dev = &d["devices"];
    let n = |v: &Value| v.as_i64().unwrap();
    let mut out = vec![
        (String::new(), n(&dev["total"])),
        ("&seen=not_seen".into(), n(&dev["not_seen"])),
        ("&seen=never".into(), n(&dev["never_seen"])),
    ];
    for state in mdm_db::dashboard::STATES {
        let count = dev["by_compliance"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["key"] == *state)
            .map_or(0, |c| n(&c["devices"]));
        out.push((format!("&compliance={state}"), count));
    }
    for state in mdm_db::dashboard::CLOCKS {
        out.push((format!("&clock={state}"), n(&d["clocks"][*state])));
    }
    for p in dev["by_platform"].as_array().unwrap() {
        out.push((
            format!("&platform={}", p["key"].as_str().unwrap()),
            n(&p["devices"]),
        ));
    }
    out
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn each_home_page_number_opens_a_list_with_that_many_devices(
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
    let (office, lab) = mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        let office = group(&pool, "Office").await;
        let lab = group(&pool, "Lab").await;
        // Every state and every way of being seen, in both groups, plus retired devices that
        // must never count, whatever they reported.
        // Clocks: right (exactly at the limit too), off ahead and behind, none reported; a
        // phone and a retired device far off never count.
        for g in [office, lab] {
            let d = device(&pool, "windows", g, Some("1 hour"), Some("compliant")).await;
            clock(&pool, d, Some(300)).await;
            let d = device(&pool, "windows", g, Some("30 days"), Some("non_compliant")).await;
            clock(&pool, d, Some(-900)).await;
            let d = device(&pool, "linux", g, Some("2 hours"), Some("pending")).await;
            clock(&pool, d, None).await;
            device(&pool, "linux", g, Some("3 hours"), None).await;
            let d = device(&pool, "android", g, None, None).await;
            clock(&pool, d, Some(9999)).await;
            let d = device(&pool, "freebsd", g, Some("9 days"), Some("compliant")).await;
            clock(&pool, d, Some(301)).await;
            for (seen, state) in [(Some("1 hour"), Some("compliant")), (None, None)] {
                let gone = device(&pool, "windows", g, seen, state).await;
                clock(&pool, gone, Some(9999)).await;
                sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1")
                    .bind(gone)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
        }
        device(&pool, "android", office, Some("1 day"), Some("pending")).await;
        (office, lab)
    })
    .await;
    let _ = office;

    let lab_token = token(&api, "helpdesk", Some(vec![lab])).await;
    for (who, caller) in [("owner", ADMIN), ("lab helpdesk", lab_token.as_str())] {
        let (s, d) = call(&api, Method::GET, "/api/v1/dashboard", caller, None).await;
        assert_eq!(s, StatusCode::OK, "{d}");
        let tiles = tiles(&d);
        for (q, want) in tiles {
            let uri = format!("/api/v1/devices?hide_retired=true&counts=true&limit=500{q}");
            let (s, v) = call(&api, Method::GET, &uri, caller, None).await;
            assert_eq!(s, StatusCode::OK, "{who} {uri}: {v}");
            assert_eq!(
                v["items"].as_array().unwrap().len() as i64,
                want,
                "{who} {uri}: {v}"
            );
            assert_eq!(v["counts"]["total"], want, "{who} {uri}: {v}");
        }
        // `counts` follows the filter too.
        let (_, v) = call(
            &api,
            Method::GET,
            "/api/v1/devices?counts=true&compliance=non_compliant",
            caller,
            None,
        )
        .await;
        assert_eq!(v["counts"]["compliant"], 0, "{v}");
        assert_eq!(v["counts"]["non_compliant"], v["counts"]["total"], "{v}");
        // The device list's own tiles open lists of as many devices, with and without a filter.
        for base in ["", "&platform=windows", "&compliance=compliant"] {
            let (_, v) = call(
                &api,
                Method::GET,
                &format!("/api/v1/devices?hide_retired=true&counts=true{base}"),
                caller,
                None,
            )
            .await;
            let c = &v["counts"];
            for (field, q) in [
                ("compliant", "compliance=compliant"),
                ("non_compliant", "compliance=non_compliant"),
                ("not_seen", "seen=not_seen"),
            ] {
                let key = q.split('=').next().unwrap();
                let uri = if base.contains(&format!("&{key}=")) {
                    if base != format!("&{q}") {
                        continue; // another value of the same key: the console shows no link there
                    }
                    format!("/api/v1/devices?hide_retired=true&counts=true&limit=500{base}")
                } else {
                    format!("/api/v1/devices?hide_retired=true&counts=true&limit=500{base}&{q}")
                };
                let (_, l) = call(&api, Method::GET, &uri, caller, None).await;
                assert_eq!(
                    l["counts"]["total"], c[field],
                    "{who} {uri}: {l} against {c}"
                );
            }
        }
    }

    // The owner sees both groups; the Lab helpdesk only the Lab, even without hide_retired:
    // the state and last-contact filters never match a retired device.
    let (_, v) = call(
        &api,
        Method::GET,
        "/api/v1/devices?compliance=compliant&counts=true",
        ADMIN,
        None,
    )
    .await;
    assert_eq!(v["counts"]["total"], 4, "{v}");
    let (_, v) = call(
        &api,
        Method::GET,
        "/api/v1/devices?seen=never&counts=true",
        &lab_token,
        None,
    )
    .await;
    assert_eq!(v["counts"]["total"], 1, "{v}");
    let (_, v) = call(
        &api,
        Method::GET,
        "/api/v1/devices?seen=recent&counts=true",
        ADMIN,
        None,
    )
    .await;
    // compliant, pending and not reporting (seen hours ago) in each group, and the Office phone.
    assert_eq!(v["counts"]["total"], 7, "{v}");

    // Clocks in both groups: the FreeBSD one ahead and the old Windows one behind are off; the
    // Windows one exactly at the limit is right; both Linux ones say nothing about their clock.
    let (_, d) = call(&api, Method::GET, "/api/v1/dashboard", ADMIN, None).await;
    assert_eq!(
        d["clocks"],
        json!({"off_secs": 300, "off": 4, "right": 2, "not_reported": 4}),
        "{d}"
    );

    // Unknown values are refused, not ignored.
    for q in [
        "compliance=failed",
        "seen=yesterday",
        "compliance=",
        "clock=slow",
    ] {
        let (s, v) = call(
            &api,
            Method::GET,
            &format!("/api/v1/devices?{q}"),
            ADMIN,
            None,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{q}: {v}");
    }
}
