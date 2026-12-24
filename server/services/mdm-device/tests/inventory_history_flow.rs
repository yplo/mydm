// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Inventory history (docs/contracts/v1.md §44): hardware components, the as-of view, the
//! device timeline, the fleet change query and retention of past inventories.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

struct Apps {
    admin: Router,
    device: Router,
}

/// A pool with row-level security on, as in the services (mdm_db::tenant_scope).
async fn guarded(opts: PgPoolOptions, connect: PgConnectOptions) -> PgPool {
    mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap()
}

fn apps(pool: &PgPool) -> Apps {
    Apps {
        admin: mdm_api::router(mdm_api::AppState::new(
            pool.clone(),
            DEFAULT_TENANT_ID,
            &[ADMIN.to_string()],
        )),
        device: mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(pool))),
    }
}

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
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn q(t: chrono::DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
        .replace('+', "%2B")
}

/// A Linux device enrolled into a new group with the given inventory; returns (id, credential, group).
async fn enrolled(a: &Apps, group: &str, sections: Value) -> (String, String, String) {
    let (s, g) = call(
        &a.admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(ADMIN),
        Some(json!({ "name": group })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    let (s, t) = call(
        &a.admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"platform": "linux", "device_group_id": g["id"], "expires_in_hours": 1})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let (s, v) = call(
        &a.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(
            json!({"token": t["token"], "platform": "linux", "hostname": group,
                    "serial": format!("SN-{group}"), "agent_version": "0.1.0",
                    "inventory": {"sections": sections}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    (
        v["device_id"].as_str().unwrap().into(),
        v["device_credential"].as_str().unwrap().into(),
        g["id"].as_str().unwrap().into(),
    )
}

async fn report(a: &Apps, cred: &str, sections: Value) {
    let (s, v) = call(
        &a.device,
        Method::POST,
        "/device/v1/inventory",
        Some(cred),
        Some(json!({ "sections": sections })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn admin_get(a: &Apps, uri: &str) -> Value {
    let (s, v) = call(&a.admin, Method::GET, uri, Some(ADMIN), None).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {v}");
    v
}

/// Free space, the order of addresses and a ZFS pool's shrinking total leave no row; a new disk
/// and another address do. The current copy always has the newest figures.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_timeline_leaves_out_what_only_moves(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let a = apps(&pool);
    let sections = |free: u64, extra: bool, addresses: Value| {
        let mut disks = vec![
            json!({"mount": "/", "fs": "ext4", "total_bytes": 1000, "free_bytes": free}),
            json!({"mount": "/tank", "fs": "zfs", "total_bytes": 500 + free, "free_bytes": free}),
        ];
        if extra {
            disks.push(
                json!({"mount": "/data", "fs": "ext4", "total_bytes": 2000, "free_bytes": 1}),
            );
        }
        let total: u64 = disks
            .iter()
            .map(|d| d["total_bytes"].as_u64().unwrap())
            .sum();
        json!({
            "hardware": {"model": "X1", "storage_bytes": total, "disks": disks},
            "network": {"interfaces": [{"name": "eth0", "mac": "00:0c:29:b5:bb:f8", "addresses": addresses}]},
        })
    };
    let home = json!(["192.168.1.5/24", "fe80::1/64"]);
    let (id, cred, _) = enrolled(&a, "lab-noise", sections(400, false, home)).await;
    let enrolled_at = Utc::now();
    let rows = || async {
        let uri = format!("/api/v1/devices/{id}/timeline?kinds=hardware,inventory&limit=200");
        let since = q(enrolled_at);
        let tl = admin_get(&a, &uri).await;
        let mut items: Vec<String> = tl["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["at"].as_str().unwrap() > since.as_str())
            .flat_map(|r| r["params"]["changes"].as_array().unwrap().clone())
            .map(|c| c["item"].as_str().unwrap().to_string())
            .collect();
        items.sort();
        items
    };

    let swapped = json!(["fe80::1/64", "192.168.1.5/24"]);
    report(&a, &cred, sections(300, false, swapped.clone())).await;
    assert_eq!(rows().await, Vec::<String>::new());
    let v = admin_get(&a, &format!("/api/v1/devices/{id}/inventory")).await;
    assert_eq!(
        v["sections"]["hardware"]["data"]["disks"][0]["free_bytes"],
        300
    );

    report(&a, &cred, sections(200, true, swapped)).await;
    assert_eq!(rows().await, vec!["disk:total:", "disks", "storage_bytes"]);
    report(&a, &cred, sections(200, true, json!(["192.168.1.9/24"]))).await;
    assert_eq!(
        rows().await,
        vec!["disk:total:", "disks", "interfaces", "storage_bytes"]
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn components_as_of_and_timeline(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let a = apps(&pool);
    let before_enroll = Utc::now();
    let r1 = json!({
        "hardware": {"model": "X1", "memory_bytes": 8_589_934_592u64,
                     "physical_disks": [{"model": "Samsung 980", "serial": "DISK-A", "size_bytes": 500_000_000_000u64}]},
        "apps": [{"app_key": "chrome", "name": "Chrome", "version": "130"}]
    });
    let (id, cred, _) = enrolled(&a, "lab-hist", r1.clone()).await;
    let t1 = Utc::now();

    // Components: total memory (no modules sent) and one disk.
    let hw = admin_get(&a, &format!("/api/v1/devices/{id}/hardware")).await;
    let ids: Vec<&str> = hw
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["identity"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["disk:DISK-A", "memory:total:"]);

    // The disk is swapped, memory doubles, Chrome updates.
    let r2 = json!({
        "hardware": {"model": "X1", "memory_bytes": 17_179_869_184u64,
                     "physical_disks": [{"model": "WD SN770", "serial": "DISK-B", "size_bytes": 1_000_000_000_000u64}]},
        "apps": [{"app_key": "chrome", "name": "Chrome", "version": "131"}]
    });
    report(&a, &cred, r2.clone()).await;
    let t2 = Utc::now();

    let hw = admin_get(&a, &format!("/api/v1/devices/{id}/hardware?removed=true")).await;
    let rows: Vec<(String, bool)> = hw
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["identity"].as_str().unwrap().into(),
                c["removed_at"].is_null(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            ("disk:DISK-B".into(), true),
            ("memory:total:".into(), true),
            ("disk:DISK-A".into(), false)
        ]
    );
    let present = admin_get(&a, &format!("/api/v1/devices/{id}/hardware")).await;
    assert_eq!(present.as_array().unwrap().len(), 2);
    assert_eq!(present[1]["capacity"], 17_179_869_184i64);

    // As-of: before enrollment nothing, between the reports exactly the first one, now the second.
    let v = admin_get(
        &a,
        &format!("/api/v1/devices/{id}/inventory?as_of={}", q(before_enroll)),
    )
    .await;
    assert_eq!(v["sections"], json!({}));
    assert_eq!(v["reconstructed"], true);
    let v = admin_get(
        &a,
        &format!("/api/v1/devices/{id}/inventory?as_of={}", q(t1)),
    )
    .await;
    assert_eq!(v["sections"]["hardware"]["data"], r1["hardware"]);
    assert_eq!(v["sections"]["apps"]["data"][0]["version"], "130");
    let v = admin_get(
        &a,
        &format!("/api/v1/devices/{id}/inventory?as_of={}", q(t2)),
    )
    .await;
    assert_eq!(v["sections"]["hardware"]["data"], r2["hardware"]);
    assert_eq!(v["sections"]["apps"]["data"][0]["version"], "131");
    // Without as_of the answer is as before (no new fields).
    let v = admin_get(&a, &format!("/api/v1/devices/{id}/inventory")).await;
    assert!(v.get("as_of").is_none() && v.get("reconstructed").is_none());
    assert_eq!(v["sections"]["apps"]["data"][0]["version"], "131");

    // Timeline: the second report is one row per section, newest first; the disk swap is in
    // the hardware row; enrollment shows as a management row.
    let tl = admin_get(&a, &format!("/api/v1/devices/{id}/timeline")).await;
    let items = tl["items"].as_array().unwrap();
    let hw_row = items
        .iter()
        .find(|r| r["kind"] == "hardware" && r["at"].as_str().unwrap() > q(t1).as_str())
        .expect("hardware row");
    let changes: Vec<&str> = hw_row["params"]["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["item"].as_str().unwrap())
        .collect();
    assert!(
        changes.contains(&"disk:DISK-A") && changes.contains(&"disk:DISK-B"),
        "{changes:?}"
    );
    let app_row = items.iter().find(|r| r["kind"] == "apps").unwrap();
    assert_eq!(app_row["title_key"], "inventory.changed");
    assert_eq!(app_row["params"]["changes"][0]["new"]["version"], "131");
    assert!(items.iter().any(|r| r["kind"] == "management"), "{tl}");

    // Filter by kind; an unknown kind is refused.
    let tl = admin_get(&a, &format!("/api/v1/devices/{id}/timeline?kinds=apps")).await;
    assert!(tl["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["kind"] == "apps"));
    assert_eq!(tl["items"].as_array().unwrap().len(), 2);
    let (s, _) = call(
        &a.admin,
        Method::GET,
        &format!("/api/v1/devices/{id}/timeline?kinds=bogus"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Paging: one row at a time never loses a row.
    let all = admin_get(&a, &format!("/api/v1/devices/{id}/timeline?limit=200")).await["items"]
        .as_array()
        .unwrap()
        .len();
    let mut seen = 0;
    let mut cursor: Option<String> = None;
    loop {
        let uri = match &cursor {
            Some(c) => format!(
                "/api/v1/devices/{id}/timeline?limit=1&before={}",
                c.replace('+', "%2B")
            ),
            None => format!("/api/v1/devices/{id}/timeline?limit=1"),
        };
        let page = admin_get(&a, &uri).await;
        seen += page["items"].as_array().unwrap().len();
        match page["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.into()),
            None => break,
        }
    }
    assert_eq!(seen, all);

    // Numbered pages hold the same rows in the same order, each exactly once.
    let whole = admin_get(&a, &format!("/api/v1/devices/{id}/timeline?limit=200")).await;
    let mut paged = Vec::new();
    for offset in (0..all + 2).step_by(2) {
        let p = admin_get(
            &a,
            &format!("/api/v1/devices/{id}/timeline?limit=2&offset={offset}"),
        )
        .await;
        assert_eq!(p["total"], all, "{p}");
        paged.extend(p["items"].as_array().unwrap().clone());
    }
    assert_eq!(&paged, whole["items"].as_array().unwrap());
    let apps = admin_get(
        &a,
        &format!("/api/v1/devices/{id}/timeline?kinds=apps&limit=1&offset=1"),
    )
    .await;
    assert_eq!(apps["total"], 2);
    assert_eq!(apps["items"].as_array().unwrap().len(), 1);

    // Fleet question: which devices changed Chrome.
    let f = admin_get(&a, "/api/v1/inventory/changes?section=apps&item=chrome").await;
    let f = f["items"].as_array().unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0]["change"], "changed");
    assert_eq!(f[0]["hostname"], "lab-hist");
    let (s, _) = call(
        &a.admin,
        Method::GET,
        "/api/v1/inventory/changes",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn older_agent_without_hardware_lists(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let a = apps(&pool);
    // An agent that sends only a model: no components, and a later report without a
    // hardware section removes nothing.
    let (id, cred, _) = enrolled(&a, "lab-old", json!({"hardware": {"model": "VM"}})).await;
    report(&a, &cred, json!({"os": {"version": "24.04"}})).await;
    let hw = admin_get(&a, &format!("/api/v1/devices/{id}/hardware?removed=true")).await;
    assert_eq!(hw, json!([]));
    // A device that only sends totals keeps them when other sections change.
    let (id2, cred2, _) = enrolled(
        &a,
        "lab-android",
        json!({"hardware": {"memory_bytes": 4_000_000_000u64}}),
    )
    .await;
    report(&a, &cred2, json!({"os": {"version": "15"}})).await;
    let hw = admin_get(&a, &format!("/api/v1/devices/{id2}/hardware?removed=true")).await;
    assert_eq!(hw.as_array().unwrap().len(), 1);
    assert!(hw[0]["removed_at"].is_null());
    let _ = id;
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn retention_keeps_the_version_at_the_limit(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let a = apps(&pool);
    let (id, cred, _) = enrolled(&a, "lab-ret", json!({"os": {"version": "1"}})).await;
    report(&a, &cred, json!({"os": {"version": "2"}})).await;
    report(&a, &cred, json!({"os": {"version": "3"}})).await;
    // Move the first two versions far into the past (900 and 800 days ago).
    let dev: uuid::Uuid = id.parse().unwrap();
    for (version, days) in [("1", 900), ("2", 800)] {
        sqlx::query(
            "UPDATE inventory_section_versions SET received_at = now() - make_interval(days => $3)
              WHERE device_id = $1 AND data->>'version' = $2",
        )
        .bind(dev)
        .bind(version)
        .bind(days)
        .execute(&pool)
        .await
        .unwrap();
    }
    let (s, run) = call(
        &a.admin,
        Method::POST,
        "/api/v1/cleanup/run",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{run}");
    assert_eq!(run["summary"]["inventory_versions_pruned"], 1);
    // 750 days ago (past the 730-day limit) still answers with version 2.
    let at = Utc::now() - Duration::days(750);
    let v = admin_get(
        &a,
        &format!("/api/v1/devices/{id}/inventory?as_of={}", q(at)),
    )
    .await;
    assert_eq!(v["sections"]["os"]["data"]["version"], "2");
    let at = Utc::now() - Duration::days(850);
    let v = admin_get(
        &a,
        &format!("/api/v1/devices/{id}/inventory?as_of={}", q(at)),
    )
    .await;
    assert_eq!(v["sections"], json!({}));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn read_only_token_and_scope(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guarded(opts, connect).await;
    let a = apps(&pool);
    let (id, _, _) = enrolled(&a, "lab-scope", json!({"os": {"version": "1"}})).await;
    let (_, other) = call(
        &a.admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(ADMIN),
        Some(json!({"name": "other"})),
    )
    .await;
    let (s, tok) = call(
        &a.admin,
        Method::POST,
        "/api/v1/api-tokens",
        Some(ADMIN),
        Some(json!({"name": "scoped", "role": "read_only", "device_group_ids": [other["id"]]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let t = tok["token"].as_str().unwrap();
    // A read-only token scoped to another group sees no fleet changes and not this device.
    let (s, v) = call(
        &a.admin,
        Method::GET,
        "/api/v1/inventory/changes?section=os",
        Some(t),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"], json!([]));
    let (s, _) = call(
        &a.admin,
        Method::GET,
        &format!("/api/v1/devices/{id}/timeline"),
        Some(t),
        None,
    )
    .await;
    assert_ne!(s, StatusCode::OK);
    // Without a credential: nothing.
    let (s, _) = call(
        &a.admin,
        Method::GET,
        &format!("/api/v1/devices/{id}/timeline"),
        None,
        None,
    )
    .await;
    assert_ne!(s, StatusCode::OK);
}
