// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ingest queue (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build
//! spec: ingest queue"): reports that arrive while the process is busy are queued and applied in
//! order, an audited event never waits, and crashes, parallel workers, retired devices and entries
//! that can't be applied lose nothing else. `load` (ignored) is the run with 10,000 devices.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use mdm_db::ingest::{self as queue, Kind};
use mdm_device::{busy, ingest};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

/// The busy counter is one per process, so these tests run one after the other.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

struct Lab {
    pool: PgPool,
    admin: Router,
    device: Router,
}

impl Lab {
    /// Four slots, so three held ones make the next request a queued one.
    async fn new(pool: PgPool, max_waiting: i64) -> Lab {
        let admin = mdm_api::router(mdm_api::AppState::new(
            pool.clone(),
            DEFAULT_TENANT_ID,
            &[ADMIN.to_string()],
        ));
        let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
        let (s, v) = call(
            &admin,
            Method::PATCH,
            "/api/v1/settings",
            Some(ADMIN),
            Some(
                json!({"values": {"devices.max_concurrent": 4, "ingest.max_waiting": max_waiting}}),
            ),
        )
        .await;
        assert!(s.is_success(), "{v}");
        Lab {
            pool,
            admin,
            device,
        }
    }

    async fn enroll(&self, admin: &Router, serial: &str) -> (Uuid, String) {
        let (_, t) = call(
            admin,
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(ADMIN),
            Some(json!({"platform": "linux"})),
        )
        .await;
        let (s, e) = call(
            &self.device,
            Method::POST,
            "/device/v1/enroll",
            None,
            Some(json!({"token": t["token"], "platform": "linux", "serial": serial})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{e}");
        (
            e["device_id"].as_str().unwrap().parse().unwrap(),
            e["device_credential"].as_str().unwrap().to_string(),
        )
    }

    async fn post(&self, cred: &str, path: &str, body: Value) -> (StatusCode, Value) {
        call(
            &self.device,
            Method::POST,
            &format!("/device/v1/{path}"),
            Some(cred),
            Some(body),
        )
        .await
    }

    async fn admin(&self, m: Method, path: &str) -> (StatusCode, Value) {
        call(
            &self.admin,
            m,
            &format!("/api/v1/{path}"),
            Some(ADMIN),
            None,
        )
        .await
    }

    async fn queued(&self, device: Uuid) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM ingest_queue WHERE device_id = $1")
            .bind(device)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn hostname(&self, device: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT hostname FROM devices WHERE id = $1")
            .bind(device)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn compliance(&self, device: Uuid) -> (Option<String>, i64) {
        sqlx::query_as(
            "SELECT compliance, (SELECT count(*) FROM device_reports WHERE device_id = d.id)
               FROM devices d WHERE id = $1",
        )
        .bind(device)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn push(&self, device: Uuid, kind: Kind, payload: Value) -> i64 {
        let mut c = self.pool.acquire().await.unwrap();
        queue::push(&mut c, DEFAULT_TENANT_ID, device, kind, &payload)
            .await
            .unwrap()
    }

    /// Work until nothing is due.
    async fn drain(&self) {
        while ingest::round(&self.pool).await.unwrap().is_some() {}
    }

    async fn sql(&self, q: &str) {
        sqlx::query(q).execute(&self.pool).await.unwrap();
    }
}

fn crowd() -> Vec<busy::Slot> {
    (0..3).map(|_| busy::take(0).unwrap()).collect()
}

fn inventory(host: &str) -> Value {
    json!({"sections": {"os": {"hostname": host, "version": "24.04"}}})
}

fn report(state: &str) -> Value {
    json!({"settings": [{"type": "desktop.time@1", "id": "default", "state": state}]})
}

fn results(passed: bool) -> Value {
    let outcome = if passed { "pass" } else { "fail" };
    json!({"setting_id": "cis", "report": {
        "profile_id": "p", "profile_version": 1, "checked_at": "2026-12-07T00:00:00Z",
        "results": [{"rule_id": "r1", "outcome": outcome}],
        "counts": {"pass": passed as u32, "fail": !passed as u32, "error": 0, "exempt": 0,
                   "not_applicable": 0, "unsupported": 0, "disabled": 0}, "score": if passed { 100 } else { 0 },
        "state": if passed { "compliant" } else { "non_compliant" }
    }})
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn queued_when_busy_and_applied_in_order(pool: PgPool) {
    let _one = ONE.lock().await;
    let lab = Lab::new(pool, 50_000).await;
    let (dev, cred) = lab.enroll(&lab.admin, "SN-1").await;

    // Room: applied in the request, nothing queued.
    let (s, v) = lab.post(&cred, "inventory", inventory("a")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["changed"], json!(["os"]));
    assert_eq!(lab.queued(dev).await, 0);
    let stored = v["hashes"].clone();

    // Busy: same answer fields, the hashes stored so far, nothing applied yet.
    let held = crowd();
    let (s, v) = lab.post(&cred, "inventory", inventory("b")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["hashes"], stored);
    assert_eq!(v["changed"], json!([]));
    let (s, v) = lab.post(&cred, "reports", report("failed")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["report_id"].as_i64().unwrap() > 0);
    let (s, v) = lab.post(&cred, "compliance/results", results(false)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["accepted"], json!(true));
    // A bad report still gets its answer at once.
    let (s, _) = lab.post(&cred, "inventory", json!({"sections": {}})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = lab
        .post(&cred, "reports", json!({"merged_policy_sha256": "x"}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    drop(held);
    assert_eq!(lab.queued(dev).await, 3);
    assert_eq!(lab.hostname(dev).await.as_deref(), Some("a"));
    let (_, v) = lab.admin(Method::GET, &format!("devices/{dev}")).await;
    assert_eq!(v["waiting_reports"], 3);
    assert_eq!(v["id"], json!(dev));
    let (_, v) = lab.admin(Method::GET, "ingest").await;
    assert_eq!((&v["waiting"], &v["failed"]), (&json!(3), &json!(0)));
    assert!(v["oldest"].is_string());

    // Room again, but older reports wait: the new ones join them.
    let (_, v) = lab.post(&cred, "inventory", inventory("c")).await;
    assert_eq!(v["hashes"], stored);
    lab.post(&cred, "reports", report("compliant")).await;
    lab.post(&cred, "compliance/results", results(true)).await;
    assert_eq!(lab.queued(dev).await, 6);

    lab.drain().await;
    assert_eq!(lab.queued(dev).await, 0);
    assert_eq!(lab.hostname(dev).await.as_deref(), Some("c"));
    assert_eq!(
        lab.compliance(dev).await,
        (Some("compliant".to_string()), 2)
    );
    let hosts: Vec<Value> = sqlx::query_scalar(
        "SELECT new_value FROM inventory_changes
          WHERE device_id = $1 AND item = 'hostname' ORDER BY id",
    )
    .bind(dev)
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(hosts, vec![json!("a"), json!("b"), json!("c")]);
    let state: String =
        sqlx::query_scalar("SELECT state FROM device_compliance WHERE device_id = $1")
            .bind(dev)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(state, "compliant");
    // The report keeps the time it arrived, not the time it was applied.
    let early: bool = sqlx::query_scalar(
        "SELECT bool_and(received_at < now()) AND count(DISTINCT received_at) = 2
           FROM device_reports WHERE device_id = $1",
    )
    .bind(dev)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert!(early);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn audited_events_never_wait(pool: PgPool) {
    let _one = ONE.lock().await;
    let lab = Lab::new(pool, 50_000).await;
    let (dev, cred) = lab.enroll(&lab.admin, "SN-1").await;
    let held = crowd();
    lab.post(&cred, "inventory", inventory("last")).await;
    assert_eq!(lab.queued(dev).await, 1);
    // Still busy: the waiting inventory is applied first, then this, before the answer.
    let (s, v) = lab
        .post(
            &cred,
            "reports",
            json!({"events": [{"type": "offline_unlock.unenroll", "at": "2026-12-07T00:00:00Z"}]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    drop(held);
    assert_eq!(lab.queued(dev).await, 0);
    assert_eq!(lab.hostname(dev).await.as_deref(), Some("last"));
    let (status, audited): (String, i64) = sqlx::query_as(
        "SELECT status, (SELECT count(*) FROM audit_log
                          WHERE action = 'device.event.offline_unlock.unenroll')
           FROM devices WHERE id = $1",
    )
    .bind(dev)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!((status.as_str(), audited), ("retired", 1));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn full_queue_and_queue_off(pool: PgPool) {
    let _one = ONE.lock().await;
    let lab = Lab::new(pool.clone(), 1).await;
    let (dev, cred) = lab.enroll(&lab.admin, "SN-1").await;
    let (other, cred2) = lab.enroll(&lab.admin, "SN-2").await;
    let held = crowd();
    let (s, _) = lab.post(&cred, "inventory", inventory("a")).await;
    assert_eq!(s, StatusCode::OK);
    // Full: busy, as without the queue.
    let (s, v) = lab.post(&cred2, "inventory", inventory("x")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["error"]["code"], "busy");
    assert_eq!(lab.queued(other).await, 0);
    drop(held);
    // Full but with room in the process: the device's waiting report goes first, then this one.
    let (s, v) = lab.post(&cred, "inventory", inventory("b")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["changed"], json!(["os"]));
    assert_eq!(lab.queued(dev).await, 0);
    assert_eq!(lab.hostname(dev).await.as_deref(), Some("b"));

    // 0: never queued, also while busy (a new router: the device API caches settings).
    let lab = Lab::new(pool, 0).await;
    let held = crowd();
    let (s, v) = lab.post(&cred2, "inventory", inventory("y")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    drop(held);
    assert_eq!(lab.hostname(other).await.as_deref(), Some("y"));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn crashes_and_parallel_workers(pool: PgPool) {
    let _one = ONE.lock().await;
    let lab = Lab::new(pool, 50_000).await;
    let (a, _) = lab.enroll(&lab.admin, "SN-A").await;
    let (b, _) = lab.enroll(&lab.admin, "SN-B").await;
    lab.push(a, Kind::Inventory, inventory("a")).await;
    lab.push(b, Kind::Inventory, inventory("b")).await;

    // A worker that claimed the first device and died before its commit: nothing is lost.
    let mut tx = lab.pool.begin().await.unwrap();
    let claimed = queue::claim(&mut tx, DEFAULT_TENANT_ID).await.unwrap();
    assert_eq!(claimed.unwrap().0, a);
    let entries = queue::next(&mut tx, a, false, 50).await.unwrap();
    queue::done(&mut tx, entries[0].id).await.unwrap();
    // Meanwhile another worker takes the second device and leaves the first alone.
    assert!(ingest::work_one(&lab.pool, DEFAULT_TENANT_ID)
        .await
        .unwrap());
    assert_eq!(lab.hostname(b).await.as_deref(), Some("b"));
    assert!(!ingest::work_one(&lab.pool, DEFAULT_TENANT_ID)
        .await
        .unwrap());
    drop(tx);
    lab.drain().await;
    assert_eq!(lab.hostname(a).await.as_deref(), Some("a"));
    assert_eq!(lab.queued(a).await, 0);

    // Many workers on one queue: each device's last report wins and every one is applied once.
    for i in 0..30 {
        for d in [a, b] {
            lab.push(d, Kind::Report, report("failed")).await;
            lab.push(d, Kind::Inventory, inventory(&format!("n{i}")))
                .await;
        }
    }
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let pool = lab.pool.clone();
            tokio::spawn(async move { while ingest::round(&pool).await.unwrap().is_some() {} })
        })
        .collect();
    for w in workers {
        w.await.unwrap();
    }
    for d in [a, b] {
        assert_eq!(lab.hostname(d).await.as_deref(), Some("n29"));
        assert_eq!(
            lab.compliance(d).await,
            (Some("non_compliant".to_string()), 30)
        );
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn tenants_take_turns_and_retired_devices_are_dropped(pool: PgPool) {
    let _one = ONE.lock().await;
    let lab = Lab::new(pool, 50_000).await;
    let second = Uuid::from_u128(0x2222);
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'second')")
        .bind(second)
        .execute(&lab.pool)
        .await
        .unwrap();
    let admin2 = mdm_api::router(mdm_api::AppState::new(
        lab.pool.clone(),
        second,
        &[ADMIN.to_string()],
    ));
    // A long queue in the first tenant, one late entry in the second.
    for i in 0..10 {
        let (d, _) = lab.enroll(&lab.admin, &format!("SN-{i}")).await;
        lab.push(d, Kind::Inventory, inventory("x")).await;
    }
    let (late, _) = lab.enroll(&admin2, "SN-LATE").await;
    let mut c = lab.pool.acquire().await.unwrap();
    queue::push(&mut c, second, late, Kind::Inventory, &inventory("late"))
        .await
        .unwrap();
    drop(c);
    assert_eq!(ingest::round(&lab.pool).await.unwrap(), Some(true));
    assert_eq!(lab.hostname(late).await.as_deref(), Some("late"));
    assert_eq!(
        queue::waiting(&lab.pool, DEFAULT_TENANT_ID).await.unwrap(),
        9
    );
    // The other tenant's admin sees none of it.
    let (_, v) = call(&admin2, Method::GET, "/api/v1/ingest", Some(ADMIN), None).await;
    assert_eq!(v["waiting"], 0);
    lab.drain().await;

    // Retired while its report waited: dropped, not applied.
    let (gone, _) = lab.enroll(&lab.admin, "SN-GONE").await;
    lab.push(gone, Kind::Inventory, inventory("ghost")).await;
    sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1")
        .bind(gone)
        .execute(&lab.pool)
        .await
        .unwrap();
    lab.drain().await;
    assert_eq!(lab.queued(gone).await, 0);
    assert_ne!(lab.hostname(gone).await.as_deref(), Some("ghost"));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn entries_that_cannot_be_applied(pool: PgPool) {
    let _one = ONE.lock().await;
    let lab = Lab::new(pool, 50_000).await;
    let (dev, cred) = lab.enroll(&lab.admin, "SN-1").await;
    let bad = lab.push(dev, Kind::Report, json!({"settings": 5})).await;
    lab.push(dev, Kind::Inventory, inventory("after")).await;
    lab.drain().await;
    // The bad one waits for its next try, the later one went on.
    assert_eq!(lab.hostname(dev).await.as_deref(), Some("after"));
    let (_, v) = lab.admin(Method::GET, "ingest").await;
    assert_eq!((&v["waiting"], &v["retrying"]), (&json!(1), &json!(1)));
    for n in 2..=5 {
        lab.sql("UPDATE ingest_queue SET next_try_at = now()").await;
        lab.drain().await;
        let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM ingest_queue WHERE id = $1")
            .bind(bad)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
        assert_eq!(attempts, n);
    }
    let (_, v) = lab.admin(Method::GET, "ingest").await;
    assert_eq!((&v["waiting"], &v["failed"]), (&json!(0), &json!(1)));
    let f = &v["failed_items"][0];
    assert_eq!((&f["id"], &f["kind"]), (&json!(bad), &json!("report")));
    assert_eq!(f["hostname"], "after");
    assert!(f["error"].as_str().unwrap().contains("invalid type"));
    assert!(f.get("payload").is_none());

    // Retry, audited; only for failed entries.
    let (s, _) = lab
        .admin(Method::POST, &format!("ingest/{bad}/retry"))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = lab
        .admin(Method::POST, &format!("ingest/{bad}/retry"))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'ingest.retry'")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
    lab.sql("DELETE FROM ingest_queue").await;

    // Entries that had an error and were passed by a newer report don't bring old state back: the
    // report adds its history line, inventory is dropped, results only of the same setting.
    lab.push(dev, Kind::Report, report("failed")).await;
    lab.push(dev, Kind::Inventory, inventory("old")).await;
    lab.push(dev, Kind::ComplianceResults, results(false)).await;
    let mut elsewhere = results(false);
    elsewhere["setting_id"] = json!("other");
    lab.push(dev, Kind::ComplianceResults, elsewhere).await;
    lab.sql("UPDATE ingest_queue SET attempts = 1, next_try_at = now() + interval '1 hour'")
        .await;
    let (_, v) = lab.post(&cred, "reports", report("compliant")).await;
    assert!(v["report_id"].is_i64());
    let (_, v) = lab.post(&cred, "inventory", inventory("new")).await;
    assert_eq!(v["changed"], json!(["os"]));
    lab.post(&cred, "compliance/results", results(true)).await;
    assert_eq!(lab.queued(dev).await, 2);
    lab.sql("UPDATE ingest_queue SET next_try_at = now()").await;
    lab.drain().await;
    assert_eq!(lab.queued(dev).await, 0);
    assert_eq!(lab.hostname(dev).await.as_deref(), Some("new"));
    assert_eq!(
        lab.compliance(dev).await,
        (Some("compliant".to_string()), 2)
    );
    let states: Vec<(String, String)> = sqlx::query_as(
        "SELECT setting_id, state FROM device_compliance WHERE device_id = $1 ORDER BY 1",
    )
    .bind(dev)
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(
        states,
        vec![
            ("cis".to_string(), "compliant".to_string()),
            ("other".to_string(), "non_compliant".to_string())
        ]
    );

    // Failed entries go after a week.
    lab.push(dev, Kind::Report, json!(1)).await;
    lab.push(dev, Kind::Report, json!(2)).await;
    lab.sql(
        "UPDATE ingest_queue SET failed_at = now() - CASE payload WHEN '1' THEN interval '8 days'
                                                      ELSE interval '6 days' END",
    )
    .await;
    assert_eq!(queue::purge(&lab.pool).await.unwrap(), 1);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn personal_phones_are_stripped_before_queueing(pool: PgPool) {
    let _one = ONE.lock().await;
    let lab = Lab::new(pool, 50_000).await;
    let (dev, cred) = lab.enroll(&lab.admin, "SN-1").await;
    sqlx::query("UPDATE devices SET management_mode = 'byod_work_profile' WHERE id = $1")
        .bind(dev)
        .execute(&lab.pool)
        .await
        .unwrap();
    let held = crowd();
    let (s, v) = lab
        .post(
            &cred,
            "inventory",
            json!({"sections": {
                "hardware": {"model": "Pixel", "serial": "SECRET-SERIAL", "imeis": ["358240051111110"]},
                "network": {"interfaces": [{"name": "wlan0", "addresses": ["192.168.1.20"]}]}
            }}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    drop(held);
    let payload: Value =
        sqlx::query_scalar("SELECT payload FROM ingest_queue WHERE device_id = $1")
            .bind(dev)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(payload["sections"], json!({"hardware": {"model": "Pixel"}}));
}

/// 10,000 devices send their inventory and a report at once, with the queue off and on. Prints
/// the figures the design document quotes. `cargo test -p mdm-device --release --test ingest_flow
/// load -- --ignored --nocapture`
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
#[ignore]
async fn load(pool: PgPool) {
    use std::time::{Duration, Instant};
    let _one = ONE.lock().await;
    const DEVICES: usize = 10_000;
    let opts = (*pool.connect_options()).clone();
    // As `main.rs`: 20 connections, a quarter of them for the worker.
    let pool = mdm_db::tenant_scope::guard(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(20)
            .acquire_timeout(Duration::from_secs(120)),
    )
    .connect_with(opts)
    .await
    .unwrap();
    for max_waiting in [0i64, 50_000] {
        sqlx::query("TRUNCATE devices CASCADE")
            .execute(&pool)
            .await
            .unwrap();
        let creds: Vec<String> = (0..DEVICES)
            .map(|_| mdm_core::secrets::generate_secret("mdmdev"))
            .collect();
        let hashes: Vec<String> = creds
            .iter()
            .map(|c| mdm_core::secrets::hash_secret(c))
            .collect();
        sqlx::query(
            "INSERT INTO devices (id, tenant_id, platform, credential_hash)
             SELECT gen_random_uuid(), $1, 'linux', h FROM unnest($2::text[]) h",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(&hashes)
        .execute(&pool)
        .await
        .unwrap();
        let admin = mdm_api::router(mdm_api::AppState::new(
            pool.clone(),
            DEFAULT_TENANT_ID,
            &[ADMIN.to_string()],
        ));
        let (s, v) = call(
            &admin,
            Method::PATCH,
            "/api/v1/settings",
            Some(ADMIN),
            Some(json!({"values": {"devices.max_concurrent": 400, "ingest.max_waiting": max_waiting}})),
        )
        .await;
        assert!(s.is_success(), "{v}");
        let st = mdm_device::AppState::new(mdm_db::roles::as_device(&pool));
        // Workers never end, so start them once: five, as `main.rs` does. With the queue off
        // nothing waits for them.
        if max_waiting > 0 {
            ingest::spawn(&st, 5);
        }
        let device = mdm_device::router(st);
        let apps: Vec<Value> = (0..200)
            .map(|i| json!({"app_key": format!("app-{i}"), "name": format!("App {i}"), "version": "1.0"}))
            .collect();
        let inv = json!({"sections": {"os": {"hostname": "h", "version": "24.04"}, "apps": apps}});

        // Each device tries until it is taken, coming back after a second when told it is busy
        // (real devices wait two minutes), then sends its report the same way.
        let start = Instant::now();
        let tasks: Vec<_> = creds
            .into_iter()
            .map(|cred| {
                let (device, inv) = (device.clone(), inv.clone());
                tokio::spawn(async move {
                    let (mut refused, mut took) = (0u32, Duration::ZERO);
                    for (path, body) in [("inventory", inv), ("reports", report("compliant"))] {
                        loop {
                            let t = Instant::now();
                            let (s, v) = call(
                                &device,
                                Method::POST,
                                &format!("/device/v1/{path}"),
                                Some(&cred),
                                Some(body.clone()),
                            )
                            .await;
                            if s == StatusCode::OK {
                                took = took.max(t.elapsed());
                                break;
                            }
                            assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
                            refused += 1;
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                    (refused, took)
                })
            })
            .collect();
        let mut out = Vec::with_capacity(DEVICES);
        for t in tasks {
            out.push(t.await.unwrap());
        }
        let taken = start.elapsed();
        while queue::waiting(&pool, DEFAULT_TENANT_ID).await.unwrap() > 0 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let applied = start.elapsed();
        let refused: u32 = out.iter().map(|o| o.0).sum();
        let mut slow: Vec<Duration> = out.iter().map(|o| o.1).collect();
        slow.sort();
        println!(
            "max_waiting {max_waiting}: every report taken after {taken:.1?}, all applied after {applied:.1?}, \
             busy answers {refused}, slowest request per device p50 {:.2?} p95 {:.2?}",
            slow[DEVICES / 2],
            slow[DEVICES * 95 / 100],
        );
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM device_reports")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, DEVICES as i64);
    }
}

/// One profile carried by two settings is listed and counted once; results of a setting the device
/// no longer has, or that doesn't apply to it, go away with its next report; audit mode is test only.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn results_follow_what_the_device_reports(pool: PgPool) {
    let _one = ONE.lock().await;
    let lab = Lab::new(pool, 50_000).await;
    let (dev, cred) = lab.enroll(&lab.admin, "SN-1").await;
    let with_id = |id: &str, passed: bool| {
        let mut r = results(passed);
        r["setting_id"] = json!(id);
        // A device can't make its own failure count as a test.
        r["test_only"] = json!(true);
        r
    };
    for (id, passed) in [("old-id", false), ("new-id", true), ("office", false)] {
        let (s, v) = lab
            .post(&cred, "compliance/results", with_id(id, passed))
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let list = format!("compliance/results?device_id={dev}");
    let (_, v) = lab.admin(Method::GET, &list).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["items"][0]["setting_id"], "office", "the newest");
    let (_, v) = lab.admin(Method::GET, "compliance/summary").await;
    assert_eq!(v["profiles"][0]["devices"], 1, "{v}");
    assert_eq!(v["profiles"][0]["non_compliant"], 1, "{v}");
    // A named setting still gives its own rules.
    let (_, v) = lab
        .admin(Method::GET, &format!("{list}&setting_id=new-id"))
        .await;
    assert_eq!(v["rules"].as_array().unwrap().len(), 1, "{v}");

    let profile = |id: &str, detail: &str| json!({"type": "desktop.compliance_profile@1", "id": id, "state": "compliant", "detail": detail});
    let (s, v) = lab
        .post(
            &cred,
            "reports",
            json!({"settings": [
                profile("new-id", "score 100%"),
                profile("office", "not applicable on this device: Microsoft 365 Apps is not installed"),
            ]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = lab.admin(Method::GET, &list).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["items"][0]["setting_id"], "new-id");
    assert_eq!(v["items"][0]["state"], "compliant");

    // Stored before the server knew the mode: the report says it is a test.
    lab.post(&cred, "compliance/results", with_id("new-id", false))
        .await;
    lab.post(
        &cred,
        "reports",
        json!({"settings": [profile("new-id", "test only: score 0%, 1 rules failing")]}),
    )
    .await;
    let (_, v) = lab.admin(Method::GET, "compliance/summary").await;
    let p = &v["profiles"][0];
    assert_eq!(
        (&p["test_only"], &p["non_compliant"], &p["unknown"]),
        (&json!(1), &json!(0), &json!(0)),
        "{v}"
    );
    // Every earlier result is still in the profile's history, also of settings long gone.
    let (_, v) = lab
        .admin(
            Method::GET,
            &format!("compliance/history?device_id={dev}&profile_id=p"),
        )
        .await;
    let past = v["items"].as_array().unwrap();
    let ids: Vec<&str> = past
        .iter()
        .map(|x| x["setting_id"].as_str().unwrap())
        .collect();
    for id in ["old-id", "new-id", "office"] {
        assert!(ids.contains(&id), "{v}");
    }
    let old = past.iter().find(|x| x["setting_id"] == "old-id").unwrap();
    assert_eq!(
        (&old["pass"], &old["fail"], &old["failing"]),
        (&json!(0), &json!(1), &json!(["r1"]))
    );
    // A report without settings says nothing about them.
    lab.post(&cred, "reports", json!({"settings": []})).await;
    let (_, v) = lab.admin(Method::GET, &list).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1, "{v}");
}
