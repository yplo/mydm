// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Nightly cleanup (PLAN.md, "One place for apps and updates": retention): replaced Windows
//! update approvals are revoked after the grace, old approved app versions are retired beyond
//! what each app keeps, and unused content-store files are listed, then deleted only once the
//! Owner turns deletion on. Needs `DATABASE_URL`; each test gets a fresh database.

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
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const OLD: &str = "aaaaaaaa-0000-0000-0000-000000000001";
const NEW: &str = "bbbbbbbb-0000-0000-0000-000000000002";

async fn call(app: &Router, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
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

fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn cleanup_revokes_retires_and_lists_then_deletes(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-cleanup-test-{}", Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(dir.clone());
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_content(store.clone());
    let admin = mdm_api::router(st.clone());
    let (_, group) = call(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "PCs"})),
    )
    .await;
    let gid = group["id"].as_str().unwrap().to_string();

    // Two blobs, old enough: one an update file of the replacing update, one used by nothing.
    let used = store
        .put_bytes(b"replacing update file", 1 << 20)
        .await
        .unwrap()
        .sha256;
    let unused = store
        .put_bytes(b"left over installer", 1 << 20)
        .await
        .unwrap()
        .sha256;
    for s in [&used, &unused] {
        sqlx::query("INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by, created_at) VALUES ($1, $2, 20, 'application/octet-stream', 'test', now() - interval '90 days')")
            .bind(DEFAULT_TENANT_ID).bind(s).execute(&pool).await.unwrap();
    }

    // A Windows update replaced by a newer one; the old one approved for the group, the new one
    // for every group.
    let mut conn = pool.acquire().await.unwrap();
    let files = vec![(
        "D1".to_string(),
        "new.cab".to_string(),
        "http://dl/new.cab".to_string(),
    )];
    let new_up =
        |id: &'static str,
         by: &'static [String],
         sup: &'static [String],
         f: &'static [(String, String, String)]| mdm_db::os_updates::NewUpdate {
            update_id: id,
            revision_number: 100,
            revision_id: 1,
            kb: None,
            title: id,
            classification: None,
            classification_name: None,
            severity: None,
            products: &[],
            product_names: &[],
            is_bundle: true,
            superseded_by: by,
            supersedes: sup,
            published_at: None,
            files: f,
        };
    let by: &'static [String] = Box::leak(Box::new([NEW.to_string()]));
    let sup: &'static [String] = Box::leak(Box::new([OLD.to_string()]));
    let f: &'static [(String, String, String)] = Box::leak(files.into_boxed_slice());
    mdm_db::os_updates::import(
        &mut conn,
        DEFAULT_TENANT_ID,
        &sha('c'),
        None,
        "test",
        &[new_up(OLD, by, &[], &[]), new_up(NEW, &[], sup, f)],
    )
    .await
    .unwrap();
    mdm_db::os_updates::set_content(&mut conn, DEFAULT_TENANT_ID, "D1", &used)
        .await
        .unwrap();
    drop(conn);
    for (item, group) in [(OLD, Some(gid.clone())), (NEW, None)] {
        let (s, v) = call(&admin, Method::POST, "/api/v1/update-approvals", Some(json!({"item_kind": "os_update", "item_id": item, "group_id": group, "action": "install"}))).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
    }

    // An app with four approved versions, one pinned for the group.
    let (feed, app, source) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) VALUES ($1, $2, 'f', 'nuget_v2', 'https://x', 't')")
        .bind(feed).bind(DEFAULT_TENANT_ID).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO apps (id, tenant_id, platform, identifier, name, created_by) VALUES ($1, $2, 'windows', 'pkg', 'Pkg', 't')")
        .bind(app).bind(DEFAULT_TENANT_ID).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO app_sources (id, tenant_id, feed_id, package_id, app_id, created_by) VALUES ($1, $2, $3, 'pkg', $4, 't')")
        .bind(source).bind(DEFAULT_TENANT_ID).bind(feed).bind(app).execute(&pool).await.unwrap();
    for (i, v) in ["1.0", "2.0", "3.0", "4.0"].iter().enumerate() {
        sqlx::query("INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, approved_at) VALUES ($1, $2, $3, 'approved', now() - make_interval(days => $4))")
            .bind(DEFAULT_TENANT_ID).bind(source).bind(v).bind(10 - i as i32).execute(&pool).await.unwrap();
    }
    sqlx::query("INSERT INTO app_update_rules (tenant_id, source_id, group_id, pinned_version, updated_by) VALUES ($1, $2, $3::uuid, '1.0', 't')")
        .bind(DEFAULT_TENANT_ID).bind(source).bind(&gid).execute(&pool).await.unwrap();

    // Preview: nothing yet (the replacement was approved just now; 30 days by default).
    let (s, p) = call(&admin, Method::GET, "/api/v1/cleanup/preview", None).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert!(p["revoke"].as_array().unwrap().is_empty());
    // Current (4.0) + 1 previous (3.0) kept, 1.0 pinned: only 2.0 goes.
    let retire: Vec<&str> = p["retire"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_str().unwrap())
        .collect();
    assert_eq!(retire, vec!["2.0"]);
    let files: Vec<&str> = p["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["sha256"].as_str().unwrap())
        .collect();
    assert_eq!(
        files,
        vec![unused.as_str()],
        "the approved update's file is in use"
    );
    assert_eq!(p["delete_files"], false);

    // A run 31 days on: the old update's approval is revoked, 2.0 retired, the file only listed.
    let r = mdm_api::cleanup::run(&st, "system", Utc::now() + Duration::days(31))
        .await
        .unwrap();
    assert_eq!(r["summary"]["revoked"], 1, "{r}");
    assert_eq!(r["summary"]["retired"], 1);
    assert_eq!(r["summary"]["deleted_files"], 0);
    assert!(store.exists(&unused).await);
    let (_, list) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/update-approvals?item_kind=os_update&item_id={OLD}"),
        None,
    )
    .await;
    assert!(
        list["items"]
            .as_array()
            .map(|a| a.is_empty())
            .unwrap_or(true),
        "{list}"
    );
    let status: String = sqlx::query_scalar(
        "SELECT status FROM app_upstream_versions WHERE source_id = $1 AND version = '2.0'",
    )
    .bind(source)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "retired");
    let actor: String = sqlx::query_scalar("SELECT actor FROM audit_log WHERE action = 'update_approval.revoke' ORDER BY id DESC LIMIT 1")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(actor, "system");

    // Keep only the current version for this app: 3.0 goes too (1.0 stays pinned).
    let (s, v) = call(
        &admin,
        Method::PATCH,
        &format!("/api/v1/app-updates/sources/{source}"),
        Some(json!({"keep_previous_approved": 0})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    assert_eq!(v["keep_previous_approved"], 0);
    // The Owner turns deletion on.
    let (s, v) = call(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"cleanup.delete_files": true}})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let r = mdm_api::cleanup::run(&st, "admin", Utc::now() + Duration::days(32))
        .await
        .unwrap();
    assert_eq!(r["summary"]["retired"], 1, "{r}");
    assert_eq!(r["summary"]["deleted_files"], 1);
    assert!(!store.exists(&unused).await);
    assert!(store.exists(&used).await);
    let (s, runs) = call(&admin, Method::GET, "/api/v1/cleanup", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(runs["items"].as_array().unwrap().len(), 2);

    // No longer tracked, and no policy has it: the versions left go too, the pinned one included.
    let (s, v) = call(
        &admin,
        Method::DELETE,
        &format!("/api/v1/app-updates/sources/{source}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = mdm_api::cleanup::run(&st, "system", Utc::now() + Duration::days(33))
        .await
        .unwrap();
    assert_eq!(r["summary"]["retired"], 2, "{r}");
    let reason: String = sqlx::query_scalar(
        "SELECT status_reason FROM app_upstream_versions WHERE source_id = $1 AND version = '4.0' AND status = 'retired'",
    )
    .bind(source)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reason, mdm_db::app_updates::UNTRACKED);
    let _ = std::fs::remove_dir_all(dir);
}

/// Replaced agent packages go by themselves, also while `cleanup.delete_files` is off; what a
/// group is pinned to, what a device runs and what was uploaded by hand stays, and a removed
/// package can be fetched again (`mdm_db::agent_retention`).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn cleanup_removes_replaced_agent_packages(opts: PgPoolOptions, connect: PgConnectOptions) {
    use mdm_db::agent_updates as au;
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-cleanup-agents-{}", Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(dir.clone());
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_content(store.clone());
    let admin = mdm_api::router(st.clone());
    let (_, group) = call(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Pinned"})),
    )
    .await;
    let gid: Uuid = group["id"].as_str().unwrap().parse().unwrap();

    // Versions 1 to 6 stored from the index, 7 only listed; 0 uploaded by hand before that.
    let mut conn = pool.acquire().await.unwrap();
    let mut hashes = vec![];
    for day in 0..8 {
        let version = format!("26.12.{day}");
        let file = store
            .put_bytes(format!("agent {version}").as_bytes(), 1 << 20)
            .await
            .unwrap();
        hashes.push(file.sha256.clone());
        if day == 0 {
            mdm_db::apps::register_blob(
                &mut conn,
                DEFAULT_TENANT_ID,
                &file.sha256,
                file.size as i64,
                "application/octet-stream",
                None,
                "admin",
            )
            .await
            .unwrap();
            mdm_db::apps::add_release(
                &mut conn,
                DEFAULT_TENANT_ID,
                "linux",
                "deb-x86_64",
                &version,
                &file.sha256,
                None,
                "admin",
            )
            .await
            .unwrap();
            continue;
        }
        sqlx::query(
            "INSERT INTO agent_source_packages (tenant_id, sha256, version, flavour, size, url)
             VALUES ($1, $2, $3, 'deb-x86_64', $4, $5)",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(&file.sha256)
        .bind(&version)
        .bind(file.size as i64)
        .bind(format!("https://x.example/{version}.deb"))
        .execute(&mut *conn)
        .await
        .unwrap();
        if day < 7 {
            let p = au::package(&pool, DEFAULT_TENANT_ID, &file.sha256)
                .await
                .unwrap()
                .unwrap();
            au::mark_cached(&mut conn, DEFAULT_TENANT_ID, &p, "system:staging")
                .await
                .unwrap();
        }
    }
    au::set_group_rule(
        &mut conn,
        DEFAULT_TENANT_ID,
        gid,
        None,
        0,
        Some("26.12.2"),
        "admin",
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO devices (id, tenant_id, platform, status, agent_version) VALUES ($1, $2, 'linux', 'active', '26.12.3')",
    )
    .bind(Uuid::now_v7())
    .bind(DEFAULT_TENANT_ID)
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    let names = |v: &Value| -> Vec<String> {
        v["agent_packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["version"].as_str().unwrap().to_string())
            .collect()
    };

    // Just replaced: nothing goes before `agent_source.keep_days`.
    let (s, p) = call(&admin, Method::GET, "/api/v1/cleanup/preview", None).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert!(names(&p).is_empty(), "{p}");
    // Turned off: nothing goes at all.
    let off = |on: bool| Some(json!({"values": {"agent_source.remove_old": on}}));
    let (s, v) = call(&admin, Method::PATCH, "/api/v1/settings", off(false)).await;
    assert!(s.is_success(), "{v}");
    let later = Utc::now() + Duration::days(8);
    let r = mdm_api::cleanup::run(&st, "system", later).await.unwrap();
    assert_eq!(r["summary"]["agent_packages_removed"], 0, "{r}");
    let (s, v) = call(&admin, Method::PATCH, "/api/v1/settings", off(true)).await;
    assert!(s.is_success(), "{v}");

    // 6 is current, 5 the previous one, 2 pinned, 3 runs on a device, 0 uploaded by hand.
    let r = mdm_api::cleanup::run(&st, "system", later).await.unwrap();
    assert_eq!(names(&r["summary"]), ["26.12.1", "26.12.4"], "{r}");
    assert_eq!(r["summary"]["deleted_files"], 0);
    for (day, sha) in hashes.iter().enumerate() {
        let gone = [1, 4].contains(&day);
        assert_eq!(store.exists(sha).await, !gone, "file of 26.12.{day}");
    }
    let states: Vec<(String, String)> = sqlx::query_as(
        "SELECT version, state FROM agent_source_packages WHERE state <> 'cached' ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let state = |v: &str, s: &str| (v.to_string(), s.to_string());
    assert_eq!(
        states,
        [
            state("26.12.1", "superseded"),
            state("26.12.4", "superseded"),
            state("26.12.7", "available")
        ]
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'agent_package.removed' AND actor = 'system'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 2);
    let offered = mdm_db::apps::current_desktop_packages(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert_eq!(offered["deb-x86_64"], hashes[7]);
    // Nothing more to do the next night.
    let r = mdm_api::cleanup::run(&st, "system", later).await.unwrap();
    assert_eq!(r["summary"]["agent_packages_removed"], 0, "{r}");

    // Fetch brings a removed package back.
    let (s, v) = call(
        &admin,
        Method::POST,
        &format!("/api/v1/agent-source/packages/{}/fetch", hashes[4]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let wanted = au::wanted(&pool, DEFAULT_TENANT_ID, false).await.unwrap();
    assert_eq!(wanted.len(), 1);
    let mut conn = pool.acquire().await.unwrap();
    store.put_bytes(b"agent 26.12.4", 1 << 20).await.unwrap();
    au::mark_cached(&mut conn, DEFAULT_TENANT_ID, &wanted[0], "system:staging")
        .await
        .unwrap();
    drop(conn);
    // It starts its wait over.
    let soon = Utc::now() + Duration::days(6);
    let r = mdm_api::cleanup::run(&st, "system", soon).await.unwrap();
    assert_eq!(r["summary"]["agent_packages_removed"], 0, "{r}");
    assert!(store.exists(&hashes[4]).await);
    let _ = std::fs::remove_dir_all(dir);
}
