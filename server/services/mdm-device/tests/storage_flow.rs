// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Storage budget on the server (docs/design/storage-limits-and-logging-controls.md, "Storage
//! budget"): the check measures the content volume, plans the deletion of unused files when the
//! budget is reached, deletes them only in `prune` mode and only on a check (never on a read), and
//! never touches a file something uses. Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const GIB: i64 = 1 << 30;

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

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn storage_budget_reports_then_prunes_unused_files(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-storage-test-{}", Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(dir.clone());
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_content(store.clone());
    let admin = mdm_api::router(st.clone());

    // Three files: one in use (an imported template names it), two unused. The database claims
    // large sizes so a 1 GB fixed budget is passed without writing gigabytes.
    let used = store
        .put_bytes(b"template in use", 1 << 20)
        .await
        .unwrap()
        .sha256;
    let old = store
        .put_bytes(b"old leftover", 1 << 20)
        .await
        .unwrap()
        .sha256;
    let newer = store
        .put_bytes(b"newer leftover", 1 << 20)
        .await
        .unwrap()
        .sha256;
    let fresh = store
        .put_bytes(b"uploaded a minute ago", 1 << 20)
        .await
        .unwrap()
        .sha256;
    for (s, size, age) in [
        (&used, 2 * GIB, "90 days"),
        (&old, GIB, "60 days"),
        (&newer, GIB, "40 days"),
        (&fresh, GIB, "1 minute"),
    ] {
        sqlx::query(&format!("INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by, created_at) VALUES ($1, $2, $3, 'application/octet-stream', 'test', now() - interval '{age}')"))
            .bind(DEFAULT_TENANT_ID).bind(s).bind(size).execute(&pool).await.unwrap();
    }
    mdm_db::tenant_scope::scope(DEFAULT_TENANT_ID, async {
        sqlx::query("INSERT INTO admx_templates (tenant_id, file_name, namespace, revision, admx, adml, sha256, policy_count, imported_by) VALUES ($1, 'a.admx', 'ns', '1.0', '', '{}', $2, 0, 'test')")
            .bind(DEFAULT_TENANT_ID).bind(&used).execute(&pool).await.unwrap();
        // The same file also named by a script version (a later category): counted once, under
        // the first category that names it.
        let script = Uuid::new_v4();
        sqlx::query("INSERT INTO scripts (id, tenant_id, name, kind, platform, created_by) VALUES ($1, $2, 's', 'library', 'linux', 'test')")
            .bind(script).bind(DEFAULT_TENANT_ID).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO script_versions (tenant_id, script_id, version, sha256, size, interpreter, run_as, timeout_secs, output_limit_bytes, created_by, status) VALUES ($1, $2, 1, $3, 15, 'sh', 'system', 60, 1024, 'test', 'approved')")
            .bind(DEFAULT_TENANT_ID).bind(script).bind(&used).execute(&pool).await.unwrap();
    })
    .await;

    // Defaults: report mode, budget from free space; a 5 GB store is far below it.
    let (s, c) = call(&admin, Method::GET, "/api/v1/storage", None).await;
    assert_eq!(s, StatusCode::OK, "{c}");
    assert_eq!(c["mode"], "report");
    assert_eq!(c["content_files"], 4);
    assert_eq!(c["content_bytes"], 5 * GIB);
    assert_eq!(c["unused_files"], 2, "{c}");
    assert!(c["volume"]["total_bytes"].as_u64().unwrap() > 0, "{c}");
    // By category, largest first: the imported template under `templates` (once, though a
    // script version names it too), the three files nothing names under `other`; together the
    // whole store.
    assert_eq!(
        c["categories"],
        json!([
            {"category": "other", "files": 3, "bytes": 3 * GIB},
            {"category": "templates", "files": 1, "bytes": 2 * GIB},
        ]),
        "{c}"
    );

    // Nothing measured yet, and a read writes no measurement. A check keeps one row a day; two
    // weeks of a quarter GB a day say when the start mark of a 21 GB budget (18.9 GB) is reached.
    assert_eq!(c["projection"]["state"], "measuring", "{c}");
    assert_eq!(c["projection"]["days_measured"], 0, "{c}");
    let (s, v) = call(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"storage.fixed_gb": 21, "storage.min_free_gb": 0}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for days_ago in 1..=14 {
        sqlx::query(
            "INSERT INTO storage_daily (tenant_id, day, content_bytes, free_bytes)
             VALUES ($1, (now() AT TIME ZONE 'UTC')::date - $2::int, $3, $4)",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(days_ago)
        .bind((5 * GIB - i64::from(days_ago) * GIB / 4).max(0))
        .bind(1000 * GIB)
        .execute(&pool)
        .await
        .unwrap();
    }
    for _ in 0..2 {
        let (s, c) = call(&admin, Method::POST, "/api/v1/storage/check", None).await;
        assert_eq!(s, StatusCode::OK, "{c}");
        let p = &c["projection"];
        assert_eq!(p["days_measured"], 15, "{c}");
        assert_eq!(p["growth_bytes_per_day"], GIB / 4, "{c}");
        assert_eq!(p["state"], "expected", "{c}");
        assert_eq!(p["limit"], "budget", "{c}");
        // From 5 GB to 18.9 GB at a quarter of a GB a day.
        let on: chrono::NaiveDate = p["on"].as_str().unwrap().parse().unwrap();
        let left = (on - chrono::Utc::now().date_naive()).num_days();
        assert!((55..=56).contains(&left), "{left}: {c}");
    }

    // A fixed 1 GB budget: over, the plan names the oldest unused files only, and still over
    // because the file in use alone passes the budget. Report mode deletes nothing.
    let (s, v) = call(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"storage.fixed_gb": 1, "storage.min_free_gb": 0}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, c) = call(&admin, Method::POST, "/api/v1/storage/check", None).await;
    assert_eq!(s, StatusCode::OK, "{c}");
    assert_eq!(c["over"], true, "{c}");
    assert_eq!(c["still_over"], true, "{c}");
    assert_eq!(c["projection"]["state"], "reached", "{c}");
    assert_eq!(c["planned_files"], 2, "{c}");
    assert_eq!(c["deleted_files"], 0);
    assert_eq!(c["budget"]["limit_bytes"], GIB);
    assert!(store.exists(&old).await && store.exists(&newer).await);

    // Prune: a read still deletes nothing; a check deletes the unused files, audited, and keeps
    // the file in use and the fresh upload.
    let (s, v) = call(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"storage.mode": "prune"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, c) = call(&admin, Method::GET, "/api/v1/storage", None).await;
    assert_eq!(c["deleted_files"], 0);
    assert!(store.exists(&old).await);
    let (s, c) = call(&admin, Method::POST, "/api/v1/storage/check", None).await;
    assert_eq!(s, StatusCode::OK, "{c}");
    assert_eq!(c["mode"], "prune");
    assert_eq!(c["deleted_files"], 2, "{c}");
    assert_eq!(c["deleted_bytes"], 2 * GIB);
    assert!(!store.exists(&old).await && !store.exists(&newer).await);
    assert!(store.exists(&used).await && store.exists(&fresh).await);
    let (_, audit) = call(
        &admin,
        Method::GET,
        "/api/v1/audit?action=content.deleted",
        None,
    )
    .await;
    let rows = audit["items"]
        .as_array()
        .or(audit.as_array())
        .cloned()
        .unwrap_or_default();
    assert!(
        rows.iter()
            .filter(|r| r["action"] == "content.deleted")
            .count()
            >= 2,
        "{audit}"
    );

    let _ = tokio::fs::remove_dir_all(&dir).await;
}
