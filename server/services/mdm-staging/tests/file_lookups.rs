// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! VirusTotal lookups of files devices report (docs/design/app-provenance-tracing.md, "Quarantine
//! and malware scan"): by hash, once a day, as staging's restricted role. Needs `DATABASE_URL`.

mod common;
use axum::{extract::Path, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
use mdm_core::DEFAULT_TENANT_ID;
use mdm_db::trace_learning as files;
use serde_json::json;
use sqlx::PgPool;

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn files_are_looked_up_by_hash_once_a_day(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (clean, bad, unknown) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
    // Analysed long ago, and not analysed yet.
    let (old, busy) = ("d".repeat(64), "0".repeat(64));
    let vt = Router::new().route(
        "/api/v3/files/{sha}",
        get(|Path(sha): Path<String>| async move {
            let hits = match sha.as_bytes()[0] {
                b'a' | b'd' => 0,
                b'0' => return Json(json!({"data": {"attributes": {}}})).into_response(),
                b'b' => 40,
                _ => return StatusCode::NOT_FOUND.into_response(),
            };
            let age = if sha.starts_with('d') { 30 } else { 0 };
            let at = (chrono::Utc::now() - chrono::Duration::days(age)).timestamp();
            Json(json!({"data": {"attributes": {"last_analysis_date": at,
                "last_analysis_stats": {"malicious": hits, "suspicious": 0, "undetected": 60 - hits, "harmless": 0},
                "last_analysis_results": {"Engine": {
                    "category": if hits > 0 { "malicious" } else { "undetected" },
                    "result": if hits > 0 { Some("Test.Marker") } else { None }}}}}}))
            .into_response()
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    // The only test of this binary, so nothing else reads the variable.
    std::env::set_var(
        "MDM_VIRUSTOTAL_URL",
        format!("http://{}/", l.local_addr().unwrap()),
    );
    tokio::spawn(async move { axum::serve(l, vt).await.unwrap() });

    let secret = [1u8; 32];
    let public = mdm_core::vault::public_key_of(&secret);
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(std::env::temp_dir()),
        feed_keys: vec![("feed-1".into(), secret)],
        egress: Default::default(),
        max_bytes: 1 << 20,
    };
    sqlx::query("INSERT INTO server_settings (tenant_id, key, value, version, updated_by) VALUES ($1, 'scan.virustotal_per_minute', '100', 1, 't')")
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    let all = [busy.clone(), clean.clone(), bad.clone(), unknown, old];
    files::want_lookups(&mut conn, DEFAULT_TENANT_ID, &all)
        .await
        .unwrap();
    assert!(!files::has_virustotal(&mut conn, DEFAULT_TENANT_ID)
        .await
        .unwrap());
    assert_eq!(staging.file_lookup_round(20).await.unwrap(), 0, "no key");

    mdm_db::app_updates::put_staging_secret(
        &mut conn,
        DEFAULT_TENANT_ID,
        "scan.virustotal_api_key",
        Some(("feed-1", &public, "test-key")),
    )
    .await
    .unwrap();
    assert!(files::has_virustotal(&mut conn, DEFAULT_TENANT_ID)
        .await
        .unwrap());
    assert_eq!(staging.file_lookup_round(20).await.unwrap(), 5);
    for l in files::lookups(&mut conn, DEFAULT_TENANT_ID, &all)
        .await
        .unwrap()
    {
        let want = match &l.sha256 {
            s if *s == clean => "clean",
            s if *s == bad => "detected",
            s if *s == busy => "pending",
            _ => "unknown",
        };
        assert_eq!(l.verdict.as_deref(), Some(want));
        assert!(l.checked_at.is_some());
        assert_eq!(l.names.0.is_empty(), want != "detected");
    }
    assert_eq!(
        staging.file_lookup_round(20).await.unwrap(),
        0,
        "once a day"
    );
}
