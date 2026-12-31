// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Staging hardening (30 Nov 2026 review): pruning keeps decided versions as tombstones, and a
//! conversion never swaps the installer of an approved version.

use mdm_core::DEFAULT_TENANT_ID as T;
use mdm_db::app_updates as db;
use serde_json::json;
use sqlx::PgPool;

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn prune_keeps_tombstones_and_approved_files_stay(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let feed = db::create_feed(
        &mut conn,
        T,
        &db::NewFeed {
            name: "f",
            kind: "nuget_v2",
            url: "https://feed.example/api/v2",
            options: &json!({}),
            credential_enc: None,
            poll_minutes: 60,
            trust_dates: false,
        },
        "test",
    )
    .await
    .unwrap();
    let app = mdm_db::apps::upsert_app(&mut conn, T, "windows", "app", "App", "test")
        .await
        .unwrap();
    let src = db::create_source(
        &mut conn,
        T,
        &db::NewSource {
            feed_id: feed.id,
            package_id: "app",
            variant: "",
            app_id: app.id,
            approval: "manual",
            approval_follows: false,
            quarantine_days: 7,
            min_watch_hours: 24,
            include_prerelease: false,
            prefs: &json!({}),
        },
        "test",
    )
    .await
    .unwrap();
    for sha in [
        "aa00000000000000000000000000000000000000000000000000000000000000",
        "bb00000000000000000000000000000000000000000000000000000000000000",
        "cc00000000000000000000000000000000000000000000000000000000000000",
        "dd00000000000000000000000000000000000000000000000000000000000000",
    ] {
        mdm_db::apps::register_blob(
            &mut conn,
            T,
            sha,
            1,
            "application/octet-stream",
            None,
            "test",
        )
        .await
        .unwrap();
    }
    for (i, (v, status, sha)) in [
        ("1", "rejected", None),
        (
            "2",
            "retired",
            Some("aa00000000000000000000000000000000000000000000000000000000000000"),
        ),
        ("3", "quarantined", None),
        (
            "4",
            "approved",
            Some("bb00000000000000000000000000000000000000000000000000000000000000"),
        ),
        ("5", "quarantined", None),
        ("6", "ready", None),
    ]
    .into_iter()
    .enumerate()
    {
        sqlx::query(
            "INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, sha256, first_seen_at)
             VALUES ($1, $2, $3, $4, $5, now() - make_interval(days => $6))",
        )
        .bind(T)
        .bind(src)
        .bind(v)
        .bind(status)
        .bind(sha)
        .bind(10 - i as i32)
        .execute(&pool)
        .await
        .unwrap();
    }
    // Keep the newest two: only the old undecided version 3 goes; rejected, retired and approved
    // stay, so the feed can't offer them again as new.
    let gone = db::prune(&mut conn, T, src, 2).await.unwrap();
    assert_eq!(gone, vec!["3".to_string()]);
    let left: Vec<String> = sqlx::query_scalar(
        "SELECT version FROM app_upstream_versions WHERE source_id = $1 ORDER BY version",
    )
    .bind(src)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(left, ["1", "2", "4", "5", "6"]);

    // An approved version keeps its file; the same file may be written again.
    let conv = |v: &'static str, sha: &'static str| (v, sha);
    for ((v, sha), want) in [
        (
            conv(
                "4",
                "cc00000000000000000000000000000000000000000000000000000000000000",
            ),
            false,
        ),
        (
            conv(
                "4",
                "bb00000000000000000000000000000000000000000000000000000000000000",
            ),
            true,
        ),
        (
            conv(
                "5",
                "dd00000000000000000000000000000000000000000000000000000000000000",
            ),
            true,
        ),
    ] {
        let ok = db::set_converted(
            &mut conn,
            T,
            src,
            v,
            &json!({}),
            &json!([]),
            None,
            Some(sha),
            Some(1),
            None,
        )
        .await
        .unwrap();
        assert_eq!(ok, want, "{v} {sha}");
    }

    // A zip with more commands than devices take is read again once, approved or not.
    let commands: Vec<_> = (0..40)
        .map(|i| json!({"path": format!("p{i}.exe"), "name": format!("p{i}")}))
        .collect();
    let set = |n: usize, reader: i64| {
        sqlx::query("UPDATE app_upstream_versions SET setting = $2, resolved = $3, converted_at = now(), convert_error = NULL WHERE source_id = $1 AND version = '4'")
            .bind(src)
            .bind(json!({"kind": "zip", "commands": commands[..n]}))
            .bind(json!({"reader": reader}))
    };
    let waits = || async {
        db::unconverted(&pool, T, src)
            .await
            .unwrap()
            .iter()
            .any(|u| u.version == "4" && u.status == "approved")
    };
    set(32, 4).execute(&pool).await.unwrap();
    assert!(!waits().await, "it can be installed");
    set(40, 4).execute(&pool).await.unwrap();
    assert!(waits().await);
    db::read_in_vain(&mut conn, T, src, "4").await.unwrap();
    assert!(!waits().await);
}
