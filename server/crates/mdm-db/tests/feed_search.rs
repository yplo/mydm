// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The feeds' package lists are searched by functions that run as the tables' owner (migration
//! `20261225000200_feed_search`), so they must hold a request to its tenant themselves. Run as a
//! request runs: the role `mdm_app` with its tenant set. Needs `DATABASE_URL`.

use mdm_core::DEFAULT_TENANT_ID as A;
use mdm_db::{
    feed_packages::{self as fp, NewPackage},
    tenant_scope::{guard, scope},
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use uuid::Uuid;

const B: Uuid = Uuid::from_u128(0xb);

async fn add_feed(pool: &PgPool, tenant: Uuid, packages: &[(&str, &str, &str)]) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) VALUES ($1, $2, $3, 'nuget_v2', 'https://feed.example/', 'test')")
        .bind(id)
        .bind(tenant)
        .bind(id.to_string())
        .execute(pool)
        .await
        .unwrap();
    let rows: Vec<_> = packages
        .iter()
        .map(|(id, name, description)| NewPackage {
            package_id: id,
            name: Some(name),
            version: "1.0",
            publisher: None,
            description: Some(description),
            section: None,
            homepage: None,
            keywords: None,
        })
        .collect();
    let mut c = pool.acquire().await.unwrap();
    fp::replace(&mut c, tenant, id, "x", None, false, &rows)
        .await
        .unwrap();
    id
}

/// The second layer: were the functions to forget the tenant, the packages are still read under
/// the request's own row-level security.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn functions_that_forget_the_tenant_show_nothing(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = guard(opts.max_connections(3))
        .connect_with(connect)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'other')")
        .bind(B)
        .execute(&pool)
        .await
        .unwrap();
    let ours = add_feed(&pool, A, &[("firefox", "Firefox", "ours")]).await;
    let theirs = add_feed(&pool, B, &[("firefox-b", "Firefox B", "theirs")]).await;
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION mdm_feed_package_search(
             p_tenant uuid, p_feeds uuid[], p_category text, p_words text[], p_query text,
             p_descriptions boolean, p_skip bigint, p_limit bigint)
             RETURNS TABLE (feed_id uuid, package_id text, place integer, similarity real, total bigint)
             LANGUAGE sql STABLE SECURITY DEFINER
             AS $$ SELECT p.feed_id, p.package_id, 0, 0::real, count(*) OVER () FROM feed_packages p $$;
         CREATE OR REPLACE FUNCTION mdm_feed_package_candidates(
             p_tenant uuid, p_ids text[], p_like text, p_limit bigint)
             RETURNS TABLE (feed_id uuid, package_id text) LANGUAGE sql STABLE SECURITY DEFINER
             AS $$ SELECT p.feed_id, p.package_id FROM feed_packages p $$;
         CREATE OR REPLACE FUNCTION mdm_feed_package_named(p_tenant uuid, p_feed uuid, p_id text)
             RETURNS text LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT p_id $$;",
    )
    .execute(&pool)
    .await
    .unwrap();
    scope(A, async {
        for tenant in [A, B] {
            let (total, _, rows) = fp::search(&pool, tenant, None, "firefox", None, &[], 0, 10)
                .await
                .unwrap();
            assert_eq!(total, 2, "the broken function returned both");
            assert!(rows.iter().all(|p| p.feed_id == ours), "{rows:?}");
            let c = fp::candidates(&pool, tenant, &[], "firefox", 10)
                .await
                .unwrap();
            assert!(c.iter().all(|c| c.feed_id == ours), "{c:?}");
            let s = fp::suggest(&pool, tenant, "firefox", 10, None)
                .await
                .unwrap();
            assert!(s.iter().all(|s| s.feed_id == Some(ours)), "{s:?}");
            assert!(fp::one(&pool, tenant, theirs, "firefox-b")
                .await
                .unwrap()
                .is_none());
            assert!(
                !mdm_db::app_templates::feed_has(&pool, tenant, theirs, "firefox-b")
                    .await
                    .unwrap()
            );
        }
    })
    .await;
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn requests_search_their_own_tenant(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guard(opts.max_connections(3))
        .connect_with(connect)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'other')")
        .bind(B)
        .execute(&pool)
        .await
        .unwrap();
    let ours = add_feed(
        &pool,
        A,
        &[
            ("firefox-tools", "Tools", "helpers"),
            ("Mozilla.Firefox", "Firefox", "a browser"),
            ("firefox", "Mozilla Firefox", "a browser"),
            ("palemoon", "Pale Moon", "forked from Firefox"),
            ("100%_real", "Odd", "x"),
            ("unrelated", "Unrelated", "x"),
        ],
    )
    .await;
    let theirs = add_feed(&pool, B, &[("firefox", "Firefox", "theirs")]).await;

    scope(A, async {
        let ids = |rows: Vec<fp::Package>| -> Vec<String> {
            assert!(rows.iter().all(|p| p.feed_id == ours));
            rows.into_iter().map(|p| p.package_id).collect()
        };
        // The same id or name, then what starts so, then the description.
        let (total, _, rows) = fp::search(&pool, A, None, "Firefox", None, &[], 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 4);
        assert_eq!(
            ids(rows),
            ["firefox", "Mozilla.Firefox", "firefox-tools", "palemoon"]
        );
        // A page of it, with the same total; past the end too.
        let (total, _, rows) = fp::search(&pool, A, None, "firefox", None, &[], 1, 1)
            .await
            .unwrap();
        assert_eq!((total, ids(rows)), (4, vec!["Mozilla.Firefox".to_string()]));
        let (total, _, rows) = fp::search(&pool, A, None, "firefox", None, &[], 50, 10)
            .await
            .unwrap();
        assert_eq!((total, rows.len()), (4, 0));
        // Every word, wherever it is; `%` and `_` are themselves; a slip of the finger.
        for (q, want) in [
            ("browser mozilla", "firefox"),
            ("100%_", "100%_real"),
            ("palemon", "palemoon"),
        ] {
            let (_, _, rows) = fp::search(&pool, A, None, q, None, &[], 0, 10)
                .await
                .unwrap();
            assert_eq!(
                rows.first().map(|p| p.package_id.as_str()),
                Some(want),
                "{q}"
            );
        }
        // Another tenant's feed or id finds nothing or is refused.
        let (total, ..) = fp::search(&pool, A, Some(theirs), "firefox", None, &[], 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 0);
        assert!(fp::search(&pool, B, None, "firefox", None, &[], 0, 10)
            .await
            .is_err());
        assert!(fp::candidates(&pool, B, &["firefox".into()], "", 10)
            .await
            .is_err());
        let c = fp::candidates(&pool, A, &["firefox".into()], "firefox", 10)
            .await
            .unwrap();
        assert_eq!(c.len(), 3, "{c:?}");
        assert_eq!(c[0].package_id, "firefox");
        assert!(c.iter().all(|c| c.feed_id == ours));
        // One package, written in any case.
        let one = |id: &'static str| fp::one(&pool, A, ours, id);
        assert_eq!(
            one("MOZILLA.firefox").await.unwrap().unwrap().package_id,
            "Mozilla.Firefox"
        );
        assert!(one("nothing").await.unwrap().is_none());
        assert!(fp::one(&pool, A, theirs, "firefox")
            .await
            .unwrap()
            .is_none());
        assert!(fp::one(&pool, B, theirs, "firefox").await.is_err());
        // The packages without a category, by the same list.
        let (total, _, rows) = fp::search(&pool, A, None, "", Some(""), &[], 0, 10)
            .await
            .unwrap();
        assert_eq!(total, rows.len() as i64);
        // Without a query: the shortest ids first, all counted.
        let (total, _, rows) = fp::search(&pool, A, None, " ", None, &[], 0, 1)
            .await
            .unwrap();
        assert_eq!((total, ids(rows)), (6, vec!["firefox".to_string()]));
        // Packages left out are counted apart, on a page past the end too.
        let without = ["firefox-tools", "palemoon"].map(|package_id| fp::Without {
            feed_id: ours,
            package_id,
            category: "",
        });
        let (total, hidden, rows) = fp::search(&pool, A, None, "firefox", None, &without, 0, 10)
            .await
            .unwrap();
        assert_eq!((total, hidden), (2, 2));
        assert_eq!(ids(rows), ["firefox", "Mozilla.Firefox"]);
        let (total, hidden, rows) = fp::search(&pool, A, None, "firefox", None, &without, 50, 10)
            .await
            .unwrap();
        assert_eq!((total, hidden, rows.len()), (2, 2, 0));
        let (total, hidden, rows) = fp::search(&pool, A, None, " ", None, &without, 0, 10)
            .await
            .unwrap();
        assert_eq!((total, hidden, rows.len()), (4, 2, 4));
    })
    .await;
}
