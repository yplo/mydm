// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Package lists of feeds, for the console's package browser and name suggestions (PLAN.md,
//! "Upstream updates", package browser and offline search cache): the full index of apt and
//! F-Droid repositories (checked against their signature), and the catalog of Chocolatey and
//! winget community feeds (metadata only, read whole once a day). Staging writes them; the
//! server only reads them, so search works offline and never waits on a feed.
//!
//! Matching: every word of the query as a substring of the id, name, keywords or description,
//! or the whole query as a near miss of the id, name or keywords (pg_trgm word similarity), so
//! "zip" finds NanaZip and "nanzip" still finds it.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct IndexState {
    pub feed_id: Uuid,
    pub release_sha256: Option<String>,
    pub release_date: Option<DateTime<Utc>>,
    pub signed: bool,
    pub packages: i32,
    pub refreshed_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
    pub requested_at: Option<DateTime<Utc>>,
    /// When the refresh now running started (`None` = none runs).
    pub started_at: Option<DateTime<Utc>>,
    /// How far it got: `{"phase": "download"|"store", "bytes", "expected", "files", "stored",
    /// "total"}` (written by staging every second or so).
    pub progress: Option<serde_json::Value>,
}

const STATE_COLS: &str =
    "feed_id, release_sha256, release_date, signed, packages, refreshed_at, error, requested_at,
    started_at, progress";

pub async fn states(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<IndexState>> {
    sqlx::query_as(&format!(
        "SELECT {STATE_COLS} FROM feed_indexes WHERE tenant_id = $1"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn state(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Uuid,
) -> sqlx::Result<Option<IndexState>> {
    sqlx::query_as(&format!(
        "SELECT {STATE_COLS} FROM feed_indexes WHERE tenant_id = $1 AND feed_id = $2"
    ))
    .bind(tenant_id)
    .bind(feed_id)
    .fetch_optional(pool)
    .await
}

/// Ask staging to read the feed's index now (`NOTIFY mdm_feed_lookup`, sent at commit).
pub async fn request_refresh(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    feed_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO feed_indexes (tenant_id, feed_id, requested_at) VALUES ($1, $2, now())
         ON CONFLICT (tenant_id, feed_id) DO UPDATE SET requested_at = now()",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query("SELECT pg_notify('mdm_feed_lookup', $1)")
        .bind(tenant_id.to_string())
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// A refresh of the feed's index or catalog has started (staging).
pub async fn start(pool: &PgPool, tenant_id: Uuid, feed_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO feed_indexes (tenant_id, feed_id, started_at, progress)
         VALUES ($1, $2, now(), '{\"phase\": \"download\"}')
         ON CONFLICT (tenant_id, feed_id) DO UPDATE SET started_at = now(), progress = EXCLUDED.progress",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// How far the running refresh got (staging; only while one runs).
pub async fn set_progress(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Uuid,
    progress: &serde_json::Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE feed_indexes SET progress = $3
          WHERE tenant_id = $1 AND feed_id = $2 AND started_at IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(progress)
    .execute(pool)
    .await?;
    Ok(())
}

/// One package as staging stores it.
pub struct NewPackage<'a> {
    pub package_id: &'a str,
    /// The app's name where the index gives one apart from the package name (F-Droid).
    pub name: Option<&'a str>,
    pub version: &'a str,
    pub publisher: Option<&'a str>,
    pub description: Option<&'a str>,
    pub section: Option<&'a str>,
    pub homepage: Option<&'a str>,
    /// Tags and other words that find the package (catalog feeds).
    pub keywords: Option<&'a str>,
}

/// Replace a feed's package list with a newly read index.
pub async fn replace(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    feed_id: Uuid,
    release_sha256: &str,
    release_date: Option<DateTime<Utc>>,
    signed: bool,
    packages: &[NewPackage<'_>],
) -> sqlx::Result<()> {
    replace_counted(
        conn,
        tenant_id,
        feed_id,
        release_sha256,
        release_date,
        signed,
        packages,
        None,
    )
    .await
}

/// [`replace`], adding the packages written so far to `stored` (refresh progress).
#[allow(clippy::too_many_arguments)]
pub async fn replace_counted(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    feed_id: Uuid,
    release_sha256: &str,
    release_date: Option<DateTime<Utc>>,
    signed: bool,
    packages: &[NewPackage<'_>],
    stored: Option<&std::sync::atomic::AtomicU64>,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM feed_packages WHERE tenant_id = $1 AND feed_id = $2")
        .bind(tenant_id)
        .bind(feed_id)
        .execute(&mut *conn)
        .await?;
    for chunk in packages.chunks(5000) {
        let col = |f: for<'b> fn(&'b NewPackage<'_>) -> Option<&'b str>| -> Vec<Option<String>> {
            chunk.iter().map(|p| f(p).map(str::to_string)).collect()
        };
        sqlx::query(
            "INSERT INTO feed_packages (tenant_id, feed_id, package_id, version, publisher, description, section, homepage, name, keywords, category)
             SELECT $1, $2, * FROM UNNEST($3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[])
             ON CONFLICT DO NOTHING",
        )
        .bind(tenant_id)
        .bind(feed_id)
        .bind(chunk.iter().map(|p| p.package_id.to_string()).collect::<Vec<_>>())
        .bind(chunk.iter().map(|p| p.version.to_string()).collect::<Vec<_>>())
        .bind(col(|p| p.publisher))
        .bind(col(|p| p.description))
        .bind(col(|p| p.section))
        .bind(col(|p| p.homepage))
        .bind(col(|p| p.name))
        .bind(col(|p| p.keywords))
        .bind(
            chunk
                .iter()
                .map(|p| category_of(p.section, p.keywords).to_string())
                .collect::<Vec<_>>(),
        )
        .execute(&mut *conn)
        .await?;
        if let Some(n) = stored {
            n.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }
    sqlx::query(
        "INSERT INTO feed_indexes (tenant_id, feed_id, release_sha256, release_date, signed, packages, refreshed_at, error)
         VALUES ($1, $2, $3, $4, $5, $6, now(), NULL)
         ON CONFLICT (tenant_id, feed_id) DO UPDATE SET release_sha256 = $3, release_date = $4, signed = $5,
                packages = $6, refreshed_at = now(), error = NULL, started_at = NULL, progress = NULL",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(release_sha256)
    .bind(release_date)
    .bind(signed)
    .bind(packages.len() as i32)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// The stored category of a package: one of `mdm_core::store_icons::KINDS`, or `''` for none.
pub fn category_of(section: Option<&str>, keywords: Option<&str>) -> &'static str {
    mdm_core::store_icons::kind_for_package(section, keywords).unwrap_or("")
}

/// A row read for [`fill_categories`]: its key, section and tags.
type Uncategorised = (Uuid, Uuid, String, Option<String>, Option<String>);

/// Fills `category` for rows stored before the column existed (migration
/// `20261205000500`), a few thousand at a time; returns how many rows it filled.
pub async fn fill_categories(pool: &PgPool) -> sqlx::Result<u64> {
    let mut filled = 0;
    loop {
        let rows: Vec<Uncategorised> = sqlx::query_as(
            "SELECT tenant_id, feed_id, package_id, section, keywords FROM feed_packages
              WHERE category IS NULL LIMIT 5000",
        )
        .fetch_all(pool)
        .await?;
        if rows.is_empty() {
            return Ok(filled);
        }
        let (mut tenants, mut feeds, mut ids, mut cats) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for (t, f, p, sec, kw) in rows {
            cats.push(category_of(sec.as_deref(), kw.as_deref()).to_string());
            tenants.push(t);
            feeds.push(f);
            ids.push(p);
        }
        let done = sqlx::query(
            "UPDATE feed_packages p SET category = u.c
               FROM UNNEST($1::uuid[], $2::uuid[], $3::text[], $4::text[]) AS u(t, f, id, c)
              WHERE p.tenant_id = u.t AND p.feed_id = u.f AND p.package_id = u.id
                AND p.category IS NULL",
        )
        .bind(&tenants)
        .bind(&feeds)
        .bind(&ids)
        .bind(&cats)
        .execute(pool)
        .await?
        .rows_affected();
        if done == 0 {
            // Rows replaced under us by staging (which writes the category itself): stop
            // rather than read the same rows again.
            return Ok(filled);
        }
        filled += done;
    }
}

/// How many packages of a feed (or all) fall in each category; `''` = none.
pub async fn categories(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Option<Uuid>,
) -> sqlx::Result<Vec<(String, i64)>> {
    sqlx::query_as(
        "SELECT coalesce(category, ''), count(*) FROM feed_packages
          WHERE tenant_id = $1 AND ($2::uuid IS NULL OR feed_id = $2)
          GROUP BY 1 ORDER BY 2 DESC",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .fetch_all(pool)
    .await
}

/// The index was read and is unchanged (`error` = `None`), or reading it failed.
pub async fn mark_checked(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    feed_id: Uuid,
    error: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO feed_indexes (tenant_id, feed_id, refreshed_at, error) VALUES ($1, $2, now(), $3)
         ON CONFLICT (tenant_id, feed_id) DO UPDATE SET refreshed_at = now(), error = $3,
                started_at = NULL, progress = NULL",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(error)
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Package {
    pub feed_id: Uuid,
    pub package_id: String,
    pub version: String,
    pub publisher: Option<String>,
    pub description: Option<String>,
    pub section: Option<String>,
    pub homepage: Option<String>,
    /// App name, where the index has one (F-Droid, Chocolatey, winget); otherwise the package
    /// name is the name.
    pub name: Option<String>,
    /// Tags and other words that find the package (catalog feeds).
    pub keywords: Option<String>,
    /// One of `mdm_core::store_icons::KINDS`, `''` for none, `None` until filled.
    pub category: Option<String>,
}

/// Escape `%`, `_` and `\` for a LIKE pattern.
pub fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// The text substring and fuzzy matching run on (indexed by `feed_packages_trgm`).
const MATCH_TEXT: &str =
    "lower(package_id || ' ' || coalesce(name, '') || ' ' || coalesce(keywords, ''))";

/// A package that may be the same app as another ([`candidates`]).
#[derive(Debug, Clone, FromRow)]
pub struct Candidate {
    pub feed_id: Uuid,
    pub feed_name: String,
    pub feed_kind: String,
    pub package_id: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub publisher: Option<String>,
}

/// Packages of the enabled feeds with one of these ids (lower case), or whose id, name or keywords
/// contain `word`: the ids first, then the shortest names, at most `limit`. The caller decides
/// which are the same app (`mdm-api` `app_family`).
pub async fn candidates(
    pool: &PgPool,
    tenant_id: Uuid,
    ids: &[String],
    word: &str,
    limit: i64,
) -> sqlx::Result<Vec<Candidate>> {
    sqlx::query_as(&format!(
        "SELECT p.feed_id, f.name AS feed_name, f.kind AS feed_kind, p.package_id, p.name, p.version, p.publisher
           FROM (SELECT feed_id, package_id, name, version, publisher, 0 AS o FROM feed_packages
                  WHERE tenant_id = $1 AND lower(package_id) = ANY($2)
                 UNION ALL
                 SELECT feed_id, package_id, name, version, publisher, 1 FROM feed_packages
                  WHERE tenant_id = $1 AND $3 <> '%%' AND {MATCH_TEXT} LIKE $3
                    AND lower(package_id) <> ALL($2)) p
           JOIN app_feeds f ON f.tenant_id = $1 AND f.id = p.feed_id AND f.enabled
          ORDER BY p.o, length(coalesce(p.name, p.package_id)), p.package_id, f.name
          LIMIT $4"
    ))
    .bind(tenant_id)
    .bind(ids)
    .bind(format!("%{}%", like_escape(word)))
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// One package as a feed's list holds it.
pub async fn one(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Uuid,
    package_id: &str,
) -> sqlx::Result<Option<Candidate>> {
    sqlx::query_as(
        "SELECT p.feed_id, f.name AS feed_name, f.kind AS feed_kind, p.package_id, p.name, p.version, p.publisher
           FROM feed_packages p JOIN app_feeds f ON f.tenant_id = p.tenant_id AND f.id = p.feed_id
          WHERE p.tenant_id = $1 AND p.feed_id = $2 AND lower(p.package_id) = lower($3)
          LIMIT 1",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(package_id)
    .fetch_optional(pool)
    .await
}

/// Packages of one feed (or all) that match `query`: every word in the id, name, keywords or
/// synopsis, or the whole query as a near miss of the id, name or keywords. Exact and prefix
/// matches first, then substring, then synopsis-only, then near misses. Returns the total too,
/// for paging.
pub async fn search(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Option<Uuid>,
    query: &str,
    category: Option<&str>,
    skip: i64,
    limit: i64,
) -> sqlx::Result<(i64, Vec<Package>)> {
    let words: Vec<String> = query
        .split_whitespace()
        .take(8)
        .map(|w| format!("%{}%", like_escape(&w.to_lowercase())))
        .collect();
    let q = query.trim().to_lowercase();
    // Near misses only for a query long enough to have trigrams worth comparing.
    let fuzzy = q.chars().count() >= 3;
    let words_match = format!(
        "NOT EXISTS (SELECT 1 FROM unnest($3::text[]) w
                      WHERE {MATCH_TEXT} NOT LIKE w AND lower(coalesce(description, '')) NOT LIKE w)"
    );
    let filter = format!(
        "tenant_id = $1 AND ($2::uuid IS NULL OR feed_id = $2)
         AND ($10::text IS NULL OR coalesce(category, '') = $10)
         AND ({words_match} OR ($5 AND $4 <% {MATCH_TEXT}))"
    );
    let total: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM feed_packages WHERE {filter}"
    ))
    .bind(tenant_id)
    .bind(feed_id)
    .bind(&words)
    .bind(&q)
    .bind(fuzzy)
    .bind(None::<String>)
    .bind(None::<String>)
    .bind(None::<i64>)
    .bind(None::<i64>)
    .bind(category)
    .fetch_one(pool)
    .await?;
    let rows = sqlx::query_as(&format!(
        "SELECT feed_id, package_id, version, publisher, description, section, homepage, name, keywords, category
           FROM feed_packages WHERE {filter}
          ORDER BY CASE WHEN $4 = '' THEN 4 WHEN lower(package_id) = $4 OR lower(name) = $4 THEN 0
                        WHEN lower(package_id) LIKE $6 OR lower(name) LIKE $6 THEN 1
                        WHEN {MATCH_TEXT} LIKE $7 THEN 2
                        WHEN {words_match} THEN 3
                        ELSE 4 END,
                   CASE WHEN $4 = '' THEN 0 ELSE word_similarity($4, {MATCH_TEXT}) END DESC,
                   length(package_id), lower(package_id)
          OFFSET $8 LIMIT $9"
    ))
    .bind(tenant_id)
    .bind(feed_id)
    .bind(&words)
    .bind(&q)
    .bind(fuzzy)
    .bind(format!("{}%", like_escape(&q)))
    .bind(format!("%{}%", like_escape(&q)))
    .bind(skip)
    .bind(limit)
    .bind(category)
    .fetch_all(pool)
    .await?;
    Ok((total, rows))
}

/// One name suggestion for the allow-list box.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Suggestion {
    /// `tracked` (already a tracked app), `index` (in an apt index), `found` (a recent search
    /// found it on a feed) or `installed` (reported by devices).
    pub kind: String,
    pub feed_id: Option<Uuid>,
    pub package_id: Option<String>,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
}

/// Names that contain `prefix` (or, for feed packages, come close to it), from what the server
/// already knows: tracked apps, cached feed indexes and catalogs, packages found by searches
/// of the last day, and installed apps. Within each source: prefix matches, then substring,
/// then near misses. Nothing here reaches a feed.
///
/// `feed_id` limits them to one feed's packages (the browser's filter box); names devices report
/// without a package are then left out.
pub async fn suggest(
    pool: &PgPool,
    tenant_id: Uuid,
    prefix: &str,
    limit: i64,
    feed_id: Option<Uuid>,
) -> sqlx::Result<Vec<Suggestion>> {
    let p = prefix.trim().to_lowercase();
    let starts = format!("{}%", like_escape(&p));
    let contains = format!("%{}%", like_escape(&p));
    sqlx::query_as(
        "WITH s AS (
           SELECT 0 AS src, 'tracked' AS kind, s.feed_id, s.package_id, a.name, NULL::text AS version, NULL::text AS publisher,
                  0::real AS sim
             FROM app_sources s JOIN apps a ON a.tenant_id = s.tenant_id AND a.id = s.app_id
            WHERE s.tenant_id = $1 AND s.untracked_at IS NULL AND s.variant = '' AND (lower(s.package_id) LIKE $3 OR lower(a.name) LIKE $3)
           UNION ALL
           SELECT 1, 'index', feed_id, package_id, coalesce(name, package_id), version, publisher,
                  word_similarity($5, lower(package_id || ' ' || coalesce(name, '') || ' ' || coalesce(keywords, '')))
             FROM feed_packages WHERE tenant_id = $1
              AND (lower(package_id || ' ' || coalesce(name, '') || ' ' || coalesce(keywords, '')) LIKE $3
                   OR ($6 AND $5 <% lower(package_id || ' ' || coalesce(name, '') || ' ' || coalesce(keywords, ''))))
           UNION ALL
           SELECT DISTINCT ON (p->>'feed_id', lower(p->>'id')) 2, 'found', (p->>'feed_id')::uuid, p->>'id',
                  coalesce(p->>'name', p->>'id'), p->>'latest_version', p->>'publisher', 0::real
             FROM feed_lookups l, jsonb_array_elements(coalesce(l.results->'packages', '[]'::jsonb)) p
            WHERE l.tenant_id = $1 AND l.status = 'done' AND l.finished_at > now() - interval '1 day'
              AND (lower(p->>'id') LIKE $3 OR lower(p->>'name') LIKE $3)
           UNION ALL
           SELECT DISTINCT ON (lower(a.name)) 3, 'installed', NULL::uuid, NULL::text, a.name, NULL::text, a.publisher, 0::real
             FROM device_apps a JOIN devices d ON d.id = a.device_id
            WHERE d.tenant_id = $1 AND d.status <> 'retired' AND lower(a.name) LIKE $3
         )
         SELECT kind, feed_id, package_id, name, version, publisher FROM s
          WHERE $7::uuid IS NULL OR feed_id = $7
          ORDER BY src, CASE WHEN lower(coalesce(package_id, name)) LIKE $2 OR lower(name) LIKE $2 THEN 0
                             WHEN lower(coalesce(package_id, '') || ' ' || name) LIKE $3 THEN 1 ELSE 2 END,
                   sim DESC, length(name), lower(name)
          LIMIT $4",
    )
    .bind(tenant_id)
    .bind(&starts)
    .bind(&contains)
    .bind(limit)
    .bind(&p)
    .bind(p.chars().count() >= 3)
    .bind(feed_id)
    .fetch_all(pool)
    .await
}
