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
    for table in ["feed_packages", "feed_package_ids"] {
        sqlx::query(&format!(
            "DELETE FROM {table} WHERE tenant_id = $1 AND feed_id = $2"
        ))
        .bind(tenant_id)
        .bind(feed_id)
        .execute(&mut *conn)
        .await?;
    }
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

/// A package with a description, from any enabled feed.
#[derive(Debug, Clone, FromRow, PartialEq)]
pub struct Described {
    pub feed_id: Uuid,
    pub feed_name: String,
    pub feed_kind: String,
    pub feed_url: String,
    pub package_id: String,
    pub name: Option<String>,
    pub description: String,
}

/// The names a feed may list an app called `name` under, for [`described`].
pub fn listed_names(name: &str) -> [String; 2] {
    let name = name.trim().to_lowercase();
    // Chocolatey packages of an installer say so in their title.
    let install = format!("{name} (install)");
    [name, install]
}

/// The packages with a description that have one of `names` or `ids` (both in lower case).
pub async fn described(
    pool: &PgPool,
    tenant_id: Uuid,
    names: &[String],
    ids: &[String],
) -> sqlx::Result<Vec<Described>> {
    sqlx::query_as(
        "SELECT p.feed_id, f.name AS feed_name, f.kind AS feed_kind, f.url AS feed_url, p.package_id,
                p.name, p.description
           FROM mdm_feed_packages_described($1, $2, $3) k
           JOIN feed_packages p ON p.tenant_id = $1 AND p.feed_id = k.feed_id AND p.package_id = k.package_id
           JOIN app_feeds f ON f.tenant_id = p.tenant_id AND f.id = p.feed_id AND f.enabled
          WHERE p.description IS NOT NULL
          ORDER BY f.name, f.id, length(p.package_id), p.package_id",
    )
    .bind(tenant_id)
    .bind(names)
    .bind(ids)
    .fetch_all(pool)
    .await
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

/// What a feed's index says about a package beyond its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdKind {
    /// A key its installers leave in Windows' list of installed programs, in lower case.
    Product,
    /// The publisher they write there, as `mdm_feeds::matching::maker_key` reduces it.
    Maker,
}

impl IdKind {
    fn as_str(self) -> &'static str {
        match self {
            IdKind::Product => "product",
            IdKind::Maker => "maker",
        }
    }
}

/// Store the ids of a feed's packages, in the transaction that replaced the list ([`replace`]
/// removes the old ones): (package id, kind, value).
pub async fn replace_ids(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    feed_id: Uuid,
    ids: &[(&str, IdKind, &str)],
) -> sqlx::Result<()> {
    for chunk in ids.chunks(20_000) {
        sqlx::query(
            "INSERT INTO feed_package_ids (tenant_id, feed_id, package_id, kind, value)
             SELECT $1, $2, * FROM UNNEST($3::text[], $4::text[], $5::text[])
             ON CONFLICT DO NOTHING",
        )
        .bind(tenant_id)
        .bind(feed_id)
        .bind(chunk.iter().map(|i| i.0).collect::<Vec<_>>())
        .bind(chunk.iter().map(|i| i.1.as_str()).collect::<Vec<_>>())
        .bind(chunk.iter().map(|i| i.2).collect::<Vec<_>>())
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// The packages of enabled feeds whose installers leave one of these keys (lower case), each with
/// the key.
pub async fn by_product(
    pool: &PgPool,
    tenant_id: Uuid,
    keys: &[String],
) -> sqlx::Result<Vec<(String, Candidate)>> {
    #[derive(FromRow)]
    struct Row {
        value: String,
        #[sqlx(flatten)]
        package: Candidate,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT i.value, p.feed_id, f.name AS feed_name, f.kind AS feed_kind, p.package_id, p.name, p.version, p.publisher
           FROM feed_package_ids i
           JOIN feed_packages p ON p.tenant_id = i.tenant_id AND p.feed_id = i.feed_id AND p.package_id = i.package_id
           JOIN app_feeds f ON f.tenant_id = i.tenant_id AND f.id = i.feed_id AND f.enabled
          WHERE i.tenant_id = $1 AND i.kind = 'product' AND i.value = ANY($2)
          ORDER BY i.value, p.package_id",
    )
    .bind(tenant_id)
    .bind(keys)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|r| (r.value, r.package)).collect())
}

/// What a feed's list says about a package: its newest version, and who makes it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Listed {
    pub version: Option<String>,
    /// The publisher the feed gives and the one the installers write, where the index tells.
    pub makers: Vec<String>,
}

/// [`Listed`] of these packages (feed, package id as the feed writes it), by feed and id.
pub async fn listed(
    pool: &PgPool,
    tenant_id: Uuid,
    packages: &[(Uuid, String)],
) -> sqlx::Result<std::collections::HashMap<(Uuid, String), Listed>> {
    type Row = (Uuid, String, String, Option<String>, Vec<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT p.feed_id, p.package_id, p.version, p.publisher,
                ARRAY(SELECT i.value FROM feed_package_ids i
                       WHERE i.tenant_id = p.tenant_id AND i.feed_id = p.feed_id
                         AND i.package_id = p.package_id AND i.kind = 'maker')
           FROM (SELECT DISTINCT * FROM UNNEST($2::uuid[], $3::text[])) k(f, id)
           JOIN feed_packages p ON p.tenant_id = $1 AND p.feed_id = k.f AND p.package_id = k.id",
    )
    .bind(tenant_id)
    .bind(packages.iter().map(|p| p.0).collect::<Vec<_>>())
    .bind(packages.iter().map(|p| p.1.as_str()).collect::<Vec<_>>())
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(feed, id, version, publisher, mut makers)| {
            makers.extend(publisher);
            let listed = Listed {
                version: Some(version),
                makers,
            };
            ((feed, id), listed)
        })
        .collect())
}

/// A package of a Windows feed, with what tells whether it is an installer.
#[derive(Debug, Clone, FromRow, PartialEq)]
pub struct WindowsPackage {
    pub feed_id: Uuid,
    pub feed_name: String,
    pub feed_kind: String,
    pub package_id: String,
    pub name: Option<String>,
    pub publisher: Option<String>,
    /// `''` for none.
    pub category: String,
    /// Its installers leave a key in Windows' list of installed programs.
    pub product: bool,
    /// The publishers they write there.
    pub makers: Vec<String>,
}

/// Every package of the enabled Windows feeds' stored lists (some 30,000 with the default feeds).
pub async fn windows_packages(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<WindowsPackage>> {
    sqlx::query_as(
        "SELECT p.feed_id, f.name AS feed_name, f.kind AS feed_kind, p.package_id, p.name, p.publisher,
                coalesce(p.category, '') AS category, coalesce(i.product, false) AS product,
                coalesce(i.makers, '{}') AS makers
           FROM app_feeds f
           JOIN feed_packages p ON p.tenant_id = f.tenant_id AND p.feed_id = f.id
           LEFT JOIN (SELECT feed_id, package_id, bool_or(kind = 'product') AS product,
                             array_agg(value) FILTER (WHERE kind = 'maker') AS makers
                        FROM feed_package_ids WHERE tenant_id = $1 GROUP BY 1, 2) i
                  ON i.feed_id = p.feed_id AND i.package_id = p.package_id
          WHERE f.tenant_id = $1 AND f.enabled AND (f.kind LIKE 'winget%' OR f.kind LIKE 'nuget%')
          ORDER BY f.name, p.package_id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Escape `%`, `_` and `\` for a LIKE pattern.
pub fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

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
    sqlx::query_as(
        "SELECT p.feed_id, f.name AS feed_name, f.kind AS feed_kind, p.package_id, p.name, p.version, p.publisher
           FROM mdm_feed_package_candidates($1, $2, $3, $4)
                WITH ORDINALITY k(feed_id, package_id, n)
           JOIN feed_packages p ON p.tenant_id = $1 AND p.feed_id = k.feed_id AND p.package_id = k.package_id
           JOIN app_feeds f ON f.tenant_id = $1 AND f.id = p.feed_id
          ORDER BY k.n",
    )
    .bind(tenant_id)
    .bind(ids)
    .bind((!word.is_empty()).then(|| format!("%{}%", like_escape(word))))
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
          WHERE p.tenant_id = $1 AND p.feed_id = $2 AND p.package_id = mdm_feed_package_named($1, $2, $3)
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
/// for paging, and how many of the packages in `without` match: those are left out.
///
/// The matching runs in `mdm_feed_package_search` (migration `20261225000200_feed_search`): only
/// there can it use the trigram indexes, since row-level security keeps a request's own query
/// from them.
#[allow(clippy::too_many_arguments)]
pub async fn search(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Option<Uuid>,
    query: &str,
    category: Option<&str>,
    without: &[Without<'_>],
    skip: i64,
    limit: i64,
) -> sqlx::Result<(i64, i64, Vec<Package>)> {
    if query.trim().is_empty() {
        return browse(pool, tenant_id, feed_id, category, without, skip, limit).await;
    }
    let one = feed_id.map(|f| [f]);
    let feeds = one.as_ref().map(|f| f.as_slice());
    if without.is_empty() {
        let (total, rows) =
            search_feeds(pool, tenant_id, feeds, query, category, skip, limit).await?;
        return Ok((total, 0, rows));
    }
    let (words, q) = terms(query);
    let page = |skip: i64, limit: i64| {
        // The packages left out come after all others: a page with only such rows still tells how
        // many there are.
        sqlx::query_as::<_, (Uuid, String, bool, i64, i64)>(
            "WITH m AS (
                SELECT h.feed_id, h.package_id, h.n, w.f IS NOT NULL AS hide
                  FROM mdm_feed_package_search($1, $2, $3, $4, $5, true, 0, NULL)
                       WITH ORDINALITY h(feed_id, package_id, place, similarity, total, n)
                  LEFT JOIN UNNEST($6::uuid[], $7::text[]) w(f, id)
                         ON w.f = h.feed_id AND w.id = h.package_id)
             SELECT feed_id, package_id, hide, count(*) FILTER (WHERE NOT hide) OVER (),
                    count(*) FILTER (WHERE hide) OVER ()
               FROM m ORDER BY hide, n OFFSET $8 LIMIT $9",
        )
        .bind(tenant_id)
        .bind(feeds)
        .bind(category)
        .bind(&words)
        .bind(&q)
        .bind(without.iter().map(|w| w.feed_id).collect::<Vec<_>>())
        .bind(without.iter().map(|w| w.package_id).collect::<Vec<_>>())
        .bind(skip)
        .bind(limit)
        .fetch_all(pool)
    };
    let mut hits = page(skip, limit).await?;
    let counts = match hits.first() {
        Some(h) => (h.3, h.4),
        None if skip > 0 => page(0, 1).await?.first().map_or((0, 0), |h| (h.3, h.4)),
        None => (0, 0),
    };
    hits.retain(|h| !h.2);
    let keys: Vec<(Uuid, String)> = hits.into_iter().map(|h| (h.0, h.1)).collect();
    Ok((counts.0, counts.1, in_order(pool, tenant_id, &keys).await?))
}

/// A package to leave out of a list.
#[derive(Debug, Clone, Copy)]
pub struct Without<'a> {
    pub feed_id: Uuid,
    /// As the feed writes it.
    pub package_id: &'a str,
    pub category: &'a str,
}

/// [`search`] in some feeds' lists at once (`None` = every feed), for a query that has words.
pub async fn search_feeds(
    pool: &PgPool,
    tenant_id: Uuid,
    feeds: Option<&[Uuid]>,
    query: &str,
    category: Option<&str>,
    skip: i64,
    limit: i64,
) -> sqlx::Result<(i64, Vec<Package>)> {
    let (words, q) = terms(query);
    let page = |skip: i64, limit: i64| {
        sqlx::query_as::<_, Hit>(
            "SELECT feed_id, package_id, place, similarity, total
               FROM mdm_feed_package_search($1, $2, $3, $4, $5, true, $6, $7)",
        )
        .bind(tenant_id)
        .bind(feeds)
        .bind(category)
        .bind(&words)
        .bind(&q)
        .bind(skip)
        .bind(limit)
        .fetch_all(pool)
    };
    let hits = page(skip, limit).await?;
    let total = match hits.first() {
        Some(h) => h.total,
        // A page past the end still says how many there are.
        None if skip > 0 => page(0, 1).await?.first().map_or(0, |h| h.total),
        None => 0,
    };
    let keys: Vec<(Uuid, String)> = hits
        .into_iter()
        .map(|h| (h.feed_id, h.package_id))
        .collect();
    Ok((total, in_order(pool, tenant_id, &keys).await?))
}

/// These packages (feed, id as the feed writes it), in this order.
async fn in_order(
    pool: &PgPool,
    tenant_id: Uuid,
    keys: &[(Uuid, String)],
) -> sqlx::Result<Vec<Package>> {
    sqlx::query_as(&format!(
        "SELECT {PACKAGE_COLS} FROM UNNEST($2::uuid[], $3::text[]) WITH ORDINALITY k(f, id, n)
           JOIN feed_packages p ON p.tenant_id = $1 AND p.feed_id = k.f AND p.package_id = k.id
          ORDER BY k.n"
    ))
    .bind(tenant_id)
    .bind(keys.iter().map(|k| k.0).collect::<Vec<_>>())
    .bind(keys.iter().map(|k| k.1.as_str()).collect::<Vec<_>>())
    .fetch_all(pool)
    .await
}

const PACKAGE_COLS: &str = "p.feed_id, p.package_id, p.version, p.publisher, p.description, p.section, p.homepage, p.name, p.keywords, p.category";

/// One match of `mdm_feed_package_search`.
#[derive(Debug, Clone, FromRow)]
pub struct Hit {
    pub feed_id: Uuid,
    pub package_id: String,
    /// 0 the same id or name, 1 it starts so, 2 it contains the query, 3 every word is somewhere,
    /// 4 a near miss.
    pub place: i32,
    pub similarity: f32,
    pub total: i64,
}

/// A query as `mdm_feed_package_search` takes it: a pattern per word, and the whole text.
pub fn terms(query: &str) -> (Vec<String>, String) {
    let words = query
        .split_whitespace()
        .take(8)
        .map(|w| format!("%{}%", like_escape(&w.to_lowercase())))
        .collect();
    (words, query.trim().to_lowercase())
}

/// The lists without a query: the shortest ids first. The total comes from the counts per
/// category ([`categories`]), which one index holds.
async fn browse(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Option<Uuid>,
    category: Option<&str>,
    without: &[Without<'_>],
    skip: i64,
    limit: i64,
) -> sqlx::Result<(i64, i64, Vec<Package>)> {
    // Written out only when it is asked for, so that every plan can use its index. `''` finds the
    // packages without a category: `fill_categories` leaves none with NULL.
    let of_category = match category {
        Some(_) => "p.category = $3",
        None => "$3::text IS NULL",
    };
    let sql = format!(
        "SELECT {PACKAGE_COLS} FROM feed_packages p
          WHERE p.tenant_id = $1 AND ($2::uuid IS NULL OR p.feed_id = $2) AND {of_category}
            AND NOT EXISTS (SELECT 1 FROM UNNEST($6::uuid[], $7::text[]) w(f, id)
                             WHERE w.f = p.feed_id AND w.id = p.package_id)
          ORDER BY length(p.package_id), lower(p.package_id)
          OFFSET $4 LIMIT $5"
    );
    let rows = sqlx::query_as(&sql)
        .bind(tenant_id)
        .bind(feed_id)
        .bind(category)
        .bind(skip)
        .bind(limit)
        .bind(without.iter().map(|w| w.feed_id).collect::<Vec<_>>())
        .bind(without.iter().map(|w| w.package_id).collect::<Vec<_>>())
        .fetch_all(pool);
    let (rows, counts) = tokio::try_join!(rows, categories(pool, tenant_id, feed_id))?;
    let total: i64 = counts
        .iter()
        .filter(|(c, _)| category.is_none_or(|want| want == c))
        .map(|(_, n)| n)
        .sum();
    let hidden = without
        .iter()
        .filter(|w| feed_id.is_none_or(|f| f == w.feed_id))
        .filter(|w| category.is_none_or(|want| want == w.category))
        .count() as i64;
    Ok(((total - hidden).max(0), hidden, rows))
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
           SELECT 1, 'index', p.feed_id, p.package_id, coalesce(p.name, p.package_id), p.version, p.publisher, k.similarity
             FROM mdm_feed_package_search($1, CASE WHEN $6::uuid IS NULL THEN NULL ELSE ARRAY[$6::uuid] END,
                                          NULL, ARRAY[$3], $5, false, 0, $4) k
             JOIN feed_packages p ON p.tenant_id = $1 AND p.feed_id = k.feed_id AND p.package_id = k.package_id
           UNION ALL
           SELECT DISTINCT ON (p->>'feed_id', lower(p->>'id')) 2, 'found', (p->>'feed_id')::uuid, p->>'id',
                  coalesce(p->>'name', p->>'id'), p->>'latest_version', p->>'publisher', 0::real
             FROM feed_lookups l, jsonb_array_elements(coalesce(l.results->'packages', '[]'::jsonb)) p
            WHERE l.tenant_id = $1 AND l.status = 'done' AND l.finished_at > now() - interval '1 day'
              AND (lower(p->>'id') LIKE $3 OR lower(p->>'name') LIKE $3)
           UNION ALL
           SELECT DISTINCT ON (lower(a.name)) 3, 'installed', NULL::uuid, NULL::text, a.name, NULL::text, a.publisher, 0::real
             FROM device_apps a JOIN devices d ON d.id = a.device_id
            WHERE $6::uuid IS NULL AND d.tenant_id = $1 AND d.status <> 'retired' AND lower(a.name) LIKE $3
         )
         SELECT kind, feed_id, package_id, name, version, publisher FROM s
          WHERE $6::uuid IS NULL OR feed_id = $6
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
    .bind(feed_id)
    .fetch_all(pool)
    .await
}
