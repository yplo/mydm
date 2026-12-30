// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Apps found on devices, linked to Chocolatey, NuGet or winget packages so they become tracked
//! apps (PLAN.md, "Installed apps linked to feed packages").
//!
//! Searching and linking need `app.feed.manage` and a caller not scoped to some device groups: a
//! search makes staging reach the internet, and a tracked app is tenant-wide. Reading needs
//! `app.view`; device counts follow the caller's device-group scope.

use crate::app_arch::ANDROID_TYPE;
use crate::{portable, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use mdm_core::app_choices::AppChoices;
use mdm_db::{app_discovery as db, app_updates, audit};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cmp::Ordering;
use uuid::Uuid;

fn unscoped() -> ApiResult<()> {
    if crate::rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "tracked apps are for every group: not for a caller scoped to some groups",
        });
    }
    Ok(())
}

fn check_platform(p: &str) -> ApiResult<()> {
    match p {
        "windows" | "linux" => Ok(()),
        _ => Err(ApiError::BadRequest(
            "platform is windows or linux (feeds carry desktop packages)".into(),
        )),
    }
}

fn caller_groups() -> Option<Vec<Uuid>> {
    crate::rbac::scope().map(|s| s.into_iter().collect())
}

// ---------- package searches ----------

#[derive(Deserialize)]
pub struct NewLookup {
    /// Search for this installed app (its name and publisher come from the inventory)...
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    app_key: Option<String>,
    /// ...or for this text.
    #[serde(default)]
    query: Option<String>,
    /// Only this feed, one page at a time, in the feed's order (the package browser). With a
    /// feed, an empty query browses the feed's catalog.
    #[serde(default)]
    feed_id: Option<Uuid>,
    #[serde(default)]
    skip: Option<i32>,
    /// Only the feeds whose list the server doesn't hold: the package browser shows what the
    /// stored lists have at once (`GET /feed-packages`) and adds these as they answer.
    #[serde(default)]
    live_only: bool,
}

/// `POST /api/v1/installed-apps/lookups`: ask staging to search every feed. Answered in the
/// background (`GET …/lookups/{id}`); `429` while 20 searches already wait.
pub async fn request_lookup(
    State(st): State<AppState>,
    Json(b): Json<NewLookup>,
) -> ApiResult<(StatusCode, Json<db::Lookup>)> {
    unscoped()?;
    let (query, publisher) = match (&b.platform, &b.app_key, &b.query) {
        (Some(p), Some(k), _) => {
            check_platform(p)?;
            check_len("app_key", Some(k), 300)?;
            let (name, publisher) = db::installed_identity(&st.pool, st.tenant_id, p, k)
                .await?
                .ok_or(ApiError::NotFound)?;
            let q = b
                .query
                .clone()
                .filter(|q| !q.trim().is_empty())
                .unwrap_or_else(|| mdm_feeds::matching::query_for(&name));
            (q, publisher)
        }
        (_, _, Some(q)) if !q.trim().is_empty() => (q.trim().to_string(), None),
        _ if b.feed_id.is_some() => (String::new(), None),
        _ => {
            return Err(ApiError::BadRequest(
                "give platform and app_key of an installed app, or a query".into(),
            ))
        }
    };
    let query: String = query.chars().take(100).collect();
    let skip = b.skip.unwrap_or(0);
    if !(0..=100_000).contains(&skip) {
        return Err(ApiError::BadRequest("skip is 0 to 100000".into()));
    }
    if let Some(f) = b.feed_id {
        app_updates::feed(&st.pool, st.tenant_id, f)
            .await?
            .ok_or(ApiError::NotFound)?;
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let row = db::request_lookup(
        &mut tx,
        st.tenant_id,
        &db::NewLookup {
            query: &query,
            publisher: publisher.as_deref(),
            platform: b.platform.as_deref(),
            app_key: b.app_key.as_deref(),
            feed_id: b.feed_id,
            source_id: None,
            skip,
            live_only: b.live_only,
        },
        &actor,
    )
    .await?
    .ok_or(ApiError::TooManyRequests(
        "20 package searches are already waiting for staging; try again shortly".into(),
    ))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "feed_lookup.request",
        &format!("feed_lookup:{}", row.id),
        json!({"query": query, "platform": b.platform, "app_key": b.app_key,
               "feed_id": b.feed_id, "skip": skip, "live_only": b.live_only}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(row)))
}

/// `GET /api/v1/installed-apps/lookups/{id}`: each package found says whether the blocklist
/// covers it (`blocked`, with the pattern), so the console doesn't offer to track it.
pub async fn get_lookup(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<db::Lookup>> {
    let mut l = db::lookup(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let blocks = db::blocklist(&st.pool, st.tenant_id).await?;
    mark_portable(&st, &mut l, &blocks).await?;
    if let Some(pkgs) = l
        .results
        .as_mut()
        .and_then(|r| r.get_mut("packages"))
        .and_then(Value::as_array_mut)
    {
        for p in pkgs {
            let feed = p["feed_id"].as_str().and_then(|f| f.parse().ok());
            let pid = p["id"].as_str().unwrap_or_default().to_string();
            if let Some(b) = feed.and_then(|f| db::blocked_by(&blocks, f, &pid)) {
                p["blocked"] = json!(b.pattern);
            }
        }
    }
    Ok(Json(l))
}

/// Say of each Windows package a search found whether it is a portable version, and which installer
/// version of the app there is, as the stored lists do ([`PackageView`]).
async fn mark_portable(st: &AppState, l: &mut db::Lookup, blocks: &[db::Block]) -> ApiResult<()> {
    let Some(pkgs) = l
        .results
        .as_mut()
        .and_then(|r| r.get_mut("packages"))
        .and_then(Value::as_array_mut)
    else {
        return Ok(());
    };
    let feeds = app_updates::feeds(&st.pool, st.tenant_id).await?;
    let text = |v: &Value| v.as_str().map(str::to_string);
    let found: Vec<Option<mdm_db::feed_packages::WindowsPackage>> = pkgs
        .iter()
        .map(|p| {
            let id: Uuid = p["feed_id"].as_str()?.parse().ok()?;
            let f = feeds.iter().find(|f| f.id == id)?;
            Some(mdm_db::feed_packages::WindowsPackage {
                feed_id: id,
                feed_name: f.name.clone(),
                feed_kind: f.kind.clone(),
                package_id: text(&p["id"])?,
                name: text(&p["name"]),
                publisher: text(&p["publisher"]),
                category: String::new(),
                product: false,
                makers: vec![],
            })
        })
        .collect();
    let is_portable = |p: &mdm_db::feed_packages::WindowsPackage| {
        portable::is_portable(
            mdm_feeds::FeedKind::parse(&p.feed_kind),
            &p.package_id,
            p.name.as_deref(),
        )
    };
    if !found.iter().flatten().any(is_portable) {
        return Ok(());
    }
    let sources = app_updates::all_sources(&st.pool, st.tenant_id).await?;
    let stored = portable::Hidden::load(st, &sources, blocks).await?;
    let all: Vec<_> = found.iter().flatten().cloned().collect();
    let here = portable::Hidden::among(&all, &sources, blocks);
    for (p, w) in pkgs.iter_mut().zip(&found) {
        let Some(w) = w.as_ref().filter(|w| is_portable(w)) else {
            continue;
        };
        p["portable"] = json!(true);
        let installer = stored
            .installer(w.feed_id, &w.package_id)
            .or_else(|| here.installer(w.feed_id, &w.package_id));
        if let Some(i) = installer {
            p["installer"] = json!(i);
        }
    }
    Ok(())
}

/// `DELETE /api/v1/installed-apps/lookups/{id}`: stop a search the caller asked for and doesn't
/// want any more; staging stops asking the feeds. `404` when it finished or isn't the caller's.
pub async fn cancel_lookup(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    unscoped()?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !db::cancel_lookup(&mut tx, st.tenant_id, id, &actor).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "feed_lookup.cancel",
        &format!("feed_lookup:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- release notes ----------

/// How long an answer about release notes is used again.
const RELEASES_HOURS: i64 = 12;

/// `POST /api/v1/app-updates/sources/{id}/releases`: ask staging what each version of a tracked
/// app changed. Answered in the background like a package search (`GET
/// /api/v1/installed-apps/lookups/{id}`, `results.releases`); an answer of the last 12 hours is
/// returned at once. `429` while 20 questions already wait.
pub async fn request_releases(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<db::Lookup>)> {
    let src = app_updates::any_source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let since = chrono::Utc::now() - chrono::Duration::hours(RELEASES_HOURS);
    if let Some(l) = db::release_lookup(&st.pool, st.tenant_id, id, since).await? {
        return Ok((StatusCode::OK, Json(l)));
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let row = db::request_lookup(
        &mut tx,
        st.tenant_id,
        &db::NewLookup {
            query: &src.package_id.chars().take(100).collect::<String>(),
            publisher: None,
            platform: None,
            app_key: None,
            feed_id: Some(src.feed_id),
            source_id: Some(id),
            skip: 0,
            live_only: false,
        },
        &actor,
    )
    .await?
    .ok_or(ApiError::TooManyRequests(
        "20 questions are already waiting for staging; try again shortly".into(),
    ))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app_source.releases_requested",
        &format!("app_source:{id}"),
        json!({"package": src.package_id, "feed": src.feed_name}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(row)))
}

// ---------- package indexes (apt) and suggestions ----------

#[derive(Deserialize)]
pub struct PackageQuery {
    #[serde(default)]
    q: Option<String>,
    /// Only packages of this category (`mdm_core::store_icons::KINDS`; `none` = uncategorised).
    #[serde(default)]
    category: Option<String>,
    /// Leave out portable versions of apps that have an installer version; a search with the word
    /// "portable" still shows them.
    #[serde(default)]
    hide_portable: bool,
    #[serde(default)]
    skip: Option<i64>,
    #[serde(default)]
    limit: Option<i64>,
}

/// How many stored packages are in a category (`none`: no category).
#[derive(Serialize)]
pub struct CategoryCount {
    pub category: String,
    pub count: i64,
}

/// A stored feed package, with whether it is tracked or blocked.
#[derive(Serialize)]
pub struct PackageView {
    pub feed_id: Uuid,
    pub feed_name: String,
    pub feed_kind: String,
    pub id: String,
    pub name: String,
    pub latest_version: String,
    pub publisher: Option<String>,
    pub description: Option<String>,
    pub section: Option<String>,
    pub homepage: Option<String>,
    pub category: Option<String>,
    /// The tracked app, when it is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tracked: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<Uuid>,
    /// The block pattern that matches it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
    /// The package says it is a portable version, without an installer.
    pub portable: bool,
    /// The installer version of the same app; only for a portable package that isn't used, which
    /// `hide_portable` leaves out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installer: Option<portable::Installer>,
}

/// One page of stored feed packages.
#[derive(Serialize)]
pub struct PackagePage {
    pub total: i64,
    /// Portable versions `hide_portable` left out of these results.
    pub hidden_portable: i64,
    pub skip: i64,
    pub packages: Vec<PackageView>,
    /// The feed's index state (one feed only).
    pub index: Option<mdm_db::feed_packages::IndexState>,
    pub categories: Vec<CategoryCount>,
}

/// A refresh asked for.
#[derive(Serialize)]
pub struct Requested {
    pub status: &'static str,
}

/// A type-ahead suggestion with its feed.
#[derive(Serialize)]
pub struct SuggestionView {
    #[serde(flatten)]
    pub suggestion: mdm_db::feed_packages::Suggestion,
    pub feed_name: Option<String>,
    pub feed_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
    /// The package says it is a portable version, without an installer.
    pub portable: bool,
}

/// An installed app linked to a tracked app.
#[derive(Serialize)]
pub struct LinkView {
    pub platform: String,
    pub app_key: String,
    pub name: String,
    pub publisher: Option<String>,
    pub source_id: Uuid,
    pub tracked_name: String,
    pub package_id: String,
    pub feed_name: String,
    pub approval: String,
    pub newest_approved: Option<String>,
    /// Devices in the caller's scope that have it.
    pub devices: usize,
    /// Of them, those that run something older than `newest_approved`.
    pub behind: Option<usize>,
    pub linked_by: String,
    pub linked_at: DateTime<Utc>,
    pub category: Option<String>,
}

/// Answer of `POST /api/v1/installed-apps/links`.
#[derive(Serialize)]
pub struct Linked {
    pub source: app_updates::Source,
    pub link: db::Link,
    pub tracked_now: bool,
}

/// Answer of `POST /api/v1/app-blocklist`.
#[derive(Serialize)]
pub struct Blocked {
    pub block: db::Block,
    /// Tracked apps the pattern matches.
    pub already_tracked: Vec<String>,
}

/// What became of one package of an import.
#[derive(Serialize)]
pub struct ImportResult {
    pub feed_id: Uuid,
    pub package_id: String,
    /// `added`, `exists`, `blocked` or `invalid`.
    pub result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ImportResult {
    fn new(feed_id: Uuid, package_id: &str, result: &'static str) -> Self {
        Self {
            feed_id,
            package_id: package_id.to_string(),
            result,
            pattern: None,
            reason: None,
            source_id: None,
            error: None,
        }
    }
}

/// Answer of `POST /api/v1/app-sources/import`.
#[derive(Serialize)]
pub struct ImportAnswer {
    pub added: usize,
    pub results: Vec<ImportResult>,
}

/// An app setting added to a policy, published as `version`.
#[derive(Serialize)]
pub struct AppAdded {
    pub policy_id: Uuid,
    pub version: i64,
    #[serde(rename = "type")]
    pub setting_type: String,
    pub setting_id: String,
    pub package_version: String,
    /// Dependencies the app needs that no tracked app provides (docs/design/app-dependencies.md).
    pub missing_dependencies: Vec<String>,
}

/// `GET /api/v1/app-feeds/{id}/packages?q=&category=&hide_portable=&skip=&limit=`: the package list staging read
/// from a feed that publishes a full index (apt), with the index's state and how many packages
/// fall in each category (for the category filter; `none` = uncategorised). Nothing here reaches the
/// feed. Each package says whether it is tracked already and whether the blocklist covers it.
pub async fn feed_packages(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<PackageQuery>,
) -> ApiResult<Json<PackagePage>> {
    let feed = app_updates::feed(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    package_page(&st, Some(feed), q).await.map(Json)
}

/// `GET /api/v1/feed-packages?q=&category=&hide_portable=&skip=&limit=`: the packages of every feed's stored
/// list at once (indexes and catalogs), for the console's **Add app** and the Apps page's package
/// list; each says its feed and whether it is tracked or blocked. Nothing here reaches a feed.
pub async fn all_feed_packages(
    State(st): State<AppState>,
    Query(q): Query<PackageQuery>,
) -> ApiResult<Json<PackagePage>> {
    package_page(&st, None, q).await.map(Json)
}

/// The packages per category of one feed (or all): counting reads the whole list, so the figures
/// are kept while the lists stay as they are, 5 minutes at most (categories of older rows are
/// filled in later without a new list).
#[derive(Clone, Default)]
pub(crate) struct CategoryCache(std::sync::Arc<std::sync::Mutex<Kept>>);

type Counts = Vec<(String, i64)>;
type Kept = std::collections::HashMap<(Uuid, Option<Uuid>), (String, std::time::Instant, Counts)>;

const CATEGORIES_KEPT: std::time::Duration = std::time::Duration::from_secs(300);

async fn category_counts(st: &AppState, feed: Option<Uuid>) -> sqlx::Result<Counts> {
    let mut lists: Vec<String> = mdm_db::feed_packages::states(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|s| feed.is_none_or(|f| f == s.feed_id))
        .map(|s| {
            format!(
                "{} {} {:?} {:?}",
                s.feed_id, s.packages, s.release_sha256, s.refreshed_at
            )
        })
        .collect();
    lists.sort();
    let lists = lists.join("\n");
    let key = (st.tenant_id, feed);
    let held = |k: &Kept| {
        k.get(&key)
            .filter(|(l, at, _)| *l == lists && at.elapsed() < CATEGORIES_KEPT)
            .map(|(_, _, c)| c.clone())
    };
    if let Some(c) = st.feed_categories.0.lock().ok().and_then(|k| held(&k)) {
        return Ok(c);
    }
    let counts = mdm_db::feed_packages::categories(&st.pool, st.tenant_id, feed).await?;
    if let Ok(mut k) = st.feed_categories.0.lock() {
        k.retain(|_, (_, at, _)| at.elapsed() < CATEGORIES_KEPT);
        k.insert(key, (lists, std::time::Instant::now(), counts.clone()));
    }
    Ok(counts)
}

/// One page of stored feed packages, of one feed or of all.
async fn package_page(
    st: &AppState,
    feed: Option<app_updates::Feed>,
    q: PackageQuery,
) -> ApiResult<PackagePage> {
    let id = feed.as_ref().map(|f| f.id);
    let query = q.q.unwrap_or_default();
    check_len("q", Some(&query), 100)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 1000);
    let skip = q.skip.unwrap_or(0).clamp(0, 1_000_000);
    let category = match q.category.as_deref().filter(|c| !c.is_empty()) {
        None => None,
        Some("none") => Some(""),
        Some(c) => Some(
            *mdm_core::store_icons::KINDS
                .iter()
                .find(|k| **k == c && **k != "apps")
                .ok_or_else(|| ApiError::BadRequest(format!("unknown category `{c}`")))?,
        ),
    };
    let sources = app_updates::all_sources(&st.pool, st.tenant_id).await?;
    let blocks = db::blocklist(&st.pool, st.tenant_id).await?;
    let hidden = portable::Hidden::load(st, &sources, &blocks).await?;
    let without: Vec<mdm_db::feed_packages::Without> =
        if q.hide_portable && !portable::asked_for(&query) {
            hidden
                .packages(id)
                .into_iter()
                .map(|p| mdm_db::feed_packages::Without {
                    feed_id: p.feed_id,
                    package_id: &p.package_id,
                    category: &p.category,
                })
                .collect()
        } else {
            vec![]
        };
    let ((total, hidden_portable, rows), mut counts) = tokio::try_join!(
        mdm_db::feed_packages::search(
            &st.pool,
            st.tenant_id,
            id,
            &query,
            category,
            &without,
            skip,
            limit
        ),
        category_counts(st, id)
    )?;
    for (c, n) in &mut counts {
        *n -= without.iter().filter(|w| w.category == *c).count() as i64;
    }
    let categories: Vec<CategoryCount> = counts
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .map(|(c, count)| CategoryCount {
            category: if c.is_empty() { "none".into() } else { c },
            count,
        })
        .collect();
    let state = match id {
        Some(id) => mdm_db::feed_packages::state(&st.pool, st.tenant_id, id).await?,
        None => None,
    };
    let feeds: std::collections::HashMap<Uuid, app_updates::Feed> = match feed {
        Some(f) => [(f.id, f)].into(),
        None => app_updates::feeds(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .map(|f| (f.id, f))
            .collect(),
    };
    let tracked: std::collections::HashMap<(Uuid, String), (Uuid, Uuid)> = sources
        .iter()
        .filter(|s| s.untracked_at.is_none())
        .map(|s| {
            (
                (s.feed_id, s.package_id.to_ascii_lowercase()),
                (s.id, s.app_id),
            )
        })
        .collect();
    let packages: Vec<PackageView> = rows
        .into_iter()
        .filter_map(|p| {
            let f = feeds.get(&p.feed_id)?;
            let tracked = tracked.get(&(f.id, p.package_id.to_ascii_lowercase()));
            let blocked = db::blocked_by(&blocks, f.id, &p.package_id).map(|b| b.pattern.clone());
            Some(PackageView {
                portable: portable::is_portable(
                    mdm_feeds::FeedKind::parse(&f.kind),
                    &p.package_id,
                    p.name.as_deref(),
                ),
                installer: hidden.installer(f.id, &p.package_id).cloned(),
                feed_id: f.id,
                feed_name: f.name.clone(),
                feed_kind: f.kind.clone(),
                name: p.name.clone().unwrap_or_else(|| p.package_id.clone()),
                id: p.package_id,
                latest_version: p.version,
                publisher: p.publisher,
                description: p.description,
                section: p.section,
                homepage: p.homepage,
                category: p.category.filter(|c| !c.is_empty()),
                tracked: tracked.map(|t| t.0),
                app_id: tracked.map(|t| t.1),
                blocked,
            })
        })
        .collect();
    Ok(PackagePage {
        total,
        hidden_portable,
        skip,
        packages,
        index: state,
        categories,
    })
}

/// `POST /api/v1/app-feeds/{id}/refresh`: ask staging to read the feed's index or catalog again
/// now, in the background. `GET /api/v1/app-feeds` then shows it queued (`index.requested_at`
/// after `index.refreshed_at`), running (`index.started_at`, `index.progress`) and done
/// (`index.packages`). `409` for a paused feed or a catalog while the catalog cache is off.
pub async fn refresh_feed(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<Requested>)> {
    unscoped()?;
    let feed = app_updates::feed(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let kind = mdm_feeds::FeedKind::parse(&feed.kind);
    if !crate::app_updates::refreshable(&feed) {
        return Err(ApiError::BadRequest(
            "only apt, rpm, Alpine, FreeBSD, F-Droid, Chocolatey (NuGet v2) and winget community feeds have an index or catalog to read; search other feeds instead".into(),
        ));
    }
    if !feed.enabled {
        return Err(ApiError::Conflict(
            "the feed is paused: resume it to refresh it".into(),
        ));
    }
    if !kind.has_index()
        && !st
            .settings
            .get(&st.pool, st.tenant_id)
            .await?
            .bool("updates.catalog_cache")
    {
        return Err(ApiError::Conflict(
            "the catalog cache is off (setting updates.catalog_cache): turn it on to keep this feed's catalog".into(),
        ));
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    mdm_db::feed_packages::request_refresh(&mut tx, st.tenant_id, id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app_feed.refresh",
        &format!("app_feed:{id}"),
        json!({"name": feed.name}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(Requested {
            status: "requested",
        }),
    ))
}

/// `GET /api/v1/app-feeds/presets`: ready-made feeds with their signing keys filled in
/// (`schema/feeds/presets.json`), for the console's add-feed form. Nothing is created here.
pub async fn feed_presets() -> ApiResult<Json<Vec<mdm_feeds::presets::Preset>>> {
    Ok(Json(mdm_feeds::presets::all()))
}

#[derive(Deserialize)]
pub struct SuggestQuery {
    q: String,
    #[serde(default)]
    limit: Option<i64>,
    /// Only this feed's packages (the browser's filter box).
    #[serde(default)]
    feed_id: Option<Uuid>,
    /// As in `GET /feed-packages`.
    #[serde(default)]
    hide_portable: bool,
}

/// `GET /api/v1/app-updates/suggest?q=&feed_id=&hide_portable=`: names for the allow-list box and a feed's
/// filter box, as the admin types:
/// tracked apps, apt index entries, packages recent searches found, and names devices report.
/// Each says whether the blocklist covers it. Nothing here reaches a feed.
pub async fn suggest(
    State(st): State<AppState>,
    Query(q): Query<SuggestQuery>,
) -> ApiResult<Json<Vec<SuggestionView>>> {
    unscoped()?;
    let text = q.q.trim();
    check_len("q", Some(text), 100)?;
    if text.chars().count() < 2 {
        return Ok(Json(vec![]));
    }
    let rows = mdm_db::feed_packages::suggest(
        &st.pool,
        st.tenant_id,
        text,
        q.limit.unwrap_or(20).clamp(1, 50),
        q.feed_id,
    )
    .await?;
    let blocks = db::blocklist(&st.pool, st.tenant_id).await?;
    let feeds: std::collections::HashMap<Uuid, app_updates::Feed> =
        app_updates::feeds(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .map(|f| (f.id, f))
            .collect();
    let hidden = if q.hide_portable && !portable::asked_for(text) {
        let sources = app_updates::all_sources(&st.pool, st.tenant_id).await?;
        Some(portable::Hidden::load(&st, &sources, &blocks).await?)
    } else {
        None
    };
    let left_out = |r: &mdm_db::feed_packages::Suggestion| match (&hidden, r.feed_id) {
        (Some(h), Some(f)) => {
            let id = r.package_id.as_deref();
            id.is_some_and(|id| h.installer(f, id).is_some())
        }
        _ => false,
    };
    Ok(Json(
        rows.into_iter()
            .filter(|r| !left_out(r))
            .map(|r| {
                let feed = r.feed_id.and_then(|f| feeds.get(&f));
                let blocked = match (r.feed_id, r.package_id.as_deref()) {
                    (Some(f), Some(p)) => db::blocked_by(&blocks, f, p).map(|b| b.pattern.clone()),
                    _ => None,
                };
                SuggestionView {
                    portable: feed.zip(r.package_id.as_deref()).is_some_and(|(f, id)| {
                        portable::is_portable(
                            mdm_feeds::FeedKind::parse(&f.kind),
                            id,
                            Some(&r.name),
                        )
                    }),
                    feed_name: feed.map(|f| f.name.clone()),
                    feed_kind: feed.map(|f| f.kind.clone()),
                    suggestion: r,
                    blocked,
                }
            })
            .collect(),
    ))
}

// ---------- links ----------

/// `GET /api/v1/installed-apps/links`: every link with its tracked app, the newest approved
/// version, how many devices (in the caller's scope) run something older, and the category of
/// the tracked app's catalog entry (for the console's category filter).
pub async fn list_links(State(st): State<AppState>) -> ApiResult<Json<Vec<LinkView>>> {
    let links = db::links(&st.pool, st.tenant_id).await?;
    let groups = caller_groups();
    let mut out = Vec::with_capacity(links.len());
    for l in links {
        let Some(src) = app_updates::source(&st.pool, st.tenant_id, l.source_id).await? else {
            continue;
        };
        let newest = newest_approved(&st, l.source_id).await?;
        let category = mdm_db::apps::get_app(&st.pool, st.tenant_id, src.app_id)
            .await?
            .and_then(|a| a.category);
        let holders = mdm_db::inventory::devices_with_app(
            &st.pool,
            st.tenant_id,
            groups.as_deref(),
            &l.app_key,
        )
        .await?;
        let holders: Vec<&Value> = holders
            .iter()
            .filter(|h| h["platform"] == l.platform)
            .collect();
        let behind = newest.as_deref().map(|n| {
            holders
                .iter()
                .filter(|h| {
                    h["version"]
                        .as_str()
                        .is_some_and(|v| mdm_feeds::version::compare(v, n) == Ordering::Less)
                })
                .count()
        });
        let devices = holders.len();
        out.push(LinkView {
            platform: l.platform,
            app_key: l.app_key,
            name: l.name,
            publisher: l.publisher,
            source_id: l.source_id,
            tracked_name: src.name,
            package_id: src.package_id,
            feed_name: src.feed_name,
            approval: src.approval,
            newest_approved: newest,
            devices,
            behind,
            linked_by: l.created_by,
            linked_at: l.created_at,
            category,
        });
    }
    Ok(Json(out))
}

async fn newest_approved(st: &AppState, source_id: Uuid) -> ApiResult<Option<String>> {
    let mut v: Vec<String> = app_updates::upstream_versions(&st.pool, st.tenant_id, source_id)
        .await?
        .into_iter()
        .filter(|u| u.status == "approved" && u.listed)
        .map(|u| u.version)
        .collect();
    v.sort_by(|a, b| mdm_feeds::version::compare(b, a));
    Ok(v.into_iter().next())
}

#[derive(Deserialize)]
pub struct NewLink {
    platform: String,
    app_key: String,
    /// Link to an app already tracked...
    #[serde(default)]
    source_id: Option<Uuid>,
    /// ...or track this package (fields as `POST /app-updates/sources`; the name defaults to the
    /// installed one). If the package is already tracked on that feed, the link goes to it.
    #[serde(default)]
    feed_id: Option<Uuid>,
    #[serde(default)]
    package_id: Option<String>,
    #[serde(default)]
    track: Option<Value>,
}

/// `POST /api/v1/installed-apps/links`: link an installed app to a tracked app, tracking the
/// package first when asked.
pub async fn create_link(
    State(st): State<AppState>,
    Json(b): Json<NewLink>,
) -> ApiResult<(StatusCode, Json<Linked>)> {
    unscoped()?;
    check_platform(&b.platform)?;
    check_len("app_key", Some(&b.app_key), 300)?;
    let (name, publisher) = db::installed_identity(&st.pool, st.tenant_id, &b.platform, &b.app_key)
        .await?
        .ok_or_else(|| ApiError::BadRequest("no device reports this app".into()))?;
    if db::links(&st.pool, st.tenant_id)
        .await?
        .iter()
        .any(|l| l.platform == b.platform && l.app_key == b.app_key)
    {
        return Err(ApiError::Conflict(
            "this app is already linked: unlink it first".into(),
        ));
    }
    let (source, created) = match (b.source_id, b.feed_id, b.package_id.as_deref()) {
        (Some(id), None, None) => (
            app_updates::source(&st.pool, st.tenant_id, id)
                .await?
                .ok_or(ApiError::NotFound)?,
            false,
        ),
        (None, Some(feed), Some(pkg)) => {
            let existing = app_updates::sources(&st.pool, st.tenant_id)
                .await?
                .into_iter()
                .find(|s| {
                    s.feed_id == feed
                        && s.variant.is_empty()
                        && s.package_id.eq_ignore_ascii_case(pkg.trim())
                });
            match existing {
                Some(s) => (s, false),
                None => {
                    let mut body = b.track.clone().unwrap_or_else(|| json!({}));
                    if !body.is_object() {
                        return Err(ApiError::BadRequest("track is an object".into()));
                    }
                    body["feed_id"] = json!(feed);
                    body["package_id"] = json!(pkg);
                    if body.get("name").is_none() {
                        body["name"] = json!(mdm_feeds::matching::query_for(&name));
                    }
                    let nb = serde_json::from_value(body)
                        .map_err(|e| ApiError::BadRequest(format!("track: {e}")))?;
                    let s = crate::app_updates::track_source(&st, nb).await?;
                    crate::app_approve::after_add(&st).await;
                    (s, true)
                }
            }
        }
        _ => {
            return Err(ApiError::BadRequest(
                "give source_id, or feed_id and package_id".into(),
            ))
        }
    };
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let link = db::Link {
        platform: b.platform.clone(),
        app_key: b.app_key.clone(),
        source_id: source.id,
        name,
        publisher,
        created_by: actor.clone(),
        created_at: chrono::Utc::now(),
    };
    db::link(&mut tx, st.tenant_id, &link)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(d) if d.is_unique_violation() => {
                ApiError::Conflict("this app is already linked: unlink it first".into())
            }
            e => e.into(),
        })?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "installed_app.link",
        &format!("app_source:{}", source.id),
        json!({"platform": link.platform, "app_key": link.app_key, "name": link.name,
               "publisher": link.publisher, "package_id": source.package_id,
               "feed": source.feed_name, "tracked_now": created}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(Linked {
            source,
            link,
            tracked_now: created,
        }),
    ))
}

#[derive(Deserialize)]
pub struct LinkRef {
    platform: String,
    app_key: String,
}

/// `DELETE /api/v1/installed-apps/links?platform=&app_key=`: unlink (the tracked app stays).
pub async fn delete_link(
    State(st): State<AppState>,
    Query(q): Query<LinkRef>,
) -> ApiResult<StatusCode> {
    unscoped()?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let l = db::unlink(&mut tx, st.tenant_id, &q.platform, &q.app_key)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "installed_app.unlink",
        &format!("app_source:{}", l.source_id),
        json!({"platform": l.platform, "app_key": l.app_key}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- blocklist ----------

pub async fn list_blocks(State(st): State<AppState>) -> ApiResult<Json<Vec<db::Block>>> {
    Ok(Json(db::blocklist(&st.pool, st.tenant_id).await?))
}

#[derive(Deserialize)]
pub struct NewBlock {
    pattern: String,
    #[serde(default)]
    feed_id: Option<Uuid>,
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /api/v1/app-updates/blocklist`: never track packages matching `pattern` (`*` = any
/// characters). Packages already tracked stay tracked: the response lists them.
pub async fn add_block(
    State(st): State<AppState>,
    Json(b): Json<NewBlock>,
) -> ApiResult<(StatusCode, Json<Blocked>)> {
    unscoped()?;
    let pattern = b.pattern.trim().to_string();
    check_len("pattern", Some(&pattern), 200)?;
    if pattern.is_empty()
        || !pattern
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+-*".contains(c))
        || pattern.chars().all(|c| c == '*')
    {
        return Err(ApiError::BadRequest(
            "pattern: a package id, or one with * (letters, digits, . _ + - *)".into(),
        ));
    }
    let reason = b.reason.as_deref().map(str::trim).filter(|r| !r.is_empty());
    check_len("reason", reason, 500)?;
    if let Some(f) = b.feed_id {
        app_updates::feed(&st.pool, st.tenant_id, f)
            .await?
            .ok_or(ApiError::NotFound)?;
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let row = db::add_block(&mut tx, st.tenant_id, &pattern, b.feed_id, reason, &actor)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(d) if d.is_unique_violation() => {
                ApiError::Conflict("this pattern is already on the blocklist".into())
            }
            e => e.into(),
        })?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "package_block.add",
        &format!("package_block:{}", row.id),
        json!({"pattern": pattern, "feed_id": b.feed_id, "reason": reason}),
    )
    .await?;
    tx.commit().await?;
    let tracked: Vec<String> = app_updates::sources(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|s| {
            s.feed_id == row.feed_id.unwrap_or(s.feed_id)
                && db::pattern_matches(&pattern, &s.package_id)
        })
        .map(|s| s.package_id)
        .collect();
    Ok((
        StatusCode::CREATED,
        Json(Blocked {
            block: row,
            already_tracked: tracked,
        }),
    ))
}

pub async fn remove_block(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    unscoped()?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let b = db::remove_block(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "package_block.remove",
        &format!("package_block:{id}"),
        json!({"pattern": b.pattern, "feed_id": b.feed_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- bulk import ----------

#[derive(Deserialize)]
pub struct ImportItem {
    feed_id: Uuid,
    package_id: String,
    /// Name for the catalog (defaults to the package id).
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
pub struct Import {
    /// The feed of every line of `text`.
    #[serde(default)]
    feed_id: Option<Uuid>,
    /// One package id per line; blank lines and `#` comments are skipped.
    #[serde(default)]
    text: String,
    /// Or packages picked in the package browser, from any feeds.
    #[serde(default)]
    packages: Vec<ImportItem>,
    /// Fields of each new tracked app (as `POST /app-updates/sources`), e.g. `approval`.
    #[serde(default)]
    track: Option<Value>,
}

/// `POST /api/v1/app-updates/sources/import`: track a pasted list of packages on one feed
/// (`feed_id` + `text`), or packages picked in the package browser from any feeds
/// (`packages`). Each ends `added`, `exists` (already tracked), `blocked` (with the pattern) or
/// `invalid` (with why). Staging is woken to check the new ones at once; a package the feed
/// doesn't have shows its error on the tracked app.
pub async fn import(
    State(st): State<AppState>,
    Json(b): Json<Import>,
) -> ApiResult<Json<ImportAnswer>> {
    unscoped()?;
    if b.text.len() > 20_000 {
        return Err(ApiError::BadRequest("text: at most 20 KB".into()));
    }
    // (feed, package id, name)
    let mut items: Vec<(Uuid, String, Option<String>)> = Vec::new();
    if !b.text.trim().is_empty() {
        let feed_id = b.feed_id.ok_or_else(|| {
            ApiError::BadRequest("feed_id: the feed the pasted packages come from".into())
        })?;
        let kind = app_updates::feed(&st.pool, st.tenant_id, feed_id)
            .await?
            .map(|f| mdm_feeds::FeedKind::parse(&f.kind));
        let is_apt = matches!(
            kind,
            Some(mdm_feeds::FeedKind::Apt | mdm_feeds::FeedKind::Rpm | mdm_feeds::FeedKind::Alpine)
        );
        let is_rpm = kind == Some(mdm_feeds::FeedKind::Rpm);
        let is_fdroid = kind == Some(mdm_feeds::FeedKind::Fdroid);
        for line in b.text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            // "id" or "id <anything>" (pasted from `choco list` or a spreadsheet): the first
            // word; from `apt list`, without its "/suite" suffix.
            let mut id = line
                .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
                .next()
                .unwrap_or("");
            if is_apt {
                id = id.split('/').next().unwrap_or("");
            }
            if is_rpm {
                id = rpm_list_name(id);
            }
            // A pasted F-Droid page (https://f-droid.org/packages/org.example.app/): the path
            // segment after `packages`, from the parsed link.
            let parsed = if is_fdroid && id.contains("://") {
                reqwest::Url::parse(id).ok().and_then(|u| {
                    let segs: Vec<String> = u.path_segments()?.map(str::to_string).collect();
                    let i = segs.iter().position(|s| s == "packages")?;
                    segs.get(i + 1).cloned()
                })
            } else {
                None
            };
            let id = parsed.unwrap_or_else(|| id.to_string());
            if !id.is_empty() {
                items.push((feed_id, id, None));
            }
        }
    }
    for p in &b.packages {
        check_len("name", p.name.as_deref(), 200)?;
        items.push((p.feed_id, p.package_id.trim().to_string(), p.name.clone()));
    }
    if items.is_empty() || items.len() > 200 {
        return Err(ApiError::BadRequest(
            "1 to 200 packages: one id per line, or picked from the package browser".into(),
        ));
    }
    let mut feeds = std::collections::HashMap::new();
    for (f, _, _) in &items {
        if !feeds.contains_key(f) {
            let feed = app_updates::feed(&st.pool, st.tenant_id, *f)
                .await?
                .ok_or(ApiError::NotFound)?;
            feeds.insert(*f, feed);
        }
    }
    let extra = b.track.clone().unwrap_or_else(|| json!({}));
    if !extra.is_object() {
        return Err(ApiError::BadRequest("track is an object".into()));
    }
    let blocks = db::blocklist(&st.pool, st.tenant_id).await?;
    let mut tracked: Vec<(Uuid, String)> = app_updates::sources(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|s| (s.feed_id, s.package_id.to_ascii_lowercase()))
        .collect();
    let mut out = Vec::new();
    let mut added = 0;
    for (feed_id, id, name) in items {
        let feed = &feeds[&feed_id];
        let key = (feed.id, id.to_ascii_lowercase());
        if tracked.contains(&key) {
            out.push(ImportResult::new(feed.id, &id, "exists"));
            continue;
        }
        if let Some(bl) = db::blocked_by(&blocks, feed.id, &id) {
            out.push(ImportResult {
                pattern: Some(bl.pattern.clone()),
                reason: Some(bl.reason.clone()),
                ..ImportResult::new(feed.id, &id, "blocked")
            });
            continue;
        }
        let mut body = extra.clone();
        body["feed_id"] = json!(feed.id);
        body["package_id"] = json!(id);
        if let Some(n) = name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
            if body.get("name").is_none() {
                body["name"] = json!(n);
            }
        }
        let nb = match serde_json::from_value(body) {
            Ok(nb) => nb,
            Err(e) => return Err(ApiError::BadRequest(format!("track: {e}"))),
        };
        match crate::app_updates::track_source(&st, nb).await {
            Ok(s) => {
                added += 1;
                tracked.push(key);
                out.push(ImportResult {
                    source_id: Some(s.id),
                    ..ImportResult::new(feed.id, &id, "added")
                });
            }
            Err(ApiError::BadRequest(m)) => out.push(ImportResult {
                error: Some(m),
                ..ImportResult::new(feed.id, &id, "invalid")
            }),
            Err(ApiError::Conflict(m)) => out.push(ImportResult {
                error: Some(m),
                ..ImportResult::new(feed.id, &id, "exists")
            }),
            Err(e) => return Err(e),
        }
    }
    if added > 0 {
        crate::app_approve::after_add(&st).await;
        // Wake staging so the new packages are checked now, not at its next tick.
        sqlx::query("SELECT pg_notify('mdm_feed_lookup', $1)")
            .bind(st.tenant_id.to_string())
            .execute(&st.pool)
            .await?;
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app_source.import",
        &match feeds.keys().next() {
            Some(f) if feeds.len() == 1 => format!("app_feed:{f}"),
            _ => "app_feed:*".to_string(),
        },
        json!({"added": added, "lines": out.len(), "feeds": feeds.keys().collect::<Vec<_>>()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(ImportAnswer {
        added,
        results: out,
    }))
}

// ---------- add a tracked app to a policy ----------

#[derive(Deserialize)]
pub struct AddToPolicy {
    policy_id: Uuid,
    /// `install` (`desktop.applications@1`, every device), `upgrade` (`desktop.app_upgrade@1`,
    /// only where an older version is installed), `store` (`desktop.store_app@1`) or `vm`
    /// (`windows.vm_guest_app@1`, only on virtual machines of the app's hypervisor).
    mode: String,
    #[serde(default)]
    setting_id: Option<String>,
    /// `install` and `upgrade` of a Windows or Linux package: copies on devices that MyDM didn't
    /// install stay as they are.
    #[serde(default)]
    leave_manual_copies: bool,
    /// What happens with an older version, a newer version and an uninstalled copy; what is left
    /// out is the mode's default (docs/design/app-version-choices.md).
    #[serde(flatten)]
    choices: AppChoices,
}

/// What `mode` may be, for an answer.
pub(crate) const MODES: &str = "mode is install, upgrade, store or vm";

/// Whether `mode` can leave copies alone that MyDM didn't install; `400` where it can't.
pub(crate) fn check_leave(mode: &str, leave: bool) -> ApiResult<()> {
    if leave && !matches!(mode, "install" | "upgrade") {
        return Err(ApiError::BadRequest(
            "leave_manual_copies goes with mode install or upgrade".into(),
        ));
    }
    Ok(())
}

/// The hypervisor a tracked app's guest tools are for, by the app's known name.
fn vm_environment(
    src: &app_updates::Source,
    value: &serde_json::Map<String, Value>,
) -> ApiResult<mdm_core::virtualization::Host> {
    let windows = platforms_for_format(value.get("format").and_then(Value::as_str))
        == vec![mdm_core::platform::Platform::Windows];
    if !windows {
        return Err(ApiError::BadRequest(
            "mode vm is for Windows packages; Linux gets its tools from the setting Virtual machine guest tools (Linux)".into(),
        ));
    }
    [&src.package_id, &src.name]
        .iter()
        .find_map(|n| mdm_core::virtualization::suggested_environment(n))
        .ok_or_else(|| {
            ApiError::BadRequest(
                "MyDM doesn't know which hypervisor this app is for: add the setting Virtual machine guest tools (Windows) to the policy and choose it there".into(),
            )
        })
}

/// The platforms a package format installs on, so a Windows installer isn't offered to Linux PCs
/// (or a .deb to Windows ones) when the setting type covers both. Unknown formats are left to the
/// schema's `x-platforms`, filled in at publish.
/// A package name from a line of `dnf list installed` / `yum list installed`, which write
/// `name.arch`: the architecture suffix dropped (`htop.x86_64` -> `htop`), other dots kept
/// (`python3.11`).
fn rpm_list_name(id: &str) -> &str {
    const ARCHES: &[&str] = &[
        "x86_64", "noarch", "aarch64", "i686", "i386", "ppc64le", "s390x", "armv7hl", "src",
    ];
    match id.rsplit_once('.') {
        Some((name, arch)) if !name.is_empty() && ARCHES.contains(&arch) => name,
        _ => id,
    }
}

/// Alpine and FreeBSD packages have their own setting types (older agents report them unsupported
/// rather than failing on an unknown package format), with no app store or upgrade-only variant.
/// Android's covers installing and offering, by its `installType`.
pub(crate) fn own_setting_type(feed_kind: &str) -> Option<&'static str> {
    match mdm_feeds::FeedKind::parse(feed_kind) {
        mdm_feeds::FeedKind::Alpine => Some("linux.apk_package@1"),
        mdm_feeds::FeedKind::Freebsd => Some("freebsd.pkg_package@1"),
        mdm_feeds::FeedKind::Fdroid => Some(ANDROID_TYPE),
        _ => None,
    }
}

/// How an Android app lands on phones in each mode; the other modes are for PCs.
pub(crate) fn android_install_type(mode: &str) -> ApiResult<&'static str> {
    match mode {
        "install" => Ok("FORCE_INSTALLED"),
        // `upgrade`: shown only where the app is installed ([`only_where_installed`]).
        "store" | "upgrade" => Ok("AVAILABLE"),
        _ => Err(ApiError::BadRequest(
            "an Android app goes into a policy to be installed, offered in the App Store or \
             looked after where it is installed (mode install, store or upgrade)"
                .into(),
        )),
    }
}

/// Mode `upgrade` of an Android app: devices that don't have it aren't offered it.
pub(crate) fn only_where_installed(mode: &str, value: &mut Value) {
    if mode != "upgrade" {
        return;
    }
    if let Some(o) = value.as_object_mut() {
        let mdm = o.entry("mdm").or_insert_with(|| json!({}));
        if let Some(m) = mdm.as_object_mut() {
            m.insert(mdm_core::app_choices::WHEN_MISSING.into(), json!("nothing"));
        }
    }
}

/// Refuse what no version of a feed's apps can take, before an app waits for its first one: it would
/// wait for good.
pub(crate) fn check_waiting(
    feed_kind: &str,
    mode: &str,
    leave: bool,
    choices: &AppChoices,
) -> ApiResult<()> {
    check_mode(feed_kind, mode)?;
    choices
        .check_for(own_setting_type(feed_kind) == Some(ANDROID_TYPE))
        .map_err(ApiError::BadRequest)?;
    check_leave(mode, leave)?;
    if leave && own_setting_type(feed_kind).is_some() {
        return Err(ApiError::BadRequest(NO_LEAVE.into()));
    }
    Ok(())
}

const NO_LEAVE: &str = "leave_manual_copies is for MSI, EXE, .deb and .rpm packages";

fn check_mode(feed_kind: &str, mode: &str) -> ApiResult<()> {
    if !matches!(mode, "install" | "upgrade" | "store" | "vm") {
        return Err(ApiError::BadRequest(MODES.into()));
    }
    match own_setting_type(feed_kind) {
        Some(ANDROID_TYPE) => android_install_type(mode).map(|_| ()),
        Some(_) if mode != "install" => Err(ApiError::BadRequest(INSTALL_ONLY.into())),
        _ => Ok(()),
    }
}

const INSTALL_ONLY: &str =
    "Alpine and FreeBSD packages, MSIX packages, zip files and single programs can only be \
                            added to install (mode install)";

/// The setting type of a version that `desktop.applications@1` can't carry: by its feed, or
/// because it comes without an installer or as an MSIX package.
pub(crate) fn version_setting_type(feed_kind: &str, value: &Value) -> Option<&'static str> {
    if crate::archive_apps::is_archive(value) {
        return Some(mdm_core::archive_app::SETTING_TYPE);
    }
    if crate::msix_apps::is_msix(value) {
        return Some(mdm_core::msix_app::SETTING_TYPE);
    }
    own_setting_type(feed_kind)
}

/// The platforms a version's value installs on.
pub(crate) fn platforms_of(value: &Value) -> Vec<mdm_core::platform::Platform> {
    if crate::archive_apps::is_archive(value) || crate::msix_apps::is_msix(value) {
        return vec![mdm_core::platform::Platform::Windows];
    }
    // Only Android values name their package this way (`android.applications@1`).
    if value.get("packageName").is_some() {
        return vec![mdm_core::platform::Platform::Android];
    }
    platforms_for_format(value.get("format").and_then(Value::as_str))
}

pub(crate) fn platforms_for_format(format: Option<&str>) -> Vec<mdm_core::platform::Platform> {
    use mdm_core::platform::Platform;
    match format.map(str::to_ascii_lowercase).as_deref() {
        Some("msi" | "exe" | "msix" | "msp") => vec![Platform::Windows],
        Some("deb" | "rpm") => vec![Platform::Linux],
        _ => vec![],
    }
}

/// `POST /api/v1/app-updates/sources/{id}/add-to-policy`: publish the policy's next version
/// with the tracked app's newest approved package in it. Rollouts then keep it current (PLAN.md,
/// "Installed apps linked to feed packages", upgrade). For `upgrade`, the names the inventory
/// reports for linked installed apps say how to find an existing install.
pub async fn add_to_policy(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<AddToPolicy>,
) -> ApiResult<(StatusCode, Json<AppAdded>)> {
    let out = add_app_setting(
        &st,
        id,
        b.policy_id,
        &b.mode,
        b.setting_id.clone(),
        None,
        None,
        b.leave_manual_copies,
        &b.choices,
        &crate::rbac::actor(),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// An app's setting, ready to go into a policy.
pub(crate) struct AppSetting {
    pub setting: mdm_core::policy::Setting,
    pub package_version: String,
    /// Dependencies no tracked app provides.
    pub missing: Vec<String>,
}

/// Why an app can't go into a policy as it is.
pub(crate) enum Refused {
    /// The policy has the app.
    Has,
    /// The policy removes the app, with this setting.
    Removes(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Has => {
                write!(
                    f,
                    "this policy already has this app: change its setting there"
                )
            }
            Refused::Removes(id) => write!(
                f,
                "this policy removes this app (setting {id}): take that out first"
            ),
        }
    }
}

/// Whether a setting of a policy is about this catalog app: it installs, offers, upgrades or (a
/// blocked Android package) keeps it away.
pub(crate) fn is_for(s: &mdm_core::policy::Setting, app_id: &str, package: Option<&str>) -> bool {
    ((crate::app_updates::ROLLOUT_TYPES.contains(&s.setting_type.as_str())
        || s.setting_type == crate::play::SETTING_TYPE)
        && s.value.pointer("/mdm/app_id").and_then(Value::as_str) == Some(app_id))
        || (package.is_some()
            && s.setting_type == ANDROID_TYPE
            && s.value.get("packageName").and_then(Value::as_str) == package)
}

/// Whether `settings` can take the app's setting.
pub(crate) fn refused(
    settings: &[mdm_core::policy::Setting],
    app_id: Uuid,
    new: &mdm_core::policy::Setting,
) -> Option<Refused> {
    // One setting per Android package, whether its APK comes from here or from Google Play.
    let android = |s: &mdm_core::policy::Setting| {
        [ANDROID_TYPE, crate::play::SETTING_TYPE].contains(&s.setting_type.as_str())
    };
    let package = android(new)
        .then(|| new.value.get("packageName").and_then(Value::as_str))
        .flatten();
    let app_id = app_id.to_string();
    if settings.iter().any(|s| {
        is_for(s, &app_id, None)
            || (package.is_some()
                && android(s)
                && s.value.get("packageName").and_then(Value::as_str) == package)
    }) {
        return Some(Refused::Has);
    }
    // Installed and removed in turns otherwise (docs/design/remove-installed-apps.md).
    crate::app_removal::removed_by(settings, &new.platforms, &new.value)
        .map(|id| Refused::Removes(id.to_string()))
}

/// Give the setting an ID no other of its type has: the same package name in two feeds (htop in
/// Debian and in Fedora) makes the same one.
pub(crate) fn free_id(settings: &[mdm_core::policy::Setting], new: &mut mdm_core::policy::Setting) {
    let base: String = new.id.chars().take(96).collect();
    let mut n = 2;
    while settings
        .iter()
        .any(|s| s.type_name() == new.type_name() && s.id == new.id)
    {
        new.id = format!("{base}-{n}");
        n += 1;
    }
}

/// The setting that puts a tracked app's newest approved package into a policy.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn app_setting(
    st: &AppState,
    index: &crate::app_dependencies::Index,
    src: &app_updates::Source,
    mode: &str,
    setting_id: Option<String>,
    category: Option<&str>,
    runtime: Option<&mdm_core::runtimes::Runtime>,
    leave_manual_copies: bool,
    choices: &AppChoices,
) -> ApiResult<AppSetting> {
    check_leave(mode, leave_manual_copies)?;
    if matches!(
        mdm_feeds::FeedKind::parse(&src.feed_kind),
        mdm_feeds::FeedKind::Helm | mdm_feeds::FeedKind::Oci
    ) {
        return Err(ApiError::BadRequest(
            "a chart goes into a policy with Manage, on the device that has the Helm app; images can't be installed yet".into(),
        ));
    }
    let mut approved: Vec<app_updates::Upstream> =
        app_updates::upstream_versions(&st.pool, st.tenant_id, src.id)
            .await?
            .into_iter()
            .filter(|u| u.status == "approved" && u.setting.is_some())
            .collect();
    approved.sort_by(|a, b| mdm_feeds::version::compare(&b.version, &a.version));
    let newest = approved.into_iter().next().ok_or_else(|| {
        ApiError::Conflict("no version of this app is approved yet: approve one first".into())
    })?;
    let mut value = newest.setting.clone().unwrap_or_default();
    // Versions converted before staging did this itself.
    mdm_core::msi::for_all_users(&mut value);
    let own = version_setting_type(&src.feed_kind, &value);
    let android = own == Some(ANDROID_TYPE);
    choices.check_for(android).map_err(ApiError::BadRequest)?;
    let install_type = android.then(|| android_install_type(mode)).transpose()?;
    let setting_type = match mode {
        _ if android => ANDROID_TYPE,
        "upgrade" | "store" | "vm" | "runtime" if own.is_some() => {
            return Err(ApiError::BadRequest(INSTALL_ONLY.into()))
        }
        "install" => own.unwrap_or("desktop.applications@1"),
        "upgrade" => "desktop.app_upgrade@1",
        "store" => "desktop.store_app@1",
        "runtime" if runtime.is_some() => mdm_core::runtimes::SETTING_TYPE,
        "vm" => "windows.vm_guest_app@1",
        _ => return Err(ApiError::BadRequest(MODES.into())),
    };
    let o = value
        .as_object_mut()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("setting is not an object")))?;
    if leave_manual_copies {
        // docs/design/leave-manual-copies.md
        if own.is_some() {
            return Err(ApiError::BadRequest(NO_LEAVE.into()));
        }
        o.insert("leave_manual_copies".into(), json!(true));
    // An app for everyone replaces people's own copies (docs/design/install-scope-mismatch.md).
    } else if matches!(mode, "install" | "upgrade")
        && matches!(o.get("format").and_then(Value::as_str), Some("msi" | "exe"))
    {
        o.insert("remove_user_copies".into(), json!(true));
    }
    match mode {
        // The app's category is filled in at publish, else the template's.
        _ if android => {
            o.insert("installType".into(), json!(install_type));
            let mdm = o.get_mut("mdm").and_then(Value::as_object_mut);
            if let (Some(m), Some(c)) = (mdm, category.filter(|c| !c.is_empty())) {
                m.entry("category").or_insert(json!(c));
            }
        }
        "install" => {
            o.insert("action".into(), json!("install"));
        }
        "runtime" => {
            o.remove("action");
            if let Ok(Value::Object(r)) = serde_json::to_value(runtime) {
                o.extend(r);
            }
        }
        "vm" => {
            o.remove("action");
            o.remove("package_name");
            o.insert("environments".into(), json!([vm_environment(src, o)?]));
        }
        "store" => {
            o.remove("action");
            if let Some(c) = category.filter(|c| !c.is_empty()) {
                let empty = o
                    .get("category")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty);
                if empty {
                    o.insert("category".into(), json!(c));
                }
            }
        }
        _ => {
            o.remove("action");
            o.remove("uninstall_on_removal");
            let links = db::links_for_source(&st.pool, st.tenant_id, src.id).await?;
            let mut names: Vec<String> = links
                .iter()
                .filter(|l| l.platform == "windows")
                .map(|l| mdm_feeds::matching::query_for(&l.name))
                .collect();
            if let Some(d) = o.get("display_name").and_then(Value::as_str) {
                names.push(d.to_string());
            }
            if names.is_empty() {
                names.push(src.name.clone());
            }
            names.sort();
            names.dedup();
            names.truncate(8);
            let mut detect = json!({"display_names": names, "match": "prefix"});
            if let Some(p) = o.get("package_name") {
                detect["package_name"] = p.clone();
            }
            o.insert("detect".into(), detect);
        }
    }
    if android {
        only_where_installed(mode, &mut value);
    }
    choices.put(mode, setting_type, &mut value);
    let setting_id = setting_id.unwrap_or_else(|| {
        let slug: String = src
            .package_id
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        format!("app-{slug}")
    });
    check_len("setting_id", Some(&setting_id), 100)?;
    // What the app needs goes along (docs/design/app-dependencies.md).
    let parts = index.components(src, &newest, &[], &|_, _| true);
    let missing = parts
        .as_ref()
        .map(|c| c.missing.clone())
        .unwrap_or_default();
    crate::app_dependencies::put(&mut value, parts);
    Ok(AppSetting {
        setting: mdm_core::policy::Setting {
            setting_type: setting_type.into(),
            id: setting_id,
            platforms: platforms_of(&value),
            scope: Default::default(),
            value,
        },
        package_version: newest.version.clone(),
        missing,
    })
}

/// The work of [`add_to_policy`], also used by application templates, which offer a template's
/// apps from the engine (`actor` `system`) and file them in the store under the template's
/// category (`category`, used in `store` mode when the package doesn't name one). A shared runtime
/// of a runtime template comes with mode `runtime` and what it is (`runtime`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn add_app_setting(
    st: &AppState,
    id: Uuid,
    policy_id: Uuid,
    mode: &str,
    setting_id: Option<String>,
    category: Option<&str>,
    runtime: Option<&mdm_core::runtimes::Runtime>,
    leave_manual_copies: bool,
    choices: &AppChoices,
    actor: &str,
) -> ApiResult<AppAdded> {
    let src = app_updates::source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let index = crate::app_dependencies::Index::load(st).await?;
    let named = setting_id.is_some();
    let AppSetting {
        mut setting,
        package_version,
        missing,
    } = app_setting(
        st,
        &index,
        &src,
        mode,
        setting_id,
        category,
        runtime,
        leave_manual_copies,
        choices,
    )
    .await?;
    let mut tx = st.pool.begin().await?;
    mdm_db::policies::get(&st.pool, st.tenant_id, policy_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let latest = mdm_db::policies::versions(&st.pool, st.tenant_id, policy_id)
        .await?
        .into_iter()
        .next();
    let mut settings = match latest {
        Some(v) => crate::app_updates::payload_of(&v.envelope)?.settings,
        None => vec![],
    };
    if let Some(why) = refused(&settings, src.app_id, &setting) {
        return Err(ApiError::Conflict(why.to_string()));
    }
    if !named {
        free_id(&settings, &mut setting);
    }
    let (setting_type, setting_id) = (setting.setting_type.clone(), setting.id.clone());
    settings.push(setting);
    let published =
        crate::policy::sign_policy_version(st, &mut tx, policy_id, settings, actor).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        actor,
        "app_source.add_to_policy",
        &format!("app_source:{id}"),
        json!({"policy_id": policy_id, "version": published.version, "type": setting_type,
               "setting_id": setting_id, "package_version": package_version,
               "missing_dependencies": missing}),
    )
    .await?;
    tx.commit().await?;
    Ok(AppAdded {
        policy_id,
        version: published.version,
        setting_type,
        setting_id,
        package_version,
        missing_dependencies: missing,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_mode_fits_the_feeds_packages() {
        for (feed, mode, ok) in [
            ("fdroid", "install", true),
            ("fdroid", "store", true),
            ("fdroid", "upgrade", true),
            ("fdroid", "vm", false),
            ("alpine", "install", true),
            ("alpine", "store", false),
            ("winget_github", "upgrade", true),
            ("winget_github", "runtime", false),
        ] {
            assert_eq!(super::check_mode(feed, mode).is_ok(), ok, "{feed} {mode}");
        }
        // An app that waits must be able to go in later as asked.
        for (feed, mode, ok) in [
            ("winget_github", "install", true),
            ("winget_github", "store", false),
            ("fdroid", "install", false),
            ("alpine", "install", false),
        ] {
            assert_eq!(
                super::check_waiting(feed, mode, true, &Default::default()).is_ok(),
                ok,
                "{feed} {mode}"
            );
        }
        assert_eq!(
            super::platforms_of(&serde_json::json!({"packageName": "org.x"})),
            vec![mdm_core::platform::Platform::Android]
        );
    }

    #[test]
    fn dnf_list_lines_give_package_names() {
        assert_eq!(super::rpm_list_name("htop.x86_64"), "htop");
        assert_eq!(super::rpm_list_name("tzdata.noarch"), "tzdata");
        assert_eq!(super::rpm_list_name("python3.11"), "python3.11");
        assert_eq!(super::rpm_list_name("htop"), "htop");
    }

    #[test]
    fn the_same_package_in_two_feeds_gets_two_ids() {
        let s = |id: &str, t: &str| mdm_core::policy::Setting {
            setting_type: t.into(),
            id: id.into(),
            platforms: vec![],
            scope: Default::default(),
            value: serde_json::json!({}),
        };
        let has = [
            s("app-htop", "desktop.applications@1"),
            s("app-htop-2", "desktop.applications@1"),
        ];
        let mut new = s("app-htop", "desktop.applications@1");
        super::free_id(&has, &mut new);
        assert_eq!(new.id, "app-htop-3");
        let mut other = s("app-htop", "desktop.store_app@1");
        super::free_id(&has, &mut other);
        assert_eq!(other.id, "app-htop");
    }

    use super::platforms_for_format;
    use mdm_core::platform::Platform;

    #[test]
    fn package_formats_pick_their_platform() {
        assert_eq!(platforms_for_format(Some("exe")), vec![Platform::Windows]);
        assert_eq!(platforms_for_format(Some("MSI")), vec![Platform::Windows]);
        assert_eq!(platforms_for_format(Some("deb")), vec![Platform::Linux]);
        assert_eq!(platforms_for_format(Some("rpm")), vec![Platform::Linux]);
        assert!(platforms_for_format(Some("zip")).is_empty());
        assert!(platforms_for_format(None).is_empty());
    }
}
