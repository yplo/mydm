// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Storage budget on the server (docs/design/storage-limits-and-logging-controls.md, "Storage
//! budget" and "What goes first"), over the shared planner `mdm_core::storage`.
//!
//! Every hour, and on request (`POST /api/v1/storage/check`), `mdm-api` measures the content
//! volume (`MDM_CONTENT_DIR`): its free space and the size of the files the store holds. The
//! budget is what the MDM holds plus `storage.free_percent` of the free space above
//! `storage.min_free_gb` (or `storage.fixed_gb`). From `storage.start_percent` of the budget, or
//! below the minimum free space, the plan names the files to delete, oldest first, down to
//! `storage.stop_percent`:
//!
//! - **Cache** (the only category the server prunes today): files nothing uses any more (the
//!   nightly cleanup's own test, `cleanup::in_use`) that are older than a day, so an upload whose
//!   policy is still being written is never taken.
//! - **Protected:** every file something uses: policies current, assigned or recent, approvals,
//!   catalogs, app versions in play, agent releases. When they alone pass the budget the check
//!   reports `still_over` and the Storage panel warns; nothing in use is ever deleted.
//!
//! `storage.mode` decides what happens at the start mark: `report` (default) only warns;
//! `prune` deletes the planned files, each audited as `content.deleted` with `storage_check`.
//! The database is shown (total and largest tables) but not budgeted: PostgreSQL normally has its
//! own volume, and its history tables have their own retention settings.
//!
//! **Projection:** the hourly check and Check now also keep one row a day of what the store holds
//! and what is free (`mdm_db::storage_trend`, table `storage_daily`), from which
//! `mdm_core::storage::project` says when pruning will start if usage goes on like that.
//!
//! The last check is kept in memory per process (`GET /api/v1/storage` runs one when there is
//! none); deletions are in the audit log.
//!
//! **Devices** (`GET /api/v1/storage/devices`, "Agent storage job"): what each agent reported of
//! its own last storage check in the `storage` field of its `mdm` inventory section, fullest
//! first. Agents without the storage job leave the field out and are counted as not reporting,
//! never as full or empty (rule 5).

use crate::AppState;
use axum::{
    extract::{Query, State},
    Json,
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use mdm_core::storage::{
    growth_per_day, plan, project, BudgetConfig, Category, Item, Limit, Projection, Usage, GIB,
};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Mutex;
use uuid::Uuid;

/// Unused files younger than this are never pruned (an upload not yet in a policy).
const MIN_AGE_HOURS: i64 = 24;
/// Largest tables listed.
const TABLES: i64 = 12;

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub at: DateTime<Utc>,
    pub actor: String,
    /// `report` or `prune`.
    pub mode: String,
    pub volume: Option<Volume>,
    pub budget: Option<BudgetOut>,
    /// Bytes and files the content store holds, and how much of it is unused.
    pub content_bytes: i64,
    pub content_files: i64,
    pub unused_bytes: i64,
    pub unused_files: usize,
    /// Over the start mark (or below the minimum free space): pruning is due.
    pub over: bool,
    /// Even deleting every unused file would not reach the stop mark.
    pub still_over: bool,
    /// Free space is below `storage.min_free_gb`.
    pub low_space: bool,
    /// What the plan named, and what was deleted (prune mode only).
    pub planned_files: usize,
    pub planned_bytes: u64,
    pub deleted_files: usize,
    pub deleted_bytes: i64,
    pub database: Option<Database>,
    /// The content store by category, largest first (`mdm_db::cleanup::content_by_category`);
    /// together they add up to `content_files` and `content_bytes`.
    pub categories: Vec<mdm_db::cleanup::CategoryUse>,
    /// When pruning is expected to start; absent when the volume can't be measured.
    pub projection: Option<ProjectionOut>,
}

/// When usage reaches the start mark (or the minimum free space) if it goes on as measured.
#[derive(Debug, Clone, Serialize)]
pub struct ProjectionOut {
    /// `measuring` (too few days measured), `reached`, `expected` or `not_soon` (not within a
    /// year).
    pub state: String,
    /// The day it is expected (`expected` only).
    pub on: Option<NaiveDate>,
    /// What is reached first (`expected` only): `budget` or `free_space`.
    pub limit: Option<Limit>,
    /// What the store grew by a day over the days measured (negative when it shrank); absent
    /// while measuring.
    pub growth_bytes_per_day: Option<i64>,
    /// Days measured, of the last 30.
    pub days_measured: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Volume {
    pub total_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BudgetOut {
    pub limit_bytes: u64,
    pub start_bytes: u64,
    pub stop_bytes: u64,
    pub min_free_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Database {
    pub bytes: i64,
    pub tables: Vec<Value>,
}

static LAST: Mutex<Option<Check>> = Mutex::new(None);

/// The budget configuration from the settings.
pub fn config(s: &mdm_db::settings::Values) -> BudgetConfig {
    let pct = |k: &str| s.int(k).clamp(0, 100) as u8;
    BudgetConfig {
        free_percent: pct("storage.free_percent"),
        fixed_bytes: (s.int("storage.fixed_gb").max(0) as u64).saturating_mul(GIB),
        min_free_bytes: (s.int("storage.min_free_gb").max(0) as u64).saturating_mul(GIB),
        start_percent: pct("storage.start_percent"),
        stop_percent: pct("storage.stop_percent"),
    }
}

/// Measure, plan and, when `may_delete` and `storage.mode` is `prune`, delete. `actor` is
/// `system` for the hourly check.
pub async fn check(
    st: &AppState,
    actor: &str,
    now: DateTime<Utc>,
    may_delete: bool,
) -> ApiResult<Check> {
    let s = st.settings.get(&st.pool, st.tenant_id).await?;
    let mode = s.str("storage.mode").to_string();
    let cfg = config(&s);
    let (content_files, content_bytes) =
        mdm_db::cleanup::content_totals(&st.pool, st.tenant_id).await?;
    let categories = mdm_db::cleanup::content_by_category(&st.pool, st.tenant_id).await?;
    let database = match mdm_db::cleanup::database_sizes(&st.pool, TABLES).await {
        Ok((bytes, tables)) => Some(Database {
            bytes,
            tables: tables
                .into_iter()
                .map(|(name, bytes)| json!({"name": name, "bytes": bytes}))
                .collect(),
        }),
        Err(e) => {
            tracing::debug!(error = %e, "database sizes not readable");
            None
        }
    };
    // Unused files: the nightly cleanup's own test of what is in use.
    let grace = now - Duration::days(s.int("cleanup.content_grace_days").max(1));
    let used = crate::cleanup::in_use(st, grace).await?;
    let unused: Vec<mdm_db::cleanup::Blob> = mdm_db::cleanup::blobs_older_than(
        &st.pool,
        st.tenant_id,
        now - Duration::hours(MIN_AGE_HOURS),
    )
    .await?
    .into_iter()
    .filter(|b| !used.contains(&b.sha256))
    .collect();
    let mut out = Check {
        at: now,
        actor: actor.to_string(),
        mode: mode.clone(),
        volume: None,
        budget: None,
        content_bytes,
        content_files,
        unused_bytes: unused.iter().map(|b| b.size).sum(),
        unused_files: unused.len(),
        over: false,
        still_over: false,
        low_space: false,
        planned_files: 0,
        planned_bytes: 0,
        deleted_files: 0,
        deleted_bytes: 0,
        database,
        categories,
        projection: None,
    };
    let Some(store) = st.content.as_ref() else {
        remember(&out);
        return Ok(out);
    };
    let Some((total, free)) = store.volume() else {
        remember(&out);
        return Ok(out);
    };
    let usage = Usage {
        own_bytes: content_bytes.max(0) as u64,
        free_bytes: free,
    };
    let b = cfg.budget(usage);
    out.volume = Some(Volume {
        total_bytes: total,
        free_bytes: free,
    });
    out.budget = Some(BudgetOut {
        limit_bytes: b.limit_bytes,
        start_bytes: b.start_bytes,
        stop_bytes: b.stop_bytes,
        min_free_bytes: cfg.min_free_bytes,
    });
    let items: Vec<Item> = unused
        .iter()
        .map(|u| Item {
            category: Category::Cache,
            id: u.sha256.clone(),
            bytes: u.size.max(0) as u64,
            at: u.created_at.timestamp(),
            protected: false,
            archived: false,
        })
        .collect();
    // A run in progress continues down to the stop mark (the previous check was over).
    let pruning = last().is_some_and(|c| c.over && c.mode == "prune");
    let p = plan(&cfg, usage, &items, pruning, false);
    out.low_space = p.pause_collection;
    out.over = !p.delete.is_empty() || p.still_over;
    out.still_over = p.still_over;
    out.planned_files = p.delete.len();
    out.planned_bytes = p.freed_bytes;
    if may_delete && mode == "prune" && !p.delete.is_empty() {
        for sha in &p.delete {
            let Some(blob) = unused.iter().find(|u| &u.sha256 == sha) else {
                continue;
            };
            if crate::cleanup::delete_blob(
                st,
                store,
                blob,
                actor,
                json!({"storage_check": now, "reason": "storage budget"}),
            )
            .await?
            {
                out.deleted_files += 1;
                out.deleted_bytes += blob.size;
            }
        }
    }
    // Measured again after a deletion: what it freed counts from now on.
    let left = Usage {
        own_bytes: usage
            .own_bytes
            .saturating_sub(out.deleted_bytes.max(0) as u64),
        free_bytes: match out.deleted_files {
            0 => free,
            _ => store.volume().map_or(free, |(_, free)| free),
        },
    };
    let today = now.date_naive();
    if may_delete {
        mdm_db::storage_trend::record(&st.pool, st.tenant_id, today, left).await?;
    }
    let days = mdm_db::storage_trend::days(&st.pool, st.tenant_id, today).await?;
    out.projection = Some(projection(&cfg, left, &days, today));
    if out.over {
        tracing::warn!(
            mode = %out.mode,
            planned_files = out.planned_files,
            deleted_files = out.deleted_files,
            still_over = out.still_over,
            low_space = out.low_space,
            "storage budget reached"
        );
    }
    remember(&out);
    Ok(out)
}

fn projection(
    cfg: &BudgetConfig,
    now: Usage,
    days: &[mdm_core::storage::DayUse],
    today: NaiveDate,
) -> ProjectionOut {
    let (state, on, limit) = match project(cfg, now, days) {
        Projection::Measuring => ("measuring", None, None),
        Projection::Reached => ("reached", None, None),
        Projection::Expected { days, limit } => (
            "expected",
            Some(today + Duration::days(days.into())),
            Some(limit),
        ),
        Projection::NotSoon => ("not_soon", None, None),
    };
    ProjectionOut {
        state: state.into(),
        on,
        limit,
        growth_bytes_per_day: growth_per_day(days).map(|g| g.round() as i64),
        days_measured: days.len(),
    }
}

fn remember(c: &Check) {
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(c.clone());
}

fn last() -> Option<Check> {
    LAST.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// `GET /api/v1/storage`: the last check (one is made now, reporting only, when there is none
/// or it is over an hour old). Reading never deletes anything.
pub async fn get(State(st): State<AppState>) -> ApiResult<Json<Check>> {
    let now = Utc::now();
    match last() {
        Some(c) if now - c.at < Duration::hours(1) => Ok(Json(c)),
        _ => Ok(Json(check(&st, "system", now, false).await?)),
    }
}

/// `POST /api/v1/storage/check`: check now as the caller (deletes in prune mode).
pub async fn check_now(State(st): State<AppState>) -> ApiResult<Json<Check>> {
    let actor = crate::rbac::actor();
    Ok(Json(check(&st, &actor, Utc::now(), true).await?))
}

/// Background loop in `mdm-api`: hourly, as `system`.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        // First check a few minutes after start, once migrations and staging have settled.
        tokio::time::sleep(std::time::Duration::from_secs(300)).await;
        let mut every = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            every.tick().await;
            if let Err(e) = check(&st, "system", Utc::now(), true).await {
                match e {
                    ApiError::Unavailable(_) => {}
                    e => tracing::warn!(error = ?e, "storage check failed"),
                }
            }
        }
    });
}

/// One agent's last storage check, as it reported it (`mdm` inventory section, `storage`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct Reported {
    checked_at: Option<DateTime<Utc>>,
    own_bytes: u64,
    cache_bytes: u64,
    log_bytes: u64,
    free_bytes: Option<u64>,
    limit_bytes: Option<u64>,
    freed_bytes: u64,
    still_over: bool,
    low_space: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceStorage {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    pub checked_at: Option<DateTime<Utc>>,
    /// What the agent holds: its state, downloaded installers and logs.
    pub own_bytes: u64,
    pub cache_bytes: u64,
    pub log_bytes: u64,
    /// Free space on the volume of the agent's state folder, and the agent's budget.
    pub free_bytes: Option<u64>,
    pub limit_bytes: Option<u64>,
    /// Freed by the agent's last check.
    pub freed_bytes: u64,
    pub still_over: bool,
    pub low_space: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DevicesStorage {
    /// Devices in scope (not retired), those whose agent reports its storage, and the rest.
    pub devices: usize,
    pub reporting: usize,
    pub not_reporting: usize,
    pub low_space: usize,
    pub still_over: usize,
    /// What all reporting agents hold together.
    pub own_bytes: u64,
    pub cache_bytes: u64,
    pub log_bytes: u64,
    /// Devices with low space or over budget first, then by what the agent holds: at most `limit`
    /// of the `reporting` ones, after skipping `offset`.
    pub items: Vec<DeviceStorage>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DevicesQuery {
    pub limit: Option<i64>,
    /// Rows to skip, for numbered pages (`reporting` is the number of rows there are).
    pub offset: Option<i64>,
    pub group_id: Option<Uuid>,
}

/// Sum up and order the reports; `rows` is every device in scope, with its report if any.
fn summarise_devices(
    rows: Vec<(DeviceStorageKey, Option<Value>)>,
    limit: usize,
    offset: usize,
) -> DevicesStorage {
    let devices = rows.len();
    let mut items: Vec<DeviceStorage> = rows
        .into_iter()
        .filter_map(|(k, v)| {
            let r: Reported = serde_json::from_value(v.filter(Value::is_object)?).ok()?;
            Some(DeviceStorage {
                device_id: k.0,
                hostname: k.1,
                platform: k.2,
                checked_at: r.checked_at,
                own_bytes: r.own_bytes,
                cache_bytes: r.cache_bytes,
                log_bytes: r.log_bytes,
                free_bytes: r.free_bytes,
                limit_bytes: r.limit_bytes,
                freed_bytes: r.freed_bytes,
                still_over: r.still_over,
                low_space: r.low_space,
            })
        })
        .collect();
    let mut out = DevicesStorage {
        devices,
        reporting: items.len(),
        not_reporting: devices - items.len(),
        low_space: items.iter().filter(|d| d.low_space).count(),
        still_over: items.iter().filter(|d| d.still_over).count(),
        own_bytes: items.iter().map(|d| d.own_bytes).sum(),
        cache_bytes: items.iter().map(|d| d.cache_bytes).sum(),
        log_bytes: items.iter().map(|d| d.log_bytes).sum(),
        items: vec![],
    };
    items.sort_by(|a, b| {
        (b.low_space || b.still_over)
            .cmp(&(a.low_space || a.still_over))
            .then(b.own_bytes.cmp(&a.own_bytes))
            .then(a.hostname.cmp(&b.hostname))
            // Ties always in the same order, so a device is on one page only.
            .then(a.device_id.cmp(&b.device_id))
    });
    out.items = items.into_iter().skip(offset).take(limit).collect();
    out
}

type DeviceStorageKey = (Uuid, Option<String>, String);

/// `GET /api/v1/storage/devices?limit=&offset=&group_id=`: per-device storage as the agents report it
/// (device-group scope applies).
pub async fn devices(
    State(st): State<AppState>,
    Query(q): Query<DevicesQuery>,
) -> ApiResult<Json<DevicesStorage>> {
    let groups = match (q.group_id, crate::rbac::scope()) {
        (Some(g), Some(s)) if !s.contains(&g) => return Err(ApiError::NotFound),
        (Some(g), _) => Some(vec![g]),
        (None, Some(s)) => Some(s),
        (None, None) => None,
    };
    let rows: Vec<(Uuid, Option<String>, String, Option<Value>)> = sqlx::query_as(
        "SELECT d.id, d.hostname, d.platform, i.data->'storage'
           FROM devices d
           LEFT JOIN device_inventory i ON i.device_id = d.id AND i.section = 'mdm'
          WHERE d.tenant_id = $1 AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))",
    )
    .bind(st.tenant_id)
    .bind(groups.as_deref())
    .fetch_all(&st.pool)
    .await?;
    let rows = rows
        .into_iter()
        .map(|(id, h, p, v)| ((id, h, p), v))
        .collect();
    Ok(Json(summarise_devices(
        rows,
        mdm_http::page_limit(q.limit) as usize,
        mdm_http::page_offset(q.offset) as usize,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: &str) -> DeviceStorageKey {
        (Uuid::new_v4(), Some(n.into()), "windows".into())
    }

    #[test]
    fn devices_without_the_storage_job_are_not_reporting() {
        let rows = vec![
            (key("old"), None),
            (key("null"), Some(Value::Null)),
            (
                key("small"),
                Some(json!({"own_bytes": 10, "cache_bytes": 4, "log_bytes": 6})),
            ),
            (
                key("big"),
                Some(json!({"own_bytes": 900, "cache_bytes": 800, "log_bytes": 100})),
            ),
            (
                key("full"),
                Some(json!({"own_bytes": 50, "low_space": true, "free_bytes": 1})),
            ),
        ];
        let next = summarise_devices(rows.clone(), 2, 2);
        let out = summarise_devices(rows, 2, 0);
        assert_eq!((out.devices, out.reporting, out.not_reporting), (5, 3, 2));
        assert_eq!((out.low_space, out.still_over), (1, 0));
        assert_eq!(out.own_bytes, 960);
        // Low space first, then by size, cut to the limit.
        let names: Vec<_> = out
            .items
            .iter()
            .map(|d| d.hostname.clone().unwrap())
            .collect();
        assert_eq!(names, ["full", "big"]);
        // The next page has the rest, with the same totals; a page past the end is empty.
        assert_eq!(next.items.len(), 1);
        assert_eq!(next.items[0].hostname.as_deref(), Some("small"));
        assert_eq!((next.reporting, next.own_bytes), (3, 960));
        assert!(summarise_devices(vec![], 2, 2).items.is_empty());
    }

    #[test]
    fn settings_map_to_the_budget() {
        let c = BudgetConfig::default();
        assert_eq!(c.free_percent, 80);
        assert_eq!(c.min_free_bytes, 2 * GIB);
    }
}
