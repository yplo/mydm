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
//! The last check is kept in memory per process (`GET /api/v1/storage` runs one when there is
//! none); deletions are in the audit log.

use crate::AppState;
use axum::{extract::State, Json};
use chrono::{DateTime, Duration, Utc};
use mdm_core::storage::{plan, BudgetConfig, Category, Item, Usage, GIB};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::Mutex;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_map_to_the_budget() {
        let c = BudgetConfig::default();
        assert_eq!(c.free_percent, 80);
        assert_eq!(c.min_free_bytes, 2 * GIB);
    }
}
