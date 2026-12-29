// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/os-updates/catalog-sync`: the Windows update catalog downloaded by staging and
//! imported here, on the schedule of the settings `os_catalog.*` or when an admin asks
//! (docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading the catalog").

use crate::{cleanup, os_updates, AppState};
use axum::{extract::State, http::StatusCode, Json};
use chrono::{DateTime, Duration, Utc};
use mdm_db::{audit, os_catalog as db};
use mdm_http::ApiResult;
use serde::Serialize;
use serde_json::json;

pub(crate) const ACTOR: &str = "system:os-catalog";
/// Who staging's files are stored as (`mdm_staging::ACTOR`).
const STAGING_ACTOR: &str = "system:staging";
/// Staging looks once a minute; silent for longer than this, none runs.
const STAGING_SILENT_MINUTES: i64 = 5;
/// How often policies that couldn't move to the newest catalog are looked at again.
const FOLLOW_EVERY: std::time::Duration = std::time::Duration::from_secs(600);
/// The same after a failure: looking again can mean reading a 700 MB file for its signature.
const FOLLOW_AFTER_FAILURE: std::time::Duration = std::time::Duration::from_secs(6 * 3600);

#[derive(Serialize)]
pub struct CatalogSync {
    /// `idle`, `queued`, `downloading`, `verifying`, `downloaded` or `importing`.
    status: String,
    /// Who started the running or last run: `schedule` or `admin`.
    started_by: Option<String>,
    requested_by: Option<String>,
    requested_at: Option<DateTime<Utc>>,
    /// Bytes while downloading, updates while importing.
    progress_done: Option<i64>,
    progress_total: Option<i64>,
    /// `imported`, `unchanged` or `failed`.
    last_result: Option<String>,
    last_error: Option<String>,
    last_finished_at: Option<DateTime<Utc>>,
    last_success_at: Option<DateTime<Utc>>,
    /// Updates in the catalog imported last.
    last_updates: Option<i32>,
    /// Who signed the file downloaded last, and when.
    signer: Option<String>,
    signed_at: Option<DateTime<Utc>>,
    /// `automatic` or `manual` (setting `os_catalog.mode`).
    mode: String,
    interval_days: i64,
    /// When the schedule runs next, unless it waits or is off.
    next_run: Option<DateTime<Utc>>,
    /// The schedule starts once a Windows device is enrolled or a catalog was imported.
    waiting_for_windows_device: bool,
    /// Whether a staging service has looked in the last minutes; without one nothing downloads.
    staging_running: bool,
    /// PCs use the organization's own WSUS server: MyDM doesn't download or import the catalog.
    own_wsus: bool,
}

fn looks_alive(s: &db::Sync, now: DateTime<Utc>) -> bool {
    s.staging_seen_at
        .is_some_and(|t| now - t < Duration::minutes(STAGING_SILENT_MINUTES))
        // Staging doesn't look again while it downloads.
        || matches!(s.status.as_str(), "downloading" | "verifying")
}

/// Whether a staging service has looked for something to download lately.
pub(crate) async fn staging_running(st: &AppState) -> ApiResult<bool> {
    Ok(looks_alive(
        &db::get(&st.pool, st.tenant_id).await?,
        Utc::now(),
    ))
}

async fn current(st: &AppState) -> ApiResult<CatalogSync> {
    let now = Utc::now();
    let s = db::get(&st.pool, st.tenant_id).await?;
    let facts = db::facts(&st.pool, st.tenant_id).await?;
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    let next = db::next_run(&s, &facts, &values, now);
    Ok(CatalogSync {
        staging_running: looks_alive(&s, now),
        status: s.status,
        started_by: s.started_by,
        requested_by: s.requested_by,
        requested_at: s.requested_at,
        progress_done: s.progress_done,
        progress_total: s.progress_total,
        last_result: s.last_result,
        last_error: s.last_error,
        last_finished_at: s.last_finished_at,
        last_success_at: s.last_success_at,
        last_updates: s.last_updates,
        signer: s.signer,
        signed_at: s.signed_at,
        mode: values.str("os_catalog.mode"),
        interval_days: values.int("os_catalog.interval_days"),
        next_run: match next {
            db::NextRun::At(t) => Some(t.max(now)),
            _ => None,
        },
        waiting_for_windows_device: next == db::NextRun::NoWindowsDevice,
        own_wsus: next == db::NextRun::OwnWsus,
    })
}

/// `GET /api/v1/os-updates/catalog-sync`: what the download of the Windows update catalog does
/// now, how it ended last and when it runs next.
pub async fn get(State(st): State<AppState>) -> ApiResult<Json<CatalogSync>> {
    Ok(Json(current(&st).await?))
}

/// `POST /api/v1/os-updates/catalog-sync`: download the Windows update catalog from Microsoft and
/// import it now (202). A run already going on is left alone.
pub async fn start(State(st): State<AppState>) -> ApiResult<(StatusCode, Json<CatalogSync>)> {
    crate::windows_update::refuse_with_own_wsus(&st, "the update catalog").await?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if db::queue(&mut tx, st.tenant_id, "admin", &actor).await? {
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "os_updates.catalog_download",
            "os_catalog",
            json!({}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(current(&st).await?)))
}

/// Imports what staging downloaded.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut followed = std::time::Instant::now();
        let mut wait = FOLLOW_EVERY;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            if let Err(e) = import_round(&st).await {
                tracing::warn!(error = %format!("{e:#}"), "Windows update catalog import");
            }
            // The setting was turned on, or a draft is gone.
            if followed.elapsed() >= wait {
                wait = if follow(&st).await {
                    FOLLOW_EVERY
                } else {
                    FOLLOW_AFTER_FAILURE
                };
                followed = std::time::Instant::now();
            }
        }
    });
}

/// Move policies to the newest catalog, if the settings say so. Returns whether that worked.
pub(crate) async fn follow(st: &AppState) -> bool {
    match crate::catalog_policies::follow(st).await {
        Ok(0) => true,
        Ok(n) => {
            tracing::info!(policies = n, "policies moved to the newest update catalog");
            true
        }
        Err(e) => {
            tracing::warn!(error = ?e, "policies not moved to the newest update catalog; trying again later");
            false
        }
    }
}

/// Import a downloaded catalog, if there is one. Returns whether there was.
pub async fn import_round(st: &AppState) -> anyhow::Result<bool> {
    // Looked at before the slot is taken, so an admin's import never finds it taken for nothing.
    let status = db::get(&st.pool, st.tenant_id).await?.status;
    if !matches!(status.as_str(), "downloaded" | "importing") {
        return Ok(false);
    }
    // An import by hand goes first; this one waits for it.
    let Some(slot) = os_updates::ImportSlot::take() else {
        return Ok(false);
    };
    let Some(s) = db::claim_import(&st.pool, st.tenant_id).await? else {
        return Ok(false);
    };
    let import = import(st, &s);
    tokio::pin!(import);
    let mut every = tokio::time::interval(std::time::Duration::from_secs(2));
    let result = loop {
        tokio::select! {
            r = &mut import => break r,
            // Shows how far it is, and that this server is still at it.
            _ = every.tick() => {
                let (done, total) = slot.progress();
                let total = (total > 0).then_some(total as i64);
                let _ = db::progress(&st.pool, st.tenant_id, done as i64, total).await;
            }
        }
    };
    match result {
        Ok(n) => {
            let mut conn = st.pool.acquire().await?;
            db::imported(&mut conn, st.tenant_id, n as i32).await?;
            tracing::info!(updates = n, "downloaded Windows update catalog imported");
            drop(conn);
            follow(st).await;
        }
        Err(e) => {
            let msg = format!("{e:#}");
            tracing::warn!(error = %msg, "downloaded Windows update catalog not imported");
            db::failed(&st.pool, st.tenant_id, &msg).await?;
        }
    }
    if let Err(e) = remove_old_files(st).await {
        tracing::warn!(error = ?e, "old Windows update catalogs not removed");
    }
    Ok(true)
}

async fn import(st: &AppState, s: &db::Sync) -> anyhow::Result<usize> {
    let sha = s.download_sha256.clone().unwrap_or_default();
    let path = st
        .content
        .as_ref()
        .and_then(|c| c.path(&sha))
        .filter(|p| p.exists())
        .ok_or_else(|| anyhow::anyhow!("the catalog file is not in the content store"))?;
    // Checked by staging already; staging talks to the internet, so its word isn't enough.
    let (file, roots) = (path.clone(), st.driver_roots.clone());
    tokio::task::spawn_blocking(move || {
        mdm_feeds::authenticode::verify_cab_file(&file, &roots, Utc::now())
    })
    .await?
    .map_err(|e| anyhow::anyhow!("the downloaded catalog was refused: {e}"))?;
    let actor = match (s.started_by.as_deref(), &s.requested_by) {
        (Some("admin"), Some(who)) => who.as_str(),
        _ => ACTOR,
    };
    let (updates, approvals) = os_updates::run_import(st, &path, &sha, actor)
        .await
        .map_err(|e| e.context("the catalog could not be imported"))?;
    tracing::debug!(updates, approvals, "catalog read");
    Ok(updates)
}

/// Delete catalogs staging downloaded beyond the kept ones (`os_catalog.keep_files`), unless a
/// policy still names them: a weekly 700 MB would fill the disk. Uploaded ones are left to the
/// nightly cleanup.
async fn remove_old_files(st: &AppState) -> ApiResult<()> {
    let Some(store) = st.content.as_ref() else {
        return Ok(());
    };
    let old = mdm_db::os_catalog::old_files(&st.pool, st.tenant_id, STAGING_ACTOR).await?;
    if old.is_empty() {
        return Ok(());
    }
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    let recent = Utc::now() - Duration::days(values.int("cleanup.content_grace_days"));
    let used = cleanup::in_use(st, recent).await?;
    for b in old.iter().filter(|b| !used.contains(&b.sha256)) {
        cleanup::delete_blob(
            st,
            store,
            b,
            ACTOR,
            json!({"reason": "older update catalog"}),
        )
        .await?;
    }
    Ok(())
}
