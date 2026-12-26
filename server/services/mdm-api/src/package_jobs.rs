// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The queue of packages whose icon is to be read, for the console ([`crate::package_icons`]
//! works it off): what waits, why, and until when at most.

use crate::package_icons::{rules, Rules};
use crate::server_load::{self, Load};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use mdm_db::package_icons::Known;
use mdm_db::{audit, package_jobs as db};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct JobsQuery {
    /// Only the packages of this catalog app.
    app: Option<Uuid>,
    offset: Option<i64>,
    limit: Option<i64>,
}

#[derive(Serialize)]
pub struct WaitingPackage {
    #[serde(flatten)]
    job: db::Job,
    /// Over the size of the setting `app_icons.large_mb`: it waits for a quiet server.
    large: bool,
    /// When a large package is read at the latest, if there is any free memory.
    latest_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub struct PackageJobs {
    total: i64,
    /// Now, for the reasons `busy` and `memory`.
    load: Load,
    items: Vec<WaitingPackage>,
}

fn waiting(job: db::Job, r: Rules) -> WaitingPackage {
    let large = job.size > r.large_bytes;
    WaitingPackage {
        large,
        latest_at: large.then(|| job.queued_at + r.longest_wait),
        job,
    }
}

/// `GET /api/v1/package-jobs`: packages waiting to be read, in the order they are.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<JobsQuery>,
) -> ApiResult<Json<PackageJobs>> {
    let r = rules(&st).await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0).max(0);
    let (jobs, total) = db::list(&st.pool, st.tenant_id, None, q.app, offset, limit).await?;
    let load = tokio::task::spawn_blocking(server_load::measure)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(Json(PackageJobs {
        total,
        load,
        items: jobs.into_iter().map(|j| waiting(j, r)).collect(),
    }))
}

#[derive(Serialize)]
pub struct PackageJob {
    /// It was read, and doesn't wait to be read again.
    done: bool,
    /// Its icon, if it has one.
    icon_sha256: Option<String>,
    waiting: Option<WaitingPackage>,
}

/// `GET /api/v1/package-jobs/{package}`: whether a package's icon was read, by its SHA-256.
pub async fn one(
    State(st): State<AppState>,
    Path(package): Path<String>,
) -> ApiResult<Json<PackageJob>> {
    let r = rules(&st).await?;
    let (jobs, _) = db::list(&st.pool, st.tenant_id, Some(&package), None, 0, 1).await?;
    let known = mdm_db::package_icons::get(&st.pool, st.tenant_id, &package).await?;
    let waiting = jobs.into_iter().next().map(|j| waiting(j, r));
    if waiting.is_none() && known == Known::No {
        return Err(ApiError::NotFound);
    }
    Ok(Json(PackageJob {
        done: waiting.is_none(),
        icon_sha256: match known {
            Known::Read(icon) => icon,
            _ => None,
        },
        waiting,
    }))
}

#[derive(Serialize)]
pub struct JobAsked {
    asked: bool,
}

/// `POST /api/v1/package-jobs/{package}/run`: read it as soon as there is memory, without waiting
/// for a quiet server.
pub async fn run(
    State(st): State<AppState>,
    Path(package): Path<String>,
) -> ApiResult<Json<JobAsked>> {
    let mut tx = st.pool.begin().await?;
    if !db::ask(&mut tx, st.tenant_id, &package).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "app.package_read_now",
        &format!("content:{package}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    crate::package_icons::wake();
    Ok(Json(JobAsked { asked: true }))
}
