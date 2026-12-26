// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/user-sync`: settings sync as admins see it (docs/design/user-settings-sync.md,
//! "Policy, server, API and RBAC"; contract docs/contracts/v1.md §36).
//!
//! Admins see who syncs, on which devices, how much they store and when they last synced, and can
//! set limits, reset a person's data, link OS accounts and hand out one-time link codes. Nothing
//! here can read what a person stores: the server holds only ciphertext.
//!
//! Device users are not in device groups, so changing a person's sync data needs a caller that
//! isn't scoped to some groups; device links follow the device's group scope.

use crate::answers::Items;
use crate::rbac;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::secrets;
use mdm_core::user_sync::wire::{new_link_code, normalize_link_code, valid_os_account};
use mdm_db::{audit, devices, end_users, user_sync as db};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// How long a link code works.
const LINK_CODE_HOURS: i64 = 24;

fn unscoped() -> ApiResult<()> {
    if rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "device users are in no device group: not for a caller scoped to some groups",
        });
    }
    Ok(())
}

async fn user_exists(st: &AppState, id: Uuid) -> ApiResult<end_users::EndUser> {
    end_users::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)
}

async fn device_in_scope(st: &AppState, id: Uuid) -> ApiResult<devices::Device> {
    let d = devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(groups) = rbac::scope() {
        if !d.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    Ok(d)
}

#[derive(Serialize)]
pub struct Totals {
    total_bytes: i64,
    /// 0 = no limit.
    total_limit_bytes: i64,
    per_user_limit_bytes: i64,
    /// At least 80 % of the total limit is used.
    total_warning: bool,
}

/// Server-wide figures shown beside the list.
async fn totals(st: &AppState) -> ApiResult<Totals> {
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let mut c = st.pool.acquire().await?;
    let total = db::total_bytes(&mut c, st.tenant_id).await?;
    let limit_gb = v.int("user_sync.max_total_gb");
    Ok(Totals {
        total_bytes: total,
        total_limit_bytes: limit_gb * 1024 * 1024 * 1024,
        per_user_limit_bytes: v.int("user_sync.max_mb_per_user") * 1024 * 1024,
        total_warning: limit_gb > 0 && total * 10 >= limit_gb * 1024 * 1024 * 1024 * 8,
    })
}

#[derive(Serialize)]
pub struct LimitView {
    limit_bytes: i64,
    /// Where the limit comes from: `person`, `group` or `server`.
    source: &'static str,
    own_mb: Option<i32>,
}

/// The resolved limit of a person, in bytes, and where it comes from.
async fn limit_of(st: &AppState, user: &end_users::EndUser) -> ApiResult<LimitView> {
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let server = v.int("user_sync.max_mb_per_user");
    let mut c = st.pool.acquire().await?;
    let mb = db::limit_mb(&mut c, st.tenant_id, user.id, server).await?;
    drop(c);
    let own: Option<i32> =
        sqlx::query_scalar("SELECT user_sync_max_mb FROM end_users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&st.pool)
            .await?;
    let source = if own.is_some() {
        "person"
    } else if mb != server {
        "group"
    } else {
        "server"
    };
    Ok(LimitView {
        limit_bytes: mb * 1024 * 1024,
        source,
        own_mb: own,
    })
}

#[derive(Serialize)]
pub struct UserSyncList {
    items: Vec<db::Summary>,
    totals: Totals,
    group_limits: Vec<db::GroupLimit>,
}

/// `GET /api/v1/user-sync`: everyone who syncs or has a linked account.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<UserSyncList>> {
    let items = db::summaries(&st.pool, st.tenant_id, None).await?;
    Ok(Json(UserSyncList {
        items,
        totals: totals(&st).await?,
        group_limits: db::group_limits(&st.pool, st.tenant_id).await?,
    }))
}

#[derive(Serialize)]
pub struct SyncDay {
    day: chrono::NaiveDate,
    pushed: i32,
    pulled: i32,
    conflicts: i32,
    refused: i32,
}

#[derive(Serialize)]
pub struct UserSyncDetail {
    /// Null while the person has nothing synced.
    summary: Option<db::Summary>,
    limit: LimitView,
    links: Vec<db::Link>,
    /// The last 30 days with activity, newest first.
    daily: Vec<SyncDay>,
}

/// `GET /api/v1/end-users/{id}/user-sync`.
pub async fn get_user(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<UserSyncDetail>> {
    let user = user_exists(&st, id).await?;
    let summary = db::summaries(&st.pool, st.tenant_id, Some(id))
        .await?
        .into_iter()
        .next();
    let daily: Vec<(chrono::NaiveDate, i32, i32, i32, i32)> = sqlx::query_as(
        "SELECT day, pushed, pulled, conflicts, refused FROM user_sync_daily
          WHERE tenant_id = $1 AND end_user_id = $2 ORDER BY day DESC LIMIT 30",
    )
    .bind(st.tenant_id)
    .bind(id)
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(UserSyncDetail {
        summary,
        limit: limit_of(&st, &user).await?,
        links: db::links_for_user(&st.pool, st.tenant_id, id).await?,
        daily: daily
            .into_iter()
            .map(|(day, pushed, pulled, conflicts, refused)| SyncDay {
                day,
                pushed,
                pulled,
                conflicts,
                refused,
            })
            .collect(),
    }))
}

/// `DELETE /api/v1/end-users/{id}/user-sync`: reset (the person's encrypted data is deleted; their
/// devices make a new vault with a new password).
pub async fn reset(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    unscoped()?;
    user_exists(&st, id).await?;
    let mut tx = st.pool.begin().await?;
    let v = db::vault_for_update(&mut tx, st.tenant_id, id).await?;
    let items = db::reset(&mut tx, id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "user_sync.reset",
        &format!("end_user:{id}"),
        json!({"by": "admin", "items": items, "bytes": v.bytes}),
    )
    .await?;
    let devices = db::devices_of_user(&mut tx, st.tenant_id, id).await?;
    if !devices.is_empty() {
        crate::policy::push(
            &mut tx,
            json!({"kind": "user_sync", "tenant_id": st.tenant_id, "device_ids": devices,
                   "cursor": v.seq + 1}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct LimitBody {
    /// MB; `null` removes the person's or group's own value.
    max_mb: Option<i32>,
}

fn check_mb(mb: Option<i32>) -> ApiResult<()> {
    if mb.is_some_and(|m| !(0..=1024).contains(&m)) {
        return Err(ApiError::BadRequest("`max_mb` must be 0-1024".into()));
    }
    Ok(())
}

/// `PUT /api/v1/end-users/{id}/user-sync/limit`.
pub async fn set_user_limit(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<LimitBody>,
) -> ApiResult<Json<LimitView>> {
    unscoped()?;
    check_mb(b.max_mb)?;
    let user = user_exists(&st, id).await?;
    let mut tx = st.pool.begin().await?;
    db::set_user_limit(&mut tx, st.tenant_id, id, b.max_mb).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "user_sync.limit_changed",
        &format!("end_user:{id}"),
        json!({"max_mb": b.max_mb}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(limit_of(&st, &user).await?))
}

/// `PUT /api/v1/device-groups/{id}/user-sync/limit`.
pub async fn set_group_limit(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<LimitBody>,
) -> ApiResult<StatusCode> {
    unscoped()?;
    check_mb(b.max_mb)?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM device_groups WHERE tenant_id = $1 AND id = $2)",
    )
    .bind(st.tenant_id)
    .bind(id)
    .fetch_one(&st.pool)
    .await?;
    if !exists {
        return Err(ApiError::NotFound);
    }
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    db::set_group_limit(&mut tx, st.tenant_id, id, b.max_mb, &actor).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "user_sync.limit_changed",
        &format!("device_group:{id}"),
        json!({"max_mb": b.max_mb}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct LinkCodeOut {
    /// The code itself, in this answer only.
    code: String,
    expires_at: chrono::DateTime<chrono::Utc>,
}

/// `POST /api/v1/end-users/{id}/user-sync/link-codes`: a one-time code the person types on a
/// device to link their account there. Shown once; stored only as a hash.
pub async fn link_code(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<LinkCodeOut>)> {
    unscoped()?;
    let user = user_exists(&st, id).await?;
    if user.disabled_at.is_some() {
        return Err(ApiError::Conflict("the device user is disabled".into()));
    }
    let code = new_link_code(&mut rand::rngs::OsRng);
    let hash = secrets::hash_secret(&normalize_link_code(&code).expect("a fresh code is valid"));
    let expires = Utc::now() + Duration::hours(LINK_CODE_HOURS);
    let mut tx = st.pool.begin().await?;
    db::create_link_code(&mut tx, st.tenant_id, id, &hash, expires, &rbac::actor()).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "user_sync.link_code_created",
        &format!("end_user:{id}"),
        json!({"expires_at": expires}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(LinkCodeOut {
            code,
            expires_at: expires,
        }),
    ))
}

/// `GET /api/v1/devices/{id}/user-sync/links`.
pub async fn device_links(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Items<db::Link>>> {
    device_in_scope(&st, id).await?;
    Ok(Json(Items {
        items: db::links_for_device(&st.pool, st.tenant_id, id).await?,
    }))
}

#[derive(Deserialize)]
pub struct NewLink {
    os_account: String,
    end_user_id: Uuid,
}

/// `POST /api/v1/devices/{id}/user-sync/links`: an admin links an OS account to a device user.
pub async fn add_link(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<NewLink>,
) -> ApiResult<StatusCode> {
    device_in_scope(&st, id).await?;
    if !valid_os_account(&b.os_account) {
        return Err(ApiError::BadRequest("`os_account` is not valid".into()));
    }
    let user = user_exists(&st, b.end_user_id).await?;
    if user.disabled_at.is_some() {
        return Err(ApiError::Conflict("the device user is disabled".into()));
    }
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    db::upsert_link(
        &mut tx,
        st.tenant_id,
        id,
        &b.os_account,
        b.end_user_id,
        &format!("admin:{actor}"),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "user_sync.linked",
        &format!("end_user:{}", b.end_user_id),
        json!({"device_id": id, "os_account": b.os_account, "by": "admin"}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
pub struct AccountQuery {
    os_account: String,
}

/// `DELETE /api/v1/devices/{id}/user-sync/links?os_account=`.
pub async fn remove_link(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<AccountQuery>,
) -> ApiResult<StatusCode> {
    device_in_scope(&st, id).await?;
    let mut tx = st.pool.begin().await?;
    let Some(user) = db::delete_link(&mut tx, st.tenant_id, id, &q.os_account).await? else {
        return Err(ApiError::NotFound);
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "user_sync.unlinked",
        &format!("end_user:{user}"),
        json!({"device_id": id, "os_account": q.os_account, "by": "admin"}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
