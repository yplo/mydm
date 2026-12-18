// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App store requests for unapproved apps (PLAN.md, "App lifecycle and internal app store":
//! full-screen store, unapproved apps; `mdm_db::store`).
//!
//! - `GET /api/v1/store-requests?state=&device_id=` (`app.view`); a caller limited to device
//!   groups sees only their devices' requests.
//! - `POST /api/v1/store-requests/{id}/approve` (`app.feed.manage`): tracks the package (the same
//!   as picking it in the Package browser, with the `updates.*` defaults), so a version goes
//!   through quarantine and approval and is then offered with **Add to a policy**. Every pending
//!   request for the same package is approved with it.
//! - `POST /api/v1/store-requests/{id}/deny` (`app.feed.manage`), with an optional `note`
//!   the device shows.
//!
//! Devices see the decision the next time the store lists the package.

use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::Json;
use mdm_db::{audit, store as db};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    device_id: Option<Uuid>,
    #[serde(default)]
    limit: Option<i64>,
}

pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<db::Request>>> {
    if let Some(s) = q.state.as_deref() {
        if !matches!(s, "pending" | "approved" | "denied") {
            return Err(ApiError::BadRequest(
                "state is pending, approved or denied".into(),
            ));
        }
    }
    let limit = mdm_http::page_limit(q.limit);
    Ok(Json(
        db::list(
            &st.pool,
            st.tenant_id,
            q.state.as_deref(),
            q.device_id,
            crate::rbac::scope().as_deref(),
            limit,
        )
        .await?,
    ))
}

#[derive(Deserialize, Default)]
pub struct Decision {
    #[serde(default)]
    note: Option<String>,
}

fn clean_note(n: Option<String>) -> ApiResult<Option<String>> {
    let n = n.map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    if let Some(t) = &n {
        mdm_http::check_len("note", Some(t), 500)?;
    }
    Ok(n)
}

#[derive(Serialize)]
pub struct StoreApproved {
    /// Every request for the same app that this decided.
    decided: Vec<Uuid>,
    app_id: Uuid,
    source_id: Uuid,
}

pub async fn approve(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<Decision>>,
) -> ApiResult<Json<StoreApproved>> {
    let note = clean_note(body.map(|b| b.0.note).unwrap_or_default())?;
    let r = {
        let mut conn = st.pool.acquire().await?;
        db::get(&mut conn, st.tenant_id, id)
            .await?
            .ok_or(ApiError::NotFound)?
    };
    if r.state != "pending" {
        return Err(ApiError::Conflict(format!(
            "the request is {}, not pending",
            r.state
        )));
    }
    // Track the package (or find it tracked already).
    let source = match mdm_db::app_updates::sources(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|s| {
            s.feed_id == r.feed_id
                && s.variant.is_empty()
                && s.package_id.eq_ignore_ascii_case(&r.package_id)
        }) {
        Some(s) => s,
        None => {
            let body: crate::app_updates::NewSource = serde_json::from_value(json!({
                "feed_id": r.feed_id, "package_id": r.package_id, "name": r.name,
            }))
            .map_err(|_| ApiError::BadRequest("the package can't be tracked".into()))?;
            let s = crate::app_updates::track_source(&st, body).await?;
            crate::app_approve::after_add(&st).await;
            s
        }
    };
    let me = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let decided = db::decide(
        &mut tx,
        st.tenant_id,
        id,
        "approved",
        &me,
        note.as_deref(),
        Some(source.app_id),
    )
    .await?;
    if decided.is_empty() {
        return Err(ApiError::Conflict(
            "the request is no longer pending".into(),
        ));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "store.request_approved",
        &format!("store_request:{id}"),
        json!({"package_id": r.package_id, "feed_id": r.feed_id, "app_id": source.app_id,
               "source_id": source.id, "requests": decided, "note": note}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(StoreApproved {
        decided,
        app_id: source.app_id,
        source_id: source.id,
    }))
}

#[derive(Serialize)]
pub struct StoreDenied {
    /// Every request for the same app that this decided.
    decided: Vec<Uuid>,
}

pub async fn deny(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<Decision>>,
) -> ApiResult<Json<StoreDenied>> {
    let note = clean_note(body.map(|b| b.0.note).unwrap_or_default())?;
    let me = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let r = db::get(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let decided = db::decide(
        &mut tx,
        st.tenant_id,
        id,
        "denied",
        &me,
        note.as_deref(),
        None,
    )
    .await?;
    if decided.is_empty() {
        return Err(ApiError::Conflict(format!(
            "the request is {}, not pending",
            r.state
        )));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "store.request_denied",
        &format!("store_request:{id}"),
        json!({"package_id": r.package_id, "feed_id": r.feed_id, "requests": decided, "note": note}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(StoreDenied { decided }))
}

/// At publish: each app store offer (`desktop.store_app@1`, `android.applications@1`) that names
/// a catalogue app in `mdm.app_id` gets that app's icon as `mdm.icon` (sha256, size, media type),
/// and a `desktop.store_app@1` without a description gets the catalogue's. `mdm.icon` is always
/// server-filled: a value from the request is dropped. Older agents ignore both.
pub async fn stamp(st: &AppState, settings: &mut [mdm_core::policy::Setting]) -> ApiResult<()> {
    for s in settings.iter_mut() {
        let desktop = s.setting_type == "desktop.store_app@1";
        if !desktop && s.setting_type != "android.applications@1" {
            continue;
        }
        let app_id = s
            .value
            .pointer("/mdm/app_id")
            .and_then(Value::as_str)
            .and_then(|a| a.parse::<Uuid>().ok());
        if let Some(m) = s.value.get_mut("mdm").and_then(Value::as_object_mut) {
            m.remove("icon");
        }
        let Some(app_id) = app_id else { continue };
        let row: Option<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT description, icon_sha256, icon_type FROM apps WHERE tenant_id = $1 AND id = $2",
        )
        .bind(st.tenant_id)
        .bind(app_id)
        .fetch_optional(&st.pool)
        .await?;
        let Some((description, icon, icon_type)) = row else {
            continue;
        };
        if let Some(sha) = icon {
            if let Some(blob) = mdm_db::apps::blob(&st.pool, st.tenant_id, &sha).await? {
                if let Some(m) = s.value.get_mut("mdm").and_then(Value::as_object_mut) {
                    m.insert(
                        "icon".into(),
                        json!({"sha256": sha, "size": blob.size,
                               "media_type": icon_type.unwrap_or(blob.media_type)}),
                    );
                }
            }
        }
        if desktop && s.value.get("description").and_then(Value::as_str).is_none() {
            if let Some(d) = description.map(|d| d.trim().chars().take(500).collect::<String>()) {
                if !d.is_empty() {
                    if let Some(o) = s.value.as_object_mut() {
                        o.insert("description".into(), Value::String(d));
                    }
                }
            }
        }
    }
    Ok(())
}
