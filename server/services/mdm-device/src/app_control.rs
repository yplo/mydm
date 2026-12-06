// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device side of app control (PLAN.md, "Application allow and block lists (app control)"):
//!
//! - `POST /device/v1/app-control/observations`: what training and audit saw, counts per program
//!   and day. Added up on the server; nothing is audited (it is a report, like inventory).
//! - `POST /device/v1/app-control/events`: blocks, would-blocks and watched uses, plus the users'
//!   approval requests made on the device. Events are stored once by their id; a new request is
//!   audited and enters the console's queue. The answer carries the decisions on the device's
//!   requests, so the tray can show what became of them. An approval itself travels as a signed
//!   `app_control_allow` command, which is what the agent acts on.
//!
//! Older agents never call these; newer agents against an older server get 404 and keep their
//! data within their caps (AGENTS.md rule 5).

use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use chrono::{Duration, Utc};
use mdm_core::app_control::{
    EventAnswer, EventBatch, EventKind, ObservationBatch, MAX_EVENTS, MAX_OBSERVATIONS,
};
use mdm_db::{app_control as db, audit};
use mdm_http::{ApiError, ApiResult};
use serde_json::json;

/// Bodies are small JSON batches; 4 MiB is far above a full batch.
pub const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_REQUESTS: usize = 50;

fn too_big(field: &str, n: usize) -> ApiError {
    ApiError::BadRequest(format!("at most {n} {field} per batch"))
}

/// Identity strings longer than this are cut, so a wild path can't bloat the tables.
fn trim(p: &mut mdm_core::app_control::ProgramIdentity) {
    let cut = |v: &mut Option<String>, n: usize| {
        if let Some(s) = v {
            if s.chars().count() > n {
                *s = s.chars().take(n).collect();
            }
        }
    };
    cut(&mut p.path, 1024);
    cut(&mut p.sha256, 64);
    cut(&mut p.file_name, 260);
    cut(&mut p.publisher, 400);
    cut(&mut p.product, 400);
    cut(&mut p.version, 64);
    cut(&mut p.package_family, 400);
    cut(&mut p.package, 255);
    cut(&mut p.package_version, 128);
    cut(&mut p.repo_key, 128);
    cut(&mut p.signing_cert_sha256, 64);
    cut(&mut p.interpreter, 260);
}

pub async fn observations(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(mut b): Json<ObservationBatch>,
) -> ApiResult<Json<serde_json::Value>> {
    if b.observations.len() > MAX_OBSERVATIONS {
        return Err(too_big("observations", MAX_OBSERVATIONS));
    }
    for o in &mut b.observations {
        trim(&mut o.program);
    }
    if b.quiet_summary.len() > 500 {
        return Err(too_big("quiet_summary", 500));
    }
    // The server's own budget of new rows per device and day (backstop for older agents).
    let budget = st
        .settings
        .get(&st.pool, dev.tenant_id)
        .await?
        .int("app_control.max_rows_per_device_day")
        .clamp(100, 100_000);
    let now = Utc::now();
    let mut tx = st.pool.begin().await?;
    let n =
        db::add_observations(&mut tx, dev.tenant_id, dev.id, &b.observations, now, budget).await?;
    let today = now.date_naive();
    for s in &b.quiet_summary {
        if s.day > today + chrono::Duration::days(2) || s.day < today - chrono::Duration::days(400)
        {
            continue;
        }
        db::add_summary(&mut tx, dev.tenant_id, dev.id, s).await?;
    }
    tx.commit().await?;
    Ok(Json(json!({"accepted": n})))
}

pub async fn events(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(mut b): Json<EventBatch>,
) -> ApiResult<Json<EventAnswer>> {
    if b.events.len() > MAX_EVENTS {
        return Err(too_big("events", MAX_EVENTS));
    }
    if b.requests.len() > MAX_REQUESTS {
        return Err(too_big("requests", MAX_REQUESTS));
    }
    for e in &mut b.events {
        trim(&mut e.program);
        if let Some(u) = &mut e.user {
            *u = u.chars().take(256).collect();
        }
    }
    for r in &mut b.requests {
        trim(&mut r.program);
        if let Some(u) = &mut r.user {
            *u = u.chars().take(256).collect();
        }
    }
    let now = Utc::now();
    let expiry_hours = st
        .settings
        .get(&st.pool, dev.tenant_id)
        .await?
        .int("app_control.request_expiry_hours")
        .clamp(1, 720);
    let actor = format!("device:{}", dev.id);
    let mut tx = st.pool.begin().await?;
    let stored = db::add_events(&mut tx, dev.tenant_id, dev.id, &b.events, now).await?;
    // Blocks wake the console's live views; one notify per batch.
    if stored.iter().any(|e| e.kind == EventKind::Blocked) {
        sqlx::query("SELECT pg_notify('mdm_app_control', $1)")
            .bind(
                json!({"tenant": dev.tenant_id, "device": dev.id, "blocked": stored.len()})
                    .to_string(),
            )
            .execute(&mut *tx)
            .await?;
    }
    let new = db::add_requests(
        &mut tx,
        dev.tenant_id,
        dev.id,
        &b.requests,
        Duration::hours(expiry_hours),
        now,
    )
    .await?;
    for r in b.requests.iter().filter(|r| new.contains(&r.id)) {
        audit::append(
            &mut tx,
            dev.tenant_id,
            &actor,
            "app_control.requested",
            &format!("device:{}", dev.id),
            json!({"request_id": r.id, "program": r.program.display_name(),
                   "identity_key": r.program.group_key(), "minutes": r.minutes,
                   "reason": r.reason, "user": r.user}),
        )
        .await?;
    }
    for id in db::expire_requests(&mut tx, dev.tenant_id).await? {
        audit::append(
            &mut tx,
            dev.tenant_id,
            "system",
            "app_control.request_expired",
            &format!("app_control_request:{id}"),
            json!({"request_id": id}),
        )
        .await?;
    }
    tx.commit().await?;
    let decisions = db::device_decisions(&st.pool, dev.tenant_id, dev.id).await?;
    Ok(Json(EventAnswer {
        accepted: stored.len(),
        decisions,
    }))
}
