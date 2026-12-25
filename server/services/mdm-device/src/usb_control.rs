// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device side of USB control on Windows and Linux (docs/contracts/v1.md §59.5):
//! `POST /device/v1/usb/events` takes devices plugged in, blocks, would-blocks and uses allowed
//! by an exception, plus users' requests to use a blocked device. Events are stored once by
//! their id; a new request is audited and enters the console's queue. The answer carries the
//! decisions on the device's requests; an approval itself travels as a signed
//! `usb_control_allow` command, which is what the agent acts on.
//!
//! Not in `busy::deferrable`: like app control's events it carries requests a person waits on,
//! and the agent only calls it when it has something to send. Older agents never call it; newer
//! agents against an older server get 404 and keep their data within their caps (AGENTS.md
//! rule 5).

use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use chrono::{Duration, Utc};
use mdm_core::usb_control::{
    EventAnswer, EventBatch, EventKind, UsbDevice, MAX_EVENTS, MAX_REQUESTS,
};
use mdm_db::{audit, usb_control as db};
use mdm_http::{ApiError, ApiResult};
use serde_json::json;

/// Bodies are small JSON batches; 4 MiB is far above a full batch.
pub const MAX_BODY: usize = 4 * 1024 * 1024;

fn too_big(field: &str, n: usize) -> ApiError {
    ApiError::BadRequest(format!("at most {n} {field} per batch"))
}

/// Strings a device sends are cut, so a wild descriptor can't bloat the tables.
fn trim(d: &mut UsbDevice) {
    let cut = |v: &mut Option<String>, n: usize| {
        if let Some(s) = v {
            if s.chars().count() > n {
                *s = s.chars().take(n).collect();
            }
        }
    };
    d.vendor_id = d.vendor_id.chars().take(4).collect();
    d.product_id = d.product_id.chars().take(4).collect();
    cut(&mut d.manufacturer, 256);
    cut(&mut d.product, 256);
    cut(&mut d.serial, mdm_core::usb_control::MAX_SERIAL);
    cut(&mut d.port, 256);
    cut(&mut d.rule, 128);
    d.interfaces.truncate(64);
}

fn valid_id(s: &str) -> bool {
    s.len() == 4 && s.chars().all(|c| c.is_ascii_hexdigit())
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
        trim(&mut e.device);
        if let Some(u) = &mut e.user {
            *u = u.chars().take(256).collect();
        }
        if let Some(m) = &mut e.mechanism {
            *m = m.chars().take(64).collect();
        }
    }
    for r in &mut b.requests {
        trim(&mut r.device);
        if let Some(u) = &mut r.user {
            *u = u.chars().take(256).collect();
        }
    }
    // A device without readable IDs can't be matched by a rule: leave it out.
    b.events
        .retain(|e| valid_id(&e.device.vendor_id) && valid_id(&e.device.product_id));
    b.requests
        .retain(|r| valid_id(&r.device.vendor_id) && valid_id(&r.device.product_id));
    let now = Utc::now();
    let expiry_hours = st
        .settings
        .get(&st.pool, dev.tenant_id)
        .await?
        .int("usb_control.request_expiry_hours")
        .clamp(1, 720);
    let actor = format!("device:{}", dev.id);
    let mut tx = st.pool.begin().await?;
    let stored = db::add_events(&mut tx, dev.tenant_id, dev.id, &b.events, now).await?;
    // Blocks wake the console's live views; one notify per batch.
    if stored.iter().any(|e| e.kind == EventKind::Blocked) {
        sqlx::query("SELECT pg_notify('mdm_usb_control', $1)")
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
            "usb_control.requested",
            &format!("device:{}", dev.id),
            json!({"request_id": r.id, "usb_device": r.device.display_name(),
                   "usb_id": db::usb_id(&r.device), "serial": r.device.serial,
                   "minutes": r.minutes, "reason": r.reason, "user": r.user}),
        )
        .await?;
    }
    for id in db::expire_requests(&mut tx, dev.tenant_id).await? {
        audit::append(
            &mut tx,
            dev.tenant_id,
            "system",
            "usb_control.request_expired",
            &format!("usb_request:{id}"),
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
