// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device side of temporary admin rights: `POST /device/v1/admin-access/report` (PLAN.md,
//! "Temporary admin rights"; docs/contracts/v1.md §18).
//!
//! The agent reports its requests that changed since the last report and every one still waiting
//! for a decision. New requests enter the console's queue (`pending`), automatic grants are
//! recorded as they happened, and grants and removals move the request forward. Each change is
//! audited in the same transaction. The answer tells the agent what became of its pending
//! requests: an approval also travels as a signed `grant_admin` command, which is what the agent
//! acts on; a denial or expiry only closes the request on the device.

use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use mdm_core::admin_access::{
    valid_account_id, Decision, DecisionStatus, GrantState, Report, ReportResponse, MAX_MINUTES,
    MAX_REASON,
};
use mdm_db::{admin_access as db, audit, devices};
use mdm_http::{ApiError, ApiResult};
use serde_json::json;

const MAX_ITEMS: usize = 100;

/// A device's final result for a `grant_admin` command that isn't `done` closes the approved
/// request as `failed` (a refused or failed grant never reports a granted item). Audited.
pub async fn on_ack(
    conn: &mut sqlx::PgConnection,
    dev: &devices::DeviceIdentity,
    command_id: uuid::Uuid,
    status: mdm_core::policy::CommandStatus,
    detail: Option<&str>,
) -> ApiResult<()> {
    use mdm_core::policy::CommandStatus;
    if matches!(
        status,
        CommandStatus::Done | CommandStatus::Pending | CommandStatus::Unknown
    ) {
        return Ok(());
    }
    let detail = format!(
        "the device answered {}: {}",
        status.as_str(),
        detail.unwrap_or("")
    );
    let detail: String = detail.chars().take(500).collect();
    if let Some(r) = db::fail_by_command(conn, dev.id, command_id, &detail).await? {
        audit::append(
            conn,
            dev.tenant_id,
            &format!("device:{}", dev.id),
            "admin_access.failed",
            &format!("device:{}", dev.id),
            json!({"request_id": r.id, "account": r.account_name, "command_id": command_id,
                   "detail": detail}),
        )
        .await?;
    }
    Ok(())
}

fn bad(m: &str) -> ApiError {
    ApiError::BadRequest(m.into())
}

/// Why one item can't be stored, if it can't (the rest of the report still is).
fn check_item(i: &mdm_core::admin_access::Item) -> ApiResult<()> {
    {
        if !valid_account_id(&i.account.id) {
            return Err(bad("`account.id` must be a SID or uid:<n>"));
        }
        let name_ok = !i.account.name.trim().is_empty()
            && i.account.name.chars().count() <= 256
            && !i.account.name.chars().any(char::is_control);
        if !name_ok {
            return Err(bad(
                "`account.name` must be 1-256 characters without control characters",
            ));
        }
        if !(1..=MAX_MINUTES).contains(&i.minutes) {
            return Err(bad("`minutes` must be 1-1440"));
        }
        if i.reason
            .as_ref()
            .is_some_and(|r| r.chars().count() > MAX_REASON)
        {
            return Err(bad("`reason` is at most 500 characters"));
        }
        if i.detail.as_ref().is_some_and(|d| d.chars().count() > 500) {
            return Err(bad("`detail` is at most 500 characters"));
        }
        if let Some(c) = &i.command {
            if mdm_core::admin_access::valid_argv(&c.argv).is_err()
                || c.output_tail
                    .as_ref()
                    .is_some_and(|t| t.chars().count() > 4000)
                || c.detail.as_ref().is_some_and(|t| t.chars().count() > 500)
                || c.cwd.as_ref().is_some_and(|t| t.len() > 1024)
            {
                return Err(bad("`command` is malformed or too long"));
            }
        }
    }
    Ok(())
}

pub async fn report(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(r): Json<Report>,
) -> ApiResult<Json<ReportResponse>> {
    if r.items.len() > MAX_ITEMS {
        return Err(bad("at most 100 items per report"));
    }
    let actor = format!("device:{}", dev.id);
    let mut tx = st.pool.begin().await?;
    for x in db::expire_stale(&mut tx, dev.tenant_id).await? {
        audit::append(
            &mut tx,
            dev.tenant_id,
            "system",
            "admin_access.expired",
            &format!("device:{}", x.device_id),
            json!({"request_id": x.id, "account": x.account_name,
                   "request_expires_at": x.request_expires_at}),
        )
        .await?;
    }
    let mut out = ReportResponse::default();
    for i in &r.items {
        if let Err(e) = check_item(i) {
            // One bad item (e.g. from a newer agent's wider limits) doesn't hold up the others.
            tracing::warn!(device = %dev.id, request = %i.request_id, error = ?e, "admin access item skipped");
            continue;
        }
        let before_cmd = match &i.command {
            Some(_) => db::get(&mut tx, dev.tenant_id, i.request_id)
                .await?
                .filter(|r| r.device_id == dev.id)
                .and_then(|r| r.command.map(|c| c.0.state)),
            None => None,
        };
        let Some(rec) = db::record(&mut tx, dev.tenant_id, dev.id, i).await? else {
            continue;
        };
        out.accepted += 1;
        if rec.changed {
            let action = match (rec.before.is_none(), i.state) {
                (true, GrantState::Requested) => "admin_access.requested",
                (_, GrantState::Granted) => "admin_access.granted",
                (_, GrantState::Removed) => "admin_access.removed",
                (_, GrantState::Failed) => "admin_access.failed",
                (_, GrantState::Cancelled) => "admin_access.cancelled",
                (_, GrantState::Expired) => "admin_access.expired",
                (_, GrantState::Denied) => "admin_access.denied",
                _ => "admin_access.reported",
            };
            audit::append(
                &mut tx,
                dev.tenant_id,
                &actor,
                action,
                &format!("device:{}", dev.id),
                json!({
                    "request_id": i.request_id,
                    "account": i.account,
                    "minutes": i.minutes,
                    "reason": i.reason,
                    "approval": i.approval,
                    "command_id": i.command_id,
                    "granted_at": i.granted_at,
                    "expires_at": i.expires_at,
                    "removed_at": i.removed_at,
                    "removed_reason": i.removed_reason,
                    "detail": i.detail,
                }),
            )
            .await?;
        }
        if let Some(c) = rec.row.command.as_ref().map(|c| &c.0) {
            if before_cmd != Some(c.state) {
                use mdm_core::admin_access::CommandRunState as S;
                let action = match c.state {
                    S::Queued => "admin_access.command_queued",
                    S::Running => "admin_access.command_started",
                    S::Done | S::Failed => "admin_access.command_ran",
                    S::Skipped => "admin_access.command_skipped",
                    S::Unknown => "admin_access.command_reported",
                };
                audit::append(
                    &mut tx,
                    dev.tenant_id,
                    &actor,
                    action,
                    &format!("device:{}", dev.id),
                    json!({
                        "request_id": i.request_id,
                        "account": i.account,
                        "command": mdm_core::admin_access::display_argv(&c.argv),
                        "program_sha256": c.program_sha256,
                        "via": c.via,
                        "state": c.state.as_str(),
                        "exit_code": c.exit_code,
                        "output_tail": c.output_tail,
                        "detail": c.detail,
                    }),
                )
                .await?;
            }
        }
        for l in &rec.launches_changed {
            use mdm_core::admin_access::CommandRunState as S;
            let action = match l.state {
                S::Queued => "admin_access.launch_asked",
                S::Running => "admin_access.launch_starting",
                S::Done => "admin_access.launch_started",
                S::Failed => "admin_access.launch_failed",
                S::Skipped => "admin_access.launch_skipped",
                S::Unknown => "admin_access.launch_reported",
            };
            audit::append(
                &mut tx,
                dev.tenant_id,
                &actor,
                action,
                &format!("device:{}", dev.id),
                json!({
                    "request_id": i.request_id,
                    "account": i.account,
                    "via": mdm_core::admin_access::VIA_UAC_PROMPT,
                    "launch_id": l.id,
                    "program": mdm_core::admin_access::display_argv(&l.argv),
                    "program_sha256": l.program_sha256,
                    "state": l.state.as_str(),
                    "detail": l.detail,
                }),
            )
            .await?;
        }
        // Limits per device: too many waiting, or too many today, are refused at once.
        let mut row = rec.row.clone();
        if i.state == GrantState::Requested && rec.before.is_none() && row.status == "pending" {
            // Read fresh (not the 10 s cache): new requests are rare and a changed limit applies at once.
            let v = mdm_db::settings::load(&st.pool, dev.tenant_id).await?;
            let (open, today) = db::device_counts(&mut tx, dev.tenant_id, dev.id).await?;
            let over = if open > v.int("admin_access.max_open_per_device") {
                Some("too many requests from this device are still waiting")
            } else if today > v.int("admin_access.max_per_day") {
                Some("too many requests from this device today")
            } else {
                None
            };
            if let Some(why) = over {
                if let Some(r) = db::decide(
                    &mut tx,
                    dev.tenant_id,
                    i.request_id,
                    false,
                    "system",
                    Some(why),
                    None,
                    None,
                )
                .await?
                {
                    audit::append(
                        &mut tx,
                        dev.tenant_id,
                        "system",
                        "admin_access.limited",
                        &format!("device:{}", dev.id),
                        json!({"request_id": i.request_id, "account": i.account, "reason": why,
                               "waiting": open, "today": today}),
                    )
                    .await?;
                    row = r;
                }
            }
        }
        if i.state == GrantState::Requested {
            let status = match row.status.as_str() {
                "pending" => DecisionStatus::Pending,
                "approved" | "granted" => DecisionStatus::Approved,
                "denied" => DecisionStatus::Denied,
                "expired" | "cancelled" | "failed" | "removed" => DecisionStatus::Expired,
                _ => DecisionStatus::Unknown,
            };
            out.decisions.push(Decision {
                request_id: i.request_id,
                status,
                note: row.decision_note.clone(),
            });
        }
    }
    devices::touch(&mut tx, dev.id).await?;
    tx.commit().await?;
    Ok(Json(out))
}
