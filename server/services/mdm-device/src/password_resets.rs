// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device side of the remote password reset (docs/contracts/v1.md §40): the answer to
//! `reset_password` moves the reset to `set` or `failed`, and
//! `POST /device/v1/password-resets/report` says what became of the temporary password.

use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use mdm_core::password_reset::{Outcome, Report};
use mdm_core::policy::CommandStatus;
use mdm_db::{audit, devices::DeviceIdentity, password_resets as db};
use mdm_http::{ApiError, ApiResult};
use serde_json::{json, Value};
use uuid::Uuid;

/// A final answer to a command; only `reset_password` commands have a reset to move.
pub async fn on_ack(
    conn: &mut sqlx::PgConnection,
    dev: &DeviceIdentity,
    command_id: Uuid,
    status: CommandStatus,
    detail: Option<&str>,
) -> ApiResult<()> {
    if matches!(status, CommandStatus::Pending | CommandStatus::Unknown) {
        return Ok(());
    }
    let ok = status == CommandStatus::Done;
    let text = match (status, detail.unwrap_or("")) {
        (CommandStatus::Unsupported, _) => {
            "this device's agent can't reset passwords; update it".to_string()
        }
        (_, d) => d.chars().take(500).collect(),
    };
    if let Some(r) = db::answered(conn, dev.id, command_id, ok, Some(&text)).await? {
        audit::append(
            conn,
            dev.tenant_id,
            &format!("device:{}", dev.id),
            if ok {
                "device.password_reset.set"
            } else {
                "device.password_reset.failed"
            },
            &format!("device:{}", dev.id),
            json!({"reset_id": r.id, "account": r.account, "detail": r.detail}),
        )
        .await?;
    }
    Ok(())
}

/// `POST /device/v1/password-resets/report`: repeating a report is harmless.
pub async fn report(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(r): Json<Report>,
) -> ApiResult<Json<Value>> {
    if r.items.len() > 100 {
        return Err(ApiError::BadRequest("at most 100 items".into()));
    }
    let mut tx = st.pool.begin().await?;
    let mut accepted = 0;
    for i in &r.items {
        let status = match i.outcome {
            Outcome::Changed => "changed",
            Outcome::Expired => "expired",
            Outcome::Unknown => continue,
        };
        if let Some(x) = db::finished(&mut tx, dev.id, i.reset_id, status, i.at).await? {
            accepted += 1;
            audit::append(
                &mut tx,
                dev.tenant_id,
                &format!("device:{}", dev.id),
                &format!("device.password_reset.{status}"),
                &format!("device:{}", dev.id),
                json!({"reset_id": x.id, "account": x.account}),
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(Json(json!({ "accepted": accepted })))
}
