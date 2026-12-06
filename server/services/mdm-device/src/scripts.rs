// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Script run results from devices (docs/design/remote-commands-and-scripts.md, "Results and
//! history"): `POST /device/v1/script-runs`, and what a `run_script` ack means for its run.
//! Output is sealed under the KEK when this service holds one.

use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use mdm_core::policy::CommandStatus;
use mdm_core::scripts::{RunReport, RunState, MAX_RUNS_PER_CALL};
use mdm_db::scripts::{self as db, Stored};
use mdm_db::{audit, devices};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Deserialize)]
pub struct RunsRequest {
    /// Kept as raw values so one item that doesn't parse is ignored, not the whole call.
    runs: Vec<Value>,
}

#[derive(Serialize)]
pub struct RunsResponse {
    accepted: usize,
    ignored: usize,
}

/// `POST /device/v1/script-runs`: the device reports runs (on-demand and policy), with their
/// output. Idempotent per `run_id`; states only move forward.
pub async fn report(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(req): Json<RunsRequest>,
) -> ApiResult<Json<RunsResponse>> {
    if req.runs.len() > MAX_RUNS_PER_CALL {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_RUNS_PER_CALL} runs per request"
        )));
    }
    let mut tx = st.pool.begin().await?;
    let (mut accepted, mut ignored) = (0, 0);
    for raw in req.runs {
        let Ok(r) = serde_json::from_value::<RunReport>(raw) else {
            ignored += 1;
            continue;
        };
        if r.check().is_err() || r.state == RunState::Unknown {
            ignored += 1;
            continue;
        }
        let output = if r.stdout.is_some() || r.stderr.is_some() {
            let run_id = uuid::Uuid::parse_str(&r.run_id).unwrap_or_default();
            let seal = |v: &Option<String>| {
                v.as_ref().map(|t| match &st.kek {
                    Some(k) => k.seal(&db::output_aad(run_id), t.as_bytes()),
                    None => t.clone(),
                })
            };
            Some((st.kek.is_some(), seal(&r.stdout), seal(&r.stderr)))
        } else {
            None
        };
        match db::store_report(&mut tx, dev.tenant_id, dev.id, &r, output).await? {
            Stored::Changed => {
                accepted += 1;
                if r.state.is_final() {
                    audit::append(
                        &mut tx,
                        dev.tenant_id,
                        &format!("device:{}", dev.id),
                        "script.run_finished",
                        &format!("script:{}", r.script_id),
                        json!({"run_id": r.run_id, "version": r.script_version, "trigger": r.trigger,
                               "state": r.state, "exit_code": r.exit_code, "user": r.user,
                               "started_at": r.started_at, "finished_at": r.finished_at}),
                    )
                    .await?;
                }
            }
            Stored::Unchanged => accepted += 1,
            Stored::Ignored => ignored += 1,
        }
    }
    devices::touch(&mut tx, dev.id).await?;
    tx.commit().await?;
    Ok(Json(RunsResponse { accepted, ignored }))
}

/// A `run_script` ack: `unsupported` and `rejected` finish the run (no report follows: an older
/// or Android agent, or a check that failed before anything ran). `done` and `failed` come with
/// a report, which carries the state; the ack's detail is kept only when no report came.
pub async fn on_ack(
    conn: &mut sqlx::PgConnection,
    command_id: uuid::Uuid,
    status: CommandStatus,
    detail: Option<&str>,
) -> ApiResult<()> {
    let state = match status {
        CommandStatus::Unsupported => RunState::Unsupported,
        CommandStatus::Rejected => RunState::Rejected,
        CommandStatus::Done | CommandStatus::Failed => {
            sqlx::query(
                "UPDATE script_runs SET detail = coalesce(detail, $2) WHERE command_id = $1",
            )
            .bind(command_id)
            .bind(detail)
            .execute(&mut *conn)
            .await?;
            return Ok(());
        }
        _ => return Ok(()),
    };
    db::finish_from_command(conn, command_id, state, detail).await?;
    Ok(())
}
