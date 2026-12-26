// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Script library, versions, runs and run output (docs/design/remote-commands-and-scripts.md).
//! Versions are insert-only apart from their status; a run's state only moves forward
//! (`mdm_core::scripts::RunState::may_move`); output is kept apart and deleted after the
//! retention period.

use chrono::{DateTime, Utc};
use mdm_core::scripts::{RunReport, RunState};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Script {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub kind: String,
    pub platform: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub archived_at: Option<DateTime<Utc>>,
    /// Newest version of any status.
    #[sqlx(default)]
    pub latest_version: Option<i32>,
    /// Newest approved version.
    #[sqlx(default)]
    pub approved_version: Option<i32>,
}

const SCRIPT_COLS: &str = "s.id, s.name, s.description, s.kind, s.platform, s.created_by, s.created_at, s.archived_at,
    (SELECT max(version) FROM script_versions v WHERE v.script_id = s.id) AS latest_version,
    (SELECT max(version) FROM script_versions v WHERE v.script_id = s.id AND v.status = 'approved') AS approved_version";

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Version {
    pub script_id: Uuid,
    pub version: i32,
    pub sha256: String,
    pub size: i64,
    pub interpreter: String,
    pub run_as: String,
    pub timeout_secs: i32,
    pub output_limit_bytes: i32,
    pub args: Value,
    pub note: String,
    pub secret_hints: Value,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub status: String,
    pub approved_by: Option<String>,
    pub approved_at: Option<DateTime<Utc>>,
    pub rejected_by: Option<String>,
    pub rejected_at: Option<DateTime<Utc>>,
    pub decision_note: Option<String>,
}

const VERSION_COLS: &str = "script_id, version, sha256, size, interpreter, run_as, timeout_secs,
    output_limit_bytes, args, note, secret_hints, created_by, created_at, status, approved_by,
    approved_at, rejected_by, rejected_at, decision_note";

pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    name: &str,
    description: &str,
    kind: &str,
    platform: &str,
    actor: &str,
) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO scripts (id, tenant_id, name, description, kind, platform, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(name)
    .bind(description)
    .bind(kind)
    .bind(platform)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(id)
}

pub async fn get(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Script>> {
    sqlx::query_as(&format!(
        "SELECT {SCRIPT_COLS} FROM scripts s WHERE s.tenant_id = $1 AND s.id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Library scripts (and ad-hoc ones with `adhoc`), newest first; archived ones only on request.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    adhoc: bool,
    archived: bool,
    limit: i64,
) -> sqlx::Result<Vec<Script>> {
    sqlx::query_as(&format!(
        "SELECT {SCRIPT_COLS} FROM scripts s
          WHERE s.tenant_id = $1 AND (s.kind = 'library' OR $2) AND (s.archived_at IS NULL OR $3)
          ORDER BY s.kind, lower(s.name), s.created_at DESC LIMIT $4"
    ))
    .bind(tenant_id)
    .bind(adhoc)
    .bind(archived)
    .bind(limit)
    .fetch_all(pool)
    .await
}

pub async fn update_meta(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    name: Option<&str>,
    description: Option<&str>,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE scripts SET name = coalesce($3, name), description = coalesce($4, description)
          WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(name)
    .bind(description)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Archive a script: its approved versions retire, pending ones are rejected. Runs already
/// queued and policies already published keep their signed copy.
pub async fn archive(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    actor: &str,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE scripts SET archived_at = now() WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if n > 0 {
        sqlx::query(
            "UPDATE script_versions SET status = CASE status WHEN 'approved' THEN 'retired' ELSE 'rejected' END,
                    rejected_by = CASE status WHEN 'pending_approval' THEN $3 ELSE rejected_by END,
                    rejected_at = CASE status WHEN 'pending_approval' THEN now() ELSE rejected_at END
              WHERE tenant_id = $1 AND script_id = $2 AND status IN ('approved', 'pending_approval')",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(actor)
        .execute(conn)
        .await?;
    }
    Ok(n > 0)
}

pub struct NewVersion<'a> {
    pub sha256: &'a str,
    pub size: i64,
    pub interpreter: &'a str,
    pub run_as: &'a str,
    pub timeout_secs: i32,
    pub output_limit_bytes: i32,
    pub args: &'a Value,
    pub note: &'a str,
    pub secret_hints: &'a Value,
    pub created_by: &'a str,
    /// `approved` (no second admin needed) or `pending_approval`.
    pub status: &'a str,
}

/// Add the next version. The script row is locked so two saves can't take the same number. An
/// approved new version retires the approved one before it.
pub async fn add_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    script_id: Uuid,
    v: &NewVersion<'_>,
) -> sqlx::Result<Version> {
    sqlx::query("SELECT id FROM scripts WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant_id)
        .bind(script_id)
        .execute(&mut *conn)
        .await?;
    let next: i32 = sqlx::query_scalar(
        "SELECT coalesce(max(version), 0) + 1 FROM script_versions WHERE script_id = $1",
    )
    .bind(script_id)
    .fetch_one(&mut *conn)
    .await?;
    let approved = v.status == "approved";
    let row: Version = sqlx::query_as(&format!(
        "INSERT INTO script_versions (tenant_id, script_id, version, sha256, size, interpreter, run_as,
                timeout_secs, output_limit_bytes, args, note, secret_hints, created_by, status,
                approved_by, approved_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                 CASE WHEN $15 THEN $13 END, CASE WHEN $15 THEN now() END)
         RETURNING {VERSION_COLS}"
    ))
    .bind(tenant_id)
    .bind(script_id)
    .bind(next)
    .bind(v.sha256)
    .bind(v.size)
    .bind(v.interpreter)
    .bind(v.run_as)
    .bind(v.timeout_secs)
    .bind(v.output_limit_bytes)
    .bind(v.args)
    .bind(v.note)
    .bind(v.secret_hints)
    .bind(v.created_by)
    .bind(v.status)
    .bind(approved)
    .fetch_one(&mut *conn)
    .await?;
    if approved {
        retire_older(conn, script_id, next).await?;
    }
    Ok(row)
}

async fn retire_older(conn: &mut PgConnection, script_id: Uuid, version: i32) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE script_versions SET status = 'retired'
          WHERE script_id = $1 AND version < $2 AND status = 'approved'",
    )
    .bind(script_id)
    .bind(version)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    script_id: Uuid,
    version: i32,
) -> sqlx::Result<Option<Version>> {
    sqlx::query_as(&format!(
        "SELECT {VERSION_COLS} FROM script_versions WHERE tenant_id = $1 AND script_id = $2 AND version = $3"
    ))
    .bind(tenant_id)
    .bind(script_id)
    .bind(version)
    .fetch_optional(conn)
    .await
}

pub async fn versions(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
    script_id: Uuid,
) -> sqlx::Result<Vec<Version>> {
    sqlx::query_as(&format!(
        "SELECT {VERSION_COLS} FROM script_versions WHERE tenant_id = $1 AND script_id = $2 ORDER BY version DESC"
    ))
    .bind(tenant_id)
    .bind(script_id)
    .fetch_all(ex)
    .await
}

/// Versions waiting for a second admin, oldest first, with their script.
pub async fn pending(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<(Script, Version)>> {
    let vs: Vec<Version> = sqlx::query_as(&format!(
        "SELECT {VERSION_COLS} FROM script_versions WHERE tenant_id = $1 AND status = 'pending_approval'
          ORDER BY created_at LIMIT 500"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(vs.len());
    let mut conn = pool.acquire().await?;
    for v in vs {
        if let Some(s) = get(&mut conn, tenant_id, v.script_id).await? {
            out.push((s, v));
        }
    }
    Ok(out)
}

/// Approve or reject a pending version. Returns false when it was not pending.
pub async fn decide(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    script_id: Uuid,
    version: i32,
    approve: bool,
    actor: &str,
    note: Option<&str>,
) -> sqlx::Result<bool> {
    let n = if approve {
        sqlx::query(
            "UPDATE script_versions SET status = 'approved', approved_by = $4, approved_at = now(), decision_note = $5
              WHERE tenant_id = $1 AND script_id = $2 AND version = $3 AND status = 'pending_approval'",
        )
    } else {
        sqlx::query(
            "UPDATE script_versions SET status = 'rejected', rejected_by = $4, rejected_at = now(), decision_note = $5
              WHERE tenant_id = $1 AND script_id = $2 AND version = $3 AND status = 'pending_approval'",
        )
    }
    .bind(tenant_id)
    .bind(script_id)
    .bind(version)
    .bind(actor)
    .bind(note)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if n > 0 && approve {
        retire_older(conn, script_id, version).await?;
    }
    Ok(n > 0)
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Run {
    pub run_id: Uuid,
    pub device_id: Uuid,
    pub script_id: Uuid,
    pub script_version: i32,
    pub sha256: String,
    pub trigger: String,
    pub command_id: Option<Uuid>,
    pub job_id: Option<Uuid>,
    pub args: Value,
    pub run_as: String,
    pub user_id: Option<String>,
    pub user_name: Option<String>,
    pub state: String,
    pub requested_by: Option<String>,
    pub approved_by: Option<String>,
    pub queued_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub exit_code: Option<i32>,
    pub stdout_bytes: Option<i64>,
    pub stderr_bytes: Option<i64>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub detail: Option<String>,
    pub reported_at: Option<DateTime<Utc>>,
    /// Joined for lists.
    #[sqlx(default)]
    pub script_name: Option<String>,
    #[sqlx(default)]
    pub device_name: Option<String>,
}

const RUN_COLS: &str = "r.run_id, r.device_id, r.script_id, r.script_version, r.sha256, r.trigger, r.command_id,
    r.job_id, r.args, r.run_as, r.user_id, r.user_name, r.state, r.requested_by, r.approved_by,
    r.queued_at, r.started_at, r.finished_at, r.exit_code, r.stdout_bytes, r.stderr_bytes,
    r.stdout_truncated, r.stderr_truncated, r.detail, r.reported_at,
    (SELECT name FROM scripts s WHERE s.id = r.script_id) AS script_name,
    (SELECT coalesce(d.hostname, d.id::text) FROM devices d WHERE d.id = r.device_id) AS device_name";

pub struct NewRun<'a> {
    pub run_id: Uuid,
    pub device_id: Uuid,
    pub script_id: Uuid,
    pub script_version: i32,
    pub sha256: &'a str,
    pub command_id: Option<Uuid>,
    pub job_id: Option<Uuid>,
    pub args: &'a Value,
    pub run_as: &'a str,
    pub state: &'a str,
    pub requested_by: &'a str,
    pub approved_by: Option<&'a str>,
}

/// An on-demand run, made by the server with its command (or waiting for approval).
pub async fn insert_run(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &NewRun<'_>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO script_runs (run_id, tenant_id, device_id, script_id, script_version, sha256, trigger,
                command_id, job_id, args, run_as, state, requested_by, approved_by)
         VALUES ($1, $2, $3, $4, $5, $6, 'manual', $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(r.run_id)
    .bind(tenant_id)
    .bind(r.device_id)
    .bind(r.script_id)
    .bind(r.script_version)
    .bind(r.sha256)
    .bind(r.command_id)
    .bind(r.job_id)
    .bind(r.args)
    .bind(r.run_as)
    .bind(r.state)
    .bind(r.requested_by)
    .bind(r.approved_by)
    .execute(conn)
    .await?;
    Ok(())
}

/// A run waiting for approval gets its command once approved.
pub async fn approve_run(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    run_id: Uuid,
    command_id: Uuid,
    actor: &str,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE script_runs SET state = 'queued', command_id = $3, approved_by = $4
          WHERE tenant_id = $1 AND run_id = $2 AND state = 'pending_approval'",
    )
    .bind(tenant_id)
    .bind(run_id)
    .bind(command_id)
    .bind(actor)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

pub async fn cancel_run(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    run_id: Uuid,
    actor: &str,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE script_runs SET state = 'cancelled', finished_at = now(), detail = 'cancelled by ' || $3
          WHERE tenant_id = $1 AND run_id = $2 AND state = 'pending_approval'",
    )
    .bind(tenant_id)
    .bind(run_id)
    .bind(actor)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

pub async fn run(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    run_id: Uuid,
) -> sqlx::Result<Option<Run>> {
    sqlx::query_as(&format!(
        "SELECT {RUN_COLS} FROM script_runs r WHERE r.tenant_id = $1 AND r.run_id = $2"
    ))
    .bind(tenant_id)
    .bind(run_id)
    .fetch_optional(conn)
    .await
}

#[derive(Debug, Default, Clone)]
pub struct RunFilter {
    pub device_id: Option<Uuid>,
    pub script_id: Option<Uuid>,
    pub job_id: Option<Uuid>,
    pub state: Option<String>,
    /// Device-group scope of the caller: only devices in these groups (`None` = all).
    pub groups: Option<Vec<Uuid>>,
    pub before: Option<DateTime<Utc>>,
    pub limit: i64,
}

pub async fn runs(pool: &PgPool, tenant_id: Uuid, f: &RunFilter) -> sqlx::Result<Vec<Run>> {
    sqlx::query_as(&format!(
        "SELECT {RUN_COLS} FROM script_runs r
          WHERE r.tenant_id = $1
            AND ($2::uuid IS NULL OR r.device_id = $2)
            AND ($3::uuid IS NULL OR r.script_id = $3)
            AND ($4::uuid IS NULL OR r.job_id = $4)
            AND ($5::text IS NULL OR r.state = $5)
            AND ($6::uuid[] IS NULL OR r.device_id IN (SELECT id FROM devices WHERE device_group_id = ANY($6)))
            AND ($7::timestamptz IS NULL OR r.queued_at < $7)
          ORDER BY r.queued_at DESC LIMIT $8"
    ))
    .bind(tenant_id)
    .bind(f.device_id)
    .bind(f.script_id)
    .bind(f.job_id)
    .bind(&f.state)
    .bind(&f.groups)
    .bind(f.before)
    .bind(f.limit.clamp(1, 500))
    .fetch_all(pool)
    .await
}

/// Counts by state for a job or a script.
pub async fn counts(
    pool: &PgPool,
    tenant_id: Uuid,
    script_id: Option<Uuid>,
    job_id: Option<Uuid>,
) -> sqlx::Result<Vec<(String, i64)>> {
    sqlx::query_as(
        "SELECT state, count(*) FROM script_runs
          WHERE tenant_id = $1 AND ($2::uuid IS NULL OR script_id = $2) AND ($3::uuid IS NULL OR job_id = $3)
          GROUP BY state ORDER BY state",
    )
    .bind(tenant_id)
    .bind(script_id)
    .bind(job_id)
    .fetch_all(pool)
    .await
}

/// On-demand runs started by `actor`... in the last hour on one device (rate limit).
pub async fn recent_manual_runs(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM script_runs WHERE device_id = $1 AND trigger = 'manual'
            AND queued_at > now() - interval '1 hour'",
    )
    .bind(device_id)
    .fetch_one(conn)
    .await
}

/// What happened when a device reported a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    /// A new policy run, or a state that moved forward.
    Changed,
    /// Already known in this or a later state.
    Unchanged,
    /// Not this device's run, or a script of another tenant.
    Ignored,
}

/// Store a device's report of one run (`POST /device/v1/script-runs`). On-demand runs must
/// already exist for this device; policy runs are created on first report, only for scripts
/// of the device's tenant. Output (already sealed or not, see `sealed`) is stored once, with the
/// final state.
pub async fn store_report(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    r: &RunReport,
    output: Option<(bool, Option<String>, Option<String>)>,
) -> sqlx::Result<Stored> {
    let Ok(run_id) = Uuid::parse_str(&r.run_id) else {
        return Ok(Stored::Ignored);
    };
    let Ok(script_id) = Uuid::parse_str(&r.script_id) else {
        return Ok(Stored::Ignored);
    };
    let existing: Option<(Uuid, String)> =
        sqlx::query_as("SELECT device_id, state FROM script_runs WHERE run_id = $1 FOR UPDATE")
            .bind(run_id)
            .fetch_optional(&mut *conn)
            .await?;
    match existing {
        Some((dev, _)) if dev != device_id => return Ok(Stored::Ignored),
        Some((_, state)) => {
            let cur = RunState::parse(&state);
            // `pending_approval`/`cancelled` are server states the device never sees.
            if state == "cancelled" || state == "pending_approval" || !cur.may_move(r.state) {
                return Ok(Stored::Unchanged);
            }
        }
        None if r.trigger == mdm_core::scripts::Trigger::Manual => {
            // One command run for each signed-in user: the device makes a run id for every user
            // after the first; it joins the command's run (same script, job and requester).
            let Some(cid) = r
                .command_id
                .as_deref()
                .and_then(|c| Uuid::parse_str(c).ok())
            else {
                return Ok(Stored::Ignored);
            };
            let n = sqlx::query(
                "INSERT INTO script_runs (run_id, tenant_id, device_id, script_id, script_version, sha256,
                        trigger, command_id, job_id, args, run_as, state, requested_by, approved_by, queued_at)
                 SELECT $1, tenant_id, device_id, script_id, script_version, sha256, 'manual', command_id,
                        job_id, args, run_as, 'queued', requested_by, approved_by, $4
                   FROM script_runs
                  WHERE command_id = $2 AND device_id = $3 AND script_id = $5
                  ORDER BY queued_at LIMIT 1",
            )
            .bind(run_id)
            .bind(cid)
            .bind(device_id)
            .bind(r.queued_at)
            .bind(script_id)
            .execute(&mut *conn)
            .await?
            .rows_affected();
            if n == 0 {
                return Ok(Stored::Ignored);
            }
        }
        None => {
            let ours: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM scripts WHERE id = $1 AND tenant_id = $2)",
            )
            .bind(script_id)
            .bind(tenant_id)
            .fetch_one(&mut *conn)
            .await?;
            if !ours {
                return Ok(Stored::Ignored);
            }
            sqlx::query(
                "INSERT INTO script_runs (run_id, tenant_id, device_id, script_id, script_version, sha256,
                        trigger, state, queued_at, run_as)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 'queued', $8, $9)",
            )
            .bind(run_id)
            .bind(tenant_id)
            .bind(device_id)
            .bind(script_id)
            .bind(r.script_version as i32)
            .bind(&r.sha256)
            .bind(r.trigger.as_str())
            .bind(r.queued_at)
            .bind(if r.user.is_some() { "user" } else { "system" })
            .execute(&mut *conn)
            .await?;
        }
    }
    sqlx::query(
        "UPDATE script_runs SET state = $2, started_at = coalesce($3, started_at), finished_at = $4,
                exit_code = $5, stdout_bytes = $6, stderr_bytes = $7, stdout_truncated = $8,
                stderr_truncated = $9, detail = $10, user_id = coalesce($11, user_id),
                user_name = coalesce($12, user_name), reported_at = now()
          WHERE run_id = $1",
    )
    .bind(run_id)
    .bind(r.state.as_str())
    .bind(r.started_at)
    .bind(r.finished_at)
    .bind(r.exit_code)
    .bind(r.stdout_bytes as i64)
    .bind(r.stderr_bytes as i64)
    .bind(r.stdout_truncated)
    .bind(r.stderr_truncated)
    .bind(&r.detail)
    .bind(r.user.as_ref().map(|u| u.id.as_str()))
    .bind(r.user.as_ref().map(|u| u.name.as_str()))
    .execute(&mut *conn)
    .await?;
    if let Some((sealed, out, err)) = output {
        if r.state.is_final() && (out.is_some() || err.is_some()) {
            sqlx::query(
                "INSERT INTO script_run_output (run_id, tenant_id, sealed, stdout, stderr)
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (run_id) DO NOTHING",
            )
            .bind(run_id)
            .bind(tenant_id)
            .bind(sealed)
            .bind(out)
            .bind(err)
            .execute(&mut *conn)
            .await?;
        }
    }
    Ok(Stored::Changed)
}

/// A `run_script` ack whose status leaves no report behind (`unsupported`, `rejected`, or
/// `expired` by the outbox) finishes the run.
pub async fn finish_from_command(
    conn: &mut PgConnection,
    command_id: Uuid,
    state: RunState,
    detail: Option<&str>,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE script_runs SET state = $2, detail = coalesce($3, detail), finished_at = coalesce(finished_at, now())
          WHERE command_id = $1 AND state IN ('queued', 'held', 'running')",
    )
    .bind(command_id)
    .bind(state.as_str())
    .bind(detail)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Stored output of a run: (sealed, stdout, stderr).
pub async fn output(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    run_id: Uuid,
) -> sqlx::Result<Option<(bool, Option<String>, Option<String>)>> {
    sqlx::query_as(
        "SELECT sealed, stdout, stderr FROM script_run_output WHERE tenant_id = $1 AND run_id = $2",
    )
    .bind(tenant_id)
    .bind(run_id)
    .fetch_optional(conn)
    .await
}

/// Delete output older than `days` (the nightly cleanup). Returns the rows removed.
pub async fn prune_output(pool: &PgPool, tenant_id: Uuid, days: i64) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM script_run_output
          WHERE tenant_id = $1 AND stored_at < now() - make_interval(days => $2::int)",
    )
    .bind(tenant_id)
    .bind(days.clamp(1, 3650) as i32)
    .execute(pool)
    .await?
    .rows_affected())
}

/// AAD for sealing a run's output under the KEK.
pub fn output_aad(run_id: Uuid) -> String {
    format!("script-output:{run_id}")
}
