// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Remote commands and scripts (docs/design/remote-commands-and-scripts.md): the script library
//! with versions and two-admin approval, on-demand runs on a device or a group (signed
//! `run_script` commands), free commands, run history and output. Security path: every run is a
//! command-key signature over the body's SHA-256; approvals and runs are audited.

use crate::answers::Items;
use crate::rbac::{actor, grants};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use mdm_core::policy::CommandType;
use mdm_core::scripts::{self as core, Interpreter, RunAs, RunParams, ScriptRef, When};
use mdm_db::scripts::{self as db, NewRun, NewVersion};
use mdm_db::{apps, audit, devices};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

const MEDIA_TYPE: &str = "text/x-mydm-script";
const PLATFORMS: &[&str] = &["windows", "linux", "freebsd"];

async fn two_admin(st: &AppState) -> ApiResult<bool> {
    Ok(crate::settings::values(st).await?.bool("scripts.two_admin"))
}

/// The fields of a new version, shared by create, new version and free commands.
#[derive(Deserialize)]
pub struct VersionBody {
    /// The script text (UTF-8).
    body: String,
    #[serde(default)]
    interpreter: Option<String>,
    #[serde(default)]
    run_as: Option<RunAs>,
    #[serde(default)]
    timeout_secs: Option<u32>,
    #[serde(default)]
    output_limit_bytes: Option<u32>,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    note: Option<String>,
    /// Save even though the body looks like it holds a secret.
    #[serde(default)]
    confirm_secrets: bool,
}

struct Checked {
    interpreter: Interpreter,
    run_as: RunAs,
    timeout: u32,
    output: u32,
    args: Vec<String>,
    hints: Vec<&'static str>,
}

fn check_version(
    platform: &str,
    b: &VersionBody,
    prev: Option<&db::Version>,
) -> ApiResult<Checked> {
    let interpreter = match (&b.interpreter, prev) {
        (Some(i), _) => Interpreter::parse(i),
        (None, Some(p)) => Interpreter::parse(&p.interpreter),
        (None, None) => return Err(ApiError::BadRequest("`interpreter` is required".into())),
    };
    if !interpreter.available_on(platform) {
        return Err(ApiError::BadRequest(format!(
            "`interpreter` must be one of {} on {platform}",
            match platform {
                "windows" => "powershell, pwsh, cmd",
                _ => "sh, bash, python3",
            }
        )));
    }
    if b.body.trim().is_empty()
        || b.body.len() as u64 > core::MAX_BODY_BYTES
        || b.body.contains('\0')
    {
        return Err(ApiError::BadRequest(format!(
            "`body` must be 1-{} bytes of text",
            core::MAX_BODY_BYTES
        )));
    }
    let run_as = b
        .run_as
        .or_else(|| {
            prev.map(|p| {
                if p.run_as == "user" {
                    RunAs::User
                } else {
                    RunAs::System
                }
            })
        })
        .unwrap_or_default();
    if run_as == RunAs::Unknown {
        return Err(ApiError::BadRequest(
            "`run_as` must be system or user".into(),
        ));
    }
    let timeout = b
        .timeout_secs
        .or(prev.map(|p| p.timeout_secs as u32))
        .unwrap_or(core::DEFAULT_TIMEOUT_SECS);
    let output = b
        .output_limit_bytes
        .or(prev.map(|p| p.output_limit_bytes as u32))
        .unwrap_or(core::DEFAULT_OUTPUT_LIMIT);
    core::check_limits(timeout, output).map_err(ApiError::BadRequest)?;
    let args = match (&b.args, prev) {
        (Some(a), _) => a.clone(),
        (None, Some(p)) => serde_json::from_value(p.args.clone()).unwrap_or_default(),
        (None, None) => vec![],
    };
    core::check_args(&args).map_err(ApiError::BadRequest)?;
    check_len("note", b.note.as_deref(), 2000)?;
    let hints = core::secret_hints(&b.body);
    if !hints.is_empty() && !b.confirm_secrets {
        return Err(ApiError::Conflict(format!(
            "the script looks like it holds a secret ({}); scripts are stored and shown in plain text. \
             Remove it, or save again with confirm_secrets",
            hints.join(", ")
        )));
    }
    Ok(Checked {
        interpreter,
        run_as,
        timeout,
        output,
        args,
        hints,
    })
}

/// Store the body and add the version (inside `tx`).
async fn save_version(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    script_id: Uuid,
    b: &VersionBody,
    c: &Checked,
    force_pending: bool,
) -> ApiResult<db::Version> {
    let store = crate::apps::store(st)?;
    // PowerShell 5.1 reads a file without a BOM in the ANSI code page.
    let mut bytes = Vec::with_capacity(b.body.len() + 3);
    if matches!(c.interpreter, Interpreter::Powershell | Interpreter::Pwsh) {
        bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    bytes.extend_from_slice(b.body.as_bytes());
    let stored = store
        .put_bytes(&bytes, core::MAX_BODY_BYTES + 3)
        .await
        .map_err(crate::apps::content_err)?;
    let me = actor();
    apps::register_blob(
        &mut *tx,
        st.tenant_id,
        &stored.sha256,
        stored.size as i64,
        MEDIA_TYPE,
        Some(&format!("script.{}", c.interpreter.extension())),
        &me,
    )
    .await?;
    let pending = force_pending || two_admin(st).await?;
    let v = db::add_version(
        &mut *tx,
        st.tenant_id,
        script_id,
        &NewVersion {
            sha256: &stored.sha256,
            size: stored.size as i64,
            interpreter: c.interpreter.as_str(),
            run_as: c.run_as.as_str(),
            timeout_secs: c.timeout as i32,
            output_limit_bytes: c.output as i32,
            args: &json!(c.args),
            note: b.note.as_deref().unwrap_or(""),
            secret_hints: &json!(c.hints),
            created_by: &me,
            status: if pending {
                "pending_approval"
            } else {
                "approved"
            },
        },
    )
    .await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        &me,
        "script.version_created",
        &format!("script:{script_id}"),
        json!({"version": v.version, "sha256": v.sha256, "interpreter": v.interpreter,
               "run_as": v.run_as, "status": v.status, "secret_hints": c.hints}),
    )
    .await?;
    Ok(v)
}

#[derive(Serialize)]
pub struct CreatedScript {
    script: db::Script,
    version: db::Version,
}

#[derive(Deserialize)]
pub struct CreateScript {
    name: String,
    #[serde(default)]
    description: Option<String>,
    platform: String,
    #[serde(flatten)]
    version: VersionBody,
}

/// Add a script to the library, with its first version.
pub async fn create(
    State(st): State<AppState>,
    Json(b): Json<CreateScript>,
) -> ApiResult<(StatusCode, Json<CreatedScript>)> {
    let name = b.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("`name` is required".into()));
    }
    check_len("name", Some(name), 200)?;
    check_len("description", b.description.as_deref(), 2000)?;
    if !PLATFORMS.contains(&b.platform.as_str()) {
        return Err(ApiError::BadRequest(
            "`platform` must be windows, linux or freebsd (Android has no scripts)".into(),
        ));
    }
    let c = check_version(&b.platform, &b.version, None)?;
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let id = db::create(
        &mut tx,
        st.tenant_id,
        name,
        b.description.as_deref().unwrap_or(""),
        "library",
        &b.platform,
        &me,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "script.created",
        &format!("script:{id}"),
        json!({"name": name, "platform": b.platform}),
    )
    .await?;
    let v = save_version(&st, &mut tx, id, &b.version, &c, false).await?;
    let s = db::get(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedScript {
            script: s,
            version: v,
        }),
    ))
}

#[derive(Serialize)]
pub struct ScriptDetail {
    script: db::Script,
    /// Newest first.
    versions: Vec<db::Version>,
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    adhoc: bool,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    limit: Option<i64>,
}

/// Scripts in the library.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Items<db::Script>>> {
    let items = db::list(
        &st.pool,
        st.tenant_id,
        q.adhoc,
        q.archived,
        q.limit.unwrap_or(500).clamp(1, 1000),
    )
    .await?;
    Ok(Json(Items { items }))
}

/// One script with its versions.
pub async fn get(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ScriptDetail>> {
    let mut conn = st.pool.acquire().await?;
    let s = db::get(&mut conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let versions = db::versions(&mut *conn, st.tenant_id, id).await?;
    Ok(Json(ScriptDetail {
        script: s,
        versions,
    }))
}

#[derive(Serialize)]
pub struct PatchedScript {
    script: Option<db::Script>,
}

#[derive(Deserialize)]
pub struct PatchScript {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

/// Rename a script or change its description (the body changes through a new version).
pub async fn patch(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<PatchScript>,
) -> ApiResult<Json<PatchedScript>> {
    let name = b.name.as_deref().map(str::trim);
    if name.is_some_and(str::is_empty) {
        return Err(ApiError::BadRequest("`name` can't be empty".into()));
    }
    check_len("name", name, 200)?;
    check_len("description", b.description.as_deref(), 2000)?;
    let mut tx = st.pool.begin().await?;
    if !db::update_meta(&mut tx, st.tenant_id, id, name, b.description.as_deref()).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "script.updated",
        &format!("script:{id}"),
        json!({"name": name, "description": b.description}),
    )
    .await?;
    let s = db::get(&mut tx, st.tenant_id, id).await?;
    tx.commit().await?;
    Ok(Json(PatchedScript { script: s }))
}

/// Archive a script: no new runs; policies already published keep their signed copy.
pub async fn archive(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let me = actor();
    let mut tx = st.pool.begin().await?;
    if !db::archive(&mut tx, st.tenant_id, id, &me).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "script.archived",
        &format!("script:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Save a new version of a script.
pub async fn add_version(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<VersionBody>,
) -> ApiResult<(StatusCode, Json<db::Version>)> {
    let mut tx = st.pool.begin().await?;
    let s = db::get(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if s.archived_at.is_some() || s.kind != "library" {
        return Err(ApiError::Conflict(
            "the script is archived or a one-off command".into(),
        ));
    }
    let prev = match s.latest_version {
        Some(v) => db::version(&mut tx, st.tenant_id, id, v).await?,
        None => None,
    };
    let c = check_version(&s.platform, &b, prev.as_ref())?;
    let v = save_version(&st, &mut tx, id, &b, &c, false).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(v)))
}

async fn body_text(st: &AppState, sha256: &str) -> ApiResult<String> {
    let path = crate::apps::store(st)?
        .path(sha256)
        .ok_or(ApiError::NotFound)?;
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("reading script body {sha256}: {e}")))?;
    let bytes = bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF][..])
        .unwrap_or(&bytes);
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

#[derive(Serialize)]
pub struct VersionDetail {
    version: db::Version,
    /// The script's text.
    body: String,
}

/// One version, with its body.
pub async fn get_version(
    State(st): State<AppState>,
    Path((id, version)): Path<(Uuid, i32)>,
) -> ApiResult<Json<VersionDetail>> {
    let mut conn = st.pool.acquire().await?;
    let v = db::version(&mut conn, st.tenant_id, id, version)
        .await?
        .ok_or(ApiError::NotFound)?;
    let body = body_text(&st, &v.sha256).await?;
    Ok(Json(VersionDetail { version: v, body }))
}

#[derive(Serialize)]
pub struct Decided {
    script_id: Uuid,
    version: i32,
    /// `approved` or `rejected`.
    status: &'static str,
    /// Runs that waited for this approval and were sent now.
    runs_sent: usize,
}

#[derive(Serialize)]
pub struct PendingVersion {
    script: db::Script,
    version: db::Version,
}

#[derive(Deserialize, Default)]
pub struct Decision {
    #[serde(default)]
    note: Option<String>,
}

/// Approve a version waiting for a second admin. A one-off command's approval also sends its
/// waiting runs.
pub async fn approve(
    State(st): State<AppState>,
    Path((id, version)): Path<(Uuid, i32)>,
    body: Option<Json<Decision>>,
) -> ApiResult<Json<Decided>> {
    decide(st, id, version, true, body.map(|b| b.0).unwrap_or_default()).await
}

/// Reject a version waiting for approval. A one-off command's waiting runs are cancelled.
pub async fn reject(
    State(st): State<AppState>,
    Path((id, version)): Path<(Uuid, i32)>,
    body: Option<Json<Decision>>,
) -> ApiResult<Json<Decided>> {
    decide(
        st,
        id,
        version,
        false,
        body.map(|b| b.0).unwrap_or_default(),
    )
    .await
}

async fn decide(
    st: AppState,
    id: Uuid,
    version: i32,
    approve: bool,
    b: Decision,
) -> ApiResult<Json<Decided>> {
    check_len("note", b.note.as_deref(), 2000)?;
    if approve {
        crate::break_glass::refuse_as_second_admin(&st).await?;
    }
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let v = db::version(&mut tx, st.tenant_id, id, version)
        .await?
        .ok_or(ApiError::NotFound)?;
    if v.status != "pending_approval" {
        return Err(ApiError::Conflict(format!(
            "version {version} is {}, not waiting for approval",
            v.status
        )));
    }
    if approve && v.created_by == me {
        return Err(ApiError::Conflict(
            "you wrote this version: a different admin must approve it".into(),
        ));
    }
    db::decide(
        &mut tx,
        st.tenant_id,
        id,
        version,
        approve,
        &me,
        b.note.as_deref(),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        if approve {
            "script.version_approved"
        } else {
            "script.version_rejected"
        },
        &format!("script:{id}"),
        json!({"version": version, "sha256": v.sha256, "note": b.note}),
    )
    .await?;
    // Runs waiting for this version (one-off commands under two-admin approval).
    let waiting = sqlx::query_as::<_, (Uuid, Uuid, Value, String)>(
        "SELECT run_id, device_id, args, run_as FROM script_runs
          WHERE tenant_id = $1 AND script_id = $2 AND script_version = $3 AND state = 'pending_approval'",
    )
    .bind(st.tenant_id)
    .bind(id)
    .bind(version)
    .fetch_all(&mut *tx)
    .await?;
    let mut sent = 0;
    if approve && !waiting.is_empty() {
        let s = db::get(&mut tx, st.tenant_id, id)
            .await?
            .ok_or(ApiError::NotFound)?;
        let ttl = expiry_secs(&st).await?;
        for (run_id, device_id, args, run_as) in waiting {
            let params = RunParams {
                run_id: run_id.to_string(),
                script: script_ref(&s, &v),
                args: serde_json::from_value(args).unwrap_or_default(),
                run_as: if run_as == "user" {
                    RunAs::User
                } else {
                    RunAs::System
                },
                timeout_secs: v.timeout_secs as u32,
                output_limit_bytes: v.output_limit_bytes as u32,
                when: When::Now,
            };
            let cmd = crate::policy::issue_command(
                &st,
                &mut tx,
                device_id,
                CommandType::RunScript,
                &json!(params),
                ttl,
            )
            .await?;
            db::approve_run(&mut tx, st.tenant_id, run_id, cmd.id, &me).await?;
            sent += 1;
        }
    } else {
        for (run_id, ..) in waiting {
            db::cancel_run(&mut tx, st.tenant_id, run_id, &me).await?;
        }
    }
    tx.commit().await?;
    Ok(Json(Decided {
        script_id: id,
        version,
        status: if approve { "approved" } else { "rejected" },
        runs_sent: sent,
    }))
}

/// Versions waiting for a second admin.
pub async fn pending(State(st): State<AppState>) -> ApiResult<Json<Items<PendingVersion>>> {
    let items = db::pending(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|(script, version)| PendingVersion { script, version })
        .collect();
    Ok(Json(Items { items }))
}

fn script_ref(s: &db::Script, v: &db::Version) -> ScriptRef {
    ScriptRef {
        id: s.id.to_string(),
        version: v.version as u32,
        name: s.name.clone(),
        sha256: v.sha256.clone(),
        size: v.size as u64,
        interpreter: Interpreter::parse(&v.interpreter),
    }
}

async fn expiry_secs(st: &AppState) -> ApiResult<i64> {
    Ok(crate::settings::values(st)
        .await?
        .int("scripts.command_expiry_hours")
        .clamp(1, 168)
        * 3600)
}

/// A device of the group that gets no run.
#[derive(Serialize)]
pub struct SkippedDevice {
    device_id: Uuid,
    reason: String,
}

/// What happened for one device: a run (`run_id`, `command_id`, `state`), or `skipped` with the reason.
#[derive(Serialize)]
pub struct QueuedRun {
    device_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<Uuid>,
    /// The signed command; null while the run waits for approval.
    #[serde(skip_serializing_if = "Option::is_none")]
    command_id: Option<Option<Uuid>>,
    /// `queued` or `pending_approval`.
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skipped: Option<&'static str>,
}

#[derive(Serialize)]
pub struct StartedRuns {
    /// Set for a group: the job its runs belong to.
    job_id: Option<Uuid>,
    runs: Vec<QueuedRun>,
    /// Devices of the group on another platform.
    skipped: Vec<SkippedDevice>,
}

#[derive(Serialize)]
pub struct StartedCommand {
    /// The one-off script the command is kept as.
    script_id: Uuid,
    version: i32,
    /// `approved`, or `pending_approval` while a second admin must approve.
    status: String,
    job_id: Option<Uuid>,
    runs: Vec<QueuedRun>,
    skipped: Vec<SkippedDevice>,
}

/// Devices a run goes to: one device, or the active devices of a group with a matching
/// platform. Returns (targets, skipped with a reason).
async fn targets(
    st: &AppState,
    device_id: Option<Uuid>,
    group_id: Option<Uuid>,
    platform: &str,
) -> ApiResult<(Vec<Uuid>, Vec<SkippedDevice>)> {
    let scope = crate::rbac::scope();
    match (device_id, group_id) {
        (Some(d), None) => {
            let dev = devices::get(&st.pool, st.tenant_id, d)
                .await?
                .ok_or(ApiError::NotFound)?;
            if let Some(groups) = &scope {
                if !dev.device_group_id.is_some_and(|g| groups.contains(&g)) {
                    return Err(ApiError::NotFound);
                }
            }
            if dev.status == "retired" {
                return Err(ApiError::Conflict("device is retired".into()));
            }
            if dev.platform != platform {
                return Err(ApiError::BadRequest(format!(
                    "this is a {platform} script and the device runs {}",
                    dev.platform
                )));
            }
            Ok((vec![d], vec![]))
        }
        (None, Some(g)) => {
            if scope.as_ref().is_some_and(|s| !s.contains(&g)) {
                return Err(ApiError::NotFound);
            }
            let rows: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT id, platform FROM devices
                  WHERE tenant_id = $1 AND device_group_id = $2 AND status <> 'retired' ORDER BY id",
            )
            .bind(st.tenant_id)
            .bind(g)
            .fetch_all(&st.pool)
            .await?;
            let max = crate::settings::values(st)
                .await?
                .int("scripts.max_group_run_devices") as usize;
            let (ok, other): (Vec<_>, Vec<_>) = rows.into_iter().partition(|(_, p)| p == platform);
            if ok.is_empty() {
                return Err(ApiError::BadRequest(format!(
                    "the group has no active {platform} devices"
                )));
            }
            if ok.len() > max {
                return Err(ApiError::BadRequest(format!(
                    "the group has {} {platform} devices, more than scripts.max_group_run_devices ({max}); pick a smaller group",
                    ok.len()
                )));
            }
            let skipped = other
                .into_iter()
                .map(|(device_id, p)| SkippedDevice {
                    device_id,
                    reason: if p == "android" {
                        "scripts are not available on Android".to_string()
                    } else {
                        format!("the device runs {p}")
                    },
                })
                .collect();
            Ok((ok.into_iter().map(|(id, _)| id).collect(), skipped))
        }
        _ => Err(ApiError::BadRequest(
            "give exactly one of `device_id` or `group_id`".into(),
        )),
    }
}

/// Queue one run per target in `tx`: signed at once, or waiting for approval.
#[allow(clippy::too_many_arguments)]
async fn queue_runs(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    s: &db::Script,
    v: &db::Version,
    targets: &[Uuid],
    args: &[String],
    run_as: RunAs,
    timeout: u32,
    output: u32,
    when: When,
    group: bool,
) -> ApiResult<(Option<Uuid>, Vec<QueuedRun>)> {
    let me = actor();
    let waiting = v.status == "pending_approval";
    // A group run is one job, also when one device of the group matches.
    let job = group.then(Uuid::now_v7);
    let ttl = expiry_secs(st).await?;
    let per_hour = crate::settings::values(st)
        .await?
        .int("scripts.max_runs_per_device_hour");
    let mut runs = Vec::with_capacity(targets.len());
    for &device_id in targets {
        if db::recent_manual_runs(&mut *tx, device_id).await? >= per_hour {
            if targets.len() == 1 {
                return Err(ApiError::TooManyRequests(format!(
                    "this device already had {per_hour} on-demand runs in the last hour"
                )));
            }
            runs.push(QueuedRun {
                device_id,
                run_id: None,
                command_id: None,
                state: None,
                skipped: Some("too many runs in the last hour"),
            });
            continue;
        }
        let run_id = Uuid::now_v7();
        let command_id = if waiting {
            None
        } else {
            let params = RunParams {
                run_id: run_id.to_string(),
                script: script_ref(s, v),
                args: args.to_vec(),
                run_as,
                timeout_secs: timeout,
                output_limit_bytes: output,
                when,
            };
            Some(
                crate::policy::issue_command(
                    st,
                    &mut *tx,
                    device_id,
                    CommandType::RunScript,
                    &json!(params),
                    ttl,
                )
                .await?
                .id,
            )
        };
        db::insert_run(
            &mut *tx,
            st.tenant_id,
            &NewRun {
                run_id,
                device_id,
                script_id: s.id,
                script_version: v.version,
                sha256: &v.sha256,
                command_id,
                job_id: job,
                args: &json!(args),
                run_as: run_as.as_str(),
                state: if waiting {
                    "pending_approval"
                } else {
                    "queued"
                },
                requested_by: &me,
                approved_by: None,
            },
        )
        .await?;
        runs.push(QueuedRun {
            device_id,
            run_id: Some(run_id),
            command_id: Some(command_id),
            state: Some(if waiting {
                "pending_approval"
            } else {
                "queued"
            }),
            skipped: None,
        });
    }
    audit::append(
        &mut *tx,
        st.tenant_id,
        &me,
        "script.run_requested",
        &format!("script:{}", s.id),
        json!({"version": v.version, "sha256": v.sha256, "devices": targets.len(), "job_id": job,
               "args": args, "run_as": run_as.as_str(), "when": when,
               "waiting_for_approval": waiting}),
    )
    .await?;
    Ok((job, runs))
}

#[derive(Deserialize)]
pub struct RunBody {
    #[serde(default)]
    device_id: Option<Uuid>,
    #[serde(default)]
    group_id: Option<Uuid>,
    /// Default: the newest approved version.
    #[serde(default)]
    version: Option<i32>,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    run_as: Option<RunAs>,
    #[serde(default)]
    when: Option<When>,
    #[serde(default)]
    timeout_secs: Option<u32>,
    #[serde(default)]
    output_limit_bytes: Option<u32>,
}

/// Run an approved library script on one device or a group, now.
pub async fn run(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<RunBody>,
) -> ApiResult<(StatusCode, Json<StartedRuns>)> {
    crate::policy::signer(&st)?;
    let mut tx = st.pool.begin().await?;
    let s = db::get(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if s.archived_at.is_some() || s.kind != "library" {
        return Err(ApiError::Conflict(
            "the script is archived or a one-off command".into(),
        ));
    }
    let version = b
        .version
        .or(s.approved_version)
        .ok_or_else(|| ApiError::Conflict("the script has no approved version yet".into()))?;
    let v = db::version(&mut tx, st.tenant_id, id, version)
        .await?
        .ok_or(ApiError::NotFound)?;
    if v.status != "approved" {
        return Err(ApiError::Conflict(format!(
            "version {version} is {}: only approved versions run",
            v.status
        )));
    }
    let args = match b.args {
        Some(a) => a,
        None => serde_json::from_value(v.args.clone()).unwrap_or_default(),
    };
    core::check_args(&args).map_err(ApiError::BadRequest)?;
    let run_as = b.run_as.unwrap_or(if v.run_as == "user" {
        RunAs::User
    } else {
        RunAs::System
    });
    let when = b.when.unwrap_or_default();
    if run_as == RunAs::Unknown || when == When::Unknown {
        return Err(ApiError::BadRequest("unknown `run_as` or `when`".into()));
    }
    let timeout = b.timeout_secs.unwrap_or(v.timeout_secs as u32);
    let output = b.output_limit_bytes.unwrap_or(v.output_limit_bytes as u32);
    core::check_limits(timeout, output).map_err(ApiError::BadRequest)?;
    let (devs, skipped) = targets(&st, b.device_id, b.group_id, &s.platform).await?;
    let (job, runs) = queue_runs(
        &st,
        &mut tx,
        &s,
        &v,
        &devs,
        &args,
        run_as,
        timeout,
        output,
        when,
        b.group_id.is_some(),
    )
    .await?;
    tx.commit().await?;
    let status = if job.is_some() {
        StatusCode::ACCEPTED
    } else {
        StatusCode::CREATED
    };
    Ok((
        status,
        Json(StartedRuns {
            job_id: job,
            runs,
            skipped,
        }),
    ))
}

#[derive(Deserialize)]
pub struct CommandBody {
    #[serde(flatten)]
    version: VersionBody,
    #[serde(default)]
    when: Option<When>,
}

/// Type and run a free command on one device (kept as a one-off script version).
pub async fn device_command(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
    Json(b): Json<CommandBody>,
) -> ApiResult<(StatusCode, Json<StartedCommand>)> {
    adhoc(st, Some(device_id), None, b).await
}

/// Type and run a free command on every matching device of a group.
pub async fn group_command(
    State(st): State<AppState>,
    Path(group_id): Path<Uuid>,
    Json(b): Json<CommandBody>,
) -> ApiResult<(StatusCode, Json<StartedCommand>)> {
    adhoc(st, None, Some(group_id), b).await
}

async fn adhoc(
    st: AppState,
    device_id: Option<Uuid>,
    group_id: Option<Uuid>,
    b: CommandBody,
) -> ApiResult<(StatusCode, Json<StartedCommand>)> {
    crate::policy::signer(&st)?;
    if !crate::settings::values(&st)
        .await?
        .bool("scripts.adhoc_enabled")
    {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "free commands are turned off (scripts.adhoc_enabled); run a library script",
        });
    }
    // The platform comes from the target.
    let platform = match (device_id, group_id) {
        (Some(d), None) => {
            devices::get(&st.pool, st.tenant_id, d)
                .await?
                .ok_or(ApiError::NotFound)?
                .platform
        }
        (None, Some(_)) => {
            let i = b
                .version
                .interpreter
                .as_deref()
                .map(Interpreter::parse)
                .unwrap_or(Interpreter::Unknown);
            match i {
                Interpreter::Powershell | Interpreter::Pwsh | Interpreter::Cmd => "windows".into(),
                // sh, bash and python3 commands go to Linux devices; FreeBSD ones are typed on a
                // FreeBSD device or kept as a library script.
                _ => "linux".into(),
            }
        }
        _ => unreachable!("the routes give one target"),
    };
    if !PLATFORMS.contains(&platform.as_str()) {
        return Err(ApiError::BadRequest(
            "scripts are not available on Android".into(),
        ));
    }
    let c = check_version(&platform, &b.version, None)?;
    let when = b.when.unwrap_or_default();
    if when == When::Unknown {
        return Err(ApiError::BadRequest("unknown `when`".into()));
    }
    let (devs, skipped) = targets(&st, device_id, group_id, &platform).await?;
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let first_line: String = b
        .version
        .body
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .chars()
        .take(80)
        .collect();
    let id = db::create(
        &mut tx,
        st.tenant_id,
        &first_line,
        "",
        "adhoc",
        &platform,
        &me,
    )
    .await?;
    let v = save_version(&st, &mut tx, id, &b.version, &c, false).await?;
    let s = db::get(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let (job, runs) = queue_runs(
        &st,
        &mut tx,
        &s,
        &v,
        &devs,
        &c.args,
        c.run_as,
        c.timeout,
        c.output,
        when,
        group_id.is_some(),
    )
    .await?;
    tx.commit().await?;
    let status = if job.is_some() || v.status == "pending_approval" {
        StatusCode::ACCEPTED
    } else {
        StatusCode::CREATED
    };
    Ok((
        status,
        Json(StartedCommand {
            script_id: id,
            version: v.version,
            status: v.status,
            job_id: job,
            runs,
            skipped,
        }),
    ))
}

#[derive(Deserialize)]
pub struct RunsQuery {
    #[serde(default)]
    device_id: Option<Uuid>,
    #[serde(default)]
    script_id: Option<Uuid>,
    #[serde(default)]
    job_id: Option<Uuid>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    before: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    limit: Option<i64>,
}

#[derive(Serialize)]
pub struct RunList {
    items: Vec<db::Run>,
    /// Runs per state, when filtered by script or job.
    counts: Option<std::collections::BTreeMap<String, i64>>,
    /// Pass as `before` for the next page; null on the last one.
    next_before: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Serialize)]
pub struct RunDetail {
    run: db::Run,
    /// Only for callers with `script.view_output`, when output was kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    stdout: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stderr: Option<Option<String>>,
    /// `none kept` when the run has no stored output.
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<&'static str>,
}

/// Run history, newest first, filtered by device, script, group job or state.
pub async fn runs(
    State(st): State<AppState>,
    Query(q): Query<RunsQuery>,
) -> ApiResult<Json<RunList>> {
    check_len("state", q.state.as_deref(), 32)?;
    let f = db::RunFilter {
        device_id: q.device_id,
        script_id: q.script_id,
        job_id: q.job_id,
        state: q.state,
        groups: crate::rbac::scope(),
        before: q.before,
        limit: q.limit.unwrap_or(100),
    };
    let items = db::runs(&st.pool, st.tenant_id, &f).await?;
    let counts = if q.job_id.is_some() || q.script_id.is_some() {
        Some(
            db::counts(&st.pool, st.tenant_id, q.script_id, q.job_id)
                .await?
                .into_iter()
                .collect::<std::collections::BTreeMap<_, _>>(),
        )
    } else {
        None
    };
    let next = items
        .last()
        .filter(|_| items.len() as i64 == f.limit.clamp(1, 500))
        .map(|r| r.queued_at);
    Ok(Json(RunList {
        items,
        counts,
        next_before: next,
    }))
}

/// One run; its output is included for callers with `script.view_output` (and audited).
pub async fn get_run(
    State(st): State<AppState>,
    Path(run_id): Path<Uuid>,
) -> ApiResult<Json<RunDetail>> {
    let mut conn = st.pool.acquire().await?;
    let r = db::run(&mut conn, st.tenant_id, run_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    drop(conn);
    if let Some(groups) = crate::rbac::scope() {
        let dev = devices::get(&st.pool, st.tenant_id, r.device_id).await?;
        if !dev
            .and_then(|d| d.device_group_id)
            .is_some_and(|g| groups.contains(&g))
        {
            return Err(ApiError::NotFound);
        }
    }
    let (mut stdout, mut stderr, mut output) = (None, None, None);
    if grants("script.view_output") {
        let mut conn = st.pool.acquire().await?;
        if let Some((sealed, so, se)) = db::output(&mut conn, st.tenant_id, run_id).await? {
            let open = |v: Option<String>| -> ApiResult<Option<String>> {
                match (sealed, v) {
                    (_, None) => Ok(None),
                    (false, Some(t)) => Ok(Some(t)),
                    (true, Some(t)) => {
                        let kek = &st
                            .signer
                            .as_ref()
                            .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?
                            .kek;
                        let plain = kek.open(&db::output_aad(run_id), &t).map_err(|e| {
                            ApiError::Internal(anyhow::anyhow!("opening run output {run_id}: {e}"))
                        })?;
                        Ok(Some(String::from_utf8_lossy(&plain).into_owned()))
                    }
                }
            };
            stdout = Some(open(so)?);
            stderr = Some(open(se)?);
            audit::append(
                &mut conn,
                st.tenant_id,
                &actor(),
                "script.output_viewed",
                &format!("device:{}", r.device_id),
                json!({"run_id": run_id, "script_id": r.script_id}),
            )
            .await?;
        } else {
            output = Some("none kept");
        }
    }
    Ok(Json(RunDetail {
        run: r,
        stdout,
        stderr,
        output,
    }))
}

/// Cancel a run that still waits for approval.
pub async fn cancel_run(
    State(st): State<AppState>,
    Path(run_id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let me = actor();
    let mut tx = st.pool.begin().await?;
    if !db::cancel_run(&mut tx, st.tenant_id, run_id, &me).await? {
        return Err(ApiError::Conflict(
            "only a run waiting for approval can be cancelled; a queued run expires".into(),
        ));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "script.run_cancelled",
        &format!("run:{run_id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Publish-time fill for `mdm.script@1` (docs/design/remote-commands-and-scripts.md, "Through
/// policy"): the `script` object is always written from the library (never trusted from the
/// request), from the version given or the newest approved one, which must be approved (or an
/// approved one since retired, so republishing a policy doesn't fail). The setting id becomes the
/// script id. Callers in a request need `script.edit` to publish a policy holding scripts.
pub async fn stamp(st: &AppState, settings: &mut [mdm_core::policy::Setting]) -> ApiResult<()> {
    let mut conn = None;
    for s in settings.iter_mut() {
        if s.setting_type != core::SETTING_TYPE {
            continue;
        }
        if crate::rbac::PRINCIPAL.try_with(|_| ()).is_ok() && !grants("script.edit") {
            return Err(ApiError::Forbidden {
                code: "forbidden",
                message: "publishing a policy with scripts needs the script.edit permission",
            });
        }
        let id = s
            .value
            .pointer("/script/id")
            .and_then(Value::as_str)
            .and_then(|a| a.parse::<Uuid>().ok())
            .ok_or_else(|| {
                ApiError::BadRequest(format!(
                    "{} `{}`: script.id must name a library script",
                    s.setting_type, s.id
                ))
            })?;
        if conn.is_none() {
            conn = Some(st.pool.acquire().await?);
        }
        let c = conn.as_mut().expect("connection");
        let script = db::get(c, st.tenant_id, id)
            .await?
            .filter(|x| x.kind == "library")
            .ok_or_else(|| {
                ApiError::BadRequest(format!(
                    "{} `{}`: script {id} is not in the library",
                    s.setting_type, s.id
                ))
            })?;
        let asked = s
            .value
            .pointer("/script/version")
            .and_then(Value::as_i64)
            .map(|v| v as i32);
        let version = asked.or(script.approved_version).ok_or_else(|| {
            ApiError::BadRequest(format!(
                "{} `{}`: script {} has no approved version",
                s.setting_type, s.id, script.name
            ))
        })?;
        let v = db::version(c, st.tenant_id, id, version)
            .await?
            .filter(|v| v.status == "approved" || v.status == "retired")
            .ok_or_else(|| {
                ApiError::BadRequest(format!(
                    "{} `{}`: version {version} of {} is not approved",
                    s.setting_type, s.id, script.name
                ))
            })?;
        s.value["script"] = json!(script_ref(&script, &v));
        if s.id == "default" {
            s.id = id.to_string();
        }
        if s.id != id.to_string() {
            return Err(ApiError::BadRequest(format!(
                "{} `{}`: the setting id must be the script's id ({id})",
                s.setting_type, s.id
            )));
        }
        let parsed: core::ScriptSetting = serde_json::from_value(s.value.clone())
            .map_err(|e| ApiError::BadRequest(format!("{} `{}`: {e}", s.setting_type, s.id)))?;
        parsed
            .check()
            .map_err(|e| ApiError::BadRequest(format!("{} `{}`: {e}", s.setting_type, s.id)))?;
    }
    Ok(())
}
