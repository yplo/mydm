// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Remote commands and scripts on Windows, Linux and FreeBSD
//! (docs/design/remote-commands-and-scripts.md): the `run_script` command and the
//! `mdm.script@1` setting become runs in a book kept beside the state (`scripts/book.json`); a
//! watcher started by the service fires the triggers (once, startup, sign-in, schedule), starts
//! queued runs (at most four at a time, never the same script twice for the same user) and
//! records their results; the sync round fetches bodies by SHA-256 and sends results and the
//! commands' final acks. A run is written down as `running` before it starts, so a run found
//! `running` after a restart is reported failed and never started again.

use crate::net::Client;
use crate::plugins::{Applied, Plugin};
use crate::script_exec::{self as exec, Session};
use crate::sys::Sys;
use anyhow::Result;
use chrono::{DateTime, Local, NaiveDateTime, Utc};
use mdm_core::api::CommandResult;
use mdm_core::policy::{Command, CommandStatus, MergedPolicy, SettingState};
use mdm_core::scripts::{
    self as core, Compliance, Interpreter, ReportOutput, RunAs, RunParams, RunReport, RunState,
    RunUser, ScriptSetting, Trigger, When,
};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

static BOOK_LOCK: Mutex<()> = Mutex::new(());
static DIR: OnceLock<PathBuf> = OnceLock::new();
static WAKE: OnceLock<Arc<tokio::sync::Notify>> = OnceLock::new();
/// Runs started by this process (a `running` run not here was cut off by a restart).
static RUNNING: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// How often the watcher looks at triggers and the queue.
const TICK: Duration = Duration::from_secs(15);

/// The platform name scripts use (`windows`, `linux`, `freebsd`).
pub fn platform_name(sys: &dyn Sys) -> &'static str {
    if cfg!(target_os = "freebsd") {
        return "freebsd";
    }
    match sys.platform() {
        Platform::Windows => "windows",
        Platform::Linux => "linux",
        _ => "unknown",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionRec {
    pub key: String,
    pub user_id: String,
    pub user_name: String,
    /// uid on Unix, session id on Windows.
    pub num: u32,
}

impl SessionRec {
    fn of(s: &Session) -> Self {
        SessionRec {
            key: s.key.clone(),
            user_id: s.user_id.clone(),
            user_name: s.user_name.clone(),
            #[cfg(unix)]
            num: s.uid,
            #[cfg(windows)]
            num: s.session,
        }
    }
    fn session(&self) -> Session {
        Session {
            key: self.key.clone(),
            user_id: self.user_id.clone(),
            user_name: self.user_name.clone(),
            #[cfg(unix)]
            uid: self.num,
            #[cfg(windows)]
            session: self.num,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRec {
    pub report: RunReport,
    pub interpreter: Interpreter,
    pub size: u64,
    #[serde(default)]
    pub args: Vec<String>,
    pub run_as: RunAs,
    pub timeout_secs: u32,
    pub output_limit_bytes: u32,
    #[serde(default)]
    pub when: When,
    /// The person a user run is for, or who signed in (login runs as system).
    #[serde(default)]
    pub user: Option<SessionRec>,
    #[serde(default)]
    pub report_output: Option<ReportOutput>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub sent: bool,
    #[serde(default)]
    pub acked: bool,
    /// Wait before retrying a failed one-time run.
    #[serde(default)]
    pub retry_minutes: Option<u32>,
    /// `when: allowed`: since when the update schedule has held the run (its deferral limit
    /// counts from here).
    #[serde(default)]
    pub held_since: Option<DateTime<Utc>>,
}

impl RunRec {
    fn manual(&self) -> bool {
        self.report.trigger == Trigger::Manual
    }
    fn user_key(&self) -> String {
        self.user
            .as_ref()
            .filter(|_| self.run_as == RunAs::User)
            .map(|u| u.user_id.clone())
            .unwrap_or_else(|| "system".into())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OnceRec {
    pub version: u32,
    pub sha256: String,
    pub done: bool,
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub retry_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedRec {
    pub first_seen: NaiveDateTime,
    #[serde(default)]
    pub last: Option<NaiveDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastRun {
    pub state: RunState,
    #[serde(default)]
    pub exit_code: Option<i32>,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Book {
    /// Boot the startup trigger was last handled for, per script.
    #[serde(default)]
    pub boot: BTreeMap<String, u64>,
    /// Sign-ins already seen (only current ones are kept).
    #[serde(default)]
    pub sessions: BTreeSet<String>,
    #[serde(default)]
    pub sessions_known: bool,
    /// `script id|user key` → the one-time run's record.
    #[serde(default)]
    pub once: BTreeMap<String, OnceRec>,
    #[serde(default)]
    pub sched: BTreeMap<String, SchedRec>,
    /// Last finished policy run per script (for `compliance: last_run`).
    #[serde(default)]
    pub last: BTreeMap<String, LastRun>,
    #[serde(default)]
    pub runs: Vec<RunRec>,
}

fn book_path(dir: &Path) -> PathBuf {
    dir.join("scripts").join("book.json")
}
fn bodies(dir: &Path) -> PathBuf {
    dir.join("scripts").join("bodies")
}
fn body_path(dir: &Path, sha: &str, i: Interpreter) -> PathBuf {
    bodies(dir).join(format!("{sha}.{}", i.extension()))
}
fn runs_dir(dir: &Path) -> PathBuf {
    dir.join("runs")
}

fn load(dir: &Path) -> Book {
    std::fs::read(book_path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, b: &Book) -> Result<()> {
    crate::state::write_private(&book_path(dir), &serde_json::to_vec(b)?)
}

/// Read, change and save the book under the process-wide lock.
pub fn with_book<T>(dir: &Path, f: impl FnOnce(&mut Book) -> T) -> Result<T> {
    let _g = BOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut b = load(dir);
    let r = f(&mut b);
    save(dir, &b)?;
    Ok(r)
}

/// Where the plugin finds the book (set by the round, like app control's runtime).
pub fn runtime_for(dir: &Path) {
    let _ = DIR.set(dir.to_path_buf());
}

/// Wake the watcher (a command was queued, or a body arrived).
pub fn wake() {
    if let Some(w) = WAKE.get() {
        w.notify_one();
    }
}

fn new_report(
    script: &core::ScriptRef,
    trigger: Trigger,
    run_id: String,
    command_id: Option<String>,
    user: Option<&SessionRec>,
) -> RunReport {
    RunReport {
        run_id,
        script_id: script.id.clone(),
        script_version: script.version,
        sha256: script.sha256.clone(),
        trigger,
        command_id,
        user: user.map(|u| RunUser {
            id: u.user_id.clone(),
            name: u.user_name.clone(),
        }),
        state: RunState::Queued,
        queued_at: Utc::now(),
        started_at: None,
        finished_at: None,
        exit_code: None,
        stdout: None,
        stderr: None,
        stdout_truncated: false,
        stderr_truncated: false,
        stdout_bytes: 0,
        stderr_bytes: 0,
        detail: None,
    }
}

/// A `run_script` command: checked, then queued for the watcher. Acknowledged `pending` now and
/// `done`/`failed` once its result is with the server.
pub fn accept(dir: &Path, sys: &dyn Sys, c: &Command) -> (CommandStatus, String) {
    let p: RunParams = match serde_json::from_value(c.params.clone()) {
        Ok(p) => p,
        Err(e) => return (CommandStatus::Rejected, format!("bad parameters: {e}")),
    };
    if let Err(e) = p.check() {
        return (CommandStatus::Rejected, e);
    }
    let platform = platform_name(sys);
    if !p.script.interpreter.available_on(platform) {
        return (
            CommandStatus::Failed,
            format!(
                "{} scripts don't run on {platform}",
                p.script.interpreter.as_str()
            ),
        );
    }
    if p.script.interpreter == Interpreter::Cmd && !exec::cmd_safe(&p.args) {
        return (
            CommandStatus::Rejected,
            "cmd scripts take no arguments with cmd's special characters".into(),
        );
    }
    let users: Vec<SessionRec> = if p.run_as == RunAs::User {
        // One run per person, however many sessions they have open.
        let mut seen = BTreeSet::new();
        let s: Vec<SessionRec> = exec::sessions()
            .iter()
            .map(SessionRec::of)
            .filter(|s| seen.insert(s.user_id.clone()))
            .collect();
        if s.is_empty() {
            return (CommandStatus::Failed, "skipped: no user signed in".into());
        }
        s
    } else {
        vec![]
    };
    let make = |user: Option<&SessionRec>, n: usize| {
        let run_id = if n == 0 {
            p.run_id.clone()
        } else {
            // One run per signed-in user; the first keeps the server's run id.
            uuid::Uuid::now_v7().to_string()
        };
        RunRec {
            report: new_report(
                &p.script,
                Trigger::Manual,
                run_id,
                Some(c.command_id.to_string()),
                user,
            ),
            interpreter: p.script.interpreter,
            size: p.script.size,
            args: p.args.clone(),
            run_as: p.run_as,
            timeout_secs: p.timeout_secs,
            output_limit_bytes: p.output_limit_bytes,
            when: p.when,
            user: user.cloned(),
            report_output: Some(ReportOutput::All),
            expires_at: Some(c.expires_at),
            sent: false,
            acked: n > 0, // only the first run carries the command's ack
            retry_minutes: None,
            held_since: None,
        }
    };
    let recs: Vec<RunRec> = if users.is_empty() {
        vec![make(None, 0)]
    } else {
        users
            .iter()
            .enumerate()
            .map(|(n, u)| make(Some(u), n))
            .collect()
    };
    let n = recs.len();
    match with_book(dir, |b| {
        if b.runs.iter().any(|r| r.report.run_id == p.run_id) {
            return;
        }
        b.runs.extend(recs);
    }) {
        Ok(()) => {
            wake();
            (
                CommandStatus::Pending,
                if n > 1 {
                    format!("queued for {n} signed-in users")
                } else {
                    "queued".into()
                },
            )
        }
        Err(e) => (
            CommandStatus::Failed,
            format!("could not queue the run: {e:#}"),
        ),
    }
}

/// The `mdm.script@1` settings of a merged policy that this device can run.
pub fn settings(merged: &MergedPolicy, platform: &str) -> Vec<ScriptSetting> {
    merged
        .settings
        .iter()
        .filter(|m| m.setting.setting_type == core::SETTING_TYPE)
        .filter_map(|m| serde_json::from_value::<ScriptSetting>(m.setting.value.clone()).ok())
        .filter(|s| s.check().is_ok() && s.script.interpreter.available_on(platform))
        .collect()
}

fn boot_marker(sys: &dyn Sys) -> u64 {
    // Linux: the kernel's boot ID; elsewhere the boot time, to the minute (it is computed from
    // the uptime and may move by a second).
    if let Ok(id) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        let mut h = Sha256::new();
        h.update(id.trim());
        let d = h.finalize();
        return u64::from_be_bytes(d[..8].try_into().expect("8 bytes"));
    }
    sys.boot_time().unwrap_or(0) / 60
}

fn policy_run(s: &ScriptSetting, trigger: Trigger, user: Option<&SessionRec>) -> RunRec {
    let run_as = s.run_as.unwrap_or(RunAs::System);
    RunRec {
        report: new_report(
            &s.script,
            trigger,
            uuid::Uuid::now_v7().to_string(),
            None,
            user,
        ),
        interpreter: s.script.interpreter,
        size: s.script.size,
        args: s.args.clone().unwrap_or_default(),
        run_as,
        timeout_secs: s.timeout(),
        output_limit_bytes: s.output_limit(),
        when: s.when,
        user: user.cloned(),
        report_output: Some(s.report),
        expires_at: None,
        sent: false,
        acked: true,
        retry_minutes: Some(s.retry.every_minutes),
        held_since: None,
    }
}

/// Fire the triggers of the policy's scripts (pure apart from the book): queue runs.
pub fn fire(
    b: &mut Book,
    scripts: &[ScriptSetting],
    sessions: &[SessionRec],
    boot: u64,
    now: DateTime<Utc>,
    local: NaiveDateTime,
) {
    let busy = |b: &Book, id: &str, user: &str| {
        b.runs.iter().any(|r| {
            r.report.script_id == id
                && r.user_key() == user
                && matches!(
                    r.report.state,
                    RunState::Queued | RunState::Held | RunState::Running
                )
        })
    };
    // New sign-ins since the last look (none the first time: those were there before).
    let current: BTreeSet<String> = sessions.iter().map(|s| s.key.clone()).collect();
    let new_logins: Vec<&SessionRec> = if b.sessions_known {
        sessions
            .iter()
            .filter(|s| !b.sessions.contains(&s.key))
            .collect()
    } else {
        vec![]
    };
    b.sessions = current;
    b.sessions_known = true;

    let ids: BTreeSet<&str> = scripts.iter().map(|s| s.script.id.as_str()).collect();
    for s in scripts {
        let id = s.script.id.clone();
        let as_user = s.run_as == Some(RunAs::User);
        let targets: Vec<Option<&SessionRec>> = if as_user {
            sessions.iter().map(Some).collect()
        } else {
            vec![None]
        };
        // Startup: once per boot; a script first seen during a boot waits for the next.
        if s.triggers.contains(&Trigger::Startup) {
            match b.boot.get(&id) {
                Some(k) if *k == boot => {}
                Some(_) => {
                    b.boot.insert(id.clone(), boot);
                    if as_user {
                        // A user script at startup runs for whoever is signed in by then: it
                        // waits for the first sign-in through the login trigger instead.
                    } else if !busy(b, &id, "system") {
                        b.runs.push(policy_run(s, Trigger::Startup, None));
                    }
                }
                None => {
                    b.boot.insert(id.clone(), boot);
                }
            }
        }
        // Sign-in: each new session; as the user, or as system naming the user.
        if s.triggers.contains(&Trigger::Login) {
            for u in &new_logins {
                let key = if as_user {
                    u.user_id.clone()
                } else {
                    "system".into()
                };
                if !busy(b, &id, &key) {
                    b.runs.push(policy_run(s, Trigger::Login, Some(u)));
                }
            }
        }
        // Once: per version (with rerun_on_change), per user for user scripts; retries.
        if s.triggers.contains(&Trigger::Once) {
            for t in &targets {
                let ukey = t
                    .map(|u| u.user_id.clone())
                    .unwrap_or_else(|| "system".into());
                let k = format!("{id}|{ukey}");
                let rec = b.once.get(&k).cloned();
                let due = match &rec {
                    None => true,
                    Some(r) if r.version != s.script.version || r.sha256 != s.script.sha256 => {
                        s.rerun_on_change || !r.done
                    }
                    Some(r) if r.done => false,
                    Some(r) => {
                        r.failures > 0
                            && r.failures <= s.retry.count
                            && r.retry_at.is_none_or(|t| t <= now)
                    }
                };
                if due && !busy(b, &id, &ukey) {
                    let mut r = rec.unwrap_or_default();
                    if r.version != s.script.version || r.sha256 != s.script.sha256 {
                        r = OnceRec {
                            version: s.script.version,
                            sha256: s.script.sha256.clone(),
                            ..Default::default()
                        };
                    }
                    b.once.insert(k, r);
                    b.runs.push(policy_run(s, Trigger::Once, *t));
                }
            }
        }
        // Schedule (device local time); a missed slot runs once.
        if let (true, Some(sch)) = (s.triggers.contains(&Trigger::Schedule), &s.schedule) {
            let rec = b.sched.entry(id.clone()).or_insert(SchedRec {
                first_seen: local,
                last: None,
            });
            if sch.due(local, rec.last, rec.first_seen).is_some() {
                rec.last = Some(local);
                for t in &targets {
                    let ukey = t
                        .map(|u| u.user_id.clone())
                        .unwrap_or_else(|| "system".into());
                    if !busy(b, &id, &ukey) {
                        b.runs.push(policy_run(s, Trigger::Schedule, *t));
                    }
                }
            }
        }
    }
    // Forget scripts no longer assigned.
    b.boot.retain(|k, _| ids.contains(k.as_str()));
    b.sched.retain(|k, _| ids.contains(k.as_str()));
    b.once
        .retain(|k, _| ids.contains(k.split('|').next().unwrap_or("")));
    b.last.retain(|k, _| ids.contains(k.as_str()));
    // Policy runs still waiting for a script that was removed are skipped, also those the update
    // schedule holds: they would run a script nobody assigns any more.
    for r in b.runs.iter_mut().filter(|r| {
        !r.manual()
            && matches!(r.report.state, RunState::Queued | RunState::Held)
            && !ids.contains(r.report.script_id.as_str())
    }) {
        finish_state(
            r,
            RunState::Skipped,
            Some("the script is no longer assigned".into()),
        );
    }
}

fn finish_state(r: &mut RunRec, state: RunState, detail: Option<String>) {
    r.report.state = state;
    r.report.finished_at = Some(Utc::now());
    if detail.is_some() {
        r.report.detail = detail.map(|d| d.chars().take(core::MAX_DETAIL_CHARS).collect());
    }
}

/// What happened to a finished policy run, for once/retry and compliance.
fn settle_policy(b: &mut Book, r: &RunRec) {
    if r.manual() {
        return;
    }
    b.last.insert(
        r.report.script_id.clone(),
        LastRun {
            state: r.report.state,
            exit_code: r.report.exit_code,
            at: r.report.finished_at.unwrap_or_else(Utc::now),
        },
    );
    if r.report.trigger == Trigger::Once {
        let k = format!("{}|{}", r.report.script_id, r.user_key());
        if let Some(o) = b.once.get_mut(&k) {
            if r.report.state == RunState::Succeeded {
                o.done = true;
            } else {
                o.failures += 1;
                o.retry_at = Some(
                    Utc::now()
                        + chrono::Duration::minutes(i64::from(r.retry_minutes.unwrap_or(60))),
                );
                // Past the retries: done for this version (failed), until it changes.
                o.done = false;
            }
        }
    }
}

fn sha256_file(p: &Path) -> Option<(String, u64)> {
    let data = std::fs::read(p).ok()?;
    Some((hex::encode(Sha256::digest(&data)), data.len() as u64))
}

/// One run, on a blocking thread: stage, verify, run, record.
fn execute(dir: &Path, rec: RunRec, device_id: String) {
    let run_id = rec.report.run_id.clone();
    let body = body_path(dir, &rec.report.sha256, rec.interpreter);
    let user_run = rec.run_as == RunAs::User && rec.user.is_some();
    let base = if user_run {
        exec::user_runs_root(&runs_dir(dir)).map_err(|e| format!("preparing the run folder: {e}"))
    } else {
        Ok(runs_dir(dir))
    };
    let folder = base
        .as_ref()
        .map(|b| b.join(&run_id))
        .unwrap_or_else(|_| runs_dir(dir).join(&run_id));
    let file = folder.join(format!("script.{}", rec.interpreter.extension()));
    let result = (|| -> Result<exec::Outcome, String> {
        base.clone()?;
        let data = std::fs::read(&body).map_err(|e| format!("script body not available: {e}"))?;
        crate::state::write_private(&file, &data).map_err(|e| format!("staging: {e:#}"))?;
        // Checked again on the staged copy, right before it runs.
        match sha256_file(&file) {
            Some((h, n)) if h == rec.report.sha256 && n == rec.size => {}
            _ => return Err("REJECT:the script body doesn't match its signed hash".into()),
        }
        let user = rec
            .user
            .as_ref()
            .filter(|_| rec.run_as == RunAs::User)
            .map(SessionRec::session);
        if let Some(u) = &user {
            exec::hand_to(u, &folder, &file)
                .map_err(|e| format!("preparing the run folder: {e}"))?;
        }
        let mut env = vec![
            ("MYDM_RUN_ID".to_string(), run_id.clone()),
            ("MYDM_SCRIPT_ID".into(), rec.report.script_id.clone()),
            (
                "MYDM_SCRIPT_VERSION".into(),
                rec.report.script_version.to_string(),
            ),
            ("MYDM_TRIGGER".into(), rec.report.trigger.as_str().into()),
            ("MYDM_DEVICE_ID".into(), device_id.clone()),
        ];
        if let Some(u) = &rec.user {
            env.push(("MYDM_USER".into(), u.user_name.clone()));
        }
        Ok(exec::execute(&exec::Spec {
            interpreter: rec.interpreter,
            file: &file,
            args: &rec.args,
            env,
            user: user.as_ref(),
            workdir: &folder,
            timeout: Duration::from_secs(u64::from(rec.timeout_secs)),
            output_limit: rec.output_limit_bytes,
        }))
    })();
    let _ = std::fs::remove_dir_all(&folder);
    let _ = with_book(dir, |b| {
        let Some(r) = b.runs.iter_mut().find(|r| r.report.run_id == run_id) else {
            return;
        };
        match result {
            Err(e) if e.starts_with("REJECT:") => finish_state(
                r,
                RunState::Rejected,
                Some(e.trim_start_matches("REJECT:").into()),
            ),
            Err(e) => finish_state(r, RunState::Failed, Some(e)),
            Ok(o) => {
                let state = if let Some(e) = &o.error {
                    r.report.detail = Some(e.chars().take(core::MAX_DETAIL_CHARS).collect());
                    RunState::Failed
                } else if o.timed_out {
                    RunState::TimedOut
                } else if o.exit_code == Some(0) {
                    RunState::Succeeded
                } else {
                    RunState::Failed
                };
                let keep = match r.report_output {
                    Some(ReportOutput::All) | None => true,
                    Some(ReportOutput::Failures) => state != RunState::Succeeded,
                    _ => false,
                };
                let (so, so_cut, so_n) = o.stdout.finish();
                let (se, se_cut, se_n) = o.stderr.finish();
                r.report.exit_code = o.exit_code;
                r.report.stdout_bytes = so_n;
                r.report.stderr_bytes = se_n;
                r.report.stdout_truncated = so_cut;
                r.report.stderr_truncated = se_cut;
                if keep {
                    r.report.stdout = Some(so);
                    r.report.stderr = Some(se);
                }
                finish_state(r, state, None);
            }
        }
        let r = r.clone();
        settle_policy(b, &r);
    });
    RUNNING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&run_id);
}

/// `when: allowed` (docs/design/remote-commands-and-scripts.md, "Quiet hours"): asks the device's
/// update schedule (`mdm.update_schedule@1`) whether the run may start now. The script opts in
/// itself, so the schedule's `applies_to` doesn't matter. Held: the run waits as `held` with the
/// reason, until the schedule allows it or its longest deferral has passed. No schedule: now.
fn may_start(
    r: &mut RunRec,
    schedule: Option<&mdm_core::update_schedule::Schedule>,
    act: &mdm_core::update_schedule::Activity,
    now: DateTime<Utc>,
    local_minute: u32,
) -> bool {
    // A clock set back: the run never waits longer than the limit from now.
    let since = r.held_since.map(|t| t.min(now));
    let d =
        mdm_core::update_schedule::decide_opted_in(schedule, false, since, now, local_minute, act);
    if !d.goes() {
        r.held_since = Some(since.unwrap_or(now));
        r.report.state = RunState::Held;
        r.report.detail = d.detail();
        return false;
    }
    if let Some(t) = since {
        let waited = (now - t).num_minutes().max(0);
        r.report.detail = Some(match d {
            mdm_core::update_schedule::Decision::Deadline => {
                format!("held by the update schedule for {waited} min; ran at its deferral limit")
            }
            _ => format!("held by the update schedule for {waited} min"),
        });
    }
    true
}

/// Delete what runs left behind when the agent was stopped or restarted in the middle of one, or
/// when a file was still in use. In the agent's own folder that is every run that isn't running
/// now; in `user_root` (shared, `/var/tmp/mydm-runs`) only runs in this agent's book.
fn sweep(own: &Path, user_root: Option<&Path>, book: &Book, running: &BTreeSet<String>) {
    for e in std::fs::read_dir(own).into_iter().flatten().flatten() {
        if !running.contains(e.file_name().to_string_lossy().as_ref()) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
    let Some(root) = user_root else { return };
    for r in &book.runs {
        let id = &r.report.run_id;
        // A run ID names a folder here only when it is one (never `..` or a path).
        if uuid::Uuid::parse_str(id).is_ok() && !running.contains(id) {
            let _ = std::fs::remove_dir_all(root.join(id));
        }
    }
}

/// One look at the triggers and the queue. Returns how many runs it started.
pub fn tick(dir: &Path, sys: &dyn Sys) -> usize {
    let store = crate::state::Store::new(dir.to_path_buf());
    let Ok(Some(st)) = store.load() else {
        return 0;
    };
    let platform = platform_name(sys);
    let merged = crate::agent::held_merged(&st, sys.platform());
    let scripts = settings(&merged, platform);
    let sessions: Vec<SessionRec> = exec::sessions().iter().map(SessionRec::of).collect();
    let boot = boot_marker(sys);
    let now = Utc::now();
    let schedule = crate::schedule::schedule(&merged);
    let minute = crate::schedule::local_minute();
    // What the user is doing is read only when a `when: allowed` run waits on a schedule.
    let mut activity: Option<mdm_core::update_schedule::Activity> = None;
    let starts = with_book(dir, |b| {
        fire(
            b,
            &scripts,
            &sessions,
            boot,
            now,
            Local::now().naive_local(),
        );
        let running_here = RUNNING.lock().unwrap_or_else(|e| e.into_inner()).clone();
        // Runs cut off by a restart: failed, never started again.
        let mut cut = vec![];
        for r in b.runs.iter_mut().filter(|r| {
            r.report.state == RunState::Running && !running_here.contains(&r.report.run_id)
        }) {
            finish_state(
                r,
                RunState::Failed,
                Some("the agent restarted during the run".into()),
            );
            cut.push(r.clone());
        }
        for r in &cut {
            settle_policy(b, r);
        }
        let user_root = Path::new("/var/tmp/mydm-runs");
        let shared = cfg!(unix) && user_root.is_dir();
        sweep(
            &runs_dir(dir),
            shared.then_some(user_root),
            b,
            &running_here,
        );
        // Expired on-demand runs.
        for r in b.runs.iter_mut().filter(|r| {
            matches!(r.report.state, RunState::Queued | RunState::Held)
                && r.expires_at.is_some_and(|e| e < now)
        }) {
            finish_state(
                r,
                RunState::Expired,
                Some("expired before it could run".into()),
            );
        }
        // User runs whose session ended before they started: moved to another session of the
        // same person, or skipped when the person signed out.
        let live: BTreeSet<&str> = sessions.iter().map(|s| s.key.as_str()).collect();
        for r in b.runs.iter_mut().filter(|r| {
            matches!(r.report.state, RunState::Queued | RunState::Held)
                && r.run_as == RunAs::User
                && r.user
                    .as_ref()
                    .is_some_and(|u| !live.contains(u.key.as_str()))
        }) {
            let id = r
                .user
                .as_ref()
                .map(|u| u.user_id.clone())
                .unwrap_or_default();
            match sessions.iter().find(|s| s.user_id == id) {
                Some(s) => r.user = Some(s.clone()),
                None => finish_state(r, RunState::Skipped, Some("the user signed out".into())),
            }
        }
        // Start what can start.
        let mut running = b
            .runs
            .iter()
            .filter(|r| r.report.state == RunState::Running)
            .count();
        let mut starts = vec![];
        let mut active: BTreeSet<(String, String)> = b
            .runs
            .iter()
            .filter(|r| r.report.state == RunState::Running)
            .map(|r| (r.report.script_id.clone(), r.user_key()))
            .collect();
        for r in b.runs.iter_mut() {
            if running >= core::MAX_PARALLEL_RUNS {
                break;
            }
            if !matches!(r.report.state, RunState::Queued | RunState::Held) {
                continue;
            }
            if !body_path(dir, &r.report.sha256, r.interpreter).exists() {
                continue; // the round fetches it
            }
            let key = (r.report.script_id.clone(), r.user_key());
            if active.contains(&key) {
                continue;
            }
            if r.when == When::Allowed {
                let act = match (&schedule, &activity) {
                    (None, _) => mdm_core::update_schedule::Activity::default(),
                    (Some(_), Some(a)) => a.clone(),
                    (Some(_), None) => activity.insert(crate::schedule::activity(sys)).clone(),
                };
                if !may_start(r, schedule.as_ref(), &act, now, minute) {
                    continue;
                }
            }
            r.report.state = RunState::Running;
            r.report.started_at = Some(Utc::now());
            active.insert(key);
            running += 1;
            starts.push(r.clone());
        }
        starts
    })
    .unwrap_or_default();
    let n = starts.len();
    for r in starts {
        RUNNING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(r.report.run_id.clone());
        let d = dir.to_path_buf();
        let device = st.device_id.to_string();
        std::thread::spawn(move || {
            execute(&d, r, device);
            // Results go to the server at the next round: ask for one now.
            crate::scripts::nudge_round();
        });
    }
    n
}

static ROUND: OnceLock<Arc<tokio::sync::Notify>> = OnceLock::new();

fn nudge_round() {
    if let Some(n) = ROUND.get() {
        n.notify_one();
    }
}

/// The watcher: triggers and the queue every [`TICK`], or at once when woken. `round` is the
/// service's nudge, used to send results as soon as a run ends.
pub async fn watch(dir: PathBuf, round: Arc<tokio::sync::Notify>) {
    let wake = WAKE
        .get_or_init(|| Arc::new(tokio::sync::Notify::new()))
        .clone();
    let _ = ROUND.set(round);
    runtime_for(&dir);
    loop {
        let d = dir.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let os = crate::sys::OsSys::new();
            tick(&d, &os)
        })
        .await;
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = wake.notified() => {}
        }
    }
}

/// Download the bodies queued runs and assigned scripts need; drop the ones nothing needs.
pub async fn fetch(
    client: &Client,
    dir: &Path,
    merged: Option<&MergedPolicy>,
    platform: &str,
) -> Vec<String> {
    let mut want: BTreeMap<String, (Interpreter, u64)> = BTreeMap::new();
    if let Some(m) = merged {
        for s in settings(m, platform) {
            want.insert(
                s.script.sha256.clone(),
                (s.script.interpreter, s.script.size),
            );
        }
    }
    let _g = BOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let book = load(dir);
    drop(_g);
    for r in book.runs.iter().filter(|r| !r.report.state.is_final()) {
        want.insert(r.report.sha256.clone(), (r.interpreter, r.size));
    }
    let mut problems = vec![];
    let mut got = false;
    for (sha, (i, size)) in &want {
        let file = body_path(dir, sha, *i);
        if file.exists() {
            continue;
        }
        if *size > core::MAX_BODY_BYTES + 3 {
            problems.push(format!("script {sha}: too large"));
            continue;
        }
        match crate::content::download(client, &file, sha).await {
            Ok(()) => got = true,
            Err(e) => problems.push(format!("script {sha}: {e:#}")),
        }
    }
    if let Ok(rd) = std::fs::read_dir(bodies(dir)) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let sha = name.split('.').next().unwrap_or("");
            if !want.contains_key(sha) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    if got {
        wake();
    }
    problems
}

#[derive(Serialize)]
struct RunsRequest<'a> {
    runs: Vec<&'a RunReport>,
}

/// Send finished runs to the server; returns the final acks of on-demand runs now reported
/// (send them, then call [`acked`]).
pub async fn upload(client: &Client, dir: &Path) -> (Vec<CommandResult>, Vec<String>) {
    let mut problems = vec![];
    let pending: Vec<RunRec> = {
        let _g = BOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        load(dir)
            .runs
            .into_iter()
            .filter(|r| r.report.state.is_final() && !r.sent)
            .collect()
    };
    let mut sent: BTreeSet<String> = BTreeSet::new();
    let mut old_server = false;
    for chunk in pending.chunks(core::MAX_RUNS_PER_CALL) {
        let body = RunsRequest {
            runs: chunk.iter().map(|r| &r.report).collect(),
        };
        match client.post("/device/v1/script-runs", &body).await {
            Ok(r) if r.status == reqwest::StatusCode::NOT_FOUND => {
                // An older server: the summary goes into the ack; output is dropped.
                old_server = true;
                sent.extend(chunk.iter().map(|r| r.report.run_id.clone()));
            }
            Ok(r) => match r.ok() {
                Ok(_) => sent.extend(chunk.iter().map(|r| r.report.run_id.clone())),
                Err(e) => {
                    problems.push(format!("script results: {e:#}"));
                    break;
                }
            },
            Err(e) => {
                problems.push(format!("script results: {e:#}"));
                break;
            }
        }
    }
    let acks = with_book(dir, |b| {
        let mut acks = vec![];
        for r in b.runs.iter_mut() {
            if sent.contains(&r.report.run_id) {
                r.sent = true;
            }
            if r.sent && !r.acked && r.manual() {
                if let Some(cid) = r.report.command_id.as_deref().and_then(|c| c.parse().ok()) {
                    let status = match r.report.state {
                        RunState::Succeeded => CommandStatus::Done,
                        RunState::Rejected => CommandStatus::Rejected,
                        _ => CommandStatus::Failed,
                    };
                    let mut detail = r.report.summary();
                    if old_server {
                        detail.push_str(
                            " (output not kept: the server is too old for script results)",
                        );
                    }
                    acks.push(crate::sync::result(cid, status, &detail, Utc::now()));
                }
            }
        }
        // Over the limits: oldest finished results are dropped.
        let mut unsent: Vec<usize> = (0..b.runs.len())
            .filter(|i| b.runs[*i].report.state.is_final() && !b.runs[*i].sent)
            .collect();
        let mut bytes: usize = unsent
            .iter()
            .map(|i| {
                let r = &b.runs[*i].report;
                r.stdout.as_ref().map_or(0, String::len) + r.stderr.as_ref().map_or(0, String::len)
            })
            .sum();
        while unsent.len() > core::MAX_UNSENT_RUNS || bytes > core::MAX_UNSENT_BYTES {
            let i = unsent.remove(0);
            let r = &mut b.runs[i];
            bytes = bytes.saturating_sub(
                r.report.stdout.as_ref().map_or(0, String::len)
                    + r.report.stderr.as_ref().map_or(0, String::len),
            );
            r.report.stdout = None;
            r.report.stderr = None;
            r.sent = true;
        }
        b.runs.retain(|r| !(r.sent && r.acked));
        acks
    })
    .unwrap_or_default();
    (acks, problems)
}

/// The acks [`upload`] returned reached the server.
pub fn acked(dir: &Path, acks: &[CommandResult]) {
    let ids: BTreeSet<String> = acks.iter().map(|a| a.command_id.to_string()).collect();
    let _ = with_book(dir, |b| {
        for r in b.runs.iter_mut() {
            if r.report
                .command_id
                .as_ref()
                .is_some_and(|c| ids.contains(c))
            {
                r.acked = true;
            }
        }
        b.runs.retain(|r| !(r.sent && r.acked));
    });
}

/// `mdm.script@1`: compliant once the device holds the script; with `compliance: last_run`,
/// failed while the last run failed. The runs themselves come from the watcher.
pub struct ScriptPlugin;

impl Plugin for ScriptPlugin {
    fn name(&self) -> &'static str {
        "mdm.script"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, _prev: Option<&Value>) -> Applied {
        let s: ScriptSetting = match serde_json::from_value(value.clone()) {
            Ok(s) => s,
            Err(e) => return Applied::failed(format!("invalid script setting: {e}"), None),
        };
        if let Err(e) = s.check() {
            return Applied::failed(e, None);
        }
        let platform = platform_name(sys);
        if !s.script.interpreter.available_on(platform) {
            return Applied::failed(
                format!(
                    "{} scripts don't run on {platform}",
                    s.script.interpreter.as_str()
                ),
                None,
            );
        }
        if let Err(e) = exec::interpreter_path(s.script.interpreter) {
            return Applied::failed(e.to_string(), None);
        }
        let last = DIR
            .get()
            .map(|d| {
                let _g = BOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                load(d).last.get(&s.script.id).cloned()
            })
            .unwrap_or(None);
        let detail = last.as_ref().map(|l| {
            format!(
                "last run {}{} at {}",
                l.state.as_str(),
                l.exit_code
                    .map(|c| format!(" (exit {c})"))
                    .unwrap_or_default(),
                l.at.format("%Y-%m-%d %H:%M UTC")
            )
        });
        let state = match (&s.compliance, &last) {
            (Compliance::LastRun, Some(l)) if l.state != RunState::Succeeded => {
                SettingState::Failed
            }
            _ => SettingState::Compliant,
        };
        Applied {
            state,
            detail,
            record: None,
        }
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}

#[allow(dead_code)]
fn _assert_send() {
    fn s<T: Send>() {}
    s::<RunRec>();
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;
    use serde_json::json;

    fn setting(triggers: &[&str], extra: Value) -> ScriptSetting {
        let mut v = json!({
            "script": {"id": "s1", "version": 1, "name": "x", "sha256": "a".repeat(64),
                       "size": 5, "interpreter": "sh"},
            "triggers": triggers,
        });
        if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
            for (k, x) in e {
                o.insert(k.clone(), x.clone());
            }
        }
        serde_json::from_value(v).unwrap()
    }

    fn user(key: &str) -> SessionRec {
        SessionRec {
            key: key.into(),
            user_id: "uid:1000".into(),
            user_name: "ann".into(),
            num: 1000,
        }
    }

    fn local(h: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2026, 12, 7)
            .unwrap()
            .and_hms_opt(h, 0, 0)
            .unwrap()
    }

    #[test]
    fn allowed_runs_wait_for_the_update_schedule() {
        use mdm_core::update_schedule::{week_minute, Activity, Schedule};
        let mut r = policy_run(
            &setting(&["startup"], json!({"when": "allowed"})),
            Trigger::Startup,
            None,
        );
        assert_eq!(r.when, When::Allowed);
        // Business hours that list no update kind in applies_to: the script opted in itself.
        let s = Schedule::from_value(&json!({
            "business_hours": [{"days": ["mon"], "start": "08:00", "end": "18:00"}],
            "applies_to": {"app_updates": false, "os_updates": false}}));
        let monday_0930 = week_minute(0, 9, 30);
        let now = DateTime::parse_from_rfc3339("2026-12-07T01:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let act = Activity::default();
        assert!(!may_start(&mut r, Some(&s), &act, now, monday_0930));
        assert_eq!(r.report.state, RunState::Held);
        assert_eq!(r.held_since, Some(now));
        assert!(r.report.detail.as_deref().unwrap().starts_with("held: "));
        // Still in business hours an hour later: the hold keeps its start.
        let later = now + chrono::Duration::hours(1);
        assert!(!may_start(&mut r, Some(&s), &act, later, monday_0930 + 60));
        assert_eq!(r.held_since, Some(now));
        // After business hours it goes, and says how long it waited.
        assert!(may_start(
            &mut r,
            Some(&s),
            &act,
            now + chrono::Duration::hours(9),
            week_minute(0, 18, 30)
        ));
        assert_eq!(
            r.report.detail.as_deref(),
            Some("held by the update schedule for 540 min")
        );
        // Past the longest deferral (72 h by default) it goes even in business hours.
        let mut r2 = r.clone();
        r2.held_since = Some(now);
        assert!(may_start(
            &mut r2,
            Some(&s),
            &act,
            now + chrono::Duration::hours(73),
            monday_0930
        ));
        assert!(r2.report.detail.unwrap().contains("deferral limit"));
        // No schedule on the device: now, nothing said.
        let mut r3 = policy_run(
            &setting(&["startup"], json!({"when": "allowed"})),
            Trigger::Startup,
            None,
        );
        assert!(may_start(&mut r3, None, &act, now, monday_0930));
        assert_eq!(r3.report.detail, None);
        assert_eq!(r3.held_since, None);
    }

    fn finish(b: &mut Book, state: RunState) {
        let mut r = b.runs.pop().unwrap();
        finish_state(&mut r, state, None);
        settle_policy(b, &r);
    }

    #[test]
    fn once_runs_once_per_version_and_retries() {
        let mut b = Book::default();
        let s = setting(
            &["once"],
            json!({"retry": {"count": 1, "every_minutes": 5}}),
        );
        let now = Utc::now();
        fire(&mut b, std::slice::from_ref(&s), &[], 1, now, local(9));
        assert_eq!(b.runs.len(), 1);
        fire(&mut b, std::slice::from_ref(&s), &[], 1, now, local(9));
        assert_eq!(b.runs.len(), 1, "not twice while queued");
        finish(&mut b, RunState::Failed);
        fire(&mut b, std::slice::from_ref(&s), &[], 1, now, local(9));
        assert!(b.runs.is_empty(), "the retry waits");
        fire(
            &mut b,
            std::slice::from_ref(&s),
            &[],
            1,
            now + chrono::Duration::minutes(6),
            local(9),
        );
        assert_eq!(b.runs.len(), 1, "one retry");
        finish(&mut b, RunState::Failed);
        fire(
            &mut b,
            std::slice::from_ref(&s),
            &[],
            1,
            now + chrono::Duration::hours(2),
            local(9),
        );
        assert!(b.runs.is_empty(), "retries used up");
        let mut s2 = s.clone();
        s2.script.version = 2;
        s2.script.sha256 = "b".repeat(64);
        fire(&mut b, &[s2.clone()], &[], 1, now, local(9));
        assert_eq!(b.runs.len(), 1, "a new version runs again");
        finish(&mut b, RunState::Succeeded);
        fire(&mut b, &[s2], &[], 1, now, local(9));
        assert!(b.runs.is_empty());
    }

    #[test]
    fn startup_runs_once_per_boot_not_at_first_sight() {
        let mut b = Book::default();
        let s = setting(&["startup"], json!({}));
        fire(
            &mut b,
            std::slice::from_ref(&s),
            &[],
            7,
            Utc::now(),
            local(9),
        );
        assert!(b.runs.is_empty(), "first seen during this boot");
        fire(
            &mut b,
            std::slice::from_ref(&s),
            &[],
            7,
            Utc::now(),
            local(9),
        );
        assert!(b.runs.is_empty());
        fire(
            &mut b,
            std::slice::from_ref(&s),
            &[],
            8,
            Utc::now(),
            local(9),
        );
        assert_eq!(b.runs.len(), 1, "next boot");
        assert_eq!(b.runs[0].report.trigger, Trigger::Startup);
        b.runs.clear();
        fire(&mut b, &[s], &[], 8, Utc::now(), local(9));
        assert!(b.runs.is_empty());
    }

    #[test]
    fn login_runs_for_new_sessions_only() {
        let mut b = Book::default();
        let s = setting(&["login"], json!({"run_as": "user"}));
        fire(
            &mut b,
            std::slice::from_ref(&s),
            &[user("a")],
            1,
            Utc::now(),
            local(9),
        );
        assert!(
            b.runs.is_empty(),
            "sessions there at first look don't count"
        );
        fire(
            &mut b,
            std::slice::from_ref(&s),
            &[user("a"), user("b")],
            1,
            Utc::now(),
            local(9),
        );
        assert_eq!(b.runs.len(), 1);
        assert_eq!(b.runs[0].user.as_ref().unwrap().key, "b");
        fire(
            &mut b,
            &[s],
            &[user("a"), user("b")],
            1,
            Utc::now(),
            local(9),
        );
        assert_eq!(b.runs.len(), 1);
    }

    #[test]
    fn schedule_and_removed_scripts() {
        let mut b = Book::default();
        let s = setting(&["schedule"], json!({"schedule": {"every_minutes": 60}}));
        fire(
            &mut b,
            std::slice::from_ref(&s),
            &[],
            1,
            Utc::now(),
            local(9),
        );
        assert_eq!(b.runs.len(), 1);
        b.runs[0].report.state = RunState::Succeeded;
        fire(
            &mut b,
            std::slice::from_ref(&s),
            &[],
            1,
            Utc::now(),
            local(9),
        );
        assert_eq!(b.runs.len(), 1);
        fire(
            &mut b,
            std::slice::from_ref(&s),
            &[],
            1,
            Utc::now(),
            local(10),
        );
        assert_eq!(b.runs.len(), 2);
        // Removed: queued policy runs are skipped and the records go.
        fire(&mut b, &[], &[], 1, Utc::now(), local(10));
        assert_eq!(b.runs[1].report.state, RunState::Skipped);
        assert!(b.sched.is_empty());
    }

    #[test]
    fn a_held_run_of_a_removed_script_is_skipped() {
        let mut b = Book::default();
        let s = setting(&["once"], json!({"when": "allowed"}));
        let now = Utc::now();
        fire(&mut b, std::slice::from_ref(&s), &[], 1, now, local(9));
        assert_eq!(b.runs.len(), 1);
        b.runs[0].report.state = RunState::Held;
        b.runs[0].held_since = Some(now);
        // Still assigned: it keeps waiting.
        fire(&mut b, std::slice::from_ref(&s), &[], 1, now, local(9));
        assert_eq!(b.runs[0].report.state, RunState::Held);
        // Taken out of the policy while the schedule holds it: it never runs.
        fire(&mut b, &[], &[], 1, now, local(10));
        assert_eq!(b.runs[0].report.state, RunState::Skipped);
        assert_eq!(
            b.runs[0].report.detail.as_deref(),
            Some("the script is no longer assigned")
        );
    }

    #[test]
    fn compliance_follows_the_last_run() {
        let d = std::env::temp_dir().join(format!("mydm-scripts-{}", uuid::Uuid::new_v4()));
        let _ = DIR.set(d.clone());
        let dir = DIR.get().unwrap().clone();
        with_book(&dir, |b| {
            b.last.insert(
                "s1".into(),
                LastRun {
                    state: RunState::Failed,
                    exit_code: Some(2),
                    at: Utc::now(),
                },
            );
        })
        .unwrap();
        let sys = crate::sys::OsSys::new();
        let v = json!({"script": {"id": "s1", "version": 1, "sha256": "a".repeat(64), "size": 5,
                       "interpreter": if cfg!(windows) { "powershell" } else { "sh" }},
                       "triggers": ["once"], "compliance": "last_run"});
        let a = ScriptPlugin.apply(&sys, "s1", &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("exit 2"));
        let mut v2 = v.clone();
        v2["compliance"] = json!("none");
        assert_eq!(
            ScriptPlugin.apply(&sys, "s1", &v2, None).state,
            SettingState::Compliant
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn leftovers_of_runs_are_deleted() {
        let d = std::env::temp_dir().join(format!("mydm-scripts-{}", uuid::Uuid::new_v4()));
        let (own, users) = (d.join("runs"), d.join("users"));
        let ids: Vec<String> = (0..4).map(|_| uuid::Uuid::now_v7().to_string()).collect();
        for f in [
            own.join(&ids[0]),
            own.join(&ids[1]),
            users.join(&ids[0]),
            users.join(&ids[2]),
            users.join(&ids[3]),
        ] {
            std::fs::create_dir_all(&f).unwrap();
            std::fs::write(f.join("script.sh"), "x").unwrap();
        }
        // 0 runs now, 1 and 2 were cut off, 3 is another agent's.
        let mut b = Book::default();
        for id in &ids[..3] {
            let s = setting(&["once"], json!({}));
            let mut r = policy_run(&s, Trigger::Once, None);
            r.report.run_id = id.clone();
            b.runs.push(r);
        }
        sweep(&own, Some(&users), &b, &BTreeSet::from([ids[0].clone()]));
        assert!(own.join(&ids[0]).join("script.sh").exists());
        assert!(!own.join(&ids[1]).exists());
        assert!(users.join(&ids[0]).exists());
        assert!(!users.join(&ids[2]).exists());
        assert!(users.join(&ids[3]).exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_command_becomes_a_queued_run() {
        let d = std::env::temp_dir().join(format!("mydm-scripts-{}", uuid::Uuid::new_v4()));
        let sys = crate::sys::OsSys::new();
        let interp = if cfg!(windows) { "powershell" } else { "sh" };
        let run_id = uuid::Uuid::now_v7();
        let c = Command {
            format: "command@1".into(),
            tenant_id: uuid::Uuid::nil(),
            device_id: uuid::Uuid::nil(),
            command_id: uuid::Uuid::now_v7(),
            command_type: mdm_core::policy::CommandType::RunScript,
            params: json!({"run_id": run_id.to_string(),
                           "script": {"id": "s9", "version": 1, "sha256": "c".repeat(64), "size": 4,
                                      "interpreter": interp}}),
            issued_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::hours(1),
        };
        let (st, _) = accept(&d, &sys, &c);
        assert_eq!(st, CommandStatus::Pending);
        let b = load(&d);
        assert_eq!(b.runs.len(), 1);
        assert_eq!(b.runs[0].report.run_id, run_id.to_string());
        assert!(!b.runs[0].acked);
        // Wrong interpreter for this platform: failed at once.
        let mut c2 = c.clone();
        c2.params["script"]["interpreter"] = json!(if cfg!(windows) { "sh" } else { "cmd" });
        assert_eq!(accept(&d, &sys, &c2).0, CommandStatus::Failed);
        let _ = std::fs::remove_dir_all(&d);
    }
}
