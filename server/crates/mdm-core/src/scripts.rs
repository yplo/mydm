// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Remote commands and scripts (docs/design/remote-commands-and-scripts.md): the wire types of
//! the `run_script` command, the `mdm.script@1` setting and the run results, their limits and
//! checks, trigger evaluation (schedules and missed slots), the output cutter and the save-time
//! secret warning. Shared by the server and the agents; the Java mirror is `android/core`
//! `Scripts`.

use chrono::{DateTime, Datelike, Duration, NaiveDateTime, NaiveTime, Utc, Weekday};
use serde::{Deserialize, Serialize};

/// Setting type for scripts assigned through policy.
pub const SETTING_TYPE: &str = "mdm.script@1";
/// Command type for on-demand runs.
pub const COMMAND_TYPE: &str = "run_script";
/// Capability the agent lists in its `mdm` inventory section once it has the runner.
pub const CAPABILITY: &str = "scripts";

/// Largest script body.
pub const MAX_BODY_BYTES: u64 = 256 * 1024;
pub const MIN_TIMEOUT_SECS: u32 = 10;
pub const MAX_TIMEOUT_SECS: u32 = 86_400;
pub const DEFAULT_TIMEOUT_SECS: u32 = 600;
pub const MIN_OUTPUT_LIMIT: u32 = 1024;
pub const MAX_OUTPUT_LIMIT: u32 = 1024 * 1024;
pub const DEFAULT_OUTPUT_LIMIT: u32 = 64 * 1024;
/// Bytes kept from the end of a stream that was cut.
pub const TAIL_BYTES: usize = 4096;
pub const MAX_ARGS: usize = 32;
pub const MAX_ARG_BYTES: usize = 1024;
/// Runs at the same time on one device.
pub const MAX_PARALLEL_RUNS: usize = 4;
/// Results kept on the device until the server takes them.
pub const MAX_UNSENT_RUNS: usize = 200;
pub const MAX_UNSENT_BYTES: usize = 20 * 1024 * 1024;
/// Runs per `POST /device/v1/script-runs` call.
pub const MAX_RUNS_PER_CALL: usize = 50;
pub const MAX_DETAIL_CHARS: usize = 500;
pub const MIN_EVERY_MINUTES: u32 = 15;
pub const MAX_EVERY_MINUTES: u32 = 10_080;
pub const MAX_TIMES_PER_DAY: usize = 4;
pub const MAX_RETRIES: u32 = 5;

/// The interpreters a script may name. Nothing else can be run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Interpreter {
    /// Windows PowerShell 5.1.
    Powershell,
    /// PowerShell 7, when installed.
    Pwsh,
    Cmd,
    Sh,
    Bash,
    Python3,
    #[serde(other)]
    Unknown,
}

impl Interpreter {
    pub fn as_str(self) -> &'static str {
        match self {
            Interpreter::Powershell => "powershell",
            Interpreter::Pwsh => "pwsh",
            Interpreter::Cmd => "cmd",
            Interpreter::Sh => "sh",
            Interpreter::Bash => "bash",
            Interpreter::Python3 => "python3",
            Interpreter::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> Interpreter {
        serde_json::from_value(serde_json::Value::String(s.into())).unwrap_or(Interpreter::Unknown)
    }
    /// Whether the interpreter exists on a platform (`windows`, `linux`, `freebsd`, `android`).
    pub fn available_on(self, platform: &str) -> bool {
        match platform {
            "windows" => matches!(
                self,
                Interpreter::Powershell | Interpreter::Pwsh | Interpreter::Cmd
            ),
            "linux" | "freebsd" => matches!(
                self,
                Interpreter::Sh | Interpreter::Bash | Interpreter::Python3
            ),
            "android" => self == Interpreter::Sh,
            _ => false,
        }
    }
    /// File name extension of the staged body (cmd and PowerShell look at it).
    pub fn extension(self) -> &'static str {
        match self {
            Interpreter::Powershell | Interpreter::Pwsh => "ps1",
            Interpreter::Cmd => "cmd",
            Interpreter::Python3 => "py",
            _ => "sh",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunAs {
    /// SYSTEM / root (Android: the agent's own app user).
    #[default]
    System,
    /// Each signed-in user, without elevation.
    User,
    #[serde(other)]
    Unknown,
}

impl RunAs {
    pub fn as_str(self) -> &'static str {
        match self {
            RunAs::System => "system",
            RunAs::User => "user",
            RunAs::Unknown => "unknown",
        }
    }
}

/// When a run may start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum When {
    /// At once (on-demand) or as soon as the trigger fires (policy).
    #[default]
    #[serde(alias = "anytime")]
    Now,
    /// Ask the quiet-hours gate (`mdm.update_schedule@1`) first.
    Allowed,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    Manual,
    Once,
    Startup,
    Login,
    Schedule,
    #[serde(other)]
    Unknown,
}

impl Trigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Trigger::Manual => "manual",
            Trigger::Once => "once",
            Trigger::Startup => "startup",
            Trigger::Login => "login",
            Trigger::Schedule => "schedule",
            Trigger::Unknown => "unknown",
        }
    }
}

/// State of one run (the design's run lifecycle; `script_runs.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Queued,
    Held,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    Rejected,
    Skipped,
    Expired,
    /// The agent doesn't run scripts (set by the server from an `unsupported` ack).
    Unsupported,
    #[serde(other)]
    Unknown,
}

impl RunState {
    pub const ALL: &'static [RunState] = &[
        RunState::Queued,
        RunState::Held,
        RunState::Running,
        RunState::Succeeded,
        RunState::Failed,
        RunState::TimedOut,
        RunState::Rejected,
        RunState::Skipped,
        RunState::Expired,
        RunState::Unsupported,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            RunState::Queued => "queued",
            RunState::Held => "held",
            RunState::Running => "running",
            RunState::Succeeded => "succeeded",
            RunState::Failed => "failed",
            RunState::TimedOut => "timed_out",
            RunState::Rejected => "rejected",
            RunState::Skipped => "skipped",
            RunState::Expired => "expired",
            RunState::Unsupported => "unsupported",
            RunState::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> RunState {
        serde_json::from_value(serde_json::Value::String(s.into())).unwrap_or(RunState::Unknown)
    }
    pub fn is_final(self) -> bool {
        !matches!(
            self,
            RunState::Queued | RunState::Held | RunState::Running | RunState::Unknown
        )
    }
    /// Order used to move a stored state forward only: a final state is never replaced, and a
    /// waiting state only by a later one.
    fn rank(self) -> u8 {
        match self {
            RunState::Unknown => 0,
            RunState::Queued => 1,
            RunState::Held => 2,
            RunState::Running => 3,
            _ => 4,
        }
    }
    /// Whether a stored state may change to `next`.
    pub fn may_move(self, next: RunState) -> bool {
        next != RunState::Unknown && !self.is_final() && next.rank() >= self.rank() && next != self
    }
}

/// The script version a run uses, as signed into the command or the policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptRef {
    pub id: String,
    pub version: u32,
    #[serde(default)]
    pub name: String,
    pub sha256: String,
    pub size: u64,
    pub interpreter: Interpreter,
}

impl ScriptRef {
    pub fn check(&self) -> Result<(), String> {
        if self.id.is_empty() || self.id.len() > 64 {
            return Err("`script.id` must be 1-64 characters".into());
        }
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("`script.sha256` must be 64 lowercase hex digits".into());
        }
        if self.size == 0 || self.size > MAX_BODY_BYTES {
            return Err(format!("`script.size` must be 1-{MAX_BODY_BYTES} bytes"));
        }
        if self.interpreter == Interpreter::Unknown {
            return Err("unknown interpreter".into());
        }
        Ok(())
    }
}

/// `params` of a `run_script` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunParams {
    pub run_id: String,
    pub script: ScriptRef,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub run_as: RunAs,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u32,
    #[serde(default = "default_output")]
    pub output_limit_bytes: u32,
    #[serde(default)]
    pub when: When,
}

fn default_timeout() -> u32 {
    DEFAULT_TIMEOUT_SECS
}
fn default_output() -> u32 {
    DEFAULT_OUTPUT_LIMIT
}
fn yes() -> bool {
    true
}

/// Checks shared by the argv of a command and of a setting.
pub fn check_args(args: &[String]) -> Result<(), String> {
    if args.len() > MAX_ARGS {
        return Err(format!("at most {MAX_ARGS} arguments"));
    }
    if args
        .iter()
        .any(|a| a.len() > MAX_ARG_BYTES || a.contains('\0'))
    {
        return Err(format!(
            "each argument must be under {MAX_ARG_BYTES} bytes without NUL"
        ));
    }
    Ok(())
}

pub fn check_limits(timeout_secs: u32, output_limit_bytes: u32) -> Result<(), String> {
    if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(format!(
            "`timeout_secs` must be {MIN_TIMEOUT_SECS}-{MAX_TIMEOUT_SECS}"
        ));
    }
    if !(MIN_OUTPUT_LIMIT..=MAX_OUTPUT_LIMIT).contains(&output_limit_bytes) {
        return Err(format!(
            "`output_limit_bytes` must be {MIN_OUTPUT_LIMIT}-{MAX_OUTPUT_LIMIT}"
        ));
    }
    Ok(())
}

impl RunParams {
    /// What the agent checks before it runs anything (the server checks the same before signing).
    pub fn check(&self) -> Result<(), String> {
        if uuid::Uuid::parse_str(&self.run_id).is_err() {
            return Err("`run_id` must be a UUID".into());
        }
        self.script.check()?;
        check_args(&self.args)?;
        check_limits(self.timeout_secs, self.output_limit_bytes)?;
        if self.run_as == RunAs::Unknown {
            return Err("unknown `run_as`".into());
        }
        if self.when == When::Unknown {
            return Err("unknown `when`".into());
        }
        Ok(())
    }
}

/// `schedule` of a setting: either an interval or weekdays and times (device local time).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every_minutes: Option<u32>,
    /// `mon` … `sun`; empty = every day.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub days: Vec<String>,
    /// `"HH:MM"`, at most four.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub at: Vec<String>,
}

fn weekday(s: &str) -> Option<Weekday> {
    Some(match s {
        "mon" => Weekday::Mon,
        "tue" => Weekday::Tue,
        "wed" => Weekday::Wed,
        "thu" => Weekday::Thu,
        "fri" => Weekday::Fri,
        "sat" => Weekday::Sat,
        "sun" => Weekday::Sun,
        _ => return None,
    })
}

fn hhmm(s: &str) -> Option<NaiveTime> {
    if s.len() != 5 {
        return None;
    }
    NaiveTime::parse_from_str(s, "%H:%M").ok()
}

impl Schedule {
    pub fn check(&self) -> Result<(), String> {
        match (self.every_minutes, self.at.is_empty()) {
            (Some(m), true) if self.days.is_empty() => {
                if !(MIN_EVERY_MINUTES..=MAX_EVERY_MINUTES).contains(&m) {
                    return Err(format!(
                        "`every_minutes` must be {MIN_EVERY_MINUTES}-{MAX_EVERY_MINUTES}"
                    ));
                }
            }
            (None, false) => {
                if self.at.len() > MAX_TIMES_PER_DAY || self.at.iter().any(|t| hhmm(t).is_none()) {
                    return Err(format!(
                        "`at` must be 1-{MAX_TIMES_PER_DAY} times \"HH:MM\""
                    ));
                }
                if self.days.len() > 7 || self.days.iter().any(|d| weekday(d).is_none()) {
                    return Err("`days` must be mon, tue, wed, thu, fri, sat or sun".into());
                }
            }
            _ => {
                return Err(
                    "a schedule has either `every_minutes`, or `at` (with optional `days`)".into(),
                )
            }
        }
        Ok(())
    }

    /// The latest slot at or before `now` (device local time), for `at` schedules; `None` for
    /// interval schedules or when no slot exists in the last 8 days.
    pub fn latest_slot(&self, now: NaiveDateTime) -> Option<NaiveDateTime> {
        let mut times: Vec<NaiveTime> = self.at.iter().filter_map(|t| hhmm(t)).collect();
        if times.is_empty() {
            return None;
        }
        times.sort();
        let days: Vec<Weekday> = self.days.iter().filter_map(|d| weekday(d)).collect();
        for back in 0..8 {
            let date = (now - Duration::days(back)).date();
            if !days.is_empty() && !days.contains(&date.weekday()) {
                continue;
            }
            for t in times.iter().rev() {
                let slot = date.and_time(*t);
                if slot <= now {
                    return Some(slot);
                }
            }
        }
        None
    }

    /// Whether a scheduled run is due at `now`, given when the last scheduled run started
    /// (`last`, device local time). Returns the slot to record when it is. A missed slot (the
    /// device was off) runs once, however many slots were missed. A first evaluation of an `at`
    /// schedule does not run the slot already past: it waits for the next.
    pub fn due(
        &self,
        now: NaiveDateTime,
        last: Option<NaiveDateTime>,
        first_seen: NaiveDateTime,
    ) -> Option<NaiveDateTime> {
        if let Some(m) = self.every_minutes {
            let m = Duration::minutes(i64::from(m.max(MIN_EVERY_MINUTES)));
            return match last {
                None => Some(now),
                // A clock moved back: start again from now rather than waiting.
                Some(l) if l > now => Some(now),
                Some(l) if now - l >= m => Some(now),
                _ => None,
            };
        }
        let slot = self.latest_slot(now)?;
        let since = last.unwrap_or(first_seen);
        (slot > since || (last.is_some_and(|l| l > now))).then_some(slot)
    }
}

/// Retries of a failed `once` run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retry {
    #[serde(default)]
    pub count: u32,
    #[serde(default = "default_retry_minutes")]
    pub every_minutes: u32,
}

fn default_retry_minutes() -> u32 {
    60
}

impl Default for Retry {
    fn default() -> Self {
        Retry {
            count: 0,
            every_minutes: 60,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportOutput {
    All,
    #[default]
    Failures,
    None,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Compliance {
    #[default]
    None,
    LastRun,
    #[serde(other)]
    Unknown,
}

/// The value of an `mdm.script@1` setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSetting {
    pub script: ScriptRef,
    #[serde(default)]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub run_as: Option<RunAs>,
    pub triggers: Vec<Trigger>,
    #[serde(default)]
    pub schedule: Option<Schedule>,
    #[serde(default = "yes")]
    pub rerun_on_change: bool,
    #[serde(default)]
    pub retry: Retry,
    #[serde(default)]
    pub timeout_secs: Option<u32>,
    #[serde(default)]
    pub output_limit_bytes: Option<u32>,
    #[serde(default)]
    pub when: When,
    #[serde(default)]
    pub report: ReportOutput,
    #[serde(default)]
    pub compliance: Compliance,
}

impl ScriptSetting {
    pub fn timeout(&self) -> u32 {
        self.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS)
    }
    pub fn output_limit(&self) -> u32 {
        self.output_limit_bytes.unwrap_or(DEFAULT_OUTPUT_LIMIT)
    }
    pub fn check(&self) -> Result<(), String> {
        self.script.check()?;
        if let Some(a) = &self.args {
            check_args(a)?;
        }
        check_limits(self.timeout(), self.output_limit())?;
        if self.triggers.is_empty()
            || self.triggers.len() > 4
            || self
                .triggers
                .iter()
                .any(|t| matches!(t, Trigger::Manual | Trigger::Unknown))
        {
            return Err("`triggers` must hold once, startup, login or schedule".into());
        }
        match (&self.schedule, self.triggers.contains(&Trigger::Schedule)) {
            (Some(s), true) => s.check()?,
            (None, true) => return Err("trigger `schedule` needs a `schedule`".into()),
            (Some(_), false) => return Err("`schedule` is set but not triggered".into()),
            (None, false) => {}
        }
        if self.retry.count > MAX_RETRIES || !(5..=1440).contains(&self.retry.every_minutes) {
            return Err(format!(
                "`retry.count` must be 0-{MAX_RETRIES} and `retry.every_minutes` 5-1440"
            ));
        }
        if matches!(self.run_as, Some(RunAs::Unknown))
            || self.when == When::Unknown
            || self.report == ReportOutput::Unknown
            || self.compliance == Compliance::Unknown
        {
            return Err("unknown value".into());
        }
        Ok(())
    }
}

/// A user a run was for (SID on Windows, `uid:<n>` on Unix).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunUser {
    pub id: String,
    #[serde(default)]
    pub name: String,
}

/// One run, as the agent reports it (`POST /device/v1/script-runs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunReport {
    pub run_id: String,
    pub script_id: String,
    pub script_version: u32,
    pub sha256: String,
    pub trigger: Trigger,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<RunUser>,
    pub state: RunState,
    pub queued_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(default)]
    pub stdout_truncated: bool,
    #[serde(default)]
    pub stderr_truncated: bool,
    #[serde(default)]
    pub stdout_bytes: u64,
    #[serde(default)]
    pub stderr_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl RunReport {
    /// Server-side checks; an item that fails is ignored, not the whole call.
    pub fn check(&self) -> Result<(), String> {
        if uuid::Uuid::parse_str(&self.run_id).is_err() {
            return Err("run_id".into());
        }
        if self.script_id.is_empty() || self.script_id.len() > 64 {
            return Err("script_id".into());
        }
        let limit = MAX_OUTPUT_LIMIT as usize + TAIL_BYTES + 256;
        if self.stdout.as_ref().is_some_and(|s| s.len() > limit)
            || self.stderr.as_ref().is_some_and(|s| s.len() > limit)
        {
            return Err("output too long".into());
        }
        if self
            .detail
            .as_ref()
            .is_some_and(|d| d.chars().count() > MAX_DETAIL_CHARS)
        {
            return Err("detail".into());
        }
        if self
            .user
            .as_ref()
            .is_some_and(|u| u.id.len() > 200 || u.name.len() > 200)
        {
            return Err("user".into());
        }
        Ok(())
    }
    /// One line for an ack's `detail` or a setting report.
    pub fn summary(&self) -> String {
        let secs = match (self.started_at, self.finished_at) {
            (Some(s), Some(f)) => (f - s).num_seconds().max(0),
            _ => 0,
        };
        match (self.state, self.exit_code) {
            (RunState::Succeeded | RunState::Failed, Some(c)) => {
                format!("exit {c} after {secs} s")
            }
            (RunState::TimedOut, _) => format!("timed out after {secs} s"),
            (s, _) => match &self.detail {
                Some(d) => format!("{}: {d}", s.as_str()),
                None => s.as_str().to_string(),
            },
        }
    }
}

/// Keeps the first `limit` bytes of a stream and its last [`TAIL_BYTES`], counting the rest, so
/// a chatty script never fills memory.
#[derive(Debug, Clone)]
pub struct OutputCutter {
    limit: usize,
    head: Vec<u8>,
    tail: std::collections::VecDeque<u8>,
    total: u64,
}

pub const CUT_MARKER: &str = "\n[… output cut by MyDM …]\n";

impl OutputCutter {
    pub fn new(limit: u32) -> Self {
        OutputCutter {
            limit: limit as usize,
            head: Vec::new(),
            tail: std::collections::VecDeque::new(),
            total: 0,
        }
    }
    pub fn push(&mut self, mut bytes: &[u8]) {
        self.total += bytes.len() as u64;
        if self.head.len() < self.limit {
            let n = (self.limit - self.head.len()).min(bytes.len());
            self.head.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
        }
        if bytes.len() >= TAIL_BYTES {
            self.tail.clear();
            self.tail.extend(&bytes[bytes.len() - TAIL_BYTES..]);
        } else {
            self.tail.extend(bytes);
            while self.tail.len() > TAIL_BYTES {
                self.tail.pop_front();
            }
        }
    }
    pub fn total(&self) -> u64 {
        self.total
    }
    pub fn truncated(&self) -> bool {
        self.total > self.head.len() as u64 + self.tail.len() as u64
    }
    /// The kept text (invalid UTF-8 replaced), whether it was cut, and the bytes produced.
    pub fn finish(self) -> (String, bool, u64) {
        let truncated = self.truncated();
        let mut out = String::from_utf8_lossy(&self.head).into_owned();
        if !self.tail.is_empty() {
            if truncated {
                out.push_str(CUT_MARKER);
            }
            let tail: Vec<u8> = self.tail.into_iter().collect();
            out.push_str(&String::from_utf8_lossy(&tail));
        }
        (out, truncated, self.total)
    }
}

/// Hints that a script body may hold a secret (shown as a warning at save time, never a block).
pub fn secret_hints(body: &str) -> Vec<&'static str> {
    let mut hints = Vec::new();
    if body.contains("-----BEGIN") && body.contains("PRIVATE KEY") {
        hints.push("a private key block");
    }
    let lower = body.to_ascii_lowercase();
    let assign = regex::Regex::new(
        r#"(?i)(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*['"]?[^\s'"$({]{6,}"#,
    )
    .expect("valid regex");
    if assign.is_match(body) {
        hints.push("a password, token or key assigned in the text");
    }
    if [
        "mdmapi_", "mdmenr_", "mdmdev_", "ghp_", "glpat-", "xoxb-", "akia",
    ]
    .iter()
    .any(|p| lower.contains(p))
    {
        hints.push("a known token prefix");
    }
    let long = regex::Regex::new(r"[A-Za-z0-9+/=_-]{48,}").expect("valid regex");
    if long
        .find_iter(body)
        .any(|m| !m.as_str().chars().all(|c| c.is_ascii_hexdigit()) || m.as_str().len() >= 64)
    {
        hints.push("a long encoded string");
    }
    hints
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn at(d: u32, h: u32, m: u32) -> NaiveDateTime {
        // 7 Dec 2026 is a Monday.
        NaiveDate::from_ymd_opt(2026, 12, d)
            .unwrap()
            .and_hms_opt(h, m, 0)
            .unwrap()
    }

    fn sref() -> ScriptRef {
        ScriptRef {
            id: "s1".into(),
            version: 1,
            name: "x".into(),
            sha256: "a".repeat(64),
            size: 10,
            interpreter: Interpreter::Sh,
        }
    }

    #[test]
    fn wire_names_and_unknowns() {
        assert_eq!(Interpreter::parse("pwsh"), Interpreter::Pwsh);
        assert_eq!(Interpreter::parse("ruby"), Interpreter::Unknown);
        assert_eq!(RunState::parse("timed_out"), RunState::TimedOut);
        assert_eq!(RunState::parse("later"), RunState::Unknown);
        let w: When = serde_json::from_str("\"anytime\"").unwrap();
        assert_eq!(w, When::Now);
        assert!(Interpreter::Powershell.available_on("windows"));
        assert!(!Interpreter::Bash.available_on("windows"));
        assert!(Interpreter::Sh.available_on("android"));
        assert!(!Interpreter::Python3.available_on("android"));
    }

    #[test]
    fn states_only_move_forward() {
        assert!(RunState::Queued.may_move(RunState::Running));
        assert!(!RunState::Held.may_move(RunState::Queued));
        assert!(RunState::Running.may_move(RunState::Succeeded));
        assert!(!RunState::Succeeded.may_move(RunState::Failed));
        assert!(!RunState::Running.may_move(RunState::Queued));
        assert!(!RunState::Queued.may_move(RunState::Unknown));
        assert!(RunState::Queued.may_move(RunState::Expired));
    }

    #[test]
    fn run_params_are_checked() {
        let mut p = RunParams {
            run_id: uuid::Uuid::now_v7().to_string(),
            script: sref(),
            args: vec!["-x".into()],
            run_as: RunAs::System,
            timeout_secs: 600,
            output_limit_bytes: 65536,
            when: When::Now,
        };
        assert!(p.check().is_ok());
        p.timeout_secs = 5;
        assert!(p.check().is_err());
        p.timeout_secs = 600;
        p.args = vec!["a\0b".into()];
        assert!(p.check().is_err());
        p.args = vec![];
        p.script.sha256 = "A".repeat(64);
        assert!(p.check().is_err());
        p.script.sha256 = "a".repeat(64);
        p.script.size = MAX_BODY_BYTES + 1;
        assert!(p.check().is_err());
        // Older fields only: defaults fill in.
        let v = serde_json::json!({"run_id": uuid::Uuid::now_v7().to_string(),
            "script": {"id":"s","version":1,"sha256":"b".repeat(64),"size":3,"interpreter":"sh"},
            "extra": true});
        let p: RunParams = serde_json::from_value(v).unwrap();
        assert_eq!(p.timeout_secs, DEFAULT_TIMEOUT_SECS);
        assert!(p.check().is_ok());
    }

    #[test]
    fn settings_are_checked() {
        let mut s = ScriptSetting {
            script: sref(),
            args: None,
            run_as: None,
            triggers: vec![Trigger::Once],
            schedule: None,
            rerun_on_change: true,
            retry: Retry::default(),
            timeout_secs: None,
            output_limit_bytes: None,
            when: When::Now,
            report: ReportOutput::Failures,
            compliance: Compliance::None,
        };
        assert!(s.check().is_ok());
        s.triggers = vec![Trigger::Schedule];
        assert!(s.check().is_err());
        s.schedule = Some(Schedule {
            every_minutes: Some(5),
            ..Default::default()
        });
        assert!(s.check().is_err());
        s.schedule = Some(Schedule {
            every_minutes: Some(60),
            ..Default::default()
        });
        assert!(s.check().is_ok());
        s.schedule = Some(Schedule {
            days: vec!["mon".into(), "fri".into()],
            at: vec!["08:30".into()],
            ..Default::default()
        });
        assert!(s.check().is_ok());
        s.schedule = Some(Schedule {
            days: vec!["monday".into()],
            at: vec!["8:30".into()],
            ..Default::default()
        });
        assert!(s.check().is_err());
        s.triggers = vec![Trigger::Manual];
        s.schedule = None;
        assert!(s.check().is_err());
    }

    #[test]
    fn interval_schedule() {
        let s = Schedule {
            every_minutes: Some(60),
            ..Default::default()
        };
        let t0 = at(7, 9, 0);
        assert_eq!(s.due(t0, None, t0), Some(t0));
        assert_eq!(s.due(at(7, 9, 30), Some(t0), t0), None);
        assert_eq!(s.due(at(7, 10, 0), Some(t0), t0), Some(at(7, 10, 0)));
        // Clock moved back.
        assert_eq!(s.due(at(7, 8, 0), Some(t0), t0), Some(at(7, 8, 0)));
    }

    #[test]
    fn slot_schedule_runs_missed_slots_once() {
        let s = Schedule {
            days: vec!["mon".into(), "wed".into()],
            at: vec!["08:00".into(), "17:00".into()],
            ..Default::default()
        };
        let first = at(7, 9, 0); // Monday 09:00, after the 08:00 slot
        assert_eq!(
            s.due(first, None, first),
            None,
            "a slot already past at first sight waits"
        );
        assert_eq!(s.due(at(7, 17, 1), None, first), Some(at(7, 17, 0)));
        let last = at(7, 17, 1);
        assert_eq!(s.due(at(7, 23, 0), Some(last), first), None);
        assert_eq!(
            s.due(at(8, 12, 0), Some(last), first),
            None,
            "Tuesday has no slot"
        );
        // Off from Tuesday to Thursday: Wednesday's two slots run once.
        assert_eq!(s.due(at(10, 7, 0), Some(last), first), Some(at(9, 17, 0)));
        assert_eq!(s.due(at(10, 7, 5), Some(at(10, 7, 0)), first), None);
    }

    #[test]
    fn cutter_keeps_head_and_tail() {
        let mut c = OutputCutter::new(1024);
        c.push(b"hello ");
        c.push(b"world");
        let (s, cut, n) = c.finish();
        assert_eq!((s.as_str(), cut, n), ("hello world", false, 11));

        let mut c = OutputCutter::new(1024);
        for _ in 0..100 {
            c.push(&[b'a'; 1000]);
        }
        c.push(b"END");
        let (s, cut, n) = c.finish();
        assert!(cut);
        assert_eq!(n, 100_003);
        assert!(s.starts_with(&"a".repeat(1024)));
        assert!(s.contains(CUT_MARKER));
        assert!(s.ends_with("aaEND"));
        assert!(s.len() <= 1024 + TAIL_BYTES + CUT_MARKER.len());

        // Just over the limit, but head + tail hold everything: not cut.
        let mut c = OutputCutter::new(1024);
        c.push(&[b'b'; 2000]);
        let (s, cut, _) = c.finish();
        assert!(!cut);
        assert_eq!(s.len(), 2000);
    }

    #[test]
    fn secret_hints_warn() {
        assert!(secret_hints("Get-Service spooler | Restart-Service").is_empty());
        assert!(!secret_hints("$password = 'Sup3rS3cret!'").is_empty());
        assert!(!secret_hints("-----BEGIN OPENSSH PRIVATE KEY-----\nabc").is_empty());
        assert!(!secret_hints("curl -H 'Authorization: Bearer mdmapi_abcdef'").is_empty());
        assert!(secret_hints("echo $PASSWORD_FILE").is_empty());
    }

    #[test]
    fn summary_lines() {
        let now = Utc::now();
        let r = RunReport {
            run_id: uuid::Uuid::now_v7().to_string(),
            script_id: "s".into(),
            script_version: 1,
            sha256: "a".repeat(64),
            trigger: Trigger::Manual,
            command_id: None,
            user: None,
            state: RunState::Failed,
            queued_at: now,
            started_at: Some(now),
            finished_at: Some(now + Duration::seconds(12)),
            exit_code: Some(3),
            stdout: None,
            stderr: None,
            stdout_truncated: false,
            stderr_truncated: false,
            stdout_bytes: 0,
            stderr_bytes: 0,
            detail: None,
        };
        assert_eq!(r.summary(), "exit 3 after 12 s");
        assert!(r.check().is_ok());
    }
}
