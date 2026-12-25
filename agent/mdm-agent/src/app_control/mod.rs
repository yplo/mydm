// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App control on Windows and Linux (PLAN.md, "Application allow and block lists (app control)";
//! setting `desktop.app_control@1`, rules in `mdm_core::app_control`).
//!
//! Pieces:
//! - the **book** (`app-control.json` in the state directory): per-device training, a suspension,
//!   device exceptions (approved requests), observations and events waiting to be sent, users'
//!   requests and their decisions, and the recent blocks the tray shows;
//! - the **runtime**: the merged lists and the mode in force, shared with the OS watcher (Linux:
//!   fanotify; Windows: a process watch and App Control for Business), which asks
//!   [`Runtime::check`] about every program that starts;
//! - [`configure`] after every round (and offline): merges the held settings, applies package pins
//!   (Linux) or App Control policies (Windows), starts or stops the watcher;
//! - [`sync`]: sends observations, events and requests, and learns the decisions;
//! - commands `app_control_train`, `app_control_allow` and `app_control_suspend`;
//! - the local socket's `blocked_items` and `request_approval` for the tray.
//!
//! Safety: the agent never blocks its own files or OS components ([`ProgramIdentity::system`],
//! `mydm`), a watcher that can't answer in time allows (unless the policy asks to fail closed for
//! an allow list on Linux), and every pin or policy it adds is removed when the setting goes.

use crate::net::Client;
use crate::plugins::{Applied, Plugin};
use crate::sys::Sys;
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use mdm_core::app_control::{
    self as core, AllowParams, DesktopSetting, DeviceRequest, Effective, Event, EventAnswer,
    EventBatch, EventKind, InstallChannel, Mode, Observation, ObservationBatch, ProgramIdentity,
    Reason, RequestDecision, RequestState, Rule, SuspendParams, TrainParams, DESKTOP_SETTING,
};
pub use mdm_core::app_control::{BlockedItem, BlockedList, RequestStatus};
use mdm_core::policy::{MergedPolicy, SettingState};
use mdm_core::quiet::{self, Class, DevBuildsAllow, QuietInfo, QuietSummary, Why};
pub use mdm_core::quiet::{Location, StartedAs};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use uuid::Uuid;

pub mod applocker;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

pub const BOOK: &str = "app-control.json";
/// Kept while the server can't be reached or doesn't take them (older server).
const MAX_PENDING_OBS: usize = 20_000;
const MAX_PENDING_EVENTS: usize = 2_000;
const MAX_PENDING_REQUESTS: usize = 50;
const KEEP_DAYS: i64 = 30;
/// Quiet groups not seen for this long are forgotten.
const QUIET_GROUP_DAYS: i64 = 30;
/// Most quiet groups kept per device.
const MAX_QUIET_GROUPS: usize = 5_000;

// =============================================================================================
// The book
// =============================================================================================

/// A device exception: an approved request (`app_control_allow`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Exception {
    #[serde(rename = "match")]
    pub rule: Rule,
    pub name: String,
    pub until: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
}

/// One recent block, for the tray's Blocked list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recent {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub program: ProgramIdentity,
    pub reason: Reason,
    /// Repeats collapsed into it.
    #[serde(default = "one")]
    pub count: u32,
    /// The account that started it (uid or SID), when known: each user sees their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Book {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub train_until: Option<DateTime<Utc>>,
    /// Uptime-based end of training (seconds since boot at the end), so a clock change can't
    /// stretch it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub train_until_boot: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub train_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspend_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub exceptions: Vec<Exception>,
    /// `day|identity key` → observation waiting to be sent.
    #[serde(default)]
    pub observations: BTreeMap<String, Observation>,
    /// Quiet reporting (`mdm_core::quiet`): group key → what was counted.
    #[serde(default)]
    pub quiet_groups: BTreeMap<String, quiet::GroupState>,
    #[serde(default)]
    pub quiet_budget: quiet::Budget,
    /// `day|rule` → runs and files counted but not reported (sent with the observations).
    #[serde(default)]
    pub quiet_summary: BTreeMap<String, QuietSummary>,
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub requests: Vec<DeviceRequest>,
    #[serde(default)]
    pub request_states: BTreeMap<Uuid, RequestStatus>,
    #[serde(default)]
    pub recent: VecDeque<Recent>,
    /// Linux packages this agent pinned (and removed), to undo.
    #[serde(default)]
    pub pinned: Vec<String>,
    /// Windows App Control policy ids this agent deployed, to undo.
    #[serde(default)]
    pub wdac_policies: Vec<String>,
    /// The local AppLocker policy is ours: how to put things back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applocker: Option<AppLockerUndo>,
    /// The server doesn't have the endpoints (older server): stop trying until the next start.
    #[serde(default)]
    pub server_lacks_endpoints: bool,
}

/// What the agent changed to turn AppLocker on (the policy that was there before is kept in a
/// file next to the book).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppLockerUndo {
    /// The Application Identity service's start type before (`sc.exe` number: 2 auto, 3 demand,
    /// 4 disabled).
    pub appidsvc_start: u32,
}

static BOOK_LOCK: Mutex<()> = Mutex::new(());

pub fn load(dir: &Path) -> Book {
    std::fs::read(dir.join(BOOK))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, b: &Book) -> Result<()> {
    let tmp = dir.join(format!("{BOOK}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec(b)?).context("writing the app control book")?;
    std::fs::rename(&tmp, dir.join(BOOK)).context("saving the app control book")?;
    Ok(())
}

/// Load, change and save under the lock; also updates the runtime's copy when it runs.
pub fn with_book<T>(dir: &Path, f: impl FnOnce(&mut Book) -> T) -> Result<T> {
    let _g = BOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut b = match runtime(dir) {
        Some(rt) => {
            let mut live = rt.book.lock().unwrap_or_else(|e| e.into_inner());
            let out = f(&mut live);
            save(dir, &live)?;
            return Ok(out);
        }
        _ => load(dir),
    };
    let out = f(&mut b);
    save(dir, &b)?;
    Ok(out)
}

impl Book {
    fn training_active(&self, now: DateTime<Utc>, boot: Option<(u64, u64)>) -> bool {
        let by_clock = self.train_until.is_some_and(|u| now < u);
        // Same boot: uptime decides too (whichever ends first).
        let by_uptime = match (self.train_until_boot, boot) {
            (Some((boot_id, end)), Some((cur_boot, uptime))) if boot_id == cur_boot => uptime < end,
            _ => true,
        };
        by_clock && by_uptime
    }

    fn suspended(&self, now: DateTime<Utc>) -> bool {
        self.suspend_until.is_some_and(|u| now < u)
    }

    fn prune(&mut self, now: DateTime<Utc>) {
        self.exceptions.retain(|e| e.until > now);
        let oldest = (now - Duration::days(KEEP_DAYS)).date_naive();
        self.observations.retain(|_, o| o.day >= oldest);
        self.quiet_summary.retain(|_, q| q.day >= oldest);
        // Groups not seen for a while start afresh (reported again if they come back).
        let stale = now - Duration::days(QUIET_GROUP_DAYS);
        self.quiet_groups.retain(|_, g| g.last_seen > stale);
        while self.quiet_groups.len() > MAX_QUIET_GROUPS {
            let oldest = self
                .quiet_groups
                .iter()
                .min_by_key(|(_, g)| g.last_seen)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => self.quiet_groups.remove(&k),
                None => break,
            };
        }
        while self.observations.len() > MAX_PENDING_OBS {
            let k = self.observations.keys().next().cloned();
            if let Some(k) = k {
                self.observations.remove(&k);
            }
        }
        if self.events.len() > MAX_PENDING_EVENTS {
            let drop = self.events.len() - MAX_PENDING_EVENTS;
            self.events.drain(..drop);
        }
        if self.requests.len() > MAX_PENDING_REQUESTS {
            let drop = self.requests.len() - MAX_PENDING_REQUESTS;
            self.requests.drain(..drop);
        }
        while self.recent.len() > core::RECENT_BLOCKS {
            self.recent.pop_back();
        }
        let keep: std::collections::BTreeSet<Uuid> =
            self.recent.iter().filter_map(|r| r.request_id).collect();
        self.request_states.retain(|id, _| keep.contains(id));
        if self.suspend_until.is_some_and(|u| u <= now) {
            self.suspend_until = None;
        }
    }
}

// =============================================================================================
// Runtime
// =============================================================================================

/// What is in force now.
#[derive(Debug, Clone, Default)]
pub struct Config {
    pub eff: Effective,
    /// The mode applied (after suspension and per-device training).
    pub mode: Mode,
    /// Record observations (training, audit, or a per-device training run).
    pub record: bool,
    pub exceptions: Vec<Exception>,
    pub platform: Option<Platform>,
    /// What this agent installed, for `origin` rules (crate::app_origin).
    pub origins: Arc<crate::app_origin::Origins>,
    /// Apps being installed in this round ([`installing`]).
    pub installing: BTreeSet<Uuid>,
}

impl Config {
    /// The program with where it came from. Asked at every start, never kept with a cached
    /// identity: an install or removal changes the answer for the same file.
    pub fn with_origin(&self, p: &ProgramIdentity) -> ProgramIdentity {
        ProgramIdentity {
            origin: self.origins.of(p),
            ..p.clone()
        }
    }
    pub fn active(&self) -> bool {
        self.mode != Mode::Off || self.record
    }
    /// The watcher must answer before a program starts (enforce), not only watch.
    pub fn blocking(&self) -> bool {
        self.mode == Mode::Enforce
    }
    /// What the kernel's eBPF verdict map may remember for this file: the policy's answer alone,
    /// never an exception (it ends) or what depends on the person or the start (quiet reporting,
    /// developer builds). True = allow. (docs/design/linux-enforcement-with-ebpf.md)
    pub fn kernel_verdict(&self, p: &ProgramIdentity) -> bool {
        p.system || p.mydm || !self.eff.decide(&self.with_origin(p)).block
    }
}

pub struct Runtime {
    pub dir: PathBuf,
    pub cfg: RwLock<Config>,
    pub book: Mutex<Book>,
    /// identity key → (last event time, event id), to collapse repeats.
    last: Mutex<HashMap<String, (DateTime<Utc>, Uuid)>>,
    /// Called with a new block (Linux tray notification hand-off, Windows toast).
    pub on_block: RwLock<Option<OnBlock>>,
}

pub type OnBlock = Box<dyn Fn(&Recent) + Send + Sync>;

type Runtimes = Mutex<HashMap<PathBuf, Arc<Runtime>>>;
static RUNTIMES: OnceLock<Runtimes> = OnceLock::new();

/// The runtime of a state directory, if one was made.
pub fn runtime(dir: &Path) -> Option<Arc<Runtime>> {
    RUNTIMES
        .get()?
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(dir)
        .cloned()
}

/// The runtime for this state directory (one per directory and process; the service has one).
pub fn runtime_for(dir: &Path) -> Arc<Runtime> {
    let mut all = RUNTIMES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    all.entry(dir.to_path_buf())
        .or_insert_with(|| {
            Arc::new(Runtime {
                dir: dir.to_path_buf(),
                cfg: RwLock::new(Config::default()),
                book: Mutex::new(load(dir)),
                last: Mutex::new(HashMap::new()),
                on_block: RwLock::new(None),
            })
        })
        .clone()
}

/// The decision for one program, as the watcher sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Stop it now.
    pub block: bool,
    pub reason: Reason,
}

impl Runtime {
    pub fn config(&self) -> Config {
        self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Decide about a program that is starting, and record what happened. `user` is the account
    /// (uid on Linux, SID on Windows) and `user_name` its name, when known. Without
    /// [`RunFacts`] nothing is quieted (the guard rails can't be checked).
    pub fn check(
        &self,
        p: &ProgramIdentity,
        user: Option<String>,
        user_name: Option<String>,
        mechanism: &str,
        now: DateTime<Utc>,
    ) -> Check {
        self.check_with(p, None, user, user_name, mechanism, now)
    }

    /// [`Runtime::check`] with what the watcher knows about the run, so quiet reporting can
    /// group it (`mdm_core::quiet`).
    pub fn check_with(
        &self,
        p: &ProgramIdentity,
        facts: Option<&RunFacts>,
        user: Option<String>,
        user_name: Option<String>,
        mechanism: &str,
        now: DateTime<Utc>,
    ) -> Check {
        let cfg = self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
        decide_and_record(self, &cfg, p, facts, user, user_name, mechanism, now)
    }

    /// Record a block the OS made by itself (Windows App Control in enforce mode reports it after
    /// the fact).
    pub fn record_os_block(
        &self,
        p: &ProgramIdentity,
        user: Option<String>,
        user_name: Option<String>,
        audit: bool,
        mechanism: &str,
        now: DateTime<Utc>,
    ) {
        let cfg = self.config();
        let p = &cfg.with_origin(p);
        let v = cfg.eff.decide(p);
        let reason = if v.block { v.reason } else { Reason::NotListed };
        let kind = if audit {
            EventKind::WouldBlock
        } else {
            EventKind::Blocked
        };
        self.note(&cfg, p, kind, reason, user, user_name, mechanism, now, None);
    }

    #[allow(clippy::too_many_arguments)]
    fn note(
        &self,
        cfg: &Config,
        p: &ProgramIdentity,
        kind: EventKind,
        reason: Reason,
        user: Option<String>,
        user_name: Option<String>,
        mechanism: &str,
        now: DateTime<Utc>,
        quiet: Option<QuietInfo>,
    ) {
        let key = match &quiet {
            Some(q) => format!("{}|quiet:{}", kind.as_str(), q.group),
            None => format!("{}|{}", kind.as_str(), p.group_key()),
        };
        let interval = Duration::minutes(cfg.eff.notify.min_interval_minutes.max(1) as i64);
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, id)) = last.get(&key).copied() {
            if now - at < interval {
                if let Some(e) = book.events.iter_mut().find(|e| e.id == id) {
                    e.count = e.count.saturating_add(1);
                }
                if let Some(r) = book.recent.iter_mut().find(|r| r.id == id) {
                    r.count = r.count.saturating_add(1);
                }
                return;
            }
        }
        let id = Uuid::new_v4();
        last.insert(key, (now, id));
        let entry = match &reason {
            Reason::Allowed { entry } | Reason::Blocked { entry } => Some(entry.clone()),
            _ => None,
        };
        book.events.push(Event {
            id,
            at: now,
            kind,
            program: p.clone(),
            entry,
            reason: reason.clone(),
            count: 1,
            mode: cfg.mode,
            user: if cfg.eff.notify.include_user {
                user_name.clone().or(user.clone())
            } else {
                None
            },
            mechanism: Some(mechanism.into()),
            quiet,
        });
        if kind == EventKind::Blocked {
            let r = Recent {
                id,
                at: now,
                program: p.clone(),
                reason,
                count: 1,
                user,
                user_name,
                request_id: None,
            };
            book.recent.push_front(r.clone());
            while book.recent.len() > core::RECENT_BLOCKS {
                book.recent.pop_back();
            }
            drop(book);
            drop(last);
            if let Some(f) = self
                .on_block
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                f(&r);
            }
        }
    }

    /// Count a run of a quiet group, and report it only when [`quiet::report_now`] says so
    /// (then as one row per group and day, which later runs that day add to); otherwise it goes
    /// into the day's summary.
    fn observe_quiet(
        &self,
        cfg: &Config,
        p: &ProgramIdentity,
        q: &Class,
        blocked: bool,
        now: DateTime<Utc>,
    ) {
        let Class::Quiet {
            rule,
            group,
            summary_only,
            report_after_days,
            ..
        } = q
        else {
            return;
        };
        let day = now.date_naive();
        let file = p
            .file_name
            .clone()
            .or_else(|| {
                p.path
                    .as_deref()
                    .map(|x| x.rsplit(['/', '\\']).next().unwrap_or(x).to_string())
            })
            .unwrap_or_default();
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        let (why, new_file, files, runs) = {
            let st = book
                .quiet_groups
                .entry(group.clone())
                .or_insert_with(|| quiet::GroupState::new(rule, now));
            let new_file = st.newest_sha256.as_deref() != p.sha256.as_deref();
            st.count(now, p.sha256.as_deref(), &file, new_file);
            (
                quiet::report_now(st, now, *report_after_days, *summary_only, false),
                new_file,
                st.files,
                st.runs,
            )
        };
        let key = format!("{day}|quiet:{group}");
        let cap = cfg.eff.report_handling.max_groups_per_day;
        let send = why.filter(|w| book.quiet_budget.take(now, *w, cap));
        let info = |why: Why| QuietInfo {
            rule: rule.clone(),
            group: group.clone(),
            files,
            runs,
            why,
        };
        if let Some(why) = send {
            if let Some(st) = book.quiet_groups.get_mut(group) {
                quiet::mark_reported(st, now, why);
            }
            book.observations.insert(
                key,
                Observation {
                    day,
                    program: p.clone(),
                    runs: 1,
                    blocked: u32::from(blocked),
                    first_seen: Some(now),
                    last_seen: Some(now),
                    installed_only: false,
                    quiet: Some(info(why)),
                },
            );
        } else if let Some(o) = book.observations.get_mut(&key) {
            // Reported today and not sent yet: the day's row keeps counting.
            o.runs = o.runs.saturating_add(1);
            if blocked {
                o.blocked = o.blocked.saturating_add(1);
            }
            o.last_seen = Some(now);
            o.program = p.clone();
            if let Some(qi) = o.quiet.as_mut() {
                qi.files = files;
                qi.runs = runs;
            }
        } else {
            let s = book
                .quiet_summary
                .entry(format!("{day}|{rule}"))
                .or_insert_with(|| QuietSummary {
                    day,
                    rule: rule.clone(),
                    groups: 0,
                    files: 0,
                    runs: 0,
                });
            s.runs = s.runs.saturating_add(1);
            if new_file {
                s.files = s.files.saturating_add(1);
            }
        }
    }

    /// A block (or, for developer builds under `audit`, a would-block) of a quiet group: reported
    /// once per group and day, the rest counted.
    fn quiet_event_due(&self, q: &Class, now: DateTime<Utc>) -> Option<QuietInfo> {
        let Class::Quiet { rule, group, .. } = q else {
            return None;
        };
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        let st = book
            .quiet_groups
            .entry(group.clone())
            .or_insert_with(|| quiet::GroupState::new(rule, now));
        let why = quiet::report_now(st, now, 0, false, true)?;
        quiet::mark_reported(st, now, why);
        Some(QuietInfo {
            rule: rule.clone(),
            group: group.clone(),
            files: st.files,
            runs: st.runs,
            why,
        })
    }

    /// An ordinary run of a file that is a quiet group's newest build or version: the group
    /// left its location (copied out of its build tree or version folder); its row says so.
    fn note_left_location(&self, p: &ProgramIdentity, now: DateTime<Utc>) {
        if p.signed || p.package_verified || p.sha256.is_none() {
            return;
        }
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        let hit = book
            .quiet_groups
            .iter()
            .find(|(_, g)| quiet::left_location(g, p.sha256.as_deref()))
            .map(|(k, g)| (k.clone(), g.rule.clone(), g.files, g.runs));
        let Some((group, rule, files, runs)) = hit else {
            return;
        };
        let key = format!("{}|{}", now.date_naive(), p.group_key());
        if let Some(o) = book.observations.get_mut(&key) {
            o.quiet = Some(QuietInfo {
                rule,
                group,
                files,
                runs,
                why: Why::LeftLocation,
            });
        }
    }

    pub fn observe(&self, p: &ProgramIdentity, blocked: bool, now: DateTime<Utc>) {
        let day = now.date_naive();
        let key = format!("{day}|{}", p.group_key());
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        let o = book.observations.entry(key).or_insert_with(|| Observation {
            day,
            program: p.clone(),
            runs: 0,
            blocked: 0,
            first_seen: Some(now),
            last_seen: Some(now),
            installed_only: false,
            quiet: None,
        });
        o.runs = o.runs.saturating_add(1);
        if blocked {
            o.blocked = o.blocked.saturating_add(1);
        }
        o.last_seen = Some(now);
        // A copy that MyDM didn't install counts over one it did: the server never approves by
        // name what also came from elsewhere.
        let from_mdm = |p: &ProgramIdentity| {
            p.origin
                .as_ref()
                .is_some_and(|o| o.channel == InstallChannel::Mdm)
        };
        if from_mdm(&o.program) && !from_mdm(p) {
            o.program.origin = p.origin.clone();
        }
        if o.program.path.is_none() {
            o.program.path = p.path.clone();
        }
    }

    /// Saves the in-memory book (the watcher adds to it between rounds).
    pub fn flush(&self) {
        let _g = BOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = save(&self.dir, &book) {
            tracing::warn!(error = %format!("{e:#}"), "app control book not saved");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decide_and_record(
    rt: &Runtime,
    cfg: &Config,
    p: &ProgramIdentity,
    facts: Option<&RunFacts>,
    user: Option<String>,
    user_name: Option<String>,
    mechanism: &str,
    now: DateTime<Utc>,
) -> Check {
    if p.system || p.mydm {
        return Check {
            block: false,
            reason: Reason::BuiltIn,
        };
    }
    let p = &cfg.with_origin(p);
    if cfg
        .exceptions
        .iter()
        .any(|e| e.until > now && e.rule.matches(p))
    {
        if cfg.record {
            rt.observe(p, false, now);
        }
        return Check {
            block: false,
            reason: Reason::Exception,
        };
    }
    let class = facts
        .map(|f| classify_run(cfg, p, f))
        .unwrap_or(Class::Ordinary(None));
    let mut v = cfg.eff.decide(p);
    // Developer builds under an allow list (`dev_builds_allow`): only unlisted ones, never a
    // program a block entry names, and only within the guard rails (classify checked them).
    let mut dev_audit = false;
    if let Class::Quiet {
        dev_build: true, ..
    } = &class
    {
        if v.block && v.reason == Reason::NotListed {
            match cfg.eff.report_handling.dev_builds_allow {
                DevBuildsAllow::Allow => v.block = false,
                DevBuildsAllow::Audit => {
                    v.block = false;
                    dev_audit = cfg.mode >= Mode::Audit;
                }
                _ => {}
            }
        }
    }
    let quiet = matches!(class, Class::Quiet { .. });
    if cfg.record {
        if quiet {
            rt.observe_quiet(
                cfg,
                p,
                &class,
                (v.block && cfg.mode >= Mode::Audit) || dev_audit,
                now,
            );
        } else {
            rt.observe(p, v.block && cfg.mode >= Mode::Audit, now);
            rt.note_left_location(p, now);
        }
    }
    // A quiet group's blocks are one event per group and day; the others only count.
    let event_info = |kind_due: bool| -> Option<Option<QuietInfo>> {
        if !quiet {
            return Some(None);
        }
        if !kind_due {
            return None;
        }
        rt.quiet_event_due(&class, now).map(Some)
    };
    if dev_audit {
        if let Some(q) = event_info(true) {
            rt.note(
                cfg,
                p,
                EventKind::WouldBlock,
                Reason::NotListed,
                user.clone(),
                user_name.clone(),
                mechanism,
                now,
                q,
            );
        }
    }
    match cfg.mode {
        Mode::Enforce if v.block => {
            if let Some(q) = event_info(true) {
                rt.note(
                    cfg,
                    p,
                    EventKind::Blocked,
                    v.reason.clone(),
                    user,
                    user_name,
                    mechanism,
                    now,
                    q,
                );
            }
            return Check {
                block: true,
                reason: v.reason,
            };
        }
        Mode::Audit | Mode::Enforce if v.block => {
            if let Some(q) = event_info(true) {
                rt.note(
                    cfg,
                    p,
                    EventKind::WouldBlock,
                    v.reason.clone(),
                    user.clone(),
                    user_name.clone(),
                    mechanism,
                    now,
                    q,
                );
            }
        }
        _ => {}
    }
    if cfg.mode >= Mode::Train && cfg.eff.watched(p).is_some() {
        rt.note(
            cfg,
            p,
            EventKind::Used,
            v.reason.clone(),
            user,
            user_name,
            mechanism,
            now,
            None,
        );
    }
    Check {
        block: false,
        reason: v.reason,
    }
}

// =============================================================================================
// Configure after every round
// =============================================================================================

/// The held `desktop.app_control@1` settings (already verified and merged).
pub fn settings(merged: &MergedPolicy) -> Vec<DesktopSetting> {
    merged
        .settings
        .iter()
        .filter(|m| m.setting.setting_type == DESKTOP_SETTING)
        .filter_map(|m| serde_json::from_value(m.setting.value.clone()).ok())
        .collect()
}

/// What a watcher knows about one run, for quiet reporting's guard rails (`mdm_core::quiet`).
#[derive(Debug, Clone, Default)]
pub struct RunFacts {
    /// Administrator token, root, SYSTEM.
    pub elevated: bool,
    /// Run by another account than the one that owns the file or its profile.
    pub other_account: bool,
    pub started_as: StartedAs,
    /// The parent process, when the watcher identified it.
    pub parent: Option<ProgramIdentity>,
    /// The running user's profile or home folder.
    pub profile: Option<String>,
    pub location: Location,
}

/// Classify a run for quiet reporting.
fn classify_run(cfg: &Config, p: &ProgramIdentity, f: &RunFacts) -> Class {
    let Some(path) = p.path.as_deref() else {
        return Class::Ordinary(None);
    };
    let windows = match cfg.platform {
        Some(pl) => pl == Platform::Windows,
        None => cfg!(windows),
    };
    let cx = quiet::Context {
        path,
        windows,
        identity: p,
        profile: f.profile.as_deref(),
        location: f.location,
        elevated: f.elevated,
        other_account: f.other_account,
        started_as: f.started_as,
        parent: f.parent.as_ref(),
    };
    quiet::classify(&cfg.eff.report_handling, &cx, &path_exists)
}

/// For project markers: a file or folder exists; `dir/*.ext` = any file with that extension.
fn path_exists(p: &str) -> bool {
    match p.rsplit_once('/') {
        Some((dir, pat)) if pat.starts_with("*.") => {
            let ext = pat[1..].to_lowercase();
            std::fs::read_dir(dir)
                .map(|rd| {
                    rd.flatten().any(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .to_lowercase()
                            .ends_with(&ext)
                    })
                })
                .unwrap_or(false)
        }
        _ => Path::new(p).exists(),
    }
}

/// The configuration from the held settings and the book.
pub fn compute(
    desktop: &[DesktopSetting],
    book: &Book,
    now: DateTime<Utc>,
    boot: Option<(u64, u64)>,
) -> Config {
    let eff = Effective::merge(desktop, &[], now);
    let mut mode = eff.mode;
    if mode == Mode::Enforce && book.suspended(now) {
        mode = Mode::Audit;
    }
    let override_on = book.training_active(now, boot);
    if override_on && mode < Mode::Train {
        mode = Mode::Train;
    }
    let record = matches!(mode, Mode::Train | Mode::Audit) || override_on;
    Config {
        eff,
        mode,
        record,
        exceptions: book
            .exceptions
            .iter()
            .filter(|e| e.until > now)
            .cloned()
            .collect(),
        platform: None,
        origins: Default::default(),
        installing: Default::default(),
    }
}

/// `(boot id, seconds since boot)` where the OS tells them.
fn boot_clock(sys: &dyn Sys) -> Option<(u64, u64)> {
    let boot = sys.boot_time()?;
    let now = Utc::now().timestamp().max(0) as u64;
    Some((boot, now.saturating_sub(boot)))
}

/// The configuration the held lists, the book and the installed apps give now.
fn refresh(dir: &Path, sys: &dyn Sys, merged: &MergedPolicy) -> (Arc<Runtime>, Config) {
    let now = Utc::now();
    let desktop = settings(merged);
    let rt = runtime_for(dir);
    let boot = boot_clock(sys);
    let cfg = {
        let mut book = rt.book.lock().unwrap_or_else(|e| e.into_inner());
        book.prune(now);
        let mut cfg = compute(&desktop, &book, now, boot);
        cfg.platform = Some(sys.platform());
        cfg.origins = Arc::new(crate::app_origin::Origins::load(
            dir,
            sys.platform(),
            merged,
        ));
        cfg
    };
    *rt.cfg.write().unwrap_or_else(|e| e.into_inner()) = cfg.clone();
    (rt, cfg)
}

/// After every round (and offline enforcement): what is in force, the OS side (pins, App Control
/// policies) and the watcher. Returns problems for the round's report.
pub fn configure(dir: &Path, sys: &dyn Sys, merged: &MergedPolicy) -> Vec<String> {
    let (rt, cfg) = refresh(dir, sys, merged);
    // Filled only where a watcher exists (Linux, Windows); FreeBSD has none yet.
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(unused_mut))]
    let mut problems = vec![];
    let _ = &cfg;
    #[cfg(target_os = "linux")]
    if sys.platform() == Platform::Linux {
        problems.extend(linux::configure(&rt, sys, &cfg));
    }
    #[cfg(windows)]
    if sys.platform() == Platform::Windows {
        problems.extend(windows::configure(&rt, sys, &cfg));
    }
    rt.flush();
    problems
}

/// Every state directory this process knows (the service registers its own each round).
fn known_dirs() -> Vec<PathBuf> {
    RUNTIMES
        .get()
        .map(|m| {
            m.lock()
                .unwrap_or_else(|e| e.into_inner())
                .keys()
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// Before the round installs apps (Windows): the lists and the packages just downloaded, so
/// [`installing`] knows them. After a restart of the service the OS still has the policy while
/// the configuration is empty.
pub fn before_installs(dir: &Path, sys: &dyn Sys, merged: &MergedPolicy) {
    remember_self_updating(&settings(merged));
    if sys.platform() != Platform::Windows {
        return;
    }
    let rt = runtime_for(dir);
    let policy = {
        let b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
        !b.wdac_policies.is_empty() || b.applocker.is_some()
    };
    if policy || rt.config().blocking() {
        refresh(dir, sys, merged);
    }
}

/// Right before a package is installed (Windows, App Control enforced): the policy gets the
/// package and, until the round ends, what carries its signer and product and what lies in the
/// app's folders. Installers start the programs they have just written, whose hashes nobody
/// knows yet. [`configure`] at the end of the round puts the lasting rules back.
pub fn installing(sys: &dyn Sys, package: &str) {
    if sys.platform() != Platform::Windows {
        return;
    }
    for rt in known_dirs().iter().filter_map(|d| runtime(d)) {
        let mut cfg = rt.config();
        let app = cfg.origins.packages.iter().find(|(f, _)| f == package);
        let Some(app) = app.map(|(_, a)| *a) else {
            continue;
        };
        if !cfg.blocking() || cfg.eff.windows == mdm_core::app_control::WindowsMechanism::Applocker
        {
            continue;
        }
        cfg.installing.insert(app);
        *rt.cfg.write().unwrap_or_else(|e| e.into_inner()) = cfg.clone();
        #[cfg(windows)]
        for p in windows::configure(&rt, sys, &cfg) {
            tracing::warn!(problem = %p, "app control before an install");
        }
    }
}

thread_local! {
    static SELF_UPDATING: std::cell::RefCell<BTreeSet<Uuid>> = const { std::cell::RefCell::new(BTreeSet::new()) };
}

pub(crate) fn remember_self_updating(all: &[DesktopSetting]) {
    let apps = all
        .iter()
        .flat_map(|s| s.entries.iter().chain(&s.always_allow))
        .filter(|e| e.action == core::Action::Allow)
        // Linux: the app's package in any version.
        .filter(|e| e.rule.self_update || e.rule.kind == core::RuleKind::Package)
        .filter_map(|e| e.rule.app_id)
        .collect();
    SELF_UPDATING.with(|s| *s.borrow_mut() = apps);
}

/// Whether a list held in this round says that this catalog app may update itself (the automatic
/// rule "Apps that update themselves"). Then its policy never puts an older version back.
pub fn updates_itself(app: Uuid) -> bool {
    SELF_UPDATING.with(|s| s.borrow().contains(&app))
}

/// Whether a list is enforced or audited here now, so what an installer unpacks is judged.
pub fn judging() -> bool {
    known_dirs()
        .iter()
        .any(|d| runtime(d).is_some_and(|r| matches!(r.config().mode, Mode::Audit | Mode::Enforce)))
}

/// Unenroll: removes every pin and policy app control added, and stops the watcher.
pub fn teardown_all(sys: &dyn Sys) -> Vec<String> {
    known_dirs()
        .into_iter()
        .filter_map(|d| teardown(&d, sys).err())
        .collect()
}

/// Removes every pin and policy app control added (setting dropped, unenroll).
pub fn teardown(dir: &Path, sys: &dyn Sys) -> Result<(), String> {
    let rt = runtime_for(dir);
    *rt.cfg.write().unwrap_or_else(|e| e.into_inner()) = Config::default();
    #[cfg(target_os = "linux")]
    if sys.platform() == Platform::Linux {
        linux::configure(&rt, sys, &Config::default());
    }
    #[cfg(windows)]
    if sys.platform() == Platform::Windows {
        windows::configure(&rt, sys, &Config::default());
    }
    let _ = sys;
    rt.flush();
    Ok(())
}

// =============================================================================================
// Talking to the server
// =============================================================================================

/// The day summaries waiting to be sent, each with how many quiet groups of its rule were seen
/// that day.
fn quiet_summary(rt: &Runtime) -> Vec<QuietSummary> {
    let b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
    b.quiet_summary
        .values()
        .map(|s| {
            let mut s = s.clone();
            s.groups = b
                .quiet_groups
                .values()
                .filter(|g| g.rule == s.rule && g.last_seen.date_naive() == s.day)
                .count() as u32;
            s
        })
        .collect()
}

/// Sends what was seen and blocked, and the users' requests; learns the decisions.
pub async fn sync(client: &Client, dir: &Path) -> Result<()> {
    let rt = runtime_for(dir);
    let (obs, events, requests, lacks) = {
        let b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
        (
            b.observations.clone(),
            b.events.clone(),
            b.requests.clone(),
            b.server_lacks_endpoints,
        )
    };
    let has_summary = !rt
        .book
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .quiet_summary
        .is_empty();
    if lacks
        || (obs.is_empty()
            && events.is_empty()
            && requests.is_empty()
            && !has_summary
            && !has_open_requests(&rt))
    {
        return Ok(());
    }
    // Observations in batches.
    let mut keys: Vec<String> = obs.keys().cloned().collect();
    let summary = quiet_summary(&rt);
    if keys.is_empty() && !summary.is_empty() {
        // Only a summary to send: one batch without observations.
        keys.push(String::new());
    }
    let mut first_batch = true;
    for chunk in keys.chunks(core::MAX_OBSERVATIONS) {
        let batch = ObservationBatch {
            v: 1,
            observations: chunk.iter().filter_map(|k| obs.get(k).cloned()).collect(),
            // The day's summary goes with the first batch.
            quiet_summary: if first_batch { summary.clone() } else { vec![] },
        };
        first_batch = false;
        let resp = client
            .post("/device/v1/app-control/observations", &batch)
            .await?;
        if resp.status == reqwest::StatusCode::NOT_FOUND {
            mark_lacking(&rt);
            return Ok(());
        }
        resp.ok()?;
        let mut b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
        for s in &batch.quiet_summary {
            // Counted since: kept for the next summary.
            let key = format!("{}|{}", s.day, s.rule);
            if let Some(cur) = b.quiet_summary.get_mut(&key) {
                cur.runs = cur.runs.saturating_sub(s.runs);
                cur.files = cur.files.saturating_sub(s.files);
                if cur.runs == 0 && cur.files == 0 {
                    b.quiet_summary.remove(&key);
                }
            }
        }
        for k in chunk {
            // Counts added since the batch was taken stay to be sent next time.
            if let (Some(sent), Some(cur)) = (obs.get(k), b.observations.get_mut(k)) {
                cur.runs = cur.runs.saturating_sub(sent.runs);
                cur.blocked = cur.blocked.saturating_sub(sent.blocked);
                if cur.runs == 0 && cur.blocked == 0 {
                    b.observations.remove(k);
                }
            }
        }
    }
    let ev: Vec<Event> = events.iter().take(core::MAX_EVENTS).cloned().collect();
    let batch = EventBatch {
        v: 1,
        events: ev.clone(),
        requests: requests.clone(),
    };
    let resp = client.post("/device/v1/app-control/events", &batch).await?;
    if resp.status == reqwest::StatusCode::NOT_FOUND {
        mark_lacking(&rt);
        return Ok(());
    }
    let answer: EventAnswer = resp.ok()?.json()?;
    {
        let mut b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
        let sent: std::collections::BTreeSet<Uuid> = ev.iter().map(|e| e.id).collect();
        // An event whose count grew while it was on its way is sent again with the rest only.
        b.events.retain(|e| {
            !sent.contains(&e.id) || ev.iter().any(|x| x.id == e.id && x.count != e.count)
        });
        for e in b.events.iter_mut() {
            if let Some(x) = ev.iter().find(|x| x.id == e.id) {
                e.count = e.count.saturating_sub(x.count).max(1);
                e.id = Uuid::new_v4();
            }
        }
        let rq: std::collections::BTreeSet<Uuid> = requests.iter().map(|r| r.id).collect();
        b.requests.retain(|r| !rq.contains(&r.id));
        apply_decisions(&mut b, &answer.decisions);
    }
    rt.flush();
    Ok(())
}

fn has_open_requests(rt: &Runtime) -> bool {
    rt.book
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .request_states
        .values()
        .any(|s| s.state == RequestState::Pending)
}

fn mark_lacking(rt: &Runtime) {
    let mut b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
    b.server_lacks_endpoints = true;
    for s in b.request_states.values_mut() {
        if s.state == RequestState::Pending {
            s.state = RequestState::Unknown;
            s.message = Some("the MDM server doesn't take app requests yet".into());
        }
    }
}

pub fn apply_decisions(b: &mut Book, decisions: &[RequestDecision]) {
    for d in decisions {
        if let Some(s) = b.request_states.get_mut(&d.id) {
            s.state = d.state;
            s.until = d.until;
            s.message = d.message.clone();
        }
    }
}

// =============================================================================================
// Commands
// =============================================================================================

use mdm_core::policy::CommandStatus;

pub fn train_command(
    dir: &Path,
    sys: &dyn Sys,
    params: &Value,
    now: DateTime<Utc>,
) -> (CommandStatus, String) {
    let p: TrainParams = match serde_json::from_value(params.clone()) {
        Ok(p) => p,
        Err(e) => return (CommandStatus::Failed, format!("bad params: {e}")),
    };
    let minutes = core::clamp_train_minutes(p.duration_minutes);
    let boot = boot_clock(sys);
    let r = with_book(dir, |b| {
        if minutes == 0 {
            b.train_until = None;
            b.train_until_boot = None;
            b.train_note = None;
        } else {
            b.train_until = Some(now + Duration::minutes(minutes as i64));
            b.train_until_boot = boot.map(|(id, up)| (id, up + minutes as u64 * 60));
            b.train_note = p.note.clone();
        }
    });
    match r {
        Ok(()) if minutes == 0 => (CommandStatus::Done, "training stopped".into()),
        Ok(()) => (
            CommandStatus::Done,
            format!(
                "training until {}",
                (now + Duration::minutes(minutes as i64)).to_rfc3339()
            ),
        ),
        Err(e) => (CommandStatus::Failed, format!("{e:#}")),
    }
}

pub fn allow_command(dir: &Path, params: &Value, now: DateTime<Utc>) -> (CommandStatus, String) {
    let p: AllowParams = match serde_json::from_value(params.clone()) {
        Ok(p) => p,
        Err(e) => return (CommandStatus::Failed, format!("bad params: {e}")),
    };
    if let Err(e) = p.rule.validate(true) {
        return (CommandStatus::Failed, e);
    }
    let until = p
        .until
        .min(now + Duration::minutes(core::ALLOW_MAX_MINUTES as i64));
    if until <= now {
        return (
            CommandStatus::Done,
            "the exception had already ended".into(),
        );
    }
    let r = with_book(dir, |b| {
        b.exceptions.retain(|e| e.rule != p.rule);
        b.exceptions.push(Exception {
            rule: p.rule.clone(),
            name: p.name.clone(),
            until,
            request_id: p.request_id,
        });
        if let Some(id) = p.request_id {
            if let Some(s) = b.request_states.get_mut(&id) {
                s.state = RequestState::Approved;
                s.until = Some(until);
            }
        }
    });
    match r {
        Ok(()) => (
            CommandStatus::Done,
            format!("{} allowed until {}", p.name, until.to_rfc3339()),
        ),
        Err(e) => (CommandStatus::Failed, format!("{e:#}")),
    }
}

pub fn suspend_command(dir: &Path, params: &Value, now: DateTime<Utc>) -> (CommandStatus, String) {
    let p: SuspendParams = match serde_json::from_value(params.clone()) {
        Ok(p) => p,
        Err(e) => return (CommandStatus::Failed, format!("bad params: {e}")),
    };
    let minutes = p.minutes.min(core::SUSPEND_MAX_MINUTES);
    let r = with_book(dir, |b| {
        b.suspend_until = (minutes > 0).then(|| now + Duration::minutes(minutes as i64));
    });
    match r {
        Ok(()) if minutes == 0 => (CommandStatus::Done, "enforcement back on".into()),
        Ok(()) => (
            CommandStatus::Done,
            format!("enforcement suspended for {minutes} minutes (audit only)"),
        ),
        Err(e) => (CommandStatus::Failed, format!("{e:#}")),
    }
}

// =============================================================================================
// Local socket: the tray's Blocked list and Request approval
// =============================================================================================

/// The caller's own blocks (root / SYSTEM / an administrator sees all).
pub fn blocked_list(dir: &Path, caller: Option<&str>, sees_all: bool) -> BlockedList {
    let rt = runtime_for(dir);
    let cfg = rt.config();
    let b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
    let items = b
        .recent
        .iter()
        .filter(|r| sees_all || r.user.is_none() || r.user.as_deref() == caller)
        .map(|r| BlockedItem {
            id: r.id.to_string(),
            at: r.at,
            name: r.program.display_name(),
            path: r.program.path.clone(),
            reason: match r.reason {
                Reason::Blocked { .. } => "blocked".into(),
                _ => "not_listed".into(),
            },
            count: r.count,
            request: r
                .request_id
                .and_then(|id| b.request_states.get(&id).cloned()),
            kind: None,
            device: None,
        })
        .collect();
    BlockedList {
        items,
        styles: cfg.eff.notify.user_style.clone(),
        message: cfg.eff.notify.message.clone(),
        can_request: cfg.eff.exceptions_allowed && cfg.mode == Mode::Enforce,
        durations_minutes: cfg.eff.request_durations_minutes.clone(),
    }
}

/// A user asks for a blocked program to be allowed. The program comes from the agent's own
/// record of that block, never from the client.
#[allow(clippy::too_many_arguments)]
pub fn request_approval(
    dir: &Path,
    block_id: &str,
    caller: Option<&str>,
    caller_name: Option<&str>,
    sees_all: bool,
    reason: Option<&str>,
    minutes: Option<u32>,
    now: DateTime<Utc>,
) -> Result<RequestStatus, String> {
    let rt = runtime_for(dir);
    let cfg = rt.config();
    if !cfg.eff.exceptions_allowed {
        return Err("your organisation doesn't take requests for blocked apps".into());
    }
    let id: Uuid = block_id.parse().map_err(|_| "unknown block".to_string())?;
    let reason: Option<String> = reason
        .map(|r| r.trim().chars().take(core::MAX_MESSAGE).collect::<String>())
        .filter(|r| !r.is_empty() && !r.chars().any(|c| c.is_control() && c != '\n'));
    let durations = &cfg.eff.request_durations_minutes;
    let minutes = minutes.unwrap_or_else(|| durations.first().copied().unwrap_or(1440));
    if !durations.is_empty() && !durations.contains(&minutes) {
        return Err(format!(
            "choose one of the offered durations ({durations:?} minutes)"
        ));
    }
    let mut b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
    let Some(r) = b.recent.iter().find(|r| r.id == id).cloned() else {
        return Err("unknown block".into());
    };
    if !sees_all && r.user.is_some() && r.user.as_deref() != caller {
        return Err("unknown block".into());
    }
    if let Some(rid) = r.request_id {
        if let Some(s) = b.request_states.get(&rid) {
            if s.state == RequestState::Pending {
                return Ok(s.clone());
            }
        }
    }
    if b.requests.len() >= MAX_PENDING_REQUESTS {
        return Err("too many requests are waiting; try again later".into());
    }
    let rid = Uuid::new_v4();
    b.requests.push(DeviceRequest {
        id: rid,
        at: now,
        program: r.program.clone(),
        reason,
        minutes,
        user: caller_name
            .map(String::from)
            .or_else(|| caller.map(String::from)),
    });
    let status = RequestStatus {
        state: RequestState::Pending,
        until: None,
        message: None,
    };
    b.request_states.insert(rid, status.clone());
    for x in b
        .recent
        .iter_mut()
        .filter(|x| x.program.group_key() == r.program.group_key())
    {
        x.request_id = Some(rid);
    }
    drop(b);
    rt.flush();
    Ok(status)
}

// =============================================================================================
// The setting plugin
// =============================================================================================

/// `desktop.app_control@1`: the setting's state; the work is done by [`configure`] over all held
/// app control settings together.
pub struct AppControl {
    pub dir: Option<PathBuf>,
}

impl Plugin for AppControl {
    fn name(&self) -> &'static str {
        "desktop.app_control"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        crate::winver::needs_windows_10(sys)
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let s: DesktopSetting = match serde_json::from_value(value.clone()) {
            Ok(s) => s,
            Err(e) => return Applied::failed(format!("unreadable setting: {e}"), prev.cloned()),
        };
        if s.mode == Mode::Unknown {
            return Applied {
                state: SettingState::Unsupported,
                detail: Some("this agent doesn't know the mode".into()),
                record: prev.cloned(),
            };
        }
        let support = support(sys, &s);
        let record = Some(json!({"mode": s.mode.as_str()}));
        match support {
            Support::Yes(detail) => Applied {
                state: if prev == record.as_ref() {
                    SettingState::Compliant
                } else {
                    SettingState::Applied
                },
                detail: Some(detail),
                record,
            },
            Support::No(why) => Applied {
                state: SettingState::Unsupported,
                detail: Some(why),
                record,
            },
        }
    }
    /// A dropped setting changes nothing here: [`configure`] runs after every round with all the
    /// held settings and undoes what none of them asks for any more (undoing here would briefly
    /// lift enforcement when one app control setting replaces another, found on the Ubuntu lab
    /// VM). Unenroll calls [`teardown_all`].
    fn remove(&self, sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        match &self.dir {
            Some(d) => teardown(d, sys),
            None => Ok(()),
        }
    }
}

pub enum Support {
    Yes(String),
    No(String),
}

/// Whether this device can do what the setting asks, and how.
pub fn support(sys: &dyn Sys, s: &DesktopSetting) -> Support {
    if s.mode == Mode::Off {
        return Support::Yes("off".into());
    }
    match sys.platform() {
        #[cfg(target_os = "linux")]
        Platform::Linux => linux::support(sys, s),
        #[cfg(windows)]
        Platform::Windows => windows::support(sys, s),
        p => Support::No(format!("app control isn't available on {}", p.as_str())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::app_control::{Action, Entry, ListKind};

    fn t(h: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-02T08:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
            + Duration::hours(h)
    }

    fn rt(dir: &Path, cfg: Config) -> Runtime {
        Runtime {
            dir: dir.to_path_buf(),
            cfg: RwLock::new(cfg),
            book: Mutex::new(Book::default()),
            last: Mutex::new(HashMap::new()),
            on_block: RwLock::new(None),
        }
    }

    fn allow_list(mode: Mode) -> DesktopSetting {
        DesktopSetting {
            mode,
            list_kind: ListKind::Allow,
            entries: vec![Entry {
                id: "l:ff".into(),
                name: "Firefox".into(),
                action: Action::Allow,
                rule: Rule::publisher("Mozilla Corporation", None),
                app_key: None,
                notify_on_use: false,
                notify_on_block: true,
            }],
            ..Default::default()
        }
    }

    /// An app added while the list is enforced: its installer must be known before it runs.
    #[test]
    fn a_new_package_is_known_before_it_is_installed() {
        let dir = std::env::temp_dir().join(format!("mydm-appctl-{}", Uuid::new_v4()));
        let content = crate::content::dir(&dir);
        std::fs::create_dir_all(&content).unwrap();
        let sha = "ab".repeat(32);
        std::fs::write(content.join(format!("{sha}.exe")), b"x").unwrap();
        let app = Uuid::new_v4();
        let setting = |kind: &str, value: serde_json::Value| mdm_core::policy::MergedSetting {
            setting: serde_json::from_value(serde_json::json!({"type": kind, "value": value}))
                .unwrap(),
            policy_id: Uuid::nil(),
            policy_version: 1,
            priority: 0,
        };
        let merged = MergedPolicy {
            settings: vec![
                setting(
                    "desktop.app_control@1",
                    serde_json::to_value(allow_list(Mode::Enforce)).unwrap(),
                ),
                setting(
                    "desktop.applications@1",
                    serde_json::json!({"format": "exe", "mdm": {"app_id": app, "sha256": sha}}),
                ),
            ],
            overridden: vec![],
        };
        let sys = crate::sys::FakeSys::new(Platform::Windows);
        let held = || runtime_for(&dir).config().origins.packages.len();
        // Nothing enforced yet: the round configures app control at its end.
        before_installs(&dir, &sys, &merged);
        assert_eq!(held(), 0);
        runtime_for(&dir).cfg.write().unwrap().mode = Mode::Enforce;
        before_installs(&dir, &sys, &merged);
        assert_eq!(held(), 1);
        assert!(runtime_for(&dir).config().blocking());
        let package = runtime_for(&dir).config().origins.packages[0].0.clone();
        installing(&sys, "another.exe");
        assert!(runtime_for(&dir).config().installing.is_empty());
        installing(&sys, &package);
        assert!(runtime_for(&dir).config().installing.contains(&app));
        // The round's end closes it.
        configure(&dir, &sys, &merged);
        assert!(runtime_for(&dir).config().installing.is_empty());
        let _ = teardown(&dir, &sys);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn tool() -> ProgramIdentity {
        ProgramIdentity {
            path: Some("/tmp/tool".into()),
            sha256: Some("e".repeat(64)),
            user_writable: true,
            ..Default::default()
        }
    }

    /// Quiet reporting end to end in the runtime (PLAN.md, "Quiet reporting: special handling for
    /// noisy apps"): 500 rebuilds of one project in a day are one observation plus a summary; an
    /// elevated run is reported in full; a build copied out of its tree is marked; under an
    /// enforced allow list a project's blocks are one event a day, and `dev_builds_allow: allow`
    /// lets unlisted builds run.
    #[test]
    fn rebuilds_are_grouped_and_reported_only_when_it_matters() {
        let home = std::env::temp_dir().join(format!("mdm-quiet-{}", Uuid::new_v4()));
        let proj = home.join("src").join("tool");
        let out = proj.join("target").join("debug");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(proj.join("Cargo.toml"), "[package]").unwrap();
        let build = |i: u32| ProgramIdentity {
            path: Some(
                out.join(if i.is_multiple_of(2) {
                    "tool"
                } else {
                    "tool-3f2a9c81d0e4"
                })
                .to_string_lossy()
                .to_string(),
            ),
            sha256: Some(format!("{i:064x}")),
            ..Default::default()
        };
        let facts = RunFacts {
            profile: Some(home.to_string_lossy().to_string()),
            ..Default::default()
        };
        // Training: everything is recorded.
        let s = DesktopSetting {
            mode: Mode::Train,
            ..Default::default()
        };
        let cfg = compute(&[s], &Book::default(), t(0), None);
        let dir = home.join("state");
        std::fs::create_dir_all(&dir).unwrap();
        let r = rt(&dir, cfg.clone());
        for i in 0..500 {
            r.check_with(&build(i), Some(&facts), None, None, "test", t(0));
        }
        {
            let b = r.book.lock().unwrap();
            let quiet: Vec<&Observation> = b
                .observations
                .values()
                .filter(|o| o.quiet.is_some())
                .collect();
            assert_eq!(b.observations.len(), 1, "one row for 500 builds");
            let q = quiet[0].quiet.as_ref().unwrap();
            assert_eq!(
                (q.rule.as_str(), q.why),
                ("developer_builds", Why::FirstSeen)
            );
            assert_eq!(quiet[0].runs, 500, "later runs that day add to the row");
            assert_eq!(b.quiet_groups.len(), 1);
            assert_eq!(b.quiet_groups.values().next().unwrap().files, 500);
        }
        // The row was sent; the next day's builds only count (until the report-after period).
        r.book.lock().unwrap().observations.clear();
        for i in 500..510 {
            r.check_with(&build(i), Some(&facts), None, None, "test", t(24));
        }
        {
            let b = r.book.lock().unwrap();
            assert!(b.observations.is_empty());
            let s = b.quiet_summary.values().next().unwrap();
            assert_eq!((s.runs, s.files), (10, 10));
        }
        // Elevated: never quiet, reported as an ordinary program.
        let elevated = RunFacts {
            elevated: true,
            ..facts.clone()
        };
        r.check_with(&build(600), Some(&elevated), None, None, "test", t(24));
        assert!(r
            .book
            .lock()
            .unwrap()
            .observations
            .values()
            .any(|o| o.quiet.is_none()));
        // The newest build copied elsewhere: its row says the group left its location.
        let newest = r
            .book
            .lock()
            .unwrap()
            .quiet_groups
            .values()
            .next()
            .unwrap()
            .newest_sha256
            .clone();
        let copied = ProgramIdentity {
            path: Some(home.join("bin").join("tool").to_string_lossy().to_string()),
            sha256: newest,
            ..Default::default()
        };
        r.check_with(&copied, Some(&facts), None, None, "test", t(25));
        assert!(r
            .book
            .lock()
            .unwrap()
            .observations
            .values()
            .any(|o| o.quiet.as_ref().is_some_and(|q| q.why == Why::LeftLocation)));
        // Without facts nothing is quieted (older watchers): an ordinary row per hash.
        r.book.lock().unwrap().observations.clear();
        r.check(&build(700), None, None, "test", t(26));
        assert!(r
            .book
            .lock()
            .unwrap()
            .observations
            .values()
            .all(|o| o.quiet.is_none()));

        // Enforced allow list: builds are unlisted, blocked, one event per project and day.
        let enforce = compute(&[allow_list(Mode::Enforce)], &Book::default(), t(0), None);
        let r2 = rt(&dir, enforce.clone());
        for i in 0..50 {
            assert!(
                r2.check_with(&build(i), Some(&facts), None, None, "test", t(i as i64 % 3))
                    .block
            );
        }
        let blocked: Vec<Event> = r2.book.lock().unwrap().events.clone();
        assert_eq!(blocked.len(), 1, "{blocked:?}");
        assert_eq!(blocked[0].quiet.as_ref().unwrap().why, Why::Blocked);
        // ... and allowed when the policy says so (still within the guard rails).
        let mut s = allow_list(Mode::Enforce);
        s.report_handling.dev_builds_allow = DevBuildsAllow::Allow;
        let allowing = compute(&[s], &Book::default(), t(0), None);
        let r3 = rt(&dir, allowing);
        assert!(
            !r3.check_with(&build(1), Some(&facts), None, None, "test", t(0))
                .block
        );
        assert!(
            r3.check_with(&build(1), Some(&elevated), None, None, "test", t(0))
                .block,
            "elevated: never"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn per_device_training_turns_off_into_train_and_ends_by_clock_or_uptime() {
        let mut b = Book::default();
        assert_eq!(compute(&[], &b, t(0), None).mode, Mode::Off);
        b.train_until = Some(t(2));
        b.train_until_boot = Some((100, 5000));
        let c = compute(&[], &b, t(1), Some((100, 4000)));
        assert_eq!((c.mode, c.record), (Mode::Train, true));
        // The clock was turned back, but uptime ran out: training ends.
        assert_eq!(compute(&[], &b, t(1), Some((100, 6000))).mode, Mode::Off);
        // After a restart only the clock counts.
        assert_eq!(compute(&[], &b, t(1), Some((200, 10))).mode, Mode::Train);
        assert_eq!(compute(&[], &b, t(3), Some((200, 10))).mode, Mode::Off);
        // Training on top of enforce keeps enforcing and records.
        let c = compute(&[allow_list(Mode::Enforce)], &b, t(1), None);
        assert_eq!((c.mode, c.record), (Mode::Enforce, true));
    }

    #[test]
    fn suspension_turns_enforce_into_audit() {
        let b = Book {
            suspend_until: Some(t(1)),
            ..Default::default()
        };
        assert_eq!(
            compute(&[allow_list(Mode::Enforce)], &b, t(0), None).mode,
            Mode::Audit
        );
        assert_eq!(
            compute(&[allow_list(Mode::Enforce)], &b, t(2), None).mode,
            Mode::Enforce
        );
    }

    #[test]
    fn enforce_blocks_records_once_per_interval_and_exceptions_allow() {
        let dir = std::env::temp_dir().join(format!("ac-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = compute(&[allow_list(Mode::Enforce)], &Book::default(), t(0), None);
        cfg.record = true;
        let r = rt(&dir, cfg.clone());
        let c = r.check(
            &tool(),
            Some("1000".into()),
            Some("alice".into()),
            "fanotify",
            t(0),
        );
        assert!(c.block);
        assert_eq!(c.reason, Reason::NotListed);
        r.check(
            &tool(),
            Some("1000".into()),
            None,
            "fanotify",
            t(0) + Duration::minutes(1),
        );
        {
            let b = r.book.lock().unwrap();
            assert_eq!(
                b.events.len(),
                1,
                "repeats within the interval are collapsed"
            );
            assert_eq!(b.events[0].count, 2);
            assert_eq!(b.recent.len(), 1);
            assert_eq!(b.recent[0].count, 2);
            assert_eq!(b.observations.values().next().unwrap().runs, 2);
            assert_eq!(b.observations.values().next().unwrap().blocked, 2);
        }
        r.check(&tool(), None, None, "fanotify", t(1));
        assert_eq!(r.book.lock().unwrap().events.len(), 2);
        // An approved request allows it until it ends.
        let mut cfg2 = cfg.clone();
        cfg2.exceptions = vec![Exception {
            rule: tool().strongest_rule().unwrap(),
            name: "tool".into(),
            until: t(5),
            request_id: None,
        }];
        *r.cfg.write().unwrap() = cfg2;
        assert_eq!(
            r.check(&tool(), None, None, "fanotify", t(2)).reason,
            Reason::Exception
        );
        assert!(r.check(&tool(), None, None, "fanotify", t(6)).block);
        // The agent's own files and OS components always run.
        let own = ProgramIdentity {
            mydm: true,
            ..tool()
        };
        assert!(!r.check(&own, None, None, "fanotify", t(6)).block);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn audit_and_train_never_block() {
        let dir = std::env::temp_dir();
        for mode in [Mode::Audit, Mode::Train] {
            let cfg = compute(&[allow_list(mode)], &Book::default(), t(0), None);
            let r = rt(&dir, cfg);
            assert!(!r.check(&tool(), None, None, "x", t(0)).block);
            let b = r.book.lock().unwrap();
            assert_eq!(b.observations.len(), 1);
            assert_eq!(b.events.len(), usize::from(mode == Mode::Audit), "{mode:?}");
            assert!(
                b.recent.is_empty(),
                "users aren't told about audit or training"
            );
        }
    }

    #[test]
    fn requests_come_from_the_agents_own_record_and_per_user() {
        let dir = std::env::temp_dir().join(format!("ac-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = runtime_for(&dir);
        let mut cfg = compute(&[allow_list(Mode::Enforce)], &Book::default(), t(0), None);
        cfg.eff.request_durations_minutes = vec![60, 1440];
        *rt.cfg.write().unwrap() = cfg;
        rt.check(
            &tool(),
            Some("1000".into()),
            Some("alice".into()),
            "fanotify",
            Utc::now(),
        );
        let list = blocked_list(&dir, Some("1000"), false);
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.items[0].reason, "not_listed");
        assert!(list.can_request);
        assert!(
            blocked_list(&dir, Some("1001"), false).items.is_empty(),
            "other users don't see it"
        );
        assert_eq!(blocked_list(&dir, None, true).items.len(), 1);
        let id = list.items[0].id.clone();
        assert!(request_approval(
            &dir,
            &id,
            Some("1001"),
            None,
            false,
            None,
            Some(60),
            Utc::now()
        )
        .is_err());
        assert!(
            request_approval(
                &dir,
                &id,
                Some("1000"),
                None,
                false,
                None,
                Some(5),
                Utc::now()
            )
            .is_err(),
            "only offered durations"
        );
        let s = request_approval(
            &dir,
            &id,
            Some("1000"),
            Some("alice"),
            false,
            Some("report"),
            Some(60),
            Utc::now(),
        )
        .unwrap();
        assert_eq!(s.state, RequestState::Pending);
        // Asking again returns the same pending request.
        request_approval(
            &dir,
            &id,
            Some("1000"),
            Some("alice"),
            false,
            None,
            Some(60),
            Utc::now(),
        )
        .unwrap();
        let b = rt.book.lock().unwrap().clone();
        assert_eq!(b.requests.len(), 1);
        assert_eq!(b.requests[0].program, tool());
        assert_eq!(b.requests[0].user.as_deref(), Some("alice"));
        let rid = b.requests[0].id;
        drop(b);
        // The server's decision reaches the tray's list.
        {
            let mut b = rt.book.lock().unwrap();
            apply_decisions(
                &mut b,
                &[RequestDecision {
                    id: rid,
                    state: RequestState::Denied,
                    until: None,
                    message: Some("no".into()),
                }],
            );
        }
        let list = blocked_list(&dir, Some("1000"), false);
        assert_eq!(
            list.items[0].request.as_ref().unwrap().state,
            RequestState::Denied
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn commands_train_allow_and_suspend() {
        let dir = std::env::temp_dir().join(format!("ac-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let sys = crate::sys::FakeSys::new(Platform::Linux);
        let now = Utc::now();
        let (s, d) = train_command(&dir, &sys, &json!({"duration_minutes": 10}), now);
        assert_eq!(s, CommandStatus::Done, "{d}");
        let b = load(&dir);
        assert_eq!(
            b.train_until,
            Some(now + Duration::minutes(core::TRAIN_MIN_MINUTES as i64)),
            "at least an hour"
        );
        train_command(&dir, &sys, &json!({"duration_minutes": 0}), now);
        assert!(load(&dir).train_until.is_none());
        let (s, _) = allow_command(
            &dir,
            &json!({"match": {"kind": "hash", "sha256": "e".repeat(64)}, "name": "tool", "until": now + Duration::hours(1)}),
            now,
        );
        assert_eq!(s, CommandStatus::Done);
        assert_eq!(load(&dir).exceptions.len(), 1);
        let (s, _) = allow_command(
            &dir,
            &json!({"match": {"kind": "hash", "sha256": "zz"}, "name": "x", "until": now}),
            now,
        );
        assert_eq!(s, CommandStatus::Failed);
        suspend_command(&dir, &json!({"minutes": 99999}), now);
        assert_eq!(
            load(&dir).suspend_until,
            Some(now + Duration::minutes(core::SUSPEND_MAX_MINUTES as i64))
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
