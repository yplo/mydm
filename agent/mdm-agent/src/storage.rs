// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The agent's storage budget and log controls (docs/design/storage-limits-and-logging-controls.md,
//! "Agent storage job"; setting `mdm.agent_storage@1`).
//!
//! - **Log controls**, applied every round: the log level (with a temporary `debug_until` that
//!   switches back by itself) through the subscriber's reload handle, and the size limit and
//!   number of old files of `agent.log` (Windows; Linux and FreeBSD log to the journal or syslog).
//!   `MDM_LOG` set in the environment wins (lab runs).
//! - **Storage job**, at most once an hour at the end of a round: measures what the agent holds
//!   (state and log folders) and the free space of its volume, lists what could go and asks
//!   [`mdm_core::storage::plan`]: installers of settings already carried out first (category
//!   cache), then old log files, oldest first. Everything else (state, keys, the current log,
//!   installers still needed) is protected. Log files past `log_retention_days` are deleted
//!   whatever the budget says.
//! - **Evicted installers** are remembered in `storage.json`: the content cache doesn't fetch them
//!   again until a setting that uses one is no longer carried out (an app removed by hand, a new
//!   install), so a tight budget costs a download and one round's delay, never a failure. With
//!   the server out of reach such an app can't be put back until it is reachable again, which
//!   is why only a budget breach evicts anything.
//! - The last check goes into the `mdm` inventory section as `storage` (older servers keep it as
//!   part of that section; nothing reads it there yet).

use chrono::{DateTime, Duration, Utc};
use mdm_core::api::SettingReport;
use mdm_core::policy::{MergedPolicy, SettingState};
use mdm_core::storage::{BudgetConfig, Category, Item, RotatingLog, Usage};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// The setting type's name.
pub const TYPE: &str = "mdm.agent_storage";
/// Where the job keeps what it knows, in the state folder.
const BOOK: &str = "storage.json";
/// How often the job measures.
const EVERY_SECS: i64 = 3600;
/// The agent's own log file.
pub const LOG_NAME: &str = "agent.log";

/// `mdm.agent_storage@1` with the schema's defaults, clamped to its ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Controls {
    pub log_level: String,
    pub debug_until: Option<DateTime<Utc>>,
    pub log_max_bytes: u64,
    pub log_keep: usize,
    pub log_retention_days: i64,
    pub budget: BudgetConfig,
}

impl Default for Controls {
    fn default() -> Self {
        Self::from_value(None)
    }
}

impl Controls {
    pub fn from_value(v: Option<&Value>) -> Self {
        let get = |k: &str| v.and_then(|v| v.get(k)).and_then(Value::as_u64);
        let level = v
            .and_then(|v| v["log_level"].as_str())
            .filter(|l| LEVELS.contains(l))
            .unwrap_or("info");
        let mut budget = BudgetConfig::default();
        if let Some(p) = get("free_percent") {
            budget.free_percent = p.clamp(1, 100) as u8;
        }
        if let Some(m) = get("fixed_mb") {
            budget.fixed_bytes = m.min(10 << 20) << 20;
        }
        if let Some(m) = get("min_free_mb") {
            budget.min_free_bytes = m.min(1 << 20) << 20;
        }
        Self {
            log_level: level.into(),
            debug_until: v
                .and_then(|v| v["debug_until"].as_str())
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&Utc)),
            log_max_bytes: get("log_max_mb").unwrap_or(10).clamp(1, 1024) << 20,
            log_keep: get("log_keep").unwrap_or(3).min(20) as usize,
            log_retention_days: get("log_retention_days").unwrap_or(90).clamp(1, 3650) as i64,
            budget,
        }
    }

    pub fn of(merged: Option<&MergedPolicy>) -> Self {
        Self::from_value(merged.and_then(|m| {
            m.settings
                .iter()
                .find(|s| s.setting.type_name() == TYPE)
                .map(|s| &s.setting.value)
        }))
    }

    /// The level in force now: `debug_until` lifts it to debug until then.
    pub fn level_at(&self, now: DateTime<Utc>) -> &str {
        let debug = self.debug_until.is_some_and(|t| now < t);
        if debug && rank(&self.log_level) < rank("debug") {
            "debug"
        } else {
            &self.log_level
        }
    }
}

const LEVELS: &[&str] = &["error", "warn", "info", "debug", "trace"];

fn rank(l: &str) -> usize {
    LEVELS.iter().position(|x| *x == l).unwrap_or(2)
}

/// The tracing filter for a level: debug and trace are for the agent's own code, so the HTTP and
/// TLS libraries don't drown its lines.
pub fn filter_for(level: &str) -> String {
    match level {
        "debug" => "info,mdm_agent=debug,mdm_core=debug".into(),
        "trace" => "debug,mdm_agent=trace,mdm_core=trace".into(),
        l if LEVELS.contains(&l) => l.into(),
        _ => "info".into(),
    }
}

/// `agent.log`, shared between the subscriber and the log controls.
pub struct SharedLog(Mutex<RotatingLog>);

impl SharedLog {
    pub fn new(log: RotatingLog) -> Arc<Self> {
        Arc::new(Self(Mutex::new(log)))
    }
}

impl Write for &SharedLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).flush()
    }
}

type Reload = Box<dyn Fn(&str) -> bool + Send + Sync>;
static LOG: OnceLock<Arc<SharedLog>> = OnceLock::new();
static RELOAD: OnceLock<Reload> = OnceLock::new();
static IN_FORCE: Mutex<Option<(String, u64, usize)>> = Mutex::new(None);

/// The service's log file (Windows), so the log controls can change its limits.
pub fn register_log(log: Arc<SharedLog>) {
    let _ = LOG.set(log);
}

/// How to change the subscriber's filter; not registered when `MDM_LOG` is set.
pub fn register_reload(f: Reload) {
    let _ = RELOAD.set(f);
}

/// Apply the log controls (every round; only changes are acted on).
pub fn apply_logging(c: &Controls, now: DateTime<Utc>) {
    let filter = filter_for(c.level_at(now));
    let want = (filter.clone(), c.log_max_bytes, c.log_keep);
    let mut cur = IN_FORCE.lock().unwrap_or_else(|e| e.into_inner());
    if cur.as_ref() == Some(&want) {
        return;
    }
    let old = cur.as_ref().map(|c| c.0.clone());
    if old.as_deref() != Some(filter.as_str()) {
        if let Some(reload) = RELOAD.get() {
            if reload(&filter) {
                tracing::info!(filter = %filter, "log level changed");
            }
        }
    }
    if let Some(log) = LOG.get() {
        log.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_limits(c.log_max_bytes, c.log_keep);
    }
    *cur = Some(want);
}

/// What the job keeps between runs.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Book {
    #[serde(default)]
    checked_at: Option<DateTime<Utc>>,
    /// A pruning run that stopped between the marks goes on to the stop mark next time.
    #[serde(default)]
    pruning: bool,
    /// Cache file names deleted for space while their setting was carried out.
    #[serde(default)]
    evicted: BTreeSet<String>,
    #[serde(default)]
    last: Option<Report>,
}

/// The last check, as reported in the inventory.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub checked_at: Option<DateTime<Utc>>,
    /// What the agent holds: state, installers and logs.
    pub own_bytes: u64,
    pub cache_bytes: u64,
    pub log_bytes: u64,
    /// Free space on the state folder's volume (`None`: not measured).
    pub free_bytes: Option<u64>,
    pub limit_bytes: Option<u64>,
    /// Deleted by this check for the budget, and how much that freed.
    pub deleted: usize,
    pub freed_bytes: u64,
    /// Log files past their retention, deleted by this check.
    pub expired_logs: usize,
    /// Still above the budget after everything allowed went.
    pub still_over: bool,
    /// Free space below the minimum.
    pub low_space: bool,
}

fn book_path(state_dir: &Path) -> PathBuf {
    state_dir.join(BOOK)
}

fn read_book(state_dir: &Path) -> Book {
    std::fs::read(book_path(state_dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_book(state_dir: &Path, b: &Book) {
    let path = book_path(state_dir);
    let tmp = path.with_extension("json.tmp");
    if let Ok(bytes) = serde_json::to_vec_pretty(b) {
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

/// Cache files the content cache must not fetch again for now.
pub fn evicted(state_dir: &Path) -> BTreeSet<String> {
    read_book(state_dir).evicted
}

/// The last check, for the inventory.
pub fn last_report(state_dir: &Path) -> Option<Report> {
    read_book(state_dir).last
}

fn carried_out(s: &SettingState) -> bool {
    matches!(s, SettingState::Compliant | SettingState::Applied)
}

/// Which cache files belong only to settings that are carried out (`reports` from a round).
fn done_files(merged: &MergedPolicy, reports: &[SettingReport]) -> BTreeSet<String> {
    let state: BTreeMap<(&str, &str), &SettingState> = reports
        .iter()
        .map(|r| ((r.setting_type.as_str(), r.id.as_str()), &r.state))
        .collect();
    let mut done = BTreeSet::new();
    let mut needed = BTreeSet::new();
    for (ty, id, _, name) in crate::content::wanted_by_setting(merged) {
        if state
            .get(&(ty.as_str(), id.as_str()))
            .is_some_and(|s| carried_out(s))
        {
            done.insert(name);
        } else {
            needed.insert(name);
        }
    }
    done.retain(|n| !needed.contains(n));
    done
}

/// Before the content cache fetches: an evicted installer whose setting is no longer carried out
/// (or that no setting names any more) is forgotten, so it is fetched again or never thought of.
pub fn settle(state_dir: &Path, merged: &MergedPolicy, last: &[SettingReport]) {
    let mut b = read_book(state_dir);
    if b.evicted.is_empty() {
        return;
    }
    let done = done_files(merged, last);
    let before = b.evicted.len();
    b.evicted.retain(|n| done.contains(n));
    if b.evicted.len() != before {
        write_book(state_dir, &b);
    }
}

fn mtime(m: &std::fs::Metadata) -> i64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn dir_size(p: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    rd.flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => dir_size(&e.path()),
            Ok(t) if t.is_file() => e.metadata().map(|m| m.len()).unwrap_or(0),
            _ => 0,
        })
        .sum()
}

/// A log file of the agent's in the log folder: `*.log` or a rolled-over `*.log.N`.
fn is_log(name: &str) -> bool {
    name.ends_with(".log")
        || name
            .rsplit_once(".log.")
            .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Free space on the volume holding `p` (the mount point with the longest matching prefix).
pub fn free_space(p: &Path) -> Option<u64> {
    let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let p = p
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_lowercase();
    let disks = sysinfo::Disks::new_with_refreshed_list();
    disks
        .list()
        .iter()
        .filter_map(|d| {
            let m = d.mount_point().to_string_lossy().to_lowercase();
            p.starts_with(&m).then_some((m.len(), d.available_space()))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, free)| free)
}

/// The job, at most once an hour (`force` for tests and `mydm-agent storage`).
pub fn run(
    state_dir: &Path,
    log_dir: &Path,
    merged: &MergedPolicy,
    reports: &[SettingReport],
    now: DateTime<Utc>,
    force: bool,
) -> Option<Report> {
    let book = read_book(state_dir);
    if !force
        && book
            .checked_at
            .is_some_and(|t| now >= t && now - t < Duration::seconds(EVERY_SECS))
    {
        return None;
    }
    let free = free_space(state_dir);
    Some(check(state_dir, log_dir, merged, reports, free, now))
}

/// One check with the free space measured by the caller.
pub fn check(
    state_dir: &Path,
    log_dir: &Path,
    merged: &MergedPolicy,
    reports: &[SettingReport],
    free: Option<u64>,
    now: DateTime<Utc>,
) -> Report {
    let c = Controls::of(Some(merged));
    let mut book = read_book(state_dir);
    let mut r = Report {
        checked_at: Some(now),
        free_bytes: free,
        ..Report::default()
    };

    // Logs past their retention go whatever the budget says; the current log never.
    let cutoff = (now - Duration::days(c.log_retention_days)).timestamp();
    let mut items = vec![];
    if let Ok(rd) = std::fs::read_dir(log_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(m) = e.metadata() else { continue };
            if !m.is_file() || !is_log(&name) {
                continue;
            }
            let at = mtime(&m);
            let current = name == LOG_NAME;
            if !current && at < cutoff && std::fs::remove_file(e.path()).is_ok() {
                r.expired_logs += 1;
                continue;
            }
            items.push(Item {
                category: Category::InfoLog,
                id: e.path().to_string_lossy().into_owned(),
                bytes: m.len(),
                at,
                protected: current,
                archived: false,
            });
        }
    }
    // Installers: only those of settings carried out may go.
    let done = done_files(merged, reports);
    let cache = crate::content::dir(state_dir);
    if let Ok(rd) = std::fs::read_dir(&cache) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(m) = e.metadata() else { continue };
            if !m.is_file() {
                continue;
            }
            r.cache_bytes += m.len();
            items.push(Item {
                category: Category::Cache,
                id: e.path().to_string_lossy().into_owned(),
                bytes: m.len(),
                at: mtime(&m),
                protected: !done.contains(&name),
                archived: false,
            });
        }
    }
    r.log_bytes = items
        .iter()
        .filter(|i| i.category == Category::InfoLog)
        .map(|i| i.bytes)
        .sum();
    r.own_bytes = dir_size(state_dir);
    if !inside(log_dir, state_dir) {
        r.own_bytes += dir_size(log_dir);
    }

    if let Some(free_bytes) = free {
        let usage = Usage {
            own_bytes: r.own_bytes,
            free_bytes,
        };
        r.limit_bytes = Some(c.budget.budget(usage).limit_bytes);
        let p = mdm_core::storage::plan(&c.budget, usage, &items, book.pruning, false);
        r.low_space = p.pause_collection;
        r.still_over = p.still_over;
        for id in &p.delete {
            let path = Path::new(id);
            let bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            if std::fs::remove_file(path).is_err() {
                continue;
            }
            r.deleted += 1;
            r.freed_bytes += bytes;
            if path.parent() == Some(cache.as_path()) {
                if let Some(n) = path.file_name() {
                    book.evicted.insert(n.to_string_lossy().into_owned());
                }
            }
        }
        // Between the marks the next check carries on down to the stop mark.
        book.pruning = !p.delete.is_empty() && p.still_over;
        if r.deleted > 0 || r.still_over || r.low_space {
            tracing::warn!(
                deleted = r.deleted,
                freed_mb = r.freed_bytes >> 20,
                still_over = r.still_over,
                low_space = r.low_space,
                "storage budget: the agent pruned its logs and installers"
            );
        }
    }
    tracing::debug!(
        own_mb = r.own_bytes >> 20,
        cache_mb = r.cache_bytes >> 20,
        log_mb = r.log_bytes >> 20,
        free_mb = r.free_bytes.map(|b| b >> 20),
        limit_mb = r.limit_bytes.map(|b| b >> 20),
        expired_logs = r.expired_logs,
        "storage check"
    );
    book.checked_at = Some(now);
    book.last = Some(r.clone());
    write_book(state_dir, &book);
    r
}

/// `a` is `b` or a folder inside it (Windows keeps its logs in the state folder).
fn inside(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a.starts_with(b),
        _ => a.starts_with(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::policy::{MergedSetting, Setting};
    use serde_json::json;

    fn merged(values: &[(&str, &str, Value)]) -> MergedPolicy {
        MergedPolicy {
            settings: values
                .iter()
                .map(|(t, id, v)| MergedSetting {
                    setting: Setting {
                        setting_type: (*t).into(),
                        id: (*id).into(),
                        platforms: vec![],
                        scope: Default::default(),
                        value: v.clone(),
                    },
                    policy_id: uuid::Uuid::nil(),
                    policy_version: 1,
                    priority: 0,
                })
                .collect(),
            overridden: vec![],
        }
    }

    fn report(t: &str, id: &str, state: SettingState) -> SettingReport {
        SettingReport {
            setting_type: t.into(),
            id: id.into(),
            scope: Default::default(),
            state,
            detail: None,
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mdm-storage-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn app(sha: char) -> Value {
        json!({"format": "msi", "mdm": {"sha256": sha.to_string().repeat(64)}})
    }

    #[test]
    fn controls_take_defaults_and_clamp() {
        let c = Controls::of(None);
        assert_eq!(c.log_level, "info");
        assert_eq!(c.log_max_bytes, 10 << 20);
        assert_eq!(c.log_keep, 3);
        assert_eq!(c.budget, BudgetConfig::default());
        let c = Controls::from_value(Some(&json!({
            "log_level": "loud", "log_max_mb": 0, "log_keep": 99, "free_percent": 250,
            "fixed_mb": 512, "min_free_mb": 100
        })));
        assert_eq!(c.log_level, "info");
        assert_eq!(c.log_max_bytes, 1 << 20);
        assert_eq!(c.log_keep, 20);
        assert_eq!(c.budget.free_percent, 100);
        assert_eq!(c.budget.fixed_bytes, 512 << 20);
        assert_eq!(c.budget.min_free_bytes, 100 << 20);
    }

    #[test]
    fn temporary_debug_switches_back_by_itself() {
        let now = Utc::now();
        let c = Controls::from_value(Some(&json!({
            "log_level": "warn", "debug_until": (now + Duration::hours(2)).to_rfc3339()
        })));
        assert_eq!(c.level_at(now), "debug");
        assert_eq!(c.level_at(now + Duration::hours(3)), "warn");
        // A more detailed level stays as it is.
        let c = Controls::from_value(Some(&json!({
            "log_level": "trace", "debug_until": (now + Duration::hours(2)).to_rfc3339()
        })));
        assert_eq!(c.level_at(now), "trace");
        assert_eq!(filter_for("debug"), "info,mdm_agent=debug,mdm_core=debug");
        assert_eq!(filter_for("nonsense"), "info");
    }

    #[test]
    fn log_names() {
        assert!(is_log("agent.log"));
        assert!(is_log("agent.log.3"));
        assert!(is_log("admin-run-1.log"));
        assert!(!is_log("state.json"));
        assert!(!is_log("agent.log.part"));
        assert!(!is_log("catalog"));
    }

    #[test]
    fn only_installers_of_settings_carried_out_go_and_stay_away_until_needed() {
        let dir = tmp("evict");
        let logs = dir.join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        let cache = crate::content::dir(&dir);
        std::fs::create_dir_all(&cache).unwrap();
        let a = format!("{}.msi", "a".repeat(64));
        let b = format!("{}.msi", "b".repeat(64));
        std::fs::write(cache.join(&a), vec![0u8; 3 << 20]).unwrap();
        std::fs::write(cache.join(&b), vec![0u8; 3 << 20]).unwrap();
        std::fs::write(logs.join(LOG_NAME), vec![0u8; 1 << 20]).unwrap();
        let m = merged(&[
            ("desktop.applications@1", "a", app('a')),
            ("desktop.applications@1", "b", app('b')),
            (
                "mdm.agent_storage@1",
                "default",
                json!({"fixed_mb": 4, "min_free_mb": 0}),
            ),
        ]);
        let reports = vec![
            report("desktop.applications@1", "a", SettingState::Compliant),
            report("desktop.applications@1", "b", SettingState::Pending),
        ];
        let r = check(&dir, &logs, &m, &reports, Some(100 << 30), Utc::now());
        // 7 MB held against a 4 MB budget: the installed app's installer goes, the pending one
        // and the current log stay, so it is still over.
        assert_eq!(r.deleted, 1);
        assert!(!cache.join(&a).exists() && cache.join(&b).exists());
        assert!(logs.join(LOG_NAME).exists());
        assert!(r.still_over);
        assert!(evicted(&dir).contains(&a));
        assert_eq!(last_report(&dir).unwrap().deleted, 1);

        // Still installed: the installer stays away.
        settle(&dir, &m, &reports);
        assert!(evicted(&dir).contains(&a));
        // Removed by hand (the plugin waits for the download): fetched again.
        settle(
            &dir,
            &m,
            &[report("desktop.applications@1", "a", SettingState::Pending)],
        );
        assert!(evicted(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn within_budget_nothing_goes_but_old_logs_expire() {
        let dir = tmp("expire");
        let logs = dir.join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(logs.join(LOG_NAME), b"now").unwrap();
        std::fs::write(logs.join("admin-run-1.log"), b"old").unwrap();
        std::fs::write(logs.join("notes.txt"), b"not ours").unwrap();
        let m = merged(&[(
            "mdm.agent_storage@1",
            "default",
            json!({"log_retention_days": 30}),
        )]);
        // Checked as if a year from now: everything is older than 30 days.
        let later = Utc::now() + Duration::days(365);
        let r = check(&dir, &logs, &m, &[], Some(100 << 30), later);
        assert_eq!(r.expired_logs, 1);
        assert_eq!(r.deleted, 0);
        assert!(!r.still_over && !r.low_space);
        assert!(logs.join(LOG_NAME).exists() && logs.join("notes.txt").exists());
        assert!(!logs.join("admin-run-1.log").exists());
        // Hourly: a second run within the hour does nothing.
        assert!(run(&dir, &logs, &m, &[], later, false).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
