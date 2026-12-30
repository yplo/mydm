// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App Store installs that need a restart (docs/design/restarts-for-app-store-installs.md):
//! the restart itself, by the person's button or by `desktop.startup_install@1`, and finishing the
//! install after it.
//!
//! `crate::appstore` keeps which apps wait. Without the setting the store offers **Restart now**
//! and the install goes on in the first round after the restart. With `restart: automatic` the
//! agent asks for the restart itself, through `crate::schedule`, so business hours, activity and
//! the questions of `mdm.install_prompts@1` still count. With `before_sign_in` (Windows)
//! [`at_start`] carries on before anyone works on the computer: the tray program covers the
//! sign-in screen, as SYSTEM and without taking any input, until the installs are done.
//!
//! In the automatic mode the computer restarts again while the system still asks for it after
//! that, at most [`MORE_RESTARTS`] times: some of those requests never go away. Then the agent
//! stops and the setting's report says so.
//!
//! Nobody is ever locked out: the view closes by itself at the time limit, when the agent doesn't
//! answer it for a minute, and when it is stopped; it changes nothing about how Windows starts or
//! signs people in; and it is shown at most once per start of the computer.

use crate::appstore;
use crate::plugins::{Applied, Plugin};
use crate::state::Store;
use crate::sys::{RegValue, Sys};
use chrono::{DateTime, Duration, Utc};
use mdm_core::api::SettingReport;
use mdm_core::local::StartupInstall;
use mdm_core::policy::{MergedPolicy, SettingState};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration as StdDuration, Instant};

pub const TYPE: &str = "desktop.startup_install";
/// The start of the computer the view was last shown in.
const SHOWN: &str = "startup-install";
/// The restarts of the automatic mode for the apps at hand.
const CHAIN: &str = "store-restarts.json";
/// Restarts after the first one while the system keeps asking for it.
pub const MORE_RESTARTS: u32 = 3;
/// Right after a start Windows is still tidying up what the restart was for.
const SETTLE_TRIES: u32 = 12;
const SETTLE_WAIT: StdDuration = StdDuration::from_millis(if cfg!(test) { 10 } else { 5000 });
/// The person pressed **Restart now**: time to see what happens, in seconds.
const NOW_SECS: u32 = 10;
/// Longer than Windows takes to stop the agent after that.
const GOING_DOWN: std::time::Duration = std::time::Duration::from_secs(120);

/// `desktop.startup_install@1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    pub automatic: bool,
    pub warning_minutes: u32,
    pub before_sign_in: bool,
    /// At every start: sync first, and install what the policy requires before the sign-in.
    pub at_every_start: bool,
    pub max_minutes: u32,
}

impl Rules {
    pub fn from_value(v: &Value) -> Rules {
        let n = |k: &str, default: u64, min: u64, max: u64| {
            v[k].as_u64().unwrap_or(default).clamp(min, max) as u32
        };
        Rules {
            automatic: v["restart"].as_str() == Some("automatic"),
            warning_minutes: n("warning_minutes", 5, 1, 60),
            before_sign_in: v["before_sign_in"].as_bool().unwrap_or(false),
            at_every_start: v["at_every_start"].as_bool().unwrap_or(false),
            max_minutes: n("max_minutes", 30, 5, 120),
        }
    }
}

/// The setting in force: the policy of the highest priority.
pub fn rules(merged: &MergedPolicy) -> Option<Rules> {
    merged
        .settings
        .iter()
        .filter(|s| s.setting.type_name() == TYPE)
        .max_by_key(|s| s.priority)
        .map(|s| Rules::from_value(&s.setting.value))
}

/// Names this start of the computer. Where the system doesn't say, each start of the agent counts.
pub fn boot(sys: &dyn Sys) -> String {
    static ELSE: OnceLock<String> = OnceLock::new();
    sys.boot_id().unwrap_or_else(|| {
        ELSE.get_or_init(|| uuid::Uuid::new_v4().to_string())
            .clone()
    })
}

/// After a round applied the settings: apps that now wait for a restart, and with
/// `restart: automatic` the restart, which `crate::schedule::restart_round_asking` carries out.
pub fn after_apply(
    dir: &Path,
    merged: &MergedPolicy,
    applied: &BTreeMap<String, Value>,
    marked: &[String],
) {
    if !appstore::note_restarts(dir, applied, marked) {
        return;
    }
    if let Some(r) = rules(merged).filter(|r| r.automatic) {
        let waiting = appstore::load(dir);
        let ids: Vec<String> = waiting
            .iter()
            .filter(|(_, r)| r.restart.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        // At the start of the computer `at_start` restarts it itself, without a second warning.
        if AT_START.load(Ordering::SeqCst) {
            return;
        }
        // Someone asked for an app: counted from the beginning.
        save_chain(
            dir,
            &Chain {
                names: names(merged, &ids),
                ..Chain::default()
            },
        );
        crate::schedule::request_restart_warning(dir, Utc::now(), r.warning_minutes);
    }
}

// --- Restarting again ----------------------------------------------------------------------------

/// [`at_start`] is at work.
static AT_START: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Chain {
    /// The apps it is about.
    names: Vec<String>,
    /// Further restarts so far.
    #[serde(default)]
    more: u32,
    /// The system still asked after [`MORE_RESTARTS`] of them.
    #[serde(default)]
    stopped: bool,
}

fn chain(dir: &Path) -> Option<Chain> {
    serde_json::from_slice(&std::fs::read(dir.join(CHAIN)).ok()?).ok()
}

/// Whether it is written down; a restart that isn't doesn't happen.
fn save_chain(dir: &Path, c: &Chain) -> bool {
    let r = serde_json::to_vec(c)
        .map_err(anyhow::Error::from)
        .and_then(|b| crate::state::write_private(&dir.join(CHAIN), &b));
    if let Err(e) = &r {
        tracing::warn!(error = %e, "restarts for app store installs");
    }
    r.is_ok()
}

#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// Nothing asks for a restart any more.
    Done,
    /// Restart; the number of this further restart.
    Restart(u32),
    /// Asked for too often.
    Stop,
}

/// After the installs at a start of the computer: restart again, or not.
fn next(dir: &Path, asks: bool) -> Next {
    let Some(mut c) = chain(dir).filter(|c| !c.stopped) else {
        return Next::Done;
    };
    if !asks {
        let _ = std::fs::remove_file(dir.join(CHAIN));
        return Next::Done;
    }
    if c.more >= MORE_RESTARTS {
        c.stopped = true;
        save_chain(dir, &c);
        tracing::warn!(
            "the system still asks for a restart after {MORE_RESTARTS} more; not restarted again"
        );
        return Next::Stop;
    }
    c.more += 1;
    // Counted before it happens.
    if !save_chain(dir, &c) {
        return Next::Stop;
    }
    Next::Restart(c.more)
}

/// `desktop.startup_install@1`'s report says when the agent stopped restarting.
pub fn report(dir: &Path, sys: &dyn Sys, reports: &mut [SettingReport]) {
    if !chain(dir).is_some_and(|c| c.stopped) {
        return;
    }
    if !crate::schedule::restart_pending(sys) {
        let _ = std::fs::remove_file(dir.join(CHAIN));
        return;
    }
    for r in reports
        .iter_mut()
        .filter(|r| r.setting_type.split('@').next() == Some(TYPE))
    {
        r.detail = Some(format!(
            "the system still asks for a restart after {MORE_RESTARTS} further restarts; not restarted again"
        ));
    }
}

/// **Restart now** in the store, from `caller`; `Err` is the error code and text for the socket.
pub fn restart_now(
    dir: &Path,
    sys: &dyn Sys,
    caller: &str,
    others_ok: bool,
) -> Result<(), (&'static str, &'static str)> {
    if !appstore::restart_waits(dir) {
        return Err(("gone", "no app waits for a restart"));
    }
    let people = crate::install_prompts::people(sys);
    if !people.iter().any(|p| p == caller) {
        return Err((
            "refused",
            "only people signed in at this computer restart it",
        ));
    }
    if people.len() > 1 && !others_ok {
        return Err(("others", "somebody else is signed in too"));
    }
    let msg = "MyDM: restarting to finish installing apps.";
    let secs = NOW_SECS.to_string();
    let r = match sys.platform() {
        Platform::Windows => sys.run("shutdown.exe", &["/r", "/t", &secs, "/c", msg]),
        _ => sys.run("shutdown", &["-r", "now", msg]),
    };
    match r {
        // 1190: a restart is on its way already.
        Ok(o) if o.ok() || o.code == 1190 => {
            tracing::info!(by = caller, "restart for app store installs");
            Ok(())
        }
        Ok(o) => {
            tracing::warn!("restart for app store installs: {}", o.text());
            Err(("failed", "the computer couldn't be restarted"))
        }
        Err(e) => {
            tracing::warn!(error = %e, "restart for app store installs");
            Err(("failed", "the computer couldn't be restarted"))
        }
    }
}

// --- After the restart ---------------------------------------------------------------------------

/// What a start of the computer installs.
struct Running {
    view: StartupInstall,
    /// Off until there is something to install: a start with nothing to do shows nothing.
    shown: bool,
    /// What the view counts: the setting's key (`type#id`) with its name and package.
    items: BTreeMap<String, Item>,
    /// The one at work, since when.
    current: Option<(String, Instant)>,
    done: BTreeSet<String>,
    /// How long the view may stand, from the moment it shows.
    minutes: u32,
    /// Required apps and updates count too (`at_every_start`).
    required: bool,
    /// One of them wants a restart.
    wants_restart: bool,
}

/// One thing to install at the start of the computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub name: String,
    pub sha256: Option<String>,
    /// What exactly is to be installed: another version is another try.
    pub tag: String,
}

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

fn now_running() -> MutexGuard<'static, Option<Running>> {
    RUNNING.lock().unwrap_or_else(|e| e.into_inner())
}

fn set_running(v: Option<Running>) {
    *now_running() = v;
}

impl Running {
    /// Nothing to show yet.
    fn hidden(r: &Rules, required: bool) -> Running {
        Running {
            view: StartupInstall {
                names: vec![],
                until: Utc::now(),
                done: 0,
                current: None,
                progress: None,
                seconds: 0,
                checking: false,
                restarting: None,
                restarts_max: MORE_RESTARTS,
                required: false,
            },
            shown: false,
            items: BTreeMap::new(),
            current: None,
            done: BTreeSet::new(),
            minutes: r.max_minutes,
            required,
            wants_restart: false,
        }
    }

    fn show(&mut self, now: DateTime<Utc>) {
        if !self.shown {
            self.shown = true;
            self.view.until = now + Duration::minutes(i64::from(self.minutes));
        }
    }

    fn add(&mut self, key: String, item: Item) {
        if !self.items.contains_key(&key) {
            self.view.names.push(item.name.clone());
            self.items.insert(key, item);
        }
    }
}

/// What the view over the sign-in screen shows; `None` closes it.
pub fn running(now: DateTime<Utc>) -> Option<StartupInstall> {
    let r = now_running();
    let r = r.as_ref().filter(|r| r.shown && now < r.view.until)?;
    let mut v = r.view.clone();
    v.done = if r.items.is_empty() {
        // All of them were installed before this start.
        v.names.len() as u32
    } else {
        (r.done.len() as u32).min(v.names.len() as u32)
    };
    // Its download or its installer; what is between them is said by the list of names.
    let progress = |k: &str, i: &Item| {
        crate::progress::of(k)
            .or_else(|| i.sha256.as_deref().and_then(crate::progress::get))
            .filter(|p| {
                use mdm_core::local::InstallPhase::*;
                matches!(p.phase, Downloading | Verifying | Installing)
            })
    };
    if let Some((k, item, since)) = r
        .current
        .as_ref()
        .and_then(|(k, since)| Some((k, r.items.get(k)?, since)))
    {
        v.current = Some(item.name.clone());
        v.progress = progress(k, item);
        v.seconds = since.elapsed().as_secs();
    } else if !v.checking && v.restarting.is_none() {
        // All packages are downloaded before the first installation.
        let loading = r
            .items
            .iter()
            .filter(|(k, _)| !r.done.contains(*k))
            .find_map(|(k, i)| Some((i, progress(k, i)?)));
        if let Some((item, p)) = loading {
            v.current = Some(item.name.clone());
            v.progress = Some(p);
        }
    }
    Some(v)
}

/// At work at the start of the computer, with nothing to show so far.
#[cfg_attr(not(windows), allow(dead_code))]
fn hidden() -> bool {
    now_running().as_ref().is_some_and(|r| !r.shown)
}

/// Whether required apps and updates install now, before anyone signs in: business hours and a
/// busy computer hold nothing then (`crate::schedule::Gate::load`).
pub fn before_anyone(sys: &dyn Sys) -> bool {
    now_running()
        .as_ref()
        .is_some_and(|r| r.shown && r.required)
        && sys.desktop_sessions().is_empty()
}

/// What was tried at how many starts: something that never succeeds must not hold up every start.
const TRIED: &str = "startup-tried.json";
const MAX_TRIES: u32 = 3;

/// In the round of [`at_start`], once the policy is known and before anything is downloaded: the
/// required apps and updates that are missing here. With any, and nobody signed in, the view shows.
pub fn required(
    dir: &Path,
    sys: &dyn Sys,
    merged: &MergedPolicy,
    applied: &BTreeMap<String, Value>,
) {
    if !now_running().as_ref().is_some_and(|r| r.required) || !sys.desktop_sessions().is_empty() {
        return;
    }
    // The policy may have changed with this round.
    if !rules(merged).is_some_and(|r| r.at_every_start) {
        return;
    }
    let mut due = crate::plugins::due(sys, merged, applied);
    let before: BTreeMap<String, (String, u32)> = std::fs::read(dir.join(TRIED))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut tried = BTreeMap::new();
    due.retain(|key, item| {
        let n = before
            .get(key)
            .filter(|(tag, _)| *tag == item.tag)
            .map_or(0, |(_, n)| *n);
        tried.insert(key.clone(), (item.tag.clone(), (n + 1).min(MAX_TRIES + 1)));
        n < MAX_TRIES
    });
    if tried != before {
        let r = serde_json::to_vec(&tried)
            .map_err(anyhow::Error::from)
            .and_then(|b| crate::state::write_private(&dir.join(TRIED), &b));
        if let Err(e) = r {
            tracing::warn!(error = %e, "startup installs not counted: they go on in the background");
            return;
        }
    }
    if due.is_empty() {
        return;
    }
    if let Some(r) = now_running().as_mut() {
        for (key, item) in due {
            r.add(key, item);
        }
        r.view.required = true;
        r.show(Utc::now());
        tracing::info!(apps = ?r.view.names, until = %r.view.until, "installing before the sign-in");
    }
}

/// A plugin starts with the setting `key` (`type#id`).
pub fn starts(key: &str) {
    if let Some(r) = now_running().as_mut() {
        if r.items.contains_key(key) {
            r.current = Some((key.to_string(), Instant::now()));
        }
    }
}

/// It is through with it, which counts as done unless its package is still missing.
pub fn ended(key: &str, state: SettingState, detail: Option<&str>) {
    if let Some(r) = now_running().as_mut() {
        r.current = None;
        if !r.items.contains_key(key) {
            return;
        }
        if state != SettingState::Pending {
            r.done.insert(key.to_string());
        }
        if detail.is_some_and(crate::plugins::applications::asks_for_restart) {
            r.wants_restart = true;
        }
    }
}

/// The offers among `apps`, by the key of their setting.
fn items(merged: &MergedPolicy, apps: &[String]) -> Vec<(String, Item)> {
    appstore::askable(merged)
        .into_iter()
        .filter(|(_, id, _)| apps.iter().any(|a| a == id))
        .map(|(t, id, v)| {
            let sha = v.pointer("/mdm/sha256").and_then(Value::as_str);
            let item = Item {
                name: v["name"].as_str().unwrap_or(id).chars().take(100).collect(),
                sha256: sha.map(String::from),
                tag: String::new(),
            };
            (format!("{t}#{id}"), item)
        })
        .collect()
}

fn names(merged: &MergedPolicy, apps: &[String]) -> Vec<String> {
    items(merged, apps)
        .into_iter()
        .map(|(_, i)| i.name)
        .collect()
}

/// Whether [`at_start`] was at work in this start of the computer already.
fn started_in(dir: &Path, boot: &str) -> bool {
    std::fs::read_to_string(dir.join(SHOWN)).is_ok_and(|b| b == boot)
}

/// Whether the one desktop is that of an account that signs in by itself, in a computer that has
/// just started: Windows is often faster than the agent, and nobody has worked there yet.
fn signed_in_by_itself(sys: &dyn Sys) -> bool {
    let auto = sys.reg_get(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "AutoAdminLogon",
    );
    let up = sys
        .boot_time()
        .map(|b| Utc::now().timestamp().saturating_sub(b as i64));
    matches!(&auto, Ok(Some(RegValue::String(v))) if v.trim() == "1")
        && sys.desktop_sessions().len() == 1
        && up.is_some_and(|s| s < JUST_STARTED)
}

/// Seconds after the start of the computer.
const JUST_STARTED: i64 = 300;

/// The setting, where this start of the computer may cover the sign-in screen: once per start, with
/// nobody signed in yet but an account that signs in by itself. Not in a kiosk, whose account signs in by itself and has no person to wait
/// for. `resumed`: another start with fast startup, which Windows' own start doesn't show.
fn covers(
    dir: &Path,
    sys: &dyn Sys,
    merged: &MergedPolicy,
    boot: &str,
    resumed: bool,
) -> Option<Rules> {
    let r = rules(merged).filter(|r| r.before_sign_in || r.at_every_start)?;
    let kiosk = merged
        .settings
        .iter()
        .any(|s| s.setting.type_name() == "windows.kiosk");
    (sys.platform() == Platform::Windows
        && !kiosk
        && (sys.desktop_sessions().is_empty() || (!resumed && signed_in_by_itself(sys)))
        && (resumed || !started_in(dir, boot)))
    .then_some(r)
}

/// How long a start waits for the network before the ordinary rounds take over. Nobody waits for
/// it: the sign-in screen is free meanwhile.
const NETWORK_WAIT: StdDuration = StdDuration::from_secs(60);
const NETWORK_RETRY: StdDuration = StdDuration::from_secs(5);

/// When the agent starts, or (`resumed`) the computer after a shutdown with fast startup. Installs
/// that waited for the restart go on, at once from the package in the cache, then with a round for
/// what wasn't there. With `at_every_start` that round comes at every start and installs what the
/// policy requires. Where the policy says so, the view covers the sign-in screen meanwhile.
/// Returns whether the device was unenrolled in that round.
pub async fn at_start(
    store: &Store,
    sys: &dyn Sys,
    plugins: &[Box<dyn Plugin>],
    resumed: bool,
) -> bool {
    let boot = boot(sys);
    let apps = if resumed {
        vec![]
    } else {
        appstore::restarted(&store.dir, &boot)
    };
    let Ok(Some(st)) = store.load() else {
        return false;
    };
    let merged = crate::agent::held_merged(&st, sys.platform());
    let going =
        chain(&store.dir).filter(|c| !resumed && !c.stopped && !started_in(&store.dir, &boot));
    let cover = covers(&store.dir, sys, &merged, &boot, resumed);
    let every = cover.as_ref().is_some_and(|r| r.at_every_start);
    if apps.is_empty() && going.is_none() && !every {
        return false;
    }
    // Written first: whatever goes wrong from here on, the next start is an ordinary one.
    if let Err(e) = crate::state::write_private(&store.dir.join(SHOWN), boot.as_bytes()) {
        tracing::warn!(error = %e, "start not remembered: app store installs go on in the rounds");
        return false;
    }
    AT_START.store(true, Ordering::SeqCst);
    if let Some(r) = &cover {
        let mut run = Running::hidden(r, every);
        for (key, item) in items(&merged, &apps) {
            run.add(key, item);
        }
        if run.items.is_empty() {
            // Only the question is left whether the system wants yet another restart.
            run.view.names = going.map(|c| c.names).unwrap_or_default();
        }
        if !run.view.names.is_empty() {
            run.show(Utc::now());
            tracing::info!(apps = ?run.view.names, until = %run.view.until, "installing before the sign-in");
        }
        set_running(Some(run));
        #[cfg(windows)]
        std::thread::spawn(win::cover);
    }
    if !apps.is_empty() {
        if let Err(e) = crate::agent::enforce_offline(store, sys, plugins) {
            tracing::warn!(error = %format!("{e:#}"), "finishing app store installs");
        }
    }
    // A package that wasn't in the cache any more: the server has it.
    let left = appstore::load(&store.dir);
    let left = apps
        .iter()
        .filter_map(|a| left.get(a))
        .any(|r| r.restart.is_none() && !r.gave_up);
    let mut unenrolled = false;
    if every || (cover.is_some() && left) {
        let start = Instant::now();
        loop {
            match crate::agent::round(store, sys, plugins).await {
                Ok(r) => {
                    unenrolled = r.unenrolled;
                    break;
                }
                Err(e) => {
                    tracing::info!(error = %format!("{e:#}"), "sync at the start of the computer");
                    // The network may still be coming up. A busy server is left alone.
                    if start.elapsed() >= NETWORK_WAIT
                        || !sys.desktop_sessions().is_empty()
                        || crate::net::busy_in(&e).is_some()
                    {
                        break;
                    }
                }
            }
            tokio::time::sleep(NETWORK_RETRY).await;
        }
    }
    if !unenrolled {
        // The policy as that round left it.
        let merged = match store.load() {
            Ok(Some(st)) => crate::agent::held_merged(&st, sys.platform()),
            _ => merged,
        };
        again(&store.dir, sys, &merged).await;
    }
    AT_START.store(false, Ordering::SeqCst);
    set_running(None);
    unenrolled
}

/// The end of [`at_start`] in the automatic mode: restarts again while the system asks for it.
async fn again(dir: &Path, sys: &dyn Sys, merged: &MergedPolicy) {
    let Some(rules) = rules(merged).filter(|r| r.automatic) else {
        return;
    };
    // What was installed at this start: only that may restart the computer, not whatever left the
    // flag before.
    let (names, wants) = now_running().as_ref().map_or((vec![], false), |r| {
        let names = if r.done.is_empty() {
            vec![]
        } else {
            r.view.names.clone()
        };
        (names, r.wants_restart)
    });
    let waits = appstore::restart_waits(dir) || wants;
    if chain(dir).is_none() {
        if !waits && names.is_empty() {
            return;
        }
        // The person restarted by hand and an app asks for another one, or a required app or
        // update does.
        save_chain(
            dir,
            &Chain {
                names,
                ..Chain::default()
            },
        );
    }
    if let Some(r) = now_running().as_mut() {
        r.view.checking = true;
    }
    let mut asks = waits || crate::schedule::restart_pending(sys);
    for _ in 0..SETTLE_TRIES {
        if !asks || waits {
            break;
        }
        tokio::time::sleep(SETTLE_WAIT).await;
        asks = crate::schedule::restart_pending(sys);
    }
    let Next::Restart(n) = next(dir, asks) else {
        return;
    };
    tracing::info!(
        n,
        "the system still asks for a restart after app store installs"
    );
    // Somebody works here meanwhile: with the warning, and when the schedule allows it.
    if !sys.desktop_sessions().is_empty() || sys.platform() != Platform::Windows {
        crate::schedule::request_restart_warning(dir, Utc::now(), rules.warning_minutes);
        return;
    }
    if let Some(r) = now_running().as_mut() {
        r.view.restarting = Some(n);
    }
    let secs = NOW_SECS.to_string();
    let msg = "MyDM: restarting to finish installing apps.";
    match sys.run("shutdown.exe", &["/r", "/t", &secs, "/c", msg]) {
        // The view stays until Windows goes down.
        Ok(o) if o.ok() || o.code == 1190 => tokio::time::sleep(GOING_DOWN).await,
        Ok(o) => tracing::warn!("restart for app store installs: {}", o.text()),
        Err(e) => tracing::warn!(error = %e, "restart for app store installs"),
    }
}

/// Ends when the computer wakes up with nobody signed in and the policy wants installs at every
/// start: with fast startup (Windows 8 and later) that is how it starts.
pub async fn woken(store: &Store, sys: &dyn Sys) {
    loop {
        tokio::time::sleep(StdDuration::from_secs(2)).await;
        if !woke() {
            continue;
        }
        let Ok(Some(st)) = store.load() else { continue };
        let merged = crate::agent::held_merged(&st, sys.platform());
        if covers(&store.dir, sys, &merged, &boot(sys), true).is_some_and(|r| r.at_every_start) {
            return;
        }
    }
}

#[cfg(not(windows))]
fn woke() -> bool {
    false
}

// --- The setting's own report ------------------------------------------------------------------

/// `desktop.startup_install@1` is read where it counts; the plugin only reports it compliant.
pub struct StoreRestartPlugin;

impl Plugin for StoreRestartPlugin {
    fn name(&self) -> &'static str {
        "desktop.startup_install"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, _: &dyn Sys, _: &str, _: &Value, _: Option<&Value>) -> Applied {
        Applied::ok(false, None)
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(windows)]
pub use win::{windows_boot_id, woke};

#[cfg(windows)]
mod win {
    use std::io;
    use std::ptr::{null, null_mut};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_TIMEOUT};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId,
        TOKEN_ALL_ACCESS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, KEY_WRITE, REG_OPTION_VOLATILE, REG_SZ,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, TerminateProcess,
        WaitForSingleObject, PROCESS_INFORMATION, STARTUPINFOW,
    };

    /// Starts of the view in one start of the computer, when it keeps ending.
    const TRIES: u32 = 5;

    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// A value in a key that Windows keeps in memory only: gone after a real restart, still there
    /// when the agent restarts and after a shutdown with fast startup.
    pub fn windows_boot_id() -> Option<String> {
        let mut key: HKEY = null_mut();
        let path = wide(r"SOFTWARE\MyDM\ThisStart");
        let name = wide("Id");
        unsafe {
            if RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                null(),
                REG_OPTION_VOLATILE,
                KEY_READ | KEY_WRITE,
                null(),
                &mut key,
                null_mut(),
            ) != 0
            {
                return None;
            }
            let mut buf = [0u16; 64];
            let mut len = std::mem::size_of_val(&buf) as u32;
            let read = RegQueryValueExW(
                key,
                name.as_ptr(),
                null(),
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            );
            let held = (read == 0)
                .then(|| String::from_utf16_lossy(&buf[..len as usize / 2]))
                .map(|s| s.trim_end_matches('\0').to_string())
                .filter(|s| !s.is_empty());
            let id = held.or_else(|| {
                let id = uuid::Uuid::new_v4().to_string();
                let w = wide(&id);
                let r = RegSetValueExW(
                    key,
                    name.as_ptr(),
                    0,
                    REG_SZ,
                    w.as_ptr().cast(),
                    w.len() as u32 * 2,
                );
                (r == 0).then_some(id)
            });
            RegCloseKey(key);
            id
        }
    }

    /// Whether the computer slept since the last call. After a shutdown with fast startup Windows
    /// wakes its services from hibernation instead of starting them.
    pub fn woke() -> bool {
        use std::sync::atomic::{AtomicU64, Ordering};
        use windows_sys::Win32::System::SystemInformation::GetTickCount64;
        use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;
        static SLEPT: AtomicU64 = AtomicU64::new(u64::MAX);
        let mut awake = 0u64;
        // One counts the time asleep, the other doesn't (in 100 ns).
        let slept = unsafe {
            if QueryUnbiasedInterruptTime(&mut awake) == 0 {
                return false;
            }
            GetTickCount64().saturating_sub(awake / 10_000)
        };
        let before = SLEPT.swap(slept, Ordering::SeqCst);
        before != u64::MAX && slept > before + 5_000
    }

    /// Keeps the view in front while [`super::running`] says so: over the sign-in screen, and
    /// over the desktop of someone who got in meanwhile (an account that signs in by itself).
    pub fn cover() {
        let mut shown: Option<(Owned, (u32, bool))> = None;
        let mut tries = 0;
        loop {
            // Nothing to show yet, or over.
            if super::running(chrono::Utc::now()).is_none() {
                if super::hidden() {
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }
                break;
            }
            let session = unsafe { WTSGetActiveConsoleSessionId() };
            let place = (
                session,
                crate::script_exec::signed_in_sessions().contains(&session),
            );
            let there = shown.as_ref().is_some_and(|(p, at)| {
                *at == place && unsafe { WaitForSingleObject(p.0, 0) } == WAIT_TIMEOUT
            });
            if !there && session != u32::MAX && tries < TRIES {
                end(shown.take());
                tries += 1;
                let r = if place.1 {
                    crate::tray_start::start_with(session, super::VIEW_ARG)
                } else {
                    over_sign_in(session)
                };
                match r {
                    Ok(p) => shown = Some((Owned(p), place)),
                    Err(e) => tracing::warn!(error = %e, session, "view over the sign-in screen"),
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        // It closes by itself; a moment later nothing of it may be left.
        std::thread::sleep(Duration::from_secs(5));
        end(shown);
    }

    fn end(p: Option<(Owned, (u32, bool))>) {
        if let Some((p, _)) = p {
            unsafe { TerminateProcess(p.0, 0) };
        }
    }

    /// Starts the tray program's view as SYSTEM on the sign-in desktop of `session`.
    fn over_sign_in(session: u32) -> io::Result<HANDLE> {
        let exe = crate::names::beside_agent(crate::names::TRAY_EXE);
        let app = wide(&exe);
        let mut cmd = wide(&format!("\"{exe}\" {}", super::VIEW_ARG));
        let mut desktop = wide(r"winsta0\winlogon");
        unsafe {
            let mut own: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own) == 0 {
                return Err(io::Error::last_os_error());
            }
            let own = Owned(own);
            let mut token: HANDLE = null_mut();
            if DuplicateTokenEx(
                own.0,
                TOKEN_ALL_ACCESS,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut token,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let token = Owned(token);
            if SetTokenInformation(token.0, TokenSessionId, (&raw const session).cast(), 4) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            si.lpDesktop = desktop.as_mut_ptr();
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            if CreateProcessAsUserW(
                token.0,
                app.as_ptr(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                0,
                0,
                null(),
                null(),
                &si,
                &mut pi,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            CloseHandle(pi.hThread);
            Ok(pi.hProcess)
        }
    }
}

/// How the tray program is started to show the view.
#[cfg_attr(not(windows), allow(dead_code))]
const VIEW_ARG: &str = "--startup-install";

#[cfg(test)]
#[path = "store_restart_tests.rs"]
mod tests;
