// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Asking the person before an update closes an app or the computer restarts, on Windows and Linux
//! (`mdm.install_prompts@1`, docs/contracts/v1.md §56;
//! docs/design/progress-and-notifications-on-devices.md, "Build spec: install prompts on Windows
//! and Linux"). The rules are `mdm_core::install_prompts`, shared with Android.
//!
//! A round builds a [`Gate`] and makes it current ([`enter`]); the app plugins ask [`held_app`],
//! the restart asks [`Gate::restart`], and [`Gate::finish`] ends the round. The service decides and
//! keeps the time; the tray only shows [`prompt_for`] and passes on the [`answer`]. Every step reads
//! and writes the kept file under one lock, so an answer given while a round runs is never lost.
//! [`tick`] looks once a minute whether something changed and asks for a round.

use crate::schedule::Gate as Schedule;
use crate::sys::Sys;
use chrono::{DateTime, Duration, Local, Timelike, Utc};
use mdm_core::api::DeviceEvent;
use mdm_core::install_prompts::{self as rules, Decision, Facts, Kind, Prompts, State, Why};
use mdm_core::local::{LaterChoice, UpdatePrompt};
use mdm_core::policy::MergedPolicy;
use mdm_core::update_schedule::{Activity, Kind as Scheduled};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Instant;

const FILE: &str = "install-prompts.json";
/// No input for this long: the computer isn't in use.
const AWAY_SECS: u64 = 10 * 60;
/// A tray that asked for the status this long ago can still show a prompt.
const TRAY_FRESH: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// The same change asks for a round again only after this long.
const NUDGE_AGAIN_MINUTES: i64 = 15;
/// An item no round met is forgotten after this long.
const FORGET_HOURS: i64 = 24;
/// Events kept for the server while it can't be reached.
const MAX_EVENTS: usize = 50;
/// Name of the restart among the items.
const RESTART: &str = "restart";

// --- What is kept -------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Item {
    item: String,
    kind: Kind,
    /// The app's name; a restart has none.
    #[serde(default)]
    name: Option<String>,
    /// `None`: the schedule or a later step holds it, so nobody is asked now.
    #[serde(default)]
    decision: Option<Decision>,
    /// Nobody is asked anything new during a presentation or a call.
    #[serde(default)]
    busy: bool,
    seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Kept {
    /// The setting's value, for the looks between rounds.
    #[serde(default)]
    rules: Option<Value>,
    #[serde(default)]
    state: State,
    #[serde(default)]
    items: Vec<Item>,
    /// This prompt is on the device's timeline already.
    #[serde(default)]
    told: bool,
    #[serde(default)]
    events: Vec<DeviceEvent>,
    /// What [`tick`] last asked for a round about, and when.
    #[serde(default)]
    nudged: Option<(String, DateTime<Utc>)>,
}

static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn read(dir: &Path) -> Kept {
    std::fs::read(path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write(dir: &Path, k: &Kept) {
    if k.rules.is_none() && k.events.is_empty() {
        let _ = std::fs::remove_file(path(dir));
        return;
    }
    let r = serde_json::to_vec(k)
        .map_err(anyhow::Error::from)
        .and_then(|b| crate::state::write_private(&path(dir), &b));
    if let Err(e) = r {
        tracing::warn!(error = %e, "keeping the update prompt");
    }
}

impl Kept {
    fn event(&mut self, kind: &str, now: DateTime<Utc>, data: Value) {
        if self.events.len() >= MAX_EVENTS {
            self.events.remove(0);
        }
        self.events.push(DeviceEvent {
            event_type: kind.into(),
            at: now,
            data,
        });
    }

    fn put(&mut self, i: Item) {
        match self.items.iter_mut().find(|x| x.item == i.item) {
            Some(x) => *x = i,
            None => self.items.push(i),
        }
    }

    /// The items a prompt is about: undecided ones, and a restart that waits for power.
    fn shown(&self) -> Vec<&Item> {
        self.items
            .iter()
            .filter(|i| match &i.decision {
                Some(Decision::NeedsPower { .. }) => true,
                Some(Decision::Go { .. }) | None => false,
                Some(Decision::Ask { .. }) if i.busy => false,
                Some(_) => !self.state.accepted.contains(&i.item),
            })
            .collect()
    }
}

fn names(items: &[&Item]) -> Vec<String> {
    items.iter().filter_map(|i| i.name.clone()).collect()
}

fn has_restart(items: &[&Item]) -> bool {
    items.iter().any(|i| i.kind == Kind::Restart)
}

fn data(items: &[&Item]) -> Value {
    json!({"names": names(items), "restart": has_restart(items)})
}

// --- Who can be asked ---------------------------------------------------------------------------

/// Trays that said they show prompts, by caller, and when they last asked for the status.
static TRAYS: Mutex<BTreeMap<String, Instant>> = Mutex::new(BTreeMap::new());
static STARTED: OnceLock<Instant> = OnceLock::new();

/// A tray that shows prompts asked for the status.
pub fn tray_seen(caller: &str) {
    let mut t = TRAYS.lock().unwrap_or_else(|e| e.into_inner());
    t.retain(|_, at| at.elapsed() < TRAY_FRESH);
    if t.len() < 64 || t.contains_key(caller) {
        t.insert(caller.to_string(), Instant::now());
    }
}

/// Whether one of `people` has such a tray. Right after the service started nobody had the time to
/// ask yet, so it is taken for granted.
fn can_ask(people: &[String]) -> bool {
    let t = TRAYS.lock().unwrap_or_else(|e| e.into_inner());
    STARTED.get_or_init(Instant::now).elapsed() < TRAY_FRESH
        || people
            .iter()
            .any(|p| t.get(p).is_some_and(|at| at.elapsed() < TRAY_FRESH))
}

/// The people signed in at a desktop, also behind a locked screen or a switched session, named as
/// the local socket names its callers.
pub fn people(sys: &dyn Sys) -> Vec<String> {
    match sys.platform() {
        Platform::Windows => sys
            .desktop_sessions()
            .into_iter()
            .map(|s| format!("session:{s}"))
            .collect(),
        Platform::Linux => crate::schedule::desktop_users(sys)
            .into_iter()
            .map(|(uid, _)| format!("uid:{uid}"))
            .collect(),
        _ => vec![],
    }
}

fn facts(sys: &dyn Sys, act: &Activity, people: &[String]) -> Facts {
    Facts {
        in_use: if people.is_empty() {
            Some(false)
        } else {
            act.idle_secs.map(|s| s < AWAY_SECS)
        },
        overdue: false,
        charging: act.on_battery.map(|b| !b),
        battery: match sys.platform() {
            Platform::Linux => linux_battery(sys),
            _ => sys.battery_percent(),
        },
    }
}

/// The fullest battery of the machine itself, in percent.
fn linux_battery(sys: &dyn Sys) -> Option<u32> {
    let base = Path::new("/sys/class/power_supply");
    let read = |n: &str, f: &str| {
        sys.read_string(&base.join(n).join(f))
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
    };
    sys.list_subdirs(base)
        .ok()?
        .iter()
        .filter(|n| read(n, "type").as_deref() == Some("Battery"))
        // Mice and headsets say scope Device.
        .filter(|n| read(n, "scope").as_deref() != Some("Device"))
        .filter_map(|n| read(n, "capacity")?.parse().ok())
        .max()
}

fn busy(act: &Activity) -> bool {
    act.fullscreen == Some(true) || act.call == Some(true)
}

// --- A round ------------------------------------------------------------------------------------

/// The value in force: the policy of the highest priority. A kiosk asks nobody.
pub fn setting(merged: &MergedPolicy) -> Option<&Value> {
    let kiosk = merged
        .settings
        .iter()
        .any(|s| matches!(s.setting.type_name(), "windows.kiosk" | "linux.kiosk"));
    merged
        .settings
        .iter()
        .filter(|s| s.setting.type_name() == rules::SETTING_NAME && !kiosk)
        .max_by_key(|s| s.priority)
        .map(|s| &s.setting.value)
}

/// One round's view.
pub struct Gate {
    dir: PathBuf,
    rules: Option<Prompts>,
    now: DateTime<Utc>,
    facts: Facts,
    busy: bool,
    people: Vec<String>,
    can_ask: bool,
    /// The items this round came to.
    met: Mutex<Vec<String>>,
}

/// What a restart does now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartNow {
    /// Restart, with the system's own warning of this many minutes.
    Go(u32),
    /// Not yet, and why.
    Wait(String),
}

impl Gate {
    pub fn load(dir: &Path, sys: &dyn Sys, merged: &MergedPolicy, now: DateTime<Utc>) -> Gate {
        let value = match sys.platform() {
            Platform::Windows | Platform::Linux => setting(merged),
            _ => None,
        };
        {
            let _l = lock();
            let mut k = read(dir);
            if value.is_none() && k.rules.is_some() {
                k = Kept {
                    events: k.events,
                    ..Kept::default()
                };
                write(dir, &k);
            } else if value.is_some() {
                k.rules = value.cloned();
                k.state.settle(now);
                write(dir, &k);
            }
        }
        let (act, people) = match value {
            Some(_) => (crate::schedule::activity(sys), people(sys)),
            None => Default::default(),
        };
        Gate {
            dir: dir.to_path_buf(),
            rules: value.map(Prompts::from_value),
            now,
            facts: facts(sys, &act, &people),
            busy: busy(&act),
            can_ask: can_ask(&people),
            people,
            met: Mutex::default(),
        }
    }

    pub fn asks(&self) -> bool {
        self.rules.is_some()
    }

    /// A restart asks only while somebody is signed in: otherwise no open work is lost.
    pub fn asks_restart(&self) -> bool {
        self.asks() && !self.people.is_empty()
    }

    fn meet(&self, item: &str) {
        self.met
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(item.to_string());
    }

    /// The decision for one item; `Err` says why nobody is asked now. The schedule comes first,
    /// except for what was accepted and once the countdown runs.
    fn consider(
        &self,
        p: &Prompts,
        schedule: &Schedule,
        kind: Kind,
        item: &str,
        name: Option<&str>,
    ) -> Result<Decision, String> {
        let _l = lock();
        let mut k = read(&self.dir);
        let mut i = Item {
            item: item.into(),
            kind,
            name: name.map(String::from),
            decision: None,
            busy: false,
            seen: self.now,
        };
        let mut f = self.facts.clone();
        if !k.state.past_schedule(item) {
            let sk = match kind {
                Kind::App => Scheduled::App,
                Kind::Restart => Scheduled::Restart,
            };
            let key = if kind == Kind::Restart { "" } else { item };
            let (d, overdue) = schedule.check_asked(sk, key);
            if !d.goes() {
                // One the person was asked about keeps its place, its deadline and its count.
                if k.items.iter().any(|x| x.item == item) {
                    self.meet(item);
                    k.put(i);
                    write(&self.dir, &k);
                }
                return Err(d.detail().unwrap_or_default());
            }
            f.overdue = overdue;
        }
        self.meet(item);
        let d = rules::decide(p, kind, item, &k.state, self.now, &f);
        match &d {
            Decision::Ask { .. } => {
                // The deadline runs also while nobody can be asked.
                k.state.asked(self.now);
                i.busy = self.busy;
            }
            Decision::Countdown { .. } => {
                k.state.asked(self.now);
                k.state.countdown_at.get_or_insert(self.now);
            }
            Decision::Go { why } => {
                if *why == Why::Deadline {
                    let gone = json!({"names": name.into_iter().collect::<Vec<_>>(), "restart": kind == Kind::Restart});
                    k.event(rules::EVENT_DEADLINE, self.now, gone);
                    // Over for good, also when it takes several rounds.
                    k.state.accepted.push(item.into());
                }
            }
            Decision::Snoozed { .. } | Decision::NeedsPower { .. } => {}
        }
        if matches!(d, Decision::Go { .. }) {
            k.items.retain(|x| x.item != item);
        } else {
            i.decision = Some(d.clone());
            k.put(i);
        }
        write(&self.dir, &k);
        Ok(d)
    }

    /// Whether the restart may start now ([`Gate::asks_restart`]).
    pub fn restart(&self, schedule: &Schedule) -> RestartNow {
        let Some(p) = &self.rules else {
            return RestartNow::Go(1);
        };
        match self.consider(p, schedule, Kind::Restart, RESTART, None) {
            Err(why) => RestartNow::Wait(why),
            Ok(Decision::Go { .. }) => RestartNow::Go(1),
            // Nobody sees our countdown: the system's own warning for the rest of it.
            Ok(Decision::Countdown { until }) if !self.can_ask => {
                let left = (until - self.now).num_seconds().max(0) as u32;
                RestartNow::Go(left.div_ceil(60).max(1))
            }
            Ok(d) => RestartNow::Wait(detail(p, &d)),
        }
    }

    /// End of the round: forgets what no longer waits. What this round didn't come to (a download
    /// that has to run again) keeps its deadline for a day, but isn't shown.
    pub fn finish(&self) {
        if !self.asks() {
            return;
        }
        let met = std::mem::take(&mut *self.met.lock().unwrap_or_else(|e| e.into_inner()));
        let _l = lock();
        let mut k = read(&self.dir);
        let now = self.now;
        k.items.retain_mut(|i| {
            if !met.contains(&i.item) {
                i.decision = None;
            }
            now - i.seen < Duration::hours(FORGET_HOURS)
        });
        let waits: Vec<String> = k
            .items
            .iter()
            .map(|i| i.item.clone())
            // An install that failed is met again, and its answer still counts. A restart is
            // asked for once.
            .chain(met.into_iter().filter(|m| m != RESTART))
            .collect();
        k.state.retain(&waits);
        if k.items.is_empty() {
            k.told = false;
        }
        let shown = k.shown();
        if !k.told && self.can_ask && !shown.is_empty() {
            let d = data(&shown);
            k.event(rules::EVENT_SHOWN, now, d);
            k.told = true;
        }
        write(&self.dir, &k);
    }

    /// `mdm.install_prompts@1`'s report says how many items wait for the person.
    pub fn report(&self, reports: &mut [mdm_core::api::SettingReport]) {
        if !self.asks() {
            return;
        }
        let n = {
            let _l = lock();
            read(&self.dir).shown().len()
        };
        for r in reports.iter_mut().filter(|r| {
            n > 0
                && r.setting_type
                    .strip_prefix(rules::SETTING_NAME)
                    .is_some_and(|v| v.starts_with('@'))
        }) {
            r.detail = Some(format!("waiting for the person: {n} item(s)"));
        }
    }
}

/// Why an item waits, for its report.
fn detail(p: &Prompts, d: &Decision) -> String {
    let at = |t: &DateTime<Utc>| t.format("%Y-%m-%d %H:%M UTC").to_string();
    let used = |left: u32| p.max_snoozes.saturating_sub(left);
    match d {
        Decision::Go { .. } => String::new(),
        Decision::Ask {
            snoozes_left,
            deadline,
        } => format!(
            "waiting for the person (put off {} of {} times; deadline {})",
            used(*snoozes_left),
            p.max_snoozes,
            at(deadline)
        ),
        Decision::Snoozed {
            until,
            snoozes_left,
            deadline,
        } => format!(
            "waiting for the person (put off {} of {} times, until {}; deadline {})",
            used(*snoozes_left),
            p.max_snoozes,
            at(until),
            at(deadline)
        ),
        Decision::Countdown { until } => format!("counting down, goes ahead at {}", at(until)),
        Decision::NeedsPower { percent } => {
            format!("the restart waits for the charger or {percent} % battery")
        }
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<Gate>>> = const { RefCell::new(None) };
}

/// Makes `gate` the one [`held_app`] asks on this thread until the guard drops
/// (as `crate::schedule::enter`).
pub fn enter(gate: Arc<Gate>) -> Entered {
    CURRENT.with(|c| *c.borrow_mut() = Some(gate));
    Entered
}

pub struct Entered;

impl Drop for Entered {
    fn drop(&mut self) {
        CURRENT.with(|c| *c.borrow_mut() = None);
    }
}

/// Why the update of an installed app waits, or `None` when it goes. `critical` apps ask nobody:
/// only the update schedule holds them, as without the setting.
pub fn held_app(item: &str, name: &str, critical: bool) -> Option<String> {
    let gate = CURRENT
        .with(|c| c.borrow().clone())
        .filter(|g| !critical && g.asks());
    let Some((g, p)) = gate.as_ref().and_then(|g| Some((g, g.rules.as_ref()?))) else {
        let d = crate::schedule::check(Scheduled::App, item, false);
        return (!d.goes()).then(|| d.detail().unwrap_or_default());
    };
    match crate::schedule::with_current(|s| g.consider(p, s, Kind::App, item, Some(name))) {
        Ok(Decision::Go { .. }) => None,
        Ok(d) => Some(detail(p, &d)),
        Err(why) => Some(why),
    }
}

// --- Between rounds -----------------------------------------------------------------------------

/// What makes a decision a different one; its times don't.
fn key(d: Option<&Decision>, busy: bool) -> &'static str {
    match d {
        None => "held",
        Some(Decision::Go { .. }) => "go",
        Some(Decision::Ask { .. }) if busy => "busy",
        Some(Decision::Ask { .. }) => "ask",
        Some(Decision::Snoozed { .. }) => "snoozed",
        Some(Decision::Countdown { .. }) => "countdown",
        Some(Decision::NeedsPower { .. }) => "power",
    }
}

/// Once a minute: whether something that waits would be decided differently now (a snooze or the
/// countdown is over, nobody uses the computer any more), so that a round should run.
pub fn tick(dir: &Path, sys: &dyn Sys, now: DateTime<Utc>) -> bool {
    let waits = {
        let _l = lock();
        read(dir)
    };
    let (Some(v), false) = (&waits.rules, waits.items.is_empty()) else {
        return false;
    };
    let p = Prompts::from_value(v);
    let act = crate::schedule::activity(sys);
    let people = people(sys);
    let f = facts(sys, &act, &people);
    let changed: Vec<String> = waits
        .items
        .iter()
        // What the schedule holds is looked at by the rounds.
        .filter(|i| i.decision.is_some())
        .filter_map(|i| {
            let new = if i.kind == Kind::Restart && people.is_empty() {
                "go"
            } else {
                key(
                    Some(&rules::decide(&p, i.kind, &i.item, &waits.state, now, &f)),
                    busy(&act),
                )
            };
            (new != key(i.decision.as_ref(), i.busy)).then(|| format!("{}={new}", i.item))
        })
        .collect();
    if changed.is_empty() {
        return false;
    }
    let changed = changed.join(",");
    let _l = lock();
    let mut k = read(dir);
    let again = Duration::minutes(NUDGE_AGAIN_MINUTES);
    if k.nudged
        .as_ref()
        .is_some_and(|(c, at)| *c == changed && now - *at < again && *at <= now)
    {
        return false;
    }
    k.nudged = Some((changed, now));
    write(dir, &k);
    true
}

// --- The tray -----------------------------------------------------------------------------------

/// Changes whenever the prompt is about something else, so an old notification never accepts
/// something new.
fn id_of(items: &[&Item]) -> String {
    use sha2::{Digest, Sha256};
    let mut all: Vec<&str> = items.iter().map(|i| i.item.as_str()).collect();
    all.sort_unstable();
    hex::encode(&Sha256::digest(all.join("\n"))[..8])
}

fn later_now(k: &Kept, now: DateTime<Utc>) -> Vec<(rules::Later, DateTime<Utc>)> {
    let Some(v) = &k.rules else { return vec![] };
    let l = now.with_timezone(&Local);
    rules::later(
        &Prompts::from_value(v),
        &k.state,
        now,
        l.hour() * 60 + l.minute(),
    )
}

fn later_name(l: rules::Later) -> String {
    serde_json::to_value(l)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default()
}

/// What the tray of `caller` shows, when something waits and they are signed in at the desktop.
pub fn prompt_for(
    dir: &Path,
    sys: &dyn Sys,
    caller: &str,
    now: DateTime<Utc>,
) -> Option<UpdatePrompt> {
    let k = {
        let _l = lock();
        read(dir)
    };
    let shown = k.shown();
    if shown.is_empty() {
        return None;
    }
    let people = people(sys);
    if !people.iter().any(|p| p == caller) {
        return None;
    }
    let rank = |d: &Decision| match d {
        Decision::Countdown { .. } => 4,
        Decision::NeedsPower { .. } => 3,
        Decision::Ask { .. } => 2,
        Decision::Snoozed { .. } => 1,
        Decision::Go { .. } => 0,
    };
    let top = shown
        .iter()
        .filter_map(|i| i.decision.as_ref())
        .max_by_key(|d| rank(d))?;
    let mut out = UpdatePrompt {
        id: id_of(&shown),
        names: names(&shown),
        restart: has_restart(&shown),
        others_signed_in: people.len() > 1,
        ..UpdatePrompt::default()
    };
    match top {
        Decision::Countdown { until } => out.countdown_until = Some(*until),
        Decision::NeedsPower { percent } => out.needs_power = Some(*percent),
        Decision::Ask {
            snoozes_left,
            deadline,
        } => {
            out.snoozes_left = *snoozes_left;
            out.deadline = Some(*deadline);
            out.later = later_now(&k, now)
                .into_iter()
                .map(|(l, until)| LaterChoice {
                    kind: later_name(l),
                    until,
                })
                .collect();
        }
        Decision::Snoozed {
            until,
            snoozes_left,
            deadline,
        } => {
            out.snoozed_until = Some(*until);
            out.snoozes_left = *snoozes_left;
            out.deadline = Some(*deadline);
        }
        Decision::Go { .. } => {}
    }
    Some(out)
}

/// The person's answer to the prompt `id`.
pub struct Answer<'a> {
    pub id: &'a str,
    /// `now` or `later`.
    pub answer: &'a str,
    /// For `later`: which of the choices.
    pub later: Option<&'a str>,
    /// They were told that others are signed in too.
    pub others_ok: bool,
    /// The account that answered, for the timeline.
    pub by: Option<String>,
}

/// Takes an answer from `caller`; `Err` is the error code and text for the socket. The caller asks
/// for a round afterwards.
pub fn answer(
    dir: &Path,
    sys: &dyn Sys,
    caller: &str,
    a: &Answer,
    now: DateTime<Utc>,
) -> Result<(), (&'static str, &'static str)> {
    let people = people(sys);
    if !people.iter().any(|p| p == caller) {
        return Err(("refused", "only people signed in at this computer answer"));
    }
    let _l = lock();
    let mut k = read(dir);
    let shown = k.shown();
    if shown.is_empty() || id_of(&shown) != a.id {
        return Err(("gone", "this question is no longer open"));
    }
    let ids: Vec<String> = shown.iter().map(|i| i.item.clone()).collect();
    let mut d = data(&shown);
    d["answer"] = json!(a.answer);
    if let Some(by) = &a.by {
        d["by"] = json!(by);
    }
    match a.answer {
        "now" => {
            if has_restart(&shown) && people.len() > 1 && !a.others_ok {
                return Err(("others", "somebody else is signed in too"));
            }
            k.state.accept(&ids);
        }
        "later" => {
            let until = later_now(&k, now)
                .into_iter()
                .find(|(l, _)| Some(later_name(*l).as_str()) == a.later)
                .map(|(_, until)| until)
                .ok_or(("gone", "this can't be put off that long any more"))?;
            // Two people answering at once: the first one's choice stands.
            if k.state.until.is_some_and(|u| u > now) {
                return Err(("gone", "it was put off already"));
            }
            k.state.snooze(now, until);
            d["until"] = json!(until);
            for i in k.items.iter_mut() {
                if let Some(Decision::Ask {
                    snoozes_left,
                    deadline,
                }) = i.decision
                {
                    i.decision = Some(Decision::Snoozed {
                        until,
                        snoozes_left: snoozes_left.saturating_sub(1),
                        deadline,
                    });
                }
            }
        }
        _ => return Err(("bad_request", "`answer` is `now` or `later`")),
    }
    k.event(rules::EVENT_ANSWERED, now, d);
    write(dir, &k);
    Ok(())
}

// --- Events for the server ----------------------------------------------------------------------

pub fn pending_events(dir: &Path) -> Vec<DeviceEvent> {
    let _l = lock();
    read(dir).events
}

/// The report with these events was accepted. By content, since a new one may have pushed out the
/// oldest meanwhile.
pub fn events_sent(dir: &Path, sent: &[DeviceEvent]) {
    if sent.is_empty() {
        return;
    }
    let _l = lock();
    let mut k = read(dir);
    k.events.retain(|e| {
        !sent
            .iter()
            .any(|s| s.at == e.at && s.event_type == e.event_type && s.data == e.data)
    });
    write(dir, &k);
}

/// The setting is read by the round ([`Gate::load`]); the plugin only reports it compliant.
pub struct InstallPromptsPlugin;

impl crate::plugins::Plugin for InstallPromptsPlugin {
    fn name(&self) -> &'static str {
        mdm_core::install_prompts::SETTING_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, _: &dyn Sys, _: &str, _: &Value, _: Option<&Value>) -> crate::plugins::Applied {
        crate::plugins::Applied::ok(false, None)
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "install_prompts_tests.rs"]
mod tests;
