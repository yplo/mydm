// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Business hours and activity holds on the desktop agent (`mdm.update_schedule@1`;
//! docs/design/business-hours-and-activity-aware-updates.md). The round builds a [`Gate`] from the
//! merged policy, the user's activity and the held-since records, and makes it current for the
//! plugins it runs ([`enter`]); plugins that install updates ask [`check`] before they do. The
//! self-update and agent-started restarts use the gate directly.

use crate::sys::Sys;
use chrono::{DateTime, Datelike, Local, Timelike, Utc};
use mdm_core::policy::MergedPolicy;
use mdm_core::update_schedule::{week_minute, Activity, Decision, Holds, Kind, Schedule};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const HOLDS_FILE: &str = "update-holds.json";
const RESTART_FILE: &str = "restart.json";
/// A tray's activity report counts this long.
const REPORT_FRESH: Duration = Duration::from_secs(180);
/// The agent restarts a device on its own at most once in this many hours.
const RESTART_AT_MOST_EVERY_HOURS: i64 = 24;

/// The merged `mdm.update_schedule` of the highest priority, if any.
pub fn schedule(merged: &MergedPolicy) -> Option<Schedule> {
    merged
        .settings
        .iter()
        .filter(|s| s.setting.type_name() == mdm_core::update_schedule::SETTING_NAME)
        .max_by_key(|s| s.priority)
        .map(|s| Schedule::from_value(&s.setting.value))
}

/// The device's local time as minutes from Monday 00:00.
pub fn local_minute() -> u32 {
    let l = Local::now();
    week_minute(l.weekday().num_days_from_monday(), l.hour(), l.minute())
}

/// One round's view: the schedule, what the user is doing, and since when each item waits.
pub struct Gate {
    pub schedule: Option<Schedule>,
    pub activity: Activity,
    pub now: DateTime<Utc>,
    pub local_minute: u32,
    holds: Mutex<Holds>,
    path: Option<PathBuf>,
}

impl Gate {
    /// No schedule: everything goes (tests, and devices without the setting).
    pub fn open() -> Gate {
        Gate {
            schedule: None,
            activity: Activity::default(),
            now: Utc::now(),
            local_minute: local_minute(),
            holds: Mutex::new(Holds::default()),
            path: None,
        }
    }

    /// For the round: activity is read only when a schedule applies.
    pub fn load(dir: &Path, sys: &dyn Sys, merged: &MergedPolicy) -> Gate {
        // Before anyone signs in there is nobody to disturb: the policy chose this moment.
        let schedule = schedule(merged).filter(|_| !crate::store_restart::before_anyone(sys));
        let activity = if schedule.is_some() {
            activity(sys)
        } else {
            Activity::default()
        };
        let path = dir.join(HOLDS_FILE);
        let holds = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Gate {
            schedule,
            activity,
            now: Utc::now(),
            local_minute: local_minute(),
            holds: Mutex::new(holds),
            path: Some(path),
        }
    }

    /// For tests: a schedule and facts given directly.
    pub fn with(
        schedule: Option<Schedule>,
        activity: Activity,
        now: DateTime<Utc>,
        m: u32,
    ) -> Gate {
        Gate {
            schedule,
            activity,
            now,
            local_minute: m,
            holds: Mutex::new(Holds::default()),
            path: None,
        }
    }

    /// For tests: the same schedule, facts and held-since records, `d` later.
    pub fn advanced(&self, d: chrono::Duration) -> Gate {
        Gate {
            schedule: self.schedule.clone(),
            activity: self.activity.clone(),
            now: self.now + d,
            local_minute: self.local_minute,
            holds: Mutex::new(self.holds.lock().unwrap_or_else(|e| e.into_inner()).clone()),
            path: None,
        }
    }

    pub fn check(&self, kind: Kind, item: &str, security: bool) -> Decision {
        let mut h = self.holds.lock().unwrap_or_else(|e| e.into_inner());
        h.check(
            self.schedule.as_ref(),
            kind,
            item,
            security,
            self.now,
            self.local_minute,
            &self.activity,
        )
    }

    /// For an item a person is asked about (`crate::install_prompts`): a device in use or on
    /// battery doesn't hold it, since they are asked instead. `true`: the longest wait is over.
    pub fn check_asked(&self, kind: Kind, item: &str) -> (Decision, bool) {
        match self.check(kind, item, false) {
            Decision::Go => (Decision::Go, false),
            Decision::Deadline => (Decision::Go, true),
            Decision::Hold { .. } => {
                let busy = Activity {
                    fullscreen: self.activity.fullscreen,
                    call: self.activity.call,
                    ..Activity::default()
                };
                let d = mdm_core::update_schedule::decide(
                    self.schedule.as_ref(),
                    kind,
                    false,
                    None,
                    self.now,
                    self.local_minute,
                    &busy,
                );
                (d, false)
            }
        }
    }

    /// Whether anything is held, for the schedule's own report.
    pub fn held(&self) -> Vec<String> {
        let h = self.holds.lock().unwrap_or_else(|e| e.into_inner());
        h.items
            .iter()
            .filter(|(_, v)| v.seen == self.now)
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Keep the held-since records (pruned) for the next round.
    pub fn save(&self) {
        let Some(path) = &self.path else { return };
        let mut h = self.holds.lock().unwrap_or_else(|e| e.into_inner());
        h.prune(self.now);
        if let Ok(b) = serde_json::to_vec(&*h) {
            if let Err(e) = crate::state::write_private(path, &b) {
                tracing::warn!(error = %e, "keeping update holds");
            }
        }
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<Gate>>> = const { RefCell::new(None) };
}

/// Makes `gate` the one [`check`] uses on this thread until the guard drops. The plugins run
/// synchronously on the round's thread, so a gate never leaks into another round or test.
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

/// The decision for one item, from the current gate; [`Decision::Go`] when there is none.
pub fn check(kind: Kind, item: &str, security: bool) -> Decision {
    CURRENT.with(|c| match &*c.borrow() {
        Some(g) => g.check(kind, item, security),
        None => Decision::Go,
    })
}

/// Runs `f` with the current gate, or with one that holds nothing.
pub fn with_current<T>(f: impl FnOnce(&Gate) -> T) -> T {
    let gate = CURRENT.with(|c| c.borrow().clone());
    match gate {
        Some(g) => f(&g),
        None => f(&Gate::open()),
    }
}

// --- Activity ---------------------------------------------------------------------------------

/// The users' apps' latest reports (`agent_local@1` `activity`), per caller.
static REPORTS: Mutex<BTreeMap<String, (Instant, Activity)>> = Mutex::new(BTreeMap::new());

/// A tray reported what its user is doing. Only the facts a user's app can know are taken:
/// battery comes from the service itself.
pub fn report(caller: &str, a: &Activity) {
    let a = Activity {
        on_battery: None,
        ..a.clone()
    };
    let mut r = REPORTS.lock().unwrap_or_else(|e| e.into_inner());
    r.retain(|_, (at, _)| at.elapsed() < REPORT_FRESH);
    if r.len() < 64 || r.contains_key(caller) {
        r.insert(caller.to_string(), (Instant::now(), a));
    }
}

fn reported() -> Activity {
    let r = REPORTS.lock().unwrap_or_else(|e| e.into_inner());
    r.values()
        .filter(|(at, _)| at.elapsed() < REPORT_FRESH)
        .fold(Activity::default(), |acc, (_, a)| acc.combine(a))
}

/// Everything known about the user right now: the trays' reports, logind on Linux, power.
pub fn activity(sys: &dyn Sys) -> Activity {
    let mut a = reported();
    if sys.platform() == mdm_core::Platform::Linux {
        a = a.combine(&linux_sessions(sys, Utc::now().timestamp()));
        a = a.combine(&Activity {
            on_battery: linux_on_battery(sys),
            ..Default::default()
        });
    } else if sys.platform() == mdm_core::Platform::Windows {
        a = a.combine(&Activity {
            on_battery: sys.on_battery(),
            ..Default::default()
        });
    } else if sys.platform() == mdm_core::Platform::Freebsd {
        a = a.combine(&Activity {
            on_battery: freebsd_on_battery(sys),
            ..Default::default()
        });
    }
    a
}

/// Linux: idle time of the active local graphical sessions (logind's idle hint) and whether an
/// app keeps the screen awake: a blocking `idle` inhibitor of a user's process in logind, or an
/// idle inhibitor on that session's bus (GNOME's session manager, which also takes the
/// freedesktop screensaver's; KDE's power management). Video, presentations and many call apps
/// hold one. No graphical session: nothing known.
pub fn linux_sessions(sys: &dyn Sys, now_secs: i64) -> Activity {
    let mut a = Activity::default();
    let sessions = graphical_sessions(sys, true);
    for p in &sessions {
        // Not idle: in use now. Idle: since the hint (microseconds since the epoch), which
        // trails the last input by the desktop's idle delay, so the hold errs towards waiting.
        let idle = if p.get("IdleHint").is_some_and(|v| v == "yes") {
            p.get("IdleSinceHint")
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|us| *us > 0)
                .map(|us| (now_secs - us / 1_000_000).max(0) as u64)
                .unwrap_or(u64::MAX / 2)
        } else {
            0
        };
        a = a.combine(&Activity {
            idle_secs: Some(idle),
            ..Default::default()
        });
    }
    if a.idle_secs.is_some() {
        a.fullscreen = Some(
            linux_idle_inhibited(sys)
                || users_of(&sessions)
                    .iter()
                    .any(|(uid, name)| session_bus_idle_inhibited(sys, *uid, name)),
        );
    }
    a
}

/// The people signed in to a desktop at this machine now (uid and name).
pub fn graphical_users(sys: &dyn Sys) -> Vec<(u32, String)> {
    users_of(&graphical_sessions(sys, true))
}

/// The people with a desktop session at this machine, also one in the background.
pub fn desktop_users(sys: &dyn Sys) -> Vec<(u32, String)> {
    users_of(&graphical_sessions(sys, false))
}

fn users_of(sessions: &[BTreeMap<String, String>]) -> Vec<(u32, String)> {
    let mut users: Vec<(u32, String)> = Vec::new();
    for p in sessions {
        let uid = p.get("User").and_then(|u| u.parse::<u32>().ok());
        let name = p.get("Name").filter(|n| plain_user_name(n));
        if let (Some(uid), Some(name)) = (uid, name) {
            if (1000..60000).contains(&uid) && !users.iter().any(|(u, _)| *u == uid) {
                users.push((uid, name.clone()));
            }
        }
    }
    users
}

/// logind's local graphical sessions of people, each with its properties; `active`: only those in
/// the foreground.
fn graphical_sessions(sys: &dyn Sys, active: bool) -> Vec<BTreeMap<String, String>> {
    let mut out = Vec::new();
    let Ok(list) = sys.run("loginctl", &["list-sessions", "--no-legend"]) else {
        return out;
    };
    if !list.ok() {
        return out;
    }
    for id in list
        .stdout
        .lines()
        .filter_map(|l| l.split_whitespace().next())
    {
        if !id.chars().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        let Ok(o) = sys.run(
            "loginctl",
            &[
                "show-session",
                id,
                "-p",
                "Type",
                "-p",
                "Remote",
                "-p",
                "Active",
                "-p",
                "Class",
                "-p",
                "IdleHint",
                "-p",
                "IdleSinceHint",
                "-p",
                "User",
                "-p",
                "Name",
            ],
        ) else {
            continue;
        };
        let p: BTreeMap<&str, &str> = o.stdout.lines().filter_map(|l| l.split_once('=')).collect();
        let graphical = matches!(
            p.get("Type"),
            Some(&"x11") | Some(&"wayland") | Some(&"mir")
        );
        if !graphical
            || p.get("Remote") == Some(&"yes")
            || (active && p.get("Active") != Some(&"yes"))
            || p.get("Class") != Some(&"user")
        {
            continue;
        }
        out.push(
            p.into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
    }
    out
}

/// A name safe to hand to `runuser -u`: what useradd allows, never an option.
fn plain_user_name(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with('-')
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Idle inhibitors on a signed-in user's session bus, asked as that user (`runuser`), each
/// question allowed 5 seconds; a desktop that doesn't offer one answers nothing.
/// - GNOME: `org.gnome.SessionManager.IsInhibited(8)` (8 = idle). gnome-session also keeps the
///   inhibitors that apps take through `org.freedesktop.ScreenSaver.Inhibit`.
/// - KDE Plasma: `org.kde.Solid.PowerManagement.PolicyAgent.HasInhibition(4)` (4 = change screen
///   settings), which PowerDevil sets for `org.freedesktop.ScreenSaver.Inhibit` too.
fn session_bus_idle_inhibited(sys: &dyn Sys, uid: u32, name: &str) -> bool {
    let run = format!("/run/user/{uid}");
    if !sys.path_exists(&Path::new(&run).join("bus")) {
        return false;
    }
    let xdg = format!("XDG_RUNTIME_DIR={run}");
    let bus = format!("DBUS_SESSION_BUS_ADDRESS=unix:path={run}/bus");
    const ASK: [[&str; 6]; 2] = [
        [
            "org.gnome.SessionManager",
            "/org/gnome/SessionManager",
            "org.gnome.SessionManager",
            "IsInhibited",
            "u",
            "8",
        ],
        [
            "org.kde.Solid.PowerManagement",
            "/org/kde/Solid/PowerManagement/PolicyAgent",
            "org.kde.Solid.PowerManagement.PolicyAgent",
            "HasInhibition",
            "u",
            "4",
        ],
    ];
    ASK.iter().any(|q| {
        let mut args = vec![
            "-u",
            name,
            "--",
            "env",
            &xdg,
            &bus,
            "busctl",
            "--user",
            "--timeout=5",
            "--json=short",
            "call",
        ];
        args.extend_from_slice(q);
        let Ok(o) = sys.run("runuser", &args) else {
            return false;
        };
        o.ok()
            && serde_json::from_str::<serde_json::Value>(o.stdout.trim())
                .is_ok_and(|v| v["data"][0].as_bool() == Some(true))
    })
}

/// A user's process (uid 1000 and up) blocks `idle` through logind.
fn linux_idle_inhibited(sys: &dyn Sys) -> bool {
    let Ok(o) = sys.run(
        "busctl",
        &[
            "--json=short",
            "call",
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            "ListInhibitors",
        ],
    ) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(o.stdout.trim()) else {
        return false;
    };
    v["data"][0].as_array().into_iter().flatten().any(|i| {
        i[0].as_str()
            .is_some_and(|w| w.split(':').any(|x| x == "idle"))
            && i[3].as_str() == Some("block")
            && i[4]
                .as_u64()
                .is_some_and(|uid| (1000..65534).contains(&uid))
    })
}

/// Linux: on battery when a battery discharges and no mains supply is online; `None` without a
/// battery.
pub fn linux_on_battery(sys: &dyn Sys) -> Option<bool> {
    let base = Path::new("/sys/class/power_supply");
    let names = sys.list_subdirs(base).ok()?;
    let read = |n: &str, f: &str| {
        sys.read_string(&base.join(n).join(f))
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
    };
    let mut battery = false;
    let mut discharging = false;
    let mut mains = false;
    for n in &names {
        match read(n, "type").as_deref() {
            Some("Battery") => {
                // Peripheral batteries (mice, headsets) say scope Device.
                if read(n, "scope").as_deref() == Some("Device") {
                    continue;
                }
                battery = true;
                discharging |= read(n, "status").as_deref() == Some("Discharging");
            }
            Some("Mains") | Some("USB") => mains |= read(n, "online").as_deref() == Some("1"),
            _ => {}
        }
    }
    battery.then_some(discharging && !mains)
}

/// FreeBSD: `hw.acpi.acline` is 0 while the machine runs on its battery; machines without ACPI
/// power reporting don't have it. There is no tray, so this is all that is known there.
pub fn freebsd_on_battery(sys: &dyn Sys) -> Option<bool> {
    let o = sys.run("sysctl", &["-n", "hw.acpi.acline"]).ok()?;
    match (o.ok(), o.stdout.trim()) {
        (true, "0") => Some(true),
        (true, "1") => Some(false),
        _ => None,
    }
}

// --- Restarts ---------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RestartState {
    /// A `reboot` command sent as `when: allowed`.
    #[serde(default)]
    pub requested_at: Option<DateTime<Utc>>,
    /// When the agent last started a restart, and the boot it was started in.
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub started_boot: Option<u64>,
    /// The warning the asker wants at least (`desktop.startup_install@1`), in minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning_minutes: Option<u32>,
}

fn restart_path(dir: &Path) -> PathBuf {
    dir.join(RESTART_FILE)
}

pub fn restart_state(dir: &Path) -> RestartState {
    std::fs::read(restart_path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_restart(dir: &Path, s: &RestartState) {
    if let Ok(b) = serde_json::to_vec(s) {
        let _ = crate::state::write_private(&restart_path(dir), &b);
    }
}

/// A `reboot` command with `when: allowed`: remembered, carried out by [`restart_round`].
pub fn request_restart(dir: &Path, now: DateTime<Utc>) {
    let mut s = restart_state(dir);
    s.requested_at.get_or_insert(now);
    save_restart(dir, &s);
}

/// [`request_restart`] with a longer warning, for apps from the app store.
pub fn request_restart_warning(dir: &Path, now: DateTime<Utc>, minutes: u32) {
    let mut s = restart_state(dir);
    s.requested_at.get_or_insert(now);
    s.warning_minutes = Some(minutes);
    save_restart(dir, &s);
}

/// Whether the OS says a restart is needed to finish updates.
pub fn restart_pending(sys: &dyn Sys) -> bool {
    match sys.platform() {
        mdm_core::Platform::Windows => [
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        ]
        .iter()
        .any(|k| sys.reg_key_exists(k).unwrap_or(false)),
        mdm_core::Platform::Linux => {
            crate::fwupd::restart_waits(sys)
                || sys.path_exists(Path::new("/run/reboot-required"))
                || sys.path_exists(Path::new("/var/run/reboot-required"))
                // RHEL family: exit code 1 means a restart is needed.
                || sys
                    .run("needs-restarting", &["-r"])
                    .is_ok_and(|o| o.code == 1)
        }
        // A kernel installed but not running yet.
        mdm_core::Platform::Freebsd => crate::plugins::freebsd::new_kernel_waits(sys),
        _ => false,
    }
}

/// After the plugins: restart when one is wanted (updates need it and the policy says
/// `when_allowed`, or a `reboot` command asked for it) and the schedule allows it. Returns what
/// happened, for the log.
pub fn restart_round(dir: &Path, sys: &dyn Sys, gate: &Gate) -> Option<String> {
    restart_round_asking(dir, sys, gate, None)
}

/// [`restart_round`], asking the person first where `mdm.install_prompts@1` applies and somebody
/// is signed in.
pub fn restart_round_asking(
    dir: &Path,
    sys: &dyn Sys,
    gate: &Gate,
    prompts: Option<&crate::install_prompts::Gate>,
) -> Option<String> {
    let mut s = restart_state(dir);
    let boot = sys.boot_time();
    // Restarted since the agent started a restart, or since a restart was asked for: done.
    if s.started_boot.is_some() && s.started_boot != boot {
        s.started_boot = None;
        s.requested_at = None;
        s.warning_minutes = None;
        save_restart(dir, &s);
    }
    if s.started_boot.is_some() {
        return None;
    }
    let wanted_by_policy = gate
        .schedule
        .as_ref()
        .is_some_and(|x| x.restart_when_allowed)
        && restart_pending(sys);
    if s.requested_at.is_none() && !wanted_by_policy {
        let _ = gate.check(Kind::Restart, "", false); // nothing waits: forget a stale hold
        return None;
    }
    // A restart that didn't clear the pending flag isn't repeated every round.
    if s.requested_at.is_none()
        && s.started_at
            .is_some_and(|t| (gate.now - t).num_hours() < RESTART_AT_MOST_EVERY_HOURS)
    {
        return None;
    }
    let warn = match prompts.filter(|p| p.asks_restart()) {
        Some(p) => match p.restart(gate) {
            crate::install_prompts::RestartNow::Go(minutes) => minutes,
            crate::install_prompts::RestartNow::Wait(why) => return Some(why),
        },
        None => {
            let d = gate.check(Kind::Restart, "", false);
            if !d.goes() {
                return d.detail();
            }
            gate.schedule
                .as_ref()
                .map(|x| x.restart_warning_minutes)
                .unwrap_or(1)
                .max(s.warning_minutes.unwrap_or(0))
        }
    };
    let msg = "MyDM: restarting to finish updates. Save your work.";
    let r = if sys.platform() == mdm_core::Platform::Windows {
        sys.run(
            "shutdown.exe",
            &["/r", "/t", &(warn * 60).to_string(), "/c", msg],
        )
    } else {
        sys.run("shutdown", &["-r", &format!("+{warn}"), msg])
    };
    match r {
        Ok(o) if o.ok() => {
            s.started_at = Some(gate.now);
            s.started_boot = boot;
            save_restart(dir, &s);
            Some(format!("restart in {warn} min"))
        }
        Ok(o) => Some(format!("restart: {}", o.text())),
        Err(e) => Some(format!("restart: {e}")),
    }
}

// --- The setting's own report ------------------------------------------------------------------

/// `mdm.update_schedule@1`: read by the round ([`Gate::load`]); the plugin reports it compliant
/// and says what is held right now.
pub struct UpdateSchedulePlugin;

impl crate::plugins::Plugin for UpdateSchedulePlugin {
    fn name(&self) -> &'static str {
        mdm_core::update_schedule::SETTING_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [mdm_core::Platform] {
        &[
            mdm_core::Platform::Windows,
            mdm_core::Platform::Linux,
            mdm_core::Platform::Freebsd,
        ]
    }
    fn apply(
        &self,
        _: &dyn Sys,
        _: &str,
        _: &serde_json::Value,
        _: Option<&serde_json::Value>,
    ) -> crate::plugins::Applied {
        crate::plugins::Applied::ok(false, None)
    }
    fn remove(&self, _: &dyn Sys, _: &serde_json::Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::Platform;
    use serde_json::json;

    #[test]
    fn linux_idle_from_logind_and_inhibitors() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer(
            "loginctl list-sessions --no-legend",
            0,
            "  2 1000 ana seat0 tty2\n  7 0 root - pts/0\n",
        );
        sys.answer("loginctl show-session 2 -p Type -p Remote -p Active -p Class -p IdleHint -p IdleSinceHint", 0, "Type=wayland\nRemote=no\nActive=yes\nClass=user\nIdleHint=yes\nIdleSinceHint=1000000000000\n");
        sys.answer("loginctl show-session 7 -p Type -p Remote -p Active -p Class -p IdleHint -p IdleSinceHint", 0, "Type=tty\nRemote=yes\nActive=yes\nClass=user\nIdleHint=no\nIdleSinceHint=0\n");
        sys.answer("busctl --json=short call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ListInhibitors", 0, r#"{"type":"a(ssssuu)","data":[[["sleep","NetworkManager","","delay",0,800],["idle","Firefox","video","block",1000,4242]]]}"#);
        let a = linux_sessions(&sys, 1_000_600);
        assert_eq!(a.idle_secs, Some(600));
        assert_eq!(a.fullscreen, Some(true));
        // No graphical session: nothing known, nothing held.
        let sys = FakeSys::new(Platform::Linux);
        sys.answer(
            "loginctl list-sessions --no-legend",
            0,
            "  7 0 root - pts/0\n",
        );
        assert_eq!(linux_sessions(&sys, 0), Activity::default());
    }

    #[test]
    fn linux_idle_inhibitors_on_the_session_bus() {
        let session = |sys: &FakeSys, name: &str| {
            sys.answer(
                "loginctl list-sessions --no-legend",
                0,
                "  2 1000 ana seat0 tty2\n",
            );
            sys.answer(
                "loginctl show-session 2 ",
                0,
                &format!("Type=x11\nRemote=no\nActive=yes\nClass=user\nIdleHint=no\nIdleSinceHint=0\nUser=1000\nName={name}\n"),
            );
            sys.put("/run/user/1000/bus", "");
        };
        let ask = "runuser -u ana -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus busctl --user --timeout=5 --json=short call";
        let gnome = format!("{ask} org.gnome.SessionManager /org/gnome/SessionManager org.gnome.SessionManager IsInhibited u 8");
        let kde = format!("{ask} org.kde.Solid.PowerManagement /org/kde/Solid/PowerManagement/PolicyAgent org.kde.Solid.PowerManagement.PolicyAgent HasInhibition u 4");

        // GNOME: an app inhibits idle (directly or through org.freedesktop.ScreenSaver).
        let sys = FakeSys::new(Platform::Linux);
        session(&sys, "ana");
        sys.answer(&gnome, 0, r#"{"type":"b","data":[true]}"#);
        assert_eq!(linux_sessions(&sys, 0).fullscreen, Some(true));

        // KDE Plasma: no GNOME session manager, PowerDevil holds the screen.
        let sys = FakeSys::new(Platform::Linux);
        session(&sys, "ana");
        sys.answer(&gnome, 1, "");
        sys.answer(&kde, 0, r#"{"type":"b","data":[true]}"#);
        assert_eq!(linux_sessions(&sys, 0).fullscreen, Some(true));

        // Nobody inhibits: not held.
        let sys = FakeSys::new(Platform::Linux);
        session(&sys, "ana");
        sys.answer(&gnome, 0, r#"{"type":"b","data":[false]}"#);
        sys.answer(&kde, 1, "");
        assert_eq!(linux_sessions(&sys, 0).fullscreen, Some(false));

        // A user name that could be read as an option is never handed to runuser.
        let sys = FakeSys::new(Platform::Linux);
        session(&sys, "-x");
        assert_eq!(linux_sessions(&sys, 0).fullscreen, Some(false));
        assert!(!sys.ran().iter().any(|c| c.starts_with("runuser")));

        // No session bus yet: not asked.
        let sys = FakeSys::new(Platform::Linux);
        sys.answer(
            "loginctl list-sessions --no-legend",
            0,
            "  2 1000 ana seat0 tty2\n",
        );
        sys.answer("loginctl show-session 2 ", 0, "Type=x11\nRemote=no\nActive=yes\nClass=user\nIdleHint=no\nIdleSinceHint=0\nUser=1000\nName=ana\n");
        assert_eq!(linux_sessions(&sys, 0).fullscreen, Some(false));
        assert!(!sys.ran().iter().any(|c| c.starts_with("runuser")));
    }

    #[test]
    fn linux_battery() {
        let sys = FakeSys::new(Platform::Linux);
        assert_eq!(linux_on_battery(&sys), None);
        for (n, f, v) in [
            ("BAT0", "type", "Battery"),
            ("BAT0", "status", "Discharging"),
            ("AC", "type", "Mains"),
            ("AC", "online", "0"),
            ("hidpp_battery_0", "type", "Battery"),
            ("hidpp_battery_0", "scope", "Device"),
        ] {
            sys.put(
                &format!("/sys/class/power_supply/{n}/{f}"),
                &format!("{v}\n"),
            );
        }
        assert_eq!(linux_on_battery(&sys), Some(true));
        sys.put("/sys/class/power_supply/AC/online", "1\n");
        assert_eq!(linux_on_battery(&sys), Some(false));
    }

    #[test]
    fn freebsd_battery_and_waiting_kernel() {
        let sys = FakeSys::new(Platform::Freebsd);
        sys.answer("sysctl -n hw.acpi.acline", 1, "");
        assert_eq!(activity(&sys).on_battery, None);
        sys.answer("sysctl -n hw.acpi.acline", 0, "0\n");
        assert_eq!(activity(&sys).on_battery, Some(true));
        sys.answer("sysctl -n hw.acpi.acline", 0, "1\n");
        assert_eq!(activity(&sys).on_battery, Some(false));
        sys.answer("freebsd-version -k", 0, "14.5-RELEASE-p1\n");
        sys.answer("freebsd-version -r", 0, "14.5-RELEASE-p1\n");
        assert!(!restart_pending(&sys));
        sys.answer("freebsd-version -k", 0, "14.5-RELEASE-p2\n");
        assert!(restart_pending(&sys));
    }

    #[test]
    fn plugins_see_the_current_gate_only_while_entered() {
        let s = Schedule::from_value(
            &json!({"business_hours": [{"days": ["mon","tue","wed","thu","fri","sat","sun"], "start": "00:00", "end": "00:00"}]}),
        );
        let g = Arc::new(Gate::with(Some(s), Activity::default(), Utc::now(), 0));
        assert_eq!(check(Kind::Os, "x", false), Decision::Go);
        {
            let _e = enter(g.clone());
            assert!(!check(Kind::Os, "x", false).goes());
            assert_eq!(g.held(), vec!["os:x".to_string()]);
        }
        assert_eq!(check(Kind::Os, "x", false), Decision::Go);
    }

    #[test]
    fn tray_reports_count_while_fresh_and_never_set_the_battery() {
        report(
            "test-caller-a",
            &Activity {
                idle_secs: Some(5),
                on_battery: Some(true),
                ..Default::default()
            },
        );
        let r = reported();
        assert_eq!(r.idle_secs.map(|i| i <= 5), Some(true));
        assert_eq!(r.on_battery, None);
    }

    #[test]
    fn restart_waits_for_the_schedule_and_happens_once() {
        let dir = std::env::temp_dir().join(format!("mydm-restart-{}", uuid::Uuid::now_v7()));
        let sys = FakeSys::new(Platform::Linux);
        *sys.boot.lock().unwrap() = Some(100);
        sys.put("/run/reboot-required", "*** System restart required ***\n");
        let hours = json!({"restart": "when_allowed", "business_hours": [{"days": ["mon"], "start": "08:00", "end": "18:00"}]});
        let now = Utc::now();
        let g = Gate::with(
            Some(Schedule::from_value(&hours)),
            Activity::default(),
            now,
            9 * 60,
        );
        let held = restart_round(&dir, &sys, &g).unwrap();
        assert!(held.starts_with("held: business hours"), "{held}");
        assert!(sys.ran().iter().all(|r| !r.starts_with("shutdown")));
        let g = Gate::with(
            Some(Schedule::from_value(&hours)),
            Activity::default(),
            now,
            19 * 60,
        );
        assert_eq!(
            restart_round(&dir, &sys, &g).as_deref(),
            Some("restart in 15 min")
        );
        assert!(sys.ran().iter().any(|r| r.starts_with("shutdown -r +15")));
        // Same boot: not again.
        assert_eq!(restart_round(&dir, &sys, &g), None);
        // After the restart the flag is still there (a failed update): not again within 24 h.
        *sys.boot.lock().unwrap() = Some(200);
        assert_eq!(restart_round(&dir, &sys, &g), None);
        // A restart asked for by command is carried out even with `restart: never`.
        let never =
            json!({"business_hours": [{"days": ["mon"], "start": "08:00", "end": "18:00"}]});
        request_restart(&dir, now);
        let g = Gate::with(
            Some(Schedule::from_value(&never)),
            Activity::default(),
            now,
            19 * 60,
        );
        assert_eq!(
            restart_round(&dir, &sys, &g).as_deref(),
            Some("restart in 15 min")
        );
    }
}
