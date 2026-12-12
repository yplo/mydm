// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mdm.update_schedule@1`: business hours, maintenance windows, activity holds and the deferral
//! limits that decide whether an update or a restart may happen now
//! (docs/design/business-hours-and-activity-aware-updates.md). Pure logic shared by the desktop
//! agent; the Android agent mirrors it in `UpdateSchedule.java`, both checked against
//! `schema/test-vectors/update-schedule.json`.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// The setting type without its major.
pub const SETTING_NAME: &str = "mdm.update_schedule";
pub const DEFAULT_ACTIVE_MINUTES: u32 = 10;
pub const DEFAULT_MAX_DEFERRAL_HOURS: u32 = 72;
pub const DEFAULT_SECURITY_MAX_DEFERRAL_HOURS: u32 = 24;
pub const DEFAULT_RESTART_WARNING_MINUTES: u32 = 15;
/// A held item not asked about for this long is forgotten.
pub const FORGET_AFTER_DAYS: i64 = 30;
const DAY: u32 = 1440;
const WEEK: u32 = 7 * DAY;

/// What is about to happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    App,
    Os,
    Driver,
    Agent,
    Restart,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::App => "app",
            Kind::Os => "os",
            Kind::Driver => "driver",
            Kind::Agent => "agent",
            Kind::Restart => "restart",
        }
    }
}

/// A weekly window in local time, minutes from Monday 00:00 (`start`) and its length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// Days the window starts on, 0 = Monday.
    pub days: [bool; 7],
    /// Minutes after midnight.
    pub start: u32,
    pub end: u32,
}

impl Window {
    fn len(&self) -> u32 {
        if self.end > self.start {
            self.end - self.start
        } else {
            // Past midnight; start = end is the whole day.
            DAY - self.start + self.end
        }
    }
    /// Whether minute `m` of the week (0 = Monday 00:00) is inside.
    pub fn contains(&self, m: u32) -> bool {
        let m = m % WEEK;
        (0..7).filter(|d| self.days[*d]).any(|d| {
            let from = d as u32 * DAY + self.start;
            let off = (m + WEEK - from) % WEEK;
            off < self.len()
        })
    }
    fn parse(v: &Value) -> Option<Window> {
        let mut days = [false; 7];
        for d in v["days"].as_array()? {
            let i = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
                .iter()
                .position(|x| Some(*x) == d.as_str())?;
            days[i] = true;
        }
        if !days.iter().any(|d| *d) {
            return None;
        }
        Some(Window {
            days,
            start: hhmm(v["start"].as_str()?)?,
            end: hhmm(v["end"].as_str()?)?,
        })
    }
}

fn hhmm(s: &str) -> Option<u32> {
    let (h, m) = s.split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// The parsed setting, with the schema's defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    pub business_hours: Vec<Window>,
    pub maintenance_windows: Vec<Window>,
    pub app_updates: bool,
    pub os_updates: bool,
    pub driver_updates: bool,
    pub agent_updates: bool,
    pub restarts: bool,
    /// 0 = off.
    pub user_active_minutes: u32,
    pub fullscreen: bool,
    pub call: bool,
    pub on_battery: bool,
    pub max_deferral_hours: u32,
    pub security_max_deferral_hours: u32,
    /// `restart: when_allowed`.
    pub restart_when_allowed: bool,
    pub restart_warning_minutes: u32,
}

impl Schedule {
    /// Reads a setting value. Windows that don't parse are skipped (the schema refuses them at
    /// publish; a hand-made value can't turn into "hold forever").
    pub fn from_value(v: &Value) -> Schedule {
        let windows = |k: &str| -> Vec<Window> {
            v[k].as_array()
                .into_iter()
                .flatten()
                .filter_map(Window::parse)
                .collect()
        };
        let flag = |p: &str, d: bool| v.pointer(p).and_then(Value::as_bool).unwrap_or(d);
        let num = |p: &str, d: u32, lo: u32, hi: u32| {
            v.pointer(p)
                .and_then(Value::as_u64)
                .map(|n| n.min(u32::MAX as u64) as u32)
                .unwrap_or(d)
                .clamp(lo, hi)
        };
        Schedule {
            business_hours: windows("business_hours"),
            maintenance_windows: windows("maintenance_windows"),
            app_updates: flag("/applies_to/app_updates", true),
            os_updates: flag("/applies_to/os_updates", true),
            driver_updates: flag("/applies_to/driver_updates", true),
            agent_updates: flag("/applies_to/agent_updates", true),
            restarts: flag("/applies_to/restarts", true),
            user_active_minutes: num(
                "/hold_while/user_active_minutes",
                DEFAULT_ACTIVE_MINUTES,
                0,
                240,
            ),
            fullscreen: flag("/hold_while/fullscreen", true),
            call: flag("/hold_while/call", true),
            on_battery: flag("/hold_while/on_battery", true),
            max_deferral_hours: num("/max_deferral_hours", DEFAULT_MAX_DEFERRAL_HOURS, 1, 720),
            security_max_deferral_hours: num(
                "/security_max_deferral_hours",
                DEFAULT_SECURITY_MAX_DEFERRAL_HOURS,
                0,
                168,
            ),
            restart_when_allowed: v["restart"].as_str() == Some("when_allowed"),
            restart_warning_minutes: num(
                "/restart_warning_minutes",
                DEFAULT_RESTART_WARNING_MINUTES,
                1,
                120,
            ),
        }
    }

    pub fn covers(&self, kind: Kind) -> bool {
        match kind {
            Kind::App => self.app_updates,
            Kind::Os => self.os_updates,
            Kind::Driver => self.driver_updates,
            Kind::Agent => self.agent_updates,
            Kind::Restart => self.restarts,
        }
    }

    /// How long an item may be held before it goes anyway.
    pub fn limit(&self, security: bool) -> Duration {
        Duration::hours(if security {
            self.security_max_deferral_hours
        } else {
            self.max_deferral_hours
        } as i64)
    }
}

/// What the device knows about its user right now. `None` = not known (an older tray, no
/// battery information): an unknown fact never holds anything (AGENTS.md rule 5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fullscreen: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_battery: Option<bool>,
}

impl Activity {
    /// Several sources (each signed-in user's tray, logind, the power supply): the busiest wins.
    pub fn combine(&self, o: &Activity) -> Activity {
        let or = |a: Option<bool>, b: Option<bool>| match (a, b) {
            (None, x) | (x, None) => x,
            (Some(a), Some(b)) => Some(a || b),
        };
        Activity {
            idle_secs: match (self.idle_secs, o.idle_secs) {
                (None, x) | (x, None) => x,
                (Some(a), Some(b)) => Some(a.min(b)),
            },
            fullscreen: or(self.fullscreen, o.fullscreen),
            call: or(self.call, o.call),
            on_battery: or(self.on_battery, o.on_battery),
        }
    }
}

/// Why an item waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldReason {
    BusinessHours,
    OutsideMaintenanceWindow,
    UserActive,
    Fullscreen,
    Call,
    OnBattery,
}

impl HoldReason {
    pub fn text(self) -> &'static str {
        match self {
            HoldReason::BusinessHours => "business hours",
            HoldReason::OutsideMaintenanceWindow => "outside the maintenance window",
            HoldReason::UserActive => "the device is in use",
            HoldReason::Fullscreen => "a full-screen app or presentation is on",
            HoldReason::Call => "a call is on",
            HoldReason::OnBattery => "running on battery",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    /// Nothing holds it (or no schedule applies).
    Go,
    /// Held longer than the limit: goes whatever the schedule says.
    Deadline,
    Hold {
        reason: HoldReason,
        /// When the time-based hold ends, in minutes from now (business hours, windows).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        minutes_left: Option<u32>,
        /// When the item goes anyway.
        deadline: DateTime<Utc>,
    },
}

impl Decision {
    pub fn goes(&self) -> bool {
        !matches!(self, Decision::Hold { .. })
    }
    /// A short line for a setting's report detail, e.g. "held: business hours (ends in 2 h 5 min;
    /// installs by 2026-12-08 09:00 UTC at the latest)".
    pub fn detail(&self) -> Option<String> {
        match self {
            Decision::Go => None,
            Decision::Deadline => Some("held back past its deferral limit: going ahead".into()),
            Decision::Hold {
                reason,
                minutes_left,
                deadline,
            } => {
                let ends = minutes_left
                    .map(|m| format!("ends in {}; ", span(m)))
                    .unwrap_or_default();
                Some(format!(
                    "held: {} ({ends}goes ahead by {} at the latest)",
                    reason.text(),
                    deadline.format("%Y-%m-%d %H:%M UTC")
                ))
            }
        }
    }
}

fn span(m: u32) -> String {
    match (m / 60, m % 60) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

/// Local time as minutes from Monday 00:00 (`weekday` 0 = Monday).
pub fn week_minute(weekday: u32, hour: u32, minute: u32) -> u32 {
    (weekday % 7) * DAY + hour.min(23) * 60 + minute.min(59)
}

/// Minutes until `pred` turns false, looking up to a week ahead; `None` if it never does.
fn minutes_until(now: u32, pred: impl Fn(u32) -> bool) -> Option<u32> {
    (1..=WEEK).find(|d| !pred(now + d))
}

/// The decision for one item (docs/design/business-hours-and-activity-aware-updates.md, "The
/// decision"). `since` is when the agent first held this item (`None` if it never has);
/// `local_minute` is the device's local time as [`week_minute`].
pub fn decide(
    s: Option<&Schedule>,
    kind: Kind,
    security: bool,
    since: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    local_minute: u32,
    act: &Activity,
) -> Decision {
    decide_opted_in(
        s.filter(|s| s.covers(kind)),
        security,
        since,
        now,
        local_minute,
        act,
    )
}

/// [`decide`] for an item that opts in itself, whatever the schedule's `applies_to` says: a
/// script with `when: allowed` (docs/design/remote-commands-and-scripts.md, "Quiet hours").
/// No schedule: go.
pub fn decide_opted_in(
    s: Option<&Schedule>,
    security: bool,
    since: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    local_minute: u32,
    act: &Activity,
) -> Decision {
    let Some(s) = s else {
        return Decision::Go;
    };
    let deadline = since.unwrap_or(now) + s.limit(security);
    if deadline <= now {
        return if since.is_some() {
            Decision::Deadline
        } else {
            Decision::Go
        };
    }
    let hold = |reason, minutes_left| Decision::Hold {
        reason,
        minutes_left,
        deadline,
    };
    let in_hours = |m: u32| s.business_hours.iter().any(|w| w.contains(m));
    if in_hours(local_minute) {
        return hold(
            HoldReason::BusinessHours,
            minutes_until(local_minute, in_hours),
        );
    }
    let open = |m: u32| s.maintenance_windows.iter().any(|w| w.contains(m)) && !in_hours(m);
    if !s.maintenance_windows.is_empty() && !open(local_minute) {
        return hold(
            HoldReason::OutsideMaintenanceWindow,
            minutes_until(local_minute, |m| !open(m)),
        );
    }
    if s.user_active_minutes > 0
        && act
            .idle_secs
            .is_some_and(|i| i < s.user_active_minutes as u64 * 60)
    {
        return hold(HoldReason::UserActive, None);
    }
    if s.fullscreen && act.fullscreen == Some(true) {
        return hold(HoldReason::Fullscreen, None);
    }
    if s.call && act.call == Some(true) {
        return hold(HoldReason::Call, None);
    }
    if s.on_battery && act.on_battery == Some(true) {
        return hold(HoldReason::OnBattery, None);
    }
    Decision::Go
}

/// Since when each item has been held, kept in the agent's state between rounds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holds {
    #[serde(default)]
    pub items: BTreeMap<String, Held>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub since: DateTime<Utc>,
    pub seen: DateTime<Utc>,
}

impl Holds {
    pub fn key(kind: Kind, item: &str) -> String {
        format!("{}:{item}", kind.as_str())
    }
    pub fn since(&self, key: &str) -> Option<DateTime<Utc>> {
        self.items.get(key).map(|h| h.since)
    }
    /// Decide, and remember the item while it is held; forget it once it goes.
    #[allow(clippy::too_many_arguments)]
    pub fn check(
        &mut self,
        s: Option<&Schedule>,
        kind: Kind,
        item: &str,
        security: bool,
        now: DateTime<Utc>,
        local_minute: u32,
        act: &Activity,
    ) -> Decision {
        let key = Self::key(kind, item);
        let d = decide(s, kind, security, self.since(&key), now, local_minute, act);
        if d.goes() {
            self.items.remove(&key);
        } else {
            let e = self.items.entry(key).or_insert(Held {
                since: now,
                seen: now,
            });
            // A clock set back: don't let the item wait longer than the limit from now.
            if e.since > now {
                e.since = now;
            }
            e.seen = now;
        }
        d
    }
    /// Drop items nobody asked about for [`FORGET_AFTER_DAYS`] (uninstalled, replaced).
    pub fn prune(&mut self, now: DateTime<Utc>) {
        self.items
            .retain(|_, h| now - h.seen < Duration::days(FORGET_AFTER_DAYS));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }
    fn sched(v: Value) -> Schedule {
        Schedule::from_value(&v)
    }
    // Monday 09:30
    const MON_0930: u32 = 9 * 60 + 30;

    #[test]
    fn windows_handle_midnight_and_whole_days() {
        let w = Window::parse(&json!({"days": ["fri"], "start": "22:00", "end": "06:00"})).unwrap();
        assert!(w.contains(week_minute(4, 23, 0)));
        assert!(w.contains(week_minute(5, 5, 59)));
        assert!(!w.contains(week_minute(5, 6, 0)));
        assert!(!w.contains(week_minute(3, 23, 0)));
        // Sunday night into Monday wraps the week.
        let w = Window::parse(&json!({"days": ["sun"], "start": "23:00", "end": "01:00"})).unwrap();
        assert!(w.contains(week_minute(0, 0, 30)));
        let w = Window::parse(&json!({"days": ["sat"], "start": "00:00", "end": "00:00"})).unwrap();
        assert!(w.contains(week_minute(5, 0, 0)) && w.contains(week_minute(5, 23, 59)));
        assert!(!w.contains(week_minute(6, 0, 0)));
        assert!(Window::parse(&json!({"days": [], "start": "00:00", "end": "01:00"})).is_none());
        assert!(
            Window::parse(&json!({"days": ["mon"], "start": "24:00", "end": "01:00"})).is_none()
        );
    }

    #[test]
    fn no_setting_or_kind_off_never_holds() {
        let now = t("2026-12-07T01:30:00Z");
        assert_eq!(
            decide(
                None,
                Kind::Os,
                false,
                None,
                now,
                MON_0930,
                &Activity::default()
            ),
            Decision::Go
        );
        let s = sched(
            json!({"business_hours": [{"days": ["mon"], "start": "08:00", "end": "18:00"}],
            "applies_to": {"agent_updates": false}}),
        );
        assert_eq!(
            decide(
                Some(&s),
                Kind::Agent,
                false,
                None,
                now,
                MON_0930,
                &Activity::default()
            ),
            Decision::Go
        );
        assert!(!decide(
            Some(&s),
            Kind::Os,
            false,
            None,
            now,
            MON_0930,
            &Activity::default()
        )
        .goes());
    }

    #[test]
    fn an_item_that_opts_in_is_held_whatever_applies_to_says() {
        // Nothing listed in applies_to: updates go, a script with `when: allowed` still waits.
        let s = sched(json!({
            "business_hours": [{"days": ["mon"], "start": "08:00", "end": "18:00"}],
            "applies_to": {"app_updates": false, "os_updates": false, "driver_updates": false,
                "agent_updates": false, "restarts": false}}));
        let now = t("2026-12-07T01:30:00Z");
        let act = Activity::default();
        assert_eq!(
            decide(Some(&s), Kind::App, false, None, now, MON_0930, &act),
            Decision::Go
        );
        assert!(matches!(
            decide_opted_in(Some(&s), false, None, now, MON_0930, &act),
            Decision::Hold {
                reason: HoldReason::BusinessHours,
                ..
            }
        ));
        // Past the deferral limit it goes; without a schedule it goes at once.
        let since = Some(now - Duration::hours(73));
        assert_eq!(
            decide_opted_in(Some(&s), false, since, now, MON_0930, &act),
            Decision::Deadline
        );
        assert_eq!(
            decide_opted_in(None, false, None, now, MON_0930, &act),
            Decision::Go
        );
    }

    #[test]
    fn business_hours_hold_until_they_end_then_the_deadline_wins() {
        let s = sched(
            json!({"business_hours": [{"days": ["mon", "tue"], "start": "08:00", "end": "18:00"}]}),
        );
        let now = t("2026-12-07T01:30:00Z");
        match decide(
            Some(&s),
            Kind::App,
            false,
            None,
            now,
            MON_0930,
            &Activity::default(),
        ) {
            Decision::Hold {
                reason,
                minutes_left,
                deadline,
            } => {
                assert_eq!(reason, HoldReason::BusinessHours);
                assert_eq!(minutes_left, Some(8 * 60 + 30));
                assert_eq!(deadline, now + Duration::hours(72));
            }
            d => panic!("{d:?}"),
        }
        // Held since 73 hours ago: goes.
        let since = now - Duration::hours(73);
        assert_eq!(
            decide(
                Some(&s),
                Kind::App,
                false,
                Some(since),
                now,
                MON_0930,
                &Activity::default()
            ),
            Decision::Deadline
        );
        // Security: 24 hours.
        let since = now - Duration::hours(25);
        assert_eq!(
            decide(
                Some(&s),
                Kind::Os,
                true,
                Some(since),
                now,
                MON_0930,
                &Activity::default()
            ),
            Decision::Deadline
        );
        assert!(!decide(
            Some(&s),
            Kind::Os,
            false,
            Some(since),
            now,
            MON_0930,
            &Activity::default()
        )
        .goes());
        // security_max_deferral_hours 0: never held.
        let s0 = sched(
            json!({"business_hours": [{"days": ["mon"], "start": "08:00", "end": "18:00"}], "security_max_deferral_hours": 0}),
        );
        assert_eq!(
            decide(
                Some(&s0),
                Kind::Os,
                true,
                None,
                now,
                MON_0930,
                &Activity::default()
            ),
            Decision::Go
        );
    }

    #[test]
    fn maintenance_windows_and_activity() {
        let s = sched(
            json!({"maintenance_windows": [{"days": ["mon"], "start": "12:00", "end": "13:00"}]}),
        );
        let now = t("2026-12-07T01:30:00Z");
        match decide(
            Some(&s),
            Kind::Os,
            false,
            None,
            now,
            MON_0930,
            &Activity::default(),
        ) {
            Decision::Hold {
                reason: HoldReason::OutsideMaintenanceWindow,
                minutes_left,
                ..
            } => {
                assert_eq!(minutes_left, Some(150))
            }
            d => panic!("{d:?}"),
        }
        let noon = week_minute(0, 12, 10);
        assert_eq!(
            decide(
                Some(&s),
                Kind::Os,
                false,
                None,
                now,
                noon,
                &Activity::default()
            ),
            Decision::Go
        );
        let busy = Activity {
            idle_secs: Some(60),
            ..Default::default()
        };
        assert!(matches!(
            decide(Some(&s), Kind::Os, false, None, now, noon, &busy),
            Decision::Hold {
                reason: HoldReason::UserActive,
                ..
            }
        ));
        let idle = Activity {
            idle_secs: Some(3600),
            on_battery: Some(true),
            ..Default::default()
        };
        assert!(matches!(
            decide(Some(&s), Kind::Os, false, None, now, noon, &idle),
            Decision::Hold {
                reason: HoldReason::OnBattery,
                ..
            }
        ));
        let call = Activity {
            call: Some(true),
            ..Default::default()
        };
        assert!(matches!(
            decide(Some(&s), Kind::Restart, false, None, now, noon, &call),
            Decision::Hold {
                reason: HoldReason::Call,
                ..
            }
        ));
        // Activity holds can be turned off.
        let off = sched(
            json!({"hold_while": {"user_active_minutes": 0, "call": false, "on_battery": false, "fullscreen": false}}),
        );
        let all = Activity {
            idle_secs: Some(0),
            fullscreen: Some(true),
            call: Some(true),
            on_battery: Some(true),
        };
        assert_eq!(
            decide(Some(&off), Kind::App, false, None, now, noon, &all),
            Decision::Go
        );
    }

    #[test]
    fn holds_remember_and_forget() {
        let s =
            sched(json!({"business_hours": [{"days": ["mon"], "start": "08:00", "end": "18:00"}]}));
        let mut h = Holds::default();
        let now = t("2026-12-07T01:30:00Z");
        let a = Activity::default();
        assert!(!h
            .check(Some(&s), Kind::Os, "u1", false, now, MON_0930, &a)
            .goes());
        let later = now + Duration::hours(2);
        assert!(!h
            .check(Some(&s), Kind::Os, "u1", false, later, MON_0930 + 120, &a)
            .goes());
        assert_eq!(h.since("os:u1"), Some(now));
        let evening = week_minute(0, 19, 0);
        assert!(h
            .check(Some(&s), Kind::Os, "u1", false, later, evening, &a)
            .goes());
        assert!(h.items.is_empty());
        h.check(Some(&s), Kind::App, "x", false, now, MON_0930, &a);
        h.prune(now + Duration::days(31));
        assert!(h.items.is_empty());
    }

    #[test]
    fn activity_combines_to_the_busiest() {
        let a = Activity {
            idle_secs: Some(900),
            fullscreen: Some(false),
            ..Default::default()
        };
        let b = Activity {
            idle_secs: Some(20),
            call: Some(true),
            ..Default::default()
        };
        let c = a.combine(&b);
        assert_eq!(c.idle_secs, Some(20));
        assert_eq!(c.fullscreen, Some(false));
        assert_eq!(c.call, Some(true));
        assert_eq!(c.on_battery, None);
    }
}
