// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mdm.install_prompts@1`: asking the person before an app update closes an app or the device
//! restarts, with **Later** a few times and a deadline (docs/contracts/v1.md §56;
//! docs/design/progress-and-notifications-on-devices.md, "Build spec: install prompts on Android").
//! Pure logic; the Android agent mirrors it in `InstallPrompts.java`, both checked against
//! `schema/test-vectors/install-prompts.json`. The schedule (`crate::update_schedule`) is asked
//! first, except for what a person accepted and once the countdown runs ([`State::past_schedule`]).

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The setting type without its major.
pub const SETTING_NAME: &str = "mdm.install_prompts";
/// Report events, also the suffix of their title keys on the device's timeline.
pub const EVENT_SHOWN: &str = "install_prompt_shown";
pub const EVENT_ANSWERED: &str = "install_prompt_answered";
pub const EVENT_DEADLINE: &str = "install_prompt_deadline";

const DAY: i64 = 1440;
/// When "tomorrow" starts, in minutes after midnight.
const MORNING: i64 = 8 * 60;

/// What is about to happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A newer version of an installed app: installing it closes the app.
    App,
    Restart,
}

/// The parsed setting, with the schema's defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompts {
    pub max_snoozes: u32,
    pub deadline_hours: u32,
    pub countdown_minutes: u32,
    /// Percent a restart needs without a charger.
    pub restart_min_battery: u32,
}

impl Prompts {
    pub fn from_value(v: &Value) -> Prompts {
        let num = |k: &str, d: u64, lo: u64, hi: u64| {
            v.get(k).and_then(Value::as_u64).unwrap_or(d).clamp(lo, hi) as u32
        };
        Prompts {
            max_snoozes: num("max_snoozes", 3, 0, 10),
            deadline_hours: num("deadline_hours", 72, 1, 720),
            countdown_minutes: num("countdown_minutes", 15, 1, 60),
            restart_min_battery: num("restart_min_battery", 30, 0, 100),
        }
    }
}

/// The one prompt of a device, kept between rounds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// When the person was first asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first: Option<DateTime<Utc>>,
    #[serde(default)]
    pub snoozes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub countdown_at: Option<DateTime<Utc>>,
    /// Items that go as soon as they can: answered with "now", or past the countdown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted: Vec<String>,
}

/// What the device knows when it decides. `None` = not known, which never holds anything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Facts {
    /// Somebody is using it, or did a few minutes ago.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_use: Option<bool>,
    /// The update schedule's own longest wait is over.
    #[serde(default)]
    pub overdue: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charging: Option<bool>,
    /// Percent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    Accepted,
    NotInUse,
    Deadline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    Go {
        why: Why,
    },
    Ask {
        snoozes_left: u32,
        deadline: DateTime<Utc>,
    },
    Snoozed {
        until: DateTime<Utc>,
        snoozes_left: u32,
        deadline: DateTime<Utc>,
    },
    /// Happens at `until` whatever the person does; the state keeps when it began.
    Countdown {
        until: DateTime<Utc>,
    },
    /// A restart that may happen waits for the charger or this much battery.
    NeedsPower {
        percent: u32,
    },
}

/// What **Later** offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Later {
    OneHour,
    FourHours,
    Tomorrow,
}

impl State {
    /// After the clock was set back, nothing lies in the future: the deadline and the countdown run
    /// from now, and a snooze lasts at most as long as was chosen.
    pub fn settle(&mut self, now: DateTime<Utc>) {
        self.first = self.first.map(|t| t.min(now));
        self.countdown_at = self.countdown_at.map(|t| t.min(now));
        if let (Some(at), Some(until)) = (self.snoozed_at, self.until) {
            if at > now {
                self.until = Some(now + (until - at));
                self.snoozed_at = Some(now);
            }
        }
    }

    /// Whether `item` no longer asks the update schedule: accepted, or the countdown runs.
    pub fn past_schedule(&self, item: &str) -> bool {
        self.countdown_at.is_some() || self.accepted.iter().any(|a| a == item)
    }

    /// The person was asked; `true` the first time.
    pub fn asked(&mut self, now: DateTime<Utc>) -> bool {
        let first = self.first.is_none();
        self.first.get_or_insert(now);
        first
    }

    /// **Later**, with an `until` that [`later`] offered.
    pub fn snooze(&mut self, now: DateTime<Utc>, until: DateTime<Utc>) {
        self.snoozes += 1;
        self.snoozed_at = Some(now);
        self.until = Some(until);
    }

    /// These items go now; whatever comes later is asked about anew.
    pub fn accept(&mut self, items: &[String]) {
        let mut accepted = std::mem::take(&mut self.accepted);
        for i in items {
            if !accepted.contains(i) {
                accepted.push(i.clone());
            }
        }
        *self = State {
            accepted,
            ..State::default()
        };
    }

    /// End of a round that met `items`: what no longer waits is forgotten, and the whole prompt
    /// once nothing unanswered is left.
    pub fn retain(&mut self, items: &[String]) {
        let mut accepted = std::mem::take(&mut self.accepted);
        accepted.retain(|a| items.contains(a));
        if items.iter().all(|i| accepted.contains(i)) {
            *self = State::default();
        }
        self.accepted = accepted;
    }
}

fn deadline(p: &Prompts, st: &State, now: DateTime<Utc>, overdue: bool) -> DateTime<Utc> {
    if overdue {
        now
    } else {
        st.first.unwrap_or(now) + Duration::hours(p.deadline_hours as i64)
    }
}

/// The decision for one item. Asked after the update schedule let it go (or [`State::past_schedule`]).
pub fn decide(
    p: &Prompts,
    kind: Kind,
    item: &str,
    state: &State,
    now: DateTime<Utc>,
    f: &Facts,
) -> Decision {
    let mut st = state.clone();
    st.settle(now);
    let ready = |why| {
        let low = f.charging != Some(true) && f.battery.is_some_and(|b| b < p.restart_min_battery);
        if kind == Kind::Restart && low {
            Decision::NeedsPower {
                percent: p.restart_min_battery,
            }
        } else {
            Decision::Go { why }
        }
    };
    if st.accepted.iter().any(|a| a == item) {
        return ready(Why::Accepted);
    }
    // A restart is never quiet: until it is unlocked again, a phone's alarms and calls don't work.
    let quiet = kind == Kind::App && f.in_use != Some(true);
    let countdown = Duration::minutes(p.countdown_minutes as i64);
    if let Some(at) = st.countdown_at {
        return if now >= at + countdown {
            ready(Why::Deadline)
        } else if quiet {
            ready(Why::NotInUse)
        } else {
            Decision::Countdown {
                until: at + countdown,
            }
        };
    }
    let deadline = deadline(p, &st, now, f.overdue);
    if now >= deadline - countdown {
        return if quiet {
            ready(Why::NotInUse)
        } else {
            Decision::Countdown {
                until: now + countdown,
            }
        };
    }
    let snoozes_left = p.max_snoozes.saturating_sub(st.snoozes);
    if let Some(until) = st.until.filter(|u| now < *u) {
        return Decision::Snoozed {
            until,
            snoozes_left,
            deadline,
        };
    }
    if quiet {
        return ready(Why::NotInUse);
    }
    Decision::Ask {
        snoozes_left,
        deadline,
    }
}

/// What **Later** offers now: only what ends before the countdown would begin, and nothing once
/// every snooze is used. `minute_of_day` is the device's local time.
pub fn later(
    p: &Prompts,
    state: &State,
    now: DateTime<Utc>,
    minute_of_day: u32,
) -> Vec<(Later, DateTime<Utc>)> {
    let mut st = state.clone();
    st.settle(now);
    if st.snoozes >= p.max_snoozes || st.countdown_at.is_some() {
        return Vec::new();
    }
    let latest = deadline(p, &st, now, false) - Duration::minutes(p.countdown_minutes as i64);
    let tomorrow = DAY - i64::from(minute_of_day) + MORNING;
    [
        (Later::OneHour, 60),
        (Later::FourHours, 240),
        (Later::Tomorrow, tomorrow),
    ]
    .into_iter()
    .map(|(l, m)| (l, now + Duration::minutes(m)))
    .filter(|(_, until)| *until <= latest)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    #[test]
    fn a_new_item_after_now_is_asked_about_anew() {
        let p = Prompts::from_value(&json!({}));
        let now = t("2026-12-21T10:00:00Z");
        let mut st = State::default();
        assert!(st.asked(now - Duration::hours(60)));
        assert!(!st.asked(now));
        st.snooze(now - Duration::hours(2), now - Duration::hours(1));
        st.accept(&["app:a:2".into()]);
        st.retain(&["app:a:2".into(), "app:b:3".into()]);
        let busy = Facts {
            in_use: Some(true),
            ..Facts::default()
        };
        assert!(st.past_schedule("app:a:2") && !st.past_schedule("app:b:3"));
        assert_eq!(
            decide(&p, Kind::App, "app:b:3", &st, now, &busy),
            Decision::Ask {
                snoozes_left: 3,
                deadline: now + Duration::hours(72)
            }
        );
        // Installed: nothing is kept.
        st.retain(&["app:b:3".into()]);
        assert!(st.accepted.is_empty());
        st.asked(now);
        st.retain(&[]);
        assert_eq!(st, State::default());
    }

    #[test]
    fn a_clock_set_back_never_makes_it_wait_longer_than_chosen() {
        let now = t("2026-12-21T10:00:00Z");
        let mut st = State {
            first: Some(t("2027-12-21T09:00:00Z")),
            snoozes: 1,
            snoozed_at: Some(t("2027-12-21T09:00:00Z")),
            until: Some(t("2027-12-21T13:00:00Z")),
            countdown_at: None,
            accepted: vec![],
        };
        st.settle(now);
        assert_eq!(st.first, Some(now));
        assert_eq!(st.until, Some(now + Duration::hours(4)));
    }
}
