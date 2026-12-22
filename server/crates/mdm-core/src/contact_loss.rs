// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A long time without contact with the server (`mdm.contact_loss@1`, contract §57;
//! docs/design/expired-certificates-and-reconnecting.md "Build spec: what a device does after a
//! long time without contact"). The Java agent's `core/ContactLoss` counts the same way, checked
//! against `schema/test-vectors/contact-loss.json`.
//!
//! **Counting.** A contact is a full round with a verified answer from the server. Since then the
//! device counts the time that passed, not the date: within one start of the machine on its
//! monotonic clock, which nobody can set. Across a restart only the system clock knows how long
//! it was off, so that time counts for at most [`MAX_GAP_SECS`], and never backwards. One wrong
//! clock therefore can't start the notice or the lock by itself.
//!
//! **Stages.** The notice first; the lock only after the notice stood for [`NOTICE_FIRST_SECS`] of
//! counted time. A lock ended by an offline code stays off until the next contact.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SETTING: &str = "mdm.contact_loss@1";

const DAY: u64 = 24 * 3600;
/// The most a restart adds, however far the system clock moved meanwhile.
pub const MAX_GAP_SECS: u64 = 7 * DAY;
/// How long the person sees the notice before the device locks.
pub const NOTICE_FIRST_SECS: u64 = 7 * DAY;

/// The setting's value, with defaults; numbers outside the schema's range are brought into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    pub notice_after_days: u64,
    pub lock_after_days: Option<u64>,
}

impl Setting {
    pub fn from_value(v: &Value) -> Setting {
        let n = |k: &str| v.get(k).and_then(Value::as_u64);
        Setting {
            notice_after_days: n("notice_after_days").unwrap_or(30).clamp(1, 365),
            lock_after_days: n("lock_after_days").map(|d| d.clamp(14, 730)),
        }
    }

    /// When the notice starts: early enough to stand a week before the lock.
    fn notice_secs(&self) -> u64 {
        let notice = self.notice_after_days * DAY;
        match self.lock_after_days {
            Some(l) => notice.min((l * DAY).saturating_sub(NOTICE_FIRST_SECS)),
            None => notice,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    None,
    Notice,
    /// Only fully managed Android phones lock; others show the notice.
    Lock,
}

/// A clock reading: the machine's current start, seconds on its monotonic clock, and the system
/// clock (Unix seconds), which is used only across a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clock {
    pub run: String,
    pub mono: u64,
    pub wall: i64,
}

/// What the device remembers since its last contact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Count {
    /// The last contact (Unix seconds), to tell the person since when.
    pub contact_at: i64,
    #[serde(default)]
    pub counted_secs: u64,
    pub run: String,
    pub at: u64,
    pub wall: i64,
    /// `counted_secs` when the notice began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_secs: Option<u64>,
    /// An offline code ended the lock: not again before the next contact.
    #[serde(default)]
    pub released: bool,
}

impl Count {
    /// A contact now.
    pub fn new(contact_at: i64, c: &Clock) -> Count {
        Count {
            contact_at,
            counted_secs: 0,
            run: c.run.clone(),
            at: c.mono,
            wall: c.wall,
            notice_secs: None,
            released: false,
        }
    }

    /// Count on to now and say what the device does.
    pub fn step(&mut self, c: &Clock, s: Option<&Setting>) -> Stage {
        let passed = if self.run == c.run {
            c.mono.saturating_sub(self.at)
        } else {
            u64::try_from(c.wall.saturating_sub(self.wall))
                .unwrap_or(0)
                .min(MAX_GAP_SECS)
        };
        self.counted_secs = self.counted_secs.saturating_add(passed);
        self.run = c.run.clone();
        self.at = c.mono;
        self.wall = c.wall;
        let Some(s) = s.filter(|s| self.counted_secs >= s.notice_secs()) else {
            self.notice_secs = None;
            return Stage::None;
        };
        let since = *self.notice_secs.get_or_insert(self.counted_secs);
        let lock = s
            .lock_after_days
            .is_some_and(|l| self.counted_secs >= l * DAY)
            && self.counted_secs - since >= NOTICE_FIRST_SECS;
        if lock && !self.released {
            Stage::Lock
        } else {
            Stage::Notice
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn clock(run: &str, mono_days: u64, wall_days: i64) -> Clock {
        Clock {
            run: run.into(),
            mono: mono_days * DAY,
            wall: wall_days * DAY as i64,
        }
    }

    #[test]
    fn the_lock_waits_for_a_week_of_notice() {
        let s = Setting::from_value(&json!({"notice_after_days": 60, "lock_after_days": 14}));
        let mut c = Count::new(0, &clock("a", 0, 0));
        assert_eq!(c.step(&clock("a", 6, 6), Some(&s)), Stage::None);
        // Asleep far past both limits: still the notice first.
        assert_eq!(c.step(&clock("a", 40, 40), Some(&s)), Stage::Notice);
        assert_eq!(c.step(&clock("a", 46, 46), Some(&s)), Stage::Notice);
        assert_eq!(c.step(&clock("a", 47, 47), Some(&s)), Stage::Lock);
        c.released = true;
        assert_eq!(c.step(&clock("a", 90, 90), Some(&s)), Stage::Notice);
        // Without the setting there is nothing, and a later one starts with its notice again.
        assert_eq!(c.step(&clock("a", 91, 91), None), Stage::None);
    }

    #[test]
    fn a_wrong_clock_starts_nothing() {
        let s = Setting::from_value(&json!({"lock_after_days": 14}));
        let mut c = Count::new(0, &clock("a", 0, 0));
        assert_eq!(c.step(&clock("a", 1, 9000), Some(&s)), Stage::None);
        assert_eq!(c.counted_secs, DAY);
        // Over a restart ten years ahead adds a week at most, back to 1970 nothing.
        let mut c = Count::new(0, &clock("a", 0, 100));
        c.step(&clock("b", 0, 3750), Some(&s));
        assert_eq!(c.counted_secs, MAX_GAP_SECS);
        c.step(&clock("c", 0, 0), Some(&s));
        assert_eq!(c.counted_secs, MAX_GAP_SECS);
    }

    #[test]
    fn values_are_kept_in_range() {
        let s = Setting::from_value(&json!({"notice_after_days": 0, "lock_after_days": 1}));
        assert_eq!((s.notice_after_days, s.lock_after_days), (1, Some(14)));
        assert_eq!(Setting::from_value(&json!({})).notice_after_days, 30);
    }
}
