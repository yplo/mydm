// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the sync round does now and how the last one went, for people who press **Refresh** or
//! **Sync now** (docs/design/progress-and-notifications-on-devices.md, "A check somebody asked
//! for"; `agent_local@1` `round`). The agent's loop begins and ends a round, the round itself says
//! its steps; anything said while no round runs is dropped, so tests and `mydm-agent sync` leave
//! no trace. In memory only.

use chrono::Utc;
use mdm_core::local::{RoundError, RoundStatus, RoundStep};
use mdm_core::policy::{MergedPolicy, Setting};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

struct Book {
    active: bool,
    /// The number of the last round. It starts at the time the agent started, so rounds of a
    /// restarted agent have higher numbers than those before.
    number: u64,
    round: Option<RoundStatus>,
}

impl Book {
    fn begin(&mut self) {
        self.number += 1;
        self.active = true;
        self.round = Some(RoundStatus {
            number: self.number,
            step: RoundStep::Contacting,
            started_at: Some(Utc::now()),
            ..Default::default()
        });
    }

    fn with(&mut self, f: impl FnOnce(&mut RoundStatus)) {
        if let Some(r) = self.round.as_mut().filter(|_| self.active) {
            f(r);
        }
    }

    fn end(&mut self) {
        self.with(|r| {
            r.finished_at = Some(Utc::now());
            if r.checked_at.is_none() && r.error.is_none() {
                r.error = Some(RoundError::Other);
            }
        });
        self.active = false;
    }
}

static BOOK: Mutex<Option<Book>> = Mutex::new(None);

fn book() -> MutexGuard<'static, Option<Book>> {
    BOOK.lock().unwrap_or_else(|e| e.into_inner())
}

fn change<T>(f: impl FnOnce(&mut Book) -> T) -> T {
    f(book().get_or_insert_with(|| Book {
        active: false,
        number: u64::try_from(Utc::now().timestamp()).unwrap_or(1),
        round: None,
    }))
}

/// A round starts.
pub fn begin() {
    change(Book::begin);
}

/// The round turns to its next step.
pub fn step(s: RoundStep) {
    change(|b| b.with(|r| r.step = s));
}

/// Policy and app list are read and saved: what somebody asked for is done, whatever the round
/// still installs. `changes` settings are new, different or gone.
pub fn checked(changes: u32) {
    change(|b| {
        b.with(|r| {
            r.step = RoundStep::Apps;
            r.checked_at = Some(Utc::now());
            r.changes = Some(changes);
        })
    });
}

/// The round came to nothing.
pub fn failed(e: RoundError) {
    change(|b| b.with(|r| r.error = Some(e)));
}

/// The round is over.
pub fn end() {
    change(Book::end);
}

/// The number the next round gets.
pub fn next() -> u64 {
    change(|b| b.number + 1)
}

/// The round that runs or ran last.
pub fn current() -> Option<RoundStatus> {
    change(|b| b.round.clone())
}

/// How many settings differ between two merged policies.
pub fn changes(before: &MergedPolicy, after: &MergedPolicy) -> u32 {
    fn by_key(m: &MergedPolicy) -> BTreeMap<(&str, &str), &Setting> {
        m.settings
            .iter()
            .map(|s| {
                let s = &s.setting;
                ((s.setting_type.as_str(), s.id.as_str()), s)
            })
            .collect()
    }
    let (old, new) = (by_key(before), by_key(after));
    let differ = new.iter().filter(|(k, v)| old.get(*k) != Some(v)).count();
    let gone = old.keys().filter(|k| !new.contains_key(*k)).count();
    (differ + gone) as u32
}

/// The kind of failure, for a sentence people understand. The agent's own words stay in
/// `last_error`.
pub fn kind(e: &anyhow::Error) -> RoundError {
    let all = format!("{e:?}");
    if crate::net::busy_in(e).is_some() {
        RoundError::Busy
    } else if crate::clock::is_date_error(e) || all.contains("InvalidCertificate") {
        RoundError::Certificate
    } else if all.contains("cannot reach") {
        RoundError::Unreachable
    } else if all.contains("no longer accepts this device") {
        RoundError::Refused
    } else {
        RoundError::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn new_book() -> Book {
        Book {
            active: false,
            number: 100,
            round: None,
        }
    }

    #[test]
    fn a_round_from_start_to_end() {
        let mut b = new_book();
        // Nothing runs: nothing is noted.
        b.with(|r| r.step = RoundStep::Reporting);
        assert_eq!(b.round, None);
        b.begin();
        let r = b.round.clone().unwrap();
        assert_eq!((r.number, r.step), (101, RoundStep::Contacting));
        assert!(r.started_at.is_some() && r.finished_at.is_none());
        b.with(|r| r.checked_at = Some(Utc::now()));
        b.end();
        let r = b.round.clone().unwrap();
        assert!(r.finished_at.is_some());
        assert_eq!(r.error, None);
        // Late words of a round that is over change nothing.
        b.with(|r| r.step = RoundStep::Reporting);
        assert_eq!(b.round.clone().unwrap(), r);
        // One that ends without having read the policy failed, whoever forgot to say so.
        b.begin();
        b.end();
        let r = b.round.unwrap();
        assert_eq!((r.number, r.error), (102, Some(RoundError::Other)));
    }

    fn policy(settings: serde_json::Value) -> MergedPolicy {
        MergedPolicy {
            settings: settings
                .as_array()
                .unwrap()
                .iter()
                .map(|s| mdm_core::policy::MergedSetting {
                    setting: serde_json::from_value(s.clone()).unwrap(),
                    policy_id: uuid::Uuid::nil(),
                    policy_version: 1,
                    priority: 0,
                })
                .collect(),
            overridden: vec![],
        }
    }

    #[test]
    fn counts_what_differs() {
        let a = policy(json!([
            {"type": "desktop.store_app@1", "id": "git", "value": {"version": "1"}},
            {"type": "desktop.store_app@1", "id": "npp", "value": {"version": "1"}},
            {"type": "desktop.firewall@1", "value": {}},
        ]));
        assert_eq!(changes(&a, &a), 0);
        let b = policy(json!([
            {"type": "desktop.store_app@1", "id": "git", "value": {"version": "2"}},
            {"type": "desktop.store_app@1", "id": "gimp", "value": {"version": "1"}},
            {"type": "desktop.firewall@1", "value": {}},
        ]));
        // One updated, one new, one gone.
        assert_eq!(changes(&a, &b), 3);
        assert_eq!(changes(&policy(json!([])), &a), 3);
    }

    #[test]
    fn kinds_of_failure() {
        let e = |s: &str| anyhow::anyhow!("{s}");
        assert_eq!(
            kind(&e("dns error").context("cannot reach https://mdm.example.org")),
            RoundError::Unreachable
        );
        assert_eq!(
            kind(&e("InvalidCertificate(UnknownIssuer)").context("cannot reach https://a")),
            RoundError::Certificate
        );
        assert_eq!(
            kind(&e("the server no longer accepts this device (401)")),
            RoundError::Refused
        );
        assert_eq!(kind(&e("disk full")), RoundError::Other);
    }
}
