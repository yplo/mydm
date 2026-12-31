// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A check for changes that somebody asked for: **Refresh** in the stores, **Sync now** in the
//! MyDM window and the tray (docs/design/progress-and-notifications-on-devices.md, "A check
//! somebody asked for"). [`Check`] follows the agent's round and says in words how it stands, so
//! every window and notification shows the same. It counts as done once the agent has read policy
//! and app list; what the round still installs shows on the apps themselves.
//!
//! [`start`] does it all for a window, which looks at [`current`] on a timer. The tray, which asks
//! the agent anyway, feeds its [`Check`] itself. The WinUI 3 windows run `mydm-tray --check`, which
//! prints each [`Look`] as a line of JSON.

use crate::i18n::{tr, trf, trn};
use crate::text;
use chrono::{DateTime, Utc};
use mdm_core::local::{RoundError, RoundStatus, RoundStep, Status, SyncAccepted, SyncRefused};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// How often the agent is asked meanwhile.
pub const EVERY: Duration = Duration::from_millis(700);
/// How long a window shows a good result. A failure stays until the next try.
pub const SHOWN: Duration = Duration::from_secs(10);
/// The agent has this long to start the round, or to come back when it stopped answering.
const START_SECS: i64 = 45;
/// An older agent doesn't say when the round began: its state before this is the old one.
const OLD_START_SECS: i64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Busy,
    Done,
    Failed,
    /// The agent started none.
    Refused,
}

/// How a check stands, in words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Look {
    pub state: State,
    /// A notification's title.
    pub title: String,
    /// Its text.
    pub line: String,
    /// The one line a window shows beside its button.
    pub text: String,
    /// The button's word while it is off; empty: its own.
    pub button: String,
}

impl Look {
    fn new(state: State, line: String) -> Look {
        Look {
            state,
            title: match state {
                State::Busy => tr("Checking for changes…"),
                State::Done => tr("Checked for changes"),
                State::Failed => tr("The check for changes failed"),
                State::Refused => tr("Not checked for changes"),
            },
            text: line.clone(),
            line,
            button: match state {
                State::Busy => tr("Checking…"),
                _ => String::new(),
            },
        }
    }

    /// The agent can't be asked.
    pub fn gone() -> Look {
        Look::new(State::Failed, tr("The MyDM agent isn't running"))
    }

    /// A notification's text: empty while it would only repeat the title.
    pub fn body(&self) -> &str {
        if self.line == self.title {
            ""
        } else {
            &self.line
        }
    }

    pub fn busy(&self) -> bool {
        self.state == State::Busy
    }

    /// Something the person should read.
    pub fn bad(&self) -> bool {
        matches!(self.state, State::Failed | State::Refused)
    }
}

/// A check that runs.
#[derive(Debug, Clone)]
pub struct Check {
    /// The round to follow; `None` from an older agent.
    round: Option<u64>,
    at: DateTime<Utc>,
    last_sync: Option<DateTime<Utc>>,
}

impl Check {
    /// The agent's answer to `sync_now`, with its last status from before. `Err`: nothing to
    /// follow, and why.
    pub fn new(
        a: &SyncAccepted,
        before: Option<&Status>,
        now: DateTime<Utc>,
    ) -> Result<Check, Look> {
        let check = Check {
            round: a.round,
            at: now,
            last_sync: before.and_then(|s| s.last_sync),
        };
        // Agents before 29 Dec 2026 only have the sentence.
        let detail = a.detail.as_deref().unwrap_or_default();
        let refused = match a.refused {
            Some(r) => r,
            None if detail.contains("already running") => SyncRefused::Running,
            None if detail.contains("moments ago") => SyncRefused::TooSoon,
            None if detail.contains("not enrolled") => SyncRefused::NotEnrolled,
            None => SyncRefused::Unknown,
        };
        let why = match refused {
            _ if a.started => return Ok(check),
            SyncRefused::Running => return Ok(check),
            SyncRefused::TooSoon if a.round.is_some() => return Ok(check),
            SyncRefused::TooSoon => tr("MyDM checked moments ago. Try again in a few seconds."),
            SyncRefused::NotEnrolled => tr("This device isn't enrolled"),
            SyncRefused::Off => tr(
                "Your organization has turned this off here. MyDM checks for changes by itself.",
            ),
            SyncRefused::Unknown if detail.is_empty() => tr("Try again later."),
            SyncRefused::Unknown => detail.to_string(),
        };
        Err(Look::new(State::Refused, why))
    }

    /// How it stands with the agent's status of now (`None`: it doesn't answer).
    pub fn look(&self, status: Option<&Status>, now: DateTime<Utc>) -> Look {
        let waited = (now - self.at).num_seconds();
        let Some(s) = status else {
            return if waited < START_SECS {
                busy(None)
            } else {
                Look::gone()
            };
        };
        match (self.round, &s.round) {
            (Some(n), Some(r)) if r.number >= n => of(r, now),
            (Some(_), _) if waited < START_SECS => busy(None),
            (Some(_), _) => Look::new(
                State::Failed,
                tr("MyDM is still busy with something else. Try again later."),
            ),
            (None, _) => self.older(s, waited),
        }
    }

    /// An agent that only says whether a round runs, when the last good one was, and the last
    /// error.
    fn older(&self, s: &Status, waited: i64) -> Look {
        if s.syncing || waited < OLD_START_SECS {
            return busy(None);
        }
        if s.last_sync != self.last_sync {
            return Look::new(State::Done, text::headline(Some(s)).0);
        }
        if s.reenrollment_needed.is_some() {
            return failed(RoundError::Reenroll);
        }
        if s.last_error.is_some() {
            return failed(RoundError::Unreachable);
        }
        if waited < START_SECS {
            busy(None)
        } else {
            failed(RoundError::Other)
        }
    }
}

fn busy(step: Option<RoundStep>) -> Look {
    let line = match step {
        Some(RoundStep::Contacting) => tr("Contacting the server…"),
        Some(RoundStep::Policy) => tr("Reading your organization's settings and apps…"),
        _ => tr("Checking for changes…"),
    };
    Look::new(State::Busy, line)
}

fn failed(e: RoundError) -> Look {
    Look::new(
        State::Failed,
        match e {
            RoundError::Unreachable => tr("Can't reach the server right now. Your settings stay enforced and the agent keeps trying."),
            RoundError::Busy => tr("The server is busy. MyDM tries again shortly."),
            RoundError::Certificate => tr("The server's certificate isn't accepted. Check this device's date and time, or contact your IT support."),
            RoundError::Reenroll => text::reenroll_body(),
            RoundError::Refused => tr("The server no longer accepts this device. Contact your IT support."),
            RoundError::Other => tr("Something went wrong. The agent tries again by itself."),
        },
    )
}

fn of(r: &RoundStatus, now: DateTime<Utc>) -> Look {
    let Some(at) = r.checked_at else {
        return match r.error {
            Some(e) => failed(e),
            None => busy(Some(r.step)),
        };
    };
    let ago = text::ago(at, now);
    let (line, text) = match r.changes {
        Some(0) => (
            tr("Nothing new."),
            trf("Checked {ago}. Nothing new.", &[("ago", &ago)]),
        ),
        Some(n) => (
            trn(n.into(), "{n} change.", "{n} changes.", &[]),
            trn(
                n.into(),
                "Checked {ago}. {n} change.",
                "Checked {ago}. {n} changes.",
                &[("ago", &ago)],
            ),
        ),
        None => {
            let t = trf("Checked {ago}.", &[("ago", &ago)]);
            (t.clone(), t)
        }
    };
    let mut l = Look::new(State::Done, line);
    l.text = text;
    // Asked for while an earlier round still installs (it doesn't start a second one).
    if r.finished_at.is_none() && (now - at).num_seconds() > 60 {
        let more = tr("MyDM looks again as soon as it has finished installing.");
        l.line = format!("{} {more}", l.text);
        l.text = l.line.clone();
    }
    l
}

/// Ask for a check and follow it. `show` gets every change, the result last, and stops it by
/// answering `false` (its window closed). Blocks: not for a window's own thread.
pub fn run(mut show: impl FnMut(&Look) -> bool) -> Look {
    let mut last = busy(None);
    if !show(&last) {
        return last;
    }
    let asked = crate::Client::connect().and_then(|mut c| {
        let before = c.status().ok();
        let a = c.sync_now()?;
        Ok((Check::new(&a, before.as_ref(), Utc::now()), c))
    });
    let (check, mut client) = match asked {
        Ok((Ok(check), c)) => (check, Some(c)),
        Ok((Err(l), _)) => {
            show(&l);
            return l;
        }
        Err(_) => {
            let l = Look::gone();
            show(&l);
            return l;
        }
    };
    loop {
        std::thread::sleep(EVERY);
        if client.is_none() {
            client = crate::Client::connect().ok();
        }
        let status = client.as_mut().and_then(|c| c.status().ok());
        if status.is_none() {
            client = None;
        }
        let l = check.look(status.as_ref(), Utc::now());
        if l != last {
            last = l;
            if !show(&last) {
                return last;
            }
        }
        if !last.busy() {
            return last;
        }
    }
}

/// The check of this program's windows: how it stands, since when.
type Book = Option<(Look, Instant)>;
static CHECK: std::sync::Mutex<Book> = std::sync::Mutex::new(None);

fn check() -> std::sync::MutexGuard<'static, Book> {
    CHECK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Start a check in the background, for a window that looks at [`current`] on a timer. While one
/// runs, another press starts nothing new. Returns how it stands.
pub fn start() -> Look {
    let mut c = check();
    if let Some((l, _)) = c.as_ref().filter(|c| c.0.busy()) {
        return l.clone();
    }
    let first = busy(None);
    *c = Some((first.clone(), Instant::now()));
    drop(c);
    std::thread::spawn(|| {
        run(|l| {
            *check() = Some((l.clone(), Instant::now()));
            true
        })
    });
    first
}

/// The check [`start`] began, also after its end; `None` before the first.
pub fn current() -> Option<Look> {
    check().as_ref().map(|c| c.0.clone())
}

/// What a window should say about it now: nothing once a good result was there for [`SHOWN`].
pub fn shown() -> Option<Look> {
    let c = check();
    let (l, at) = c.as_ref()?;
    (l.state != State::Done || at.elapsed() < SHOWN).then(|| l.clone())
}

/// `mydm-tray --check`: every change as a line of JSON, until the check is over or nobody reads.
pub fn print() -> bool {
    use std::io::Write;
    let l = run(|l| {
        let mut out = std::io::stdout().lock();
        serde_json::to_string(l)
            .ok()
            .is_some_and(|s| writeln!(out, "{s}").and_then(|()| out.flush()).is_ok())
    });
    l.state == State::Done
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    fn started(round: Option<u64>) -> SyncAccepted {
        SyncAccepted {
            started: true,
            round,
            ..Default::default()
        }
    }

    fn with(round: RoundStatus) -> Status {
        Status {
            enrolled: true,
            syncing: round.finished_at.is_none(),
            round: Some(round),
            ..Default::default()
        }
    }

    #[test]
    fn follows_the_round() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        let c = Check::new(&started(Some(8)), None, t(0)).unwrap();
        // The round before it doesn't count, whatever it says.
        let mut r = RoundStatus {
            number: 7,
            checked_at: Some(t(-60)),
            finished_at: Some(t(-50)),
            ..Default::default()
        };
        assert!(c.look(Some(&with(r.clone())), t(1)).busy());
        r = RoundStatus {
            number: 8,
            ..Default::default()
        };
        let l = c.look(Some(&with(r.clone())), t(1));
        assert_eq!(
            (l.state, l.line.as_str()),
            (State::Busy, "Contacting the server…")
        );
        assert_eq!(l.title, "Checking for changes…");
        r.step = RoundStep::Policy;
        let l = c.look(Some(&with(r.clone())), t(2));
        assert_eq!(l.text, "Reading your organization's settings and apps…");
        // Read: done, while the round goes on with the apps.
        (r.step, r.checked_at, r.changes) = (RoundStep::Apps, Some(t(3)), Some(0));
        let l = c.look(Some(&with(r.clone())), t(4));
        assert_eq!((l.state, l.line.as_str()), (State::Done, "Nothing new."));
        assert_eq!(l.text, "Checked just now. Nothing new.");
        r.changes = Some(1);
        assert_eq!(c.look(Some(&with(r.clone())), t(4)).line, "1 change.");
        r.changes = Some(3);
        let l = c.look(Some(&with(r.clone())), t(4));
        assert_eq!(l.text, "Checked just now. 3 changes.");
        // A failure after that (the report didn't arrive) doesn't take the result back.
        r.error = Some(RoundError::Unreachable);
        assert_eq!(c.look(Some(&with(r)), t(5)).state, State::Done);
    }

    #[test]
    fn a_failure_says_why() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        let c = Check::new(&started(Some(8)), None, t(0)).unwrap();
        for (e, words) in [
            (RoundError::Unreachable, "Can't reach the server"),
            (RoundError::Certificate, "certificate isn't accepted"),
            (RoundError::Refused, "no longer accepts"),
            (RoundError::Busy, "busy"),
        ] {
            let l = c.look(
                Some(&with(RoundStatus {
                    number: 8,
                    error: Some(e),
                    finished_at: Some(t(2)),
                    ..Default::default()
                })),
                t(2),
            );
            assert!(l.bad() && l.line.contains(words), "{l:?}");
            assert_eq!(l.title, "The check for changes failed");
        }
        // The agent went away: a moment is no failure.
        assert!(c.look(None, t(5)).busy());
        assert_eq!(c.look(None, t(60)).line, "The MyDM agent isn't running");
        // The round never starts.
        let old = with(RoundStatus {
            number: 7,
            ..Default::default()
        });
        assert_eq!(c.look(Some(&old), t(60)).state, State::Failed);
    }

    #[test]
    fn one_that_runs_already_is_followed() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        let a = SyncAccepted {
            round: Some(8),
            refused: Some(SyncRefused::Running),
            ..Default::default()
        };
        let c = Check::new(&a, None, t(0)).unwrap();
        // It read the policy minutes ago and installs since.
        let r = RoundStatus {
            number: 8,
            step: RoundStep::Apps,
            checked_at: Some(t(-300)),
            changes: Some(0),
            ..Default::default()
        };
        assert_eq!(
            c.look(Some(&with(r)), t(1)).text,
            "Checked 5 minutes ago. Nothing new. MyDM looks again as soon as it has finished installing."
        );
        // Pressed twice: the result of the first again.
        let a = SyncAccepted {
            round: Some(8),
            refused: Some(SyncRefused::TooSoon),
            ..Default::default()
        };
        assert!(Check::new(&a, None, t(0)).is_ok());
    }

    #[test]
    fn refused_with_the_reason() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        let no = |refused, detail: Option<&str>| {
            let a = SyncAccepted {
                refused,
                detail: detail.map(String::from),
                ..Default::default()
            };
            Check::new(&a, None, t(0)).unwrap_err()
        };
        let l = no(Some(SyncRefused::Off), None);
        assert!(l.bad() && l.line.starts_with("Your organization has turned this off"));
        assert_eq!(l.title, "Not checked for changes");
        // An older agent's sentences.
        assert!(no(None, Some("a sync was asked for moments ago"))
            .line
            .starts_with("MyDM checked moments ago"));
        assert_eq!(
            no(None, Some("this device is not enrolled")).line,
            "This device isn't enrolled"
        );
        assert_eq!(no(None, None).line, "Try again later.");
    }

    #[test]
    fn an_older_agent_gets_a_neutral_sign() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        let mut s = Status {
            enrolled: true,
            last_sync: Some(t(-600)),
            // Of the round before: not this one's.
            last_error: Some("cannot reach https://mdm.example.org".into()),
            compliance: mdm_core::local::Compliance::Compliant,
            ..Default::default()
        };
        let c = Check::new(&started(None), Some(&s), t(0)).unwrap();
        assert!(c.look(Some(&s), t(1)).busy());
        s.syncing = true;
        let l = c.look(Some(&s), t(20));
        assert_eq!(
            (l.state, l.line.as_str()),
            (State::Busy, "Checking for changes…")
        );
        s.syncing = false;
        assert!(c
            .look(Some(&s), t(21))
            .line
            .starts_with("Can't reach the server"));
        (s.last_sync, s.last_error) = (Some(t(20)), None);
        let l = c.look(Some(&s), t(21));
        assert_eq!(l.state, State::Done);
        assert_eq!(l.line, "This device meets your organization's policy");
    }
}
