// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Brings the tray back when it stops (agent/README.md "Tray icon"): every half minute the service
//! looks which signed-in desktops have one, and starts it again as the person, without
//! administrator rights, through [`crate::tray_start`].
//!
//! - Missing twice in a row before anything happens, so signing out isn't taken for a crash.
//! - A tray that keeps stopping is started after 1, 2, 5, 15 and 30 minutes, then left alone until
//!   it has run for ten minutes (the next sign-in, or opened by hand).
//! - Never where the person chose **Hide until next sign-in** or switched the tray's autostart off,
//!   and not while the agent is being updated or removed: Windows can't replace a running program.

use crate::sys::Sys;
use crate::tray_start::Outcome;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const EVERY: Duration = Duration::from_secs(30);
/// Looks without a tray before the first, second… start in a row.
const WAITS: [u32; 5] = [2, 4, 10, 30, 60];
/// The same for a desktop that never had a tray while this service ran: one try only, long after
/// the desktop's own autostart (a kiosk may refuse the tray).
const WAIT_UNSEEN: u32 = 10;
/// Looks with a tray after which earlier starts no longer count.
const STEADY: u32 = 20;

/// The trays are closed on purpose: an update or the agent's removal is under way.
static HELD: AtomicBool = AtomicBool::new(false);

pub fn hold(on: bool) {
    HELD.store(on, Ordering::SeqCst);
}

#[derive(Default)]
struct Seat {
    seen: bool,
    up: u32,
    missing: u32,
    starts: usize,
}

impl Seat {
    fn due(&self) -> bool {
        let wait = if self.seen {
            WAITS.get(self.starts).copied()
        } else {
            (self.starts == 0).then_some(WAIT_UNSEEN)
        };
        wait.is_some_and(|w| self.missing >= w)
    }
}

/// What the looks so far say about each desktop: the session on Windows, the person's uid on Linux.
#[derive(Default)]
pub struct Watch {
    seats: BTreeMap<u32, Seat>,
}

impl Watch {
    /// One look: where a tray runs, and the desktops it belongs in even if none was seen there.
    /// Returns those to start one in.
    pub fn look(&mut self, trays: &BTreeSet<u32>, desktops: &BTreeSet<u32>) -> Vec<u32> {
        for id in trays.union(desktops) {
            self.seats.entry(*id).or_default();
        }
        let mut due = vec![];
        for (id, s) in &mut self.seats {
            if trays.contains(id) {
                s.seen = true;
                s.missing = 0;
                s.up = s.up.saturating_add(1);
                if s.up >= STEADY {
                    s.starts = 0;
                }
            } else {
                s.up = 0;
                s.missing = s.missing.saturating_add(1);
                if s.due() {
                    due.push(*id);
                }
            }
        }
        due
    }

    /// A start was tried. True when it was the last one in a row.
    pub fn tried(&mut self, id: u32) -> bool {
        let Some(s) = self.seats.get_mut(&id) else {
            return false;
        };
        s.missing = 0;
        s.starts += 1;
        s.seen && s.starts == WAITS.len()
    }

    /// The person doesn't want it: ask again after the same wait.
    pub fn declined(&mut self, id: u32) {
        if let Some(s) = self.seats.get_mut(&id) {
            s.missing = 0;
        }
    }

    /// Nobody is signed in there any more.
    pub fn forget(&mut self, id: u32) {
        self.seats.remove(&id);
    }

    /// Only these sessions still exist.
    pub fn keep(&mut self, alive: &BTreeSet<u32>) {
        self.seats.retain(|id, _| alive.contains(id));
    }
}

/// The tray itself, not one of the program's other windows (`--store`, `--info …`). A command line
/// that can't be read counts as the tray.
pub fn is_tray<S: AsRef<str>>(args: &[S]) -> bool {
    args.iter()
        .skip(1)
        .all(|a| matches!(a.as_ref(), "--show-menu" | "--details"))
}

/// Whether an update to another version is under way, also one started before this service was.
fn updating(dir: &Path) -> bool {
    crate::state::Store::new(dir.to_path_buf())
        .load()
        .ok()
        .flatten()
        .and_then(|s| s.update.pending)
        .is_some_and(|p| p.to != crate::net::AGENT_VERSION)
}

fn round(w: &mut Watch, dir: &Path, sys: &dyn Sys) {
    if HELD.load(Ordering::SeqCst) || !crate::tray_start::installed(sys) {
        return;
    }
    let now = crate::tray_start::desktops();
    if let Some(alive) = &now.alive {
        w.keep(alive);
    }
    let due = w.look(&now.trays, &now.desktops);
    if due.is_empty() || updating(dir) {
        return;
    }
    for id in due {
        match crate::tray_start::start_again(sys, id, &now) {
            Outcome::Started => {
                tracing::info!(id, "the tray had stopped; started again");
                if w.tried(id) {
                    tracing::warn!(id, "the tray keeps stopping; not started again for now");
                }
            }
            Outcome::Failed(e) => {
                tracing::info!(id, "tray not started: {e}");
                w.tried(id);
            }
            Outcome::Declined => w.declined(id),
            Outcome::SignedOut => w.forget(id),
            // Windows without Explorer at the moment: at the next look.
            Outcome::NoShell => {}
        }
    }
}

/// Runs as long as the service.
pub async fn watch(dir: std::path::PathBuf) {
    let mut every = tokio::time::interval(EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut w = Watch::default();
    loop {
        every.tick().await;
        let d = dir.clone();
        let done = tokio::task::spawn_blocking(move || {
            round(&mut w, &d, &crate::sys::OsSys::new());
            w
        })
        .await;
        w = done.unwrap_or_default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(ids: &[u32]) -> BTreeSet<u32> {
        ids.iter().copied().collect()
    }

    /// Looks without a tray until a start is due (at most `max`).
    fn looks_until_due(w: &mut Watch, max: u32) -> Option<u32> {
        (1..=max).find(|_| !w.look(&set(&[]), &set(&[])).is_empty())
    }

    #[test]
    fn a_stopped_tray_comes_back_but_not_for_ever() {
        let mut w = Watch::default();
        assert!(w.look(&set(&[2]), &set(&[])).is_empty());
        for (n, wait) in WAITS.iter().enumerate() {
            assert_eq!(looks_until_due(&mut w, 100), Some(*wait));
            assert_eq!(w.tried(2), n + 1 == WAITS.len());
            // It ran for a moment and stopped again.
            assert!(w.look(&set(&[2]), &set(&[])).is_empty());
        }
        assert_eq!(looks_until_due(&mut w, 500), None);
        // Ten minutes of running: the next stop counts as the first again.
        for _ in 0..STEADY {
            w.look(&set(&[2]), &set(&[]));
        }
        assert_eq!(looks_until_due(&mut w, 100), Some(WAITS[0]));
    }

    #[test]
    fn a_desktop_without_a_tray_gets_one_try() {
        let mut w = Watch::default();
        let n = (1..100).find(|_| !w.look(&set(&[]), &set(&[1])).is_empty());
        assert_eq!(n, Some(WAIT_UNSEEN));
        assert!(!w.tried(1));
        assert!((0..500).all(|_| w.look(&set(&[]), &set(&[1])).is_empty()));
    }

    #[test]
    fn sessions_count_apart_and_end() {
        let mut w = Watch::default();
        w.look(&set(&[1, 2]), &set(&[]));
        w.look(&set(&[1]), &set(&[]));
        assert_eq!(w.look(&set(&[1]), &set(&[])), [2]);
        // Still due while there is no shell to start it in.
        assert_eq!(w.look(&set(&[1]), &set(&[])), [2]);
        // Declined: asked again later, and never counted as a start.
        w.declined(2);
        assert!(w.look(&set(&[1]), &set(&[])).is_empty());
        assert_eq!(w.look(&set(&[1]), &set(&[])), [2]);
        w.keep(&set(&[1]));
        assert!((0..100).all(|_| w.look(&set(&[1]), &set(&[])).is_empty()));
        w.forget(1);
        assert_eq!(looks_until_due(&mut w, 100), None);
    }

    #[test]
    fn other_windows_of_the_program_are_not_the_tray() {
        assert!(is_tray::<&str>(&[]));
        assert!(is_tray(&["mydm-tray"]));
        assert!(is_tray(&["mydm-tray", "--details"]));
        assert!(!is_tray(&["mydm-tray", "--store"]));
        assert!(!is_tray(&["mydm-tray", "--info", "status"]));
    }
}
