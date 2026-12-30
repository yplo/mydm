// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! How far the agent got with what it downloads and installs (docs/design/
//! progress-and-notifications-on-devices.md, "The step of an install"). The sync round writes it,
//! the local socket reads it for the app store's `progress` (`agent_local@1`), so the tray and the
//! stores say what happens now.
//!
//! A round first downloads every package, then installs one app after another. Between the two an
//! app is downloaded and waits for others, so its step is kept from the download to the end of the
//! round, not only while a file moves. In memory only; [`Round`] forgets everything when the round
//! ends, however it ends, so no step gets stuck.

use mdm_core::local::{InstallPhase, InstallProgress, InstallWait};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};

/// One app, driver, firmware or set of updates of a round.
#[derive(Debug, Clone, Default)]
pub struct Item {
    /// `<setting type>#<id>`, or the store's id of a driver or firmware.
    pub key: String,
    pub name: String,
    /// Its package and what the package needs: SHA-256 and size, where the policy says it.
    pub files: Vec<(String, Option<u64>)>,
}

#[derive(Default)]
struct Book {
    /// A round runs.
    active: bool,
    /// By SHA-256.
    files: BTreeMap<String, InstallProgress>,
    items: Vec<Item>,
    /// The files this round has to download.
    missing: BTreeSet<String>,
    /// The item whose setting is being applied, and whether its installer has started.
    turn: Option<String>,
    started: bool,
    /// Items whose turn is over: with an installer that ran, and without.
    finished: BTreeSet<String>,
    skipped: BTreeSet<String>,
}

impl Book {
    fn item(&self, key: &str) -> Option<&Item> {
        self.items.iter().find(|i| i.key == key)
    }

    /// The item being installed or downloaded now.
    fn current(&self) -> Option<&Item> {
        if let Some(i) = self.turn.as_deref().filter(|_| self.started) {
            return self.item(i);
        }
        let (sha, _) = self.files.iter().find(|(_, p)| moving(p))?;
        self.items
            .iter()
            .find(|i| i.files.iter().any(|(s, _)| s == sha))
    }

    fn others(&self, key: &str) -> Option<String> {
        self.current()
            .filter(|i| i.key != key)
            .map(|i| i.name.clone())
    }

    fn of(&self, key: &str) -> Option<InstallProgress> {
        let item = self.item(key)?;
        let is = |phase| InstallProgress {
            phase,
            ..Default::default()
        };
        if self.finished.contains(key) {
            return Some(is(InstallPhase::Finishing));
        }
        if self.started && self.turn.as_deref() == Some(key) {
            return Some(is(InstallPhase::Installing));
        }
        // One bar for the package and what it needs.
        let need: Vec<_> = item
            .files
            .iter()
            .filter(|(s, _)| self.missing.contains(s))
            .map(|(s, size)| (self.files.get(s), *size))
            .collect();
        let seen: Vec<&InstallProgress> = need.iter().filter_map(|(p, _)| *p).collect();
        let phase = if seen.iter().any(|p| p.phase == InstallPhase::Downloading) {
            InstallPhase::Downloading
        } else if seen.iter().any(|p| p.phase == InstallPhase::Verifying) {
            // Only the last file's check is a step of its own.
            if seen.len() == need.len() {
                InstallPhase::Verifying
            } else {
                InstallPhase::Downloading
            }
        } else if !need.is_empty() && seen.len() == need.len() {
            InstallPhase::Ready
        } else {
            return None;
        };
        Some(InstallProgress {
            phase,
            done_bytes: seen.iter().map(|p| p.done_bytes).sum(),
            total_bytes: need
                .iter()
                .map(|(p, size)| p.and_then(|p| p.total_bytes).or(*size))
                .sum(),
            waiting_for: (phase == InstallPhase::Ready)
                .then(|| self.others(key))
                .flatten(),
            waits: None,
        })
    }

    /// What an item somebody asked for does while [`Book::of`] knows nothing.
    fn asked(&self, key: &str) -> InstallProgress {
        let waits = if self.item(key).is_none() {
            Some(InstallWait::Round)
        } else {
            self.skipped.contains(key).then_some(InstallWait::Retry)
        };
        let waiting_for = self.others(key).filter(|_| waits.is_none());
        InstallProgress {
            phase: if waiting_for.is_some() || waits.is_some() {
                InstallPhase::Queued
            } else {
                InstallPhase::Starting
            },
            waits,
            waiting_for,
            ..Default::default()
        }
    }

    fn turn_ends(&mut self, key: &str) {
        let Some(item) = self.item(key).cloned() else {
            return;
        };
        for (sha, _) in &item.files {
            self.forget(sha);
        }
        if self.started {
            self.finished.insert(key.to_string());
        } else {
            self.skipped.insert(key.to_string());
        }
    }

    fn forget(&mut self, sha: &str) {
        self.files.remove(sha);
        self.missing.remove(sha);
    }
}

fn moving(p: &InstallProgress) -> bool {
    matches!(p.phase, InstallPhase::Downloading | InstallPhase::Verifying)
}

static NOW: Mutex<Option<Book>> = Mutex::new(None);

struct Held(MutexGuard<'static, Option<Book>>);

impl std::ops::Deref for Held {
    type Target = Book;
    fn deref(&self) -> &Book {
        self.0.as_ref().expect("filled by book()")
    }
}

impl std::ops::DerefMut for Held {
    fn deref_mut(&mut self) -> &mut Book {
        self.0.as_mut().expect("filled by book()")
    }
}

fn book() -> Held {
    let mut g = NOW.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(Book::default);
    Held(g)
}

/// The steps of one round, until it is dropped.
pub struct Round;

/// Begins the steps of a round with what it may download and install.
pub fn begin(items: Vec<Item>) -> Round {
    let mut b = book();
    *b = Book {
        active: true,
        files: std::mem::take(&mut b.files),
        items,
        ..Default::default()
    };
    Round
}

impl Drop for Round {
    fn drop(&mut self) {
        let mut b = book();
        for i in std::mem::take(&mut b.items) {
            for (sha, _) in &i.files {
                b.files.remove(sha);
            }
        }
        *b = Book {
            files: std::mem::take(&mut b.files),
            ..Default::default()
        };
    }
}

/// The turn of one item: its setting is being applied, until this is dropped.
pub struct Turn {
    key: String,
    before: (Option<String>, bool),
}

/// Nothing happens for a key that isn't an item of the round.
pub fn turn(key: &str) -> Turn {
    let mut b = book();
    let before = (b.turn.clone(), b.started);
    if b.item(key).is_some() {
        b.turn = Some(key.to_string());
        b.started = false;
    }
    Turn {
        key: key.to_string(),
        before,
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut b = book();
        b.turn_ends(&self.key);
        (b.turn, b.started) = std::mem::take(&mut self.before);
    }
}

/// The files this round has to download.
pub fn missing(shas: impl Iterator<Item = String>) {
    book().missing = shas.collect();
}

pub fn set(sha: &str, phase: InstallPhase, done_bytes: u64, total_bytes: Option<u64>) {
    book().files.insert(
        sha.to_ascii_lowercase(),
        InstallProgress {
            phase,
            done_bytes,
            total_bytes,
            ..Default::default()
        },
    );
}

/// The installer for this package started (its download is complete): of the item whose turn it
/// is, or of something that item needs.
pub fn installing(sha: &str) {
    let mut b = book();
    b.started = b.turn.is_some();
    let e = b.files.entry(sha.to_ascii_lowercase()).or_default();
    e.phase = InstallPhase::Installing;
    if let Some(t) = e.total_bytes {
        e.done_bytes = t;
    }
}

/// The same without naming a file.
pub fn started() {
    let mut b = book();
    b.started = b.turn.is_some();
}

/// How far one file is.
pub fn get(sha: &str) -> Option<InstallProgress> {
    let b = book();
    let mut p = b.files.get(&sha.to_ascii_lowercase()).cloned()?;
    if p.phase == InstallPhase::Ready {
        p.waiting_for = b.current().map(|i| i.name.clone());
    }
    Some(p)
}

/// How far an item of the round is; `None` when nothing happens for it now.
pub fn of(key: &str) -> Option<InstallProgress> {
    book().of(key)
}

/// The same for one somebody asked for: starting, or what it waits for. `None` between rounds.
pub fn asked(key: &str) -> Option<InstallProgress> {
    let b = book();
    b.active.then(|| b.asked(key))
}

/// The download came to nothing; the file is still missing.
pub fn failed(sha: &str) {
    book().files.remove(&sha.to_ascii_lowercase());
}

/// The file is installed, or nothing of this round needs it.
pub fn clear(sha: &str) {
    book().forget(&sha.to_ascii_lowercase());
}

#[cfg(test)]
mod tests {
    use super::*;
    use InstallPhase::*;

    #[test]
    fn phases() {
        let sha = "AB".repeat(32);
        set(&sha, Downloading, 10, Some(40));
        assert_eq!(get(&sha).unwrap().percent(), Some(25));
        installing(&sha);
        let p = get(&sha).unwrap();
        assert_eq!((p.phase, p.done_bytes), (Installing, 40));
        clear(&sha);
        assert!(get(&sha).is_none());
    }

    /// Git with a runtime it needs, and Firefox.
    fn two() -> Book {
        let item = |key: &str, name: &str, files: &[(&str, Option<u64>)]| Item {
            key: key.into(),
            name: name.into(),
            files: files.iter().map(|(s, n)| (s.to_string(), *n)).collect(),
        };
        Book {
            items: vec![
                item("a#git", "Git", &[("g", None), ("rt", Some(60))]),
                item("a#firefox", "Firefox", &[("f", None)]),
            ],
            missing: ["g", "rt", "f"].map(String::from).into(),
            ..Default::default()
        }
    }

    fn file(b: &mut Book, sha: &str, phase: InstallPhase, done: u64, total: u64) {
        b.files.insert(
            sha.into(),
            InstallProgress {
                phase,
                done_bytes: done,
                total_bytes: Some(total),
                ..Default::default()
            },
        );
    }

    #[test]
    fn two_apps_one_after_the_other() {
        let mut b = two();
        assert_eq!(b.of("a#git"), None);
        assert_eq!(b.asked("a#git").phase, Starting);

        file(&mut b, "g", Downloading, 10, 40);
        let git = b.of("a#git").unwrap();
        assert_eq!((git.phase, git.percent()), (Downloading, Some(10)));
        let fx = b.asked("a#firefox");
        assert_eq!((fx.phase, fx.waiting_for.as_deref()), (Queued, Some("Git")));

        // The bar never goes back between the files of one app.
        file(&mut b, "g", Verifying, 40, 40);
        assert_eq!(b.of("a#git").unwrap().percent(), Some(40));
        file(&mut b, "g", Ready, 40, 40);
        file(&mut b, "rt", Downloading, 30, 60);
        assert_eq!(b.of("a#git").unwrap().percent(), Some(70));
        file(&mut b, "rt", Ready, 60, 60);

        // Downloaded, and it says what it waits for: never "waiting to start".
        file(&mut b, "f", Downloading, 1, 2);
        let git = b.of("a#git").unwrap();
        assert_eq!(
            (git.phase, git.waiting_for.as_deref()),
            (Ready, Some("Firefox"))
        );
        file(&mut b, "f", Ready, 2, 2);
        assert_eq!(b.of("a#git").unwrap().waiting_for, None);

        // Git installs, with what it needs first.
        (b.turn, b.started) = (Some("a#git".into()), true);
        b.forget("rt");
        assert_eq!(b.of("a#git").unwrap().phase, Installing);
        let fx = b.of("a#firefox").unwrap();
        assert_eq!((fx.phase, fx.waiting_for.as_deref()), (Ready, Some("Git")));
        b.turn_ends("a#git");
        (b.turn, b.started) = (Some("a#firefox".into()), true);
        assert_eq!(b.of("a#git").unwrap().phase, Finishing);
        assert_eq!(b.of("a#firefox").unwrap().phase, Installing);
    }

    #[test]
    fn a_download_that_failed_is_tried_again() {
        let mut b = two();
        file(&mut b, "f", Downloading, 1, 2);
        b.files.remove("f");
        assert_eq!(b.of("a#firefox"), None);
        b.turn = Some("a#firefox".into());
        b.turn_ends("a#firefox");
        b.turn = None;
        assert_eq!(b.of("a#firefox"), None);
        let p = b.asked("a#firefox");
        assert_eq!((p.phase, p.waits), (Queued, Some(InstallWait::Retry)));
        // Asked for in the middle of the round.
        assert_eq!(b.asked("a#late").waits, Some(InstallWait::Round));
    }
}
