// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! How far the agent got with each package it is fetching or installing, by SHA-256 (PLAN.md,
//! "Progress and notifications on devices"). The sync round writes it, the local socket reads it
//! for the app store's `progress` (`agent_local@1`), so the tray and other user apps can show a
//! progress bar. Kept in memory only: after a restart an install simply starts again as queued.

use mdm_core::local::{InstallPhase, InstallProgress};
use std::collections::BTreeMap;
use std::sync::Mutex;

static NOW: Mutex<BTreeMap<String, InstallProgress>> = Mutex::new(BTreeMap::new());

fn map() -> std::sync::MutexGuard<'static, BTreeMap<String, InstallProgress>> {
    NOW.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn set(sha: &str, phase: InstallPhase, done_bytes: u64, total_bytes: Option<u64>) {
    map().insert(
        sha.to_ascii_lowercase(),
        InstallProgress {
            phase,
            done_bytes,
            total_bytes,
        },
    );
}

/// The installer for this package started (its download is complete).
pub fn installing(sha: &str) {
    let mut m = map();
    let e = m.entry(sha.to_ascii_lowercase()).or_default();
    e.phase = InstallPhase::Installing;
    if let Some(t) = e.total_bytes {
        e.done_bytes = t;
    }
}

pub fn get(sha: &str) -> Option<InstallProgress> {
    map().get(&sha.to_ascii_lowercase()).cloned()
}

pub fn clear(sha: &str) {
    map().remove(&sha.to_ascii_lowercase());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phases() {
        let sha = "AB".repeat(32);
        set(&sha, InstallPhase::Downloading, 10, Some(40));
        assert_eq!(get(&sha).unwrap().percent(), Some(25));
        installing(&sha);
        let p = get(&sha).unwrap();
        assert_eq!((p.phase, p.done_bytes), (InstallPhase::Installing, 40));
        clear(&sha);
        assert!(get(&sha).is_none());
    }
}
