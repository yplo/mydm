// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Download pacing (docs/design/scalability-device-side-decisions-queues-and-server-pools.md,
//! "Build spec: download pacing per group"; docs/contracts/v1.md §37.1): how many package
//! downloads this process serves at once, in all and per device group.
//!
//! Every device download takes a slot, held by the answer's body and given back when the transfer
//! ends or breaks off. Only a request that says it may wait (`Mdm-Download: scheduled`) is told
//! `503 busy` when no slot is free; any other, which is every request of an older agent, is served
//! and counted, so newer devices make room for it. A slot stops counting after [`HOLD`], so a
//! stalled device can't block its group; its transfer goes on.

use axum::http::HeaderMap;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Request header of a download that may be told to wait.
pub const HEADER: &str = "mdm-download";
/// How long a running transfer counts.
pub const HOLD: Duration = Duration::from_secs(30 * 60);

/// A device's group (`None`: devices without one share a limit), within its tenant.
pub type Key = (Uuid, Option<Uuid>);

/// The downloads running now.
#[derive(Clone, Default)]
pub struct Pacer(Arc<Mutex<Running>>);

#[derive(Default)]
struct Running {
    next: u64,
    slots: HashMap<u64, (Key, Instant)>,
}

/// A running download, counted until dropped.
pub struct Slot {
    pacer: Pacer,
    id: u64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.pacer.lock().slots.remove(&self.id);
    }
}

impl Pacer {
    fn lock(&self) -> std::sync::MutexGuard<'_, Running> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Count a download of `key`. `None`: it may wait, and `max` downloads in all or `max_group`
    /// of its group are running (0: no limit).
    pub fn take(
        &self,
        key: Key,
        max: u64,
        max_group: u64,
        may_wait: bool,
        now: Instant,
    ) -> Option<Slot> {
        let mut r = self.lock();
        r.slots
            .retain(|_, (_, since)| now.saturating_duration_since(*since) < HOLD);
        if may_wait {
            let group = r.slots.values().filter(|(k, _)| *k == key).count() as u64;
            if (max > 0 && r.slots.len() as u64 >= max) || (max_group > 0 && group >= max_group) {
                return None;
            }
        }
        r.next += 1;
        let id = r.next;
        r.slots.insert(id, (key, now));
        drop(r);
        Some(Slot {
            pacer: self.clone(),
            id,
        })
    }

    /// Downloads counted now.
    pub fn running(&self) -> usize {
        self.lock().slots.len()
    }
}

/// Whether the request says it may be told to wait. Unknown values don't.
pub fn may_wait(headers: &HeaderMap) -> bool {
    headers
        .get(HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("scheduled"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u128) -> Key {
        (Uuid::from_u128(1), Some(Uuid::from_u128(n)))
    }

    #[test]
    fn a_full_group_waits_while_another_is_served() {
        let p = Pacer::default();
        let now = Instant::now();
        let a = p.take(key(1), 0, 2, true, now).unwrap();
        let _b = p.take(key(1), 0, 2, true, now).unwrap();
        assert!(p.take(key(1), 0, 2, true, now).is_none());
        // Another group, and the same group ID in another tenant, have their own count.
        assert!(p.take(key(2), 0, 2, true, now).is_some());
        assert!(p
            .take((Uuid::from_u128(9), key(1).1), 0, 2, true, now)
            .is_some());
        // Given back at the end of the transfer.
        drop(a);
        assert_eq!(p.running(), 1);
        assert!(p.take(key(1), 0, 2, true, now).is_some());
    }

    #[test]
    fn requests_that_cannot_wait_are_served_and_counted() {
        let p = Pacer::default();
        let now = Instant::now();
        let held: Vec<_> = (0..5)
            .map(|_| p.take(key(1), 1, 1, false, now).unwrap())
            .collect();
        assert_eq!(p.running(), 5);
        assert!(p.take(key(1), 0, 5, true, now).is_none());
        assert!(p.take(key(2), 5, 0, true, now).is_none());
        assert!(p.take(key(2), 6, 0, true, now).is_some());
        drop(held);
        assert_eq!(p.running(), 0);
    }

    #[test]
    fn a_stalled_transfer_stops_counting() {
        let p = Pacer::default();
        let start = Instant::now();
        let stalled = p.take(key(1), 1, 1, true, start).unwrap();
        let before = start + HOLD - Duration::from_secs(1);
        assert!(p.take(key(1), 1, 1, true, before).is_none());
        let next = p.take(key(1), 1, 1, true, start + HOLD).unwrap();
        // Its end gives back nothing that is another's.
        drop(stalled);
        assert_eq!(p.running(), 1);
        drop(next);
        assert_eq!(p.running(), 0);
    }

    #[test]
    fn only_the_header_lets_a_request_wait() {
        let h =
            |v: &'static str| HeaderMap::from_iter([(HEADER.parse().unwrap(), v.parse().unwrap())]);
        assert!(may_wait(&h("scheduled")));
        assert!(!may_wait(&h("now")));
        assert!(!may_wait(&HeaderMap::new()));
    }
}
