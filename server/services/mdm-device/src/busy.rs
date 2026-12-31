// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Back-pressure for the device API (docs/design/scalability-device-side-decisions-queues-and-server-pools.md,
//! "Everything is queued"; docs/contracts/v1.md §37).
//!
//! The routes every device calls on its schedule (check-in, sync, inventory, reports,
//! acknowledgements, compliance results) take a slot while they run. Once
//! `devices.max_concurrent` slots are taken, the next device gets `503` with
//! `{"error":{"code":"busy"}}` and `Retry-After: devices.busy_retry_secs` (plus up to 20 % at
//! random, so a fleet told the same number doesn't return at once). Agents keep enforcing their
//! held policy and come back then; older agents treat it as any failed round and back off. While
//! more than three quarters of the slots are taken, answers on those routes carry
//! `Mdm-Next-Check-In: devices.busy_retry_secs` ([`NEXT_CHECK_IN`]), the suggested next round.
//!
//! A request is turned away before the database is asked whose it is ([`enter`]): finding the
//! device needs a connection, and in a rush thousands of requests would wait for one only to hear
//! "come back later". Callers whose credential hasn't been checked yet count towards the limit
//! while they are looked up, but never hold a slot.
//!
//! Inventory, reports and compliance results that arrive above three quarters are written to the
//! ingest queue instead of being applied in the request ([`crate::ingest`]).
//!
//! The count is per process (each `mdm` node limits itself). Enrollment, recovery, signed time,
//! content downloads and everything a person waits on are never turned away here; content
//! has its own limits.

use axum::response::{IntoResponse, Response};
use std::sync::atomic::{AtomicU64, Ordering};

static IN_FLIGHT: AtomicU64 = AtomicU64::new(0);
/// Requests whose device is being looked up ([`enter`]).
static LOOKING_UP: AtomicU64 = AtomicU64::new(0);

/// Paths under `/device/v1` that wait their turn.
pub fn deferrable(path: &str) -> bool {
    matches!(
        path,
        "/checkin"
            | "/sync"
            | "/inventory"
            | "/reports"
            | "/acks"
            | "/compliance/results"
            | "/network-certificate"
            | "/app-icons"
            | "/network-reports"
    ) || path.starts_with("/app-icons/")
}

/// A taken slot, given back when dropped (also when the request is cancelled).
pub struct Slot(());

impl Drop for Slot {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A request whose device is being looked up; drop it once the slot is taken or refused.
pub struct LookingUp(());

impl Drop for LookingUp {
    fn drop(&mut self) {
        LOOKING_UP.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Let a request on to the lookup of its device, or `None` when the slots taken and the lookups
/// already running reach `max` (0: no limit). It takes no slot: the caller isn't known yet.
pub fn enter(max: u64) -> Option<LookingUp> {
    let now = LOOKING_UP.fetch_add(1, Ordering::Relaxed) + 1;
    let looking = LookingUp(());
    (max == 0 || in_flight() + now <= max).then_some(looking)
}

/// Take a slot, or `None` when `max` are taken (`max` 0: no limit).
pub fn take(max: u64) -> Option<Slot> {
    let now = IN_FLIGHT.fetch_add(1, Ordering::Relaxed) + 1;
    if max > 0 && now > max {
        IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
        return None;
    }
    Some(Slot(()))
}

/// Requests running now.
pub fn in_flight() -> u64 {
    IN_FLIGHT.load(Ordering::Relaxed)
}

/// Whether the process is more than three quarters busy.
pub fn crowded(max: u64) -> bool {
    max > 0 && in_flight() * 4 > max * 3
}

/// Response header suggesting the earliest next round, in seconds (contract §37). Sent on the
/// deferrable routes while the process is crowded; agents wait at least that long once.
pub const NEXT_CHECK_IN: &str = "mdm-next-check-in";

/// The suggested next check-in while crowded (`None` otherwise).
pub fn next_check_in(busy_secs: u64, max: u64) -> Option<u64> {
    crowded(max).then_some(busy_secs)
}

/// `secs` plus up to 20 % from `unit` (uniform in `[0, 1)`), so a fleet told the same number
/// doesn't return at once.
pub fn spread(secs: u64, unit: f64) -> u64 {
    secs + (secs as f64 * 0.2 * unit.clamp(0.0, 1.0)).round() as u64
}

/// `503 busy` with `Retry-After`: [`spread`] over `retry_secs`.
pub fn busy_response(retry_secs: u64, unit: f64) -> Response {
    mdm_http::ApiError::Busy(spread(retry_secs, unit)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;

    #[test]
    fn slots_are_counted_and_given_back() {
        // One test owns the global counter (no other test in this crate takes slots).
        let base = in_flight();
        let a = take(base + 2).unwrap();
        let b = take(base + 2).unwrap();
        assert!(take(base + 2).is_none());
        assert_eq!(in_flight(), base + 2);
        drop(a);
        assert!(take(base + 2).is_some());
        drop(b);
        assert_eq!(in_flight(), base);
        assert!(take(0).is_some());
        assert_eq!(in_flight(), base);

        // Lookups count beside the slots, take none, and are given back when refused too.
        let slot = take(0).unwrap();
        let first = enter(base + 2).unwrap();
        assert!(enter(base + 2).is_none());
        assert!(enter(base + 2).is_none());
        assert!(enter(0).is_some());
        assert_eq!(in_flight(), base + 1);
        drop(first);
        assert!(enter(base + 2).is_some());
        assert!(enter(base + 1).is_none());
        drop(slot);
        assert!(enter(base + 1).is_some());
    }

    #[test]
    fn busy_answer_and_stretching() {
        let r = busy_response(100, 0.5);
        assert_eq!(r.status(), 503);
        assert_eq!(r.headers()[header::RETRY_AFTER], "110");
        assert_eq!(next_check_in(120, 0), None);
        assert!(deferrable("/app-icons/00"));
        assert!(deferrable("/sync") && !deferrable("/enroll") && !deferrable("/time"));
    }
}
