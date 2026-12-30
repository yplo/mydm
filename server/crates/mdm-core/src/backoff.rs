// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Shared backoff for every agent (docs/design/scalability-device-side-decisions-queues-and-server-pools.md,
//! "Everything is queued"; docs/contracts/v1.md §37). The Java agent's `core/Backoff` computes the
//! same numbers, checked against `schema/test-vectors/backoff.json`.
//!
//! - After the `n`-th failure in a row the agent waits between 0.8 and 1.2 times `start · 2^(n-1)`
//!   (capped at `cap`), evenly spread (the caller passes a uniform number in `[0, 1)`), never more
//!   than `cap` and never less than one second. The part above `cap` is cut off the range, not off
//!   the result: otherwise half of a fleet at its cap would come back in the same second. One
//!   success resets the count.
//! - A server that is busy answers `503` (or `429`) with `Retry-After`: the agent then waits at least
//!   that long, plus up to 20 % jitter so a whole fleet told the same number doesn't come back at
//!   once, but never longer than [`MAX_RETRY_AFTER_SECS`] (a wrong header must not silence a device
//!   for days).
//! - Only busy answers in a row lengthen that wait: the first one after other failures starts the
//!   count again ([`count`]). The server is there and says when to come, so the time it was away
//!   must not keep the device away for as long as its longest backoff.

/// The longest `Retry-After` an agent honours, in seconds (6 hours).
pub const MAX_RETRY_AFTER_SECS: u64 = 6 * 3600;

/// Delay before the next try after `failures` failures in a row (`failures` ≥ 1; 0 is treated as
/// 1). `unit` is a uniform random number in `[0, 1)` (clamped), which spreads devices out.
pub fn delay(start: u64, cap: u64, failures: u32, unit: f64) -> u64 {
    let start = start.max(1);
    let cap = cap.max(start);
    let shift = failures.max(1).saturating_sub(1).min(40);
    let base = (start as f64 * 2f64.powi(shift as i32)).min(cap as f64);
    let low = base * 0.8;
    let high = (base * 1.2).min(cap as f64);
    ((low + (high - low) * unit.clamp(0.0, 1.0)).round() as u64).clamp(1, cap)
}

/// Failures in a row after one more, for [`delay`]. `busy`: this one was a busy answer, `was_busy`:
/// the one before was too.
pub fn count(failures: u32, was_busy: bool, busy: bool) -> u32 {
    if busy && !was_busy {
        1
    } else {
        failures.saturating_add(1)
    }
}

/// The wait after a busy answer with `Retry-After: retry_after` seconds: at least the server's
/// number, plus up to 20 % jitter, no less than `backoff` (the normal delay) and capped at
/// [`MAX_RETRY_AFTER_SECS`].
pub fn after_busy(retry_after: u64, backoff: u64, unit: f64) -> u64 {
    let ra = retry_after.min(MAX_RETRY_AFTER_SECS) as f64;
    let spread = (ra * (1.0 + 0.2 * unit.clamp(0.0, 1.0))).round() as u64;
    spread.max(backoff).clamp(1, MAX_RETRY_AFTER_SECS)
}

/// Parse a `Retry-After` header: delay seconds only (the HTTP date form is not used by MyDM's
/// servers, and a device with a wrong clock couldn't use it anyway). `None` when unreadable.
pub fn parse_retry_after(v: &str) -> Option<u64> {
    v.trim().parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles_and_caps() {
        assert_eq!(delay(60, 3600, 1, 0.5), 60);
        assert_eq!(delay(60, 3600, 2, 0.5), 120);
        assert_eq!(delay(60, 3600, 3, 0.5), 240);
        assert_eq!(delay(60, 3600, 10, 0.5), 3240);
        assert_eq!(delay(60, 3600, 0, 0.5), 60);
        assert_eq!(delay(60, 3600, u32::MAX, 0.999_999), 3600);
        // Jitter stays within ±20 % and under the cap.
        assert_eq!(delay(100, 10_000, 1, 0.0), 80);
        assert_eq!(delay(100, 10_000, 1, 0.999_999), 120);
        assert_eq!(delay(100, 100, 1, 0.999_999), 100);
        assert_eq!(delay(0, 0, 1, 0.0), 1);
    }

    #[test]
    fn a_fleet_at_its_cap_stays_spread() {
        // 1,000 devices at the 15-minute cap: evenly over 3 minutes, no second with a crowd.
        let mut at = std::collections::BTreeMap::new();
        for i in 0..1000 {
            *at.entry(delay(60, 900, 5, i as f64 / 1000.0)).or_insert(0) += 1;
        }
        assert_eq!(
            (*at.keys().next().unwrap(), *at.keys().last().unwrap()),
            (720, 900)
        );
        assert!(at.values().all(|n| *n <= 6), "{at:?}");
    }

    #[test]
    fn a_busy_answer_after_an_outage_starts_the_count_again() {
        let n = count(count(0, false, false), false, false);
        assert_eq!(n, 2);
        let first = count(n, false, true);
        assert_eq!(first, 1);
        // Busy again and again waits longer each time, and so does a failure after it.
        assert_eq!(count(first, true, true), 2);
        assert_eq!(count(first, true, false), 2);
        assert_eq!(count(u32::MAX, true, true), u32::MAX);
        // Four rounds without a server, then a busy one: the server's two minutes, not a quarter hour.
        assert_eq!(after_busy(120, delay(60, 900, first, 0.5), 0.0), 120);
    }

    #[test]
    fn busy_answers_win_over_short_backoff() {
        assert_eq!(after_busy(300, 60, 0.0), 300);
        assert_eq!(after_busy(300, 60, 0.5), 330);
        assert_eq!(after_busy(30, 600, 0.5), 600);
        assert_eq!(after_busy(u64::MAX, 0, 0.0), MAX_RETRY_AFTER_SECS);
        assert_eq!(after_busy(0, 0, 0.0), 1);
        assert_eq!(parse_retry_after(" 120 "), Some(120));
        assert_eq!(parse_retry_after("Wed, 21 Oct 2026 07:28:00 GMT"), None);
    }
}
