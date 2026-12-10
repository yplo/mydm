// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Shared backoff for every agent (docs/design/scalability-device-side-decisions-queues-and-server-pools.md,
//! "Everything is queued"; docs/contracts/v1.md §37). The Java agent's `core/Backoff` computes the
//! same numbers, checked against `schema/test-vectors/backoff.json`.
//!
//! - After the `n`-th failure in a row the agent waits `start · 2^(n-1)`, capped at `cap`, times a
//!   jitter factor between 0.8 and 1.2 (the caller passes a uniform number in `[0, 1)`), never more
//!   than `cap` and never less than one second. One success resets the count.
//! - A server that is busy answers `503` (or `429`) with `Retry-After`: the agent then waits at least
//!   that long, plus up to 20 % jitter so a whole fleet told the same number doesn't come back at
//!   once, but never longer than [`MAX_RETRY_AFTER_SECS`] (a wrong header must not silence a device
//!   for days).

/// The longest `Retry-After` an agent honours, in seconds (6 hours).
pub const MAX_RETRY_AFTER_SECS: u64 = 6 * 3600;

/// Delay before the next try after `failures` failures in a row (`failures` ≥ 1; 0 is treated as
/// 1). `unit` is a uniform random number in `[0, 1)` (clamped), which spreads devices out.
pub fn delay(start: u64, cap: u64, failures: u32, unit: f64) -> u64 {
    let start = start.max(1);
    let cap = cap.max(start);
    let shift = failures.max(1).saturating_sub(1).min(40);
    let base = (start as f64 * 2f64.powi(shift as i32)).min(cap as f64);
    let jitter = 0.8 + 0.4 * unit.clamp(0.0, 1.0);
    ((base * jitter).round() as u64).clamp(1, cap)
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
        assert_eq!(delay(60, 3600, 10, 0.5), 3600);
        assert_eq!(delay(60, 3600, 0, 0.5), 60);
        assert_eq!(delay(60, 3600, u32::MAX, 0.99), 3600);
        // Jitter stays within ±20 % and under the cap.
        assert_eq!(delay(100, 10_000, 1, 0.0), 80);
        assert_eq!(delay(100, 10_000, 1, 0.999_999), 120);
        assert_eq!(delay(100, 100, 1, 0.999_999), 100);
        assert_eq!(delay(0, 0, 1, 0.0), 1);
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
