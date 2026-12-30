// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import java.util.Random;

/**
 * Shared backoff (ARCHITECTURE.md §9.4; docs/contracts/v1.md §37): from 1 minute, doubling, ±20%
 * jitter, capped at 3 days. One success resets it; a network change triggers an immediate retry.
 * Start and cap come from {@code mdm.agent_config@1}. A busy server ({@code 503}/{@code 429} with
 * {@code Retry-After}) names the earliest retry: {@link #afterBusy}. Twin of {@code
 * mdm_core::backoff}, checked against {@code schema/test-vectors/backoff.json}.
 */
public final class Backoff {
    private final long startSecs;
    private final long capSecs;
    private int failures;

    public Backoff(long startSecs, long capSecs) {
        this.startSecs = startSecs;
        this.capSecs = capSecs;
    }

    public int failures() {
        return failures;
    }

    public void success() {
        failures = 0;
    }

    /** Record a failure and return the delay before the next try, in seconds. */
    public long fail(Random rng) {
        failures++;
        return delay(startSecs, capSecs, failures, rng.nextDouble());
    }

    /** The longest {@code Retry-After} an agent honours, in seconds (6 hours). */
    public static final long MAX_RETRY_AFTER_SECS = 6 * 3600;

    /**
     * Delay after {@code failures} failures in a row (0 counts as 1); {@code unit} is uniform in
     * [0, 1).
     */
    public static long delay(long start, long cap, int failures, double unit) {
        start = Math.max(1, start);
        cap = Math.max(cap, start);
        int shift = Math.min(Math.max(failures, 1) - 1, 40);
        double base = Math.min((double) cap, start * Math.pow(2, shift));
        // Evenly between 0.8 and 1.2 times, cut at the cap before the choice: cutting the result
        // would bring half of a fleet at its cap back in the same second.
        double low = base * 0.8;
        double high = Math.min(base * 1.2, (double) cap);
        return Math.max(1, Math.min(cap, Math.round(low + (high - low) * clamp(unit))));
    }

    /**
     * The wait after a busy answer: at least {@code Retry-After}, plus up to 20 % jitter, no less
     * than the normal {@code backoff}, at most {@link #MAX_RETRY_AFTER_SECS}.
     */
    public static long afterBusy(long retryAfter, long backoff, double unit) {
        double ra = Math.min(Math.max(retryAfter, 0), MAX_RETRY_AFTER_SECS);
        long spread = Math.round(ra * (1.0 + 0.2 * clamp(unit)));
        return Math.max(1, Math.min(MAX_RETRY_AFTER_SECS, Math.max(spread, backoff)));
    }

    /** {@code Retry-After} as delay seconds; -1 when missing or a date. */
    public static long parseRetryAfter(String v) {
        if (v == null) {
            return -1;
        }
        try {
            long n = Long.parseLong(v.trim());
            return n < 0 ? -1 : n;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static double clamp(double u) {
        return Math.min(1.0, Math.max(0.0, u));
    }
}
