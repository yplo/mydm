// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import java.util.Random;

/**
 * Shared backoff (ARCHITECTURE.md §9.4): from 1 minute, doubling, ±20% jitter, capped at 3 days.
 * One success resets it; a network change triggers an immediate retry. Start and cap come from
 * {@code mdm.agent_config@1}.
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
        double base = Math.min((double) capSecs, startSecs * Math.pow(2, Math.min(failures - 1, 40)));
        double jitter = 0.8 + 0.4 * rng.nextDouble();
        return Math.max(1, Math.min(capSecs, Math.round(base * jitter)));
    }
}
