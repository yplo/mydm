// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONObject;

/**
 * Countdowns for offline codes that never read the date and time (docs/contracts/v1.md §27.1):
 * the challenge's life, the lockout after wrong codes and the kiosk pause are counted on the
 * time since boot ({@code SystemClock.elapsedRealtime()}), with the boot they started in
 * ({@code Settings.Global.BOOT_COUNT}). A wrong or corrected clock changes nothing.
 *
 * <p>A countdown is {@code {"remaining_ms", "boot", "at"}}. In the boot it started in it runs
 * down from {@code at}; after a restart a lockout carries on from what was saved (a restart
 * never shortens it), while a kiosk pause ends (a restart never lengthens it).
 */
public final class OfflineTimer {
    private OfflineTimer() {
    }

    public static JSONObject start(long ms, String boot, long elapsed) {
        return new JSONObject().put("remaining_ms", Math.max(0, ms)).put("boot", boot).put("at", elapsed);
    }

    /** Milliseconds left. {@code endsOnRestart}: a countdown from another boot is over. */
    public static long left(JSONObject c, String boot, long elapsed, boolean endsOnRestart) {
        if (c == null) return 0;
        long remaining = c.optLong("remaining_ms", 0);
        if (boot != null && boot.equals(c.optString("boot", null))) {
            long gone = elapsed - c.optLong("at", elapsed);
            if (gone < 0) gone = 0;
            return Math.max(0, remaining - gone);
        }
        return endsOnRestart ? 0 : remaining;
    }

    /** The same countdown, saved with what is left and counted on from now. */
    public static JSONObject anchor(JSONObject c, String boot, long elapsed, boolean endsOnRestart) {
        return start(left(c, boot, elapsed, endsOnRestart), boot, elapsed);
    }
}
