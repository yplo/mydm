// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONObject;

import java.util.HashSet;
import java.util.Set;

/**
 * Waiting for a turn to download (docs/contracts/v1.md §37.1; download pacing per group): which
 * packages may be told to wait, since when each does, and how long the server said to wait. After
 * {@link #LONGEST_WAIT_MS} a package is asked for as one that can't wait, so no phone waits for
 * ever. Twin of the desktop agent's {@code content.rs} {@code Waits}. One per apply round; the app
 * keeps {@link #state} between rounds.
 */
public final class DownloadTurn {
    public static final long LONGEST_WAIT_MS = 6 * 3600_000L;
    /** What a setting whose package waits says. */
    public static final String DETAIL = "waiting for its turn to download";

    /** SHA-256 -> epoch ms since when it waits. */
    private final JSONObject since;
    private final Set<String> seen = new HashSet<>();
    private final long now;
    private long retryAfterSecs = -1;

    /** @param kept what {@link #state} gave after the round before, or null */
    public DownloadTurn(JSONObject kept, long nowMs) {
        since = kept == null ? new JSONObject() : kept;
        now = nowMs;
    }

    /** Whether the server may be told that this download can wait. */
    public boolean mayWait(String sha256, boolean critical) {
        seen.add(sha256);
        return !critical && !(since.has(sha256) && now - since.optLong(sha256, now) >= LONGEST_WAIT_MS);
    }

    /** The server said to come back for it. */
    public void busy(String sha256, long retryAfter) {
        seen.add(sha256);
        // A clock that was set back doesn't make the wait start in the future.
        since.put(sha256, Math.min(since.optLong(sha256, now), now));
        retryAfterSecs = Math.max(retryAfterSecs, retryAfter);
    }

    public void done(String sha256) {
        since.remove(sha256);
    }

    /** Seconds until the next try, as the server said; -1 when nothing waits. */
    public long retryAfterSecs() {
        return retryAfterSecs;
    }

    /** To keep for the next round: packages not asked for any more are left out. */
    public JSONObject state() {
        JSONObject out = new JSONObject();
        for (String sha : seen) {
            if (since.has(sha)) out.put(sha, since.optLong(sha, now));
        }
        return out;
    }
}
