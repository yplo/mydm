// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

/**
 * {@code mdm.download_rules@1}: downloads held back while roaming, on metered networks and during a
 * pause the person asked for (docs/contracts/v1.md §45;
 * docs/design/roaming-metered-networks-and-user-pause.md). Pure decisions over plain values, so the
 * app only supplies the network state and the trusted time.
 *
 * <p>The pause state is a JSON object the app keeps in its backend state: {@code until} (epoch ms,
 * 0 or absent when not paused), {@code seen} (the latest trusted time observed, so a clock moved
 * back never extends a pause) and {@code starts} (epoch ms of the pauses started in the last 30
 * days, for {@code per_month}).
 */
public final class DownloadRules {
    public static final String SETTING_NAME = "mdm.download_rules";

    public static final String GO = "go";
    public static final String HELD_ROAMING = "held_roaming";
    public static final String HELD_METERED = "held_metered";
    public static final String HELD_USER_PAUSE = "held_user_pause";

    /** The pause lengths offered on the device: 1 hour, 1 day, 3 days, 7 days. */
    public static final long[] PAUSE_LENGTHS_MS = {3600_000L, 86_400_000L, 3 * 86_400_000L, 7 * 86_400_000L};
    /** {@code per_month} counts pauses started in this many days before now. */
    public static final long MONTH_MS = 30L * 86_400_000L;
    private static final long DAY_MS = 86_400_000L;

    public final String roaming;
    public final String metered;
    public final int meteredLimitMb;
    public final boolean userPauseAllowed;
    public final int maxDays;
    public final int perMonth;
    public final boolean inKiosk;
    public final boolean criticalOverridesPause;

    private DownloadRules(JSONObject v) {
        String r = v.optString("roaming", "pause");
        roaming = "allow".equals(r) ? "allow" : "pause";
        String m = v.optString("metered", "limit");
        metered = "pause".equals(m) || "allow".equals(m) ? m : "limit";
        meteredLimitMb = clamp(v.optInt("metered_limit_mb", 50), 1, 4096);
        JSONObject p = v.optJSONObject("user_pause");
        userPauseAllowed = p != null && p.optBoolean("allowed", false);
        maxDays = clamp(p == null ? 7 : p.optInt("max_days", 7), 1, 7);
        perMonth = clamp(p == null ? 3 : p.optInt("per_month", 3), 0, 31);
        inKiosk = p != null && p.optBoolean("in_kiosk", false);
        criticalOverridesPause = v.optBoolean("critical_overrides_pause", true);
    }

    private static int clamp(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    /** The setting's value, or null when there is none (downloads behave as before). */
    public static DownloadRules from(JSONObject v) {
        return v == null ? null : new DownloadRules(v);
    }

    /** What the phone's network is now. */
    public static final class Network {
        public final boolean roaming;
        public final boolean metered;

        public Network(boolean roaming, boolean metered) {
            this.roaming = roaming;
            this.metered = metered;
        }
    }

    /**
     * Whether one download may start now: {@link #GO} or the reason it waits. {@code bytes} is the
     * item's size, negative when not known (then it counts as over the metered limit).
     * {@code critical}: the admin marked the item to go regardless (§45.2).
     */
    public static String decide(DownloadRules r, Network n, JSONObject pause, long nowMs, boolean critical, long bytes) {
        if (r == null) return GO;
        if (critical && r.criticalOverridesPause) return GO;
        if (pausedUntil(pause, nowMs) > 0) return HELD_USER_PAUSE;
        if (n.roaming && "pause".equals(r.roaming)) return HELD_ROAMING;
        if (n.metered) {
            if ("pause".equals(r.metered)) return HELD_METERED;
            if ("limit".equals(r.metered) && (bytes < 0 || bytes > r.meteredLimitMb * 1024L * 1024L)) return HELD_METERED;
        }
        return GO;
    }

    /** Remember the latest trusted time seen, so a clock moved back doesn't extend a pause. */
    public static void observe(JSONObject pause, long nowMs) {
        if (nowMs > pause.optLong("seen", 0)) pause.put("seen", nowMs);
    }

    /** The end of the running pause (epoch ms), or 0 when downloads aren't paused. */
    public static long pausedUntil(JSONObject pause, long nowMs) {
        if (pause == null) return 0;
        long until = pause.optLong("until", 0);
        long now = Math.max(nowMs, pause.optLong("seen", 0));
        return until > now ? until : 0;
    }

    /**
     * Why the person can't start a pause now, or null when they can: {@code not_allowed} (no
     * setting or pauses off), {@code kiosk} (asked from the kiosk without {@code in_kiosk}),
     * {@code paused} (one runs already) or {@code monthly_limit}.
     */
    public static String cannotPause(DownloadRules r, JSONObject pause, long nowMs, boolean fromKiosk) {
        if (r == null || !r.userPauseAllowed) return "not_allowed";
        if (fromKiosk && !r.inKiosk) return "kiosk";
        if (pausedUntil(pause, nowMs) > 0) return "paused";
        if (r.perMonth > 0 && recentStarts(pause, nowMs) >= r.perMonth) return "monthly_limit";
        return null;
    }

    private static int recentStarts(JSONObject pause, long nowMs) {
        JSONArray s = pause.optJSONArray("starts");
        int n = 0;
        if (s == null) return 0;
        for (int i = 0; i < s.length(); i++) {
            if (nowMs - s.optLong(i) < MONTH_MS) n++;
        }
        return n;
    }

    /**
     * Start a pause of {@code lengthMs} (capped by {@code max_days}) and return its end. The caller
     * checks {@link #cannotPause} first and reports {@code download_pause_started}.
     */
    public static long startPause(DownloadRules r, JSONObject pause, long lengthMs, long nowMs) {
        observe(pause, nowMs);
        long until = nowMs + Math.max(0, Math.min(lengthMs, r.maxDays * DAY_MS));
        pause.put("until", until);
        JSONArray kept = new JSONArray();
        JSONArray s = pause.optJSONArray("starts");
        if (s != null) {
            for (int i = 0; i < s.length(); i++) {
                if (nowMs - s.optLong(i) < MONTH_MS) kept.put(s.optLong(i));
            }
        }
        kept.put(nowMs);
        pause.put("starts", kept);
        return until;
    }

    /** The person tapped Resume: true when a pause was running (report {@code download_pause_ended}, who {@code user}). */
    public static boolean resume(JSONObject pause) {
        boolean was = pause.optLong("until", 0) > 0;
        pause.remove("until");
        return was;
    }

    /**
     * Called each round with the trusted time: {@code "expired"} once when a pause ran out (report
     * {@code download_pause_ended}, who {@code expired}), otherwise null.
     */
    public static String expire(JSONObject pause, long nowMs) {
        observe(pause, nowMs);
        long until = pause.optLong("until", 0);
        if (until <= 0 || until > pause.optLong("seen", 0)) return null;
        pause.remove("until");
        return "expired";
    }
}
