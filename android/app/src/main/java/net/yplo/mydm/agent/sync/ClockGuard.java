// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.sync;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.os.Build;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Log;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.BuildConfig;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.SignedTime;
import net.yplo.mydm.core.SyncEngine;

import java.time.Instant;

/**
 * Wrong clocks on Android (docs/contracts/v1.md §33; rules in {@link SignedTime}): before each
 * round the clock is checked against the build date and the last-known-good time (the last
 * verified signed time, moved on by the time since boot); while it is impossible the agent's
 * certificate checks run on that floor.
 * Signed time is asked for when the clock is impossible and once a day; the device owner sets the
 * clock ({@code DevicePolicyManager.setTime}) as {@code mdm.signed_time@1} allows, never while
 * automatic date and time is on. What it found goes into the inventory as {@code os.clock}.
 * State lives in the agent's config: {@code clock_state}.
 */
public final class ClockGuard {
    private static final String TAG = "mdm-clock";
    private static final long DAILY_MS = 24L * 3600 * 1000;
    private static final long RETRY_MS = 10L * 60 * 1000;
    private static final long FRESH_MS = 3600L * 1000;

    private ClockGuard() {
    }

    private static String boot(Context ctx) {
        return String.valueOf(Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.BOOT_COUNT, -1));
    }

    private static JSONObject state(AgentStore store) {
        JSONObject s = store.config().optJSONObject("clock_state");
        return s != null ? s : new JSONObject();
    }

    private static void save(AgentStore store, JSONObject s) {
        JSONObject cfg = store.config();
        cfg.put("clock_state", s);
        store.saveConfig(cfg);
    }

    /** Milliseconds since a saved {@code {boot, at}} mark, or -1 in another boot. */
    private static long since(Context ctx, JSONObject mark) {
        if (mark == null || !boot(ctx).equals(mark.optString("boot", null))) return -1;
        return SystemClock.elapsedRealtime() - mark.optLong("at", 0);
    }

    private static JSONObject mark(Context ctx) {
        return new JSONObject().put("boot", boot(ctx)).put("at", SystemClock.elapsedRealtime());
    }

    /**
     * Whether to ask: a sane clock once a day; an impossible one every round, but not within ten
     * minutes of an ask that failed, and with {@code set_clock: never} not while the last verified
     * timestamp is under an hour old (the agent already runs on it).
     */
    static boolean due(Context ctx, JSONObject s, boolean impossible, JSONObject setting) {
        long asked = since(ctx, s.optJSONObject("asked_mark"));
        if (!impossible) return asked < 0 || asked >= DAILY_MS;
        long good = since(ctx, s.optJSONObject("last_good_mark"));
        boolean lastFailed = asked >= 0 && (good < 0 || good > asked);
        if (lastFailed && asked < RETRY_MS) return false;
        boolean never = setting != null && "never".equals(setting.optString("set_clock"));
        return !(never && good >= 0 && good < FRESH_MS);
    }

    /** Check the clock and, when due, ask for signed time. Never throws: problems are logged. */
    public static void check(Context ctx, AgentStore store, HttpClient http, SyncEngine.State st, JSONObject setting) {
        JSONObject s = state(store);
        Instant lastGood = s.has("last_good_time") ? Instant.parse(s.getString("last_good_time")) : null;
        long elapsed = Math.max(0, since(ctx, s.optJSONObject("last_good_mark")));
        Instant floor = SignedTime.knownFloor(SignedTime.buildFloor(BuildConfig.VERSION_NAME), lastGood, elapsed);
        Instant system = Instant.now();
        boolean impossible = SignedTime.impossible(system, floor);
        HttpClient.setClockOffset(impossible ? floor.toEpochMilli() - system.toEpochMilli() : 0);
        if (!due(ctx, s, impossible, setting)) return;
        s.put("asked_mark", mark(ctx));
        save(store, s);
        try {
            Instant estimate = SignedTime.ask(http.forSignedTime(), st.trust, st.deviceId, lastGood, SystemClock::elapsedRealtime);
            if (estimate == null) return; // the server is older than §33
            long received = SystemClock.elapsedRealtime();
            // The last-known-good time comes only from a verified timestamp: a round that merely
            // succeeded proves nothing about a clock that runs fast.
            s.put("last_good_time", estimate.toString());
            s.put("last_good_mark", mark(ctx));
            long skew = (System.currentTimeMillis() - estimate.toEpochMilli()) / 1000;
            boolean auto = Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.AUTO_TIME, 0) == 1;
            JSONObject report = new JSONObject().put("skew_seconds", skew)
                    .put("time_source", auto ? "network" : "none").put("synced", auto);
            JSONObject prev = s.optJSONObject("clock");
            if (prev != null && prev.has("last_correction")) report.put("last_correction", prev.get("last_correction"));
            String reason = SignedTime.decide(setting, impossible, auto, skew);
            if (reason != null) {
                long to = estimate.toEpochMilli() + (SystemClock.elapsedRealtime() - received);
                if (setTime(ctx, to)) {
                    Log.w(TAG, "system clock set from the server's signed time (" + reason + ")");
                    report.put("skew_seconds", 0).put("last_correction", new JSONObject()
                            .put("from", system.toString()).put("to", Instant.ofEpochMilli(to).toString())
                            .put("at", Instant.ofEpochMilli(to).toString()).put("reason", reason));
                    HttpClient.setClockOffset(0);
                } else if (impossible) {
                    HttpClient.setClockOffset(estimate.toEpochMilli() - System.currentTimeMillis());
                }
            } else if (impossible) {
                HttpClient.setClockOffset(estimate.toEpochMilli() - System.currentTimeMillis());
            }
            s.put("clock", report);
            save(store, s);
        } catch (Exception e) {
            Log.w(TAG, "signed time not used", e);
        }
    }

    /** Device owner only (Android 9+); false while automatic time is on or elsewhere. */
    static boolean setTime(Context ctx, long millis) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return false;
        try {
            DevicePolicyManager dpm = ctx.getSystemService(DevicePolicyManager.class);
            return dpm.setTime(new ComponentName(ctx, AdminReceiver.class), millis);
        } catch (SecurityException e) {
            Log.w(TAG, "can't set the clock", e);
            return false;
        }
    }

    /** The inventory's {@code os.clock}, when a timestamp was checked. */
    public static JSONObject report(AgentStore store) {
        return state(store).optJSONObject("clock");
    }
}
