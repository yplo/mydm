// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.os.SystemClock;
import android.provider.Settings;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.core.OfflineTimer;
import net.yplo.mydm.core.Unlock;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Offline codes on Android without the date and time (docs/contracts/v1.md §27): the kiosk pause
 * and the lockout after wrong codes are counted on the time since boot ({@link OfflineTimer}),
 * which a wrong or corrected clock never moves. A restart ends a pause (the kiosk comes back) and
 * keeps what was left of a lockout. Values live in the backend state ({@code AgentStore.backendState()}):
 * {@code kiosk_pause}, {@code unlock_lock}, {@code unlock_failures}; armed break-glass codes (as
 * hashes) are kept apart in {@code breakglass.bin}. Older agents' wall-clock
 * {@code kiosk_exit_until} and {@code unlock_locked_until} are converted once, capped.
 */
public final class OfflineCodes {
    private OfflineCodes() {
    }

    public static final String PAUSE = "kiosk_pause";
    public static final String PAUSE_FOREVER = "kiosk_pause_forever";
    public static final String LOCK = "unlock_lock";
    public static final String FAILURES = "unlock_failures";
    /** The held mdm.offline_codes@1 value (DpcBackend writes it). */
    public static final String CONFIG = "offline_codes";

    public static String boot(Context ctx) {
        return String.valueOf(Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.BOOT_COUNT, -1));
    }

    public static long elapsed() {
        return SystemClock.elapsedRealtime();
    }

    /** Older agents' wall-clock values, converted to countdowns (what was left by the clock, capped). */
    public static void convert(Context ctx, JSONObject bs) {
        long now = System.currentTimeMillis();
        if (bs.has("kiosk_exit_until")) {
            long until = bs.optLong("kiosk_exit_until", 0);
            bs.remove("kiosk_exit_until");
            if (until == Long.MAX_VALUE) {
                bs.put(PAUSE_FOREVER, true);
            } else if (until > now && !bs.has(PAUSE)) {
                bs.put(PAUSE, OfflineTimer.start(Math.min(until - now, 1440L * 60_000), boot(ctx), elapsed()));
            }
        }
        if (bs.has("unlock_locked_until")) {
            long until = bs.optLong("unlock_locked_until", 0);
            bs.remove("unlock_locked_until");
            if (until > now && !bs.has(LOCK)) {
                bs.put(LOCK, OfflineTimer.start(Math.min(until - now, 3_600_000L), boot(ctx), elapsed()));
            }
        }
    }

    /** Whether the kiosk is paused now (a code or pause_kiosk). */
    public static boolean paused(Context ctx, JSONObject bs) {
        convert(ctx, bs);
        if (bs.optBoolean(PAUSE_FOREVER, false)) return true;
        return OfflineTimer.left(bs.optJSONObject(PAUSE), boot(ctx), elapsed(), true) > 0;
    }

    /** Milliseconds of the pause left (for messages). */
    public static long pauseLeftMs(Context ctx, JSONObject bs) {
        return OfflineTimer.left(bs.optJSONObject(PAUSE), boot(ctx), elapsed(), true);
    }

    /** Pause the kiosk for {@code minutes}; 0 ends a pause. {@code forever}: until pause_kiosk ends it. */
    public static void pause(Context ctx, JSONObject bs, int minutes, boolean forever) {
        bs.remove("kiosk_exit_until");
        bs.remove(PAUSE_FOREVER);
        bs.remove(PAUSE);
        if (forever) bs.put(PAUSE_FOREVER, true);
        else if (minutes > 0) bs.put(PAUSE, OfflineTimer.start(minutes * 60_000L, boot(ctx), elapsed()));
    }

    /** Milliseconds the prompt stays locked; re-anchors a lockout from an earlier boot. */
    public static long lockLeftMs(Context ctx, JSONObject bs) {
        convert(ctx, bs);
        JSONObject l = bs.optJSONObject(LOCK);
        if (l == null) return 0;
        String b = boot(ctx);
        if (!b.equals(l.optString("boot", null))) {
            l = OfflineTimer.anchor(l, b, elapsed(), false);
            bs.put(LOCK, l);
        }
        return OfflineTimer.left(l, b, elapsed(), false);
    }

    /** Count an attempt: a right code clears the count, a wrong one may lock the prompt. */
    public static void attempted(Context ctx, JSONObject bs, boolean ok) {
        int failures = ok ? 0 : bs.optInt(FAILURES, 0) + 1;
        bs.put(FAILURES, failures);
        long wait = Unlock.lockoutSeconds(failures, 5);
        if (wait > 0) bs.put(LOCK, OfflineTimer.start(wait * 1000, boot(ctx), elapsed()));
        else bs.remove(LOCK);
    }

    private static List<String> list(JSONArray a) {
        List<String> out = new ArrayList<>();
        for (int i = 0; a != null && i < a.length(); i++) if (Unlock.ACTIONS.contains(a.optString(i))) out.add(a.optString(i));
        return out;
    }

    /** What an offline code may do: mdm.offline_codes@1 when held, else mdm.kiosk_unlock@1, else exit_kiosk and unenroll. */
    public static List<String> allowedActions(JSONObject bs) {
        JSONObject oc = bs.optJSONObject(CONFIG);
        if (oc != null && oc.has("actions")) return list(oc.optJSONArray("actions"));
        JSONObject cfg = bs.optJSONObject("kiosk_unlock");
        JSONArray a = cfg == null ? null : cfg.optJSONArray("allowed_actions");
        if (a == null) {
            List<String> out = new ArrayList<>();
            out.add("exit_kiosk");
            out.add("unenroll");
            return out;
        }
        return list(a);
    }

    /** Actions that get a break-glass code: the setting's list within the allowed actions. */
    public static List<String> breakglassActions(JSONObject bs) {
        JSONObject oc = bs.optJSONObject(CONFIG);
        List<String> out = new ArrayList<>();
        if (oc == null) return out;
        List<String> allowed = allowedActions(bs);
        for (String a : list(oc.optJSONArray("breakglass"))) if (allowed.contains(a)) out.add(a);
        return out;
    }

    public static int graceHours(JSONObject bs) {
        JSONObject oc = bs.optJSONObject(CONFIG);
        int h = oc == null ? 24 : oc.optInt("after_view_grace_hours", 24);
        return Math.max(1, Math.min(720, h));
    }

    // ---- Break-glass codes: a sealed file of their own ({@code breakglass.bin}), changed only under
    // the store's lock, so a round saving the backend state can never re-arm a used code. ----

    private static final String STORE = "breakglass";

    private static JSONObject read(AgentStore store) {
        try {
            byte[] b = store.getSecret(STORE);
            return b == null ? new JSONObject() : new JSONObject(new String(b, StandardCharsets.UTF_8));
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    private static void write(AgentStore store, JSONObject o) throws Exception {
        store.putSecret(STORE, o.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static JSONObject part(JSONObject o, String key) {
        JSONObject p = o.optJSONObject(key);
        if (p == null) {
            p = new JSONObject();
            o.put(key, p);
        }
        return p;
    }

    /** The armed code's vault version for {@code action}, or -1. */
    public static long armedCounter(AgentStore store, String action) {
        synchronized (store) {
            JSONObject a = read(store).optJSONObject("armed");
            JSONObject x = a == null ? null : a.optJSONObject(action);
            return x == null ? -1 : x.optLong("counter", -1);
        }
    }

    /** Whether a code for {@code action} was used and not replaced yet. */
    public static boolean spent(AgentStore store, String action) {
        synchronized (store) {
            JSONObject s = read(store).optJSONObject("spent");
            return s != null && s.has(action);
        }
    }

    /** Arm a code the vault now holds (version {@code counter}); the old one stops working. */
    public static void arm(AgentStore store, String action, String hash, long counter) throws Exception {
        synchronized (store) {
            JSONObject o = read(store);
            part(o, "armed").put(action, new JSONObject().put("hash", hash).put("counter", counter));
            part(o, "spent").remove(action);
            write(store, o);
        }
    }

    /** Disarm the codes of actions no longer listed. */
    public static void keepOnly(AgentStore store, List<String> actions) throws Exception {
        synchronized (store) {
            JSONObject o = read(store);
            boolean changed = false;
            for (String k : new String[]{"armed", "spent"}) {
                JSONObject p = o.optJSONObject(k);
                if (p == null) continue;
                for (String a : new ArrayList<>(p.keySet())) {
                    if (!actions.contains(a)) {
                        p.remove(a);
                        changed = true;
                    }
                }
            }
            if (changed) write(store, o);
        }
    }

    /**
     * Check a break-glass code; a right one is disarmed and marked spent on disk before this
     * returns, so the caller acts on a code that can't be used again. Returns its vault version, or -1.
     */
    public static long useBreakglass(AgentStore store, String deviceId, String action, String typed) throws Exception {
        synchronized (store) {
            JSONObject o = read(store);
            JSONObject a = part(o, "armed").optJSONObject(action);
            if (a == null || !Unlock.breakglassVerify(a.optString("hash"), deviceId, action, typed)) return -1;
            long counter = a.optLong("counter", 0);
            part(o, "armed").remove(action);
            part(o, "spent").put(action, counter);
            write(store, o);
            return counter;
        }
    }
}
