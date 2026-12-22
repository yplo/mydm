// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.util.Arrays;
import java.util.Iterator;
import java.util.List;

/**
 * Lost mode on the phone (docs/contracts/v1.md §42.2). The state is one JSON object the agent
 * keeps in a file, so lost mode survives a restart: the screen text, when it started (the wipe
 * deadline counts from the first start), what it changed so {@link #stop} can put it back, the
 * commands that wait until the phone is found, and
 * the latest time the agent has seen, so a clock moved back never pushes the wipe out.
 */
public final class LostMode {
    /** How often a lost phone reports where it is. */
    public static final long REPORT_EVERY_MS = 2 * 60_000L;
    /** Commands that still run while the phone is lost; the rest wait until it is found. */
    public static final List<String> RUN_WHILE_LOST = Arrays.asList(
            "stop_lost_mode", "wipe", "locate", "message", "start_lost_mode", "sync");

    private LostMode() {
    }

    public static boolean active(JSONObject st) {
        return st != null && st.optBoolean("active", false);
    }

    /** The phone is locked because it had no contact for too long (contract §57), not reported lost. */
    public static boolean contactLoss(JSONObject st) {
        return active(st) && "contact_loss".equals(st.optString("cause", null));
    }

    /** Whether lost mode reports where the phone is; the lock for lost contact never does. */
    public static boolean reportsLocation(JSONObject st) {
        return active(st) && !contactLoss(st);
    }

    /** Lock for lost contact: the same screen, without sound, location or wipe. Null when it started. */
    public static String startContactLoss(JSONObject st, String message, String phone, long nowMs) {
        JSONObject p = new JSONObject().put("message", message);
        if (phone != null && phone.length() <= 32 && phone.matches("[0-9 +\\-()]+")) p.put("phone", phone);
        String bad = start(st, p, null, nowMs);
        if (bad == null) st.put("cause", "contact_loss");
        return bad;
    }

    /**
     * Start (or update) lost mode. Returns the name of the bad parameter, or null when it started.
     * The checks match the server's {@code check_lost_mode_params}.
     */
    public static String start(JSONObject st, JSONObject p, String commandId, long nowMs) {
        String msg = p.optString("message", "").trim();
        if (msg.isEmpty() || msg.codePointCount(0, msg.length()) > 200) return "message";
        String phone = null;
        if (p.has("phone")) {
            phone = p.optString("phone", "");
            if (phone.isEmpty() || phone.length() > 32 || !phone.matches("[0-9 +\\-()]+")) return "phone";
        }
        String foot = null;
        if (p.has("footnote")) {
            foot = p.optString("footnote", "");
            if (foot.codePointCount(0, foot.length()) > 200) return "footnote";
        }
        int wipe = 0;
        if (p.has("wipe_after_hours")) {
            Object w = p.opt("wipe_after_hours");
            if (!(w instanceof Number) || ((Number) w).doubleValue() != ((Number) w).intValue()) return "wipe_after_hours";
            wipe = ((Number) w).intValue();
            if (wipe < 0 || wipe > 720) return "wipe_after_hours";
        }
        boolean wasActive = active(st);
        st.remove("cause");
        st.put("active", true).put("message", msg).put("play_sound", p.optBoolean("play_sound", false))
                .put("wipe_after_hours", wipe);
        if (phone != null) st.put("phone", phone); else st.remove("phone");
        if (foot != null && !foot.isEmpty()) st.put("footnote", foot); else st.remove("footnote");
        if (commandId != null) st.put("command_id", commandId);
        if (!wasActive) {
            st.put("started_at", nowMs).put("seen_ms", nowMs);
            if (!st.has("remembered")) st.put("remembered", new JSONObject());
        } else {
            observe(st, nowMs);
        }
        return null;
    }

    public static String message(JSONObject st) {
        return st.optString("message", "");
    }

    public static String phone(JSONObject st) {
        return st.optString("phone", null);
    }

    public static String footnote(JSONObject st) {
        return st.optString("footnote", null);
    }

    public static boolean playSound(JSONObject st) {
        return st.optBoolean("play_sound", false);
    }

    /** Whether a command of this type runs now; while lost only {@link #RUN_WHILE_LOST} do. */
    public static boolean runsNow(JSONObject st, String type) {
        return !active(st) || RUN_WHILE_LOST.contains(type);
    }

    /** Commands kept while lost, at most this many (the newest). */
    public static final int MAX_WAITING = 50;

    /**
     * Keep a command that has to wait until the phone is found ({@link #runsNow} false); it is
     * handed back by {@link #stop}. False when lost mode isn't on (run it now).
     */
    public static boolean hold(JSONObject st, JSONObject command) {
        if (!active(st)) return false;
        JSONArray w = st.optJSONArray("waiting");
        if (w == null) {
            w = new JSONArray();
            st.put("waiting", w);
        }
        String id = command.optString("command_id", "");
        for (int i = 0; i < w.length(); i++) {
            if (id.equals(w.getJSONObject(i).optString("command_id"))) return true;
        }
        w.put(command);
        if (w.length() > MAX_WAITING) {
            JSONArray kept = new JSONArray();
            for (int i = w.length() - MAX_WAITING; i < w.length(); i++) kept.put(w.get(i));
            st.put("waiting", kept);
        }
        return true;
    }

    /** Keep a value lost mode changed (kiosk on, status bar), to put back when it ends. */
    public static void remember(JSONObject st, String key, Object value) {
        JSONObject r = st.optJSONObject("remembered");
        if (r == null) {
            r = new JSONObject();
            st.put("remembered", r);
        }
        if (!r.has(key)) r.put(key, value);
    }

    /** End lost mode. Returns what it remembered plus {@code ended_by}, or null when it wasn't on. */
    public static JSONObject stop(JSONObject st, String endedBy) {
        if (!active(st)) return null;
        JSONObject r = st.optJSONObject("remembered");
        JSONObject out = r == null ? new JSONObject() : new JSONObject(r.toString());
        out.put("ended_by", endedBy);
        JSONArray w = st.optJSONArray("waiting");
        out.put("waiting", w == null ? new JSONArray() : w);
        Iterator<String> keys = new JSONObject(st.toString()).keys();
        while (keys.hasNext()) st.remove(keys.next());
        return out;
    }

    /** Note the time now; only a later time moves the trusted clock. */
    public static void observe(JSONObject st, long nowMs) {
        if (!active(st)) return;
        if (nowMs > st.optLong("seen_ms", 0)) st.put("seen_ms", nowMs);
    }

    /** Whether {@code wipe_after_hours} has passed since the first start (0 means never). */
    public static boolean wipeDue(JSONObject st, long nowMs) {
        if (!active(st)) return false;
        int h = st.optInt("wipe_after_hours", 0);
        if (h <= 0) return false;
        long now = Math.max(nowMs, st.optLong("seen_ms", 0));
        return now - st.optLong("started_at", now) >= h * 3_600_000L;
    }
}
