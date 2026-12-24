// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONObject;

import java.time.Instant;
import java.util.Collection;

/**
 * Removal requests ({@code mdm.removal_request@1}; docs/design/removal-requests.md): what the
 * person may do now and the notice before an approved unenroll, as pure decisions. The twin of the
 * desktop agent's {@code removal.rs}.
 *
 * <p>The state is a JSON object the app keeps: {@code rules} (the setting's value), {@code answer}
 * (the server's last answer) and {@code notice} ({@code command_id}, {@code timer}: an
 * {@link OfflineTimer}, so a changed clock changes nothing).
 */
public final class RemovalRequests {
    public static final String SETTING_NAME = "mdm.removal_request";
    public static final String PATH = "/device/v1/removal-request";
    public static final int MAX_REASON = 1000;
    private static final long MAX_NOTICE_SECS = 3600;

    private RemovalRequests() {}

    /** Whether the policy lets people ask. Absent or {@code allow: false} means nobody may. */
    public static boolean allowed(JSONObject rules) {
        return rules != null && rules.optBoolean("allow", true);
    }

    /** The newest request's state, or null. */
    public static String requestState(JSONObject s) {
        JSONObject r = request(s);
        return r == null ? null : r.optString("state", null);
    }

    public static JSONObject request(JSONObject s) {
        JSONObject a = s.optJSONObject("answer");
        return a == null ? null : a.optJSONObject("request");
    }

    /** A request waits for a decision or for the device to leave. */
    public static boolean open(JSONObject s) {
        String st = requestState(s);
        return "pending".equals(st) || "approved".equals(st);
    }

    /** After a declined request: no new one before this time (epoch ms); 0 when there is no wait. */
    public static long askAgainAt(JSONObject s, long nowMs) {
        JSONObject a = s.optJSONObject("answer");
        String at = a == null ? null : a.optString("ask_again_at", null);
        if (at == null) return 0;
        try {
            long ms = Instant.parse(at).toEpochMilli();
            return ms > nowMs ? ms : 0;
        } catch (RuntimeException e) {
            return 0;
        }
    }

    /** A request can be sent now. Never against a server that hasn't answered (an older one). */
    public static boolean canRequest(JSONObject s, long nowMs) {
        return allowed(s.optJSONObject("rules")) && s.has("answer") && !open(s) && askAgainAt(s, nowMs) == 0;
    }

    /** Whether this round asks the server for the newest answer. */
    public static boolean refreshDue(JSONObject s) {
        return open(s) || (allowed(s.optJSONObject("rules")) && !s.has("answer"));
    }

    /**
     * Seconds an approved unenroll still waits, 0 to carry it out. Starts the notice in {@code s}
     * the first time the command arrives; a restart carries on from what was saved.
     */
    public static long hold(JSONObject s, JSONObject command, String boot, long elapsed) {
        String id = command.optString("command_id");
        JSONObject n = s.optJSONObject("notice");
        if (n == null || !id.equals(n.optString("command_id"))) {
            JSONObject p = command.optJSONObject("params");
            long secs = Math.min(MAX_NOTICE_SECS, p == null ? 0 : p.optLong("notice_secs", 0));
            if (secs <= 0) return 0;
            n = new JSONObject().put("command_id", id).put("timer", OfflineTimer.start(secs * 1000, boot, elapsed));
            s.put("notice", n);
        } else {
            n.put("timer", OfflineTimer.anchor(n.optJSONObject("timer"), boot, elapsed, false));
        }
        return leavingSecs(s, boot, elapsed);
    }

    /** Seconds left of a running notice, 0 without one. */
    public static long leavingSecs(JSONObject s, String boot, long elapsed) {
        JSONObject n = s.optJSONObject("notice");
        if (n == null) return 0;
        return (OfflineTimer.left(n.optJSONObject("timer"), boot, elapsed, false) + 999) / 1000;
    }

    /** Ends a notice whose command the server no longer hands out (the approval was taken back). */
    public static void settle(JSONObject s, Collection<String> handedOut) {
        JSONObject n = s.optJSONObject("notice");
        if (n != null && !handedOut.contains(n.optString("command_id"))) s.remove("notice");
    }
}
