// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONObject;

/**
 * A long time without contact with the server ({@code mdm.contact_loss@1}, contract §57). Counts
 * as {@code mdm_core::contact_loss} does, checked against {@code schema/test-vectors/contact-loss.json}:
 * the time that passed, not the date. Within one boot that is the time since boot; across a
 * restart the system clock's difference, at most {@link #MAX_GAP_SECS} and never backwards. The
 * lock comes only after a week of notice, and an offline code keeps it off until the next contact.
 *
 * <p>The state is one JSON object: {@code contact_at, counted_secs, run, at, wall, notice_secs, released}.
 */
public final class ContactLoss {
    public static final String SETTING = "mdm.contact_loss";
    private static final long DAY = 24L * 3600;
    public static final long MAX_GAP_SECS = 7 * DAY;
    public static final long NOTICE_FIRST_SECS = 7 * DAY;

    public enum Stage { NONE, NOTICE, LOCK }

    private ContactLoss() {
    }

    /** A contact now: {@code run} names the boot, {@code mono} the seconds since it, {@code wall} Unix seconds. */
    public static JSONObject contact(long contactAt, String run, long mono, long wall) {
        return new JSONObject().put("contact_at", contactAt).put("counted_secs", 0L)
                .put("run", run).put("at", mono).put("wall", wall).put("released", false);
    }

    private static long number(JSONObject v, String k, long lo, long hi, long missing) {
        Object o = v.opt(k);
        return o instanceof Number ? Math.max(lo, Math.min(hi, ((Number) o).longValue())) : missing;
    }

    /** {@code lock_after_days}, or -1 when the setting has none. */
    public static long lockAfterDays(JSONObject setting) {
        return setting == null ? -1 : number(setting, "lock_after_days", 14, 730, -1);
    }

    /** Count on to now and say what the phone does; {@code setting} is null without one. */
    public static Stage step(JSONObject st, String run, long mono, long wall, JSONObject setting) {
        long passed = run.equals(st.optString("run", null))
                ? mono - st.optLong("at", mono)
                : Math.min(MAX_GAP_SECS, wall - st.optLong("wall", wall));
        long counted = st.optLong("counted_secs", 0) + Math.max(0, passed);
        st.put("counted_secs", counted).put("run", run).put("at", mono).put("wall", wall);
        long lockDays = lockAfterDays(setting);
        long noticeAt = setting == null ? Long.MAX_VALUE : number(setting, "notice_after_days", 1, 365, 30) * DAY;
        if (lockDays > 0) noticeAt = Math.min(noticeAt, lockDays * DAY - NOTICE_FIRST_SECS);
        if (counted < noticeAt) {
            st.remove("notice_secs");
            return Stage.NONE;
        }
        if (!st.has("notice_secs")) st.put("notice_secs", counted);
        boolean lock = lockDays > 0 && counted >= lockDays * DAY && counted - st.getLong("notice_secs") >= NOTICE_FIRST_SECS;
        return lock && !st.optBoolean("released", false) ? Stage.LOCK : Stage.NOTICE;
    }

    /** The last contact (Unix seconds) while the person is told about it, else -1. */
    public static long since(JSONObject st) {
        return st != null && st.has("notice_secs") ? st.optLong("contact_at", -1) : -1;
    }
}
