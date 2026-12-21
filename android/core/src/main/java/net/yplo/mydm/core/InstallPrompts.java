// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * {@code mdm.install_prompts@1}: asking the person before an app update closes an app or the device
 * restarts, with <b>Later</b> a few times and a deadline (docs/contracts/v1.md §56). The twin of
 * {@code mdm_core::install_prompts}; both are checked against
 * {@code schema/test-vectors/install-prompts.json}. The prompt's state is JSON with epoch
 * milliseconds: {@code first}, {@code snoozes}, {@code snoozed_at}, {@code until},
 * {@code countdown_at}, {@code accepted}.
 */
public final class InstallPrompts {
    public static final String SETTING_NAME = "mdm.install_prompts";
    public static final String EVENT_SHOWN = "install_prompt_shown";
    public static final String EVENT_ANSWERED = "install_prompt_answered";
    public static final String EVENT_DEADLINE = "install_prompt_deadline";
    public static final String APP = "app", RESTART = "restart";
    public static final String GO = "go", ASK = "ask", SNOOZED = "snoozed", COUNTDOWN = "countdown", NEEDS_POWER = "needs_power";
    public static final String ONE_HOUR = "one_hour", FOUR_HOURS = "four_hours", TOMORROW = "tomorrow";
    private static final long MINUTE = 60_000L;
    private static final int DAY = 1440, MORNING = 8 * 60;

    public final int maxSnoozes;
    public final int deadlineHours;
    public final int countdownMinutes;
    public final int restartMinBattery;

    private InstallPrompts(JSONObject v) {
        maxSnoozes = num(v, "max_snoozes", 3, 0, 10);
        deadlineHours = num(v, "deadline_hours", 72, 1, 720);
        countdownMinutes = num(v, "countdown_minutes", 15, 1, 60);
        restartMinBattery = num(v, "restart_min_battery", 30, 0, 100);
    }

    /** Null without the setting. */
    public static InstallPrompts from(JSONObject v) {
        return v == null ? null : new InstallPrompts(v);
    }

    private static int num(JSONObject v, String key, int d, int lo, int hi) {
        return (int) Math.max(lo, Math.min(hi, v.optLong(key, d)));
    }

    /** What the device knows; {@code null} = not known, which never holds anything. */
    public static final class Facts {
        public Boolean inUse, charging;
        public boolean overdue;
        public Integer battery;

        public static Facts from(JSONObject o) {
            Facts f = new Facts();
            if (o.has("in_use")) f.inUse = o.getBoolean("in_use");
            if (o.has("charging")) f.charging = o.getBoolean("charging");
            if (o.has("battery")) f.battery = o.getInt("battery");
            f.overdue = o.optBoolean("overdue", false);
            return f;
        }
    }

    // ---- the prompt's state ----

    /** After the clock was set back nothing lies in the future; a snooze lasts at most as chosen. */
    public static void settle(JSONObject st, long now) {
        for (String k : new String[]{"first", "countdown_at"}) {
            if (st.optLong(k, 0) > now) st.put(k, now);
        }
        long at = st.optLong("snoozed_at", 0);
        if (at > now) {
            st.put("until", now + (st.optLong("until", at) - at)).put("snoozed_at", now);
        }
    }

    public static Set<String> accepted(JSONObject st) {
        Set<String> out = new LinkedHashSet<>();
        JSONArray a = st.optJSONArray("accepted");
        for (int i = 0; a != null && i < a.length(); i++) out.add(a.optString(i));
        return out;
    }

    /** Whether {@code item} no longer asks the update schedule: accepted, or the countdown runs. */
    public static boolean pastSchedule(JSONObject st, String item) {
        return st.has("countdown_at") || accepted(st).contains(item);
    }

    /** The person was asked; true the first time. */
    public static boolean asked(JSONObject st, long now) {
        if (st.has("first")) return false;
        st.put("first", now);
        return true;
    }

    /** <b>Later</b>, with an end that {@link #later} offered. */
    public static void snooze(JSONObject st, long now, long until) {
        st.put("snoozes", st.optInt("snoozes", 0) + 1).put("snoozed_at", now).put("until", until);
    }

    /** These items go now; whatever comes later is asked about anew. */
    public static void accept(JSONObject st, Collection<String> items) {
        Set<String> a = accepted(st);
        a.addAll(items);
        reset(st, a);
    }

    /**
     * End of a round that met {@code items}: what no longer waits is forgotten, and the whole
     * prompt once nothing unanswered is left.
     */
    public static void retain(JSONObject st, Collection<String> items) {
        Set<String> a = accepted(st);
        a.retainAll(items);
        if (a.containsAll(items)) reset(st, a);
        else if (a.isEmpty()) st.remove("accepted");
        else st.put("accepted", new JSONArray(a));
    }

    private static void reset(JSONObject st, Set<String> accepted) {
        for (String k : new String[]{"first", "snoozes", "snoozed_at", "until", "countdown_at", "accepted"}) st.remove(k);
        if (!accepted.isEmpty()) st.put("accepted", new JSONArray(accepted));
    }

    // ---- the decision ----

    private long deadline(JSONObject st, long now, boolean overdue) {
        return overdue ? now : st.optLong("first", now) + deadlineHours * 60 * MINUTE;
    }

    /**
     * The decision for one item, asked after the update schedule let it go (or {@link #pastSchedule}),
     * in the shape of the Rust {@code Decision}: {@code {"decision":"go","why":…}},
     * {@code {"decision":"ask","snoozes_left":…,"deadline":…}}, {@code "snoozed"} with
     * {@code until} as well, {@code {"decision":"countdown","until":…}} or
     * {@code {"decision":"needs_power","percent":…}}.
     */
    public JSONObject decide(String kind, String item, JSONObject state, long now, Facts f) {
        JSONObject st = new JSONObject(state.toString());
        settle(st, now);
        if (accepted(st).contains(item)) return ready(kind, f, "accepted");
        // A restart is never quiet: until it is unlocked again, a phone's alarms and calls don't work.
        boolean quiet = APP.equals(kind) && !Boolean.TRUE.equals(f.inUse);
        long countdown = countdownMinutes * MINUTE;
        if (st.has("countdown_at")) {
            long end = st.getLong("countdown_at") + countdown;
            if (now >= end) return ready(kind, f, "deadline");
            return quiet ? ready(kind, f, "not_in_use") : new JSONObject().put("decision", COUNTDOWN).put("until", iso(end));
        }
        long deadline = deadline(st, now, f.overdue);
        if (now >= deadline - countdown) {
            return quiet ? ready(kind, f, "not_in_use")
                    : new JSONObject().put("decision", COUNTDOWN).put("until", iso(now + countdown));
        }
        int left = Math.max(0, maxSnoozes - st.optInt("snoozes", 0));
        long until = st.optLong("until", 0);
        if (now < until) {
            return new JSONObject().put("decision", SNOOZED).put("until", iso(until)).put("snoozes_left", left).put("deadline", iso(deadline));
        }
        if (quiet) return ready(kind, f, "not_in_use");
        return new JSONObject().put("decision", ASK).put("snoozes_left", left).put("deadline", iso(deadline));
    }

    private JSONObject ready(String kind, Facts f, String why) {
        boolean low = !Boolean.TRUE.equals(f.charging) && f.battery != null && f.battery < restartMinBattery;
        if (RESTART.equals(kind) && low) return new JSONObject().put("decision", NEEDS_POWER).put("percent", restartMinBattery);
        return new JSONObject().put("decision", GO).put("why", why);
    }

    public static boolean goes(JSONObject d) {
        return GO.equals(d.optString("decision"));
    }

    /**
     * What <b>Later</b> offers now, with the end of each: only what ends before the countdown would
     * begin, and nothing once every snooze is used. {@code minuteOfDay} is the device's local time.
     */
    public Map<String, Long> later(JSONObject state, long now, int minuteOfDay) {
        JSONObject st = new JSONObject(state.toString());
        settle(st, now);
        Map<String, Long> out = new LinkedHashMap<>();
        if (st.optInt("snoozes", 0) >= maxSnoozes || st.has("countdown_at")) return out;
        long latest = deadline(st, now, false) - countdownMinutes * MINUTE;
        offer(out, ONE_HOUR, now + 60 * MINUTE, latest);
        offer(out, FOUR_HOURS, now + 240 * MINUTE, latest);
        offer(out, TOMORROW, now + (DAY - minuteOfDay + MORNING) * MINUTE, latest);
        return out;
    }

    private static void offer(Map<String, Long> out, String name, long until, long latest) {
        if (until <= latest) out.put(name, until);
    }

    /** A line for a setting's report detail, or null when it goes. */
    public String detail(JSONObject d) {
        switch (d.optString("decision")) {
            case ASK:
                return "waiting for the person (can be put off " + d.optInt("snoozes_left") + " more times; goes ahead by "
                        + d.optString("deadline") + " at the latest)";
            case SNOOZED:
                return "put off by the person until " + d.optString("until") + " (" + d.optInt("snoozes_left")
                        + " more times; goes ahead by " + d.optString("deadline") + " at the latest)";
            case COUNTDOWN:
                return "the person was warned: goes ahead at " + d.optString("until");
            case NEEDS_POWER:
                return "waits for the charger or " + d.optInt("percent") + "% battery";
            default:
                return null;
        }
    }

    private static String iso(long ms) {
        return Instant.ofEpochMilli(ms).toString();
    }
}
