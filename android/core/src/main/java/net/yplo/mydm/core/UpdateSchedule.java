// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

/**
 * {@code mdm.update_schedule@1}: business hours, maintenance windows, activity holds and deferral
 * limits (docs/design/business-hours-and-activity-aware-updates.md). The twin of
 * {@code mdm_core::update_schedule}; both are checked against
 * {@code schema/test-vectors/update-schedule.json}.
 */
public final class UpdateSchedule {
    public static final String SETTING_NAME = "mdm.update_schedule";
    public static final long FORGET_AFTER_MS = 30L * 24 * 3600 * 1000;
    private static final int DAY = 1440;
    private static final int WEEK = 7 * DAY;
    private static final String[] DAYS = {"mon", "tue", "wed", "thu", "fri", "sat", "sun"};

    /** A weekly window: days it starts on (0 = Monday), start and end in minutes after midnight. */
    static final class Window {
        final boolean[] days = new boolean[7];
        int start;
        int end;

        int length() {
            return end > start ? end - start : DAY - start + end;
        }

        boolean contains(int m) {
            m = ((m % WEEK) + WEEK) % WEEK;
            for (int d = 0; d < 7; d++) {
                if (!days[d]) continue;
                int off = ((m - (d * DAY + start)) % WEEK + WEEK) % WEEK;
                if (off < length()) return true;
            }
            return false;
        }

        static Window parse(JSONObject v) {
            if (v == null) return null;
            JSONArray ds = v.optJSONArray("days");
            if (ds == null) return null;
            Window w = new Window();
            boolean any = false;
            for (int i = 0; i < ds.length(); i++) {
                int idx = java.util.Arrays.asList(DAYS).indexOf(ds.optString(i));
                if (idx < 0) return null;
                w.days[idx] = true;
                any = true;
            }
            Integer s = hhmm(v.optString("start", null)), e = hhmm(v.optString("end", null));
            if (!any || s == null || e == null) return null;
            w.start = s;
            w.end = e;
            return w;
        }
    }

    static Integer hhmm(String s) {
        if (s == null) return null;
        String[] p = s.split(":");
        if (p.length != 2) return null;
        try {
            int h = Integer.parseInt(p[0]), m = Integer.parseInt(p[1]);
            return h >= 0 && h < 24 && m >= 0 && m < 60 ? h * 60 + m : null;
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    final List<Window> businessHours = new ArrayList<>();
    final List<Window> maintenanceWindows = new ArrayList<>();
    boolean appUpdates = true, osUpdates = true, driverUpdates = true, agentUpdates = true, restarts = true;
    int userActiveMinutes = 10;
    boolean fullscreen = true, call = true, onBattery = true;
    int maxDeferralHours = 72;
    int securityMaxDeferralHours = 24;
    public boolean restartWhenAllowed;
    public int restartWarningMinutes = 15;

    public static UpdateSchedule from(JSONObject v) {
        UpdateSchedule s = new UpdateSchedule();
        if (v == null) return s;
        windows(v.optJSONArray("business_hours"), s.businessHours);
        windows(v.optJSONArray("maintenance_windows"), s.maintenanceWindows);
        JSONObject a = v.optJSONObject("applies_to");
        if (a != null) {
            s.appUpdates = a.optBoolean("app_updates", true);
            s.osUpdates = a.optBoolean("os_updates", true);
            s.driverUpdates = a.optBoolean("driver_updates", true);
            s.agentUpdates = a.optBoolean("agent_updates", true);
            s.restarts = a.optBoolean("restarts", true);
        }
        JSONObject h = v.optJSONObject("hold_while");
        if (h != null) {
            s.userActiveMinutes = clamp(h.optLong("user_active_minutes", 10), 0, 240);
            s.fullscreen = h.optBoolean("fullscreen", true);
            s.call = h.optBoolean("call", true);
            s.onBattery = h.optBoolean("on_battery", true);
        }
        s.maxDeferralHours = clamp(v.optLong("max_deferral_hours", 72), 1, 720);
        s.securityMaxDeferralHours = clamp(v.optLong("security_max_deferral_hours", 24), 0, 168);
        s.restartWhenAllowed = "when_allowed".equals(v.optString("restart"));
        s.restartWarningMinutes = clamp(v.optLong("restart_warning_minutes", 15), 1, 120);
        return s;
    }

    private static void windows(JSONArray a, List<Window> out) {
        if (a == null) return;
        for (int i = 0; i < a.length(); i++) {
            Window w = Window.parse(a.optJSONObject(i));
            if (w != null) out.add(w);
        }
    }

    private static int clamp(long v, int lo, int hi) {
        return (int) Math.max(lo, Math.min(hi, v));
    }

    boolean covers(String kind) {
        switch (kind) {
            case "app": return appUpdates;
            case "os": return osUpdates;
            case "driver": return driverUpdates;
            case "agent": return agentUpdates;
            case "restart": return restarts;
            default: return false;
        }
    }

    /** Local time as minutes from Monday 00:00 ({@code weekday} 0 = Monday). */
    public static int weekMinute(int weekday, int hour, int minute) {
        return (weekday % 7) * DAY + Math.min(hour, 23) * 60 + Math.min(minute, 59);
    }

    /** What the device knows about its user; {@code null} = not known, which never holds. */
    public static final class Activity {
        public Long idleSecs;
        public Boolean fullscreen, call, onBattery;

        public static Activity from(JSONObject o) {
            Activity a = new Activity();
            if (o == null) return a;
            if (o.has("idle_secs")) a.idleSecs = o.getLong("idle_secs");
            if (o.has("fullscreen")) a.fullscreen = o.getBoolean("fullscreen");
            if (o.has("call")) a.call = o.getBoolean("call");
            if (o.has("on_battery")) a.onBattery = o.getBoolean("on_battery");
            return a;
        }
    }

    /**
     * The decision as JSON, the same shape as the Rust {@code Decision}: {@code {"decision":"go"}},
     * {@code {"decision":"deadline"}} or {@code {"decision":"hold","reason":…,"minutes_left":…,
     * "deadline":"…Z"}}. {@code s} null: no schedule. Times in epoch milliseconds.
     */
    public static JSONObject decide(UpdateSchedule s, String kind, boolean security, Long sinceMs, long nowMs,
                                    int localMinute, Activity act) {
        if (s == null || !s.covers(kind)) return new JSONObject().put("decision", "go");
        long limit = (security ? s.securityMaxDeferralHours : s.maxDeferralHours) * 3600_000L;
        long deadline = (sinceMs != null ? sinceMs : nowMs) + limit;
        if (deadline <= nowMs) return new JSONObject().put("decision", sinceMs != null ? "deadline" : "go");
        if (s.inBusinessHours(localMinute)) {
            return hold("business_hours", until(localMinute, true, s), deadline);
        }
        if (!s.maintenanceWindows.isEmpty() && !s.open(localMinute)) {
            return hold("outside_maintenance_window", until(localMinute, false, s), deadline);
        }
        if (s.userActiveMinutes > 0 && act.idleSecs != null && act.idleSecs < s.userActiveMinutes * 60L) {
            return hold("user_active", null, deadline);
        }
        if (s.fullscreen && Boolean.TRUE.equals(act.fullscreen)) return hold("fullscreen", null, deadline);
        if (s.call && Boolean.TRUE.equals(act.call)) return hold("call", null, deadline);
        if (s.onBattery && Boolean.TRUE.equals(act.onBattery)) return hold("on_battery", null, deadline);
        return new JSONObject().put("decision", "go");
    }

    public static boolean goes(JSONObject d) {
        return !"hold".equals(d.optString("decision"));
    }

    private boolean inBusinessHours(int m) {
        for (Window w : businessHours) if (w.contains(m)) return true;
        return false;
    }

    private boolean open(int m) {
        if (inBusinessHours(m)) return false;
        for (Window w : maintenanceWindows) if (w.contains(m)) return true;
        return false;
    }

    /** Minutes until business hours end ({@code inHours}) or a window opens, up to a week ahead. */
    private static Integer until(int now, boolean inHours, UpdateSchedule s) {
        for (int d = 1; d <= WEEK; d++) {
            boolean still = inHours ? s.inBusinessHours(now + d) : !s.open(now + d);
            if (!still) return d;
        }
        return null;
    }

    private static JSONObject hold(String reason, Integer minutesLeft, long deadlineMs) {
        JSONObject o = new JSONObject().put("decision", "hold").put("reason", reason)
                .put("deadline", Instant.ofEpochMilli(deadlineMs).toString());
        if (minutesLeft != null) o.put("minutes_left", minutesLeft);
        return o;
    }

    /** A line for a setting's report detail, e.g. "held: business hours (ends in 2 h)". */
    public static String detail(JSONObject d) {
        switch (d.optString("decision")) {
            case "deadline":
                return "held back past its deferral limit: going ahead";
            case "hold": {
                String why;
                switch (d.optString("reason")) {
                    case "business_hours": why = "business hours"; break;
                    case "outside_maintenance_window": why = "outside the maintenance window"; break;
                    case "user_active": why = "the device is in use"; break;
                    case "fullscreen": why = "a full-screen app or presentation is on"; break;
                    case "call": why = "a call is on"; break;
                    case "on_battery": why = "running on battery"; break;
                    default: why = d.optString("reason");
                }
                String ends = "";
                if (d.has("minutes_left")) {
                    int m = d.getInt("minutes_left");
                    ends = "ends in " + (m < 60 ? m + " min" : m % 60 == 0 ? (m / 60) + " h" : (m / 60) + " h " + (m % 60) + " min") + "; ";
                }
                return "held: " + why + " (" + ends + "goes ahead by " + d.optString("deadline") + " at the latest)";
            }
            default:
                return null;
        }
    }

    /**
     * Decide and remember: {@code holds} is {@code {"<kind>:<item>": {"since": ms, "seen": ms}}},
     * kept by the caller between rounds. A held item is remembered, one that goes is forgotten,
     * items not asked about for 30 days are dropped.
     */
    public static JSONObject check(JSONObject holds, UpdateSchedule s, String kind, String item, boolean security,
                                   long nowMs, int localMinute, Activity act) {
        String key = kind + ":" + item;
        JSONObject h = holds.optJSONObject(key);
        Long since = h == null ? null : h.getLong("since");
        JSONObject d = decide(s, kind, security, since, nowMs, localMinute, act);
        if (goes(d)) {
            holds.remove(key);
        } else {
            long sn = since == null || since > nowMs ? nowMs : since;
            holds.put(key, new JSONObject().put("since", sn).put("seen", nowMs));
        }
        Iterator<String> it = holds.keys();
        List<String> old = new ArrayList<>();
        while (it.hasNext()) {
            String k = it.next();
            JSONObject x = holds.optJSONObject(k);
            if (x == null || nowMs - x.optLong("seen", 0) >= FORGET_AFTER_MS) old.add(k);
        }
        for (String k : old) holds.remove(k);
        return d;
    }
}
