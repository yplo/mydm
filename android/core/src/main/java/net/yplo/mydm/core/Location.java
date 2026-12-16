// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Location reports (docs/contracts/v1.md §42): the {@code mdm.location@1} setting, the report
 * JSON sent to {@code POST /device/v1/locations}, the offline queue and when the next report is
 * due. Plain logic with no Android calls, so the JVM tests cover it.
 */
public final class Location {
    /** Reports kept while offline; the oldest go first (the server's {@code MAX_QUEUED}). */
    public static final int MAX_QUEUED = 2000;
    /** Reports per call (the server's {@code MAX_PER_CALL}). */
    public static final int BATCH = 500;
    public static final List<String> TRIGGERS = Arrays.asList(
            "scheduled", "movement", "network_change", "shutdown", "last_gasp", "lost_mode", "command", "boot");

    private Location() {
    }

    /** The {@code mdm.location@1} setting, with the schema's defaults and limits. */
    public static final class Setting {
        public final int intervalMinutes;
        public final int minDistanceM;
        public final boolean reportOnShutdown;
        public final int lastGaspBatteryPercent;
        public final boolean gps;
        public final boolean network;
        public final boolean wifi;
        public final boolean showIndicator;

        private Setting(JSONObject v) {
            intervalMinutes = clamp(v.optInt("interval_minutes", 15), 5, 1440);
            minDistanceM = clamp(v.optInt("min_distance_m", 100), 0, 10000);
            reportOnShutdown = v.optBoolean("report_on_shutdown", true);
            lastGaspBatteryPercent = clamp(v.optInt("last_gasp_battery_percent", 5), 0, 50);
            JSONArray src = v.optJSONArray("sources");
            if (src == null) {
                gps = network = wifi = true;
            } else {
                boolean g = false, n = false, w = false;
                for (int i = 0; i < src.length(); i++) {
                    String s = src.optString(i, "");
                    g |= "gps".equals(s);
                    n |= "network".equals(s);
                    w |= "wifi".equals(s);
                }
                gps = g;
                network = n;
                wifi = w;
            }
            showIndicator = v.optBoolean("show_indicator", true);
        }

        /** Null when the setting is absent or turned off. */
        public static Setting from(JSONObject v) {
            if (v == null || !v.optBoolean("enabled", true)) return null;
            return new Setting(v);
        }

        /** The setting lost mode uses when none is assigned: every source, the defaults. */
        public static Setting lostModeDefault() {
            return new Setting(new JSONObject());
        }
    }

    /** A report being built. */
    public static final class Report {
        private final JSONObject j = new JSONObject();

        private Report(Instant at, String trigger) {
            if (!TRIGGERS.contains(trigger)) throw new IllegalArgumentException("unknown trigger: " + trigger);
            j.put("at", at.toString()).put("trigger", trigger);
        }

        /** {@code altitude} may be null; {@code source} is gps, network, fused, cached or none. */
        public Report position(double lat, double lon, double accuracyM, Double altitudeM, String source) {
            j.put("lat", lat).put("lon", lon).put("accuracy_m", accuracyM);
            if (altitudeM != null) j.put("altitude_m", altitudeM.doubleValue());
            if (source != null) j.put("source", source);
            return this;
        }

        /** The connected network; Android's quotes around the SSID and upper-case BSSIDs are fixed. */
        public Report wifi(String bssid, String ssid, JSONArray visible) {
            JSONObject w = new JSONObject();
            String b = bssid(bssid);
            if (b != null) w.put("bssid", b);
            if (ssid != null) {
                String s = ssid;
                if (s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) s = s.substring(1, s.length() - 1);
                if (!s.isEmpty() && !"<unknown ssid>".equals(s)) w.put("ssid", s);
            }
            if (visible != null && visible.length() > 0) {
                JSONArray v = new JSONArray();
                for (int i = 0; i < visible.length() && v.length() < 50; i++) {
                    String vb = bssid(visible.optString(i, null));
                    if (vb != null) v.put(vb);
                }
                if (v.length() > 0) w.put("visible", v);
            }
            if (w.length() > 0) j.put("wifi", w);
            return this;
        }

        public Report battery(int percent) {
            if (percent >= 0 && percent <= 100) j.put("battery_percent", percent);
            return this;
        }

        public Report command(String id) {
            if (id != null) j.put("command_id", id);
            return this;
        }

        public JSONObject json() {
            return new JSONObject(j.toString());
        }
    }

    public static Report report(Instant at, String trigger) {
        return new Report(at, trigger);
    }

    /** Lower-case {@code aa:bb:cc:dd:ee:ff}, or null for a missing or placeholder BSSID. */
    static String bssid(String s) {
        if (s == null) return null;
        String b = s.trim().toLowerCase(Locale.ROOT);
        if (!b.matches("[0-9a-f]{2}(:[0-9a-f]{2}){5}") || "02:00:00:00:00:00".equals(b)) return null;
        return b;
    }

    // The queue lives in the agent's state as {"queue": [report, ...]}, oldest first.

    public static void enqueue(JSONObject state, JSONObject report) {
        JSONArray q = state.optJSONArray("queue");
        if (q == null) {
            q = new JSONArray();
            state.put("queue", q);
        }
        q.put(report);
        if (q.length() > MAX_QUEUED) {
            JSONArray kept = new JSONArray();
            for (int i = q.length() - MAX_QUEUED; i < q.length(); i++) kept.put(q.get(i));
            state.put("queue", kept);
        }
    }

    public static int queued(JSONObject state) {
        JSONArray q = state.optJSONArray("queue");
        return q == null ? 0 : q.length();
    }

    /** The next reports to send, oldest first, at most {@link #BATCH}. */
    public static JSONArray batch(JSONObject state) {
        JSONArray q = state.optJSONArray("queue");
        JSONArray b = new JSONArray();
        if (q == null) return b;
        for (int i = 0; i < q.length() && i < BATCH; i++) b.put(q.get(i));
        return b;
    }

    /** Drop the first {@code n} reports after the server took them (or refused them for good). */
    public static void sent(JSONObject state, int n) {
        JSONArray q = state.optJSONArray("queue");
        if (q == null) return;
        JSONArray kept = new JSONArray();
        for (int i = Math.max(0, n); i < q.length(); i++) kept.put(q.get(i));
        state.put("queue", kept);
    }

    /**
     * Whether a report is due: "scheduled" when the interval has passed since the last one (or
     * there never was one), "movement" when the fix is at least {@code min_distance_m} from the
     * last report's, otherwise null. NaN coordinates mean no fix.
     */
    public static String due(Setting s, JSONObject state, long nowMs, double lat, double lon) {
        if (s == null) return null;
        if (!state.has("last_ms")) return "scheduled";
        long last = state.optLong("last_ms", 0);
        if (nowMs - last >= s.intervalMinutes * 60_000L || nowMs < last) return "scheduled";
        if (s.minDistanceM > 0 && !Double.isNaN(lat) && !Double.isNaN(lon) && state.has("last_lat")) {
            double d = distanceM(state.optDouble("last_lat", 0), state.optDouble("last_lon", 0), lat, lon);
            if (d >= s.minDistanceM) return "movement";
        }
        return null;
    }

    /**
     * Whether the phone is on another network than at the last network report. Android tells a new
     * listener about the network that is already there, so without this every registration would
     * look like a change. {@code handle} is the active network's, 0 for none.
     */
    public static boolean networkChanged(JSONObject state, long handle) {
        return handle != 0 && handle != state.optLong("network_id", 0);
    }

    /** Note the network a {@code network_change} report was made on. */
    public static void networkReported(JSONObject state, long handle) {
        state.put("network_id", handle);
    }

    /**
     * Whether the alarm set for {@code alarm_at} still stands (elapsed time). Android delivers it
     * late, so one that is overdue by less than an interval is kept: setting it again at each
     * policy apply or fix would put it off for ever. The alarm itself and a boot clear the time.
     */
    public static boolean alarmStands(JSONObject state, long nowMs, long everyMs) {
        long at = state.optLong("alarm_at", 0);
        return at > 0 && at > nowMs - everyMs && at <= nowMs + everyMs;
    }

    /** Note a report made now; NaN coordinates keep the last known position. */
    public static void reported(JSONObject state, long nowMs, double lat, double lon) {
        state.put("last_ms", nowMs);
        if (!Double.isNaN(lat) && !Double.isNaN(lon)) state.put("last_lat", lat).put("last_lon", lon);
    }

    /** Great-circle distance in metres (haversine). */
    public static double distanceM(double lat1, double lon1, double lat2, double lon2) {
        double r = 6_371_000.0;
        double p1 = Math.toRadians(lat1), p2 = Math.toRadians(lat2);
        double dp = p2 - p1, dl = Math.toRadians(lon2 - lon1);
        double a = Math.sin(dp / 2) * Math.sin(dp / 2) + Math.cos(p1) * Math.cos(p2) * Math.sin(dl / 2) * Math.sin(dl / 2);
        return 2 * r * Math.asin(Math.min(1, Math.sqrt(a)));
    }

    private static int clamp(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
    }
}
