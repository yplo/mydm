// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * {@code android.app_control@1} (PLAN.md, "Application allow and block lists (app control)"):
 * the merge of every held app control setting and the decision for one app. Mirrors
 * {@code mdm_core::app_control} for Android packages: the strictest mode wins (an unknown mode
 * counts as off), allow and block entries are unioned, a block entry always beats an allow entry,
 * system apps and the agent itself are never blocked, and an allow list needs the package's
 * signing certificate to match, or (entries of kind {@code origin}) that this agent or Google Play
 * installed it. Kept free of Android APIs so it is JVM-tested.
 */
public final class AppControl {
    private AppControl() {}

    public static final String TYPE = "android.app_control";
    public static final int MINUTES_TRAIN_MIN = 60;
    public static final int MINUTES_TRAIN_MAX = 30 * 1440;
    public static final int MINUTES_ALLOW_MAX = 90 * 1440;
    public static final int MINUTES_SUSPEND_MAX = 7 * 1440;

    /** Modes in order of strictness. */
    public static int rank(String mode) {
        switch (mode == null ? "" : mode) {
            case "train":
                return 1;
            case "audit":
                return 2;
            case "enforce":
                return 3;
            default:
                return 0; // off, or a mode this agent doesn't know: never enforced
        }
    }

    public static String modeOf(int rank) {
        return rank == 3 ? "enforce" : rank == 2 ? "audit" : rank == 1 ? "train" : "off";
    }

    /** How an app got onto the device: {@code mdm}, {@code store} or {@code other}. */
    public static final class Origin {
        public final String channel;
        /** The catalog app this agent installed it for; null = not known. */
        public final String appId;

        public Origin(String channel, String appId) {
            this.channel = channel;
            this.appId = appId;
        }

        /**
         * From the package that started the install ({@code by}; null = preinstalled or not known):
         * {@code own} is the agent, {@code store} Google Play (null where it isn't a system app).
         */
        public static Origin of(String by, String own, String store, String catalogApp) {
            if (by == null) return null;
            if (by.equals(own)) return new Origin("mdm", catalogApp);
            return new Origin(by.equals(store) ? "store" : "other", null);
        }

        public JSONObject json() {
            JSONObject o = new JSONObject().put("channel", channel);
            if (appId != null) o.put("app_id", appId);
            return o;
        }
    }

    /**
     * One list entry for Android: package name and (for allow entries) certificate, or who
     * installed it ({@code channel}; allow entries only).
     */
    public static final class Entry {
        public final String id;
        public final String name;
        public final boolean block;
        public final String pkg;
        /** Lower-case hex SHA-256 of the signing certificate; null = any (block entries only). */
        public final String cert;
        /** {@code mdm} (with {@code appId}) or {@code store} (with {@code pkg}); null = by signer. */
        public final String channel;
        public final String appId;

        Entry(String id, String name, boolean block, String pkg, String cert, String channel, String appId) {
            this.id = id;
            this.name = name;
            this.block = block;
            this.pkg = pkg;
            this.cert = cert;
            this.channel = channel;
            this.appId = appId;
        }

        public boolean matches(String pkg, Set<String> certs, Origin origin) {
            if (channel != null) {
                if (origin == null || !channel.equals(origin.channel)) return false;
                return "mdm".equals(channel) ? appId.equalsIgnoreCase(origin.appId) : this.pkg.equals(pkg);
            }
            if (!this.pkg.equals(pkg)) return false;
            return cert == null || (certs != null && certs.contains(cert));
        }
    }

    /** The merged settings. */
    public static final class Effective {
        public String mode = "off";
        public boolean allowList;
        public final List<Entry> allow = new ArrayList<>();
        public final List<Entry> block = new ArrayList<>();
        public String blockAction = "suspend";
        public boolean allowInstallSources;
        public boolean exceptionsAllowed = true;
        public final Set<String> userStyles = new LinkedHashSet<>();
        public String message;
        public final Set<Integer> durations = new java.util.TreeSet<>();
        /** Latest end of a policy training run, epoch millis (0 = none), and the mode after it. */
        public long trainingUntil;
        public String afterTraining = "off";
    }

    /** The verdict for one app. */
    public static final class Verdict {
        public final boolean block;
        /** built_in, allowed, blocked, not_listed, unrestricted, exception */
        public final String reason;
        public final String entry;

        Verdict(boolean block, String reason, String entry) {
            this.block = block;
            this.reason = reason;
            this.entry = entry;
        }
    }

    static long parseTime(String s) {
        if (s == null || s.isEmpty()) return 0;
        try {
            return java.time.Instant.parse(s).toEpochMilli();
        } catch (RuntimeException e) {
            return 0;
        }
    }

    /** A setting's mode at {@code now}: a policy training run ends by itself. */
    public static String modeAt(JSONObject value, long now) {
        String mode = value.optString("mode", "off");
        if (!"train".equals(mode)) return rank(mode) == 0 ? "off" : mode;
        JSONObject t = value.optJSONObject("training");
        long started = t == null ? 0 : parseTime(t.optString("started_at", ""));
        int days = t == null ? 14 : Math.max(1, Math.min(90, t.optInt("duration_days", 14)));
        if (started > 0 && now >= started + days * 86_400_000L) {
            return "audit".equals(t.optString("then", "audit")) ? "audit" : "off";
        }
        return "train";
    }

    public static Effective merge(List<JSONObject> values, long now) {
        Effective e = new Effective();
        int best = 0;
        boolean first = true;
        Set<String> seenAllow = new LinkedHashSet<>();
        Set<String> seenBlock = new LinkedHashSet<>();
        for (JSONObject v : values) {
            String mode = modeAt(v, now);
            int r = rank(mode);
            if (r == 0) continue;
            if (r == 1) {
                JSONObject t = v.optJSONObject("training");
                long started = t == null ? 0 : parseTime(t.optString("started_at", ""));
                int days = t == null ? 14 : Math.max(1, Math.min(90, t.optInt("duration_days", 14)));
                long until = started == 0 ? 0 : started + days * 86_400_000L;
                if (until > e.trainingUntil) {
                    e.trainingUntil = until;
                    e.afterTraining = t == null ? "audit" : t.optString("then", "audit");
                }
            }
            best = Math.max(best, r);
            if ("allow".equals(v.optString("list_kind", "block"))) e.allowList = true;
            addEntries(v.optJSONArray("entries"), false, e, seenAllow, seenBlock);
            addEntries(v.optJSONArray("always_allow"), true, e, seenAllow, seenBlock);
            String action = v.optString("block_action", "suspend");
            if (!"suspend".equals(action) && ("hide".equals(action) || "uninstall".equals(action))) e.blockAction = action;
            e.allowInstallSources |= v.optBoolean("allow_install_sources", false);
            e.exceptionsAllowed &= v.optBoolean("exceptions_allowed", true);
            JSONObject n = v.optJSONObject("notify");
            JSONArray styles = n == null ? null : n.optJSONArray("user_style");
            if (styles == null) {
                e.userStyles.add("notification");
                e.userStyles.add("tray");
            } else {
                for (int i = 0; i < styles.length(); i++) {
                    String s = styles.optString(i, "");
                    if (s.equals("notification") || s.equals("dialog") || s.equals("tray")) e.userStyles.add(s);
                }
            }
            if (first && n != null && !n.optString("message", "").isEmpty()) e.message = n.optString("message");
            JSONArray d = v.optJSONArray("request_durations_minutes");
            if (d == null) {
                e.durations.add(60);
                e.durations.add(1440);
                e.durations.add(10080);
            } else {
                for (int i = 0; i < d.length(); i++) {
                    int m = d.optInt(i, 0);
                    if (m > 0 && m <= MINUTES_ALLOW_MAX) e.durations.add(m);
                }
            }
            first = false;
        }
        e.mode = modeOf(best);
        return e;
    }

    private static void addEntries(JSONArray arr, boolean alwaysAllow, Effective e, Set<String> seenAllow, Set<String> seenBlock) {
        if (arr == null) return;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null) continue;
            JSONObject m = o.optJSONObject("match");
            if (m == null) continue;
            if ("origin".equals(m.optString("kind"))) {
                addOrigin(o, m, alwaysAllow, e, seenAllow);
                continue;
            }
            if (!"android_package".equals(m.optString("kind"))) continue;
            String pkg = m.optString("package", "");
            if (pkg.isEmpty()) continue;
            String cert = m.optString("signing_cert_sha256", "");
            cert = cert.isEmpty() ? null : cert.toLowerCase(Locale.ROOT);
            boolean block = !alwaysAllow && "block".equals(o.optString("action", "allow"));
            if (!block && cert == null) continue; // an allow entry without its certificate means nothing
            if (!block && !alwaysAllow && !"allow".equals(o.optString("action", "allow"))) continue;
            Entry en = new Entry(o.optString("id", pkg), o.optString("name", pkg), block, pkg, cert, null, null);
            String key = pkg + "|" + cert + "|" + en.id;
            if (block) {
                if (seenBlock.add(key)) e.block.add(en);
            } else if (seenAllow.add(key)) {
                e.allow.add(en);
            }
        }
    }

    /** An entry by install origin. It only allows; one this agent can't read means nothing. */
    private static void addOrigin(JSONObject o, JSONObject m, boolean alwaysAllow, Effective e, Set<String> seen) {
        if (!alwaysAllow && !"allow".equals(o.optString("action", "allow"))) return;
        String app = m.optString("app_id", "");
        String channel = m.optString("channel", "mdm");
        String pkg = m.optString("package", "");
        if (app.isEmpty() || !("mdm".equals(channel) || ("store".equals(channel) && !pkg.isEmpty()))) return;
        String id = o.optString("id", app);
        if (seen.add("origin|" + channel + "|" + app + "|" + pkg + "|" + id)) {
            e.allow.add(new Entry(id, o.optString("name", app), false, pkg, null, channel, app));
        }
    }

    /**
     * The decision for one installed app (ignoring the mode). {@code system}: a system app the
     * device needs; {@code ours}: the agent itself; {@code exception}: an approved request covers it;
     * {@code origin}: who installed it, null = not known.
     */
    public static Verdict decide(Effective e, String pkg, Set<String> certs, Origin origin, boolean system, boolean ours, boolean exception) {
        if (system || ours) return new Verdict(false, "built_in", null);
        if (exception) return new Verdict(false, "exception", null);
        for (Entry b : e.block) if (b.matches(pkg, certs, origin)) return new Verdict(true, "blocked", b.id);
        for (Entry a : e.allow) if (a.matches(pkg, certs, origin)) return new Verdict(false, "allowed", a.id);
        if (!e.allowList) return new Verdict(false, "unrestricted", null);
        return new Verdict(true, "not_listed", null);
    }

    public static int clampTrainMinutes(int m) {
        if (m <= 0) return 0;
        return Math.max(MINUTES_TRAIN_MIN, Math.min(MINUTES_TRAIN_MAX, m));
    }
}
