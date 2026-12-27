// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * The app store's history: what was installed, updated and removed here in the last year, and what
 * didn't work. The Android twin of the desktop agent's {@code store_history}
 * (docs/contracts/v1.md §72; docs/design/app-lifecycle-and-internal-app-store.md, "History").
 *
 * <p>The versions found now are compared with those kept from the last look, so it also has apps
 * that Google Play updated or that a person removed. What was there before the first look is no
 * entry. Only apps a policy names are in it; it never says who asked for one, and it stays on the
 * device. Pure Java so it is tested on the JVM.
 */
public final class InstallHistory {
    /** How far back the history goes. */
    public static final int DAYS = 365;
    /** Most entries kept, so an app that changes all the time can't fill the storage. */
    static final int MAX_ENTRIES = 2000;

    public static final String INSTALLED = "installed";
    public static final String UPDATED = "updated";
    public static final String REMOVED = "removed";
    public static final String FAILED = "failed";

    private InstallHistory() {}

    /** An app a policy names, as it is on the device now. */
    public static final class App {
        final String pkg;
        final String name;
        final boolean required;
        final long code;
        final String version;

        /** {@code code}: the installed versionCode, -1 when it isn't installed; {@code version}: its name. */
        public App(String pkg, String name, boolean required, long code, String version) {
            this.pkg = pkg;
            this.name = name == null || name.isEmpty() ? pkg : name;
            this.required = required;
            this.code = code;
            this.version = version == null || version.isEmpty() ? String.valueOf(code) : version;
        }
    }

    /** One change, for the store. */
    public static final class Entry {
        public final Instant at;
        public final String action;
        public final String pkg;
        public final String name;
        /** The version installed, removed or tried; null when unknown. */
        public final String version;
        /** The version there was before an update, or null. */
        public final String from;
        public final String detail;
        /** The policy asks for it: nobody chose it in the store. */
        public final boolean required;

        private Entry(JSONObject e) {
            at = Instant.parse(e.getString("at"));
            action = e.getString("action");
            pkg = e.getString("id");
            name = e.optString("name", pkg);
            version = e.optString("version", null);
            from = e.optString("from_version", null);
            detail = e.optString("detail", null);
            required = e.optBoolean("required", false);
        }

        /** "24.08 → 24.09" for an update, else the version it is about; empty when unknown. */
        public String versions() {
            if (version == null) return "";
            return UPDATED.equals(action) && from != null ? from + " → " + version : version;
        }
    }

    /**
     * Compares the apps with the last look, adds what changed and drops what is older than a year.
     * True when {@code book} changed and has to be saved.
     */
    public static boolean look(JSONObject book, List<App> apps, Instant now) {
        String was = book.toString();
        JSONObject known = object(book, "known");
        Set<String> named = new HashSet<>();
        for (App a : apps) {
            if (!named.add(a.pkg)) continue; // two settings may name one app
            JSONObject k = known.optJSONObject(a.pkg);
            // An app that is gone has no label: the name it had says more than its package.
            String name = a.name.equals(a.pkg) && k != null ? k.optString("name", a.name) : a.name;
            if (k != null) {
                long old = k.optLong("code", -1);
                String before = k.optString("version", null);
                if (old < 0 && a.code >= 0) {
                    add(book, entry(now, INSTALLED, a.pkg, name, a.version, null, null, a.required));
                } else if (old >= 0 && a.code < 0) {
                    add(book, entry(now, REMOVED, a.pkg, name, before, null, null, a.required));
                } else if (old != a.code) {
                    add(book, entry(now, UPDATED, a.pkg, name, a.version, before, null, a.required));
                }
            }
            JSONObject n = new JSONObject().put("name", name).put("code", a.code);
            if (a.code >= 0) n.put("version", a.version);
            known.put(a.pkg, n);
        }
        // Apps no policy names any more stay installed on Android, and are no longer MyDM's to tell of.
        for (String pkg : new ArrayList<>(known.keySet())) if (!named.contains(pkg)) known.remove(pkg);
        prune(book, now);
        return !book.toString().equals(was);
    }

    /**
     * An install or update that didn't work. A required app is tried again in every round: the same
     * failure is one entry. {@code asked}: the person chose it in the store, so each try counts.
     */
    public static void failed(JSONObject book, String pkg, String name, String version, String why, boolean asked, Instant now) {
        JSONObject e = entry(now, FAILED, pkg, name == null || name.isEmpty() ? pkg : name, version, null, clean(why), !asked);
        if (!asked) {
            JSONObject last = last(book, pkg);
            if (last != null && FAILED.equals(last.optString("action"))
                    && last.optString("version", "").equals(e.optString("version", ""))) {
                // Tried again: the reason is the one of the last try.
                if (e.has("detail")) last.put("detail", e.getString("detail"));
                return;
            }
        }
        add(book, e);
        prune(book, now);
    }

    /** The last year, newest first. Without {@code required}, only what people chose in the store. */
    public static List<Entry> list(JSONObject book, String query, boolean required, Instant now) {
        List<Entry> out = new ArrayList<>();
        JSONArray all = book.optJSONArray("entries");
        Instant since = now.minus(Duration.ofDays(DAYS));
        for (int i = all == null ? -1 : all.length() - 1; i >= 0; i--) {
            Entry e;
            try {
                e = new Entry(all.getJSONObject(i));
            } catch (RuntimeException unreadable) {
                continue;
            }
            if (e.at.isBefore(since) || e.required && !required || !matches(query, e)) continue;
            out.add(e);
        }
        out.sort((a, b) -> b.at.compareTo(a.at)); // stable: the same moment stays newest first
        return out;
    }

    /**
     * The failed install or update that is the last thing that happened to {@code pkg}, when it was
     * of the version the policy wants now ({@code code}, as {@link #failed} got it); else null.
     */
    public static Entry lastFailure(JSONObject book, String pkg, long code) {
        JSONObject e = last(book, pkg);
        if (e == null || !FAILED.equals(e.optString("action"))) return null;
        if (!e.optString("version", "").equals(code > 0 ? String.valueOf(code) : "")) return null;
        try {
            return new Entry(e);
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    private static boolean matches(String query, Entry e) {
        if (query == null) return true;
        String in = (e.name + " " + e.pkg + " " + (e.version == null ? "" : e.version)).toLowerCase(Locale.ROOT);
        for (String w : query.trim().toLowerCase(Locale.ROOT).split("\\s+")) if (!in.contains(w)) return false;
        return true;
    }

    private static JSONObject entry(Instant at, String action, String pkg, String name, String version, String from, String detail, boolean required) {
        JSONObject e = new JSONObject().put("at", at.toString()).put("action", action).put("id", pkg).put("name", name);
        if (version != null) e.put("version", version);
        if (from != null) e.put("from_version", from);
        if (detail != null) e.put("detail", detail);
        if (required) e.put("required", true);
        return e;
    }

    private static String clean(String why) {
        if (why == null) return null;
        String t = why.replaceAll("\\p{Cntrl}+", " ").trim();
        return t.isEmpty() ? null : t.substring(0, t.offsetByCodePoints(0, Math.min(200, t.codePointCount(0, t.length()))));
    }

    private static JSONObject object(JSONObject o, String key) {
        JSONObject x = o.optJSONObject(key);
        if (x == null) o.put(key, x = new JSONObject());
        return x;
    }

    private static JSONObject last(JSONObject book, String pkg) {
        JSONArray all = book.optJSONArray("entries");
        for (int i = all == null ? -1 : all.length() - 1; i >= 0; i--) {
            JSONObject e = all.optJSONObject(i);
            if (e != null && pkg.equals(e.optString("id"))) return e;
        }
        return null;
    }

    private static void add(JSONObject book, JSONObject entry) {
        JSONArray all = book.optJSONArray("entries");
        if (all == null) book.put("entries", all = new JSONArray());
        all.put(entry);
    }

    private static void prune(JSONObject book, Instant now) {
        JSONArray all = book.optJSONArray("entries");
        if (all == null) return;
        Instant since = now.minus(Duration.ofDays(DAYS));
        JSONArray keep = new JSONArray();
        for (int i = Math.max(0, all.length() - MAX_ENTRIES); i < all.length(); i++) {
            JSONObject e = all.optJSONObject(i);
            try {
                if (e != null && !Instant.parse(e.getString("at")).isBefore(since)) keep.put(e);
            } catch (RuntimeException unreadable) {
                // dropped
            }
        }
        if (keep.length() != all.length()) book.put("entries", keep);
    }
}
