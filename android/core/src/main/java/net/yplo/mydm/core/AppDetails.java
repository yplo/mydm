// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * How the App Store's apps are described ({@code POST /device/v1/store/details}, contract §25;
 * docs/design/app-lifecycle-and-internal-app-store.md, "Descriptions on devices"): publisher,
 * category, description and website by catalogue app ({@code mdm.app_id}). The twin of the desktop
 * agent's {@code store_details.rs}. For display only: nothing is decided from these texts.
 *
 * <p>Held as {@code {tried_at, failed, asked: [id], apps: {id: details}}}.
 */
public final class AppDetails {
    /** Most apps one request names. */
    public static final int MAX_ASKED = 200;
    public static final int MAX_DESCRIPTION = 4000;
    static final int MAX_APPS = 1000;
    /** Most text kept, in characters. */
    static final int MAX_KEPT = 1024 * 1024;
    static final long EVERY_MS = 4 * 3600_000L;
    static final long AGAIN_MS = 5 * 60_000L;

    public final String publisher;
    public final String category;
    public final String description;
    public final String website;

    private AppDetails(JSONObject d) {
        publisher = clean(d.optString("publisher", null), 100);
        category = clean(d.optString("category", null), 60);
        description = clean(d.optString("description", null), MAX_DESCRIPTION);
        String w = clean(d.optString("website", null), 300);
        website = w != null && w.matches("https://[^\\s/]+(/\\S*)?") ? w : null;
    }

    /** What is held about an app; every text is null when nothing is. */
    public static AppDetails of(JSONObject held, String appId) {
        JSONObject apps = held.optJSONObject("apps");
        JSONObject d = apps == null || appId == null ? null : apps.optJSONObject(appId);
        return new AppDetails(d == null ? new JSONObject() : d);
    }

    /** Plain text without control characters but line breaks; null when nothing is left. */
    static String clean(String t, int max) {
        if (t == null) return null;
        String s = t.replaceAll("[\\p{Cntrl}&&[^\n]]", "").trim();
        if (s.codePointCount(0, s.length()) > max) s = s.substring(0, s.offsetByCodePoints(0, max - 1)).trim() + "…";
        return s.isEmpty() ? null : s;
    }

    /**
     * Whether to ask the server now: at once for an app that was never asked for, else every four
     * hours, and five minutes after an attempt that failed.
     */
    public static boolean due(JSONObject held, Set<String> wanted, long now) {
        if (wanted.isEmpty()) return false;
        long tried = held.optLong("tried_at", 0);
        // Never, or the clock was set back.
        if (tried == 0 || tried > now) return true;
        if (held.optBoolean("failed")) return now >= tried + AGAIN_MS;
        return !asked(held).containsAll(wanted) || now >= tried + EVERY_MS;
    }

    private static List<String> asked(JSONObject held) {
        List<String> out = new ArrayList<>();
        JSONArray a = held.optJSONArray("asked");
        for (int i = 0; a != null && i < a.length(); i++) out.add(a.optString(i));
        return out;
    }

    /** What to post, each for at most {@link #MAX_ASKED} apps. */
    public static List<JSONObject> requests(JSONObject held, Set<String> wanted) {
        List<JSONObject> out = new ArrayList<>();
        JSONObject have = held.optJSONObject("apps");
        JSONArray apps = null;
        int n = 0;
        for (String id : wanted) {
            if (n >= MAX_APPS) break;
            if (n++ % MAX_ASKED == 0) {
                apps = new JSONArray();
                out.add(new JSONObject().put("apps", apps));
            }
            JSONObject a = new JSONObject().put("app_id", id);
            JSONObject d = have == null ? null : have.optJSONObject(id);
            if (d != null && !d.optString("hash").isEmpty()) a.put("hash", d.optString("hash"));
            apps.put(a);
        }
        return out;
    }

    /**
     * What to hold after these answers to {@link #requests}. No answers (null): the server didn't
     * give any, and what is held stays. An older server's 404 is an empty list.
     */
    public static JSONObject held(JSONObject was, Set<String> wanted, List<JSONObject> answers, long now) {
        JSONObject out = new JSONObject().put("tried_at", now).put("failed", answers == null);
        JSONObject had = was.optJSONObject("apps");
        if (had == null) had = new JSONObject();
        if (answers == null || answers.isEmpty()) {
            JSONArray before = was.optJSONArray("asked");
            return out.put("apps", had)
                    .put("asked", answers == null ? (before == null ? new JSONArray() : before) : new JSONArray(wanted));
        }
        JSONObject apps = new JSONObject();
        int kept = 0;
        for (JSONObject a : answers) {
            List<JSONObject> got = new ArrayList<>();
            JSONArray list = a.optJSONArray("apps");
            for (int i = 0; list != null && i < list.length(); i++) if (list.optJSONObject(i) != null) got.add(list.optJSONObject(i));
            JSONArray same = a.optJSONArray("unchanged");
            for (int i = 0; same != null && i < same.length(); i++) {
                JSONObject d = had.optJSONObject(same.optString(i));
                if (d != null) got.add(d);
            }
            for (JSONObject d : got) {
                String id = d.optString("app_id");
                kept += d.toString().length();
                if (wanted.contains(id) && kept <= MAX_KEPT) apps.put(id, d);
            }
        }
        return out.put("apps", apps).put("asked", new JSONArray(wanted));
    }
}
