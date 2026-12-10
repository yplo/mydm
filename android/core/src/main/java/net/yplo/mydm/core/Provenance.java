// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Where the apps on this device came from (inventory section {@code app_provenance}, contract §24,
 * docs/design/app-provenance-tracing.md; the Rust agent's twin is provenance.rs). Each round is
 * compared with the one before: a new or updated app gets a trace, with the permissions and roles
 * it has gained since. Apps that were there at the first look say where they came from but not
 * what they gained ({@code touched} absent: nobody watched).
 */
public final class Provenance {
    public static final String SECTION = "app_provenance";
    static final int MAX_TRACES = 500;
    static final int MAX_CHANGES = 200;

    private Provenance() {}

    /** An installed app that isn't part of the system, as Android describes it. */
    public static final class App {
        public String pkg;
        public String name;
        public String version;
        public long versionCode;
        /** ISO 8601 time of the last install or update; null = not known. */
        public String installedAt;
        /** The package that started the install; null = not known. */
        public String by;
        /** SHA-256 of the signing certificate, lower-case hex; null = not read. */
        public String cert;
        /** Permissions and roles it holds now, each {@code area + "\t" + item}. */
        public Set<String> powers = new TreeSet<>();
    }

    /** The package file of an app this agent installed. */
    public static final class Apk {
        public final String path;
        public final String sha256;

        public Apk(String path, String sha256) {
            this.path = path;
            this.sha256 = sha256;
        }
    }

    /** Reads an app's package file; only asked for what this agent installed, once per version. */
    public interface ApkReader {
        /** Null when it can't be read. */
        Apk read(String pkg);
    }

    /**
     * How an app was installed, from the package that started it. {@code own} is this agent,
     * {@code play} Google Play (null where it isn't a system app), {@code installers} the system's
     * own installer screens, which people use to open an APK file.
     */
    public static String channel(String by, String own, String play, Set<String> installers) {
        if (by == null) return "unknown";
        if (by.equals(own)) return "mdm";
        if (by.equals(play)) return "store";
        if (by.equals("com.android.shell")) return "adb";
        return installers.contains(by) ? "sideload" : "other_store";
    }

    /**
     * The state after this look. {@code held} is the one before (empty at the first look) and is
     * changed in place; {@code settings} are the settings of the held policy.
     */
    public static JSONObject look(JSONObject held, List<App> apps, String own, String play, Set<String> installers,
            List<PolicyMerge.Merged> settings, ApkReader reader) {
        JSONObject before = held.optJSONObject("apps");
        boolean first = before == null;
        if (first) before = new JSONObject();
        JSONObject now = new JSONObject();
        for (App a : apps) {
            JSONObject old = before.optJSONObject(a.pkg);
            JSONObject e;
            if (old != null && old.optLong("code", -1) == a.versionCode && old.optString("by").equals(a.by == null ? "" : a.by)) {
                e = old;
            } else {
                e = new JSONObject().put("code", a.versionCode).put("by", a.by == null ? "" : a.by);
                // What it held before the update isn't this install's doing. Null: nobody watched.
                if (!first) e.put("base", old == null ? new JSONArray() : old.optJSONArray("powers"));
                e.put("trace", trace(a, channel(a.by, own, play, installers)));
            }
            e.put("powers", new JSONArray(new ArrayList<>(a.powers)));
            JSONObject t = e.getJSONObject("trace");
            JSONArray base = e.optJSONArray("base");
            if (base != null) t.put("touched", changes(strings(base), a.powers));
            if ("mdm".equals(t.getString("channel"))) own(t, a, settings, reader);
            now.put(a.pkg, e);
        }
        return held.put("apps", now);
    }

    /** The inventory section; null before the first look. */
    public static JSONObject section(JSONObject held) {
        JSONObject apps = held.optJSONObject("apps");
        if (apps == null) return null;
        // The installs somebody watched come first, then by package.
        Map<String, JSONObject> sorted = new TreeMap<>();
        for (java.util.Iterator<String> it = apps.keys(); it.hasNext(); ) {
            String pkg = it.next();
            JSONObject t = apps.getJSONObject(pkg).getJSONObject("trace");
            sorted.put((t.has("touched") ? "0" : "1") + pkg, t);
        }
        JSONArray out = new JSONArray();
        for (JSONObject t : sorted.values()) {
            if (out.length() == MAX_TRACES) break;
            out.put(t);
        }
        return new JSONObject().put("apps", out);
    }

    private static JSONObject trace(App a, String channel) {
        JSONObject t = new JSONObject().put("app_key", a.pkg).put("name", a.name == null ? a.pkg : a.name).put("channel", channel);
        if (a.version != null) t.put("version", a.version);
        if (a.installedAt != null) t.put("installed_at", a.installedAt);
        if (a.cert != null) t.put("app_signer", new JSONObject().put("by", a.cert));
        if (a.by != null && !"mdm".equals(channel)) t.put("origin", a.by);
        return t;
    }

    /** Catalog app, policy version and package of what this agent installed. */
    private static void own(JSONObject t, App a, List<PolicyMerge.Merged> settings, ApkReader reader) {
        if (!t.has("programs")) {
            Apk apk = reader.read(a.pkg);
            if (apk != null) {
                t.put("programs", new JSONArray().put(new JSONObject().put("path", apk.path).put("sha256", apk.sha256)));
            }
        }
        // The version that brought this package: later ones carry it too, so the first stays.
        if (t.has("policy") || !t.has("programs")) return;
        String sha = t.getJSONArray("programs").getJSONObject(0).getString("sha256");
        for (PolicyMerge.Merged m : settings) {
            if (!"android.applications".equals(m.setting.typeName()) || !(m.setting.value instanceof JSONObject)) continue;
            JSONObject v = (JSONObject) m.setting.value;
            if (!a.pkg.equals(v.optString("packageName")) || !names(v, sha)) continue;
            t.put("policy", new JSONObject().put("policy_id", m.policyId).put("version", m.policyVersion).put("setting", m.setting.type));
            // Android keeps the package file as it was installed: the same hash, the same file.
            t.put("installer", new JSONObject().put("sha256", sha));
            JSONObject mdm = v.optJSONObject("mdm");
            String app = mdm == null ? "" : mdm.optString("app_id", "");
            if (!app.isEmpty()) t.put("app_id", app);
            return;
        }
    }

    private static boolean names(Object v, String what) {
        if (v instanceof String) return what.equalsIgnoreCase((String) v);
        if (v instanceof JSONArray) {
            JSONArray a = (JSONArray) v;
            for (int i = 0; i < a.length(); i++) if (names(a.opt(i), what)) return true;
        } else if (v instanceof JSONObject) {
            JSONObject o = (JSONObject) v;
            for (java.util.Iterator<String> it = o.keys(); it.hasNext(); ) if (names(o.opt(it.next()), what)) return true;
        }
        return false;
    }

    private static JSONArray changes(Set<String> before, Set<String> now) {
        JSONArray out = new JSONArray();
        for (String p : new TreeSet<>(now)) if (!before.contains(p)) change(out, p, "added");
        for (String p : before) if (!now.contains(p)) change(out, p, "removed");
        return out;
    }

    private static void change(JSONArray out, String power, String change) {
        if (out.length() >= MAX_CHANGES) return;
        int tab = power.indexOf('\t');
        out.put(new JSONObject().put("area", power.substring(0, tab)).put("item", power.substring(tab + 1)).put("change", change));
    }

    private static Set<String> strings(JSONArray a) {
        Set<String> out = new TreeSet<>();
        for (int i = 0; i < a.length(); i++) out.add(a.getString(i));
        return out;
    }
}
