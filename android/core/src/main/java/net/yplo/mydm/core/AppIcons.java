// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONException;
import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Icons of installed apps (docs/contracts/v1.md §62): the limits, and what the server asks for in
 * {@code icons_wanted}. Mirrors {@code mdm_core::app_icon}. Also the icons the policy carries for
 * the apps it offers in the App Store ({@code mdm.icon}, §25): which ones a phone keeps, and how
 * small they are decoded.
 */
public final class AppIcons {
    private AppIcons() {}

    /** Largest picture in bytes. */
    public static final int MAX_BYTES = 64 << 10;

    /** A SHA-256 in lowercase hex. */
    public static boolean isHash(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) return false;
        }
        return true;
    }

    /**
     * The icons an answer asks for that weren't {@code tried} yet, which they are from now on. An
     * older server's answer asks for none.
     */
    public static List<String> wanted(String answer, Set<String> tried) {
        List<String> out = new ArrayList<>();
        JSONArray list;
        try {
            list = new JSONObject(answer).optJSONArray("icons_wanted");
        } catch (JSONException e) {
            return out;
        }
        for (int i = 0; list != null && i < list.length(); i++) {
            String s = list.optString(i);
            if (isHash(s) && tried.add(s)) out.add(s);
        }
        return out;
    }

    /** Largest icon of an offered app in bytes, as on the desktop (§25 {@code store_icon}). */
    public static final int MAX_OFFERED_BYTES = 512 << 10;
    /** Most bytes of offered apps' icons a phone keeps; apps after that show their category's. */
    public static final long MAX_OFFERED_TOTAL = 64L << 20;
    /** Longest edge of a picture that is decoded at all: the server makes them up to 512 pixels. */
    private static final int MAX_EDGE = 4096;

    /** The SHA-256 of the icon in an app setting's value, or null without a usable one. */
    public static String ofApp(JSONObject value) {
        JSONObject mdm = value.optJSONObject("mdm");
        JSONObject icon = mdm == null ? null : mdm.optJSONObject("icon");
        return icon == null ? null : usable(icon);
    }

    private static String usable(JSONObject icon) {
        long size = icon.optLong("size", 0);
        String sha = icon.optString("sha256", "");
        return size > 0 && size <= MAX_OFFERED_BYTES && isHash(sha) ? sha : null;
    }

    /** One icon of an app: its SHA-256 and size in bytes. */
    public static final class Icon {
        public final String sha;
        public final long size;

        Icon(String sha, long size) {
            this.sha = sha;
            this.size = size;
        }
    }

    /** Install types the agent carries out by itself. The store lists these apps too, also while they wait. */
    public static boolean required(String installType) {
        switch (installType) {
            case "FORCE_INSTALLED":
            case "PREINSTALLED":
            case "REQUIRED_FOR_SETUP":
            case "KIOSK":
                return true;
            default:
                return false;
        }
    }

    /**
     * Icons by package of the apps the store shows on a phone with these processors, in the
     * policy's order: {@code android.applications@1} that people can install or that the policy
     * installs by itself, and the ones the history tells of ({@code told}).
     */
    public static Map<String, Icon> offered(List<PolicyMerge.Merged> settings, String[] abis, Set<String> told) {
        Map<String, Icon> out = new LinkedHashMap<>();
        for (PolicyMerge.Merged m : settings) {
            if (!"android.applications".equals(m.setting.typeName()) || m.setting.major() != 1) continue;
            if (!(m.setting.value instanceof JSONObject)) continue;
            JSONObject v = (JSONObject) m.setting.value;
            String pkg = v.optString("packageName");
            if (pkg.isEmpty() || out.containsKey(pkg) || !Abis.runsOn(abis, Abis.of(v))) continue;
            String type = v.optString("installType");
            if (!"AVAILABLE".equals(type) && !required(type) && !told.contains(pkg)) continue;
            String sha = ofApp(v);
            if (sha != null) add(out, pkg, new Icon(sha, v.getJSONObject("mdm").getJSONObject("icon").getLong("size")));
        }
        return out;
    }

    /**
     * What the phone keeps: the offered apps' icons, and of those it kept before ({@code book})
     * the ones of apps that no policy offers any more but the history still tells of.
     */
    public static Map<String, Icon> kept(JSONObject book, Map<String, Icon> offered, Set<String> told) {
        Map<String, Icon> out = new LinkedHashMap<>(offered);
        for (Map.Entry<String, Icon> e : icons(book).entrySet()) {
            if (told.contains(e.getKey()) && !out.containsKey(e.getKey())) add(out, e.getKey(), e.getValue());
        }
        return out;
    }

    /** The icons a phone wrote down with {@link #book}; what can't be used is left out. */
    public static Map<String, Icon> icons(JSONObject book) {
        Map<String, Icon> out = new LinkedHashMap<>();
        for (String pkg : book.keySet()) {
            JSONObject i = book.optJSONObject(pkg);
            String sha = i == null ? null : usable(i);
            if (sha != null) out.put(pkg, new Icon(sha, i.optLong("size")));
        }
        return out;
    }

    /** The other way round, to be written down. */
    public static JSONObject book(Map<String, Icon> icons) {
        JSONObject o = new JSONObject();
        for (Map.Entry<String, Icon> e : icons.entrySet()) {
            o.put(e.getKey(), new JSONObject().put("sha256", e.getValue().sha).put("size", e.getValue().size));
        }
        return o;
    }

    /** Adds an icon while all of them fit; apps may share one, which counts once. */
    private static void add(Map<String, Icon> out, String pkg, Icon icon) {
        Map<String, Long> sizes = new LinkedHashMap<>();
        for (Icon i : out.values()) sizes.put(i.sha, i.size);
        sizes.put(icon.sha, icon.size);
        long total = 0;
        for (long s : sizes.values()) total += s;
        if (total <= MAX_OFFERED_TOTAL) out.put(pkg, icon);
    }

    /**
     * By how much a picture is made smaller while it is decoded (a power of two): as far as its
     * shorter edge still fills {@code target} pixels, so it stays sharp. 0: not to be decoded.
     */
    public static int sample(int width, int height, int target) {
        if (width <= 0 || height <= 0 || width > MAX_EDGE || height > MAX_EDGE) return 0;
        int s = 1;
        while (Math.min(width, height) / (s * 2) >= Math.max(1, target)) s *= 2;
        return s;
    }
}
