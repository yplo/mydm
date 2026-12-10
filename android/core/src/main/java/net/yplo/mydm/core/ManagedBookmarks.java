// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONException;
import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * A person's synced bookmarks as Chrome's managed bookmarks on Android (docs/design/user-settings-sync.md,
 * "Bookmarks on Android"): a read-only folder, filled from the opened {@code browser.bookmarks@1}
 * items, in Chrome's {@code ManagedBookmarks} format ({@code [{"toplevel_name": …}, {"name", "url"},
 * {"name", "children"}]}). Android lets no app read or write another browser's own bookmarks, so the
 * phone only receives: nothing made on the phone goes back. The shared tree (one set for all
 * browsers) is used when there is one; otherwise each browser's default profile becomes a subfolder.
 * Bookmarks an admin already gave Chrome stay, with this folder added among them. Pure Java: the
 * Android side ({@code backend/ChromeBookmarks}) only writes the result.
 */
public final class ManagedBookmarks {
    private ManagedBookmarks() {}

    public static final String PROVIDER = "browser.bookmarks@1";
    static final String SHARED = "shared|default|";
    static final String CHOICES = "sync.choices@1";
    /** Most bookmarks and folders put into Chrome. */
    public static final int MAX = 5000;
    private static final int MAX_DEPTH = 32;

    /** Folder names in the person's language; browser names stay as they are. */
    public static final class Names {
        public final String folder, other, mobile, menu;

        public Names(String folder, String other, String mobile, String menu) {
            this.folder = folder;
            this.other = other;
            this.mobile = mobile;
            this.menu = menu;
        }
    }

    /** Whether the policy lets bookmarks reach the phone. */
    public static boolean allowedBy(JSONObject setting) {
        return UserSyncView.allowed(setting, PROVIDER);
    }

    /**
     * Whether the folder is wanted: the policy allows bookmarks and the person hasn't switched them
     * off for all their devices.
     */
    public static boolean wanted(JSONObject setting, List<JSONObject> items) {
        if (!allowedBy(setting)) return false;
        for (JSONObject i : items) {
            if (!CHOICES.equals(i.optString("provider")) || i.optBoolean("deleted")) continue;
            JSONObject v = i.optJSONObject("value");
            JSONObject parts = v == null ? null : v.optJSONObject("parts");
            if (parts != null && parts.has("kind:browser.bookmarks") && !parts.optBoolean("kind:browser.bookmarks", true)) {
                return false;
            }
        }
        return true;
    }

    /** Which top-level place a browser's root folder is: bar, other, mobile or menu. */
    private static String place(String root) {
        switch (root) {
            case "root:toolbar":
            case "root:bookmark_bar":
                return "bar";
            case "root:other":
            case "root:unfiled":
                return "other";
            case "root:mobile":
            case "root:synced":
                return "mobile";
            case "root:menu":
                return "menu";
            default:
                return null;
        }
    }

    private static String browserName(String id) {
        switch (id) {
            case "firefox": return "Firefox";
            case "edge": return "Microsoft Edge";
            case "chrome": return "Google Chrome";
            case "chromium": return "Chromium";
            default: return id;
        }
    }

    /** One source's nodes: id -> value. */
    private static final class Source {
        final Map<String, JSONObject> nodes = new HashMap<>();
    }

    /** The children of the folder: bookmarks bar first, then the other places as subfolders. */
    public static JSONArray tree(List<JSONObject> items, Names names) {
        Source shared = new Source();
        // "browser|profile" -> source, in the order first seen.
        Map<String, Source> own = new LinkedHashMap<>();
        for (JSONObject i : items) {
            if (!PROVIDER.equals(i.optString("provider")) || i.optBoolean("deleted")) continue;
            JSONObject v = i.optJSONObject("value");
            String key = i.optString("key");
            if (v == null) continue;
            if (key.startsWith(SHARED)) {
                shared.nodes.put(key.substring(SHARED.length()), v);
                continue;
            }
            String[] k = key.split("\\|", 3);
            if (k.length != 3 || k[0].equals("shared")) continue;
            own.computeIfAbsent(k[0] + "|" + k[1], x -> new Source()).nodes.put(k[2], v);
        }
        int[] budget = {MAX};
        if (!shared.nodes.isEmpty()) return places(shared, names, budget);
        // Per browser: a subfolder each, the profile named only where a browser has several.
        Map<String, Integer> perBrowser = new HashMap<>();
        for (String s : own.keySet()) perBrowser.merge(s.split("\\|", 2)[0], 1, Integer::sum);
        JSONArray out = new JSONArray();
        for (Map.Entry<String, Source> e : own.entrySet()) {
            String[] bp = e.getKey().split("\\|", 2);
            String title = browserName(bp[0]) + (perBrowser.get(bp[0]) > 1 ? " (" + bp[1] + ")" : "");
            JSONArray kids = places(e.getValue(), names, budget);
            if (kids.length() > 0 && budget[0] > 0) {
                budget[0]--;
                out.put(new JSONObject().put("name", title).put("children", kids));
            }
        }
        return out;
    }

    /** One source as the bar's bookmarks and subfolders for the other places. */
    private static JSONArray places(Source s, Names names, int[] budget) {
        Map<String, List<String>> kids = new HashMap<>();
        for (Map.Entry<String, JSONObject> e : s.nodes.entrySet()) {
            kids.computeIfAbsent(e.getValue().optString("parent"), x -> new ArrayList<>()).add(e.getKey());
        }
        for (List<String> l : kids.values()) {
            l.sort((a, b) -> {
                long ia = s.nodes.get(a).optLong("index", Long.MAX_VALUE), ib = s.nodes.get(b).optLong("index", Long.MAX_VALUE);
                return ia != ib ? Long.compare(ia, ib) : a.compareTo(b);
            });
        }
        // The roots this source has, by place.
        Map<String, List<String>> byPlace = new LinkedHashMap<>();
        for (String p : new String[] {"bar", "other", "mobile", "menu"}) byPlace.put(p, new ArrayList<>());
        for (String parent : kids.keySet()) {
            String p = place(parent);
            if (p != null) byPlace.get(p).add(parent);
        }
        Set<String> seen = new HashSet<>();
        JSONArray out = new JSONArray();
        for (String root : byPlace.get("bar")) addChildren(out, root, s, kids, seen, budget, 0);
        String[][] subs = {{"other", names.other}, {"mobile", names.mobile}, {"menu", names.menu}};
        for (String[] sub : subs) {
            JSONArray in = new JSONArray();
            for (String root : byPlace.get(sub[0])) addChildren(in, root, s, kids, seen, budget, 0);
            if (in.length() > 0 && budget[0] > 0) {
                budget[0]--;
                out.put(new JSONObject().put("name", sub[1]).put("children", in));
            }
        }
        return out;
    }

    private static void addChildren(JSONArray out, String parent, Source s, Map<String, List<String>> kids,
                                    Set<String> seen, int[] budget, int depth) {
        List<String> l = kids.get(parent);
        if (l == null || depth > MAX_DEPTH) return;
        for (String id : l) {
            if (budget[0] <= 0 || !seen.add(id)) continue;
            JSONObject v = s.nodes.get(id);
            String title = v.optString("title");
            if ("folder".equals(v.optString("type"))) {
                JSONArray in = new JSONArray();
                budget[0]--;
                addChildren(in, id, s, kids, seen, budget, depth + 1);
                if (in.length() > 0) out.put(new JSONObject().put("name", title.isEmpty() ? "…" : title).put("children", in));
            } else if ("url".equals(v.optString("type"))) {
                String url = v.optString("url");
                if (!web(url)) continue;
                budget[0]--;
                out.put(new JSONObject().put("name", title.isEmpty() ? url : title).put("url", url));
            }
        }
    }

    /** Only web addresses reach Chrome (never javascript:, file: or data:). */
    static boolean web(String url) {
        String u = url.toLowerCase(Locale.ROOT);
        return (u.startsWith("https://") || u.startsWith("http://")) && url.length() <= 8192;
    }

    /**
     * Chrome's {@code ManagedBookmarks} value: the folder alone (named {@code folder}) when nobody
     * else gave Chrome managed bookmarks ({@code base} null or empty), otherwise {@code base} with
     * the folder added at its end. {@code null} when there is nothing to give (no base, empty folder).
     * A base that isn't a JSON list is kept as it is.
     */
    public static String combine(String base, JSONArray mine, String folder) {
        boolean noBase = base == null || base.trim().isEmpty();
        if (mine == null || mine.length() == 0) return noBase ? null : base;
        if (noBase) {
            JSONArray out = new JSONArray().put(new JSONObject().put("toplevel_name", folder));
            for (int i = 0; i < mine.length(); i++) out.put(mine.get(i));
            return out.toString();
        }
        JSONArray b;
        try {
            b = new JSONArray(base);
        } catch (JSONException e) {
            return base;
        }
        b.put(new JSONObject().put("name", folder).put("children", mine));
        return b.toString();
    }

    /** How many bookmarks (not folders) a tree holds. */
    public static int count(JSONArray tree) {
        int n = 0;
        for (int i = 0; tree != null && i < tree.length(); i++) {
            JSONObject o = tree.optJSONObject(i);
            if (o == null) continue;
            if (o.has("url")) n++;
            else n += count(o.optJSONArray("children"));
        }
        return n;
    }
}
