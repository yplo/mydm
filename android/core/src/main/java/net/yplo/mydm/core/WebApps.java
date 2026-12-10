// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * One web app as {@code android.web_app@1} carries it (contract §28): the fields the agent uses,
 * which icon to take, and which addresses belong to the app. Pure Java so it is tested on the JVM.
 */
public final class WebApps {
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

    private WebApps() {}

    /** One entry of the setting, read leniently: what is missing gets its default. */
    public static final class App {
        public final String id;
        public final String title;
        public final String startUrl;
        public final String scope;
        public final String displayMode;
        public final String container;
        public final String themeColor;
        public final boolean required;
        private final JSONArray icons;

        private App(JSONObject v) {
            JSONObject mdm = v.optJSONObject("mdm");
            if (mdm == null) mdm = new JSONObject();
            id = mdm.optString("app_id", "").toLowerCase(Locale.ROOT);
            startUrl = v.optString("startUrl", "");
            String t = v.optString("title", "").trim();
            title = t.isEmpty() ? startUrl : t;
            String s = mdm.optString("scope", "");
            scope = s.isEmpty() ? folder(startUrl) : s;
            displayMode = v.optString("displayMode", "STANDALONE");
            container = mdm.optString("container", "auto");
            themeColor = mdm.optString("themeColor", "");
            required = "FORCE_INSTALLED".equals(v.optString("installType", "FORCE_INSTALLED"));
            icons = mdm.optJSONArray("icons");
        }

        /** Whether there is something to open: a web address and an id. */
        public boolean usable() {
            return !id.isEmpty() && origin(startUrl) != null;
        }

        /**
         * SHA-256 of the icon to draw: the smallest PNG for {@code purpose} of at least {@code px}
         * pixels, else the largest there is; null without one.
         */
        public String icon(String purpose, int px) {
            String best = null;
            int bestPx = 0;
            for (int i = 0; icons != null && i < icons.length(); i++) {
                JSONObject o = icons.optJSONObject(i);
                if (o == null || !"png".equals(o.optString("format")) || !purpose.equals(o.optString("purpose"))) continue;
                String sha = o.optString("sha256", "");
                if (!SHA256.matcher(sha).matches()) continue;
                int have = o.optInt("px", 0);
                boolean better = best == null || (bestPx < px ? have > bestPx : have >= px && have < bestPx);
                if (better) {
                    best = sha;
                    bestPx = have;
                }
            }
            return best;
        }
    }

    public static App of(JSONObject value) {
        return new App(value);
    }

    /** {@code scheme://host:port} of an http or https address without a user name, else null. */
    private static String origin(String url) {
        URI u = parse(url);
        if (u == null) return null;
        String scheme = u.getScheme().toLowerCase(Locale.ROOT);
        int port = u.getPort() >= 0 ? u.getPort() : "https".equals(scheme) ? 443 : 80;
        return scheme + "://" + u.getHost().toLowerCase(Locale.ROOT) + ":" + port;
    }

    private static URI parse(String url) {
        if (url == null) return null;
        // Only the part that decides the scope: queries and fragments may hold characters URI refuses.
        String base = url.split("[?#]", 2)[0];
        try {
            URI u = new URI(base).normalize();
            String s = u.getScheme();
            if (s == null || u.getHost() == null || u.getRawUserInfo() != null) return null;
            return "https".equalsIgnoreCase(s) || "http".equalsIgnoreCase(s) ? u : null;
        } catch (URISyntaxException e) {
            return null;
        }
    }

    private static String path(URI u) {
        String p = u.getRawPath();
        return p == null || p.isEmpty() ? "/" : p;
    }

    /** The folder an address is in: the scope of an app that names none. */
    static String folder(String url) {
        URI u = parse(url);
        if (u == null) return "";
        String p = path(u);
        return u.getScheme() + "://" + u.getRawAuthority() + p.substring(0, p.lastIndexOf('/') + 1);
    }

    /** Whether an address belongs to the app: same origin, and the path starts with the scope's. */
    public static boolean inScope(String url, String scope) {
        String a = origin(url);
        if (a == null || !a.equals(origin(scope))) return false;
        String p = path(parse(url));
        // An encoded dot segment could climb out of the scope on the server.
        if (p.toLowerCase(Locale.ROOT).contains("%2e%2e") || p.contains("/../")) return false;
        return p.startsWith(path(parse(scope)));
    }
}
