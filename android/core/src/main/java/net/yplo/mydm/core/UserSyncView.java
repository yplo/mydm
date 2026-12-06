// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * What the Android agent's My settings screen lists from a person's synced items
 * (docs/design/user-settings-sync.md, "Android"): git logins, {@code gh} and {@code glab} tokens
 * and environment variables, each with the secret the person may copy. Other providers' items
 * (bookmarks, browser settings, pictures, KeePass databases) are not listed here, and a provider
 * the policy doesn't allow is left out. Items are opened by {@link UserSync.Unlocked#openItem};
 * nothing here touches the network or storage.
 */
public final class UserSyncView {
    private UserSyncView() {}

    public static final String GIT = "git.credentials@1";
    public static final String CLI = "cli.tokens@1";
    public static final String ENV = "env.tokens@1";

    /** One row: {@code kind} is {@code git}, {@code cli} or {@code env}. */
    public static final class Row {
        public final String kind, title, subtitle, secret, modifiedAt;

        Row(String kind, String title, String subtitle, String secret, String modifiedAt) {
            this.kind = kind;
            this.title = title;
            this.subtitle = subtitle;
            this.secret = secret;
            this.modifiedAt = modifiedAt;
        }

        @Override
        public String toString() {
            // Never the secret.
            return kind + " " + title + " " + subtitle;
        }
    }

    /** Whether the policy's {@code providers} (empty = every one) allows {@code provider}. */
    public static boolean allowed(JSONObject setting, String provider) {
        if (setting == null || !setting.optBoolean("enabled", true)) return false;
        com.github.openjson.JSONArray a = setting.optJSONArray("providers");
        if (a == null || a.length() == 0) return true;
        for (int i = 0; i < a.length(); i++) {
            if (provider.equals(a.optString(i))) return true;
        }
        return false;
    }

    /** The row for one opened item, or null when it isn't listed here. */
    public static Row row(JSONObject item, JSONObject setting) {
        if (item == null || item.optBoolean("deleted")) return null;
        String provider = item.optString("provider");
        if (!allowed(setting, provider)) return null;
        JSONObject v = item.optJSONObject("value");
        if (v == null) return null;
        String key = item.optString("key");
        String at = item.optString("modified_at");
        switch (provider) {
            case GIT: {
                String secret = v.optString("password");
                if (secret.isEmpty()) return null;
                String origin = v.optString("protocol", "https") + "://" + v.optString("host");
                if (!v.optString("path").isEmpty()) origin += "/" + v.optString("path");
                return new Row("git", origin, v.optString("username"), secret, at);
            }
            case CLI: {
                // Key: "<tool>|<host>".
                String secret = v.optString("token");
                int bar = key.indexOf('|');
                if (secret.isEmpty() || bar <= 0) return null;
                return new Row("cli", key.substring(0, bar), key.substring(bar + 1), secret, at);
            }
            case ENV: {
                String secret = v.optString("value");
                if (secret.isEmpty() || key.isEmpty()) return null;
                return new Row("env", key, "", secret, at);
            }
            default:
                return null;
        }
    }

    /** Rows for the opened items: git logins, then tokens, then variables, each by name. */
    public static List<Row> rows(List<JSONObject> items, JSONObject setting) {
        List<Row> out = new ArrayList<>();
        for (JSONObject i : items) {
            Row r = row(i, setting);
            if (r != null) out.add(r);
        }
        out.sort(Comparator.comparingInt((Row r) -> order(r.kind))
                .thenComparing(r -> r.title.toLowerCase(Locale.ROOT))
                .thenComparing(r -> r.subtitle.toLowerCase(Locale.ROOT)));
        return out;
    }

    private static int order(String kind) {
        switch (kind) {
            case "git": return 0;
            case "cli": return 1;
            default: return 2;
        }
    }
}
