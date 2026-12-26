// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.graphics.Bitmap;

import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.PolicyMerge;

import com.github.openjson.JSONObject;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The icons policies name for their apps ({@code android.applications@1} {@code mdm.icon}, filled
 * in by the server), so the store shows an app's own icon before it is installed (owner, 26 Dec
 * 2026). Fetched during the sync, checked against their hash and kept in the app's files.
 */
public final class StoreAppIcons {
    private static final long MAX = 512L * 1024;
    private static final String FOLDER = "store-app-icons";

    private StoreAppIcons() {}

    private static String sha(JSONObject value) {
        JSONObject mdm = value == null ? null : value.optJSONObject("mdm");
        JSONObject icon = mdm == null ? null : mdm.optJSONObject("icon");
        if (icon == null || icon.optLong("size", MAX + 1) > MAX) return null;
        String s = icon.optString("sha256", "").toLowerCase(Locale.ROOT);
        return s.matches("[0-9a-f]{64}") ? s : null;
    }

    /** Fetch the icons these settings name and drop the others; offline: next sync. */
    static void fetch(Context ctx, HttpClient http, List<PolicyMerge.Merged> settings) {
        PolicyImages images = new PolicyImages(ctx, http, FOLDER);
        List<String> named = new ArrayList<>();
        for (PolicyMerge.Merged m : settings) {
            if (!"android.applications".equals(m.setting.typeName()) || m.setting.major() != 1) continue;
            String s = sha((JSONObject) m.setting.value);
            if (s == null || named.contains(s)) continue;
            named.add(s);
            try {
                images.get(s);
            } catch (IOException e) {
                android.util.Log.i("mydm", "app icon not kept: " + e.getMessage());
            }
        }
        images.keep(named);
    }

    /** The icon the setting names, or null when it has none or it isn't here yet. */
    public static Bitmap of(Context ctx, JSONObject value) {
        String s = sha(value);
        if (s == null) return null;
        File f = new File(new File(ctx.getFilesDir(), FOLDER), s + ".img");
        return f.isFile() ? PolicyImages.decode(f) : null;
    }
}
