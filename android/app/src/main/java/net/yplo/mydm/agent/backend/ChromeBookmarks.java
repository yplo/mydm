// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Bundle;

import com.github.openjson.JSONArray;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.core.ManagedBookmarks;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Puts the person's synced bookmarks into Chrome as its read-only managed bookmarks
 * (docs/design/user-settings-sync.md, "Bookmarks on Android"), through Chrome's managed
 * configuration key {@code ManagedBookmarks} (a JSON string), set by the agent as device or profile
 * owner, so on a work-profile phone only the work profile's Chrome gets them. Other keys of Chrome's
 * configuration are kept, and managed bookmarks someone else gave Chrome stay with the folder added
 * among them: the value found there is kept as the base whenever it isn't the one written here. Only
 * a hash of what was written is stored here, never the bookmarks.
 */
public final class ChromeBookmarks {
    private ChromeBookmarks() {}

    public static final String CHROME = "com.android.chrome";
    static final String KEY = "ManagedBookmarks";
    private static final String PREFS = "chrome_bookmarks";

    private static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static String hash(String s) {
        if (s == null) return "";
        try {
            return AgentStore.hex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static DevicePolicyManager owner(Context c) {
        DevicePolicyManager dpm = c.getSystemService(DevicePolicyManager.class);
        if (dpm == null) return null;
        String me = c.getPackageName();
        return dpm.isDeviceOwnerApp(me) || dpm.isProfileOwnerApp(me) ? dpm : null;
    }

    /**
     * Gives Chrome the folder {@code folder} with {@code tree} (an empty tree takes it away).
     * Returns false where the agent can't set Chrome's configuration (not an owner).
     */
    public static synchronized boolean write(Context c, JSONArray tree, String folder) {
        DevicePolicyManager dpm = owner(c);
        if (dpm == null) return false;
        ComponentName admin = AdminReceiver.component(c);
        Bundle cur = dpm.getApplicationRestrictions(admin, CHROME);
        String now = cur.getString(KEY);
        SharedPreferences p = prefs(c);
        String ours = p.getString("ours", null);
        String base = ours != null && ours.equals(hash(now)) ? p.getString("base", null) : now;
        String value = ManagedBookmarks.combine(base, tree, folder);
        Bundle next = new Bundle(cur);
        if (value == null) next.remove(KEY);
        else next.putString(KEY, value);
        dpm.setApplicationRestrictions(admin, CHROME, next);
        SharedPreferences.Editor e = p.edit();
        if (tree == null || tree.length() == 0) {
            e.remove("ours").remove("base");
        } else {
            e.putString("ours", hash(value));
            if (base == null) e.remove("base");
            else e.putString("base", base);
        }
        e.apply();
        return true;
    }

    /** Takes the folder away again (the policy or the person turned it off), keeping anyone else's. */
    public static synchronized void remove(Context c) {
        if (prefs(c).getString("ours", null) == null) return;
        try {
            write(c, new JSONArray(), "");
        } catch (RuntimeException e) {
            // Not an owner any more: nothing of ours can be left in Chrome's configuration.
            prefs(c).edit().clear().apply();
        }
    }
}
