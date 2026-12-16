// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.launcher;

import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;

import com.github.openjson.JSONObject;

import net.yplo.mydm.core.KioskHome;

import java.util.List;

/**
 * What the kiosk home screen may show (docs/design/android-kiosk-launcher3.md, "Changes to the
 * launcher"). The agent writes the multi-app kiosk's configuration into {@link #PREFS} in the same
 * process; the launcher only reads it. No or unreadable configuration shows no app at all.
 */
public final class KioskApps {
    /** SharedPreferences file and key of the configuration (core {@link KioskHome}). */
    public static final String PREFS = "mydm_kiosk_home";
    public static final String CONFIG = "config";
    /** In-package broadcasts from the agent: rebuild the home screen, or leave it. */
    public static final String ACTION_RELOAD = "net.yplo.mydm.launcher.RELOAD";
    public static final String ACTION_EXIT = "net.yplo.mydm.launcher.EXIT";

    private static String seen;
    private static JSONObject parsed;

    private KioskApps() {
    }

    static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** The configuration the agent wrote last, or null. */
    public static synchronized JSONObject config(Context c) {
        String s = prefs(c).getString(CONFIG, null);
        if (s == null) {
            seen = null;
            parsed = null;
        } else if (!s.equals(seen)) {
            try {
                parsed = new JSONObject(s);
            } catch (RuntimeException e) {
                parsed = null;
            }
            seen = s;
        }
        return parsed;
    }

    /** The allowed packages in the policy's order, without the agent. */
    public static List<String> apps(Context c) {
        return KioskHome.apps(config(c), c.getPackageName());
    }

    /** Whether All apps and the home screen may list this activity. */
    public static boolean allowed(Context c, ComponentName cn) {
        return cn != null && KioskHome.allowed(config(c), cn.getPackageName(), c.getPackageName());
    }

    /** The layout can't be changed: no dragging, folders, widgets, wallpaper or home settings. */
    public static boolean locked() {
        return true;
    }
}
