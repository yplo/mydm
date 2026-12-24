// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.SystemClock;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.ui.KioskActivity;
import net.yplo.mydm.core.KioskHome;
import net.yplo.mydm.launcher.KioskApps;

import java.util.List;

/**
 * The agent's side of the kiosk home screen (docs/design/android-kiosk-launcher3.md): writes the
 * configuration the Launcher3 fork reads, switches the fork's activity on and off, and falls back
 * to the basic grid ({@link KioskActivity}) after {@link KioskHome#CRASHES} crashes of the home
 * screen within {@link KioskHome#CRASH_WINDOW_MS}, counted on the time since boot. The fallback
 * holds until the kiosk setting or the agent changes ({@link #signature}).
 */
public final class KioskHomeGuard {
    private static final String CRASHES = "crashes";
    private static final String FALLBACK = "fallback";
    private static final String SIGNATURE = "signature";
    private static final String CRASHED = "crashed";

    private KioskHomeGuard() {
    }

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences(KioskApps.PREFS, Context.MODE_PRIVATE);
    }

    /** Whether the fork's activity is switched on (it ships disabled). */
    public static boolean forkOn(Context c) {
        return HomeScreens.on(c, HomeScreens.kiosk(c));
    }

    /** The kiosk setting, its look and the agent build a fallback holds for. */
    static String signature(Context c, JSONObject value, JSONObject look) {
        long updated = 0;
        try {
            updated = c.getPackageManager().getPackageInfo(c.getPackageName(), 0).lastUpdateTime;
        } catch (PackageManager.NameNotFoundException ignored) {
            // our own package
        }
        return Integer.toHexString((look == null ? value.toString() : value + "|" + look).hashCode()) + ":" + updated;
    }

    /**
     * Whether the basic grid is in use for this setting and agent after the home screen crashed.
     * A fallback for an older setting or agent build is forgotten, so the fork is tried again.
     */
    static boolean fellBack(Context c, String signature) {
        SharedPreferences p = prefs(c);
        p.edit().putString(SIGNATURE, signature).commit();
        String f = p.getString(FALLBACK, null);
        if (f == null) return false;
        if (f.equals(signature)) return true;
        p.edit().remove(FALLBACK).remove(CRASHES).commit();
        return false;
    }

    /** Write the home screen's configuration; true when it changed. */
    static boolean writeConfig(Context c, String title, List<String> apps, JSONObject look) {
        JSONObject o = new JSONObject().put("title", title).put("apps", new JSONArray(apps));
        if (look != null) o.put("home", look);
        String cfg = o.toString();
        SharedPreferences p = prefs(c);
        if (cfg.equals(p.getString(KioskApps.CONFIG, null))) return false;
        p.edit().putString(KioskApps.CONFIG, cfg).commit();
        return true;
    }

    static void clearConfig(Context c) {
        prefs(c).edit().remove(KioskApps.CONFIG).commit();
    }

    /** Count crashes of the home screen in every process of the agent. */
    public static void install(Context c) {
        Context app = c.getApplicationContext();
        Thread.UncaughtExceptionHandler prev = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((t, e) -> {
            try {
                crashed(app, e);
            } catch (Throwable ignored) {
                // never in the way of the crash itself
            }
            if (prev != null) prev.uncaughtException(t, e);
        });
    }

    static void crashed(Context c, Throwable e) {
        if (!forkOn(c) || !KioskHome.fromHome(e)) return;
        SharedPreferences p = prefs(c);
        JSONObject held = null;
        try {
            String s = p.getString(CRASHES, null);
            if (s != null) held = new JSONObject(s);
        } catch (RuntimeException ignored) {
            // start a new record
        }
        JSONObject r = KioskHome.crashed(held, OfflineCodes.boot(c), SystemClock.elapsedRealtime());
        SharedPreferences.Editor ed = p.edit().putString(CRASHES, r.toString()).putBoolean(CRASHED, true);
        if (!KioskHome.fallBack(r)) {
            ed.commit();
            return;
        }
        ed.putString(FALLBACK, p.getString(SIGNATURE, "")).commit();
        // Switch now, so the system's restart of the home app already finds the basic grid.
        HomeScreens.show(c, HomeScreens.basicKiosk(c));
    }

    /** Whether the home screen crashed since this was last asked. */
    static boolean takeCrashed(Context c) {
        SharedPreferences p = prefs(c);
        if (!p.getBoolean(CRASHED, false)) return false;
        p.edit().remove(CRASHED).commit();
        return true;
    }

    /** Whether a fallback is held, whatever setting it is for (see {@link #fellBack(Context, String)}). */
    static boolean fellBack(Context c) {
        return prefs(c).getString(FALLBACK, null) != null;
    }
}
