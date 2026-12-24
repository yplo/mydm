// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import android.os.UserManager;
import android.util.Log;

import net.yplo.mydm.agent.AdminReceiver;

/**
 * Lets the person confirm the agent's own installs in a work profile
 * (docs/design/android-management-modes.md, "Apps in the work profile"). Android turns
 * {@code no_install_unknown_sources} on in every new work profile, and with it refuses the
 * confirmation of any install that isn't from a store ("Blocked by work policy"). The agent lifts it
 * only while Android's question for one of its installs is on the screen
 * ({@link net.yplo.mydm.agent.ui.InstallConfirmActivity}), so nothing else can be installed from
 * other sources in the profile at any other time. What was lifted is written down first: after a
 * crash the next start of the app puts it back.
 */
public final class InstallSourceWindow {
    private static final String PREFS = "install_source_window";
    private static final String SINCE = "since";
    /** The longest the block stays lifted for one question. */
    public static final long MAX_MS = 5 * 60 * 1000L;

    private InstallSourceWindow() {}

    private static String[] blocks() {
        return Build.VERSION.SDK_INT >= 29
                ? new String[] {UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY}
                : new String[] {UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES};
    }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** Lifts the blocks the agent's admin holds. Only in a work profile: a device owner installs silently. */
    public static synchronized void open(Context ctx) {
        DevicePolicyManager dpm = ctx.getSystemService(DevicePolicyManager.class);
        if (!dpm.isProfileOwnerApp(ctx.getPackageName())) return;
        ComponentName admin = AdminReceiver.component(ctx);
        Bundle held = dpm.getUserRestrictions(admin);
        SharedPreferences p = prefs(ctx);
        SharedPreferences.Editor e = p.edit().putLong(SINCE, SystemClock.elapsedRealtime());
        // One still lifted by an earlier question stays noted.
        for (String r : blocks()) if (held.getBoolean(r)) e.putBoolean(r, true);
        if (!e.commit()) return; // not written down: don't lift what might never come back
        for (String r : blocks()) {
            if (!held.getBoolean(r)) continue;
            try {
                dpm.clearUserRestriction(admin, r);
            } catch (SecurityException ex) {
                Log.w("mdm.apps", "cannot lift " + r + ": " + ex.getMessage());
            }
        }
    }

    /** Puts back what {@link #open} lifted. Safe to call at any time. */
    public static synchronized void close(Context ctx) {
        SharedPreferences p = prefs(ctx);
        if (!p.contains(SINCE)) return;
        DevicePolicyManager dpm = ctx.getSystemService(DevicePolicyManager.class);
        boolean ok = true;
        if (dpm.isProfileOwnerApp(ctx.getPackageName())) {
            for (String r : blocks()) {
                if (!p.getBoolean(r, false)) continue;
                try {
                    dpm.addUserRestriction(AdminReceiver.component(ctx), r);
                } catch (SecurityException ex) {
                    ok = false;
                    Log.w("mdm.apps", "cannot put back " + r + ": " + ex.getMessage());
                }
            }
        }
        if (ok) p.edit().clear().commit(); // else the next round tries again
    }

    /** Puts them back when a question has been open for too long (called every round). */
    public static synchronized void closeStale(Context ctx) {
        SharedPreferences p = prefs(ctx);
        if (p.contains(SINCE) && stale(p.getLong(SINCE, 0), SystemClock.elapsedRealtime())) close(ctx);
    }

    /** Time since boot: a smaller number than {@code since} means the phone restarted in between. */
    static boolean stale(long since, long now) {
        return now < since || now - since >= MAX_MS;
    }
}
