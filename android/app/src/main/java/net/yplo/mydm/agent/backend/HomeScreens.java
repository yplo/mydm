// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.admin.DevicePolicyManager;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.util.Log;

import com.android.launcher3.Launcher;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.ui.KioskActivity;
import net.yplo.mydm.agent.ui.LostModeActivity;
import net.yplo.mydm.agent.ui.SigninActivity;
import net.yplo.mydm.launcher.KioskApps;

/**
 * The agent's home apps: lost mode, the sign-in screen and the two kiosk screens. They ship switched
 * off and at most one is on at a time, only while its feature holds the phone: Android drops the
 * default home app and asks which one to use whenever another candidate appears. So a screen is
 * made the persistent home app before it is switched on, and switched off before it stops being it.
 */
public final class HomeScreens {
    private HomeScreens() {
    }

    static ComponentName lost(Context c) {
        return new ComponentName(c, LostModeActivity.class);
    }

    static ComponentName signin(Context c) {
        return new ComponentName(c, SigninActivity.class);
    }

    static ComponentName basicKiosk(Context c) {
        return new ComponentName(c, KioskActivity.class);
    }

    /** The Launcher3 fork. */
    static ComponentName kiosk(Context c) {
        return new ComponentName(c, Launcher.class);
    }

    private static ComponentName[] all(Context c) {
        return new ComponentName[] {lost(c), signin(c), basicKiosk(c), kiosk(c)};
    }

    /** The broadcasts that make each screen leave lock task and close, in the order of {@link #all}. */
    private static final String[] EXITS = {
            LostModeActivity.ACTION_END, SigninActivity.ACTION_DONE, KioskActivity.ACTION_EXIT, KioskApps.ACTION_EXIT};

    static boolean on(Context c, ComponentName screen) {
        return c.getPackageManager().getComponentEnabledSetting(screen) == PackageManager.COMPONENT_ENABLED_STATE_ENABLED;
    }

    private static void set(Context c, ComponentName screen, boolean on) {
        if (on(c, screen) == on) return;
        c.getPackageManager().setComponentEnabledSetting(screen,
                on ? PackageManager.COMPONENT_ENABLED_STATE_ENABLED : PackageManager.COMPONENT_ENABLED_STATE_DEFAULT,
                PackageManager.DONT_KILL_APP);
    }

    /**
     * Make one screen the home app, or none (null): the system launcher is home again. True when
     * that changed something. While the phone is in lost mode only its own screen can be home.
     */
    static boolean show(Context c, ComponentName screen) {
        if (LostModeManager.active(c) && !lost(c).equals(screen)) return false;
        boolean changed = screen != null && !on(c, screen);
        for (ComponentName s : all(c)) {
            if (s.equals(screen) || !on(c, s)) continue;
            set(c, s, false);
            changed = true;
        }
        DevicePolicyManager dpm = c.getSystemService(DevicePolicyManager.class);
        ComponentName admin = AdminReceiver.component(c);
        try {
            if (changed || screen == null) dpm.clearPackagePersistentPreferredActivities(admin, c.getPackageName());
            // Again at every call: Android forgets it when a home app crashes.
            if (screen != null) dpm.addPersistentPreferredActivity(admin, filter(), screen);
        } catch (RuntimeException e) {
            Log.w("mydm", "home app not changed: " + e);
        }
        if (screen != null) set(c, screen, true);
        return changed;
    }

    /**
     * Start a screen made home by {@link #show}. After a change the others leave lock task and close
     * first. Started on top of one of them, the new screen would go with it: when the first locked
     * task stops lock task, Android clears every task locked after it.
     */
    static void open(Context c, ComponentName screen, Intent start, boolean changed) {
        if (changed) closeOthers(c, screen, 0, start);
        else c.startActivity(start);
    }

    private static void closeOthers(Context c, ComponentName screen, int i, Intent start) {
        if (i == EXITS.length) {
            c.startActivity(start);
            return;
        }
        if (all(c)[i].equals(screen)) {
            closeOthers(c, screen, i + 1, start);
            return;
        }
        // Ordered, so the last receiver runs after the screen's own, and also when it isn't open.
        c.sendOrderedBroadcast(new Intent(EXITS[i]).setPackage(c.getPackageName()).addFlags(Intent.FLAG_RECEIVER_FOREGROUND),
                null, new BroadcastReceiver() {
                    @Override
                    public void onReceive(Context x, Intent in) {
                        closeOthers(c, screen, i + 1, start);
                    }
                }, null, 0, null, null);
    }

    /**
     * Make the screen home that the agent's saved state asks for: after lost mode ended, and when the
     * process starts (an update from an agent whose screens were always on leaves them all off, and
     * Android forgets a home app that crashed).
     */
    public static void restore(Context c) {
        DevicePolicyManager dpm = c.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isDeviceOwnerApp(c.getPackageName())) return;
        ComponentName want = wanted(c);
        show(c, want);
        // After a crash of the kiosk's home screen Android shows its home app chooser: cover it at once.
        if (KioskHomeGuard.takeCrashed(c) && want != null) {
            c.startActivity(new Intent().setComponent(want).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        }
    }

    private static ComponentName wanted(Context c) {
        if (LostModeManager.active(c)) return lost(c);
        JSONObject bs = AgentStore.get(c).backendState();
        if (bs.optBoolean(SigninManager.ACTIVE, false)) return signin(c);
        JSONObject k = bs.optJSONObject(KioskManager.STATE);
        if (k == null || k.optBoolean("suspended", false)) return null;
        return "fork".equals(k.optString("home")) && !KioskHomeGuard.fellBack(c) ? kiosk(c) : basicKiosk(c);
    }

    private static IntentFilter filter() {
        IntentFilter home = new IntentFilter(Intent.ACTION_MAIN);
        home.addCategory(Intent.CATEGORY_HOME);
        home.addCategory(Intent.CATEGORY_DEFAULT);
        return home;
    }
}
