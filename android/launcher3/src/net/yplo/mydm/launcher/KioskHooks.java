// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.launcher;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.Uri;

import com.android.launcher3.LauncherAppState;

import java.lang.ref.WeakReference;

/**
 * The agent's hold on the running kiosk home screen (docs/design/android-kiosk-launcher3.md, "How
 * the agent switches it on and off"): {@link KioskApps#ACTION_RELOAD} rebuilds the home screen
 * from the configuration, {@link KioskApps#ACTION_EXIT} leaves lock task and closes it, and an
 * allowed app being installed, updated or removed rebuilds it too. Registered once per process,
 * not exported: only the agent's own package (and the system's package broadcasts) reach it.
 */
public final class KioskHooks {
    private static boolean registered;
    private static WeakReference<Activity> current = new WeakReference<>(null);

    private KioskHooks() {
    }

    /** Called from {@code Launcher.onCreate}. */
    public static synchronized void attach(Activity launcher) {
        current = new WeakReference<>(launcher);
        if (registered) return;
        registered = true;
        Context app = launcher.getApplicationContext();
        BroadcastReceiver r = new BroadcastReceiver() {
            @Override
            public void onReceive(Context c, Intent i) {
                String a = i.getAction();
                if (KioskApps.ACTION_EXIT.equals(a)) {
                    leave();
                    return;
                }
                if (!KioskApps.ACTION_RELOAD.equals(a)) {
                    Uri d = i.getData();
                    String pkg = d == null ? null : d.getSchemeSpecificPart();
                    if (pkg == null || !KioskApps.apps(c).contains(pkg)) return;
                }
                LauncherAppState s = LauncherAppState.getInstanceNoCreate();
                if (s != null) s.getModel().forceReload();
            }
        };
        IntentFilter own = new IntentFilter(KioskApps.ACTION_RELOAD);
        own.addAction(KioskApps.ACTION_EXIT);
        app.registerReceiver(r, own, Context.RECEIVER_NOT_EXPORTED);
        IntentFilter pkgs = new IntentFilter(Intent.ACTION_PACKAGE_ADDED);
        pkgs.addAction(Intent.ACTION_PACKAGE_REMOVED);
        pkgs.addAction(Intent.ACTION_PACKAGE_CHANGED);
        pkgs.addDataScheme("package");
        app.registerReceiver(r, pkgs, Context.RECEIVER_NOT_EXPORTED);
    }

    private static synchronized void leave() {
        Activity a = current.get();
        if (a == null) return;
        try {
            a.stopLockTask();
        } catch (RuntimeException ignored) {
            // not in lock task
        }
        a.finish();
    }
}
