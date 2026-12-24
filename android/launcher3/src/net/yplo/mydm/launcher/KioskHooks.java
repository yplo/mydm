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
import android.os.Handler;
import android.os.Looper;

import com.android.launcher3.InvariantDeviceProfile;
import com.android.launcher3.Launcher;
import com.android.launcher3.LauncherAppState;

import com.github.openjson.JSONObject;

import net.yplo.mydm.core.KioskHome;

import java.lang.ref.WeakReference;
import java.util.Set;
import java.util.function.Consumer;

/**
 * The agent's hold on the running kiosk home screen (docs/design/android-kiosk-launcher3.md, "How
 * the agent switches it on and off"): {@link KioskApps#ACTION_RELOAD} rebuilds the home screen
 * from the configuration, {@link KioskApps#ACTION_EXIT} leaves lock task and closes it, and an
 * allowed app being installed, updated or removed rebuilds it too. A changed look ({@link KioskLook})
 * takes effect with a new activity. Registered once per process,
 * not exported: only the agent's own package (and the system's package broadcasts) reach it.
 */
public final class KioskHooks {
    private static boolean registered;
    private static WeakReference<Activity> current = new WeakReference<>(null);

    /** The look the running home screen was made with. */
    private static String look = "";
    private static Consumer<Activity> onHome;

    private KioskHooks() {
    }

    /** The agent's own additions to the home screen, made for each new activity (its install bar). */
    public static synchronized void onHome(Consumer<Activity> f) {
        onHome = f;
    }

    private static String look(Context c) {
        JSONObject h = KioskHome.look(KioskApps.config(c));
        return h == null ? "" : h.toString();
    }

    /** Grey the icons of these apps, and no others. Main thread. */
    public static void dim(Set<String> packages) {
        Activity a;
        synchronized (KioskHooks.class) {
            a = current.get();
        }
        if (!(a instanceof Launcher) || a.isDestroyed() || ((Launcher) a).getWorkspace() == null) return;
        ((Launcher) a).getWorkspace().mapOverItems((info, view) -> {
            if (info != null && view != null && info.getTargetComponent() != null) {
                view.setAlpha(packages.contains(info.getTargetComponent().getPackageName()) ? 0.4f : 1f);
            }
            return false;
        });
    }

    /** Called from {@code Launcher.onCreate}. */
    public static synchronized void attach(Activity launcher) {
        current = new WeakReference<>(launcher);
        look = look(launcher);
        KioskLook.background(launcher);
        // Runs after onCreate, which sets the activity's content.
        Consumer<Activity> f = onHome;
        if (f != null) new Handler(Looper.getMainLooper()).post(() -> f.accept(launcher));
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
                if (KioskApps.ACTION_RELOAD.equals(a)) {
                    if (relook(c)) return;
                } else {
                    // An update takes the old version away for a moment: the app keeps its place.
                    if (Intent.ACTION_PACKAGE_REMOVED.equals(a) && i.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return;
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

    /** The grid, icons or picture changed: work the grid out again and start the screen anew. */
    private static synchronized boolean relook(Context c) {
        Activity a = current.get();
        if (a == null || a.isDestroyed() || look(c).equals(look)) return false;
        look = look(c);
        // The same grid name again: the public way to have it worked out with the new configuration.
        InvariantDeviceProfile.INSTANCE.get(c).setCurrentGrid(c, InvariantDeviceProfile.getCurrentGridName(c));
        // Queued behind the grid's own change.
        new Handler(Looper.getMainLooper()).post(() -> {
            LauncherAppState s = LauncherAppState.getInstanceNoCreate();
            if (s != null) s.getModel().forceReload();
            if (!a.isDestroyed()) a.recreate();
        });
        return true;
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
