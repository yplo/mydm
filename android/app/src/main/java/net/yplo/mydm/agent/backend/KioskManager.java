// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.BatteryManager;
import android.provider.Settings;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.ui.KioskActivity;
import net.yplo.mydm.launcher.KioskApps;

import java.util.ArrayList;
import java.util.List;

/**
 * {@code android.kiosk@1} in offline mode (PLAN.md, "Android kiosk mode and QR provisioning").
 * A multi-app kiosk's home screen is the Launcher3 fork (docs/design/android-kiosk-launcher3.md),
 * switched on here and made the persistent home app; it runs in lock task with only the allowed
 * apps. A single-app kiosk, or a multi-app one whose home screen kept crashing
 * ({@link KioskHomeGuard}), uses the agent's own {@link KioskActivity} (single app: started straight
 * away and restarted; multi app: the basic grid). An offline unlock code (exit_kiosk) suspends the
 * kiosk for the profile's exit time.
 */
final class KioskManager {
    static final String STATE = "kiosk";

    private final Context ctx;
    private final DevicePolicyManager dpm;
    private final ComponentName admin;

    KioskManager(Context ctx, DevicePolicyManager dpm, ComponentName admin) {
        this.ctx = ctx;
        this.dpm = dpm;
        this.admin = admin;
    }

    static int lockTaskFeatures(JSONObject custom) {
        int f = DevicePolicyManager.LOCK_TASK_FEATURE_NONE;
        if (custom == null) return f;
        String status = custom.optString("statusBar", "STATUS_BAR_UNSPECIFIED");
        if ("NOTIFICATIONS_AND_SYSTEM_INFO_ENABLED".equals(status)) {
            f |= DevicePolicyManager.LOCK_TASK_FEATURE_SYSTEM_INFO | DevicePolicyManager.LOCK_TASK_FEATURE_NOTIFICATIONS
                    | DevicePolicyManager.LOCK_TASK_FEATURE_HOME;
        } else if ("SYSTEM_INFO_ONLY".equals(status)) {
            f |= DevicePolicyManager.LOCK_TASK_FEATURE_SYSTEM_INFO;
        }
        String nav = custom.optString("systemNavigation", "SYSTEM_NAVIGATION_UNSPECIFIED");
        if ("NAVIGATION_ENABLED".equals(nav)) f |= DevicePolicyManager.LOCK_TASK_FEATURE_HOME | DevicePolicyManager.LOCK_TASK_FEATURE_OVERVIEW;
        else if ("HOME_BUTTON_ONLY".equals(nav)) f |= DevicePolicyManager.LOCK_TASK_FEATURE_HOME;
        if ("POWER_BUTTON_AVAILABLE".equals(custom.optString("powerButtonActions"))) f |= DevicePolicyManager.LOCK_TASK_FEATURE_GLOBAL_ACTIONS;
        if ("ERROR_AND_WARNINGS_ENABLED".equals(custom.optString("systemErrorWarnings"))) {
            f |= DevicePolicyManager.LOCK_TASK_FEATURE_BLOCK_ACTIVITY_START_IN_TASK & 0; // no flag needed; kept for clarity
        }
        // Notifications need the home feature to be shown in lock task.
        if ((f & DevicePolicyManager.LOCK_TASK_FEATURE_NOTIFICATIONS) != 0) f |= DevicePolicyManager.LOCK_TASK_FEATURE_HOME;
        return f;
    }

    /** {@code look}: what {@code android.kiosk_home@1} asks for ({@link KioskLookManager}), or null. */
    PolicyBackend.Result apply(JSONObject v, JSONObject look, JSONObject bs) {
        if (!dpm.isDeviceOwnerApp(ctx.getPackageName())) {
            return new PolicyBackend.Result("not_allowed", "kiosk mode needs a fully managed device");
        }
        List<String> apps = new ArrayList<>();
        JSONArray a = v.getJSONArray("apps");
        for (int i = 0; i < a.length(); i++) apps.add(a.getString(i));
        String mode = v.optString("mode", "multi_app");
        // Counted on the time since boot, never the clock (contract §27.1).
        boolean suspended = OfflineCodes.paused(ctx, bs);

        JSONObject k = new JSONObject();
        k.put("mode", mode);
        k.put("apps", new JSONArray(apps));
        JSONObject mdm = v.optJSONObject("mdm");
        k.put("title", mdm == null ? "" : mdm.optString("title", ""));
        k.put("suspended", suspended);
        bs.put(STATE, k);
        if (mdm != null && mdm.has("exitMinutes")) {
            JSONObject u = bs.optJSONObject("kiosk_unlock");
            if (u == null) u = new JSONObject();
            u.put("exit_minutes", mdm.optInt("exitMinutes", 30));
            bs.put("kiosk_unlock", u);
        }

        if (suspended) {
            release(false);
            long left = OfflineCodes.pauseLeftMs(ctx, bs);
            return new PolicyBackend.Result("pending", bs.optBoolean(OfflineCodes.PAUSE_FOREVER, false)
                    ? "kiosk suspended by an offline unlock code"
                    : "kiosk suspended by an offline unlock code for " + ((left + 59_999) / 60_000) + " more minutes");
        }
        List<String> allowed = new ArrayList<>(apps);
        allowed.add(ctx.getPackageName());
        String[] want = allowed.toArray(new String[0]);
        boolean changed = false;
        String[] have = dpm.getLockTaskPackages(admin);
        if (!java.util.Arrays.asList(have).containsAll(allowed) || have.length != want.length) {
            dpm.setLockTaskPackages(admin, want);
            changed = true;
        }
        int features = lockTaskFeatures(v.optJSONObject("kioskCustomization"));
        if (dpm.getLockTaskFeatures(admin) != features) {
            dpm.setLockTaskFeatures(admin, features);
            changed = true;
        }
        // Multi app: the Launcher3 fork, unless it kept crashing with this setting and agent.
        boolean fellBack = false;
        boolean fork = "multi_app".equals(mode);
        if (fork && KioskHomeGuard.fellBack(ctx, KioskHomeGuard.signature(ctx, v, look))) {
            fork = false;
            fellBack = true;
        }
        k.put("home", fork ? "fork" : "basic");
        boolean listChanged = fork && KioskHomeGuard.writeConfig(ctx, k.optString("title", ""), apps, look);
        ComponentName screen = fork ? HomeScreens.kiosk(ctx) : HomeScreens.basicKiosk(ctx);
        boolean switched = HomeScreens.show(ctx, screen);
        if (!fork) KioskHomeGuard.clearConfig(ctx);
        changed |= switched;
        if (mdm != null && mdm.optBoolean("keepScreenOnWhileCharging", false)) {
            dpm.setGlobalSetting(admin, Settings.Global.STAY_ON_WHILE_PLUGGED_IN,
                    String.valueOf(BatteryManager.BATTERY_PLUGGED_AC | BatteryManager.BATTERY_PLUGGED_USB | BatteryManager.BATTERY_PLUGGED_WIRELESS));
        }
        if (fork) {
            if (switched) {
                // It starts lock task by itself (lockTaskMode if_whitelisted).
                HomeScreens.open(ctx, screen, new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
                        .setComponent(screen).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), true);
            } else if (listChanged) {
                ctx.sendBroadcast(new Intent(KioskApps.ACTION_RELOAD).setPackage(ctx.getPackageName()));
            }
            changed |= listChanged;
        } else {
            // Bring the kiosk to the front (it starts lock task itself).
            Intent i = new Intent(ctx, KioskActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            HomeScreens.open(ctx, screen, i, switched);
        }
        if (fellBack) {
            return new PolicyBackend.Result("applied", "basic kiosk screen in use: the home screen stopped three times");
        }
        return PolicyBackend.Result.of(changed ? "applied" : "compliant");
    }

    /** Leave kiosk mode: home app back to normal, no lock task packages. */
    void release(boolean forget) {
        try {
            HomeScreens.show(ctx, null);
            dpm.setLockTaskPackages(admin, new String[0]);
            dpm.setGlobalSetting(admin, Settings.Global.STAY_ON_WHILE_PLUGGED_IN, "0");
        } catch (RuntimeException ignored) {
            // not device owner any more
        }
        KioskHomeGuard.clearConfig(ctx);
        ctx.sendBroadcast(new Intent(KioskActivity.ACTION_EXIT).setPackage(ctx.getPackageName()));
        ctx.sendBroadcast(new Intent(KioskApps.ACTION_EXIT).setPackage(ctx.getPackageName()));
    }
}
