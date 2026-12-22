// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.Manifest;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.UserManager;
import android.telecom.TelecomManager;
import android.util.Log;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.location.LocationReporter;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.agent.ui.LostModeActivity;
import net.yplo.mydm.core.LostMode;
import net.yplo.mydm.core.ManagementMode;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Lost mode on the phone (docs/contracts/v1.md §42.2). On a fully managed phone: a full-screen
 * {@link LostModeActivity} in lock task as the home app, no power menu, status bar or
 * notifications, safe boot and airplane mode blocked, location on and a report every 2 minutes.
 * A company-owned work profile can't take over the screen: there it only turns location reports
 * on. Personal phones refuse it. The state is in {@code lost_mode.json}; what lost mode changed
 * is remembered there and put back when it ends (command, offline code, or the agent leaving).
 *
 * <p>Security path: a command that locks the device and an offline way out.
 */
public final class LostModeManager {
    private static final String TAG = "mydm.lost";
    /** Commands that waited while the phone was lost, run by the next sync (backend state). */
    public static final String WAITING = "lost_waiting";

    private LostModeManager() {
    }

    private static List<String> restrictions() {
        List<String> r = new ArrayList<>();
        r.add(UserManager.DISALLOW_SAFE_BOOT);
        if (Build.VERSION.SDK_INT >= 28) r.add(UserManager.DISALLOW_AIRPLANE_MODE);
        return r;
    }

    public static boolean active(Context ctx) {
        return LostMode.active(AgentStore.get(ctx).lostMode());
    }

    /** {@code start_lost_mode}. */
    public static PolicyBackend.Result start(Context ctx, JSONObject command) {
        String mode = DpcBackend.currentMode(ctx);
        if (ManagementMode.BYOD.equals(mode)) {
            return new PolicyBackend.Result("not_allowed", "lost mode is not available on a personal phone");
        }
        AgentStore store = AgentStore.get(ctx);
        JSONObject st = store.lostMode();
        boolean was = LostMode.active(st);
        JSONObject p = command.optJSONObject("params");
        String bad = LostMode.start(st, p == null ? new JSONObject() : p, command.optString("command_id", null), HttpClient.nowMs());
        if (bad != null) return new PolicyBackend.Result("failed", "params." + bad + " is not valid");
        if (LostMode.playSound(st)) st.put("sound_pending", true);
        store.saveLostMode(st);
        store.queueEvent("lost_mode.started", Instant.now(), new JSONObject().put("command_id", command.optString("command_id")).put("again", was));
        if (!ManagementMode.FULLY_MANAGED.equals(mode)) {
            LocationReporter.arm(ctx);
            return new PolicyBackend.Result("done", "location reports only: the lost-mode screen needs a fully managed phone");
        }
        enforce(ctx);
        new Thread(() -> LocationReporter.locate(ctx, command.optString("command_id", null)), "mydm-lost-locate").start();
        return PolicyBackend.Result.of("done");
    }

    /**
     * Lock because the server hasn't answered for too long (contract §57): the lost-mode screen with
     * the date of the last contact, without location reports. False when the phone is lost already
     * or isn't fully managed.
     */
    static boolean lockForLostContact(Context ctx, String message, String phone) {
        AgentStore store = AgentStore.get(ctx);
        JSONObject st = store.lostMode();
        if (LostMode.active(st) || !ManagementMode.FULLY_MANAGED.equals(DpcBackend.currentMode(ctx))) return false;
        if (LostMode.startContactLoss(st, message, phone, HttpClient.nowMs()) != null) return false;
        store.saveLostMode(st);
        store.queueEvent("contact_loss.locked", Instant.now(), new JSONObject());
        turnWifiOn(ctx);
        enforce(ctx);
        return true;
    }

    /** The way back is a connection, and the person can't open the settings behind the lock. */
    @SuppressWarnings("deprecation") // still works for the device owner
    private static void turnWifiOn(Context ctx) {
        try {
            android.net.wifi.WifiManager wifi = ctx.getApplicationContext().getSystemService(android.net.wifi.WifiManager.class);
            if (wifi != null) wifi.setWifiEnabled(true);
        } catch (RuntimeException e) {
            Log.w(TAG, "Wi-Fi not turned on", e);
        }
    }

    /**
     * Hold the phone in lost mode: called after start, after each policy apply (which may have
     * changed lock task or restrictions) and after boot. Remembers the earlier state once.
     */
    public static void enforce(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        JSONObject st = store.lostMode();
        if (!LostMode.active(st)) return;
        DevicePolicyManager dpm = ctx.getSystemService(DevicePolicyManager.class);
        ComponentName admin = AdminReceiver.component(ctx);
        String pkg = ctx.getPackageName();
        if (!dpm.isDeviceOwnerApp(pkg)) {
            LocationReporter.arm(ctx);
            return;
        }
        try {
            // What to put back afterwards (remember keeps the first value only).
            LostMode.remember(st, "lock_task_packages", new JSONArray(Arrays.asList(dpm.getLockTaskPackages(admin))));
            if (Build.VERSION.SDK_INT >= 28) LostMode.remember(st, "lock_task_features", dpm.getLockTaskFeatures(admin));
            android.os.Bundle had = dpm.getUserRestrictions(admin);
            for (String r : restrictions()) LostMode.remember(st, "had_" + r, had.getBoolean(r, false));
            if (Build.VERSION.SDK_INT >= 30 && LostMode.reportsLocation(st)) {
                android.location.LocationManager lm = ctx.getSystemService(android.location.LocationManager.class);
                LostMode.remember(st, "location_was_on", lm.isLocationEnabled());
            }
            store.saveLostMode(st);

            List<String> allowed = new ArrayList<>();
            allowed.add(pkg);
            // The phone's dialer, so the call button can reach the number on the screen.
            String phone = LostMode.phone(st);
            if (phone != null) {
                TelecomManager tm = ctx.getSystemService(TelecomManager.class);
                String dialer = tm == null ? null : tm.getDefaultDialerPackage();
                if (dialer != null) allowed.add(dialer);
            }
            dpm.setLockTaskPackages(admin, allowed.toArray(new String[0]));
            // No power menu, no status bar, no notifications, no home or overview.
            // (Before Android 9 lock task has none of them anyway.)
            if (Build.VERSION.SDK_INT >= 28) dpm.setLockTaskFeatures(admin, DevicePolicyManager.LOCK_TASK_FEATURE_NONE);
            for (String r : restrictions()) dpm.addUserRestriction(admin, r);
            dpm.setStatusBarDisabled(admin, true);
            if (LostMode.reportsLocation(st)) {
                grantLocation(dpm, admin, pkg);
                if (Build.VERSION.SDK_INT >= 30) dpm.setLocationEnabled(admin, true);
            }
        } catch (RuntimeException e) {
            Log.w(TAG, "lost mode not fully enforced", e);
        }
        LocationReporter.arm(ctx);
        // Outside the block above: the screen comes up even when something in it failed.
        boolean switched = HomeScreens.show(ctx, HomeScreens.lost(ctx));
        HomeScreens.open(ctx, HomeScreens.lost(ctx), new Intent(ctx, LostModeActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP), switched);
    }

    static void grantLocation(DevicePolicyManager dpm, ComponentName admin, String pkg) {
        List<String> perms = new ArrayList<>(Arrays.asList(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION));
        if (Build.VERSION.SDK_INT >= 29) perms.add(Manifest.permission.ACCESS_BACKGROUND_LOCATION);
        for (String p : perms) {
            try {
                dpm.setPermissionGrantState(admin, pkg, p, DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED);
            } catch (RuntimeException e) {
                Log.w(TAG, "cannot grant " + p, e);
            }
        }
    }

    /**
     * Leave lost mode ({@code stop_lost_mode}, an {@code exit_lost_mode} code): put back what it
     * changed and keep the commands that waited for the next sync. False when it wasn't on.
     */
    public static boolean stop(Context ctx, String endedBy) {
        AgentStore store = AgentStore.get(ctx);
        JSONObject st = store.lostMode();
        boolean contactLoss = LostMode.contactLoss(st);
        JSONObject was = LostMode.stop(st, endedBy);
        if (was == null) return false;
        store.saveLostMode(st);
        // An offline code: not locked again before the server answers.
        if (contactLoss && "offline_code".equals(endedBy)) ContactLossGuard.released(ctx);
        DevicePolicyManager dpm = ctx.getSystemService(DevicePolicyManager.class);
        ComponentName admin = AdminReceiver.component(ctx);
        String pkg = ctx.getPackageName();
        if (dpm.isDeviceOwnerApp(pkg)) {
            try {
                // The kiosk or sign-in screen that lost mode covered is home again, else the launcher.
                HomeScreens.restore(ctx);
                dpm.setStatusBarDisabled(admin, false);
                for (String r : restrictions()) {
                    if (!was.optBoolean("had_" + r, false)) dpm.clearUserRestriction(admin, r);
                }
                JSONArray ltp = was.optJSONArray("lock_task_packages");
                List<String> prev = new ArrayList<>();
                for (int i = 0; ltp != null && i < ltp.length(); i++) prev.add(ltp.getString(i));
                dpm.setLockTaskPackages(admin, prev.toArray(new String[0]));
                if (Build.VERSION.SDK_INT >= 28 && was.has("lock_task_features")) dpm.setLockTaskFeatures(admin, was.getInt("lock_task_features"));
                if (Build.VERSION.SDK_INT >= 30 && was.has("location_was_on") && !was.getBoolean("location_was_on")
                        && !LocationReporter.reporting(ctx)) {
                    dpm.setLocationEnabled(admin, false);
                }
            } catch (RuntimeException e) {
                Log.w(TAG, "lost mode not fully undone; the next policy apply finishes it", e);
            }
        }
        ctx.sendBroadcast(new Intent(LostModeActivity.ACTION_END).setPackage(pkg));
        JSONObject bs = store.backendState();
        JSONArray w = was.optJSONArray("waiting");
        if (w != null && w.length() > 0) {
            JSONArray all = bs.optJSONArray(WAITING);
            if (all == null) all = new JSONArray();
            for (int i = 0; i < w.length(); i++) all.put(w.get(i));
            bs.put(WAITING, all);
            store.saveBackendState(bs);
        }
        store.queueEvent(contactLoss ? "contact_loss.unlocked" : "lost_mode.stopped", Instant.now(), new JSONObject().put("ended_by", endedBy));
        LocationReporter.arm(ctx);
        // The next apply brings back the kiosk or sign-in screen (persistent home) and runs what waited.
        SyncJobService.syncNow(ctx);
        return true;
    }

    /** {@code wipe_after_hours} passed by the trusted time: tell the server if it can, then wipe. */
    public static void wipeAfterDeadline(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        store.queueEvent("lost_mode.wiped", Instant.now(), new JSONObject().put("reason", "wipe_after_hours"));
        Thread upload = new Thread(() -> {
            try {
                SyncJobService.runOnce(ctx);
            } catch (Exception ignored) {
                // offline: the wipe goes ahead
            }
        });
        upload.setDaemon(true);
        upload.start();
        try {
            upload.join(15_000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (!active(ctx)) return; // the sync brought a stop_lost_mode
        new DpcBackend(ctx, null).wipe();
    }
}
