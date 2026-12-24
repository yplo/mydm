// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent;

import android.app.Application;
import android.app.NotificationChannel;
import android.app.NotificationManager;

import net.yplo.mydm.agent.sync.SyncJobService;

/** Process entry: notification channel and the periodic sync job. */
public final class AgentApp extends Application {
    /** MQTT push only over HTTPS with a pinned root (the broker speaks TLS only). */
    public static void startPush(android.content.Context c) {
        com.github.openjson.JSONObject cfg = AgentStore.get(c).config();
        if (cfg.optString("server_url").startsWith("https://") && !cfg.optString("ca_sha256", "").isEmpty()) {
            try {
                net.yplo.mydm.agent.push.PushService.start(c);
            } catch (RuntimeException e) {
                android.util.Log.w("mdm.push", "cannot start push service", e);
            }
        }
    }

    public static final String CHANNEL = "mdm";
    /** Questions before updates and restarts (contract §56). */
    public static final String PROMPTS = "mdm_prompts";
    /** Messages from IT (contract §60): high importance, so they show as a heads-up notification. */
    public static final String MESSAGES = "mdm_messages";

    /**
     * Android 13+ asks before an app may post notifications. As device owner the agent grants
     * itself the permission (profile owner too), so messages from IT and install progress show without a prompt
     * nobody would answer on a managed device (the same way it grants itself location for Wi-Fi).
     */
    public static void allowNotifications(android.content.Context c) {
        if (android.os.Build.VERSION.SDK_INT < 33) return;
        if (c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) == android.content.pm.PackageManager.PERMISSION_GRANTED) return;
        android.app.admin.DevicePolicyManager dpm = c.getSystemService(android.app.admin.DevicePolicyManager.class);
        // A profile owner (work profile) may grant it too, inside its profile.
        if (dpm == null || !(dpm.isDeviceOwnerApp(c.getPackageName()) || dpm.isProfileOwnerApp(c.getPackageName()))) return;
        try {
            dpm.setPermissionGrantState(AdminReceiver.component(c), c.getPackageName(),
                    android.Manifest.permission.POST_NOTIFICATIONS, android.app.admin.DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED);
        } catch (RuntimeException e) {
            android.util.Log.w("mdm.ui", "cannot allow notifications", e);
        }
    }

    /**
     * Since Android 10 a device owner reads the serial number and IMEIs only while it also holds
     * READ_PHONE_STATE, a runtime permission nobody is asked for on a managed phone. The agent grants
     * it to itself only where the company owns the phone (device owner, or the work profile of a
     * company-owned phone), never on a personal phone, whose identifiers MyDM doesn't collect.
     */
    public static void allowDeviceIds(android.content.Context c) {
        if (c.checkSelfPermission(android.Manifest.permission.READ_PHONE_STATE) == android.content.pm.PackageManager.PERMISSION_GRANTED) return;
        android.app.admin.DevicePolicyManager dpm = c.getSystemService(android.app.admin.DevicePolicyManager.class);
        if (dpm == null) return;
        String pkg = c.getPackageName();
        boolean companyOwned = dpm.isDeviceOwnerApp(pkg) || (dpm.isProfileOwnerApp(pkg)
                && android.os.Build.VERSION.SDK_INT >= 30 && dpm.isOrganizationOwnedDeviceWithManagedProfile());
        if (!companyOwned) return;
        try {
            dpm.setPermissionGrantState(AdminReceiver.component(c), pkg,
                    android.Manifest.permission.READ_PHONE_STATE, android.app.admin.DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED);
        } catch (RuntimeException e) {
            android.util.Log.w("mydm", "cannot allow reading the serial number", e);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        // Crashes of the kiosk home screen, for its fallback to the basic grid.
        net.yplo.mydm.agent.backend.KioskHomeGuard.install(this);
        try {
            net.yplo.mydm.agent.backend.HomeScreens.restore(this);
        } catch (RuntimeException e) {
            android.util.Log.w("mydm", "home app not checked: " + e);
        }
        // The app stopped while it asked about an install in the work profile.
        try {
            net.yplo.mydm.agent.backend.InstallSourceWindow.close(this);
        } catch (RuntimeException e) {
            android.util.Log.w("mydm", "install sources not checked: " + e);
        }
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, getString(R.string.channel_name), NotificationManager.IMPORTANCE_DEFAULT));
        net.yplo.mydm.agent.ui.InstallNotifications.createChannel(this);
        net.yplo.mydm.launcher.KioskHooks.onHome(net.yplo.mydm.agent.ui.KioskInstallBar::attach);
        nm.createNotificationChannel(new NotificationChannel(PROMPTS, getString(R.string.prompt_channel), NotificationManager.IMPORTANCE_HIGH));
        nm.createNotificationChannel(new NotificationChannel(MESSAGES, getString(R.string.messages_channel), NotificationManager.IMPORTANCE_HIGH));
        allowNotifications(this);
        allowDeviceIds(this);
        // Android tells only running apps about a shutdown, never a receiver in the manifest; the push
        // service keeps this process running. Before enrollment the receiver does nothing.
        registerProtected(new net.yplo.mydm.agent.location.LocationReceiver(),
                new android.content.IntentFilter(android.content.Intent.ACTION_SHUTDOWN));
        // Likewise for apps installed, updated or removed: without a running process the periodic round
        // finds the change.
        android.content.IntentFilter apps = new android.content.IntentFilter();
        apps.addAction(android.content.Intent.ACTION_PACKAGE_ADDED);
        apps.addAction(android.content.Intent.ACTION_PACKAGE_REMOVED);
        apps.addDataScheme("package");
        registerProtected(new android.content.BroadcastReceiver() {
            @Override
            public void onReceive(android.content.Context c, android.content.Intent i) {
                // An update is a removal and an addition: one of them is enough.
                boolean half = android.content.Intent.ACTION_PACKAGE_REMOVED.equals(i.getAction())
                        && i.getBooleanExtra(android.content.Intent.EXTRA_REPLACING, false);
                if (!half) SyncJobService.appsChanged(c);
            }
        }, apps);
        // USB plugged in or taken out, or the port connected to a computer (android.usb@1 monitor):
        // a round soon, which sends the inventory section usb only when it changed.
        android.content.IntentFilter usb = new android.content.IntentFilter();
        usb.addAction(net.yplo.mydm.agent.backend.UsbControl.USB_STATE);
        usb.addAction(android.hardware.usb.UsbManager.ACTION_USB_DEVICE_ATTACHED);
        usb.addAction(android.hardware.usb.UsbManager.ACTION_USB_DEVICE_DETACHED);
        usb.addAction(android.hardware.usb.UsbManager.ACTION_USB_ACCESSORY_DETACHED);
        registerProtected(new android.content.BroadcastReceiver() {
            @Override
            public void onReceive(android.content.Context c, android.content.Intent i) {
                if (isInitialStickyBroadcast()) return; // the port's state when the app started
                if (net.yplo.mydm.agent.backend.UsbControl.monitoring(c)) SyncJobService.appsChanged(c);
            }
        }, usb);
        if (AgentStore.get(this).isEnrolled()) {
            // Revoked CA certificates of the server, refused from the first connection on (contract §50.1).
            com.github.openjson.JSONObject revokedCfg = AgentStore.get(this).config();
            net.yplo.mydm.agent.net.HttpClient.setRevoked(
                    net.yplo.mydm.core.ServerTrust.parsePins(revokedCfg.optString("ca_revoked", "")),
                    net.yplo.mydm.core.ServerTrust.parsePins(revokedCfg.optString("ca_revoked_keys", "")));
            SyncJobService.schedulePeriodic(this);
            startPush(this);
        } else if (AgentStore.get(this).noticeState().has("server_url")) {
            // The personal side of a work-profile phone: while this process runs, profile broadcasts
            // (work apps off or on, profile removed) are heard at once; otherwise the job looks.
            android.content.IntentFilter f = new android.content.IntentFilter();
            f.addAction(android.content.Intent.ACTION_MANAGED_PROFILE_UNAVAILABLE);
            f.addAction(android.content.Intent.ACTION_MANAGED_PROFILE_AVAILABLE);
            f.addAction(android.content.Intent.ACTION_MANAGED_PROFILE_REMOVED);
            android.content.BroadcastReceiver r = new android.content.BroadcastReceiver() {
                @Override
                public void onReceive(android.content.Context c, android.content.Intent i) {
                    net.yplo.mydm.agent.sync.NoticeJobService.checkSoon(c);
                }
            };
            registerProtected(r, f);
        }
    }

    /** A receiver for the system's own broadcasts only. */
    private void registerProtected(android.content.BroadcastReceiver r, android.content.IntentFilter f) {
        if (android.os.Build.VERSION.SDK_INT >= 33) registerReceiver(r, f, RECEIVER_NOT_EXPORTED);
        else registerReceiver(r, f);
    }
}
