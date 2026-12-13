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

    @Override
    public void onCreate() {
        super.onCreate();
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, getString(R.string.channel_name), NotificationManager.IMPORTANCE_DEFAULT));
        net.yplo.mydm.agent.ui.InstallNotifications.createChannel(this);
        allowNotifications(this);
        if (AgentStore.get(this).isEnrolled()) {
            SyncJobService.schedulePeriodic(this);
            startPush(this);
        }
    }
}
