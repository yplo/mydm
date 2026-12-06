// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent;

import android.app.admin.DeviceAdminReceiver;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.PersistableBundle;

import net.yplo.mydm.agent.provisioning.Enrollment;

/**
 * Device/profile owner receiver. Provisioning hands over the admin extras here: the QR's (pre-Android
 * 10 path) and, inside a new work profile, the personal phone setup's.
 */
public final class AdminReceiver extends DeviceAdminReceiver {

    public static ComponentName component(Context c) {
        return new ComponentName(c.getApplicationContext(), AdminReceiver.class);
    }

    @Override
    public void onEnabled(Context context, Intent intent) {
        // Also covers device owner set by adb (lab) after the process started.
        AgentApp.allowNotifications(context);
    }

    @Override
    public void onProfileProvisioningComplete(Context context, Intent intent) {
        AgentApp.allowNotifications(context);
        // A new work profile stays off until its profile owner switches it on.
        net.yplo.mydm.agent.provisioning.WorkProfileSetup.finishProfile(context);
        PersistableBundle extras = intent.getParcelableExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE);
        android.util.Log.i("mdm.enroll", "profile provisioning complete; admin extras " + (extras == null ? "missing" : "present"));
        if (extras != null) Enrollment.startFromExtras(context, extras);
    }
}
