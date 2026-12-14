// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.provisioning;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.CrossProfileApps;
import android.os.Build;
import android.os.PersistableBundle;
import android.os.UserHandle;
import android.util.Log;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.core.ManagementMode;

import java.util.List;

/**
 * Work profiles on personal phones (docs/design/android-management-modes.md, "Build spec: work
 * profiles"): whether this copy of the app may start Android's work profile setup, the request
 * that starts it, and the steps the copy inside the new profile takes first.
 */
public final class WorkProfileSetup {
    private static final String TAG = "mdm.workprofile";

    private WorkProfileSetup() {}

    /** Why setup can't start here, as a string resource, or 0 when it can. */
    public static int blocker(Context ctx) {
        DevicePolicyManager d = ctx.getSystemService(DevicePolicyManager.class);
        String pkg = ctx.getPackageName();
        if (d.isDeviceOwnerApp(pkg) || d.isProfileOwnerApp(pkg) || AgentStore.get(ctx).isEnrolled()) return R.string.wp_setup_already_managed;
        if (workCopy(ctx) != null) return R.string.wp_setup_already_managed;
        if (!d.isProvisioningAllowed(DevicePolicyManager.ACTION_PROVISION_MANAGED_PROFILE)) return R.string.wp_setup_not_possible;
        return 0;
    }

    /**
     * Android's request to create a work profile, with the enrollment details as admin extras for
     * the copy of the app inside it. {@code pinHex}: the root CA's SHA-256, or null;
     * {@code noticeKey}: this side's profile notice key, or null.
     */
    public static Intent request(Context ctx, String server, String token, String pinHex, String noticeKey) {
        PersistableBundle extras = new PersistableBundle();
        extras.putString("server_url", server);
        extras.putString("enroll_token", token);
        if (pinHex != null && !pinHex.isEmpty()) extras.putString("ca_sha256", pinHex);
        extras.putString("management_mode", ManagementMode.BYOD);
        // Made on this side (WorkProfileNotices.prepare); the work copy registers it at enrollment.
        if (noticeKey != null) extras.putString(WorkProfileNotices.EXTRA, noticeKey);
        Intent i = new Intent(DevicePolicyManager.ACTION_PROVISION_MANAGED_PROFILE);
        i.putExtra(DevicePolicyManager.EXTRA_PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME, AdminReceiver.component(ctx));
        i.putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
        // MyDM works without Google: on Android 13+ with Play services, setup first tries to update
        // the device policy role holder from the internet and, without this, refuses the whole
        // setup ("Can't set up device") when that fails, as on a phone without internet access.
        if (Build.VERSION.SDK_INT >= 33) {
            i.putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ALLOW_OFFLINE, true);
        }
        return i;
    }

    /**
     * Inside a new work profile: name it and switch it on (Android leaves it off until its profile
     * owner does). Safe to call more than once; does nothing anywhere else.
     */
    public static void finishProfile(Context ctx) {
        DevicePolicyManager d = ctx.getSystemService(DevicePolicyManager.class);
        if (!d.isProfileOwnerApp(ctx.getPackageName())) return;
        ComponentName admin = AdminReceiver.component(ctx);
        try {
            AgentStore store = AgentStore.get(ctx);
            com.github.openjson.JSONObject bs = store.backendState();
            if (!bs.optBoolean("profile_named", false)) {
                d.setProfileName(admin, ctx.getString(R.string.wp_profile_name));
                bs.put("profile_named", true);
                store.saveBackendState(bs);
            }
            d.setProfileEnabled(admin);
        } catch (RuntimeException e) {
            Log.w(TAG, "cannot finish the work profile", e);
        }
    }

    /** The work profile in which a copy of this app runs, seen from the personal side, or null. */
    public static UserHandle workCopy(Context ctx) {
        if (Build.VERSION.SDK_INT < 28) return null;
        CrossProfileApps x = ctx.getSystemService(CrossProfileApps.class);
        if (x == null) return null;
        List<UserHandle> users = x.getTargetUserProfiles();
        return users.isEmpty() ? null : users.get(0);
    }

    /** Opens the work copy's status screen (the app with the briefcase). */
    public static void openWorkCopy(Context ctx) {
        UserHandle u = workCopy(ctx);
        if (u == null) return;
        ctx.getSystemService(CrossProfileApps.class).startMainActivity(
                new ComponentName(ctx, net.yplo.mydm.agent.ui.StatusActivity.class), u);
    }
}
