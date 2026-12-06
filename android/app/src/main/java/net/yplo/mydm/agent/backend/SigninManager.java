// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.ui.SigninActivity;

/**
 * {@code android.user_signin@1} in offline mode (PLAN.md, "User sign-in on enrolled devices and
 * kiosk hardening"). While nobody has signed in on the device, the agent's {@link SigninActivity}
 * is the persistent home app and runs in lock task with only the agent allowed: the launcher,
 * notifications, status bar and Settings are out of reach. The person signs in with their MyDM
 * username and password; once the server accepts them and every other setting is applied, the
 * screen records the person ({@link #SIGNED_IN}) and the next round releases the lock. Offered only
 * until the first person has signed in (owner, 1 Dec 2026).
 */
public final class SigninManager {
    /** backendState key holding the signed-in person: {id, username, display_name, at}. */
    public static final String SIGNED_IN = "signed_in_user";
    static final String ACTIVE = "signin_active";

    private final Context ctx;
    private final DevicePolicyManager dpm;
    private final ComponentName admin;

    SigninManager(Context ctx, DevicePolicyManager dpm, ComponentName admin) {
        this.ctx = ctx;
        this.dpm = dpm;
        this.admin = admin;
    }

    PolicyBackend.Result apply(JSONObject v, JSONObject bs, boolean kioskOn) {
        if (!v.optBoolean("enabled", true)) {
            release(bs, kioskOn);
            return PolicyBackend.Result.of("compliant");
        }
        if (bs.has(SIGNED_IN)) {
            release(bs, kioskOn);
            return PolicyBackend.Result.of("compliant");
        }
        if (!dpm.isDeviceOwnerApp(ctx.getPackageName())) {
            return new PolicyBackend.Result("not_allowed", "the sign-in screen needs a fully managed device");
        }
        boolean changed = !bs.optBoolean(ACTIVE, false);
        bs.put(ACTIVE, true);
        if (!kioskOn) {
            dpm.setLockTaskPackages(admin, new String[] {ctx.getPackageName()});
            dpm.setLockTaskFeatures(admin, DevicePolicyManager.LOCK_TASK_FEATURE_NONE);
        }
        IntentFilter home = new IntentFilter(Intent.ACTION_MAIN);
        home.addCategory(Intent.CATEGORY_HOME);
        home.addCategory(Intent.CATEGORY_DEFAULT);
        dpm.addPersistentPreferredActivity(admin, home, new ComponentName(ctx, SigninActivity.class));
        ctx.startActivity(new Intent(ctx, SigninActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP));
        return new PolicyBackend.Result("pending", changed ? "sign-in screen shown; waiting for the first person to sign in" : "waiting for the first person to sign in");
    }

    /** Leave the sign-in screen: the kiosk (if any) or the normal launcher takes over. */
    void release(JSONObject bs, boolean kioskOn) {
        if (!bs.optBoolean(ACTIVE, false)) return;
        bs.remove(ACTIVE);
        try {
            // With a kiosk, the kiosk keeps (or takes) the home role and the lock task list.
            if (!kioskOn) {
                dpm.clearPackagePersistentPreferredActivities(admin, ctx.getPackageName());
                dpm.setLockTaskPackages(admin, new String[0]);
            }
        } catch (RuntimeException ignored) {
            // not device owner any more
        }
        ctx.sendBroadcast(new Intent(SigninActivity.ACTION_DONE).setPackage(ctx.getPackageName()));
    }
}
