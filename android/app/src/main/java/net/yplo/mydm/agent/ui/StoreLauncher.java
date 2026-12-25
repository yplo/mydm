// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;

import com.github.openjson.JSONObject;

import net.yplo.mydm.core.PolicyMerge;

import java.util.List;

/**
 * "MyDM Store" in the phone's launcher: the manifest's activity alias {@code StoreLauncher} for
 * {@link StoreActivity}. It ships switched off, so a phone that isn't enrolled, and the personal side
 * of a phone with a work profile, show no empty store. Each round switches it on unless
 * {@code mdm.agent_ui@1} turns the store off. {@link StoreActivity} itself stays on for the kiosk,
 * the status screen and notifications.
 */
public final class StoreLauncher {
    private static final String ALIAS = "net.yplo.mydm.agent.ui.StoreLauncher";

    private StoreLauncher() {
    }

    /** Whether the policy's settings show the store (the default). */
    static boolean wanted(List<PolicyMerge.Merged> settings) {
        for (PolicyMerge.Merged m : settings) {
            if ("mdm.agent_ui".equals(m.setting.typeName()) && m.setting.major() == 1
                    && m.setting.value instanceof JSONObject) {
                return ((JSONObject) m.setting.value).optBoolean("show_app_store", true);
            }
        }
        return true;
    }

    /** After a round applied these settings. */
    public static void follow(Context c, List<PolicyMerge.Merged> settings) {
        show(c, wanted(settings));
    }

    public static void show(Context c, boolean on) {
        PackageManager pm = c.getPackageManager();
        ComponentName alias = new ComponentName(c.getPackageName(), ALIAS);
        int want = on ? PackageManager.COMPONENT_ENABLED_STATE_ENABLED : PackageManager.COMPONENT_ENABLED_STATE_DEFAULT;
        if (pm.getComponentEnabledSetting(alias) == want) return;
        pm.setComponentEnabledSetting(alias, want, PackageManager.DONT_KILL_APP);
    }

    /**
     * The alias is open to every app, {@link StoreActivity} isn't: what another app adds to the
     * intent (a web app to put on the home screen, a search) is dropped.
     */
    static void dropForeignExtras(Intent i) {
        ComponentName by = i.getComponent();
        if (by == null || !StoreActivity.class.getName().equals(by.getClassName())) i.replaceExtras((android.os.Bundle) null);
    }
}
