// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.ui.StatusActivity;
import net.yplo.mydm.core.AppControl;
import net.yplo.mydm.core.PolicyMerge;

import com.github.openjson.JSONObject;

import java.util.HashMap;
import java.util.Map;

/**
 * Where an installed app came from (docs/design/app-provenance-tracing.md, "Step 1"): this agent,
 * Google Play or something else, as Android recorded it, and the catalog app a held setting names
 * for what this agent installed. Android 11 and later also record who really started the install,
 * which an installer can't choose; only that is used there. Before Android 11 only the installer
 * name exists, which a person with adb can choose.
 */
public final class InstallSource {
    private final Context ctx;
    private final Map<String, String> catalog = new HashMap<>();
    private final boolean play;

    public InstallSource(Context ctx) {
        this.ctx = ctx;
        PolicyMerge.Result held = StatusActivity.held(AgentStore.get(ctx));
        if (held != null) {
            for (PolicyMerge.Merged m : held.settings) {
                String type = m.setting.typeName();
                if (!"android.applications".equals(type) && !"android.play_app".equals(type)) continue;
                if (!(m.setting.value instanceof JSONObject)) continue;
                JSONObject v = (JSONObject) m.setting.value;
                JSONObject mdm = v.optJSONObject("mdm");
                String app = mdm == null ? "" : mdm.optString("app_id", "");
                if (!app.isEmpty()) catalog.put(v.optString("packageName"), app);
            }
        }
        play = isSystem(PlayApps.PLAY_STORE);
    }

    private boolean isSystem(String pkg) {
        try {
            return (ctx.getPackageManager().getApplicationInfo(pkg, 0).flags & ApplicationInfo.FLAG_SYSTEM) != 0;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    /** The app's origin; null when Android doesn't say. */
    @SuppressWarnings("deprecation")
    public AppControl.Origin of(String pkg) {
        String by;
        try {
            PackageManager pm = ctx.getPackageManager();
            by = Build.VERSION.SDK_INT >= 30
                    ? pm.getInstallSourceInfo(pkg).getInitiatingPackageName()
                    : pm.getInstallerPackageName(pkg);
        } catch (PackageManager.NameNotFoundException | RuntimeException e) {
            return null;
        }
        return AppControl.Origin.of(by, ctx.getPackageName(), play ? PlayApps.PLAY_STORE : null, catalog.get(pkg));
    }
}
