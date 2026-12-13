// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.ui.Notifications;
import net.yplo.mydm.core.ManagementMode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Pausing work apps while a device is not compliant: the {@code pause_work_apps} command
 * (docs/design/compliance-configuration.md, "How actions are built"; contract command@1).
 * {@code params.paused} true suspends every app a person can open in the work profile (on a
 * fully managed phone: every app that isn't part of the system), except this agent, so the
 * person can still see what to fix; false resumes them. The state is kept in the backend state
 * under {@code work_apps_pause}, and each policy round suspends apps installed since, so a
 * pause holds until the server lifts it. Only packages this class suspended are resumed:
 * app control keeps its own (and skips ours, {@link #packages}).
 */
public final class WorkAppsPause {
    static final String KEY = "work_apps_pause";

    private final Context ctx;
    private final DevicePolicyManager dpm;
    private final ComponentName admin;

    WorkAppsPause(Context ctx, DevicePolicyManager dpm, ComponentName admin) {
        this.ctx = ctx;
        this.dpm = dpm;
        this.admin = admin;
    }

    /** The packages a pause holds suspended now (empty when not paused). */
    static Set<String> packages(JSONObject bs) {
        JSONObject s = bs.optJSONObject(KEY);
        return s == null ? new HashSet<>() : AppControlManager.set(s, "packages");
    }

    static boolean paused(JSONObject bs) {
        JSONObject s = bs.optJSONObject(KEY);
        return s != null && s.optBoolean("paused", false);
    }

    /** What a pause covers in this management mode. */
    @SuppressWarnings("deprecation")
    private List<String> targets(String mode) {
        PackageManager pm = ctx.getPackageManager();
        boolean workProfile = ManagementMode.isWorkProfile(mode);
        String own = ctx.getPackageName();
        List<String> out = new ArrayList<>();
        for (PackageInfo p : pm.getInstalledPackages(0)) {
            if (own.equals(p.packageName)) continue;
            ApplicationInfo ai = p.applicationInfo;
            boolean system = ai != null && (ai.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
            // In a work profile everything is a work app; on a fully managed phone the system
            // (phone, settings, launcher) stays usable.
            if (system && !workProfile) continue;
            if (pm.getLaunchIntentForPackage(p.packageName) == null) continue;
            out.add(p.packageName);
        }
        return out;
    }

    /**
     * Brings the device to the held state: suspends what a pause covers (also apps installed
     * since), or resumes what it suspended. {@code appControlSuspended}: packages app control
     * holds suspended, never resumed here.
     */
    void enforce(JSONObject bs, String mode, Set<String> appControlSuspended) {
        JSONObject s = bs.optJSONObject(KEY);
        if (s == null) return;
        Set<String> had = AppControlManager.set(s, "packages");
        if (s.optBoolean("paused", false)) {
            // Every round suspends all of them again, not only new ones: an app update or
            // reinstall can lift a suspension, and the call is cheap when nothing changed.
            List<String> on = targets(mode);
            if (!on.isEmpty()) {
                String[] failed = dpm.setPackagesSuspended(admin, on.toArray(new String[0]), true);
                // Android refuses some (the default launcher, dialer, an active device admin).
                on.removeAll(Arrays.asList(failed));
                had.addAll(on);
            }
            s.put("packages", new JSONArray(had));
        } else {
            List<String> off = new ArrayList<>();
            for (String p : had) if (!appControlSuspended.contains(p)) off.add(p);
            if (!off.isEmpty()) dpm.setPackagesSuspended(admin, off.toArray(new String[0]), false);
            bs.remove(KEY);
        }
    }

    /** The command: records the wanted state, then enforces it at once. */
    PolicyBackend.Result command(JSONObject bs, String mode, JSONObject params, Set<String> appControlSuspended) {
        if (params == null || !params.has("paused")) return new PolicyBackend.Result("failed", "params.paused is required");
        boolean pause = params.optBoolean("paused");
        JSONObject s = bs.optJSONObject(KEY);
        if (s == null) {
            if (!pause) return PolicyBackend.Result.of("done");
            s = new JSONObject();
            bs.put(KEY, s);
        }
        s.put("paused", pause);
        enforce(bs, mode, appControlSuspended);
        int n = packages(bs).size();
        Notifications.workApps(ctx, pause, params.optString("body", ""));
        return new PolicyBackend.Result("done", pause ? n + " apps paused" : "apps resumed");
    }
}
