// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.os.Build;

import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.List;

/**
 * {@code mdm.server_access@1} on Android (docs/design/server-access-policy.md): Android has no
 * firewall a device owner controls, so the one thing that can cut the agent off from MyDM is an
 * always-on VPN in lockdown mode. The agent adds itself to that VPN's lockdown allow list (Android
 * 10+), records that it did, and takes itself out again when no policy carries the setting. A VPN
 * set by someone else keeps its package and lockdown; only the allow list gains the agent.
 */
final class LockdownVpnAccess {
    static final String STATE = "server_access_vpn";

    private LockdownVpnAccess() {}

    static PolicyBackend.Result apply(Context ctx, DevicePolicyManager dpm, ComponentName admin, JSONObject bs) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return new PolicyBackend.Result("compliant", "nothing to open on this Android version");
        }
        String vpn = dpm.getAlwaysOnVpnPackage(admin);
        if (vpn == null || !dpm.isAlwaysOnVpnLockdownEnabled(admin)) {
            return PolicyBackend.Result.of("compliant");
        }
        String self = ctx.getPackageName();
        java.util.Set<String> allow = dpm.getAlwaysOnVpnLockdownWhitelist(admin);
        if (allow != null && allow.contains(self)) return PolicyBackend.Result.of("compliant");
        List<String> next = new ArrayList<>();
        if (allow != null) next.addAll(allow);
        next.add(self);
        try {
            dpm.setAlwaysOnVpnPackage(admin, vpn, true, new java.util.HashSet<>(next));
            bs.put(STATE, new JSONObject().put("vpn", vpn));
            return PolicyBackend.Result.of("applied");
        } catch (Exception e) {
            return new PolicyBackend.Result("failed", "the always-on VPN's allow list: " + e.getMessage());
        }
    }

    /** No policy carries the setting any more: the agent leaves the allow list it joined. */
    static void release(Context ctx, DevicePolicyManager dpm, ComponentName admin, JSONObject bs) {
        JSONObject had = bs.optJSONObject(STATE);
        if (had == null) return;
        bs.remove(STATE);
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return;
        try {
            String vpn = dpm.getAlwaysOnVpnPackage(admin);
            if (vpn == null || !vpn.equals(had.optString("vpn")) || !dpm.isAlwaysOnVpnLockdownEnabled(admin)) return;
            java.util.Set<String> allow = dpm.getAlwaysOnVpnLockdownWhitelist(admin);
            if (allow == null || !allow.contains(ctx.getPackageName())) return;
            java.util.Set<String> next = new java.util.HashSet<>(allow);
            next.remove(ctx.getPackageName());
            dpm.setAlwaysOnVpnPackage(admin, vpn, true, next);
        } catch (Exception ignored) {
            // Retried at the next round only if recorded; leaving the agent allowed is harmless.
        }
    }
}
