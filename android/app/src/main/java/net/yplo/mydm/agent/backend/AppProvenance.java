// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.AppOpsManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PermissionInfo;
import android.content.pm.ResolveInfo;
import android.content.pm.Signature;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.provider.Telephony;
import android.telecom.TelecomManager;
import android.util.Log;
import android.view.accessibility.AccessibilityManager;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.ui.StatusActivity;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.Provenance;

import java.io.FileInputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Reads what {@link Provenance} compares: who started each install, the signing certificate, and
 * the permissions and roles each app holds. Read-only. In a work profile Android shows only the
 * profile's apps, so nothing of a phone's personal side is read.
 */
public final class AppProvenance {
    private static final String TAG = "AppProvenance";
    /** App-ops an admin would want to know of, with their area in the trace. */
    private static final String[][] OPS = {
            {"usage_access", "android:get_usage_stats"},
            {"install_apps", "android:request_install_packages"},
            {"vpn", "android:activate_vpn"},
            {"draw_over_apps", "android:system_alert_window"},
    };

    private final Context ctx;
    private final PackageManager pm;
    private final Map<String, Boolean> dangerous = new HashMap<>();

    private AppProvenance(Context ctx) {
        this.ctx = ctx;
        this.pm = ctx.getPackageManager();
    }

    /** Looks once and returns the section; null when it can't be read this time. */
    public static JSONObject look(Context ctx) {
        try {
            AgentStore store = AgentStore.get(ctx);
            AppProvenance p = new AppProvenance(ctx);
            List<Provenance.App> apps = p.apps();
            PolicyMerge.Result held = StatusActivity.held(store);
            String play = p.isSystem(PlayApps.PLAY_STORE) ? PlayApps.PLAY_STORE : null;
            JSONObject state = Provenance.look(store.provenance(), apps, ctx.getPackageName(), play, p.installers(),
                    held == null ? Collections.emptyList() : held.settings, p::apk);
            store.saveProvenance(state);
            return Provenance.section(state);
        } catch (RuntimeException e) {
            Log.w(TAG, "app origins not read; retried next round", e);
            return null;
        }
    }

    private boolean isSystem(String pkg) {
        try {
            return (pm.getApplicationInfo(pkg, 0).flags & ApplicationInfo.FLAG_SYSTEM) != 0;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    /** The system's screens that install an APK file somebody opened. */
    private Set<String> installers() {
        Set<String> out = new HashSet<>();
        Intent i = new Intent(Intent.ACTION_VIEW).setDataAndType(Uri.parse("content://x/x.apk"), "application/vnd.android.package-archive");
        for (ResolveInfo r : pm.queryIntentActivities(i, PackageManager.MATCH_SYSTEM_ONLY)) out.add(r.activityInfo.packageName);
        return out;
    }

    @SuppressWarnings("deprecation")
    private List<Provenance.App> apps() {
        int flags = PackageManager.GET_PERMISSIONS
                | (Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES);
        // Hidden apps too, or an app that app control hid would look uninstalled.
        List<PackageInfo> list = pm.getInstalledPackages(flags | PackageManager.MATCH_UNINSTALLED_PACKAGES);
        Map<String, Set<String>> roles = roles();
        List<Provenance.App> out = new ArrayList<>();
        for (PackageInfo p : list) {
            ApplicationInfo ai = p.applicationInfo;
            if (ai == null || (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0 || p.packageName.equals(ctx.getPackageName())) continue;
            // Really uninstalled with its data kept; a hidden app still has its file.
            if (ai.sourceDir == null || !new java.io.File(ai.sourceDir).exists()) continue;
            Provenance.App a = new Provenance.App();
            a.pkg = p.packageName;
            a.name = String.valueOf(pm.getApplicationLabel(ai));
            a.version = p.versionName;
            a.versionCode = Build.VERSION.SDK_INT >= 28 ? p.getLongVersionCode() : p.versionCode;
            a.installedAt = Instant.ofEpochMilli(p.lastUpdateTime).toString();
            a.by = startedBy(p.packageName);
            a.cert = cert(p);
            powers(p, a.powers);
            Set<String> r = roles.get(p.packageName);
            if (r != null) a.powers.addAll(r);
            out.add(a);
        }
        return out;
    }

    /** As {@link InstallSource}: from Android 11 on, who really started the install. */
    @SuppressWarnings("deprecation")
    private String startedBy(String pkg) {
        try {
            return Build.VERSION.SDK_INT >= 30 ? pm.getInstallSourceInfo(pkg).getInitiatingPackageName() : pm.getInstallerPackageName(pkg);
        } catch (PackageManager.NameNotFoundException | RuntimeException e) {
            return null;
        }
    }

    /** The certificate that signs the app now (the history runs from the oldest). */
    @SuppressWarnings("deprecation")
    private static String cert(PackageInfo p) {
        Signature[] s = Build.VERSION.SDK_INT < 28 ? p.signatures
                : p.signingInfo == null ? null
                : p.signingInfo.hasMultipleSigners() ? p.signingInfo.getApkContentsSigners() : p.signingInfo.getSigningCertificateHistory();
        if (s == null || s.length == 0) return null;
        String h = AppControlManager.certSha256(s[s.length - 1]);
        return h.isEmpty() ? null : h;
    }

    @SuppressWarnings("deprecation")
    private void powers(PackageInfo p, Set<String> out) {
        String[] names = p.requestedPermissions;
        int[] flags = p.requestedPermissionsFlags;
        if (names != null && flags != null) {
            for (int i = 0; i < names.length && i < flags.length; i++) {
                if ((flags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0 && isDangerous(names[i])) out.add("permission\t" + names[i]);
            }
        }
        AppOpsManager ops = ctx.getSystemService(AppOpsManager.class);
        for (String[] op : OPS) {
            try {
                int mode = Build.VERSION.SDK_INT >= 29
                        ? ops.unsafeCheckOpNoThrow(op[1], p.applicationInfo.uid, p.packageName)
                        : ops.checkOpNoThrow(op[1], p.applicationInfo.uid, p.packageName);
                if (mode == AppOpsManager.MODE_ALLOWED) out.add(op[0] + "\t" + p.packageName);
            } catch (RuntimeException ignored) {
                // an op this Android doesn't have, or doesn't let others read
            }
        }
    }

    @SuppressWarnings("deprecation")
    private boolean isDangerous(String permission) {
        Boolean known = dangerous.get(permission);
        if (known != null) return known;
        boolean d;
        try {
            PermissionInfo i = pm.getPermissionInfo(permission, 0);
            d = (i.protectionLevel & PermissionInfo.PROTECTION_MASK_BASE) == PermissionInfo.PROTECTION_DANGEROUS;
        } catch (PackageManager.NameNotFoundException e) {
            d = false;
        }
        dangerous.put(permission, d);
        return d;
    }

    /** Roles and special access by package. */
    private Map<String, Set<String>> roles() {
        Map<String, Set<String>> out = new HashMap<>();
        AccessibilityManager am = ctx.getSystemService(AccessibilityManager.class);
        for (AccessibilityServiceInfo s : am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)) {
            if (s.getId() != null) add(out, "accessibility", ComponentName.unflattenFromString(s.getId()));
        }
        String listeners = Settings.Secure.getString(ctx.getContentResolver(), "enabled_notification_listeners");
        if (listeners != null) for (String c : listeners.split(":")) add(out, "notification_listener", ComponentName.unflattenFromString(c));
        List<ComponentName> admins = ctx.getSystemService(DevicePolicyManager.class).getActiveAdmins();
        if (admins != null) for (ComponentName c : admins) add(out, "device_admin", c);
        add(out, "default_sms", Telephony.Sms.getDefaultSmsPackage(ctx));
        TelecomManager tm = ctx.getSystemService(TelecomManager.class);
        if (tm != null) add(out, "default_dialer", tm.getDefaultDialerPackage());
        return out;
    }

    private static void add(Map<String, Set<String>> out, String area, ComponentName c) {
        if (c != null) out.computeIfAbsent(c.getPackageName(), k -> new HashSet<>()).add(area + "\t" + c.flattenToShortString());
    }

    private static void add(Map<String, Set<String>> out, String area, String pkg) {
        if (pkg != null) out.computeIfAbsent(pkg, k -> new HashSet<>()).add(area + "\t" + pkg);
    }

    private Provenance.Apk apk(String pkg) {
        try {
            String path = pm.getApplicationInfo(pkg, PackageManager.MATCH_UNINSTALLED_PACKAGES).sourceDir;
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[64 * 1024];
            try (InputStream in = new FileInputStream(path)) {
                for (int n; (n = in.read(buf)) > 0; ) d.update(buf, 0, n);
            }
            return new Provenance.Apk(path, AgentStore.hex(d.digest()).toLowerCase(Locale.ROOT));
        } catch (Exception e) {
            return null;
        }
    }
}
