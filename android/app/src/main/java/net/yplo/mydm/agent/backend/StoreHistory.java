// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.util.Log;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.InstallHistory;
import net.yplo.mydm.core.PolicyMerge;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Keeps the app store's history ({@link InstallHistory}) of the apps the policies name:
 * {@code android.applications@1} and {@code android.play_app@1}. It looks before and after each
 * round applies them, when an install ends, and when the store opens.
 */
public final class StoreHistory {
    private static final Object LOCK = new Object();

    private StoreHistory() {}

    /** Compares the installed versions with the last look. Never fails the caller. */
    public static void look(Context ctx, List<PolicyMerge.Merged> settings) {
        try {
            List<InstallHistory.App> apps = new ArrayList<>();
            for (PolicyMerge.Merged x : settings) {
                String type = x.setting.typeName();
                if (!("android.applications".equals(type) || "android.play_app".equals(type)) || x.setting.major() != 1) continue;
                JSONObject v = (JSONObject) x.setting.value;
                String pkg = v.optString("packageName");
                if (!pkg.isEmpty()) apps.add(app(ctx, v, pkg));
            }
            synchronized (LOCK) {
                AgentStore store = AgentStore.get(ctx);
                JSONObject book = store.installHistory();
                if (InstallHistory.look(book, apps, now())) store.saveInstallHistory(book);
            }
        } catch (RuntimeException e) {
            Log.w("mdm.apps", "history not updated: " + e);
        }
    }

    private static InstallHistory.App app(Context ctx, JSONObject v, String pkg) {
        String type = v.optString("installType", "INSTALL_TYPE_UNSPECIFIED");
        boolean required = !("AVAILABLE".equals(type) || "INSTALL_TYPE_UNSPECIFIED".equals(type));
        long code = -1;
        String version = null;
        try {
            // An app the policy hides is still installed, so uninstalled ones are asked for too.
            PackageInfo p = ctx.getPackageManager().getPackageInfo(pkg, PackageManager.MATCH_UNINSTALLED_PACKAGES);
            if (p.applicationInfo != null && (p.applicationInfo.flags & ApplicationInfo.FLAG_INSTALLED) != 0) {
                code = Build.VERSION.SDK_INT >= 28 ? p.getLongVersionCode() : p.versionCode;
                version = p.versionName;
            }
        } catch (PackageManager.NameNotFoundException e) {
            // not installed
        }
        return new InstallHistory.App(pkg, AppInstaller.displayName(ctx, v), required, code, version);
    }

    /** An install or update of {@code pkg} didn't work. */
    static void failed(Context ctx, String pkg, String title, long code, String why, boolean asked) {
        try {
            synchronized (LOCK) {
                AgentStore store = AgentStore.get(ctx);
                JSONObject book = store.installHistory();
                InstallHistory.failed(book, pkg, title, code > 0 ? String.valueOf(code) : null, why, asked, now());
                store.saveInstallHistory(book);
            }
        } catch (RuntimeException e) {
            Log.w("mdm.apps", "history not updated: " + e);
        }
    }

    /** Why the last install or update of {@code pkg} to version {@code code} failed, or null when it didn't. */
    public static InstallHistory.Entry lastFailure(Context ctx, String pkg, long code) {
        synchronized (LOCK) {
            return InstallHistory.lastFailure(AgentStore.get(ctx).installHistory(), pkg, code);
        }
    }

    /** The last year, newest first, as {@code mdm.agent_ui@1} lets people see it. */
    public static List<InstallHistory.Entry> list(Context ctx, String query, boolean required) {
        synchronized (LOCK) {
            return InstallHistory.list(AgentStore.get(ctx).installHistory(), query, required, now());
        }
    }

    private static Instant now() {
        return Instant.ofEpochMilli(HttpClient.nowMs());
    }
}
