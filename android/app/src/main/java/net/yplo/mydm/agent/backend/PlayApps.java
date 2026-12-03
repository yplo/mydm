// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.net.Uri;
import android.os.Build;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentApp;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.ui.Lang;
import net.yplo.mydm.core.B64;

/**
 * {@code android.play_app@1} in offline mode (PLAN.md, "App catalog import from Google Play and
 * F-Droid"): an app the device gets from the Google Play Store, never from the MDM. A device owner
 * can't make the Play Store install silently without managed Google Play (AMAPI mode), so a
 * required app that is missing is asked for: a notification opens its Play Store page, at most
 * once a day, and the setting stays {@code pending} until the app is there. Offered apps show in
 * the app store screen; blocked apps are removed like any blocked app. Without the Play Store the
 * setting is {@code unsupported} (which counts as compliant).
 */
public final class PlayApps {
    public static final String PLAY_STORE = "com.android.vending";
    private static final long NOTIFY_EVERY_MS = 24L * 60 * 60 * 1000;

    private final Context ctx;
    private final AppInstaller apps;

    PlayApps(Context ctx, AppInstaller apps) {
        this.ctx = ctx;
        this.apps = apps;
    }

    /** Whether the Google Play Store is installed and enabled. */
    public static boolean hasPlayStore(Context ctx) {
        try {
            return ctx.getPackageManager().getApplicationInfo(PLAY_STORE, 0).enabled;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    /** Opens the app's page in the Play Store app. */
    public static Intent playPage(String pkg) {
        return new Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=" + Uri.encode(pkg)))
                .setPackage(PLAY_STORE)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }

    /** The name to show: {@code mdm.name}, else the package name. */
    public static String name(JSONObject v) {
        String n = AppInstaller.policyName(v);
        return n == null ? v.optString("packageName") : n;
    }

    PolicyBackend.Result apply(JSONObject v, JSONObject state) {
        String pkg = v.getString("packageName");
        String type = v.optString("installType", "AVAILABLE");
        if (pkg.equals(ctx.getPackageName())) {
            return new PolicyBackend.Result("unsupported", "the agent updates itself through signed agent releases");
        }
        if ("BLOCKED".equals(type)) {
            return apps.apply(new JSONObject().put("packageName", pkg).put("installType", "BLOCKED"), state);
        }
        if (!"AVAILABLE".equals(type) && !"FORCE_INSTALLED".equals(type)) {
            return new PolicyBackend.Result("unsupported", "installType " + type);
        }
        long have = apps.installedVersion(pkg);
        if (have >= 0) {
            String bad = signerMismatch(pkg, v);
            if (bad != null) return new PolicyBackend.Result("failed", bad);
            long min = v.optLong("minimumVersionCode", 0);
            if ("FORCE_INSTALLED".equals(type) && have < min) {
                if (!hasPlayStore(ctx)) return new PolicyBackend.Result("unsupported", "the Google Play Store isn't on this device");
                ask(pkg, v, state, R.string.play_update_text);
                return new PolicyBackend.Result("pending", "version " + have + " is older than " + min + ": waiting for the user to update it from Google Play");
            }
            state.remove("play_asked:" + pkg);
            // Hidden and uninstall-blocked flags, as for apps from the content store.
            JSONObject extras = new JSONObject(v.toString()).put("installType", "AVAILABLE");
            return apps.apply(extras, state);
        }
        if (!hasPlayStore(ctx)) {
            return new PolicyBackend.Result("unsupported", "the Google Play Store isn't on this device");
        }
        if ("AVAILABLE".equals(type)) return PolicyBackend.Result.of("compliant");
        ask(pkg, v, state, R.string.play_required_text);
        return new PolicyBackend.Result("pending", "waiting for the user to install it from Google Play");
    }

    /** A notification that opens the Play Store page, at most once a day per app. */
    private void ask(String pkg, JSONObject v, JSONObject state, int text) {
        long now = System.currentTimeMillis();
        long last = state.optLong("play_asked:" + pkg, 0);
        if (now - last < NOTIFY_EVERY_MS && last <= now) return;
        state.put("play_asked:" + pkg, now);
        Context l = Lang.wrap(ctx);
        PendingIntent open = PendingIntent.getActivity(ctx, pkg.hashCode(), playPage(pkg),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        String body = l.getString(text, name(v));
        Notification n = new Notification.Builder(ctx, AgentApp.CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setContentTitle(l.getString(R.string.play_required_title))
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setContentIntent(open)
                .setAutoCancel(true)
                .build();
        ctx.getSystemService(NotificationManager.class).notify(("play:" + pkg).hashCode(), n);
    }

    /** Why the installed copy isn't the app the policy means (another signer), or null. */
    @SuppressWarnings("deprecation")
    private String signerMismatch(String pkg, JSONObject v) {
        JSONObject mdm = v.optJSONObject("mdm");
        String want = mdm == null ? "" : mdm.optString("signingCertSha256", "");
        if (want.isEmpty()) return null;
        try {
            PackageManager pm = ctx.getPackageManager();
            Signature[] sigs;
            if (Build.VERSION.SDK_INT >= 28) {
                PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
                sigs = pi.signingInfo == null ? null
                        : (pi.signingInfo.hasMultipleSigners() ? pi.signingInfo.getApkContentsSigners() : pi.signingInfo.getSigningCertificateHistory());
            } else {
                sigs = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures;
            }
            if (sigs != null) for (Signature s : sigs) if (B64.sha256Hex(s.toByteArray()).equals(want)) return null;
            return "the installed app is signed by another certificate than the policy names";
        } catch (PackageManager.NameNotFoundException e) {
            return null;
        }
    }
}
