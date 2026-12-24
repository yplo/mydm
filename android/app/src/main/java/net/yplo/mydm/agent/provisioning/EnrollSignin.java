// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.provisioning;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.util.Log;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentApp;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.agent.ui.Lang;
import net.yplo.mydm.core.SyncEngine;

import java.nio.charset.StandardCharsets;

/**
 * Signing in before a personal phone enrolls (docs/design/android-work-profile-follow-ups.md,
 * part 5; contract §34). When the link needs a sign-in, the work copy asks the server for a
 * sign-in request with the link's token, shows a notification that opens the sign-in page in the
 * system browser (never a WebView, so the app never sees the password), and looks at the request
 * until the person approved. The one-time ticket then enrolls the phone instead of the token.
 * The poll key is kept sealed; the request is forgotten once used, denied or expired.
 */
final class EnrollSignin {
    private static final String TAG = "mdm.enroll";
    private static final int NOTIFICATION = 0x5197;
    private static final String KEY = "enroll_signin_poll";

    private EnrollSignin() {}

    static boolean waiting(AgentStore store) {
        return store.backendState().has("enroll_signin");
    }

    /** A new sign-in request for {@code token}, and the notification that opens it. */
    static void start(Context ctx, String url, String pin, String token) throws Exception {
        JSONObject body = new JSONObject();
        body.put("purpose", "enroll");
        body.put("enrollment_token", token);
        body.put("platform", "android");
        body.put("hostname", Build.MODEL);
        body.put("os_version", "Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")");
        SyncEngine.Response r = new HttpClient(url, pin, null).post("/device/v1/enroll/signin-requests", body);
        if (r.status != 201) throw new IllegalStateException("sign-in request: HTTP " + r.status + " " + r.body);
        JSONObject c = new JSONObject(r.body);
        AgentStore store = AgentStore.get(ctx);
        store.putSecret(KEY, c.getString("poll_key").getBytes(StandardCharsets.UTF_8));
        JSONObject bs = store.backendState();
        JSONObject s = new JSONObject();
        s.put("id", c.getString("id"));
        s.put("url", c.getString("url"));
        s.put("code", c.getString("code"));
        s.put("interval", Math.max(2, c.optInt("interval_secs", 5)));
        bs.put("enroll_signin", s);
        store.saveBackendState(bs);
        Log.i(TAG, "the enrollment link needs a sign-in; waiting for it");
        notifyPerson(ctx, s);
        SyncJobService.runIn(ctx, s.getInt("interval"));
    }

    /**
     * The ticket once the person approved, else null (and the next look is scheduled, or a new
     * request made after a denial or expiry, at the next round).
     */
    static String poll(Context ctx, String url, String pin) throws Exception {
        AgentStore store = AgentStore.get(ctx);
        JSONObject s = store.backendState().getJSONObject("enroll_signin");
        byte[] key = store.getSecret(KEY);
        if (key == null) {
            clear(ctx);
            return null;
        }
        SyncEngine.Response r = new HttpClient(url, pin, new String(key, StandardCharsets.UTF_8))
                .get("/device/v1/enroll/signin-requests/" + s.getString("id"), null);
        if (r.status == 200) {
            JSONObject st = new JSONObject(r.body);
            String status = st.optString("status");
            if ("approved".equals(status) && st.has("ticket")) return st.getString("ticket");
            if ("pending".equals(status) || "authenticated".equals(status)) {
                SyncJobService.runIn(ctx, s.optInt("interval", 5));
                return null;
            }
            Log.i(TAG, "sign-in " + status + "; asking again");
        } else {
            Log.w(TAG, "sign-in request: HTTP " + r.status);
        }
        // Denied, expired, used or gone: start over at the next round with a new request.
        clear(ctx);
        SyncJobService.syncNow(ctx);
        return null;
    }

    static void clear(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        JSONObject bs = store.backendState();
        if (bs.has("enroll_signin")) {
            bs.remove("enroll_signin");
            store.saveBackendState(bs);
        }
        store.deleteSecret(KEY);
        ctx.getSystemService(NotificationManager.class).cancel(NOTIFICATION);
    }

    private static void notifyPerson(Context ctx, JSONObject s) {
        Context l = Lang.wrap(ctx);
        String url = s.getString("url");
        Intent view = new Intent(Intent.ACTION_VIEW, Uri.parse(url))
                .addCategory(Intent.CATEGORY_BROWSABLE)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        Notification.Builder b = new Notification.Builder(ctx, AgentApp.CHANNEL)
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentTitle(l.getString(R.string.wp_signin_title))
                .setOngoing(true);
        String body;
        if (browser(ctx, view)) {
            body = l.getString(R.string.wp_signin_body, s.getString("code"));
            b.setContentIntent(PendingIntent.getActivity(ctx, NOTIFICATION, view,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
        } else {
            // No browser here: the page works in any browser, on this phone's personal side or elsewhere.
            body = l.getString(R.string.wp_signin_body_address, url, s.getString("code"));
        }
        Notification n = b.setContentText(body).setStyle(new Notification.BigTextStyle().bigText(body)).build();
        ctx.getSystemService(NotificationManager.class).notify(NOTIFICATION, n);
    }

    /**
     * Whether a browser here can open {@code view}. A work profile Android just made has none, so the
     * work copy, as the profile's owner, turns on the phone's built-in browser in it first
     * ({@link DevicePolicyManager#enableSystemApp}: system apps only, never one from elsewhere).
     */
    static boolean browser(Context ctx, Intent view) {
        if (view.resolveActivity(ctx.getPackageManager()) != null) return true;
        DevicePolicyManager dpm = ctx.getSystemService(DevicePolicyManager.class);
        if (dpm == null || !dpm.isProfileOwnerApp(ctx.getPackageName())) return false;
        try {
            int n = dpm.enableSystemApp(AdminReceiver.component(ctx), view);
            Log.i(TAG, "built-in browsers turned on in the work profile: " + n);
        } catch (RuntimeException e) {
            Log.w(TAG, "no built-in browser turned on: " + e);
        }
        return view.resolveActivity(ctx.getPackageManager()) != null;
    }
}
