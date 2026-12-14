// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.provisioning;

import android.content.Context;
import android.os.Build;
import android.os.UserHandle;
import android.os.UserManager;
import android.util.Log;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.SyncEngine;
import net.yplo.mydm.core.WorkProfileNotice;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * Work profile notices (docs/design/android-work-profile-follow-ups.md, parts 1 and 3).
 *
 * <p>Personal side: at BYOD setup this copy makes the profile notice key and puts it in the admin
 * extras ({@link #prepare}); afterwards {@link #check} (a job every few hours and at boot) tells
 * the server when work apps are turned off or on, or the profile is gone. It holds the key, the
 * server address and the pin, nothing else: no credential, policy or inventory.
 *
 * <p>Work side: after enrollment {@link #registerPending} sends the key from the extras to the
 * server as the device, once.
 */
public final class WorkProfileNotices {
    private static final String TAG = "mdm.workprofile";
    static final String EXTRA = "notice_key";
    private static final String PENDING = "pending_notice_key";

    private WorkProfileNotices() {}

    /** Personal side, before setup starts: a new key, kept sealed; the caller puts it in the extras. */
    public static String prepare(Context ctx, String server, String pin) throws Exception {
        AgentStore store = AgentStore.get(ctx);
        String key = WorkProfileNotice.newKey(new SecureRandom());
        store.putSecret("notice_key", key.getBytes(StandardCharsets.UTF_8));
        JSONObject s = new JSONObject();
        s.put("server_url", server);
        if (pin != null && !pin.isEmpty()) s.put("ca_sha256", pin);
        store.saveNoticeState(s);
        net.yplo.mydm.agent.sync.NoticeJobService.schedule(ctx);
        return key;
    }

    /** Work side: keep the key from the admin extras until the device can register it. */
    static void keepFromExtras(Context ctx, String key) {
        if (key == null || !key.startsWith(WorkProfileNotice.KEY_PREFIX)) return;
        try {
            AgentStore.get(ctx).putSecret(PENDING, key.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            Log.w(TAG, "cannot keep the notice key", e);
        }
    }

    /** Work side, after a round: register a kept key as the device. Gone once the server has it. */
    public static void registerPending(Context ctx, HttpClient device) {
        AgentStore store = AgentStore.get(ctx);
        try {
            byte[] k = store.getSecret(PENDING);
            if (k == null) return;
            JSONObject body = new JSONObject();
            body.put("key", new String(k, StandardCharsets.UTF_8));
            SyncEngine.Response r = device.post("/device/v1/work-profile/notice-key", body);
            // 409: registered already, or this isn't a work profile; nothing more to do either way.
            if (r.status == 200 || r.status == 409 || r.status == 400) {
                store.deleteSecret(PENDING);
                Log.i(TAG, "notice key handed to the server (" + r.status + ")");
            } else {
                Log.w(TAG, "notice key not registered yet: HTTP " + r.status);
            }
        } catch (Exception e) {
            Log.w(TAG, "notice key not registered yet", e);
        }
    }

    /** Personal side: send the notice the profile's state calls for, if any. Safe to call often. */
    public static synchronized void check(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        if (store.isEnrolled()) return; // this is the work copy (or a fully managed phone)
        try {
            byte[] k = store.getSecret("notice_key");
            if (k == null) return;
            JSONObject s = store.noticeState();
            UserHandle profile = WorkProfileSetup.workCopy(ctx);
            boolean present = profile != null;
            boolean quiet = present && quiet(ctx, profile);
            if (present && !s.optBoolean("seen_profile", false)) {
                s.put("seen_profile", true);
                store.saveNoticeState(s);
            }
            String event = WorkProfileNotice.decide(s.optBoolean("seen_profile", false), present, quiet,
                    s.optString("last_sent", null));
            if (event == null) return;
            JSONObject body = new JSONObject();
            body.put("event", event);
            body.put("at", java.time.Instant.ofEpochMilli(System.currentTimeMillis()).toString());
            HttpClient http = new HttpClient(s.getString("server_url"), s.optString("ca_sha256", null),
                    new String(k, StandardCharsets.UTF_8));
            SyncEngine.Response r = http.post("/device/v1/work-profile/notice", body);
            if (r.status == 200) {
                Log.i(TAG, "told the server: " + event);
                if (WorkProfileNotice.REMOVED.equals(event)) {
                    store.clearNoticeState();
                    net.yplo.mydm.agent.sync.NoticeJobService.cancel(ctx);
                } else {
                    s.put("last_sent", event);
                    store.saveNoticeState(s);
                }
            } else if (r.status == 401 || r.status == 404) {
                // The key is no longer valid (device retired, key replaced): stop trying.
                Log.i(TAG, "the server no longer takes this notice key; forgetting it");
                store.clearNoticeState();
                net.yplo.mydm.agent.sync.NoticeJobService.cancel(ctx);
            } else {
                Log.w(TAG, "notice " + event + " not sent: HTTP " + r.status);
            }
        } catch (Exception e) {
            Log.w(TAG, "notice check failed; next time", e);
        }
    }

    private static boolean quiet(Context ctx, UserHandle profile) {
        if (Build.VERSION.SDK_INT < 24) return false;
        UserManager um = ctx.getSystemService(UserManager.class);
        try {
            return um.isQuietModeEnabled(profile);
        } catch (RuntimeException e) {
            return false;
        }
    }
}
