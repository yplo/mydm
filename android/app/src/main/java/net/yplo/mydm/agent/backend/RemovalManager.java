// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.Context;
import android.util.Log;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.ui.Lang;
import net.yplo.mydm.agent.ui.Notifications;
import net.yplo.mydm.core.ManagementMode;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.RemovalRequests;
import net.yplo.mydm.core.SyncEngine;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Removal requests on Android ({@code mdm.removal_request@1}; docs/design/removal-requests.md):
 * sends and takes back the person's request, keeps the server's answer for the status screen, and
 * holds an approved unenroll until its notice has run out. The decisions are
 * {@link RemovalRequests}'s.
 */
public final class RemovalManager {
    private static final String TAG = "MdmRemoval";
    private static final Object LOCK = new Object();

    private RemovalManager() {}

    private interface Change {
        void on(JSONObject s);
    }

    /** What is known now; changing the returned object changes nothing. */
    public static JSONObject state(Context ctx) {
        return AgentStore.get(ctx).removal();
    }

    /** The sync job and the status screen both change the state. */
    private static void update(Context ctx, Change c) {
        synchronized (LOCK) {
            JSONObject s = state(ctx);
            String before = s.toString();
            c.on(s);
            if (!s.toString().equals(before)) AgentStore.get(ctx).saveRemoval(s);
        }
    }

    /** Remembers whether this round's policy lets people ask. */
    public static void remember(Context ctx, List<PolicyMerge.Merged> settings) {
        JSONObject[] rules = {null};
        for (PolicyMerge.Merged m : settings) {
            if (RemovalRequests.SETTING_NAME.equals(m.setting.typeName()) && m.setting.major() == 1
                    && m.setting.value instanceof JSONObject) {
                rules[0] = (JSONObject) m.setting.value;
                break;
            }
        }
        update(ctx, s -> {
            if (rules[0] == null) s.remove("rules");
            else s.put("rules", rules[0]);
        });
    }

    /** Once a round: the server's answer to an open request; tells the person what became of it. */
    public static void refresh(Context ctx, HttpClient http) throws IOException {
        JSONObject before = state(ctx);
        if (!RemovalRequests.refreshDue(before)) return;
        SyncEngine.Response r = http.get(RemovalRequests.PATH, null);
        if (r.status == 404) return; // an older server: the status screen offers nothing
        if (r.status != 200) throw new IOException("removal request: HTTP " + r.status);
        JSONObject answer = new JSONObject(r.body);
        update(ctx, s -> s.put("answer", answer));
        JSONObject was = RemovalRequests.request(before);
        JSONObject is = answer.optJSONObject("request");
        if (was == null || is == null || !was.optString("id").equals(is.optString("id"))) return;
        Context c = Lang.wrap(ctx);
        String state = is.optString("state");
        if (state.equals(was.optString("state"))) return;
        if ("declined".equals(state)) {
            String note = is.optString("note", "");
            tell(ctx, c.getString(R.string.removal_declined_title), note.isEmpty() ? c.getString(R.string.status_ask_it) : note);
        } else if ("cancelled".equals(state)) {
            tell(ctx, c.getString(R.string.removal_cancelled_title), c.getString(R.string.removal_cancelled_body));
        }
    }

    /**
     * Seconds an approved unenroll still waits, 0 to carry it out now. The first time, the person
     * is told. A held command stays unacknowledged, so an admin can still take the approval back.
     */
    public static long hold(Context ctx, JSONObject command) {
        if (!"unenroll".equals(command.optString("type"))) return 0;
        long[] left = {0};
        boolean[] first = {false};
        update(ctx, s -> {
            JSONObject n = s.optJSONObject("notice");
            first[0] = n == null || !command.optString("command_id").equals(n.optString("command_id"));
            left[0] = RemovalRequests.hold(s, command, OfflineCodes.boot(ctx), OfflineCodes.elapsed());
        });
        if (left[0] > 0 && first[0]) {
            Context c = Lang.wrap(ctx);
            long minutes = (left[0] + 59) / 60;
            boolean profile = ManagementMode.isWorkProfile(DpcBackend.currentMode(ctx));
            tell(ctx, c.getString(R.string.removal_notice_title),
                    c.getString(profile ? R.string.removal_notice_profile : R.string.removal_notice_body, minutes));
        }
        return left[0];
    }

    /** Ends a notice whose command this round's sync no longer handed out. */
    public static void settle(Context ctx, List<String> handedOut) {
        update(ctx, s -> RemovalRequests.settle(s, handedOut));
    }

    /** Seconds until this device leaves management, 0 without a running notice. */
    public static long leavingSecs(Context ctx) {
        return RemovalRequests.leavingSecs(state(ctx), OfflineCodes.boot(ctx), OfflineCodes.elapsed());
    }

    /** Sends the person's request ({@code reason}), or takes it back ({@code null}). Not on the main thread. */
    public static boolean send(Context ctx, String reason) {
        try {
            AgentStore store = AgentStore.get(ctx);
            JSONObject cfg = store.config();
            HttpClient http = new HttpClient(cfg.getString("server_url"), cfg.optString("ca_sha256", null),
                    new String(store.getSecret("credential"), StandardCharsets.UTF_8));
            SyncEngine.Response r = reason == null ? http.delete(RemovalRequests.PATH)
                    : http.post(RemovalRequests.PATH, new JSONObject().put("reason", reason));
            if (r.status != 200) {
                Log.w(TAG, "removal request refused: HTTP " + r.status);
                return false;
            }
            JSONObject answer = new JSONObject(r.body);
            update(ctx, s -> s.put("answer", answer));
            return true;
        } catch (Exception e) {
            Log.w(TAG, "removal request not sent", e);
            return false;
        }
    }

    private static void tell(Context ctx, String title, String body) {
        Notifications.message(ctx, new JSONObject().put("title", title).put("body", body));
    }
}
