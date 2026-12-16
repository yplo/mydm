// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.text.format.DateUtils;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentApp;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.backend.DownloadGate;
import net.yplo.mydm.core.DownloadRules;

/**
 * Native notifications for admin messages (PLAN.md, "Progress and notifications on devices") and
 * the agent's own reminders.
 */
public final class Notifications {
    private Notifications() {}

    public static void message(Context ctx, JSONObject params) {
        String fallback = Lang.wrap(ctx).getString(net.yplo.mydm.agent.R.string.message_from_it);
        String title = params == null ? fallback : params.optString("title", fallback);
        String body = params == null ? "" : params.optString("body", "");
        Notification n = new Notification.Builder(ctx, AgentApp.CHANNEL)
                .setSmallIcon(net.yplo.mydm.agent.R.drawable.ic_stat_shield)
                .setContentTitle(title.length() > 100 ? title.substring(0, 100) : title)
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body.length() > 2000 ? body.substring(0, 2000) : body))
                .build();
        ctx.getSystemService(NotificationManager.class).notify((int) (System.currentTimeMillis() & 0x7fffffff), n);
    }

    /**
     * Work apps paused or resumed by a compliance plan ({@code pause_work_apps}); {@code body}
     * replaces the default text when the server sends one.
     */
    public static void workApps(Context ctx, boolean paused, String body) {
        Context c = Lang.wrap(ctx);
        JSONObject p = new JSONObject();
        p.put("title", c.getString(paused ? net.yplo.mydm.agent.R.string.work_apps_paused_title
                : net.yplo.mydm.agent.R.string.work_apps_resumed_title));
        p.put("body", body != null && !body.isEmpty() ? body : c.getString(paused
                ? net.yplo.mydm.agent.R.string.work_apps_paused_body
                : net.yplo.mydm.agent.R.string.work_apps_resumed_body));
        message(ctx, p);
    }

    /** One notification for the download pause reminder, replaced rather than stacked. */
    private static final int PAUSE_ENDING_ID = 0x6d79_0045;

    /**
     * Downloads start again soon (an hour before, or later after a restart or Doze): the person's pause ({@code mdm.download_rules@1}, contract
     * §45) ends at {@code untilMs}. Tapping it opens the status screen, where Resume is; in a kiosk the
     * screen its buttons offer, or nothing ({@link DownloadRules#reminderOpens}).
     */
    public static void pauseEnding(Context ctx, long untilMs) {
        Context c = Lang.wrap(ctx);
        String when = DateUtils.formatDateTime(c, untilMs, DateUtils.FORMAT_SHOW_DATE | DateUtils.FORMAT_SHOW_TIME);
        String body = c.getString(net.yplo.mydm.agent.R.string.download_pause_ending_body, when);
        // Where the tap goes: the status screen, or in a kiosk only a screen its own buttons open
        // (DownloadRules.reminderOpens). The agent's screens run inside lock task, so the tap never
        // leaves the kiosk; Back returns to it.
        AgentStore store = AgentStore.get(ctx);
        String opens = DownloadRules.reminderOpens(DownloadGate.currentRules(ctx),
                store.backendState().optJSONObject("kiosk"), StatusActivity.agentUi(store));
        Class<?> screen = DownloadRules.OPEN_STORE.equals(opens) ? StoreActivity.class
                : DownloadRules.OPEN_STATUS.equals(opens) ? StatusActivity.class : null;
        Notification.Builder b = new Notification.Builder(ctx, AgentApp.CHANNEL)
                .setSmallIcon(net.yplo.mydm.agent.R.drawable.ic_stat_shield)
                .setContentTitle(c.getString(net.yplo.mydm.agent.R.string.download_pause_ending_title))
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setAutoCancel(true);
        if (screen != null) {
            Intent open = new Intent(ctx, screen).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            b.setContentIntent(PendingIntent.getActivity(ctx, PAUSE_ENDING_ID, open,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        }
        Notification n = b
                // Gone by itself once the pause is over.
                .setTimeoutAfter(Math.max(1, untilMs - System.currentTimeMillis()))
                .build();
        ctx.getSystemService(NotificationManager.class).notify(PAUSE_ENDING_ID, n);
    }

    /** The pause ended early (Resume): its reminder is no longer true. */
    public static void cancelPauseEnding(Context ctx) {
        ctx.getSystemService(NotificationManager.class).cancel(PAUSE_ENDING_ID);
    }
}
