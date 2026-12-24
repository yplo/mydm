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
import net.yplo.mydm.agent.backend.InstallPromptReceiver;
import net.yplo.mydm.agent.backend.PromptGate;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.DownloadRules;
import net.yplo.mydm.core.InstallPrompts;

/**
 * Native notifications for admin messages (PLAN.md, "Progress and notifications on devices") and
 * the agent's own reminders.
 */
public final class Notifications {
    private Notifications() {}

    public static void message(Context ctx, JSONObject params) {
        message(ctx, null, params);
    }

    /**
     * A message from IT (contract §60) on the channel {@link AgentApp#MESSAGES}, which shows it as
     * a heads-up notification. {@code id} (the command id) keeps one notification per message, so
     * the same command delivered again replaces it instead of stacking. Tapping it opens the status
     * screen where the person may open it (not in a kiosk that hides it:
     * {@link DownloadRules#reminderOpens}).
     */
    public static void message(Context ctx, String id, JSONObject params) {
        String fallback = Lang.wrap(ctx).getString(net.yplo.mydm.agent.R.string.message_from_it);
        String title = params == null ? fallback : params.optString("title", fallback);
        if (title.isEmpty()) title = fallback;
        String body = params == null ? "" : params.optString("body", "");
        if (body.length() > 2000) body = body.substring(0, 2000);
        int nid = id == null || id.isEmpty()
                ? (int) (System.currentTimeMillis() & 0x7fffffff)
                : (("message:" + id).hashCode() & 0x7fffffff);
        Notification.Builder b = new Notification.Builder(ctx, AgentApp.MESSAGES)
                .setSmallIcon(net.yplo.mydm.agent.R.drawable.ic_stat_shield)
                .setContentTitle(title.length() > 100 ? title.substring(0, 100) : title)
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setCategory(Notification.CATEGORY_MESSAGE)
                .setShowWhen(true)
                .setAutoCancel(true);
        AgentStore store = AgentStore.get(ctx);
        String opens = DownloadRules.reminderOpens(null,
                store.backendState().optJSONObject("kiosk"), StatusActivity.agentUi(store));
        if (DownloadRules.OPEN_STATUS.equals(opens)) {
            Intent open = new Intent(ctx, StatusActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            b.setContentIntent(PendingIntent.getActivity(ctx, nid, open,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        }
        ctx.getSystemService(NotificationManager.class).notify(nid, b.build());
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
            // NEW_TASK alone would only bring the agent's task forward as it is, showing whatever
            // screen of ours is on top of it (the store over the status screen) instead of this
            // one; CLEAR_TOP opens this screen, SINGLE_TOP keeps an instance already in front.
            Intent open = new Intent(ctx, screen).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            b.setContentIntent(PendingIntent.getActivity(ctx, PAUSE_ENDING_ID, open,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        }
        Notification n = b
                // Gone by itself once the pause is over.
                .setTimeoutAfter(Math.max(1, untilMs - System.currentTimeMillis()))
                .build();
        ctx.getSystemService(NotificationManager.class).notify(PAUSE_ENDING_ID, n);
    }

    private static final int REENROLL_ID = 0x6d79_0046;
    private static final int PROMPT_ID = 0x6d79_0047;

    /**
     * The question before updates and a restart ({@code mdm.install_prompts@1}, contract §56), its
     * last countdown, or what a restart still needs; taken away while it is put off or nothing waits.
     */
    public static void installPrompt(Context ctx, PromptGate.Prompt p) {
        if (p == null || InstallPrompts.SNOOZED.equals(p.kind)) {
            cancelInstallPrompt(ctx);
            return;
        }
        Context c = Lang.wrap(ctx);
        boolean counts = InstallPrompts.COUNTDOWN.equals(p.kind);
        String body = InstallPromptActivity.text(c, p);
        if (!p.names.isEmpty()) body = android.text.TextUtils.join(", ", p.names) + "\n" + body;
        Notification.Builder b = new Notification.Builder(ctx, AgentApp.PROMPTS)
                .setSmallIcon(net.yplo.mydm.agent.R.drawable.ic_stat_shield)
                .setContentTitle(InstallPromptActivity.title(c, p))
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setOnlyAlertOnce(true)
                .setOngoing(counts)
                .setContentIntent(PendingIntent.getActivity(ctx, PROMPT_ID, InstallPromptActivity.intent(ctx, false),
                        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        if (counts) {
            b.setUsesChronometer(true).setChronometerCountDown(true).setShowWhen(true)
                    .setWhen(System.currentTimeMillis() + p.until - HttpClient.nowMs());
        }
        if (!InstallPrompts.NEEDS_POWER.equals(p.kind)) {
            Intent now = new Intent(ctx, InstallPromptReceiver.class).setAction(InstallPromptReceiver.NOW);
            b.addAction(new Notification.Action.Builder(null, c.getString(p.restart ? net.yplo.mydm.agent.R.string.prompt_restart_now
                    : net.yplo.mydm.agent.R.string.prompt_install_now),
                    PendingIntent.getBroadcast(ctx, PROMPT_ID, now, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT)).build());
        }
        if (!p.later.isEmpty()) {
            b.addAction(new Notification.Action.Builder(null, c.getString(net.yplo.mydm.agent.R.string.prompt_later),
                    PendingIntent.getActivity(ctx, PROMPT_ID + 1, InstallPromptActivity.intent(ctx, true),
                            PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT)).build());
        }
        ctx.getSystemService(NotificationManager.class).notify(PROMPT_ID, b.build());
    }

    public static void cancelInstallPrompt(Context ctx) {
        ctx.getSystemService(NotificationManager.class).cancel(PROMPT_ID);
    }

    /** The device can't reconnect by itself any more; a tap opens the status screen that says so. */
    public static void reenrollNeeded(Context ctx) {
        Context c = Lang.wrap(ctx);
        String body = c.getString(net.yplo.mydm.agent.R.string.reenroll_body);
        Intent open = new Intent(ctx, StatusActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        ctx.getSystemService(NotificationManager.class).notify(REENROLL_ID, new Notification.Builder(ctx, AgentApp.CHANNEL)
                .setSmallIcon(net.yplo.mydm.agent.R.drawable.ic_stat_shield)
                .setContentTitle(c.getString(net.yplo.mydm.agent.R.string.reenroll_title))
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setContentIntent(PendingIntent.getActivity(ctx, REENROLL_ID, open,
                        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT))
                .build());
    }

    public static void cancelReenroll(Context ctx) {
        ctx.getSystemService(NotificationManager.class).cancel(REENROLL_ID);
    }

    private static final int NO_CONTACT_ID = 0x6d79_0047;

    /** No contact for a long time (contract §57); a tap opens the status screen. */
    public static void noContact(Context ctx, String body) {
        Context c = Lang.wrap(ctx);
        Intent open = new Intent(ctx, StatusActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        ctx.getSystemService(NotificationManager.class).notify(NO_CONTACT_ID, new Notification.Builder(ctx, AgentApp.CHANNEL)
                .setSmallIcon(net.yplo.mydm.agent.R.drawable.ic_stat_shield)
                .setContentTitle(c.getString(net.yplo.mydm.agent.R.string.contact_loss_title))
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setContentIntent(PendingIntent.getActivity(ctx, NO_CONTACT_ID, open,
                        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT))
                .build());
    }

    public static void cancelNoContact(Context ctx) {
        ctx.getSystemService(NotificationManager.class).cancel(NO_CONTACT_ID);
    }

    /** The pause ended early (Resume): its reminder is no longer true. */
    public static void cancelPauseEnding(Context ctx) {
        ctx.getSystemService(NotificationManager.class).cancel(PAUSE_ENDING_ID);
    }
}
