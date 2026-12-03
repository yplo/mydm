// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.Notification;
import android.app.NotificationManager;
import android.content.Context;

import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentApp;

/** Native notifications for admin messages (PLAN.md, "Progress and notifications on devices"). */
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
}
