// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.text.format.Formatter;

import net.yplo.mydm.agent.R;
import net.yplo.mydm.core.KioskInstalls;

/**
 * App installs as a notification with a progress bar (PLAN.md, "Progress and notifications on
 * devices"): downloading with sizes from Android's own {@link Formatter}, then checking and
 * installing with an indeterminate bar, and a short result for installs the user asked for in the
 * app store. They use their own low-importance "Downloads" channel, so they never make a sound and
 * users can tune them apart from messages from IT. One notification per package, updated in place.
 */
public final class InstallNotifications {
    public static final String CHANNEL = "downloads";
    private static final String GROUP = "net.yplo.mydm.installs";

    private InstallNotifications() {}

    public static void createChannel(Context ctx) {
        NotificationChannel c = new NotificationChannel(CHANNEL, ctx.getString(R.string.channel_downloads), NotificationManager.IMPORTANCE_LOW);
        c.setShowBadge(false);
        ctx.getSystemService(NotificationManager.class).createNotificationChannel(c);
    }

    private static int id(String pkg) {
        return ("install:" + pkg).hashCode();
    }

    private static Notification.Builder base(Context ctx, String title) {
        Context l = Lang.wrap(ctx);
        Intent open = new Intent(ctx, StoreActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent pi = PendingIntent.getActivity(ctx, 0, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(ctx, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setContentTitle(l.getString(R.string.install_title, title))
                .setContentIntent(pi)
                .setGroup(GROUP)
                .setOnlyAlertOnce(true)
                .setCategory(Notification.CATEGORY_PROGRESS);
    }

    /** Downloading: {@code total} is -1 while the size isn't known (indeterminate bar). */
    public static void downloading(Context ctx, String pkg, String title, long done, long total) {
        Context l = Lang.wrap(ctx);
        String sizes = total > 0
                ? l.getString(R.string.install_downloading_of, Formatter.formatShortFileSize(l, done), Formatter.formatShortFileSize(l, total))
                : l.getString(R.string.install_downloading, Formatter.formatShortFileSize(l, done));
        int pct = total > 0 ? (int) Math.min(100, done * 100 / total) : 0;
        KioskInstallBar.report(ctx, pkg, title, KioskInstalls.Phase.DOWNLOADING, total > 0 ? pct : -1);
        Notification.Builder b = base(ctx, title)
                .setContentText(sizes)
                .setOngoing(true)
                .setProgress(100, pct, total <= 0);
        if (total > 0) b.setSubText(l.getString(R.string.install_percent, pct));
        show(ctx, pkg, b.build());
    }

    /** Checking the download, or the installer is running: indeterminate bar. */
    public static void working(Context ctx, String pkg, String title, boolean installing) {
        Context l = Lang.wrap(ctx);
        KioskInstallBar.report(ctx, pkg, title, installing ? KioskInstalls.Phase.INSTALLING : KioskInstalls.Phase.DOWNLOADING, -1);
        show(ctx, pkg, base(ctx, title)
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentText(l.getString(installing ? R.string.install_running : R.string.install_checking))
                .setOngoing(true)
                .setProgress(0, 0, true)
                .build());
    }

    /** The install ended: drop the progress, and say how it went when the user asked for it. */
    public static void finished(Context ctx, String pkg, String title, boolean ok, String why, boolean tell) {
        NotificationManager nm = ctx.getSystemService(NotificationManager.class);
        nm.cancel(id(pkg));
        KioskInstallBar.report(ctx, pkg, title, ok ? KioskInstalls.Phase.DONE : KioskInstalls.Phase.FAILED, -1);
        if (!tell) return;
        Context l = Lang.wrap(ctx);
        Notification.Builder b = base(ctx, title)
                .setSmallIcon(ok ? android.R.drawable.stat_sys_download_done : android.R.drawable.stat_notify_error)
                .setContentTitle(l.getString(ok ? R.string.install_done : R.string.install_failed, title))
                .setAutoCancel(true)
                .setCategory(ok ? Notification.CATEGORY_STATUS : Notification.CATEGORY_ERROR);
        String reason = ok ? null : InstallFailures.text(l, why);
        if (reason != null) b.setContentText(reason);
        show(ctx, pkg, b.build());
    }

    /**
     * A work profile install waits for the person: tapping opens Android's own confirmation
     * ({@code confirm} from PackageInstaller's STATUS_PENDING_USER_ACTION) through {@link InstallConfirmActivity}.
     */
    public static void needsConfirmation(Context ctx, String pkg, String title, Intent confirm) {
        Context l = Lang.wrap(ctx);
        PendingIntent pi = PendingIntent.getActivity(ctx, id(pkg), InstallConfirmActivity.intent(ctx, confirm), PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        show(ctx, pkg, base(ctx, title)
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentTitle(l.getString(R.string.install_confirm_title, title))
                .setContentText(l.getString(R.string.install_confirm_text))
                .setContentIntent(pi)
                .setAutoCancel(true)
                .setCategory(Notification.CATEGORY_RECOMMENDATION)
                .build());
    }

    private static void show(Context ctx, String pkg, Notification n) {
        try {
            ctx.getSystemService(NotificationManager.class).notify(id(pkg), n);
        } catch (SecurityException e) {
            // Notifications turned off for the agent: installs go on without them.
        }
    }
}
