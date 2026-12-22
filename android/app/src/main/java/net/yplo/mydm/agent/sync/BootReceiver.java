// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.sync;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import net.yplo.mydm.agent.AgentStore;

/** After boot or an agent update: lost mode back on screen, the periodic job, location alarm and download pause reminder re-armed, one check-in. */
public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (AgentStore.get(context).isEnrolled()) {
            // Lost mode first: its screen is back before the person can use the phone (§42.2).
            net.yplo.mydm.agent.backend.LostModeManager.enforce(context);
            SyncJobService.schedulePeriodic(context);
            SyncJobService.syncNow(context);
            net.yplo.mydm.agent.backend.ContactLossGuard.tick(context, true);
            // Alarms don't survive a reboot: the download pause reminder's is set again.
            net.yplo.mydm.agent.backend.DownloadGate.remindIfDue(context);
            // Likewise the install prompt's next step; its notification is shown again.
            net.yplo.mydm.agent.backend.PromptGate.tickSoon(context);
            PendingResult done = goAsync();
            Context app = context.getApplicationContext();
            new Thread(() -> {
                try {
                    net.yplo.mydm.agent.location.LocationReporter.boot(app);
                } finally {
                    done.finish();
                }
            }, "mydm-boot-location").start();
        } else if (AgentStore.get(context).noticeState().has("server_url")) {
            // The personal side of a work-profile phone: look at the profile after boot.
            NoticeJobService.schedule(context);
        }
    }
}
