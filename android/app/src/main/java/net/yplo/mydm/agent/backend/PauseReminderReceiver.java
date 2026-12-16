// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * The alarm an hour before the person's download pause ends ({@code mdm.download_rules@1},
 * contract §45): shows the reminder when {@link net.yplo.mydm.core.DownloadRules#reminderDue}
 * says so, otherwise sets the alarm again (the clock moved, or the pause changed). Not exported:
 * only the agent's own PendingIntent reaches it.
 */
public final class PauseReminderReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        DownloadGate.remindIfDue(context);
    }
}
