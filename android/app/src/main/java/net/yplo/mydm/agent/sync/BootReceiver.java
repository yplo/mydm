// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.sync;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import net.yplo.mydm.agent.AgentStore;

/** After boot or an agent update: re-arm the periodic job and check in once. */
public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (AgentStore.get(context).isEnrolled()) {
            SyncJobService.schedulePeriodic(context);
            SyncJobService.syncNow(context);
        }
    }
}
