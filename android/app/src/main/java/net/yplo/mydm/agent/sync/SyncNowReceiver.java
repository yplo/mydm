// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.sync;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/**
 * "Sync now" from the shell, for lab scripts: {@code adb shell am broadcast -n
 * net.yplo.mydm.agent/.sync.SyncNowReceiver}. Guarded by android.permission.DUMP in the manifest,
 * so only the shell and system can send it. (Production devices are nudged over MQTT.)
 *
 * Runs the sync straight away while the broadcast keeps the process alive, rather than queueing a
 * job: JobScheduler may hold an immediate job back for minutes while the screen is off. A failure
 * falls back to the retried job.
 */
public final class SyncNowReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        PendingResult pending = goAsync();
        Context app = context.getApplicationContext();
        new Thread(() -> {
            try {
                SyncJobService.runOnce(app);
            } catch (Exception e) {
                Log.w("mdm.sync", "sync now failed; queued a retry", e);
                SyncJobService.syncNow(app);
            } finally {
                pending.finish();
            }
        }, "mdm-sync-now").start();
    }
}
