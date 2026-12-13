// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.location;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** The location alarm, movement fixes, network changes and shutdown (contract §42.1). */
public final class LocationReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        PendingResult done = goAsync();
        Context app = context.getApplicationContext();
        new Thread(() -> {
            try {
                LocationReporter.handle(app, intent);
            } finally {
                done.finish();
            }
        }, "mydm-location").start();
    }
}
