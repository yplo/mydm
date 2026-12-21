// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * The install prompt's <b>now</b> button in the notification and the alarm for its next step
 * ({@code mdm.install_prompts@1}, contract §56). Not exported: only the agent's own PendingIntents
 * reach it.
 */
public final class InstallPromptReceiver extends BroadcastReceiver {
    static final String LOOK = "net.yplo.mydm.agent.PROMPT_LOOK";
    public static final String NOW = "net.yplo.mydm.agent.PROMPT_NOW";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (NOW.equals(intent.getAction())) {
            PromptGate.now(context);
            return;
        }
        PendingResult done = goAsync();
        Context app = context.getApplicationContext();
        new Thread(() -> {
            try {
                PromptGate.tick(app);
            } finally {
                done.finish();
            }
        }, "mydm-prompts").start();
    }
}
