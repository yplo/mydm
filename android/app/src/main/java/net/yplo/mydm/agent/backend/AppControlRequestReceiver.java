// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.NotificationManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.widget.Toast;

import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.agent.ui.Lang;

/**
 * Request approval from a blocked app's notification (not exported: only the agent's own
 * notification can send it). The app comes from the agent's list of recent blocks, never from the
 * intent alone; the request goes to the server with the next sync, started now.
 */
public final class AppControlRequestReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context ctx, Intent i) {
        if (!AppControlManager.ACTION_REQUEST.equals(i.getAction())) return;
        String pkg = i.getStringExtra("package");
        if (pkg == null) return;
        boolean ok = AppControlManager.request(ctx, pkg);
        Context l = Lang.wrap(ctx);
        Toast.makeText(ctx, l.getString(ok ? R.string.app_request_sent : R.string.app_request_not_sent), Toast.LENGTH_LONG).show();
        ctx.getSystemService(NotificationManager.class).cancel(("ac:" + pkg).hashCode());
        if (ok) SyncJobService.syncNow(ctx);
    }
}
