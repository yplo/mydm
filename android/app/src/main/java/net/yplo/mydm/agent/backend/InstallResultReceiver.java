// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.util.Log;

import net.yplo.mydm.agent.sync.SyncJobService;

import java.io.File;

/**
 * Result of a silent install or uninstall. On success the cached APK is dropped and a sync is
 * queued, so the compliance report moves from {@code pending} to {@code compliant} promptly.
 */
public final class InstallResultReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        String pkg = intent.getStringExtra("package");
        String sha = intent.getStringExtra("sha256");
        String msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            // An update that was meant to be silent asks after all: the block lifted for it goes back
            // now, and comes off again only while the person has Android's question on the screen.
            if (intent.getBooleanExtra("lifted", false)) InstallSourceWindow.close(context);
            // Work profile: Android asks the person to confirm a first install. Hand them
            // Android's own confirmation through a notification (no activity starts from here).
            Intent confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
            if (pkg != null && confirm != null) {
                String title = intent.getStringExtra("title");
                AppInstaller.markWaitingForUser(context, pkg);
                net.yplo.mydm.agent.ui.InstallNotifications.needsConfirmation(context, pkg, title == null ? pkg : title, confirm);
            }
            return;
        }
        // The question is over. After a detour through Settings, Android's new question doesn't answer
        // the confirm screen, so the block on other sources is put back here, not only when it closes.
        InstallSourceWindow.close(context); // does nothing when no question lifted it
        if (pkg != null) AppInstaller.clearWaitingForUser(context, pkg);
        if (pkg != null && !intent.getBooleanExtra("uninstall", false)) {
            String title = intent.getStringExtra("title");
            net.yplo.mydm.agent.ui.InstallNotifications.finished(context, pkg, title == null ? pkg : title,
                    status == PackageInstaller.STATUS_SUCCESS, msg, intent.getBooleanExtra("asked", false));
            // STATUS_FAILURE_ABORTED: the person said no to Android's question, which is no failure.
            if (status != PackageInstaller.STATUS_SUCCESS && status != PackageInstaller.STATUS_FAILURE_ABORTED) {
                StoreHistory.failed(context, pkg, title, intent.getLongExtra("versionCode", -1), msg,
                        intent.getBooleanExtra("asked", false));
            }
        }
        if (status == PackageInstaller.STATUS_SUCCESS) {
            Log.i("mdm.apps", (intent.getBooleanExtra("uninstall", false) ? "removed " : "installed ") + pkg);
            if (sha != null) {
                //noinspection ResultOfMethodCallIgnored
                new File(new File(context.getCacheDir(), "apk"), sha + ".apk").delete();
            }
        } else {
            Log.w("mdm.apps", "install/uninstall of " + pkg + " failed: " + status + " " + msg);
        }
        SyncJobService.syncNow(context);
    }
}
