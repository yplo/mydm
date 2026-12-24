// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;

import net.yplo.mydm.agent.backend.InstallSourceWindow;

/**
 * Shows Android's question whether to install an app in the work profile, opened by the agent's
 * notification. It has no screen of its own: it lifts the profile's block on other sources, starts
 * the question and puts the block back when the question is answered, closed or open for too long.
 */
public final class InstallConfirmActivity extends Activity {
    private static final String CONFIRM = "confirm";
    private static final int ASK = 1;
    private final Handler timer = new Handler(Looper.getMainLooper());

    /** {@code confirm}: the intent PackageInstaller handed over with STATUS_PENDING_USER_ACTION. */
    static Intent intent(Context ctx, Intent confirm) {
        return new Intent(ctx, InstallConfirmActivity.class).putExtra(CONFIRM, confirm)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_MULTIPLE_TASK);
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        // The app was stopped while the question was open, and its start has put the block back.
        if (state != null) return;
        Intent confirm = getIntent().getParcelableExtra(CONFIRM);
        if (confirm == null) {
            finish();
            return;
        }
        InstallSourceWindow.open(this);
        timer.postDelayed(() -> {
            finishActivity(ASK);
            finish();
        }, InstallSourceWindow.MAX_MS);
        try {
            startActivityForResult(confirm, ASK);
        } catch (ActivityNotFoundException | SecurityException e) {
            android.util.Log.w("mdm.apps", "cannot ask about the install: " + e.getMessage());
            finish();
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        finish();
    }

    @Override
    public void finish() {
        InstallSourceWindow.close(this);
        super.finish();
    }

    @Override
    protected void onDestroy() {
        timer.removeCallbacksAndMessages(null);
        if (isFinishing()) InstallSourceWindow.close(this);
        super.onDestroy();
    }
}
