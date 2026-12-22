// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.sync;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.util.Log;

import net.yplo.mydm.agent.backend.ContactLossGuard;

/**
 * Looks every few hours how long the server hasn't answered ({@link ContactLossGuard}). A job of
 * its own because the sync job waits for a network, which is just what is missing then.
 */
public final class ContactLossJob extends JobService {
    static final int ID = 1201;
    private static final long EVERY_MS = 3 * 60 * 60 * 1000L;

    static void schedule(Context ctx) {
        JobScheduler js = ctx.getSystemService(JobScheduler.class);
        if (js.getPendingJob(ID) != null) return; // setting it again would start its wait again
        js.schedule(new JobInfo.Builder(ID, new ComponentName(ctx, ContactLossJob.class))
                .setPeriodic(EVERY_MS)
                .setPersisted(true)
                .build());
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        Context app = getApplicationContext();
        new Thread(() -> {
            try {
                ContactLossGuard.tick(app, false);
            } catch (RuntimeException e) {
                Log.w("mydm", "time without contact not checked", e);
            } finally {
                jobFinished(params, false);
            }
        }, "mydm-contact").start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }
}
