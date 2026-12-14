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

import net.yplo.mydm.agent.provisioning.WorkProfileNotices;

/**
 * The personal side's periodic look at its work profile (docs/design/android-work-profile-follow-ups.md,
 * part 1): Android sends profile broadcasts only to apps that run, so this job checks quiet mode
 * and the profile's presence every few hours and after boot, and sends what changed.
 */
public final class NoticeJobService extends JobService {
    static final int PERIODIC_ID = 1101;
    static final int NOW_ID = 1102;
    private static final long EVERY_MS = 3 * 60 * 60 * 1000L;

    public static void schedule(Context ctx) {
        JobScheduler js = ctx.getSystemService(JobScheduler.class);
        ComponentName c = new ComponentName(ctx, NoticeJobService.class);
        js.schedule(new JobInfo.Builder(PERIODIC_ID, c)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPeriodic(EVERY_MS)
                .setPersisted(true)
                .build());
        checkSoon(ctx);
    }

    /** One check as soon as there is a network (profile broadcasts, boot). */
    public static void checkSoon(Context ctx) {
        ctx.getSystemService(JobScheduler.class).schedule(
                new JobInfo.Builder(NOW_ID, new ComponentName(ctx, NoticeJobService.class))
                        .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                        .setBackoffCriteria(60_000, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                        .build());
    }

    public static void cancel(Context ctx) {
        JobScheduler js = ctx.getSystemService(JobScheduler.class);
        js.cancel(PERIODIC_ID);
        js.cancel(NOW_ID);
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        Context app = getApplicationContext();
        new Thread(() -> {
            try {
                WorkProfileNotices.check(app);
            } finally {
                jobFinished(params, false);
            }
        }, "mydm-notices").start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }
}
