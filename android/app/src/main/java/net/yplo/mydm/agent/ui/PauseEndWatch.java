// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Handler;
import android.os.Looper;

import net.yplo.mydm.agent.backend.DownloadGate;

/**
 * Redraws a screen that shows the person's download pause (contract §45.3) when the pause ends
 * while the screen is in front, so it offers Pause again instead of a Resume that no longer
 * applies: at the pause's end (a timer, which runs on uptime) and whenever the clock or the time
 * zone is changed (the timer doesn't see a clock moved forward, which ends a pause early).
 * Started in {@code onResume}, stopped in {@code onPause}.
 */
final class PauseEndWatch {
    /** A little after the end, so the pause has ended by the time the screen asks. */
    private static final long AFTER_END_MS = 1000;

    private final Activity activity;
    private final Runnable redraw;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable atEnd = this::fire;
    private final BroadcastReceiver clock = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent i) {
            fire();
        }
    };
    private boolean registered;

    PauseEndWatch(Activity activity, Runnable redraw) {
        this.activity = activity;
        this.redraw = redraw;
    }

    void start() {
        if (!registered) {
            IntentFilter f = new IntentFilter(Intent.ACTION_TIME_CHANGED);
            f.addAction(Intent.ACTION_TIMEZONE_CHANGED);
            activity.registerReceiver(clock, f);
            registered = true;
        }
        arm();
    }

    void stop() {
        handler.removeCallbacks(atEnd);
        if (registered) {
            activity.unregisterReceiver(clock);
            registered = false;
        }
    }

    /** Set the timer for the running pause's end, or clear it when none runs. */
    private void arm() {
        handler.removeCallbacks(atEnd);
        long until = DownloadGate.pausedUntil(activity);
        if (until > 0) handler.postDelayed(atEnd, Math.max(0, until - System.currentTimeMillis()) + AFTER_END_MS);
    }

    private void fire() {
        redraw.run();
        arm();
    }
}
