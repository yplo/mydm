// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.ui;

import android.app.Activity;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import net.yplo.mydm.agent.R;
import net.yplo.mydm.agent.backend.DownloadGate;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.core.DownloadRules;

import java.util.ArrayList;
import java.util.List;

/**
 * The person's download pause (contract §45.3), shared by the status screen and the store: pick
 * 1 hour, 1 day, 3 days or 7 days, as far as the setting's longest pause allows. {@code fromKiosk}
 * when the screen is open in a kiosk, where {@link DownloadGate#pause} allows it only with
 * {@code in_kiosk}.
 */
final class PausePicker {
    private PausePicker() {}

    static void show(Activity a, boolean fromKiosk, Runnable done) {
        DownloadRules r = DownloadGate.currentRules(a);
        if (r == null) return;
        int[] labels = {R.string.pause_1_hour, R.string.pause_1_day, R.string.pause_3_days, R.string.pause_7_days};
        long[] lengths = DownloadRules.PAUSE_LENGTHS_MS;
        List<String> names = new ArrayList<>();
        List<Long> offered = new ArrayList<>();
        for (int i = 0; i < lengths.length; i++) {
            if (lengths[i] <= r.maxDays * 86_400_000L) {
                names.add(a.getString(labels[i]));
                offered.add(lengths[i]);
            }
        }
        new MaterialAlertDialogBuilder(a)
                .setTitle(R.string.downloads_pause)
                .setItems(names.toArray(new String[0]), (d, which) -> {
                    if (DownloadGate.pause(a, offered.get(which), fromKiosk) > 0) {
                        SyncJobService.syncNow(a); // reports the pause
                    }
                    done.run();
                })
                .show();
    }

    /** Resume: downloads may start again; the next round reports it. */
    static void resume(Activity a, Runnable done) {
        if (DownloadGate.resume(a)) SyncJobService.syncNow(a);
        done.run();
    }
}
