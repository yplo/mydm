// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.lab;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;

import com.android.launcher3.Utilities;

/**
 * Lab only, debug builds only: makes the kiosk home screen crash once, from inside Launcher3's code
 * (a null context handed to {@code Utilities.getPrefs}), so the emulator test can check the fallback
 * to the basic grid after three crashes (docs/design/android-kiosk-launcher3.md).
 */
public final class KioskCrashReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent i) {
        new Handler(Looper.getMainLooper()).post(() -> Utilities.getPrefs(null));
    }
}
