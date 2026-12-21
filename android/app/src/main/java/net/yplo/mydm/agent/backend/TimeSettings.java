// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.os.Build;
import android.provider.Settings;

import com.github.openjson.JSONObject;

import java.util.Arrays;
import java.util.TimeZone;

/**
 * {@code android.time@1} (docs/design/certificates-and-wpa-enterprise-802-1x-radius.md, "Build
 * spec"): automatic date and time, and a fixed time zone. What the phone had before is remembered
 * and put back when the setting, or one of its fields, goes.
 */
final class TimeSettings {
    static final String STATE = "time";
    private static final String TIME = "auto_time";
    private static final String ZONE = "auto_zone";

    private final Context ctx;
    private final DevicePolicyManager dpm;
    private final ComponentName admin;

    TimeSettings(Context ctx, DevicePolicyManager dpm, ComponentName admin) {
        this.ctx = ctx;
        this.dpm = dpm;
        this.admin = admin;
    }

    /** Apply the setting, or undo it ({@code v} null). {@code before} holds what the phone had. */
    PolicyBackend.Result apply(JSONObject v, JSONObject before) {
        boolean changed = false;
        String unsupported = null;
        if (v != null && v.has("automatic")) {
            if (Build.VERSION.SDK_INT >= 30) changed = automatic(v.getBoolean("automatic"), before);
            else unsupported = "automatic date and time needs Android 11";
        } else if (before.has(TIME)) {
            if (Build.VERSION.SDK_INT >= 30) dpm.setAutoTimeEnabled(admin, before.getBoolean(TIME));
            before.remove(TIME);
        }
        if (v != null && v.has("timezone")) {
            String zone = v.getString("timezone");
            if (Build.VERSION.SDK_INT < 28) {
                unsupported = "a time zone needs Android 9";
            } else if (!Arrays.asList(TimeZone.getAvailableIDs()).contains(zone)) {
                return new PolicyBackend.Result("failed", "this phone doesn't know the time zone " + zone);
            } else {
                if (autoZone()) {
                    if (!before.has(ZONE)) before.put(ZONE, true);
                    setAutoZone(false);
                    changed = true;
                }
                if (!zone.equals(TimeZone.getDefault().getID())) {
                    if (!dpm.setTimeZone(admin, zone)) return new PolicyBackend.Result("failed", "the system refused the time zone");
                    changed = true;
                }
            }
        } else if (before.has(ZONE)) {
            setAutoZone(before.getBoolean(ZONE));
            before.remove(ZONE);
        }
        if (unsupported != null) return new PolicyBackend.Result("unsupported", unsupported);
        return PolicyBackend.Result.of(changed ? "applied" : "compliant");
    }

    private boolean automatic(boolean want, JSONObject before) {
        if (Build.VERSION.SDK_INT < 30 || dpm.getAutoTimeEnabled(admin) == want) return false;
        if (!before.has(TIME)) before.put(TIME, !want);
        dpm.setAutoTimeEnabled(admin, want);
        return true;
    }

    private boolean autoZone() {
        if (Build.VERSION.SDK_INT >= 30) return dpm.getAutoTimeZoneEnabled(admin);
        return Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.AUTO_TIME_ZONE, 0) == 1;
    }

    private void setAutoZone(boolean on) {
        if (Build.VERSION.SDK_INT >= 30) dpm.setAutoTimeZoneEnabled(admin, on);
        else dpm.setGlobalSetting(admin, Settings.Global.AUTO_TIME_ZONE, on ? "1" : "0");
    }
}
