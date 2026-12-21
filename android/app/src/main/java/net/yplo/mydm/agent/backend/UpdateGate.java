// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.KeyguardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.media.AudioManager;
import android.os.BatteryManager;
import android.os.PowerManager;

import com.github.openjson.JSONObject;

import net.yplo.mydm.core.InstallPrompts;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.UpdateSchedule;

import java.util.Calendar;
import java.util.List;

/**
 * Business hours and activity holds on Android ({@code mdm.update_schedule@1};
 * docs/design/business-hours-and-activity-aware-updates.md). One per apply round: the schedule from
 * the merged policy, what the user is doing (screen on and unlocked, a call, on battery) and the
 * held-since records kept in the backend state under {@link #STATE}.
 */
final class UpdateGate {
    static final String STATE = "update_holds";
    static final String RESTART = "restart_requested_at";

    final UpdateSchedule schedule;
    private final UpdateSchedule.Activity activity;
    private final JSONObject holds;
    private final long now = System.currentTimeMillis();
    private final int localMinute;
    /** Items held in this round, for the setting's own report. */
    int held;

    private UpdateGate(UpdateSchedule schedule, UpdateSchedule.Activity activity, JSONObject holds) {
        this.schedule = schedule;
        this.activity = activity;
        this.holds = holds;
        Calendar c = Calendar.getInstance();
        int weekday = (c.get(Calendar.DAY_OF_WEEK) + 5) % 7; // Monday = 0
        localMinute = UpdateSchedule.weekMinute(weekday, c.get(Calendar.HOUR_OF_DAY), c.get(Calendar.MINUTE));
    }

    /** The highest-priority {@code mdm.update_schedule@1}, or null. */
    static JSONObject setting(List<PolicyMerge.Merged> settings) {
        PolicyMerge.Merged best = null;
        for (PolicyMerge.Merged m : settings) {
            if (UpdateSchedule.SETTING_NAME.equals(m.setting.typeName()) && m.setting.major() == 1
                    && (best == null || m.priority > best.priority)) {
                best = m;
            }
        }
        return best == null ? null : (JSONObject) best.setting.value;
    }

    static UpdateGate load(Context ctx, List<PolicyMerge.Merged> settings, JSONObject backendState) {
        JSONObject v = setting(settings);
        JSONObject holds = backendState.optJSONObject(STATE);
        if (holds == null) {
            holds = new JSONObject();
            backendState.put(STATE, holds);
        }
        UpdateSchedule s = v == null ? null : UpdateSchedule.from(v);
        return new UpdateGate(s, s == null ? new UpdateSchedule.Activity() : activity(ctx), holds);
    }

    /** Screen on and unlocked = in use now; a phone or VoIP call; running on battery. */
    static UpdateSchedule.Activity activity(Context ctx) {
        UpdateSchedule.Activity a = new UpdateSchedule.Activity();
        try {
            PowerManager pm = ctx.getSystemService(PowerManager.class);
            KeyguardManager km = ctx.getSystemService(KeyguardManager.class);
            if (pm != null && km != null) {
                a.idleSecs = pm.isInteractive() && !km.isKeyguardLocked() ? 0L : 24L * 3600;
            }
            AudioManager am = ctx.getSystemService(AudioManager.class);
            if (am != null) {
                int mode = am.getMode();
                a.call = mode == AudioManager.MODE_IN_CALL || mode == AudioManager.MODE_IN_COMMUNICATION;
            }
            Intent b = ctx.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (b != null && b.getBooleanExtra(BatteryManager.EXTRA_PRESENT, true)) {
                a.onBattery = b.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) == 0;
            }
        } catch (RuntimeException ignored) {
            // A fact not known never holds anything.
        }
        return a;
    }

    /** The decision for one item; held items are counted and remembered. */
    JSONObject check(String kind, String item, boolean security) {
        return check(kind, item, security, activity);
    }

    /**
     * For an item the person is asked about ({@link PromptGate}): only the hours and a call hold it
     * back. That the phone is in use, or on battery, is what the question is for.
     */
    JSONObject checkAsked(String kind, String item) {
        return check(kind, item, false, callOnly(activity));
    }

    private static UpdateSchedule.Activity callOnly(UpdateSchedule.Activity of) {
        UpdateSchedule.Activity a = new UpdateSchedule.Activity();
        a.call = of.call;
        return a;
    }

    static UpdateSchedule.Activity callOnly(Context ctx) {
        return callOnly(activity(ctx));
    }

    private JSONObject check(String kind, String item, boolean security, UpdateSchedule.Activity activity) {
        JSONObject d = UpdateSchedule.check(holds, schedule, kind, item, security, now, localMinute, activity);
        if (!UpdateSchedule.goes(d)) held++;
        return d;
    }

    /**
     * A restart asked for with {@code when: allowed}: carried out at the start of a later round
     * (after the round that acknowledged it has reported) once the schedule allows it.
     */
    boolean restartDue(JSONObject backendState, PromptGate prompts) {
        if (!backendState.has(RESTART)) return false;
        if (prompts.asks()) {
            boolean overdue = false;
            if (!prompts.pastSchedule(InstallPrompts.RESTART)) {
                JSONObject d = checkAsked("restart", "");
                if (!UpdateSchedule.goes(d)) {
                    prompts.heldBack(InstallPrompts.RESTART, InstallPrompts.RESTART, null, true);
                    return false;
                }
                overdue = "deadline".equals(d.optString("decision"));
            }
            return InstallPrompts.goes(prompts.check(InstallPrompts.RESTART, InstallPrompts.RESTART, null, overdue));
        }
        return UpdateSchedule.goes(check("restart", "", false));
    }
}
