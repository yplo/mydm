// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.agent.ui.Notifications;
import net.yplo.mydm.core.DownloadRules;
import net.yplo.mydm.core.PolicyMerge;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Roaming, metered networks and the user's pause on Android ({@code mdm.download_rules@1};
 * docs/contracts/v1.md §45). One per apply round: the rules from the merged policy, the network
 * now and the pause state. The decisions are {@link DownloadRules}'s; this class reads Android's
 * network state, keeps the pause (its own preferences file, so the status screen and the sync
 * job never overwrite each other's backend state), queues the pause events and, when something
 * waits, schedules a sync for when the network allows it.
 *
 * <p>Sync, commands, reports, inventory, push and unlock traffic never pass through here.
 */
public final class DownloadGate {
    private static final String PREFS = "download_rules";
    private static final String PAUSE = "pause";
    /** What the last round held back, for the inventory section {@code downloads}. */
    private static final String HELD = "held";
    /** Job id of the "network allows it now" sync; distinct from SyncJobService's own ids. */
    static final int RETRY_JOB_ID = 4501;

    final DownloadRules rules;
    final DownloadRules.Network network;
    private final JSONObject pause;
    private final long now;
    private final JSONArray held = new JSONArray();
    private boolean heldRoaming, heldMetered, heldPause;

    private DownloadGate(DownloadRules rules, DownloadRules.Network network, JSONObject pause, long now) {
        this.rules = rules;
        this.network = network;
        this.pause = pause;
        this.now = now;
    }

    /** The highest-priority {@code mdm.download_rules@1}, or null. */
    static JSONObject setting(List<PolicyMerge.Merged> settings) {
        PolicyMerge.Merged best = null;
        for (PolicyMerge.Merged m : settings) {
            if (DownloadRules.SETTING_NAME.equals(m.setting.typeName()) && m.setting.major() == 1
                    && (best == null || m.priority > best.priority)) {
                best = m;
            }
        }
        return best == null ? null : (JSONObject) best.setting.value;
    }

    /**
     * Start of a round: the rules, the network, the pause. A pause whose time ran out ends here
     * (event {@code download_pause_ended}, who {@code expired}).
     */
    static DownloadGate load(Context ctx, List<PolicyMerge.Merged> settings) {
        long now = System.currentTimeMillis();
        JSONObject pause = pauseState(ctx);
        if ("expired".equals(DownloadRules.expire(pause, now))) {
            AgentStore.get(ctx).queueEvent("download_pause_ended", Instant.ofEpochMilli(now),
                    new JSONObject().put("who", "expired"));
        }
        savePause(ctx, pause);
        DownloadRules rules = DownloadRules.from(setting(settings));
        rememberRules(ctx, rules == null ? null : setting(settings));
        // The reminder an hour before the pause ends, if its alarm was missed (reboot, Doze), and
        // its alarm set again or cancelled, under this round's rules. The pause is saved above
        // and not again in this round, so its mark of a shown reminder stays.
        remindIfDue(ctx);
        return new DownloadGate(rules, network(ctx), pause, now);
    }

    /** Whether the device is roaming and whether its network is metered, now. */
    public static DownloadRules.Network network(Context ctx) {
        boolean roaming = false, metered = false;
        try {
            ConnectivityManager cm = ctx.getSystemService(ConnectivityManager.class);
            if (cm != null) {
                metered = cm.isActiveNetworkMetered();
                Network n = cm.getActiveNetwork();
                NetworkCapabilities c = n == null ? null : cm.getNetworkCapabilities(n);
                if (c != null && Build.VERSION.SDK_INT >= 28) {
                    roaming = !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING);
                } else {
                    @SuppressWarnings("deprecation")
                    android.net.NetworkInfo info = cm.getActiveNetworkInfo();
                    roaming = info != null && info.isRoaming();
                }
            }
        } catch (RuntimeException ignored) {
            // Not known: nothing is held back for a fact we can't read.
        }
        return new DownloadRules.Network(roaming, metered);
    }

    /**
     * The decision for one download. Held items are remembered for the inventory and the round's
     * report. {@code bytes}: the item's size, negative when not known.
     */
    String check(String kind, String id, boolean critical, long bytes) {
        String d = DownloadRules.decide(rules, network, pause, now, critical, bytes);
        if (DownloadRules.GO.equals(d)) return d;
        JSONObject h = new JSONObject().put("kind", kind).put("id", id);
        if (bytes >= 0) h.put("bytes", bytes);
        held.put(h);
        if (DownloadRules.HELD_ROAMING.equals(d)) heldRoaming = true;
        else if (DownloadRules.HELD_METERED.equals(d)) heldMetered = true;
        else heldPause = true;
        return d;
    }

    /** The pending detail for a held item: the reason, and the pause's end during a pause. */
    String detail(String decision) {
        if (DownloadRules.HELD_USER_PAUSE.equals(decision)) {
            return decision + " until " + Instant.ofEpochMilli(DownloadRules.pausedUntil(pause, now));
        }
        return decision;
    }

    int heldCount() {
        return held.length();
    }

    /**
     * End of a round: what waits is kept for the inventory, and a sync is scheduled for when the
     * network allows it (unmetered, not roaming) or the pause ends, with a random 0 to 30 minute
     * delay so a fleet doesn't start at once.
     */
    void finish(Context ctx) {
        SharedPreferences p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        p.edit().putString(HELD, held.toString()).apply();
        if (held.length() == 0) return;
        JobScheduler js = ctx.getSystemService(JobScheduler.class);
        if (js == null) return;
        // Waiting for the network already: rescheduling would only restart its random delay.
        if (!heldPause && js.getPendingJob(RETRY_JOB_ID) != null) return;
        long jitter = ThreadLocalRandom.current().nextLong(30L * 60 * 1000);
        JobInfo.Builder b = new JobInfo.Builder(RETRY_JOB_ID, new ComponentName(ctx, SyncJobService.class))
                .setPersisted(true);
        if (heldPause) {
            b.setMinimumLatency(Math.max(0, DownloadRules.pausedUntil(pause, now) - now) + jitter)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY);
        } else if (heldMetered) {
            b.setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED).setMinimumLatency(jitter);
        } else if (heldRoaming) {
            b.setRequiredNetworkType(JobInfo.NETWORK_TYPE_NOT_ROAMING).setMinimumLatency(jitter);
        }
        try {
            js.schedule(b.build());
        } catch (RuntimeException ignored) {
            // Too many jobs or not allowed: the periodic sync tries again anyway.
        }
    }

    // ---- the person's pause (status screen and store) ----

    static JSONObject pauseState(Context ctx) {
        String s = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(PAUSE, null);
        try {
            return s == null ? new JSONObject() : new JSONObject(s);
        } catch (RuntimeException e) {
            return new JSONObject();
        }
    }

    private static void savePause(Context ctx, JSONObject pause) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(PAUSE, pause.toString()).apply();
    }

    private static void rememberRules(Context ctx, JSONObject value) {
        SharedPreferences.Editor e = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit();
        if (value == null) e.remove("rules");
        else e.putString("rules", value.toString());
        e.apply();
    }

    /** The rules the last round applied, for the status screen; null without the setting. */
    public static DownloadRules currentRules(Context ctx) {
        String s = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("rules", null);
        try {
            return s == null ? null : DownloadRules.from(new JSONObject(s));
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** End of the running pause (epoch ms), or 0. */
    public static long pausedUntil(Context ctx) {
        return DownloadRules.pausedUntil(pauseState(ctx), System.currentTimeMillis());
    }

    /** Why the person can't pause now, or null (see {@link DownloadRules#cannotPause}). */
    public static String cannotPause(Context ctx, boolean fromKiosk) {
        return DownloadRules.cannotPause(currentRules(ctx), pauseState(ctx), System.currentTimeMillis(), fromKiosk);
    }

    /**
     * What a screen offers for the pause (see {@link DownloadRules#pauseControl}): {@code fromKiosk}
     * when it is open while a kiosk holds the phone ({@link #inKiosk}).
     */
    public static String pauseControl(Context ctx, boolean fromKiosk) {
        return DownloadRules.pauseControl(currentRules(ctx), pauseState(ctx), System.currentTimeMillis(), fromKiosk);
    }

    /** Whether a kiosk holds the phone now (not suspended by an offline code). */
    public static boolean inKiosk(Context ctx) {
        return DownloadRules.kioskActive(AgentStore.get(ctx).backendState().optJSONObject("kiosk"));
    }

    /**
     * The person paused downloads for {@code lengthMs} (one of {@link DownloadRules#PAUSE_LENGTHS_MS},
     * capped by the setting). Returns the end, or 0 when a pause isn't allowed now.
     */
    public static synchronized long pause(Context ctx, long lengthMs, boolean fromKiosk) {
        DownloadRules r = currentRules(ctx);
        JSONObject p = pauseState(ctx);
        long now = System.currentTimeMillis();
        if (DownloadRules.cannotPause(r, p, now, fromKiosk) != null) return 0;
        long until = DownloadRules.startPause(r, p, lengthMs, now);
        savePause(ctx, p);
        AgentStore.get(ctx).queueEvent("download_pause_started", Instant.ofEpochMilli(now),
                new JSONObject().put("who", "user").put("until", Instant.ofEpochMilli(until).toString()));
        armReminder(ctx, r, p, net.yplo.mydm.agent.net.HttpClient.nowMs());
        return until;
    }

    /** The person tapped Resume: downloads may start again at the next round. */
    public static synchronized boolean resume(Context ctx) {
        JSONObject p = pauseState(ctx);
        if (!DownloadRules.resume(p)) return false;
        savePause(ctx, p);
        armReminder(ctx, currentRules(ctx), p, net.yplo.mydm.agent.net.HttpClient.nowMs());
        Notifications.cancelPauseEnding(ctx);
        AgentStore.get(ctx).queueEvent("download_pause_ended", Instant.now(), new JSONObject().put("who", "user"));
        return true;
    }

    // ---- the reminder an hour before the pause ends (contract §45) ----

    /**
     * Show the "downloads resume soon" notification when it is due (once per pause), and set the
     * alarm for it otherwise. Called by the alarm, at boot and at the start of every round, so a
     * reboot or a missed alarm only delays it until the next round. True when it was shown now.
     *
     * <p>It runs outside a round too, where the clock hasn't been checked against the server: so
     * it reads the agent's time ({@link net.yplo.mydm.agent.net.HttpClient#nowMs}) and never saves
     * it as the pause's latest seen time, which a fast clock would otherwise move ahead for good
     * and end pauses early. Only the round's {@link #load} records the time it saw.
     */
    public static synchronized boolean remindIfDue(Context ctx) {
        JSONObject p = pauseState(ctx);
        DownloadRules r = currentRules(ctx);
        long now = net.yplo.mydm.agent.net.HttpClient.nowMs();
        boolean due = DownloadRules.reminderDue(r, p, now);
        if (due) {
            Notifications.pauseEnding(ctx, DownloadRules.pausedUntil(p, now));
            DownloadRules.reminded(p);
            savePause(ctx, p);
        }
        armReminder(ctx, r, p, now);
        return due;
    }

    /** Set the reminder's alarm for the running pause, or cancel it when there is none to show. */
    private static void armReminder(Context ctx, DownloadRules r, JSONObject pause, long now) {
        AlarmManager am = ctx.getSystemService(AlarmManager.class);
        if (am == null) return;
        PendingIntent pi = PendingIntent.getBroadcast(ctx, RETRY_JOB_ID,
                new Intent(ctx, PauseReminderReceiver.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        long at = DownloadRules.reminderAt(r, pause, now);
        if (at <= 0) {
            am.cancel(pi);
            return;
        }
        // The alarm runs on the system clock; `now` is the agent's time (the system clock plus
        // the offset found against the server's signed time).
        long systemAt = Math.max(at, now) - (now - System.currentTimeMillis());
        try {
            // Inexact and allowed while idle: Doze may delay it a little, never skip it.
            am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, systemAt, pi);
        } catch (RuntimeException ignored) {
            // Too many alarms: the next round shows it.
        }
    }

    /** Items the last round held back, for the status screen. */
    public static JSONArray held(Context ctx) {
        String s = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(HELD, null);
        try {
            return s == null ? new JSONArray() : new JSONArray(s);
        } catch (RuntimeException e) {
            return new JSONArray();
        }
    }

    /**
     * Inventory section {@code downloads} (contract §45.4), or null without the setting (an agent
     * whose policy doesn't hold anything back reports nothing, like an older agent).
     */
    public static JSONObject inventory(Context ctx) {
        if (currentRules(ctx) == null) return null;
        DownloadRules.Network n = network(ctx);
        JSONObject s = new JSONObject();
        s.put("network", new JSONObject().put("roaming", n.roaming).put("metered", n.metered));
        long until = pausedUntil(ctx);
        if (until > 0) s.put("pause_until", Instant.ofEpochMilli(until).toString());
        s.put("held", held(ctx));
        return s;
    }
}
