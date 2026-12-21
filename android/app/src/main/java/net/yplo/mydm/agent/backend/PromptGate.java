// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.backend;

import android.app.AlarmManager;
import android.app.KeyguardManager;
import android.app.PendingIntent;
import android.app.admin.DevicePolicyManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.os.BatteryManager;
import android.os.PowerManager;
import android.os.SystemClock;
import android.util.Log;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AdminReceiver;
import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.agent.sync.SyncJobService;
import net.yplo.mydm.agent.ui.InstallPromptActivity;
import net.yplo.mydm.agent.ui.Notifications;
import net.yplo.mydm.core.InstallPrompts;
import net.yplo.mydm.core.LostMode;
import net.yplo.mydm.core.PolicyMerge;
import net.yplo.mydm.core.UpdateSchedule;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Asking the person before an update closes an app or the phone restarts
 * ({@code mdm.install_prompts@1}, docs/contracts/v1.md §56; the rules are in
 * {@link InstallPrompts}). A round loads one ({@link #load}), asks it per item after the update
 * schedule ({@link #check}) and ends with {@link #finish}. Between rounds {@link #tick} looks
 * again: at the alarm for the end of a snooze or countdown, when the phone was put away, and after
 * an answer. It restarts the phone by itself, so that works offline; apps go through a round.
 *
 * <p>What is kept (the setting, the schedule, the prompt's state and what waits) has a preferences
 * file of its own. The person may answer while a round runs: the answer counts ({@link #save}).
 */
public final class PromptGate {
    private static final String TAG = "mdm.prompts";
    private static final String PREFS = "install_prompts";
    private static final int ALARM_ID = 4601;
    /** A phone put away this long isn't in use any more. */
    private static final long AWAY_MS = 10 * 60_000L;
    /** The schedule, or a battery too low for a restart, is looked at again after this long. */
    private static final long AGAIN_MS = 15 * 60_000L;
    /** A restart lets accepted app updates go first for at most this long. */
    private static final long APPS_FIRST_MS = 30 * 60_000L;
    /** Decisions besides those of {@link InstallPrompts}, for items nobody is asked about now. */
    private static final String SCHEDULE = "schedule", HELD = "held", APPS_FIRST = "apps_first";

    private final Context ctx;
    private final InstallPrompts rules;
    private JSONObject state;
    /** Counts the person's answers; see {@link #save}. */
    private final int answers;
    private final long now = HttpClient.nowMs();
    private final InstallPrompts.Facts facts;
    /** What waits: {@code {item, kind, name, decision}}, in the order it was asked about. */
    private final List<JSONObject> items = new ArrayList<>();
    /** The items the previous look met. */
    private final JSONArray before;

    private PromptGate(Context ctx, InstallPrompts rules) {
        this.ctx = ctx;
        this.rules = rules;
        SharedPreferences p = prefs(ctx);
        answers = p.getInt("answers", 0);
        state = object(p.getString("state", null));
        before = list(p.getString("items", null));
        InstallPrompts.settle(state, now);
        facts = rules == null ? new InstallPrompts.Facts() : facts(ctx);
    }

    // ---- a round ----

    /** Start of a round. Without the setting, in a kiosk or in lost mode nothing is asked. */
    static PromptGate load(Context ctx, List<PolicyMerge.Merged> settings) {
        PolicyMerge.Merged best = null;
        boolean kiosk = DownloadGate.inKiosk(ctx);
        for (PolicyMerge.Merged m : settings) {
            if ("android.kiosk".equals(m.setting.typeName())) kiosk = true;
            if (InstallPrompts.SETTING_NAME.equals(m.setting.typeName()) && m.setting.major() == 1
                    && (best == null || m.priority > best.priority)) {
                best = m;
            }
        }
        JSONObject v = best == null || kiosk || LostMode.active(AgentStore.get(ctx).lostMode()) ? null : (JSONObject) best.setting.value;
        SharedPreferences.Editor e = prefs(ctx).edit();
        put(e, "rules", v);
        put(e, "schedule", UpdateGate.setting(settings));
        e.apply();
        if (v != null) watchScreen(ctx);
        return new PromptGate(ctx, InstallPrompts.from(v));
    }

    boolean asks() {
        return rules != null;
    }

    /** Whether {@code item} no longer asks the update schedule: accepted, or the countdown runs. */
    boolean pastSchedule(String item) {
        return InstallPrompts.pastSchedule(state, item);
    }

    /**
     * The decision for one item the schedule let go. {@code name}: the app's, null for a restart;
     * {@code overdue}: the schedule's longest wait is over.
     */
    JSONObject check(String kind, String item, String name, boolean overdue) {
        facts.overdue = overdue;
        JSONObject d = rules.decide(kind, item, state, now, facts);
        if (InstallPrompts.COUNTDOWN.equals(d.optString("decision")) && !state.has("countdown_at")) state.put("countdown_at", now);
        if (InstallPrompts.goes(d) && "deadline".equals(d.optString("why"))) {
            event(ctx, InstallPrompts.EVENT_DEADLINE, data(name == null ? Collections.emptyList() : Collections.singletonList(name),
                    InstallPrompts.RESTART.equals(kind)));
            // The countdown is over for this one for good, also when it needs several rounds.
            state.put("accepted", new JSONArray(InstallPrompts.accepted(state)).put(item));
        }
        if (InstallPrompts.RESTART.equals(kind) && InstallPrompts.goes(d) && appsFirst()) d = decision(APPS_FIRST);
        add(kind, item, name, d);
        return d;
    }

    /**
     * The schedule ({@code again}: a look between rounds may find it open), the download rules or the
     * install plan hold an item back. One the person was asked about keeps its place, so its
     * deadline and the times it was put off aren't forgotten.
     */
    void heldBack(String kind, String item, String name, boolean again) {
        for (int i = 0; i < before.length(); i++) {
            if (item.equals(before.getJSONObject(i).optString("item"))) {
                add(kind, item, name, decision(again ? SCHEDULE : HELD));
                return;
            }
        }
    }

    private void add(String kind, String item, String name, JSONObject d) {
        items.add(new JSONObject().put("item", item).put("kind", kind).put("name", name).put("decision", d));
    }

    private static JSONObject decision(String what) {
        return new JSONObject().put("decision", what);
    }

    String detail(JSONObject d) {
        return rules.detail(d);
    }

    /** An app update the person accepted together with the restart is still on its way. */
    private boolean appsFirst() {
        if (now - prefs(ctx).getLong("answered_at", 0) > APPS_FIRST_MS) return false;
        for (int i = 0; i < before.length(); i++) {
            JSONObject x = before.getJSONObject(i);
            if (InstallPrompts.APP.equals(x.optString("kind")) && InstallPrompts.accepted(state).contains(x.optString("item"))) return true;
        }
        return false;
    }

    /** Items that wait, for the setting's own report. */
    int waiting() {
        int n = 0;
        for (JSONObject i : items) if (!InstallPrompts.goes(i.getJSONObject("decision"))) n++;
        return n;
    }

    /** End of a round: what waits is kept, shown, and looked at again in time. */
    void finish() {
        List<String> met = new ArrayList<>();
        boolean restart = false, apps = false;
        for (java.util.Iterator<JSONObject> all = items.iterator(); all.hasNext(); ) {
            JSONObject i = all.next();
            String item = i.getString("item");
            boolean accepted = InstallPrompts.accepted(state).contains(item);
            boolean isRestart = InstallPrompts.RESTART.equals(i.optString("kind"));
            if (InstallPrompts.goes(i.getJSONObject("decision"))) {
                // Done in this round. An install that failed is met again in the next one, and its
                // answer still counts; a restart is asked for once.
                if (!isRestart) met.add(item);
                all.remove();
                continue;
            }
            met.add(item);
            if (isRestart) restart = accepted && APPS_FIRST.equals(i.getJSONObject("decision").optString("decision"));
            else apps |= accepted;
        }
        InstallPrompts.retain(state, met);
        show();
        // The apps that went first are done: now the restart.
        if (restart && !apps) tickSoon(ctx);
    }

    /** Shows the most urgent of what waits, and sets the alarm for the next step. */
    private void show() {
        JSONObject top = top(items);
        String what = top == null ? "" : top.optString("decision");
        boolean counts = InstallPrompts.COUNTDOWN.equals(what);
        boolean asked = (counts || InstallPrompts.ASK.equals(what)) && InstallPrompts.asked(state, now);
        boolean open = counts && !state.optBoolean("opened", false);
        if (counts) state.put("opened", true);
        else state.remove("opened");
        if (!save()) {
            tickSoon(ctx);
            return;
        }
        if (asked) event(ctx, InstallPrompts.EVENT_SHOWN, data(names(items), hasRestart(items)));
        Notifications.installPrompt(ctx, current(ctx));
        // On a company-owned phone the last warning comes to the front; a work profile may not do that.
        if (open && ctx.getSystemService(DevicePolicyManager.class).isDeviceOwnerApp(ctx.getPackageName())) InstallPromptActivity.open(ctx);
        arm(what, top);
    }

    /** False when the person answered since this look began: their answer stands, and is looked at again. */
    private boolean save() {
        synchronized (PromptGate.class) {
            SharedPreferences p = prefs(ctx);
            SharedPreferences.Editor e = p.edit().putString("items", new JSONArray(items).toString());
            boolean same = p.getInt("answers", 0) == answers;
            if (same) e.putString("state", state.toString());
            else state = object(p.getString("state", null));
            e.commit();
            return same;
        }
    }

    /** The decision the prompt shows, or null when nobody is asked. */
    private static JSONObject top(List<JSONObject> items) {
        JSONObject best = null;
        int rank = 0;
        for (JSONObject i : items) {
            JSONObject d = i.getJSONObject("decision");
            int r;
            switch (d.optString("decision")) {
                case InstallPrompts.COUNTDOWN: r = 4; break;
                case InstallPrompts.NEEDS_POWER: r = 3; break;
                case InstallPrompts.ASK: r = 2; break;
                case InstallPrompts.SNOOZED: r = 1; break;
                default: r = 0;
            }
            if (r > rank) {
                rank = r;
                best = d;
            }
        }
        return best;
    }

    // ---- between rounds ----

    /** {@link #tick} on a thread of its own. */
    public static void tickSoon(Context ctx) {
        Context app = ctx.getApplicationContext();
        new Thread(() -> tick(app), "mydm-prompts").start();
    }

    /** Looks again at what the last round left waiting. Not on the main thread: it waits for a running round. */
    static void tick(Context ctx) {
        synchronized (SyncJobService.class) {
            SharedPreferences p = prefs(ctx);
            String v = p.getString("rules", null);
            JSONArray held = list(p.getString("items", null));
            if (!AgentStore.get(ctx).isEnrolled()) {
                p.edit().clear().commit();
                v = null;
            }
            if (v == null || held.length() == 0) {
                Notifications.cancelInstallPrompt(ctx);
                return;
            }
            watchScreen(ctx);
            PromptGate g = new PromptGate(ctx, InstallPrompts.from(object(v)));
            String s = p.getString("schedule", null);
            UpdateSchedule schedule = s == null ? null : UpdateSchedule.from(object(s));
            boolean sync = false, restart = false;
            for (int i = 0; i < held.length(); i++) {
                JSONObject x = held.getJSONObject(i);
                String kind = x.getString("kind"), item = x.getString("item"), name = x.optString("name", null);
                if (HELD.equals(x.getJSONObject("decision").optString("decision"))) {
                    g.items.add(x);
                    continue;
                }
                if (!g.pastSchedule(item) && !UpdateSchedule.goes(UpdateSchedule.decide(schedule, kind, false, null, g.now, localMinute(), UpdateGate.callOnly(ctx)))) {
                    g.add(kind, item, name, decision(SCHEDULE));
                    continue;
                }
                if (!InstallPrompts.goes(g.check(kind, item, name, false))) continue;
                if (InstallPrompts.RESTART.equals(kind)) restart = true;
                else sync = true;
            }
            g.show();
            if (restart) restartNow(ctx);
            if (sync) SyncJobService.syncNow(ctx);
        }
    }

    /** The restart an admin asked for with {@code when: allowed}, exactly once. */
    private static void restartNow(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        JSONObject bs = store.backendState();
        if (!bs.has(UpdateGate.RESTART)) return;
        bs.remove(UpdateGate.RESTART);
        store.saveBackendState(bs);
        restarted(ctx);
        try {
            ctx.getSystemService(DevicePolicyManager.class).reboot(AdminReceiver.component(ctx));
        } catch (RuntimeException e) {
            Log.w(TAG, "restart refused", e); // a call on some versions: the request is spent, as before
        }
    }

    /** The restart no longer waits; apps may. */
    static void restarted(Context ctx) {
        SharedPreferences p = prefs(ctx);
        JSONArray rest = new JSONArray(), held = list(p.getString("items", null));
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < held.length(); i++) {
            JSONObject x = held.getJSONObject(i);
            if (InstallPrompts.RESTART.equals(x.optString("kind"))) continue;
            rest.put(x);
            ids.add(x.getString("item"));
        }
        JSONObject st = object(p.getString("state", null));
        InstallPrompts.retain(st, ids);
        p.edit().putString("items", rest.toString()).putString("state", st.toString()).commit();
        Notifications.cancelInstallPrompt(ctx);
    }

    // ---- the person's answer ----

    /** What the notification and the screen show. */
    public static final class Prompt {
        /** {@link InstallPrompts#ASK}, {@code SNOOZED}, {@code COUNTDOWN} or {@code NEEDS_POWER}. */
        public String kind;
        public List<String> names;
        public boolean restart;
        public long until, deadline;
        public int snoozesLeft, percent;
        /** What <b>Later</b> offers, with the end of each. */
        public Map<String, Long> later = Collections.emptyMap();
    }

    /** What the prompt shows now, or null when nothing is asked. */
    public static Prompt current(Context ctx) {
        SharedPreferences p = prefs(ctx);
        String v = p.getString("rules", null);
        if (v == null) return null;
        JSONObject st = object(p.getString("state", null));
        List<JSONObject> items = new ArrayList<>();
        JSONArray a = list(p.getString("items", null));
        for (int i = 0; i < a.length(); i++) {
            JSONObject x = a.getJSONObject(i);
            String d = x.getJSONObject("decision").optString("decision");
            boolean answered = InstallPrompts.accepted(st).contains(x.getString("item")) && !InstallPrompts.NEEDS_POWER.equals(d);
            if (!answered && top(Collections.singletonList(x)) != null) items.add(x);
        }
        JSONObject top = top(items);
        if (top == null) return null;
        Prompt out = new Prompt();
        out.kind = top.getString("decision");
        out.names = names(items);
        out.restart = hasRestart(items);
        out.until = time(top, "until");
        out.deadline = time(top, "deadline");
        out.percent = top.optInt("percent");
        out.snoozesLeft = top.optInt("snoozes_left");
        if (InstallPrompts.ASK.equals(out.kind)) {
            Calendar c = Calendar.getInstance();
            out.later = InstallPrompts.from(object(v)).later(st, HttpClient.nowMs(), c.get(Calendar.HOUR_OF_DAY) * 60 + c.get(Calendar.MINUTE));
        }
        return out;
    }

    /** <b>Install now</b> or <b>Restart now</b>: everything in the prompt goes. */
    public static void now(Context ctx) {
        boolean apps = false;
        synchronized (PromptGate.class) {
            SharedPreferences p = prefs(ctx);
            JSONArray a = list(p.getString("items", null));
            List<String> ids = new ArrayList<>();
            List<JSONObject> items = new ArrayList<>();
            for (int i = 0; i < a.length(); i++) {
                JSONObject x = a.getJSONObject(i);
                if (top(Collections.singletonList(x)) == null) continue; // not shown
                items.add(x);
                ids.add(x.getString("item"));
                apps |= InstallPrompts.APP.equals(x.optString("kind"));
            }
            if (ids.isEmpty()) return;
            JSONObject st = object(p.getString("state", null));
            InstallPrompts.accept(st, ids);
            answer(p, st).putLong("answered_at", HttpClient.nowMs()).commit();
            event(ctx, InstallPrompts.EVENT_ANSWERED, data(names(items), hasRestart(items)).put("answer", "now"));
        }
        Notifications.cancelInstallPrompt(ctx);
        if (apps) SyncJobService.syncNow(ctx);
        tickSoon(ctx);
    }

    /** <b>Later</b>: one of the choices of {@link Prompt#later}; false when it isn't offered any more. */
    public static boolean later(Context ctx, String choice) {
        synchronized (PromptGate.class) {
            Prompt shown = current(ctx);
            Long until = shown == null ? null : shown.later.get(choice);
            if (until == null) return false;
            SharedPreferences p = prefs(ctx);
            JSONObject st = object(p.getString("state", null));
            long now = HttpClient.nowMs();
            InstallPrompts.settle(st, now);
            InstallPrompts.snooze(st, now, until);
            answer(p, st).commit();
            event(ctx, InstallPrompts.EVENT_ANSWERED, data(shown.names, shown.restart).put("answer", "later")
                    .put("until", Instant.ofEpochMilli(until).toString()));
        }
        Notifications.cancelInstallPrompt(ctx);
        tickSoon(ctx);
        return true;
    }

    private static SharedPreferences.Editor answer(SharedPreferences p, JSONObject state) {
        return p.edit().putString("state", state.toString()).putInt("answers", p.getInt("answers", 0) + 1);
    }

    // ---- facts ----

    private static InstallPrompts.Facts facts(Context ctx) {
        InstallPrompts.Facts f = new InstallPrompts.Facts();
        try {
            f.inUse = inUse(ctx);
            Intent b = ctx.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (b != null && b.getBooleanExtra(BatteryManager.EXTRA_PRESENT, true)) {
                f.charging = b.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0;
                int scale = b.getIntExtra(BatteryManager.EXTRA_SCALE, 0), level = b.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
                if (scale > 0 && level >= 0) f.battery = level * 100 / scale;
            }
        } catch (RuntimeException ignored) {
            // A fact not known never holds anything.
        }
        return f;
    }

    /** Since when the phone is put away (time since boot), or -1. A new process starts counting anew. */
    private static long awaySince = -1;
    private static boolean watching;

    private static synchronized boolean inUse(Context ctx) {
        if (!awayNow(ctx)) {
            awaySince = -1;
            return true;
        }
        if (awaySince < 0) awaySince = SystemClock.elapsedRealtime();
        return SystemClock.elapsedRealtime() - awaySince < AWAY_MS;
    }

    /** The screen is off or locked. */
    private static boolean awayNow(Context ctx) {
        PowerManager pm = ctx.getSystemService(PowerManager.class);
        KeyguardManager km = ctx.getSystemService(KeyguardManager.class);
        return !pm.isInteractive() || km.isKeyguardLocked();
    }

    /** Android tells only running apps about the screen; the push service keeps this process running. */
    private static synchronized void watchScreen(Context ctx) {
        if (watching) return;
        IntentFilter f = new IntentFilter(Intent.ACTION_SCREEN_OFF);
        f.addAction(Intent.ACTION_SCREEN_ON);
        f.addAction(Intent.ACTION_USER_PRESENT);
        BroadcastReceiver r = new BroadcastReceiver() {
            @Override
            public void onReceive(Context c, Intent i) {
                inUse(c);
                if (Intent.ACTION_SCREEN_OFF.equals(i.getAction()) && current(c) != null) tickSoon(c);
            }
        };
        Context app = ctx.getApplicationContext();
        if (android.os.Build.VERSION.SDK_INT >= 33) app.registerReceiver(r, f, Context.RECEIVER_NOT_EXPORTED);
        else app.registerReceiver(r, f);
        watching = true;
    }

    private static int localMinute() {
        Calendar c = Calendar.getInstance();
        return UpdateSchedule.weekMinute((c.get(Calendar.DAY_OF_WEEK) + 5) % 7, c.get(Calendar.HOUR_OF_DAY), c.get(Calendar.MINUTE));
    }

    // ---- the next look ----

    /** The alarm for the next moment something changes by itself; none when nothing waits. */
    private void arm(String what, JSONObject top) {
        AlarmManager am = ctx.getSystemService(AlarmManager.class);
        PendingIntent pi = PendingIntent.getBroadcast(ctx, ALARM_ID, new Intent(ctx, InstallPromptReceiver.class).setAction(InstallPromptReceiver.LOOK),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        boolean looks = false;
        for (JSONObject i : items) {
            // What the download rules or the install plan hold back waits for the next round instead.
            JSONObject d = i.getJSONObject("decision");
            looks |= !InstallPrompts.goes(d) && !HELD.equals(d.optString("decision"));
        }
        if (!looks) {
            am.cancel(pi);
            return;
        }
        long at = now + AGAIN_MS;
        if (InstallPrompts.COUNTDOWN.equals(what) || InstallPrompts.SNOOZED.equals(what)) at = time(top, "until");
        else if (InstallPrompts.ASK.equals(what)) at = time(top, "deadline") - rules.countdownMinutes * 60_000L;
        synchronized (PromptGate.class) {
            // Put away: an app update installs once that has lasted long enough.
            if (awaySince >= 0 && !InstallPrompts.SNOOZED.equals(what)) {
                long left = AWAY_MS - (SystemClock.elapsedRealtime() - awaySince);
                if (left > 0) at = Math.min(at, now + left);
            }
        }
        try {
            // On the time since boot, so a changed clock doesn't move it.
            am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + Math.max(1000, at - now), pi);
        } catch (RuntimeException e) {
            Log.w(TAG, "no alarm; the next round looks again", e);
        }
    }

    // ---- small things ----

    private static JSONObject data(List<String> names, boolean restart) {
        return new JSONObject().put("names", new JSONArray(names)).put("restart", restart);
    }

    private static void event(Context ctx, String type, JSONObject data) {
        AgentStore.get(ctx).queueEvent(type, Instant.ofEpochMilli(HttpClient.nowMs()), data);
    }

    private static List<String> names(List<JSONObject> items) {
        List<String> out = new ArrayList<>();
        for (JSONObject i : items) if (InstallPrompts.APP.equals(i.optString("kind"))) out.add(i.optString("name"));
        return out;
    }

    private static boolean hasRestart(List<JSONObject> items) {
        for (JSONObject i : items) if (InstallPrompts.RESTART.equals(i.optString("kind"))) return true;
        return false;
    }

    private static long time(JSONObject d, String key) {
        return d.has(key) ? Instant.parse(d.getString(key)).toEpochMilli() : 0;
    }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static void put(SharedPreferences.Editor e, String key, JSONObject v) {
        if (v == null) e.remove(key);
        else e.putString(key, v.toString());
    }

    private static JSONObject object(String s) {
        try {
            return s == null ? new JSONObject() : new JSONObject(s);
        } catch (RuntimeException e) {
            return new JSONObject();
        }
    }

    private static JSONArray list(String s) {
        try {
            return s == null ? new JSONArray() : new JSONArray(s);
        } catch (RuntimeException e) {
            return new JSONArray();
        }
    }
}
