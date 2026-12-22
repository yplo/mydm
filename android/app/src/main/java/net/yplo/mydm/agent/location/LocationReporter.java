// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.agent.location;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.SystemClock;
import android.util.Log;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import net.yplo.mydm.agent.AgentStore;
import net.yplo.mydm.agent.net.HttpClient;
import net.yplo.mydm.core.Location;
import net.yplo.mydm.core.LostMode;
import net.yplo.mydm.core.SyncEngine;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Location reports on the phone (docs/contracts/v1.md §42): on a schedule (an alarm), after
 * movement (platform location updates with a minimum distance), after a network change, at
 * shutdown, when the battery is nearly empty, after boot, every 2 minutes in lost mode and on a
 * {@code locate} command. Reports wait in {@code locations.json} while offline (2000 at most) and go
 * to {@code POST /device/v1/locations} oldest first.
 *
 * <p>The decisions (limits, due, queue) are in core {@link Location}; this class only talks to
 * Android. Everything here runs off the main thread.
 */
public final class LocationReporter {
    private static final String TAG = "mydm.location";
    static final String ACTION_TICK = "net.yplo.mydm.agent.LOCATION_TICK";
    static final String ACTION_FIX = "net.yplo.mydm.agent.LOCATION_FIX";
    static final String ACTION_NETWORK = "net.yplo.mydm.agent.LOCATION_NETWORK";
    /** Network changes report at most this often. */
    private static final long NETWORK_EVERY_MS = 60_000L;
    /** How long a fresh fix may take before the last known one is used. */
    private static final long FIX_WAIT_MS = 20_000L;

    private LocationReporter() {
    }

    // ---- the setting ----

    /**
     * From the policy apply: the held {@code mdm.location@1} value (null: none) and whether the
     * mode lets the phone report outside lost mode. Re-arms the alarm and the listeners.
     */
    public static synchronized void configure(Context ctx, JSONObject value, boolean allowed) {
        AgentStore store = AgentStore.get(ctx);
        JSONObject st = store.locationState();
        String was = st.optJSONObject("setting") == null ? "" : st.getJSONObject("setting").toString();
        String now = value == null ? "" : value.toString();
        // A new policy lifts a 403 not_allowed (§42.3: "stops until its next policy").
        if (!was.equals(now) || st.optBoolean("allowed", false) != allowed) st.remove("blocked");
        if (value == null) st.remove("setting");
        else st.put("setting", value);
        st.put("allowed", allowed);
        store.saveLocationState(st);
        arm(ctx);
    }

    /** The setting in force now: lost mode's (always on) or the policy's when allowed; else null. */
    static Location.Setting active(AgentStore store) {
        JSONObject st = store.locationState();
        Location.Setting s = Location.Setting.from(st.optJSONObject("setting"));
        if (LostMode.reportsLocation(store.lostMode())) return s != null ? s : Location.Setting.lostModeDefault();
        if (!st.optBoolean("allowed", false) || st.optBoolean("blocked", false)) return null;
        return s;
    }

    /** Whether the phone reports its location now (policy or lost mode). */
    public static boolean reporting(Context ctx) {
        return active(AgentStore.get(ctx)) != null;
    }

    /** Whether the status screen says that location is collected. */
    public static boolean indicator(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        Location.Setting s = active(store);
        // Lost mode always says so; a work profile can't hide it (§42.1).
        return s != null && (s.showIndicator || LostMode.reportsLocation(store.lostMode())
                || !net.yplo.mydm.core.ManagementMode.FULLY_MANAGED.equals(
                        net.yplo.mydm.agent.backend.DpcBackend.currentMode(ctx)));
    }

    // ---- alarms and listeners ----

    private static PendingIntent pending(Context ctx, String action, int flags) {
        Intent i = new Intent(ctx, LocationReceiver.class).setAction(action);
        return PendingIntent.getBroadcast(ctx, action.hashCode(), i, flags);
    }

    /** Set (or cancel) the next alarm, the movement listener and the network callback. */
    public static synchronized void arm(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        Location.Setting s = active(store);
        AlarmManager am = ctx.getSystemService(AlarmManager.class);
        LocationManager lm = ctx.getSystemService(LocationManager.class);
        ConnectivityManager cm = ctx.getSystemService(ConnectivityManager.class);
        // Mutable: the platform adds the fix or the network to the intent (Android 12+ asks for it).
        int upd = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0);
        PendingIntent tick = pending(ctx, ACTION_TICK, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        PendingIntent fix = pending(ctx, ACTION_FIX, upd);
        PendingIntent netw = pending(ctx, ACTION_NETWORK, upd);
        try {
            lm.removeUpdates(fix);
        } catch (RuntimeException ignored) {
            // never registered
        }
        try {
            cm.unregisterNetworkCallback(netw);
        } catch (RuntimeException ignored) {
            // never registered
        }
        JSONObject st = store.locationState();
        if (s == null) {
            am.cancel(tick);
            if (st.has("alarm_at")) {
                st.remove("alarm_at");
                store.saveLocationState(st);
            }
            return;
        }
        boolean lost = LostMode.reportsLocation(store.lostMode());
        long every = lost ? LostMode.REPORT_EVERY_MS : s.intervalMinutes * 60_000L;
        long now = SystemClock.elapsedRealtime();
        if (!Location.alarmStands(st, now, every)) {
            // Inexact and allowed while idle: Doze may stretch it, never skip it.
            am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, now + every, tick);
            st.put("alarm_at", now + every);
            store.saveLocationState(st);
        }
        if (s.minDistanceM > 0) {
            for (String p : providers(s)) {
                try {
                    if (lm.isProviderEnabled(p)) lm.requestLocationUpdates(p, 60_000L, s.minDistanceM, fix);
                } catch (SecurityException | IllegalArgumentException e) {
                    Log.w(TAG, "no " + p + " updates: " + e.getMessage());
                }
            }
        }
        try {
            NetworkRequest req = new NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build();
            cm.registerNetworkCallback(req, netw);
        } catch (RuntimeException e) {
            Log.w(TAG, "no network callback: " + e.getMessage());
        }
    }

    private static List<String> providers(Location.Setting s) {
        List<String> out = new ArrayList<>();
        if (s.gps) out.add(LocationManager.GPS_PROVIDER);
        if (s.network) out.add(LocationManager.NETWORK_PROVIDER);
        return out;
    }

    // ---- what the receiver asks for ----

    /** From {@link LocationReceiver}, off the main thread. */
    static void handle(Context ctx, Intent i) {
        AgentStore store = AgentStore.get(ctx);
        if (!store.isEnrolled()) return;
        String a = i.getAction() == null ? "" : i.getAction();
        try {
            switch (a) {
                case ACTION_FIX: {
                    android.location.Location l = i.getParcelableExtra(LocationManager.KEY_LOCATION_CHANGED);
                    if (l != null) tick(ctx, l);
                    break;
                }
                case ACTION_NETWORK: {
                    JSONObject st = store.locationState();
                    long last = st.optLong("network_ms", 0);
                    long now = SystemClock.elapsedRealtime();
                    android.net.Network net = ctx.getSystemService(ConnectivityManager.class).getActiveNetwork();
                    long handle = net == null ? 0 : net.getNetworkHandle();
                    if (active(store) != null && Location.networkChanged(st, handle) && (now - last >= NETWORK_EVERY_MS || now < last)) {
                        st.put("network_ms", now);
                        Location.networkReported(st, handle);
                        store.saveLocationState(st);
                        report(ctx, "network_change", null, false);
                    }
                    send(ctx);
                    return; // never arm() here: it registers the callback again, which answers at once
                }
                case Intent.ACTION_SHUTDOWN: {
                    Location.Setting s = active(store);
                    if (s != null && (s.reportOnShutdown || LostMode.reportsLocation(store.lostMode()))) {
                        report(ctx, "shutdown", null, true); // the cached fix only: no time to wait
                        send(ctx);
                    }
                    break;
                }
                default: // ACTION_TICK
                    alarmGone(store);
                    tick(ctx, null);
            }
        } catch (Exception e) {
            Log.w(TAG, "location " + a + " failed", e);
        }
        arm(ctx);
    }

    /** After boot (BootReceiver): one report, then the alarm. */
    public static void boot(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        if (active(store) != null) report(ctx, "boot", null, false);
        send(ctx);
        alarmGone(store);
        arm(ctx);
    }

    /** The alarm went off, or a restart dropped it: the next {@link #arm} sets a new one. */
    private static synchronized void alarmGone(AgentStore store) {
        JSONObject st = store.locationState();
        if (st.remove("alarm_at") != null) store.saveLocationState(st);
    }

    /** The alarm, a movement fix, and the lost-mode wipe deadline. */
    private static void tick(Context ctx, android.location.Location fix) {
        AgentStore store = AgentStore.get(ctx);
        JSONObject lost = store.lostMode();
        if (LostMode.reportsLocation(lost)) {
            LostMode.observe(lost, HttpClient.nowMs());
            store.saveLostMode(lost);
            if (LostMode.wipeDue(lost, HttpClient.nowMs())) {
                net.yplo.mydm.agent.backend.LostModeManager.wipeAfterDeadline(ctx);
                return;
            }
        }
        Location.Setting s = active(store);
        if (s == null) return;
        String trigger;
        if (LostMode.reportsLocation(lost)) {
            JSONObject st = store.locationState();
            long last = st.optLong("last_ms", 0);
            long now = System.currentTimeMillis();
            trigger = now - last >= LostMode.REPORT_EVERY_MS - 10_000L || now < last || fix == null ? "lost_mode" : null;
        } else {
            trigger = Location.due(s, store.locationState(), System.currentTimeMillis(),
                    fix == null ? Double.NaN : fix.getLatitude(), fix == null ? Double.NaN : fix.getLongitude());
        }
        int battery = battery(ctx);
        JSONObject st = store.locationState();
        // Last gasp: once per discharge, when the battery reaches the threshold.
        if (s.lastGaspBatteryPercent > 0 && battery >= 0 && !charging(ctx)) {
            if (battery <= s.lastGaspBatteryPercent && !st.optBoolean("gasp_sent", false)) {
                trigger = "last_gasp";
                st.put("gasp_sent", true);
                store.saveLocationState(st);
            }
        } else if (st.optBoolean("gasp_sent", false) && (charging(ctx) || battery > s.lastGaspBatteryPercent + 5)) {
            st.remove("gasp_sent");
            store.saveLocationState(st);
        }
        if (trigger != null) report(ctx, trigger, null, false, fix);
        send(ctx);
    }

    /** A {@code locate} command: one report now. */
    public static void locate(Context ctx, String commandId) {
        report(ctx, "command", commandId, false);
        send(ctx);
    }

    static void report(Context ctx, String trigger, String commandId, boolean cachedOnly) {
        report(ctx, trigger, commandId, cachedOnly, null);
    }

    /** Make one report and queue it. */
    static synchronized void report(Context ctx, String trigger, String commandId, boolean cachedOnly, android.location.Location given) {
        AgentStore store = AgentStore.get(ctx);
        Location.Setting s = active(store);
        if (s == null) s = Location.Setting.lostModeDefault(); // a locate command where reporting is allowed
        long now = System.currentTimeMillis();
        Location.Report r = Location.report(Instant.ofEpochMilli(HttpClient.nowMs()), trigger);
        android.location.Location l = given != null ? given : (cachedOnly ? lastKnown(ctx, s) : fresh(ctx, s));
        if (l != null) {
            String src = LocationManager.GPS_PROVIDER.equals(l.getProvider()) ? "gps"
                    : LocationManager.NETWORK_PROVIDER.equals(l.getProvider()) ? "network" : "fused";
            boolean stale = SystemClock.elapsedRealtimeNanos() - l.getElapsedRealtimeNanos() > 10 * 60_000_000_000L;
            r.position(l.getLatitude(), l.getLongitude(), l.hasAccuracy() ? l.getAccuracy() : 0,
                    l.hasAltitude() ? Double.valueOf(l.getAltitude()) : null, stale ? "cached" : src);
        }
        if (s.wifi) wifi(ctx, r);
        int b = battery(ctx);
        if (b >= 0) r.battery(b);
        r.command(commandId);
        JSONObject st = store.locationState();
        Location.enqueue(st, r.json());
        Location.reported(st, now, l == null ? Double.NaN : l.getLatitude(), l == null ? Double.NaN : l.getLongitude());
        store.saveLocationState(st);
    }

    private static android.location.Location lastKnown(Context ctx, Location.Setting s) {
        LocationManager lm = ctx.getSystemService(LocationManager.class);
        android.location.Location best = null;
        for (String p : providers(s)) {
            try {
                android.location.Location l = lm.getLastKnownLocation(p);
                if (l != null && (best == null || l.getElapsedRealtimeNanos() > best.getElapsedRealtimeNanos())) best = l;
            } catch (SecurityException | IllegalArgumentException ignored) {
                // no permission or no provider
            }
        }
        return best;
    }

    /** A fresh fix from the first provider that answers within {@link #FIX_WAIT_MS}, else the last known. */
    private static android.location.Location fresh(Context ctx, Location.Setting s) {
        LocationManager lm = ctx.getSystemService(LocationManager.class);
        final android.location.Location[] got = new android.location.Location[1];
        List<String> ps = providers(s);
        if (Build.VERSION.SDK_INT >= 30 && !ps.isEmpty()) {
            CountDownLatch done = new CountDownLatch(ps.size());
            for (String p : ps) {
                try {
                    if (!lm.isProviderEnabled(p)) {
                        done.countDown();
                        continue;
                    }
                    lm.getCurrentLocation(p, null, Runnable::run, l -> {
                        synchronized (got) {
                            if (l != null && (got[0] == null || (l.hasAccuracy() && got[0].hasAccuracy() && l.getAccuracy() < got[0].getAccuracy()))) got[0] = l;
                        }
                        done.countDown();
                    });
                } catch (SecurityException | IllegalArgumentException e) {
                    done.countDown();
                }
            }
            try {
                done.await(FIX_WAIT_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        synchronized (got) {
            return got[0] != null ? got[0] : lastKnown(ctx, s);
        }
    }

    @SuppressWarnings("deprecation")
    private static void wifi(Context ctx, Location.Report r) {
        try {
            WifiManager wm = ctx.getApplicationContext().getSystemService(WifiManager.class);
            if (wm == null || !wm.isWifiEnabled()) return;
            WifiInfo info = wm.getConnectionInfo();
            List<ScanResult> scan = new ArrayList<>(wm.getScanResults());
            Collections.sort(scan, (x, y) -> Integer.compare(y.level, x.level));
            JSONArray visible = new JSONArray();
            for (ScanResult sr : scan) {
                if (visible.length() >= 50) break;
                visible.put(sr.BSSID);
            }
            r.wifi(info == null ? null : info.getBSSID(), info == null ? null : info.getSSID(), visible);
        } catch (SecurityException e) {
            // no location permission: no Wi-Fi details either
        }
    }

    private static int battery(Context ctx) {
        BatteryManager bm = ctx.getSystemService(BatteryManager.class);
        int b = bm == null ? -1 : bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY);
        return b >= 0 && b <= 100 ? b : -1;
    }

    private static boolean charging(Context ctx) {
        BatteryManager bm = ctx.getSystemService(BatteryManager.class);
        return bm != null && bm.isCharging();
    }

    // ---- sending ----

    /** Send what waits, in batches of 500, with a connection of its own. Quiet when offline. */
    public static void send(Context ctx) {
        AgentStore store = AgentStore.get(ctx);
        if (!store.isEnrolled() || Location.queued(store.locationState()) == 0) return;
        try {
            JSONObject cfg = store.config();
            String credential = new String(store.getSecret("credential"), StandardCharsets.UTF_8);
            send(store, new HttpClient(cfg.getString("server_url"), cfg.optString("ca_sha256", null), credential));
        } catch (Exception e) {
            Log.i(TAG, "locations kept for later: " + e.getMessage());
        }
    }

    /** Also called at the end of each sync round. */
    public static synchronized void send(AgentStore store, HttpClient http) throws Exception {
        for (int round = 0; round < 5; round++) {
            JSONObject st = store.locationState();
            JSONArray b = Location.batch(st);
            if (b.length() == 0) return;
            SyncEngine.Response r = http.post("/device/v1/locations", new JSONObject().put("locations", b));
            if (r.status == 200) {
                st = store.locationState();
                Location.sent(st, b.length());
                store.saveLocationState(st);
                continue;
            }
            if (r.status == 403) {
                // Not allowed in this mode outside lost mode: stop until the next policy, and drop
                // what waits (the server would never take it).
                st = store.locationState();
                st.put("blocked", true);
                Location.sent(st, Location.queued(st));
                store.saveLocationState(st);
                return;
            }
            if (r.status == 400) {
                // A batch the server can't read: drop it rather than retry it forever.
                Log.w(TAG, "locations refused: " + r.body);
                st = store.locationState();
                Location.sent(st, b.length());
                store.saveLocationState(st);
                continue;
            }
            return; // 404 (older server), 5xx: keep the queue for the next try
        }
    }
}
